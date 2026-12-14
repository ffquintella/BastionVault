//! Shared plugin manifest types and the **canonical signing-message**
//! construction.
//!
//! This crate is the single source of truth for both ends of the plugin
//! signing handshake:
//!
//! * `bv-plugin-pack` (the signer) deserialises a `plugin.toml` into
//!   [`PluginManifest`], stamps `sha256`/`size`, and signs
//!   [`signing_message`].
//! * the host verifier (`bastion_vault::plugins::verifier`) deserialises
//!   the registered/loaded manifest into the *same* [`PluginManifest`]
//!   and re-derives [`signing_message`] to check the signature — at
//!   registration *and* on every reload.
//!
//! Because both sides share this type **and** this function, the signed
//! message is byte-identical by construction. The canonicalisation sorts
//! object keys recursively, so the signature is also invariant to the
//! order in which struct fields happen to serialise — a future field
//! reorder can't silently invalidate already-signed bundles.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeKind {
    /// In-process wasmtime sandbox. The default and (for v1) only runtime.
    #[default]
    Wasm,
    /// Out-of-process subprocess via `tonic` over a UDS / named pipe.
    /// Reserved; refused at registration time until Phase 2 ships.
    Process,
}

/// One operator-settable config knob the plugin declares in its
/// manifest. The GUI renders a form from this; the host stores the
/// resulting key→value map at `core/plugins/<name>/config`; the plugin
/// reads values at run-time via `bv.config_get`.
///
/// Values cross the host/plugin boundary as **UTF-8 strings**. Numeric
/// / boolean / select-of-options fields are still strings on the wire
/// — the plugin parses. This keeps the host import surface minimal.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConfigField {
    /// Stable key the plugin reads via `bv.config_get(key)`. Required
    /// to be a valid identifier (no whitespace, no slashes).
    pub name: String,
    pub kind: ConfigFieldKind,
    /// Human-readable label rendered as the form field's `<label>`.
    /// Defaults to `name` if omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Optional helper text rendered under the input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// When true, the GUI refuses to save a config that leaves this
    /// field unset.
    #[serde(default)]
    pub required: bool,
    /// Default value shown in the form, applied if the operator hasn't
    /// written a value yet. String for every kind; the GUI parses for
    /// non-string kinds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// For `Select` kind: the allowed options.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
    /// Conditional requirement: the field must carry a value whenever
    /// another field's effective value is one of the listed ones.
    ///
    /// Plugins with mutually-exclusive modes (an email channel that is
    /// either SMTP *or* Office 365, say) cannot express their real
    /// requirements with the flat `required` flag: half the schema is
    /// mandatory in one mode and meaningless in the other. Declaring
    /// `required_if` lets the host reject an incomplete config at save
    /// time instead of letting the plugin fail at run time, where the
    /// operator only sees it as a delivery failure.
    ///
    /// In `plugin.toml`:
    ///
    /// ```toml
    /// [[config_schema]]
    /// name        = "from_address"
    /// kind        = "string"
    /// required_if = { field = "mode", equals = ["smtp"] }
    /// ```
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_if: Option<ConfigCondition>,
}

/// A predicate over another config field's effective value — the saved
/// value, or the schema `default` when nothing is saved yet.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConfigCondition {
    /// Name of the field to test. Must be declared in the same
    /// `config_schema` (and must not be the field carrying the
    /// condition).
    pub field: String,
    /// The condition holds when the referenced field's effective value
    /// equals any entry here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub equals: Vec<String>,
}

impl ConfigCondition {
    /// Does this condition hold for `value`, the referenced field's
    /// effective value?
    pub fn matches(&self, value: &str) -> bool {
        self.equals.iter().any(|v| v == value)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConfigFieldKind {
    /// Plain text input.
    String,
    /// Integer input. Stored as a base-10 string; the plugin parses.
    Int,
    /// Checkbox. Stored as `"true"` / `"false"`.
    Bool,
    /// Password-style input. Same storage as `String` (barrier-
    /// encrypted at rest like every other vault state) but the GUI
    /// masks it and the host never returns the value in
    /// `GET /v1/sys/plugins/<name>/config` responses — only a
    /// `"<set>"` placeholder.
    Secret,
    /// Dropdown. The `options` list constrains the set of valid values.
    Select,
}

/// Capability surface declared by the plugin author and pinned by the
/// operator at registration. v1 enforces only `log_emit`; the rest are
/// reserved keys that future runtime versions will gate on.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Capabilities {
    /// May the plugin emit log lines via `bv_log`? Default: true.
    #[serde(default = "default_true")]
    pub log_emit: bool,
    /// (Reserved.) Storage prefix the plugin may read/write under.
    #[serde(default)]
    pub storage_prefix: Option<String>,
    /// (Reserved.) May the plugin emit audit events?
    #[serde(default)]
    pub audit_emit: bool,
    /// (Reserved.) Allowed Transit key handles.
    #[serde(default)]
    pub allowed_keys: Vec<String>,
    /// (Reserved, process-runtime only.) Allowed outbound hosts.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Phase 5.3: when `runtime = "process"`, opt into the long-lived
    /// supervised runtime. The host spawns one persistent child per
    /// plugin name, reuses it across invocations, and restarts it on
    /// crash with exponential backoff. Default `false` keeps the
    /// existing single-shot semantics — fresh process per invoke —
    /// so existing plugins (including the SDK reference plugins in
    /// `plugins-ext/`) keep working unchanged.
    ///
    /// Plugins that opt in must implement the long-lived dispatch
    /// protocol: receive `Init` once, then a stream of `invoke`
    /// messages each producing one `invoke_done`. Plugin authors
    /// targeting this mode use `bastion_plugin_sdk::run_long_lived()`
    /// (the `register!` macro emits a single-shot loop).
    #[serde(default)]
    pub long_lived: bool,

    /// Extensibility v2 (app extensions): programmatic app-module
    /// capabilities — dynamic menus, plugin windows, the vault-API
    /// bridge, and network. All fields default off, so a v1 plugin (no
    /// `app` block) is byte-identical to before. Every field
    /// participates in the catalog's capability-widening guard, and the
    /// `net` request additionally requires a separate admin grant at
    /// install (see `bastion_vault::plugins::grants`). A non-default
    /// `app` block requires `abi_version` minor ≥ 1 (`"1.1"`).
    ///
    /// `skip_serializing_if` omits a default (v1) app block from the
    /// canonical signing message, so **already-signed v1 plugins keep
    /// verifying** — same discipline as `surface` / `client_assets`.
    /// Only a plugin that actually declares an app capability changes
    /// its own signed bytes.
    #[serde(default, skip_serializing_if = "AppCapabilities::is_default")]
    pub app: AppCapabilities,

    /// Notifications: may the plugin raise notifications via the
    /// `bv.notify_send` host import? Gated per-call host-side. Requires
    /// `abi_version` minor >= 2 (`"1.2"`). `skip_serializing_if` keeps
    /// the field out of an existing v1 plugin's canonical signing
    /// message, so **already-signed plugins keep verifying**.
    #[serde(default, skip_serializing_if = "is_false")]
    pub notify_emit: bool,
    /// Notifications: may the plugin read back the notifications it
    /// authored via `bv.notify_list` / `bv.notify_get`? Scoped
    /// host-side to `source = plugin:<name>` — a plugin can never read
    /// another user's inbox. Requires `abi_version` minor >= 2.
    #[serde(default, skip_serializing_if = "is_false")]
    pub notify_read: bool,
    /// Notifications: the delivery channels this plugin provides (email
    /// / slack / sms / teams / …). The core notification service routes
    /// a `notify_deliver` envelope to the plugin for each declared
    /// channel. Empty (default) means the plugin provides no channels.
    /// Requires `abi_version` minor >= 2.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notification_channels: Vec<ChannelDecl>,

    /// Credential providers: the host adds an attested `caller` block
    /// (entity id, display name, principal, namespace) to every envelope.
    /// Requires `abi_version` minor >= 3. Omitted from the canonical
    /// signing message when false, so already-signed plugins keep
    /// verifying.
    #[serde(default, skip_serializing_if = "is_false")]
    pub caller_identity: bool,
    /// Where the plugin's `bv.storage_*` keys live. `Plugin` (default) is
    /// one scope per plugin; `Entity` rebases every invocation onto the
    /// attested caller's entity, so the plugin cannot address another
    /// user's keys. `Entity` requires `caller_identity`.
    #[serde(default, skip_serializing_if = "StorageScope::is_default")]
    pub storage_scope: StorageScope,
    /// Declares the plugin a connect-time credential provider. Needs an
    /// admin grant (pinned to this block's hash) before it is usable.
    /// Requires `abi_version` minor >= 3 and `storage_scope = "entity"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_provider: Option<CredentialProviderCap>,

    /// ABI 1.4: a long-lived process plugin served over the multiplexed
    /// stdio protocol (features/sql-browser.md §9.4). A timed-out invocation
    /// is cancelled instead of tearing the child down. Requires
    /// `runtime = "process"` and `long_lived = true`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub concurrent: bool,
    /// ABI 1.4: in-flight cap for a `concurrent` plugin. `None` means
    /// [`DEFAULT_MAX_CONCURRENT`]; outside `1..=`[`MAX_CONCURRENT_HARD_CAP`]
    /// is refused at registration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent: Option<u32>,
    /// ABI 1.4: the caller-bound `resource_sql_target`,
    /// `resource_sql_authorize` and `connect_ticket_redeem` host calls.
    /// Usable only under the admin grant `sql-gate`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sql_gate: bool,
    /// ABI 1.4: credentials the plugin may ask the host to release
    /// (`resource_sql_credential`). Unknown kinds fail parsing. Usable only
    /// under the admin grant `resource-credentials`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_credentials: Vec<ResourceCredentialKind>,
    /// ABI 1.4: the GUI renders its SQL workspace against this plugin's
    /// mounts. Grants no server authority; requires `sql_gate`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sql_console: bool,

    /// Dynamic secrets (`plugin_type = "secret/dynamic"` only): may the plugin
    /// ask the host to lease a credential it created (`dynamic_lease_register`)?
    /// Requires `abi_version` minor >= 5. Omitted from the canonical signing
    /// message (and from [`Capabilities::canonical_sha256`]) when false, so
    /// already-signed plugins keep verifying and ABI 1.4 grant pins hold.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dynamic_lease_register: bool,
    /// Dynamic secrets: may the plugin emit `dynamic_secret` audit events?
    #[serde(default, skip_serializing_if = "is_false")]
    pub dynamic_audit_emit: bool,
    /// Dynamic secrets: may the plugin check out a host-pooled connection?
    #[serde(default, skip_serializing_if = "is_false")]
    pub dynamic_pool_checkout: bool,
}

/// A resource credential kind (`[capabilities] resource_credentials`). A
/// closed set: an unknown kind fails parsing rather than being ignored.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ResourceCredentialKind {
    /// The login of a resource's `sql` connection profile (sql-browser §5.4).
    Sql,
    /// The login of an MCP agent's RDP call (`resource_rdp_credential`,
    /// features/mcp-brokered-sessions.md §7): released only to an invocation
    /// the vault built for that call, for the endpoint it checked. A host
    /// that predates this kind refuses the manifest at parse.
    Rdp,
}

/// Default for [`Capabilities::max_concurrent`] (features/sql-browser.md §9.4).
pub const DEFAULT_MAX_CONCURRENT: u32 = 32;
/// Highest [`Capabilities::max_concurrent`] a manifest may declare.
pub const MAX_CONCURRENT_HARD_CAP: u32 = 256;

impl Capabilities {
    /// The in-flight cap the host applies to a `concurrent` plugin.
    pub fn effective_max_concurrent(&self) -> u32 {
        self.max_concurrent.unwrap_or(DEFAULT_MAX_CONCURRENT)
    }

    /// Does the plugin request the release of `kind` credentials?
    pub fn requests_resource_credentials(&self, kind: ResourceCredentialKind) -> bool {
        self.resource_credentials.contains(&kind)
    }

    /// SHA-256 (hex) of the whole `[capabilities]` block in canonical JSON.
    /// The ABI 1.4 grants are pinned to it: their requesting keys are flat
    /// flags, so a pin over them alone could never change. Any change to the
    /// block voids those approvals until an administrator re-approves.
    pub fn canonical_sha256(&self) -> String {
        let value = serde_json::to_value(self).expect("Capabilities always serialises");
        let mut canonical = String::new();
        write_canonical(&value, &mut canonical);
        let digest = Sha256::digest(canonical.as_bytes());
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// True when any `dynamic_*` capability is requested.
    pub fn requests_dynamic(&self) -> bool {
        self.dynamic_lease_register || self.dynamic_audit_emit || self.dynamic_pool_checkout
    }
}

/// `plugin_type` of a dynamic-secret engine plugin (`features/dynamic-secrets.md`).
pub const PLUGIN_TYPE_DYNAMIC: &str = "secret/dynamic";

/// The `engine_type` values a `secret/dynamic` plugin may claim. Database
/// engines (Postgres, MySQL, MSSQL, MongoDB, Redis) all claim `database`.
pub const DYNAMIC_ENGINE_TYPES: [&str; 5] = ["database", "aws", "gcp", "azure", "ssh"];

/// Storage scope a plugin's `bv.storage_*` calls are confined to.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StorageScope {
    #[default]
    Plugin,
    Entity,
}

impl StorageScope {
    pub fn is_default(&self) -> bool {
        matches!(self, StorageScope::Plugin)
    }
}

/// How a credential provider's candidates are chosen. Only
/// `operator` (the operator picks at Connect) is defined; any other
/// value fails manifest parsing, so a future automatic-selection
/// provider needs its own spec rather than an accidental default.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSelection {
    Operator,
}

/// `[capabilities.credential_provider]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CredentialProviderCap {
    /// What the profile editor shows for this provider.
    pub display_name: String,
    pub selection: ProviderSelection,
    /// Subset of `ssh`, `rdp`, `web`.
    pub protocols: Vec<String>,
    /// Subset of `password`, `ssh-key`.
    pub secret_kinds: Vec<String>,
}

impl CredentialProviderCap {
    pub const PROTOCOLS: [&'static str; 3] = ["ssh", "rdp", "web"];
    pub const SECRET_KINDS: [&'static str; 2] = ["password", "ssh-key"];

    /// SHA-256 (hex) over the canonical JSON of this block. The admin
    /// provider grant is pinned to it, so any change — even a narrowing
    /// one — voids the grant until re-approved.
    pub fn canonical_sha256(&self) -> String {
        use sha2::{Digest, Sha256};
        // Struct field order is fixed, so serde_json output is stable.
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        let digest = Sha256::digest(&bytes);
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// One notification-delivery channel a plugin provides. Declared in the
/// manifest and pinned at registration; participates in the capability-
/// widening guard so a plugin cannot silently gain channels on update.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChannelDecl {
    /// Stable channel id, unique within the plugin. The core service
    /// routes `notify_deliver` by `(plugin, id)` and the GUI references
    /// the channel by it. Must be a valid identifier (no whitespace,
    /// no slashes).
    pub id: String,
    /// Human-readable channel name shown in the GUI channel list.
    pub name: String,
    /// Transport family. Informational and drives the GUI icon.
    #[serde(default)]
    pub kind: ChannelKind,
    /// Optional operator-facing description.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
}

/// Transport family for a plugin-provided [`ChannelDecl`].
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Email,
    Sms,
    Slack,
    Teams,
    Whatsapp,
    Webhook,
    #[default]
    Other,
}

/// Extensibility v2: the app-module capability surface. Requesting a
/// capability here is necessary but, for `net`, not sufficient — the
/// admin grant is the second key (see `features/plugin-app-extensions.md`
/// § "The admin network grant").
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppCapabilities {
    /// Enables `bvx.menu_upsert` / `bvx.menu_remove`.
    #[serde(default)]
    pub dynamic_menus: bool,
    /// Enables `bvx.window_*`. `max_open` caps concurrently-open plugin
    /// windows; the host clamps to ≤ [`MAX_PLUGIN_WINDOWS`]. `0` (the
    /// default) disables windows entirely.
    #[serde(default)]
    pub windows: WindowsCapabilities,
    /// Enables `bvx.api_request`. Each entry must start with `{mount}`,
    /// contain no `..`, and not be absolute — the same rules as surface
    /// bindings. Empty (default) disables the vault-API bridge.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_paths: Vec<String>,
    /// Requests the network capability. `None` (default) means the
    /// plugin never touches the network. A `Some` request is pinned at
    /// registration but only usable after an admin grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<NetCapabilities>,
    /// Notifications (app-module): access to the in-app notification
    /// system from the client app module. `None` (default) means no
    /// access. Requires `abi_version` minor >= 2 (`"1.2"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<NotifyAppCap>,
}

/// App-module notification capability. Requesting `read` enables
/// `bvx.notify_list` (the caller's own inbox); `windows` enables
/// `bvx.notify_open` + the `bvx_notify_event` callback so a plugin can
/// open and drive the notification-center window.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotifyAppCap {
    /// Enables `bvx.notify_list` — read the current user's inbox.
    #[serde(default)]
    pub read: bool,
    /// Enables `bvx.notify_open` and the `bvx_notify_event` export.
    #[serde(default)]
    pub windows: bool,
}

impl AppCapabilities {
    /// True when the plugin declares *any* app-module capability. Used
    /// to gate the `abi_version` minor requirement: a plugin that ships
    /// an `app` block must target ABI `1.1`.
    pub fn is_declared(&self) -> bool {
        self.dynamic_menus
            || self.windows.max_open > 0
            || !self.api_paths.is_empty()
            || self.net.is_some()
            || self.notify.is_some()
    }

    /// `true` when this is the default (no-op) app block — used as the
    /// `skip_serializing_if` predicate so a v1 plugin's canonical
    /// signing message is unchanged by this field's existence.
    pub fn is_default(&self) -> bool {
        !self.is_declared()
    }
}

/// Window capability. `max_open` is the hard cap on concurrently-open
/// plugin windows this plugin may hold.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowsCapabilities {
    #[serde(default)]
    pub max_open: u32,
}

/// Network capability request. The `hosts` allowlist is validated at
/// registration with the same rules as `allowed_hosts`; the admin grant
/// is pinned to a SHA-256 over this struct so any change (even a
/// narrowing) voids the grant until re-approved.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetCapabilities {
    /// Requested outbound host allowlist. No bare `*`, no ports,
    /// wildcard only as the leading label (`*.example.com`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// When `true` (default), the client enforcer refuses plain `http`.
    #[serde(default = "default_true")]
    pub https_only: bool,
}

/// Host hard cap on a plugin's concurrently-open windows. `max_open`
/// values above this are refused at registration.
pub const MAX_PLUGIN_WINDOWS: u32 = 4;

fn default_true() -> bool {
    true
}

/// `skip_serializing_if` predicate for additive `bool` capability
/// fields: a `false` (default) field is omitted from the canonical
/// signing message so already-signed plugins keep verifying. Only a
/// plugin that actually turns the capability on changes its own signed
/// bytes.
fn is_false(b: &bool) -> bool {
    !*b
}

/// Top-level manifest. Stored barrier-encrypted alongside the WASM bytes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PluginManifest {
    pub name: String,
    pub version: String,
    /// User-visible category — `secret-engine`, `auth-backend`,
    /// `database`, etc. Free-form in v1; future versions may gate on it.
    #[serde(default)]
    pub plugin_type: String,
    /// For `plugin_type = "secret/dynamic"` only: the engine family the plugin
    /// serves, one of [`DYNAMIC_ENGINE_TYPES`]. Absent for every other kind,
    /// and then omitted from the canonical signing message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_type: Option<String>,
    #[serde(default)]
    pub runtime: RuntimeKind,
    /// Major.minor `PluginService` ABI version the plugin targets.
    #[serde(default = "default_abi_version")]
    pub abi_version: String,
    /// SHA-256 of the binary, hex-encoded. Recomputed on load and
    /// compared against this field so a tampered binary on the storage
    /// backend is detected immediately.
    pub sha256: String,
    /// Size of the binary in bytes. Cross-check against the stored bytes.
    pub size: u64,
    #[serde(default)]
    pub capabilities: Capabilities,
    #[serde(default)]
    pub description: String,
    /// Operator-configurable knobs the plugin reads at run-time via
    /// `bv.config_get`. The GUI renders a form from this schema; the
    /// host persists the resulting key→value map at
    /// `core/plugins/<name>/config`. Empty when the plugin needs no
    /// config — older manifests without this field still parse
    /// cleanly thanks to `serde(default)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_schema: Vec<ConfigField>,
    /// Phase 5.2: ML-DSA-65 signature over `signing_message`,
    /// hex-encoded. Empty when the plugin is unsigned (only loadable
    /// when `accept_unsigned = true` is configured on the plugin
    /// engine; logged at WARN). The catalog verifies the signature
    /// against `signing_key` at registration *and* every load.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature: String,
    /// Phase 5.2: name of the publisher key that signed this plugin.
    /// Must appear in the operator-configured publisher allowlist.
    /// Stored as a free-form identifier (typically the publisher's
    /// short name like `"acme-corp"`); the allowlist maps it to the
    /// hex-encoded ML-DSA-65 public-key bytes.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signing_key: String,

    /// Plugin Extensibility v1: surface manifest reference. Present
    /// when the plugin ships a `surface.json` declaring menus / pages
    /// / forms for the GUI. Validated against the bundled bytes at
    /// registration. Absent for v1 plugins, which keep working
    /// unchanged via the existing admin-only Plugins page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface: Option<SurfaceRef>,

    /// Plugin Extensibility v1: client-side assets the plugin ships
    /// (today: form-hook WASM modules). Each entry is content-addressed
    /// by `sha256` and fetched by clients via the per-version asset
    /// endpoint. Empty for plugins with no client-side hooks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_assets: Vec<ClientAssetRef>,
}

/// Plugin Extensibility v1: pointer to the plugin's `surface.json`.
/// The hash gets verified at registration and on every catalog read so
/// the surface a client receives matches what the operator pinned.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SurfaceRef {
    /// `surface.json`'s `schema_version`. Mirrored on the manifest so
    /// the catalog can refuse a too-new surface without parsing the
    /// JSON. Bumped per the central [`bv_plugin_surface`] crate.
    pub schema_version: u32,
    /// SHA-256 of the surface JSON bytes, hex-encoded. The catalog
    /// recomputes on read; a mismatch is treated as tampering.
    pub sha256: String,
    /// Size of the surface JSON in bytes.
    pub size: u64,
}

/// Plugin Extensibility v1: declaration of one client-side asset.
/// Today only `kind = "form-hook"` is honoured by the GUI; future
/// kinds (e.g. `"icon"`, `"css-token"`) will be added behind a schema
/// version bump on the surface, not the manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientAssetRef {
    pub name: String,
    pub kind: String,
    pub sha256: String,
    pub size: u64,
}

fn default_abi_version() -> String {
    "1.0".to_string()
}

/// The current host-supported `PluginService` ABI major/minor.
/// Bumped per the spec at most once per release. Plugins targeting
/// `(major, ≤ HOST_ABI_MINOR)` are accepted; cross-major mismatches
/// are refused with a compatibility-matrix link in the error.
pub const HOST_ABI_MAJOR: u32 = 1;
/// Minors: `1` app extensions (`bvx.*`, `capabilities.app`); `2`
/// notifications (`bv.notify_*`, `notification_channels`); `3` credential
/// providers (`caller` block, entity storage, `credential_provider`); `4`
/// (0.45.9) the SQL browser substrate (sql-browser §9.2); `5` dynamic
/// secrets (`secret/dynamic`, `engine_type`, `dynamic_*`); `6` the Rustion
/// SQL relay reply of `resource_sql_credential` (sql-browser §6.6, T598).
/// Older hosts refuse a newer minor via [`check_abi_compatibility`].
pub const HOST_ABI_MINOR: u32 = 6;

/// The first plugin ABI minor whose `resource_sql_credential` reply may
/// carry a Rustion relay ticket (`transport: "rustion"` and a `relay`
/// block) instead of the database password. An older SQL plugin keeps
/// today's reply and is refused `rustion_required` on such a profile.
pub const SQL_RELAY_MIN_ABI_MINOR: u32 = 6;

/// Phase 5.4 — parse `"major.minor"` from a manifest. Returns
/// `Err(_)` for any non-numeric or missing component so a typo'd
/// version field never silently coerces to `(0, 0)`.
pub fn parse_abi(s: &str) -> Result<(u32, u32), String> {
    let (major, minor) = s.split_once('.').ok_or_else(|| format!("abi_version `{s}` is not in `MAJOR.MINOR` form"))?;
    let major: u32 = major.parse().map_err(|e| format!("abi_version major `{major}` is not a u32 ({e})"))?;
    let minor: u32 = minor.parse().map_err(|e| format!("abi_version minor `{minor}` is not a u32 ({e})"))?;
    Ok((major, minor))
}

/// Phase 5.4 — host-side compatibility check. Accepts plugins with
/// the same major and a minor `≤ HOST_ABI_MINOR`. Cross-major or
/// future-minor versions return a clear error with a pointer to the
/// host's supported version. This is the host's promise to plugin
/// authors: a `(1, 0)` plugin keeps working until the host bumps to
/// `(2, *)`, at which point the spec commits to a one-release window
/// where the previous major still loads behind a feature flag.
pub fn check_abi_compatibility(plugin_abi: &str) -> Result<(), String> {
    let (maj, min) = parse_abi(plugin_abi)?;
    if maj != HOST_ABI_MAJOR {
        return Err(format!(
            "plugin abi_version `{plugin_abi}` (major {maj}) is not compatible with host \
             PluginService major {HOST_ABI_MAJOR}; see features/plugin-system.md \
             § \"Versioning\" for the migration window"
        ));
    }
    if min > HOST_ABI_MINOR {
        return Err(format!(
            "plugin abi_version `{plugin_abi}` (minor {min}) is newer than host minor {HOST_ABI_MINOR}; \
             upgrade BastionVault before loading this plugin"
        ));
    }
    Ok(())
}

impl PluginManifest {
    /// Signal: does this plugin's runtime stage an executable on disk,
    /// and therefore need a writable, exec-allowed runtime directory
    /// provisioned before it can be invoked?
    ///
    /// True for [`RuntimeKind::Process`] (the host writes the plugin
    /// binary into `plugin_runtime_dir` and `execve`s it); false for the
    /// in-process wasm runtime, which needs no on-disk staging. The host
    /// uses this at registration to create the directory eagerly (see
    /// `bastion_vault::plugins::process_runtime::ensure_runtime_dir`), so
    /// a mis-permissioned or `noexec` path fails loudly at register time
    /// instead of silently at first invoke.
    pub fn needs_runtime_dir(&self) -> bool {
        matches!(self.runtime, RuntimeKind::Process)
    }

    /// Is this a dynamic-secret engine plugin?
    pub fn is_dynamic(&self) -> bool {
        self.plugin_type == PLUGIN_TYPE_DYNAMIC
    }

    /// Validate static invariants. Does not touch storage.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.name.trim().is_empty() {
            return Err("manifest.name is required");
        }
        if self.version.trim().is_empty() {
            return Err("manifest.version is required");
        }
        if !self.sha256.chars().all(|c| c.is_ascii_hexdigit()) || self.sha256.len() != 64 {
            return Err("manifest.sha256 must be 64 hex chars");
        }
        if !self.abi_version.starts_with("1.") {
            // v1 host only knows how to talk to v1.x plugins; future major
            // bumps will add a compatibility window per the spec.
            return Err("manifest.abi_version must start with \"1.\"");
        }
        match self.runtime {
            RuntimeKind::Wasm | RuntimeKind::Process => {}
        }
        for field in &self.config_schema {
            if field.name.trim().is_empty()
                || field.name.contains(char::is_whitespace)
                || field.name.contains('/')
                || field.name.contains("..")
            {
                return Err("config_schema field has invalid name");
            }
            if matches!(field.kind, ConfigFieldKind::Select) && field.options.is_empty() {
                return Err("config_schema field of kind=select must declare options");
            }
            if let Some(cond) = &field.required_if {
                if cond.equals.is_empty() {
                    return Err("config_schema required_if must list at least one value in `equals`");
                }
                if cond.field == field.name {
                    return Err("config_schema required_if cannot reference its own field");
                }
                if !self.config_schema.iter().any(|f| f.name == cond.field) {
                    return Err("config_schema required_if references an undeclared field");
                }
            }
        }
        if let Some(s) = &self.surface {
            if s.sha256.len() != 64 || !s.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err("surface.sha256 must be 64 hex chars");
            }
            if s.schema_version > bv_plugin_surface::CURRENT_SCHEMA_VERSION {
                return Err("surface.schema_version is newer than this host supports");
            }
        }
        let mut asset_names = std::collections::BTreeSet::new();
        let mut app_module_count = 0usize;
        for a in &self.client_assets {
            if a.name.trim().is_empty() || a.name.contains('/') || a.name.contains("..") {
                return Err("client_assets entry has invalid name");
            }
            if !asset_names.insert(a.name.clone()) {
                return Err("client_assets entries must have unique names");
            }
            if a.sha256.len() != 64 || !a.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err("client_assets entry sha256 must be 64 hex chars");
            }
            // Extensibility v2: at most one app-module WASM asset per
            // plugin version.
            if a.kind == "app-module" {
                app_module_count += 1;
                if app_module_count > 1 {
                    return Err("at most one client_assets entry may have kind=\"app-module\"");
                }
            }
        }
        self.validate_app_capabilities()?;
        self.validate_notify_capabilities()?;
        self.validate_provider_capabilities()?;
        self.validate_sql_capabilities()?;
        self.validate_dynamic_capabilities()?;
        Ok(())
    }

    /// Static invariants on the ABI 1.4 keys. Each requires minor >= 4, so
    /// a host that does not implement them refuses the plugin outright.
    fn validate_sql_capabilities(&self) -> Result<(), &'static str> {
        let caps = &self.capabilities;
        let declared = caps.concurrent
            || caps.max_concurrent.is_some()
            || caps.sql_gate
            || !caps.resource_credentials.is_empty()
            || caps.sql_console;
        if !declared {
            return Ok(());
        }
        let (_maj, min) = parse_abi(&self.abi_version).map_err(|_| "abi_version must be MAJOR.MINOR")?;
        if min < 4 {
            return Err(
                "concurrent / max_concurrent / sql_gate / resource_credentials / sql_console require abi_version minor >= 4 (\"1.4\")",
            );
        }
        if caps.concurrent && (self.runtime != RuntimeKind::Process || !caps.long_lived) {
            return Err("concurrent = true requires runtime = \"process\" and long_lived = true");
        }
        if let Some(n) = caps.max_concurrent {
            if !caps.concurrent {
                return Err("max_concurrent requires concurrent = true");
            }
            if n == 0 || n > MAX_CONCURRENT_HARD_CAP {
                return Err("max_concurrent must be between 1 and 256");
            }
        }
        let caller_bound = caps.sql_gate || !caps.resource_credentials.is_empty();
        if caller_bound && self.runtime != RuntimeKind::Process {
            return Err("sql_gate / resource_credentials are process-runtime host calls");
        }
        if caller_bound && !caps.caller_identity {
            return Err("sql_gate / resource_credentials require caller_identity = true");
        }
        let mut kinds = std::collections::BTreeSet::new();
        if !caps.resource_credentials.iter().all(|k| kinds.insert(*k)) {
            return Err("resource_credentials entries must be unique");
        }
        // A serialized long-lived child cannot receive the seal lifecycle
        // message, so it could keep released credentials across a seal.
        if !caps.resource_credentials.is_empty() && caps.long_lived && !caps.concurrent {
            return Err("resource_credentials on a long_lived plugin requires concurrent = true");
        }
        if caps.sql_console && !caps.sql_gate {
            return Err("sql_console requires sql_gate = true");
        }
        Ok(())
    }

    /// Static invariants on `plugin_type = "secret/dynamic"`, `engine_type`
    /// and the `dynamic_*` capabilities (ABI minor 5), including capability
    /// minimisation: only a dynamic plugin may request `dynamic_*`, and a
    /// dynamic plugin may not request what its kind does not need (direct
    /// network, per-user storage, a credential provider, the caller-bound
    /// SQL host calls).
    fn validate_dynamic_capabilities(&self) -> Result<(), &'static str> {
        let caps = &self.capabilities;
        if !self.is_dynamic() {
            if caps.requests_dynamic() {
                return Err("dynamic_* capabilities are only granted to plugin_type = \"secret/dynamic\"");
            }
            if self.engine_type.is_some() {
                return Err("engine_type is only meaningful for plugin_type = \"secret/dynamic\"");
            }
            return Ok(());
        }
        let (_maj, min) = parse_abi(&self.abi_version).map_err(|_| "abi_version must be MAJOR.MINOR")?;
        if min < 5 {
            return Err("plugin_type = \"secret/dynamic\" requires abi_version minor >= 5 (\"1.5\")");
        }
        match self.engine_type.as_deref() {
            None | Some("") => return Err("plugin_type = \"secret/dynamic\" requires engine_type"),
            Some(t) if !DYNAMIC_ENGINE_TYPES.contains(&t) => {
                return Err("engine_type must be one of database, aws, gcp, azure, ssh")
            }
            Some(_) => {}
        }
        if !caps.dynamic_lease_register {
            return Err("a secret/dynamic plugin must declare dynamic_lease_register: the host owns every lease");
        }
        if !caps.allowed_hosts.is_empty() || caps.app.net.is_some() {
            return Err("a secret/dynamic plugin reaches its target through dynamic_pool_checkout, not allowed_hosts or app.net");
        }
        if caps.storage_scope == StorageScope::Entity || caps.credential_provider.is_some() {
            return Err("a secret/dynamic plugin may not request storage_scope = \"entity\" or credential_provider");
        }
        // The dynamic host never runs the plugin on behalf of a caller, so
        // these could only ever be refused; declaring them is an error.
        if caps.sql_gate || !caps.resource_credentials.is_empty() || caps.sql_console {
            return Err("a secret/dynamic plugin may not request sql_gate, resource_credentials or sql_console");
        }
        Ok(())
    }

    /// Static invariants on the notification capabilities
    /// (`notify_emit`, `notify_read`, `notification_channels`, and
    /// `capabilities.app.notify`). Any declared notification capability
    /// requires the v2 ABI minor (`"1.2"`) so an older host refuses the
    /// plugin cleanly. Channel ids must be unique valid identifiers.
    fn validate_notify_capabilities(&self) -> Result<(), &'static str> {
        let caps = &self.capabilities;
        let declared =
            caps.notify_emit || caps.notify_read || !caps.notification_channels.is_empty() || caps.app.notify.is_some();
        if !declared {
            return Ok(());
        }
        let (_maj, min) = parse_abi(&self.abi_version).map_err(|_| "abi_version must be MAJOR.MINOR")?;
        if min < 2 {
            return Err("notification capabilities require abi_version minor >= 2 (\"1.2\")");
        }
        let mut ids = std::collections::BTreeSet::new();
        for c in &caps.notification_channels {
            if c.id.trim().is_empty() || c.id.contains(char::is_whitespace) || c.id.contains('/') || c.id.contains("..")
            {
                return Err("notification_channels entry has invalid id");
            }
            if !ids.insert(c.id.clone()) {
                return Err("notification_channels entries must have unique ids");
            }
            if c.name.trim().is_empty() {
                return Err("notification_channels entry name is required");
            }
        }
        Ok(())
    }

    /// Static invariants on `caller_identity`, `storage_scope` and
    /// `credential_provider`. All require the v3 ABI minor so an older
    /// host refuses the plugin cleanly.
    fn validate_provider_capabilities(&self) -> Result<(), &'static str> {
        let caps = &self.capabilities;
        let declared =
            caps.caller_identity || caps.storage_scope == StorageScope::Entity || caps.credential_provider.is_some();
        if !declared {
            return Ok(());
        }
        let (_maj, min) = parse_abi(&self.abi_version).map_err(|_| "abi_version must be MAJOR.MINOR")?;
        if min < 3 {
            return Err(
                "caller_identity / storage_scope / credential_provider require abi_version minor >= 3 (\"1.3\")",
            );
        }
        if caps.storage_scope == StorageScope::Entity && !caps.caller_identity {
            return Err("storage_scope = \"entity\" requires caller_identity = true");
        }
        // The entity prefix is applied by the WASM runtime's storage
        // imports; the process runtimes have their own storage path.
        if caps.storage_scope == StorageScope::Entity && self.runtime != RuntimeKind::Wasm {
            return Err("storage_scope = \"entity\" is only supported for runtime = \"wasm\"");
        }
        if let Some(p) = &caps.credential_provider {
            if caps.storage_scope != StorageScope::Entity {
                return Err("credential_provider requires storage_scope = \"entity\"");
            }
            if p.display_name.trim().is_empty() || p.display_name.chars().count() > 64 {
                return Err("credential_provider.display_name must be 1-64 chars");
            }
            if p.protocols.is_empty()
                || p.protocols.iter().any(|x| !CredentialProviderCap::PROTOCOLS.contains(&x.as_str()))
            {
                return Err("credential_provider.protocols must be a non-empty subset of ssh, rdp, web");
            }
            if p.secret_kinds.is_empty()
                || p.secret_kinds.iter().any(|x| !CredentialProviderCap::SECRET_KINDS.contains(&x.as_str()))
            {
                return Err("credential_provider.secret_kinds must be a non-empty subset of password, ssh-key");
            }
        }
        Ok(())
    }

    /// Extensibility v2: static invariants on the `capabilities.app`
    /// block. Coarse, `&'static str`-message checks layered under the
    /// catalog's authoritative (rich-message) validation — this also
    /// runs in the `bv-plugin-pack` signer, so a malformed app manifest
    /// is caught before it is ever signed. Rules mirror surface
    /// bindings (`api_paths`) and `allowed_hosts` (`net.hosts`).
    fn validate_app_capabilities(&self) -> Result<(), &'static str> {
        let app = &self.capabilities.app;
        if !app.is_declared() {
            return Ok(());
        }
        // A declared app block requires the v2 ABI minor.
        let (_maj, min) = parse_abi(&self.abi_version).map_err(|_| "abi_version must be MAJOR.MINOR")?;
        if min < 1 {
            return Err("capabilities.app requires abi_version minor >= 1 (\"1.1\")");
        }
        if app.windows.max_open > MAX_PLUGIN_WINDOWS {
            return Err("capabilities.app.windows.max_open exceeds the host cap (4)");
        }
        for p in &app.api_paths {
            if p.is_empty() || !p.starts_with("{mount}") || p.contains("..") || p.starts_with('/') {
                return Err(
                    "capabilities.app.api_paths entry must start with {mount}, be relative, and not contain ..",
                );
            }
        }
        if let Some(net) = &app.net {
            for h in &net.hosts {
                let t = h.trim();
                if t.is_empty() || t == "*" || t.contains(':') {
                    return Err(
                        "capabilities.app.net.hosts entry must be a non-empty host without a port and not bare `*`",
                    );
                }
            }
        }
        Ok(())
    }
}

/// Construct the canonical message a publisher signs and the host
/// verifies: `sha256(binary) || canonical_manifest_json`, where the
/// canonical manifest JSON is [`PluginManifest`] with the `signature`
/// field cleared, serialised with **object keys sorted recursively**.
///
/// Hashing the binary first keeps the message a fixed prefix size even
/// for large WASM modules. Sorting keys makes the message independent
/// of serde field-declaration order, so the signer and verifier agree
/// even across struct refactors — the property whose absence made
/// otherwise-valid signatures fail before this crate existed.
pub fn signing_message(manifest: &PluginManifest, binary: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(binary);
    let bin_digest = h.finalize();

    let mut clone = manifest.clone();
    clone.signature.clear();
    // `to_value` runs the normal Serialize impl (honouring
    // skip_serializing_if), then `write_canonical` re-emits it with
    // sorted keys — independent of whether serde_json was compiled
    // with the `preserve_order` feature anywhere in the tree.
    let value = serde_json::to_value(&clone).expect("PluginManifest always serialises");
    let mut canonical = String::new();
    write_canonical(&value, &mut canonical);

    let mut out = Vec::with_capacity(bin_digest.len() + canonical.len());
    out.extend_from_slice(&bin_digest);
    out.extend_from_slice(canonical.as_bytes());
    out
}

/// Emit `value` as compact JSON with object keys sorted lexicographically
/// at every level. Array order is preserved (it is semantically
/// meaningful, e.g. `config_schema`).
fn write_canonical(value: &serde_json::Value, out: &mut String) {
    use serde_json::Value;
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                // Reuse serde_json's string escaping for the key.
                out.push_str(&Value::String((*k).clone()).to_string());
                out.push(':');
                write_canonical(&map[*k], out);
            }
            out.push('}');
        }
        Value::Array(arr) => {
            out.push('[');
            for (i, e) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(e, out);
            }
            out.push(']');
        }
        // Scalars: serde_json already emits a canonical form.
        other => out.push_str(&other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> PluginManifest {
        PluginManifest {
            name: "bv-plugin-totp".to_string(),
            version: "0.1.0".to_string(),
            plugin_type: "secret-engine".to_string(),
            engine_type: None,
            runtime: RuntimeKind::Wasm,
            abi_version: "1.0".to_string(),
            sha256: "0".repeat(64),
            size: 1024,
            capabilities: Capabilities::default(),
            description: "TOTP secret engine".to_string(),
            config_schema: vec![],
            signature: String::new(),
            signing_key: String::new(),
            surface: None,
            client_assets: vec![],
        }
    }

    #[test]
    fn validates_well_formed_manifest() {
        assert!(fixture().validate().is_ok());
    }

    #[test]
    fn notify_capabilities_require_abi_1_2() {
        let mut m = fixture();
        m.capabilities.notify_emit = true;
        // abi 1.0 is too old for the notification surface.
        assert!(m.validate().is_err());
        m.abi_version = "1.2".to_string();
        assert!(m.validate().is_ok());
    }

    fn provider_cap() -> CredentialProviderCap {
        CredentialProviderCap {
            display_name: "Self-account".into(),
            selection: ProviderSelection::Operator,
            protocols: vec!["ssh".into(), "rdp".into(), "web".into()],
            secret_kinds: vec!["password".into(), "ssh-key".into()],
        }
    }

    fn provider_manifest() -> PluginManifest {
        let mut m = fixture();
        m.abi_version = "1.3".into();
        m.capabilities.caller_identity = true;
        m.capabilities.storage_scope = StorageScope::Entity;
        m.capabilities.credential_provider = Some(provider_cap());
        m
    }

    #[test]
    fn provider_manifest_validates() {
        assert!(provider_manifest().validate().is_ok());
    }

    #[test]
    fn provider_capabilities_require_abi_1_3() {
        let mut m = provider_manifest();
        m.abi_version = "1.2".into();
        assert!(m.validate().is_err());
    }

    #[test]
    fn entity_scope_requires_caller_identity() {
        let mut m = provider_manifest();
        m.capabilities.caller_identity = false;
        assert!(m.validate().is_err());
    }

    #[test]
    fn entity_scope_is_wasm_only() {
        let mut m = provider_manifest();
        m.runtime = RuntimeKind::Process;
        assert!(m.validate().is_err());
    }

    #[test]
    fn provider_requires_entity_scope() {
        let mut m = provider_manifest();
        m.capabilities.storage_scope = StorageScope::Plugin;
        assert!(m.validate().is_err());
    }

    #[test]
    fn provider_rejects_bad_protocol_and_kind() {
        let mut m = provider_manifest();
        m.capabilities.credential_provider.as_mut().unwrap().protocols = vec!["telnet".into()];
        assert!(m.validate().is_err());
        let mut m = provider_manifest();
        m.capabilities.credential_provider.as_mut().unwrap().secret_kinds = vec![];
        assert!(m.validate().is_err());
    }

    #[test]
    fn provider_unknown_selection_fails_to_parse() {
        let j = r#"{"display_name":"x","selection":"automatic","protocols":["ssh"],"secret_kinds":["password"]}"#;
        assert!(serde_json::from_str::<CredentialProviderCap>(j).is_err());
    }

    #[test]
    fn provider_hash_changes_on_any_narrowing() {
        let a = provider_cap();
        let mut b = provider_cap();
        b.protocols.pop();
        assert_ne!(a.canonical_sha256(), b.canonical_sha256());
    }

    #[test]
    fn provider_fields_omitted_from_signing_message_when_off() {
        let v = serde_json::to_value(&fixture().capabilities).unwrap();
        assert!(v.get("caller_identity").is_none());
        assert!(v.get("storage_scope").is_none());
        assert!(v.get("credential_provider").is_none());
    }

    // ── ABI 1.4: SQL browser substrate ──

    fn sql_manifest() -> PluginManifest {
        let mut m = fixture();
        m.name = "dbms-management".into();
        m.runtime = RuntimeKind::Process;
        m.abi_version = "1.4".into();
        m.capabilities.long_lived = true;
        m.capabilities.concurrent = true;
        m.capabilities.caller_identity = true;
        m.capabilities.audit_emit = true;
        m.capabilities.storage_prefix = Some("dbms/".into());
        m.capabilities.sql_gate = true;
        m.capabilities.resource_credentials = vec![ResourceCredentialKind::Sql];
        m.capabilities.sql_console = true;
        m
    }

    /// Minor 4 is the SQL substrate shipped in 0.45.9; dynamic secrets are 5;
    /// the Rustion SQL relay reply is 6.
    #[test]
    fn host_abi_minor_is_six() {
        assert_eq!(HOST_ABI_MINOR, 6);
        assert_eq!(SQL_RELAY_MIN_ABI_MINOR, 6);
        assert!(check_abi_compatibility("1.6").is_ok());
        assert!(check_abi_compatibility("1.5").is_ok());
        assert!(check_abi_compatibility("1.4").is_ok());
        assert!(check_abi_compatibility("1.3").is_ok());
        assert!(check_abi_compatibility("1.0").is_ok());
        assert!(check_abi_compatibility("1.7").unwrap_err().contains("minor 7"));
    }

    /// The SQL substrate keys stay at minor 4 under a minor-6 host: a 1.4
    /// plugin is not asked to move; a 1.6 one (the relay reply) validates.
    #[test]
    fn sql_substrate_still_validates_at_1_4_through_1_6() {
        let mut m = sql_manifest();
        m.validate().unwrap();
        for minor in ["1.5", "1.6"] {
            m.abi_version = minor.into();
            m.validate().unwrap();
        }
    }

    #[test]
    fn sql_manifest_validates() {
        sql_manifest().validate().unwrap();
    }

    /// Every ABI 1.4 key on its own is refused below minor 4: a 1.3 host
    /// ignores the unknown key, so only the ABI refusal keeps authority off.
    #[test]
    fn every_abi_1_4_key_requires_minor_4() {
        type Set = fn(&mut Capabilities);
        let setters: [(&str, Set); 5] = [
            ("concurrent", |c| {
                c.long_lived = true;
                c.concurrent = true
            }),
            ("max_concurrent", |c| {
                c.long_lived = true;
                c.concurrent = true;
                c.max_concurrent = Some(4)
            }),
            ("sql_gate", |c| {
                c.caller_identity = true;
                c.sql_gate = true
            }),
            ("resource_credentials", |c| {
                c.caller_identity = true;
                c.resource_credentials = vec![ResourceCredentialKind::Sql]
            }),
            ("sql_console", |c| {
                c.caller_identity = true;
                c.sql_gate = true;
                c.sql_console = true
            }),
        ];
        for (name, set) in setters {
            let mut m = fixture();
            m.runtime = RuntimeKind::Process;
            m.abi_version = "1.4".into();
            set(&mut m.capabilities);
            m.validate().unwrap_or_else(|e| panic!("{name} at 1.4: {e}"));
            m.abi_version = "1.3".into();
            assert!(m.validate().unwrap_err().contains("minor >= 4"), "{name} at 1.3");
        }
    }

    #[test]
    fn concurrent_needs_a_long_lived_process() {
        let mut m = sql_manifest();
        m.capabilities.long_lived = false;
        m.capabilities.resource_credentials.clear();
        assert!(m.validate().is_err());
        let mut m = sql_manifest();
        m.runtime = RuntimeKind::Wasm;
        assert!(m.validate().is_err());
    }

    #[test]
    fn max_concurrent_is_bounded_and_needs_concurrent() {
        let mut m = sql_manifest();
        for bad in [0, MAX_CONCURRENT_HARD_CAP + 1] {
            m.capabilities.max_concurrent = Some(bad);
            assert!(m.validate().is_err(), "{bad}");
        }
        m.capabilities.max_concurrent = Some(MAX_CONCURRENT_HARD_CAP);
        m.validate().unwrap();
        assert_eq!(m.capabilities.effective_max_concurrent(), MAX_CONCURRENT_HARD_CAP);
        m.capabilities.max_concurrent = None;
        assert_eq!(m.capabilities.effective_max_concurrent(), DEFAULT_MAX_CONCURRENT);
        let mut m = fixture();
        m.runtime = RuntimeKind::Process;
        m.abi_version = "1.4".into();
        m.capabilities.max_concurrent = Some(8);
        assert!(m.validate().unwrap_err().contains("requires concurrent"));
    }

    #[test]
    fn caller_bound_calls_need_caller_identity_and_the_process_runtime() {
        let mut m = sql_manifest();
        m.capabilities.caller_identity = false;
        assert!(m.validate().is_err());
        let mut m = sql_manifest();
        m.runtime = RuntimeKind::Wasm;
        m.capabilities.long_lived = false;
        m.capabilities.concurrent = false;
        assert!(m.validate().is_err());
    }

    #[test]
    fn credential_release_on_a_serialized_long_lived_child_is_refused() {
        let mut m = sql_manifest();
        m.capabilities.concurrent = false;
        assert!(m.validate().unwrap_err().contains("requires concurrent"));
        // A single-shot child holds nothing between invocations.
        m.capabilities.long_lived = false;
        m.validate().unwrap();
    }

    #[test]
    fn sql_console_requires_sql_gate_and_kinds_are_unique() {
        let mut m = sql_manifest();
        m.capabilities.sql_gate = false;
        assert!(m.validate().is_err());
        let mut m = sql_manifest();
        m.capabilities.resource_credentials = vec![ResourceCredentialKind::Sql, ResourceCredentialKind::Sql];
        assert!(m.validate().is_err());
    }

    /// Strict parsing of the new keys: a wrong type or an unknown credential
    /// kind fails the whole manifest instead of being coerced or dropped.
    #[test]
    fn abi_1_4_keys_parse_strictly() {
        let base = |caps: &str| {
            format!(
                r#"{{"name":"p","version":"1","runtime":"process","abi_version":"1.4",
                    "sha256":"{}","size":1,"capabilities":{caps}}}"#,
                "0".repeat(64)
            )
        };
        let good = base(
            r#"{"long_lived":true,"concurrent":true,"max_concurrent":8,"caller_identity":true,
            "sql_gate":true,"resource_credentials":["sql"],"sql_console":true}"#,
        );
        let m: PluginManifest = serde_json::from_str(&good).unwrap();
        m.validate().unwrap();
        assert_eq!(m.capabilities.resource_credentials, vec![ResourceCredentialKind::Sql]);
        // The RDP worker's kind (T138), alone or beside `sql`.
        let rdp = base(r#"{"resource_credentials":["rdp","sql"]}"#);
        let m: PluginManifest = serde_json::from_str(&rdp).unwrap();
        assert!(m.capabilities.requests_resource_credentials(ResourceCredentialKind::Rdp));
        for bad in [r#"{"resource_credentials":["RDP"]}"#, r#"{"resource_credentials":["rdp","rdp"]}"#] {
            let parsed = serde_json::from_str::<PluginManifest>(&base(bad));
            assert!(parsed.is_err() || parsed.unwrap().validate().is_err(), "{bad}");
        }
        for bad in [
            r#"{"concurrent":"yes"}"#,
            r#"{"concurrent":1}"#,
            r#"{"max_concurrent":"32"}"#,
            r#"{"max_concurrent":-1}"#,
            r#"{"max_concurrent":4294967296}"#,
            r#"{"sql_gate":"true"}"#,
            r#"{"sql_console":null}"#,
            r#"{"resource_credentials":["ssh"]}"#,
            r#"{"resource_credentials":["SQL"]}"#,
            r#"{"resource_credentials":"sql"}"#,
            r#"{"resource_credentials":[true]}"#,
        ] {
            assert!(serde_json::from_str::<PluginManifest>(&base(bad)).is_err(), "{bad}");
        }
    }

    /// Off, the new keys stay out of the signed bytes: an already-signed
    /// plugin keeps verifying.
    #[test]
    fn abi_1_4_keys_omitted_from_signing_message_when_off() {
        let v = serde_json::to_value(&fixture().capabilities).unwrap();
        for k in ["concurrent", "max_concurrent", "sql_gate", "resource_credentials", "sql_console"] {
            assert!(v.get(k).is_none(), "{k}");
        }
    }

    /// The grant pin covers the whole block and ignores serialisation order.
    #[test]
    fn capability_pin_changes_with_any_capability() {
        let base = sql_manifest().capabilities;
        let pin = base.canonical_sha256();
        assert_eq!(pin, base.clone().canonical_sha256());
        assert_eq!(pin.len(), 64);
        let mut changed = Vec::new();
        let mut c = base.clone();
        c.audit_emit = false;
        changed.push(c);
        let mut c = base.clone();
        c.storage_prefix = Some("dbms/x/".into());
        changed.push(c);
        let mut c = base.clone();
        c.max_concurrent = Some(31);
        changed.push(c);
        let mut c = base.clone();
        c.sql_console = false;
        changed.push(c);
        let mut c = base.clone();
        c.resource_credentials.clear();
        changed.push(c);
        for c in changed {
            assert_ne!(c.canonical_sha256(), pin);
        }
    }

    /// Off, the dynamic keys leave the canonical block alone, so a grant pinned
    /// under 0.45.9 still matches; on, any of them voids the pin.
    #[test]
    fn dynamic_keys_leave_abi_1_4_grant_pins_alone() {
        let base = sql_manifest().capabilities;
        let v = serde_json::to_value(&base).unwrap();
        for k in ["dynamic_lease_register", "dynamic_audit_emit", "dynamic_pool_checkout"] {
            assert!(v.get(k).is_none(), "{k}");
        }
        let mut c = base.clone();
        c.dynamic_audit_emit = true;
        assert_ne!(c.canonical_sha256(), base.canonical_sha256());
    }

    // ── dynamic secrets (ABI minor 5) ──

    fn dynamic_manifest() -> PluginManifest {
        let mut m = fixture();
        m.name = "bastion-plugin-postgres".into();
        m.plugin_type = PLUGIN_TYPE_DYNAMIC.into();
        m.engine_type = Some("database".into());
        m.runtime = RuntimeKind::Process;
        m.abi_version = "1.5".into();
        m.capabilities.dynamic_lease_register = true;
        m.capabilities.dynamic_audit_emit = true;
        m.capabilities.dynamic_pool_checkout = true;
        m.capabilities.storage_prefix = Some(String::new());
        m
    }

    #[test]
    fn dynamic_manifest_validates() {
        let m = dynamic_manifest();
        assert!(m.is_dynamic());
        m.validate().unwrap();
        for engine in DYNAMIC_ENGINE_TYPES {
            let mut m = dynamic_manifest();
            m.engine_type = Some(engine.into());
            m.validate().unwrap();
        }
    }

    #[test]
    fn dynamic_manifest_needs_a_known_engine_type() {
        let mut m = dynamic_manifest();
        m.engine_type = None;
        assert!(m.validate().unwrap_err().contains("requires engine_type"));
        m.engine_type = Some(String::new());
        assert!(m.validate().is_err());
        for bad in ["postgres", "Database", "database ", "kubernetes"] {
            m.engine_type = Some(bad.into());
            assert!(m.validate().unwrap_err().contains("engine_type must be one of"), "{bad}");
        }
    }

    #[test]
    fn dynamic_manifest_requires_abi_1_5_and_lease_registration() {
        // 1.4 is the SQL substrate: a 1.4 host ignores the dynamic keys and
        // would load the plugin as an ordinary one.
        for old in ["1.3", "1.4"] {
            let mut m = dynamic_manifest();
            m.abi_version = old.into();
            assert!(m.validate().unwrap_err().contains("minor >= 5"), "{old}");
        }
        let mut m = dynamic_manifest();
        m.capabilities.dynamic_lease_register = false;
        assert!(m.validate().unwrap_err().contains("dynamic_lease_register"));
    }

    /// Capability minimisation, both directions: a plugin of another kind may
    /// not ask for a dynamic capability, and a dynamic plugin may not ask for
    /// what its kind does not need.
    #[test]
    fn unneeded_capabilities_are_refused() {
        for set in [
            |c: &mut Capabilities| c.dynamic_lease_register = true,
            |c: &mut Capabilities| c.dynamic_audit_emit = true,
            |c: &mut Capabilities| c.dynamic_pool_checkout = true,
        ] {
            let mut m = fixture();
            m.abi_version = "1.5".into();
            set(&mut m.capabilities);
            assert!(m.validate().unwrap_err().contains("only granted to plugin_type"));
        }
        let mut m = fixture();
        m.engine_type = Some("database".into());
        assert!(m.validate().unwrap_err().contains("engine_type is only meaningful"));

        let mut m = dynamic_manifest();
        m.capabilities.allowed_hosts = vec!["db.example.com".into()];
        assert!(m.validate().unwrap_err().contains("dynamic_pool_checkout"));
        let mut m = dynamic_manifest();
        m.capabilities.credential_provider = Some(provider_cap());
        assert!(m.validate().is_err());
    }

    /// The dynamic host never runs a plugin on behalf of a caller, so the
    /// ABI 1.4 caller-bound SQL keys are refused on a dynamic plugin.
    #[test]
    fn dynamic_plugin_may_not_request_the_sql_host_calls() {
        type Set = fn(&mut Capabilities);
        let setters: [Set; 3] = [
            |c| c.sql_gate = true,
            |c| c.resource_credentials = vec![ResourceCredentialKind::Sql],
            |c| {
                c.sql_gate = true;
                c.sql_console = true
            },
        ];
        for set in setters {
            let mut m = dynamic_manifest();
            m.capabilities.caller_identity = true;
            set(&mut m.capabilities);
            assert!(m.validate().unwrap_err().contains("may not request sql_gate"));
        }
        // Concurrency is a runtime choice, not an authority: allowed.
        let mut m = dynamic_manifest();
        m.capabilities.long_lived = true;
        m.capabilities.concurrent = true;
        m.validate().unwrap();
    }

    #[test]
    fn old_manifests_parse_with_dynamic_fields_off() {
        let json = r#"{
            "name": "old-plugin",
            "version": "0.1.0",
            "plugin_type": "secret-engine",
            "abi_version": "1.3",
            "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
            "size": 1024,
            "capabilities": { "log_emit": true, "audit_emit": true }
        }"#;
        let m: PluginManifest = serde_json::from_str(json).unwrap();
        assert_eq!(m.engine_type, None);
        assert!(!m.capabilities.requests_dynamic());
        assert!(!m.is_dynamic());
        m.validate().unwrap();
    }

    #[test]
    fn dynamic_manifest_parses_from_json() {
        let json = r#"{
            "name": "bastion-plugin-postgres", "version": "0.1.0",
            "plugin_type": "secret/dynamic", "engine_type": "database",
            "runtime": "process", "abi_version": "1.5",
            "sha256": "0000000000000000000000000000000000000000000000000000000000000000", "size": 1,
            "capabilities": { "dynamic_lease_register": true, "dynamic_audit_emit": true }
        }"#;
        let m: PluginManifest = serde_json::from_str(json).unwrap();
        assert!(m.is_dynamic());
        assert!(m.capabilities.dynamic_lease_register && m.capabilities.dynamic_audit_emit);
        assert!(!m.capabilities.dynamic_pool_checkout);
        m.validate().unwrap();
    }

    #[test]
    fn dynamic_fields_omitted_from_signing_message_when_off() {
        let msg = signing_message(&fixture(), b"x");
        let json = std::str::from_utf8(&msg[32..]).unwrap();
        assert!(!json.contains("engine_type"), "{json}");
        assert!(!json.contains("dynamic_"), "{json}");
        let msg = signing_message(&dynamic_manifest(), b"x");
        let json = std::str::from_utf8(&msg[32..]).unwrap();
        assert!(json.contains("\"engine_type\":\"database\""));
        assert!(json.contains("\"dynamic_lease_register\":true"));
    }

    #[test]
    fn notification_channels_require_unique_ids() {
        let mut m = fixture();
        m.abi_version = "1.2".to_string();
        m.capabilities.notification_channels = vec![
            ChannelDecl {
                id: "email".into(),
                name: "Email".into(),
                kind: ChannelKind::Email,
                description: String::new(),
            },
            ChannelDecl {
                id: "email".into(),
                name: "Email 2".into(),
                kind: ChannelKind::Email,
                description: String::new(),
            },
        ];
        assert!(m.validate().is_err());
        m.capabilities.notification_channels[1].id = "email2".into();
        assert!(m.validate().is_ok());
    }

    #[test]
    fn notify_capability_omitted_from_signing_message_when_off() {
        // A v1 plugin (notify off) must not gain notify fields in its
        // canonical serialisation — otherwise existing signatures break.
        let m = fixture();
        let v = serde_json::to_value(&m.capabilities).unwrap();
        assert!(v.get("notify_emit").is_none());
        assert!(v.get("notify_read").is_none());
        assert!(v.get("notification_channels").is_none());
    }

    #[test]
    fn abi_compatibility_accepts_same_major_lower_minor() {
        assert!(super::check_abi_compatibility("1.0").is_ok());
    }

    #[test]
    fn abi_compatibility_rejects_cross_major() {
        let err = super::check_abi_compatibility("2.0").unwrap_err();
        assert!(err.contains("major 2"));
        assert!(err.contains("major 1"));
    }

    #[test]
    fn abi_compatibility_rejects_future_minor() {
        let err = super::check_abi_compatibility("1.999").unwrap_err();
        assert!(err.contains("minor 999"));
    }

    #[test]
    fn abi_compatibility_rejects_malformed() {
        assert!(super::check_abi_compatibility("not-a-version").is_err());
        assert!(super::check_abi_compatibility("1").is_err());
        assert!(super::check_abi_compatibility("1.x").is_err());
    }

    #[test]
    fn rejects_bad_sha256() {
        let mut m = fixture();
        m.sha256 = "deadbeef".to_string();
        assert!(m.validate().is_err());
    }

    #[test]
    fn accepts_process_runtime() {
        let mut m = fixture();
        m.runtime = RuntimeKind::Process;
        assert!(m.validate().is_ok());
    }

    #[test]
    fn needs_runtime_dir_only_for_process_runtime() {
        let mut m = fixture();
        m.runtime = RuntimeKind::Wasm;
        assert!(!m.needs_runtime_dir(), "wasm needs no on-disk staging");
        m.runtime = RuntimeKind::Process;
        assert!(m.needs_runtime_dir(), "process runtime stages an executable");
    }

    #[test]
    fn rejects_future_abi_major() {
        let mut m = fixture();
        m.abi_version = "2.0".to_string();
        assert!(m.validate().is_err());
    }

    #[test]
    fn rejects_invalid_config_field_name() {
        let mut m = fixture();
        m.config_schema.push(ConfigField {
            name: "bad name with spaces".to_string(),
            kind: ConfigFieldKind::String,
            label: None,
            description: None,
            required: false,
            default: None,
            options: vec![],
            required_if: None,
        });
        assert!(m.validate().is_err());
    }

    #[test]
    fn rejects_select_without_options() {
        let mut m = fixture();
        m.config_schema.push(ConfigField {
            name: "algo".to_string(),
            kind: ConfigFieldKind::Select,
            label: None,
            description: None,
            required: false,
            default: None,
            options: vec![],
            required_if: None,
        });
        assert!(m.validate().is_err());
    }

    /// `required_if` must point at a sibling field — a typo'd or
    /// self-referential condition can never be evaluated, so it is a
    /// manifest error rather than a silently-ignored knob.
    #[test]
    fn validates_required_if_reference() {
        let mut m = fixture();
        m.config_schema.push(ConfigField {
            name: "mode".to_string(),
            kind: ConfigFieldKind::Select,
            label: None,
            description: None,
            required: true,
            default: Some("smtp".to_string()),
            options: vec!["smtp".to_string(), "office365".to_string()],
            required_if: None,
        });
        m.config_schema.push(ConfigField {
            name: "from_address".to_string(),
            kind: ConfigFieldKind::String,
            label: None,
            description: None,
            required: false,
            default: None,
            options: vec![],
            required_if: Some(ConfigCondition { field: "mode".to_string(), equals: vec!["smtp".to_string()] }),
        });
        assert!(m.validate().is_ok(), "condition on a declared field is valid");

        let last = m.config_schema.len() - 1;

        // Unknown target field.
        m.config_schema[last].required_if =
            Some(ConfigCondition { field: "nope".to_string(), equals: vec!["smtp".to_string()] });
        assert!(m.validate().is_err());

        // Self-reference.
        m.config_schema[last].required_if =
            Some(ConfigCondition { field: "from_address".to_string(), equals: vec!["smtp".to_string()] });
        assert!(m.validate().is_err());

        // Empty `equals` can never match.
        m.config_schema[last].required_if = Some(ConfigCondition { field: "mode".to_string(), equals: vec![] });
        assert!(m.validate().is_err());
    }

    #[test]
    fn accepts_manifest_with_surface() {
        let mut m = fixture();
        m.surface = Some(SurfaceRef { schema_version: 1, sha256: "0".repeat(64), size: 256 });
        m.client_assets.push(ClientAssetRef {
            name: "form-hooks.wasm".to_string(),
            kind: "form-hook".to_string(),
            sha256: "1".repeat(64),
            size: 4096,
        });
        m.validate().unwrap();
    }

    #[test]
    fn rejects_bad_surface_sha256() {
        let mut m = fixture();
        m.surface = Some(SurfaceRef { schema_version: 1, sha256: "deadbeef".to_string(), size: 0 });
        assert!(m.validate().is_err());
    }

    #[test]
    fn rejects_too_new_surface_schema_version() {
        let mut m = fixture();
        m.surface = Some(SurfaceRef { schema_version: 999, sha256: "0".repeat(64), size: 0 });
        assert!(m.validate().is_err());
    }

    #[test]
    fn accepts_modal_form_surfaces_and_refuses_the_next_schema_version() {
        // Schema v2 (modal forms, table actions, form-opening row
        // actions) registers; whatever comes after it is refused by name
        // rather than parsed and silently half-rendered.
        let mut m = fixture();
        m.surface = Some(SurfaceRef {
            schema_version: bv_plugin_surface::MODAL_FORMS_SCHEMA_VERSION,
            sha256: "0".repeat(64),
            size: 0,
        });
        m.validate().unwrap();
        m.surface.as_mut().unwrap().schema_version = bv_plugin_surface::CURRENT_SCHEMA_VERSION + 1;
        assert_eq!(m.validate().unwrap_err(), "surface.schema_version is newer than this host supports");
    }

    #[test]
    fn rejects_duplicate_client_asset_names() {
        let mut m = fixture();
        m.client_assets.push(ClientAssetRef {
            name: "h.wasm".to_string(),
            kind: "form-hook".to_string(),
            sha256: "0".repeat(64),
            size: 1,
        });
        m.client_assets.push(ClientAssetRef {
            name: "h.wasm".to_string(),
            kind: "form-hook".to_string(),
            sha256: "1".repeat(64),
            size: 1,
        });
        assert!(m.validate().is_err());
    }

    #[test]
    fn rejects_client_asset_name_with_slash() {
        let mut m = fixture();
        m.client_assets.push(ClientAssetRef {
            name: "../escape.wasm".to_string(),
            kind: "form-hook".to_string(),
            sha256: "0".repeat(64),
            size: 1,
        });
        assert!(m.validate().is_err());
    }

    #[test]
    fn legacy_manifest_round_trips_without_new_fields() {
        let json = r#"{
            "name": "old-plugin",
            "version": "0.1.0",
            "plugin_type": "secret-engine",
            "runtime": "wasm",
            "abi_version": "1.0",
            "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
            "size": 1024
        }"#;
        let m: PluginManifest = serde_json::from_str(json).unwrap();
        assert!(m.surface.is_none());
        assert!(m.client_assets.is_empty());
    }

    #[test]
    fn accepts_well_formed_config_schema() {
        let mut m = fixture();
        m.config_schema.push(ConfigField {
            name: "endpoint_url".to_string(),
            kind: ConfigFieldKind::String,
            label: Some("Endpoint URL".to_string()),
            description: Some("Where the plugin POSTs results".to_string()),
            required: true,
            default: None,
            options: vec![],
            required_if: None,
        });
        m.config_schema.push(ConfigField {
            name: "algorithm".to_string(),
            kind: ConfigFieldKind::Select,
            label: None,
            description: None,
            required: false,
            default: Some("sha256".to_string()),
            options: vec!["sha1".to_string(), "sha256".to_string(), "sha512".to_string()],
            required_if: None,
        });
        assert!(m.validate().is_ok());
    }

    // ── canonical signing-message tests ──

    #[test]
    fn signing_message_ignores_signature_field() {
        let bin = b"plugin-bytes";
        let mut a = fixture();
        let mut b = fixture();
        b.signature = "deadbeef".into(); // cleared internally before canonicalising
        assert_eq!(signing_message(&a, bin), signing_message(&b, bin));
        // sanity: the message actually depends on the binary
        a.name = "other".into();
        assert_ne!(signing_message(&a, bin), signing_message(&b, bin));
    }

    #[test]
    fn signing_message_is_key_sorted_and_stable() {
        let m = fixture();
        let msg = signing_message(&m, b"x");
        // The canonical JSON begins right after the 32-byte sha256.
        let json = std::str::from_utf8(&msg[32..]).unwrap();
        // Keys are sorted: abi_version is the first object key.
        assert!(json.starts_with("{\"abi_version\":"));
        // long_lived is always present (it is part of the shared type),
        // which is exactly what the pack tool now emits too.
        assert!(json.contains("\"long_lived\":false"));
    }

    // ── Extensibility v2: capabilities.app tests ──

    fn app_fixture() -> PluginManifest {
        let mut m = fixture();
        m.abi_version = "1.1".to_string();
        m.capabilities.app = AppCapabilities {
            dynamic_menus: true,
            windows: WindowsCapabilities { max_open: 2 },
            api_paths: vec!["{mount}/".to_string()],
            net: Some(NetCapabilities {
                hosts: vec!["hooks.example.com".to_string(), "*.status.example.net".to_string()],
                https_only: true,
            }),
            notify: None,
        };
        m
    }

    #[test]
    fn accepts_well_formed_app_block() {
        app_fixture().validate().unwrap();
    }

    #[test]
    fn rejects_app_block_with_v1_abi() {
        let mut m = app_fixture();
        m.abi_version = "1.0".to_string();
        let err = m.validate().unwrap_err();
        assert!(err.contains("abi_version minor"));
    }

    #[test]
    fn rejects_absolute_api_path() {
        let mut m = app_fixture();
        m.capabilities.app.api_paths = vec!["/etc/passwd".to_string()];
        assert!(m.validate().is_err());
    }

    #[test]
    fn rejects_api_path_with_dotdot() {
        let mut m = app_fixture();
        m.capabilities.app.api_paths = vec!["{mount}/../other".to_string()];
        assert!(m.validate().is_err());
    }

    #[test]
    fn rejects_api_path_not_under_mount() {
        let mut m = app_fixture();
        m.capabilities.app.api_paths = vec!["secret/other".to_string()];
        assert!(m.validate().is_err());
    }

    #[test]
    fn rejects_bare_wildcard_net_host() {
        let mut m = app_fixture();
        m.capabilities.app.net.as_mut().unwrap().hosts = vec!["*".to_string()];
        assert!(m.validate().is_err());
    }

    #[test]
    fn rejects_net_host_with_port() {
        let mut m = app_fixture();
        m.capabilities.app.net.as_mut().unwrap().hosts = vec!["host.example.com:443".to_string()];
        assert!(m.validate().is_err());
    }

    #[test]
    fn rejects_windows_over_cap() {
        let mut m = app_fixture();
        m.capabilities.app.windows.max_open = MAX_PLUGIN_WINDOWS + 1;
        assert!(m.validate().is_err());
    }

    #[test]
    fn rejects_two_app_module_assets() {
        let mut m = app_fixture();
        m.client_assets.push(ClientAssetRef {
            name: "a.wasm".into(),
            kind: "app-module".into(),
            sha256: "0".repeat(64),
            size: 1,
        });
        m.client_assets.push(ClientAssetRef {
            name: "b.wasm".into(),
            kind: "app-module".into(),
            sha256: "1".repeat(64),
            size: 1,
        });
        assert!(m.validate().is_err());
    }

    #[test]
    fn legacy_manifest_has_default_app_block() {
        let json = r#"{
            "name": "old-plugin",
            "version": "0.1.0",
            "abi_version": "1.0",
            "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
            "size": 1024
        }"#;
        let m: PluginManifest = serde_json::from_str(json).unwrap();
        assert!(m.capabilities.app.is_default());
        assert!(!m.capabilities.app.is_declared());
        m.validate().unwrap();
    }

    #[test]
    fn default_app_block_omitted_from_signing_message() {
        // A v1 plugin (default app block) must produce the same
        // canonical signing message as before this field existed —
        // otherwise every already-signed v1 plugin would fail
        // re-verification on load.
        let m = fixture();
        let msg = signing_message(&m, b"x");
        let json = std::str::from_utf8(&msg[32..]).unwrap();
        assert!(!json.contains("\"app\""), "default app block must be omitted: {json}");
    }

    #[test]
    fn declared_app_block_present_in_signing_message() {
        let m = app_fixture();
        let msg = signing_message(&m, b"x");
        let json = std::str::from_utf8(&msg[32..]).unwrap();
        assert!(json.contains("\"app\""));
        assert!(json.contains("\"dynamic_menus\":true"));
    }

    #[test]
    fn signing_message_invariant_to_binary_only_via_hash_prefix() {
        let m = fixture();
        let m1 = signing_message(&m, b"aaaa");
        let m2 = signing_message(&m, b"bbbb");
        // Different binaries → different 32-byte prefix, identical tail.
        assert_ne!(&m1[..32], &m2[..32]);
        assert_eq!(&m1[32..], &m2[32..]);
    }
}

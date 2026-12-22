export type VaultMode = "Embedded" | "Remote";

export interface VaultStatus {
  initialized: boolean;
  sealed: boolean;
  has_vault: boolean;
}

/** Per-node result of a cluster seal/unseal fan-out. */
export interface NodeSealResult {
  address: string;
  /** Post-submit seal state for this node; null when the call errored. */
  sealed: boolean | null;
  /** Shamir shares entered so far on this node (t-of-n setups). */
  progress: number | null;
  /** Shares required to cross the threshold, as the node reported it. */
  threshold: number | null;
  /** Error string when the call to this node failed. */
  error: string | null;
}

/** Outcome of an unseal attempt: aggregate status + per-node breakdown.
 *  In a cluster, the share is fanned out to every node, so `nodes` lists
 *  each member; `status.sealed` stays true until they are all open. */
export interface UnsealOutcome {
  status: VaultStatus;
  nodes: NodeSealResult[];
}

/** Outcome of a seal attempt: aggregate status + per-node breakdown.
 *  Seal is fanned out to every cluster node, so `nodes` lists each
 *  member (including any that failed to seal). */
export interface SealOutcome {
  status: VaultStatus;
  nodes: NodeSealResult[];
}

export interface RemoteProfile {
  name: string;
  address: string;
  tls_skip_verify: boolean;
  ca_cert_path?: string;
  client_cert_path?: string;
  client_key_path?: string;
  /**
   * SRV-based cluster discovery. When `true` (default) and `address`
   * is a bare DNS name, the connect flow queries
   * `_bvault._tcp.<address>` and picks the best node via `/sys/health`.
   * URL-shaped addresses (`https://host:port`) always skip discovery.
   */
  cluster_discovery?: boolean;
  /** Override for the SRV service label (defaults to `_bvault._tcp`). */
  discovery_srv_service?: string;
  /** Per-probe deadline in milliseconds (default 1500). */
  health_probe_timeout_ms?: number;
  /**
   * Internal cached hint: whether the *server* last reported it requires
   * FerroGate machine identity. This is NOT an operator toggle — the
   * authority is the server, discovered via `ferrogateRequirement()` on every
   * connect and refreshed into this field. The connect flow and
   * `finalizeLogin` read it, but a stale/false value can never let a client
   * bypass a server that requires machine identity (the server enforces it at
   * the token layer regardless). Defaults off / unknown.
   */
  require_machine_identity?: boolean;
  /**
   * Internal cached hint: the server's advertised DPoP `expected_audience`
   * (from `ferrogateRequirement()`), captured alongside
   * `require_machine_identity` on every connect. The machine gate and
   * `finalizeLogin` sign the DPoP proof with this rather than assuming the
   * audience equals `address` — a mount whose audience is the trust domain
   * (e.g. `https://ferrogate.dev`) would otherwise fail with an `htu`
   * mismatch. Empty/unset → fall back to `address`.
   */
  expected_audience?: string;
  /**
   * Internal cached hint: the server's advertised MIA environment (from
   * `ferrogateRequirement()`), captured alongside `expected_audience` on
   * every connect. The machine gate and `finalizeLogin` resolve the local
   * MIA socket from this (`mia-<env>.toml`) so the client dials the MIA
   * belonging to the deployment it is connecting to. Empty/unset → the
   * default `mia.toml`.
   */
  mia_environment?: string;
  /**
   * When `true`, outbound HTTP(S) connections to this server honour the
   * system-configured proxy: the OS proxy (macOS System Settings, the
   * Windows proxy, or GNOME settings) or the `ALL_PROXY` / `HTTPS_PROXY` /
   * `HTTP_PROXY` environment variables, which take precedence. When
   * `false`/unset (the default) the proxy is explicitly bypassed even if
   * one is configured, so a stray OS/shell proxy never silently reroutes
   * vault traffic.
   */
  use_system_proxy?: boolean;
}

export interface RemoteStatus {
  connected: boolean;
  address: string;
  initialized: boolean;
  sealed: boolean;
}

/**
 * Cluster-discovery result for the live connection. `null` when the
 * operator connected to a literal URL or disabled discovery.
 */
export interface SelectedNode {
  cluster_label: string;
  address: string;
  target: string;
  port: number;
  state: string;
  rtt_ms: number;
  cluster_id?: string | null;
  version?: string | null;
}

export interface ProbeRow {
  target: string;
  port: number;
  scheme: string;
  priority: number;
  weight: number;
  state: string;
  rtt_ms: number;
  cluster_id?: string | null;
  version?: string | null;
}

export interface ClusterDiagnostics {
  cluster_label: string;
  chosen: SelectedNode | null;
  candidates: ProbeRow[];
}

export interface ProxyTestResult {
  /** Where the proxy setting was resolved from (env var / system settings / none). */
  source: string;
  /** The resolved proxy URI, or null for a direct connection. */
  proxy_uri: string | null;
  /** The server URL actually dialled (after discovery resolution). */
  effective_address: string;
  /** Whether the server responded through this proxy path. */
  reachable: boolean;
  /** Round-trip time of the health probe, in milliseconds. */
  latency_ms: number;
  /** Human-readable outcome (error detail when unreachable). */
  message: string;
}

export interface Preferences {
  mode: VaultMode;
  remote_profile?: RemoteProfile;
  password_policy?: PasswordPolicy;
}

/**
 * Minimum-acceptable password composition enforced by the built-in
 * generator. Stored in the GUI's local preferences.json.
 */
export interface PasswordPolicy {
  min_length: number;
  require_lowercase: boolean;
  require_uppercase: boolean;
  require_digits: boolean;
  require_symbols: boolean;
}

export const DEFAULT_PASSWORD_POLICY: PasswordPolicy = {
  min_length: 16,
  require_lowercase: true,
  require_uppercase: true,
  require_digits: true,
  require_symbols: false,
};

export interface InitResponse {
  root_token: string;
  /** Hex-encoded unseal key — the cryptographic master that
   *  unlocks the sealed vault on every open ceremony. The GUI
   *  caches a copy keyed by vault-id, but the InitPage success
   *  screen prompts the operator to back this up out-of-band:
   *  losing it AND the keystore cache means losing the vault. */
  unseal_key_hex: string;
}

export interface LoginResponse {
  token: string;
  policies: string[];
}

/**
 * Liveness probe for the active session (see the `token_status` Tauri
 * command). The session monitor polls this to detect a token that has
 * expired or been revoked out from under the UI.
 */
export interface TokenStatus {
  /** The stored token still authenticates against lookup-self. */
  valid: boolean;
  /**
   * The backend gave a definitive answer. When false the probe could
   * not reach the server (network blip, sealed vault) and `valid` is
   * meaningless — the UI must leave the session untouched.
   */
  reachable: boolean;
  /** Remaining TTL in seconds; 0/null means a non-expiring token. */
  ttl_seconds: number | null;
  /** RFC3339 absolute expiry, when reported. */
  expire_time: string | null;
}

export interface MountInfo {
  path: string;
  mount_type: string;
  description: string;
}

// Secrets
export interface SecretData {
  data: Record<string, unknown>;
  /** KV v2: the environment whose overrides were merged into `data`, or null
   *  when the base (shared) set was returned. */
  resolved_env?: string | null;
  /** KV v2: environments declared on this secret (empty for plain secrets). */
  available_envs?: string[];
}

export interface SecretListResult {
  keys: string[];
}

// KV-v2 version history
export interface SecretVersionInfo {
  version: number;
  created_time: string;
  deletion_time: string;
  destroyed: boolean;
  username: string;
  /** "create" | "update" | "restore" | "" for legacy entries without an op */
  operation: string;
}

export interface SecretVersionListResult {
  current_version: number;
  oldest_version: number;
  /** Newest version first. */
  versions: SecretVersionInfo[];
}

export interface SecretVersionData {
  data: Record<string, unknown>;
  version: number;
  created_time: string;
  deletion_time: string;
  destroyed: boolean;
  username: string;
  operation: string;
}

// Users
export interface UserListResult {
  users: string[];
}

export interface UserInfo {
  username: string;
  policies: string[];
  disabled: boolean;
  locked: boolean;
  failed_login_count: number;
  totp_mfa_enabled: boolean;
  totp_mount: string;
  totp_key: string;
  email: string;
  phone: string;
}

/** One SSO user directory record (`v2/sys/sso/users`, T555): a principal
 *  that has completed an OIDC or SAML login. Passwordless. `mount` (`oidc/`
 *  or `saml/`) is the key its namespace assignment is stored under. */
export interface SsoUserInfo {
  username: string;
  mount: string;
  auth_method: string;
  role: string;
  subject: string;
  email: string;
  /** `none`, `idp` (refreshed at each login) or `admin` (kept). */
  email_source: string;
  first_login: string;
  last_login: string;
  login_count: number;
  /** Admin-assigned policies added to the SSO role's at each login (T571). */
  policies: string[];
  /** T590: no token until a second factor is verified. Absent from older servers. */
  mfa_required?: boolean;
  /** T590: admin-bound TOTP key (engine mount + key name); empty when none. */
  totp_mount?: string;
  totp_key?: string;
  /** T590: security keys the user enrolled; public metadata only. */
  fido2_credentials?: SsoFido2CredentialInfo[];
}

/** One enrolled security key of an SSO user (T590). */
export interface SsoFido2CredentialInfo {
  id: string;
  label: string;
  created: string;
  last_used: string;
}

export interface LockoutConfig {
  enabled: boolean;
  max_failed_attempts: number;
  lockout_duration_secs: number;
}

export interface MfaConfig {
  enabled: boolean;
  default_mount: string;
}

// Namespaces (multi-tenancy)
export interface NamespaceQuotas {
  max_storage_bytes: number;
  max_leases: number;
  request_rate: number;
  max_mounts: number;
  max_entities: number;
  max_child_namespaces: number;
}

export interface NamespaceInfo {
  uuid: string;
  path: string;
  parent_uuid: string;
  created_at: string;
  child_visible_default: boolean;
  quotas: NamespaceQuotas;
}

export interface NamespaceListResult {
  namespaces: string[];
}

// Policies
export interface PolicyListResult {
  policies: string[];
}

export interface PolicyContent {
  name: string;
  policy: string;
}

/**
 * Audit entry for a policy change. `before_raw` is the HCL text prior
 * to the change (empty for `create`); `after_raw` is the new HCL text
 * (empty for `delete`). History is retained after delete so the trail
 * remains complete.
 */
export interface PolicyHistoryEntry {
  ts: string;
  user: string;
  /** "create" | "update" | "delete" */
  op: string;
  before_raw: string;
  after_raw: string;
}

export interface PolicyHistoryResult {
  /** Newest entry first. */
  entries: PolicyHistoryEntry[];
}

/** The ten ACL capabilities, matching the backend `Capability` enum. */
export type PolicyCapability =
  | "deny"
  | "create"
  | "read"
  | "update"
  | "delete"
  | "list"
  | "patch"
  | "sudo"
  | "connect"
  | "root";

/** A single `(path, capability)` assertion to evaluate against a draft. */
export interface PolicyTestCaseInput {
  path: string;
  capability: string;
  /** Optional environment, fed to the matcher as the `env` request param so
   *  the rule's env restriction (required/allowed_parameters) is evaluated. */
  env?: string;
  /** The policies a real token carries alongside the draft, evaluated
   *  together as one ACL so the verdict matches what a token actually gets.
   *
   *  Tri-state: omitted means `["default"]` (every token carries it), `[]`
   *  evaluates the draft alone, and an explicit list is used as given. */
  policies?: string[];
}

/** How the rule that decided a verdict related to the evaluated path. */
export type PolicyMatchKind = "exact" | "prefix" | "segment_wildcard" | "none";

/** Per-case verdict from the stateless dry-run endpoint. */
export interface PolicyTestResultRow {
  path: string;
  capability: string;
  allowed: boolean;
  /** The rule that decided the verdict; null when nothing matched. Advisory. */
  matched_path: string | null;
  match_kind: PolicyMatchKind;
  denied_by_deny: boolean;
  /** Policies that contributed the rule named by `matched_path`. When the
   *  policy being edited is absent from this list, an attached policy
   *  out-specified it — ACL precedence picks one winning rule rather than
   *  unioning across policies. */
  granting_policies: string[];
  /** Every policy the ACL was built from, draft first. */
  evaluated_policies: string[];
  /** Named attached policies that do not exist (so the evaluated ACL is
   *  narrower than the token it models). */
  missing_policies: string[];
  /** The verdict the draft alone would give. Disagreeing with `allowed` is
   *  the cross-policy narrowing, and `granting_policies` names the cause. */
  draft_only_allowed: boolean;
  /** Present only when the capability name was unrecognized. */
  error?: string;
}

/** Full response from the `policy_test` dry-run command. */
export interface PolicyTestResult {
  /** False when the draft HCL failed to parse. */
  parse_ok: boolean;
  /** Parse/lint errors (with messages) when `parse_ok` is false. */
  errors: string[];
  /** One row per submitted case (empty when `parse_ok` is false). */
  results: PolicyTestResultRow[];
}

/**
 * A savable effectivity test case attached to a policy. Doubles as
 * documentation of operator intent and as a regression gate on save.
 */
export interface PolicyTestCase {
  path: string;
  capability: string;
  /** The expected verdict. */
  expect: "allow" | "deny";
  /** Optional human description. */
  note?: string;
  /** Optional environment fed to the dry-run as the `env` request param. */
  env?: string;
  /** Value assertion: the secret key whose live value to compare. */
  expect_key?: string;
  /** Value assertion: the expected value of `expect_key`. Checked at Run
   *  time via a live read; not enforced by the save-time regression gate. */
  expect_value?: string;
  /** The policies a real token carries alongside this one. Omitted means
   *  `["default"]`; `[]` evaluates the policy alone. The distinction is
   *  load-bearing, so this stays `undefined` rather than `[]` when unset. */
  policies?: string[];
}

// Resources
export interface ResourceMetadata {
  name: string;
  type: string;
  tags: string;
  notes: string;
  created_at: string;
  updated_at: string;
  // Flexible fields — any key/value pairs defined by the resource type
  [key: string]: unknown;
}

// Resource type definition (stored in config/types)
export interface ResourceFieldDef {
  key: string;
  label: string;
  type: "text" | "number" | "url" | "ip" | "fqdn" | "select";
  placeholder?: string;
  /** Required when `type === "select"`; ignored otherwise. */
  options?: { value: string; label: string }[];
}

export interface ResourceTypeDef {
  id: string;
  label: string;
  color: "info" | "success" | "warning" | "error" | "neutral";
  /** Lucide icon name (e.g. `Server`, `Database`, `Shield`). When
   *  unset, the GUI falls back to a text badge. Defaults are baked
   *  into `DEFAULT_RESOURCE_TYPES` per builtin; operator-defined
   *  types pick from a curated list in Settings → Resource Types. */
  icon?: string;
  fields: ResourceFieldDef[];
  /** Per-type Resource-Connect policy (Phase 7). Optional —
   *  omitted = enabled. When `enabled = false`, the Connect
   *  button + the Connection tab are hidden for every resource
   *  of this type. The default-ports / default-users blocks are
   *  forward-compat for a future "smart defaults" pass; today
   *  the protocol's standard port (22 / 3389) is used. */
  connect?: {
    enabled?: boolean;
    /**
     * Which Connect protocols resources of this type offer. Absent keeps
     * the behaviour that predates the field: `["ssh", "rdp"]` for the
     * `server` type — the only one Connect ever applied to — and nothing
     * for every other type. Read it through `connectProtocols()`, never
     * directly. See features/web-application-connect.md §1.
     */
    /** `sql` is the database type's SQL browser (features/sql-browser.md
     *  §9.5): saved and read here, but not a launchable protocol, so it is
     *  not a `ConnectProtocol` and `connectProtocols` never returns it. */
    protocols?: Array<ConnectProtocol | "sql">;
    default_ports?: { ssh?: number; rdp?: number };
    default_users?: { linux?: string; macos?: string; windows?: string };
    /** Exposure cap for `web` profiles (spec §6), enforced server-side.
     *  Deny unless opted in: the server releases no web credential unless
     *  the resource's *saved* type sets this (form mode needs `dom`); unset
     *  means `none`. `open` mode (exposure `none`) fits under every cap. */
    web_exposure_max?: WebExposure;
    /** Heuristic recipes (`"steps": "auto"`) are refused unless a tier sets
     *  this to `true`, and by an explicit `false` at either tier (spec §6).
     *  Unset at both tiers means no heuristics. */
    allow_heuristic_fill?: boolean;
    /** MCP brokered sessions (features/mcp-brokered-sessions.md §11): a
     *  resource's profile can be used by an assistant only when its saved
     *  type sets `"allow"`. Absent means deny; the server enforces it. */
    agent_sessions_max?: "allow" | "deny";
  };
}

export type ResourceTypeConfig = Record<string, ResourceTypeDef>;

/** Connect protocols a resource type can offer. */
export type ConnectProtocol = "ssh" | "rdp" | "web" | "sftp" | "smb";

/**
 * How far a `web` login mode lets the credential travel, least to most
 * exposed: `none` (open / sso) < `isolated` (Rustion browser isolation,
 * future) < `handler` (http-auth) < `proxy` < `dom` (form). Spec §6.
 */
export type WebExposure = "none" | "isolated" | "handler" | "proxy" | "dom";

// ── Resource Connect — Connection profiles ─────────────────────────
// See features/resource-connect.md. Each server resource carries
// zero or more profiles binding (protocol, target, credential source)
// the Connect button uses. Stored as a flexible JSON array on the
// resource record; the resource module accepts it without any
// backend schema change.

/**
 * A profile's protocol. Profiles are opaque JSON on the resource record, so
 * anything read from storage must go through `parseSessionProtocol` — an
 * unknown value is refused, never defaulted to `ssh`.
 */
export type SessionProtocol = "ssh" | "rdp" | "web" | "sftp" | "smb";

/** Login modes a `web` profile can declare (spec §1). `open`, `form` and
 *  `http-auth` launch; `sso` is refused at save and at connect with "not
 *  available yet". `form` carries a login recipe (`WebLoginRecipe`) and needs
 *  the type to opt in to `web_exposure_max: "dom"`; `http-auth` carries no
 *  recipe, answers HTTP Basic / Digest / NTLM challenges natively, and needs
 *  `handler` (or `dom` with insecure HTTP allowed). */
export type WebLoginMode = "open" | "form" | "http-auth" | "sso";

/** What a recipe `fill` writes (spec §2). Never JavaScript. */
export type WebFillValue = "username" | "password" | "totp" | `literal:${string}`;

/** One recipe action: exactly one verb. Selectors are CSS, matched in the
 *  top document only. */
export type WebRecipeAction =
  | { fill: string; value: WebFillValue }
  | { click: string }
  | { submit: string }
  | { wait: string };

export interface WebRecipeStep {
  /** Glob over the host-observed top-frame URL; `*` only after the origin. */
  when_url: string;
  actions: WebRecipeAction[];
}

export interface WebRecipeCondition {
  url?: string;
  selector?: string;
}

/** Proxy mode's sign-in request (recipe version 2, spec §10, T106): the one
 *  POST in which the host-local proxy replaces the per-launch placeholder with
 *  the password. */
export interface WebRecipeSubmitTarget {
  /** A bare https origin of the profile's set. */
  origin: string;
  /** The exact request path; no query, fragment or `*`. */
  path: string;
  body: "form" | "json";
}

/** One header the session proxy sets (recipe version 3, spec §10, T106
 *  step 7). The value is the credential source secret's `header_secret` key;
 *  the page never receives it. */
export interface WebRecipeHeaderInjection {
  /** An HTTP token, 1-64 bytes; never a hop-by-hop or framing header. */
  name: string;
  /** `bearer` sends `Bearer <secret>`; `literal` sends the secret as is. */
  format: "bearer" | "literal";
  /** A bare https origin of the profile's set. */
  origin: string;
  /** Requests under this path prefix (on a `/` boundary) carry the header. */
  path_prefix: string;
}

/** The login recipe of a `form` profile (spec §2), as stored. Version 1, or
 *  version 2 when it carries a `submit_target` (proxy mode), or version 3
 *  when it also carries `inject_headers`. The server and
 *  the desktop host parse it with the same strict parser; unknown keys are
 *  refused. */
export interface WebLoginRecipe {
  version: 1 | 2 | 3;
  /** Version 2 and later. */
  submit_target?: WebRecipeSubmitTarget;
  /** Version 3 only; needs a `submit_target`. */
  inject_headers?: WebRecipeHeaderInjection[];
  vendor?: string;
  /** Explicit steps, or `"auto"` for heuristic mode (policy-gated). */
  steps: WebRecipeStep[] | "auto";
  success_when: WebRecipeCondition;
  failure_when?: WebRecipeCondition;
  /** 1–60, default 30. */
  timeout_secs?: number;
  pause_for_operator?: ("captcha" | "push_mfa")[];
}

/** Programmatic clipboard access for the web session's page. Only
 *  `bidirectional` grants it, and only on Linux / Windows — WKWebView
 *  can't gate the clipboard (spec §4). */
export type WebClipboardMode =
  | "bidirectional"
  | "host-to-session"
  | "session-to-host"
  | "off";

/** The `web` block of a `protocol: "web"` profile (spec §1). */
export interface WebProfileSettings {
  /** https only; http only with `allow_insecure_http`. */
  start_url: string;
  /** Exact `scheme://host[:port]` origins; the start URL's origin is
   *  implicit. Navigation outside the set is blocked. */
  allowed_origins: string[];
  login_mode: WebLoginMode;
  /** `form` only (an `http-auth` profile carrying one is refused). */
  recipe?: WebLoginRecipe;
  /** `rustion-isolated` is Phase 8 and refused today. */
  transport?: "local" | "rustion-isolated";
  /** SPKI SHA-256 pins (`sha256:<hex>` or `sha256/<base64>`), honoured only
   *  for a certificate the webview rejects on one of the profile's https
   *  origins (Phase 4, `lib/webTlsPin.ts`). Empty / absent = no pinning. */
  tls_pin_sha256?: string[];
  allow_insecure_http?: boolean;
  allow_downloads?: boolean;
  /** Default true: popups to an in-set origin load in the session window. */
  allow_popups_same_origin_set?: boolean;
  /** Absent = `off`. */
  clipboard?: WebClipboardMode;
  window?: { width?: number; height?: number };
}

/**
 * SSH login class (see features/ssh-resource-login-brokering.md):
 *   - `shared-credential` — a static key/password lives on the resource
 *     (the `secret` source); the historical default.
 *   - `brokered` — every login is minted per-connect from the SSH engine
 *     (`ssh-engine` source). A brokered resource may not hold a static
 *     SSH credential; the editor disables the `secret` source for it.
 */
export type SshLoginClass = "shared-credential" | "brokered";

/** Resolved effective login class for a resource, from
 *  `ssh-broker/policy/effective`. */
export interface EffectiveLoginClass {
  login_class: SshLoginClass;
  login_class_source: string;
  login_class_chain: string[];
  locked_at_tier?: string | null;
}

export type CredentialSource =
  | {
      kind: "secret";
      secret_id: string;
      /** `form` web logins only: the secret's key names, when they differ
       *  from `username` / `password` / `totp_seed` / `header_secret`. */
      fields?: { username?: string; password?: string; totp_seed?: string; header_secret?: string };
      /** `form` web logins only: how the `totp_seed` (base32) turns into a
       *  code. Defaults SHA1 / 6 digits / 30 s. */
      totp?: { algorithm?: "SHA1" | "SHA256" | "SHA512"; digits?: 6 | 8; period?: 30 | 60 };
    }
  | {
      kind: "ldap";
      ldap_mount: string;
      bind_mode: "operator" | "static_role" | "library_set";
      static_role?: string;
      library_set?: string;
    }
  | {
      kind: "ssh-engine";
      ssh_mount: string;
      ssh_role: string;
      mode: "ca" | "otp" | "pqc";
    }
  | {
      kind: "pki";
      pki_mount: string;
      pki_role: string;
      cert_ttl_secs?: number;
    }
  | {
      /**
       * Authenticate with the *connecting operator's own FIDO2 security key*
       * — an OpenSSH `sk-ssh-ed25519@openssh.com` /
       * `sk-ecdsa-sha2-nistp256@openssh.com` credential whose private half
       * never leaves the authenticator. Every connect needs a physical touch.
       *
       * SSH only. RDP has no FIDO2 authentication method; use the `pki`
       * source for smartcard-style RDP, and `require_mfa` if what you want is
       * a security-key prompt before the session opens.
       *
       * Carries no fields: the key is resolved at connect time from the
       * operator's enrolment (Settings → Security key), never pinned on the
       * profile. The login name still comes from `username` on the profile.
       */
      kind: "fido2";
    }
  | {
      /**
       * Use the *connecting operator's* default resource account (set per
       * user under Users → Edit User → Default Resource Account) as the login
       * name, rather than pinning a username on the profile. The login name is
       * resolved per the target's OS family at connect time.
       *
       * SSH: brokers a credential from the SSH engine exactly like
       * `ssh-engine` (carries the same `ssh_mount` / `ssh_role` / `mode`),
       * but `valid_principals` is the connecting operator's account.
       *
       * RDP: the account supplies the login user; the password is prompted at
       * connect time (a username-only account can't carry one). The
       * `ssh_*` fields are unused for RDP profiles.
       */
      kind: "default-account";
      ssh_mount?: string;
      ssh_role?: string;
      mode?: "ca" | "otp" | "pqc";
    }
  | {
      /**
       * No credential at all. Valid only on a `web` profile in the `open`
       * login mode, which opens the application and releases nothing — the
       * operator (or the application's own SSO) logs in. Refused on SSH and
       * RDP profiles.
       */
      kind: "none";
    }
  | {
      /**
       * One of the *connecting operator's own* accounts in a credential
       * provider — an approved plugin such as `self-accounts`
       * (features/self-accounts.md). At Connect the operator picks the
       * account from a host-rendered list of their accounts that match this
       * resource, protocol and target; the server then releases it (to the
       * desktop host on the direct path, sealed for the bastion on the
       * Rustion path, into the launch bundle for a web `form` login). The
       * webview never receives the secret.
       *
       * SSH, RDP and web `form` only. The released username is
       * authoritative: the profile's `username` is ignored.
       */
      kind: "provider";
      /** The provider plugin's name, e.g. `self-accounts`. */
      provider: string;
      /** `form` web logins only: how a TOTP seed on the account turns into a
       *  code, as for a `secret` source. Defaults SHA1 / 6 digits / 30 s. */
      totp?: { algorithm?: "SHA1" | "SHA256" | "SHA512"; digits?: 6 | 8; period?: 30 | 60 };
    };

/**
 * The minimal per-profile facts needed to decide whether a one-click
 * Connect can launch *anything* for the calling operator. Carried on the
 * resource *card* projection so the list-level Connect button agrees with
 * the Connection tab's own gating without shipping whole profiles (targets,
 * host-key pins, RDP flags) in every search page.
 *
 * `ConnectionProfile` is structurally assignable to this, so
 * `isLaunchableForCaller` accepts either shape.
 */
export interface ConnectProfileHint {
  protocol: SessionProtocol;
  /** Transport; absent means `direct` (see `ConnectionProfile.kind`). */
  kind?: "direct" | "rustion";
  credential_source: {
    kind: CredentialSource["kind"];
    mode?: "ca" | "otp" | "pqc";
    /**
     * Launchability reads only `kind` and `mode`. The remaining
     * credential-source fields (mounts, roles, secret ids, TTLs) are
     * accepted but ignored, so a full `CredentialSource` — including an
     * inline literal — satisfies this shape without a cast.
     */
    [ignored: string]: unknown;
  };
}

/**
 * Which way clipboard content may travel in an RDP session. Ingress
 * and egress are separately expressible because they are different
 * risks. See `ConnectionProfile.rdp_clipboard`.
 */
export type RdpClipboardDirection =
  | "off"
  | "host-to-session"
  | "session-to-host"
  | "bidirectional";

export interface ConnectionProfile {
  /** Stable per-resource id, generated client-side on create. */
  id: string;
  /** Operator-visible label (e.g. "Default", "Break-glass"). */
  name: string;
  /**
   * When true, this profile is the one the resource-card / ⌘K
   * quick-Connect launches without prompting the operator to choose.
   * At most one profile per resource carries this flag; the
   * Connection-tab editor clears it from the others on save. Optional
   * + defaults to false for profiles minted before this field landed
   * — the launcher then falls back to "the sole profile" or, failing
   * that, opens the Connection tab so the operator picks.
   */
  is_default?: boolean;
  protocol: SessionProtocol;
  /**
   * Transport: `direct` opens an SSH/RDP socket from the GUI host
   * straight to the target (the original Resource Connect path),
   * `rustion` mediates the session through one of the operator's
   * enrolled PQC bastions per features/rustion-integration.md.
   * Optional + defaults to `direct` for backwards-compatibility with
   * profiles minted before this field landed.
   */
  kind?: "direct" | "rustion";
  /** Overrides the resource's hostname/ip when set. */
  target_host?: string;
  /** Overrides the resource's port / protocol default. */
  target_port?: number;
  /** SSH user / RDP user; some sources supply their own. */
  username?: string;
  credential_source: CredentialSource;
  /** TOFU pin: SSH host-key fingerprint or RDP cert thumbprint. */
  host_key_pin?: string;
  /** Opt-in for legacy auth modes; logged at WARN every connect. */
  allow_legacy_auth?: boolean;
  /** Lets an MCP assistant run commands through this profile (second of
   *  two opt-ins; the type's `connect.agent_sessions_max` is the first).
   *  Absent means deny. */
  agent_access?: "allow" | "deny";
  /**
   * RDP only — opt-in to aggressive performance flags (disable
   * wallpaper / theming / cursor shadow / cursor settings on top of
   * the ironrdp defaults). Off by default; enabling trades a more
   * basic-looking remote desktop for substantially less repaint
   * traffic. Has no effect for SSH profiles.
   */
  rdp_aggressive_performance?: boolean;
  /**
   * RDP only — clipboard redirection (MS-RDPECLIP) for this profile's
   * sessions. Absent or `"off"` means the `CLIPRDR` channel is not
   * attached at all, so the remote desktop sees a client with no
   * clipboard redirection.
   *
   * Absent means `"bidirectional"`: copy and paste works between the
   * operator's machine and the target unless this resource narrows it.
   * `"host-to-session"` allows only pasting into the target,
   * `"session-to-host"` only carrying content out of it, and `"off"`
   * attaches no `CLIPRDR` channel at all. Ingress and egress are
   * separately expressible because they are different risks on a
   * privileged session. Carries text and images, size-capped, every
   * transfer audited. An administrator's policy tier can narrow this
   * further and a profile can never widen past it. See
   * features/rdp-clipboard-redirection.md.
   */
  rdp_clipboard?: RdpClipboardDirection;
  /**
   * RDP only — file copy over the clipboard channel, its own switch.
   * Absent means `"off"`: unlike text, file copy is opt-in per resource,
   * because a file channel is a far larger egress and ingress path. Same
   * vocabulary as `rdp_clipboard`, and it can only travel where
   * `rdp_clipboard` itself allows. Files only (no folders), capped per
   * file, per list and in count; received files land in a private
   * per-session directory that is removed when the session ends. Never
   * folded into `rdp_clipboard: "bidirectional"`.
   */
  rdp_clipboard_files?: RdpClipboardDirection;
  /**
   * Require the connecting operator to re-prove a second factor (TOTP code
   * or FIDO2 security key) immediately before the session opens. Applies to
   * both protocols and every credential source.
   *
   * The flag is read server-side off the stored profile and the factor is
   * verified server-side, so a patched client cannot skip it. What it cannot
   * do is stop an operator who holds `read` on the resource's secret from
   * bypassing BastionVault entirely and dialling the target themselves —
   * pair it with connect-only access or the Rustion transport when you need
   * a hard control rather than a prompt. See
   * features/connect-mfa-and-fido2-ssh.md.
   */
  require_mfa?: boolean;
  /**
   * `kind === "rustion"` only — ordered list of Rustion target ids
   * to try. Empty/unset = pick at random from the global pool of
   * healthy enabled targets. Tried in order; advances on transport/
   * 5xx failures, halts on auth (4xx) refusals. See
   * features/rustion-integration.md § Bastion selection.
   */
  bastions?: string[];
  /**
   * `kind === "rustion"` only — recording policy override. Strictest
   * wins under the policy ladder (always > input-redacted > off);
   * the resource's asset-group / type / global tier can still tighten
   * a per-profile `off` upward.
   */
  recording?: "always" | "off" | "input-redacted";
  /**
   * SSH only — the login class this profile is built for. When the
   * resource resolves to `brokered`, the editor forces `ssh-engine` and
   * disables the `secret` source. Optional; the effective class is
   * resolved server-side from the four-tier policy at connect time and
   * this field is only an editor hint. Ignored for RDP profiles.
   */
  login_class?: SshLoginClass;
  /** `protocol: "web"` only — see `WebProfileSettings`. */
  web?: WebProfileSettings;
  /** `protocol: "smb"` only — the share name (`files`, not a UNC path);
   *  required. See features/smb-connect.md. */
  share?: string;
  /** `protocol: "smb"` only — NTLM domain for a bare username. A domain in
   *  the login itself (`CORP\user`, `user@corp`) wins. Optional. */
  domain?: string;
}

/**
 * One recently-opened session. Persisted on the resource record's
 * `recent_sessions` array; the host appends an entry on every
 * successful `session_open_*` call and trims to a fixed cap so
 * the resource record doesn't grow without bound. Surfaced on
 * the Connection tab for quick "open the same one again" clicks.
 */
export interface RecentSession {
  /** RFC3339 UTC timestamp of when the session opened. */
  ts: string;
  /** Profile id used to launch. */
  profile_id: string;
  /** Profile name at the time of launch (cached because the
   *  profile may have been renamed since). */
  profile_name: string;
  /** Operator who opened it. Display name when known, else the
   *  vault entity id, else "unknown". */
  actor: string;
  /** Login name of the human operator (entity username, else role name).
   *  Absent on entries recorded before this field existed, and empty when
   *  it could not be resolved. `actor` may be a machine identity. */
  user?: string;
  /** Effective protocol of the session (`ssh` / `rdp`). */
  protocol: SessionProtocol;
}

/**
 * GUI-side detection of credential-shaped resource secrets vs.
 * generic kv secrets. A secret whose JSON carries a `username` field
 * is rendered with the dedicated credential editor (split-input
 * + masked password + paste-PEM private key) instead of the
 * generic key/value editor.
 */
export type ResourceSecretShape =
  | {
      kind: "credential";
      username: string;
      has_password: boolean;
      has_private_key: boolean;
    }
  | { kind: "kv"; keys: string[] };

export interface ResourceListResult {
  resources: string[];
}

export interface ResourceSecretListResult {
  keys: string[];
}

export interface ResourceSecretData {
  data: Record<string, unknown>;
}

// Resource change-history (metadata changes only -- field names, no values)
export interface ResourceHistoryEntry {
  ts: string;
  user: string;
  /** "create" | "update" | "delete" | "connect" | ... */
  op: string;
  changed_fields: string[];
  /** `connect` entries only: connection profile id and protocol. */
  profile?: string;
  protocol?: string;
  /** `connect` entries opened by an AI assistant (MCP): its client name. */
  via?: string;
}

export interface ResourceHistoryResult {
  /** Newest entry first. */
  entries: ResourceHistoryEntry[];
}

// Resource-secret version history
export interface ResourceSecretVersionInfo {
  version: number;
  created_time: string;
  username: string;
  /** "create" | "update" | "restore" */
  operation: string;
}

export interface ResourceSecretVersionListResult {
  current_version: number;
  /** Newest version first. */
  versions: ResourceSecretVersionInfo[];
}

export interface ResourceSecretVersionData {
  data: Record<string, unknown>;
  version: number;
  created_time: string;
  username: string;
  operation: string;
}

// AppID (API type "approle")
export interface AppRoleListResult {
  roles: string[];
}

export interface MachineBinding {
  machine_id: string;
  spiffe_id: string;
  environments: string[];
}

export interface MachineBindingList {
  machines: MachineBinding[];
}

export interface AppRoleInfo {
  name: string;
  bind_secret_id: boolean;
  secret_id_num_uses: number;
  secret_id_ttl: number;
  token_policies: string[];
  token_ttl: number;
  token_max_ttl: number;
  token_num_uses: number;
  secret_id_bound_cidrs: string[];
  token_bound_cidrs: string[];
  bound_source_ips: string[];
  bypass_machine_binding: boolean;
  bound_machines: MachineBinding[];
}

export interface RoleIdInfo {
  role_id: string;
}

export interface SecretIdResponse {
  secret_id: string;
  secret_id_accessor: string;
  secret_id_ttl: number;
}

export interface SecretIdAccessorList {
  accessors: string[];
}

export interface SecretIdAccessorInfo {
  secret_id_accessor: string;
  secret_id_num_uses: number;
  secret_id_ttl: number;
  creation_time: string;
  expiration_time: string;
  metadata: Record<string, string>;
  cidr_list: string[];
  environments: string[];
}

// FerroGate machine auth
export interface FerroGateConfig {
  trust_domain: string;
  expected_audience: string;
  jwks_source: string;
  cmis_endpoint: string;
  cmis_srv: string;
  cmis_spki_pins: string[];
  static_jwks: string;
  accept_svid: boolean;
  clock_leeway_secs: number;
  default_token_ttl: number;
  cmis_tls_enable: boolean;
  cmis_same_host: boolean;
  jwks_refresh_secs: number;
  bootstrap_root_auto_approve: boolean;
  bootstrap_policies: string[];
  require_user_token: boolean;
  /**
   * Server-enforced: when true, EVERY authenticated request to this server
   * must present a FerroGate machine-bound token (or a root token). Clients
   * discover this via `ferrogateRequirement()` and cannot bypass it.
   */
  require_machine_identity: boolean;
  /**
   * MIA environment selector for this deployment: clients read
   * `mia-<env>.toml` when minting child tokens for this server. Advertised
   * via `ferrogateRequirement()`; empty = the default `mia.toml`.
   */
  mia_environment: string;
  /**
   * Enable the unauthenticated machine self-enrolment endpoint
   * (`auth/<mount>/enroll`). Off by default. A self-enrolment only records a
   * `pending` machine for an administrator to approve — it never mints a
   * token; the machine still authenticates through the attested login flow.
   */
  self_enroll_enabled: boolean;
  /**
   * Callers permitted to self-enrol. Each entry matches the source IP (when it
   * parses as an IP/CIDR) or the claimed `spiffe_id` (exact, or prefix ending
   * in `*`) / machine id. Non-empty = only matching callers; empty = any.
   */
  self_enroll_allowlist: string[];
  /**
   * Callers refused self-enrolment (matched like `self_enroll_allowlist`). A
   * block-list match always wins over the allow-list.
   */
  self_enroll_blocklist: string[];
  /** Per-source-IP self-enrolment attempts per minute (0 = unlimited). */
  self_enroll_rate_limit_per_min: number;
}

/**
 * The server's machine-identity requirement, from the unauthenticated
 * `auth/ferrogate/requirement` endpoint. The connect flow gates on this
 * (the server's answer), never on a client-side toggle.
 */
export interface FerroGateRequirement {
  require_machine_identity: boolean;
  expected_audience: string;
  trust_domain: string;
  /** MIA environment the client should dial (`mia-<env>.toml`); empty = default. */
  mia_environment: string;
  /**
   * True only when the server actually answered. False means the read failed
   * (no `ferrogate` mount / transport error) and every other field is a
   * default, NOT the server's declaration — so a caller holding a
   * previously-confirmed `require_machine_identity: true` must keep it rather
   * than downgrading on a blip.
   */
  advertised: boolean;
}

export interface FerroGateMachine {
  id: string;
  spiffe_id: string;
  status: string;
  policies: string[];
  ttl_seconds: number;
  ek_cert_sha384: string;
  policy_id: string;
  parent_svid: string;
  first_seen_at: number;
  approved_at: number;
  approver: string;
  last_login_at: number;
  last_login_ip: string;
  reject_reason: string;
  comment: string;
  /**
   * True when this record was created by the unauthenticated self-enrolment
   * endpoint (a machine requesting its own registration) rather than by an
   * admin `register` call or an attested `login` first-sighting.
   */
  self_enrolled?: boolean;
}

// Result of a MIA self-bootstrap / machine-login attempt.
//
// `user-token-required` is a *satisfied* machine gate, not a denial: the server
// verified the child token and found the machine approved, but the mount also
// enforces `require_user_token`, which a standalone machine login cannot
// supply. The connect flow proceeds to user login, which binds both factors.
export type FerroGateEnrolment =
  | "approved"
  | "pending"
  | "rejected"
  | "revoked"
  | "user-token-required";

export interface FerroGateLoginResult {
  spiffe_id: string;
  authenticated: boolean;
  // Classified enrolment outcome — lets the UI branch (proceed / show setup
  // dialog / show hard denial) without parsing free-text errors. Hard failures
  // (transport, token verification, rate limiting) reject the promise instead.
  enrolment: FerroGateEnrolment;
  // Server's reason for a non-approved outcome (empty when authenticated).
  message: string;
  client_token: string;
  policies: string[];
  lease_duration: number;
}

// Identity groups
export type GroupKind = "user" | "app";

export interface GroupListResult {
  groups: string[];
}

export interface GroupInfo {
  name: string;
  kind: string;
  description: string;
  members: string[];
  policies: string[];
  created_at: string;
  updated_at: string;
}

/**
 * A single audit entry for a group change. `before` and `after` contain
 * the values of exactly the fields listed in `changed_fields`:
 *   - `description`: string
 *   - `members`, `policies`: string[]
 * `before` is empty for `create`; `after` is empty for `delete`.
 */
export interface GroupHistoryEntry {
  ts: string;
  user: string;
  /** "create" | "update" | "delete" */
  op: string;
  changed_fields: string[];
  before: Record<string, unknown>;
  after: Record<string, unknown>;
}

export interface GroupHistoryResult {
  /** Newest entry first. */
  entries: GroupHistoryEntry[];
}

// Asset groups (resources + KV secrets). The backend mount is
// `resource-group/` for historical reasons; the GUI label is
// "Asset Groups" to distinguish from the principal-oriented
// "Identity Groups".

export interface AssetGroupListResult {
  groups: string[];
}

export interface AssetGroupInfo {
  name: string;
  description: string;
  /** Resource names in the group. */
  members: string[];
  /** KV-secret paths in the group, stored canonicalized (`secret/foo/bar`). */
  secrets: string[];
  /** entity_id of the caller that created the group; empty when created by a
   *  root token. Gates membership edits to (owner ∪ admins). */
  owner_entity_id: string;
  created_at: string;
  updated_at: string;
}

/**
 * A single audit entry for an asset-group change. `before` / `after`
 * carry the values of exactly the fields listed in `changed_fields`:
 *   - `description`: string
 *   - `members`, `secrets`: string[]
 * `before` is empty for `create`; `after` is empty for `delete`.
 */
export interface AssetGroupHistoryEntry {
  ts: string;
  user: string;
  /** "create" | "update" | "delete" */
  op: string;
  changed_fields: string[];
  before: Record<string, unknown>;
  after: Record<string, unknown>;
}

export interface AssetGroupHistoryResult {
  /** Newest entry first. */
  entries: AssetGroupHistoryEntry[];
}

export interface AssetGroupLookupResult {
  /** Group names the object is a member of. */
  groups: string[];
}

/** Projection of `resource-group/v2/groups/batch`. */
export type AssetGroupBatchShape = "full" | "slim";

/** One group of the batch read's `full` shape. */
export interface AssetGroupBatchEntry extends AssetGroupInfo {
  /** File-resource ids in the group. */
  files: string[];
  /** The namespace the group lives in (`""` = root). */
  namespace: string;
  /** True when that is an ancestor of the active namespace (read-only here). */
  inherited: boolean;
}

/** `asset_groups_batch`: every group the caller may list and read. */
export interface AssetGroupBatchResult {
  /** The `since` sent still matches: no group data in this answer. */
  unchanged: boolean;
  /** Revalidation token; `null` when the server could not read it. */
  version: string | null;
  shape: string;
  namespace: string;
  /** `full` only. */
  groups: AssetGroupBatchEntry[];
  /** Names of every returned group (both shapes). */
  names: string[];
  /** `slim` only: member -> group names, over the namespace's own groups. */
  by_resource: Record<string, string[]>;
  by_secret: Record<string, string[]>;
  by_file: Record<string, string[]>;
  warnings: string[];
}

// Per-user scoping: entity, owner, sharing.

export interface EntitySelf {
  entity_id: string;
  username: string;
  mount_path: string;
  role_name: string;
  primary_mount: string;
  primary_name: string;
  created_at: string;
}

/** `(mount, principal-name, entity_id)` triple used to populate the
 *  user-picker in share dialogs — operators pick a login instead of
 *  pasting a raw `entity_id`. */
export interface EntityAliasInfo {
  mount: string;
  name: string;
  entity_id: string;
  /** Namespace the alias was read from (`""` = root). A listing made from
   *  a namespace also carries root's aliases, so the same login can appear
   *  twice with different `entity_id`s — this is what tells them apart. */
  namespace: string;
}

/** One row of the admin audit trail. `category` identifies the subsystem
 *  the event came from (`policy`, `identity-group-user`,
 *  `identity-group-app`, `asset-group`). `changed_fields` may be empty
 *  (policies don't track field-level diffs; only raw-HCL before/after). */
export interface AuditEvent {
  ts: string;
  user: string;
  /**
   * SPIFFE id of the machine that attested the session, present only on
   * rows produced by a FerroGate machine-bound token. The server sends
   * the full id (that is what the audit store keeps); the table
   * abbreviates it for display via `shortSpiffeId`.
   */
  machine?: string;
  /** "create" | "update" | "delete" */
  op: string;
  category: string;
  target: string;
  changed_fields: string[];
  summary: string;
}

export type ShareTargetKind = "kv-secret" | "resource" | "asset-group" | "file";

// Sharing rules and item locks (T591, features/sharing-rules.md).

/** What a sharing rule says about data matching its path. */
export type SharingEffect = "deny" | "allow" | "restrict";

/** A sharing rule as `v2/sys/sharing-rules/{name}` returns it. */
export interface SharingRule {
  name: string;
  /** Namespace the rule was written in (`""` = root). */
  namespace: string;
  version?: number;
  path: string;
  share: SharingEffect;
  /** `entity:<id>`, `group_user:<name>` or `group_app:<name>`; empty = unconstrained. */
  allowed_grantees?: string[];
  /** Share capability names; empty = unconstrained. */
  max_capabilities?: string[];
  require_expiry?: boolean;
  max_ttl?: string;
  max_ttl_seconds?: number;
  description?: string;
  /** The rule as an HCL `sharing_rule` block. */
  hcl?: string;
  updated_at?: string;
  updated_by?: string;
}

/** `LIST v2/sys/sharing-rules`. */
export interface SharingRuleList {
  /** This namespace's rule names. */
  keys: string[];
  /** This namespace's rules. */
  rules: SharingRule[];
  /** Ancestor namespaces' rules, read-only here. */
  inherited: SharingRule[];
}

/** Fields of `write_sharing_rule` when the form (not raw HCL) is used. */
export interface SharingRuleFields {
  path: string;
  share: SharingEffect;
  allowed_grantees?: string[];
  max_capabilities?: string[];
  require_expiry?: boolean;
  max_ttl?: string;
  description?: string;
}

/** `write_sharing_rule` answer: the written rule (null if the server returned none) and warnings. */
export interface SharingRuleWriteResult {
  rule: SharingRule | null;
  warnings: string[];
}

/** A rule as listed in a sharing status or a report row. */
export interface SharingRuleRef {
  name: string;
  namespace: string;
  path: string;
  share: SharingEffect;
}

export type SharingShareable = "yes" | "no" | "restricted";

/** Why a share is refused: the item lock, or a `deny` rule. */
export interface SharingRefusedBy {
  kind: "lock" | "rule";
  rule?: string;
  namespace?: string;
  path?: string;
}

/** The accumulated `restrict` ceiling; `null` lists mean unconstrained. */
export interface SharingCeiling {
  rules: string[];
  allowed_grantees: string[] | null;
  max_capabilities: string[] | null;
  require_expiry: boolean;
  max_ttl?: string | null;
  max_ttl_seconds?: number | null;
}

/** `GET/PUT/DELETE v2/identity/sharing/locks/{kind}/{target}`: the target's sharing status. */
export interface SharingStatus {
  target_kind: string;
  target_path: string;
  locked: boolean;
  locked_by?: string;
  locked_at?: string;
  reason?: string;
  shareable: SharingShareable;
  refused_by: SharingRefusedBy | null;
  rules: SharingRuleRef[];
  ceiling: SharingCeiling | null;
}

export interface OwnerInfo {
  target_kind: string;
  target: string;
  /** Empty string when no owner record exists yet. */
  entity_id: string;
  owned: boolean;
  created_at: string;
}

/** Grantee discriminator on shares. `entity` is the legacy default;
 *  `group_user` / `group_app` target an identity group and are gated
 *  by the caller having a policy with `metadata.group_shared_resources`
 *  set to `"true"`. */
export type ShareGranteeKind = "entity" | "group_user" | "group_app";

/** A share-pointer — what the `by-grantee` list returns; load the
 *  full record via `getShare` or equivalent if values are needed. */
export interface SharePointer {
  target_kind: string;
  target_path: string;
  /** Defaults to "entity" for legacy pointers persisted before group
   *  grantees existed. */
  grantee_kind?: ShareGranteeKind;
}

export interface ShareEntry {
  target_kind: string;
  target_path: string;
  /** Defaults to "entity" on shares persisted before grantee_kind
   *  existed. */
  grantee_kind?: ShareGranteeKind;
  grantee_entity_id: string;
  granted_by_entity_id: string;
  /** Subset of "read" | "list" | "update" | "delete" | "create". */
  capabilities: string[];
  granted_at: string;
  /** RFC3339 or empty. */
  expires_at: string;
  expired: boolean;
}

// File Resources
export interface FileMeta {
  id: string;
  name: string;
  resource: string;
  /** Slash-separated folder path; empty string = root. */
  folder: string;
  mime_type: string;
  size_bytes: number;
  sha256: string;
  tags: string[];
  notes: string;
  created_at: string;
  updated_at: string;
}

export interface FileListResult {
  ids: string[];
}

export interface FileContentResult {
  id: string;
  mime_type: string;
  size_bytes: number;
  content_base64: string;
}

export interface FileSyncState {
  last_success_at: string;
  last_success_sha256: string;
  last_failure_at: string;
  last_error: string;
}

export interface FileSyncTarget {
  name: string;
  kind: string;
  target_path: string;
  mode: string;
  sync_on_write: boolean;
  created_at: string;
  updated_at: string;
  state: FileSyncState;
}

export interface FileSyncListResult {
  id: string;
  targets: FileSyncTarget[];
}

export interface FileHistoryEntry {
  ts: string;
  user: string;
  op: string;
  changed_fields: string[];
}

export interface FileVersionInfo {
  version: number;
  size_bytes: number;
  sha256: string;
  name: string;
  mime_type: string;
  created_at: string;
  user: string;
}

export interface FileVersionListResult {
  id: string;
  current_version: number;
  versions: FileVersionInfo[];
}

export interface FileHistoryResult {
  id: string;
  entries: FileHistoryEntry[];
}

// FIDO2
export interface Fido2Config {
  rp_id: string;
  rp_origin: string;
  rp_name: string;
}

export interface Fido2ChallengeResponse {
  data: Record<string, unknown>;
}

export interface Fido2LoginResponse {
  token: string;
  policies: string[];
}

export interface Fido2CredentialInfo {
  username: string;
  registered_keys: number;
  fido2_enabled: boolean;
}

// ── PKI Secret Engine ───────────────────────────────────────────────

export interface PkiMountInfo {
  path: string;
  mount_type: string;
}

export interface PkiIssuerSummary {
  id: string;
  name: string;
  is_default: boolean;
}

export interface PkiIssuerListResult {
  issuers: PkiIssuerSummary[];
}

export interface PkiIssuerDetail {
  id: string;
  name: string;
  certificate: string;
  key_type: string;
  common_name: string;
  not_after: number;
  ca_kind: string;
  is_default: boolean;
  usage: string[];
  /** Phase L8: managed-key UUID this issuer is backed by. The
   *  issuer's keypair lives in `pki/keys/<key_id>` (single source of
   *  truth); the GUI surfaces this so an operator can deep-link into
   *  the Keys tab and so refs / rotations stay traceable. Empty for
   *  pre-L8 records that haven't been re-read since the migration
   *  shim ran. */
  key_id?: string;
}

/** `pki/issuer/<ref>/renew` (T455): the issuer's CA certificate re-issued
 *  for the same key and subject. Times are unix seconds. */
export interface PkiIssuerRenewResult {
  issuer_id: string;
  issuer_name: string;
  certificate: string;
  serial_number: string;
  not_before: number;
  not_after: number;
  previous_serial_number: string;
  previous_not_after: number;
  /** `"self"` for a self-signed issuer, else the parent issuer's name. */
  signed_by: string;
  signed_by_issuer_id: string;
  /** The parent's own expiry shortened the requested validity. */
  ttl_clamped: boolean;
}

export interface PkiDefaultIssuer {
  default: string;
  default_name: string;
}

export interface PkiGenerateRootRequest {
  mount: string;
  /** "internal" | "exported" */
  mode: "internal" | "exported";
  common_name: string;
  organization?: string;
  /** "rsa" | "ec" | "ed25519" | "ml-dsa-44" | "ml-dsa-65" | "ml-dsa-87" | "ecdsa-p256+ml-dsa-65" */
  key_type?: string;
  /** RSA: 2048/3072/4096; EC: 256/384; everything else: 0 */
  key_bits?: number;
  ttl?: string;
  issuer_name?: string;
  /** Phase L3: promote a managed key to root issuer instead of
   *  generating fresh material. Algorithm must match key_type/key_bits. */
  key_ref?: string;
}

export interface PkiRootResult {
  certificate: string;
  issuer_id: string;
  issuer_name: string;
  expiration: number;
  /** Only populated in `exported` mode AND when `key_ref` was not used. */
  private_key?: string;
  private_key_type?: string;
  /** Phase L3: when `key_ref` was used, the bound managed key UUID. */
  key_id: string;
}

export interface PkiGenerateIntermediateRequest {
  mount: string;
  mode: "internal" | "exported";
  common_name: string;
  organization?: string;
  key_type?: string;
  key_bits?: number;
  /** Phase L3: back the pending intermediate with a managed key. */
  key_ref?: string;
}

export interface PkiIntermediateResult {
  csr: string;
  private_key?: string;
  private_key_type?: string;
  /** Phase L3: when `key_ref` was used, the bound managed key UUID. */
  key_id: string;
}

export interface PkiSetSignedIntermediateRequest {
  mount: string;
  certificate: string;
  issuer_name?: string;
}

export interface PkiSetSignedResult {
  issuer_id: string;
  issuer_name: string;
}

export interface PkiSignIntermediateRequest {
  mount: string;
  csr: string;
  common_name?: string;
  organization?: string;
  ttl?: string;
  /** Negative = unconstrained pathLen. */
  max_path_length?: number;
  issuer_ref?: string;
}

export interface PkiSignIntermediateResult {
  certificate: string;
  issuing_ca: string;
}

export interface PkiImportCaBundleRequest {
  mount: string;
  pem_bundle: string;
  issuer_name?: string;
}

/** One certificate node in a parsed CA chain — shared by the pre-import
 *  preview and the post-import result. The tree is built by linking a
 *  node's `issuer` DN to another node's `subject` DN. */
export interface PkiChainNode {
  subject: string;
  issuer: string;
  common_name: string;
  issuer_common_name: string;
  serial: string;
  not_after: number;
  is_ca: boolean;
  self_signed: boolean;
}

export interface PkiChainPreview {
  nodes: PkiChainNode[];
  key_present: boolean;
  warnings: string[];
}

/** One imported (or skipped) cert from a `pki/config/ca` call. */
export interface PkiImportedCert {
  issuer_id: string;
  issuer_name: string;
  common_name: string;
  subject: string;
  issuer: string;
  serial: string;
  self_signed: boolean;
  has_key: boolean;
  keyless: boolean;
  skipped: boolean;
}

export interface PkiCaImportResult {
  issuer_id: string;
  issuer_name: string;
  imported_issuers: string[];
  imported_keys: string[];
  chain: PkiImportedCert[];
}

export interface PkiRoleConfig {
  ttl: string;
  max_ttl: string;
  key_type: string;
  key_bits: number;
  allow_localhost: boolean;
  allow_any_name: boolean;
  allow_subdomains: boolean;
  allow_bare_domains: boolean;
  allow_ip_sans: boolean;
  server_flag: boolean;
  client_flag: boolean;
  use_csr_sans: boolean;
  use_csr_common_name: boolean;
  key_usage: string[];
  ext_key_usage: string[];
  country: string;
  province: string;
  locality: string;
  organization: string;
  ou: string;
  no_store: boolean;
  generate_lease: boolean;
  /** Pin issuance to a specific issuer (UUID or name). Empty = mount default. */
  issuer_ref: string;
  /** Phase L2: opt-in to private-key reuse via `key_ref` on issue/sign. */
  allow_key_reuse: boolean;
  /** Phase L2: allow-list of managed keys this role may pin to. Empty +
   *  `allow_key_reuse=true` means any key on this mount is acceptable. */
  allowed_key_refs: string[];
  /** Keep every key `issue` generates in the managed key store (exportable,
   *  named `<role>-<serial>`) and bind it to the cert. Not with `no_store`. */
  manage_private_key: boolean;
  /** Phase L4: parent domains for CN / DNS SAN matching. Combined with
   *  `allow_subdomains` / `allow_bare_domains` / `allow_glob_domains`. */
  allowed_domains: string[];
  /** Phase L4: entries in `allowed_domains` may carry single-label `*` globs. */
  allow_glob_domains: boolean;
  /** Phase L4: per-role kill-switch for the ACME server endpoints. */
  acme_enabled: boolean;
  /** Permit rfc822Name (email) SANs for S/MIME. Closed by default: an
   *  unconstrained email SAN on a trusted CA lets any caller with issue
   *  rights mint a signing certificate for anyone's mailbox. */
  allow_email_sans: boolean;
  /** Allow-list of mail domains (the part after `@`), matched exactly and
   *  case-insensitively. Empty + `allow_email_sans=true` means any domain. */
  allowed_email_domains: string[];
  /** AD smart-card logon: permit UPN `otherName` SANs. Closed by default —
   *  the UPN is what the KDC maps to an AD account. */
  allow_upn_sans: boolean;
  /** Allow-list of UPN realms (the part after `@`). Empty +
   *  `allow_upn_sans=true` means any realm. */
  allowed_upn_domains: string[];
  /** Extra EKU OIDs in dotted-decimal form (e.g. `1.3.6.1.4.1.311.20.2.2`
   *  for Smart Card Logon). Validated by the engine on write. */
  ext_key_usage_oids: string[];
  /** Permit the AD SID extension (KB5014754 strong mapping). Closed by default. */
  allow_ad_sid: boolean;
  /** Default SID emitted when a request omits `ad_sid`. Requires `allow_ad_sid`. */
  ad_sid: string;
  /** Signature hash size. Not edited in the GUI; round-tripped so a save keeps it. */
  signature_bits: number;
  /** NotBefore backdate in seconds. Not edited in the GUI; round-tripped. */
  not_before_duration: number;
}

export interface PkiIssueRequest {
  mount: string;
  role: string;
  common_name: string;
  alt_names?: string;
  ip_sans?: string;
  /** rfc822Name SANs for S/MIME. Requires `role.allow_email_sans`. */
  email_sans?: string;
  /** Subject Organization, for roles that leave `organization` empty. */
  organization?: string;
  ttl?: string;
  issuer_ref?: string;
  /** Phase L2: pin issuance to a managed key. Requires `role.allow_key_reuse`. */
  key_ref?: string;
}

export interface PkiIssueResult {
  certificate: string;
  issuing_ca: string;
  private_key: string;
  private_key_type: string;
  serial_number: string;
  issuer_id: string;
  /** Phase L3: leaf-issuer → root chain. */
  ca_chain: string[];
  /** Bound managed key UUID: the `key_ref` pin, or the key a
   *  `manage_private_key` role kept. Empty when the key was not stored. */
  key_id: string;
}

export interface PkiSignCsrRequest {
  mount: string;
  role: string;
  csr: string;
  common_name?: string;
  alt_names?: string;
  /** rfc822Name SAN override, honoured only when the role sets
   *  `use_csr_sans = false`. Otherwise the CSR's own rfc822Names apply. */
  email_sans?: string;
  /** Subject Organization, for roles that leave `organization` empty. */
  organization?: string;
  ttl?: string;
  issuer_ref?: string;
  /** Phase L2: assert the CSR's SubjectPublicKeyInfo matches a managed key. */
  key_ref?: string;
}

export interface PkiSignVerbatimRequest {
  mount: string;
  csr: string;
  ttl?: string;
  issuer_ref?: string;
}

export interface PkiSignResult {
  certificate: string;
  issuing_ca: string;
  serial_number: string;
  issuer_id: string;
  ca_chain: string[];
  key_id: string;
}

// ── Phase L1 — managed key store ──────────────────────────────────

export interface PkiManagedKey {
  key_id: string;
  name: string;
  key_type: string;
  key_bits: number;
  public_key: string;
  source: string;
  exported: boolean;
  created_at: number;
  issuer_ref_count: number;
  cert_ref_count: number;
}

export interface PkiGenerateKeyRequest {
  mount: string;
  /** `internal` (private not echoed) or `exported` (private returned once). */
  mode: "internal" | "exported";
  key_type: string;
  key_bits?: number;
  name?: string;
}

export interface PkiGenerateKeyResult {
  key_id: string;
  key_type: string;
  source: string;
  exported: boolean;
  /** Only populated in `exported` mode. */
  private_key?: string;
  public_key: string;
  name: string;
}

export interface PkiImportKeyRequest {
  mount: string;
  /** PEM private key. Optional when `pkcs12_b64` is supplied. */
  private_key?: string;
  name?: string;
  /** Base64 PKCS#12 / PFX container. When set, the private key is
   *  unwrapped locally and used instead of `private_key`; certs in the
   *  container are ignored (this path only grabs the key). */
  pkcs12_b64?: string;
  /** PKCS#12 passphrase. Empty string allowed. Ignored without a container. */
  passphrase?: string;
}

/** Format of a certificate-import file for the Certificates tab. */
export type PkiCertImportFormat = "pem" | "pkcs7" | "pkcs12";

export interface PkiImportCertsFileRequest {
  mount: string;
  format: PkiCertImportFormat;
  /** Base64 of the raw file bytes. */
  data_b64: string;
  /** PKCS#12 passphrase. Empty string allowed. Ignored for pem/pkcs7. */
  passphrase?: string;
  source?: string;
}

export interface PkiImportedCertEntry {
  serial_number: string;
  common_name: string;
  imported: boolean;
  already_present: boolean;
  error: string | null;
}

export interface PkiImportCertsFileResult {
  imported: number;
  skipped: number;
  failed: number;
  entries: PkiImportedCertEntry[];
}

// ── Phase L3 — issuer chain ───────────────────────────────────────

export interface PkiIssuerChain {
  issuer_id: string;
  issuer_name: string;
  ca_chain: string[];
  certificate_bundle: string;
}

/**
 * A point-in-time read of the server's change epochs (`sys/cache/version`).
 *
 * `topics` is keyed by mount path. A mount the caller may not read is
 * **absent** rather than zero — an epoch is an activity signal, and the
 * server declines to report one for a mount the caller cannot read.
 */
export interface CacheVersionSnapshot {
  /** Aggregate counter, bumped by any change on the connected node. */
  version: number;
  topics: Record<string, number>;
  /**
   * True when the server stopped itemizing topics (more live topics than it
   * will track). The only safe response is to drop the whole cache rather
   * than trust a partial map.
   */
  coarse: boolean;
}

/**
 * Page envelopes for the `<list>-info` bulk-metadata endpoints.
 *
 * Every one of them answers with the same shape — `records`, a `total` across
 * all pages, and a `next` cursor that is empty on the last page — so the
 * client's paging helper is written once. See
 * `features/client-request-efficiency.md`.
 */

/** One admin Users row: the record plus its FIDO2 key count. */
export interface UserRow extends UserInfo {
  registered_keys: number;
  fido2_enabled: boolean;
}

export interface UserPage {
  records: UserRow[];
  total: number;
  next: string;
}

/** Every descendant namespace path plus a `path -> record` map. */
export interface NamespaceTreeResult {
  namespaces: string[];
  details: Record<string, NamespaceInfo>;
}

/** One SSH role row: the config plus the name the stored entry omits. */
export interface SshRoleEntry extends SshRoleConfig {
  name: string;
}

export interface SshRolePage {
  records: SshRoleEntry[];
  total: number;
  next: string;
}

/** One certificate-lifecycle row: the target and its renewer state. */
export interface CertLifecycleTargetRow {
  target: CertLifecycleTarget;
  state: CertLifecycleState;
}

export interface CertLifecycleTargetPage {
  records: CertLifecycleTargetRow[];
  total: number;
  next: string;
}

/**
 * One row of the Certificates tab, as returned by `pki/certs-info`.
 *
 * A projection of `PkiCertRecord` without the PEM or the SAN buckets — those
 * belong to the detail panel, which reads a single certificate. Fetching a
 * page of these replaces the one-request-per-certificate fan-out that used
 * to trip the server's abuse guard on a normal page load.
 */
export interface PkiCertSummary {
  serial_number: string;
  common_name: string;
  issued_at: number;
  not_after: number;
  revoked_at?: number | null;
  is_orphaned: boolean;
  source: string;
  issuer_id: string;
  issuer_dn: string;
  key_id: string;
}

/** One page of `PkiCertSummary` rows plus the cursor for the next. */
export interface PkiCertSummaryPage {
  records: PkiCertSummary[];
  /** Total certificates on the mount, across all pages. */
  total: number;
  /** Cursor to pass back as `after`; empty when this was the last page. */
  next: string;
}

export interface PkiCertRecord {
  serial_number: string;
  certificate: string;
  issued_at: number;
  revoked_at?: number | null;
  /** Subject Common Name parsed from the cert. Empty when the cert
   *  has no CN attribute on its Subject (rare; identity would then be
   *  in the SAN). */
  common_name: string;
  /** Unix-seconds NotAfter from the cert's validity. `0` when the
   *  PEM failed to parse — render "—" rather than a wrong date. */
  not_after: number;
  /** True when indexed via `pki/certs/import` rather than issued by
   *  this engine. Carries no key, no issuer; CRL builder skips it. */
  is_orphaned?: boolean;
  /** Provenance label set at import time (e.g. `xca-import`). */
  source?: string;
  /** UUID of the issuer that signed this cert when the engine knows.
   *  Empty for orphan imports. */
  issuer_id?: string;
  /** Issuer DN as RFC 4514 text, parsed from the cert. Always
   *  populated. The Certificates tab uses this as the Emitter cell
   *  with an "owned" / "external" badge derived from `issuer_id`. */
  issuer_dn?: string;
  /** Subject Alternative Name buckets pulled from the cert. */
  san_dns?: string[];
  san_ip?: string[];
  san_email?: string[];
  san_uri?: string[];
  /** Decoded KU / EKU bits as textual labels (`digitalSignature`,
   *  `serverAuth`, …). Empty when the cert omits the extension. */
  key_usages?: string[];
  ext_key_usages?: string[];
  /** UUID of the managed key bound to this cert, when one is
   *  associated. Empty for imported/unbound certs. Set/cleared via
   *  `pkiAssociateKey` / `pkiClearCertKey`. */
  key_id?: string;
  /** Friendly name of the bound managed key, when it has one. */
  key_name?: string;
}

export interface PkiImportCaPkcs12Request {
  mount: string;
  /** Base64-encoded PKCS#12 (.p12 / .pfx) container bytes. */
  pkcs12_b64: string;
  /** Container passphrase. Empty string is allowed for password-less files. */
  passphrase: string;
  issuer_name?: string;
}

export interface PkiImportCertRequest {
  mount: string;
  certificate: string;
  source?: string;
}

export interface PkiImportCertResult {
  serial_number: string;
  not_after: number;
  is_orphaned: boolean;
  source: string;
}

export interface PkiRevokeResult {
  revocation_time: number;
  serial_number: string;
  issuer_id: string;
}

export interface PkiCaResult {
  certificate: string;
  issuer_id: string;
  issuer_name: string;
}

export interface PkiCrlResult {
  crl: string;
  issuer_id: string;
}

export interface PkiRotateCrlResult {
  crl: string;
  crl_number: number;
  issuer_id: string;
}

export interface PkiTidyRequest {
  mount: string;
  tidy_cert_store?: boolean;
  tidy_revoked_certs?: boolean;
  safety_buffer?: string;
}

export interface PkiTidyResult {
  certs_deleted: number;
  revoked_entries_deleted: number;
  duration_ms: number;
  safety_buffer_seconds: number;
}

export interface PkiTidyStatus {
  last_run_at_unix: number;
  last_run_duration_ms: number;
  certs_deleted: number;
  revoked_entries_deleted: number;
  safety_buffer_seconds: number;
  source: string;
}

export interface PkiAutoTidyConfig {
  enabled: boolean;
  interval: string;
  tidy_cert_store: boolean;
  tidy_revoked_certs: boolean;
  safety_buffer: string;
}

export interface PkiUrlsConfig {
  issuing_certificates: string[];
  crl_distribution_points: string[];
  ocsp_servers: string[];
}

export interface PkiCrlConfig {
  expiry: string;
  disable: boolean;
}

// ── SSH Secret Engine (Phase 4) ─────────────────────────────────

export interface SshMountInfo {
  path: string;
}

export interface SshCaInfo {
  public_key: string;
  algorithm: string;
}

export interface SshGenerateCaRequest {
  mount: string;
  /** `""` / `"ed25519"` → Ed25519 (default), `"mldsa65"` → ML-DSA-65 (requires server `ssh_pqc` build). */
  algorithm?: string;
  /** OpenSSH-format private key to import. Mutually exclusive with `algorithm`. */
  private_key?: string;
}

export interface SshRoleConfig {
  key_type: string;
  algorithm_signer: string;
  cert_type: string;
  allowed_users: string;
  default_user: string;
  allowed_extensions: string;
  default_extensions: Record<string, string>;
  allowed_critical_options: string;
  default_critical_options: Record<string, string>;
  ttl: string;
  max_ttl: string;
  not_before_duration: string;
  key_id_format: string;
  cidr_list: string;
  exclude_cidr_list: string;
  port: number;
  pqc_only: boolean;
  require_target_host: boolean;
  allowed_hosts: string;
}

export interface SshSignRequest {
  mount: string;
  role: string;
  public_key: string;
  valid_principals?: string;
  ttl?: string;
  cert_type?: string;
  key_id?: string;
  target_host?: string;
}

export interface SshSignResult {
  signed_key: string;
  serial_number: string;
  algorithm: string;
}

export interface SshCredsRequest {
  mount: string;
  role: string;
  ip: string;
  username?: string;
  ttl?: string;
}

export interface SshCredsResult {
  key: string;
  key_type: string;
  username: string;
  ip: string;
  port: number;
  ttl: number;
}

export interface SshLookupRequest {
  mount: string;
  ip: string;
  username?: string;
}

export interface SshLookupResult {
  roles: string[];
}

// ── TOTP Secret Engine (Phase 4) ────────────────────────────────

export interface TotpMountInfo {
  path: string;
}

export interface TotpKeyInfo {
  generate: boolean;
  issuer: string;
  account_name: string;
  algorithm: string;
  digits: number;
  period: number;
  skew: number;
  replay_check: boolean;
}

export interface TotpCreateKeyRequest {
  mount: string;
  name: string;
  /** True = engine generates the seed; false = operator imports `key` or `url`. */
  generate: boolean;
  issuer?: string;
  account_name?: string;
  /** SHA1 (default) | SHA256 | SHA512. */
  algorithm?: string;
  /** 6 (default) or 8. */
  digits?: number;
  period?: number;
  skew?: number;
  /** Generate mode: random seed size in bytes (default 20). */
  key_size?: number;
  /** Pixel size of the returned PNG QR. 0 disables PNG rendering. */
  qr_size?: number;
  /** Generate mode: include the seed in the create response (default true). */
  exported?: boolean;
  /** Refuse a second validation of the same step+code (default true). */
  replay_check?: boolean;
  /** Provider mode: base32-encoded seed. Mutually exclusive with `url`. */
  key?: string;
  /** Provider mode: full `otpauth://` URL. Mutually exclusive with `key`. */
  url?: string;
}

export interface TotpCreateKeyResult {
  name: string;
  generate: boolean;
  /** Base32 seed — present only on a generate-mode + exported create. */
  key: string;
  /** `otpauth://` URL — present only on a generate-mode + exported create. */
  url: string;
  /** Base64 PNG. Empty when `qr_size = 0` or in provider mode. */
  barcode: string;
}

export interface TotpCodeResult {
  code: string;
}

export interface TotpValidateResult {
  valid: boolean;
}

// ── OpenLDAP / AD password-rotation engine (Phase 4) ────────────

export interface LdapMountInfo {
  path: string;
}

export interface LdapConfigInfo {
  url: string;
  binddn: string;
  userdn: string;
  /** `openldap` | `active_directory` */
  directory_type: string;
  password_policy: string;
  request_timeout: number;
  starttls: boolean;
  /** `tls12` | `tls13` */
  tls_min_version: string;
  insecure_tls: boolean;
  userattr: string;
  /** Always empty on read — bindpass is redacted server-side. */
  bindpass: string;
}

export interface LdapWriteConfigRequest {
  mount: string;
  url: string;
  binddn: string;
  /** Empty preserves the previous value. Set to a non-empty string to rotate. */
  bindpass?: string;
  userdn?: string;
  /** `openldap` | `active_directory` */
  directory_type?: string;
  password_policy?: string;
  request_timeout?: number;
  starttls?: boolean;
  /** `tls12` | `tls13` */
  tls_min_version?: string;
  insecure_tls?: boolean;
  /** Required true alongside `insecure_tls = true`. */
  acknowledge_insecure_tls?: boolean;
  userattr?: string;
}

export interface LdapStaticRole {
  dn: string;
  username: string;
  /** Auto-rotation cadence in seconds. 0 = manual rotation only. */
  rotation_period: number;
  password_policy: string;
}

export interface LdapStaticCred {
  username: string;
  dn: string;
  password: string;
  last_vault_rotation_unix: number;
  /** Seconds until next auto-rotation. `null` for manual-only roles. */
  ttl_secs: number | null;
}

export interface LdapRotateRoleResult {
  username: string;
  dn: string;
  password: string;
  last_vault_rotation_unix: number;
}

export interface LdapLibrarySet {
  service_account_names: string[];
  ttl: number;
  max_ttl: number;
  disable_check_in_enforcement: boolean;
  /** Phase 5 affinity window in seconds. 0 = affinity off (default). */
  affinity_ttl: number;
}

export interface LdapCheckOutResult {
  service_account_name: string;
  password: string;
  lease_id: string;
  ttl_secs: number;
}

export interface LdapLibraryStatusEntry {
  account: string;
  lease_id: string;
  expires_at_unix: number;
}

export interface LdapLibraryStatus {
  checked_out: LdapLibraryStatusEntry[];
  available: string[];
}

// ── Cert-Lifecycle module (Phases L5–L7) ─────────────────────────

export interface CertLifecycleMountInfo {
  path: string;
  mount_type: string;
}

export type CertLifecycleKind = "file" | "http-push";
export type CertLifecycleKeyPolicy = "rotate" | "reuse" | "agent-generates";

export interface CertLifecycleTarget {
  name: string;
  kind: CertLifecycleKind;
  /** For `file`: absolute directory path. For `http-push`: http(s) URL. */
  address: string;
  /** PKI mount the renewer dispatches issuance into. Default `pki`. */
  pki_mount: string;
  role_ref: string;
  common_name: string;
  alt_names: string[];
  ip_sans: string[];
  /** Optional duration string (e.g. `720h`). Empty = role default. */
  ttl: string;
  key_policy: CertLifecycleKeyPolicy;
  /** Required when `key_policy = "reuse"`. */
  key_ref: string;
  /** Lead time before NotAfter at which the L6 scheduler renews. */
  renew_before: string;
  created_at: number;
}

export interface CertLifecycleState {
  name: string;
  current_serial: string;
  current_not_after: number;
  last_renewal: number;
  last_attempt: number;
  last_error: string;
  next_attempt: number;
  failure_count: number;
}

export interface CertLifecycleRenewResult {
  name: string;
  serial_number: string;
  not_after: number;
  delivered_to: string;
  delivery_kind: string;
  delivery_note: string;
}

export interface CertLifecycleSchedulerConfig {
  enabled: boolean;
  tick_interval_seconds: number;
  /** Write-only: present in request bodies, never echoed by reads. */
  client_token: string;
  /** Read-side flag from the engine indicating whether a token is set. */
  client_token_set: boolean;
  base_backoff_seconds: number;
  max_backoff_seconds: number;
}

// ── MCP Access (features/mcp-access.md) ─────────────────────────────────────

export interface McpMachineWaiver {
  reason: string;
  granted_by: string;
  granted_at: number;
  expires_at: number;
}

export interface McpApp {
  name: string;
  approle_role: string;
  entity_id: string;
  description: string;
  tool_allowlist: string[];
  path_scope: string[];
  reveal_allowed: boolean;
  destructive_allowed: boolean;
  ttl_secs: number;
  machine_waiver: McpMachineWaiver | null;
  created_at: number;
  updated_at: number;
}

export interface McpToken {
  accessor: string;
  /** "app" or "pairing". */
  kind: string;
  /** The app name, or `pairing_<id>` for a local pairing. */
  app: string;
  client_name: string;
  client_version: string;
  issued_at: number;
  expires_at: number;
}

export interface McpConfig {
  default_ttl_secs: number;
  max_ttl_secs: number;
  waiver_max_days: number;
  catalogue_pin: string | null;
  brokered_sessions_enabled: boolean;
  /** Runtime list; null defers to the server config, then the built-in default. */
  brokered_sessions_allowed_target_cidrs: string[] | null;
  brokered_sessions_effective_target_cidrs: string[];
  /** "runtime" | "hcl" | "default". */
  brokered_sessions_target_cidrs_source: string;
  brokered_sessions_server_enabled: boolean;
  brokered_sessions_server_protocols: string[];
  brokered_sessions_always_denied: string[];
}

export interface McpCatalogueTool {
  name: string;
  description: string;
  /** "read" | "reveal" | "write" | "write+reveal". */
  kind: string;
}

export interface McpCatalogue {
  hash: string;
  tools: McpCatalogueTool[];
}

/** The AI-assistant server this app hosts (Settings → AI Assistants). */
export interface McpServerStatus {
  /** This platform can host it (Unix domain sockets). */
  supported: boolean;
  /** Saved switch: serve whenever a (non-root) session is unlocked. */
  enabled: boolean;
  running: boolean;
  socket_path: string | null;
  started_at: number | null;
  /** Why it last stopped or failed to start. Never carries a token. */
  last_error: string | null;
}

/** How an assistant is pointed at this app. No secret in any of it. */
export interface McpClientSetup {
  binary_path: string;
  socket_path: string;
  claude_code_command: string;
  claude_desktop_config: string;
}

/** A local client asking to be paired, shown in the consent dialog. */
export interface McpPairingPrompt {
  kind: "pairing";
  id: string;
  client_name: string;
  client_version: string;
  transport: string;
  peer_uid: number | null;
  /** The kernel confirmed it runs as the same OS user as this app. */
  same_user: boolean;
  /** The vault this session is signed in to (remote address, or local). */
  vault: string;
  /**
   * The namespace this client's tokens will be bound to unless the operator
   * narrows them: the session's own (`""` = root). Absent when the host could
   * not read it (features/mcp-namespace-selection.md).
   */
  namespace?: string | null;
  deadline_unix_ms: number;
  default_tools: string[];
  default_ttl_secs: number;
  max_ttl_secs: number;
}

/**
 * A brokered-session call, field by field (features/mcp-brokered-sessions.md
 * §9). The host escapes every string: a character that could hide or
 * disguise text arrives as `\u{XXXX}`, never as itself.
 */
export interface McpSessionPrompt {
  resource: string;
  profile: string;
  protocol: string;
  /** The exact command; line breaks kept. Empty for a web fetch. */
  command: string;
  /** Bytes of the command as it will run. */
  command_bytes: number;
  /** Web fetch only: `GET` or `HEAD`. */
  method?: string | null;
  /** Web fetch only: the origin-relative path with its query, whole. */
  path?: string | null;
  /** Web fetch only: bytes of the path as it will be requested. */
  path_bytes?: number | null;
  timeout_secs: number | null;
}

/** The profile requires the operator's MFA: the factors the dialog may offer. */
export interface McpMfaPrompt {
  methods: string[];
}

/** A paired client's call that needs the operator's yes. */
export interface McpConfirmPrompt {
  kind: "confirm";
  id: string;
  client_name: string;
  tool: string;
  tool_description: string;
  /** What the call touches (mount, path, key…), never a value it carries. */
  summary: string;
  reveals: boolean;
  destructive: boolean;
  deadline_unix_ms: number;
  /**
   * The namespace the call runs in: where the vault bound the pairing's token,
   * from its exchange answer (`""` = root). Absent when the vault did not say.
   */
  namespace?: string | null;
  /** Present for a brokered-session call; its confirmation is mandatory. */
  session?: McpSessionPrompt | null;
  /** Present when the profile requires the operator's MFA. */
  mfa?: McpMfaPrompt | null;
}

export type McpPrompt = McpPairingPrompt | McpConfirmPrompt;

/** The scope an operator grants when approving a pairing. */
export interface McpGrantInput {
  tool_allowlist: string[];
  path_scope: string[];
  reveal_allowed: boolean;
  destructive_allowed: boolean;
  confirm_reveal: boolean;
  confirm_destructive: boolean;
  /** May open brokered sessions; every such call is confirmed, always. */
  connect_allowed: boolean;
  ttl_secs: number;
  /**
   * Narrow this pairing's tokens to a descendant of the session's namespace.
   * Sent only when the operator chose one; the vault validates it.
   */
  namespace?: string | null;
}

/** The factor proved in a session confirmation. The host verifies it and
 *  keeps the resulting ticket; the window is told only whether it worked. */
export type McpMfaAnswer = { method: "totp"; code: string } | { method: "fido2" };

export type McpPromptAnswer =
  | { kind: "pairing"; approved: boolean; grant?: McpGrantInput }
  | {
      kind: "confirm";
      allow: boolean;
      mfa?: McpMfaAnswer;
      /** Approve and skip the dialog for this server for 10 minutes. Ignored on an MFA-gated profile. */
      remember?: boolean;
    };

/** A client the operator approved on this workstation. Carries no secret. */
export interface McpPairing {
  id: string;
  client_name: string;
  client_version: string;
  transport: string;
  peer_uid: number | null;
  tool_allowlist: string[];
  path_scope: string[];
  reveal_allowed: boolean;
  destructive_allowed: boolean;
  confirm_reveal: boolean;
  confirm_destructive: boolean;
  ttl_secs: number;
  approved_at: number;
  expires_at: number | null;
  last_used_at: number;
  expired: boolean;
  /** The namespace the operator narrowed this pairing to; absent: it follows the sign-in. */
  namespace?: string | null;
  /** Where its live token is bound, from the vault's answer (`""` = root); absent: no live token. */
  token_namespace?: string | null;
  /** May open brokered sessions (SSH/web), each confirmed by you. */
  connect_allowed?: boolean;
  /**
   * The vault this pairing was approved for (its MCP identity, T548). Used only
   * with that vault. `null`/absent: approved before pairings were bound — never
   * used until re-bound to a vault or revoked.
   */
  vault_id?: string | null;
}

// Permission validator (T573, features/permission-validator.md): the
// `v2/sys/permission-report` shapes. Every verdict is computed server-side.

/** `GET sys/permission-report`: the pickers' inputs. */
export interface PermissionReportOptions {
  user_mounts: string[];
  /** AppRole mounts (`approle/`), for the AppRole subject. */
  approle_mounts: string[];
  /** OIDC and SAML mounts, for the SSO subject. */
  sso_mounts: { path: string; type: "oidc" | "saml" }[];
  machine_mounts: string[];
  /** False when no FerroGate mount exists: the page hides the machine picker. */
  machine_auth_available: boolean;
}

/** `user` (the user's own session), `machine` (the machine alone),
 *  `effective` (the combined machine+user session) or `approle` (the session
 *  an AppRole login of the role gets) or `sso` (the session an OIDC/SAML login
 *  of the principal gets). */
export type PermissionProfileName = "user" | "machine" | "effective" | "approle" | "sso";

export interface PermissionRule {
  /** The rule as written, with its trailing `*` when it has one. */
  path: string;
  kind: "exact" | "prefix" | "segment_wildcard" | "none";
  capabilities: string[];
  policies: string[];
  /** `groups = [...]` / `scopes = [...]`: applies only when its gate passes. */
  qualifier: string | null;
}

/** A sharing rule reaching under a mount, as the report lists it. */
export interface PermissionMountSharingRule {
  name: string;
  /** Namespace the rule was written in (`""` = root). */
  namespace: string;
  path: string;
  share: SharingEffect;
}

export interface PermissionMountResult {
  /** False when the session cannot reach this mount at all. */
  reachable: boolean;
  /** The verdict on the mount path itself, ungated rules only (`["deny"]` when nothing grants). */
  capabilities: string[];
  /**
   * Held only through a share- or group-scoped rule (e.g. `default`'s
   * `resources/*` with `scopes = ["shared"]`): usable per target, not blanket.
   */
  conditional_capabilities?: string[];
  /** Whether the mount is listed for the session (has access below it). */
  visible: boolean;
  /** What some ungated rule under the mount grants. A summary, not a verdict. */
  granted_below: string[];
  /** A `groups`/`scopes`-qualified rule applies under the mount. */
  conditional: boolean;
  /**
   * How the session may share objects at the mount path (T588): `unrestricted`
   * (root, or `admin`), `refused` (a `deny` sharing rule covers the whole mount,
   * T591), `delegated` (`share`: objects it does not own too), `owner_only`
   * (its own objects) or `none` (mount unreachable).
   */
  sharing?: "unrestricted" | "refused" | "delegated" | "owner_only" | "none";
  /**
   * A `deny` sharing rule reaches under the mount (T591). Derived from the
   * sharing rules, not from ACLs: the per-profile ACL no longer carries it.
   */
  unsharable_below?: boolean;
  /** Sharing rules reaching under the mount (T591). */
  sharing_rules?: PermissionMountSharingRule[];
  rules: PermissionRule[];
}

export interface PermissionMountRow {
  path: string;
  qualified_path: string;
  kind: "secret" | "auth";
  type: string;
  /** Header-scoped (sys/, auth/, identity/, ...): reachable from any binding. */
  global: boolean;
  results: Partial<Record<PermissionProfileName, PermissionMountResult>>;
}

export interface PermissionNamespaceProfile {
  operable: boolean;
  via: "binding" | "child_visible" | "assignment" | "root_policy" | "not_operable" | "login_refused";
  evaluated_policies: string[];
  missing_policies: string[];
}

export interface PermissionNamespaceRow {
  path: string;
  profiles: Partial<Record<PermissionProfileName, PermissionNamespaceProfile>>;
  mounts: PermissionMountRow[];
}

export interface PermissionProfile {
  name: PermissionProfileName;
  policies: string[];
  binding_namespace: string;
  child_visible: boolean;
  /** Why no login would mint this session; it then reaches nothing. */
  refused: string | null;
}

export interface PermissionReport {
  scope_namespace: string;
  machine_auth_available: boolean;
  subject: {
    /** Present for a userpass report. */
    user?: {
      mount: string;
      username: string;
      login_namespace: string;
      entity_id: string | null;
      disabled: boolean;
      locked: boolean;
      direct_policies: string[];
      group_policies: string[];
      token_policies: string[];
    };
    machine?: {
      mount: string;
      id: string;
      spiffe_id: string;
      status: string;
      require_user_token: boolean;
      approved_policies: string[];
    } | null;
    /** Present for an AppRole report. */
    approle?: {
      mount: string;
      role_name: string;
      login_namespace: string;
      entity_id: string | null;
      direct_policies: string[];
      group_policies: string[];
      token_policies: string[];
      bypass_machine_binding: boolean;
      bound_machines: number;
    };
    /** Present for an SSO (OIDC/SAML) report. */
    sso?: {
      mount: string;
      auth_method: "oidc" | "saml";
      username: string;
      role_name: string;
      login_namespace: string;
      entity_id: string | null;
      /** False until the principal's first login: no assigned policies apply. */
      has_directory_record: boolean;
      role_policies: string[];
      assigned_policies: string[];
      token_policies: string[];
    };
  };
  profiles: PermissionProfile[];
  warnings: string[];
  namespaces: PermissionNamespaceRow[];
  /** One per requested `share_paths` entry (T591). Absent when none was asked. */
  share_checks?: PermissionShareCheck[];
  /** Existing shares a lock or sharing rule would refuse now (T591). */
  share_violations?: PermissionShareViolation[];
  /** True when `share_violations` was cut at the server's row limit (500). */
  share_violations_truncated?: boolean;
}

/** Per-profile verdict of one sharing check: who may share the path. */
export interface PermissionShareProfileVerdict {
  may_share: boolean;
  /** `root`, `admin`, `share`, `owner_only` or `none`. */
  via: string;
}

/** `share_checks` row of the permission report (T591). */
export interface PermissionShareCheck {
  path: string;
  shareable: SharingShareable;
  refused_by: SharingRefusedBy | null;
  rules: SharingRuleRef[];
  ceiling: SharingCeiling | null;
  locked?: boolean;
  profiles?: Partial<Record<PermissionProfileName, PermissionShareProfileVerdict>>;
}

/** `share_violations` row of the permission report (T591). */
export interface PermissionShareViolation {
  target_kind: string;
  target_path: string;
  grantee: string;
  /** `locked`, `rule-deny` or `rule-restrict`. */
  violation: string;
  rule?: string;
  detail?: string;
}

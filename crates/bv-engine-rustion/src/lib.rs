//! Rustion integration module.
//!
//! Delegates Resource Connect sessions through one or more
//! [Rustion](https://github.com/ffquintella/Rustion) PQC bastions.
//! BastionVault remains the source of truth for identity, credentials,
//! and authorization; Rustion handles transport + recording.
//!
//! See `features/rustion-integration.md` for the full design. This
//! module ships **Phase 1**: the target registry, the health-state
//! machine, the master-cert configuration slot, the audit event
//! taxonomy, and the HTTP route surface they sit behind. The
//! background pinger (real probe), envelope crate, dispatcher,
//! session lifecycle, and policy ladder land in later phases.

// The substrate, under the names this engine already spells it by. Private:
// `crate::errors::RvError` and `crate::logical::Path` keep resolving inside
// the crate, and none of it leaks into the public API, so the extraction
// stayed a file move rather than an import rewrite.
// See roadmaps/workspace-decomposition.md § Phase 3.
use bv_context as context;
use bv_errors as errors;
use bv_kernel_api as kernel_api;
use bv_logical as logical;
use bv_storage as storage;

// The eight backend-definition macros are `#[macro_export]`ed by `bv-logical`,
// which places them at *that* crate's root; the call sites import them as
// `crate::new_path` and friends. The `_internal` halves are the recursive arms
// the public macros expand into, so they must travel with them.
pub use bv_errors::{bv_error_response, bv_error_response_status, bv_error_string};
pub use bv_logical::{
    new_fields, new_fields_internal, new_logical_backend, new_logical_backend_internal, new_path, new_path_internal,
    new_secret, new_secret_internal,
};

use std::{any::Any, collections::HashMap, sync::Arc, time::Duration};

use arc_swap::ArcSwap;
use derive_more::Deref;
use serde_json::{Map, Value};

use crate::{
    context::Context,
    errors::RvError,
    logical::{
        secret::Secret, Backend, Field, FieldType, LogicalBackend, Operation, Path, PathOperation, Request, Response,
    },
};
use bv_kernel_api::{Module, VaultCtx};

pub mod attest_timer;
pub mod audit;
pub mod blob_cache;
pub mod config;
pub mod dispatcher;
pub mod enrolment;
pub mod envelope;
pub mod health;
pub mod http;
pub mod keystroke_index;
pub mod listeners;
pub mod master;
pub mod policy;
pub mod poller;
pub mod probe;
mod provider_source;
pub mod rdp_keystrokes;
pub mod recordings;
pub mod telemetry;

fn read_string_list(req: &Request, key: &str) -> Vec<String> {
    match req.get_data(key) {
        Ok(Value::Array(arr)) => arr.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        Ok(Value::String(s)) => s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        _ => Vec::new(),
    }
}

fn read_tier_fields(req: &Request) -> policy::PolicyTier {
    let pick = |k: &str| -> Option<String> {
        req.get_data(k).ok().and_then(|v| v.as_str().map(|s| s.to_string())).filter(|s| !s.is_empty())
    };
    let transport = pick("transport").and_then(|s| match s.as_str() {
        "direct" => Some(policy::Transport::Direct),
        "rustion-preferred" => Some(policy::Transport::RustionPreferred),
        "rustion-required" => Some(policy::Transport::RustionRequired),
        _ => None,
    });
    let recording = pick("recording").and_then(|s| match s.as_str() {
        "off" => Some(policy::Recording::Off),
        "input-redacted" => Some(policy::Recording::InputRedacted),
        "always" => Some(policy::Recording::Always),
        _ => None,
    });
    let bastion_group = pick("bastion_group");
    let lock = req.get_data("lock").ok().and_then(|v| v.as_bool()).unwrap_or(false);
    policy::PolicyTier {
        transport,
        bastions: read_string_list(req, "bastions"),
        bastion_group,
        recording,
        // Set by `apply_clipboard_fields`, which needs the stored tier.
        clipboard: None,
        clipboard_files: None,
        lock,
    }
}

/// Parse one clipboard knob's raw request value.
///
/// - `None` (the key is absent) → `stored`, unchanged. A client that
///   predates the knob — an older GUI or CLI rewriting the tier for its
///   transport fields — must not silently erase an administrator's
///   clipboard pin, and every tier write here is otherwise a full replace.
/// - `""` → cleared (the knob falls through to less specific tiers).
/// - one of the four canonical directions → set.
/// - anything else, including a non-string → refused with 400. A typo
///   never resolves to a default in either direction.
fn parse_clipboard_knob(
    key: &str,
    raw: Option<&Value>,
    stored: Option<policy::ClipboardPolicy>,
) -> Result<Option<policy::ClipboardPolicy>, RvError> {
    let Some(raw) = raw else {
        return Ok(stored);
    };
    let Some(s) = raw.as_str() else {
        return Err(bv_error_response_status!(
            400,
            &format!(
                "`{key}` must be a string: off | host-to-session | session-to-host | bidirectional, or \"\" to clear"
            )
        ));
    };
    if s.trim().is_empty() {
        return Ok(None);
    }
    policy::ClipboardPolicy::parse(s).map(Some).ok_or_else(|| {
        bv_error_response_status!(
            400,
            &format!(
                "unknown `{key}` value `{}` (expected one of: off, host-to-session, session-to-host, bidirectional)",
                s.trim()
            )
        )
    })
}

/// Fill `tier.clipboard` / `tier.clipboard_files` from the request, keeping
/// what `stored` holds for a key the request leaves out. See
/// [`parse_clipboard_knob`].
fn apply_clipboard_fields(
    req: &Request,
    tier: &mut policy::PolicyTier,
    stored: Option<&policy::PolicyTier>,
) -> Result<(), RvError> {
    for key in ["clipboard", "clipboard_files"] {
        let raw = match req.get_data(key) {
            Ok(v) => Some(v),
            Err(RvError::ErrRequestFieldNotFound) | Err(RvError::ErrRequestNoData) => None,
            Err(_) => {
                return Err(bv_error_response_status!(400, &format!("`{key}` must be a string")));
            }
        };
        let (slot, kept) = match key {
            "clipboard" => (&mut tier.clipboard, stored.and_then(|t| t.clipboard)),
            _ => (&mut tier.clipboard_files, stored.and_then(|t| t.clipboard_files)),
        };
        *slot = parse_clipboard_knob(key, raw.as_ref(), kept)?;
    }
    Ok(())
}

fn group_to_map(g: &policy::BastionGroup) -> Map<String, Value> {
    serde_json::to_value(g).ok().and_then(|v| v.as_object().cloned()).unwrap_or_default()
}

fn tier_doc_to_map(
    tier: &policy::PolicyTier,
    name: Option<&str>,
    priority: Option<i32>,
    updated_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Map<String, Value> {
    let mut m = Map::new();
    if let Some(t) = tier.transport {
        m.insert("transport".into(), Value::String(t.as_str().into()));
    }
    m.insert("bastions".into(), Value::Array(tier.bastions.iter().map(|s| Value::String(s.clone())).collect()));
    if let Some(ref g) = tier.bastion_group {
        m.insert("bastion_group".into(), Value::String(g.clone()));
    }
    if let Some(r) = tier.recording {
        m.insert("recording".into(), Value::String(r.as_str().into()));
    }
    if let Some(c) = tier.clipboard {
        m.insert("clipboard".into(), Value::String(c.as_str().into()));
    }
    if let Some(c) = tier.clipboard_files {
        m.insert("clipboard_files".into(), Value::String(c.as_str().into()));
    }
    m.insert("lock".into(), Value::Bool(tier.lock));
    if let Some(n) = name {
        m.insert("name".into(), Value::String(n.to_string()));
    }
    if let Some(p) = priority {
        m.insert("priority".into(), Value::Number(p.into()));
    }
    if let Some(t) = updated_at {
        m.insert("updated_at".into(), Value::String(t.to_rfc3339()));
    }
    m
}
pub mod session;
pub mod sql_relay;
pub mod store;
pub mod webhook_verify;

pub use config::{HealthStatus, HybridPubKey, RustionTarget, RustionTargetHealth, RustionTargetInput};
pub use health::{apply_probe, ProbeOutcome, FAILURE_THRESHOLD};
pub use master::{MasterConfig, MasterPubKeyExport, MasterStore};
pub use probe::{probe_target_now, run_probe_pass, start_pinger, PROBE_AUTHORITY, PROBE_TIMEOUT, TICK_INTERVAL};
pub use store::RustionStore;

static RUSTION_BACKEND_HELP: &str = r#"
The rustion backend manages the registry of enrolled Rustion bastion
instances, their health, and the master signing-cert configuration
used to authenticate session-grant envelopes. Resource Connect uses
this registry to mediate SSH / RDP sessions through one or more PQC
bastions instead of opening direct connections from the GUI host.
"#;

/// The engine's five late-bound stores, in one shareable handle.
///
/// Created empty at module construction and filled in `Module::init`, at
/// unseal. Everything that needs them holds an `Arc<RustionStores>`: the
/// module, the logical backend (built before the stores exist), and the four
/// detached background tasks.
///
/// This replaced ten `get_module::<RustionModule>("rustion")` lookups — the
/// engine asking the module manager for *itself*, by name, then downcasting,
/// on every request handler and every poller tick. The lookup was never about
/// finding the module; it was about the handle having to be late. Sharing the
/// slots keeps the lateness and drops the lookup, the downcast, and the
/// engine's dependency on `ModuleManager`.
#[derive(Default)]
pub struct RustionStores {
    pub store: ArcSwap<Option<Arc<RustionStore>>>,
    pub master: ArcSwap<Option<Arc<MasterStore>>>,
    pub recordings: ArcSwap<Option<Arc<recordings::RecordingsStore>>>,
    /// Phase 8.6 — the cold keystroke-transcript store. Separate from
    /// `recordings` because a transcript must not sit in the store the
    /// Recordings list reads end to end.
    pub keystrokes: ArcSwap<Option<Arc<keystroke_index::KeystrokeIndexStore>>>,
    pub policy: ArcSwap<Option<Arc<policy::PolicyStore>>>,
    pub telemetry: ArcSwap<Option<Arc<telemetry::TelemetryCache>>>,
    /// Read-through cache of recording artifacts, so a chunked
    /// playback costs one fetch from the bastion instead of one per
    /// chunk. Not late-bound like the stores above — it holds no
    /// storage handle — but it *is* cleared on seal, because it holds
    /// recording plaintext. See `blob_cache`.
    pub blobs: Arc<blob_cache::BlobCache>,
}

impl RustionStores {
    pub fn store(&self) -> Option<Arc<RustionStore>> {
        self.store.load().as_ref().clone()
    }

    pub fn master(&self) -> Option<Arc<MasterStore>> {
        self.master.load().as_ref().clone()
    }

    pub fn recordings(&self) -> Option<Arc<recordings::RecordingsStore>> {
        self.recordings.load().as_ref().clone()
    }

    pub fn keystrokes(&self) -> Option<Arc<keystroke_index::KeystrokeIndexStore>> {
        self.keystrokes.load().as_ref().clone()
    }

    pub fn policy(&self) -> Option<Arc<policy::PolicyStore>> {
        self.policy.load().as_ref().clone()
    }

    pub fn telemetry(&self) -> Option<Arc<telemetry::TelemetryCache>> {
        self.telemetry.load().as_ref().clone()
    }

    pub fn blobs(&self) -> Arc<blob_cache::BlobCache> {
        self.blobs.clone()
    }

    /// Drop every store. Called on seal.
    pub fn clear(&self) {
        self.store.store(Arc::new(None));
        self.master.store(Arc::new(None));
        self.recordings.store(Arc::new(None));
        self.keystrokes.store(Arc::new(None));
        self.policy.store(Arc::new(None));
        self.telemetry.store(Arc::new(None));
        // Recording plaintext must not survive a seal.
        self.blobs.clear();
    }
}

pub struct RustionModule {
    pub name: String,
    pub core: Arc<dyn VaultCtx>,
    pub stores: Arc<RustionStores>,
}

pub struct RustionBackendInner {
    pub core: Arc<dyn VaultCtx>,
    pub stores: Arc<RustionStores>,
}

/// Output of [`RustionBackendInner::mint_brokered_ssh_cert`]: the
/// base64 ephemeral private key (sealed into the envelope's
/// `credential.material`), the signed OpenSSH certificate text (sealed
/// into `credential.extra["cert"]`), and the cert serial (stamped on
/// the `session.open` audit so the session joins the `ssh/sign`
/// issuance row).
struct MintedSshCert {
    private_key_b64: String,
    certificate: String,
    serial: String,
}

#[derive(Deref)]
pub struct RustionBackend {
    #[deref]
    pub inner: Arc<RustionBackendInner>,
}

impl RustionBackend {
    pub fn new(core: Arc<dyn VaultCtx>, stores: Arc<RustionStores>) -> Self {
        Self { inner: Arc::new(RustionBackendInner { core, stores }) }
    }

    pub fn new_backend(&self) -> LogicalBackend {
        let h_targets_list = self.inner.clone();
        let h_targets_create = self.inner.clone();
        let h_target_read = self.inner.clone();
        let h_target_write = self.inner.clone();
        let h_target_delete = self.inner.clone();
        let h_health_all = self.inner.clone();
        let h_probe_all = self.inner.clone();
        let h_probe_one = self.inner.clone();
        let h_master_read = self.inner.clone();
        let h_master_write = self.inner.clone();
        let h_master_pubkey = self.inner.clone();
        let h_master_issue = self.inner.clone();
        let h_master_rotate = self.inner.clone();
        let h_session_open = self.inner.clone();
        let h_session_open_v2 = self.inner.clone();
        let h_sql_relay_status = self.inner.clone();
        let h_deployment_id = self.inner.clone();
        let h_session_renew = self.inner.clone();
        let h_session_kill = self.inner.clone();
        let h_authority_attest = self.inner.clone();
        let h_target_deenrol = self.inner.clone();
        let h_recordings_list = self.inner.clone();
        let h_recording_read = self.inner.clone();
        let h_recording_pull = self.inner.clone();
        let h_recordings_reconcile = self.inner.clone();
        let h_recording_blob = self.inner.clone();
        let h_recording_blob_chunk = self.inner.clone();
        let h_recording_replay_log = self.inner.clone();
        let h_recording_keystrokes = self.inner.clone();
        let h_keystrokes_index = self.inner.clone();
        let h_keystroke_search = self.inner.clone();
        let h_policy_global_read = self.inner.clone();
        let h_policy_global_write = self.inner.clone();
        let h_bastion_groups_list = self.inner.clone();
        let h_bastion_groups_create = self.inner.clone();
        let h_bastion_group_read = self.inner.clone();
        let h_bastion_group_update = self.inner.clone();
        let h_bastion_group_delete = self.inner.clone();
        let h_policy_type_read = self.inner.clone();
        let h_policy_type_write = self.inner.clone();
        let h_policy_type_delete = self.inner.clone();
        let h_policy_ag_read = self.inner.clone();
        let h_policy_ag_write = self.inner.clone();
        let h_policy_res_read = self.inner.clone();
        let h_policy_res_write = self.inner.clone();
        let h_policy_force_rustion = self.inner.clone();
        let h_policy_effective = self.inner.clone();
        let h_dispatcher_preview = self.inner.clone();
        let h_target_listeners_refresh = self.inner.clone();
        let h_telemetry_all = self.inner.clone();
        let h_telemetry_poll = self.inner.clone();
        let h_noop1 = self.inner.clone();
        let h_noop2 = self.inner.clone();

        let backend = new_logical_backend!({
            paths: [
                {
                    // List + create. List returns target ids only; the
                    // GUI / CLI follow up with reads when it wants the
                    // full record. Create accepts the input payload as
                    // JSON body on a POST.
                    pattern: r"targets/?$",
                    fields: {
                        "name": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Operator-visible name. Unique per deployment."
                        },
                        "endpoint": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Control-plane endpoint, `host:port`. TLS-only."
                        },
                        "public_key_ed25519": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Base64 SPKI of the Ed25519 half of the Rustion identity keypair."
                        },
                        "public_key_mldsa65": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Base64 raw FIPS 204 ML-DSA-65 public key."
                        },
                        "kem_public_key": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Base64 raw FIPS 203 ML-KEM-768 public key — used to encrypt session-grant envelopes to this Rustion instance."
                        },
                        "description": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Free-form description shown in the GUI."
                        },
                        "tags": {
                            field_type: FieldType::CommaStringSlice,
                            required: false,
                            description: "Operator-set tags, e.g. `region=eu-west-1`."
                        },
                        "enabled": {
                            field_type: FieldType::Bool,
                            default: true,
                            description: "When false, the dispatcher skips this target regardless of health."
                        },
                        "default_recording_dir": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Optional: relative directory under the Rustion recordings root for diagnostics."
                        },
                        "tls_pinned_cert_pem": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Optional PEM-encoded leaf TLS certificate to pin for outbound HTTPS to this Rustion. When set, BV trusts only this cert and skips hostname matching — lets the probe tolerate self-signed certs (lab / pre-prod) without weakening trust on production targets behind a real PKI."
                        }
                    },
                    operations: [
                        {op: Operation::List, handler: h_targets_list.handle_targets_list},
                        {op: Operation::Write, handler: h_targets_create.handle_target_create}
                    ],
                    help: "List enrolled Rustion targets, or POST a fresh enrolment."
                },
                // NOTE on ordering — the route resolver matches patterns
                // in registration order, so the literal-name routes
                // (`targets/health`, `targets/probe`) MUST be registered
                // before the `targets/(?P<id>…)$` catch-all. Otherwise
                // the catch-all eats them as id="health" / id="probe"
                // and the GUI gets `HTTP 404: rustion target 'health'
                // not found` on every refresh.
                {
                    pattern: r"targets/health/?$",
                    operations: [
                        {op: Operation::Read, handler: h_health_all.handle_health_all}
                    ],
                    help: "Cached health for every enrolled target (background-poller view)."
                },
                {
                    // Force a full probe sweep across every enabled
                    // target — same routine the background pinger
                    // runs on its 30s tick, exposed for operators who
                    // just changed an endpoint and want immediate
                    // feedback instead of waiting for the next tick.
                    pattern: r"targets/probe$",
                    operations: [
                        {op: Operation::Write, handler: h_probe_all.handle_probe_all}
                    ],
                    help: "Trigger an immediate health probe sweep across every enabled Rustion target."
                },
                {
                    pattern: r"targets/(?P<id>[A-Za-z0-9_\-]+)$",
                    fields: {
                        "id": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Stable id allocated by the registry."
                        },
                        "name": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Operator-visible name. Unique per deployment."
                        },
                        "endpoint": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Control-plane endpoint, `host:port`."
                        },
                        "public_key_ed25519": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Base64 SPKI of the Ed25519 half."
                        },
                        "public_key_mldsa65": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Base64 raw ML-DSA-65 public key."
                        },
                        "kem_public_key": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Base64 raw FIPS 203 ML-KEM-768 public key — used to encrypt session-grant envelopes to this Rustion instance."
                        },
                        "description": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Free-form description."
                        },
                        "tags": {
                            field_type: FieldType::CommaStringSlice,
                            required: false,
                            description: "Operator-set tags."
                        },
                        "enabled": {
                            field_type: FieldType::Bool,
                            default: true,
                            description: "Soft toggle."
                        },
                        "default_recording_dir": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Optional diagnostic field."
                        },
                        "tls_pinned_cert_pem": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Optional pinned TLS leaf cert (PEM). Empty preserves existing value on update."
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_target_read.handle_target_read},
                        {op: Operation::Write, handler: h_target_write.handle_target_update},
                        {op: Operation::Delete, handler: h_target_delete.handle_target_delete}
                    ],
                    help: "Read, update, or delete one Rustion target."
                },
                {
                    // Per-target probe + read. The Write path probes,
                    // persists the result, then returns the fresh
                    // health record so the GUI's enrolment wizard
                    // can show "test connection" feedback synchronously.
                    pattern: r"targets/(?P<id>[A-Za-z0-9_\-]+)/probe$",
                    fields: {
                        "id": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Target id to probe."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_probe_one.handle_probe_one}
                    ],
                    help: "Probe a single Rustion target and return its fresh health record."
                },
                {
                    // Phase 9.3 — listener-info discovery. Calls
                    // `GET /v1/listeners` on the bastion's control
                    // plane and stores the SSH/RDP proxy dial
                    // coordinates on the target record. Fired
                    // automatically after upsert; can be re-run via
                    // the GUI if the operator changes the bastion's
                    // `ssh_advertise` / `rdp_advertise` config.
                    pattern: r"targets/(?P<id>[A-Za-z0-9_\-]+)/listeners/refresh$",
                    fields: {
                        "id": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Target id whose listener info to refresh."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_target_listeners_refresh.handle_target_listeners_refresh}
                    ],
                    help: "Pull the SSH/RDP listener coords from a Rustion bastion and persist them on the target record (Phase 9.3)."
                },
                {
                    pattern: r"master/config$",
                    fields: {
                        "pki_mount": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "PKI mount the master cert is minted from (e.g. `pki-internal/`)."
                        },
                        "pki_role": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "PKI role under that mount used for the Ed25519 leaf."
                        },
                        "pki_role_pqc": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "PKI role under that mount used for the ML-DSA-65 leaf. Required for issue / rotate."
                        },
                        "issuer_ref": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Issuer ref under the PKI mount. Empty = mount default."
                        },
                        "default_ttl_secs": {
                            field_type: FieldType::Int,
                            default: 0,
                            description: "Default TTL when issuing / rotating. Zero = engine default (5y)."
                        },
                        "rotate_grace_secs": {
                            field_type: FieldType::Int,
                            default: 0,
                            description: "Grace window during which the previous cert is accepted. Zero = default (1d)."
                        },
                        "authority_name": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Authority name this deployment presents to Rustion (`X-Rustion-Authority`, and the record the bastion pins as `authorities/<name>.yaml`). Empty = leave unchanged; defaults to `bastion-vault`. Set a distinct name when a bastion must trust more than one BV deployment — Rustion verifies against exactly one record, looked up by this name."
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_master_read.handle_master_read},
                        {op: Operation::Write, handler: h_master_write.handle_master_write}
                    ],
                    help: "Read or update the master-cert configuration slot."
                },
                {
                    pattern: r"master/pubkey$",
                    operations: [
                        {op: Operation::Read, handler: h_master_pubkey.handle_master_pubkey}
                    ],
                    help: "Export the master pubkey (one-shot enrolment step for Rustion authorities)."
                },
                {
                    pattern: r"master/issue$",
                    operations: [
                        {op: Operation::Write, handler: h_master_issue.handle_master_issue}
                    ],
                    help: "Phase 2 — issue the hybrid Ed25519 + ML-DSA-65 master keypair. Refuses if a master is already issued (use rotate)."
                },
                {
                    pattern: r"master/rotate$",
                    operations: [
                        {op: Operation::Write, handler: h_master_rotate.handle_master_rotate}
                    ],
                    help: "Phase 2 — rotate the master keypair. Archives the current as previous with a grace window so in-flight envelopes remain valid."
                },
                {
                    // GET rustion/deployment-id — Phase 9.1.
                    pattern: r"deployment-id$",
                    operations: [
                        {op: Operation::Read, handler: h_deployment_id.handle_deployment_id}
                    ],
                    help: "Phase 9.1 — Export this BV deployment's stable UUID for enrolment."
                },
                {
                    // POST rustion/session/renew — Phase 5.
                    pattern: r"session/renew$",
                    fields: {
                        "bastion_id": { field_type: FieldType::Str, default: "", description: "Bastion id that opened the session." },
                        "session_id": { field_type: FieldType::Str, default: "", description: "Session id returned by /session/open." },
                        "correlation_id": { field_type: FieldType::Str, default: "", description: "Correlation id from the original /session/open response." },
                        "extend_secs": { field_type: FieldType::Int, default: 1800, description: "Requested renewal duration in seconds." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_session_renew.handle_session_renew}
                    ],
                    help: "Renew a Rustion-mediated session, extending its TTL and consuming one renewal slot."
                },
                {
                    // DELETE rustion/session/kill — Phase 5.
                    pattern: r"session/kill$",
                    fields: {
                        "bastion_id": { field_type: FieldType::Str, default: "", description: "Bastion id that opened the session." },
                        "session_id": { field_type: FieldType::Str, default: "", description: "Session id returned by /session/open." },
                        "correlation_id": { field_type: FieldType::Str, default: "", description: "Correlation id from the original /session/open response." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_session_kill.handle_session_kill}
                    ],
                    help: "Forcibly terminate a Rustion-mediated session."
                },
                {
                    // POST rustion/authority/attest — Phase 9.2. Runs
                    // the re-attestation sweep across every enrolled
                    // bastion (or one if bastion_id is supplied).
                    pattern: r"authority/attest$",
                    fields: {
                        "bastion_id": { field_type: FieldType::Str, default: "", description: "Optional — attest a single bastion. Omit to attest all." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_authority_attest.handle_authority_attest}
                    ],
                    help: "Re-attest BV's deployment id with one or all enrolled bastions."
                },
                {
                    // POST rustion/target/deenrol — Phase 9.2. Sends a
                    // signed `deenrol` envelope to the named bastion
                    // so it can tombstone the authority in lock-step
                    // with the BV-side delete.
                    pattern: r"target/deenrol$",
                    fields: {
                        "bastion_id": { field_type: FieldType::Str, default: "", description: "Bastion id to deenrol." },
                        "reason": { field_type: FieldType::Str, default: "operator-deleted", description: "Human-readable reason recorded in the BV audit row." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_target_deenrol.handle_target_deenrol}
                    ],
                    help: "Send a deenrol envelope to a bastion before deleting the local target record."
                },
                {
                    // POST rustion/session/open — run dispatcher,
                    // build envelope, POST at Rustion, return ticket.
                    pattern: r"session/open$",
                    fields: {
                        "target_host": { field_type: FieldType::Str, default: "", description: "Target SSH/RDP destination host." },
                        "target_port": { field_type: FieldType::Int, default: 22, description: "Target SSH/RDP destination port." },
                        "target_protocol": { field_type: FieldType::Str, default: "ssh", description: "ssh | rdp" },
                        "target_hostkey_pin": { field_type: FieldType::Str, default: "", description: "Optional TOFU host-key fingerprint." },
                        "credential_kind": { field_type: FieldType::Str, default: "", description: "ssh-key | ssh-password | rdp-password | rdp-cert | ..." },
                        "credential_username": { field_type: FieldType::Str, default: "", description: "Username on the target host." },
                        "credential_material": { field_type: FieldType::Str, default: "", description: "Base64-encoded credential bytes." },
                        "credential_cert": { field_type: FieldType::Str, default: "", description: "For `ssh-cert`: signed OpenSSH certificate text, sealed into the envelope's `credential.extra[\"cert\"]`. Must be a declared field or `get_data` cannot read it back after server-side minting." },
                        "credential_key": { field_type: FieldType::Str, default: "", description: "For `rdp-cert`: base64-encoded DER private key matching the certificate in `credential_material`, sealed into the envelope's `credential.extra[\"key\"]`." },
                        "credential_pin": { field_type: FieldType::Str, default: "", description: "For `rdp-cert`: smart-card PIN, sealed into `credential.extra[\"pin\"]`." },
                        "credential_domain": { field_type: FieldType::Str, default: "", description: "For `rdp-cert`: optional AD domain / realm, sealed into `credential.extra[\"domain\"]`." },
                        "credential_serial": { field_type: FieldType::Str, default: "", description: "Minted cert serial, surfaced on the brokered-session audit row." },
                        "ttl_secs": { field_type: FieldType::Int, default: 3600, description: "Requested session TTL." },
                        "max_renewals": { field_type: FieldType::Int, default: 3, description: "Max renewal count." },
                        "recording": { field_type: FieldType::Str, default: "always", description: "always | off | input-redacted" },
                        "bastions": { field_type: FieldType::CommaStringSlice, required: false, description: "Pinned ordered target ids; empty = random global pool." },
                        "resource_id": { field_type: FieldType::Str, required: false, description: "Phase 7.3 — resource id for per-resource policy lookup." },
                        "resource_type": { field_type: FieldType::Str, required: false, description: "Phase 7.3 — resource type for per-type policy lookup." },
                        "asset_group_ids": { field_type: FieldType::CommaStringSlice, required: false, description: "Phase 7.3 — asset group ids the resource belongs to (for per-AG resolution)." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_session_open.handle_session_open}
                    ],
                    help: "Open a Rustion-mediated SSH/RDP session. Runs the dispatcher, builds a BVRG-v1 envelope, POSTs at the chosen Rustion target, and returns the session ticket bundle."
                },
                {
                    // POST rustion/v2/session/open — connect-only entry point.
                    // Enforces a `connect` (or read/root) capability on the
                    // resource's secret path and resolves `secret`-kind
                    // credentials server-side, so an operator can open a
                    // brokered session without `read` on the credential.
                    pattern: r"v2/session/open$",
                    fields: {
                        "resource_name": { field_type: FieldType::Str, default: "", description: "Resource whose secret path gates the connect capability and is resolved server-side." },
                        "profile_id": { field_type: FieldType::Str, required: false, description: "Connection-profile id. Required when the profile carries `require_mfa` — the server reads the flag off the stored profile, so omitting this on a gated profile fails closed." },
                        "connect_ticket": { field_type: FieldType::SecretStr, required: false, description: "Single-use ticket from `resources/v2/connect/mfa/verify`. Mandatory when the named profile requires MFA re-validation." },
                        "credential_source": { field_type: FieldType::Map, required: false, description: "Credential reference, e.g. {\"kind\":\"secret\",\"secret_id\":\"…\"}. When set and credential_material is empty, BastionVault resolves it server-side." },
                        "provider_account_id": { field_type: FieldType::Str, required: false, description: "Account picked from resources/v2/connect/provider/candidates. Required with credential_source {\"kind\":\"provider\"}, refused with any other source. The server releases and seals it; the caller never holds it." },
                        "target_host": { field_type: FieldType::Str, default: "", description: "Target SSH/RDP destination host." },
                        "target_port": { field_type: FieldType::Int, default: 22, description: "Target SSH/RDP destination port." },
                        "target_protocol": { field_type: FieldType::Str, default: "ssh", description: "ssh | rdp" },
                        "target_hostkey_pin": { field_type: FieldType::Str, default: "", description: "Optional TOFU host-key fingerprint." },
                        "credential_kind": { field_type: FieldType::Str, default: "", description: "ssh-key | ssh-password | rdp-password | rdp-cert | ..." },
                        "credential_username": { field_type: FieldType::Str, default: "", description: "Username on the target host." },
                        "credential_material": { field_type: FieldType::Str, default: "", description: "Base64-encoded credential bytes (deferred ldap/ssh-engine/pki kinds still pass this through)." },
                        "credential_cert": { field_type: FieldType::Str, default: "", description: "For `ssh-cert`: signed OpenSSH certificate text the server-side mint seals into the envelope's `credential.extra[\"cert\"]`. Must be a declared field or `get_data` cannot read it back after minting." },
                        "credential_serial": { field_type: FieldType::Str, default: "", description: "Minted cert serial, surfaced on the brokered-session audit row." },
                        "ttl_secs": { field_type: FieldType::Int, default: 3600, description: "Requested session TTL." },
                        "max_renewals": { field_type: FieldType::Int, default: 3, description: "Max renewal count." },
                        "recording": { field_type: FieldType::Str, default: "always", description: "always | off | input-redacted" },
                        "bastions": { field_type: FieldType::CommaStringSlice, required: false, description: "Pinned ordered target ids; empty = random global pool." },
                        "resource_id": { field_type: FieldType::Str, required: false, description: "Resource id for per-resource policy lookup." },
                        "resource_type": { field_type: FieldType::Str, required: false, description: "Resource type for per-type policy lookup." },
                        "asset_group_ids": { field_type: FieldType::CommaStringSlice, required: false, description: "Asset group ids the resource belongs to (for per-AG resolution)." },
                        "kind": { field_type: FieldType::Str, required: false, description: "`interactive` (the default), `exec` (one operator-confirmed command, sealed into the envelope; features/rustion-agent-exec.md; needs target_protocol `ssh`, a target_hostkey_pin and a bastion advertising `ssh_exec`) or `rdp-agent` (one MCP agent RDP call; features/mcp-brokered-sessions.md §7.7; needs target_protocol `rdp`, credential_kind `rdp-password`, profile_id, agent_session_id and a bastion advertising `rdp_agent` with a pinned RDP listener)." },
                        "command": { field_type: FieldType::Str, required: false, description: "The exec form's command, 1-4096 bytes, no NUL. Required with kind `exec`, refused with any other kind. The bastion runs only these bytes." },
                        "agent_session_id": { field_type: FieldType::Str, required: false, description: "The vault's agent call id (`ar_…`) an `rdp-agent` open is sealed for, with resource_name and profile_id. Required with kind `rdp-agent`, refused with any other kind." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_session_open_v2.handle_session_open_v2}
                    ],
                    help: "Connect-only Rustion session open. Enforces a `connect` capability on the resource and resolves secret-kind credentials server-side so the caller never needs read access to the credential."
                },
                {
                    // GET rustion/v2/sql-relay/status — which bastions relay
                    // SQL sessions, per engine (features/sql-browser.md §6.6).
                    pattern: r"v2/sql-relay/status$",
                    operations: [
                        {op: Operation::Read, handler: h_sql_relay_status.handle_sql_relay_status}
                    ],
                    help: "Per enrolled bastion: whether it is routable and which engines its database relay advertises (`sql_relay` v1), read fresh from /v1/authorities/self. Informational: a SQL open re-reads the capability."
                },
                {
                    // GET rustion/recordings — list known recordings.
                    pattern: r"recordings/?$",
                    operations: [
                        {op: Operation::Read, handler: h_recordings_list.handle_recordings_list}
                    ],
                    help: "List all known recordings (Phase 6.2)."
                },
                {
                    // GET rustion/recordings/<rid> — fetch one recording entry.
                    // The rid is always `rec_<hex>` (see rustion-recording's
                    // sidecar id minting). Pin the `rec_` prefix in the
                    // pattern so this catch-all doesn't shadow the sibling
                    // literal routes `recordings/pull` and
                    // `recordings/replay-log` — without it, a POST to
                    // `recordings/pull` matched here (rid="pull") and was
                    // rejected with `Logical backend operation not
                    // supported` because this route only declares Read.
                    pattern: r"recordings/(?P<rid>rec_[A-Za-z0-9_\-]+)$",
                    operations: [
                        {op: Operation::Read, handler: h_recording_read.handle_recording_read}
                    ],
                    help: "Read a single recording entry by id (Phase 6.2)."
                },
                {
                    // GET rustion/telemetry — Phase 8.1. Returns the
                    // last-pulled snapshot from every enrolled bastion.
                    pattern: r"telemetry/?$",
                    operations: [
                        {op: Operation::Read, handler: h_telemetry_all.handle_telemetry_all}
                    ],
                    help: "Phase 8.1 — Returns the cached telemetry snapshot from every enrolled Rustion bastion (60s refresh)."
                },
                {
                    // POST rustion/telemetry/poll — force a sync pass.
                    pattern: r"telemetry/poll$",
                    operations: [
                        {op: Operation::Write, handler: h_telemetry_poll.handle_telemetry_poll}
                    ],
                    help: "Phase 8.1 — Force a synchronous telemetry pull pass."
                },
                {
                    // GET rustion/recordings/<rid>/blob — Phase 6.5.
                    // Proxies through to the bastion's
                    // GET /v1/recordings/<rid>/blob endpoint and
                    // returns the recording bytes (base64-wrapped so
                    // the BV response shape stays JSON-friendly).
                    pattern: r"recordings/(?P<rid>rec_[A-Za-z0-9_\-]+)/blob$",
                    operations: [
                        {op: Operation::Read, handler: h_recording_blob.handle_recording_blob}
                    ],
                    help: "Phase 6.5 — fetch a recording artifact's bytes (base64) for in-GUI playback."
                },
                {
                    // GET rustion/recordings/<rid>/blob/chunk/<n> —
                    // one slice of the artifact, so playback works at
                    // any recording size. A sibling of `/blob` and
                    // under the same `rustion/recordings/*` glob, so it
                    // is granted by exactly the policies that already
                    // grant the bytes — deliberately not a new
                    // capability surface for the same data.
                    pattern: r"recordings/(?P<rid>rec_[A-Za-z0-9_\-]+)/blob/chunk/(?P<n>\d+)$",
                    operations: [
                        {op: Operation::Read, handler: h_recording_blob_chunk.handle_recording_blob_chunk}
                    ],
                    help: "Fetch one 4 MiB chunk of a recording artifact (base64). Read chunk 0, then keep reading until `eof`; every chunk carries `size_bytes`, `chunk_count` and the whole-artifact `sha256`. Size-independent replacement for `/blob`."
                },
                {
                    // GET rustion/recordings/<rid>/keystrokes — Phase 8.6.
                    //
                    // The `.rdp-rec` version-4 keystroke transcript.
                    // Deliberately a sibling of `/blob` rather than of
                    // the bare `recordings/<rid>` metadata route: a
                    // transcript is a record of everything the operator
                    // typed, so it must be gated with *playback*, not
                    // with "list sessions". A policy granting
                    // `rustion/recordings/+` reads metadata only; one
                    // granting `rustion/recordings/*` grants the bytes
                    // and the transcript together, which is the
                    // intended coupling.
                    pattern: r"recordings/(?P<rid>rec_[A-Za-z0-9_\-]+)/keystrokes$",
                    operations: [
                        {op: Operation::Read, handler: h_recording_keystrokes.handle_recording_keystrokes}
                    ],
                    help: "Phase 8.6 — read one recording's `.rdp-rec` version-4 keystroke transcript. Redacted runs come back withheld, with their rule and character count. Emits recording.transcript.accessed."
                },
                {
                    // GET/PUT rustion/policy/global — Phase 7. Root-gated.
                    pattern: r"policy/global$",
                    fields: {
                        "transport": { field_type: FieldType::Str, required: false, description: "direct | rustion-preferred | rustion-required" },
                        "bastions": { field_type: FieldType::CommaStringSlice, required: false, description: "Pinned bastion ids (mutually exclusive with bastion_group)." },
                        "bastion_group": { field_type: FieldType::Str, required: false, description: "Named bastion group." },
                        "recording": { field_type: FieldType::Str, required: false, description: "always | input-redacted | off" },
                        "clipboard": { field_type: FieldType::Str, required: false, description: "RDP clipboard ceiling: off | host-to-session | session-to-host | bidirectional. \"\" clears; absent leaves it unchanged." },
                        "clipboard_files": { field_type: FieldType::Str, required: false, description: "RDP file-copy ceiling, same values as clipboard. \"\" clears; absent leaves it unchanged." },
                        "lock": { field_type: FieldType::Bool, required: false, description: "Freeze these settings against lower tiers." }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_policy_global_read.handle_policy_global_read},
                        {op: Operation::Write, handler: h_policy_global_write.handle_policy_global_write}
                    ],
                    help: "Phase 7 — Global Rustion transport-and-bastion policy. Read + write the deployment-wide defaults."
                },
                {
                    // List + create bastion groups.
                    pattern: r"bastion-groups/?$",
                    fields: {
                        "name": { field_type: FieldType::Str, default: "", description: "Group name (case-insensitive unique)." },
                        "members": { field_type: FieldType::CommaStringSlice, required: false, description: "Bastion target ids in this group." },
                        "selection": { field_type: FieldType::Str, default: "ordered", description: "ordered | random" },
                        "description": { field_type: FieldType::Str, default: "", description: "Operator-visible description." }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_bastion_groups_list.handle_bastion_groups_list},
                        {op: Operation::Write, handler: h_bastion_groups_create.handle_bastion_groups_create}
                    ],
                    help: "Phase 7 — Bastion groups: named pools of Rustion targets used by the policy resolver."
                },
                {
                    // GET/PUT/DELETE rustion/policy/type/<type_name> — Phase 7.2.
                    pattern: r"policy/type/(?P<type_name>[A-Za-z0-9_\-]+)$",
                    fields: {
                        "transport": { field_type: FieldType::Str, required: false, description: "direct | rustion-preferred | rustion-required" },
                        "bastions": { field_type: FieldType::CommaStringSlice, required: false, description: "Pinned bastion ids." },
                        "bastion_group": { field_type: FieldType::Str, required: false, description: "Named bastion group." },
                        "recording": { field_type: FieldType::Str, required: false, description: "always | input-redacted | off" },
                        "clipboard": { field_type: FieldType::Str, required: false, description: "RDP clipboard ceiling: off | host-to-session | session-to-host | bidirectional. \"\" clears; absent leaves it unchanged." },
                        "clipboard_files": { field_type: FieldType::Str, required: false, description: "RDP file-copy ceiling, same values as clipboard. \"\" clears; absent leaves it unchanged." },
                        "lock": { field_type: FieldType::Bool, required: false, description: "Lock against lower tiers." }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_policy_type_read.handle_policy_type_read},
                        {op: Operation::Write, handler: h_policy_type_write.handle_policy_type_write},
                        {op: Operation::Delete, handler: h_policy_type_delete.handle_policy_type_delete}
                    ],
                    help: "Phase 7 — Per-resource-type Rustion policy. Admin-gated."
                },
                {
                    // GET/PUT rustion/policy/asset-group/<id> — Phase 7.2.
                    pattern: r"policy/asset-group/(?P<id>[A-Za-z0-9_\-]+)$",
                    fields: {
                        "priority": { field_type: FieldType::Int, default: 0, description: "Higher wins on multi-group resolution." },
                        "transport": { field_type: FieldType::Str, required: false, description: "direct | rustion-preferred | rustion-required" },
                        "bastions": { field_type: FieldType::CommaStringSlice, required: false, description: "Pinned bastion ids." },
                        "bastion_group": { field_type: FieldType::Str, required: false, description: "Named bastion group." },
                        "recording": { field_type: FieldType::Str, required: false, description: "always | input-redacted | off" },
                        "clipboard": { field_type: FieldType::Str, required: false, description: "RDP clipboard ceiling: off | host-to-session | session-to-host | bidirectional. \"\" clears; absent leaves it unchanged." },
                        "clipboard_files": { field_type: FieldType::Str, required: false, description: "RDP file-copy ceiling, same values as clipboard. \"\" clears; absent leaves it unchanged." },
                        "lock": { field_type: FieldType::Bool, required: false, description: "Lock against lower tiers." }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_policy_ag_read.handle_policy_ag_read},
                        {op: Operation::Write, handler: h_policy_ag_write.handle_policy_ag_write}
                    ],
                    help: "Phase 7 — Per-asset-group Rustion policy. Admin or group-owner gated."
                },
                {
                    // GET/PUT rustion/policy/resource/<id> — Phase 7.2.
                    // Resource ids are hostnames and may contain dots, so
                    // we accept any non-slash run rather than the narrow
                    // [A-Za-z0-9_\-]+ class used by group-id patterns.
                    pattern: r"policy/resource/(?P<id>[^/]+)$",
                    fields: {
                        "transport": { field_type: FieldType::Str, required: false, description: "direct | rustion-preferred | rustion-required" },
                        "bastions": { field_type: FieldType::CommaStringSlice, required: false, description: "Pinned bastion ids." },
                        "bastion_group": { field_type: FieldType::Str, required: false, description: "Named bastion group." },
                        "recording": { field_type: FieldType::Str, required: false, description: "always | input-redacted | off" },
                        "clipboard": { field_type: FieldType::Str, required: false, description: "RDP clipboard ceiling: off | host-to-session | session-to-host | bidirectional. \"\" clears; absent leaves it unchanged. Refused (403) when it would widen a locked upstream tier." },
                        "clipboard_files": { field_type: FieldType::Str, required: false, description: "RDP file-copy ceiling, same values and rules as clipboard." }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_policy_res_read.handle_policy_res_read},
                        {op: Operation::Write, handler: h_policy_res_write.handle_policy_res_write}
                    ],
                    help: "Phase 7 — Per-resource Rustion policy override. Gated to resource owner; only writable when no upstream tier is locked."
                },
                {
                    // POST rustion/policy/force-rustion — Phase 7.2
                    // migration action: flips transport_default to
                    // `rustion-required` + lock=true after operator
                    // confirms the diff preview returned by GET.
                    pattern: r"policy/force-rustion$",
                    fields: {
                        "confirm": { field_type: FieldType::Bool, default: false, description: "Set to true to actually apply the change; default returns a diff preview." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_policy_force_rustion.handle_policy_force_rustion}
                    ],
                    help: "Phase 7 — Force every Connect through Rustion. Root-only. Without confirm=true, returns a diff preview."
                },
                {
                    // POST rustion/policy/effective — Phase 7.4. Returns
                    // the resolver's verdict for a given resource without
                    // opening a session. The GUI Connect path calls this
                    // before it decides whether to dial direct or route
                    // through a bastion — required so a `rustion-required`
                    // policy can't be silently bypassed.
                    pattern: r"policy/effective$",
                    fields: {
                        "resource_id": { field_type: FieldType::Str, required: false, description: "Resource id for per-resource policy lookup." },
                        "resource_type": { field_type: FieldType::Str, required: false, description: "Resource type for per-type policy lookup." },
                        "asset_group_ids": { field_type: FieldType::CommaStringSlice, required: false, description: "Asset group ids the resource belongs to (per-AG resolution)." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_policy_effective.handle_policy_effective}
                    ],
                    help: "Phase 7.4 — Resolve the effective Rustion policy (transport / bastions / recording) for a given resource without opening a session. Used by the GUI Connect path to gate direct dials against rustion-required."
                },
                {
                    // POST rustion/dispatcher/preview — Phase 9.3. Resolves
                    // the effective policy, then runs the dispatcher against
                    // the live health cache and returns the candidate
                    // ordering the next Connect would walk, plus skipped
                    // targets. Drives the Connection tab's "Will try: A → B".
                    pattern: r"dispatcher/preview$",
                    fields: {
                        "resource_id": { field_type: FieldType::Str, required: false, description: "Resource id for per-resource policy lookup." },
                        "resource_type": { field_type: FieldType::Str, required: false, description: "Resource type for per-type policy lookup." },
                        "asset_group_ids": { field_type: FieldType::CommaStringSlice, required: false, description: "Asset group ids the resource belongs to (per-AG resolution)." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_dispatcher_preview.handle_dispatcher_preview}
                    ],
                    help: "Phase 9.3 — Preview the dispatcher's bastion candidate ordering for a resource (mode, group, source tier, healthy candidates in try-order, skipped targets) without opening a session."
                },
                {
                    // Read / update / delete a single bastion group.
                    pattern: r"bastion-groups/(?P<name>[A-Za-z0-9_\-]+)$",
                    fields: {
                        "members": { field_type: FieldType::CommaStringSlice, required: false, description: "Replace member list." },
                        "selection": { field_type: FieldType::Str, required: false, description: "ordered | random" },
                        "description": { field_type: FieldType::Str, required: false, description: "Operator-visible description." }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_bastion_group_read.handle_bastion_group_read},
                        {op: Operation::Write, handler: h_bastion_group_update.handle_bastion_group_update},
                        {op: Operation::Delete, handler: h_bastion_group_delete.handle_bastion_group_delete}
                    ],
                    help: "Phase 7 — Bastion group CRUD by name."
                },
                {
                    // POST rustion/recordings/replay-log — Phase 8.2.
                    // Emits a `recording.replayed` audit event when the
                    // GUI player loads an artifact. SOC tooling joins
                    // on this for "who watched what when".
                    pattern: r"recordings/replay-log$",
                    fields: {
                        "recording_id": { field_type: FieldType::Str, default: "", description: "rec_<sid_suffix> identifier." },
                        "sha256_mismatch": { field_type: FieldType::Bool, default: false, description: "Set when the player's recomputed sha256 disagreed with the sidecar's." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_recording_replay_log.handle_recording_replay_log}
                    ],
                    help: "Phase 8.2 — Log a recording.replayed audit event from the GUI player."
                },
                {
                    // POST rustion/recordings/pull — Phase 6.3
                    // pull-fallback: GET the sidecar from the bastion
                    // and stuff it into the local recordings index.
                    pattern: r"recordings/pull$",
                    fields: {
                        "bastion_id": { field_type: FieldType::Str, default: "", description: "Bastion id that holds the recording." },
                        "session_id": { field_type: FieldType::Str, default: "", description: "Session id whose recording we want." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_recording_pull.handle_recording_pull}
                    ],
                    help: "Phase 6.3 — force-pull a recording sidecar from a bastion when the recording.ready webhook missed. Stores into the recordings index with delivery_mode=pull."
                },
                {
                    // POST rustion/recordings/reconcile — Phase 6.5
                    // active list-pull: GET the bastion's full recording
                    // index and ingest any recordings BV is missing.
                    // Works for terminated sessions and missed webhooks.
                    pattern: r"recordings/reconcile$",
                    fields: {
                        "bastion_id": { field_type: FieldType::Str, default: "", description: "Bastion id to reconcile. When empty, every enrolled bastion is swept." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_recordings_reconcile.handle_recordings_reconcile}
                    ],
                    help: "Phase 6.5 — actively reconcile the recordings index against a bastion's `/v1/recordings` list. Idempotent; imports anything missing with delivery_mode=reconcile."
                },
                {
                    // POST rustion/recordings/keystrokes/index — Phase 8.6.
                    // Reads the keystroke trailer out of the artifact
                    // and stores the derived transcript. Idempotent
                    // against the artifact digest.
                    pattern: r"recordings/keystrokes/index$",
                    fields: {
                        "recording_id": { field_type: FieldType::Str, default: "", description: "Recording to index. Empty sweeps every rdp-rec recording that has no current transcript, up to the batch cap." },
                        "force": { field_type: FieldType::Bool, default: false, description: "Re-read an artifact whose digest already matches the stored index (for when the parser itself changed)." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_keystrokes_index.handle_keystrokes_index}
                    ],
                    help: "Phase 8.6 — build or refresh the keystroke-transcript index for one recording, or sweep the recordings that have none. Each recording costs one full artifact fetch from its bastion, so the sweep is batched."
                },
                {
                    // POST rustion/recordings/keystroke-search — Phase 8.6.
                    //
                    // A **Write** with the query in the body, not a
                    // Read with it in the path. A keystroke query is
                    // user input describing a secret-bearing corpus;
                    // putting it in a URL would place it in access
                    // logs, proxy logs and browser history. It is not
                    // logged here either — the audit event records
                    // that a search ran and how many hits it produced,
                    // never what it searched for.
                    pattern: r"recordings/keystroke-search$",
                    fields: {
                        "query": { field_type: FieldType::Str, default: "", description: "Substring to look for in typed text. Case-insensitive. Never logged." },
                        "limit": { field_type: FieldType::Int, default: 0, description: "Maximum hits to return (default 200, max 1000)." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_keystroke_search.handle_keystroke_search}
                    ],
                    help: "Phase 8.6 — search indexed keystroke transcripts for typed text. Matches per run, so a hit can never come from a redacted run. Emits recording.transcript.searched with counts only."
                }
            ],
            secrets: [{
                secret_type: "rustion",
                renew_handler: h_noop1.handle_noop,
                revoke_handler: h_noop2.handle_noop,
            }],
            help: RUSTION_BACKEND_HELP,
        });

        backend
    }
}

#[maybe_async::maybe_async]
impl RustionBackendInner {
    fn resolve_store(&self) -> Result<Arc<RustionStore>, RvError> {
        self.stores.store().ok_or_else(|| bv_error_string!("rustion store not initialized"))
    }

    fn resolve_master_store(&self) -> Result<Arc<MasterStore>, RvError> {
        self.stores.master().ok_or_else(|| bv_error_string!("rustion master store not initialized"))
    }

    /// Append the master-identity explanation to a `bastion_rejected: …`
    /// detail when the bastion's refusal was a signature failure.
    ///
    /// The bastion's own body says only `signature_invalid` / `Ed25519
    /// signature half failed verification`, which reads like an
    /// authentication problem with the *caller* — operators reasonably (and
    /// wrongly) suspect their token or the namespace they switched into. It
    /// is neither: see [`master::signature_rejection_hint`], which names the
    /// serial + fingerprint this deployment actually signed with so the
    /// mismatch against the bastion's pinned authority pubkey is visible
    /// from the error alone.
    ///
    /// Best-effort — a store/read failure yields no hint rather than
    /// masking the bastion's own error.
    async fn bastion_rejection_detail(&self, detail: &str) -> String {
        let Ok(store) = self.resolve_master_store() else {
            return detail.to_string();
        };
        let (Ok(cfg), Ok(export)) = (store.get_or_default().await, store.export_pubkey().await) else {
            return detail.to_string();
        };
        match master::signature_rejection_hint(detail, &cfg, &export) {
            Some(hint) => format!("{detail} — {hint}"),
            None => detail.to_string(),
        }
    }

    fn resolve_keystroke_store(&self) -> Result<Arc<keystroke_index::KeystrokeIndexStore>, RvError> {
        self.stores.keystrokes().ok_or_else(|| bv_error_string!("rustion keystroke index not initialized"))
    }

    fn resolve_recordings_store(&self) -> Result<Arc<recordings::RecordingsStore>, RvError> {
        self.stores.recordings().ok_or_else(|| bv_error_string!("rustion recordings store not initialized"))
    }

    fn resolve_policy_store(&self) -> Result<Arc<policy::PolicyStore>, RvError> {
        self.stores.policy().ok_or_else(|| bv_error_string!("rustion policy store not initialized"))
    }

    fn input_from_req(req: &Request, fallback_name: &str) -> Result<RustionTargetInput, RvError> {
        let pick = |k: &str| -> String {
            req.get_data(k).ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default()
        };
        let name = if fallback_name.is_empty() {
            pick("name")
        } else {
            // PUT-by-id path lets the operator omit name on update;
            // the handler patches the existing record with whatever
            // the caller supplied. Empty name here means "preserve
            // the current name".
            let n = pick("name");
            if n.is_empty() {
                fallback_name.to_string()
            } else {
                n
            }
        };
        let tags = req
            .get_data("tags")
            .ok()
            .and_then(|v| match v {
                Value::Array(arr) => Some(arr.iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>()),
                Value::String(s) => {
                    Some(s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
                }
                _ => None,
            })
            .unwrap_or_default();
        let enabled = req.get_data("enabled").ok().and_then(|v| v.as_bool()).unwrap_or(true);
        Ok(RustionTargetInput {
            name,
            endpoint: pick("endpoint"),
            public_key: HybridPubKey { ed25519: pick("public_key_ed25519"), mldsa65: pick("public_key_mldsa65") },
            kem_public_key: pick("kem_public_key"),
            description: pick("description"),
            tags,
            enabled,
            default_recording_dir: pick("default_recording_dir"),
            tls_pinned_cert_pem: pick("tls_pinned_cert_pem"),
        })
    }

    pub async fn handle_noop(&self, _b: &dyn Backend, _req: &mut Request) -> Result<Option<Response>, RvError> {
        Ok(None)
    }

    // ─── Targets ────────────────────────────────────────────────────

    pub async fn handle_targets_list(&self, _b: &dyn Backend, _req: &mut Request) -> Result<Option<Response>, RvError> {
        let store = self.resolve_store()?;
        let ids = store.list_target_ids().await?;
        Ok(Some(Response::list_response(&ids)))
    }

    /// Phase 7.4: pre-flight check the post-quantum pubkey lengths
    /// before the target lands in storage. ML-KEM-768 public keys are
    /// **1184 bytes** raw; ML-DSA-65 public keys are **1952 bytes** raw.
    /// A wrong-length value (typically a fingerprint pasted into the
    /// wrong slot during enrolment) gets through every later check at
    /// the BV side, then surfaces as `HTTP 500: envelope build failed:
    /// invalid KEM public key` deep in a Connect attempt. Catching it
    /// at write time gives the operator an actionable `HTTP 400` with
    /// the field name and the observed length.
    ///
    /// Empty values are tolerated — both create and update accept
    /// missing fields and the update path uses empty-as-"keep-existing"
    /// patch semantics.
    fn validate_target_pubkeys(input: &RustionTargetInput) -> Result<(), RvError> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        fn check(label: &str, b64: &str, expected: usize) -> Result<(), RvError> {
            if b64.is_empty() {
                return Ok(());
            }
            let raw = STANDARD.decode(b64.as_bytes()).map_err(|e| {
                bv_error_response_status!(
                    400,
                    &format!("{label}: base64 decode failed ({e}); expected a {expected}-byte key")
                )
            })?;
            if raw.len() != expected {
                return Err(bv_error_response_status!(
                    400,
                    &format!(
                        "{label}: decoded length {} bytes, expected {expected}. Did you paste the wrong key into this field? (ML-KEM-768 = 1184, ML-DSA-65 = 1952)",
                        raw.len()
                    )
                ));
            }
            Ok(())
        }

        check("kem_public_key", &input.kem_public_key, 1184)?;
        check("public_key_mldsa65", &input.public_key.mldsa65, 1952)?;
        Ok(())
    }

    pub async fn handle_target_create(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let store = self.resolve_store()?;
        let input = Self::input_from_req(req, "")?;
        Self::validate_target_pubkeys(&input)?;
        let target = store.create_target(input).await?;
        log::info!(
            "{}: id={} name={} endpoint={} fingerprint={}",
            audit::TARGET_ENROL,
            target.id,
            target.name,
            target.endpoint,
            target.fingerprint
        );
        // Phase 9.3 — best-effort: pull listener coords right after
        // enrolment so the GUI doesn't need a follow-up call. Failures
        // here are common (bastion not yet running, network not yet
        // routable) and must NOT fail the enrolment — the operator can
        // re-trigger discovery later via the targets/<id>/listeners/refresh
        // route once the bastion is reachable.
        let final_target = match Self::try_refresh_listeners(&store, &target).await {
            Ok(t) => t,
            Err(e) => {
                log::warn!(
                    "rustion: post-enrol listener discovery for {} failed: {e:?} \
                     (target stored without listener coords; operator can refresh later)",
                    target.id
                );
                target
            }
        };
        Ok(Some(target_response(&final_target)))
    }

    async fn try_refresh_listeners(
        store: &Arc<store::RustionStore>,
        target: &config::RustionTarget,
    ) -> Result<config::RustionTarget, RvError> {
        let info = listeners::discover(target).await?;
        store
            .set_listener_info(
                &target.id,
                info.ssh.advertised_host.as_str(),
                info.ssh.port,
                info.rdp.advertised_host.as_str(),
                info.rdp.port,
                info.ssh.pin.as_str(),
                info.rdp.pin.as_str(),
            )
            .await
    }

    /// Phase 9.3 — discover the SSH/RDP proxy dial coordinates by
    /// calling `GET /v1/listeners` on the bastion's control plane and
    /// persisting the result. The handler best-effort-fires from
    /// `handle_target_create` so newly-enrolled targets get their
    /// listener coords without an extra operator click; it's also
    /// exposed as a route so the GUI can re-trigger when the bastion's
    /// advertised host/port changes.
    pub async fn handle_target_listeners_refresh(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_store()?;
        let id = req.get_data("id")?.as_str().ok_or(RvError::ErrRequestFieldInvalid)?.to_string();
        let target = store
            .get_target(&id)
            .await?
            .ok_or_else(|| bv_error_response_status!(404, &format!("rustion target `{id}` not found")))?;
        let info = listeners::discover(&target).await?;
        let updated = store
            .set_listener_info(
                &id,
                info.ssh.advertised_host.as_str(),
                info.ssh.port,
                info.rdp.advertised_host.as_str(),
                info.rdp.port,
                info.ssh.pin.as_str(),
                info.rdp.pin.as_str(),
            )
            .await?;
        log::info!(
            "rustion: refreshed listener info for target {} (ssh={}:{} rdp={}:{} \
             ssh_pin={} rdp_pin={})",
            id,
            updated.ssh_listener_host,
            updated.ssh_listener_port,
            updated.rdp_listener_host,
            updated.rdp_listener_port,
            if updated.ssh_host_key_fingerprint.is_empty() { "none" } else { &updated.ssh_host_key_fingerprint },
            if updated.rdp_tls_pin_sha256.is_empty() { "none" } else { &updated.rdp_tls_pin_sha256 },
        );
        Ok(Some(target_response(&updated)))
    }

    pub async fn handle_target_read(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let store = self.resolve_store()?;
        let id = req.get_data("id")?.as_str().ok_or(RvError::ErrRequestFieldInvalid)?.to_string();
        match store.get_target(&id).await? {
            Some(t) => Ok(Some(target_response(&t))),
            None => Err(bv_error_response_status!(404, &format!("rustion target `{id}` not found"))),
        }
    }

    pub async fn handle_target_update(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let store = self.resolve_store()?;
        let id = req.get_data("id")?.as_str().ok_or(RvError::ErrRequestFieldInvalid)?.to_string();
        let existing = store
            .get_target(&id)
            .await?
            .ok_or_else(|| bv_error_response_status!(404, &format!("rustion target `{id}` not found")))?;
        // Patch semantics: empty fields preserve existing values.
        let mut input = Self::input_from_req(req, &existing.name)?;
        if input.endpoint.is_empty() {
            input.endpoint = existing.endpoint.clone();
        }
        if input.public_key.ed25519.is_empty() {
            input.public_key.ed25519 = existing.public_key.ed25519.clone();
        }
        if input.public_key.mldsa65.is_empty() {
            input.public_key.mldsa65 = existing.public_key.mldsa65.clone();
        }
        if input.kem_public_key.is_empty() {
            input.kem_public_key = existing.kem_public_key.clone();
        }
        if input.description.is_empty() {
            input.description = existing.description.clone();
        }
        if input.default_recording_dir.is_empty() {
            input.default_recording_dir = existing.default_recording_dir.clone();
        }
        if input.tls_pinned_cert_pem.is_empty() {
            // Patch semantics: empty preserves the existing pin. To
            // explicitly **clear** a pin, the operator submits the
            // sentinel "-" — handled below as a one-character escape.
            input.tls_pinned_cert_pem = existing.tls_pinned_cert_pem.clone();
        } else if input.tls_pinned_cert_pem.trim() == "-" {
            input.tls_pinned_cert_pem = String::new();
        }
        // Validate AFTER the empty-as-"keep" patch merge above. That
        // way an update that only touches `description` still passes
        // even if the existing kem field had been written before this
        // check existed.
        Self::validate_target_pubkeys(&input)?;
        let updated = store.update_target(&id, input).await?;
        let rotated = updated.public_key.ed25519 != existing.public_key.ed25519
            || updated.public_key.mldsa65 != existing.public_key.mldsa65;
        log::info!(
            "{}: id={} name={} endpoint={} fingerprint={}",
            if rotated { audit::TARGET_ROTATE } else { audit::TARGET_UPDATE },
            updated.id,
            updated.name,
            updated.endpoint,
            updated.fingerprint
        );
        Ok(Some(target_response(&updated)))
    }

    pub async fn handle_target_delete(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let store = self.resolve_store()?;
        let id = req.get_data("id")?.as_str().ok_or(RvError::ErrRequestFieldInvalid)?.to_string();
        store.delete_target(&id).await?;
        log::info!("{}: id={}", audit::TARGET_DELETE, id);
        Ok(None)
    }

    // ─── Health ─────────────────────────────────────────────────────

    /// `GET rustion/v2/sql-relay/status` ([`sql_relay::status`]).
    pub async fn handle_sql_relay_status(
        &self,
        _b: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_store()?;
        let master_store = self.resolve_master_store()?;
        let status = sql_relay::status(&store, &master_store).await?;
        Ok(Some(Response::data_response(status.as_object().cloned())))
    }

    pub async fn handle_health_all(&self, _b: &dyn Backend, _req: &mut Request) -> Result<Option<Response>, RvError> {
        let store = self.resolve_store()?;
        let ids = store.list_target_ids().await?;
        let mut entries: Vec<Value> = Vec::with_capacity(ids.len());
        for id in ids {
            let health = store.get_health(&id).await?.unwrap_or_default();
            let target = store.get_target(&id).await?;
            let mut m = Map::new();
            m.insert("id".into(), Value::String(id.clone()));
            if let Some(t) = target.as_ref() {
                m.insert("name".into(), Value::String(t.name.clone()));
                m.insert("endpoint".into(), Value::String(t.endpoint.clone()));
                m.insert("enabled".into(), Value::Bool(t.enabled));
            }
            m.insert("status".into(), Value::String(health.status.as_str().into()));
            if let Some(ts) = health.last_ok_at {
                m.insert("last_ok_at".into(), Value::String(ts.to_rfc3339()));
            }
            m.insert("last_error".into(), Value::String(health.last_error));
            m.insert("latency_ms_p50".into(), Value::Number(health.latency_ms_p50.into()));
            m.insert("consecutive_failures".into(), Value::Number(health.consecutive_failures.into()));
            m.insert("version".into(), Value::String(health.version));
            m.insert("active_sessions".into(), Value::Number(health.active_sessions.into()));
            m.insert("updated_at".into(), Value::String(health.updated_at.to_rfc3339()));
            entries.push(Value::Object(m));
        }
        let mut data = Map::new();
        data.insert("targets".into(), Value::Array(entries));
        Ok(Some(Response::data_response(Some(data))))
    }

    // ─── Probe (manual trigger) ────────────────────────────────────

    pub async fn handle_probe_all(&self, _b: &dyn Backend, _req: &mut Request) -> Result<Option<Response>, RvError> {
        probe::run_probe_pass(&self.stores).await?;
        // Surface the freshened cache straight back so the caller
        // doesn't need a follow-up read.
        self.handle_health_all(_b, _req).await
    }

    pub async fn handle_probe_one(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let id = req.get_data("id")?.as_str().ok_or(RvError::ErrRequestFieldInvalid)?.to_string();
        let store = self.resolve_store()?;
        let target = store
            .get_target(&id)
            .await?
            .ok_or_else(|| bv_error_response_status!(404, &format!("rustion target `{id}` not found")))?;
        // Reuse the same client + state-machine path the background
        // pinger uses so single-target test = exactly one tick of
        // the regular probe loop.
        let master = self.resolve_master_store()?;
        let authority = master.authority_name().await?;
        let signer = probe::load_probe_signer(Some(&master)).await;
        probe::probe_target_now(&store, &authority, signer.as_ref(), &target).await;
        let health = store.get_health(&id).await?.unwrap_or_default();
        let mut data = Map::new();
        data.insert("id".into(), Value::String(target.id.clone()));
        data.insert("name".into(), Value::String(target.name.clone()));
        data.insert("status".into(), Value::String(health.status.as_str().to_string()));
        data.insert("last_error".into(), Value::String(health.last_error));
        data.insert("latency_ms_p50".into(), Value::Number(health.latency_ms_p50.into()));
        data.insert("version".into(), Value::String(health.version));
        data.insert("active_sessions".into(), Value::Number(health.active_sessions.into()));
        data.insert("consecutive_failures".into(), Value::Number(health.consecutive_failures.into()));
        if let Some(ts) = health.last_ok_at {
            data.insert("last_ok_at".into(), Value::String(ts.to_rfc3339()));
        }
        data.insert("updated_at".into(), Value::String(health.updated_at.to_rfc3339()));
        Ok(Some(Response::data_response(Some(data))))
    }

    // ─── Master cert config ────────────────────────────────────────

    pub async fn handle_master_read(&self, _b: &dyn Backend, _req: &mut Request) -> Result<Option<Response>, RvError> {
        let store = self.resolve_master_store()?;
        let cfg = store.get_or_default().await?;
        Ok(Some(master_config_response(&cfg)))
    }

    pub async fn handle_master_write(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let store = self.resolve_master_store()?;
        let mut cfg = store.get_or_default().await?;
        let mut touched = false;
        if let Some(v) = req.get_data("pki_mount").ok().and_then(|v| v.as_str().map(String::from)) {
            if !v.is_empty() && v != cfg.pki_mount {
                cfg.pki_mount = v;
                touched = true;
            }
        }
        if let Some(v) = req.get_data("pki_role").ok().and_then(|v| v.as_str().map(String::from)) {
            if !v.is_empty() && v != cfg.pki_role {
                cfg.pki_role = v;
                touched = true;
            }
        }
        if let Some(v) = req.get_data("pki_role_pqc").ok().and_then(|v| v.as_str().map(String::from)) {
            // Empty string clears the binding; non-empty sets it. Compare
            // against the current value so we don't churn `updated_at` on
            // a no-op write.
            let new_val = if v.is_empty() { None } else { Some(v) };
            if new_val != cfg.pki_role_pqc {
                cfg.pki_role_pqc = new_val;
                touched = true;
            }
        }
        if let Some(v) = req.get_data("issuer_ref").ok().and_then(|v| v.as_str().map(String::from)) {
            if v != cfg.issuer_ref {
                cfg.issuer_ref = v;
                touched = true;
            }
        }
        if let Some(n) = req.get_data("default_ttl_secs").ok().and_then(|v| v.as_u64()) {
            if n > 0 && n != cfg.default_ttl_secs {
                cfg.default_ttl_secs = n;
                touched = true;
            }
        }
        if let Some(n) = req.get_data("rotate_grace_secs").ok().and_then(|v| v.as_u64()) {
            if n > 0 && n != cfg.rotate_grace_secs {
                cfg.rotate_grace_secs = n;
                touched = true;
            }
        }
        if let Some(v) = req.get_data("authority_name").ok().and_then(|v| v.as_str().map(String::from)) {
            // Empty means "leave unchanged" — the field is a plain string
            // with no sentinel for "clear", and clearing it would only
            // reintroduce the default the operator already has. A
            // non-empty value is validated before it can reach a header
            // or a bastion-side filename; see `validate_authority_name`.
            if !v.is_empty() && v != cfg.authority() {
                master::validate_authority_name(&v)?;
                cfg.authority_name = v;
                touched = true;
            }
        }
        if touched {
            cfg.updated_at = chrono::Utc::now();
            store.put(&cfg).await?;
        }
        Ok(Some(master_config_response(&cfg)))
    }

    /// May this caller open a brokered session to `resource_name`?
    ///
    /// Two ways to qualify, and the split matters:
    ///
    /// 1. **An explicit, ungated grant** on `<ns>/resources/secrets/<name>/`
    ///    carrying `connect` or `read` (or a root token). Probed with
    ///    `explain_capability`, whose identity-less dry-run makes scope-gated
    ///    rules contribute nothing — deliberately, because the baseline
    ///    `default` / `namespace-shared` policies carry
    ///    `path "resources/*" { capabilities = ["read", …]; scopes = ["shared"] }`,
    ///    and an `Operation::List` probe would let that ungated-looking rule
    ///    hand every authenticated token a phantom `read` here. This is the
    ///    connect-only shape: `connect` without `read`.
    ///
    /// 2. **Ownership- or share-derived access**, via `readable_targets`,
    ///    which re-runs the real evaluator against a synthesized per-object
    ///    request carrying the three qualifier inputs `post_auth` resolves for
    ///    a direct read (asset groups, owner entity, shared capabilities).
    ///    Without this the gate saw only (1) and therefore refused every
    ///    caller whose access to the resource comes from *owning* it or from a
    ///    share — which is most of a namespace tenant's inventory, and exactly
    ///    the access a share exists to convey. Such a caller can already read
    ///    the stored credential through the same grant, so routing them
    ///    through the bastion instead grants nothing new; refusing them just
    ///    pushed them onto the direct dial.
    ///
    /// Fails closed on a missing `auth` or an unbuildable ACL.
    async fn may_connect_resource(&self, req: &Request, ns_prefix: &str, resource_name: &str) -> Result<bool, RvError> {
        if req.auth.is_none() {
            return Err(bv_error_response_status!(401, "no authenticated caller"));
        }
        let policy = self.core.policy().ok_or_else(|| bv_error_string!("policy module not registered"))?;

        // Namespace-qualified: policies inside a namespace are authored with
        // `<ns>/`-prefixed paths (`refuse_cross_namespace_paths` enforces
        // that), and the request pipeline evaluates namespaced requests
        // against the rewritten path. Probing the bare `resources/secrets/…`
        // path would check the ROOT resource of the same name — denying the
        // namespace's own owner while consulting a rule that belongs to a
        // different tenant.
        let secret_prefix = format!("{ns_prefix}resources/secrets/{resource_name}/");

        // One shared implementation with the resource mount's
        // `require_connect_grant` — see `PolicyStore::may_connect_target` for
        // why these two must not be separate copies.
        //
        // The share arm this used to reach through `readable_targets` asked
        // "may they *read* the target", so a read-only share implied a
        // session. It now asks for `connect` explicitly. Owners are
        // unaffected (the `owner` scope never consulted the share), but a
        // share that predates this and carries only `read` no longer connects
        // — the grantor re-grants with `connect` to restore it.
        let mut probe = req.clone();
        probe.namespace_path =
            if ns_prefix.is_empty() { None } else { Some(ns_prefix.trim_end_matches('/').to_string()) };
        Ok(policy.may_connect_target(&probe, &secret_prefix).await)
    }

    /// May this caller see *anything* about `resource_name`?
    ///
    /// The authorization for the read-only resolvers (`policy/effective`,
    /// `dispatcher/preview`), which take a caller-supplied `resource_id` and
    /// answer "would a Connect to it route through a bastion, and which one".
    /// Ungated, that let any holder of the baseline grant enumerate the
    /// transport tier and fronting bastions of every resource in the
    /// deployment — fleet topology rather than credentials, but no reason to
    /// hand it out.
    ///
    /// Deliberately *broader* than [`Self::may_connect_resource`], and the
    /// difference is load-bearing in both directions:
    ///
    /// - It probes the **inventory record**, not the secret path, because a
    ///   profile whose credential comes from the SSH engine (`ssh-engine` /
    ///   `default-account`) needs no grant on `resources/secrets/<name>/` at
    ///   all. Gating on the secret path alone would refuse a caller who can
    ///   legitimately connect — and since `read_effective_policy` now fails
    ///   closed, that would break their Connect outright rather than degrade
    ///   it.
    /// - It uses `readable_targets` (share/owner-aware) rather than
    ///   `explain_capability`, for the same reason
    ///   [`Self::may_connect_resource`] does: the identity-less dry-run
    ///   reports "denied" for exactly the share-grantees who most need the
    ///   transport verdict.
    ///
    /// The `may_connect_resource` arm is the converse case: a connect-only
    /// caller whose grant is scoped to the secret path.
    async fn may_view_resource(&self, req: &Request, ns_prefix: &str, resource_name: &str) -> Result<bool, RvError> {
        let policy = self.core.policy().ok_or_else(|| bv_error_string!("policy module not registered"))?;

        let record = format!("{ns_prefix}resources/resources/{resource_name}");
        let mut probe = Request::new(&record);
        probe.operation = Operation::Read;
        probe.auth = req.auth.clone();
        probe.api_version = req.api_version;
        probe.namespace_path =
            if ns_prefix.is_empty() { None } else { Some(ns_prefix.trim_end_matches('/').to_string()) };
        if policy.readable_targets(&probe, &[record]).await.first().copied().unwrap_or(false) {
            return Ok(true);
        }

        self.may_connect_resource(req, ns_prefix, resource_name).await
    }

    /// Refuse a resolver call that names a resource the caller cannot see.
    /// Tier-only resolution (`resource_type` / `asset_group_ids` with no
    /// `resource_id`) stays ungated — there is no object to authorize against,
    /// and the answer is the admin-authored tier chain the caller's own
    /// sessions are already subject to.
    async fn gate_resolver_resource(&self, req: &Request, resource_id: &str) -> Result<(), RvError> {
        if resource_id.is_empty() {
            return Ok(());
        }
        let ns_prefix = self.namespace_sub_request_prefix(req).await?;
        if self.may_view_resource(req, &ns_prefix, resource_id).await? {
            return Ok(());
        }
        Err(bv_error_response_status!(
            403,
            &format!(
                "no access to resource `{resource_id}`: its Rustion transport policy is not \
                 yours to resolve. Omit `resource_id` to resolve the type / asset-group tiers \
                 only."
            )
        ))
    }

    /// True when the caller holds `sudo` (or is root) on `path`.
    async fn caller_has_sudo(&self, req: &Request, path: &str) -> Result<bool, RvError> {
        // Unauthenticated first, so an anonymous caller gets the 401 it earned
        // rather than a report about the server's module wiring.
        if req.auth.is_none() {
            return Err(bv_error_response_status!(401, "no authenticated caller"));
        }
        let policy = self.core.policy().ok_or_else(|| bv_error_string!("policy module not registered"))?;
        policy.caller_has_sudo(req, path).await
    }

    /// `POST rustion/session/open` — the v1 entry point, now per-resource
    /// gated.
    ///
    /// v1 predates the connect gate and had none: it authorized only the
    /// endpoint path, then brokered a session to a caller-named `target_host`
    /// with caller-supplied credential material. Any principal holding
    /// `update` on the path could therefore use the fleet as a general-purpose
    /// proxy to anywhere, which is why the endpoint could not be granted to
    /// tenants — and that in turn is why brokered RDP and the client-resolved
    /// SSH credential kinds (LDAP / PKI / FIDO2) failed closed inside a
    /// namespace while `rustion-required` was in force.
    ///
    /// Two shapes, authorized differently:
    ///   - **Bound to a resource** (`resource_id` set, which is what every
    ///     Resource Connect caller sends): same per-resource gate v2 runs.
    ///   - **Raw** (no `resource_id`): arbitrary host + caller-supplied
    ///     credential, with no object to authorize against. That is a
    ///     fleet-level primitive, so it requires `sudo` on the endpoint —
    ///     root and `administrator` keep it; the tenant baseline does not.
    ///
    /// `handle_session_open_v2` calls [`Self::brokered_session_open`]
    /// directly, having run the gate itself, so nothing is checked twice.
    pub async fn handle_session_open(&self, b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let ns_prefix = self.namespace_sub_request_prefix(req).await?;
        let resource_id =
            req.get_data("resource_id").ok().and_then(|v| v.as_str().map(|s| s.trim().to_string())).unwrap_or_default();

        if resource_id.is_empty() {
            if !self.caller_has_sudo(req, "rustion/session/open").await? {
                return Err(bv_error_response_status!(
                    403,
                    "rustion/session/open without `resource_id` opens a session to an arbitrary \
                     target host with caller-supplied credential material, so it requires `sudo` \
                     on this path. Pass `resource_id` to open a session bound to a resource you \
                     may connect to, or use `rustion/v2/session/open`."
                ));
            }
        } else if !self.may_connect_resource(req, &ns_prefix, &resource_id).await? {
            return Err(RvError::ErrPermissionDenied);
        }

        // v1 is frozen: it never has the exec form (its route declares no
        // `kind` / `command`).
        self.brokered_session_open(b, req, OpenForm::Interactive).await
    }

    /// The shared brokering engine: resolve policy, run the dispatcher, build
    /// and sign the BVRG-v1 envelope, POST it at the chosen bastion, and
    /// return the ticket bundle. Runs **no** authorization of its own — both
    /// entry points gate before they call it.
    ///
    /// `form` is the validated exec or agent RDP form ([`Self::exec_form`]);
    /// only v2 passes one other than [`OpenForm::Interactive`].
    async fn brokered_session_open(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
        form: OpenForm,
    ) -> Result<Option<Response>, RvError> {
        let exec = form.exec().map(str::to_string);
        let agent = form.is_agent();
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let store = self.resolve_store()?;
        let master_store = self.resolve_master_store()?;
        let master = master_store
            .get_or_init_signing_key()
            .await
            .map_err(|e| bv_error_string!(&format!("master signing key: {e}")))?;
        let authority = master_store.authority_name().await?;

        let pick = |k: &str| -> String {
            req.get_data(k).ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default()
        };
        let pick_u =
            |k: &str, default: u64| -> u64 { req.get_data(k).ok().and_then(|v| v.as_u64()).unwrap_or(default) };

        let credential_material_b64 = pick("credential_material");
        let credential_material = STANDARD
            .decode(credential_material_b64.as_bytes())
            .map_err(|e| bv_error_string!(&format!("credential_material base64 decode: {e}")))?;

        // `rdp-cert` smart-card material: DER private key (base64) + PIN
        // (+ optional domain), sealed into the envelope's `extra` map.
        let credential_key_b64 = pick("credential_key");
        let credential_key = if credential_key_b64.is_empty() {
            Vec::new()
        } else {
            STANDARD
                .decode(credential_key_b64.as_bytes())
                .map_err(|e| bv_error_string!(&format!("credential_key base64 decode: {e}")))?
        };

        let bastions_raw = req.get_data("bastions").ok().and_then(|v| match v {
            Value::Array(arr) => Some(arr.iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>()),
            Value::String(s) => Some(s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()),
            _ => None,
        });

        let hostkey_pin = pick("target_hostkey_pin");

        // Phase 7.2: consult the policy resolver to compute the
        // effective policy for this session. Today we only consult the
        // global tier — the per-type / per-AG / per-resource lookups
        // are wired alongside the editor surface in Phase 7.3 (when
        // we have access to resource + asset-group records from the
        // caller's context).
        //
        // Refuse on lock_violation or rustion-required with no
        // bastions configured anywhere. Override the caller-supplied
        // bastions list with the resolver's pinned list when the
        // policy specifies one (so a policy-locked bastion-group can't
        // be bypassed by an operator passing their own `bastions`).
        let policy_store = self.resolve_policy_store()?;
        let global_policy = policy_store.get_global().await?;

        // Phase 7.3: full resolver chain. Look up the per-type +
        // per-asset-group + per-resource tiers from the request hints.
        // Callers (GUI / CLI) pass the resource record's `type_name`,
        // owning asset-group ids, and `resource_id` so the resolver
        // can walk all four tiers.
        let resource_type_hint = pick("resource_type");
        let resource_id_hint = pick("resource_id");
        let asset_group_ids = req
            .get_data("asset_group_ids")
            .ok()
            .and_then(|v| match v {
                Value::Array(arr) => Some(arr.iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>()),
                Value::String(s) => {
                    Some(s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
                }
                _ => None,
            })
            .unwrap_or_default();

        let type_policy =
            if resource_type_hint.is_empty() { None } else { policy_store.get_type(&resource_type_hint).await? };
        let mut ag_policies: Vec<policy::AssetGroupPolicy> = Vec::new();
        for ag_id in &asset_group_ids {
            if let Some(p) = policy_store.get_asset_group(ag_id).await? {
                ag_policies.push(p);
            }
        }
        let resource_policy =
            if resource_id_hint.is_empty() { None } else { policy_store.get_resource(&resource_id_hint).await? };

        let effective = policy::resolve(&global_policy, type_policy.as_ref(), &ag_policies, resource_policy.as_ref());
        if let Some(ref lv) = effective.lock_violation {
            return Err(bv_error_response_status!(
                403,
                &format!("rustion policy lock violation ({} locked by `{}`): {}", lv.field, lv.locking_tier, lv.detail)
            ));
        }

        // Resolve effective bastion list: use the policy's bastions if
        // it set any (overriding the caller); else use the caller's
        // list; else use the bastion_group's members if a group is
        // pinned; else fall through to the dispatcher's random pool.
        let mut effective_bastions: Option<Vec<String>> = bastions_raw.filter(|v| !v.is_empty());
        // When the list is resolved from a named group, remember the
        // group name + its selection mode so the dispatcher can shuffle a
        // `random` group and audit can attribute the choice to the group.
        let mut resolved_bastion_group: Option<String> = None;
        let mut group_shuffle = false;
        if let Some((list, group, shuffle)) = sql_relay::policy_bastions(&policy_store, &effective).await? {
            effective_bastions = Some(list);
            resolved_bastion_group = group;
            group_shuffle = shuffle;
        }

        // rustion-required: refuse to open if no bastion is reachable.
        // The dispatcher will already filter on health, so a non-empty
        // effective_bastions list isn't a guarantee — but an empty
        // list with rustion-required is a definite failure.
        if effective.transport == policy::Transport::RustionRequired
            && effective_bastions.as_ref().map(|v| v.is_empty()).unwrap_or(true)
        {
            // Check if ANY healthy bastion exists at all (matches dispatcher's
            // global-pool fallback semantics).
            let any = store.list_target_ids().await?;
            if any.is_empty() {
                return Err(bv_error_response_status!(403, "rustion-required policy: no bastions enrolled"));
            }
        }

        // Recording: if the resolver strengthened it, override the caller.
        let effective_recording = match effective.recording {
            policy::Recording::Always => "always".to_string(),
            policy::Recording::InputRedacted => "input-redacted".to_string(),
            policy::Recording::Off => "off".to_string(),
        };
        let caller_recording = pick("recording");
        // Pick whichever is stricter (default to resolver's value).
        let recording_choice = if agent {
            // An exec (or an agent RDP call) is recorded whatever the tier
            // says: the recording is the evidence of what an assistant ran
            // (the bastion refuses an exec it cannot record).
            "always".to_string()
        } else if caller_recording.is_empty() {
            effective_recording
        } else {
            // Defer to resolver since that's what the policy says.
            effective_recording
        };

        let request = session::SessionOpenRequest {
            target_host: pick("target_host"),
            target_port: u16::try_from(pick_u("target_port", 22)).unwrap_or(22),
            target_protocol: pick("target_protocol"),
            target_hostkey_pin: if hostkey_pin.is_empty() { None } else { Some(hostkey_pin) },
            credential_kind: pick("credential_kind"),
            credential_username: pick("credential_username"),
            credential_material,
            credential_cert: {
                let c = pick("credential_cert");
                if c.is_empty() {
                    None
                } else {
                    Some(c)
                }
            },
            credential_key,
            credential_pin: pick("credential_pin"),
            credential_domain: pick("credential_domain"),
            ttl_secs: u32::try_from(pick_u("ttl_secs", 3600)).unwrap_or(3600),
            // An exec (or an agent RDP call) runs once and is never renewed.
            max_renewals: if agent { 0 } else { u8::try_from(pick_u("max_renewals", 3)).unwrap_or(3) },
            recording: recording_choice,
            bastions: effective_bastions,
            bastion_group: resolved_bastion_group,
            bastion_shuffle: group_shuffle,
            exec_command: exec.clone(),
            rdp_agent_binding: form.rdp_agent_binding().map(str::to_string),
            sql_relay: None,
        };

        // Operator context from the calling token's metadata. Source-IP
        // is pulled from the request's remote-addr field; the rest
        // come from the auth metadata stamped at login.
        let auth = req.auth.as_ref().ok_or_else(|| bv_error_response_status!(401, "no authenticated caller"))?;
        let operator = envelope::OperatorContext {
            vault_user_id: auth.metadata.get("entity_id").cloned().unwrap_or_default(),
            vault_user_name: operator_user_name(auth),
            vault_session_id: auth.metadata.get("session_id").cloned().unwrap_or_default(),
            // See operator_context() — same source-of-truth. An exec ticket
            // (or an agent RDP one) is redeemed by this vault's own process
            // or worker, not by the caller's machine, so it is not bound to
            // the caller's address (which the vault's own dial would never
            // match).
            src_ip: if agent { String::new() } else { operator_src_ip(req) },
            // Phase 9.1 — the deployment_id field is sourced from BV's
            // master store (a stable UUID minted on first PKI init),
            // not from the caller's auth metadata. Rustion authorities
            // pin this at approval time and refuse envelopes whose
            // deployment_id doesn't match.
            deployment_id: master_store.get_or_init_deployment_id().await.unwrap_or_default(),
        };

        // Brokered-session audit context. A minted `ssh-cert` / `ssh-otp`
        // credential implies `login_class = brokered`; map the kind back
        // to the SSH-engine mode and surface the cert serial so the
        // session joins the `ssh/sign` issuance row on both witnesses.
        let brokered_kind = request.credential_kind.clone();
        let cert_serial = pick("credential_serial");

        match session::open_session_v2(&store, &master, &authority, &operator, &request).await {
            Ok(resp) => {
                let mut data = Map::new();
                let session_id_owned = resp.session_id.clone();
                let bastion_id_owned = resp.bastion_id.clone();
                let expires_at_owned = resp.expires_at.clone();
                let correlation_id_owned = resp.correlation_id.clone();
                data.insert("session_id".into(), Value::String(resp.session_id));
                data.insert("host".into(), Value::String(resp.host));
                data.insert("port".into(), Value::Number(resp.port.into()));
                data.insert("ticket".into(), Value::String(resp.ticket));
                data.insert("expires_at".into(), Value::String(resp.expires_at));
                data.insert("protocol".into(), Value::String(resp.protocol));
                data.insert("recording_id".into(), Value::String(resp.recording_id));
                data.insert("bastion_id".into(), Value::String(resp.bastion_id));
                data.insert("bastion_name".into(), Value::String(resp.bastion_name));
                data.insert(
                    "bastion_selection".into(),
                    Value::String(resp.bastion_selection.to_string()),
                );
                data.insert(
                    "bastion_candidates_tried".into(),
                    Value::Array(
                        resp.bastion_candidates_tried
                            .into_iter()
                            .map(Value::String)
                            .collect(),
                    ),
                );
                data.insert(
                    "correlation_id".into(),
                    Value::String(resp.correlation_id),
                );
                // The exec form: the bastion's echo, where to redeem the
                // ticket and which host key to require there, and the
                // credential kind sealed for the target (never the
                // credential).
                if let Some(kind) = resp.kind {
                    data.insert("kind".into(), Value::String(kind));
                }
                if let Some(dial) = resp.exec_dial {
                    data.insert("ssh_dial_host".into(), Value::String(dial.host));
                    data.insert("ssh_dial_port".into(), Value::Number(dial.port.into()));
                    data.insert("ssh_host_key_pin".into(), Value::String(dial.host_key_pin));
                    data.insert("credential_kind".into(), Value::String(brokered_kind.clone()));
                }
                // The agent RDP form: the bastion's RDP listener and its TLS
                // pin, from the target record, for the vault's worker.
                if let Some(dial) = resp.rdp_dial {
                    data.insert("rdp_dial_host".into(), Value::String(dial.host));
                    data.insert("rdp_dial_port".into(), Value::Number(dial.port.into()));
                    data.insert("rdp_tls_pin_sha256".into(), Value::String(dial.tls_pin_sha256));
                    data.insert("credential_kind".into(), Value::String(brokered_kind.clone()));
                }
                // Phase 7.2: stamp the effective policy on the
                // response so the GUI can show the resolution chain
                // (which tier produced each effective value).
                data.insert(
                    "policy_transport".into(),
                    Value::String(effective.transport.as_str().into()),
                );
                data.insert(
                    "policy_transport_source".into(),
                    Value::String(effective.transport_source.into()),
                );
                data.insert(
                    "policy_recording".into(),
                    Value::String(effective.recording.as_str().into()),
                );
                data.insert(
                    "policy_recording_source".into(),
                    Value::String(effective.recording_source.into()),
                );
                data.insert(
                    "policy_bastions_source".into(),
                    Value::String(effective.bastions_source.into()),
                );
                data.insert(
                    "policy_locked_by".into(),
                    Value::Array(
                        effective
                            .locked_by
                            .iter()
                            .map(|s| Value::String((*s).to_string()))
                            .collect(),
                    ),
                );
                // SSH login-brokering audit fields. A minted `ssh-cert` /
                // `ssh-otp` credential is by construction `brokered`; stamp
                // the login class, the SSH-engine mode, and the cert serial
                // so the session and the `ssh/sign` issuance row are
                // joinable on both BastionVault and Rustion witnesses.
                let ssh_engine_mode = match brokered_kind.as_str() {
                    "ssh-cert" => Some("ca"),
                    "ssh-otp" => Some("otp"),
                    _ => None,
                };
                if let Some(mode) = ssh_engine_mode {
                    data.insert("login_class".into(), Value::String("brokered".into()));
                    data.insert("ssh_engine_mode".into(), Value::String(mode.into()));
                    if !cert_serial.is_empty() {
                        data.insert("cert_serial".into(), Value::String(cert_serial.clone()));
                    }
                }
                // Phase 6.4: track this session as a "pending recording"
                // so the 24h poller pulls if the webhook never lands.
                // Best-effort — failure here doesn't fail session-open.
                if let Ok(recs) = self.resolve_recordings_store() {
                    let now = chrono::Utc::now();
                    let expected_by = chrono::DateTime::parse_from_rfc3339(&expires_at_owned)
                        .map(|d| d.with_timezone(&chrono::Utc) + chrono::Duration::minutes(5))
                        .unwrap_or_else(|_| now + chrono::Duration::hours(2));
                    let pr = recordings::PendingRecording {
                        session_id: session_id_owned.clone(),
                        bastion_id: bastion_id_owned.clone(),
                        authority: String::new(),
                        correlation_id: correlation_id_owned,
                        opened_at: now,
                        expected_by,
                    };
                    if let Err(e) = recs.pending_insert(&pr).await {
                        log::warn!(
                            "rustion: failed to insert pending recording for {}: {e}",
                            session_id_owned
                        );
                    }
                }
                // Which credential source the session was opened with. The
                // v1 route has no `credential_source` field, and material the
                // caller sent itself (in the body, not resolved into `data`)
                // wins over any source: both are `material`. On v2 a
                // `provider` source was checked against the stored profile
                // before anything was released.
                let client_material = req
                    .body
                    .as_ref()
                    .and_then(|b| b.get("credential_material"))
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.is_empty());
                let source = req.get_data("credential_source").ok().filter(|_| !client_material);
                let source_kind = source
                    .as_ref()
                    .and_then(|v| v.get("kind"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("material")
                    .to_string();
                let source_provider = source
                    .as_ref()
                    .filter(|_| source_kind == "provider")
                    .and_then(|v| v.get("provider"))
                    .and_then(|v| v.as_str())
                    .map(|p| format!(" provider={p:?}"))
                    .unwrap_or_default();
                log::info!(
                    "{}: session_id={} bastion={} candidates_tried={} credential_source={:?}{}",
                    audit::SESSION_OPEN,
                    data.get("session_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or(""),
                    data.get("bastion_name")
                        .and_then(|v| v.as_str())
                        .unwrap_or(""),
                    data.get("bastion_candidates_tried")
                        .and_then(|v| v.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0),
                    source_kind,
                    source_provider
                );
                Ok(Some(Response::data_response(Some(data))))
            }
            Err(session::SessionOpenError::NoCandidates) => Err(bv_error_response_status!(
                503,
                "bastion_unavailable: no candidate Rustion targets — every target is unhealthy, disabled, or unregistered"
            )),
            Err(session::SessionOpenError::AllRejected { attempts }) => {
                let detail = attempts
                    .iter()
                    .map(|a| format!("{}: {}", a.bastion_name, a.outcome))
                    .collect::<Vec<_>>()
                    .join("; ");
                let detail = self.bastion_rejection_detail(&detail).await;
                Err(bv_error_response_status!(
                    502,
                    &format!("bastion_rejected: {detail}")
                ))
            }
            Err(session::SessionOpenError::ExecUnavailable { attempts }) => {
                let detail = attempts
                    .iter()
                    .map(|a| format!("{}: {}", a.bastion_name, a.outcome))
                    .collect::<Vec<_>>()
                    .join("; ");
                Err(bv_error_response_status!(
                    409,
                    &format!("exec_unsupported: no candidate bastion can run an agent command ({detail})")
                ))
            }
            Err(e @ session::SessionOpenError::ExecKindNotEchoed { .. }) => {
                log::warn!(target: "security", "rustion: {e}");
                Err(bv_error_response_status!(502, &format!("exec_kind_not_echoed: {e}; nothing ran")))
            }
            Err(session::SessionOpenError::RdpAgentUnavailable { attempts }) => {
                // Named for the one fixable cause when it is the only one:
                // every candidate lacks an RDP listener pin.
                let unpinned = !attempts.is_empty()
                    && attempts.iter().all(|a| a.outcome.starts_with("rdp_agent_listener_unpinned:"));
                let detail = attempts
                    .iter()
                    .map(|a| format!("{}: {}", a.bastion_name, a.outcome))
                    .collect::<Vec<_>>()
                    .join("; ");
                let code = if unpinned { "rdp_agent_listener_unpinned" } else { "rdp_agent_unsupported" };
                Err(bv_error_response_status!(
                    409,
                    &format!("{code}: no candidate bastion can run an agent RDP session ({detail})")
                ))
            }
            Err(e @ session::SessionOpenError::RdpAgentKindNotEchoed { .. }) => {
                log::warn!(target: "security", "rustion: {e}");
                Err(bv_error_response_status!(502, &format!("rdp_agent_kind_not_echoed: {e}; nothing ran")))
            }
            Err(session::SessionOpenError::Refused(e)) => Err(bv_error_response_status!(400, &e.to_string())),
            Err(e) => Err(bv_error_string!(&format!("{e}"))),
        }
    }

    // ─── Connect-only session-open (v2) ─────────────────────────────

    /// The exec form of `rustion/v2/session/open`
    /// (`features/rustion-agent-exec.md`): `Some(command)` for `kind =
    /// "exec"`, `None` for an interactive open. Refused with the bastion's
    /// own codes (Rustion `docs/rustion-agent-exec.md` § Open refusals): a
    /// non-text or unknown `kind`, a `command` without the exec kind, and an
    /// exec that breaks [`envelope::validate_exec_form`].
    fn exec_form(req: &Request) -> Result<OpenForm, RvError> {
        let text = |key: &str, not_text: &str| -> Result<String, RvError> {
            match req.get_data(key) {
                Ok(Value::String(s)) => Ok(s),
                Ok(Value::Null) => Ok(String::new()),
                Ok(_) | Err(RvError::ErrRequestFieldInvalid) => {
                    let code = match key {
                        "kind" => "exec_kind_invalid",
                        "agent_session_id" => "rdp_agent_binding_invalid",
                        _ => "exec_command_invalid",
                    };
                    Err(bv_error_response_status!(400, &format!("{code}: {not_text}")))
                }
                Err(_) => Ok(String::new()),
            }
        };
        let kind = text("kind", "kind_not_text")?;
        let command = text("command", "command_not_text")?;
        let agent_session_id = text("agent_session_id", "agent_session_id_not_text")?;
        if !agent_session_id.is_empty() && kind != envelope::KIND_RDP_AGENT {
            return Err(bv_error_response_status!(
                400,
                "rdp_agent_binding_invalid: agent_session_id_without_rdp_agent_kind"
            ));
        }
        let pick = |k: &str| req.get_data(k).ok().and_then(|v| v.as_str().map(str::to_string));
        match kind.as_str() {
            "" | "interactive" if command.is_empty() => Ok(OpenForm::Interactive),
            "" | "interactive" => {
                Err(bv_error_response_status!(400, "exec_command_invalid: command_without_exec_kind"))
            }
            "exec" => {
                let protocol = pick("target_protocol").unwrap_or_default();
                let pin = pick("target_hostkey_pin");
                envelope::validate_exec_form(&command, &protocol, pin.as_deref())
                    .map_err(|e| bv_error_response_status!(400, &e.to_string()))?;
                Ok(OpenForm::Exec(command))
            }
            k if k == envelope::KIND_RDP_AGENT => {
                if !command.is_empty() {
                    return Err(bv_error_response_status!(400, "exec_command_invalid: command_without_exec_kind"));
                }
                // The call's identity: the vault's call id, of the shape the
                // resource engine mints, and the resource and profile the
                // connect gate and MFA gate below are run for.
                let id_ok = !agent_session_id.is_empty()
                    && agent_session_id.len() <= 64
                    && agent_session_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
                if !id_ok {
                    return Err(bv_error_response_status!(400, "rdp_agent_binding_invalid: agent_session_id_invalid"));
                }
                let resource = pick("resource_name").unwrap_or_default();
                let profile = pick("profile_id").unwrap_or_default();
                if profile.trim().is_empty() {
                    return Err(bv_error_response_status!(400, "rdp_agent_binding_invalid: profile_id_required"));
                }
                // The bastion logs on to the target with the sealed password
                // over NLA; no other credential is sealed for an agent.
                if pick("credential_kind").unwrap_or_default() != "rdp-password" {
                    return Err(bv_error_response_status!(
                        400,
                        "rdp_agent_credential_unsupported: an agent RDP open seals an `rdp-password` only"
                    ));
                }
                let binding = envelope::rdp_agent_binding(&agent_session_id, resource.trim(), profile.trim());
                let protocol = pick("target_protocol").unwrap_or_default();
                envelope::validate_rdp_agent_form(&binding, &protocol)
                    .map_err(|e| bv_error_response_status!(400, &e.to_string()))?;
                Ok(OpenForm::RdpAgent(binding))
            }
            _ => Err(bv_error_response_status!(400, "exec_kind_invalid: unknown_kind")),
        }
    }

    /// `POST rustion/v2/session/open` — the connect-only entry point.
    ///
    /// Differs from [`Self::handle_session_open`] in two ways:
    ///   1. It enforces a `connect` (or `read`/`root`) capability on the
    ///      resource's secret path, so an operator can be granted the
    ///      ability to open a brokered session **without** read access to
    ///      the underlying credential.
    ///   2. When the caller passes a credential *reference*
    ///      (`credential_source = {kind:"secret", secret_id:"…"}`) instead
    ///      of raw `credential_material`, BastionVault resolves the secret
    ///      server-side under its own authority — the connect-only caller
    ///      never reads it.
    ///
    /// All brokering logic (dispatcher, envelope, policy resolution) is
    /// shared with [`Self::handle_session_open`], which this delegates into once
    /// credential material is in hand. v1 never calls v2.
    pub async fn handle_session_open_v2(
        &self,
        b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let resource_name =
            req.get_data("resource_name").ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();
        if resource_name.is_empty() {
            return Err(bv_error_response_status!(400, "v2 session/open requires `resource_name`"));
        }
        // (0) The exec form (features/rustion-agent-exec.md), checked against
        // the bastion's own open rules before the connect gate, MFA and any
        // credential resolver, so a malformed request costs nothing.
        let exec = Self::exec_form(req)?;

        // Namespace split for this request (see
        // [`Self::namespace_sub_request_prefix`]): the bastion fleet, the
        // master signing cert, and the PKI mount it is minted from are
        // always the ROOT namespace's, but the endpoint credential sealed
        // into the envelope belongs to the resource, which lives in the
        // caller's namespace. Everything below that touches the resource —
        // the connect gate and both credential resolvers — is qualified
        // with this prefix; the master/PKI path deliberately is not.
        let ns_prefix = self.namespace_sub_request_prefix(req).await?;

        // (1) Connect-capability gate on the resource's secret path. This
        // is a SECOND ACL check, distinct from the `Write` check post_auth
        // already ran on `rustion/v2/session/open` itself: that guards who
        // may call the endpoint; this guards who may connect to *this*
        // resource. `read`/`root` imply connect, so existing read+connect
        // users keep working with no policy change — and see
        // [`Self::may_connect_resource`] for why ownership- and share-derived
        // access has to be probed separately from an explicit grant.
        if !self.may_connect_resource(req, &ns_prefix, &resource_name).await? {
            return Err(RvError::ErrPermissionDenied);
        }
        // Retained for the server-side credential resolver below, which
        // attributes its privileged read to the connecting operator.
        let auth = req.auth.clone().ok_or_else(|| bv_error_response_status!(401, "no authenticated caller"))?;

        // (1a) A `provider` credential source (features/self-accounts.md §6):
        // everything that can refuse without the provider runs here, before
        // the MFA gate, so a fixable refusal costs the operator no ticket.
        // `None` for every other source.
        let provider_open = self.provider_open_preflight(req, &ns_prefix, &resource_name).await?;

        // (1b) Connect-time MFA gate. The `require_mfa` flag is read off the
        // *stored* connection profile, never from this request body, so a
        // patched client cannot declare itself exempt. Deliberately placed
        // before every credential resolver below: on a gated profile nothing
        // is minted, read, or sealed until the ticket has been redeemed.
        //
        // A gated profile with no `profile_id` in the request fails closed —
        // `enforce` cannot find the profile, so the caller gets the explicit
        // "profile_id is required" refusal below rather than a silent pass.
        // `mfa_verified` is attested to a credential provider only when the gate
        // actually redeemed a ticket for this open.
        let mut mfa_verified = false;
        {
            let profile_id = req
                .get_data("profile_id")
                .ok()
                .and_then(|v| v.as_str().map(|s| s.trim().to_string()))
                .unwrap_or_default();
            let ticket = req
                .get_data("connect_ticket")
                .ok()
                .and_then(|v| v.as_str().map(|s| s.trim().to_string()))
                .unwrap_or_default();

            // No gate service means no gated profiles anywhere, so there is
            // nothing to enforce and nothing to fail closed against.
            if let Some(gate) = self.core.connect_mfa() {
                if profile_id.is_empty() {
                    // No profile named: verify that *no* profile on this
                    // resource is gated before letting an unattributed open
                    // through. A caller that omits `profile_id` on a resource
                    // carrying any gated profile is refused rather than routed
                    // around the gate.
                    if gate.resource_has_gated_profile(&ns_prefix, &resource_name).await? {
                        return Err(bv_error_response_status!(
                            400,
                            "mfa_required: this resource has a connection profile that requires \
                             MFA re-validation. Pass `profile_id` (and `connect_ticket` when the \
                             named profile is gated) so the server can evaluate the gate."
                        ));
                    }
                } else {
                    let ticket_opt = if ticket.is_empty() { None } else { Some(ticket.as_str()) };
                    let granted = match gate.enforce(req, &ns_prefix, &resource_name, &profile_id, ticket_opt).await {
                        Ok(g) => g,
                        Err(e) => {
                            if let Some(open) = &provider_open {
                                open.denied(crate::kernel_api::provider::reason::MFA_REQUIRED);
                            }
                            return Err(e);
                        }
                    };
                    if let Some(record) = granted {
                        mfa_verified = true;
                        log::info!(
                            "connect.mfa.authorized transport=rustion resource={resource_name} \
                             profile={profile_id} principal={} method={}",
                            record.principal,
                            record.method
                        );
                    }
                }
            }
        }

        // (2) Server-side credential resolution. Only when the caller did
        // not already supply raw `credential_material` (the deferred
        // ldap/ssh-engine/pki kinds still resolve client-side and pass
        // material through). The `secret` kind is resolved here so a
        // connect-only caller never needs `read` on the secret.
        let cred_material_present =
            req.get_data("credential_material").ok().and_then(|v| v.as_str().map(|s| !s.is_empty())).unwrap_or(false);
        let is_provider = provider_open.is_some();
        if let Some(open) = provider_open {
            // The provider releases the operator's account; it is sealed into
            // the envelope like a resolved `secret`, and never returned.
            self.provider_open_release(req, open, mfa_verified).await?;
        } else if !cred_material_present {
            let cs = req.get_data("credential_source").ok().ok_or_else(|| {
                bv_error_response_status!(400, "v2 session/open requires `credential_material` or `credential_source`")
            })?;
            let kind = cs.get("kind").and_then(|v| v.as_str()).unwrap_or_default();
            match kind {
                "secret" => {
                    let secret_id = cs
                        .get("secret_id")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| bv_error_response_status!(400, "credential_source.secret_id is required"))?
                        .to_string();
                    let requested_kind = req
                        .get_data("credential_kind")
                        .ok()
                        .and_then(|v| v.as_str().map(|s| s.trim().to_string()))
                        .unwrap_or_default();
                    let (material_b64, username, resolved_kind) = self
                        .resolve_secret_credential(&ns_prefix, &resource_name, &secret_id, &requested_kind, &auth)
                        .await?;
                    let data = req.data.get_or_insert_with(Map::new);
                    data.insert("credential_material".into(), Value::String(material_b64));
                    // The kind follows what the secret actually holds: a stored private key
                    // travels as `ssh-key`, not as a password the bastion would fail to use.
                    data.insert("credential_kind".into(), Value::String(resolved_kind.into()));
                    if let Some(u) = username {
                        if data.get("credential_username").and_then(|v| v.as_str()).unwrap_or_default().is_empty() {
                            data.insert("credential_username".into(), Value::String(u));
                        }
                    }
                }
                "ssh-engine" => {
                    // Brokered minting on the Rustion path. The ephemeral
                    // keypair is minted + signed inside the vault process
                    // (never reaching the GUI / JS), sealed into the
                    // envelope, and zeroized here the instant the b64
                    // material is in hand. Rustion decrypts the (key, cert)
                    // pair inside its own process and authenticates to the
                    // target with cert-based publickey auth.
                    let ssh_mount = cs
                        .get("ssh_mount")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().trim_end_matches('/').to_string())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| bv_error_response_status!(400, "credential_source.ssh_mount is required"))?;
                    let ssh_role = cs
                        .get("ssh_role")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| bv_error_response_status!(400, "credential_source.ssh_role is required"))?
                        .to_string();
                    let mode = cs.get("mode").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("ca");
                    match mode {
                        "ca" => {
                            let principal = req
                                .get_data("credential_username")
                                .ok()
                                .and_then(|v| v.as_str().map(|s| s.to_string()))
                                .filter(|s| !s.is_empty());
                            let minted = self
                                .mint_brokered_ssh_cert(
                                    &ns_prefix,
                                    &ssh_mount,
                                    &ssh_role,
                                    principal.as_deref(),
                                    exec.exec(),
                                    req.get_data("target_host")
                                        .ok()
                                        .and_then(|v| v.as_str().map(|s| s.to_string()))
                                        .as_deref(),
                                    &kernel_api::identity::requester_label(req),
                                )
                                .await?;
                            let data = req.data.get_or_insert_with(Map::new);
                            data.insert("credential_kind".into(), Value::String("ssh-cert".into()));
                            data.insert("credential_material".into(), Value::String(minted.private_key_b64));
                            data.insert("credential_cert".into(), Value::String(minted.certificate));
                            data.insert("credential_serial".into(), Value::String(minted.serial.clone()));
                            if let Some(p) = principal {
                                if data
                                    .get("credential_username")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or_default()
                                    .is_empty()
                                {
                                    data.insert("credential_username".into(), Value::String(p));
                                }
                            }
                        }
                        "otp" => {
                            // The `ssh-otp` envelope kind is implemented +
                            // unit-tested, but no enrolled Rustion can yet
                            // consume it (the materialiser is tracked
                            // cross-repo). Fail closed rather than forward an
                            // artifact the bastion will reject — never a
                            // silent fallthrough to direct or shared-cred.
                            return Err(bv_error_response_status!(
                                501,
                                "ssh_otp_rustion_unsupported: brokered SSH OTP cannot be \
                                 forwarded through a Rustion bastion yet (the bastion's \
                                 ssh-otp materialiser is not deployed). Use the direct \
                                 connect path for OTP brokering, or `ca` mode through Rustion."
                            ));
                        }
                        other => {
                            return Err(bv_error_response_status!(
                                400,
                                &format!(
                                    "brokered ssh-engine mode `{other}` cannot be forwarded \
                                     through Rustion; `ca` (Ed25519 cert) is supported, `pqc` \
                                     is not (the bastion's russh client cannot present an \
                                     ML-DSA-65 cert). Use `ca`."
                                )
                            ));
                        }
                    }
                }
                other => {
                    return Err(bv_error_response_status!(
                        400,
                        &format!(
                            "v2 session/open server-side resolution supports \
                             credential_source.kind in {{\"secret\", \"ssh-engine\"}}; got \
                             `{other}`. Pass resolved `credential_material` for ldap/pki."
                        )
                    ));
                }
            }
        }

        // (3) Delegate to the shared brokering engine. Deliberately NOT
        // `handle_session_open` — that is the v1 entry point's own gate, and
        // the connect check above has already run.
        let opened = self.brokered_session_open(b, req, exec).await;
        if is_provider {
            provider_source::scrub_material(req);
        }
        opened
    }

    /// Resolve a resource-stored secret to base64-encoded credential material,
    /// using BastionVault's own authority — NOT the caller's `read` capability.
    /// The caller's `connect` grant must already have been verified.
    ///
    /// Returns `(material_b64, username, envelope_kind)`. A secret holding a
    /// `password` yields `ssh-password` / `rdp-password` (per `requested_kind`);
    /// one holding only a `private_key` yields `ssh-key` (OpenSSH, SSH only).
    /// A passphrase-protected or non-OpenSSH key is refused (422): the envelope
    /// has no passphrase channel, so it is never forwarded or downgraded.
    async fn resolve_secret_credential(
        &self,
        ns_prefix: &str,
        resource_name: &str,
        secret_id: &str,
        requested_kind: &str,
        auth: &crate::logical::Auth,
    ) -> Result<(String, Option<String>, &'static str), RvError> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        // The resolver writes the security-log line, attributed to the connecting operator.
        let actor = auth.metadata.get("username").map(String::as_str).unwrap_or("");
        let resolved = kernel_api::ssh_credentials::resolve_secret_credential(
            self.core.as_ref(),
            ns_prefix,
            resource_name,
            secret_id,
            &kernel_api::ssh_credentials::SecretResolution { audit_label: "rustion-connect-resolve", actor },
        )
        .await?;

        let is_rdp = requested_kind.starts_with("rdp");
        let want_key = requested_kind == "ssh-key" || (resolved.password.is_none() && !is_rdp);

        if !want_key {
            let password = resolved.password.as_ref().ok_or_else(|| {
                bv_error_response_status!(
                    422,
                    &format!(
                        "secret `{secret_id}` carries no `password` field; RDP can only be brokered with a password"
                    )
                )
            })?;
            let kind = if is_rdp { "rdp-password" } else { "ssh-password" };
            return Ok((STANDARD.encode(password.as_bytes()), resolved.username.clone(), kind));
        }

        let key = resolved.private_key.as_ref().ok_or_else(|| {
            bv_error_response_status!(
                422,
                &format!("secret `{secret_id}` carries neither a `password` nor a `private_key` field")
            )
        })?;
        let parsed = ssh_key::PrivateKey::from_openssh(key.as_bytes()).map_err(|_| {
            bv_error_response_status!(
                422,
                &format!(
                    "secret `{secret_id}` holds a `private_key` that is not a supported OpenSSH private key \
                     (Ed25519 or ECDSA, OpenSSH format); only those can be brokered through a bastion"
                )
            )
        })?;
        if parsed.is_encrypted() || resolved.passphrase.is_some() {
            return Err(bv_error_response_status!(
                422,
                &format!(
                    "secret `{secret_id}` holds a passphrase-protected private key, which cannot be brokered \
                     through a bastion (the envelope has no passphrase channel); store an unencrypted key"
                )
            ));
        }
        drop(parsed);
        Ok((STANDARD.encode(key.as_bytes()), resolved.username.clone(), "ssh-key"))
    }

    /// Mint a brokered SSH certificate for the Rustion path through the
    /// shared minter ([`kernel_api::ssh_credentials::mint_brokered_ssh_cert`]):
    /// an ephemeral Ed25519 keypair generated in-process, signed via the bound
    /// SSH engine role (`<mount>/sign/<role>`) router-direct, so a
    /// connect-only operator never needs `read` / `update` on the SSH engine
    /// mount. Returns the base64 private key (for the envelope's
    /// `credential.material`) plus the signed OpenSSH certificate text (for
    /// `credential.extra["cert"]`) and its serial. The plaintext key is
    /// zeroized when the minter's buffer drops, right after it is encoded.
    ///
    /// `ns_prefix` is the caller's namespace prefix from
    /// [`Self::namespace_sub_request_prefix`]. The SSH engine that signs the
    /// endpoint credential is the one mounted in the caller's namespace —
    /// a namespace's `ssh/` CA is what its targets' `authorized_keys` /
    /// `TrustedUserCAKeys` actually trust, so signing against the root
    /// mount would produce a certificate no namespaced target accepts (or,
    /// where a same-named root role exists, one signed by the wrong CA).
    /// Only the *bastion authentication* — master cert + its PKI mount —
    /// stays root-relative.
    async fn mint_brokered_ssh_cert(
        &self,
        ns_prefix: &str,
        ssh_mount: &str,
        ssh_role: &str,
        principal: Option<&str>,
        exec: Option<&str>,
        target_host: Option<&str>,
        requester: &str,
    ) -> Result<MintedSshCert, RvError> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let mut request = kernel_api::ssh_credentials::BrokeredCertRequest {
            principal,
            target_host,
            requester: Some(requester),
            ..Default::default()
        };
        // The exec form: the certificate binds the command as
        // `force-command`, lives at most a minute and carries no extension,
        // as the direct agent path's does (features/mcp-brokered-sessions.md
        // §5.2); a role that signs anything else is refused, not used.
        if let Some(command) = exec {
            request.critical_options.insert("force-command".to_string(), command.to_string());
            request.ttl_secs = Some(EXEC_CERT_VALIDITY_SECS);
        }
        let minted = kernel_api::ssh_credentials::mint_brokered_ssh_cert(
            self.core.as_ref(),
            ns_prefix,
            ssh_mount,
            ssh_role,
            &request,
        )
        .await?;
        if let Some(command) = exec {
            let facts = kernel_api::ssh_credentials::inspect_ssh_certificate(&minted.certificate)?;
            check_exec_certificate(&facts, command, ssh_role, chrono::Utc::now().timestamp().max(0) as u64)
                .map_err(|m| bv_error_response_status!(422, &m))?;
        }
        // Base64 the private key; the minter's zeroizing buffer drops with
        // `minted`. From here the key lives only inside the sealed envelope
        // ciphertext.
        let private_key_b64 = STANDARD.encode(minted.private_key_openssh.as_bytes());
        Ok(MintedSshCert { private_key_b64, certificate: minted.certificate.clone(), serial: minted.serial.clone() })
    }

    // ─── Phase 5: renew + kill ──────────────────────────────────────

    pub async fn handle_session_renew(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let store = self.resolve_store()?;
        let master_store = self.resolve_master_store()?;
        let master = master_store
            .get_or_init_signing_key()
            .await
            .map_err(|e| bv_error_string!(&format!("master signing key: {e}")))?;
        let authority = master_store.authority_name().await?;

        let pick = |k: &str| -> String {
            req.get_data(k).ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default()
        };
        let extend_secs = req
            .get_data("extend_secs")
            .ok()
            .and_then(|v| v.as_u64())
            .map(|n| u32::try_from(n).unwrap_or(1800))
            .unwrap_or(1800);

        let operator = self.operator_context(req).await?;
        let request = session::SessionRenewRequest {
            bastion_id: pick("bastion_id"),
            session_id: pick("session_id"),
            correlation_id: pick("correlation_id"),
            extend_secs,
        };

        match session::renew_session(&store, &master, &authority, &operator, &request).await {
            Ok(resp) => {
                let mut data = Map::new();
                data.insert("session_id".into(), Value::String(resp.session_id.clone()));
                data.insert("expires_at".into(), Value::String(resp.expires_at));
                data.insert("renewals_used".into(), Value::Number(resp.renewals_used.into()));
                data.insert("max_renewals".into(), Value::Number(resp.max_renewals.into()));
                data.insert("bastion_id".into(), Value::String(resp.bastion_id.clone()));
                log::info!(
                    "{}: session_id={} bastion={} renewals_used={}/{}",
                    audit::SESSION_RENEW,
                    resp.session_id,
                    resp.bastion_id,
                    resp.renewals_used,
                    resp.max_renewals,
                );
                Ok(Some(Response::data_response(Some(data))))
            }
            Err(session::SessionRenewError::BastionNotFound(id)) => {
                Err(bv_error_response_status!(404, &format!("bastion_not_found: {id}")))
            }
            Err(session::SessionRenewError::Http { status, body }) => {
                let detail = self.bastion_rejection_detail(&body).await;
                Err(bv_error_response_status!(status, &format!("bastion_rejected: {detail}")))
            }
            Err(e) => Err(bv_error_string!(&format!("{e}"))),
        }
    }

    pub async fn handle_session_kill(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let store = self.resolve_store()?;
        let master_store = self.resolve_master_store()?;
        let master = master_store
            .get_or_init_signing_key()
            .await
            .map_err(|e| bv_error_string!(&format!("master signing key: {e}")))?;
        let authority = master_store.authority_name().await?;

        let pick = |k: &str| -> String {
            req.get_data(k).ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default()
        };
        let operator = self.operator_context(req).await?;
        let request = session::SessionKillRequest {
            bastion_id: pick("bastion_id"),
            session_id: pick("session_id"),
            correlation_id: pick("correlation_id"),
        };

        match session::kill_session(&store, &master, &authority, &operator, &request).await {
            Ok(resp) => {
                let mut data = Map::new();
                data.insert("session_id".into(), Value::String(resp.session_id.clone()));
                data.insert("terminated_at".into(), Value::String(resp.terminated_at));
                data.insert("bastion_id".into(), Value::String(resp.bastion_id.clone()));
                log::info!("{}: session_id={} bastion={}", audit::SESSION_TERMINATE, resp.session_id, resp.bastion_id,);
                Ok(Some(Response::data_response(Some(data))))
            }
            Err(session::SessionRenewError::BastionNotFound(id)) => {
                Err(bv_error_response_status!(404, &format!("bastion_not_found: {id}")))
            }
            Err(session::SessionRenewError::Http { status, body }) => {
                let detail = self.bastion_rejection_detail(&body).await;
                Err(bv_error_response_status!(status, &format!("bastion_rejected: {detail}")))
            }
            Err(e) => Err(bv_error_string!(&format!("{e}"))),
        }
    }

    // ─── Phase 9.2: attest + deenrol ───────────────────────────────

    /// POST rustion/authority/attest — runs the periodic re-attestation
    /// sweep across every enrolled bastion (or one if `bastion_id` is
    /// supplied). Returns the per-target outcome list; emits a
    /// `rustion.master.attest` audit row for each success.
    pub async fn handle_authority_attest(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_store()?;
        let master_store = self.resolve_master_store()?;
        let master = master_store
            .get_or_init_signing_key()
            .await
            .map_err(|e| bv_error_string!(&format!("master signing key: {e}")))?;
        let authority = master_store.authority_name().await?;
        let operator = self.operator_context(req).await?;
        let bastion_id =
            req.get_data("bastion_id").ok().and_then(|v| v.as_str().map(|s| s.to_string())).filter(|s| !s.is_empty());

        let mut outcomes = if let Some(id) = bastion_id {
            match enrolment::attest_bastion(&store, &master, &authority, &operator, &id).await {
                Ok(r) => {
                    log::info!("{}: bastion={} correlation={}", audit::MASTER_ATTEST, r.bastion_id, r.correlation_id);
                    enrolment::AttestAllResult {
                        attempted: 1,
                        succeeded: 1,
                        failed: 0,
                        results: vec![enrolment::AttestOutcome::Ok(r)],
                    }
                }
                Err(e) => enrolment::AttestAllResult {
                    attempted: 1,
                    succeeded: 0,
                    failed: 1,
                    results: vec![enrolment::AttestOutcome::Err { bastion_id: id, error: e.to_string() }],
                },
            }
        } else {
            let r = enrolment::attest_all(&store, &master, &authority, &operator)
                .await
                .map_err(|e| bv_error_string!(&format!("attest_all: {e}")))?;
            for o in &r.results {
                if let enrolment::AttestOutcome::Ok(ok) = o {
                    log::info!("{}: bastion={} correlation={}", audit::MASTER_ATTEST, ok.bastion_id, ok.correlation_id);
                }
            }
            r
        };
        // `authority/attest` is the natural "does the fleet still accept my
        // master?" probe, so a signature refusal here must not come back as
        // an opaque `signature_invalid` either — name the key we signed with.
        for o in &mut outcomes.results {
            if let enrolment::AttestOutcome::Err { error, .. } = o {
                *error = self.bastion_rejection_detail(error).await;
            }
        }
        let value = serde_json::to_value(&outcomes).map_err(|e| bv_error_string!(&format!("encode: {e}")))?;
        let data = match value {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        Ok(Some(Response::data_response(Some(data))))
    }

    /// POST rustion/target/deenrol — send a signed `deenrol` envelope
    /// to the named bastion. Idempotent: a 404/410 from the bastion is
    /// treated as success (it already forgot us). Emits a
    /// `rustion.target.deenrolled` audit row on success. The caller is
    /// expected to subsequently delete the local target registry entry.
    pub async fn handle_target_deenrol(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_store()?;
        let master_store = self.resolve_master_store()?;
        let master = master_store
            .get_or_init_signing_key()
            .await
            .map_err(|e| bv_error_string!(&format!("master signing key: {e}")))?;
        let authority = master_store.authority_name().await?;
        let operator = self.operator_context(req).await?;
        let bastion_id =
            req.get_data("bastion_id").ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();
        let reason = req
            .get_data("reason")
            .ok()
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_else(|| "operator-deleted".to_string());
        let target = store
            .get_target(&bastion_id)
            .await?
            .ok_or_else(|| bv_error_response_status!(404, &format!("bastion_not_found: {bastion_id}")))?;
        let result = enrolment::deenrol_bastion(&target, &master, &authority, &operator, &reason)
            .await
            .map_err(|e| bv_error_string!(&format!("{e}")))?;
        log::info!(
            "{}: bastion={} correlation={} reason={}",
            audit::TARGET_DEENROLLED,
            result.bastion_id,
            result.correlation_id,
            reason,
        );
        let mut data = Map::new();
        data.insert("bastion_id".into(), Value::String(result.bastion_id));
        data.insert("correlation_id".into(), Value::String(result.correlation_id));
        data.insert("reason".into(), Value::String(reason));
        Ok(Some(Response::data_response(Some(data))))
    }

    /// Path prefix to prepend to router-direct sub-requests this module issues
    /// on behalf of the calling operator — `""` for root, `"<ns_path>/"` for a
    /// namespaced caller.
    ///
    /// `rustion/` is a deployment-global mount: the namespace router leaves its
    /// request path untouched and records the active namespace on
    /// `req.namespace_path` instead (see `rewrite_request_for_namespace`). That
    /// split is deliberate and is the whole namespace model for this feature:
    ///
    /// * **Bastion authentication stays at root.** The enrolled bastion fleet,
    ///   the master signing keypair, and the PKI mount that mints it live only
    ///   in the root mount table. A child namespace never enrols its own
    ///   Rustion; selecting `rustion` transport inside a namespace uses the
    ///   root-configured fleet and the root-issued master cert, so the envelope
    ///   is signed by the one authority Rustion has approved. Those code paths
    ///   (`MasterStore`, `<pki_mount>/issue/<role>`) are deliberately *not*
    ///   prefixed — see [`master`].
    /// * **The endpoint credential comes from the namespace.** The resource,
    ///   its stored secrets, and the SSH/PKI engine that signs its login
    ///   credential all live in the caller's namespace. Every sub-request that
    ///   resolves that material must be re-qualified with this prefix,
    ///   otherwise it silently resolves against the root namespace — 404-ing
    ///   for a namespace-only mount, or worse, signing with the root CA /
    ///   reading a same-named root secret.
    ///
    /// Because `rustion/` is header-scoped, the pipeline has *not* wired the
    /// namespace's mounts into the shared router trie for us, so this also
    /// ensures that router before handing back a prefix that depends on it.
    ///
    /// An unknown / unresolvable namespace yields `""` (root), matching the
    /// best-effort behaviour of the header-scoped branch in the router.
    /// `pub` because the namespace-scoping tests that pin it — a missing
    /// header must resolve root-relative, an empty one must not be treated as
    /// a namespace, and a named one must scope every sub-request — had to move
    /// to the root crate, where `test_utils` can stand up a vault.
    pub async fn namespace_sub_request_prefix(&self, req: &Request) -> Result<String, RvError> {
        crate::kernel_api::namespace::caller_namespace_prefix(&self.core, req).await
    }

    pub async fn handle_recordings_list(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let recordings = self.resolve_recordings_store()?;
        let ids = recordings.list_ids().await?;

        // Namespace scoping. The `rustion/` mount is deployment-global and its
        // recordings index is a single flat store, but a recording is produced
        // against a session target host. In a non-root namespace we surface only
        // the recordings whose `target_host` matches a resource (hostname/IP)
        // that namespace owns, so operators see the recordings relevant to their
        // namespace's assets. The root/global namespace (no namespace header)
        // sees every recording; a recording whose host matches no namespace
        // resource therefore remains visible only at root.
        let ids = match self.namespace_resource_hosts(req).await? {
            None => ids,
            Some(hosts) => {
                let mut kept = Vec::with_capacity(ids.len());
                for id in ids {
                    if let Some(entry) = recordings.get(&id).await? {
                        let host = entry.target_host.trim().to_lowercase();
                        // Match on the full host or the host portion before any
                        // `:port` suffix, so `db01:22` still matches resource `db01`.
                        let bare = host.split(':').next().unwrap_or(host.as_str());
                        if hosts.contains(host.as_str()) || hosts.contains(bare) {
                            kept.push(id);
                        }
                    }
                }
                kept
            }
        };

        let mut data = Map::new();
        data.insert("recordings".into(), Value::Array(ids.into_iter().map(Value::String).collect()));
        Ok(Some(Response::data_response(Some(data))))
    }

    /// Resolve the set of resource hosts (`hostname` + `ip_address`, lowercased)
    /// defined in the request's active namespace `resources/` mount.
    ///
    /// Returns `None` when the request carries no namespace header or targets the
    /// root/global namespace — the caller then applies no per-namespace filtering
    /// (root sees every recording). Returns `Some(set)` for a non-root namespace;
    /// an empty set means the namespace owns no matching resources, so no
    /// recordings are surfaced there.
    async fn namespace_resource_hosts(
        &self,
        req: &Request,
    ) -> Result<Option<std::collections::HashSet<String>>, RvError> {
        use crate::kernel_api::namespace::{namespace_header_from_map, namespace_logical_prefix};

        let Some(raw) = namespace_header_from_map(req.headers.as_ref()) else {
            return Ok(None);
        };
        let raw = raw.trim();
        if raw.is_empty() {
            return Ok(None);
        }

        let Some(namespaces) = self.core.namespaces() else {
            return Ok(None);
        };
        let Some(ns) = namespaces.resolve(raw).await? else {
            // Unknown namespace header → it can own no resources.
            return Ok(Some(std::collections::HashSet::new()));
        };
        if ns.is_root() {
            return Ok(None); // root/global sees everything
        }

        // `rustion/` is header-scoped, so the request pipeline did NOT wire the
        // namespace's mount router for us — ensure it, then find its resources
        // mount and read the resource metadata directly from that mount's view.
        let router = namespaces.ensure_router(&ns.uuid, &ns.path).await?;
        let mount_uuid = {
            let entries = router.mounts.entries.read()?;
            match entries.get("resources/") {
                Some(entry) => Some(entry.read()?.uuid.clone()),
                None => None,
            }
        };
        let Some(mount_uuid) = mount_uuid else {
            // Namespace has no resources mount → owns no hosts.
            return Ok(Some(std::collections::HashSet::new()));
        };

        // The resource mount stores each record under `meta/<name>`. Parse the
        // host fields directly out of the JSON rather than deserializing the full
        // `ResourceEntry` — the persisted metadata omits absent fields (e.g.
        // `name`, which is carried by the key), so a strict struct decode fails.
        let prefix = format!("{}{}/", namespace_logical_prefix(&ns.uuid), mount_uuid);
        let view = crate::storage::barrier_view::BarrierView::new(self.core.barrier().clone(), &prefix);

        let mut hosts = std::collections::HashSet::new();
        for entry in view.get_entries("meta/").await? {
            let Ok(meta) = serde_json::from_slice::<serde_json::Value>(&entry.value) else {
                continue;
            };
            for field in ["hostname", "ip_address"] {
                if let Some(host) = meta.get(field).and_then(|v| v.as_str()) {
                    let host = host.trim().to_lowercase();
                    if !host.is_empty() {
                        hosts.insert(host);
                    }
                }
            }
        }
        Ok(Some(hosts))
    }

    pub async fn handle_recording_read(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let recordings = self.resolve_recordings_store()?;
        let rid = req.path.trim_start_matches("recordings/").to_string();
        let Some(entry) = recordings.get(&rid).await? else {
            return Err(bv_error_response_status!(404, &format!("recording `{rid}` not found")));
        };
        let json = serde_json::to_value(&entry).map_err(|e| bv_error_string!(&format!("encode recording: {e}")))?;
        let data = json.as_object().cloned().unwrap_or_default();
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_recording_blob(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let store = self.resolve_store()?;
        let recordings = self.resolve_recordings_store()?;
        // Path looks like `recordings/<rid>/blob` after the mount
        // strip. Pull the rid out by walking the components.
        let rid = req.path.strip_prefix("recordings/").and_then(|s| s.strip_suffix("/blob")).unwrap_or("").to_string();
        if rid.is_empty() {
            return Err(bv_error_response_status!(400, "recording_id is required"));
        }
        // Whole artifact in one response. Kept for compatibility with
        // clients written before the chunk route (and it is the
        // cheaper path for a small recording), but every byte lands in
        // one JSON body: a client with a response-size limit — ureq
        // defaults to 10 MB — cannot read a large recording this way.
        // `blob/chunk/<n>` is the size-independent route.
        //
        // Both routes go through `fetch_blob_cached`, which refuses
        // (409) an artifact whose bytes do not hash to the digest on
        // record for that recording.
        let artifact = recordings::fetch_blob_cached(&store, &recordings, &self.stores.blobs, &rid).await?;
        let mut data = Map::new();
        data.insert("recording_id".into(), Value::String(rid));
        data.insert("format".into(), Value::String(artifact.format.clone()));
        data.insert("sha256".into(), Value::String(artifact.sha256.clone()));
        data.insert("digest_verified".into(), Value::Bool(artifact.digest_verified));
        data.insert("bytes_b64".into(), Value::String(STANDARD.encode(artifact.bytes.as_slice())));
        data.insert("size_bytes".into(), Value::Number((artifact.bytes.len() as u64).into()));
        Ok(Some(Response::data_response(Some(data))))
    }

    /// `GET rustion/recordings/<rid>/blob/chunk/<n>` — one fixed-size
    /// slice of a recording artifact.
    ///
    /// The size-independent replacement for `/blob`. A caller reads
    /// chunk 0, learns `chunk_count` / `size_bytes` from the response,
    /// and keeps reading until `eof` — so playback of an arbitrarily
    /// large recording never depends on one response being small
    /// enough to buffer. Each chunk is
    /// [`CHUNK_BYTES`](crate::blob_cache::CHUNK_BYTES) of artifact
    /// (~5.6 MB base64), deliberately under the 10 MB default read
    /// limit of a stock ureq client.
    ///
    /// `sha256` is the digest of the **whole** artifact on every chunk,
    /// so a caller verifies the assembled bytes exactly as it did with
    /// the single-shot route. The vault has already verified them: the
    /// artifact was checked against the digest on record before it was
    /// cached, so no chunk of a corrupted artifact is ever served (see
    /// `recordings::fetch_blob_cached`). `digest_verified` says whether
    /// there was a digest on record to check against at all; the
    /// caller's own check remains worthwhile as a check of the
    /// vault→caller leg.
    ///
    /// Same ACL surface as `/blob`: it sits under
    /// `rustion/recordings/*`, which is the glob that grants recording
    /// *bytes* (`rustion/recordings/+` remains metadata-only).
    pub async fn handle_recording_blob_chunk(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        use crate::blob_cache::{chunk_count, chunk_range, CHUNK_BYTES};
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let store = self.resolve_store()?;
        let recordings = self.resolve_recordings_store()?;
        // `recordings/<rid>/blob/chunk/<n>` after the mount strip. The
        // route regex has already proven the shape; parse defensively
        // anyway so a direct in-process call can't index out of range.
        let rest = req.path.strip_prefix("recordings/").unwrap_or("");
        let (rid, index) = match rest.split_once("/blob/chunk/") {
            Some((rid, n)) => match n.parse::<usize>() {
                Ok(n) => (rid.to_string(), n),
                Err(_) => return Err(bv_error_response_status!(400, "chunk index must be a non-negative integer")),
            },
            None => return Err(bv_error_response_status!(400, "expected recordings/<rid>/blob/chunk/<n>")),
        };
        if rid.is_empty() {
            return Err(bv_error_response_status!(400, "recording_id is required"));
        }

        let artifact = recordings::fetch_blob_cached(&store, &recordings, &self.stores.blobs, &rid).await?;
        let total = artifact.bytes.len();
        let count = chunk_count(total);
        let Some((start, end)) = chunk_range(total, index) else {
            // 416 rather than 404: the recording exists, the range
            // does not. A client that lost track of `chunk_count` can
            // read it off this message and correct itself.
            return Err(bv_error_response_status!(
                416,
                &format!("chunk {index} is past the end of `{rid}`: {count} chunk(s), {total} bytes")
            ));
        };

        let mut data = Map::new();
        data.insert("recording_id".into(), Value::String(rid));
        data.insert("format".into(), Value::String(artifact.format.clone()));
        data.insert("sha256".into(), Value::String(artifact.sha256.clone()));
        data.insert("digest_verified".into(), Value::Bool(artifact.digest_verified));
        data.insert("size_bytes".into(), Value::Number((total as u64).into()));
        data.insert("chunk_index".into(), Value::Number((index as u64).into()));
        data.insert("chunk_count".into(), Value::Number((count as u64).into()));
        data.insert("chunk_size".into(), Value::Number((CHUNK_BYTES as u64).into()));
        data.insert("offset".into(), Value::Number((start as u64).into()));
        data.insert("chunk_len".into(), Value::Number(((end - start) as u64).into()));
        data.insert("eof".into(), Value::Bool(index + 1 >= count));
        data.insert("bytes_b64".into(), Value::String(STANDARD.encode(&artifact.bytes[start..end])));
        Ok(Some(Response::data_response(Some(data))))
    }

    // ─── Phase 8.6 — keystroke transcripts ──────────────────────────

    /// `GET rustion/recordings/<rid>/keystrokes` — one recording's
    /// version-4 keystroke transcript.
    ///
    /// Reads the stored (cold) index rather than re-fetching the
    /// artifact: the transcript was derived once, after the artifact's
    /// digest was checked against the sidecar. A recording with no
    /// index yet comes back as an explicit `state` the GUI renders as
    /// "not indexed", never as an empty transcript.
    ///
    /// Redacted runs are returned withheld — `text: null` plus their
    /// `reason` and character count. There is no code path here or
    /// below that tries to reconstruct one.
    ///
    /// Emits `recording.transcript.accessed`, distinct from
    /// `recording.replayed`: watching the screen and reading what was
    /// typed are different acts and an auditor needs to tell them
    /// apart.
    pub async fn handle_recording_keystrokes(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let recordings = self.resolve_recordings_store()?;
        let keystrokes = self.resolve_keystroke_store()?;
        let rid =
            req.path.strip_prefix("recordings/").and_then(|s| s.strip_suffix("/keystrokes")).unwrap_or("").to_string();
        if rid.is_empty() {
            return Err(bv_error_response_status!(400, "recording_id is required"));
        }
        let Some(entry) = recordings.get(&rid).await? else {
            return Err(bv_error_response_status!(404, &format!("recording `{rid}` not found")));
        };

        let mut data = Map::new();
        data.insert("recording_id".into(), Value::String(rid.clone()));
        data.insert("session_id".into(), Value::String(entry.session_id.clone()));
        data.insert("format".into(), Value::String(entry.format.clone()));
        // The hot entry's verdict, so a caller that gets no transcript
        // still learns *why*: not indexed yet, versus the feature
        // having been off for that session.
        data.insert(
            "state".into(),
            Value::String(if entry.keystroke_state.is_empty() {
                "not-indexed".to_string()
            } else {
                entry.keystroke_state.clone()
            }),
        );
        data.insert("keystroke_metadata".into(), Value::Bool(entry.keystroke_metadata));

        let stored = keystrokes.get(&rid).await?;
        match &stored {
            Some(index) => {
                let json = serde_json::to_value(index)
                    .map_err(|e| bv_error_string!(&format!("encode keystroke transcript: {e}")))?;
                if let Some(obj) = json.as_object() {
                    for (k, v) in obj {
                        data.insert(k.clone(), v.clone());
                    }
                }
                // Never presentable as "verified free of secrets":
                // redaction on the bastion is best-effort by
                // specification and every consumer has to say so.
                data.insert(
                    "redaction_disclaimer".into(),
                    Value::String(
                        "Redaction is best-effort on the recording bastion. A transcript \
                         without redacted runs has not been verified free of secrets."
                            .into(),
                    ),
                );
            }
            None => {
                data.insert("runs".into(), Value::Array(Vec::new()));
                data.insert("search_text".into(), Value::String(String::new()));
            }
        }

        let actor = req
            .auth
            .as_ref()
            .and_then(|a| a.metadata.get("username").cloned())
            .unwrap_or_else(|| "(unauthenticated)".into());
        // Counts and verdicts only. Not a character of typed text.
        log::info!(
            "{}: recording_id={rid} session_id={} actor={actor} state={} runs={} \
             redacted_runs={} chars={} text_decoding={} rebuilt={} source={}",
            audit::RECORDING_TRANSCRIPT_ACCESSED,
            entry.session_id,
            if entry.keystroke_state.is_empty() { "not-indexed" } else { entry.keystroke_state.as_str() },
            stored.as_ref().map(|i| i.runs.len()).unwrap_or(0),
            stored.as_ref().map(|i| i.runs.iter().filter(|r| r.redacted).count()).unwrap_or(0),
            stored.as_ref().map(|i| i.chars_indexed).unwrap_or(0),
            stored.as_ref().map(|i| i.text_decoding.as_str()).unwrap_or(""),
            stored.as_ref().map(|i| i.rebuilt).unwrap_or(false),
            stored.as_ref().map(|i| i.source.as_str()).unwrap_or(""),
        );

        Ok(Some(Response::data_response(Some(data))))
    }

    /// `POST rustion/recordings/keystrokes/index` — build or refresh
    /// the transcript index.
    ///
    /// With a `recording_id`, indexes that one. Without, sweeps every
    /// `rdp-rec` recording that has no current transcript, bounded by
    /// [`keystroke_index::SWEEP_BATCH`] — each recording costs a full
    /// artifact fetch, because the bastion's blob endpoint serves
    /// whole files and honours no `Range`.
    pub async fn handle_keystrokes_index(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_store()?;
        let recordings = self.resolve_recordings_store()?;
        let keystrokes = self.resolve_keystroke_store()?;
        let recording_id = req
            .get_data("recording_id")
            .ok()
            .and_then(|v| v.as_str().map(|s| s.trim().to_string()))
            .unwrap_or_default();
        let force = req.get_data("force").ok().and_then(|v| v.as_bool()).unwrap_or(false);

        let mut data = Map::new();
        if recording_id.is_empty() {
            let report =
                keystroke_index::index_sweep(&store, &recordings, &keystrokes, keystroke_index::SWEEP_BATCH).await?;
            let json =
                serde_json::to_value(&report).map_err(|e| bv_error_string!(&format!("encode sweep report: {e}")))?;
            if let Some(obj) = json.as_object() {
                for (k, v) in obj {
                    data.insert(k.clone(), v.clone());
                }
            }
        } else {
            let report =
                keystroke_index::index_recording(&store, &recordings, &keystrokes, &recording_id, force).await?;
            let json =
                serde_json::to_value(&report).map_err(|e| bv_error_string!(&format!("encode index report: {e}")))?;
            if let Some(obj) = json.as_object() {
                for (k, v) in obj {
                    data.insert(k.clone(), v.clone());
                }
            }
        }
        Ok(Some(Response::data_response(Some(data))))
    }

    /// `POST rustion/recordings/keystroke-search` — find sessions by
    /// what was typed in them.
    ///
    /// The query travels in the request body and is **never logged**,
    /// never echoed into an error and never placed in a URL. Matching
    /// runs per-run over non-redacted text, so a hit cannot come from
    /// a withheld run.
    ///
    /// The response states `scanned` and `unindexed` alongside the
    /// hits: a search that found nothing must not read as "nobody
    /// typed that" when the reason is that half the corpus has no
    /// transcript index yet.
    pub async fn handle_keystroke_search(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let recordings = self.resolve_recordings_store()?;
        let keystrokes = self.resolve_keystroke_store()?;
        let query = req.get_data("query").ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();
        if query.trim().is_empty() {
            return Err(bv_error_response_status!(400, "query is required"));
        }
        let limit = req
            .get_data("limit")
            .ok()
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .filter(|n| *n > 0)
            .unwrap_or(keystroke_index::DEFAULT_SEARCH_LIMIT);

        // Namespace scoping, same rule as the recordings list: in a
        // non-root namespace only recordings whose `target_host`
        // matches a resource that namespace owns are searchable.
        // Applied by narrowing the candidate set *before* any
        // transcript is opened, so a namespaced operator's query never
        // touches another namespace's typed text.
        let candidates = match self.namespace_resource_hosts(req).await? {
            None => None,
            Some(hosts) => {
                let mut allowed = std::collections::HashSet::new();
                for id in recordings.list_ids().await? {
                    if let Some(entry) = recordings.get(&id).await? {
                        let host = entry.target_host.trim().to_lowercase();
                        let bare = host.split(':').next().unwrap_or(host.as_str());
                        if hosts.contains(host.as_str()) || hosts.contains(bare) {
                            allowed.insert(id);
                        }
                    }
                }
                Some(allowed)
            }
        };

        let report =
            keystroke_index::search_transcripts(&recordings, &keystrokes, &query, limit, candidates.as_ref()).await?;

        let actor = req
            .auth
            .as_ref()
            .and_then(|a| a.metadata.get("username").cloned())
            .unwrap_or_else(|| "(unauthenticated)".into());
        // Counts only. `query` is deliberately absent — logging what
        // an auditor searched for would put typed-text fragments in
        // the log pipeline, which is precisely what the transcript
        // rules forbid. `query_chars` is enough to tell a real search
        // from an empty one without describing it.
        log::info!(
            "{}: actor={actor} query_chars={} hits={} scanned={} unindexed={} truncated={}",
            audit::RECORDING_TRANSCRIPT_SEARCHED,
            query.trim().chars().count(),
            report.hits.len(),
            report.scanned,
            report.unindexed,
            report.truncated,
        );

        let json =
            serde_json::to_value(&report).map_err(|e| bv_error_string!(&format!("encode search report: {e}")))?;
        let mut data = json.as_object().cloned().unwrap_or_default();
        data.insert(
            "redaction_disclaimer".into(),
            Value::String(
                "Redacted runs carry no text and are unmatchable. Redaction is best-effort \
                 on the recording bastion, so a match list is not a complete account of \
                 what was typed."
                    .into(),
            ),
        );
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_recording_replay_log(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let recording_id =
            req.get_data("recording_id").ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();
        if recording_id.is_empty() {
            return Err(bv_error_response_status!(400, "recording_id is required"));
        }
        let sha256_mismatch = req.get_data("sha256_mismatch").ok().and_then(|v| v.as_bool()).unwrap_or(false);
        // The caller's identity is already in the audit chain via the
        // BV token; we just emit the structured log line that SOC
        // tooling joins on.
        let actor = req
            .auth
            .as_ref()
            .and_then(|a| a.metadata.get("username").cloned())
            .unwrap_or_else(|| "(unauthenticated)".into());
        log::info!(
            "{}: recording_id={} actor={} sha256_mismatch={}",
            audit::RECORDING_REPLAYED,
            recording_id,
            actor,
            sha256_mismatch
        );
        Ok(Some(Response::data_response(Some(Map::new()))))
    }

    pub async fn handle_recording_pull(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_store()?;
        let recordings = self.resolve_recordings_store()?;
        let pick = |k: &str| -> String {
            req.get_data(k).ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default()
        };
        let bastion_id = pick("bastion_id");
        let session_id = pick("session_id");
        if bastion_id.is_empty() || session_id.is_empty() {
            return Err(bv_error_response_status!(400, "bastion_id and session_id are required"));
        }
        let entry = recordings::pull_recording(&store, &recordings, &bastion_id, &session_id).await?;
        log::info!(
            "{}: recording_id={} session_id={} bastion={} mode=pull",
            audit::RECORDING_LINKED,
            entry.recording_id,
            entry.session_id,
            entry.bastion_id
        );
        let json = serde_json::to_value(&entry).map_err(|e| bv_error_string!(&format!("encode recording: {e}")))?;
        let data = json.as_object().cloned().unwrap_or_default();
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_recordings_reconcile(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_store()?;
        let recordings = self.resolve_recordings_store()?;
        let authority = self.resolve_master_store()?.authority_name().await?;
        let bastion_id =
            req.get_data("bastion_id").ok().and_then(|v| v.as_str().map(|s| s.trim().to_string())).unwrap_or_default();

        // Empty bastion_id → sweep every enrolled target. Per-bastion
        // failures are recorded rather than aborting the whole sweep, so
        // one unreachable bastion doesn't mask recoveries from the rest.
        let ids = if bastion_id.is_empty() { store.list_target_ids().await? } else { vec![bastion_id] };

        let mut reports = Vec::new();
        let mut errors = Map::new();
        let (mut total_found, mut total_imported, mut total_skipped) = (0u64, 0u64, 0u64);
        for id in ids {
            match recordings::reconcile_from_bastion(&store, &recordings, &authority, &id).await {
                Ok(rep) => {
                    total_found += rep.found as u64;
                    total_imported += rep.imported as u64;
                    total_skipped += rep.skipped_existing as u64;
                    if let Ok(v) = serde_json::to_value(&rep) {
                        reports.push(v);
                    }
                }
                Err(e) => {
                    errors.insert(id.clone(), Value::String(e.to_string()));
                    log::warn!("rustion recordings reconcile: bastion {id} failed: {e}");
                }
            }
        }
        if total_imported > 0 {
            log::info!(
                "{}: reconcile imported={} found={} skipped={}",
                audit::RECORDING_LINKED,
                total_imported,
                total_found,
                total_skipped
            );
        }

        let mut data = Map::new();
        data.insert("found".into(), Value::from(total_found));
        data.insert("imported".into(), Value::from(total_imported));
        data.insert("skipped_existing".into(), Value::from(total_skipped));
        data.insert("bastions".into(), Value::Array(reports));
        if !errors.is_empty() {
            data.insert("errors".into(), Value::Object(errors));
        }
        Ok(Some(Response::data_response(Some(data))))
    }

    // ─── Phase 7: policy + bastion groups ──────────────────────────

    pub async fn handle_policy_global_read(
        &self,
        _b: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pol = self.resolve_policy_store()?;
        let g = pol.get_global().await?;
        let data = serde_json::to_value(&g)
            .map_err(|e| bv_error_string!(&format!("encode: {e}")))?
            .as_object()
            .cloned()
            .unwrap_or_default();
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_policy_global_write(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pol = self.resolve_policy_store()?;
        let stored = pol.get_global().await?;
        let mut tier = read_tier_fields(req);
        apply_clipboard_fields(req, &mut tier, Some(&stored.tier))?;
        let g = policy::GlobalPolicy { tier, updated_at: Some(chrono::Utc::now()) };
        pol.put_global(&g).await?;
        log::info!(
            "{}: lock={} clipboard={} clipboard_files={}",
            audit::POLICY_GLOBAL_UPDATE,
            g.tier.lock,
            g.tier.clipboard.map(|c| c.as_str()).unwrap_or("(unset)"),
            g.tier.clipboard_files.map(|c| c.as_str()).unwrap_or("(unset)"),
        );
        Ok(Some(Response::data_response(Some(Map::new()))))
    }

    pub async fn handle_bastion_groups_list(
        &self,
        _b: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pol = self.resolve_policy_store()?;
        let names = pol.list_groups().await?;
        let mut data = Map::new();
        data.insert("groups".into(), Value::Array(names.into_iter().map(Value::String).collect()));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_bastion_groups_create(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pol = self.resolve_policy_store()?;
        let pick = |k: &str| -> String {
            req.get_data(k).ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default()
        };
        let name = pick("name");
        if name.is_empty() {
            return Err(bv_error_response_status!(400, "name is required"));
        }
        let members = read_string_list(req, "members");
        let selection = match pick("selection").as_str() {
            "random" => policy::Selection::Random,
            _ => policy::Selection::Ordered,
        };
        if pol.get_group(&name).await?.is_some() {
            return Err(bv_error_response_status!(409, &format!("bastion group `{name}` already exists")));
        }
        let now = chrono::Utc::now();
        let g = policy::BastionGroup {
            name: name.clone(),
            members,
            selection,
            description: pick("description"),
            created_at: now,
            updated_at: now,
        };
        pol.put_group(&g).await?;
        log::info!("{}: name={}", audit::BASTION_GROUP_UPDATE, name);
        Ok(Some(Response::data_response(Some(group_to_map(&g)))))
    }

    pub async fn handle_bastion_group_read(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pol = self.resolve_policy_store()?;
        let name = req.path.strip_prefix("bastion-groups/").unwrap_or("").to_string();
        let Some(g) = pol.get_group(&name).await? else {
            return Err(bv_error_response_status!(404, &format!("bastion group `{name}` not found")));
        };
        Ok(Some(Response::data_response(Some(group_to_map(&g)))))
    }

    pub async fn handle_bastion_group_update(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pol = self.resolve_policy_store()?;
        let name = req.path.strip_prefix("bastion-groups/").unwrap_or("").to_string();
        let Some(mut g) = pol.get_group(&name).await? else {
            return Err(bv_error_response_status!(404, &format!("bastion group `{name}` not found")));
        };
        if let Ok(members) = req.get_data("members") {
            if let Value::Array(arr) = members {
                g.members = arr.iter().filter_map(|x| x.as_str().map(String::from)).collect();
            } else if let Value::String(s) = members {
                g.members = s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
            }
        }
        if let Some(s) = req.get_data("selection").ok().and_then(|v| v.as_str().map(|s| s.to_string())) {
            g.selection = match s.as_str() {
                "random" => policy::Selection::Random,
                "ordered" => policy::Selection::Ordered,
                _ => g.selection,
            };
        }
        if let Some(d) = req.get_data("description").ok().and_then(|v| v.as_str().map(|s| s.to_string())) {
            g.description = d;
        }
        g.updated_at = chrono::Utc::now();
        pol.put_group(&g).await?;
        log::info!("{}: name={}", audit::BASTION_GROUP_UPDATE, name);
        Ok(Some(Response::data_response(Some(group_to_map(&g)))))
    }

    pub async fn handle_bastion_group_delete(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pol = self.resolve_policy_store()?;
        let name = req.path.strip_prefix("bastion-groups/").unwrap_or("").to_string();
        // Refuse the delete while any locked policy tier still pins this
        // group — otherwise a `rustion-required` lock would silently
        // degrade to the random pool. The operator must repoint or unlock
        // those tiers first.
        let locked_refs = pol.locked_group_references(&name).await?;
        if !locked_refs.is_empty() {
            return Err(bv_error_response_status!(
                409,
                &format!(
                    "bastion group `{name}` is pinned by locked tier(s): {}; repoint or unlock them before deleting",
                    locked_refs.join(", ")
                )
            ));
        }
        pol.delete_group(&name).await?;
        log::info!("{}: name={} (deleted)", audit::BASTION_GROUP_UPDATE, name);
        Ok(Some(Response::data_response(Some(Map::new()))))
    }

    // ─── Per-type policy ────────────────────────────────────────────

    pub async fn handle_policy_type_read(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pol = self.resolve_policy_store()?;
        let name = req.path.strip_prefix("policy/type/").unwrap_or("").to_string();
        match pol.get_type(&name).await? {
            Some(p) => Ok(Some(Response::data_response(Some(tier_doc_to_map(
                &p.tier,
                Some(&p.type_name),
                None,
                Some(p.updated_at),
            ))))),
            None => Err(bv_error_response_status!(404, &format!("type policy `{name}` not set"))),
        }
    }

    pub async fn handle_policy_type_write(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pol = self.resolve_policy_store()?;
        let name = req.path.strip_prefix("policy/type/").unwrap_or("").to_string();
        let stored = pol.get_type(&name).await?;
        let mut tier = read_tier_fields(req);
        apply_clipboard_fields(req, &mut tier, stored.as_ref().map(|p| &p.tier))?;
        let p = policy::TypePolicy { type_name: name.clone(), tier, updated_at: chrono::Utc::now() };
        pol.put_type(&p).await?;
        log::info!("{}: type={}", audit::POLICY_TYPE_UPDATE, name);
        Ok(Some(Response::data_response(Some(tier_doc_to_map(&p.tier, Some(&p.type_name), None, Some(p.updated_at))))))
    }

    pub async fn handle_policy_type_delete(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pol = self.resolve_policy_store()?;
        let name = req.path.strip_prefix("policy/type/").unwrap_or("").to_string();
        pol.delete_type(&name).await?;
        log::info!("{}: type={} (deleted)", audit::POLICY_TYPE_UPDATE, name);
        Ok(Some(Response::data_response(Some(Map::new()))))
    }

    // ─── Per-asset-group policy ─────────────────────────────────────

    pub async fn handle_policy_ag_read(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pol = self.resolve_policy_store()?;
        let id = req.path.strip_prefix("policy/asset-group/").unwrap_or("").to_string();
        match pol.get_asset_group(&id).await? {
            Some(p) => Ok(Some(Response::data_response(Some(tier_doc_to_map(
                &p.tier,
                None,
                Some(p.priority),
                Some(p.updated_at),
            ))))),
            None => Err(bv_error_response_status!(404, &format!("asset-group policy `{id}` not set"))),
        }
    }

    pub async fn handle_policy_ag_write(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pol = self.resolve_policy_store()?;
        let id = req.path.strip_prefix("policy/asset-group/").unwrap_or("").to_string();
        let stored = pol.get_asset_group(&id).await?;
        let mut tier = read_tier_fields(req);
        apply_clipboard_fields(req, &mut tier, stored.as_ref().map(|p| &p.tier))?;
        let priority = req.get_data("priority").ok().and_then(|v| v.as_i64()).map(|n| n as i32).unwrap_or(0);
        let p = policy::AssetGroupPolicy { asset_group_id: id.clone(), priority, tier, updated_at: chrono::Utc::now() };
        pol.put_asset_group(&p).await?;
        log::info!("{}: asset_group={} priority={}", audit::POLICY_ASSET_GROUP_UPDATE, id, priority);
        Ok(Some(Response::data_response(Some(tier_doc_to_map(&p.tier, None, Some(p.priority), Some(p.updated_at))))))
    }

    // ─── Per-resource policy ────────────────────────────────────────

    pub async fn handle_policy_res_read(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pol = self.resolve_policy_store()?;
        let id = req.path.strip_prefix("policy/resource/").unwrap_or("").to_string();
        match pol.get_resource(&id).await? {
            Some(p) => {
                Ok(Some(Response::data_response(Some(tier_doc_to_map(&p.tier, None, None, Some(p.updated_at))))))
            }
            None => Err(bv_error_response_status!(404, &format!("resource policy `{id}` not set"))),
        }
    }

    pub async fn handle_policy_res_write(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pol = self.resolve_policy_store()?;
        let id = req.path.strip_prefix("policy/resource/").unwrap_or("").to_string();
        let mut tier = read_tier_fields(req);
        // Per-resource overrides may NOT set `lock = true` — only the
        // three higher tiers can lock. Refuse a write that tries.
        if tier.lock {
            return Err(bv_error_response_status!(
                400,
                "per-resource policy may not set lock=true; locking is admin/root only"
            ));
        }
        let stored = pol.get_resource(&id).await?;
        apply_clipboard_fields(req, &mut tier, stored.as_ref().map(|p| &p.tier))?;
        // Refuse any per-resource write when an upstream tier locked
        // the corresponding knobs — the operator can't escape a
        // higher-tier lock. We do a probe-resolve to detect violations.
        let global = pol.get_global().await?;
        // (Type + AG lookups skipped here; resolver still catches them
        //  on session/open. The per-resource write check is the
        //  best-effort guard for the most common case: a
        //  globally-locked rustion-required policy.)
        let probe = policy::resolve(&global, None, &[], None);
        if !probe.locked_by.is_empty() {
            // If the operator's write would *weaken* anything the global
            // tier locked, refuse outright. Anything else is allowed.
            let proposed_res =
                policy::ResourcePolicy { resource_id: id.clone(), tier: tier.clone(), updated_at: chrono::Utc::now() };
            let test = policy::resolve(&global, None, &[], Some(&proposed_res));
            // A clipboard knob that widens a locked global ceiling is
            // refused here like a weakened transport: at connect time it
            // would only be outvoted, and a stored tier that silently does
            // nothing is a configuration lie.
            if let Some(lv) = test.lock_violation.as_ref().or(test.clipboard_lock_conflict.as_ref()) {
                return Err(bv_error_response_status!(
                    403,
                    &format!("per-resource write blocked by upstream lock on {}: {}", lv.field, lv.detail)
                ));
            }
        }
        tier.lock = false; // Defensive: per-resource never locks.
        let p = policy::ResourcePolicy { resource_id: id.clone(), tier, updated_at: chrono::Utc::now() };
        pol.put_resource(&p).await?;
        log::info!("{}: resource={}", audit::POLICY_RESOURCE_UPDATE, id);
        Ok(Some(Response::data_response(Some(tier_doc_to_map(&p.tier, None, None, Some(p.updated_at))))))
    }

    // ─── Migration action ───────────────────────────────────────────

    pub async fn handle_policy_force_rustion(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pol = self.resolve_policy_store()?;
        let confirm = req.get_data("confirm").ok().and_then(|v| v.as_bool()).unwrap_or(false);
        let current = pol.get_global().await?;
        let proposed = policy::GlobalPolicy {
            tier: policy::PolicyTier {
                transport: Some(policy::Transport::RustionRequired),
                lock: true,
                ..current.tier.clone()
            },
            updated_at: Some(chrono::Utc::now()),
        };
        let mut data = Map::new();
        data.insert(
            "current_transport".into(),
            Value::String(current.tier.transport.map(|t| t.as_str().to_string()).unwrap_or_else(|| "(unset)".into())),
        );
        data.insert("current_lock".into(), Value::Bool(current.tier.lock));
        data.insert("proposed_transport".into(), Value::String("rustion-required".into()));
        data.insert("proposed_lock".into(), Value::Bool(true));
        if confirm {
            pol.put_global(&proposed).await?;
            log::info!(
                "{}: forced transport=rustion-required + lock=true (migration action)",
                audit::POLICY_GLOBAL_UPDATE
            );
            data.insert("applied".into(), Value::Bool(true));
        } else {
            data.insert("applied".into(), Value::Bool(false));
            data.insert(
                "note".into(),
                Value::String(
                    "set confirm=true to apply. Existing per-tier overrides that try to set transport=direct will start returning 403 lock_violation."
                        .into(),
                ),
            );
        }
        Ok(Some(Response::data_response(Some(data))))
    }

    // ─── Phase 7.4: effective-policy resolver endpoint ────────────

    /// Resolve the effective policy for the given resource hints. Mirrors
    /// the resolution session/open does internally, but returns the
    /// verdict without dialing a bastion. The GUI Connect path calls this
    /// to decide whether to dial direct or route through Rustion, so a
    /// `rustion-required` policy cannot be silently bypassed by a client
    /// that never invokes session/open.
    pub async fn handle_policy_effective(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pick = |k: &str| -> String {
            req.get_data(k).ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default()
        };
        let resource_id = pick("resource_id");
        let resource_type = pick("resource_type");
        let asset_group_ids = read_string_list(req, "asset_group_ids");
        self.gate_resolver_resource(req, &resource_id).await?;

        let pol = self.resolve_policy_store()?;
        let global = pol.get_global().await?;
        let type_policy = if resource_type.is_empty() { None } else { pol.get_type(&resource_type).await? };
        let mut ag_policies: Vec<policy::AssetGroupPolicy> = Vec::new();
        for ag_id in &asset_group_ids {
            if let Some(p) = pol.get_asset_group(ag_id).await? {
                ag_policies.push(p);
            }
        }
        let resource_policy = if resource_id.is_empty() { None } else { pol.get_resource(&resource_id).await? };

        let effective = policy::resolve(&global, type_policy.as_ref(), &ag_policies, resource_policy.as_ref());

        // Resolve the bastion-group members if the resolver picked one,
        // so the caller doesn't need to fan out to /bastion-groups/<name>.
        let mut effective_bastions = effective.bastions.clone();
        let mut bastion_group_resolved: Option<String> = effective.bastion_group.clone();
        if effective_bastions.is_empty() {
            if let Some(ref group_name) = effective.bastion_group {
                if let Some(grp) = pol.get_group(group_name).await? {
                    effective_bastions = grp.members.clone();
                }
            }
        }
        let _ = &mut bastion_group_resolved; // kept for future audit surface

        let mut data = Map::new();
        data.insert("transport".into(), Value::String(effective.transport.as_str().to_string()));
        data.insert("transport_source".into(), Value::String(effective.transport_source.to_string()));
        data.insert("bastions".into(), Value::Array(effective_bastions.iter().cloned().map(Value::String).collect()));
        data.insert("bastion_group".into(), Value::String(effective.bastion_group.clone().unwrap_or_default()));
        data.insert("bastions_source".into(), Value::String(effective.bastions_source.to_string()));
        data.insert("recording".into(), Value::String(effective.recording.as_str().to_string()));
        data.insert("recording_source".into(), Value::String(effective.recording_source.to_string()));
        data.insert(
            "locked_by".into(),
            Value::Array(effective.locked_by.iter().map(|s| Value::String((*s).to_string())).collect()),
        );
        if let Some(ref lv) = effective.lock_violation {
            let mut lvm = Map::new();
            lvm.insert("locking_tier".into(), Value::String(lv.locking_tier.to_string()));
            lvm.insert("field".into(), Value::String(lv.field.to_string()));
            lvm.insert("detail".into(), Value::String(lv.detail.clone()));
            data.insert("lock_violation".into(), Value::Object(lvm));
        }
        // RDP clipboard ceilings (T35). Always present on a server that
        // knows the knobs, so a client can tell "this server has no
        // clipboard policy" (key absent) from "no tier constrains it"
        // (`bidirectional`, source `default`).
        data.insert("clipboard".into(), Value::String(effective.clipboard.as_str().to_string()));
        data.insert("clipboard_source".into(), Value::String(effective.clipboard_source.to_string()));
        data.insert("clipboard_files".into(), Value::String(effective.clipboard_files.as_str().to_string()));
        data.insert("clipboard_files_source".into(), Value::String(effective.clipboard_files_source.to_string()));
        data.insert(
            "clipboard_locked_by".into(),
            Value::Array(effective.clipboard_locked_by.iter().map(|s| Value::String((*s).to_string())).collect()),
        );
        if let Some(ref c) = effective.clipboard_lock_conflict {
            // Deliberately not `lock_violation`: callers refuse a session on
            // that key, and a clipboard conflict must not (see policy.rs).
            let mut cm = Map::new();
            cm.insert("locking_tier".into(), Value::String(c.locking_tier.to_string()));
            cm.insert("field".into(), Value::String(c.field.to_string()));
            cm.insert("detail".into(), Value::String(c.detail.clone()));
            data.insert("clipboard_lock_conflict".into(), Value::Object(cm));
        }
        Ok(Some(Response::data_response(Some(data))))
    }

    /// Phase 9.3 — dispatcher preview. Resolves the effective policy for
    /// a resource exactly like `session/open`, then runs the dispatcher
    /// against the *current* health cache and returns the candidate
    /// ordering the next Connect would walk ("Will try: A → B"), plus the
    /// targets it would skip and why. Read-only: opens no session, builds
    /// no envelope.
    pub async fn handle_dispatcher_preview(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let pick = |k: &str| -> String {
            req.get_data(k).ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default()
        };
        let resource_id = pick("resource_id");
        let resource_type = pick("resource_type");
        let asset_group_ids = read_string_list(req, "asset_group_ids");
        self.gate_resolver_resource(req, &resource_id).await?;

        let pol = self.resolve_policy_store()?;
        let global = pol.get_global().await?;
        let type_policy = if resource_type.is_empty() { None } else { pol.get_type(&resource_type).await? };
        let mut ag_policies: Vec<policy::AssetGroupPolicy> = Vec::new();
        for ag_id in &asset_group_ids {
            if let Some(p) = pol.get_asset_group(ag_id).await? {
                ag_policies.push(p);
            }
        }
        let resource_policy = if resource_id.is_empty() { None } else { pol.get_resource(&resource_id).await? };
        let effective = policy::resolve(&global, type_policy.as_ref(), &ag_policies, resource_policy.as_ref());

        // Resolve the bastion list + group + selection (mirrors session/open).
        let mut bastions = effective.bastions.clone();
        let mut group_name: Option<String> = None;
        let mut shuffle = false;
        if bastions.is_empty() {
            if let Some(ref g) = effective.bastion_group {
                if let Some(grp) = pol.get_group(g).await? {
                    bastions = grp.members.clone();
                    group_name = Some(grp.name.clone());
                    shuffle = matches!(grp.selection, policy::Selection::Random);
                }
            }
        }

        // Snapshot the registry + health the dispatcher keys off.
        let store = self.resolve_store()?;
        let ids = store.list_target_ids().await?;
        let mut targets: Vec<RustionTarget> = Vec::with_capacity(ids.len());
        for id in &ids {
            if let Some(t) = store.get_target(id).await? {
                targets.push(t);
            }
        }
        let mut health_cache: Vec<(String, RustionTargetHealth)> = Vec::new();
        for t in &targets {
            if let Some(h) = store.get_health(&t.id).await? {
                health_cache.push((t.id.clone(), h));
            }
        }
        let health = |id: &str| -> Option<RustionTargetHealth> {
            health_cache.iter().find(|(k, _)| k == id).map(|(_, v)| v.clone())
        };

        // Scope the ThreadRng to the synchronous planning step (it is `!Send`).
        let plan = {
            let mut rng = rand::rng();
            if group_name.is_some() && !bastions.is_empty() {
                dispatcher::plan_group(&bastions, shuffle, &targets, &health, &mut rng)
            } else {
                let pinned: Option<&[String]> = if bastions.is_empty() { None } else { Some(&bastions) };
                dispatcher::plan(pinned, &targets, &health, &mut rng)
            }
        };

        let candidates: Vec<Value> = plan
            .candidates
            .iter()
            .map(|t| {
                let status = health(&t.id).map(|h| h.status.as_str()).unwrap_or("unknown");
                let mut m = Map::new();
                m.insert("id".into(), Value::String(t.id.clone()));
                m.insert("name".into(), Value::String(t.name.clone()));
                m.insert("status".into(), Value::String(status.to_string()));
                Value::Object(m)
            })
            .collect();
        let dropped: Vec<Value> = plan
            .dropped
            .iter()
            .map(|d| {
                let reason = match d.reason {
                    dispatcher::DropReason::Disabled => "disabled".to_string(),
                    dispatcher::DropReason::NotRegistered => "not-registered".to_string(),
                    dispatcher::DropReason::NotUp(s) => format!("not-up:{}", s.as_str()),
                };
                let mut m = Map::new();
                m.insert("id".into(), Value::String(d.id.clone()));
                m.insert("name".into(), Value::String(d.name.clone()));
                m.insert("reason".into(), Value::String(reason));
                Value::Object(m)
            })
            .collect();

        let mut data = Map::new();
        data.insert("mode".into(), Value::String(plan.mode.as_str().to_string()));
        data.insert("group_name".into(), Value::String(group_name.unwrap_or_default()));
        data.insert("source_tier".into(), Value::String(effective.bastions_source.to_string()));
        data.insert("candidates".into(), Value::Array(candidates));
        data.insert("dropped".into(), Value::Array(dropped));
        Ok(Some(Response::data_response(Some(data))))
    }

    // ─── Phase 8.1: telemetry ──────────────────────────────────────

    pub async fn handle_telemetry_all(
        &self,
        _b: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let cache = self.stores.telemetry().ok_or_else(|| bv_error_string!("telemetry cache not initialized"))?;
        let snaps = cache.list_snapshots().await;
        let mut data = Map::new();
        let json = serde_json::to_value(&snaps).map_err(|e| bv_error_string!(&format!("encode telemetry: {e}")))?;
        data.insert("targets".into(), json);
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_telemetry_poll(
        &self,
        _b: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let core = self.core.clone();
        telemetry::run_pass(&core, &self.stores).await?;
        self.handle_telemetry_all(_b, _req).await
    }

    /// Extract OperatorContext from the caller's auth metadata.
    /// Phase 5: factored out so renew + kill share the open path's
    /// identity-stamping logic. Phase 9.1: deployment_id comes from
    /// the master store, not the auth metadata.
    async fn operator_context(&self, req: &Request) -> Result<envelope::OperatorContext, RvError> {
        let auth = req.auth.as_ref().ok_or_else(|| bv_error_response_status!(401, "no authenticated caller"))?;
        Ok(envelope::OperatorContext {
            vault_user_id: auth.metadata.get("entity_id").cloned().unwrap_or_default(),
            vault_user_name: auth.metadata.get("username").cloned().unwrap_or_default(),
            vault_session_id: auth.metadata.get("session_id").cloned().unwrap_or_default(),
            // The operator's public IP. Sourced from the resolved
            // `peer_addr_derived` (post-X-Forwarded-For walk) so a
            // reverse proxy doesn't collapse every operator to the
            // proxy's IP. Empty when no Connection was attached
            // (in-process embedded callers / tests) — Rustion's
            // ticket-auth treats empty src_ip as "no IP binding,
            // accept any dial source." Never source from
            // `req.client_token`: that field carries the operator's
            // *auth token* and stamping it here would leak it into
            // Rustion's audit chain.
            src_ip: operator_src_ip(req),
            deployment_id: self.resolve_master_store()?.get_or_init_deployment_id().await.unwrap_or_default(),
        })
    }

    pub async fn handle_deployment_id(
        &self,
        _b: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let master_store = self.resolve_master_store()?;
        let id = master_store
            .get_or_init_deployment_id()
            .await
            .map_err(|e| bv_error_string!(&format!("deployment_id: {e}")))?;
        let mut data = Map::new();
        data.insert("deployment_id".into(), Value::String(id));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_master_pubkey(
        &self,
        _b: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_master_store()?;
        let export = store.export_pubkey().await?;
        let mut data = Map::new();
        data.insert("authority_name".into(), Value::String(export.authority_name));
        data.insert("algorithm".into(), Value::String(export.algorithm));
        data.insert("ed25519_pem".into(), Value::String(export.ed25519_pem));
        data.insert("mldsa65_pem".into(), Value::String(export.mldsa65_pem));
        data.insert("fingerprint".into(), Value::String(export.fingerprint));
        data.insert("current_serial".into(), Value::String(export.current_serial));
        if let Some(ts) = export.current_not_after {
            data.insert("current_not_after".into(), Value::String(ts.to_rfc3339()));
        }
        data.insert("issued".into(), Value::Bool(export.issued));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_master_issue(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let store = self.resolve_master_store()?;
        let issuer = master::CoreMasterCertIssuer { core: self.core.clone(), client_token: req.client_token.clone() };
        let outcome =
            store.issue(&issuer).await.map_err(|e| bv_error_response_status!(400, &format!("master issue: {e}")))?;
        Ok(Some(Response::data_response(Some(issue_outcome_to_map(&outcome)))))
    }

    pub async fn handle_master_rotate(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let store = self.resolve_master_store()?;
        let issuer = master::CoreMasterCertIssuer { core: self.core.clone(), client_token: req.client_token.clone() };
        let outcome =
            store.rotate(&issuer).await.map_err(|e| bv_error_response_status!(400, &format!("master rotate: {e}")))?;
        Ok(Some(Response::data_response(Some(issue_outcome_to_map(&outcome)))))
    }
}

fn issue_outcome_to_map(outcome: &master::IssueOutcome) -> Map<String, Value> {
    let mut data = Map::new();
    data.insert("serial".into(), Value::String(outcome.serial.clone()));
    data.insert("not_after".into(), Value::String(outcome.not_after.to_rfc3339()));
    data.insert("algorithm".into(), Value::String(outcome.algorithm.clone()));
    data.insert("rotated".into(), Value::Bool(outcome.rotated));
    if let Some(ts) = outcome.previous_grace_until {
        data.insert("previous_grace_until".into(), Value::String(ts.to_rfc3339()));
    }
    data
}

/// Extract the operator's source IP for stamping into a Rustion
/// envelope. Delegates to `bv_logical::Connection::client_ip`, which prefers
/// `peer_addr_derived` (the post-X-Forwarded-For walk computed by the
/// HTTP layer) over the address portion of `peer_addr` (the raw socket
/// peer, which collapses to the reverse-proxy IP when one is in
/// front). Returns an empty string when no `Connection` is attached
/// to the request (embedded callers, unit tests); Rustion's
/// ticket-auth treats empty `src_ip` as "no IP binding, accept any
/// dial source."
///
/// IMPORTANT: never source from `req.client_token`. That field
/// carries the caller's authentication token; stamping it into the
/// envelope leaks it into Rustion's audit chain and breaks ticket
/// source-IP binding (the token never matches the actual TCP peer
/// the operator dials from).
fn operator_src_ip(req: &Request) -> String {
    req.connection.as_ref().map(|conn| conn.client_ip()).unwrap_or_default()
}

/// What a `rustion/v2/session/open` was asked to start
/// ([`RustionBackendInner::exec_form`]).
#[derive(Debug, Clone, PartialEq, Eq)]
enum OpenForm {
    /// A shell or desktop for a person; the envelope seals no kind.
    Interactive,
    /// One operator-confirmed command (`features/rustion-agent-exec.md`).
    Exec(String),
    /// One agent RDP call (`features/mcp-brokered-sessions.md` §7.7): the
    /// call's identity ([`envelope::rdp_agent_binding`]), sealed with
    /// `kind = "rdp-agent"`.
    RdpAgent(String),
}

impl OpenForm {
    fn exec(&self) -> Option<&str> {
        match self {
            Self::Exec(command) => Some(command),
            _ => None,
        }
    }

    fn rdp_agent_binding(&self) -> Option<&str> {
        match self {
            Self::RdpAgent(binding) => Some(binding),
            _ => None,
        }
    }

    /// Opened for an assistant and redeemed by this vault: recorded always,
    /// never renewed, not bound to the caller's address.
    fn is_agent(&self) -> bool {
        !matches!(self, Self::Interactive)
    }
}

/// The operator name stamped into an envelope: the token's own `username`,
/// else -- for an MCP token, whose metadata is empty -- the operator who
/// paired the assistant, so the bastion's audit names a person.
fn operator_user_name(auth: &crate::logical::Auth) -> String {
    auth.metadata
        .get("username")
        .filter(|u| !u.is_empty())
        .cloned()
        .or_else(|| auth.mcp_binding.as_ref().and_then(|b| b.operator.as_ref()).map(|o| o.username.clone()))
        .unwrap_or_default()
}

/// Longest validity of a certificate minted for an exec through a bastion:
/// the direct agent path's limit (`features/mcp-brokered-sessions.md` §5.2).
const EXEC_CERT_VALIDITY_SECS: u64 = 60;

/// Clock skew allowed between the SSH engine's `valid_before` and this
/// check, both on this host's clock.
const EXEC_CERT_SKEW_SECS: u64 = 5;

/// What a certificate minted for an exec must say before it is sealed: the
/// command as `force-command`, no extension (so the target refuses a PTY
/// and every forwarding), and at most a minute of validity. The twin of the
/// direct agent path's check (`bv-engine-resource`, `agent_ssh/session.rs`
/// `verify_certificate`); an engine may not depend on another engine, so it
/// is restated here.
fn check_exec_certificate(
    facts: &kernel_api::ssh_credentials::SshCertificateFacts,
    command: &str,
    role: &str,
    now: u64,
) -> Result<(), String> {
    if facts.critical_options.get("force-command").map(String::as_str) != Some(command) {
        return Err(format!(
            "exec_certificate_refused: SSH role `{role}` must list `force-command` in allowed_critical_options: a \
             certificate minted for an exec must bind the confirmed command"
        ));
    }
    if !facts.extensions.is_empty() {
        let names: Vec<&str> = facts.extensions.keys().map(String::as_str).collect();
        return Err(format!(
            "exec_certificate_refused: SSH role `{role}` adds extensions ({}) to every certificate; a role used \
             for an exec must add none",
            names.join(", ")
        ));
    }
    if facts.valid_before > now + EXEC_CERT_VALIDITY_SECS + EXEC_CERT_SKEW_SECS {
        return Err(format!(
            "exec_certificate_refused: SSH role `{role}` signed a certificate valid past {EXEC_CERT_VALIDITY_SECS} \
             s; lower its max_ttl"
        ));
    }
    Ok(())
}

fn target_response(t: &RustionTarget) -> Response {
    let mut data: HashMap<String, Value> = HashMap::new();
    data.insert("id".into(), Value::String(t.id.clone()));
    data.insert("name".into(), Value::String(t.name.clone()));
    data.insert("endpoint".into(), Value::String(t.endpoint.clone()));
    let mut pk = Map::new();
    pk.insert("ed25519".into(), Value::String(t.public_key.ed25519.clone()));
    pk.insert("mldsa65".into(), Value::String(t.public_key.mldsa65.clone()));
    data.insert("public_key".into(), Value::Object(pk));
    data.insert("kem_public_key".into(), Value::String(t.kem_public_key.clone()));
    data.insert("fingerprint".into(), Value::String(t.fingerprint.clone()));
    data.insert("description".into(), Value::String(t.description.clone()));
    data.insert("tags".into(), Value::Array(t.tags.iter().cloned().map(Value::String).collect()));
    data.insert("enabled".into(), Value::Bool(t.enabled));
    data.insert("default_recording_dir".into(), Value::String(t.default_recording_dir.clone()));
    // Expose whether a TLS pin is configured (boolean), not the PEM
    // itself — keeps health/list responses compact and prevents the
    // pin from leaking into log scrapes. The full PEM is still
    // readable via the per-id Read handler.
    data.insert("tls_pinned".into(), Value::Bool(!t.tls_pinned_cert_pem.trim().is_empty()));
    data.insert("tls_pinned_cert_pem".into(), Value::String(t.tls_pinned_cert_pem.clone()));
    data.insert("created_at".into(), Value::String(t.created_at.to_rfc3339()));
    data.insert("updated_at".into(), Value::String(t.updated_at.to_rfc3339()));
    // Phase 9.3 — discovered listener coords. `host` is empty when
    // discovery hasn't run or the bastion bound to an unspecified
    // address; the Connect path falls back to the endpoint host in
    // that case.
    data.insert("ssh_listener_host".into(), Value::String(t.ssh_listener_host.clone()));
    data.insert("ssh_listener_port".into(), Value::Number(t.ssh_listener_port.into()));
    data.insert("rdp_listener_host".into(), Value::String(t.rdp_listener_host.clone()));
    data.insert("rdp_listener_port".into(), Value::Number(t.rdp_listener_port.into()));
    data.insert("listeners_synced_at".into(), Value::String(t.listeners_synced_at.clone()));
    // Discovered transport-identity pins the GUI dialler enforces. The
    // connect resolver reads these off the target record; the GUI shows
    // them (and whether each protocol is pinned) on the bastion detail.
    data.insert("ssh_host_key_fingerprint".into(), Value::String(t.ssh_host_key_fingerprint.clone()));
    data.insert("rdp_tls_pin_sha256".into(), Value::String(t.rdp_tls_pin_sha256.clone()));
    let map: Map<String, Value> = data.into_iter().collect();
    Response::data_response(Some(map))
}

fn master_config_response(cfg: &MasterConfig) -> Response {
    let mut data = Map::new();
    data.insert("pki_mount".into(), Value::String(cfg.pki_mount.clone()));
    data.insert("pki_role".into(), Value::String(cfg.pki_role.clone()));
    data.insert("pki_role_pqc".into(), Value::String(cfg.pki_role_pqc.clone().unwrap_or_default()));
    data.insert("issuer_ref".into(), Value::String(cfg.issuer_ref.clone()));
    data.insert("algorithm".into(), Value::String(cfg.algorithm.clone()));
    data.insert("default_ttl_secs".into(), Value::Number(cfg.default_ttl_secs.into()));
    data.insert("rotate_grace_secs".into(), Value::Number(cfg.rotate_grace_secs.into()));
    // Report the *effective* name, so a config persisted before the field
    // existed reads back as `bastion-vault` rather than empty — that is
    // what the deployment actually sends.
    data.insert("authority_name".into(), Value::String(cfg.authority().to_string()));
    data.insert("current_serial".into(), Value::String(cfg.current_serial.clone()));
    if let Some(ts) = cfg.current_not_after {
        data.insert("current_not_after".into(), Value::String(ts.to_rfc3339()));
    }
    if let Some(ref s) = cfg.previous_serial {
        data.insert("previous_serial".into(), Value::String(s.clone()));
    }
    if let Some(ts) = cfg.previous_not_after {
        data.insert("previous_not_after".into(), Value::String(ts.to_rfc3339()));
    }
    if let Some(ts) = cfg.previous_grace_until {
        data.insert("previous_grace_until".into(), Value::String(ts.to_rfc3339()));
    }
    data.insert("updated_at".into(), Value::String(cfg.updated_at.to_rfc3339()));
    data.insert(
        "configured".into(),
        Value::Bool(
            !cfg.pki_mount.is_empty()
                && !cfg.pki_role.is_empty()
                && cfg.pki_role_pqc.as_deref().map(|s| !s.is_empty()).unwrap_or(false),
        ),
    );
    Response::data_response(Some(data))
}

impl RustionModule {
    pub fn new(core: Arc<dyn VaultCtx>) -> Self {
        Self { name: "rustion".to_string(), core, stores: Arc::new(RustionStores::default()) }
    }

    pub fn store(&self) -> Option<Arc<RustionStore>> {
        self.stores.store()
    }

    pub fn master_store(&self) -> Option<Arc<MasterStore>> {
        self.stores.master()
    }

    pub fn recordings_store(&self) -> Option<Arc<recordings::RecordingsStore>> {
        self.stores.recordings()
    }

    pub fn keystroke_store(&self) -> Option<Arc<keystroke_index::KeystrokeIndexStore>> {
        self.stores.keystrokes()
    }

    pub fn policy_store(&self) -> Option<Arc<policy::PolicyStore>> {
        self.stores.policy()
    }

    pub fn telemetry_cache(&self) -> Option<Arc<telemetry::TelemetryCache>> {
        self.stores.telemetry()
    }

    /// The read-through artifact cache. Not late-bound like the stores
    /// above, so this never returns `None`.
    pub fn blob_cache(&self) -> Arc<blob_cache::BlobCache> {
        self.stores.blobs()
    }
}

#[maybe_async::maybe_async]
impl Module for RustionModule {
    fn name(&self) -> String {
        self.name.clone()
    }

    fn as_any_arc(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }

    fn setup(&self, core: &dyn VaultCtx) -> Result<(), RvError> {
        let core_for_backend = self.core.clone();
        let stores = self.stores.clone();
        let backend_new_func = move |_c: Arc<dyn VaultCtx>| -> Result<Arc<dyn Backend>, RvError> {
            let mut b = RustionBackend::new(core_for_backend.clone(), stores.clone()).new_backend();
            b.init()?;
            Ok(Arc::new(b))
        };
        core.add_logical_backend("rustion", Arc::new(backend_new_func))
    }

    async fn init(&self, _core: &dyn VaultCtx) -> Result<(), RvError> {
        let store = RustionStore::new(&self.core).await?;
        self.stores.store.store(Arc::new(Some(store)));
        let master = MasterStore::new(&self.core).await?;
        self.stores.master.store(Arc::new(Some(master)));
        let recs = recordings::RecordingsStore::new(&self.core).await?;
        self.stores.recordings.store(Arc::new(Some(recs)));
        let keystrokes = keystroke_index::KeystrokeIndexStore::new(&self.core).await?;
        self.stores.keystrokes.store(Arc::new(Some(keystrokes)));
        let pol = policy::PolicyStore::new(&self.core).await?;
        self.stores.policy.store(Arc::new(Some(pol)));
        let tel = std::sync::Arc::new(telemetry::TelemetryCache::new());
        self.stores.telemetry.store(Arc::new(Some(tel)));
        Ok(())
    }

    /// Boot the four detached loops this engine owns: the 30s target-health
    /// pinger, the hourly recording-fallback poller, the 60s telemetry pull,
    /// and the weekly re-attestation sweep.
    ///
    /// These were started from `Core::post_unseal`, which meant the kernel
    /// named four rustion entry points by path. Each loop self-skips while
    /// sealed and no-ops on an empty target registry, so starting them
    /// unconditionally is safe.
    fn start_background(&self, core: Arc<dyn VaultCtx>) {
        // Detached on purpose: dropping the handles does not stop the tasks.
        drop(probe::start_pinger(core.clone(), self.stores.clone()));
        drop(poller::start_poller(core.clone(), self.stores.clone()));
        drop(telemetry::start_poller(core.clone(), self.stores.clone()));
        drop(attest_timer::start_attest_timer(core, self.stores.clone()));
    }

    fn cleanup(&self, core: &dyn VaultCtx) -> Result<(), RvError> {
        self.stores.clear();
        core.delete_logical_backend("rustion")
    }
}

#[cfg(test)]
mod clipboard_knob_tests {
    //! The request-parsing half of the T35 clipboard knobs. The resolver
    //! half is in `policy.rs`; these pin the write semantics a handler
    //! applies before it stores a tier.

    use super::{parse_clipboard_knob, policy::ClipboardPolicy};
    use serde_json::Value;

    #[test]
    fn an_absent_knob_keeps_the_stored_value() {
        // An older client rewriting the tier for its transport fields must
        // not erase an administrator's clipboard pin.
        assert_eq!(
            parse_clipboard_knob("clipboard", None, Some(ClipboardPolicy::Off)).unwrap(),
            Some(ClipboardPolicy::Off)
        );
        assert_eq!(parse_clipboard_knob("clipboard", None, None).unwrap(), None);
    }

    #[test]
    fn an_empty_string_clears_the_knob() {
        let v = Value::String("  ".into());
        assert_eq!(parse_clipboard_knob("clipboard", Some(&v), Some(ClipboardPolicy::Off)).unwrap(), None);
    }

    #[test]
    fn a_canonical_value_sets_the_knob() {
        let v = Value::String("session-to-host".into());
        assert_eq!(
            parse_clipboard_knob("clipboard_files", Some(&v), None).unwrap(),
            Some(ClipboardPolicy::SessionToHost)
        );
    }

    #[test]
    fn a_typo_or_a_non_string_is_refused_not_defaulted() {
        for bad in
            [Value::String("bidirectionnal".into()), Value::String("on".into()), Value::Bool(true), Value::from(1)]
        {
            let err =
                parse_clipboard_knob("clipboard", Some(&bad), Some(ClipboardPolicy::Off)).expect_err("must be refused");
            assert!(err.to_string().contains("clipboard"), "{err}");
        }
    }
}

#[cfg(test)]
mod exec_form_tests {
    //! The exec form of `rustion/v2/session/open` (T483): the certificate a
    //! server-side mint must yield, and who an MCP-driven envelope names.

    use std::collections::BTreeMap;

    use super::{check_exec_certificate, operator_user_name, EXEC_CERT_VALIDITY_SECS};
    use crate::kernel_api::ssh_credentials::SshCertificateFacts;

    fn facts(command: &str, valid_for: u64) -> SshCertificateFacts {
        let mut critical_options = BTreeMap::new();
        critical_options.insert("force-command".to_string(), command.to_string());
        SshCertificateFacts {
            serial: 1,
            key_id: "agent".into(),
            valid_principals: vec!["ops".into()],
            valid_after: 1_000,
            valid_before: 1_000 + valid_for,
            critical_options,
            extensions: BTreeMap::new(),
        }
    }

    #[test]
    fn an_exec_certificate_binds_the_command_and_nothing_else() {
        assert_eq!(check_exec_certificate(&facts("uptime", 60), "uptime", "agent", 1_000), Ok(()));
        // Another command bound, or none (the role dropped force-command).
        assert!(check_exec_certificate(&facts("id", 60), "uptime", "agent", 1_000).is_err());
        let mut f = facts("uptime", 60);
        f.critical_options.clear();
        let err = check_exec_certificate(&f, "uptime", "agent", 1_000).unwrap_err();
        assert!(err.starts_with("exec_certificate_refused: ") && err.contains("force-command"), "{err}");
        // A default extension such as permit-pty.
        let mut f = facts("uptime", 60);
        f.extensions.insert("permit-pty".into(), String::new());
        assert!(check_exec_certificate(&f, "uptime", "agent", 1_000).unwrap_err().contains("permit-pty"));
        // Longer than a minute.
        let err = check_exec_certificate(&facts("uptime", 3_600), "uptime", "agent", 1_000).unwrap_err();
        assert!(err.contains(&format!("{EXEC_CERT_VALIDITY_SECS} s")), "{err}");
    }

    #[test]
    fn an_mcp_token_names_the_operator_who_paired_it() {
        let mut auth = crate::logical::Auth::default();
        assert_eq!(operator_user_name(&auth), "");
        auth.mcp_binding = Some(crate::logical::McpBinding {
            policy_namespace: None,
            policy_namespaces: Vec::new(),
            kind: crate::logical::McpBindingKind::Pairing("p".into()),
            catalogue_hash: String::new(),
            tool_allowlist: vec![],
            path_scope: vec![],
            reveal_allowed: false,
            destructive_allowed: false,
            client_name: String::new(),
            client_version: String::new(),
            waived_until: None,
            connect_allowed: true,
            confirm_connect: true,
            operator: Some(crate::logical::McpOperatorRef { username: "felipe".into(), ..Default::default() }),
        });
        assert_eq!(operator_user_name(&auth), "felipe");
        auth.metadata.insert("username".into(), "alice".into());
        assert_eq!(operator_user_name(&auth), "alice", "a token's own username wins");
    }
}

//! Machine enrolment records and the admin lifecycle routes (Phase 1).
//!
//! Routes (all root/sudo-gated except `login`):
//! - `POST   register`                      — admin pre-registers a SPIFFE ID → `pending`.
//! - `LIST   machines`                      — enumerate machines with summaries.
//! - `GET    machines/{id}`                 — show one record.
//! - `DELETE machines/{id}`                 — forget a record.
//! - `POST   machines/{id}/approve`         — approve with policies + ttl.
//! - `POST   machines/{id}/reject`          — reject with a reason.
//! - `POST   machines/{id}/revoke`          — revoke an approved machine.
//! - `POST   login`                         — **stubbed** until Phase 2.
//!
//! `{id}` is the [`machine_id`] (BLAKE3 hex) of the SPIFFE ID, as returned by
//! `register` / `LIST` — a raw SPIFFE ID can't be a single path segment.
//!
//! Namespaces (T574): a machine is a namespace-assignment principal keyed
//! `(ferrogate/, <machine id>)`. A machine-only session is bound like any other
//! login; a combined machine+user session is bound to the user session's
//! namespace. Either way the machine's assignment must permit it. At request
//! time (T575) a combined session reaches another namespace only where the
//! user's and the machine's assignments both allow it.

use std::{collections::HashMap, sync::Arc, time::Duration};

use serde_json::{json, Map, Value};

#[cfg(not(feature = "sync_handler"))]
use super::CachedJwks;
use super::{
    jwks_source, machine_id, now_unix, status,
    verify::{self, verify_child_token},
    FerroGateBackend, FerroGateBackendInner, FerroGateConfig, MachineEntry,
};
use crate::kernel_api::VaultCtx;
use bv_metrics::ferrogate_metrics::{ferrogate_metrics, DenyReason};

use crate::{
    context::Context,
    errors::RvError,
    logical::{
        field::FieldTrait, Auth, Backend, Field, FieldType, Lease, Operation, Path, PathOperation, Request, Response,
    },
    new_fields, new_fields_internal, new_path, new_path_internal,
    storage::StorageEntry,
};

const MACHINE_PREFIX: &str = "machine/";

/// Result of binding a user token to a machine login: the intersected policy
/// set plus the user's identity to stamp on the combined session token.
struct BoundUser {
    policies: Vec<String>,
    entity_id: String,
    username: String,
    /// The user session's `mount_path`: with `username`, the user's
    /// namespace-assignment key, stamped on the combined session (T575).
    mount: String,
    /// Time the user's own session had left when it was bound. The combined
    /// token replaces that session, so it inherits this lifetime.
    user_ttl_remaining: Duration,
    /// The user session's namespace binding (canonical path, `child_visible`).
    /// The combined token replaces that session, so it is bound there too.
    namespace: String,
    child_visible: bool,
}

fn machine_key(id: &str) -> String {
    format!("{MACHINE_PREFIX}{id}")
}

/// Caller-facing summary of a machine record (no secrets — there are none).
fn summarize(id: &str, m: &MachineEntry) -> Value {
    json!({
        "id": id,
        "spiffe_id": m.spiffe_id,
        "status": m.status,
        "policies": m.policies,
        "ttl_seconds": m.ttl_seconds,
        "ek_cert_sha384": m.ek_cert_sha384,
        "policy_id": m.policy_id,
        "parent_svid": m.parent_svid,
        "first_seen_at": m.first_seen_at,
        "approved_at": m.approved_at,
        "approver": m.approver,
        "last_login_at": m.last_login_at,
        "last_login_ip": m.last_login_ip,
        "reject_reason": m.reject_reason,
        "comment": m.comment,
        "self_enrolled": m.self_enrolled,
    })
}

/// Whether a caller matches any entry in an allow/block list. Each entry is
/// classified once: an entry that parses as an IP or CIDR is matched against
/// the request source `ip`; any other entry is matched against the caller's
/// claimed `spiffe_id` (exact, or as a prefix when it ends with `*`) or the
/// derived 64-hex `machine_id`. Self-asserted identity is untrusted, so these
/// lists are a coarse filter on top of the admin-approval gate — the source-IP
/// rules are the harder-to-spoof half.
fn enroll_list_matches(list: &[String], ip: &str, spiffe_id: &str, machine_id: &str) -> bool {
    list.iter().any(|raw| {
        let entry = raw.trim();
        if entry.is_empty() {
            return false;
        }
        // An IP or CIDR entry only ever matches the source IP.
        if let Ok(net) = entry.parse::<ipnetwork::IpNetwork>() {
            return ip.parse::<std::net::IpAddr>().map(|addr| net.contains(addr)).unwrap_or(false);
        }
        // Otherwise it is an identity rule.
        if let Some(prefix) = entry.strip_suffix('*') {
            return !spiffe_id.is_empty() && spiffe_id.starts_with(prefix);
        }
        entry == spiffe_id || entry == machine_id
    })
}

/// Named policies present in BOTH the machine's approved set and the user
/// token's set. `default` is excluded on both sides: the token store
/// re-injects it. A machine policy the user token lacks is dropped, so a
/// combined login never holds more than the narrower of the two.
pub fn intersect_policies(machine: &[String], user: &[String]) -> Vec<String> {
    let user_named: std::collections::HashSet<&str> =
        user.iter().map(String::as_str).filter(|p| *p != "default").collect();
    machine.iter().filter(|p| p.as_str() != "default" && user_named.contains(p.as_str())).cloned().collect()
}

/// `direct` plus every policy `username` inherits from identity user-groups of
/// `ns_path` (its binding namespace). Only adds, and only ever narrows what a
/// machine login can reach: the result is still intersected with the machine's
/// approved set. An unknown user, no identity service or a lookup error returns
/// `direct` unchanged, which is the fail-closed direction.
#[maybe_async::maybe_async]
pub async fn user_effective_policies(
    core: &dyn VaultCtx,
    direct: &[String],
    username: &str,
    ns_path: &str,
) -> Vec<String> {
    if username.is_empty() {
        return direct.to_vec();
    }
    let Some(identity) = core.identity() else {
        return direct.to_vec();
    };
    match identity.expand_group_policies(crate::kernel_api::identity::GroupKind::User, username, direct, ns_path).await
    {
        Ok(v) => v,
        Err(e) => {
            log::warn!(
                target: "security",
                "ferrogate: identity group expansion failed for '{username}': {e}; using the token's policies only"
            );
            direct.to_vec()
        }
    }
}

/// The policies a combined machine+user login carries before the token store
/// adds `default`: [`intersect_policies`] of the machine's approved set and
/// the user's [`user_effective_policies`]. One function for the login and the
/// read-only login preview (T573), so the two cannot drift.
#[maybe_async::maybe_async]
pub async fn combined_login_policies(
    core: &dyn VaultCtx,
    machine: &[String],
    user_token_policies: &[String],
    username: &str,
    user_ns_path: &str,
) -> Vec<String> {
    let user_effective = user_effective_policies(core, user_token_policies, username, user_ns_path).await;
    intersect_policies(machine, &user_effective)
}

/// The mount every FerroGate session stamps under `mount_path`, and the mount
/// its machines' namespace assignments are keyed under (with the machine id as
/// the name), whatever path the mount is enabled at. The kernel's
/// `token_binding::FERROGATE_MOUNT` is the same literal.
pub const FERROGATE_MOUNT: &str = "ferrogate/";

/// Token metadata key naming the machine of a machine-only session. Read back
/// by the kernel's `token_binding::assignment_principal` (`MACHINE_ID_META`).
/// A combined session names its machine under [`COMBINED_MACHINE_ID_META`]
/// instead, so the machine's assignment alone never widens it.
pub const MACHINE_ID_META: &str = "machine_id";

use crate::logical::{COMBINED_MACHINE_ID_META, COMBINED_USER_MOUNT_META};

/// The user a combined session is bound to, as its token metadata records it.
#[derive(Debug, Clone, Copy)]
struct SessionUser<'a> {
    entity_id: &'a str,
    username: &'a str,
    /// The `mount_path` the user's own session carried (`"userpass/"`, ...).
    mount: &'a str,
}

/// The namespace binding a FerroGate session is stamped with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionBinding {
    /// Canonical namespace path, `""` for root.
    pub ns_path: String,
    pub ns_uuid: String,
    pub child_visible: bool,
}

/// `""` → `(root)`, for messages.
fn ns_label(ns: &str) -> String {
    if ns.is_empty() {
        "(root)".to_string()
    } else {
        format!("{ns:?}")
    }
}

/// The namespace a login request names explicitly (`X-BastionVault-Namespace`,
/// trimmed), or `None` when it names none.
fn requested_namespace(req: &Request) -> Option<String> {
    crate::kernel_api::namespace::namespace_header_from_map(req.headers.as_ref())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// A request carrying only `requested` as its namespace header, so the login
/// and the preview hand the shared resolver exactly the same input.
fn namespace_request(requested: Option<&str>) -> Request {
    let mut req = Request::default();
    if let Some(ns) = requested {
        let header = crate::kernel_api::namespace::NAMESPACE_HEADER.to_string();
        req.headers = Some(HashMap::from([(header, ns.to_string())]));
    }
    req
}

/// Resolve a namespace path to `(path, uuid)`; root is `("", "")`, as the
/// login resolver returns it. Fails closed: an unknown namespace is a 404 and
/// a tenant asked for without a namespace module is an error.
#[maybe_async::maybe_async]
async fn resolve_namespace(core: &dyn VaultCtx, raw: &str) -> Result<(String, String), RvError> {
    let path = crate::kernel_api::namespace::normalize_path(raw)?;
    if path.is_empty() {
        return Ok((String::new(), String::new()));
    }
    let registry = core.namespaces().ok_or_else(|| {
        crate::bv_error_string!("namespace binding requested but the namespace module is unavailable")
    })?;
    let ns = registry
        .resolve(&path)
        .await?
        .ok_or_else(|| crate::bv_error_response_status!(404, &format!("no such namespace: {path:?}")))?;
    Ok((ns.path, ns.uuid))
}

/// Refuse a login of `machine_id` into `ns_path` unless the machine's
/// namespace assignment permits it (no record ⇒ unrestricted). The refusal is
/// a 403 naming the namespace rather than a bare `permission denied`.
#[maybe_async::maybe_async]
async fn enforce_machine_assignment(core: &dyn VaultCtx, machine_id: &str, ns_path: &str) -> Result<(), RvError> {
    match crate::kernel_api::namespace::enforce_login_assignment(core, FERROGATE_MOUNT, machine_id, ns_path).await {
        Err(RvError::ErrPermissionDenied) => Err(crate::bv_error_response_status!(
            403,
            &format!("namespace_not_assigned: this machine is not assigned to namespace {}", ns_label(ns_path))
        )),
        other => other,
    }
}

/// Where a machine-only login of `machine_id` is bound. The same three steps
/// as every other login backend: the namespace `requested` names, else the
/// machine's first assigned namespace, else root; the machine's assignment
/// enforced there; `child_visible` from the namespace's default.
#[maybe_async::maybe_async]
pub async fn machine_session_binding(
    core: &dyn VaultCtx,
    machine_id: &str,
    requested: Option<&str>,
) -> Result<SessionBinding, RvError> {
    let req = namespace_request(requested);
    let (ns_path, ns_uuid) =
        crate::kernel_api::namespace::login_namespace_for_principal(core, &req, FERROGATE_MOUNT, machine_id).await?;
    enforce_machine_assignment(core, machine_id, &ns_path).await?;
    let child_visible = crate::kernel_api::namespace::login_child_visible(core, &ns_path).await;
    Ok(SessionBinding { ns_path, ns_uuid, child_visible })
}

/// The combined session replaces the user's session, so it is bound where the
/// user's session is. A namespace the login names explicitly must be that same
/// one: the combined session never reaches a namespace the user's could not.
pub fn check_combined_namespace(user_ns: &str, requested_ns: Option<&str>) -> Result<(), RvError> {
    match requested_ns {
        Some(requested) if requested != user_ns => Err(crate::bv_error_response_status!(
            403,
            &format!(
                "namespace_mismatch: the user session is bound to namespace {}; a combined login cannot move it to {}",
                ns_label(user_ns),
                ns_label(requested)
            )
        )),
        _ => Ok(()),
    }
}

/// A combined session sees into child namespaces only when the user session
/// did and the namespace still mints child-visible tokens.
pub fn combined_child_visible(user_child_visible: bool, namespace_default: bool) -> bool {
    user_child_visible && namespace_default
}

/// Where a combined machine+user login is bound: the user session's namespace
/// (`user_ns`, canonical), which a `requested` namespace must equal
/// ([`check_combined_namespace`]), enforced against the machine's assignment.
#[maybe_async::maybe_async]
pub async fn combined_session_binding(
    core: &dyn VaultCtx,
    machine_id: &str,
    user_ns: &str,
    user_child_visible: bool,
    requested: Option<&str>,
) -> Result<SessionBinding, RvError> {
    let (ns_path, ns_uuid) = resolve_namespace(core, user_ns).await?;
    if let Some(requested) = requested {
        let (named, _) = resolve_namespace(core, requested).await?;
        check_combined_namespace(&ns_path, Some(&named))?;
    }
    enforce_machine_assignment(core, machine_id, &ns_path).await?;
    let namespace_default = crate::kernel_api::namespace::login_child_visible(core, &ns_path).await;
    Ok(SessionBinding {
        ns_path,
        ns_uuid,
        child_visible: combined_child_visible(user_child_visible, namespace_default),
    })
}

/// Metadata a FerroGate session token carries, minus the presented token's key
/// id; empty values are left out. A machine-only session names its machine
/// under [`MACHINE_ID_META`] (its assignment alone widens it). A combined one
/// names the machine under [`COMBINED_MACHINE_ID_META`] and the user's mount
/// under [`COMBINED_USER_MOUNT_META`], so it is widened only where both
/// assignments allow (T575). Shared by the login and the login preview (T573).
fn session_metadata(
    spiffe_id: &str,
    machine_id: &str,
    user: Option<SessionUser<'_>>,
    binding: &SessionBinding,
) -> HashMap<String, String> {
    let mut meta = HashMap::new();
    meta.insert("spiffe_id".to_string(), spiffe_id.to_string());
    meta.insert("mount_path".to_string(), FERROGATE_MOUNT.to_string());
    match user {
        Some(user) => {
            if !user.entity_id.is_empty() {
                meta.insert("entity_id".to_string(), user.entity_id.to_string());
            }
            if !user.username.is_empty() {
                meta.insert("username".to_string(), user.username.to_string());
            }
            // A user session minted by FerroGate itself has no user mount to
            // key on; leaving it out keeps the combined session strict.
            if !user.mount.is_empty() && user.mount != FERROGATE_MOUNT {
                meta.insert(COMBINED_USER_MOUNT_META.to_string(), user.mount.to_string());
            }
            meta.insert(COMBINED_MACHINE_ID_META.to_string(), machine_id.to_string());
        }
        None => {
            meta.insert(MACHINE_ID_META.to_string(), machine_id.to_string());
        }
    }
    crate::kernel_api::namespace::stamp_binding(&mut meta, &binding.ns_path, &binding.ns_uuid, binding.child_visible);
    meta
}

/// A binding error as the preview reports it: a 4xx (unknown namespace, not
/// assigned, mismatch) means no login would mint the session, so it becomes
/// the session's `refused`; anything else (an unreadable store) stays an error.
fn preview_refusal(e: RvError) -> Result<String, RvError> {
    match e {
        RvError::ErrResponseStatus(status, msg) if (400..500).contains(&status) => Ok(msg),
        RvError::ErrPermissionDenied => Ok("permission denied".to_string()),
        other => Err(other),
    }
}

/// One session of the login preview: `{ policies, metadata, namespace,
/// refused }`. A refused session has no binding; its metadata carries the
/// root default and `namespace` is null, and it reaches nothing anyway.
fn preview_session(
    spiffe_id: &str,
    machine_id: &str,
    user: Option<SessionUser<'_>>,
    policies: &[String],
    binding: Result<SessionBinding, RvError>,
) -> Result<Value, RvError> {
    let (binding, refused) = match binding {
        Ok(b) => (b, None),
        Err(e) => (SessionBinding::default(), Some(preview_refusal(e)?)),
    };
    let namespace = if refused.is_some() { Value::Null } else { Value::String(binding.ns_path.clone()) };
    Ok(json!({
        "policies": policies,
        "metadata": session_metadata(spiffe_id, machine_id, user, &binding),
        "namespace": namespace,
        "refused": refused,
    }))
}

/// A string-list request field, accepting a JSON array or a comma-separated
/// string; absent means empty.
fn string_list_field(req: &Request, key: &str) -> Result<Vec<String>, RvError> {
    match req.get_data(key) {
        Ok(v) => v.as_comma_string_slice().ok_or(RvError::ErrRequestFieldInvalid),
        Err(_) => Ok(Vec::new()),
    }
}

impl FerroGateBackend {
    pub fn register_path(&self) -> Path {
        let r = self.inner.clone();
        new_path!({
            pattern: r"register$",
            fields: {
                "spiffe_id": {
                    field_type: FieldType::Str,
                    required: true,
                    description: "SPIFFE ID to pre-register, e.g. spiffe://ferrogate.prod/host/<uuid>."
                },
                "comment": {
                    field_type: FieldType::Str,
                    required: false,
                    description: "Optional free-text note."
                }
            },
            operations: [
                {op: Operation::Write, handler: r.register_machine}
            ],
            help: r#"Admin pre-registration of a machine by SPIFFE ID (creates a pending record)."#
        })
    }

    pub fn enroll_path(&self) -> Path {
        let r = self.inner.clone();
        new_path!({
            pattern: r"enroll$",
            fields: {
                "spiffe_id": {
                    field_type: FieldType::Str,
                    required: true,
                    description: "SPIFFE ID this machine is requesting to register, e.g. spiffe://ferrogate.prod/host/<uuid>."
                },
                "comment": {
                    field_type: FieldType::Str,
                    required: false,
                    description: "Optional free-text note shown to the approving administrator."
                }
            },
            operations: [
                {op: Operation::Write, handler: r.enroll_machine}
            ],
            help: r#"Unauthenticated machine self-enrolment: request that this SPIFFE ID be registered (creates a pending record awaiting administrator approval). Never mints a token. Disabled unless the mount's self_enroll_enabled is set."#
        })
    }

    pub fn machines_list_path(&self) -> Path {
        let r = self.inner.clone();
        new_path!({
            pattern: r"machines/?$",
            operations: [
                {op: Operation::List, handler: r.list_machines}
            ],
            help: r#"List enrolled machines with status and attestation summary."#
        })
    }

    pub fn machine_path(&self) -> Path {
        let read_ref = self.inner.clone();
        let del_ref = self.inner.clone();
        new_path!({
            pattern: r"machines/(?P<id>[0-9a-f]{64})$",
            fields: {
                "id": {
                    field_type: FieldType::Str,
                    required: true,
                    description: "Machine handle (BLAKE3 hex of the SPIFFE ID)."
                }
            },
            operations: [
                {op: Operation::Read, handler: read_ref.show_machine},
                {op: Operation::Delete, handler: del_ref.delete_machine}
            ],
            help: r#"Show or forget a single machine record."#
        })
    }

    pub fn machine_approve_path(&self) -> Path {
        let r = self.inner.clone();
        new_path!({
            pattern: r"machines/(?P<id>[0-9a-f]{64})/approve$",
            fields: {
                "id": {
                    field_type: FieldType::Str,
                    required: true,
                    description: "Machine handle."
                },
                "policies": {
                    field_type: FieldType::CommaStringSlice,
                    required: false,
                    description: "Policies to grant tokens this machine mints."
                },
                "ttl_seconds": {
                    field_type: FieldType::Int,
                    required: false,
                    description: "Token TTL (seconds); 0 uses the config default."
                },
                "comment": {
                    field_type: FieldType::Str,
                    required: false,
                    description: "Optional approval note."
                }
            },
            operations: [
                {op: Operation::Write, handler: r.approve_machine}
            ],
            help: r#"Approve a machine and attach its policy set."#
        })
    }

    pub fn machine_reject_path(&self) -> Path {
        let r = self.inner.clone();
        new_path!({
            pattern: r"machines/(?P<id>[0-9a-f]{64})/reject$",
            fields: {
                "id": {
                    field_type: FieldType::Str,
                    required: true,
                    description: "Machine handle."
                },
                "reason": {
                    field_type: FieldType::Str,
                    required: false,
                    description: "Reason for rejection."
                }
            },
            operations: [
                {op: Operation::Write, handler: r.reject_machine}
            ],
            help: r#"Reject a pending machine."#
        })
    }

    pub fn machine_revoke_path(&self) -> Path {
        let r = self.inner.clone();
        new_path!({
            pattern: r"machines/(?P<id>[0-9a-f]{64})/revoke$",
            fields: {
                "id": {
                    field_type: FieldType::Str,
                    required: true,
                    description: "Machine handle."
                }
            },
            operations: [
                {op: Operation::Write, handler: r.revoke_machine}
            ],
            help: r#"Revoke an approved machine."#
        })
    }

    /// T573: the policies and session metadata a login of this machine would
    /// carry, alone and bound to a user session. Read-only; feeds
    /// `sys/permission-report`. Root/sudo-gated via `root_paths`.
    pub fn machine_login_preview_path(&self) -> Path {
        let r = self.inner.clone();
        new_path!({
            pattern: r"v2/machines/(?P<id>[0-9a-f]{64})/login-preview$",
            fields: {
                "id": {
                    field_type: FieldType::Str,
                    required: true,
                    description: "Machine handle."
                },
                "username": {
                    field_type: FieldType::Str,
                    required: false,
                    description: "User whose session is bound to the login; omit for a machine-only login."
                },
                "user_policies": {
                    field_type: FieldType::CommaStringSlice,
                    required: false,
                    description: "Policies of that user's session token (as the token store issued them)."
                },
                "user_namespace": {
                    field_type: FieldType::Str,
                    required: false,
                    description: "Namespace the user's session is bound to (\"\" = root); group policies are read there and the combined session is bound there."
                },
                "user_child_visible": {
                    field_type: FieldType::Bool,
                    required: false,
                    description: "Whether the user's session sees into child namespaces; the combined session never does when it does not. Default false."
                },
                "user_entity_id": {
                    field_type: FieldType::Str,
                    required: false,
                    description: "Entity id of that user's session, stamped on the combined session."
                },
                "user_mount": {
                    field_type: FieldType::Str,
                    required: false,
                    description: "The `mount_path` that user's session carries (\"userpass/\", ...), stamped on the combined session as the user's namespace-assignment key. Omitted: none, so no assignment widens the combined session."
                }
            },
            operations: [
                {op: Operation::Write, handler: r.login_preview}
            ],
            help: r#"Preview the policies a machine login (and a machine+user login) would carry. Verifies no token and mints nothing."#
        })
    }

    pub fn login_path(&self) -> Path {
        let r = self.inner.clone();
        new_path!({
            pattern: r"login/?$",
            fields: {
                "token": {
                    field_type: FieldType::Str,
                    required: true,
                    description: "FerroGate-issued, DPoP-bound child token (compact JWS)."
                },
                "dpop": {
                    field_type: FieldType::Str,
                    required: false,
                    description: "DPoP proof JWS (RFC 9449). Preferred via the 'DPoP' header; this body field is a fallback for non-browser clients."
                },
                "user_token": {
                    field_type: FieldType::Str,
                    required: false,
                    description: "Optional already-authenticated user token to bind. When present (or when the mount's require_user_token is set), the minted token's policies are the intersection of the machine's and the user token's; the user token is then revoked."
                }
            },
            operations: [
                {op: Operation::Write, handler: r.login}
            ],
            help: r#"Authenticate a machine using a FerroGate-issued child token (+ DPoP proof)."#
        })
    }

    pub fn status_path(&self) -> Path {
        let r = self.inner.clone();
        new_path!({
            pattern: r"status/?$",
            fields: {
                "token": {
                    field_type: FieldType::Str,
                    required: true,
                    description: "FerroGate-issued, DPoP-bound child token (compact JWS)."
                },
                "dpop": {
                    field_type: FieldType::Str,
                    required: false,
                    description: "DPoP proof JWS (RFC 9449). Preferred via the 'DPoP' header."
                }
            },
            operations: [
                {op: Operation::Write, handler: r.status}
            ],
            help: r#"Report this machine's enrolment status (verifies the token; mints nothing)."#
        })
    }
}

#[maybe_async::maybe_async]
impl FerroGateBackendInner {
    pub async fn get_machine(&self, req: &mut Request, id: &str) -> Result<Option<MachineEntry>, RvError> {
        match req.storage_get(&machine_key(id)).await? {
            Some(entry) => Ok(Some(serde_json::from_slice(entry.value.as_slice())?)),
            None => Ok(None),
        }
    }

    pub async fn set_machine(&self, req: &mut Request, id: &str, m: &MachineEntry) -> Result<(), RvError> {
        let entry = StorageEntry::new(&machine_key(id), m)?;
        req.storage_put(&entry).await
    }

    /// Best-effort display name of the requesting administrator.
    fn approver_name(req: &Request) -> String {
        req.auth
            .as_ref()
            .map(|a| a.display_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "admin".to_string())
    }

    fn id_from(req: &Request) -> Result<String, RvError> {
        let v = req.get_data("id")?;
        Ok(v.as_str().ok_or(RvError::ErrRequestFieldInvalid)?.to_string())
    }

    pub async fn register_machine(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let spiffe_id = req.get_data("spiffe_id")?.as_str().ok_or(RvError::ErrRequestFieldInvalid)?.to_string();
        if !spiffe_id.starts_with("spiffe://") {
            return Ok(Some(Response::error_response("spiffe_id must be a spiffe:// URI")));
        }
        let id = machine_id(&spiffe_id);

        // Idempotent: an existing record is returned untouched.
        if let Some(existing) = self.get_machine(req, &id).await? {
            let mut data = Map::new();
            data.insert("id".to_string(), Value::String(id));
            data.insert("spiffe_id".to_string(), Value::String(existing.spiffe_id));
            data.insert("status".to_string(), Value::String(existing.status));
            return Ok(Some(Response::data_response(Some(data))));
        }

        let comment = req.get_data("comment").ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let m = MachineEntry {
            spiffe_id: spiffe_id.clone(),
            status: status::PENDING.to_string(),
            first_seen_at: now_unix(),
            comment,
            ..Default::default()
        };
        self.set_machine(req, &id, &m).await?;

        let mut data = Map::new();
        data.insert("id".to_string(), Value::String(id));
        data.insert("spiffe_id".to_string(), Value::String(spiffe_id));
        data.insert("status".to_string(), Value::String(status::PENDING.to_string()));
        Ok(Some(Response::data_response(Some(data))))
    }

    /// Unauthenticated machine self-enrolment. A machine asks to register its
    /// own (self-asserted) SPIFFE ID; on success a `pending` record is created
    /// for an administrator to approve. This endpoint NEVER mints a token and
    /// never grants access — real authentication still requires the attested
    /// `login` flow, so a spoofed SPIFFE ID here is harmless on its own. The
    /// endpoint is refused entirely unless `self_enroll_enabled` is set, and is
    /// gated by an allow-list / block-list and a per-source-IP rate limit to
    /// keep the pending queue from being flooded.
    pub async fn enroll_machine(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let config = self.get_config(req).await?;
        if !config.self_enroll_enabled {
            return Ok(Some(Response::error_response(
                "self_enroll_disabled: machine self-registration is not enabled on this mount",
            )));
        }

        let spiffe_id = req.get_data("spiffe_id")?.as_str().ok_or(RvError::ErrRequestFieldInvalid)?.trim().to_string();
        if !spiffe_id.starts_with("spiffe://") {
            return Ok(Some(Response::error_response("spiffe_id must be a spiffe:// URI")));
        }
        let ip = Self::source_ip(req);
        let id = machine_id(&spiffe_id);

        // Per-source-IP rate limit first — the cheapest flood defence, applied
        // before any storage access.
        if !self.enroll_rate_ok(&ip, config.self_enroll_rate_limit_per_min) {
            log::warn!(target: "security", "ferrogate self-enroll rate-limited ip={ip}");
            ferrogate_metrics().record_denied(DenyReason::RateLimited);
            return Ok(Some(Response::error_response("rate_limited: too many enrolment requests, retry shortly")));
        }

        // Block-list wins over the allow-list; a non-empty allow-list then
        // requires an explicit match.
        let blocked = enroll_list_matches(&config.self_enroll_blocklist, &ip, &spiffe_id, &id);
        let allowed = config.self_enroll_allowlist.is_empty()
            || enroll_list_matches(&config.self_enroll_allowlist, &ip, &spiffe_id, &id);
        if blocked || !allowed {
            log::warn!(
                target: "security",
                "ferrogate self-enroll denied ip={ip} spiffe_id={spiffe_id} blocked={blocked}"
            );
            ferrogate_metrics().record_denied(DenyReason::SelfEnrollDenied);
            return Ok(Some(Response::error_response(
                "self_enroll_denied: this caller is not permitted to self-enrol",
            )));
        }

        // Idempotent and non-destructive: an existing record (pending, approved,
        // rejected, or revoked) is returned unchanged — an unauthenticated
        // caller can never reset or downgrade an administrator's decision.
        if let Some(existing) = self.get_machine(req, &id).await? {
            let mut data = Map::new();
            data.insert("id".to_string(), Value::String(id));
            data.insert("spiffe_id".to_string(), Value::String(existing.spiffe_id));
            data.insert("status".to_string(), Value::String(existing.status));
            return Ok(Some(Response::data_response(Some(data))));
        }

        let comment = req.get_data("comment").ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let m = MachineEntry {
            spiffe_id: spiffe_id.clone(),
            status: status::PENDING.to_string(),
            first_seen_at: now_unix(),
            last_login_ip: ip.clone(),
            self_enrolled: true,
            comment,
            ..Default::default()
        };
        self.set_machine(req, &id, &m).await?;
        log::info!(target: "audit", "ferrogate.machine.self_enrolled spiffe_id={spiffe_id} ip={ip}");
        ferrogate_metrics().record_pending();

        let mut data = Map::new();
        data.insert("id".to_string(), Value::String(id));
        data.insert("spiffe_id".to_string(), Value::String(spiffe_id));
        data.insert("status".to_string(), Value::String(status::PENDING.to_string()));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn list_machines(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let ids = req.storage_list(MACHINE_PREFIX).await?;
        let mut machines = Vec::with_capacity(ids.len());
        for id in &ids {
            if let Some(m) = self.get_machine(req, id).await? {
                machines.push(summarize(id, &m));
            }
        }
        let mut data = Map::new();
        data.insert("keys".to_string(), Value::Array(ids.into_iter().map(Value::String).collect()));
        data.insert("machines".to_string(), Value::Array(machines));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn show_machine(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let id = Self::id_from(req)?;
        match self.get_machine(req, &id).await? {
            Some(m) => {
                let data = summarize(&id, &m).as_object().cloned().ok_or(RvError::ErrResponseDataInvalid)?;
                Ok(Some(Response::data_response(Some(data))))
            }
            None => Ok(None),
        }
    }

    pub async fn delete_machine(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let id = Self::id_from(req)?;
        req.storage_delete(&machine_key(&id)).await?;
        Ok(None)
    }

    pub async fn approve_machine(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let id = Self::id_from(req)?;
        let Some(mut m) = self.get_machine(req, &id).await? else {
            return Ok(Some(Response::error_response("unknown machine")));
        };

        if let Ok(v) = req.get_data("policies") {
            m.policies = v.as_comma_string_slice().ok_or(RvError::ErrRequestFieldInvalid)?;
        }
        if let Ok(v) = req.get_data("ttl_seconds") {
            m.ttl_seconds = v.as_int().ok_or(RvError::ErrRequestFieldInvalid)?.max(0) as u64;
        }
        if let Ok(v) = req.get_data("comment") {
            if let Some(c) = v.as_str() {
                m.comment = c.to_string();
            }
        }
        m.status = status::APPROVED.to_string();
        m.approved_at = now_unix();
        m.approver = Self::approver_name(req);
        m.reject_reason.clear();
        self.set_machine(req, &id, &m).await?;
        log::info!(target: "audit", "ferrogate.machine.approved spiffe_id={} approver={}", m.spiffe_id, m.approver);
        ferrogate_metrics().record_approved();
        Ok(None)
    }

    pub async fn reject_machine(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let id = Self::id_from(req)?;
        let Some(mut m) = self.get_machine(req, &id).await? else {
            return Ok(Some(Response::error_response("unknown machine")));
        };
        m.status = status::REJECTED.to_string();
        m.reject_reason = req.get_data("reason").ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        self.set_machine(req, &id, &m).await?;
        Ok(None)
    }

    pub async fn revoke_machine(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let id = Self::id_from(req)?;
        let Some(mut m) = self.get_machine(req, &id).await? else {
            return Ok(Some(Response::error_response("unknown machine")));
        };
        // Phase 1 flips status only; active-token revocation through the lease
        // manager lands once login mints tokens (Phase 3+).
        m.status = status::REVOKED.to_string();
        self.set_machine(req, &id, &m).await?;
        Ok(None)
    }

    /// `POST v2/machines/{id}/login-preview` (T573). Writes nothing and logs no
    /// login. Reports the machine's status, whether the mount refuses a
    /// machine-only login (`require_user_token`), and the policies, metadata
    /// and namespace binding of the machine-only session (as a login naming no
    /// namespace gets it) and, given `username`, of the combined one, computed
    /// by the same functions as [`Self::login`]. A session no login would mint
    /// for namespace reasons carries `refused`. Unknown machine: 404.
    pub async fn login_preview(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let id = Self::id_from(req)?;
        let Some(m) = self.get_machine(req, &id).await? else {
            return Err(crate::bv_error_response_status!(404, &format!("unknown machine: {id}")));
        };
        let config = self.get_config(req).await?;
        let text = |key: &str| req.get_data(key).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let username = text("username");
        let user_namespace = crate::kernel_api::namespace::normalize_path(&text("user_namespace"))?;
        let user_entity_id = text("user_entity_id");
        let user_mount = text("user_mount");
        let user_child_visible = req.get_data("user_child_visible").ok().and_then(|v| v.as_bool()).unwrap_or(false);
        let user_policies = string_list_field(req, "user_policies")?;

        let mut data = Map::new();
        data.insert("id".to_string(), Value::String(id.clone()));
        data.insert("spiffe_id".to_string(), Value::String(m.spiffe_id.clone()));
        data.insert("status".to_string(), Value::String(m.status.clone()));
        data.insert("approved".to_string(), Value::Bool(m.status == status::APPROVED));
        data.insert("require_user_token".to_string(), Value::Bool(config.require_user_token));
        data.insert("machine_policies".to_string(), json!(m.policies));
        let machine_binding = machine_session_binding(self.core.as_ref(), &id, None).await;
        data.insert(
            "machine_session".to_string(),
            preview_session(&m.spiffe_id, &id, None, &m.policies, machine_binding)?,
        );
        if !username.is_empty() {
            let combined =
                combined_login_policies(self.core.as_ref(), &m.policies, &user_policies, &username, &user_namespace)
                    .await;
            let combined_binding =
                combined_session_binding(self.core.as_ref(), &id, &user_namespace, user_child_visible, None).await;
            let user = SessionUser { entity_id: &user_entity_id, username: &username, mount: &user_mount };
            data.insert(
                "combined_session".to_string(),
                preview_session(&m.spiffe_id, &id, Some(user), &combined, combined_binding)?,
            );
        }
        Ok(Some(Response::data_response(Some(data))))
    }

    /// Source IP of the calling client, best-effort (resolved client IP if a
    /// trusted proxy set it, else the socket peer).
    fn source_ip(req: &Request) -> String {
        req.connection
            .as_ref()
            .map(|c| if c.peer_addr_derived.is_empty() { c.peer_addr.clone() } else { c.peer_addr_derived.clone() })
            .unwrap_or_default()
    }

    /// Extract `(token, dpop_proof)` from a login/status request. The DPoP proof
    /// is taken from the RFC 9449 `DPoP` header (plumbed by the HTTP layer) or a
    /// `dpop` body field (fallback for non-browser clients / tests).
    fn extract_token_dpop(req: &mut Request) -> Result<(String, Option<String>), RvError> {
        let token = req.get_data("token")?.as_str().ok_or(RvError::ErrRequestFieldInvalid)?.to_string();
        let dpop = req
            .headers
            .as_ref()
            .and_then(|h| h.get("dpop").or_else(|| h.get("DPoP")))
            .cloned()
            .or_else(|| req.get_data("dpop").ok().and_then(|v| v.as_str().map(str::to_string)));
        Ok((token, dpop))
    }

    /// Whether the request carries a BastionVault token that holds the `root`
    /// policy. Used only to gate the one-shot first-machine bootstrap.
    async fn caller_is_root(&self, req: &Request) -> bool {
        if req.client_token.is_empty() {
            return false;
        }
        let Some(tokens) = self.core.tokens() else {
            return false;
        };
        matches!(tokens.lookup(&req.client_token).await, Ok(Some(te)) if te.is_root())
    }

    /// The `user_token` a login binds, if one was supplied.
    fn user_token_field(req: &Request) -> Option<String> {
        req.get_data("user_token").ok().and_then(|v| v.as_str().map(str::to_string)).filter(|t| !t.trim().is_empty())
    }

    /// Read the already-authenticated user token this machine login binds.
    ///
    /// Looks the token up in the token store, computes the policy intersection
    /// (named policies present in BOTH the machine's approved set and the user
    /// token's set — `default` is excluded here and re-injected by the token
    /// store), and captures the user's `entity_id`/`username` and namespace
    /// binding so the combined session carries the *user's* identity and is
    /// bound where the user's session is. Revokes nothing: the login revokes
    /// the user token ([`Self::revoke_bound_user_token`]) only once every check
    /// has passed, so a refused login leaves the user's session intact.
    ///
    /// Returns `Ok(None)` when no `user_token` was supplied. Returns
    /// `Err(reason)` (a user-facing message) when a token was supplied but is
    /// invalid, carries `root`, or has a malformed namespace binding.
    async fn bind_user_token(&self, req: &Request, machine_policies: &[String]) -> Result<Option<BoundUser>, String> {
        let Some(user_token) = Self::user_token_field(req) else {
            return Ok(None);
        };

        let tokens =
            self.core.tokens().ok_or_else(|| "user_binding_unavailable: auth module not loaded".to_string())?;

        let te = match tokens.lookup(&user_token).await {
            Ok(Some(te)) => te,
            _ => return Err("invalid_user_token: the supplied user token is not valid".to_string()),
        };
        if te.is_root() {
            return Err("invalid_user_token: root tokens cannot be bound to a machine login".to_string());
        }

        // The user session's namespace, canonical. A stored value that does
        // not normalize is refused, never read as root.
        let namespace = crate::kernel_api::namespace::bound_namespace(&te.meta)
            .map_err(|_| "invalid_user_token: the user token's namespace binding is malformed".to_string())?;
        let (_, child_visible) = crate::kernel_api::namespace::binding_from_metadata(&te.meta);

        // Intersect named policies; `default` is baseline and re-injected by the
        // token store, so exclude it from the comparison on both sides.
        // The user's EFFECTIVE policies: the token's own plus those inherited
        // from identity user-groups, read now. A token can lack a group-derived
        // policy the user holds (group edited after the token was minted, or a
        // login path that did not carry it), and the intersection must not
        // strip a machine policy the user genuinely holds.
        let policies = combined_login_policies(
            self.core.as_ref(),
            machine_policies,
            &te.policies,
            &te.meta_or_empty("username"),
            &namespace,
        )
        .await;

        let entity_id = te.meta_or_empty("entity_id");
        let username = te.meta_or_empty("username");
        let mount = te.meta_or_empty("mount_path");

        // Remaining, not configured, lifetime: never grant the combined
        // session longer than the user's own token had left.
        let user_ttl_remaining = te.remaining_ttl;

        Ok(Some(BoundUser { policies, entity_id, username, mount, user_ttl_remaining, namespace, child_visible }))
    }

    /// Drop the broader intermediate user token once the combined login is
    /// decided — only the combined token should remain usable. Best-effort: a
    /// revoke failure must not block the login (the combined token is still
    /// the narrower of the two).
    async fn revoke_bound_user_token(&self, req: &Request) {
        let (Some(user_token), Some(tokens)) = (Self::user_token_field(req), self.core.tokens()) else {
            return;
        };
        if let Err(e) = tokens.revoke(&user_token).await {
            log::warn!(target: "security", "ferrogate: failed to revoke bound user token: {e}");
        }
    }

    /// Count machines currently in the `approved` state.
    async fn approved_count(&self, req: &mut Request) -> Result<usize, RvError> {
        let ids = req.storage_list(MACHINE_PREFIX).await?;
        let mut n = 0;
        for id in &ids {
            if let Some(m) = self.get_machine(req, id).await? {
                if m.status == status::APPROVED {
                    n += 1;
                }
            }
        }
        Ok(n)
    }

    /// Per-source-IP fixed-window rate check. Returns `true` if the attempt is
    /// within `limit` for the current minute (`limit == 0` = unlimited).
    fn rate_ok(&self, ip: &str, limit: u32) -> bool {
        if limit == 0 || ip.is_empty() {
            return true;
        }
        let window = now_unix() / 60;
        let mut entry = self.login_attempts.entry(ip.to_string()).or_insert((window, 0));
        if entry.0 != window {
            *entry = (window, 0);
        }
        entry.1 += 1;
        entry.1 <= limit
    }

    /// Per-source-IP fixed-window rate check for self-enrolment, using the
    /// dedicated `enroll_attempts` map so it does not share a budget with
    /// `login`. Returns `true` if within `limit` for the current minute
    /// (`limit == 0` = unlimited).
    fn enroll_rate_ok(&self, ip: &str, limit: u32) -> bool {
        if limit == 0 || ip.is_empty() {
            return true;
        }
        let window = now_unix() / 60;
        let mut entry = self.enroll_attempts.entry(ip.to_string()).or_insert((window, 0));
        if entry.0 != window {
            *entry = (window, 0);
        }
        entry.1 += 1;
        entry.1 <= limit
    }

    /// Resolve the JWKS (trust anchor) to verify tokens against, per the
    /// configured source: `static_jwks` returns the pasted set; `cmis_grpc`
    /// fetches it from CMIS (cached for `jwks_refresh_secs`).
    ///
    /// `token_kid` is the JOSE `kid` of the token about to be verified (empty
    /// = unknown). On the `cmis_grpc` source it does double duty: a fresh
    /// cached set that *misses* the kid is treated as stale (a host whose MIA
    /// restarted signs with a brand-new key the cache predates), and the kid
    /// rides the fetch as a hint so a CMIS replica that never witnessed the
    /// host's attestation rehydrates it from the replicated store on miss.
    pub async fn resolve_jwks(&self, config: &FerroGateConfig, token_kid: &str) -> Result<String, String> {
        match config.jwks_source.as_str() {
            jwks_source::STATIC => {
                if config.static_jwks.trim().is_empty() {
                    return Err("ferrogate backend is not configured: static_jwks is empty".to_string());
                }
                Ok(config.static_jwks.clone())
            }
            jwks_source::CMIS_GRPC => {
                #[cfg(feature = "sync_handler")]
                {
                    let _ = (config, token_kid);
                    Err("cmis_grpc JWKS source requires the async (default) build".to_string())
                }
                #[cfg(not(feature = "sync_handler"))]
                {
                    self.resolve_cmis_jwks(config, token_kid).await
                }
            }
            other => Err(format!("unknown jwks_source '{other}'")),
        }
    }

    /// Fetch the CMIS JWKS, honouring the in-memory cache and falling back to a
    /// stale cached copy if a refresh fails (stale-while-revalidate). A cached
    /// set missing `token_kid` bypasses the cache: the set is refetched with
    /// the kid as an on-miss rehydrate hint. Refetch frequency for tokens
    /// naming unknown kids is bounded by the per-IP login rate limit, and a
    /// kid genuinely absent from CMIS still fails verification exactly as
    /// before — the bypass can only turn spurious misses into successes.
    #[cfg(not(feature = "sync_handler"))]
    async fn resolve_cmis_jwks(&self, config: &FerroGateConfig, token_kid: &str) -> Result<String, String> {
        let now = now_unix();
        if let Some(c) = self.jwks_cache.load_full() {
            if now - c.fetched_at < config.jwks_refresh_secs.max(1)
                && (token_kid.is_empty() || verify::jwks_has_kid(&c.json, token_kid))
            {
                return Ok(c.json.clone());
            }
        }
        match super::cmis::fetch_jwks_json(config, token_kid).await {
            Ok(json) => {
                self.jwks_cache.store(Some(Arc::new(CachedJwks { json: json.clone(), fetched_at: now })));
                Ok(json)
            }
            Err(e) => match self.jwks_cache.load_full() {
                Some(c) => {
                    log::warn!(target: "security", "ferrogate CMIS JWKS refresh failed ({e}); serving cached JWKS");
                    Ok(c.json.clone())
                }
                None => Err(e),
            },
        }
    }

    /// Authenticate a machine. Verifies the FerroGate child token (signature +
    /// DPoP sender-constraint) against the configured trust anchor, then applies
    /// the admin-approval gate keyed on the token's SPIFFE ID:
    /// approved → mint a token; unknown → record `pending` and deny;
    /// pending/rejected/revoked → deny.
    ///
    /// First-machine bootstrap: if no machine is approved yet and the request
    /// carries a BastionVault root token, this machine is auto-approved with the
    /// configured `bootstrap_policies` (one-shot — only true while the approved
    /// count is zero).
    pub async fn login(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let config = self.get_config(req).await?;
        let (token, dpop) = Self::extract_token_dpop(req)?;
        let ip = Self::source_ip(req);

        // Per-source-IP rate limit — keeps a flood of unknown machines from
        // filling the pending queue.
        if !self.rate_ok(&ip, config.login_rate_limit_per_min) {
            log::warn!(target: "security", "ferrogate login rate-limited ip={ip}");
            ferrogate_metrics().record_denied(DenyReason::RateLimited);
            return Ok(Some(Response::error_response("rate_limited: too many login attempts, retry shortly")));
        }

        let jwks_json = match self.resolve_jwks(&config, &verify::token_kid(&token).unwrap_or_default()).await {
            Ok(j) => j,
            Err(reason) => {
                log::warn!(target: "security", "ferrogate login rejected: {reason}");
                return Ok(Some(Response::error_response(&reason)));
            }
        };

        // Route by token type: a directly-presented host SVID (opt-in
        // `accept_svid`, CRL-enforced, no DPoP) or the default DPoP-bound child
        // token. Yields the host identity plus any attestation evidence.
        let typ = verify::token_typ(&token).unwrap_or_default();
        let (spiffe_id, parent_svid, ek_cert_sha384, policy_id, kid) = if typ == ferro_svid_verify::SVID_TYP {
            if !config.accept_svid {
                log::warn!(target: "security", "ferrogate login rejected: direct SVID presented but accept_svid is disabled");
                return Ok(Some(Response::error_response("direct SVID login is disabled (accept_svid is off)")));
            }
            match verify::verify_svid_token(&config, &jwks_json, &token, now_unix()) {
                Ok(v) => (v.spiffe_id, String::new(), v.ek_cert_sha384, v.policy_id, String::new()),
                Err(reason) => {
                    log::warn!(target: "security", "ferrogate login rejected: {reason}");
                    ferrogate_metrics().record_denied(DenyReason::VerifyFailed);
                    return Ok(Some(Response::error_response(&reason)));
                }
            }
        } else {
            match verify_child_token(&config, &jwks_json, &token, dpop.as_deref(), now_unix()) {
                Ok(v) => (
                    v.claims.iss.clone(),
                    v.claims.ferrogate.parent_svid.clone(),
                    String::new(),
                    String::new(),
                    v.kid.clone(),
                ),
                Err(reason) => {
                    log::warn!(target: "security", "ferrogate login rejected: {reason}");
                    ferrogate_metrics().record_denied(DenyReason::VerifyFailed);
                    return Ok(Some(Response::error_response(&reason)));
                }
            }
        };

        let id = machine_id(&spiffe_id);
        let mut machine = self.get_machine(req, &id).await?;

        // One-shot first-machine bootstrap (root token + zero approved machines).
        let status_now = machine.as_ref().map(|m| m.status.as_str());
        let is_terminal = matches!(status_now, Some(s) if s == status::REJECTED || s == status::REVOKED);
        let is_approved = matches!(status_now, Some(s) if s == status::APPROVED);
        if config.bootstrap_root_auto_approve
            && !is_approved
            && !is_terminal
            && self.approved_count(req).await? == 0
            && self.caller_is_root(req).await
        {
            let mut m = machine.take().unwrap_or_default();
            if m.spiffe_id.is_empty() {
                m.spiffe_id = spiffe_id.clone();
                m.first_seen_at = now_unix();
            }
            m.parent_svid = parent_svid.clone();
            if !ek_cert_sha384.is_empty() {
                m.ek_cert_sha384 = ek_cert_sha384.clone();
            }
            if !policy_id.is_empty() {
                m.policy_id = policy_id.clone();
            }
            m.status = status::APPROVED.to_string();
            m.policies = config.bootstrap_policies.clone();
            m.approved_at = now_unix();
            m.approver = "bootstrap(root)".to_string();
            m.reject_reason.clear();
            self.set_machine(req, &id, &m).await?;
            log::info!(
                target: "audit",
                "ferrogate.machine.bootstrap_approved spiffe_id={} policies={:?} ip={}",
                m.spiffe_id, m.policies, ip
            );
            ferrogate_metrics().record_approved();
            machine = Some(m);
        }

        match machine {
            Some(mut m) if m.status == status::APPROVED => {
                // Combined machine+user auth: bind an optional user token and
                // intersect policies. When the mount enforces it, a login with
                // no user_token is denied outright.
                let bound = match self.bind_user_token(req, &m.policies).await {
                    Ok(b) => b,
                    Err(reason) => {
                        log::warn!(target: "security", "ferrogate login rejected: {reason}");
                        ferrogate_metrics().record_denied(DenyReason::VerifyFailed);
                        return Ok(Some(Response::error_response(&reason)));
                    }
                };
                if config.require_user_token && bound.is_none() {
                    log::warn!(target: "security", "ferrogate login rejected: user_token required but absent spiffe_id={}", m.spiffe_id);
                    ferrogate_metrics().record_denied(DenyReason::VerifyFailed);
                    return Ok(Some(Response::error_response(
                        "user_token_required: this mount requires a user token bound to the machine login",
                    )));
                }

                // Multi-tenancy, decided before anything is recorded or revoked
                // and failing closed: a machine-only session lands where the
                // request names, else in the machine's first assigned namespace,
                // else root; a combined session stays in the user session's
                // namespace. Either way the machine's assignment must permit it.
                let requested = requested_namespace(req);
                let binding = match &bound {
                    Some(b) => {
                        combined_session_binding(
                            self.core.as_ref(),
                            &id,
                            &b.namespace,
                            b.child_visible,
                            requested.as_deref(),
                        )
                        .await
                    }
                    None => machine_session_binding(self.core.as_ref(), &id, requested.as_deref()).await,
                };
                let binding = binding.inspect_err(|e| {
                    log::warn!(
                        target: "security",
                        "ferrogate login rejected: namespace binding refused spiffe_id={}: {e}",
                        m.spiffe_id
                    );
                })?;

                m.last_login_at = now_unix();
                m.last_login_ip = ip;
                if m.parent_svid.is_empty() && !parent_svid.is_empty() {
                    m.parent_svid = parent_svid.clone();
                }
                if m.ek_cert_sha384.is_empty() && !ek_cert_sha384.is_empty() {
                    m.ek_cert_sha384 = ek_cert_sha384.clone();
                }
                if m.policy_id.is_empty() && !policy_id.is_empty() {
                    m.policy_id = policy_id.clone();
                }
                self.set_machine(req, &id, &m).await?;
                if bound.is_some() {
                    self.revoke_bound_user_token(req).await;
                }

                let policies = match &bound {
                    Some(b) => b.policies.clone(),
                    None => m.policies.clone(),
                };

                // A bound user token means this is the user's session on an
                // attested machine, so its length follows the user's token. The
                // machine's approval TTL only sizes machine-only sessions; applying
                // it here cut the session short of the user's own (the "this
                // server now requires machine identity" re-login loop).
                let ttl = match bound.as_ref().map(|b| b.user_ttl_remaining.as_secs()).filter(|t| *t > 0) {
                    Some(user_ttl) => user_ttl,
                    None if m.ttl_seconds > 0 => m.ttl_seconds,
                    None => config.default_token_ttl,
                };
                let mut auth = Auth {
                    lease: Lease { ttl: Duration::from_secs(ttl), renewable: ttl > 0, ..Default::default() },
                    display_name: spiffe_id.clone(),
                    policies: policies.clone(),
                    token_policies: policies,
                    ..Default::default()
                };
                // Stamp the bound user's identity so the combined session is
                // owned by the user (ownership/ACL "owner" scope) while still
                // recording the attesting machine via spiffe_id, plus the
                // namespace binding decided above.
                auth.metadata = session_metadata(
                    &spiffe_id,
                    &id,
                    bound.as_ref().map(|b| SessionUser {
                        entity_id: &b.entity_id,
                        username: &b.username,
                        mount: &b.mount,
                    }),
                    &binding,
                );
                if !kid.is_empty() {
                    auth.metadata.insert("ferrogate_kid".to_string(), kid);
                }
                log::info!(
                    target: "audit",
                    "ferrogate.machine.login spiffe_id={} ip={} bound_user={} namespace={}",
                    m.spiffe_id,
                    m.last_login_ip,
                    bound.as_ref().map(|b| b.username.as_str()).filter(|u| !u.is_empty()).unwrap_or("-"),
                    ns_label(&binding.ns_path)
                );
                ferrogate_metrics().record_login();
                Ok(Some(Response { auth: Some(auth), ..Response::default() }))
            }
            Some(m) if m.status == status::PENDING => {
                ferrogate_metrics().record_denied(DenyReason::Pending);
                Ok(Some(Response::error_response("enrolment_pending: awaiting administrator approval")))
            }
            Some(m) if m.status == status::REJECTED => {
                ferrogate_metrics().record_denied(DenyReason::Rejected);
                Ok(Some(Response::error_response("enrolment_rejected")))
            }
            Some(m) if m.status == status::REVOKED => {
                ferrogate_metrics().record_denied(DenyReason::Revoked);
                Ok(Some(Response::error_response("machine_revoked")))
            }
            Some(_) => Ok(Some(Response::error_response("enrolment_pending"))),
            None => {
                // First sighting of an attested-but-unauthorized machine: record
                // it as pending so it surfaces in the admin queue, then deny.
                let m = MachineEntry {
                    spiffe_id,
                    status: status::PENDING.to_string(),
                    first_seen_at: now_unix(),
                    last_login_ip: ip,
                    parent_svid,
                    ek_cert_sha384,
                    policy_id,
                    ..Default::default()
                };
                self.set_machine(req, &id, &m).await?;
                log::info!(target: "audit", "ferrogate.machine.first_seen spiffe_id={} ip={}", m.spiffe_id, m.last_login_ip);
                ferrogate_metrics().record_pending();
                ferrogate_metrics().record_denied(DenyReason::Pending);
                Ok(Some(Response::error_response("enrolment_pending: awaiting administrator approval")))
            }
        }
    }

    /// Report this machine's enrolment status without minting a token. Verifies
    /// the presented FerroGate token (so a client can poll its own status), then
    /// returns `{ spiffe_id, status, policies, ttl_seconds, approved_at }`, or
    /// `status: "unknown"` if the machine has never been seen.
    pub async fn status(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let config = self.get_config(req).await?;
        let (token, dpop) = Self::extract_token_dpop(req)?;

        let jwks_json = match self.resolve_jwks(&config, &verify::token_kid(&token).unwrap_or_default()).await {
            Ok(j) => j,
            Err(reason) => return Ok(Some(Response::error_response(&reason))),
        };

        // Accept either a child token or (when enabled) a host SVID.
        let typ = verify::token_typ(&token).unwrap_or_default();
        let spiffe_id = if typ == ferro_svid_verify::SVID_TYP && config.accept_svid {
            match verify::verify_svid_token(&config, &jwks_json, &token, now_unix()) {
                Ok(v) => v.spiffe_id,
                Err(reason) => return Ok(Some(Response::error_response(&reason))),
            }
        } else {
            match verify_child_token(&config, &jwks_json, &token, dpop.as_deref(), now_unix()) {
                Ok(v) => v.claims.iss,
                Err(reason) => return Ok(Some(Response::error_response(&reason))),
            }
        };
        let id = machine_id(&spiffe_id);

        let mut data = Map::new();
        data.insert("spiffe_id".to_string(), Value::String(spiffe_id));
        match self.get_machine(req, &id).await? {
            Some(m) => {
                data.insert("status".to_string(), Value::String(m.status));
                data.insert("policies".to_string(), json!(m.policies));
                data.insert("ttl_seconds".to_string(), json!(m.ttl_seconds));
                data.insert("approved_at".to_string(), json!(m.approved_at));
            }
            None => {
                data.insert("status".to_string(), Value::String("unknown".to_string()));
            }
        }
        Ok(Some(Response::data_response(Some(data))))
    }
}

/// The pure halves of the namespace binding (T574). The store-backed halves
/// (assignment lookup, namespace resolution) are exercised end to end in
/// `src/engine_tests/ferrogate.rs`, which stands up a whole vault.
#[cfg(test)]
mod tests {
    use super::*;

    fn machine() -> String {
        "ab".repeat(32)
    }

    fn binding(ns: &str, child_visible: bool) -> SessionBinding {
        SessionBinding { ns_path: ns.to_string(), ns_uuid: format!("uuid-{ns}"), child_visible }
    }

    #[test]
    fn machine_only_metadata_names_the_machine_and_its_binding() {
        let meta = session_metadata("spiffe://t/host/a", &machine(), None, &binding("dti/esi", true));
        assert_eq!(meta.get("mount_path").map(String::as_str), Some(FERROGATE_MOUNT));
        assert_eq!(meta.get(MACHINE_ID_META), Some(&machine()));
        assert!(!meta.contains_key("username"), "a machine-only session names no user");
        let (ns, child_visible) = crate::kernel_api::namespace::binding_from_metadata(&meta);
        assert_eq!((ns.as_str(), child_visible), ("dti/esi", true));
        assert_eq!(meta.get(crate::kernel_api::namespace::NS_ID_META).map(String::as_str), Some("uuid-dti/esi"));
    }

    fn user<'a>(username: &'a str, mount: &'a str) -> Option<SessionUser<'a>> {
        Some(SessionUser { entity_id: "ent-1", username, mount })
    }

    #[test]
    fn combined_metadata_names_both_principals_and_is_never_machine_only() {
        // Without `machine_id` the machine's assignment alone never widens the
        // combined session; the two combined keys let the kernel require the
        // user's and the machine's assignments together (T575).
        let meta =
            session_metadata("spiffe://t/host/a", &machine(), user("felipe", "userpass/"), &binding("dti/esi", false));
        assert_eq!(meta.get("username").map(String::as_str), Some("felipe"));
        assert_eq!(meta.get("entity_id").map(String::as_str), Some("ent-1"));
        assert!(!meta.contains_key(MACHINE_ID_META), "a combined session must not look machine-only");
        assert_eq!(meta.get(COMBINED_MACHINE_ID_META), Some(&machine()));
        assert_eq!(meta.get(COMBINED_USER_MOUNT_META).map(String::as_str), Some("userpass/"));
        assert_eq!(crate::kernel_api::namespace::binding_from_metadata(&meta).0, "dti/esi");
    }

    #[test]
    fn combined_metadata_records_no_user_mount_it_cannot_key_on() {
        // A user session that was itself a FerroGate session, or that carried
        // no mount: the user half stays unkeyed, so the kernel keeps the
        // combined session strict.
        for mount in [FERROGATE_MOUNT, ""] {
            let meta = session_metadata("spiffe://t/host/a", &machine(), user("felipe", mount), &binding("", false));
            assert!(!meta.contains_key(COMBINED_USER_MOUNT_META), "user mount {mount:?} must not be recorded");
            assert_eq!(meta.get(COMBINED_MACHINE_ID_META), Some(&machine()));
        }
        // A machine-only session carries neither combined key.
        let meta = session_metadata("spiffe://t/host/a", &machine(), None, &binding("", false));
        assert!(!meta.contains_key(COMBINED_MACHINE_ID_META) && !meta.contains_key(COMBINED_USER_MOUNT_META));
    }

    #[test]
    fn a_combined_login_cannot_move_the_user_session() {
        assert!(check_combined_namespace("dti/esi", None).is_ok());
        assert!(check_combined_namespace("dti/esi", Some("dti/esi")).is_ok());
        assert!(check_combined_namespace("", None).is_ok());
        for (user_ns, requested) in [("dti/esi", "dti"), ("dti/esi", ""), ("", "dti/esi"), ("dti", "dti/esi")] {
            match check_combined_namespace(user_ns, Some(requested)) {
                Err(RvError::ErrResponseStatus(403, msg)) => assert!(msg.starts_with("namespace_mismatch"), "{msg}"),
                other => panic!("{user_ns:?} -> {requested:?} must be refused with 403, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_combined_session_is_never_more_child_visible_than_the_user() {
        assert!(combined_child_visible(true, true));
        assert!(!combined_child_visible(false, true), "the namespace default must not widen the user's session");
        assert!(!combined_child_visible(true, false), "a namespace that stopped minting child-visible tokens narrows");
        assert!(!combined_child_visible(false, false));
    }

    #[test]
    fn preview_refusals_are_client_errors_only() {
        let not_assigned = crate::bv_error_response_status!(403, "namespace_not_assigned: x");
        assert_eq!(preview_refusal(not_assigned).unwrap(), "namespace_not_assigned: x");
        let gone = crate::bv_error_response_status!(404, "no such namespace: \"t\"");
        assert!(preview_refusal(gone).is_ok());
        assert!(preview_refusal(RvError::ErrPermissionDenied).is_ok());
        // An unreadable store is an error, never a refusal.
        assert!(preview_refusal(crate::bv_error_response_status!(500, "storage down")).is_err());
        assert!(preview_refusal(crate::bv_error_string!("barrier sealed")).is_err());
    }

    #[test]
    fn requested_namespace_reads_the_header_trimmed() {
        assert_eq!(requested_namespace(&Request::default()), None);
        let req = namespace_request(Some(" dti/esi "));
        assert_eq!(requested_namespace(&req).as_deref(), Some("dti/esi"));
        let blank = namespace_request(Some("  "));
        assert_eq!(requested_namespace(&blank), None, "a blank header names no namespace");
    }
}

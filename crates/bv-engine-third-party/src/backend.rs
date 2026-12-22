//! The `v2/third-party/...` logical surface. Every handler runs
//! [`ThirdPartyBackendInner::guard`] first: v2 only, root namespace only,
//! root-table mount only. The logic lives in [`crate::service`].

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::{
    bv_error_response_status, bv_error_string,
    context::Context,
    errors::RvError,
    kernel_api::{
        leases::{DelegatedCredential, LeaseDelegate, LeaseRevocation},
        namespace::caller_namespace,
        policy::ExternalShareLimits,
        VaultCtx,
    },
    logical::{Backend, Field, FieldType, LogicalBackend, Operation, Path, PathOperation, Request, Response},
    model::{parse_ttl, GrantKind, GrantMode, GrantRecord, ItemRef, ItemType, LeaseState, ViewerRecord, MAX_FAILURES},
    new_fields, new_fields_internal, new_logical_backend, new_logical_backend_internal, new_path, new_path_internal,
    notice::SenderNotice,
    service::{
        AuditSink, DynamicSource, ItemSource, NewGrant, Service, ShareAuthorizer, OFFLINE_RISK_WARNING,
        STATIC_RISK_WARNING,
    },
    viewer_request, THIRD_PARTY_LOGICAL_TYPE,
};

/// Served without a vault token: the viewer signs these requests instead.
pub const UNAUTH_PATHS: &[&str] = &["redeem", "revocations"];

static THIRD_PARTY_BACKEND_HELP: &str = r#"
Third Party Sharing publishes one KV secret, or a credential minted per
reveal from a dynamic-secrets role, to a person outside the vault through a
registered Share Viewer. An operator registers the viewer's public
keys, then creates a grant: one item, one viewer, a use limit (1-100) and a
lifetime (up to 30 days). The grant's token is returned once; only that viewer
can open it, and it names the item rather than carrying it. The viewer calls
`redeem` with signed requests to activate the grant and reveal the item.
An offline grant (mode=offline, opt-in per viewer and per grant) seals a
static value inside the token instead; the viewer alone then enforces its
limits, best effort on a compromised or cloned viewer.
Served under /v2 only, from the root namespace only.
"#;

pub struct ThirdPartyBackendInner {
    pub core: Arc<dyn VaultCtx>,
}

pub struct ThirdPartyBackend {
    pub inner: Arc<ThirdPartyBackendInner>,
}

impl ThirdPartyBackend {
    pub fn new(core: Arc<dyn VaultCtx>) -> Self {
        Self { inner: Arc::new(ThirdPartyBackendInner { core }) }
    }

    pub fn new_backend(&self) -> LogicalBackend {
        let h_viewer_list = self.inner.clone();
        let h_viewer_read = self.inner.clone();
        let h_viewer_register = self.inner.clone();
        let h_viewer_rotate = self.inner.clone();
        let h_viewer_disable = self.inner.clone();
        let h_viewer_offline = self.inner.clone();
        let h_signing_key = self.inner.clone();
        let h_grant_list = self.inner.clone();
        let h_grant_create = self.inner.clone();
        let h_grant_read = self.inner.clone();
        let h_grant_revoke = self.inner.clone();
        let h_redeem = self.inner.clone();
        let h_revocations = self.inner.clone();

        let mut backend = new_logical_backend!({
            paths: [
                {
                    pattern: r"viewers/?$",
                    operations: [
                        {op: Operation::List, handler: h_viewer_list.handle_viewer_list}
                    ],
                    help: "List registered Share Viewers."
                },
                {
                    pattern: r"viewers/(?P<name>[^/]+)$",
                    fields: {
                        "name": { field_type: FieldType::Str, required: false, description: "Viewer name." },
                        "kem_public_key": { field_type: FieldType::Str, required: false, description: "ML-KEM-768 encapsulation key, base64." },
                        "dsa_public_key": { field_type: FieldType::Str, required: false, description: "ML-DSA-65 verifying key, base64." },
                        "fingerprint": { field_type: FieldType::Str, required: false, description: "The fingerprint the viewer's operator confirmed out of band." }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_viewer_read.handle_viewer_read},
                        {op: Operation::Write, handler: h_viewer_register.handle_viewer_register}
                    ],
                    help: "Register or read a Share Viewer."
                },
                {
                    pattern: r"viewers/(?P<name>[^/]+)/rotate$",
                    fields: {
                        "name": { field_type: FieldType::Str, required: false, description: "Viewer name." },
                        "kem_public_key": { field_type: FieldType::Str, required: false, description: "New ML-KEM-768 encapsulation key, base64." },
                        "dsa_public_key": { field_type: FieldType::Str, required: false, description: "New ML-DSA-65 verifying key, base64." },
                        "fingerprint": { field_type: FieldType::Str, required: false, description: "The new fingerprint, confirmed out of band." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_viewer_rotate.handle_viewer_rotate}
                    ],
                    help: "Replace a viewer's keys. Its live grants are revoked."
                },
                {
                    pattern: r"viewers/(?P<name>[^/]+)/disable$",
                    fields: {
                        "name": { field_type: FieldType::Str, required: false, description: "Viewer name." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_viewer_disable.handle_viewer_disable}
                    ],
                    help: "Disable a viewer: no new grant targets it, its requests are refused and its live grants are revoked."
                },
                {
                    pattern: r"viewers/(?P<name>[^/]+)/offline$",
                    fields: {
                        "name": { field_type: FieldType::Str, required: false, description: "Viewer name." },
                        "allowed": { field_type: FieldType::Bool, required: false, description: "Required: whether offline grants may target this viewer. Turning it off revokes its live offline grants." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_viewer_offline.handle_viewer_offline}
                    ],
                    help: "Allow or forbid offline grants for a viewer. Off by default, and off again after a key rotation."
                },
                {
                    pattern: r"signing-key$",
                    operations: [
                        {op: Operation::Read, handler: h_signing_key.handle_signing_key}
                    ],
                    help: "The public half of the vault's grant-signing key, for viewers to pin."
                },
                {
                    pattern: r"grants/?$",
                    fields: {
                        "viewer": { field_type: FieldType::Str, required: false, description: "The viewer the grant is for." },
                        "item_path": { field_type: FieldType::Str, required: false, description: "The KV secret, <mount>/<name>; for kind=dynamic, the role as <mount>/creds/<role>." },
                        "field": { field_type: FieldType::Str, required: false, description: "One field of the secret; all fields when absent." },
                        "version": { field_type: FieldType::Int, required: false, description: "A pinned kv-v2 version; the current one when absent." },
                        "max_uses": { field_type: FieldType::Int, required: false, description: "Reveals allowed, 1-100 (default 1)." },
                        "ttl": { field_type: FieldType::DurationSecond, required: false, description: "Lifetime, at most 30 days (default 24h)." },
                        "kind": { field_type: FieldType::Str, required: false, description: "static (default) or dynamic: a credential minted per reveal and revoked when the grant ends." },
                        "acknowledge_static_risk": { field_type: FieldType::Bool, required: false, description: "Required for a static share." },
                        "label": { field_type: FieldType::Str, required: false, description: "Shown to the recipient." },
                        "claim_code": { field_type: FieldType::SecretStr, required: false, description: "Optional code the recipient must enter to activate." },
                        "mode": { field_type: FieldType::Str, required: false, description: "online (default) or offline: the static value sealed into the token, for a viewer that allows it." },
                        "acknowledge_offline_risk": { field_type: FieldType::Bool, required: false, description: "Required for an offline share." }
                    },
                    operations: [
                        {op: Operation::List, handler: h_grant_list.handle_grant_list},
                        {op: Operation::Write, handler: h_grant_create.handle_grant_create}
                    ],
                    help: "List grants, or create one; its token is returned once."
                },
                {
                    pattern: r"grants/(?P<id>[^/]+)$",
                    fields: {
                        "id": { field_type: FieldType::Str, required: false, description: "Grant id." }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_grant_read.handle_grant_read},
                        {op: Operation::Delete, handler: h_grant_revoke.handle_grant_revoke}
                    ],
                    help: "Read a grant, or revoke it (DELETE)."
                },
                {
                    pattern: r"redeem$",
                    fields: {
                        "request": { field_type: FieldType::SecretStr, required: false, description: "The signed viewer request (CBOR, base64url)." },
                        "signature": { field_type: FieldType::Str, required: false, description: "ML-DSA-65 signature over request, base64url." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_redeem.handle_redeem}
                    ],
                    help: "Viewer only: activate, reveal or report a PIN failure."
                },
                {
                    pattern: r"revocations$",
                    fields: {
                        "request": { field_type: FieldType::Str, required: false, description: "The signed viewer request (CBOR, base64url)." },
                        "signature": { field_type: FieldType::Str, required: false, description: "ML-DSA-65 signature over request, base64url." }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_revocations.handle_revocations}
                    ],
                    help: "Viewer only: the viewer's revocation list since a cursor."
                }
            ],
            help: THIRD_PARTY_BACKEND_HELP,
        });
        backend.unauth_paths = Arc::new(UNAUTH_PATHS.iter().map(|p| p.to_string()).collect());
        backend
    }
}

/// The `third-party` mount of the root mount table the request reached this
/// backend through, if it did (the idp engine's rule, for the same reason):
/// its UUID, which a remount keeps, and its router path.
fn served_by_root_mount(ctx: &dyn VaultCtx, req: &Request) -> Result<Option<LeaseDelegate>, RvError> {
    let Some(served) = req.storage.as_ref() else {
        return Ok(None);
    };
    let mounts = ctx.mounts_router();
    // Collect first: never hold a mount-table lock while taking the router's.
    let mut found = Vec::new();
    for entry in mounts.mounts.entries.read()?.values() {
        let entry = entry.read()?;
        if entry.logical_type == THIRD_PARTY_LOGICAL_TYPE {
            let mount_path = format!("{}{}", mounts.router_prefix, entry.path);
            found.push(LeaseDelegate { mount_uuid: entry.uuid.clone(), mount_path });
        }
    }
    let router = ctx.router();
    for delegate in found {
        if let Some(view) = router.matching_view(&delegate.mount_path)? {
            if std::ptr::addr_eq(Arc::as_ptr(served), Arc::as_ptr(&view)) {
                return Ok(Some(delegate));
            }
        }
    }
    Ok(None)
}

fn now_secs() -> Result<i64, RvError> {
    let secs =
        SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| bv_error_string!("system clock is before 1970"))?;
    i64::try_from(secs.as_secs()).map_err(|_| bv_error_string!("system clock is out of range"))
}

fn field(req: &Request, key: &str) -> Result<Option<Value>, RvError> {
    match req.get_data(key) {
        Ok(Value::Null) => Ok(None),
        Ok(v) => Ok(Some(v)),
        Err(RvError::ErrRequestFieldNotFound) | Err(RvError::ErrRequestNoData) => Ok(None),
        Err(RvError::ErrRequestFieldInvalid) => {
            Err(bv_error_response_status!(400, format!("field `{key}` has the wrong type")))
        }
        Err(e) => Err(e),
    }
}

fn str_field(req: &Request, key: &str) -> Result<Option<String>, RvError> {
    match field(req, key)? {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(bv_error_response_status!(400, format!("field `{key}` must be a string"))),
    }
}

fn required_str(req: &Request, key: &str) -> Result<String, RvError> {
    str_field(req, key)?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bv_error_response_status!(400, format!("`{key}` is required")))
}

fn int_field(req: &Request, key: &str) -> Result<Option<i64>, RvError> {
    let invalid = || bv_error_response_status!(400, format!("field `{key}` must be a whole number"));
    match field(req, key)? {
        None => Ok(None),
        Some(Value::Number(n)) => n.as_i64().map(Some).ok_or_else(invalid),
        Some(Value::String(s)) => s.trim().parse::<i64>().map(Some).map_err(|_| invalid()),
        Some(_) => Err(invalid()),
    }
}

fn bool_field(req: &Request, key: &str) -> Result<bool, RvError> {
    match field(req, key)? {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(b),
        Some(_) => Err(bv_error_response_status!(400, format!("{key} must be true or false"))),
    }
}

fn viewer_map(v: &ViewerRecord) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("name".into(), json!(v.name));
    m.insert("fingerprint".into(), json!(v.fingerprint));
    m.insert("epoch".into(), json!(v.epoch));
    m.insert("disabled".into(), json!(v.disabled));
    m.insert("offline_allowed".into(), json!(v.offline_allowed));
    m.insert("kem_public_key".into(), json!(v.kem_public_key));
    m.insert("dsa_public_key".into(), json!(v.dsa_public_key));
    m.insert("created_at".into(), json!(v.created_at));
    m.insert("updated_at".into(), json!(v.updated_at));
    m
}

/// A grant as an operator sees it: never the token, its nonce or the claim
/// code hash.
fn grant_map(g: &GrantRecord, now: i64) -> Result<Map<String, Value>, RvError> {
    let mut m = Map::new();
    m.insert("id".into(), json!(g.id));
    m.insert("viewer".into(), json!(g.viewer));
    m.insert("viewer_epoch".into(), json!(g.viewer_epoch));
    m.insert("kind".into(), json!(g.kind.as_str()));
    m.insert("mode".into(), json!(g.mode.as_str()));
    m.insert("item".into(), serde_json::to_value(&g.item)?);
    m.insert("label".into(), json!(g.label));
    m.insert("state".into(), json!(g.effective_state(now).as_str()));
    // Only the viewer counts an offline grant's uses and failures.
    m.insert("uses".into(), vault_counted(g, g.uses));
    m.insert("max_uses".into(), json!(g.max_uses));
    m.insert("failures".into(), vault_counted(g, g.failures));
    m.insert("max_failures".into(), json!(MAX_FAILURES));
    m.insert("created_at".into(), json!(g.created_at));
    m.insert("not_after".into(), json!(g.not_after));
    m.insert("claim_code_required".into(), json!(g.claim_code.is_some()));
    m.insert("acknowledged_static_risk".into(), json!(g.acknowledged_static_risk));
    m.insert("acknowledged_offline_risk".into(), json!(g.acknowledged_offline_risk));
    m.insert("created_by".into(), json!(g.created_by));
    m.insert("activated_at".into(), json!(g.activated_at));
    m.insert("last_reveal_at".into(), json!(g.last_reveal_at));
    m.insert("ended_at".into(), json!(g.ended_at));
    if g.kind == GrantKind::Dynamic {
        let leases: Vec<Value> = g
            .leases
            .iter()
            .map(|l| {
                json!({
                    "lease_id": l.lease_id, "use": l.use_number, "issued_at": l.issued_at,
                    "expires_at": l.expires_at, "state": l.state.as_str(), "ended_at": l.ended_at,
                    "failed_attempts": l.failed_attempts,
                })
            })
            .collect();
        m.insert("leases".into(), Value::Array(leases));
    }
    Ok(m)
}

/// A count the vault keeps, or `null` for an offline grant, whose counts
/// only its viewer knows.
fn vault_counted(g: &GrantRecord, count: u32) -> Value {
    if g.is_offline() {
        Value::Null
    } else {
        json!(count)
    }
}

/// What an offline grant's revocation is worth, on every response that
/// revokes one.
const OFFLINE_REVOKE_WARNING: &str = "This grant is offline: its viewer learns of the revocation only when it next \
     reaches the vault, and a compromised or cloned viewer may ignore it.";

/// A warning for every lease a grant could not end, so a failed revoke is
/// never reported as a clean one.
fn lease_warnings(g: &GrantRecord, resp: &mut Response) {
    for l in &g.leases {
        match l.state {
            LeaseState::RevokeDeferred => resp.add_warning(&format!(
                "lease {} was not revoked yet; the lease manager retries it (sys/leases/revoke-failed)",
                l.lease_id
            )),
            LeaseState::RevokeFailed => resp.add_warning(&format!(
                "lease {} could not be revoked; it ends at its TTL ({}), and revoking this grant again retries it",
                l.lease_id, l.expires_at
            )),
            _ => {}
        }
    }
}

/// The caller as the audit record names it, without the request body (which
/// can hold a claim code) and without copying it.
fn audit_identity(req: &mut Request) -> Request {
    let body = req.body.take();
    let data = req.data.take();
    let who = req.clone();
    req.body = body;
    req.data = data;
    who
}

/// Reads the shared KV secret through the router, under the vault's own
/// authority: the caller's `share-external` and `read` were checked when the
/// grant was created.
pub struct RouterItems {
    core: Arc<dyn VaultCtx>,
}

#[maybe_async::maybe_async]
impl ItemSource for RouterItems {
    async fn read(&self, item: &ItemRef) -> Result<Option<Map<String, Value>>, RvError> {
        if item.item_type != ItemType::Kv {
            return Ok(None);
        }
        let router = self.core.router();
        let Some(entry) = router.matching_mount_entry(&item.path)? else {
            return Ok(None);
        };
        let (logical_type, tainted) = {
            let entry = entry.read()?;
            (entry.logical_type.clone(), entry.tainted)
        };
        let mount = router.matching_mount(&item.path)?;
        let name = item.path.strip_prefix(mount.as_str()).unwrap_or_default();
        if tainted || name.is_empty() {
            return Ok(None);
        }
        let mut sub = match logical_type.as_str() {
            "kv" if item.version.is_none() => Request::new(&item.path),
            "kv-v2" => {
                let mut sub = Request::new(format!("{mount}data/{name}"));
                if let Some(version) = item.version {
                    sub.data = Some(Map::from_iter([("version".to_string(), json!(version))]));
                }
                sub
            }
            _ => return Ok(None),
        };
        sub.operation = Operation::Read;
        let response = match router.handle_request(&mut sub).await {
            Ok(r) => r,
            Err(RvError::ErrModuleKvV2VersionNotFound | RvError::ErrModuleKvV2VersionDestroyed) => return Ok(None),
            Err(e) => return Err(e),
        };
        let Some(data) = response.and_then(|r| r.data) else {
            return Ok(None);
        };
        if logical_type == "kv" {
            return Ok(Some(data));
        }
        // kv-v2 answers `{data, metadata}`; a soft-deleted version has `data: null`.
        match data.get("data") {
            Some(Value::Object(m)) => Ok(Some(m.clone())),
            _ => Ok(None),
        }
    }
}

/// Dynamic credentials through the kernel's lease manager, minted for and
/// ended by this mount (`delegate`: its UUID and router path). The lease row
/// records the mount's UUID, so a remount keeps its leases its own, and the
/// lease manager refuses any other mount's revoke.
pub struct RouterDynamic {
    core: Arc<dyn VaultCtx>,
    delegate: LeaseDelegate,
}

impl RouterDynamic {
    fn leases(&self) -> Result<Arc<dyn crate::kernel_api::leases::DelegatedLeases>, RvError> {
        self.core
            .delegated_leases()
            .ok_or_else(|| bv_error_response_status!(503, "the lease manager is unavailable; no credential was minted"))
    }
}

#[maybe_async::maybe_async]
impl DynamicSource for RouterDynamic {
    async fn role_exists(&self, item: &ItemRef) -> Result<bool, RvError> {
        if item.item_type != ItemType::DynamicRole {
            return Ok(false);
        }
        let router = self.core.router();
        let Some(entry) = router.matching_mount_entry(&item.path)? else {
            return Ok(false);
        };
        let (logical_type, tainted) = {
            let entry = entry.read()?;
            (entry.logical_type.clone(), entry.tainted)
        };
        // Dynamic secrets are served by plugin mounts only.
        if tainted || !logical_type.starts_with("plugin:") {
            return Ok(false);
        }
        let mount = router.matching_mount(&item.path)?;
        let role = item.path.strip_prefix(mount.as_str()).and_then(|rest| rest.strip_prefix("creds/"));
        let Some(role) = role.filter(|r| !r.is_empty() && !r.contains('/')) else {
            return Ok(false);
        };
        let mut sub = Request::new(format!("{mount}roles/{role}"));
        sub.operation = Operation::Read;
        match router.handle_request(&mut sub).await {
            Ok(resp) => Ok(resp.and_then(|r| r.data).is_some_and(|d| !d.is_empty())),
            Err(RvError::ErrResponseStatus(404, _)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn mint(&self, item: &ItemRef, max_ttl_secs: u64) -> Result<DelegatedCredential, RvError> {
        if item.item_type != ItemType::DynamicRole {
            return Err(bv_error_response_status!(400, "not a dynamic-secrets role"));
        }
        self.leases()?.issue_delegated(&self.delegate, &item.path, Duration::from_secs(max_ttl_secs)).await
    }

    async fn revoke(&self, lease_id: &str) -> Result<LeaseRevocation, RvError> {
        self.leases()?.revoke_delegated(&self.delegate, lease_id).await
    }
}

/// One `security` log line per event, plus an `event` entry on the audit
/// broker when a device is enabled. A broker failure fails the request.
pub struct BrokerAudit {
    core: Arc<dyn VaultCtx>,
    who: Request,
}

#[maybe_async::maybe_async]
impl AuditSink for BrokerAudit {
    async fn record(&self, event: &'static str, fields: Map<String, Value>) -> Result<(), RvError> {
        // `Value`'s `Display` is compact JSON, so no field can break the line.
        log::info!(target: "security", "{event} {}", Value::Object(fields.clone()));
        let Some(broker) = self.core.audit_broker() else {
            return Ok(());
        };
        if !broker.has_devices() {
            return Ok(());
        }
        let mut entry = bv_audit::AuditEntry::event(event, fields, Some(&self.who), broker.hmac_key());
        broker.log(&mut entry).await
    }
}

/// The `share-external` check through the policy module. No policy module
/// means no answer, and no answer refuses.
pub struct PolicyAuthorizer {
    core: Arc<dyn VaultCtx>,
    caller: Request,
}

#[maybe_async::maybe_async]
impl ShareAuthorizer for PolicyAuthorizer {
    async fn authorize(&self, kv_key: &str) -> Result<ExternalShareLimits, RvError> {
        let gate = self
            .core
            .policy()
            .ok_or_else(|| bv_error_response_status!(503, "the policy module is not available; sharing is refused"))?;
        gate.authorize_share_external(&self.caller, kv_key).await
    }
}

#[maybe_async::maybe_async]
impl ThirdPartyBackendInner {
    /// v2 only, root namespace only, root-table mount only; then the service
    /// over this mount's barrier-encrypted storage.
    async fn guard(&self, req: &Request) -> Result<Service, RvError> {
        if req.api_version < 2 {
            return Err(bv_error_response_status!(400, "third-party sharing is served under /v2 only"));
        }
        let root_only = || bv_error_response_status!(403, "third-party sharing is served from the root namespace only");
        if !caller_namespace(self.core.as_ref(), req).await?.is_empty() {
            return Err(root_only());
        }
        let Some(delegate) = served_by_root_mount(self.core.as_ref(), req)? else {
            return Err(root_only());
        };
        let storage = req.storage.clone().ok_or(RvError::ErrBarrierSealed)?;
        let dynamic = Arc::new(RouterDynamic { core: self.core.clone(), delegate });
        Ok(Service::new(storage).with_dynamic(dynamic))
    }

    fn audit(&self, req: &mut Request) -> BrokerAudit {
        BrokerAudit { core: self.core.clone(), who: audit_identity(req) }
    }

    fn items(&self) -> RouterItems {
        RouterItems { core: self.core.clone() }
    }

    pub async fn handle_viewer_list(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let svc = self.guard(req).await?;
        let names = svc.list_viewers().await?;
        let mut info = Map::new();
        for name in &names {
            if let Some(v) = svc.get_viewer(name).await? {
                let mut m = Map::new();
                m.insert("fingerprint".into(), json!(v.fingerprint));
                m.insert("epoch".into(), json!(v.epoch));
                m.insert("disabled".into(), json!(v.disabled));
                m.insert("offline_allowed".into(), json!(v.offline_allowed));
                info.insert(name.clone(), Value::Object(m));
            }
        }
        let mut resp = Response::list_response(&names);
        resp.data.get_or_insert_with(Map::new).insert("key_info".into(), Value::Object(info));
        Ok(Some(resp))
    }

    pub async fn handle_viewer_read(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let svc = self.guard(req).await?;
        let name = required_str(req, "name")?;
        let viewer = svc
            .get_viewer(&name)
            .await?
            .ok_or_else(|| bv_error_response_status!(404, format!("no viewer named {name}")))?;
        Ok(Some(Response::data_response(Some(viewer_map(&viewer)))))
    }

    pub async fn handle_viewer_register(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let svc = self.guard(req).await?;
        let name = required_str(req, "name")?;
        let kem = required_str(req, "kem_public_key")?;
        let dsa = required_str(req, "dsa_public_key")?;
        let fingerprint = required_str(req, "fingerprint")?;
        let viewer = svc.register_viewer(&name, &kem, &dsa, &fingerprint, now_secs()?).await?;
        Ok(Some(Response::data_response(Some(viewer_map(&viewer)))))
    }

    pub async fn handle_viewer_rotate(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let svc = self.guard(req).await?;
        let name = required_str(req, "name")?;
        let kem = required_str(req, "kem_public_key")?;
        let dsa = required_str(req, "dsa_public_key")?;
        let fingerprint = required_str(req, "fingerprint")?;
        let audit = self.audit(req);
        let viewer = svc.rotate_viewer(&name, &kem, &dsa, &fingerprint, &audit, now_secs()?).await?;
        Ok(Some(Response::data_response(Some(viewer_map(&viewer)))))
    }

    pub async fn handle_viewer_disable(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let svc = self.guard(req).await?;
        let name = required_str(req, "name")?;
        let audit = self.audit(req);
        let viewer = svc.disable_viewer(&name, &audit, now_secs()?).await?;
        Ok(Some(Response::data_response(Some(viewer_map(&viewer)))))
    }

    pub async fn handle_viewer_offline(
        &self,
        _b: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let svc = self.guard(req).await?;
        let name = required_str(req, "name")?;
        // Required: a bare write must not revoke offline grants by default.
        let allowed = match field(req, "allowed")? {
            Some(Value::Bool(b)) => b,
            _ => return Err(bv_error_response_status!(400, "`allowed` is required and must be true or false")),
        };
        let audit = self.audit(req);
        let viewer = svc.set_viewer_offline(&name, allowed, &audit, now_secs()?).await?;
        let mut resp = Response::data_response(Some(viewer_map(&viewer)));
        if allowed {
            resp.add_warning(OFFLINE_RISK_WARNING);
            resp.add_warning("The viewer must also be started with --allow-offline before it opens an offline share.");
        }
        Ok(Some(resp))
    }

    pub async fn handle_signing_key(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let svc = self.guard(req).await?;
        let key = svc.signing_key(now_secs()?).await?;
        let mut m = Map::new();
        m.insert("algorithm".into(), json!("ML-DSA-65"));
        m.insert("public_key".into(), json!(key.public_key));
        m.insert("fingerprint".into(), json!(key.fingerprint));
        m.insert("created_at".into(), json!(key.created_at));
        Ok(Some(Response::data_response(Some(m))))
    }

    pub async fn handle_grant_list(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let svc = self.guard(req).await?;
        let now = now_secs()?;
        let ids = svc.list_grants().await?;
        let mut info = Map::new();
        for id in &ids {
            if let Some(g) = svc.get_grant(id).await? {
                let mut m = Map::new();
                m.insert("viewer".into(), json!(g.viewer));
                m.insert("kind".into(), json!(g.kind.as_str()));
                m.insert("mode".into(), json!(g.mode.as_str()));
                m.insert("state".into(), json!(g.effective_state(now).as_str()));
                m.insert("uses".into(), vault_counted(&g, g.uses));
                m.insert("max_uses".into(), json!(g.max_uses));
                m.insert("not_after".into(), json!(g.not_after));
                m.insert("label".into(), json!(g.label));
                // T614: the GUI lists by sender and shows what is shared
                // without reading every grant.
                m.insert("created_by".into(), json!(g.created_by));
                m.insert("created_at".into(), json!(g.created_at));
                m.insert("item_path".into(), json!(g.item.path));
                info.insert(id.clone(), Value::Object(m));
            }
        }
        let mut resp = Response::list_response(&ids);
        resp.data.get_or_insert_with(Map::new).insert("key_info".into(), Value::Object(info));
        Ok(Some(resp))
    }

    pub async fn handle_grant_create(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let svc = self.guard(req).await?;
        let auth = req.auth.as_ref().ok_or_else(|| bv_error_response_status!(401, "no authenticated caller"))?;
        let created_by = auth.metadata.get("entity_id").cloned().unwrap_or_else(|| auth.display_name.clone());
        let kind = match str_field(req, "kind")? {
            None => GrantKind::Static,
            Some(s) => {
                GrantKind::parse(&s).ok_or_else(|| bv_error_response_status!(400, "kind must be static or dynamic"))?
            }
        };
        let version = match int_field(req, "version")? {
            None => None,
            Some(v) => Some(u64::try_from(v).map_err(|_| bv_error_response_status!(400, "version must be positive"))?),
        };
        let acknowledge_static_risk = bool_field(req, "acknowledge_static_risk")?;
        let mode = match str_field(req, "mode")? {
            None => GrantMode::Online,
            Some(s) => {
                GrantMode::parse(&s).ok_or_else(|| bv_error_response_status!(400, "mode must be online or offline"))?
            }
        };
        let acknowledge_offline_risk = bool_field(req, "acknowledge_offline_risk")?;
        let item_type = match kind {
            GrantKind::Static => ItemType::Kv,
            GrantKind::Dynamic => ItemType::DynamicRole,
        };
        let input = NewGrant {
            viewer: required_str(req, "viewer")?,
            item: ItemRef {
                item_type,
                path: required_str(req, "item_path")?,
                field: str_field(req, "field")?,
                version,
            },
            max_uses: int_field(req, "max_uses")?,
            ttl_secs: field(req, "ttl")?.map(|v| parse_ttl(&v)).transpose()?,
            kind,
            acknowledge_static_risk,
            label: str_field(req, "label")?.unwrap_or_default(),
            claim_code: str_field(req, "claim_code")?.map(Zeroizing::new),
            created_by,
            mode,
            acknowledge_offline_risk,
        };
        let authz = PolicyAuthorizer {
            core: self.core.clone(),
            caller: Request {
                auth: req.auth.clone(),
                namespace_path: req.namespace_path.clone(),
                api_version: req.api_version,
                ..Request::default()
            },
        };
        let audit = self.audit(req);
        let now = now_secs()?;
        let (grant, token) = svc.create_grant(input, &authz, &self.items(), &audit, now).await?;
        let mut data = grant_map(&grant, now)?;
        data.insert("token".into(), json!(token));
        let mut resp = Response::data_response(Some(data));
        if grant.kind == GrantKind::Static {
            resp.add_warning(STATIC_RISK_WARNING);
        }
        if grant.is_offline() {
            resp.add_warning(OFFLINE_RISK_WARNING);
            resp.add_warning(
                "This token carries the secret itself: anyone who holds it and the viewer's keys can read it.",
            );
        }
        resp.add_warning("The token is shown once and is not stored; send it to the recipient now.");
        Ok(Some(resp))
    }

    pub async fn handle_grant_read(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let svc = self.guard(req).await?;
        let id = required_str(req, "id")?;
        let grant =
            svc.get_grant(&id).await?.ok_or_else(|| bv_error_response_status!(404, format!("no grant {id}")))?;
        Ok(Some(Response::data_response(Some(grant_map(&grant, now_secs()?)?))))
    }

    /// Revoke. Never refused by an item lock or a sharing rule: taking a
    /// share back is always allowed to whoever may call this path.
    pub async fn handle_grant_revoke(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let svc = self.guard(req).await?;
        let id = required_str(req, "id")?;
        let audit = self.audit(req);
        let now = now_secs()?;
        let grant = svc
            .revoke_grant(&id, &audit, now)
            .await?
            .ok_or_else(|| bv_error_response_status!(404, format!("no grant {id}")))?;
        let mut resp = Response::data_response(Some(grant_map(&grant, now)?));
        lease_warnings(&grant, &mut resp);
        if grant.is_offline() {
            resp.add_warning(OFFLINE_REVOKE_WARNING);
        }
        Ok(Some(resp))
    }

    fn signed_request(req: &Request) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), RvError> {
        let refused = crate::service::viewer_refused;
        let bytes = str_field(req, "request")?.ok_or_else(refused)?;
        let signature = str_field(req, "signature")?.ok_or_else(refused)?;
        let bytes = Zeroizing::new(viewer_request::decode_b64(&bytes).map_err(|_| refused())?);
        let signature = viewer_request::decode_b64(&signature).map_err(|_| refused())?;
        Ok((bytes, signature))
    }

    pub async fn handle_redeem(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let svc = self.guard(req).await?;
        let (bytes, signature) = Self::signed_request(req)?;
        let audit = self.audit(req);
        let out = svc.redeem(&bytes, &signature, &self.items(), &audit, now_secs()?).await;
        // A failed redeem can still have locked its grant: deliver either way.
        self.deliver_notices(svc.take_notices()).await;
        Ok(Some(Response::data_response(Some(out?))))
    }

    /// Each notice to its grant's sender, in the sender's own inbox (T614).
    /// Best-effort: a failure is logged and the request stands.
    async fn deliver_notices(&self, notices: Vec<SenderNotice>) {
        if notices.is_empty() {
            return;
        }
        let Some(sink) = self.core.notifications() else {
            log::debug!("third-party: no notification sink; {} sender notice(s) not sent", notices.len());
            return;
        };
        for notice in notices {
            if !self.sender_has_inbox(&notice).await {
                continue;
            }
            // An empty author is the server itself, never a plugin.
            if let Err(e) = sink.send_from_plugin("", notice.to_notification(), "").await {
                log::warn!(
                    "grant {}: the {} notice to its sender was not delivered ({e})",
                    notice.grant_id,
                    notice.event.as_str()
                );
            }
        }
    }

    /// Only a sender who is an identity entity has an inbox of their own.
    /// `created_by` falls back to a display name (`root`, `token`) that many
    /// tokens share, and a notice there would reach all of them.
    async fn sender_has_inbox(&self, notice: &SenderNotice) -> bool {
        let Some(identity) = self.core.identity() else {
            return false;
        };
        if notice.sender.is_empty() {
            return false;
        }
        match identity.entity_profile(&notice.sender).await {
            Ok(Some(_)) => true,
            Ok(None) => {
                log::debug!("grant {}: its sender is not an identity entity; no notice", notice.grant_id);
                false
            }
            Err(e) => {
                log::warn!("grant {}: could not resolve its sender for a notice ({e})", notice.grant_id);
                false
            }
        }
    }

    pub async fn handle_revocations(&self, _b: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let svc = self.guard(req).await?;
        let (bytes, signature) = Self::signed_request(req)?;
        let out = svc.revocations(&bytes, &signature, now_secs()?).await?;
        Ok(Some(Response::data_response(Some(out))))
    }
}

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, ToSocketAddrs},
    sync::Arc,
    time::{Duration, Instant},
};

use crate::transport::{
    http::{header, StatusCode},
    web, HttpRequest, HttpResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::{Zeroize, Zeroizing};

use crate::kernel_api::{mount::MountsRouter, namespace::NAMESPACE_HEADER, VaultCtx};
use crate::{
    authz::{sys_route, Authorized, SysAuditCtx},
    core::{Core, SealConfig},
    errors::RvError,
    //Connection,
    handle_request,
    logical::{Operation, Request},
    request_auth,
    response_error,
    response_json_ok,
    response_ok,
    HttpError,
};

/// The route table for this module's handlers (Phase 1.3 of
/// `roadmaps/formal-verification-and-type-driven-security.md`).
pub(crate) mod routes;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub initialized: bool,
    pub sealed: bool,
    pub standby: bool,
    pub cluster_healthy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterStatusResponse {
    pub storage_type: String,
    pub cluster: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_leader: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster_healthy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raft_metrics: Option<serde_json::Value>,
}

/// The `sys/init` request body. Defined in `bastion_vault::api::sys`, next to
/// the client that serializes it, and re-exported here so this module's own
/// paths are unchanged. See Phase 4 of the decomposition roadmap.
pub use bastion_vault::api::sys::InitRequest;

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct InitResponse {
    pub keys: Vec<String>,
    /// Recovery shares (hex) of an HSM pool with a recovery key: shown once,
    /// stored nowhere, never usable as unseal keys. Absent otherwise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_keys: Vec<String>,
    pub root_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
struct UnsealRequest {
    key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealStatusResponse {
    pub sealed: bool,
    pub t: u8,
    pub n: u8,
    pub progress: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MountRequest {
    #[serde(rename = "type")]
    logical_type: String,
    #[serde(default)]
    description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RemountRequest {
    from: String,
    to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PolicyRequest {
    #[serde(default)]
    name: String,
    policy: String,
}

#[maybe_async::maybe_async]
async fn response_seal_status(core: web::Data<Arc<Core>>) -> Result<HttpResponse, HttpError> {
    let progress = core.unseal_progress();
    // While the HSM seal provider is still opening the node is sealed, and the
    // seal configuration is a storage read that can wait on a slow cluster for
    // minutes: answer from memory so `bvault status` and the GUI connect screen
    // do not hang. The share counts mean nothing for an HSM seal anyway.
    if core.seal_bootstrap_pending() {
        return Ok(response_json_ok(None, SealStatusResponse { sealed: true, t: 0, n: 0, progress }));
    }
    let sealed = core.sealed();
    let seal_config = core.seal_config().await?;

    let resp = SealStatusResponse { sealed, t: seal_config.secret_shares, n: seal_config.secret_threshold, progress };

    Ok(response_json_ok(None, resp))
}

async fn sys_init_get_request_handler(
    _req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    #[cfg(not(feature = "sync_handler"))]
    let inited = core.inited().await?;
    #[cfg(feature = "sync_handler")]
    let inited = core.inited()?;
    Ok(response_ok(
        None,
        Some(
            json!({
                "initialized": inited
            })
            .as_object()
            .unwrap(),
        ),
    ))
}

/// `POST|PUT /v1/sys/init` — frozen for Vault compatibility (AGENTS.md §7),
/// and exactly what it was before T454 phase 5: `recovery_shares` /
/// `recovery_threshold` are not part of its request and are ignored, as any
/// unknown field always was (a Vault client may send them). They reach the
/// provider only through `/v2/sys/init`. An HSM pool that makes a recovery key
/// at init is refused here, because a `v1` response has no field for its
/// shares; it could not be initialized before phase 5 either.
async fn sys_init_put_request_handler(
    _req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut payload = serde_json::from_slice::<InitRequest>(&body)?;
    body.clear();
    payload.recovery_shares = None;
    payload.recovery_threshold = None;
    if core.seal_provider().as_hsm().is_some_and(|hsm| hsm.init_returns_recovery_shares()) {
        return Ok(response_error(
            StatusCode::BAD_REQUEST,
            "this HSM pool creates a recovery key at init and its shares are returned only by /v2/sys/init; \
             initialize through /v2/sys/init",
        ));
    }
    sys_init(core, payload).await
}

/// `POST|PUT /v2/sys/init` — `v1`'s init plus the recovery-share fields of an
/// HSM pool with `recovery = "shamir-ceremony"` and `recovery_keys` back.
async fn sys_init_v2_put_request_handler(
    _req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let payload = serde_json::from_slice::<InitRequest>(&body)?;
    body.clear();
    sys_init(core, payload).await
}

async fn sys_init(core: web::Data<Arc<Core>>, payload: InitRequest) -> Result<HttpResponse, HttpError> {
    // Answer 503 before anything below reads `seal_provider()`: until the HSM
    // provider is installed that is the Shamir default, and the 400 about
    // missing shares would tell the caller the seal is Shamir.
    if core.seal_bootstrap_pending() {
        return Err(RvError::ErrHsmUnavailable.into());
    }
    // The share parameters only mean something for a share-based (Shamir)
    // seal. An auto-unseal seal (HSM) hands the KEK to the device and returns
    // no operator shares, so a bare `operator init` must work: default to a
    // 1/1 config. For Shamir there is no safe default — require both.
    let seal_config = match (payload.secret_shares, payload.secret_threshold) {
        (Some(shares), Some(threshold)) => SealConfig { secret_shares: shares, secret_threshold: threshold },
        (None, None) if !core.seal_provider().requires_shares() => SealConfig { secret_shares: 1, secret_threshold: 1 },
        (None, None) => {
            return Ok(response_error(
                StatusCode::BAD_REQUEST,
                "secret_shares and secret_threshold are required when the vault uses the shamir seal",
            ))
        }
        _ => {
            return Ok(response_error(
                StatusCode::BAD_REQUEST,
                "secret_shares and secret_threshold must be provided together",
            ))
        }
    };

    // Recovery shares (HSM pool with `recovery = "shamir-ceremony"`): both or
    // neither; the provider applies the default split and refuses them on
    // any seal without a recovery key.
    let recovery = match (payload.recovery_shares, payload.recovery_threshold) {
        (Some(shares), Some(threshold)) => Some(bastion_vault::seal::RecoverySplit { shares, threshold }),
        (None, None) => None,
        _ => {
            return Ok(response_error(
                StatusCode::BAD_REQUEST,
                "recovery_shares and recovery_threshold must be provided together",
            ))
        }
    };

    #[cfg(not(feature = "sync_handler"))]
    let result = core.init_with_recovery(&seal_config, recovery).await?;
    #[cfg(feature = "sync_handler")]
    let result = core.init_with_recovery(&seal_config, recovery)?;

    let resp = InitResponse {
        keys: result.secret_shares.iter().map(hex::encode).collect(),
        recovery_keys: result.recovery_shares.iter().map(hex::encode).collect(),
        root_token: result.root_token.clone(),
    };

    Ok(response_json_ok(None, resp))
}

async fn sys_seal_status_request_handler(
    _req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    #[cfg(not(feature = "sync_handler"))]
    {
        response_seal_status(core).await
    }
    #[cfg(feature = "sync_handler")]
    {
        response_seal_status(core)
    }
}

sys_route! {
    /// `POST|PUT /v{1,2}/sys/seal` — drop the master key and go sealed.
    SysSeal { op: Write, path: "sys/seal", body: NoBody, denial: NotRecorded }
}

/// `POST /sys/seal` — drop the master key and go sealed.
///
/// `seal` is listed in the system backend's `root_paths`, so the witness
/// demands a sudo-capable token. It previously ran for any caller who could
/// reach the listener, which made a one-line unauthenticated request a complete
/// outage.
async fn sys_seal_request_handler(
    _authz: Authorized<SysSeal>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    #[cfg(not(feature = "sync_handler"))]
    core.seal().await?;
    #[cfg(feature = "sync_handler")]
    core.seal()?;
    Ok(response_ok(None, None))
}

async fn sys_unseal_request_handler(
    _req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    // TODO
    let payload = serde_json::from_slice::<UnsealRequest>(&body)?;
    body.clear();
    let key: Zeroizing<Vec<u8>> = Zeroizing::new(hex::decode(payload.key.clone())?);

    // Idempotent: if the vault is already unsealed, swallow the
    // `ErrBarrierUnsealed` and just return current seal status (200).
    // Matches HashiCorp Vault's behavior — re-running `vault operator
    // unseal` against an already-open vault is a no-op, not a 400.
    #[cfg(not(feature = "sync_handler"))]
    {
        match core.unseal(&key).await {
            Ok(_) | Err(RvError::ErrBarrierUnsealed) => {}
            Err(e) => return Err(e.into()),
        }
        response_seal_status(core).await
    }

    #[cfg(feature = "sync_handler")]
    {
        match core.unseal(&key) {
            Ok(_) | Err(RvError::ErrBarrierUnsealed) => {}
            Err(e) => return Err(e.into()),
        }
        response_seal_status(core)
    }
}

async fn sys_list_mounts_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/mounts".to_string();
    r.operation = Operation::Read;
    // List the active namespace's mounts, not root's.
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

/// GET `/sys/audit` — list enabled audit devices.
async fn sys_dashboard_summary_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/dashboard/summary".to_string();
    r.operation = Operation::Read;
    // Scope the counts to the active namespace; without this the dashboard
    // shows root's engine/policy/identity counts in every child namespace.
    copy_namespace_header(&req, &mut r);
    handle_request(core, &mut r).await
}

async fn sys_audit_list_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/audit".to_string();
    r.operation = Operation::Read;
    handle_request(core, &mut r).await
}

/// GET `/v2/sys/hsm/status` — HSM seal posture (read-only).
async fn sys_hsm_status_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/hsm/status".to_string();
    r.operation = Operation::Read;
    handle_request(core, &mut r).await
}

/// `/v2/sys/hsm/{members,nodes,repair}…` — HSM pool ceremonies. The logical
/// path is the request path under `sys/`; the body (admin credentials) goes
/// to the sys backend unchanged and is never logged here.
async fn sys_hsm_pool_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    let tail = req.path().strip_prefix("/v2/sys/").unwrap_or_default();
    r.path = format!("sys/{tail}");
    r.operation = match *req.method() {
        crate::transport::http::Method::POST | crate::transport::http::Method::PUT => Operation::Write,
        crate::transport::http::Method::DELETE => Operation::Delete,
        _ => Operation::Read,
    };
    if !body.is_empty() && r.operation != Operation::Read {
        r.body = Some(serde_json::from_slice(&body)?);
    }
    body.clear();
    handle_request(core, &mut r).await
}

/// POST `/v2/sys/hsm/bootstrap` — the HSM pool init bootstrap (T454 phase 4):
/// attest both members and enroll this node before `sys/init`. No token can
/// exist yet, so it is accepted only from a loopback peer on the init node,
/// only while the vault is uninitialized, and it needs every member's
/// `bv-admin` credential; nothing in the body is logged or returned.
async fn sys_hsm_bootstrap_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let peer = req.conn_data::<crate::Connection>().map(|c| c.peer).or_else(|| req.peer_addr());
    if !peer.is_some_and(|p| p.ip().is_loopback()) {
        return Ok(response_error(
            StatusCode::FORBIDDEN,
            "HSM pool bootstrap is accepted only from loopback on the init node",
        ));
    }
    #[cfg(not(feature = "sync_handler"))]
    let initialized = core.inited().await?;
    #[cfg(feature = "sync_handler")]
    let initialized = core.inited()?;
    if initialized {
        return Ok(response_error(StatusCode::BAD_REQUEST, "the vault is already initialized"));
    }
    let provider = core.seal_provider();
    let Some(hsm) = provider.as_hsm() else {
        return Ok(response_error(StatusCode::BAD_REQUEST, "this vault's seal is not an HSM seal"));
    };
    let payload: serde_json::Value = serde_json::from_slice(&body)?;
    body.clear();
    let parsed = (|| {
        let admin = bastion_vault::hsm::admin::AdminCredentials::from_json(payload.get("admin_credentials"))?;
        let mut bundles = std::collections::BTreeMap::new();
        if let Some(serde_json::Value::Object(map)) = payload.get("bundles") {
            for (name, raw) in map {
                let raw =
                    raw.as_str().ok_or_else(|| RvError::ErrHsm(format!("bundle for {name:?} must be a string")))?;
                bundles.insert(name.clone(), bastion_vault::hsm::ceremony::AttestationBundle::decode(raw.as_bytes())?);
            }
        }
        Ok::<_, RvError>((admin, bundles))
    })();
    let (admin, bundles) = match parsed {
        Ok(p) => p,
        Err(e) => return Ok(response_error(StatusCode::BAD_REQUEST, &e.to_string())),
    };
    #[cfg(not(feature = "sync_handler"))]
    let outcome = hsm.bootstrap_enroll(&admin, &bundles, "bootstrap").await;
    #[cfg(feature = "sync_handler")]
    let outcome = hsm.bootstrap_enroll(&admin, &bundles, "bootstrap");
    match outcome {
        Ok(data) => Ok(response_json_ok(None, json!({ "data": data }))),
        Err(e) => Ok(response_error(StatusCode::BAD_REQUEST, &e.to_string())),
    }
}

/// POST `/v2/sys/hsm/migrate-to-pool` — move a per-node HSM seal record onto
/// the pool (T454 phase 4), then try to unseal. The node is sealed, so no
/// token can be checked: accepted only from a loopback peer.
async fn sys_hsm_migrate_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let peer = req.conn_data::<crate::Connection>().map(|c| c.peer).or_else(|| req.peer_addr());
    if !peer.is_some_and(|p| p.ip().is_loopback()) {
        return Ok(response_error(
            StatusCode::FORBIDDEN,
            "HSM migrate-to-pool is accepted only from loopback on the node",
        ));
    }
    let provider = core.seal_provider();
    let Some(hsm) = provider.as_hsm() else {
        return Ok(response_error(StatusCode::BAD_REQUEST, "this vault's seal is not an HSM seal"));
    };
    #[cfg(not(feature = "sync_handler"))]
    let outcome = hsm.migrate_to_pool("migrate-to-pool").await;
    #[cfg(feature = "sync_handler")]
    let outcome = hsm.migrate_to_pool("migrate-to-pool");
    let mut data = match outcome {
        Ok(data) => data,
        Err(e) => return Ok(response_error(StatusCode::BAD_REQUEST, &e.to_string())),
    };
    #[cfg(not(feature = "sync_handler"))]
    let unsealed = core.auto_unseal().await;
    #[cfg(feature = "sync_handler")]
    let unsealed = core.auto_unseal();
    if let Some(obj) = data.as_object_mut() {
        obj.insert("unsealed".into(), json!(unsealed.as_ref().is_ok_and(|u| *u)));
        if let Err(e) = unsealed {
            obj.insert("unseal_error".into(), json!(e.to_string()));
        }
    }
    Ok(response_json_ok(None, json!({ "data": data })))
}

/// POST `/v2/sys/hsm/recover` — the HSM pool recovery ceremony (T454 phase
/// 5). As for `sys/unseal`, the shares are the credential and no token is
/// checked; only a sealed node with every member unreachable or retired
/// accepts it (the provider re-checks). The body (a `share`, the new
/// `members` with `admin_credentials`, or `reset`) is never logged or echoed.
async fn sys_hsm_recover_request_handler(
    _req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    #[cfg(not(feature = "sync_handler"))]
    let initialized = core.inited().await?;
    #[cfg(feature = "sync_handler")]
    let initialized = core.inited()?;
    if !initialized {
        return Ok(response_error(StatusCode::BAD_REQUEST, "the vault is not initialized"));
    }
    if !core.sealed() {
        return Ok(response_error(
            StatusCode::BAD_REQUEST,
            "this node is unsealed; HSM recovery runs only on a sealed node",
        ));
    }
    let provider = core.seal_provider();
    let Some(hsm) = provider.as_hsm() else {
        return Ok(response_error(StatusCode::BAD_REQUEST, "this vault's seal is not an HSM seal"));
    };
    let parsed = serde_json::from_slice::<serde_json::Value>(&body)
        .map_err(|_| RvError::ErrHsm("the recovery request body is not JSON".into()))
        .and_then(|payload| parse_recovery_submission(&payload));
    body.clear();
    let submission = match parsed {
        Ok(s) => s,
        Err(e) => return Ok(response_error(StatusCode::BAD_REQUEST, &e.to_string())),
    };
    #[cfg(not(feature = "sync_handler"))]
    let outcome = hsm.recover_submit(submission, core.barrier.clone(), "recovery-ceremony").await;
    #[cfg(feature = "sync_handler")]
    let outcome = hsm.recover_submit(submission, core.barrier.clone(), "recovery-ceremony");
    let mut data = match outcome {
        Ok(data) => data,
        Err(e) => return Ok(response_error(StatusCode::BAD_REQUEST, &e.to_string())),
    };
    // A completed ceremony: unseal through the new members, never the copy.
    if data["complete"] == json!(true) {
        #[cfg(not(feature = "sync_handler"))]
        let unsealed = core.auto_unseal().await;
        #[cfg(feature = "sync_handler")]
        let unsealed = core.auto_unseal();
        if let Some(obj) = data.as_object_mut() {
            obj.insert("unsealed".into(), json!(unsealed.as_ref().is_ok_and(|u| *u)));
            if let Err(e) = unsealed {
                obj.insert("unseal_error".into(), json!(e.to_string()));
            }
        }
    }
    Ok(response_json_ok(None, json!({ "data": data })))
}

/// The `v2/sys/hsm/recover` body. The share is decoded into a zeroizing
/// buffer; a malformed one is refused without being echoed.
fn parse_recovery_submission(
    payload: &serde_json::Value,
) -> Result<bastion_vault::seal::hsm::RecoverySubmission, RvError> {
    use bastion_vault::seal::hsm::{RecoveryMember, RecoverySubmission};
    let mut submission = RecoverySubmission {
        reset: payload.get("reset").and_then(|v| v.as_bool()).unwrap_or(false),
        ..Default::default()
    };
    if let Some(share) = payload.get("share") {
        let share = share.as_str().ok_or_else(|| RvError::ErrHsm("`share` must be a hex string".into()))?;
        submission.share = Some(bastion_vault::hsm::recovery::decode_share(share)?);
    }
    if let Some(members) = payload.get("members") {
        let members = members.as_object().ok_or_else(|| RvError::ErrHsm("`members` must be an object".into()))?;
        for (name, member) in members {
            let bundle = member
                .get("bundle")
                .and_then(|b| b.as_str())
                .ok_or_else(|| RvError::ErrHsm(format!("member {name:?} needs a `bundle` string")))?;
            let gateway = member.get("gateway").and_then(|g| g.as_str()).unwrap_or_default().to_string();
            let bundle = bastion_vault::hsm::ceremony::AttestationBundle::decode(bundle.as_bytes())?;
            submission.members.insert(name.clone(), RecoveryMember { bundle, gateway });
        }
        submission.admin = bastion_vault::hsm::admin::AdminCredentials::from_json(payload.get("admin_credentials"))?;
    }
    Ok(submission)
}

/// GET `/v2/sys/policy-schema` — the `sql_*` write gate (read-only).
async fn sys_policy_schema_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/policy-schema".to_string();
    r.operation = Operation::Read;
    handle_request(core, &mut r).await
}

/// POST `/sys/audit/{path}` — enable a new audit device.
async fn sys_audit_enable_request_handler(
    req: HttpRequest,
    path: web::Path<String>,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let device_path = path.into_inner();
    if device_path.is_empty() {
        return Ok(response_error(StatusCode::NOT_FOUND, ""));
    }
    let payload: serde_json::Map<String, serde_json::Value> =
        if body.is_empty() { serde_json::Map::new() } else { serde_json::from_slice(&body)? };
    body.clear();

    let mut r = request_auth(&req);
    r.path = format!("sys/audit/{device_path}");
    r.operation = Operation::Write;
    r.body = Some(payload);
    handle_request(core, &mut r).await
}

/// POST `/sys/cache/flush` — drop every in-memory cache layer
/// (policy / token / secret) and zeroize held payloads. Sudo-gated by
/// `root_paths` in the system backend definition.
async fn sys_cache_flush_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/cache/flush".to_string();
    r.operation = Operation::Write;
    handle_request(core, &mut r).await
}

/// POST `/sys/owner/backfill` — admin migration tool that stamps
/// `entity_id` as the owner of every currently-unowned target in the
/// request. Sudo-gated by `root_paths` in the system backend definition.
async fn sys_owner_backfill_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let payload: serde_json::Map<String, serde_json::Value> =
        if body.is_empty() { serde_json::Map::new() } else { serde_json::from_slice(&body)? };
    body.clear();

    let mut r = request_auth(&req);
    r.path = "sys/owner/backfill".to_string();
    r.operation = Operation::Write;
    r.body = Some(payload);
    handle_request(core, &mut r).await
}

/// Copy the multi-tenancy namespace selector (`X-BastionVault-Namespace`)
/// into a forwarded logical request. `request_auth` only carries the token,
/// so sys-layer HTTP shims that target namespace-scoped logical routes must
/// replicate the header copy the `/v1/{path:.*}` catch-all performs in
/// `logical.rs`; otherwise child-namespace scoping silently always resolves
/// to root. The authorization witness uses it for the same reason.
pub(crate) fn copy_namespace_header(req: &HttpRequest, r: &mut Request) {
    if let Some(ns) = req.headers().get("x-bastionvault-namespace").and_then(|v| v.to_str().ok()) {
        r.headers.get_or_insert_with(Default::default).insert("x-bastionvault-namespace".to_string(), ns.to_string());
    }
}

/// LIST `/sys/namespaces` — list child namespaces of the caller's namespace.
/// Thin HTTP shim over the sys-backend logical route `namespaces`. Without an
/// explicit shim the `/v1/sys` scope 404s the request before it reaches the
/// `/v1/{path:.*}` logical catch-all where the namespace pattern lives, so the
/// route only worked in embedded vault mode.
async fn sys_namespace_list_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/namespaces".to_string();
    r.operation = Operation::List;
    copy_namespace_header(&req, &mut r);
    handle_request(core, &mut r).await
}

/// GET `/sys/namespaces-info` — one page of child namespaces with their
/// records, so a client does not read each child individually.
///
/// Needs its own shim for the same reason `/sys/namespaces` does: the `/v1/sys`
/// scope 404s an unshimmed sys path before it reaches the logical catch-all,
/// which is why the route would answer in embedded vault mode and nowhere else.
///
/// Unlike the other sys shims, this one lifts the query string: `after` and
/// `limit` are the pagination cursor, and the allowlist lift that the logical
/// catch-all performs (`logical_routes`) does not run on this path.
async fn sys_namespaces_info_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/namespaces-info".to_string();
    r.operation = Operation::Read;
    r.data = crate::logical::parse_query_allowlist(req.query_string());
    copy_namespace_header(&req, &mut r);
    handle_request(core, &mut r).await
}

/// GET `/sys/namespaces-self` — the namespaces the calling token may operate
/// in. Caller-introspecting sibling of `/sys/namespaces`; needs its own shim for
/// the same reason (the `/sys` scope would 404 it before the logical catch-all).
/// No namespace header is forwarded: the answer is a property of the token, not
/// of whichever tenant the client currently has selected.
async fn sys_namespaces_self_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/namespaces-self".to_string();
    r.operation = Operation::Read;
    handle_request(core, &mut r).await
}

/// GET / POST|PUT / DELETE `/sys/namespaces/{path}` — read metadata + quotas,
/// create-or-update, or delete a namespace by slash-delimited path. HTTP shim
/// over the sys-backend logical route `namespaces/{path}`.
async fn sys_namespace_path_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    path: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = format!("sys/namespaces/{}", path.into_inner());
    copy_namespace_header(&req, &mut r);
    match *req.method() {
        crate::transport::http::Method::POST | crate::transport::http::Method::PUT => {
            r.operation = Operation::Write;
            if !body.is_empty() {
                r.body = Some(serde_json::from_slice(&body)?);
                body.clear();
            }
        }
        crate::transport::http::Method::DELETE => r.operation = Operation::Delete,
        _ => r.operation = Operation::Read,
    }
    handle_request(core, &mut r).await
}

/// LIST / POST `/sys/namespace-links` — list existing cross-tenant identity
/// links owned by the caller's namespace, or create a new one. HTTP shim over
/// the sys-backend logical route `namespace-links`.
async fn sys_namespace_links_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/namespace-links".to_string();
    copy_namespace_header(&req, &mut r);
    if *req.method() == crate::transport::http::Method::POST || *req.method() == crate::transport::http::Method::PUT {
        r.operation = Operation::Write;
        if !body.is_empty() {
            r.body = Some(serde_json::from_slice(&body)?);
            body.clear();
        }
    } else {
        r.operation = Operation::List;
    }
    handle_request(core, &mut r).await
}

/// GET / DELETE `/sys/namespace-links/{id}` — read or delete a cross-tenant
/// identity link by UUID. HTTP shim over the sys-backend logical route
/// `namespace-links/{id}`.
async fn sys_namespace_link_path_request_handler(
    req: HttpRequest,
    path: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = format!("sys/namespace-links/{}", path.into_inner());
    copy_namespace_header(&req, &mut r);
    r.operation =
        if *req.method() == crate::transport::http::Method::DELETE { Operation::Delete } else { Operation::Read };
    handle_request(core, &mut r).await
}

/// LIST `/sys/identity/ns-assignment` — list principals that have a namespace
/// assignment (login-restriction). HTTP shim over the sys-backend logical route
/// `identity/ns-assignment`; without it the `/v1/sys` and `/v2/sys` scopes 404
/// the request before the logical catch-all sees it (embedded-only otherwise).
async fn sys_ns_assignment_list_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/identity/ns-assignment".to_string();
    r.operation = Operation::List;
    copy_namespace_header(&req, &mut r);
    handle_request(core, &mut r).await
}

/// GET / POST|PUT / DELETE `/sys/identity/ns-assignment/{mount}/{name}` — read,
/// set, or clear a principal's allowed namespaces. HTTP shim over the
/// sys-backend logical route `identity/ns-assignment/{mount}/{name}`.
async fn sys_ns_assignment_path_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    path: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = format!("sys/identity/ns-assignment/{}", path.into_inner());
    copy_namespace_header(&req, &mut r);
    match *req.method() {
        crate::transport::http::Method::POST | crate::transport::http::Method::PUT => {
            r.operation = Operation::Write;
            if !body.is_empty() {
                r.body = Some(serde_json::from_slice(&body)?);
                body.clear();
            }
        }
        crate::transport::http::Method::DELETE => r.operation = Operation::Delete,
        _ => r.operation = Operation::Read,
    }
    handle_request(core, &mut r).await
}

/// GET / POST|PUT `/sys/sso/settings` — read or flip the global SSO enable bit.
/// HTTP shim over the sys-backend logical route `sso/settings` (root-gated).
/// Without it the `/v1/sys` and `/v2/sys` scopes 404 the request, so the GUI's
/// SSO toggle only worked in embedded vault mode.
async fn sys_sso_settings_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/sso/settings".to_string();
    copy_namespace_header(&req, &mut r);
    match *req.method() {
        crate::transport::http::Method::POST | crate::transport::http::Method::PUT => {
            r.operation = Operation::Write;
            if !body.is_empty() {
                r.body = Some(serde_json::from_slice(&body)?);
                body.clear();
            }
        }
        _ => r.operation = Operation::Read,
    }
    handle_request(core, &mut r).await
}

/// GET `/sys/sso/providers` — unauthenticated SSO discovery for the login page.
/// HTTP shim over the sys-backend logical route `sso/providers`, which is in
/// that backend's `unauth_paths`.
async fn sys_sso_providers_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/sso/providers".to_string();
    r.operation = Operation::Read;
    copy_namespace_header(&req, &mut r);
    handle_request(core, &mut r).await
}

/// LIST / GET `/v2/sys/sso/users` — the SSO user directory (T555). Shim over
/// the ACL-gated logical route; the namespace header is forwarded so the
/// handler can refuse a namespace-scoped request explicitly.
async fn sys_sso_users_list_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/sso/users".to_string();
    r.operation = match *req.method() {
        crate::transport::http::Method::GET => Operation::Read,
        _ => Operation::List,
    };
    copy_namespace_header(&req, &mut r);
    handle_request(core, &mut r).await
}

/// LIST / GET `/v2/sys/sharing-rules` (T591) — the namespace's sharing rules
/// and the inherited ones. Shim over the sudo-gated logical route; the
/// namespace header selects the namespace.
async fn sys_sharing_rules_list_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/sharing-rules".to_string();
    r.operation = match *req.method() {
        crate::transport::http::Method::GET => Operation::Read,
        _ => Operation::List,
    };
    copy_namespace_header(&req, &mut r);
    handle_request(core, &mut r).await
}

/// GET / POST|PUT / DELETE `/v2/sys/sharing-rules/{name}` (T591) — one
/// sharing rule. Sudo-gated by the logical route.
async fn sys_sharing_rule_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    name: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = format!("sys/sharing-rules/{}", name.into_inner());
    copy_namespace_header(&req, &mut r);
    match *req.method() {
        crate::transport::http::Method::POST | crate::transport::http::Method::PUT => {
            r.operation = Operation::Write;
            if !body.is_empty() {
                r.body = Some(serde_json::from_slice(&body)?);
                body.clear();
            }
        }
        crate::transport::http::Method::DELETE => r.operation = Operation::Delete,
        _ => r.operation = Operation::Read,
    }
    handle_request(core, &mut r).await
}

/// GET / POST|PUT / DELETE `/v2/sys/sso/users/{mount}/{name}` — read, edit the
/// e-mail or assigned policies of (T571), or remove one SSO user directory
/// record (T555).
async fn sys_sso_user_path_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    path: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = format!("sys/sso/users/{}", path.into_inner());
    copy_namespace_header(&req, &mut r);
    match *req.method() {
        crate::transport::http::Method::POST | crate::transport::http::Method::PUT => {
            r.operation = Operation::Write;
            if !body.is_empty() {
                r.body = Some(serde_json::from_slice(&body)?);
                body.clear();
            }
        }
        crate::transport::http::Method::DELETE => r.operation = Operation::Delete,
        _ => r.operation = Operation::Read,
    }
    handle_request(core, &mut r).await
}

/// GET / POST|PUT `/sys/dos/config` — read or update the IP-based
/// DoS-protection thresholds. HTTP shim over the sys-backend logical route
/// `dos/config`.
async fn sys_dos_config_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/dos/config".to_string();
    copy_namespace_header(&req, &mut r);
    match *req.method() {
        crate::transport::http::Method::POST | crate::transport::http::Method::PUT => {
            r.operation = Operation::Write;
            if !body.is_empty() {
                r.body = Some(serde_json::from_slice(&body)?);
                body.clear();
            }
        }
        _ => r.operation = Operation::Read,
    }
    handle_request(core, &mut r).await
}

/// GET / POST|PUT `/v2/sys/audit-retention` — read or change the retention of
/// the replicated audit stores, and read the last housekeeping run. HTTP shim
/// over the sys-backend logical route `audit-retention`, which is sudo-gated.
/// Deployment-wide, so no namespace header is forwarded.
async fn sys_audit_retention_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/audit-retention".to_string();
    match *req.method() {
        crate::transport::http::Method::POST | crate::transport::http::Method::PUT => {
            r.operation = Operation::Write;
            if !body.is_empty() {
                r.body = Some(serde_json::from_slice(&body)?);
                body.clear();
            }
        }
        _ => r.operation = Operation::Read,
    }
    handle_request(core, &mut r).await
}

/// GET `/sys/dos/stats` — live per-IP request statistics and active bans. HTTP
/// shim over the sys-backend logical route `dos/stats`.
async fn sys_dos_stats_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/dos/stats".to_string();
    r.operation = Operation::Read;
    copy_namespace_header(&req, &mut r);
    handle_request(core, &mut r).await
}

/// POST|PUT / DELETE `/sys/dos/bans/{ip}` — manually ban or unban a client IP.
/// HTTP shim over the sys-backend logical route `dos/bans/{ip}`.
async fn sys_dos_ban_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    path: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = format!("sys/dos/bans/{}", path.into_inner());
    copy_namespace_header(&req, &mut r);
    match *req.method() {
        crate::transport::http::Method::DELETE => r.operation = Operation::Delete,
        _ => {
            r.operation = Operation::Write;
            if !body.is_empty() {
                r.body = Some(serde_json::from_slice(&body)?);
                body.clear();
            }
        }
    }
    handle_request(core, &mut r).await
}

/// LIST `/v2/sys/identity/default-account` — list principals that have default
/// resource accounts. HTTP shim over the sys-backend logical route
/// `identity/default-account`. v2-only (new forward-going route).
async fn sys_default_account_list_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/identity/default-account".to_string();
    r.operation = Operation::List;
    copy_namespace_header(&req, &mut r);
    handle_request(core, &mut r).await
}

/// GET / POST|PUT `/v2/sys/identity/default-account/self` — read or set the
/// calling principal's own default resource accounts. HTTP shim over the
/// sys-backend logical route `identity/default-account/self`. Reachable by any
/// authenticated caller; the handler resolves the principal from the request
/// token, so a caller can only ever touch their own record.
async fn sys_default_account_self_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/identity/default-account/self".to_string();
    copy_namespace_header(&req, &mut r);
    match *req.method() {
        crate::transport::http::Method::POST | crate::transport::http::Method::PUT => {
            r.operation = Operation::Write;
            if !body.is_empty() {
                r.body = Some(serde_json::from_slice(&body)?);
                body.clear();
            }
        }
        _ => r.operation = Operation::Read,
    }
    handle_request(core, &mut r).await
}

/// GET `/v2/sys/identity/profile/self` — read the calling operator's own
/// profile. HTTP shim over the sys-backend logical route
/// `identity/profile/self`. Caller-scoped: the handler resolves the principal
/// from the request token, never from the URL.
async fn sys_profile_self_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/identity/profile/self".to_string();
    r.operation = Operation::Read;
    copy_namespace_header(&req, &mut r);
    handle_request(core, &mut r).await
}

/// POST|PUT `/v2/sys/identity/profile/self/password` — change the calling
/// operator's own password. Requires `current_password` + `new_password`.
async fn sys_profile_self_password_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/identity/profile/self/password".to_string();
    r.operation = Operation::Write;
    copy_namespace_header(&req, &mut r);
    if !body.is_empty() {
        r.body = Some(serde_json::from_slice(&body)?);
        body.clear();
    }
    handle_request(core, &mut r).await
}

/// POST|PUT `/v2/sys/identity/profile/self/contact` — update the calling
/// operator's own contact details (`email` / `phone`, write-preserve).
async fn sys_profile_self_contact_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/identity/profile/self/contact".to_string();
    r.operation = Operation::Write;
    copy_namespace_header(&req, &mut r);
    if !body.is_empty() {
        r.body = Some(serde_json::from_slice(&body)?);
        body.clear();
    }
    handle_request(core, &mut r).await
}

/// GET / POST|PUT / DELETE `/v2/sys/identity/default-account/{mount}/{name}` —
/// read, set, or clear a principal's default resource accounts. HTTP shim over
/// the sys-backend logical route `identity/default-account/{mount}/{name}`.
async fn sys_default_account_path_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    path: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = format!("sys/identity/default-account/{}", path.into_inner());
    copy_namespace_header(&req, &mut r);
    match *req.method() {
        crate::transport::http::Method::POST | crate::transport::http::Method::PUT => {
            r.operation = Operation::Write;
            if !body.is_empty() {
                r.body = Some(serde_json::from_slice(&body)?);
                body.clear();
            }
        }
        crate::transport::http::Method::DELETE => r.operation = Operation::Delete,
        _ => r.operation = Operation::Read,
    }
    handle_request(core, &mut r).await
}

/// LIST `/v2/sys/identity/ssh-security-key` — list principals with an enrolled
/// SSH security key. HTTP shim over the sys-backend logical route
/// `identity/ssh-security-key`. See
/// `features/connect-mfa-and-fido2-ssh.md`.
async fn sys_ssh_security_key_list_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/identity/ssh-security-key".to_string();
    r.operation = Operation::List;
    copy_namespace_header(&req, &mut r);
    handle_request(core, &mut r).await
}

/// GET / POST|PUT / DELETE `/v2/sys/identity/ssh-security-key/self` — read,
/// enrol, or remove the calling principal's own SSH security key. Reachable by
/// any authenticated caller; the handler resolves the principal from the
/// request token, so a caller can only ever touch their own enrolment.
async fn sys_ssh_security_key_self_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/identity/ssh-security-key/self".to_string();
    copy_namespace_header(&req, &mut r);
    match *req.method() {
        crate::transport::http::Method::POST | crate::transport::http::Method::PUT => {
            r.operation = Operation::Write;
            if !body.is_empty() {
                r.body = Some(serde_json::from_slice(&body)?);
                body.clear();
            }
        }
        crate::transport::http::Method::DELETE => r.operation = Operation::Delete,
        _ => r.operation = Operation::Read,
    }
    handle_request(core, &mut r).await
}

/// GET / POST|PUT / DELETE `/v2/sys/identity/ssh-security-key/{mount}/{name}` —
/// admin view of one principal's SSH security-key enrolment.
async fn sys_ssh_security_key_path_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    path: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = format!("sys/identity/ssh-security-key/{}", path.into_inner());
    copy_namespace_header(&req, &mut r);
    match *req.method() {
        crate::transport::http::Method::POST | crate::transport::http::Method::PUT => {
            r.operation = Operation::Write;
            if !body.is_empty() {
                r.body = Some(serde_json::from_slice(&body)?);
                body.clear();
            }
        }
        crate::transport::http::Method::DELETE => r.operation = Operation::Delete,
        _ => r.operation = Operation::Read,
    }
    handle_request(core, &mut r).await
}

/// POST `/sys/kv-owner/transfer` — admin-only ownership reassignment
/// of a KV path. Thin HTTP shim over the sys-backend logical route
/// `kv-owner/transfer`; the same body shape applies
/// (`{ path, new_owner_entity_id }`).
async fn sys_kv_owner_transfer_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let payload: serde_json::Map<String, serde_json::Value> =
        if body.is_empty() { serde_json::Map::new() } else { serde_json::from_slice(&body)? };
    body.clear();

    let mut r = request_auth(&req);
    r.path = "sys/kv-owner/transfer".to_string();
    r.operation = Operation::Write;
    r.body = Some(payload);
    // KV owner records are namespace-scoped (`canonicalize_kv_path_scoped`
    // keys them under `req.namespace_path`). Without copying the selector the
    // transfer resolves root-scoped and reassigns the wrong (or a nonexistent)
    // record when performed from a child namespace.
    copy_namespace_header(&req, &mut r);
    handle_request(core, &mut r).await
}

/// POST `/sys/kv-owner/claim` — caller stamps own entity_id as owner
/// of a currently-unowned KV path. Refuses on already-owned paths
/// (409). Thin HTTP shim over the sys-backend logical route
/// `kv-owner/claim`; body is `{ path }`.
async fn sys_kv_owner_claim_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let payload: serde_json::Map<String, serde_json::Value> =
        if body.is_empty() { serde_json::Map::new() } else { serde_json::from_slice(&body)? };
    body.clear();

    let mut r = request_auth(&req);
    r.path = "sys/kv-owner/claim".to_string();
    r.operation = Operation::Write;
    r.body = Some(payload);
    // KV owner records are namespace-scoped (`canonicalize_kv_path_scoped`
    // keys them under `req.namespace_path`). Without copying the selector a
    // claim from a child namespace stamps the *root* owner key, so the
    // namespace-scoped owner read still reports the path as unowned and a
    // retry 409s against the root record the first claim just wrote.
    copy_namespace_header(&req, &mut r);
    handle_request(core, &mut r).await
}

/// POST `/sys/resource-owner/transfer` — admin-only ownership
/// reassignment of a resource. Body: `{ resource, new_owner_entity_id }`.
async fn sys_resource_owner_transfer_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let payload: serde_json::Map<String, serde_json::Value> =
        if body.is_empty() { serde_json::Map::new() } else { serde_json::from_slice(&body)? };
    body.clear();

    let mut r = request_auth(&req);
    r.path = "sys/resource-owner/transfer".to_string();
    r.operation = Operation::Write;
    r.body = Some(payload);
    handle_request(core, &mut r).await
}

/// POST `/sys/asset-group-owner/transfer` — admin-only ownership
/// reassignment of an asset group. Body: `{ name, new_owner_entity_id }`.
async fn sys_asset_group_owner_transfer_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let payload: serde_json::Map<String, serde_json::Value> =
        if body.is_empty() { serde_json::Map::new() } else { serde_json::from_slice(&body)? };
    body.clear();

    let mut r = request_auth(&req);
    r.path = "sys/asset-group-owner/transfer".to_string();
    r.operation = Operation::Write;
    r.body = Some(payload);
    handle_request(core, &mut r).await
}

/// POST `/sys/file-owner/transfer` — admin-only ownership reassignment
/// of a file. Body: `{ id, new_owner_entity_id }`.
async fn sys_file_owner_transfer_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let payload: serde_json::Map<String, serde_json::Value> =
        if body.is_empty() { serde_json::Map::new() } else { serde_json::from_slice(&body)? };
    body.clear();

    let mut r = request_auth(&req);
    r.path = "sys/file-owner/transfer".to_string();
    r.operation = Operation::Write;
    r.body = Some(payload);
    handle_request(core, &mut r).await
}

/// DELETE `/sys/audit/{path}` — disable an audit device.
async fn sys_audit_disable_request_handler(
    req: HttpRequest,
    path: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let device_path = path.into_inner();
    if device_path.is_empty() {
        return Ok(response_error(StatusCode::NOT_FOUND, ""));
    }
    let mut r = request_auth(&req);
    r.path = format!("sys/audit/{device_path}");
    r.operation = Operation::Delete;
    handle_request(core, &mut r).await
}

/// Percent-decode one query key or value from `sys/audit/events`.
///
/// Deliberately *not* `bv_logical::util`'s decoder, which implements
/// `application/x-www-form-urlencoded` semantics and so turns `+` into a
/// space. The values here are RFC3339 timestamps, where `+` introduces a
/// UTC offset: form semantics rewrite `2026-01-01T00:00:00+02:00` into
/// `...00:00 02:00`, which fails to parse and — because the handler
/// ignores an unparseable bound rather than erroring — used to drop the
/// filter silently. `%2B` (what `bv-client`'s `encode_query` emits for a
/// literal `+`) and a raw `+` therefore both decode to `+`. Invalid
/// escapes pass through verbatim.
fn decode_audit_query_component(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = |b: u8| match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                };
                match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    (Some(h), Some(l)) => {
                        out.push(h * 16 + l);
                        i += 3;
                    }
                    _ => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Unified admin audit trail. GET reads the aggregated log; optional
/// `from` / `to` / `limit` bound the window, on the query string or in
/// the request body.
///
/// This endpoint has its own shim precisely so that both forms work: the
/// generic `logical_routes` handler parses a request body for POST/PUT
/// only and lifts just the `env`/`version` query keys, which is what
/// silently dropped the kv-v2 `version` read and the PKI export
/// parameters. Nothing here is allowlisted and the body is parsed
/// regardless of method, so a filter reaches the handler either way.
/// Prefer the query string: a GET body has no defined meaning in HTTP
/// and intermediaries are free to strip it, so it is the more fragile of
/// the two even though `bv-client` does send one. The body still wins
/// when both are present, and is the only form the embedded Tauri
/// backend can use — its `split_path_query` drops these three keys
/// through the logical query allowlist.
async fn sys_audit_events_request_handler(
    req: HttpRequest,
    payload: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/audit/events".to_string();
    r.operation = Operation::Read;

    let mut body = serde_json::Map::new();

    // Query string (`?from=...&to=...&limit=...`) — what the GUI and curl
    // send. Both key and value are percent-decoded: `bv-client` encodes
    // reserved characters on the way out, so an RFC3339 offset arrives as
    // `%2B02:00` and would otherwise be stored (and rejected) verbatim.
    if let Some(qs) = req.uri().query() {
        for pair in qs.split('&') {
            let Some((k, v)) = pair.split_once('=') else { continue };
            let k = decode_audit_query_component(k);
            let v = decode_audit_query_component(v);
            if k == "limit" {
                // A non-numeric limit is forwarded verbatim rather than
                // dropped, so the handler rejects it with a 400. Dropping
                // it here would resurrect the silent-default behaviour
                // this endpoint was just fixed for.
                match v.parse::<u64>() {
                    Ok(n) => body.insert(k, serde_json::Value::Number(n.into())),
                    Err(_) => body.insert(k, serde_json::Value::String(v)),
                };
            } else {
                body.insert(k, serde_json::Value::String(v));
            }
        }
    }

    // JSON request body, when the caller managed to send one. Body values
    // take precedence over the query string when both are present.
    if !payload.is_empty() {
        if let Ok(serde_json::Value::Object(m)) = serde_json::from_slice::<serde_json::Value>(&payload) {
            for (k, v) in m {
                body.insert(k, v);
            }
        }
    }

    if !body.is_empty() {
        r.body = Some(body);
    }

    handle_request(core, &mut r).await
}

async fn sys_mount_request_handler(
    req: HttpRequest,
    path: web::Path<String>,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let _test = serde_json::from_slice::<MountRequest>(&body)?;
    let payload = serde_json::from_slice(&body)?;
    body.clear();
    let mount_path = path.into_inner();
    if mount_path.is_empty() {
        return Ok(response_error(StatusCode::NOT_FOUND, ""));
    }

    let mut r = request_auth(&req);
    r.path = "sys/mounts/".to_owned() + mount_path.as_str();
    r.operation = Operation::Write;
    r.body = Some(payload);
    // Mount into the active namespace, not root. Without this every engine
    // enabled from a child namespace landed on root ("already exists"), and the
    // namespace never got its mount.
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

async fn sys_unmount_request_handler(
    req: HttpRequest,
    path: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mount_path = path.into_inner();
    if mount_path.is_empty() {
        return Ok(response_error(StatusCode::NOT_FOUND, ""));
    }

    let mut r = request_auth(&req);
    r.path = "sys/mounts/".to_owned() + mount_path.as_str();
    r.operation = Operation::Delete;
    // Unmount from the active namespace, not root — a child-namespace unmount
    // must never reach into root's mount table (and clear its data).
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

async fn sys_remount_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let _test = serde_json::from_slice::<RemountRequest>(&body)?;
    let payload = serde_json::from_slice(&body)?;
    body.clear();

    let mut r = request_auth(&req);
    r.path = "sys/remount".to_string();
    r.operation = Operation::Write;
    r.body = Some(payload);

    handle_request(core, &mut r).await
}

async fn sys_list_auth_mounts_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/auth".to_string();
    r.operation = Operation::Read;

    handle_request(core, &mut r).await
}

async fn sys_auth_enable_request_handler(
    req: HttpRequest,
    path: web::Path<String>,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let _test = serde_json::from_slice::<MountRequest>(&body)?;
    let payload = serde_json::from_slice(&body)?;
    body.clear();
    let mount_path = path.into_inner();
    if mount_path.is_empty() {
        return Ok(response_error(StatusCode::NOT_FOUND, ""));
    }

    let mut r = request_auth(&req);
    r.path = "sys/auth/".to_owned() + mount_path.as_str();
    r.operation = Operation::Write;
    r.body = Some(payload);

    handle_request(core, &mut r).await
}

async fn sys_auth_disable_request_handler(
    req: HttpRequest,
    path: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mount_path = path.into_inner();
    if mount_path.is_empty() {
        return Ok(response_error(StatusCode::NOT_FOUND, ""));
    }

    let mut r = request_auth(&req);
    r.path = "sys/auth/".to_owned() + mount_path.as_str();
    r.operation = Operation::Delete;

    handle_request(core, &mut r).await
}

async fn sys_list_policy_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/policy".to_string();
    r.operation = Operation::List;
    // Policy CRUD is scoped by the active namespace (`writer_namespace_path`
    // reads this header); without it the Policies page always hits root.
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

async fn sys_read_policy_request_handler(
    req: HttpRequest,
    name: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let policy_name = name.into_inner();

    let mut r = request_auth(&req);
    r.path = "sys/policy/".to_owned() + policy_name.as_str();
    r.operation = Operation::Read;

    if policy_name.is_empty() {
        r.operation = Operation::List;
    }
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

async fn sys_write_policy_request_handler(
    req: HttpRequest,
    name: web::Path<String>,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let _test = serde_json::from_slice::<PolicyRequest>(&body)?;
    let payload = serde_json::from_slice(&body)?;
    body.clear();
    let policy_name = name.into_inner();
    if policy_name.is_empty() {
        return Ok(response_error(StatusCode::NOT_FOUND, ""));
    }

    let mut r = request_auth(&req);
    r.path = "sys/policy/".to_owned() + policy_name.as_str();
    r.operation = Operation::Write;
    r.body = Some(payload);
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

async fn sys_delete_policy_request_handler(
    req: HttpRequest,
    name: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let policy_name = name.into_inner();
    if policy_name.is_empty() {
        return Ok(response_error(StatusCode::NOT_FOUND, ""));
    }

    let mut r = request_auth(&req);
    r.path = "sys/policy/".to_owned() + policy_name.as_str();
    r.operation = Operation::Delete;
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

async fn sys_list_policies_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/policies/acl".to_string();
    r.operation = Operation::List;
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

async fn sys_read_policies_request_handler(
    req: HttpRequest,
    name: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let policy_name = name.into_inner();

    let mut r = request_auth(&req);
    r.path = "sys/policies/acl/".to_owned() + policy_name.as_str();
    r.operation = Operation::Read;

    if policy_name.is_empty() {
        r.operation = Operation::List;
    }
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

async fn sys_write_policies_request_handler(
    req: HttpRequest,
    name: web::Path<String>,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let _test = serde_json::from_slice::<PolicyRequest>(&body)?;
    let payload = serde_json::from_slice(&body)?;
    body.clear();
    let policy_name = name.into_inner();
    if policy_name.is_empty() {
        return Ok(response_error(StatusCode::NOT_FOUND, ""));
    }

    let mut r = request_auth(&req);
    r.path = "sys/policies/acl/".to_owned() + policy_name.as_str();
    r.operation = Operation::Write;
    r.body = Some(payload);
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

async fn sys_delete_policies_request_handler(
    req: HttpRequest,
    name: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let policy_name = name.into_inner();
    if policy_name.is_empty() {
        return Ok(response_error(StatusCode::NOT_FOUND, ""));
    }

    let mut r = request_auth(&req);
    r.path = "sys/policies/acl/".to_owned() + policy_name.as_str();
    r.operation = Operation::Delete;
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

async fn sys_get_internal_ui_mounts_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/internal/ui/mounts".to_string();
    r.operation = Operation::Read;
    // Forward the active-namespace selector so the handler lists the mounts of
    // the target namespace, not root's. Without this the remote (HTTP) GUI
    // sees root's engines in every child namespace and then 404s on use.
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

/// POST `/v2/sys/capabilities-self` — report the caller's effective
/// capabilities on a set of paths.
async fn sys_capabilities_self_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let payload: serde_json::Map<String, serde_json::Value> =
        if body.is_empty() { serde_json::Map::new() } else { serde_json::from_slice(&body)? };
    body.clear();

    let mut r = request_auth(&req);
    r.path = "sys/capabilities-self".to_string();
    r.operation = Operation::Write;
    r.body = Some(payload);
    // Forward the active-namespace selector so the handler can report
    // whether the token may actually operate in that namespace (binding
    // awareness), not just its raw policy capabilities. Embedded mode sets
    // this header directly; over HTTP (remote GUI) it must be copied here,
    // like every sibling sys handler does.
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

/// GET / POST `/v2/sys/permission-report` (T573) — the permission validator's
/// picker inputs (GET) and report (POST). HTTP shim over the sys-backend
/// logical route `permission-report`, which is sudo-gated. The namespace header
/// is forwarded: it scopes the report to that namespace and its descendants.
async fn sys_permission_report_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/permission-report".to_string();
    match *req.method() {
        crate::transport::http::Method::POST => {
            r.operation = Operation::Write;
            let payload: serde_json::Map<String, serde_json::Value> =
                if body.is_empty() { serde_json::Map::new() } else { serde_json::from_slice(&body)? };
            body.clear();
            r.body = Some(payload);
        }
        _ => r.operation = Operation::Read,
    }
    copy_namespace_header(&req, &mut r);
    handle_request(core, &mut r).await
}

/// POST `/v2/sys/namespace-transfer/{copy|move}` — copy or move one resource
/// or KV secret to another namespace with the caller's own token (T494). The
/// namespaces are in the body; the header only scopes this request's ACL.
async fn sys_namespace_transfer_request_handler(
    req: HttpRequest,
    op: web::Path<String>,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let payload: serde_json::Map<String, serde_json::Value> =
        if body.is_empty() { serde_json::Map::new() } else { serde_json::from_slice(&body)? };
    body.clear();

    let mut r = request_auth(&req);
    r.path = format!("sys/namespace-transfer/{}", op.into_inner());
    r.operation = Operation::Write;
    r.body = Some(payload);
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

/// GET `/v2/sys/policy-tests/{name}` — read a policy's saved effectivity
/// test cases. v2-only; dedicated shim so remote (HTTP) GUI mode reaches
/// the logical `policy-tests/...` route without colliding with the
/// `policies/acl/{name}` catch-all.
async fn sys_policy_tests_read_request_handler(
    req: HttpRequest,
    name: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let policy_name = name.into_inner();
    if policy_name.is_empty() {
        return Ok(response_error(StatusCode::NOT_FOUND, ""));
    }

    let mut r = request_auth(&req);
    r.path = format!("sys/policy-tests/{policy_name}");
    r.operation = Operation::Read;
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

/// POST `/v2/sys/policy-tests/{name}` — overwrite a policy's saved
/// effectivity test cases. v2-only. Body: `{ "cases": [ ... ] }`.
async fn sys_policy_tests_write_request_handler(
    req: HttpRequest,
    name: web::Path<String>,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let payload: serde_json::Map<String, serde_json::Value> =
        if body.is_empty() { serde_json::Map::new() } else { serde_json::from_slice(&body)? };
    body.clear();

    let policy_name = name.into_inner();
    if policy_name.is_empty() {
        return Ok(response_error(StatusCode::NOT_FOUND, ""));
    }

    let mut r = request_auth(&req);
    r.path = format!("sys/policy-tests/{policy_name}");
    r.operation = Operation::Write;
    r.body = Some(payload);
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

async fn sys_get_internal_ui_mount_request_handler(
    req: HttpRequest,
    name: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/internal/ui/mounts/".to_owned() + name.into_inner().as_str();
    r.operation = Operation::Read;
    copy_namespace_header(&req, &mut r);

    handle_request(core, &mut r).await
}

async fn sys_health_request_handler(_req: HttpRequest, core: web::Data<Arc<Core>>) -> Result<HttpResponse, HttpError> {
    // While the HSM seal provider is still opening, the node is sealed and not
    // ready, and `inited()` is a storage read that can wait on a slow cluster
    // for minutes (a failed read would also be reported as "uninitialized", 501).
    // Answer from memory: 503, sealed, `initialized` true. An HSM-configured node
    // that really is uninitialized reports itself correctly as soon as the
    // provider is installed, which on a healthy cluster is seconds.
    let bootstrapping = core.seal_bootstrap_pending();
    #[cfg(not(feature = "sync_handler"))]
    let initialized = bootstrapping || core.inited().await.unwrap_or(false);
    #[cfg(feature = "sync_handler")]
    let initialized = bootstrapping || core.inited().unwrap_or(false);

    let sealed = bootstrapping || core.sealed();

    // Asked through `storage::cluster` rather than by downcasting here: a
    // load balancer routes writes on `standby`, so this must not depend on
    // whether *this* crate was compiled with `storage_hiqlite` (it wasn't,
    // in every shipped binary up to 0.41.18 -- see the module docs on
    // `bv_storage::cluster`). A non-clustered backend has no standby role
    // and no quorum to lose, hence the `(false, true)` default.
    let (standby, cluster_healthy) = match crate::storage::cluster::status(core.physical().as_ref()).await {
        Some(cluster) => (!cluster.is_leader, cluster.healthy),
        None => (false, true),
    };

    let resp = HealthResponse { initialized, sealed, standby, cluster_healthy };

    let status = if !initialized {
        StatusCode::NOT_IMPLEMENTED
    } else if sealed || !cluster_healthy {
        StatusCode::SERVICE_UNAVAILABLE
    } else if standby {
        StatusCode::TOO_MANY_REQUESTS
    } else {
        StatusCode::OK
    };

    Ok(HttpResponse::build(status).json(resp))
}

/// `GET /sys/info` response.
///
/// Deliberately split into two disclosure tiers. `initialized` and
/// `sealed` are the liveness/bootstrap facts every caller needs before
/// it can hold a token at all (`bvault status` against a fresh vault,
/// the GUI's connect screen), so they stay anonymous. Everything else
/// fingerprints the build — an exact version maps straight onto known
/// CVEs, and `started_at`/`uptime_seconds` leak patch cadence — so it
/// is emitted only for callers presenting a live token. The optional
/// fields are omitted from the JSON entirely rather than nulled, so an
/// unauthenticated body stays a strict subset of the authenticated one
/// and existing clients that read fields defensively keep working.
#[derive(Debug, Clone, Serialize)]
struct ServerInfoResponse {
    initialized: bool,
    sealed: bool,
    /// Crate version baked at compile time. Same source as the GUI's
    /// "Server Info" dialog uses in embedded mode so the two never
    /// disagree. Authenticated callers only.
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    started_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uptime_seconds: Option<i64>,
    /// Best-effort storage kind label — mirrors the `cluster-status`
    /// endpoint so operators don't have to consult two routes to
    /// learn whether they're on file / mysql / hiqlite. Authenticated
    /// callers only.
    #[serde(skip_serializing_if = "Option::is_none")]
    storage_type: Option<String>,
}

/// Does the caller present a token the store still recognises?
///
/// Used purely as a disclosure gate for `sys/info` — it asks "is this
/// somebody who already authenticated", not "may they read path X", so
/// no ACL is consulted and no policy is required. Uses `lookup` rather
/// than `check_token` on purpose: `check_token` runs `use_token`, which
/// would burn a use off a `num_uses`-limited token just for reading an
/// info page. Expired and revoked tokens no longer have a lookup entry,
/// so a `Some` here means live.
async fn caller_has_live_token(core: &dyn VaultCtx, req: &HttpRequest) -> bool {
    let token = request_auth(req).client_token;
    if token.is_empty() {
        return false;
    }
    let Some(tokens) = core.tokens() else {
        return false;
    };
    matches!(tokens.lookup(&token).await, Ok(Some(_)))
}

/// Is the TCP peer one of this cluster's own machines?
///
/// `peer` is the *socket* address, deliberately not the
/// `X-Forwarded-For`-derived one: this predicate waives authentication, so it
/// must rest on something a client cannot set in a header.
///
/// Loopback counts because "the request came from this very host" is the case
/// operators actually need — `bvault status` run on the server itself, with no
/// token in the environment, is the standard way to check a node. Anything
/// else must appear in the configured `nodes` list.
pub(crate) fn ip_is_cluster_local(peer: IpAddr, cluster_peer_ips: &HashSet<IpAddr>) -> bool {
    peer.is_loopback() || cluster_peer_ips.contains(&peer)
}

/// Resolved `nodes` addresses, refreshed at most every [`PEER_IP_CACHE_TTL`].
///
/// Peer hostnames are re-resolved rather than snapshotted at boot because the
/// documented cluster config uses service names (`bv-1`, `bv-2`) whose
/// addresses change whenever a peer container restarts; a boot-time snapshot
/// would silently stop recognising a restarted peer.
type PeerIpCache = std::sync::RwLock<Option<(Instant, Arc<HashSet<IpAddr>>)>>;

static PEER_IP_CACHE: std::sync::OnceLock<PeerIpCache> = std::sync::OnceLock::new();

const PEER_IP_CACHE_TTL: Duration = Duration::from_secs(30);

/// The IPs of every configured cluster node. Empty for non-clustered backends,
/// which leaves loopback as the only cluster-local caller.
pub(crate) fn cluster_peer_ips(core: &dyn VaultCtx) -> Arc<HashSet<IpAddr>> {
    let cache = PEER_IP_CACHE.get_or_init(|| std::sync::RwLock::new(None));

    if let Ok(guard) = cache.read() {
        if let Some((at, ips)) = guard.as_ref() {
            if at.elapsed() < PEER_IP_CACHE_TTL {
                return Arc::clone(ips);
            }
        }
    }

    // Empty for a non-clustered backend, which leaves loopback as the only
    // cluster-local caller.
    let addrs: Vec<String> = crate::storage::cluster::peer_addrs(core.physical().as_ref());

    let mut ips: HashSet<IpAddr> = HashSet::new();
    for addr in &addrs {
        // A name that does not resolve right now simply contributes nothing —
        // that peer falls back to presenting a token, which fails closed.
        if let Ok(resolved) = addr.to_socket_addrs() {
            ips.extend(resolved.map(|sa| sa.ip()));
        }
    }

    let ips = Arc::new(ips);
    if let Ok(mut guard) = cache.write() {
        *guard = Some((Instant::now(), Arc::clone(&ips)));
    }
    ips
}

/// May this caller see the privileged half of `sys/cluster-status`?
///
/// Either it holds a live token, or it is one of the cluster's own machines
/// (see [`ip_is_cluster_local`]).
async fn caller_may_see_cluster_topology(core: &dyn VaultCtx, req: &HttpRequest) -> bool {
    let socket_peer = req.conn_data::<crate::Connection>().map(|c| c.peer).or_else(|| req.peer_addr());

    if let Some(peer) = socket_peer {
        if ip_is_cluster_local(peer.ip(), &cluster_peer_ips(core)) {
            return true;
        }
    }

    caller_has_live_token(core, req).await
}

async fn sys_info_request_handler(req: HttpRequest, core: web::Data<Arc<Core>>) -> Result<HttpResponse, HttpError> {
    #[cfg(not(feature = "sync_handler"))]
    let initialized = core.inited().await.unwrap_or(false);
    #[cfg(feature = "sync_handler")]
    let initialized = core.inited().unwrap_or(false);

    let mut resp = ServerInfoResponse {
        initialized,
        sealed: core.sealed(),
        version: None,
        started_at: None,
        uptime_seconds: None,
        storage_type: None,
    };

    if caller_has_live_token(core.as_ref(), &req).await {
        // The backend names itself (`Backend::backend_kind`), which keeps
        // this label independent of this crate's feature set and of any
        // decorator wrapped around the physical layer.
        let storage_type = core.physical().backend_kind();

        resp.version = Some(bastion_vault::VERSION);
        resp.started_at = Some(crate::server_info::started_at().to_rfc3339());
        resp.uptime_seconds = Some(crate::server_info::uptime_seconds());
        resp.storage_type = Some(storage_type.to_string());
    }

    Ok(HttpResponse::Ok().json(resp))
}

/// `GET /sys/cluster-status` — storage backend and this node's Raft role.
///
/// Gated, because for a secrets manager the payload is cluster-topology
/// reconnaissance: `is_leader` names the single highest-value node to attack or
/// disrupt, and `raft_metrics` enumerates the full membership. It used to
/// answer any caller who could reach the listener.
///
/// A caller qualifies one of two ways: it presents a live token, or it *is* one
/// of the cluster's own machines (loopback, or an IP in the configured `nodes`
/// list — see [`ip_is_cluster_local`]). The second case is what keeps `bvault
/// status` working when an operator runs it on the server with no token in the
/// environment. Everyone else gets 403 rather than a trimmed body: unlike
/// `sys/info`, nothing here is a bootstrap fact a tokenless client needs, and
/// even `storage_type` alone is the field `sys/info` deliberately withholds
/// from anonymous callers — tiering it here would just reopen that hole.
async fn sys_cluster_status_request_handler(
    req: HttpRequest,
    _core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    if !caller_may_see_cluster_topology(_core.as_ref(), &req).await {
        return Ok(response_error(
            StatusCode::FORBIDDEN,
            "cluster status requires a valid token, or a request from a cluster node",
        ));
    }

    let physical = _core.physical();

    // The backend reports its own kind. It used to be inferred here -- a
    // successful downcast to the hiqlite type meant "hiqlite", and
    // *anything else*, including a downcast that could not compile, was
    // reported as "file". That fallback is what let a replicating two-node
    // Raft cluster answer `{"storage_type":"file","cluster":false}`.
    let mut resp = ClusterStatusResponse {
        storage_type: physical.backend_kind().to_string(),
        cluster: false,
        node_id: None,
        is_leader: None,
        cluster_healthy: None,
        raft_metrics: None,
    };

    if let Some(cluster) = crate::storage::cluster::status(physical.as_ref()).await {
        resp.cluster = true;
        resp.node_id = Some(cluster.node_id);
        resp.is_leader = Some(cluster.is_leader);
        resp.cluster_healthy = Some(cluster.healthy);
        resp.raft_metrics = cluster.raft_metrics;
    }

    Ok(response_json_ok(None, resp))
}

sys_route! {
    /// `POST /v{1,2}/sys/cluster/remove-node` — remove a Raft member.
    SysClusterRemoveNode { op: Write, path: "sys/cluster/remove-node", body: WithBody, denial: NotRecorded }
    /// `POST /v{1,2}/sys/cluster/leave` — this node leaves the cluster.
    SysClusterLeave { op: Write, path: "sys/cluster/leave", body: NoBody, denial: NotRecorded }
    /// `POST /v{1,2}/sys/cluster/failover` — hand leadership away.
    SysClusterFailover { op: Write, path: "sys/cluster/failover", body: NoBody, denial: NotRecorded }
    /// `POST /v2/sys/cluster/transfer-leader` — hand leadership to a named voter.
    SysClusterTransferLeader { op: Write, path: "sys/cluster/transfer-leader", body: WithBody, denial: NotRecorded }
    /// `POST /v{1,2}/sys/backup` — full BVBK backup stream.
    SysBackup { op: Write, path: "sys/backup", body: NoBody, denial: NotRecorded }
    /// `POST /v{1,2}/sys/restore` — overwrite storage from a BVBK backup.
    SysRestore { op: Write, path: "sys/restore", body: WithBody, denial: NotRecorded }
    /// `GET /v{1,2}/sys/export/{path}` — decrypted mount export. Judged on the
    /// full path, so `sys/export/*` in a policy cannot be narrowed by accident.
    SysExport { op: Read, path: "sys/export/{path}", body: NoBody, denial: NotRecorded }
    /// `POST /v{1,2}/sys/import/{mount}` — write an export back into a mount.
    SysImport { op: Write, path: "sys/import/{mount}", body: WithBody, denial: NotRecorded }
}

async fn sys_cluster_remove_node_request_handler(
    authz: Authorized<SysClusterRemoveNode>,
    _core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut body = authz.into_body();

    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct RemoveNodeRequest {
        node_id: u64,
        #[serde(default)]
        stay_as_learner: bool,
    }

    let payload = serde_json::from_slice::<RemoveNodeRequest>(&body)?;
    body.clear();

    if let Some(result) =
        crate::storage::cluster::remove_node(_core.physical().as_ref(), payload.node_id, payload.stay_as_learner).await
    {
        result?;
        return Ok(response_ok(None, None));
    }

    Ok(response_error(StatusCode::BAD_REQUEST, "cluster operations require hiqlite storage backend"))
}

async fn sys_cluster_leave_request_handler(
    _authz: Authorized<SysClusterLeave>,
    _core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    if let Some(result) = crate::storage::cluster::leave(_core.physical().as_ref()).await {
        result?;
        return Ok(response_ok(None, None));
    }

    Ok(response_error(StatusCode::BAD_REQUEST, "cluster operations require hiqlite storage backend"))
}

async fn sys_cluster_failover_request_handler(
    _authz: Authorized<SysClusterFailover>,
    _core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    if let Some(result) = crate::storage::cluster::failover(_core.physical().as_ref()).await {
        result?;
        return Ok(response_ok(None, None));
    }

    Ok(response_error(StatusCode::BAD_REQUEST, "cluster operations require hiqlite storage backend"))
}

async fn sys_cluster_transfer_leader_request_handler(
    authz: Authorized<SysClusterTransferLeader>,
    _core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    #[derive(Deserialize)]
    struct TransferLeaderRequest {
        node_id: u64,
    }

    let payload = serde_json::from_slice::<TransferLeaderRequest>(&authz.into_body())?;

    if let Some(result) = crate::storage::cluster::transfer_leader(_core.physical().as_ref(), payload.node_id).await {
        result?;
        return Ok(response_ok(None, None));
    }

    Ok(response_error(StatusCode::BAD_REQUEST, "cluster operations require hiqlite storage backend"))
}

async fn sys_backup_request_handler(
    _authz: Authorized<SysBackup>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let hmac_key = core.barrier().derive_hmac_key()?;
    let mut buf = Vec::new();

    crate::backup::create::create_backup(core.physical().as_ref(), &hmac_key, &mut buf, false).await?;

    Ok(HttpResponse::Ok()
        .content_type("application/octet-stream")
        .insert_header(("Content-Disposition", "attachment; filename=\"backup.bvbk\""))
        .body(buf))
}

async fn sys_restore_request_handler(
    authz: Authorized<SysRestore>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let body = authz.into_body();
    let mut reader = std::io::Cursor::new(body.as_ref());

    // A running vault: policy documents in the backup are refused while the
    // `sql_*` write gate is closed (features/sql-browser.md §13).
    let count = crate::backup::restore::restore_backup_live(&core, &mut reader).await?;

    Ok(response_json_ok(None, serde_json::json!({ "entries_restored": count })))
}

async fn sys_export_request_handler(
    _authz: Authorized<SysExport>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let path = req.match_info().get("path").unwrap_or("");

    // Split path into mount and prefix at the first '/' after removing leading slash
    let (mount, prefix) = if let Some(idx) = path.find('/') {
        let (m, p) = path.split_at(idx + 1);
        (m.to_string(), p.to_string())
    } else {
        (format!("{path}/"), String::new())
    };

    let export_data = crate::backup::export::export_secrets(core.barrier().as_storage(), &mount, &prefix).await?;

    Ok(response_json_ok(None, export_data))
}

/// Request body for `POST /v1/sys/exchange/export`.
#[derive(Debug, Deserialize)]
struct ExchangeExportRequest {
    #[serde(default = "default_format")]
    format: String,
    scope: crate::exchange::ScopeSpec,
    /// Required when `format = "bvx"`. Refused (with `allow_plaintext: false`)
    /// when `format = "json"` unless explicitly opted in.
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    allow_plaintext: bool,
    #[serde(default)]
    comment: Option<String>,
    /// Restrict a fan-out export to these namespaces (`""` or `"root"` = the
    /// root namespace, `"*"` = all). For `all_namespaces` an empty list means
    /// every namespace; for `selective` it means the root namespace only.
    #[serde(default)]
    namespaces: Vec<String>,
    /// Produce one file per namespace instead of a single combined file.
    /// Only for `all_namespaces` / `selective`; the response then carries
    /// `files: [{namespace, size_bytes, file_b64}]` instead of `file_b64`.
    #[serde(default)]
    split: bool,
}

fn default_format() -> String {
    "bvx".to_string()
}

/// The namespace header as the exchange handlers read it. A value that is not
/// UTF-8 is a 400: the session namespace is never guessed, nor read as root.
fn exchange_namespace_header(req: &HttpRequest) -> Result<Option<String>, RvError> {
    req.headers()
        .get(NAMESPACE_HEADER)
        .map(|v| v.to_str().map(str::to_string))
        .transpose()
        .map_err(|_| RvError::ErrResponseStatus(400, "X-BastionVault-Namespace must be valid UTF-8".to_string()))
}

sys_route! {
    /// `POST /v{1,2}/sys/exchange/export` — build a `bvx.v1` document.
    SysExchangeExport { op: Write, path: "sys/exchange/export", body: WithBody, denial: Recorded }
    /// `POST /v{1,2}/sys/exchange/import` — single-shot import.
    SysExchangeImport { op: Write, path: "sys/exchange/import", body: WithBody, denial: Recorded }
    /// `POST /v{1,2}/sys/exchange/import/preview` — decrypt, parse, classify.
    SysExchangeImportPreview { op: Write, path: "sys/exchange/import/preview", body: WithBody, denial: Recorded }
    /// `POST /v{1,2}/sys/exchange/import/apply` — write a previewed document.
    SysExchangeImportApply { op: Write, path: "sys/exchange/import/apply", body: WithBody, denial: Recorded }
}

/// `POST /v1/sys/exchange/export` — produce a `bvx.v1` JSON document
/// describing the requested scope; optionally wrap it in a password-encrypted
/// `.bvx` envelope. See `features/import-export-module.md`.
async fn sys_exchange_export_request_handler(
    authz: Authorized<SysExchangeExport>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    // A session-scoped export reads the namespace the header names, and only a
    // token allowed to operate there may read it (`session_namespace_index`).
    let caller = authz.auth().cloned();
    let namespace_header = exchange_namespace_header(&req);
    let body = authz.into_body();

    let result: Result<HttpResponse, HttpError> = (async move {
        // Surface the parse error instead of collapsing it to a generic
        // "Request is invalid." A newer client asking for a scope this
        // build does not know (`kind: "all_namespaces"` against a server
        // older than 0.37.0) fails exactly here, and the operator needs
        // serde's "unknown variant" line to tell version skew apart from
        // a malformed body.
        let mut payload: ExchangeExportRequest = match serde_json::from_slice(&body) {
            Ok(p) => p,
            Err(e) => {
                return Ok(response_error(StatusCode::BAD_REQUEST, &format!("invalid export request body: {e}")));
            }
        };

        // Build the bvx.v1 document by walking barrier-decrypted storage. An
        // `all_namespaces` scope fans out over every tenant's barrier prefix (see
        // `crate::exchange::namespaces`); anything else reads the session's
        // namespace (the header's, or root).
        let exporter = crate::exchange::ExporterInfo::default();
        let core_arc = core.get_ref().clone();
        let all_ns = payload.scope.kind == crate::exchange::ScopeKind::AllNamespaces;
        // A selective (engine / path) export is root-only unless the caller
        // names namespaces or asks for a split, which fans it out per namespace.
        let fan_out = all_ns
            || (payload.scope.kind == crate::exchange::ScopeKind::Selective
                && (payload.split || !payload.namespaces.is_empty()));
        if !fan_out && (payload.split || !payload.namespaces.is_empty()) {
            return Ok(response_error(
                StatusCode::BAD_REQUEST,
                "\"namespaces\" and \"split\" require scope kind \"all_namespaces\" or \"selective\"",
            ));
        }
        let document = if fan_out {
            crate::exchange::export_namespaces(&core_arc, exporter, payload.scope.clone(), &payload.namespaces).await?
        } else {
            let header = namespace_header?;
            let auth = caller.as_ref().ok_or(RvError::ErrPermissionDenied)?;
            crate::exchange::export_session_namespace(
                &core_arc,
                auth,
                header.as_deref(),
                exporter,
                payload.scope.clone(),
            )
            .await?
        };

        if let Err(e) = crate::exchange::ensure_not_empty(&document) {
            return Ok(response_error(StatusCode::BAD_REQUEST, &format!("{e}")));
        }
        // Echoed so a client that asked for specific namespaces can tell a
        // server that honoured the selection from one that predates it.
        let exported_namespaces = crate::exchange::document_namespaces(&document);

        // One output file, or — for a split export — one per namespace.
        let parts: Vec<(Option<String>, crate::exchange::ExchangeDocument)> = if payload.split {
            crate::exchange::split_by_namespace(&document).into_iter().map(|(ns, d)| (Some(ns), d)).collect()
        } else {
            vec![(None, document)]
        };

        if !matches!(payload.format.as_str(), "json" | "bvx") {
            return Ok(response_error(StatusCode::BAD_REQUEST, "format must be \"bvx\" or \"json\""));
        }
        if payload.format == "json" && !payload.allow_plaintext {
            // Loud refusal: the default is encrypted. Operators who want
            // plaintext must opt in explicitly so the choice is auditable.
            return Ok(response_error(
                StatusCode::BAD_REQUEST,
                "plaintext export refused (set allow_plaintext: true to override)",
            ));
        }
        if payload.format == "bvx" && payload.password.is_none() {
            return Ok(response_error(StatusCode::BAD_REQUEST, "password required for format \"bvx\""));
        }

        use base64::Engine;
        let mut files = Vec::with_capacity(parts.len());
        for (ns, doc) in &parts {
            // Canonical JSON — sorted keys, no whitespace, deterministic across runs.
            let inner_bytes = crate::exchange::canonical::to_canonical_vec(doc)?;
            let bytes = if payload.format == "bvx" {
                // Each part is sealed independently (fresh salt/nonce) under
                // the one password, so any part decrypts on its own.
                let password = payload.password.as_deref().unwrap_or_default();
                crate::exchange::encrypt_bvx(&inner_bytes, password, "", payload.comment.clone())?
            } else {
                inner_bytes
            };
            files.push((ns.clone(), bytes));
        }
        // Zeroise the password buffer in our local copy.
        if let Some(ref mut p) = payload.password {
            p.zeroize();
        }

        let format_label = payload.format.as_str();
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        if payload.split {
            let entries: Vec<_> = files
                .iter()
                .map(|(ns, bytes)| {
                    json!({
                        "namespace": ns.clone().unwrap_or_default(),
                        "size_bytes": bytes.len(),
                        "file_b64": b64(bytes),
                    })
                })
                .collect();
            return Ok(response_json_ok(
                None,
                json!({ "format": format_label, "files": entries, "namespaces": exported_namespaces }),
            ));
        }
        let body_bytes = &files[0].1;
        Ok(response_json_ok(
            None,
            json!({
                "format": format_label,
                "size_bytes": body_bytes.len(),
                "file_b64": b64(body_bytes),
                "namespaces": exported_namespaces,
            }),
        ))
    })
    .await;
    audit.finish(&result).await;
    result
}

/// Request body for `POST /v1/sys/exchange/import`.
#[derive(Debug, Deserialize)]
struct ExchangeImportRequest {
    /// Either the raw `bvx.v1` JSON document (when `format == "json"`) or
    /// the `.bvx` envelope JSON (when `format == "bvx"`). Sent as a UTF-8
    /// string to keep the payload schema simple.
    file: String,
    #[serde(default = "default_format")]
    format: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    conflict_policy: crate::exchange::ConflictPolicy,
    #[serde(default)]
    allow_plaintext: bool,
    /// Import only these namespaces out of the document (`""` / `"root"` =
    /// the root namespace). Empty = everything the document carries.
    #[serde(default)]
    namespaces: Vec<String>,
    /// Import only these mounts (`pki/`, `secret/`) out of the document.
    #[serde(default)]
    mounts: Vec<String>,
}

/// Classify every KV item in an exchange document against the destination
/// vault *without* writing anything. Returns `(new, identical, conflict,
/// items)`. Shared by the import-preview handler and the scheduled-export
/// restore dry-run path.
#[allow(clippy::type_complexity)]
async fn classify_exchange_items(
    core: &Arc<Core>,
    document: &crate::exchange::ExchangeDocument,
) -> Result<(u64, u64, u64, Vec<crate::exchange::PreviewClassificationItem>, Vec<String>), RvError> {
    // Classify through the one engine (the namespace-aware importer in dry-run
    // mode) so the preview agrees with the real write on *every* item type — KV,
    // raw non-KV engines (pki / ssh / transit / …), structured resources /
    // files / groups, and per-namespace bundles — and resolves keys under the
    // re-rooted layout the same way the write path does.
    let result = crate::exchange::import_all_namespaces(
        core,
        document,
        crate::exchange::ConflictPolicy::Skip,
        true, // dry_run
    )
    .await?;
    let (new, identical, conflict) = result.classification_counts();
    let items = result
        .items
        .into_iter()
        .map(|i| crate::exchange::PreviewClassificationItem {
            mount: i.mount,
            path: i.path,
            classification: i.classification,
        })
        .collect();
    Ok((new, identical, conflict, items, result.warnings))
}

/// `POST /v1/sys/exchange/import/preview` — decrypt + parse + classify.
/// Stores the parsed document keyed by an opaque token; the apply call
/// must present the same token within the configured TTL.
async fn sys_exchange_import_preview_handler(
    authz: Authorized<SysExchangeImportPreview>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
    preview_store: web::Data<crate::exchange::PreviewStore>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let caller = authz.auth().cloned();
    let namespace_header = exchange_namespace_header(&req);
    let body = authz.into_body();
    // Owner header is needed inside the work block but `req` is not moved
    // into the closure (we only own a few captures), so resolve it now.
    let owner_header =
        req.headers().get("X-BastionVault-Actor").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let mut payload: ExchangeImportRequest =
            serde_json::from_slice(&body).map_err(|_| RvError::ErrRequestInvalid)?;

        let document_bytes = match payload.format.as_str() {
            "bvx" => {
                let password = payload.password.as_deref().ok_or(RvError::ErrRequestInvalid)?;
                let bytes = crate::exchange::decrypt_bvx(payload.file.as_bytes(), password)?;
                if let Some(ref mut p) = payload.password {
                    p.zeroize();
                }
                bytes
            }
            "json" => {
                if !payload.allow_plaintext {
                    return Ok(response_error(
                        StatusCode::BAD_REQUEST,
                        "plaintext import refused (set allow_plaintext: true to override)",
                    ));
                }
                payload.file.as_bytes().to_vec()
            }
            _ => {
                return Ok(response_error(StatusCode::BAD_REQUEST, "format must be \"bvx\" or \"json\""));
            }
        };

        let document: crate::exchange::ExchangeDocument =
            serde_json::from_slice(&document_bytes).map_err(|_| RvError::ErrRequestInvalid)?;
        document.validate_schema_tag().map_err(|_| RvError::ErrRequestInvalid)?;

        // Narrow to the selected namespaces first: the stored document is the
        // one `apply` writes, so the preview must show exactly that part.
        let mut document = document;
        let mut select_warnings = crate::exchange::retain_namespaces(&mut document, &payload.namespaces);
        select_warnings.extend(crate::exchange::retain_mounts(&mut document, &payload.mounts));
        // Place the items for the session namespace and authorize every
        // namespace they land in, before anything is classified or stored.
        let auth = caller.as_ref().ok_or(RvError::ErrPermissionDenied)?;
        crate::exchange::prepare_session_import(core.get_ref(), auth, namespace_header?.as_deref(), &mut document)
            .await?;

        // Classify each item against the destination *without* writing.
        let (new, identical, conflict, items, mut warnings) =
            classify_exchange_items(core.get_ref(), &document).await?;
        select_warnings.append(&mut warnings);
        let warnings = select_warnings;

        // Owner binding: tokens are bound to the actor's display name; the
        // header was resolved before we moved into the async block.
        let preview_token = preview_store.insert(document, owner_header);

        Ok(response_json_ok(
            None,
            json!({
                "token": preview_token,
                "expires_in_secs": preview_store.ttl_secs(),
                "total": items.len() as u64,
                "new": new,
                "identical": identical,
                "conflict": conflict,
                "items": items,
                "warnings": warnings,
            }),
        ))
    })
    .await;
    audit.finish(&result).await;
    result
}

/// `POST /v1/sys/exchange/import/apply` — consume a preview token and
/// write the items per the supplied conflict policy.
#[derive(Debug, Deserialize)]
struct ExchangeApplyRequest {
    token: String,
    #[serde(default)]
    conflict_policy: crate::exchange::ConflictPolicy,
}

async fn sys_exchange_import_apply_handler(
    authz: Authorized<SysExchangeImportApply>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
    // App data, not a field on `Core`: this is an in-memory, per-node,
    // TTL-bounded cache for the two-step preview → apply flow, and this crate
    // is its only reader. It sat on `Core` until Phase 4.5, where it was one
    // of three edges pointing from the kernel down into a facade subsystem.
    preview_store: web::Data<crate::exchange::PreviewStore>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let caller = authz.auth().cloned();
    let namespace_header = exchange_namespace_header(&req);
    let body = authz.into_body();
    let owner_header =
        req.headers().get("X-BastionVault-Actor").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let payload: ExchangeApplyRequest = serde_json::from_slice(&body).map_err(|_| RvError::ErrRequestInvalid)?;

        let document = preview_store.consume(&payload.token, &owner_header)?;
        // The preview placed the items; the applying caller and session are
        // checked against that placement again, before anything is written.
        let auth = caller.as_ref().ok_or(RvError::ErrPermissionDenied)?;
        crate::exchange::authorize_session_apply(core.get_ref(), auth, namespace_header?.as_deref(), &document).await?;

        let result =
            crate::exchange::import_all_namespaces(&core.get_ref().clone(), &document, payload.conflict_policy, false)
                .await?;

        Ok(response_json_ok(
            None,
            json!({
                "written": result.written,
                "unchanged": result.unchanged,
                "skipped": result.skipped,
                "renamed": result.renamed,
                "items": result.items,
                "warnings": result.warnings,
            }),
        ))
    })
    .await;
    audit.finish(&result).await;
    result
}

// ── Plugins (Phase 1: WASM substrate) ─────────────────────────────────────
//
// Catalog CRUD plus an `invoke` endpoint that runs a registered plugin
// in a fresh wasmtime sandbox. ML-DSA signature verification, hot reload,
// and out-of-process runtime are deferred per
// `features/plugin-system.md`. CI must fail if either OpenSSL or
// `aws-lc-sys` becomes reachable through this code path.

#[derive(Debug, Deserialize)]
struct PluginRegisterRequest {
    manifest: crate::plugins::PluginManifest,
    /// Base64-encoded WASM binary. Operators upload the bytes inline
    /// rather than a path so the entire registration is one barrier-
    /// scoped transaction.
    binary_b64: String,
    /// Plugin Extensibility v1: base64-encoded `surface.json` bytes,
    /// when the manifest declares a surface. The catalog cross-checks
    /// the SHA-256 against `manifest.surface.sha256`.
    #[serde(default)]
    surface_b64: Option<String>,
    /// Plugin Extensibility v1: base64-encoded client assets (form
    /// hooks today). Each entry's `name` must match a corresponding
    /// `client_assets[]` entry in the manifest.
    #[serde(default)]
    client_assets_b64: Vec<PluginRegisterAsset>,
}

#[derive(Debug, Deserialize)]
struct PluginRegisterAsset {
    name: String,
    bytes_b64: String,
}

sys_route! {
    /// `GET /v{1,2}/sys/plugins` — the plugin catalog.
    SysPluginsList { op: List, path: "sys/plugins", body: NoBody, denial: Recorded }
    /// `POST /v{1,2}/sys/plugins` — register a plugin (manifest + binary).
    SysPluginRegister { op: Write, path: "sys/plugins/register", body: WithBody, denial: Recorded }
    /// `GET /v{1,2}/sys/plugins/{name}` — one manifest.
    SysPluginRead { op: Read, path: "sys/plugins/{name}", body: NoBody, denial: Recorded }
    /// `DELETE /v{1,2}/sys/plugins/{name}` — unregister.
    SysPluginDelete { op: Delete, path: "sys/plugins/{name}", body: NoBody, denial: Recorded }
    /// `GET /v{1,2}/sys/plugins/{name}/versions` — registered versions.
    SysPluginVersions { op: List, path: "sys/plugins/{name}/versions", body: NoBody, denial: Recorded }
    /// `POST /v{1,2}/sys/plugins/{name}/versions/{version}/activate`.
    SysPluginVersionActivate { op: Write, path: "sys/plugins/{name}/versions/{version}/activate", body: NoBody, denial: Recorded }
    /// `DELETE /v{1,2}/sys/plugins/{name}/versions/{version}`.
    SysPluginVersionDelete { op: Delete, path: "sys/plugins/{name}/versions/{version}", body: NoBody, denial: Recorded }
    /// `POST /v{1,2}/sys/plugins/{name}/reload` — drain and swap.
    SysPluginReload { op: Write, path: "sys/plugins/{name}/reload", body: NoBody, denial: Recorded }
    /// `GET /v{1,2}/sys/plugins/{name}/config` — redacted config values.
    SysPluginConfigRead { op: Read, path: "sys/plugins/{name}/config", body: NoBody, denial: Recorded }
    /// `PUT /v{1,2}/sys/plugins/{name}/config`.
    SysPluginConfigWrite { op: Write, path: "sys/plugins/{name}/config", body: WithBody, denial: Recorded }
    /// `GET /v{1,2}/sys/plugins/{name}/grants` — admin network grant.
    SysPluginGrantsRead { op: Read, path: "sys/plugins/{name}/grants", body: NoBody, denial: Recorded }
    /// `PUT /v{1,2}/sys/plugins/{name}/grants`.
    SysPluginGrantsWrite { op: Write, path: "sys/plugins/{name}/grants", body: WithBody, denial: Recorded }
    /// `DELETE /v{1,2}/sys/plugins/{name}/grants`.
    SysPluginGrantsDelete { op: Delete, path: "sys/plugins/{name}/grants", body: NoBody, denial: Recorded }
    /// `GET /v2/sys/plugins/{name}/grants/credential-provider`.
    SysPluginProviderGrantRead { op: Read, path: "sys/plugins/{name}/grants/credential-provider", body: NoBody, denial: Recorded }
    /// `PUT /v2/sys/plugins/{name}/grants/credential-provider`.
    SysPluginProviderGrantWrite { op: Write, path: "sys/plugins/{name}/grants/credential-provider", body: WithBody, denial: Recorded }
    /// `DELETE /v2/sys/plugins/{name}/grants/credential-provider`.
    SysPluginProviderGrantDelete { op: Delete, path: "sys/plugins/{name}/grants/credential-provider", body: NoBody, denial: Recorded }
    /// `GET /v2/sys/plugins/{name}/grants/sql-gate` (ABI 1.4).
    SysPluginSqlGateGrantRead { op: Read, path: "sys/plugins/{name}/grants/sql-gate", body: NoBody, denial: Recorded }
    /// `PUT /v2/sys/plugins/{name}/grants/sql-gate`.
    SysPluginSqlGateGrantWrite { op: Write, path: "sys/plugins/{name}/grants/sql-gate", body: WithBody, denial: Recorded }
    /// `DELETE /v2/sys/plugins/{name}/grants/sql-gate`.
    SysPluginSqlGateGrantDelete { op: Delete, path: "sys/plugins/{name}/grants/sql-gate", body: NoBody, denial: Recorded }
    /// `GET /v2/sys/plugins/{name}/grants/resource-credentials` (ABI 1.4).
    SysPluginResourceCredentialsGrantRead { op: Read, path: "sys/plugins/{name}/grants/resource-credentials", body: NoBody, denial: Recorded }
    /// `PUT /v2/sys/plugins/{name}/grants/resource-credentials`.
    SysPluginResourceCredentialsGrantWrite { op: Write, path: "sys/plugins/{name}/grants/resource-credentials", body: WithBody, denial: Recorded }
    /// `DELETE /v2/sys/plugins/{name}/grants/resource-credentials`.
    SysPluginResourceCredentialsGrantDelete { op: Delete, path: "sys/plugins/{name}/grants/resource-credentials", body: NoBody, denial: Recorded }
    /// `DELETE /v2/sys/plugins/{name}/entity-data/{entity_id}` — purge.
    SysPluginEntityDataPurge { op: Delete, path: "sys/plugins/{name}/entity-data/{entity_id}", body: NoBody, denial: Recorded }
    /// `GET /v2/sys/plugins/{name}/entity-data` — per-entity record counts.
    SysPluginEntityDataUsage { op: Read, path: "sys/plugins/{name}/entity-data", body: NoBody, denial: Recorded }
    /// `GET /v{1,2}/sys/plugins/publishers` — publisher allowlist.
    SysPluginPublishersRead { op: Read, path: "sys/plugins/publishers", body: NoBody, denial: Recorded }
    /// `PUT /v{1,2}/sys/plugins/publishers`.
    SysPluginPublishersWrite { op: Write, path: "sys/plugins/publishers", body: WithBody, denial: Recorded }
    /// `PUT /v{1,2}/sys/plugins/accept_unsigned` — the development-mode flag.
    SysPluginAcceptUnsigned { op: Write, path: "sys/plugins/accept_unsigned", body: WithBody, denial: Recorded }
    /// `GET /v{1,2}/sys/plugins/{name}/surface` — the active UI surface.
    SysPluginSurface { op: Read, path: "sys/plugins/{name}/surface", body: NoBody, denial: Recorded }
    /// `GET /v{1,2}/sys/plugins/active-surfaces` — the aggregated bundle.
    SysPluginActiveSurfaces { op: Read, path: "sys/plugins/active-surfaces", body: NoBody, denial: Recorded }
    /// `GET /v{1,2}/sys/plugins/{name}/versions/{version}/asset/{sha256}`.
    /// Judged on `sys/plugins/{name}/{version}/asset/{sha256}` — no
    /// `versions/` segment — exactly as before Phase 1.
    SysPluginAsset { op: Read, path: "sys/plugins/{name}/{version}/asset/{sha256}", body: NoBody, denial: Recorded }
    /// `GET /v{1,2}/sys/plugins/quarantine` — quarantined plugins.
    SysPluginQuarantine { op: Read, path: "sys/plugins/quarantine", body: NoBody, denial: Recorded }
    /// `POST /v{1,2}/sys/plugins/{name}/invoke` — run a plugin.
    SysPluginInvoke { op: Write, path: "sys/plugins/{name}/invoke", body: WithBody, denial: Recorded }
}

async fn sys_plugins_list_handler(
    authz: Authorized<SysPluginsList>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);

    // `?kind=<plugin_type>` (e.g. `secret/dynamic`, T62) narrows the list on
    // `/v2` only: `/v1` is frozen and keeps ignoring query parameters.
    let kind = plugin_list_kind(req.path(), req.query_string());
    let result: Result<HttpResponse, HttpError> = (async move {
        let catalog = crate::plugins::PluginCatalog::new();
        let storage = core.barrier();
        let manifests = match kind {
            Some(kind) => catalog.list_by_kind(storage.as_storage(), &kind).await?,
            None => catalog.list(storage.as_storage()).await?,
        };
        Ok(response_json_ok(None, json!({ "plugins": manifests })))
    })
    .await;
    audit.finish(&result).await;
    result
}

/// The `kind` filter of `GET /v2/sys/plugins`; `None` on `/v1` or when absent.
fn plugin_list_kind(path: &str, query: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct ListQuery {
        kind: Option<String>,
    }
    if !path.starts_with("/v2/") {
        return None;
    }
    web::Query::<ListQuery>::from_query(query).ok().and_then(|q| q.into_inner().kind).filter(|k| !k.is_empty())
}

#[cfg(test)]
mod plugin_list_kind_tests {
    use super::plugin_list_kind;

    #[test]
    fn only_v2_filters_by_kind() {
        assert_eq!(plugin_list_kind("/v2/sys/plugins", "kind=secret%2Fdynamic").as_deref(), Some("secret/dynamic"));
        assert_eq!(plugin_list_kind("/v2/sys/plugins", "kind=secret/dynamic").as_deref(), Some("secret/dynamic"));
        assert_eq!(plugin_list_kind("/v1/sys/plugins", "kind=secret/dynamic"), None, "v1 is frozen");
        assert_eq!(plugin_list_kind("/v2/sys/plugins", ""), None);
        assert_eq!(plugin_list_kind("/v2/sys/plugins", "kind="), None);
    }
}

async fn sys_plugins_register_handler(
    authz: Authorized<SysPluginRegister>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let body = authz.into_body();

    let result: Result<HttpResponse, HttpError> = (async move {
        use base64::Engine;
        let payload: PluginRegisterRequest = serde_json::from_slice(&body).map_err(|_| RvError::ErrRequestInvalid)?;
        let binary = base64::engine::general_purpose::STANDARD
            .decode(payload.binary_b64.as_bytes())
            .map_err(|_| RvError::ErrRequestInvalid)?;

        let catalog = crate::plugins::PluginCatalog::new();
        catalog.put(core.barrier().as_storage(), &payload.manifest, &binary).await?;

        // Plugin Extensibility v1: persist surface + assets when the
        // operator uploaded them. The catalog re-verifies hashes
        // against the manifest declarations, so a tampered upload
        // fails registration with a clear error rather than landing
        // a half-bad plugin.
        let surface_present = payload.manifest.surface.is_some();
        if let (Some(surface_b64), Some(surface_ref)) =
            (payload.surface_b64.as_ref(), payload.manifest.surface.as_ref())
        {
            let surface_bytes = base64::engine::general_purpose::STANDARD
                .decode(surface_b64.as_bytes())
                .map_err(|_| RvError::ErrRequestInvalid)?;
            catalog
                .put_surface(
                    core.barrier().as_storage(),
                    &payload.manifest.name,
                    &payload.manifest.version,
                    &surface_bytes,
                    &surface_ref.sha256,
                )
                .await?;
        } else if surface_present {
            return Err(
                RvError::ErrString("manifest declares a surface but request omitted `surface_b64`".into()).into()
            );
        }
        // Cross-check declared assets against uploaded ones.
        let declared: std::collections::BTreeMap<&str, &crate::plugins::manifest::ClientAssetRef> =
            payload.manifest.client_assets.iter().map(|a| (a.name.as_str(), a)).collect();
        let uploaded: std::collections::BTreeMap<&str, &str> =
            payload.client_assets_b64.iter().map(|a| (a.name.as_str(), a.bytes_b64.as_str())).collect();
        for n in declared.keys() {
            if !uploaded.contains_key(n) {
                return Err(RvError::ErrString(format!(
                    "manifest declares client asset `{n}` but no matching upload was provided"
                ))
                .into());
            }
        }
        for (n, b64) in &uploaded {
            let aref = declared
                .get(n)
                .ok_or_else(|| RvError::ErrString(format!("uploaded asset `{n}` not declared in manifest")))?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .map_err(|_| RvError::ErrRequestInvalid)?;
            if (bytes.len() as u64) != aref.size {
                return Err(RvError::ErrString(format!(
                    "asset `{n}` size {} does not match declared {}",
                    bytes.len(),
                    aref.size
                ))
                .into());
            }
            catalog
                .put_asset(
                    core.barrier().as_storage(),
                    &payload.manifest.name,
                    &payload.manifest.version,
                    &bytes,
                    &aref.sha256,
                )
                .await?;
        }

        Ok(response_json_ok(None, json!({ "manifest": payload.manifest })))
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_plugins_get_handler(
    authz: Authorized<SysPluginRead>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let name = req.match_info().get("name").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let catalog = crate::plugins::PluginCatalog::new();
        match catalog.get_manifest(core.barrier().as_storage(), &name).await? {
            Some(m) => Ok(response_json_ok(None, json!({ "manifest": m }))),
            None => Ok(response_error(StatusCode::NOT_FOUND, "plugin not found")),
        }
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_plugins_delete_handler(
    authz: Authorized<SysPluginDelete>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let name = req.match_info().get("name").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let catalog = crate::plugins::PluginCatalog::new();
        catalog.delete(core.barrier().as_storage(), &name).await?;
        Ok(response_ok(None, None))
    })
    .await;
    audit.finish(&result).await;
    result
}

#[derive(Debug, Deserialize)]
struct PluginInvokeRequest {
    /// Base64-encoded request payload handed to the plugin. The plugin
    /// gets these bytes verbatim in its linear memory; what they mean
    /// is up to the plugin's contract with its caller.
    #[serde(default)]
    input_b64: String,
    /// Optional fuel override. Capped by the host's max budget regardless.
    #[serde(default)]
    fuel: Option<u64>,
}

async fn sys_plugins_versions_list_handler(
    authz: Authorized<SysPluginVersions>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let name = req.match_info().get("name").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let catalog = crate::plugins::PluginCatalog::new();
        let versions = catalog.list_versions(core.barrier().as_storage(), &name).await?;
        let active = catalog.get_active_version(core.barrier().as_storage(), &name).await?;
        Ok(response_json_ok(None, json!({ "versions": versions, "active": active })))
    })
    .await;
    audit.finish(&result).await;
    result
}

/// What a successful drain-and-swap reload left behind.
struct PluginReloaded {
    active_version: String,
    sha256: String,
    cache_entries_evicted: usize,
}

/// Drain in-flight invocations, then drop the compiled module and the
/// long-lived supervised child so the next invoke runs the active
/// binary. Shared by `POST sys/plugins/<name>/reload` and by activating
/// a version: a long-lived process outlives the pointer that started it,
/// so switching the pointer alone leaves the previous build serving calls.
/// The outer `Err` is a storage failure; the inner one is an HTTP answer.
async fn reload_plugin(core: &Core, name: &str) -> Result<Result<PluginReloaded, HttpResponse>, RvError> {
    // Phase 5.6: drain-and-swap. Acquire the per-plugin reload
    // gate's *write* side, which blocks on every in-flight
    // invocation completing. Default drain timeout: 10s.
    let drain_timeout = std::time::Duration::from_secs(10);
    let _reload_guard = match crate::plugins::reload_lock::acquire_reload(name, drain_timeout).await {
        Ok(g) => g,
        Err(e) => {
            return Ok(Err(response_error(StatusCode::SERVICE_UNAVAILABLE, &format!("plugin_reloading: {e}"))));
        }
    };

    // Re-fetch the active record (verifies its sha256 against the
    // stored binary, catching storage-side tampering before the next
    // invocation), then drop the cached compiled module.
    let catalog = crate::plugins::PluginCatalog::new();
    let record = match catalog.get(core.barrier().as_storage(), name).await? {
        Some(r) => r,
        None => return Ok(Err(response_error(StatusCode::NOT_FOUND, "plugin not found"))),
    };
    let cache = crate::plugins::ModuleCache::shared().map_err(|_| RvError::ErrUnknown)?;
    let evicted = cache.invalidate(name);
    // Phase 5.3: tear down any long-lived supervised child so the new
    // version doesn't share the previous version's process. The next
    // invoke respawns under the breaker.
    crate::plugins::process_supervisor::shutdown_for(name).await;
    Ok(Ok(PluginReloaded {
        active_version: record.manifest.version.clone(),
        sha256: record.manifest.sha256.clone(),
        cache_entries_evicted: evicted,
    }))
}

async fn sys_plugins_versions_activate_handler(
    authz: Authorized<SysPluginVersionActivate>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let name = req.match_info().get("name").unwrap_or("").to_string();
    let version = req.match_info().get("version").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let catalog = crate::plugins::PluginCatalog::new();
        catalog.set_active(core.barrier().as_storage(), &name, &version).await?;
        // Activating a different version means the cached compiled
        // module for the previous binary is no longer the right thing
        // to invoke. Cheap insurance: invalidate.
        let cache = crate::plugins::ModuleCache::shared().map_err(|_| RvError::ErrUnknown)?;
        cache.invalidate(&name);
        // The pointer has moved; a long-lived child still runs the old
        // build until it is replaced, so do what `reload` does. If the
        // drain fails the version is active but the old process may still
        // answer, and the operator is told rather than left to find out.
        match reload_plugin(&core, &name).await? {
            Ok(_) => Ok(response_json_ok(None, json!({ "name": name, "active": version, "reloaded": true }))),
            Err(_) => Ok(response_error(
                StatusCode::SERVICE_UNAVAILABLE,
                &format!(
                    "version {version} is now active but {name} could not be reloaded (in-flight calls did not drain); \
                     the previous process may still be serving. Retry the reload"
                ),
            )),
        }
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_plugins_versions_delete_handler(
    authz: Authorized<SysPluginVersionDelete>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let name = req.match_info().get("name").unwrap_or("").to_string();
    let version = req.match_info().get("version").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let catalog = crate::plugins::PluginCatalog::new();
        catalog.delete_version(core.barrier().as_storage(), &name, &version).await?;
        Ok(response_ok(None, None))
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_plugins_reload_handler(
    authz: Authorized<SysPluginReload>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let name = req.match_info().get("name").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        match reload_plugin(&core, &name).await? {
            Ok(r) => Ok(response_json_ok(
                None,
                json!({
                    "name": name,
                    "active_version": r.active_version,
                    "sha256": r.sha256,
                    "cache_entries_evicted": r.cache_entries_evicted,
                    "drained_via": "reload_lock::acquire_reload (10s drain)",
                }),
            )),
            Err(resp) => Ok(resp),
        }
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_plugins_config_get_handler(
    authz: Authorized<SysPluginConfigRead>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let name = req.match_info().get("name").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let catalog = crate::plugins::PluginCatalog::new();
        let manifest = match catalog.get_manifest(core.barrier().as_storage(), &name).await? {
            Some(m) => m,
            None => return Ok(response_error(StatusCode::NOT_FOUND, "plugin not found")),
        };
        let store = crate::plugins::ConfigStore::new();
        let values = store.get_redacted(core.barrier().as_storage(), &manifest).await?;
        Ok(response_json_ok(
            None,
            json!({
                "schema": manifest.config_schema,
                "values": values,
            }),
        ))
    })
    .await;
    audit.finish(&result).await;
    result
}

#[derive(Debug, Deserialize)]
struct PluginConfigPutRequest {
    values: std::collections::BTreeMap<String, String>,
}

async fn sys_plugins_config_put_handler(
    authz: Authorized<SysPluginConfigWrite>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let body = authz.into_body();
    let name = req.match_info().get("name").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let payload: PluginConfigPutRequest = serde_json::from_slice(&body).map_err(|_| RvError::ErrRequestInvalid)?;
        let catalog = crate::plugins::PluginCatalog::new();
        let manifest = match catalog.get_manifest(core.barrier().as_storage(), &name).await? {
            Some(m) => m,
            None => return Ok(response_error(StatusCode::NOT_FOUND, "plugin not found")),
        };
        let store = crate::plugins::ConfigStore::new();
        store.put(core.barrier().as_storage(), &manifest, payload.values).await?;
        Ok(response_ok(None, None))
    })
    .await;
    audit.finish(&result).await;
    result
}

// ── Extensibility v2: admin network grants ──
//
// GET/PUT/DELETE /v1/sys/plugins/<name>/grants — the operator-consent
// half of the double-gated network capability. See
// features/plugin-app-extensions.md § "The admin network grant" and
// src/plugins/grants.rs. Admin ACL is inherited from the surrounding
// /v1/sys/plugins/* scope; these handlers add no auth of their own.

#[derive(Debug, Deserialize)]
struct GrantsPutRequest {
    /// The network grant to create/replace. Absent means "no net grant
    /// in this request" — use DELETE to revoke.
    #[serde(default)]
    net: Option<GrantsNetPut>,
}

#[derive(Debug, Deserialize)]
struct GrantsNetPut {
    /// Hosts the admin authorizes. Must echo (or narrow) the manifest's
    /// requested `capabilities.app.net.hosts` — the server refuses a
    /// superset.
    #[serde(default)]
    hosts: Vec<String>,
}

/// Best-effort actor entity id for the grant record's `granted_by`.
/// Mirrors `crate::audit::sys_emit`'s token→identity resolution: the
/// entity id lives in the token entry's `meta` map. Falls back to the
/// token's display name, then empty — the authoritative actor record is
/// the audit event emitted alongside, not this convenience field.
async fn resolve_actor_entity_id(core: &dyn VaultCtx, token: &str) -> String {
    if token.is_empty() {
        return String::new();
    }
    let Some(tokens) = core.tokens() else {
        return String::new();
    };
    match tokens.lookup(token).await {
        Ok(Some(te)) => {
            let entity_id = te.meta_or_empty("entity_id");
            if entity_id.is_empty() {
                te.display_name
            } else {
                entity_id
            }
        }
        _ => String::new(),
    }
}

async fn sys_plugins_grants_get_handler(
    authz: Authorized<SysPluginGrantsRead>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let name = req.match_info().get("name").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let catalog = crate::plugins::PluginCatalog::new();
        let manifest = match catalog.get_manifest(core.barrier().as_storage(), &name).await? {
            Some(m) => m,
            None => return Ok(response_error(StatusCode::NOT_FOUND, "plugin not found")),
        };
        let record = crate::plugins::grants::get(core.barrier().as_storage(), &name).await?;
        // Whether the stored grant is *live* against the active
        // manifest's current net request (a changed request voids it).
        let live =
            crate::plugins::grants::active_net_hosts(core.barrier().as_storage(), &name, &manifest).await?.is_some();
        // Surface the manifest's requested hosts so the GUI can render
        // the consent panel without a second fetch.
        let requested_net_hosts: Vec<String> =
            manifest.capabilities.app.net.as_ref().map(|n| n.hosts.clone()).unwrap_or_default();
        Ok(response_json_ok(
            None,
            json!({
                "net": record.and_then(|r| r.net),
                "live": live,
                "requested_net_hosts": requested_net_hosts,
            }),
        ))
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_plugins_grants_put_handler(
    authz: Authorized<SysPluginGrantsWrite>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let body = authz.into_body();
    let name = req.match_info().get("name").unwrap_or("").to_string();
    let token = request_auth(&req).client_token;

    let result: Result<HttpResponse, HttpError> = (async move {
        let payload: GrantsPutRequest = serde_json::from_slice(&body).map_err(|_| RvError::ErrRequestInvalid)?;
        let Some(net) = payload.net else {
            return Ok(response_error(
                StatusCode::BAD_REQUEST,
                "PUT body must include a `net` grant; use DELETE to revoke",
            ));
        };
        let catalog = crate::plugins::PluginCatalog::new();
        let manifest = match catalog.get_manifest(core.barrier().as_storage(), &name).await? {
            Some(m) => m,
            None => return Ok(response_error(StatusCode::NOT_FOUND, "plugin not found")),
        };
        let actor = resolve_actor_entity_id(core.as_ref(), &token).await;
        let granted_at = chrono::Utc::now().to_rfc3339();
        let grant = match crate::plugins::grants::put_net(
            core.barrier().as_storage(),
            &name,
            &manifest,
            net.hosts,
            &actor,
            granted_at,
        )
        .await
        {
            Ok(g) => g,
            // Superset / no-request refusals are client errors, not 500s.
            Err(RvError::ErrString(msg)) => return Ok(response_error(StatusCode::BAD_REQUEST, &msg)),
            Err(e) => return Err(e.into()),
        };
        Ok(response_json_ok(None, json!({ "net": grant })))
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_plugins_grants_delete_handler(
    authz: Authorized<SysPluginGrantsDelete>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let name = req.match_info().get("name").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        crate::plugins::grants::delete(core.barrier().as_storage(), &name).await?;
        Ok(response_ok(None, None))
    })
    .await;
    audit.finish(&result).await;
    result
}

// ── Credential providers: admin grant + entity-data purge (v2 only) ──
//
// Spec: features/self-accounts.md §4.5 and §4.7. The grant is the second key
// next to the manifest's `[capabilities.credential_provider]` block, pinned to
// that block's hash. Registered on the `/v2/sys` scope only.

async fn sys_plugins_provider_grant_get_handler(
    authz: Authorized<SysPluginProviderGrantRead>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let name = req.match_info().get("name").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let barrier = core.barrier();
        let storage = barrier.as_storage();
        let manifest = match crate::plugins::PluginCatalog::new().get_manifest(storage, &name).await? {
            Some(m) => m,
            None => return Ok(response_error(StatusCode::NOT_FOUND, "plugin not found")),
        };
        let record = crate::plugins::provider::get_grant(storage, &name).await?;
        let live = crate::plugins::provider::grant_is_live(storage, &manifest).await;
        // The requested block, so the consent panel renders without a second
        // fetch. `requests_network` lets it warn when a provider also asks
        // for egress (spec §Security Considerations).
        Ok(response_json_ok(
            None,
            json!({
                "requested": manifest.capabilities.credential_provider,
                "requests_network": manifest.capabilities.app.net.is_some(),
                "grant": record,
                "live": live,
            }),
        ))
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_plugins_provider_grant_put_handler(
    authz: Authorized<SysPluginProviderGrantWrite>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    // The body carries nothing this handler reads; the witness still reads
    // it, as the `web::Bytes` argument did, so the audit entry records it.
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let name = req.match_info().get("name").unwrap_or("").to_string();
    let token = request_auth(&req).client_token;

    let result: Result<HttpResponse, HttpError> = (async move {
        let barrier = core.barrier();
        let storage = barrier.as_storage();
        let manifest = match crate::plugins::PluginCatalog::new().get_manifest(storage, &name).await? {
            Some(m) => m,
            None => return Ok(response_error(StatusCode::NOT_FOUND, "plugin not found")),
        };
        let actor = resolve_actor_entity_id(core.as_ref(), &token).await;
        let granted_at = chrono::Utc::now().to_rfc3339();
        match crate::plugins::provider::put_grant(storage, &manifest, &actor, granted_at).await {
            Ok(g) => Ok(response_json_ok(None, json!({ "grant": g }))),
            Err(RvError::ErrString(msg)) => Ok(response_error(StatusCode::BAD_REQUEST, &msg)),
            Err(e) => Err(e.into()),
        }
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_plugins_provider_grant_delete_handler(
    authz: Authorized<SysPluginProviderGrantDelete>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let name = req.match_info().get("name").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        crate::plugins::provider::delete_grant(core.barrier().as_storage(), &name).await?;
        Ok(response_ok(None, None))
    })
    .await;
    audit.finish(&result).await;
    result
}

// ── ABI 1.4 grants: sql-gate and resource-credentials (v2 only) ──
//
// features/sql-browser.md §9.2. Same shape as the credential-provider grant:
// the PUT approves exactly what the active manifest requests, pinned to the
// SHA-256 of its whole capability block.

async fn sql_grant_get(
    core: &Arc<Core>,
    kind: crate::plugins::sql_grants::SqlGrantKind,
    name: &str,
) -> Result<HttpResponse, HttpError> {
    let barrier = core.barrier();
    let storage = barrier.as_storage();
    let manifest = match crate::plugins::PluginCatalog::new().get_manifest(storage, name).await? {
        Some(m) => m,
        None => return Ok(response_error(StatusCode::NOT_FOUND, "plugin not found")),
    };
    let record = crate::plugins::sql_grants::get(storage, kind, name).await?;
    let live = crate::plugins::sql_grants::is_live(storage, kind, &manifest).await;
    Ok(response_json_ok(
        None,
        json!({
            "requested": kind.requested_by(&manifest),
            "capability_sha256": manifest.capabilities.canonical_sha256(),
            "grant": record,
            "live": live,
        }),
    ))
}

async fn sql_grant_put(
    core: &Arc<Core>,
    kind: crate::plugins::sql_grants::SqlGrantKind,
    name: &str,
    token: &str,
) -> Result<HttpResponse, HttpError> {
    let barrier = core.barrier();
    let storage = barrier.as_storage();
    let manifest = match crate::plugins::PluginCatalog::new().get_manifest(storage, name).await? {
        Some(m) => m,
        None => return Ok(response_error(StatusCode::NOT_FOUND, "plugin not found")),
    };
    let actor = resolve_actor_entity_id(core.as_ref(), token).await;
    let granted_at = chrono::Utc::now().to_rfc3339();
    match crate::plugins::sql_grants::put(storage, kind, &manifest, &actor, granted_at).await {
        Ok(g) => Ok(response_json_ok(None, json!({ "grant": g }))),
        Err(RvError::ErrString(msg)) => Ok(response_error(StatusCode::BAD_REQUEST, &msg)),
        Err(e) => Err(e.into()),
    }
}

macro_rules! sql_grant_handlers {
    ($kind:ident, $get:ident: $read:ident, $put:ident: $write:ident, $del:ident: $delete:ident) => {
        async fn $get(
            authz: Authorized<$read>,
            req: HttpRequest,
            core: web::Data<Arc<Core>>,
        ) -> Result<HttpResponse, HttpError> {
            let audit = SysAuditCtx::new(&authz, &req, &core);
            let name = req.match_info().get("name").unwrap_or("").to_string();
            let kind = crate::plugins::sql_grants::SqlGrantKind::$kind;
            let result = sql_grant_get(&core, kind, &name).await;
            audit.finish(&result).await;
            result
        }

        async fn $put(
            authz: Authorized<$write>,
            req: HttpRequest,
            core: web::Data<Arc<Core>>,
        ) -> Result<HttpResponse, HttpError> {
            // No body is read; the witness still records one in the audit.
            let audit = SysAuditCtx::new(&authz, &req, &core);
            let name = req.match_info().get("name").unwrap_or("").to_string();
            let token = request_auth(&req).client_token;
            let kind = crate::plugins::sql_grants::SqlGrantKind::$kind;
            let result = sql_grant_put(&core, kind, &name, &token).await;
            audit.finish(&result).await;
            result
        }

        async fn $del(
            authz: Authorized<$delete>,
            req: HttpRequest,
            core: web::Data<Arc<Core>>,
        ) -> Result<HttpResponse, HttpError> {
            let audit = SysAuditCtx::new(&authz, &req, &core);
            let name = req.match_info().get("name").unwrap_or("").to_string();
            let kind = crate::plugins::sql_grants::SqlGrantKind::$kind;
            let result: Result<HttpResponse, HttpError> = async {
                crate::plugins::sql_grants::delete(core.barrier().as_storage(), kind, &name).await?;
                Ok(response_ok(None, None))
            }
            .await;
            audit.finish(&result).await;
            result
        }
    };
}

sql_grant_handlers!(SqlGate,
    sys_plugins_sql_gate_grant_get_handler: SysPluginSqlGateGrantRead,
    sys_plugins_sql_gate_grant_put_handler: SysPluginSqlGateGrantWrite,
    sys_plugins_sql_gate_grant_delete_handler: SysPluginSqlGateGrantDelete);
sql_grant_handlers!(ResourceCredentials,
    sys_plugins_resource_credentials_grant_get_handler: SysPluginResourceCredentialsGrantRead,
    sys_plugins_resource_credentials_grant_put_handler: SysPluginResourceCredentialsGrantWrite,
    sys_plugins_resource_credentials_grant_delete_handler: SysPluginResourceCredentialsGrantDelete);

/// DELETE `/v2/sys/plugins/{name}/entity-data/{entity_id}` — offboarding and
/// entity-merge cleanup. Deletes that entity's data under `{name}` only. There
/// is no read counterpart.
async fn sys_plugins_entity_data_delete_handler(
    authz: Authorized<SysPluginEntityDataPurge>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let name = req.match_info().get("name").unwrap_or("").to_string();
    let entity_id = req.match_info().get("entity_id").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let Some(root) = crate::plugins::runtime::entity_data_root(&name, &entity_id) else {
            return Ok(response_error(StatusCode::BAD_REQUEST, "invalid plugin name or entity id"));
        };
        crate::plugins::provider::delete_prefix(core.barrier().as_storage(), &root).await?;
        // An administrator purge is also the retry point for automatic purges
        // that failed earlier (spec §4.7). Each retry is audited on its own;
        // a failing one does not fail this request.
        crate::plugins::entity_data::retry_pending_purges(core.as_ref(), None).await;
        Ok(response_ok(None, None))
    })
    .await;
    audit.finish(&result).await;
    result
}

/// GET `/v2/sys/plugins/{name}/entity-data` — how many records each entity
/// holds under an entity-scoped plugin (features/self-accounts.md Phase 5,
/// Open question 2). **Counts only**: the handler lists keys, never reads a
/// value and never invokes the plugin, so no label, login, target or secret
/// can reach the administrator. 404 for a plugin that is not registered or
/// does not declare `storage_scope = "entity"`.
async fn sys_plugins_entity_data_get_handler(
    authz: Authorized<SysPluginEntityDataUsage>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let name = req.match_info().get("name").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        match crate::plugins::entity_data::entity_data_usage(core.as_ref(), &name).await? {
            Some(usage) => Ok(response_json_ok(None, usage)),
            None => Ok(response_error(
                StatusCode::NOT_FOUND,
                "plugin not found, or it does not keep per-user (entity-scoped) data",
            )),
        }
    })
    .await;
    audit.finish(&result).await;
    result
}

// ── Phase 5.2: publisher allowlist + accept_unsigned engine flag ──

#[derive(Debug, Deserialize)]
struct PublishersPutRequest {
    /// Map from publisher identifier → hex-encoded ML-DSA-65 public key.
    keys: std::collections::BTreeMap<String, String>,
}

async fn sys_plugins_publishers_get_handler(
    authz: Authorized<SysPluginPublishersRead>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);

    let result: Result<HttpResponse, HttpError> = (async move {
        let allow = crate::plugins::verifier::PublisherAllowlist::load(core.barrier().as_storage()).await?;
        let unsigned = crate::plugins::verifier::read_accept_unsigned(core.barrier().as_storage()).await?;
        Ok(response_json_ok(
            None,
            json!({
                "publishers": allow.keys,
                "accept_unsigned": unsigned,
            }),
        ))
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_plugins_publishers_put_handler(
    authz: Authorized<SysPluginPublishersWrite>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let body = authz.into_body();

    let result: Result<HttpResponse, HttpError> = (async move {
        let payload: PublishersPutRequest = serde_json::from_slice(&body).map_err(|_| RvError::ErrRequestInvalid)?;
        let allow = crate::plugins::verifier::PublisherAllowlist { keys: payload.keys };
        allow.save(core.barrier().as_storage()).await?;
        Ok(response_json_ok(None, json!({ "ok": true })))
    })
    .await;
    audit.finish(&result).await;
    result
}

#[derive(Debug, Deserialize)]
struct AcceptUnsignedPutRequest {
    accept_unsigned: bool,
}

async fn sys_plugins_accept_unsigned_put_handler(
    authz: Authorized<SysPluginAcceptUnsigned>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let body = authz.into_body();

    let result: Result<HttpResponse, HttpError> = (async move {
        let payload: AcceptUnsignedPutRequest =
            serde_json::from_slice(&body).map_err(|_| RvError::ErrRequestInvalid)?;
        crate::plugins::verifier::write_accept_unsigned(core.barrier().as_storage(), payload.accept_unsigned).await?;
        if payload.accept_unsigned {
            log::warn!("sys/plugins/accept_unsigned set to true — unsigned plugins will load (development mode)");
        }
        Ok(response_json_ok(None, json!({ "accept_unsigned": payload.accept_unsigned })))
    })
    .await;
    audit.finish(&result).await;
    result
}

// ── Plugin Extensibility v1: surface + assets ────────────────────────

async fn sys_plugins_surface_get_handler(
    authz: Authorized<SysPluginSurface>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let name = req.match_info().get("name").unwrap_or("").to_string();
    let if_none_match =
        req.headers().get("If-None-Match").and_then(|v| v.to_str().ok()).map(|s| s.trim_matches('"').to_string());

    let result: Result<HttpResponse, HttpError> = (async move {
        let catalog = crate::plugins::PluginCatalog::new();
        match catalog.read_active_surface(core.barrier().as_storage(), &name).await? {
            None => Ok(response_error(StatusCode::NOT_FOUND, "no surface for this plugin")),
            Some((manifest, bytes)) => {
                // Hash is already verified by `read_active_surface`;
                // use the stored `surface.sha256` directly so we
                // don't re-hash on every fetch.
                let etag = manifest.surface.as_ref().map(|s| s.sha256.clone()).unwrap_or_default();
                if if_none_match.as_deref() == Some(etag.as_str()) {
                    return Ok(HttpResponse::NotModified().insert_header(("ETag", format!("\"{etag}\""))).finish());
                }
                let parsed: bv_plugin_surface::SurfaceManifest =
                    serde_json::from_slice(&bytes).map_err(|_| RvError::ErrRequestInvalid)?;
                Ok(HttpResponse::Ok()
                    .insert_header(("ETag", format!("\"{etag}\"")))
                    .insert_header(("Cache-Control", "no-cache"))
                    .json(json!({
                        "data": {
                            "plugin": manifest.name,
                            "version": manifest.version,
                            "etag": etag,
                            "surface": parsed,
                        }
                    })))
            }
        }
    })
    .await;
    audit.finish(&result).await;
    result
}

/// GET `/v2/sys/cache/version` — change epochs for the mounts the caller
/// names, with an optional long-poll.
///
/// Modeled on `sys_plugins_active_surfaces_handler` below, which is the
/// existing ETag + `If-None-Match` + `?watch=1` channel in this file: same
/// shape, already proven through `bv-client` and whatever proxy sits in front
/// of it. The difference is the wakeup — this one waits on a
/// `tokio::sync::Notify` that the request path fires, so an invalidation
/// reaches a waiting client immediately instead of within a poll interval.
///
/// Needs its own shim because every `/v1|v2/sys` path does: the scope 404s an
/// unshimmed sys route before it reaches the logical catch-all. It also lifts
/// the query string, since the allowlist lift that `logical_routes` performs
/// does not run here.
///
/// Authorization, topic filtering and the refusal to enumerate all live in
/// the logical handler (`handle_cache_version`); this shim adds only the
/// waiting and the caching headers. The long-poll re-runs the *whole* logical
/// request after a wakeup, so the caller's capabilities are re-evaluated
/// rather than trusted from before the wait.
async fn sys_cache_version_handler(req: HttpRequest, core: web::Data<Arc<Core>>) -> Result<HttpResponse, HttpError> {
    let query = req.query_string().to_string();
    let watch_requested = query.split('&').any(|kv| matches!(kv, "watch=1" | "watch=true"));
    let if_none_match =
        req.headers().get("If-None-Match").and_then(|v| v.to_str().ok()).map(|s| s.trim_matches('"').to_string());

    let dispatch = |req: &HttpRequest| {
        let mut r = request_auth(req);
        r.path = "sys/cache/version".to_string();
        r.operation = Operation::Read;
        r.data = crate::logical::parse_query_allowlist(&query);
        copy_namespace_header(req, &mut r);
        r
    };

    // The ETag is the registry's aggregate version: one comparison answers
    // "has anything at all changed?", which is what makes the wait cheap.
    let etag_of = |core: &Core| core.change_epochs.version().to_string();

    // Dispatch — and therefore authorize — *before* any short-circuit.
    //
    // Answering a bare `304` off the ETag alone would be cheaper, and wrong:
    // this route is reachable without a usable token, so an unauthenticated
    // caller comparing `If-None-Match` values would learn the vault's global
    // write counter by binary search, without ever being authorized. Every
    // exit from this handler now sits behind a real request.
    let mut r = dispatch(&req);
    let mut rendered = handle_request(core.clone(), &mut r).await?;
    let mut etag = etag_of(&core);

    if watch_requested && if_none_match.as_deref() == Some(etag.as_str()) {
        // 25 s ceiling, leaving 5 s of slack before `bv-client`'s default 30 s
        // `timeout_global` fires — the same budget the plugin-surface watcher
        // uses. A timeout is a 304, not an error: the client re-polls.
        let changed = core
            .change_epochs
            .wait_for_change(etag.parse::<u64>().unwrap_or(0), std::time::Duration::from_secs(25))
            .await;
        if !changed {
            return Ok(HttpResponse::NotModified().insert_header(("ETag", format!("\"{etag}\""))).finish());
        }
        // Re-run the whole request rather than patching the body we already
        // have: the caller's capabilities are re-evaluated after the wait
        // instead of being trusted from before it, which matters when a
        // policy or token changed during those 25 seconds.
        let mut r = dispatch(&req);
        rendered = handle_request(core.clone(), &mut r).await?;
        etag = etag_of(&core);
    }

    if if_none_match.as_deref() == Some(etag.as_str()) {
        return Ok(HttpResponse::NotModified().insert_header(("ETag", format!("\"{etag}\""))).finish());
    }
    Ok(add_etag(rendered, &etag))
}

/// Attach `ETag` / `Cache-Control` to an already-rendered response.
///
/// Mutates the existing response's headers rather than rebuilding it: the
/// body is an opaque `BoxBody` by this point, and copying it into a new
/// response would mean either buffering it or re-streaming it for no reason.
fn add_etag(mut resp: HttpResponse, etag: &str) -> HttpResponse {
    let headers = resp.headers_mut();
    if let Ok(v) = header::HeaderValue::from_str(&format!("\"{etag}\"")) {
        headers.insert(header::ETAG, v);
    }
    headers.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-cache"));
    resp
}

async fn sys_plugins_active_surfaces_handler(
    authz: Authorized<SysPluginActiveSurfaces>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let if_none_match =
        req.headers().get("If-None-Match").and_then(|v| v.to_str().ok()).map(|s| s.trim_matches('"').to_string());

    // Plugin Extensibility v1 / Phase 5: `?watch=1` upgrades the
    // request to a long-poll. The handler keeps recomputing the
    // aggregated bundle every ~2 s; as soon as the ETag differs from
    // the operator-supplied `If-None-Match` (or after a 30 s timeout)
    // it returns. Cheaper than SSE/WS — fits the existing actix-web
    // plumbing — and a missed wakeup just means the GUI re-polls on
    // the next tick.
    let query = req.query_string();
    let watch_requested = query.split('&').any(|kv| matches!(kv, "watch=1" | "watch=true"));

    let result: Result<HttpResponse, HttpError> = (async move {
        let catalog = crate::plugins::PluginCatalog::new();
        let mounts_router = plugin_surface_mount_router(&req, &core).await?;
        let mounts = active_plugin_mounts(&mounts_router)?;
        let mut bundle = catalog
            .aggregated_active_surfaces(core.barrier().as_storage(), |plugin| mounts.get(plugin).cloned())
            .await?;

        if watch_requested && if_none_match.as_deref() == Some(bundle.etag.as_str()) {
            // Long-poll loop. 25 s ceiling (leaves 5 s of slack
            // before the bv-client default 30 s `timeout_global`
            // fires), 2 s polling cadence. Deliberately conservative:
            // no Notify-channel wakeup wired on activate/delete yet,
            // so the worst case is a ~2 s lag between activation and
            // the GUI re-rendering.
            let started = std::time::Instant::now();
            let max_wait = std::time::Duration::from_secs(25);
            let poll_interval = std::time::Duration::from_millis(2000);
            while started.elapsed() < max_wait {
                tokio::time::sleep(poll_interval).await;
                let mounts = active_plugin_mounts(&mounts_router)?;
                let next = catalog
                    .aggregated_active_surfaces(core.barrier().as_storage(), |plugin| mounts.get(plugin).cloned())
                    .await?;
                if next.etag != bundle.etag {
                    bundle = next;
                    break;
                }
            }
        }

        if if_none_match.as_deref() == Some(bundle.etag.as_str()) {
            return Ok(HttpResponse::NotModified().insert_header(("ETag", format!("\"{}\"", bundle.etag))).finish());
        }
        Ok(HttpResponse::Ok()
            .insert_header(("ETag", format!("\"{}\"", bundle.etag)))
            .insert_header(("Cache-Control", "no-cache"))
            .json(json!({ "data": bundle })))
    })
    .await;
    audit.finish(&result).await;
    result
}

/// Resolve the mount table selected by the request's namespace header.
///
/// Plugin registrations and their surface manifests are deployment-wide, but
/// plugin engine mounts are namespace-local. Falling back to the root mount
/// table for an unknown child namespace would expose the wrong binding path,
/// so any explicit namespace must resolve successfully.
async fn plugin_surface_mount_router(req: &HttpRequest, core: &Core) -> Result<Arc<MountsRouter>, RvError> {
    let Some(raw_header) = req.headers().get("x-bastionvault-namespace") else {
        return Ok(core.mounts_router());
    };
    let raw = raw_header
        .to_str()
        .map_err(|_| RvError::ErrResponseStatus(400, "X-BastionVault-Namespace must be valid UTF-8".to_string()))?
        .trim();
    if raw.is_empty() {
        return Ok(core.mounts_router());
    }

    let namespaces = core.namespaces().ok_or_else(|| {
        RvError::ErrResponseStatus(404, format!("namespace support is unavailable; cannot resolve {raw:?}"))
    })?;
    let namespace = namespaces
        .resolve(raw)
        .await?
        .ok_or_else(|| RvError::ErrResponseStatus(404, format!("no such namespace: {raw:?}")))?;
    namespaces.ensure_router(&namespace.uuid, &namespace.path).await
}

/// Read one unambiguous mount path per active plugin from a namespace router.
/// A plugin mounted more than once is deliberately omitted: a surface binding
/// has only one `{mount}` slot, so selecting either instance would be an
/// implicit and potentially cross-tenant choice.
fn active_plugin_mounts(router: &MountsRouter) -> Result<HashMap<String, String>, RvError> {
    let entries = router.mounts.entries.read()?;
    let mut paths = Vec::with_capacity(entries.len());
    for entry in entries.values() {
        let entry = entry.read()?;
        paths.push((entry.logical_type.clone(), entry.path.clone()));
    }
    Ok(plugin_surface_mount_map(paths.iter().map(|(logical_type, path)| (logical_type.as_str(), path.as_str()))))
}

fn plugin_surface_mount_map<'a>(entries: impl IntoIterator<Item = (&'a str, &'a str)>) -> HashMap<String, String> {
    let mut mounts = HashMap::new();
    let mut ambiguous = HashSet::new();
    for (logical_type, path) in entries {
        let Some(plugin) = logical_type.strip_prefix("plugin:") else {
            continue;
        };
        if ambiguous.contains(plugin) {
            continue;
        }
        if mounts.insert(plugin.to_string(), path.to_string()).is_some() {
            mounts.remove(plugin);
            ambiguous.insert(plugin.to_string());
        }
    }
    mounts
}

async fn sys_plugins_asset_get_handler(
    authz: Authorized<SysPluginAsset>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let name = req.match_info().get("name").unwrap_or("").to_string();
    let version = req.match_info().get("version").unwrap_or("").to_string();
    let sha256 = req.match_info().get("sha256").unwrap_or("").to_string();
    // Defence-in-depth: the regex on the route already constrains
    // shape, but reject anything that isn't lowercase hex of length
    // 64 here too.
    let valid_hash = sha256.len() == 64 && sha256.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase());

    let result: Result<HttpResponse, HttpError> = (async move {
        if !valid_hash {
            return Ok(response_error(StatusCode::BAD_REQUEST, "asset sha256 must be 64 lowercase hex chars"));
        }
        let catalog = crate::plugins::PluginCatalog::new();
        match catalog.read_asset(core.barrier().as_storage(), &name, &version, &sha256).await? {
            None => Ok(response_error(StatusCode::NOT_FOUND, "asset not found")),
            Some(bytes) => Ok(HttpResponse::Ok()
                .content_type("application/octet-stream")
                .insert_header(("ETag", format!("\"{sha256}\"")))
                .insert_header(("Cache-Control", "public, max-age=31536000, immutable"))
                .body(bytes)),
        }
    })
    .await;
    audit.finish(&result).await;
    result
}

// ── Phase 5.7: list quarantined plugins (recovery aid) ──

async fn sys_plugins_quarantine_list_handler(
    authz: Authorized<SysPluginQuarantine>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);

    let result: Result<HttpResponse, HttpError> = (async move {
        let names = crate::plugins::quarantine::list(core.barrier().as_storage()).await?;
        let mut entries = serde_json::Map::new();
        for name in names {
            if let Some(rec) = crate::plugins::quarantine::lookup(core.barrier().as_storage(), &name).await? {
                entries.insert(name, serde_json::to_value(rec).unwrap_or(serde_json::Value::Null));
            }
        }
        Ok(response_json_ok(None, json!({ "quarantined": entries })))
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_plugins_invoke_handler(
    authz: Authorized<SysPluginInvoke>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let body = authz.into_body();
    let name = req.match_info().get("name").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        use base64::Engine;
        let payload: PluginInvokeRequest = if body.is_empty() {
            PluginInvokeRequest { input_b64: String::new(), fuel: None }
        } else {
            serde_json::from_slice(&body).map_err(|_| RvError::ErrRequestInvalid)?
        };
        let input = base64::engine::general_purpose::STANDARD
            .decode(payload.input_b64.as_bytes())
            .map_err(|_| RvError::ErrRequestInvalid)?;

        let catalog = crate::plugins::PluginCatalog::new();
        let record = match catalog.get(core.barrier().as_storage(), &name).await? {
            Some(r) => r,
            None => return Ok(response_error(StatusCode::NOT_FOUND, "plugin not found")),
        };

        // Load operator-supplied config (if any) before invoking — both
        // runtimes accept a config map and expose it to the plugin via
        // `bv.config_get`.
        let core_arc: Arc<Core> = Arc::clone(&*core);
        let config_store = crate::plugins::ConfigStore::new();
        let config = config_store.get(core_arc.barrier.as_storage(), &record.manifest.name).await.unwrap_or_default();

        // Dispatch by manifest.runtime: WASM stays in the wasmtime sandbox,
        // Process spawns a subprocess and mediates host calls over JSON-RPC
        // on stdio. The output shape is identical regardless of runtime.
        // Runtime-level failures (subprocess spawn/exec, temp-file write,
        // timeouts, WASM traps) are distinct from the plugin reporting a
        // structured error via its response envelope. Surface the real
        // message to the caller instead of collapsing it to a generic
        // "Request is invalid." — the embedded GUI path already returns the
        // underlying string, and operators need it to diagnose e.g. a
        // `noexec` temp dir blocking a process-runtime plugin. Still logged
        // server-side at warn for the audit/ops trail.
        let output = match record.manifest.runtime {
            crate::plugins::RuntimeKind::Wasm => {
                let fuel = payload
                    .fuel
                    .unwrap_or(crate::plugins::DEFAULT_FUEL)
                    .min(crate::plugins::DEFAULT_FUEL.saturating_mul(10));
                let runtime = crate::plugins::WasmRuntime::with_budgets(fuel, crate::plugins::DEFAULT_MEMORY_BYTES)
                    .map_err(|_| RvError::ErrUnknown)?;
                match runtime.invoke_with_config(&record.manifest, &record.binary, &input, Some(core_arc), config).await
                {
                    Ok(o) => o,
                    Err(e) => {
                        log::warn!("plugin {} wasm invoke failed: {e}", record.manifest.name);
                        return Ok(response_error(StatusCode::BAD_GATEWAY, &format!("plugin invoke failed: {e}")));
                    }
                }
            }
            crate::plugins::RuntimeKind::Process => {
                let runtime = crate::plugins::ProcessRuntime::new();
                match runtime.invoke_with_config(&record.manifest, &record.binary, &input, Some(core_arc), config).await
                {
                    Ok(o) => o,
                    Err(e) => {
                        log::warn!("plugin {} process invoke failed: {e}", record.manifest.name);
                        return Ok(response_error(StatusCode::BAD_GATEWAY, &format!("plugin invoke failed: {e}")));
                    }
                }
            }
        };

        let (status, plugin_status) = match output.outcome {
            crate::plugins::InvokeOutcome::Success => ("success", 0),
            crate::plugins::InvokeOutcome::PluginError(s) => ("plugin_error", s),
        };
        Ok(response_json_ok(
            None,
            json!({
                "status": status,
                "plugin_status_code": plugin_status,
                "fuel_consumed": output.fuel_consumed,
                "response_b64": base64::engine::general_purpose::STANDARD.encode(&output.response),
            }),
        ))
    })
    .await;
    audit.finish(&result).await;
    result
}

// ── Scheduled exports ─────────────────────────────────────────────────────
//
// CRUD over `core/scheduled_exports/schedules/*` plus run history. The
// scheduler tick loop is owned by `Core::post_unseal` (see
// `scheduled_exports::runner::start_scheduler`); these endpoints are the
// management surface. See `features/scheduled-exports.md`.

sys_route! {
    /// `GET /v{1,2}/sys/scheduled-exports` — every schedule.
    SysScheduledExportsList { op: List, path: "sys/scheduled-exports", body: NoBody, denial: Recorded }
    /// `POST /v{1,2}/sys/scheduled-exports` — create a schedule.
    SysScheduledExportCreate { op: Write, path: "sys/scheduled-exports/create", body: WithBody, denial: Recorded }
    /// `GET /v{1,2}/sys/scheduled-exports/{id}`.
    SysScheduledExportRead { op: Read, path: "sys/scheduled-exports/{id}", body: NoBody, denial: Recorded }
    /// `PUT|POST /v{1,2}/sys/scheduled-exports/{id}`.
    SysScheduledExportUpdate { op: Write, path: "sys/scheduled-exports/{id}", body: WithBody, denial: Recorded }
    /// `DELETE /v{1,2}/sys/scheduled-exports/{id}`.
    SysScheduledExportDelete { op: Delete, path: "sys/scheduled-exports/{id}", body: NoBody, denial: Recorded }
    /// `GET /v{1,2}/sys/scheduled-exports/{id}/runs` — run history.
    SysScheduledExportRuns { op: List, path: "sys/scheduled-exports/{id}/runs", body: NoBody, denial: Recorded }
    /// `POST /v{1,2}/sys/scheduled-exports/{id}/run-now`.
    SysScheduledExportRunNow { op: Write, path: "sys/scheduled-exports/{id}/run-now", body: NoBody, denial: Recorded }
    /// `GET /v{1,2}/sys/scheduled-exports/{id}/backups` — backups cluster-wide.
    SysScheduledExportBackups { op: List, path: "sys/scheduled-exports/{id}/backups", body: NoBody, denial: Recorded }
    /// `GET /v{1,2}/sys/scheduled-exports/{id}/backups/{filename}/fetch`.
    SysScheduledExportBackupFetch { op: Read, path: "sys/scheduled-exports/{id}/backups/{filename}/fetch", body: NoBody, denial: Recorded }
    /// `POST /v{1,2}/sys/scheduled-exports/{id}/restore`.
    SysScheduledExportRestore { op: Write, path: "sys/scheduled-exports/{id}/restore", body: WithBody, denial: Recorded }
}

async fn sys_scheduled_exports_list_handler(
    authz: Authorized<SysScheduledExportsList>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);

    let result: Result<HttpResponse, HttpError> = (async move {
        let store = crate::scheduled_exports::ScheduleStore::new();
        let list = store.list(core.barrier().as_storage()).await?;
        Ok(response_json_ok(None, json!({ "schedules": list })))
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_scheduled_exports_create_handler(
    authz: Authorized<SysScheduledExportCreate>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let body = authz.into_body();

    let result: Result<HttpResponse, HttpError> = (async move {
        let input: crate::scheduled_exports::ScheduleInput =
            serde_json::from_slice(&body).map_err(|_| RvError::ErrRequestInvalid)?;

        use std::str::FromStr;
        cron::Schedule::from_str(&input.cron).map_err(|_| RvError::ErrRequestInvalid)?;
        if let Err(msg) = input.destination.validate() {
            return Ok(response_error(StatusCode::BAD_REQUEST, &msg));
        }

        let id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().to_rfc3339();
        let sched = crate::scheduled_exports::Schedule {
            id: id.clone(),
            name: input.name,
            cron: input.cron,
            format: input.format,
            scope: input.scope,
            destination: input.destination,
            password_ref: input.password_ref,
            allow_plaintext: input.allow_plaintext,
            comment: input.comment,
            created_at: now.clone(),
            updated_at: now,
            enabled: input.enabled,
        };
        let store = crate::scheduled_exports::ScheduleStore::new();
        store.put(core.barrier().as_storage(), &sched).await?;
        Ok(response_json_ok(None, json!({ "schedule": sched })))
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_scheduled_exports_get_handler(
    authz: Authorized<SysScheduledExportRead>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let id = req.match_info().get("id").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let store = crate::scheduled_exports::ScheduleStore::new();
        let sched = store.get(core.barrier().as_storage(), &id).await?;
        match sched {
            Some(s) => Ok(response_json_ok(None, json!({ "schedule": s }))),
            None => Ok(response_error(StatusCode::NOT_FOUND, "schedule not found")),
        }
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_scheduled_exports_update_handler(
    authz: Authorized<SysScheduledExportUpdate>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let body = authz.into_body();
    let id = req.match_info().get("id").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let input: crate::scheduled_exports::ScheduleInput =
            serde_json::from_slice(&body).map_err(|_| RvError::ErrRequestInvalid)?;

        use std::str::FromStr;
        cron::Schedule::from_str(&input.cron).map_err(|_| RvError::ErrRequestInvalid)?;
        if let Err(msg) = input.destination.validate() {
            return Ok(response_error(StatusCode::BAD_REQUEST, &msg));
        }

        let store = crate::scheduled_exports::ScheduleStore::new();
        let existing = store.get(core.barrier().as_storage(), &id).await?;
        let existing = match existing {
            Some(s) => s,
            None => return Ok(response_error(StatusCode::NOT_FOUND, "schedule not found")),
        };
        let sched = crate::scheduled_exports::Schedule {
            id: existing.id,
            name: input.name,
            cron: input.cron,
            format: input.format,
            scope: input.scope,
            destination: input.destination,
            password_ref: input.password_ref,
            allow_plaintext: input.allow_plaintext,
            comment: input.comment,
            created_at: existing.created_at,
            updated_at: chrono::Utc::now().to_rfc3339(),
            enabled: input.enabled,
        };
        store.put(core.barrier().as_storage(), &sched).await?;
        Ok(response_json_ok(None, json!({ "schedule": sched })))
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_scheduled_exports_delete_handler(
    authz: Authorized<SysScheduledExportDelete>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let id = req.match_info().get("id").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let store = crate::scheduled_exports::ScheduleStore::new();
        store.delete(core.barrier().as_storage(), &id).await?;
        Ok(response_ok(None, None))
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_scheduled_exports_runs_handler(
    authz: Authorized<SysScheduledExportRuns>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let id = req.match_info().get("id").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let store = crate::scheduled_exports::ScheduleStore::new();
        let runs = store.list_runs(core.barrier().as_storage(), &id).await?;
        Ok(response_json_ok(None, json!({ "runs": runs })))
    })
    .await;
    audit.finish(&result).await;
    result
}

/// Trigger an immediate one-off run, separate from the cron cadence.
/// Useful for "test my schedule" workflows in the GUI.
async fn sys_scheduled_exports_run_now_handler(
    authz: Authorized<SysScheduledExportRunNow>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let id = req.match_info().get("id").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let store = crate::scheduled_exports::ScheduleStore::new();
        let sched = store.get(core.barrier().as_storage(), &id).await?.ok_or_else(|| RvError::ErrRequestInvalid)?;

        let core_arc = core.get_ref().clone();
        let outcome = crate::scheduled_exports::runner::run_once(&core_arc, &sched).await;
        let record = match outcome {
            Ok((bytes, dest)) => crate::scheduled_exports::RunRecord {
                schedule_id: sched.id.clone(),
                run_at: chrono::Utc::now().to_rfc3339(),
                status: crate::scheduled_exports::RunStatus::Success,
                bytes_written: bytes,
                destination: dest,
                error: None,
            },
            Err(e) => crate::scheduled_exports::RunRecord {
                schedule_id: sched.id.clone(),
                run_at: chrono::Utc::now().to_rfc3339(),
                status: crate::scheduled_exports::RunStatus::Failed,
                bytes_written: 0,
                destination: sched.destination.clone(),
                error: Some(format!("{e}")),
            },
        };
        let _ = store.append_run(core.barrier().as_storage(), &record).await;
        Ok(response_json_ok(None, json!({ "run": record })))
    })
    .await;
    audit.finish(&result).await;
    result
}

// ── Scheduled export backups: discovery + restore ─────────────────────────
//
// The cron runner writes `{schedule_id}-{timestamp}.{bvx|json}` files into the
// schedule's local destination directory on the *server* host. These endpoints
// let a remote GUI enumerate those files and restore one of them — both the
// filesystem read and the import write happen entirely on the server, so a
// remote operator never has to pull the (potentially full-vault) backup down
// to the client and post it back. The GUI's embedded mode does the same work
// in-process; this is the HTTP surface for the remote path.
//
// On a cluster the file is only ever on the node that fired the run (every
// node runs the scheduler, but they share one set of run records, so a cron
// instant is claimed by whichever node reaches it first). Listing therefore
// merges the Raft-replicated backup catalog with this node's directory scan,
// and a restore of a file another node holds fetches the bytes from that node
// — see `crate::scheduled_exports::catalog`.

/// Map a backup file name's extension to a known export format, or `None` for
/// files that are not backups we recognise.
fn backup_format_of(name: &str) -> Option<&'static str> {
    crate::scheduled_exports::catalog::format_of(name)
}

/// Pull a backup's bytes from the node that holds it.
///
/// Runs against the peer's own `/backups/{filename}/fetch` endpoint, carrying
/// the caller's token — tokens live in replicated storage, so the operator's
/// own authority is what authorises the read on the far side; this node never
/// holds a standing cluster credential. The blocking `ureq` call is moved off
/// the actix worker.
async fn fetch_backup_from_node(
    api_addr: &str,
    schedule_id: &str,
    filename: &str,
    token: &str,
    expected_sha256: Option<&str>,
) -> Result<Vec<u8>, String> {
    let url = format!(
        "{}/v1/sys/scheduled-exports/{}/backups/{}/fetch",
        api_addr.trim_end_matches('/'),
        schedule_id,
        filename
    );
    let token = token.to_string();
    let expected = expected_sha256.map(|s| s.to_string());
    let url_for_err = url.clone();

    let body = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        let mut tls = ureq::tls::TlsConfig::builder();
        // A private-CA / self-signed cluster pins the published certificate;
        // everything else verifies against the platform trust store (which is
        // what carries a corporate CA), never ureq's Mozilla-only default.
        if let Some(ca_path) = crate::server_info::peer_ca_file() {
            match std::fs::read(ca_path) {
                Ok(pem) => {
                    let roots: Vec<ureq::tls::Certificate<'static>> = ureq::tls::parse_pem(&pem)
                        .filter_map(|item| match item {
                            Ok(ureq::tls::PemItem::Certificate(cert)) => Some(cert),
                            _ => None,
                        })
                        .collect();
                    if !roots.is_empty() {
                        tls = tls.root_certs(ureq::tls::RootCerts::new_with_certs(&roots));
                    }
                }
                Err(e) => log::warn!("scheduled-exports: cannot read peer CA {ca_path}: {e}"),
            }
        } else {
            tls = tls.root_certs(ureq::tls::RootCerts::PlatformVerifier);
        }

        let agent =
            ureq::Agent::config_builder().http_status_as_error(false).tls_config(tls.build()).build().new_agent();

        let resp = agent.get(&url).header(crate::VAULT_AUTH_HEADER_NAME, &token).call().map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        let text = resp.into_body().read_to_string().map_err(|e| format!("cannot read peer response: {e}"))?;
        if !(200..300).contains(&status) {
            return Err(format!("peer returned HTTP {status}: {text}"));
        }

        let parsed: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| format!("peer sent invalid JSON: {e}"))?;
        // The peer answers with `response_json_ok`, so the fields are at the
        // top level; tolerate a `data`-wrapped body too in case the request
        // traversed something that re-wraps it.
        let b64 = parsed
            .get("file_b64")
            .or_else(|| parsed.get("data").and_then(|d| d.get("file_b64")))
            .and_then(|v| v.as_str())
            .ok_or_else(|| "peer response has no file_b64".to_string())?;
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| format!("peer sent undecodable base64: {e}"))?;

        // The catalog's hash is replicated Raft state, so verifying against it
        // means a tampered or truncated transfer cannot reach the importer.
        if let Some(expected) = expected {
            let got = crate::scheduled_exports::catalog::sha256_hex(&bytes);
            if got != expected {
                return Err(format!("checksum mismatch on fetched backup (expected {expected}, got {got})"));
            }
        }
        Ok(bytes)
    })
    .await
    .map_err(|e| format!("peer fetch task failed: {e}"))?;

    body.map_err(|e| format!("fetch from {url_for_err} failed: {e}"))
}

/// Reject anything that is not a bare file name within the destination
/// directory — path separators or `..` components would escape the configured
/// backup directory.
fn valid_backup_filename(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && !name.contains('\\') && !name.contains("..")
}

/// `GET /v1/sys/scheduled-exports/{id}/backups` — every backup the schedule
/// has produced **anywhere in the cluster**, newest first.
///
/// The Raft-replicated catalog is merged with a scan of this node's
/// destination directory, so each entry carries the node that holds it plus
/// `local` (restorable here without a fetch) and `present` (our own record
/// whose file has since vanished). Files with no catalog record — pre-catalog
/// runs, or an operator's manual copy — are still listed from the local scan.
async fn sys_scheduled_exports_backups_list_handler(
    authz: Authorized<SysScheduledExportBackups>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let id = req.match_info().get("id").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        let store = crate::scheduled_exports::ScheduleStore::new();
        let sched = match store.get(core.barrier().as_storage(), &id).await? {
            Some(s) => s,
            None => return Ok(response_error(StatusCode::NOT_FOUND, "schedule not found")),
        };

        let local_node = crate::scheduled_exports::local_node(core.get_ref());
        let (dir, files) =
            crate::scheduled_exports::list_backups(core.barrier().as_storage(), &sched, &local_node).await?;

        Ok(response_json_ok(None, json!({ "dir": dir, "files": files, "node": local_node })))
    })
    .await;
    audit.finish(&result).await;
    result
}

/// `GET /v1/sys/scheduled-exports/{id}/backups/{filename}/fetch` — return one
/// backup file this node holds, base64-encoded.
///
/// This is the peer side of a cross-node restore: the node the operator is
/// connected to calls it on the node that owns the file. It is deliberately
/// local-only — it never forwards — so a stale catalog record cannot set up a
/// fetch loop between nodes. Operators can call it directly too; it is
/// ordinary authenticated `sys` surface, audited like the rest.
async fn sys_scheduled_exports_backup_fetch_handler(
    authz: Authorized<SysScheduledExportBackupFetch>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let id = req.match_info().get("id").unwrap_or("").to_string();
    let filename = req.match_info().get("filename").unwrap_or("").to_string();

    let result: Result<HttpResponse, HttpError> = (async move {
        if !valid_backup_filename(&filename) {
            return Ok(response_error(StatusCode::BAD_REQUEST, "invalid backup file name"));
        }
        if backup_format_of(&filename).is_none() {
            return Ok(response_error(StatusCode::BAD_REQUEST, "backup file must be a .bvx or .json file"));
        }

        let store = crate::scheduled_exports::ScheduleStore::new();
        let sched = match store.get(core.barrier().as_storage(), &id).await? {
            Some(s) => s,
            None => return Ok(response_error(StatusCode::NOT_FOUND, "schedule not found")),
        };
        let crate::scheduled_exports::DestinationKind::LocalPath { path: dir } = &sched.destination;
        let path = std::path::Path::new(dir).join(&filename);

        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(response_error(StatusCode::NOT_FOUND, "backup file not found on this node"));
            }
            Err(e) => {
                return Ok(response_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("cannot read backup file: {e}")))
            }
        };

        use base64::Engine;
        let sha256 = crate::scheduled_exports::catalog::sha256_hex(&bytes);
        let file_b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        Ok(response_json_ok(
            None,
            json!({
                "filename": filename,
                "size_bytes": bytes.len(),
                "sha256": sha256,
                "file_b64": file_b64,
                "node": crate::scheduled_exports::local_node(core.get_ref()),
            }),
        ))
    })
    .await;
    audit.finish(&result).await;
    result
}

#[derive(Debug, Deserialize)]
struct ScheduledExportRestoreRequest {
    filename: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    allow_plaintext: bool,
    #[serde(default)]
    conflict_policy: crate::exchange::ConflictPolicy,
    /// When true, classify the document against the vault but write nothing —
    /// powers the GUI's "Preview" button.
    #[serde(default)]
    dry_run: bool,
}

/// `POST /v1/sys/scheduled-exports/{id}/restore` — read one backup file off
/// the server's disk and import it back into the vault. With `dry_run: true`
/// it classifies without writing (preview); otherwise it applies under the
/// supplied conflict policy.
async fn sys_scheduled_exports_restore_handler(
    authz: Authorized<SysScheduledExportRestore>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let body = authz.into_body();
    let id = req.match_info().get("id").unwrap_or("").to_string();
    // The caller's own token is what authorises a cross-node fetch on the far
    // side, so capture it before the request is moved out of scope.
    let caller_token = crate::get_token_from_req(&req).unwrap_or_default();

    let result: Result<HttpResponse, HttpError> = (async move {
        let mut payload: ScheduledExportRestoreRequest =
            serde_json::from_slice(&body).map_err(|_| RvError::ErrRequestInvalid)?;

        if !valid_backup_filename(&payload.filename) {
            return Ok(response_error(StatusCode::BAD_REQUEST, "invalid backup file name"));
        }
        let format = match backup_format_of(&payload.filename) {
            Some(f) => f,
            None => return Ok(response_error(StatusCode::BAD_REQUEST, "backup file must be a .bvx or .json file")),
        };

        let store = crate::scheduled_exports::ScheduleStore::new();
        let sched = match store.get(core.barrier().as_storage(), &id).await? {
            Some(s) => s,
            None => return Ok(response_error(StatusCode::NOT_FOUND, "schedule not found")),
        };
        let crate::scheduled_exports::DestinationKind::LocalPath { path: dir } = &sched.destination;
        let path = std::path::Path::new(dir).join(&payload.filename);

        let file_bytes = match std::fs::read(&path) {
            Ok(b) => b,
            // Not on this node. On a cluster that is the normal case for a
            // nightly backup — the run was claimed by whichever node reached
            // the cron instant first — so consult the replicated catalog and
            // pull the bytes from the node that recorded them instead of
            // failing the restore.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let record = crate::scheduled_exports::BackupCatalog::new()
                    .get(core.barrier().as_storage(), &id, &payload.filename)
                    .await?;
                let Some(record) = record else {
                    return Ok(response_error(
                        StatusCode::NOT_FOUND,
                        "backup file not found on this node and no catalog record says which node holds it",
                    ));
                };
                let Some(api_addr) = record.node.api_addr.clone() else {
                    return Ok(response_error(
                        StatusCode::CONFLICT,
                        &format!(
                            "backup lives on {} ({}:{}), which does not advertise an api_addr — \
                             set api_addr in that node's config, or run the restore against it",
                            record.node.label(),
                            record.dir,
                            record.filename
                        ),
                    ));
                };
                match fetch_backup_from_node(
                    &api_addr,
                    &id,
                    &payload.filename,
                    &caller_token,
                    Some(record.sha256.as_str()),
                )
                .await
                {
                    Ok(bytes) => {
                        log::info!(
                            "scheduled-exports: fetched {} ({} bytes) from {} for restore",
                            payload.filename,
                            bytes.len(),
                            record.node.label()
                        );
                        bytes
                    }
                    Err(err) => {
                        return Ok(response_error(
                            StatusCode::BAD_GATEWAY,
                            &format!("backup lives on {} and could not be fetched: {err}", record.node.label()),
                        ))
                    }
                }
            }
            Err(e) => {
                return Ok(response_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("cannot read backup file: {e}")))
            }
        };

        let document_bytes = match format {
            "bvx" => {
                let Some(password) = payload.password.as_deref() else {
                    return Ok(response_error(
                        StatusCode::BAD_REQUEST,
                        "a password is required to restore a .bvx backup",
                    ));
                };
                let decrypted = crate::exchange::decrypt_bvx(&file_bytes, password);
                if let Some(ref mut p) = payload.password {
                    p.zeroize();
                }
                match decrypted {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        return Ok(response_error(
                            StatusCode::BAD_REQUEST,
                            "cannot decrypt backup: wrong password, or the file is corrupted",
                        ))
                    }
                }
            }
            // "json"
            _ => {
                if !payload.allow_plaintext {
                    return Ok(response_error(
                        StatusCode::BAD_REQUEST,
                        "plaintext restore refused (set allow_plaintext: true to override)",
                    ));
                }
                file_bytes
            }
        };

        let document: crate::exchange::ExchangeDocument = match serde_json::from_slice(&document_bytes) {
            Ok(d) => d,
            Err(e) => {
                log::warn!("scheduled-exports: backup {} is not a valid export document: {e}", payload.filename);
                return Ok(response_error(
                    StatusCode::BAD_REQUEST,
                    &format!("backup content is not a valid export document: {e}"),
                ));
            }
        };
        if let Err(msg) = document.validate_schema_tag() {
            return Ok(response_error(StatusCode::BAD_REQUEST, &format!("backup rejected: {msg}")));
        }

        if payload.dry_run {
            let (new, identical, conflict, items, warnings) =
                classify_exchange_items(core.get_ref(), &document).await?;
            return Ok(response_json_ok(
                None,
                json!({
                    "dry_run": true,
                    "total": items.len() as u64,
                    "new": new,
                    "identical": identical,
                    "conflict": conflict,
                    "items": items,
                    "warnings": warnings,
                }),
            ));
        }

        let import =
            crate::exchange::import_all_namespaces(&core.get_ref().clone(), &document, payload.conflict_policy, false)
                .await?;

        Ok(response_json_ok(
            None,
            json!({
                "dry_run": false,
                "written": import.written,
                "unchanged": import.unchanged,
                "skipped": import.skipped,
                "renamed": import.renamed,
                "items": import.items,
                "warnings": import.warnings,
            }),
        ))
    })
    .await;
    audit.finish(&result).await;
    result
}

/// `POST /v1/sys/exchange/import` — single-shot import, kept for callers
/// (CLI scripts, automation pipelines) that don't want to round-trip a
/// preview token. The two-step flow above is the GUI default.
async fn sys_exchange_import_request_handler(
    authz: Authorized<SysExchangeImport>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let audit = SysAuditCtx::new(&authz, &req, &core);
    let caller = authz.auth().cloned();
    let namespace_header = exchange_namespace_header(&req);
    let body = authz.into_body();

    let result: Result<HttpResponse, HttpError> = (async move {
        let mut payload: ExchangeImportRequest =
            serde_json::from_slice(&body).map_err(|_| RvError::ErrRequestInvalid)?;

        let document_bytes = match payload.format.as_str() {
            "bvx" => {
                let password = payload.password.as_deref().ok_or(RvError::ErrRequestInvalid)?;
                let bytes = crate::exchange::decrypt_bvx(payload.file.as_bytes(), password)?;
                if let Some(ref mut p) = payload.password {
                    p.zeroize();
                }
                bytes
            }
            "json" => {
                if !payload.allow_plaintext {
                    return Ok(response_error(
                        StatusCode::BAD_REQUEST,
                        "plaintext import refused (set allow_plaintext: true to override)",
                    ));
                }
                payload.file.as_bytes().to_vec()
            }
            _ => {
                return Ok(response_error(StatusCode::BAD_REQUEST, "format must be \"bvx\" or \"json\""));
            }
        };

        let mut document: crate::exchange::ExchangeDocument =
            serde_json::from_slice(&document_bytes).map_err(|_| RvError::ErrRequestInvalid)?;
        let mut select_warnings = crate::exchange::retain_namespaces(&mut document, &payload.namespaces);
        select_warnings.extend(crate::exchange::retain_mounts(&mut document, &payload.mounts));
        let auth = caller.as_ref().ok_or(RvError::ErrPermissionDenied)?;
        crate::exchange::prepare_session_import(core.get_ref(), auth, namespace_header?.as_deref(), &mut document)
            .await?;

        let mut result =
            crate::exchange::import_all_namespaces(&core.get_ref().clone(), &document, payload.conflict_policy, false)
                .await?;
        result.warnings.splice(0..0, select_warnings);

        Ok(response_json_ok(
            None,
            json!({
                "written": result.written,
                "unchanged": result.unchanged,
                "skipped": result.skipped,
                "renamed": result.renamed,
                "items": result.items,
                "warnings": result.warnings,
            }),
        ))
    })
    .await;
    audit.finish(&result).await;
    result
}

async fn sys_import_request_handler(
    authz: Authorized<SysImport>,
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut body = authz.into_body();
    let mount = req.match_info().get("mount").unwrap_or("").to_string();
    let mount = if mount.ends_with('/') { mount } else { format!("{mount}/") };

    #[derive(serde::Deserialize)]
    struct ImportPayload {
        #[serde(default)]
        version: u32,
        #[serde(default)]
        entries: Vec<crate::backup::export::ExportEntry>,
        #[serde(default)]
        force: bool,
    }

    let payload: ImportPayload = serde_json::from_slice(&body)?;
    body.clear();

    let export_data = crate::backup::export::ExportData {
        version: payload.version.max(1),
        created_at: String::new(),
        mount: mount.clone(),
        prefix: String::new(),
        entries: payload.entries,
    };

    let result =
        crate::backup::import::import_secrets(core.barrier().as_storage(), &mount, &export_data, payload.force).await?;

    Ok(response_json_ok(
        None,
        serde_json::json!({
            "imported": result.imported,
            "skipped": result.skipped,
        }),
    ))
}

async fn sys_mcp_config_request_handler(
    req: HttpRequest,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/mcp/config".to_string();
    match *req.method() {
        crate::transport::http::Method::POST => {
            r.operation = Operation::Write;
            if !body.is_empty() {
                r.body = Some(serde_json::from_slice(&body)?);
                body.clear();
            }
        }
        _ => r.operation = Operation::Read,
    }
    handle_request(core, &mut r).await
}

async fn sys_mcp_apps_list_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/mcp/apps".to_string();
    r.operation = Operation::List;
    handle_request(core, &mut r).await
}

async fn sys_mcp_app_request_handler(
    req: HttpRequest,
    path: web::Path<String>,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = format!("sys/mcp/apps/{}", path.into_inner());
    match *req.method() {
        crate::transport::http::Method::POST => {
            r.operation = Operation::Write;
            if !body.is_empty() {
                r.body = Some(serde_json::from_slice(&body)?);
                body.clear();
            }
        }
        crate::transport::http::Method::DELETE => r.operation = Operation::Delete,
        _ => r.operation = Operation::Read,
    }
    handle_request(core, &mut r).await
}

async fn sys_mcp_app_waiver_request_handler(
    req: HttpRequest,
    path: web::Path<String>,
    mut body: web::Bytes,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = format!("sys/mcp/apps/{}/machine-waiver", path.into_inner());
    match *req.method() {
        crate::transport::http::Method::DELETE => r.operation = Operation::Delete,
        _ => {
            r.operation = Operation::Write;
            if !body.is_empty() {
                r.body = Some(serde_json::from_slice(&body)?);
                body.clear();
            }
        }
    }
    handle_request(core, &mut r).await
}

async fn sys_mcp_tokens_list_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/mcp/tokens".to_string();
    r.operation = Operation::List;
    handle_request(core, &mut r).await
}

async fn sys_mcp_token_delete_request_handler(
    req: HttpRequest,
    path: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = format!("sys/mcp/tokens/{}", path.into_inner());
    r.operation = Operation::Delete;
    handle_request(core, &mut r).await
}

/// LIST (or GET) `/v2/sys/mcp/transcripts` — the MCP session transcript ids,
/// newest first. Shim over the sudo-gated logical route.
async fn sys_mcp_transcripts_list_request_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/mcp/transcripts".to_string();
    r.operation = Operation::List;
    handle_request(core, &mut r).await
}

/// LIST (or GET) `/v2/sys/leases/revoke-failed` — leases whose secret backend
/// failed to revoke them (T62). Shim over the sudo-gated logical route;
/// deployment-wide, so no namespace header is forwarded.
async fn sys_leases_revoke_failed_list_handler(
    req: HttpRequest,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = "sys/leases/revoke-failed".to_string();
    r.operation = Operation::List;
    handle_request(core, &mut r).await
}

/// DELETE `/v2/sys/leases/revoke-failed/{lease_id}` — force-clear one
/// `revoke_failed` lease. Shim over the sudo-gated logical route, which
/// validates the id and refuses a lease that is not `revoke_failed`.
async fn sys_leases_revoke_failed_clear_handler(
    req: HttpRequest,
    path: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = format!("sys/leases/revoke-failed/{}", path.into_inner());
    r.operation = Operation::Delete;
    handle_request(core, &mut r).await
}

/// GET `/v2/sys/mcp/transcripts/{id}` — one MCP session transcript. Shim over
/// the sudo-gated logical route, which validates the id.
async fn sys_mcp_transcript_read_request_handler(
    req: HttpRequest,
    path: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = format!("sys/mcp/transcripts/{}", path.into_inner());
    r.operation = Operation::Read;
    handle_request(core, &mut r).await
}

async fn sys_mcp_pairing_delete_request_handler(
    req: HttpRequest,
    path: web::Path<String>,
    core: web::Data<Arc<Core>>,
) -> Result<HttpResponse, HttpError> {
    let mut r = request_auth(&req);
    r.path = format!("sys/mcp/pairings/{}", path.into_inner());
    r.operation = Operation::Delete;
    handle_request(core, &mut r).await
}

/// Register `/v1/sys` and `/v2/sys`, generated from the tables in
/// [`routes`]: a `sys` route exists if and only if it is listed there.
pub fn init_sys_service(cfg: &mut web::ServiceConfig) {
    crate::routes::register(cfg, crate::routes::SYS);
}

/// Body-size limit for the batch route when no `Config` extension is
/// present. Matches the documented default in `features/batch-operations.md`.
const fn default_batch_body_limit() -> usize {
    32 * 1024 * 1024
}

/// Body-size limit for `POST /v1/sys/plugins` (registration). Plugin
/// bundles routinely run a few MiB, so the actix default of 256 KiB
/// rejects most uploads mid-stream. 32 MiB matches the logical and
/// batch limits.
const fn default_plugin_register_body_limit() -> usize {
    32 * 1024 * 1024
}

/// Body-size limit for `POST /v1/sys/plugins/{name}/invoke`. Plugin
/// inputs are shipped as base64-encoded JSON; some plugins (notably
/// `xca-import`) receive multi-MiB blobs inline, so the actix 256 KiB
/// `web::Bytes` default would reset the connection mid-upload. 32 MiB
/// matches the register / logical / batch limits.
const fn default_plugin_invoke_body_limit() -> usize {
    32 * 1024 * 1024
}

/// Body-size limit for `POST /v1/sys/exchange/import` and `.../import/preview`.
/// The body is the whole `.bvx` envelope as a JSON string, so it scales with
/// the vault being restored; actix's 256 KiB default rejects any real export.
/// Matches the register / invoke / logical / batch limits.
const fn default_exchange_import_body_limit() -> usize {
    32 * 1024 * 1024
}

#[cfg(test)]
mod plugin_surface_mount_tests {
    use crate::transport::test::TestRequest;
    use serde_json::json;

    use super::{active_plugin_mounts, plugin_surface_mount_map, plugin_surface_mount_router};
    use crate::test_utils::TestHttpServer;

    #[test]
    fn plugin_surface_mounts_use_the_registered_plugin_path() {
        let mounts = plugin_surface_mount_map([
            ("kv", "secret/"),
            ("plugin:self-accounts", "my-accounts/"),
            ("plugin:totp", "one-time-passwords/"),
        ]);

        assert_eq!(mounts.get("self-accounts").map(String::as_str), Some("my-accounts/"));
        assert_eq!(mounts.get("totp").map(String::as_str), Some("one-time-passwords/"));
        assert!(!mounts.contains_key("kv"));
    }

    #[test]
    fn duplicate_plugin_mounts_are_omitted_instead_of_guessed() {
        let mounts = plugin_surface_mount_map([
            ("plugin:self-accounts", "team-a-accounts/"),
            ("plugin:self-accounts", "team-b-accounts/"),
        ]);

        assert!(!mounts.contains_key("self-accounts"));
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn request_namespace_selects_its_mount_instead_of_roots() {
        let mut server = TestHttpServer::new("test_plugin_surface_namespace_mount", true).await;
        server.token = server.root_token.clone();
        let root = server.root_token.clone();

        let (status, response) = server.mount("root-accounts", "plugin:self-accounts").unwrap();
        assert!(status == 200 || status == 204, "root plugin mount failed: {status} {response:?}");
        let (status, response) = server
            .request("POST", "sys/namespaces/tenant-a", json!({}).as_object().cloned(), Some(&root), None)
            .unwrap();
        assert!(status == 200 || status == 204, "namespace create failed: {status} {response:?}");
        let (status, response) = server
            .request_with_headers(
                "POST",
                "sys/mounts/tenant-accounts",
                json!({ "type": "plugin:self-accounts" }).as_object().cloned(),
                Some(&root),
                None,
                &[("X-BastionVault-Namespace", "tenant-a")],
            )
            .unwrap();
        assert!(status == 200 || status == 204, "tenant plugin mount failed: {status} {response:?}");

        let request = TestRequest::default().insert_header(("X-BastionVault-Namespace", "tenant-a")).to_http_request();
        let router = plugin_surface_mount_router(&request, &server.core).await.unwrap();
        let mounts = active_plugin_mounts(&router).unwrap();
        assert_eq!(mounts.get("self-accounts").map(String::as_str), Some("tenant-accounts/"));
        assert_ne!(mounts.get("self-accounts").map(String::as_str), Some("root-accounts/"));
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn unknown_namespace_does_not_fall_back_to_root_mounts() {
        let mut server = TestHttpServer::new("test_plugin_surface_unknown_namespace", true).await;
        server.token = server.root_token.clone();
        let (status, response) = server.mount("root-accounts", "plugin:self-accounts").unwrap();
        assert!(status == 200 || status == 204, "root plugin mount failed: {status} {response:?}");

        let request =
            TestRequest::default().insert_header(("X-BastionVault-Namespace", "missing-tenant")).to_http_request();
        let error = match plugin_surface_mount_router(&request, &server.core).await {
            Ok(_) => panic!("unknown namespace must not receive the root mount table"),
            Err(error) => error,
        };
        assert!(
            matches!(error, crate::errors::RvError::ErrResponseStatus(404, _)),
            "unknown namespace should be a 404, got {error:?}"
        );
    }
}

#[cfg(test)]
mod sys_info_disclosure_tests {
    //! `GET /sys/info` must stay reachable without a token — `bvault status`
    //! and the GUI connect screen probe it before any token can exist — but
    //! it must not hand an anonymous caller the exact build version and
    //! uptime, which is free reconnaissance for CVE matching and patch-cadence
    //! profiling against a secrets manager.

    use crate::test_utils::TestHttpServer;

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn anonymous_sys_info_hides_build_fingerprint() {
        let mut server = TestHttpServer::new("test_sys_info_anonymous", true).await;
        server.token = server.root_token.clone();

        // `read(.., None)` falls back to the root token, so an explicit
        // empty token is how we spell "no credential" here.
        let (status, resp) = server.read("sys/info", Some("")).unwrap();

        assert_eq!(status, 200, "sys/info must stay an anonymous liveness probe: {resp:?}");
        assert_eq!(resp["initialized"].as_bool(), Some(true), "init state stays public: {resp:?}");
        assert_eq!(resp["sealed"].as_bool(), Some(false), "seal state stays public: {resp:?}");
        for leaky in ["version", "started_at", "uptime_seconds", "storage_type"] {
            assert!(resp.get(leaky).is_none(), "`{leaky}` must not reach an unauthenticated caller: {resp:?}");
        }
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn authenticated_sys_info_returns_full_payload() {
        let mut server = TestHttpServer::new("test_sys_info_authenticated", true).await;
        server.token = server.root_token.clone();
        let token = server.root_token.clone();

        let (status, resp) = server.read("sys/info", Some(&token)).unwrap();

        assert_eq!(status, 200, "sys/info must answer an authenticated caller: {resp:?}");
        assert_eq!(
            resp["version"].as_str(),
            Some(bastion_vault::VERSION),
            "authenticated callers get the *product* version — what `bvault --version` prints — and not \
             the library version of whichever crate the getter happens to live in (a 0.41.9 server used \
             to report `bv-core`'s 0.41.1 here): {resp:?}"
        );
        assert!(resp["started_at"].as_str().is_some_and(|s| !s.is_empty()), "{resp:?}");
        assert!(resp["uptime_seconds"].as_i64().is_some(), "{resp:?}");
        assert!(resp["storage_type"].as_str().is_some(), "{resp:?}");
        assert_eq!(resp["initialized"].as_bool(), Some(true), "{resp:?}");
        assert_eq!(resp["sealed"].as_bool(), Some(false), "{resp:?}");
    }

    /// A token the store has never seen must be treated as anonymous rather
    /// than as a credential — otherwise the gate is bypassed by sending any
    /// non-empty string in the header.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn bogus_token_gets_the_anonymous_payload() {
        let mut server = TestHttpServer::new("test_sys_info_bogus_token", true).await;
        server.token = server.root_token.clone();

        let (status, resp) = server.read("sys/info", Some("not-a-real-token")).unwrap();

        assert_eq!(status, 200, "{resp:?}");
        assert!(resp.get("version").is_none(), "an unrecognised token must not unlock the build version: {resp:?}");
    }

    /// Regression guard for the GUI's health strip rendering "up —", an
    /// empty version and a "storage" placeholder against a healthy remote
    /// server: `Client::sys().info()` reaches the authenticated tier only
    /// when the caller binds a token with `with_token`. The GUI's connect
    /// flow stashes an unbound `Client`, so
    /// `commands::system::get_server_info` must attach the session token
    /// per-request — this asserts the two outcomes it picks between.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn api_client_needs_a_bound_token_for_the_full_payload() {
        let mut server = TestHttpServer::new("test_sys_info_api_client_binding", true).await;
        server.token = server.root_token.clone();

        // Same handle shape the GUI stashes on connect, minus the token.
        let unbound = crate::api::Client::new().with_addr(&format!("http://{}", server.listen_addr)).build();

        let anon = unbound.sys().info().unwrap();
        let anon_body = anon.response_data.as_ref().unwrap();
        assert_eq!(anon.response_status, 200, "{anon_body:?}");
        assert!(
            anon_body.get("uptime_seconds").is_none(),
            "an unbound client must not see uptime — this is the state that rendered \"up —\": {anon_body:?}"
        );

        let bound = unbound.with_token(&server.root_token);
        let auth = bound.sys().info().unwrap();
        let auth_body = auth.response_data.as_ref().unwrap();
        assert_eq!(auth.response_status, 200, "{auth_body:?}");
        assert!(
            auth_body["uptime_seconds"].as_i64().is_some(),
            "binding the session token must surface uptime: {auth_body:?}"
        );
        assert_eq!(auth_body["version"].as_str(), Some(bastion_vault::VERSION), "{auth_body:?}");
        assert!(auth_body["storage_type"].as_str().is_some(), "{auth_body:?}");
    }
}

#[cfg(test)]
mod sys_privileged_route_auth_tests {
    //! The `sys` handlers that do their work inline — binary backup streams,
    //! filesystem exports, cluster membership calls, `seal` — never reach
    //! `handle_request`, so they never crossed the ACL. Each one below used to
    //! execute for any caller who could reach the listener: `sys/backup`
    //! returned a full vault dump, `sys/export/...` returned decrypted
    //! secrets, `sys/restore` and `sys/import/...` overwrote them, and
    //! `sys/seal` was a one-request outage. These lock the gate in.

    use crate::test_utils::TestHttpServer;

    /// `read(.., None)` falls back to the root token, so `Some("")` is how an
    /// anonymous caller is spelled here.
    const ANON: Option<&str> = Some("");

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn anonymous_callers_are_refused_on_privileged_sys_routes() {
        let mut server = TestHttpServer::new("test_sys_privileged_anon", true).await;
        server.token = server.root_token.clone();

        for (method, path) in [
            ("GET", "sys/export/secret/"),
            ("POST", "sys/backup"),
            ("POST", "sys/restore"),
            ("POST", "sys/import/secret/"),
            ("POST", "sys/cluster/leave"),
            ("POST", "sys/cluster/failover"),
            ("POST", "sys/cluster/remove-node"),
            ("PUT", "sys/seal"),
            ("POST", "sys/exchange/export"),
            ("GET", "sys/plugins"),
            ("GET", "sys/scheduled-exports"),
        ] {
            let (status, resp) = server.request(method, path, None, ANON, None).unwrap();
            assert_eq!(status, 403, "{method} {path} must refuse an unauthenticated caller, got {status}: {resp:?}");
        }

        // The refusals must have been refusals, not side effects: the vault is
        // still unsealed and still serving.
        let (status, resp) = server.read("sys/seal-status", ANON).unwrap();
        assert_eq!(status, 200, "{resp:?}");
        assert_eq!(resp["sealed"].as_bool(), Some(false), "no route may have sealed us: {resp:?}");
    }

    /// A string the token store has never issued must be treated as no
    /// credential at all, not as one — otherwise the gate falls to any
    /// non-empty header value.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn bogus_token_is_refused_on_privileged_sys_routes() {
        let mut server = TestHttpServer::new("test_sys_privileged_bogus", true).await;
        server.token = server.root_token.clone();

        let (status, resp) = server.read("sys/export/secret/", Some("not-a-real-token")).unwrap();
        assert_eq!(status, 403, "an unrecognised token must not export secrets: {resp:?}");
    }

    /// The gate must not have broken the operators it exists to serve.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn root_token_still_reaches_privileged_sys_routes() {
        let mut server = TestHttpServer::new("test_sys_privileged_root", true).await;
        server.token = server.root_token.clone();
        let token = server.root_token.clone();

        let (status, resp) = server.read("sys/export/secret/", Some(&token)).unwrap();
        assert_eq!(status, 200, "a root token must still export: {resp:?}");
        assert_eq!(resp["mount"].as_str(), Some("secret/"), "{resp:?}");

        let (status, resp) = server.read("sys/scheduled-exports", Some(&token)).unwrap();
        assert_eq!(status, 200, "a root token must still list schedules: {resp:?}");
    }
}

#[cfg(test)]
mod sql_grant_route_tests {
    //! `v2/sys/plugins/{name}/grants/{sql-gate,resource-credentials}`
    //! (features/sql-browser.md §9.2): approve, read back live, void on a
    //! capability change, revoke; refuse what the manifest does not request.

    use crate::kernel_api::VaultCtx;
    use crate::plugins::manifest::{PluginManifest, ResourceCredentialKind, RuntimeKind};
    use crate::test_utils::TestHttpServer;

    fn manifest(version: &str, credentials: bool, max_concurrent: Option<u32>) -> (PluginManifest, Vec<u8>) {
        let bin = format!("dbms-{version}").into_bytes();
        let mut m = PluginManifest {
            name: "dbms-management".into(),
            version: version.into(),
            plugin_type: "sql-browser".into(),
            engine_type: None,
            runtime: RuntimeKind::Process,
            abi_version: "1.4".into(),
            sha256: bastion_vault::utils::sha256(&bin),
            size: bin.len() as u64,
            capabilities: Default::default(),
            description: String::new(),
            config_schema: vec![],
            signature: String::new(),
            signing_key: String::new(),
            surface: None,
            client_assets: vec![],
        };
        let c = &mut m.capabilities;
        c.long_lived = true;
        c.concurrent = true;
        c.max_concurrent = max_concurrent;
        c.caller_identity = true;
        c.sql_gate = true;
        if credentials {
            c.resource_credentials = vec![ResourceCredentialKind::Sql];
        }
        (m, bin)
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn sql_grants_are_pinned_to_the_capability_block() {
        let mut server = TestHttpServer::new("test_sql_grant_routes", true).await;
        server.token = server.root_token.clone();
        server.url_prefix = server.url_prefix.replace("/v1", "/v2");
        let storage = server.core.barrier();
        let storage = storage.as_storage();
        crate::plugins::verifier::write_accept_unsigned(storage, true).await.unwrap();
        let catalog = crate::plugins::PluginCatalog::new();
        let (m1, b1) = manifest("0.1.0", false, None);
        catalog.put(storage, &m1, &b1).await.unwrap();

        let gate = "sys/plugins/dbms-management/grants/sql-gate";
        let creds = "sys/plugins/dbms-management/grants/resource-credentials";
        let (status, v) = server.read(gate, None).unwrap();
        assert_eq!(status, 200, "{v:?}");
        assert_eq!((v["requested"].as_bool(), v["live"].as_bool()), (Some(true), Some(false)), "{v:?}");
        assert!(v["grant"].is_null());

        let (status, v) = server.request("PUT", gate, None, None, None).unwrap();
        assert_eq!(status, 200, "{v:?}");
        assert_eq!(v["grant"]["capability_sha256"], m1.capabilities.canonical_sha256());
        let (_, v) = server.read(gate, None).unwrap();
        assert_eq!(v["live"], true, "{v:?}");

        // The manifest does not request credentials: nothing to grant.
        let (status, v) = server.request("PUT", creds, None, None, None).unwrap();
        assert_eq!(status, 400, "{v:?}");

        // Anonymous callers are refused like every privileged route.
        let (status, _) = server.read(gate, Some("")).unwrap();
        assert_eq!(status, 403);

        // A new version with a different capability block voids the grant.
        let (m2, b2) = manifest("0.2.0", false, Some(8));
        catalog.put(storage, &m2, &b2).await.unwrap();
        catalog.set_active(storage, "dbms-management", "0.2.0").await.unwrap();
        let (_, v) = server.read(gate, None).unwrap();
        assert_eq!(v["live"], false, "a changed capability block must void the grant: {v:?}");

        let (status, _) = server.request("PUT", gate, None, None, None).unwrap();
        assert_eq!(status, 200);
        let (status, _) = server.delete(gate, None, None).unwrap();
        assert!(status == 200 || status == 204, "{status}");
        let (_, v) = server.read(gate, None).unwrap();
        assert!(v["grant"].is_null() && v["live"] == false, "{v:?}");

        let (status, _) = server.read("sys/plugins/no-such-plugin/grants/sql-gate", None).unwrap();
        assert_eq!(status, 404);
    }

    /// Activating a version must also replace the long-lived child, or the
    /// previous build keeps answering until someone calls `reload` by hand.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn activating_a_version_reloads_the_plugin() {
        let mut server = TestHttpServer::new("test_plugin_activate_reloads", true).await;
        server.token = server.root_token.clone();
        server.url_prefix = server.url_prefix.replace("/v1", "/v2");
        let storage = server.core.barrier();
        let storage = storage.as_storage();
        crate::plugins::verifier::write_accept_unsigned(storage, true).await.unwrap();
        let catalog = crate::plugins::PluginCatalog::new();
        let (m1, b1) = manifest("0.1.0", false, None);
        catalog.put(storage, &m1, &b1).await.unwrap();
        let (m2, b2) = manifest("0.1.1", false, None);
        catalog.put(storage, &m2, &b2).await.unwrap();

        let (status, v) =
            server.request("POST", "sys/plugins/dbms-management/versions/0.1.1/activate", None, None, None).unwrap();
        assert_eq!(status, 200, "{v:?}");
        assert_eq!(v["active"], "0.1.1");
        assert_eq!(v["reloaded"], true, "activation must report the reload it performed: {v:?}");

        // A version that was never registered is refused and nothing moves.
        let (status, _) =
            server.request("POST", "sys/plugins/dbms-management/versions/9.9.9/activate", None, None, None).unwrap();
        assert!(status >= 400, "{status}");
        assert_eq!(catalog.get_active_version(storage, "dbms-management").await.unwrap().as_deref(), Some("0.1.1"));
    }
}

#[cfg(test)]
mod cluster_status_disclosure_tests {
    //! `GET /sys/cluster-status` names the Raft leader and enumerates cluster
    //! membership — for a secrets manager that is target selection, so it is no
    //! longer an anonymous route. The exception is a request from one of the
    //! cluster's own machines, which is what keeps `bvault status` working when
    //! an operator runs it on the server with no token in the environment.

    use std::{
        collections::HashSet,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
    };

    use super::ip_is_cluster_local;
    use crate::test_utils::TestHttpServer;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn loopback_is_always_cluster_local() {
        let no_peers = HashSet::new();
        assert!(ip_is_cluster_local(IpAddr::V4(Ipv4Addr::LOCALHOST), &no_peers));
        assert!(ip_is_cluster_local(IpAddr::V6(Ipv6Addr::LOCALHOST), &no_peers));
        // 127.0.0.0/8 in full, not just 127.0.0.1 — a node reached over any
        // loopback address is still this same host.
        assert!(ip_is_cluster_local(ip("127.0.0.53"), &no_peers));
    }

    #[test]
    fn configured_peers_are_cluster_local_and_strangers_are_not() {
        let peers: HashSet<IpAddr> = ["10.0.0.11", "10.0.0.12", "10.0.0.13"].iter().map(|s| ip(s)).collect();

        assert!(ip_is_cluster_local(ip("10.0.0.12"), &peers), "a configured node is cluster-local");
        assert!(
            !ip_is_cluster_local(ip("10.0.0.14"), &peers),
            "an address one octet off a peer must not be waved through"
        );
        assert!(!ip_is_cluster_local(ip("203.0.113.7"), &peers), "the internet is not cluster-local");
    }

    /// With no cluster configured (`nodes` absent, or a non-Raft backend) the
    /// peer set is empty, so nothing but loopback qualifies. This is the case
    /// that would silently grant the world access if the predicate ever
    /// defaulted to "allow when we don't know".
    #[test]
    fn an_empty_peer_set_grants_nothing_beyond_loopback() {
        let no_peers = HashSet::new();
        assert!(!ip_is_cluster_local(ip("10.0.0.11"), &no_peers));
        assert!(!ip_is_cluster_local(ip("192.168.1.5"), &no_peers));
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn authenticated_caller_gets_cluster_status() {
        let mut server = TestHttpServer::new("test_cluster_status_authed", true).await;
        server.token = server.root_token.clone();
        let token = server.root_token.clone();

        let (status, resp) = server.read("sys/cluster-status", Some(&token)).unwrap();
        assert_eq!(status, 200, "a token holder must still get cluster status: {resp:?}");
        assert!(resp["storage_type"].as_str().is_some(), "{resp:?}");
    }

    /// The test harness listens on loopback, so this exercises the
    /// cluster-local exception end to end: no token, still answered. It is the
    /// `bvault status`-on-the-server path.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn tokenless_caller_on_the_node_itself_gets_cluster_status() {
        let mut server = TestHttpServer::new("test_cluster_status_local", true).await;
        server.token = server.root_token.clone();

        let (status, resp) = server.read("sys/cluster-status", Some("")).unwrap();
        assert_eq!(status, 200, "a tokenless request from the node itself must still be answered: {resp:?}");
        assert!(resp["storage_type"].as_str().is_some(), "{resp:?}");
    }

    /// `storage_type` must be read off the backend, never inferred at the
    /// route.
    ///
    /// It used to be inferred twice, differently: `sys/cluster-status`
    /// reported "hiqlite" on a successful downcast and *"file" for
    /// everything else*, while `sys/info` reported "unknown" for everything
    /// else -- and in the shipped `bvault` binary the downcast was compiled
    /// out entirely, so a replicating two-node cluster answered
    /// `{"storage_type":"file","cluster":false}`. Asserting the two
    /// surfaces agree, and that the label names the backend the harness
    /// actually built, pins both halves.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn storage_type_names_the_real_backend_on_both_surfaces() {
        let mut server = TestHttpServer::new("test_storage_type_reporting", true).await;
        server.token = server.root_token.clone();
        let token = server.root_token.clone();

        let (status, cluster) = server.read("sys/cluster-status", Some(&token)).unwrap();
        assert_eq!(status, 200, "{cluster:?}");
        // The harness builds a file backend, so that is the only correct
        // answer here — and it must come from the backend, not from a
        // fallback that happens to spell the same word.
        assert_eq!(cluster["storage_type"].as_str(), Some("file"), "{cluster:?}");
        assert_eq!(cluster["cluster"].as_bool(), Some(false), "a file backend is not a cluster: {cluster:?}");
        assert!(cluster.get("node_id").is_none(), "a non-clustered node must not claim a raft identity: {cluster:?}");

        let (status, info) = server.read("sys/info", Some(&token)).unwrap();
        assert_eq!(status, 200, "{info:?}");
        assert_eq!(
            info["storage_type"].as_str(),
            cluster["storage_type"].as_str(),
            "sys/info and sys/cluster-status must not disagree about storage: info={info:?} cluster={cluster:?}"
        );
    }
}

#[cfg(test)]
mod namespace_route_tests {
    //! Regression tests for the multi-tenancy namespace HTTP routes.
    //!
    //! These routes live on the sys backend's *logical* route table and were
    //! only reachable in embedded vault mode: over HTTP the explicit `/v1/sys`
    //! actix scope 404'd them before they could fall through to the
    //! `/v1/{path:.*}` logical catch-all. The shims in the `sys::routes` table
    //! fix that — these tests drive the real HTTP pipeline to lock it in so a
    //! `LIST /v1/sys/namespaces` never silently 404s again.

    use serde_json::json;

    use crate::test_utils::TestHttpServer;

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_list_namespaces_reachable_over_http() {
        let mut server = TestHttpServer::new("test_list_namespaces_http", true).await;
        server.token = server.root_token.clone();

        let (status, resp) = server.list("sys/namespaces", Some(&server.root_token.clone())).unwrap();
        // The bug: actix returns a bare 404 here. The fix routes the request
        // to the logical namespace-list handler, which returns 200 with a
        // (possibly empty) `keys` list.
        assert_eq!(status, 200, "LIST /v1/sys/namespaces must reach the logical handler: {resp:?}");
    }

    /// A tenant-restricted user must be able to sign in with no namespace named
    /// and then discover its own namespace over HTTP. Both halves used to fail:
    /// the login 403'd at root, and `sys/namespaces` is sudo-gated so even a
    /// successful tenant login could not enumerate anything.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_namespaces_self_over_http_for_a_tenant_user() {
        let mut server = TestHttpServer::new("test_namespaces_self_http", true).await;
        server.token = server.root_token.clone();
        let root = server.root_token.clone();

        // Admin setup: a tenant, an account, and a restriction to that tenant.
        for path in ["sys/namespaces/tenant-a", "sys/namespaces/tenant-a/sub"] {
            let (status, resp) =
                server.request("POST", path, json!({}).as_object().cloned(), Some(&root), None).unwrap();
            assert!(status == 200 || status == 204, "create {path} failed: {status} {resp:?}");
        }
        assert!(server.mount_auth("pass", "userpass").is_ok());
        let (status, resp) = server
            .write(
                "auth/pass/users/tina",
                json!({ "password": "tenant-pw-1", "policies": "standard-user" }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert!(status == 200 || status == 204, "create user failed: {status} {resp:?}");
        let (status, resp) = server
            .write(
                "sys/identity/ns-assignment/userpass/tina",
                json!({ "namespaces": ["tenant-a"] }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert!(status == 200 || status == 204, "assignment failed: {status} {resp:?}");

        // Login with no `X-BastionVault-Namespace` header — exactly what the GUI
        // login page sends. This used to come back 403 "permission denied".
        let (status, resp) = server
            .login("auth/pass/login/tina", json!({ "password": "tenant-pw-1" }).as_object().cloned(), None)
            .unwrap();
        assert_eq!(status, 200, "an unscoped tenant login must succeed: {resp:?}");
        let tina = resp["auth"]["client_token"].as_str().expect("client_token").to_string();

        // …and the token can enumerate the namespaces it may operate in. v2-only
        // shim, so point the client there.
        server.url_prefix = server.url_prefix.replace("/v1", "/v2");
        let (status, resp) = server.read("sys/namespaces-self", Some(&tina)).unwrap();
        assert_eq!(status, 200, "namespaces-self must be granted to any token: {resp:?}");
        let data = resp.get("data").cloned().unwrap_or(resp);
        assert_eq!(data["token_namespace"].as_str(), Some("tenant-a"));
        let seen: Vec<&str> = data["namespaces"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
        // Her tenant and its descendant — never root, which she cannot operate in.
        assert_eq!(seen, vec!["tenant-a", "tenant-a/sub"]);
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_namespace_crud_roundtrip_over_http() {
        let mut server = TestHttpServer::new("test_namespace_crud_http", true).await;
        server.token = server.root_token.clone();
        let token = server.root_token.clone();

        // Create (POST). The bug 404'd this at the actix scope; the shim now
        // routes it to the logical write handler.
        let (status, resp) = server
            .request("POST", "sys/namespaces/team-alpha", json!({}).as_object().cloned(), Some(&token), None)
            .unwrap();
        assert!(status == 200 || status == 204, "create namespace failed: {status} {resp:?}");

        // Read it back (GET) — proves the create persisted and the path route
        // reaches the logical read handler rather than the actix 404.
        let (status, resp) = server.request("GET", "sys/namespaces/team-alpha", None, Some(&token), None).unwrap();
        assert_eq!(status, 200, "read-after-create must reach handler and find ns: {resp:?}");

        // Delete it (DELETE).
        let (status, _resp) = server.request("DELETE", "sys/namespaces/team-alpha", None, Some(&token), None).unwrap();
        assert!(status == 200 || status == 204, "delete namespace failed: {status}");

        // After delete the read must 404 with the *logical* not-found error
        // (handler reached), not the actix mount-not-found 404 the bug produced.
        let (status, resp) = server.request("GET", "sys/namespaces/team-alpha", None, Some(&token), None).unwrap();
        assert_eq!(status, 404, "read-after-delete should be not-found: {resp:?}");
        let err = resp.get("error").and_then(|v| v.as_str()).unwrap_or("");
        assert!(
            err.contains("no such namespace"),
            "404 must come from the logical handler, not the actix scope: {resp:?}"
        );
    }

    /// Same as above but with the deployment shape the GUI actually produces:
    /// the mount is `userpass/` (not a custom path), the tenant is *nested*
    /// (`dti/esi`), and the account carries ordinary policies. Locks in that an
    /// unscoped login lands in the nested tenant rather than 403'ing.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_nested_tenant_login_over_http() {
        let mut server = TestHttpServer::new("test_nested_tenant_login_http", true).await;
        server.token = server.root_token.clone();
        let root = server.root_token.clone();

        for path in ["sys/namespaces/dti", "sys/namespaces/dti/esi"] {
            let (status, resp) =
                server.request("POST", path, json!({}).as_object().cloned(), Some(&root), None).unwrap();
            assert!(status == 200 || status == 204, "create {path} failed: {status} {resp:?}");
        }
        assert!(server.mount_auth("userpass", "userpass").is_ok());
        let (status, resp) = server
            .write(
                "auth/userpass/users/felipe2",
                json!({ "password": "tenant-pw-felipe2", "policies": "default,standard-user" }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert!(status == 200 || status == 204, "create user failed: {status} {resp:?}");
        let (status, resp) = server
            .write(
                "sys/identity/ns-assignment/userpass/felipe2",
                json!({ "namespaces": ["dti/esi"] }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert!(status == 200 || status == 204, "assignment failed: {status} {resp:?}");

        let (status, resp) = server
            .login("auth/userpass/login/felipe2", json!({ "password": "tenant-pw-felipe2" }).as_object().cloned(), None)
            .unwrap();
        assert_eq!(status, 200, "an unscoped nested-tenant login must succeed: {resp:?}");

        // A namespace named *explicitly* still fails closed — `dti` is the
        // parent of the assignment, not a descendant of it, so it is refused.
        // This is the one remaining way a tenant login 403s, and it is what a
        // client that carries a stale namespace selector would produce.
        let (status, _resp) = server
            .request_with_headers(
                "POST",
                "auth/userpass/login/felipe2",
                json!({ "password": "tenant-pw-felipe2" }).as_object().cloned(),
                None,
                None,
                &[("X-BastionVault-Namespace", "dti")],
            )
            .unwrap();
        assert_eq!(status, 403, "an explicitly-named unassigned namespace must be refused");

        // The audit row for that refusal must name the *full* path and must not
        // blame the token: this login carried no token by design, so the old
        // `reason=invalid-token` label sent operators hunting for a token
        // problem when the namespace assignment was the actual cause.
        let ret = server.read("sys/audit/events", Some(&root)).unwrap().1;
        let events = ret.get("events").and_then(|v| v.as_array()).expect("events array");
        let denial = events
            .iter()
            .filter(|e| e.get("op").and_then(|v| v.as_str()) == Some("denied"))
            .find(|e| e.get("target").and_then(|v| v.as_str()) == Some("auth/userpass/login/felipe2"))
            .unwrap_or_else(|| panic!("login denial missing (or path truncated): {events:?}"));
        let fields = denial
            .get("changed_fields")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|f| f.as_str()).collect::<Vec<_>>())
            .unwrap_or_default();
        assert!(fields.contains(&"reason=credential-refused"), "a refused login is not a token problem: {fields:?}");
    }

    /// A login rejected for bad credentials (AppID/approle, userpass, ...) is
    /// answered 4xx but not 403, so the 403-only denial hook never saw it and
    /// the Audit page's denied view stayed empty. It must now land there as a
    /// `credential-refused` denial naming the full login path.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_rejected_credential_login_is_audited_as_denied() {
        let mut server = TestHttpServer::new("test_rejected_credential_login_denial", true).await;
        server.token = server.root_token.clone();
        let root = server.root_token.clone();

        assert!(server.mount_auth("userpass", "userpass").is_ok());
        let (status, resp) = server
            .write(
                "auth/userpass/users/ana",
                json!({ "password": "correct-horse-battery", "policies": "default" }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert!(status == 200 || status == 204, "create user failed: {status} {resp:?}");

        let (status, resp) = server
            .login("auth/userpass/login/ana", json!({ "password": "wrong-password" }).as_object().cloned(), None)
            .unwrap();
        // Userpass answers a bad password with a 200 carrying `data.error` and no
        // `auth`; approle answers with an error status. Either way no token issues.
        assert!(
            resp.get("auth").map_or(true, |a| a.is_null()),
            "a wrong password must not issue a token: {status} {resp:?}"
        );

        let ret = server.read("sys/audit/events", Some(&root)).unwrap().1;
        let events = ret.get("events").and_then(|v| v.as_array()).expect("events array");
        let denial = events
            .iter()
            .filter(|e| e.get("op").and_then(|v| v.as_str()) == Some("denied"))
            .find(|e| e.get("target").and_then(|v| v.as_str()) == Some("auth/userpass/login/ana"))
            .unwrap_or_else(|| panic!("rejected login missing from the denied view: {events:?}"));
        let fields = denial
            .get("changed_fields")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|f| f.as_str()).collect::<Vec<_>>())
            .unwrap_or_default();
        assert!(fields.contains(&"reason=credential-refused"), "wrong reason: {fields:?}");
    }

    /// The root namespace (empty path) is configurable over HTTP through the
    /// self-config route — GET/POST `/v1/sys/namespaces/` with no path. The GUI
    /// addresses it exactly this way (`format!("sys/namespaces/{{path}}")` with
    /// an empty path). This is the only HTTP entry point that can read or write
    /// the root record.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_root_namespace_self_config_over_http() {
        let mut server = TestHttpServer::new("test_ns_root_self_config_http", true).await;
        server.token = server.root_token.clone();
        let token = server.root_token.clone();

        // Read the root config: path "" ⇒ URL `/v1/sys/namespaces/`.
        let (status, resp) = server.request("GET", "sys/namespaces/", None, Some(&token), None).unwrap();
        assert_eq!(status, 200, "read root config must reach the self handler: {resp:?}");
        let data = resp.get("data").cloned().unwrap_or(resp.clone());
        assert_eq!(data["path"], "");
        assert_eq!(data["child_visible_default"], false);

        // Enable child_visible_default on root via POST to the same path.
        let (status, resp) = server
            .request(
                "POST",
                "sys/namespaces/",
                json!({ "child_visible_default": true }).as_object().cloned(),
                Some(&token),
                None,
            )
            .unwrap();
        assert!(status == 200 || status == 204, "write root config failed: {status} {resp:?}");

        // Read back: the flag is persisted on the root record.
        let (status, resp) = server.request("GET", "sys/namespaces/", None, Some(&token), None).unwrap();
        assert_eq!(status, 200, "read-after-write must reach the self handler: {resp:?}");
        let data = resp.get("data").cloned().unwrap_or(resp.clone());
        assert_eq!(data["path"], "");
        assert_eq!(data["child_visible_default"], true);
    }
}

#[cfg(test)]
mod default_account_route_tests {
    //! HTTP coverage for the per-principal default-resource-account routes.
    //! These are v2-only sys shims; without them the `/v2/sys` scope would 404
    //! the request before the logical catch-all sees it. Drives the real HTTP
    //! pipeline so the admin CRUD path and the caller-resolved `self` read can't
    //! silently regress.

    use serde_json::json;

    use crate::test_utils::TestHttpServer;

    /// Point the test client at the `/v2` scope — these routes are v2-only.
    fn v2(server: &mut TestHttpServer) {
        server.url_prefix = server.url_prefix.replace("/v1", "/v2");
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_default_account_crud_roundtrip_over_http() {
        let mut server = TestHttpServer::new("test_default_account_crud_http", true).await;
        v2(&mut server);
        server.token = server.root_token.clone();
        let token = server.root_token.clone();

        // Write linux + windows (+ a Windows RDP password) for userpass/alice.
        let (status, resp) = server
            .request(
                "POST",
                "sys/identity/default-account/userpass/alice",
                json!({ "linux": "alice-svc", "windows": "CORP\\alice", "windows_password": "rdp-pw" })
                    .as_object()
                    .cloned(),
                Some(&token),
                None,
            )
            .unwrap();
        assert!(status == 200 || status == 204, "write failed: {status} {resp:?}");

        // Read it back — proves the v2 shim reaches the logical read handler.
        let (status, resp) =
            server.request("GET", "sys/identity/default-account/userpass/alice", None, Some(&token), None).unwrap();
        assert_eq!(status, 200, "read must reach the logical handler: {resp:?}");
        let data = resp.get("data").unwrap_or(&resp);
        assert_eq!(data.get("linux").and_then(|v| v.as_str()), Some("alice-svc"));
        assert_eq!(data.get("macos").and_then(|v| v.as_str()), Some(""));
        // The admin read must mask the password: presence flag yes, plaintext no.
        assert_eq!(
            data.get("has_windows_password").and_then(|v| v.as_bool()),
            Some(true),
            "admin read must report the password is set: {resp:?}"
        );
        assert!(data.get("windows_password").is_none(), "admin read must NOT echo the plaintext password: {resp:?}");

        // Re-save with only the login names (no windows_password key) — the
        // stored password must be preserved (write-preserve semantics).
        let (status, _resp) = server
            .request(
                "POST",
                "sys/identity/default-account/userpass/alice",
                json!({ "linux": "alice-svc", "windows": "CORP\\alice" }).as_object().cloned(),
                Some(&token),
                None,
            )
            .unwrap();
        assert!(status == 200 || status == 204, "re-write failed: {status}");
        let (_status, resp) =
            server.request("GET", "sys/identity/default-account/userpass/alice", None, Some(&token), None).unwrap();
        let data = resp.get("data").unwrap_or(&resp);
        assert_eq!(
            data.get("has_windows_password").and_then(|v| v.as_bool()),
            Some(true),
            "omitting windows_password on re-save must preserve it: {resp:?}"
        );

        // Explicitly clear the password (empty string) — names stay.
        let (status, _resp) = server
            .request(
                "POST",
                "sys/identity/default-account/userpass/alice",
                json!({ "linux": "alice-svc", "windows": "CORP\\alice", "windows_password": "" }).as_object().cloned(),
                Some(&token),
                None,
            )
            .unwrap();
        assert!(status == 200 || status == 204, "clear-password write failed: {status}");
        let (_status, resp) =
            server.request("GET", "sys/identity/default-account/userpass/alice", None, Some(&token), None).unwrap();
        let data = resp.get("data").unwrap_or(&resp);
        assert_eq!(
            data.get("has_windows_password").and_then(|v| v.as_bool()),
            Some(false),
            "empty windows_password must clear it: {resp:?}"
        );

        // The `self` read is reachable for any authenticated caller. The root
        // token has no userpass alias, so it resolves to empty fields — but it
        // must reach the handler (200), not 404 at the scope.
        let (status, resp) =
            server.request("GET", "sys/identity/default-account/self", None, Some(&token), None).unwrap();
        assert_eq!(status, 200, "self read must reach the handler: {resp:?}");

        // Delete clears the record.
        let (status, _resp) =
            server.request("DELETE", "sys/identity/default-account/userpass/alice", None, Some(&token), None).unwrap();
        assert!(status == 200 || status == 204, "delete failed: {status}");

        // After delete the read returns the explicit empty (unconfigured) state,
        // not a 404 — the GUI renders an editable blank form.
        let (status, resp) =
            server.request("GET", "sys/identity/default-account/userpass/alice", None, Some(&token), None).unwrap();
        assert_eq!(status, 200, "read-after-delete should be empty, not 404: {resp:?}");
        let data = resp.get("data").unwrap_or(&resp);
        assert_eq!(data.get("linux").and_then(|v| v.as_str()), Some(""));
    }
}

#[cfg(test)]
mod self_profile_route_tests {
    //! HTTP coverage for the self-service profile routes
    //! (`features/self-service-profile.md`). These are v2-only sys shims and
    //! are reached with a *non-root* userpass token, so the test also proves
    //! the built-in `default` policy actually grants them — a caller-scoped
    //! endpoint nobody is allowed to call is not self-service.

    use serde_json::{json, Value};

    use crate::test_utils::TestHttpServer;

    /// Point the test client at the `/v2` scope — these routes are v2-only.
    fn v2(server: &mut TestHttpServer) {
        server.url_prefix = server.url_prefix.replace("/v1", "/v2");
    }

    /// Log in at `auth/pass/login/<user>` and return the issued client token.
    fn login(server: &TestHttpServer, user: &str, password: &str) -> Option<String> {
        let (status, resp) = server
            .login(&format!("auth/pass/login/{user}"), json!({ "password": password }).as_object().cloned(), None)
            .unwrap();
        if status != 200 {
            return None;
        }
        resp.get("auth").and_then(|a| a.get("client_token")).and_then(|v| v.as_str()).map(String::from)
    }

    fn data_of(resp: &Value) -> Value {
        resp.get("data").cloned().unwrap_or_else(|| resp.clone())
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_self_profile_roundtrip_over_http() {
        let mut server = TestHttpServer::new("test_self_profile_http", true).await;
        v2(&mut server);
        server.token = server.root_token.clone();
        let root = server.root_token.clone();

        // An admin provisions the account; everything after this is the user
        // acting on their own behalf with their own token.
        assert!(server.mount_auth("pass", "userpass").is_ok());
        let (status, resp) = server
            .write(
                "auth/pass/users/alice",
                json!({ "password": "old-password-1", "policies": "standard-user" }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert!(status == 200 || status == 204, "create user failed: {status} {resp:?}");

        let alice = login(&server, "alice", "old-password-1").expect("alice should log in");

        // --- Read own profile -------------------------------------------
        let (status, resp) = server.request("GET", "sys/identity/profile/self", None, Some(&alice), None).unwrap();
        assert_eq!(status, 200, "profile read must be granted by `default`: {resp:?}");
        let d = data_of(&resp);
        assert_eq!(d.get("username").and_then(|v| v.as_str()), Some("alice"));
        // The real mount is recovered from the token's login path, not from the
        // `userpass/` literal every userpass mount stamps in its metadata.
        assert_eq!(d.get("auth_mount").and_then(|v| v.as_str()), Some("auth/pass/"));
        assert_eq!(d.get("can_change_password").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(d.get("email").and_then(|v| v.as_str()), Some(""));

        // --- Contact details --------------------------------------------
        let (status, resp) = server
            .write(
                "sys/identity/profile/self/contact",
                json!({ "email": "alice@example.com", "phone": "+55 21 1234-5678" }).as_object().cloned(),
                Some(&alice),
            )
            .unwrap();
        assert_eq!(status, 200, "contact write failed: {resp:?}");

        // Write-preserve: a body with only `phone` must not clear the email.
        let (status, _resp) = server
            .write(
                "sys/identity/profile/self/contact",
                json!({ "phone": "+55 21 9999-0000" }).as_object().cloned(),
                Some(&alice),
            )
            .unwrap();
        assert_eq!(status, 200);
        let (_status, resp) = server.request("GET", "sys/identity/profile/self", None, Some(&alice), None).unwrap();
        let d = data_of(&resp);
        assert_eq!(d.get("email").and_then(|v| v.as_str()), Some("alice@example.com"));
        assert_eq!(d.get("phone").and_then(|v| v.as_str()), Some("+55 21 9999-0000"));

        // A malformed address is refused rather than stored.
        let (status, _resp) = server
            .write(
                "sys/identity/profile/self/contact",
                json!({ "email": "not-an-address" }).as_object().cloned(),
                Some(&alice),
            )
            .unwrap();
        assert_eq!(status, 400, "implausible email must be rejected");

        // --- Default resource accounts ----------------------------------
        let (status, resp) = server
            .write(
                "sys/identity/default-account/self",
                json!({ "linux": "alice-svc", "windows": "CORP\\alice", "windows_password": "rdp-pw" })
                    .as_object()
                    .cloned(),
                Some(&alice),
            )
            .unwrap();
        assert_eq!(status, 200, "self default-account write failed: {resp:?}");
        let d = data_of(&resp);
        assert!(d.get("windows_password").is_none(), "the write response must not echo the stored password: {resp:?}");

        // Write-preserve across every field: re-saving only `linux` keeps the
        // Windows login name and the stored RDP password.
        let (status, _resp) = server
            .write(
                "sys/identity/default-account/self",
                json!({ "linux": "alice-ops" }).as_object().cloned(),
                Some(&alice),
            )
            .unwrap();
        assert_eq!(status, 200);
        let (_status, resp) = server.request("GET", "sys/identity/profile/self", None, Some(&alice), None).unwrap();
        let acct = data_of(&resp).get("default_account").cloned().unwrap();
        assert_eq!(acct.get("linux").and_then(|v| v.as_str()), Some("alice-ops"));
        assert_eq!(acct.get("windows").and_then(|v| v.as_str()), Some("CORP\\alice"));
        assert_eq!(
            acct.get("has_windows_password").and_then(|v| v.as_bool()),
            Some(true),
            "omitting windows_password must preserve it: {resp:?}"
        );
        assert!(acct.get("windows_password").is_none(), "the profile read must mask the stored RDP password: {resp:?}");

        // The admin view of the same record agrees — the self write landed on
        // the identity principal the admin route addresses.
        let (_status, resp) =
            server.request("GET", "sys/identity/default-account/userpass/alice", None, Some(&root), None).unwrap();
        assert_eq!(data_of(&resp).get("linux").and_then(|v| v.as_str()), Some("alice-ops"));

        // --- Password change --------------------------------------------
        // A wrong current password is refused and does not rotate anything.
        let (status, _resp) = server
            .write(
                "sys/identity/profile/self/password",
                json!({ "current_password": "wrong", "new_password": "new-password-1" }).as_object().cloned(),
                Some(&alice),
            )
            .unwrap();
        assert_eq!(status, 403, "wrong current password must be refused");
        assert!(
            login(&server, "alice", "old-password-1").is_some(),
            "a refused change must leave the old password working"
        );

        // Too-short passwords are refused server-side.
        let (status, _resp) = server
            .write(
                "sys/identity/profile/self/password",
                json!({ "current_password": "old-password-1", "new_password": "short" }).as_object().cloned(),
                Some(&alice),
            )
            .unwrap();
        assert_eq!(status, 400, "a password below the floor must be refused");

        // The real change.
        let (status, resp) = server
            .write(
                "sys/identity/profile/self/password",
                json!({ "current_password": "old-password-1", "new_password": "new-password-1" }).as_object().cloned(),
                Some(&alice),
            )
            .unwrap();
        assert_eq!(status, 200, "password change failed: {resp:?}");
        assert!(login(&server, "alice", "old-password-1").is_none(), "the old password must stop working");
        assert!(login(&server, "alice", "new-password-1").is_some(), "the new password must work");

        // The change did not disturb the rest of the record.
        let (_status, resp) = server.request("GET", "sys/identity/profile/self", None, Some(&alice), None).unwrap();
        let d = data_of(&resp);
        assert_eq!(d.get("email").and_then(|v| v.as_str()), Some("alice@example.com"));
        assert_eq!(
            d.get("policies").and_then(|v| v.as_array()).map(|a| a.iter().any(|p| p.as_str() == Some("standard-user"))),
            Some(true),
            "self-service must not drop the user's policies: {resp:?}"
        );
    }

    /// A second principal's token resolves to *its own* record, never alice's,
    /// and a token with no userpass login behind it cannot change a password.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_self_profile_is_caller_scoped() {
        let mut server = TestHttpServer::new("test_self_profile_scope", true).await;
        v2(&mut server);
        server.token = server.root_token.clone();
        let root = server.root_token.clone();

        assert!(server.mount_auth("pass", "userpass").is_ok());
        for (user, pw) in [("alice", "alice-password-1"), ("bob", "bob-password-1")] {
            let (status, _resp) = server
                .write(
                    &format!("auth/pass/users/{user}"),
                    json!({ "password": pw, "policies": "standard-user" }).as_object().cloned(),
                    Some(&root),
                )
                .unwrap();
            assert!(status == 200 || status == 204);
        }

        let bob = login(&server, "bob", "bob-password-1").expect("bob should log in");
        let (_status, resp) = server.request("GET", "sys/identity/profile/self", None, Some(&bob), None).unwrap();
        assert_eq!(data_of(&resp).get("username").and_then(|v| v.as_str()), Some("bob"));

        // Bob's own change must not touch alice: alice's password still works.
        let (status, _resp) = server
            .write(
                "sys/identity/profile/self/password",
                json!({ "current_password": "bob-password-1", "new_password": "bob-password-2" }).as_object().cloned(),
                Some(&bob),
            )
            .unwrap();
        assert_eq!(status, 200);
        assert!(login(&server, "alice", "alice-password-1").is_some());
        assert!(login(&server, "bob", "bob-password-2").is_some());

        // The root token has no userpass login behind it. The profile read
        // still succeeds (so the GUI renders a read-only page) but reports the
        // password section as unavailable, and the write refuses explicitly.
        let (status, resp) = server.request("GET", "sys/identity/profile/self", None, Some(&root), None).unwrap();
        assert_eq!(status, 200, "profile read must not 404 for a non-userpass token: {resp:?}");
        assert_eq!(data_of(&resp).get("can_change_password").and_then(|v| v.as_bool()), Some(false));
        let (status, _resp) = server
            .write(
                "sys/identity/profile/self/password",
                json!({ "current_password": "x", "new_password": "whatever-123" }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert_eq!(status, 400, "a non-password login has no password to change");
    }
}

#[cfg(test)]
mod scheduled_export_backup_tests {
    //! End-to-end coverage for the scheduled-export backup-listing and restore
    //! HTTP endpoints, which let a *remote* GUI manage backup files that live
    //! on the server's filesystem. Drives the real actix pipeline so the new
    //! `/sys/scheduled-exports/{id}/backups` + `/restore` routes can't silently
    //! regress (404 at the actix scope, traversal guard, dry-run vs apply).

    use serde_json::json;

    use crate::test_utils::TestHttpServer;

    /// Create a JSON full-vault schedule writing to `dir`, returning its id.
    fn create_schedule(server: &TestHttpServer, token: &str, name: &str, dir: &str) -> String {
        let body = json!({
            "name": name,
            "cron": "0 0 3 * * *",
            "format": "json",
            "scope": { "kind": "full", "include": [] },
            "destination": { "kind": "local_path", "path": dir },
            "password_ref": null,
            "allow_plaintext": true,
            "enabled": true,
        });
        let (status, resp) =
            server.request("POST", "sys/scheduled-exports", body.as_object().cloned(), Some(token), None).unwrap();
        assert_eq!(status, 200, "create schedule failed: {resp:?}");
        resp["schedule"]["id"].as_str().unwrap().to_string()
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_backups_list_and_restore_over_http() {
        let mut server = TestHttpServer::new("test_sched_backup_restore_http", true).await;
        server.token = server.root_token.clone();
        let token = server.root_token.clone();

        let dir = std::env::temp_dir()
            .join(format!("bv-sched-backup-test-{}", std::process::id()))
            .to_string_lossy()
            .into_owned();
        let _ = std::fs::remove_dir_all(&dir);

        let id = create_schedule(&server, &token, "restore-test", &dir);

        // No run has fired yet: the destination dir does not exist. Listing must
        // succeed with an empty file set rather than erroring.
        let (status, resp) =
            server.request("GET", &format!("sys/scheduled-exports/{id}/backups"), None, Some(&token), None).unwrap();
        assert_eq!(status, 200, "backups list (empty dir) must reach handler: {resp:?}");
        assert_eq!(resp["files"].as_array().map(|a| a.len()), Some(0));

        // Fire an immediate run to produce a backup file on disk.
        let (status, resp) =
            server.request("POST", &format!("sys/scheduled-exports/{id}/run-now"), None, Some(&token), None).unwrap();
        assert_eq!(status, 200, "run-now failed: {resp:?}");
        assert_eq!(resp["run"]["status"].as_str(), Some("success"), "run must succeed: {resp:?}");

        // The run's file is now listable.
        let (status, resp) =
            server.request("GET", &format!("sys/scheduled-exports/{id}/backups"), None, Some(&token), None).unwrap();
        assert_eq!(status, 200, "backups list failed: {resp:?}");
        let files = resp["files"].as_array().cloned().unwrap_or_default();
        assert!(!files.is_empty(), "expected at least one backup file: {resp:?}");
        let filename = files[0]["name"].as_str().unwrap().to_string();
        assert_eq!(files[0]["format"].as_str(), Some("json"));

        // Dry-run restore: classify without writing.
        let body = json!({ "filename": filename, "allow_plaintext": true, "dry_run": true });
        let (status, resp) = server
            .request(
                "POST",
                &format!("sys/scheduled-exports/{id}/restore"),
                body.as_object().cloned(),
                Some(&token),
                None,
            )
            .unwrap();
        assert_eq!(status, 200, "dry-run restore failed: {resp:?}");
        assert_eq!(resp["dry_run"].as_bool(), Some(true));
        assert!(resp.get("items").is_some(), "dry-run must return classified items: {resp:?}");

        // Real apply.
        let body =
            json!({ "filename": filename, "allow_plaintext": true, "dry_run": false, "conflict_policy": "overwrite" });
        let (status, resp) = server
            .request(
                "POST",
                &format!("sys/scheduled-exports/{id}/restore"),
                body.as_object().cloned(),
                Some(&token),
                None,
            )
            .unwrap();
        assert_eq!(status, 200, "apply restore failed: {resp:?}");
        assert_eq!(resp["dry_run"].as_bool(), Some(false));
        assert!(resp.get("written").is_some(), "apply must report a written count: {resp:?}");

        // Path-traversal guard: a name with `..` is rejected before any read.
        let body = json!({ "filename": "../escape.json", "allow_plaintext": true, "dry_run": true });
        let (status, _resp) = server
            .request(
                "POST",
                &format!("sys/scheduled-exports/{id}/restore"),
                body.as_object().cloned(),
                Some(&token),
                None,
            )
            .unwrap();
        assert_eq!(status, 400, "traversal filename must be rejected with 400");

        // Unknown file → 404, not a 500.
        let body = json!({ "filename": "does-not-exist.json", "allow_plaintext": true, "dry_run": true });
        let (status, _resp) = server
            .request(
                "POST",
                &format!("sys/scheduled-exports/{id}/restore"),
                body.as_object().cloned(),
                Some(&token),
                None,
            )
            .unwrap();
        assert_eq!(status, 404, "missing backup file must be 404");

        // Restore against an unknown schedule id → 404.
        let body = json!({ "filename": filename, "allow_plaintext": true, "dry_run": true });
        let (status, _resp) = server
            .request("POST", "sys/scheduled-exports/no-such-id/restore", body.as_object().cloned(), Some(&token), None)
            .unwrap();
        assert_eq!(status, 404, "restore on unknown schedule must be 404");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_create_and_update_reject_non_absolute_destination() {
        let mut server = TestHttpServer::new("test_sched_dest_validation", true).await;
        server.token = server.root_token.clone();
        let token = server.root_token.clone();

        // Empty destination path — the incident case — must be rejected at
        // create with 400, never persisted as a silently-unlistable schedule.
        for bad in ["", "   ", "relative/dir"] {
            let body = json!({
                "name": "bad-dest",
                "cron": "0 0 3 * * *",
                "format": "json",
                "scope": { "kind": "full", "include": [] },
                "destination": { "kind": "local_path", "path": bad },
                "password_ref": null,
                "allow_plaintext": true,
                "enabled": true,
            });
            let (status, resp) =
                server.request("POST", "sys/scheduled-exports", body.as_object().cloned(), Some(&token), None).unwrap();
            assert_eq!(status, 400, "create with path {bad:?} must be 400: {resp:?}");
        }

        // Create a valid schedule, then try to update it to an empty path.
        let good = create_schedule(&server, &token, "good-dest", "/tmp/bv-dest-valid");
        let body = json!({
            "name": "good-dest",
            "cron": "0 0 3 * * *",
            "format": "json",
            "scope": { "kind": "full", "include": [] },
            "destination": { "kind": "local_path", "path": "" },
            "password_ref": null,
            "allow_plaintext": true,
            "enabled": true,
        });
        let (status, resp) = server
            .request("PUT", &format!("sys/scheduled-exports/{good}"), body.as_object().cloned(), Some(&token), None)
            .unwrap();
        assert_eq!(status, 400, "update to empty path must be 400: {resp:?}");
    }
}

#[cfg(test)]
mod exchange_export_route_tests {
    //! Coverage for the `/sys/exchange/export` request-body contract, driven
    //! through the real actix pipeline.
    //!
    //! A rejected body used to answer with a bare `Request is invalid.`, which
    //! is what a newer GUI asking for a scope this build does not know looks
    //! like on the wire — indistinguishable from a genuinely malformed
    //! request. These tests pin the descriptive replacements.

    use serde_json::json;

    use crate::test_utils::TestHttpServer;

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn unknown_scope_kind_names_the_variant() {
        let mut server = TestHttpServer::new("test_exchange_export_bad_scope", true).await;
        server.token = server.root_token.clone();
        let token = server.root_token.clone();

        // Stands in for a client built against a future release: this build
        // has no `every_namespace` scope, so the body cannot deserialize.
        let body = json!({
            "format": "bvx",
            "scope": { "kind": "every_namespace", "include": [] },
            "password": "correct-horse-battery",
        });
        let (status, resp) =
            server.request("POST", "sys/exchange/export", body.as_object().cloned(), Some(&token), None).unwrap();
        assert_eq!(status, 400, "unknown scope kind must be 400: {resp:?}");
        let msg = resp.to_string();
        assert!(
            msg.contains("invalid export request body") && msg.contains("every_namespace"),
            "400 must name the offending value, not just 'Request is invalid.': {resp:?}"
        );
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn bvx_without_password_says_so() {
        let mut server = TestHttpServer::new("test_exchange_export_no_password", true).await;
        server.token = server.root_token.clone();
        let token = server.root_token.clone();

        let body = json!({
            "format": "bvx",
            "scope": { "kind": "full", "include": [] },
        });
        let (status, resp) =
            server.request("POST", "sys/exchange/export", body.as_object().cloned(), Some(&token), None).unwrap();
        assert_eq!(status, 400, "missing password must be 400: {resp:?}");
        assert!(resp.to_string().contains("password required"), "400 must name the missing password: {resp:?}");
    }

    /// The scope this release added must survive the round trip the GUI makes,
    /// so a future skew failure can be attributed to the *server*, not the
    /// request shape.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn all_namespaces_scope_is_accepted() {
        let mut server = TestHttpServer::new("test_exchange_export_all_ns_http", true).await;
        server.token = server.root_token.clone();
        let token = server.root_token.clone();

        let body = json!({
            "format": "bvx",
            "scope": { "kind": "all_namespaces", "include": [] },
            "password": "correct-horse-battery",
        });
        let (status, resp) =
            server.request("POST", "sys/exchange/export", body.as_object().cloned(), Some(&token), None).unwrap();
        assert_eq!(status, 200, "all_namespaces export must be accepted: {resp:?}");
        assert_eq!(resp["format"].as_str(), Some("bvx"));
        assert!(resp["size_bytes"].as_u64().unwrap_or(0) > 0, "export must produce bytes: {resp:?}");
    }

    /// Regression (T536): a `full` export sent with the namespace header read
    /// the root namespace. It reads the header's namespace, as that namespace's
    /// bundle, and a token that may not operate there is refused even though a
    /// root-namespace policy grants it the route.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn a_full_export_reads_the_header_namespace_for_a_token_allowed_there() {
        use base64::Engine;

        let mut server = TestHttpServer::new("test_exchange_export_session_namespace", true).await;
        server.token = server.root_token.clone();
        let root = server.root_token.clone();
        let tenant = [("X-BastionVault-Namespace", "tenant-a")];
        let ok = |status: u16| status == 200 || status == 204;

        // Namespace creation seeds `resources/`; root has its own.
        let (status, resp) = server
            .request("POST", "sys/namespaces/tenant-a", json!({}).as_object().cloned(), Some(&root), None)
            .unwrap();
        assert!(ok(status), "namespace create: {status} {resp:?}");
        let resource = |host: &str| json!({ "type": "server", "hostname": host }).as_object().cloned();
        let (status, resp) = server
            .request_with_headers(
                "POST",
                "resources/resources/tenant-box",
                resource("t.example"),
                Some(&root),
                None,
                &tenant,
            )
            .unwrap();
        assert!(ok(status), "tenant resource: {status} {resp:?}");
        let (status, resp) =
            server.request("POST", "resources/resources/root-box", resource("r.example"), Some(&root), None).unwrap();
        assert!(ok(status), "root resource: {status} {resp:?}");

        let export = json!({ "format": "json", "allow_plaintext": true, "scope": { "kind": "full", "include": [] } });
        let export = export.as_object().cloned();
        let (status, resp) = server
            .request_with_headers("POST", "sys/exchange/export", export.clone(), Some(&root), None, &tenant)
            .unwrap();
        assert_eq!(status, 200, "{resp:?}");
        assert_eq!(resp["namespaces"], json!(["tenant-a"]));
        let file = base64::engine::general_purpose::STANDARD.decode(resp["file_b64"].as_str().unwrap()).unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&file).unwrap();
        let ids = |v: &serde_json::Value| -> Vec<String> {
            v["resources"].as_array().into_iter().flatten().filter_map(|r| r["id"].as_str().map(String::from)).collect()
        };
        assert!(ids(&doc["items"]).is_empty(), "nothing at the top level: {doc}");
        let bundle = &doc["items"]["namespaces"][0];
        assert_eq!(bundle["path"], "tenant-a");
        assert_eq!(ids(&bundle["items"]), vec!["tenant-box".to_string()]);

        // A root-bound, non-child-visible token whose policy grants the route.
        let policy = json!({ "policy": "path \"sys/exchange/export\" { capabilities = [\"create\", \"update\"] }" });
        let (status, resp) =
            server.request("POST", "sys/policy/exporter", policy.as_object().cloned(), Some(&root), None).unwrap();
        assert!(ok(status), "policy write: {status} {resp:?}");
        let create = json!({ "policies": ["exporter"], "ttl": "1h" }).as_object().cloned();
        let (status, resp) = server.request("POST", "auth/token/create", create, Some(&root), None).unwrap();
        assert_eq!(status, 200, "{resp:?}");
        let exporter = resp["auth"]["client_token"].as_str().unwrap().to_string();

        let (status, resp) =
            server.request("POST", "sys/exchange/export", export.clone(), Some(&exporter), None).unwrap();
        assert_eq!(status, 200, "its own (root) namespace exports: {resp:?}");
        let (status, resp) =
            server.request_with_headers("POST", "sys/exchange/export", export, Some(&exporter), None, &tenant).unwrap();
        assert_eq!(status, 403, "naming a namespace the token may not operate in: {resp:?}");
        assert!(resp.get("file_b64").is_none(), "a refusal carries no data: {resp:?}");
    }

    /// Regression (T537): import, preview and apply wrote top-level items to
    /// root and every bundle wherever it named. From a tenant session a
    /// root-layout file lands in the tenant; a token that may not operate in a
    /// namespace the file writes is refused, and nothing is written.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn an_import_lands_in_the_session_namespace_for_a_token_allowed_there() {
        use base64::Engine;

        let mut server = TestHttpServer::new("test_exchange_import_session_namespace", true).await;
        server.token = server.root_token.clone();
        let root = server.root_token.clone();
        let server = server;
        let tenant = [("X-BastionVault-Namespace", "tenant-a")];
        let ok = |status: u16| status == 200 || status == 204;
        let post = |path: &str, body: serde_json::Value, token: &str, headers: &[(&str, &str)]| {
            server.request_with_headers("POST", path, body.as_object().cloned(), Some(token), None, headers).unwrap()
        };
        // A missing resource answers 404 with an empty body, which the harness
        // reports as a JSON EOF; any other failure is a test failure.
        let hostname = |headers: &[(&str, &str)]| -> Option<String> {
            match server.request_with_headers("GET", "resources/resources/box", None, Some(&root), None, headers) {
                Ok((200, resp)) => resp["data"]["hostname"].as_str().map(String::from),
                Ok(_) => None,
                Err(e) if format!("{e:?}").contains("EOF while parsing") => None,
                Err(e) => panic!("resource read failed: {e:?}"),
            }
        };
        let delete_box = |headers: &[(&str, &str)]| {
            let (status, resp) = server
                .request_with_headers("DELETE", "resources/resources/box", None, Some(&root), None, headers)
                .unwrap();
            assert!(ok(status), "delete: {status} {resp:?}");
        };
        let export = |token: &str, headers: &[(&str, &str)]| -> String {
            let body = json!({
                "format": "json", "allow_plaintext": true,
                "scope": { "kind": "selective", "include": [{ "type": "resource", "id": "box" }] },
            });
            let (status, resp) = post("sys/exchange/export", body, token, headers);
            assert_eq!(status, 200, "export: {resp:?}");
            let bytes = base64::engine::general_purpose::STANDARD.decode(resp["file_b64"].as_str().unwrap()).unwrap();
            String::from_utf8(bytes).unwrap()
        };
        let import_body = |file: &str| json!({ "file": file, "format": "json", "allow_plaintext": true });

        let (status, resp) = post("sys/namespaces/tenant-a", json!({}), &root, &[]);
        assert!(ok(status), "namespace create: {status} {resp:?}");
        let (status, resp) =
            post("resources/resources/box", json!({ "type": "server", "hostname": "root.example" }), &root, &[]);
        assert!(ok(status), "root resource: {status} {resp:?}");
        let root_file = export(&root, &[]);
        delete_box(&[]);

        // Single-shot, then preview + apply, from the tenant session.
        let (status, resp) = post("sys/exchange/import", import_body(&root_file), &root, &tenant);
        assert_eq!(status, 200, "{resp:?}");
        assert_eq!(hostname(&tenant).as_deref(), Some("root.example"));
        assert_eq!(hostname(&[]), None, "root must not be written");
        delete_box(&tenant);
        let (status, resp) = post("sys/exchange/import/preview", import_body(&root_file), &root, &tenant);
        assert_eq!(status, 200, "{resp:?}");
        let labels: Vec<&str> = resp["items"].as_array().unwrap().iter().filter_map(|i| i["mount"].as_str()).collect();
        assert!(!labels.is_empty() && labels.iter().all(|m| m.starts_with("tenant-a/")), "{labels:?}");
        let (status, resp) = post("sys/exchange/import/apply", json!({ "token": resp["token"] }), &root, &tenant);
        assert_eq!(status, 200, "{resp:?}");
        assert_eq!(hostname(&tenant).as_deref(), Some("root.example"));
        assert_eq!(hostname(&[]), None, "root must not be written");

        // A root-bound, non-child-visible token whose policy grants the route.
        let tenant_file = export(&root, &tenant);
        delete_box(&tenant);
        let policy = json!({ "policy": "path \"sys/exchange/import\" { capabilities = [\"create\", \"update\"] }" });
        let (status, resp) = post("sys/policy/importer", policy, &root, &[]);
        assert!(ok(status), "policy write: {status} {resp:?}");
        let (status, resp) = post("auth/token/create", json!({ "policies": ["importer"], "ttl": "1h" }), &root, &[]);
        assert_eq!(status, 200, "{resp:?}");
        let importer = resp["auth"]["client_token"].as_str().unwrap().to_string();

        let (status, resp) = post("sys/exchange/import", import_body(&tenant_file), &importer, &[]);
        assert_eq!(status, 403, "a bundle for a namespace the token may not write: {resp:?}");
        let (status, resp) = post("sys/exchange/import", import_body(&root_file), &importer, &tenant);
        assert_eq!(status, 403, "a session namespace the token may not use: {resp:?}");
        assert_eq!(hostname(&tenant), None, "a refused import writes nothing");
        assert_eq!(hostname(&[]), None, "a refused import writes nothing");
    }

    /// Regression: the import resources had no body limit, so actix's 256 KiB
    /// default answered a plain-text 413 for any real `.bvx`, which the client
    /// surfaced as `json: expected value at line 1 column 1`.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn an_import_larger_than_the_actix_default_is_not_rejected_for_size() {
        let mut server = TestHttpServer::new("test_exchange_import_large_body", true).await;
        server.token = server.root_token.clone();
        let root = server.root_token.clone();
        let server = server;

        // A valid-shaped file padded past 256 KiB; the document itself may be
        // refused (400/403), but never for its size.
        let file = format!("{{\"pad\":\"{}\"}}", "a".repeat(400 * 1024));
        for path in ["sys/exchange/import/preview", "sys/exchange/import"] {
            let body = json!({ "file": file, "format": "json", "allow_plaintext": true });
            let result = server.request("POST", path, body.as_object().cloned(), Some(&root), None);
            match result {
                Ok((status, resp)) => assert_ne!(status, 413, "{path}: rejected for size: {resp:?}"),
                // A non-JSON body (actix's plain-text 413) fails to parse here.
                Err(e) => panic!("{path}: non-JSON reply, likely the size limit: {e:?}"),
            }
        }
    }
}

#[cfg(test)]
mod sys_init_version_tests {
    //! `v1/sys/init` is frozen (AGENTS.md §7): T454 phase 5 added the HSM
    //! pool recovery-share fields on `v2/sys/init` only. A `v1` request that
    //! carries them behaves exactly as before phase 5 (the fields are ignored
    //! and never reach the seal provider); `v2` passes them on.

    use serde_json::json;

    use crate::test_utils::TestHttpServer;

    fn uninitialized(name: &str) -> TestHttpServer {
        let mut server = TestHttpServer::new_without_init(name, true);
        // Address `v1/…` and `v2/…` explicitly.
        server.url_prefix = format!("http://{}", server.listen_addr);
        server
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn v1_init_never_takes_the_recovery_fields_and_v2_does() {
        let server = uninitialized("test_sys_init_v1_v2_recovery_fields");
        let body = json!({
            "secret_shares": 1,
            "secret_threshold": 1,
            "recovery_shares": 5,
            "recovery_threshold": 3,
        });

        // v2 hands them to the provider, which refuses them on a Shamir seal
        // (no recovery key) before anything is written.
        let (status, resp) = server.write("v2/sys/init", body.as_object().cloned(), None).unwrap();
        assert_ne!(status, 200, "a Shamir seal refuses recovery fields on v2: {resp}");
        let (_, state) = server.read("v1/sys/init", None).unwrap();
        assert_eq!(state["initialized"], false, "refused before anything was written");

        // v1 never sees them: the same body initializes as it did before
        // phase 5, and the response has no `recovery_keys`.
        let (status, resp) = server.write("v1/sys/init", body.as_object().cloned(), None).unwrap();
        assert_eq!(status, 200, "{resp}");
        assert_eq!(resp["keys"].as_array().map(Vec::len), Some(1), "{resp}");
        assert!(resp.get("recovery_keys").is_none(), "v1 never returns recovery shares: {resp}");
        assert!(resp["root_token"].is_string());
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn v1_init_ignores_one_recovery_field_as_it_always_did() {
        let server = uninitialized("test_sys_init_v1_one_recovery_field");
        let body = json!({ "secret_shares": 1, "secret_threshold": 1, "recovery_shares": 5 });
        let (status, resp) = server.write("v1/sys/init", body.as_object().cloned(), None).unwrap();
        assert_eq!(status, 200, "v1 does not validate a field it does not have: {resp}");
    }
}

/// While the HSM seal provider opens, the listener already serves (a slow cluster
/// must not make the node unreachable), so the unauthenticated endpoints a
/// client polls must answer without waiting on storage, and `init` must refuse
/// with 503 instead of telling the caller the seal is Shamir.
#[cfg(all(test, not(feature = "sync_handler")))]
mod seal_bootstrap_window_tests {
    use crate::transport::{body::to_bytes, http::StatusCode, test::TestRequest, web};
    use bastion_vault::test_utils::new_test_bastion_vault;

    use super::{sys_health_request_handler, sys_init, InitRequest};

    #[tokio::test]
    async fn health_and_seal_status_answer_sealed_while_the_provider_is_opening() {
        let bvault = new_test_bastion_vault("seal_bootstrap_window_health");
        let core = bvault.core.load().clone();

        // Without the window an uninitialized vault is 501.
        let normal = sys_health_request_handler(TestRequest::default().to_http_request(), web::Data::new(core.clone()))
            .await
            .unwrap();
        assert_eq!(normal.status(), StatusCode::NOT_IMPLEMENTED);

        core.begin_seal_bootstrap();
        let resp = sys_health_request_handler(TestRequest::default().to_http_request(), web::Data::new(core.clone()))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: serde_json::Value = serde_json::from_slice(&to_bytes(resp.into_body()).await.unwrap()).unwrap();
        assert_eq!(body["sealed"], true);

        let resp = super::response_seal_status(web::Data::new(core.clone())).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&to_bytes(resp.into_body()).await.unwrap()).unwrap();
        assert_eq!(body["sealed"], true);
    }

    #[tokio::test]
    async fn init_answers_503_before_it_mentions_the_seal_type() {
        let bvault = new_test_bastion_vault("seal_bootstrap_window_init");
        let core = bvault.core.load().clone();
        core.begin_seal_bootstrap();

        // A bare init would otherwise get "shares required" (400): the Shamir default.
        let payload: InitRequest = serde_json::from_str("{}").unwrap();
        let err = match sys_init(web::Data::new(core.clone()), payload).await {
            Ok(resp) => panic!("init must be refused, got {}", resp.status()),
            Err(e) => e,
        };
        let status = crate::transport::ResponseError::error_response(&err).status();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!core.inited().await.unwrap(), "a refused init must not write anything");
    }
}

#[cfg(test)]
mod cluster_transfer_leader_route_tests {
    //! `POST /v2/sys/cluster/transfer-leader` is a privileged route, registered under `V2_ONLY`.

    use serde_json::json;

    use crate::test_utils::TestHttpServer;

    const ANON: Option<&str> = Some("");

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn transfer_leader_is_privileged_and_v2_only() {
        let mut server = TestHttpServer::new("test_sys_cluster_transfer_leader", true).await;
        server.token = server.root_token.clone();
        let root = server.root_token.clone();
        let body = json!({ "node_id": 2 }).as_object().cloned();

        server.url_prefix = server.url_prefix.replace("/v1", "/v2");

        // No credential, no transfer.
        let (status, resp) = server.request("POST", "sys/cluster/transfer-leader", body.clone(), ANON, None).unwrap();
        assert_eq!(status, 403, "an anonymous caller must be refused: {resp:?}");

        // An authorised caller on a non-clustered backend gets a clear refusal.
        let (status, resp) = server.request("POST", "sys/cluster/transfer-leader", body, Some(&root), None).unwrap();
        assert_eq!(status, 400, "{resp:?}");
    }
}

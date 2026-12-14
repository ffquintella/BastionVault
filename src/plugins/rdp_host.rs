//! The RDP worker's credential release (`features/mcp-brokered-sessions.md`
//! §7.1, T138): the caller-bound `resource_rdp_credential` host call, the
//! RDP analogue of `resource_sql_credential` (`sql_host.rs`). It releases
//! only the grant the vault put on the invocation it built for one agent
//! call, for that call's resource, profile, handle and checked endpoint.

// Check order: manifest kind (`forbidden`), invocation (`no_invocation`),
// core, the `resource-credentials` grant (`not_granted`), the grant on the
// invocation (taken here, so any presentation spends it), strict parameters
// (`bad_request`), then the grant's own rules. Audited either way.

use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::{
    invocation::InvocationCaller,
    manifest::{PluginManifest, ResourceCredentialKind},
    sql_grants::{self, SqlGrantKind},
    sql_host::{codes, RELEASE_EVENT},
};
use crate::{
    audit::AuditEntry,
    kernel_api::VaultCtx,
    modules::resource::agent_rdp::credential::{RdpReleaseRequest, RDP_CREDENTIAL_HOST_CALL},
};

/// The host-call methods this module serves.
pub const METHODS: [&str; 1] = [RDP_CREDENTIAL_HOST_CALL];

const MAX_FIELD_LEN: usize = 256;

fn err(code: &str, detail: impl std::fmt::Display) -> String {
    format!("{code}: {detail}")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RdpCredentialParams {
    resource: String,
    profile: String,
    handle: String,
    endpoint: String,
}

/// Serve one of [`METHODS`]. `caller` is the invocation in flight, or `None`
/// outside one.
pub async fn handle(
    manifest: &PluginManifest,
    core: Option<&std::sync::Arc<dyn VaultCtx>>,
    method: &str,
    params: &Value,
    caller: Option<&InvocationCaller>,
) -> Result<Value, String> {
    if method != RDP_CREDENTIAL_HOST_CALL {
        return Err("unknown_method".to_string());
    }
    if !manifest.capabilities.requests_resource_credentials(ResourceCredentialKind::Rdp) {
        return Err(codes::FORBIDDEN.to_string());
    }
    let caller = caller.ok_or_else(|| codes::NO_INVOCATION.to_string())?;
    let core = core.ok_or_else(|| codes::NO_CORE.to_string())?;
    let mut audit = RdpReleaseAudit::new(manifest, params);
    let result = release(manifest, core.as_ref(), params, caller, &mut audit).await;
    audit.emit(core.as_ref(), caller, &result).await;
    result
}

async fn release(
    manifest: &PluginManifest,
    core: &dyn VaultCtx,
    params: &Value,
    caller: &InvocationCaller,
    audit: &mut RdpReleaseAudit,
) -> Result<Value, String> {
    if !sql_grants::is_live(core.barrier().as_storage(), SqlGrantKind::ResourceCredentials, manifest).await {
        audit.reason = "not_granted".into();
        return Err(err(codes::NOT_GRANTED, "the `resource-credentials` grant is absent or voided"));
    }
    let Some(mut grant) = caller.take_rdp_grant() else {
        audit.reason = "no_rdp_grant".into();
        return Err(err(
            codes::REFUSED,
            "no_rdp_grant: this invocation carries no RDP credential; only the vault's own agent RDP call does, \
             once",
        ));
    };
    audit.session_ref = grant.session_id().to_string();
    audit.secret_id = grant.secret_id().to_string();
    audit.endpoint = grant.endpoint().to_string();
    let p: RdpCredentialParams = serde_json::from_value(params.clone()).map_err(|e| {
        audit.reason = "bad_request".into();
        err(codes::BAD_REQUEST, e)
    })?;
    for (field, value) in
        [("resource", &p.resource), ("profile", &p.profile), ("handle", &p.handle), ("endpoint", &p.endpoint)]
    {
        if value.is_empty() || value.len() > MAX_FIELD_LEN || value.chars().any(char::is_control) {
            audit.reason = "bad_request".into();
            return Err(err(codes::BAD_REQUEST, format!("`{field}` must be 1-{MAX_FIELD_LEN} printable characters")));
        }
    }
    let request =
        RdpReleaseRequest { resource: &p.resource, profile: &p.profile, handle: &p.handle, endpoint: &p.endpoint };
    let released = grant.release(&request, std::time::Instant::now()).map_err(|r| {
        audit.reason = r.reason().to_string();
        err(codes::REFUSED, format!("{}: {}", r.reason(), r.message()))
    })?;
    Ok(Value::Object(released.into_reply()))
}

/// The `resource-credential-release` entry for an RDP release: actor
/// (stamped from the caller), plugin, kind, resource, profile, the call's
/// session id, secret id, endpoint and outcome. Never the value or the
/// handle.
struct RdpReleaseAudit {
    plugin: String,
    resource: String,
    profile: String,
    session_ref: String,
    secret_id: String,
    endpoint: String,
    reason: String,
}

impl RdpReleaseAudit {
    fn new(manifest: &PluginManifest, params: &Value) -> Self {
        let s =
            |k: &str| params.get(k).and_then(Value::as_str).map(|v| v.chars().take(128).collect()).unwrap_or_default();
        Self {
            plugin: manifest.name.clone(),
            resource: s("resource"),
            profile: s("profile"),
            session_ref: String::new(),
            secret_id: String::new(),
            endpoint: String::new(),
            reason: String::new(),
        }
    }

    fn data(&self, result: &Result<Value, String>) -> Map<String, Value> {
        let mut d = Map::new();
        d.insert("plugin".into(), json!(self.plugin));
        d.insert("kind".into(), json!("rdp"));
        d.insert("resource".into(), json!(self.resource));
        d.insert("profile".into(), json!(self.profile));
        d.insert("session_ref".into(), json!(self.session_ref));
        d.insert("secret_id".into(), json!(self.secret_id));
        d.insert("endpoint".into(), json!(self.endpoint));
        match result {
            Ok(_) => {
                d.insert("outcome".into(), json!("released"));
            }
            Err(_) => {
                d.insert("outcome".into(), json!("refused"));
                d.insert("reason".into(), json!(self.reason));
            }
        }
        d
    }

    async fn emit(&self, core: &dyn VaultCtx, caller: &InvocationCaller, result: &Result<Value, String>) {
        let Some(broker) = core.audit_broker() else {
            return;
        };
        if !broker.has_devices() {
            return;
        }
        let mut entry = AuditEntry::event(RELEASE_EVENT, self.data(result), Some(caller.request()), broker.hmac_key());
        if let Err(e) = broker.log(&mut entry).await {
            log::warn!(target: "security", "{RELEASE_EVENT} (rdp) audit failed for plugin `{}`: {e}", self.plugin);
        }
    }
}

#[cfg(test)]
mod tests;

//! The MCP RDP bridge (`features/mcp-brokered-sessions.md` §7, T138): one
//! confirmed RDP call run through the registered RDP worker plugin, as one
//! `write v2/rdp/act` invocation whose caller holds the call's credential
//! grant. The worker redeems it with `resource_rdp_credential`, dials the
//! checked endpoint, applies the actions and answers with raw pixels. On the
//! bastion leg (§7.7) the caller holds no grant and the worker presents a
//! Rustion ticket at the bastion's pinned listener instead.

use std::sync::Arc;

use serde_json::{json, Value};
use tokio::{sync::watch, time::Instant};
use zeroize::{Zeroize, Zeroizing};

use super::{
    invocation::InvocationCaller,
    manifest::{ResourceCredentialKind, RuntimeKind},
    process_supervisor,
    provider::{caller_from_request, caller_json},
    runtime::InvokeOutcome,
    sql_grants::{self, SqlGrantKind},
    ConfigStore, PluginCatalog, PluginRecord,
};
use crate::{
    kernel_api::{mcp_events::AbortCause, VaultCtx},
    logical::Request,
    modules::resource::agent_rdp::{
        frame::decode_transport_frame,
        runner::{AgentRdpCheck, AgentRdpFailure, AgentRdpFrame, AgentRdpFuture, AgentRdpRun, AgentRdpRunner, RdpLeg},
    },
};

/// The worker's operation: one call, start to finish.
pub const RDP_ACT_OP: (&str, &str) = ("write", "v2/rdp/act");

/// The runner the facade installs at assembly.
pub struct PluginAgentRdpRunner;

impl AgentRdpRunner for PluginAgentRdpRunner {
    fn preflight<'a>(&'a self, ctx: Arc<dyn VaultCtx>) -> AgentRdpCheck<'a> {
        Box::pin(async move { eligible_plugin(ctx.as_ref()).await.map(|_| ()) })
    }

    fn run<'a>(
        &'a self,
        ctx: Arc<dyn VaultCtx>,
        caller: Request,
        call: AgentRdpRun,
        abort: watch::Receiver<Option<AbortCause>>,
    ) -> AgentRdpFuture<'a> {
        Box::pin(run(ctx, caller, call, abort))
    }
}

/// The one registered RDP worker: a long-lived, concurrent process plugin
/// requesting the `rdp` credential release under a live
/// `resource-credentials` grant. None or several refuses: there is no guess.
async fn eligible_plugin(
    ctx: &dyn VaultCtx,
) -> Result<(PluginRecord, std::collections::BTreeMap<String, String>), AgentRdpFailure> {
    let barrier = ctx.barrier();
    let storage = barrier.as_storage();
    let unavailable = |m: String| AgentRdpFailure::Unavailable(m);
    let manifests = PluginCatalog::new()
        .list(storage)
        .await
        .map_err(|e| unavailable(format!("the plugin catalog could not be read: {e}")))?;
    let eligible: Vec<_> = manifests
        .into_iter()
        .filter(|m| {
            matches!(m.runtime, RuntimeKind::Process)
                && m.capabilities.long_lived
                && m.capabilities.concurrent
                && m.capabilities.requests_resource_credentials(ResourceCredentialKind::Rdp)
        })
        .collect();
    let manifest = match eligible.as_slice() {
        [one] => one,
        [] => {
            return Err(unavailable(
                "no RDP worker plugin (long-lived, resource_credentials = [\"rdp\"]) is registered".into(),
            ))
        }
        many => {
            let names: Vec<&str> = many.iter().map(|m| m.name.as_str()).collect();
            return Err(unavailable(format!(
                "more than one RDP worker plugin is registered ({}); an agent's call is not routed by guess",
                names.join(", ")
            )));
        }
    };
    if let Ok(Some(rec)) = super::quarantine::lookup(storage, &manifest.name).await {
        return Err(unavailable(rec.describe(&manifest.name)));
    }
    if !sql_grants::is_live(storage, SqlGrantKind::ResourceCredentials, manifest).await {
        return Err(unavailable(format!(
            "plugin `{}` has no live `resource-credentials` grant; an administrator approves it at \
             v2/sys/plugins/{}/grants/resource-credentials",
            manifest.name, manifest.name
        )));
    }
    let record = PluginCatalog::new()
        .get(storage, &manifest.name)
        .await
        .map_err(|e| unavailable(format!("plugin `{}` could not be loaded: {e}", manifest.name)))?
        .ok_or_else(|| unavailable(format!("plugin `{}` is not registered", manifest.name)))?;
    let config = ConfigStore::new().get(storage, &manifest.name).await.unwrap_or_default();
    Ok((record, config))
}

/// A stable code: lower-case ASCII and `_`.
fn is_code(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

/// The worker's `{error: "code: message"}`, split; a code-less error is
/// `worker_error`.
fn worker_error(response: &[u8]) -> (String, String) {
    let text = serde_json::from_slice::<Value>(response)
        .ok()
        .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| String::from_utf8_lossy(response).chars().take(512).collect());
    match text.split_once(": ").filter(|(c, _)| is_code(c)) {
        Some((code, rest)) => (code.to_string(), rest.to_string()),
        None => ("worker_error".to_string(), text),
    }
}

/// The invocation's `data`: everything the worker needs except the secret.
/// Direct: the target and the handle the worker fetches the login with, in
/// exactly the shape workers before the bastion leg parse. Bastion
/// (`target.route = "bastion"`): the listener, its pin and the ticket, no
/// handle and `security: "rustion-tls"`; a worker that predates it refuses
/// the unknown `route` key, so nothing is dialed by a worker that cannot do
/// it right.
pub fn act_request(call: &AgentRdpRun) -> Value {
    let (target, credential_handle, security) = match &call.leg {
        RdpLeg::Direct { credential } => (
            json!({
                "endpoint": call.target.endpoint.to_string(),
                "server_name": call.target.server_name,
                "tls_pin_sha256": call.target.tls_pin_sha256,
            }),
            Some(credential.handle()),
            "nla",
        ),
        RdpLeg::Bastion { ticket } => (
            json!({
                "route": "bastion",
                "endpoint": call.target.endpoint.to_string(),
                "server_name": call.target.server_name,
                "tls_pin_sha256": call.target.tls_pin_sha256,
                "ticket": ticket.as_str(),
            }),
            None,
            "rustion-tls",
        ),
    };
    let mut data = json!({
        "session_id": call.session_id,
        "resource": call.resource,
        "profile": call.profile_id,
        "target": target,
        "security": security,
        "desktop": { "width": call.desktop_width, "height": call.desktop_height },
        "actions": call.actions,
        "timeout_ms": call.timeout.as_millis() as u64,
    });
    if let Some(handle) = credential_handle {
        data["credential_handle"] = Value::String(handle.to_string());
    }
    data
}

/// Wipe every string of the invocation's data once it is serialized: it
/// holds the handle or the ticket, and the actions' typed text.
fn wipe(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Object(m) => m.values_mut().for_each(wipe),
        _ => {}
    }
}

/// The worker's answer, as a frame: exactly one desktop of raw pixels.
pub fn frame_from_answer(data: &Value) -> Result<AgentRdpFrame, AgentRdpFailure> {
    let failed = |m: String| AgentRdpFailure::Failed(m);
    let n = |k: &str| data.get(k).and_then(Value::as_u64).and_then(|v| u32::try_from(v).ok());
    let s = |k: &str| data.get(k).and_then(Value::as_str);
    let (Some(width), Some(height), Some(applied)) = (n("width"), n("height"), n("actions_applied")) else {
        return Err(failed("the worker's answer has no width, height or actions_applied".into()));
    };
    let rgb = decode_transport_frame(
        width,
        height,
        s("pixel_format").unwrap_or_default(),
        s("encoding").unwrap_or_default(),
        s("pixels").unwrap_or_default(),
    )
    .map_err(failed)?;
    Ok(AgentRdpFrame {
        width,
        height,
        rgb,
        actions_applied: applied,
        security: s("security").unwrap_or_default().to_string(),
    })
}

async fn run(
    ctx: Arc<dyn VaultCtx>,
    caller_req: Request,
    call: AgentRdpRun,
    mut abort: watch::Receiver<Option<AbortCause>>,
) -> Result<AgentRdpFrame, AgentRdpFailure> {
    let deadline = Instant::now() + call.timeout;
    let (record, config) = eligible_plugin(ctx.as_ref()).await?;
    let data = act_request(&call);
    // The direct leg's grant goes on the invocation; the bastion leg's
    // invocation carries none, so `resource_rdp_credential` refuses it
    // (`no_rdp_grant`) whatever the worker presents.
    let caller = match call.leg {
        RdpLeg::Direct { credential } => InvocationCaller::for_agent_rdp_call(&caller_req, *credential),
        RdpLeg::Bastion { .. } => InvocationCaller::from_request(&caller_req),
    }
    .ok_or_else(|| AgentRdpFailure::Failed("the agent call has no authenticated caller".into()))?;
    let identity = caller_from_request(&caller_req);
    let (op, path) = RDP_ACT_OP;
    let mut envelope = json!({ "op": op, "path": path, "data": data, "caller": caller_json(&identity) });
    let input = serde_json::to_vec(&envelope).map(Zeroizing::new);
    wipe(&mut envelope["data"]);
    let input = input.map_err(|e| AgentRdpFailure::Failed(e.to_string()))?;
    let name = record.manifest.name.clone();
    let _guard = super::reload_lock::acquire_invoke(&name).await;
    // The call's own timeout (`rdp_call_timeout_secs`, up to 120 s), not the
    // supervisor's 30 s default `invoke_record` applies: one invocation
    // spans the whole logon, the actions and the capture.
    let invocation = process_supervisor::invoke_bound(
        &record.manifest,
        &record.binary,
        &input,
        Some(ctx.clone()),
        config,
        Some(caller),
        None,
        call.timeout,
    );
    // Dropping the invocation cancels it in the worker (the mux's
    // in-flight guard); the worker ends its RDP session on cancel.
    let output = tokio::select! {
        out = invocation => out.map_err(|e| AgentRdpFailure::Failed(format!("plugin `{name}` could not be invoked: {e}")))?,
        // Set before the invocation started, this deadline fires before
        // invoke_bound's own, so a slow call ends as `TimedOut`.
        _ = tokio::time::sleep_until(deadline) => return Err(AgentRdpFailure::TimedOut),
        cause = async { loop {
            if let Some(cause) = *abort.borrow() { return cause; }
            if abort.changed().await.is_err() { std::future::pending::<()>().await; }
        } } => return Err(AgentRdpFailure::Aborted(cause)),
    };
    if let InvokeOutcome::PluginError(_) = output.outcome {
        let (reason, message) = worker_error(&output.response);
        return Err(AgentRdpFailure::Refused { reason, message });
    }
    let parsed: Value = serde_json::from_slice(&output.response)
        .map_err(|_| AgentRdpFailure::Failed(format!("plugin `{name}` answered with something that is not JSON")))?;
    frame_from_answer(parsed.get("data").unwrap_or(&Value::Null))
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;

    use super::*;

    #[test]
    fn a_worker_error_keeps_its_code() {
        assert_eq!(
            worker_error(br#"{"error":"nla_required: the target offered no CredSSP"}"#),
            ("nla_required".into(), "the target offered no CredSSP".into())
        );
        assert_eq!(worker_error(br#"{"error":"Boom happened"}"#).0, "worker_error");
        assert_eq!(worker_error(b"not json").0, "worker_error");
    }

    fn call(leg: RdpLeg, endpoint: &str, pin: Option<&str>) -> AgentRdpRun {
        use crate::modules::resource::agent_rdp::runner::RdpDialTarget;
        AgentRdpRun {
            namespace: String::new(),
            resource: "win-01".into(),
            profile_id: "p_rdp".into(),
            session_id: "ar_1".into(),
            target: RdpDialTarget {
                endpoint: endpoint.parse().unwrap(),
                server_name: "host.test".into(),
                tls_pin_sha256: pin.map(str::to_string),
            },
            leg,
            actions: vec![],
            desktop_width: 1280,
            desktop_height: 800,
            timeout: std::time::Duration::from_secs(45),
        }
    }

    /// The direct invocation keeps the shape every worker parses; the
    /// bastion one adds `target.route`, the pin and the ticket, and carries
    /// no credential handle (T138, §7.7).
    #[test]
    fn the_invocation_shape_follows_the_leg() {
        use crate::modules::resource::agent_rdp::credential::{RdpCredentialGrant, RdpSecret};
        let grant = RdpCredentialGrant::new(
            "",
            "win-01",
            "p_rdp",
            "ar_1",
            "login",
            "10.0.0.20:3389".parse().unwrap(),
            std::time::Duration::from_secs(45),
            RdpSecret::Password { username: "u".into(), password: Zeroizing::new("pw".into()) },
        );
        let handle = grant.handle().to_string();
        let direct = act_request(&call(RdpLeg::Direct { credential: Box::new(grant) }, "10.0.0.20:3389", None));
        assert_eq!(direct["credential_handle"], json!(handle));
        assert_eq!(direct["security"], json!("nla"));
        let keys: Vec<&String> = direct["target"].as_object().unwrap().keys().collect();
        assert_eq!(keys, ["endpoint", "server_name", "tls_pin_sha256"], "no `route` key on the direct leg");

        let pin = "ab".repeat(32);
        let ticket = "tkt_0123456789abcdef0123456789abcdef";
        let bastion = act_request(&call(
            RdpLeg::Bastion { ticket: Zeroizing::new(ticket.into()) },
            "192.0.2.10:3390",
            Some(&pin),
        ));
        assert!(bastion.get("credential_handle").is_none(), "no credential on the bastion leg");
        assert_eq!(bastion["security"], json!("rustion-tls"));
        assert_eq!(
            bastion["target"],
            json!({ "route": "bastion", "endpoint": "192.0.2.10:3390", "server_name": "host.test",
                    "tls_pin_sha256": pin, "ticket": ticket })
        );
        let mut wiped = bastion.clone();
        wipe(&mut wiped);
        assert!(!wiped.to_string().contains(ticket));
    }

    #[test]
    fn the_answer_must_be_one_desktop_of_pixels() {
        let rgb = vec![7u8; 1280 * 800 * 3];
        let pixels = base64::engine::general_purpose::STANDARD.encode(&rgb);
        let good = json!({ "width": 1280, "height": 800, "actions_applied": 2, "pixel_format": "rgb8",
                           "encoding": "raw", "pixels": pixels, "security": "nla" });
        let frame = frame_from_answer(&good).unwrap();
        assert_eq!((frame.width, frame.height, frame.actions_applied, frame.security.as_str()), (1280, 800, 2, "nla"));
        assert_eq!(frame.rgb.len(), rgb.len());
        let mut bad = good.clone();
        bad["width"] = json!(1920);
        assert!(frame_from_answer(&bad).is_err());
        let mut bad = good;
        bad.as_object_mut().unwrap().remove("actions_applied");
        assert!(frame_from_answer(&bad).is_err());
    }
}

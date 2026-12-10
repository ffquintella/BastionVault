//! The MCP SQL bridge (`features/mcp-sql.md` §6): one confirmed SQL call run
//! through the SQL browser plugin as the operator principal the resource
//! engine built. Open, execute, read, close: four kinds of ordinary plugin
//! invocations with a host-built caller. No plugin or ABI change.

use std::{sync::Arc, time::Duration};

use base64::Engine as _;
use rand::Rng;
use serde_json::{json, Map, Value};
use tokio::{sync::watch, time::Instant};
use zeroize::Zeroizing;

use super::{
    invocation::InvocationCaller,
    logical_backend::invoke_record,
    manifest::ResourceCredentialKind,
    provider::{caller_from_request, caller_json},
    runtime::InvokeOutcome,
    ConfigStore, PluginCatalog, PluginRecord,
};
use crate::{
    kernel_api::{mcp_events::AbortCause, VaultCtx},
    logical::Request,
    modules::resource::agent_sql::runner::{
        AgentSqlFailure, AgentSqlFuture, AgentSqlOutput, AgentSqlRun, AgentSqlRunner,
    },
};

/// The close after a run has this budget of its own.
const CLOSE_BUDGET: Duration = Duration::from_secs(5);
/// How long to wait between two empty pages of a running statement.
const PAGE_POLL: Duration = Duration::from_millis(100);

/// The runner the facade installs at assembly.
pub struct PluginAgentSqlRunner;

impl AgentSqlRunner for PluginAgentSqlRunner {
    fn run<'a>(
        &'a self,
        ctx: Arc<dyn VaultCtx>,
        caller: Request,
        call: AgentSqlRun,
        abort: watch::Receiver<Option<AbortCause>>,
    ) -> AgentSqlFuture<'a> {
        Box::pin(run(ctx, caller, call, abort))
    }
}

/// The one registered plugin that can run SQL for an agent: a SQL console
/// with the `sql` credential release, long-lived so a session outlives an
/// invocation. None or several refuses: there is no guess.
pub async fn eligible_plugin(
    ctx: &dyn VaultCtx,
) -> Result<(PluginRecord, std::collections::BTreeMap<String, String>), AgentSqlFailure> {
    let barrier = ctx.barrier();
    let storage = barrier.as_storage();
    let unavailable = |m: String| AgentSqlFailure::Unavailable(m);
    let manifests = PluginCatalog::new()
        .list(storage)
        .await
        .map_err(|e| unavailable(format!("the plugin catalog could not be read: {e}")))?;
    let eligible: Vec<_> = manifests
        .into_iter()
        .filter(|m| {
            m.capabilities.sql_console
                && m.capabilities.long_lived
                && m.capabilities.requests_resource_credentials(ResourceCredentialKind::Sql)
        })
        .collect();
    let manifest = match eligible.as_slice() {
        [one] => one,
        [] => return Err(unavailable("no SQL browser plugin (sql_console, long-lived) is registered".into())),
        many => {
            let names: Vec<&str> = many.iter().map(|m| m.name.as_str()).collect();
            return Err(unavailable(format!(
                "more than one SQL browser plugin is registered ({}); an agent's call is not routed by guess",
                names.join(", ")
            )));
        }
    };
    if let Ok(Some(rec)) = super::quarantine::lookup(storage, &manifest.name).await {
        return Err(unavailable(rec.describe(&manifest.name)));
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

/// The plugin's `{error: "code: message"}`, split. A host refusal the plugin
/// passes on reads `refused: <reason>: …`; the reason is the code then, as
/// the host's own release audit reads it.
fn plugin_error(response: &[u8]) -> (String, String) {
    let text = serde_json::from_slice::<Value>(response)
        .ok()
        .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| String::from_utf8_lossy(response).into_owned());
    let Some((code, rest)) = text.split_once(": ").filter(|(c, _)| is_code(c)) else {
        return ("plugin_error".to_string(), text);
    };
    match rest.split_once(": ") {
        Some((inner, message)) if code == "refused" && is_code(inner) => (inner.to_string(), message.to_string()),
        _ => (code.to_string(), rest.to_string()),
    }
}

struct Plugin {
    record: PluginRecord,
    config: std::collections::BTreeMap<String, String>,
    caller: InvocationCaller,
    caller_block: Value,
    entity_id: String,
}

impl Plugin {
    /// One invocation: `{op, path, data, caller}` → the plugin's `data`.
    async fn invoke(
        &self,
        ctx: &Arc<dyn VaultCtx>,
        op: &str,
        path: &str,
        data: Map<String, Value>,
    ) -> Result<Value, AgentSqlFailure> {
        let name = self.record.manifest.name.clone();
        let envelope = json!({ "op": op, "path": path, "data": Value::Object(data), "caller": self.caller_block });
        let input = Zeroizing::new(serde_json::to_vec(&envelope).map_err(|e| AgentSqlFailure::Failed(e.to_string()))?);
        let _guard = super::reload_lock::acquire_invoke(&name).await;
        let output = invoke_record(
            &name,
            &self.record.manifest,
            &self.record.binary,
            &input,
            ctx.clone(),
            self.config.clone(),
            Some(self.entity_id.as_str()).filter(|e| !e.is_empty()),
            Some(self.caller.clone()),
            None,
        )
        .await
        .map_err(|e| AgentSqlFailure::Failed(format!("plugin `{name}` could not be invoked: {e}")))?;
        if let InvokeOutcome::PluginError(_) = output.outcome {
            let (reason, message) = plugin_error(&output.response);
            return Err(AgentSqlFailure::Refused { reason, message, statements: Vec::new() });
        }
        let parsed: Value = serde_json::from_slice(&output.response).map_err(|_| {
            AgentSqlFailure::Failed(format!("plugin `{name}` answered with something that is not JSON"))
        })?;
        Ok(parsed.get("data").cloned().unwrap_or(Value::Null))
    }
}

/// A fresh nonce for the plugin's MFA gate: 32 random bytes, base64url.
fn nonce() -> Zeroizing<String> {
    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw))
}

fn aborted(abort: &watch::Receiver<Option<AbortCause>>) -> Option<AbortCause> {
    *abort.borrow()
}

async fn run(
    ctx: Arc<dyn VaultCtx>,
    caller_req: Request,
    call: AgentSqlRun,
    abort: watch::Receiver<Option<AbortCause>>,
) -> Result<AgentSqlOutput, AgentSqlFailure> {
    let deadline = Instant::now() + call.timeout;
    let (record, config) = eligible_plugin(ctx.as_ref()).await?;
    let mfa_nonce = call.mfa_redeemed.then(nonce);
    let slot =
        mfa_nonce.as_ref().map(|n| (call.namespace.clone(), call.resource.clone(), call.profile_id.clone(), n.clone()));
    let caller = InvocationCaller::for_agent_call(&caller_req, slot)
        .ok_or_else(|| AgentSqlFailure::Failed("the operator principal has no authenticated caller".into()))?;
    let identity = caller_from_request(&caller_req);
    let plugin =
        Plugin { caller_block: caller_json(&identity), entity_id: identity.entity_id.clone(), record, config, caller };

    // Open: the plugin redeems the nonce (gated profiles) and the host
    // releases the login under its own rules.
    let mut open = Map::new();
    open.insert("resource".into(), json!(call.resource));
    open.insert("profile".into(), json!(call.profile_id));
    if let Some(n) = &mfa_nonce {
        open.insert("mfa_ticket".into(), Value::String(n.to_string()));
    }
    let opened = match tokio::time::timeout_at(deadline, plugin.invoke(&ctx, "write", "v2/sessions", open)).await {
        Ok(result) => result?,
        Err(_) => return Err(AgentSqlFailure::TimedOut),
    };
    let Some(session) = opened.get("session_id").and_then(Value::as_str).map(str::to_string) else {
        return Err(AgentSqlFailure::Failed("the plugin opened a session without an id".into()));
    };
    let engine = opened.get("engine").and_then(Value::as_str).map(str::to_string);

    // From here on the session is closed on every path.
    let result = execute_and_read(&ctx, &plugin, &session, &call, deadline, &abort).await;
    let close_path = format!("v2/sessions/{session}");
    let close = plugin.invoke(&ctx, "delete", &close_path, Map::new());
    match tokio::time::timeout(CLOSE_BUDGET, close).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => log::warn!(target: "security", "MCP SQL session {session} close was refused: {e:?}"),
        Err(_) => log::warn!(target: "security", "MCP SQL session {session} did not close within {CLOSE_BUDGET:?}"),
    }
    result.map(|mut out| {
        out.plugin = plugin.record.manifest.name.clone();
        out.plugin_session = Some(session);
        out.engine = engine;
        out
    })
}

async fn execute_and_read(
    ctx: &Arc<dyn VaultCtx>,
    plugin: &Plugin,
    session: &str,
    call: &AgentSqlRun,
    deadline: Instant,
    abort: &watch::Receiver<Option<AbortCause>>,
) -> Result<AgentSqlOutput, AgentSqlFailure> {
    let mut exec = Map::new();
    exec.insert("sql".into(), json!(call.sql));
    let path = format!("v2/sessions/{session}/execute");
    let started = match tokio::time::timeout_at(deadline, plugin.invoke(ctx, "write", &path, exec)).await {
        Ok(result) => result?,
        Err(_) => return Err(AgentSqlFailure::TimedOut),
    };
    let statements = |v: &Value| v.get("statements").and_then(Value::as_array).cloned().unwrap_or_default();
    match started.get("state").and_then(Value::as_str) {
        Some("running") => {}
        Some("refused") => {
            let message = started.get("message").and_then(Value::as_str).unwrap_or("refused").to_string();
            return Err(AgentSqlFailure::Refused {
                reason: "no_sql_privilege".into(),
                message,
                statements: statements(&started),
            });
        }
        Some("step_up_required") => {
            let action = started.get("action").and_then(Value::as_str).unwrap_or_default().to_string();
            return Err(AgentSqlFailure::StepUpRequired { action });
        }
        other => return Err(AgentSqlFailure::Failed(format!("the plugin answered the run with state {other:?}"))),
    }
    let Some(run) = started.get("run_id").and_then(Value::as_str).map(str::to_string) else {
        return Err(AgentSqlFailure::Failed("the plugin started a run without an id".into()));
    };

    let mut out = AgentSqlOutput::default();
    let mut bytes = 0usize;
    loop {
        if let Some(cause) = aborted(abort) {
            cancel(ctx, plugin, session, &run).await;
            return Err(AgentSqlFailure::Aborted(cause));
        }
        let page_path = format!("v2/sessions/{session}/runs/{run}");
        let page = match tokio::time::timeout_at(deadline, plugin.invoke(ctx, "read", &page_path, Map::new())).await {
            Ok(result) => result?,
            Err(_) => {
                cancel(ctx, plugin, session, &run).await;
                return Err(AgentSqlFailure::TimedOut);
            }
        };
        if let Some(columns) = page.get("columns").and_then(Value::as_array).filter(|c| !c.is_empty()) {
            out.columns = columns.clone();
        }
        for row in page.get("rows").and_then(Value::as_array).into_iter().flatten() {
            let size = serde_json::to_vec(row).map(|v| v.len()).unwrap_or(usize::MAX);
            if out.rows.len() >= call.max_rows || bytes.saturating_add(size) > call.max_bytes {
                out.truncated = true;
                break;
            }
            bytes += size;
            out.rows.push(row.clone());
        }
        out.statements = page.get("messages").and_then(Value::as_array).cloned().unwrap_or_default();
        out.state = page.get("state").and_then(Value::as_str).unwrap_or("unknown").to_string();
        let more = page.get("has_more").and_then(Value::as_bool).unwrap_or(false);
        if out.truncated {
            if more {
                cancel(ctx, plugin, session, &run).await;
            }
            return Ok(out);
        }
        if !more {
            return Ok(out);
        }
        if page.get("rows").and_then(Value::as_array).is_none_or(Vec::is_empty) {
            tokio::time::sleep(PAGE_POLL).await;
        }
    }
}

/// Best effort: the close that follows ends the run regardless.
async fn cancel(ctx: &Arc<dyn VaultCtx>, plugin: &Plugin, session: &str, run: &str) {
    let path = format!("v2/sessions/{session}/runs/{run}/cancel");
    let _ = tokio::time::timeout(CLOSE_BUDGET, plugin.invoke(ctx, "write", &path, Map::new())).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plugin_error_keeps_its_stable_code() {
        let body = br#"{"error":"no_sql_privilege: sql_delete refused on orders"}"#;
        assert_eq!(plugin_error(body), ("no_sql_privilege".into(), "sql_delete refused on orders".into()));
        let body = br#"{"error":"refused: rustion_required: the transport is rustion-required"}"#;
        assert_eq!(plugin_error(body), ("rustion_required".into(), "the transport is rustion-required".into()));
        let body = br#"{"error":"refused: the release was refused"}"#;
        assert_eq!(plugin_error(body), ("refused".into(), "the release was refused".into()));
        assert_eq!(plugin_error(b"boom").0, "plugin_error");
        assert_eq!(plugin_error(br#"{"error":"Not A Code: x"}"#).0, "plugin_error");
    }

    #[test]
    fn nonces_are_fresh_and_url_safe() {
        let (a, b) = (nonce(), nonce());
        assert_ne!(*a, *b);
        assert_eq!(a.len(), 43);
        assert!(a.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    }
}

//! `resources/v2/connect/agent/sql/{query,delegate}`: the routes behind the
//! MCP tool `bv_resource_sql_query` (`features/mcp-sql.md`). One call runs
//! one SQL text through the SQL browser plugin, as the operator who
//! confirmed it; the chain of checks is the spec's §3, in that order.

use serde_json::{json, Map, Value};

pub(crate) use crate::agent_session::{
    check_dispatch_and_binding, check_timeout, emit_refused, AgentCall, CallError, SessionRefusal, SessionTool,
};
use crate::{
    connect_mfa::McpCallBinding,
    errors::RvError,
    kernel_api::{
        mcp_events::{self, McpAuditEvent},
        mcp_sessions::{BrokeredSessionEnv, BrokeredSessionRuntime, BrokeredSessionSettings},
    },
    logical::{Backend, McpBinding, McpOperatorRef, Request, Response},
};

pub mod delegation;
#[cfg(not(feature = "sync_handler"))]
mod query;
pub mod runner;

/// The MCP tool these routes serve.
pub const SQL_QUERY_TOOL: &str = "bv_resource_sql_query";

/// The tool and protocol this route's refusal events name.
pub(crate) const SQL_TOOL: SessionTool = SessionTool { tool: SQL_QUERY_TOOL, protocol: "sql" };

/// Most rows one call returns to the model (`features/mcp-sql.md` §7).
pub const MAX_SQL_RESULT_ROWS: usize = 500;

/// `connect.agent.sql.query`: one SQL call ran through the plugin.
pub const CONNECT_AGENT_SQL_QUERY: &str = "connect.agent.sql.query";
/// `connect.agent.sql.delegated`: an operator lent their identity to a call.
pub const CONNECT_AGENT_SQL_DELEGATED: &str = "connect.agent.sql.delegated";

/// The confirmed SQL text, re-validated with the dispatcher's own rule: the
/// handler does not trust that it was.
pub(crate) fn check_sql(req: &Request) -> Result<String, SessionRefusal> {
    let invalid = |m: String| SessionRefusal::new("mcp_invalid_argument", 400, m);
    let sql = req
        .get_data("sql")
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .ok_or_else(|| invalid("`sql` is required".into()))?;
    bv_mcp::dispatcher::check_sql_text(&sql).map_err(invalid)?;
    Ok(sql)
}

/// `connect.agent.sql.query`, with the spec's fields (§8): the text only as
/// its HMAC and length, never the rows.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct SqlQueryEvent {
    pub session_id: String,
    pub operator: Option<McpOperatorRef>,
    pub pairing_id: Option<String>,
    pub client_name: String,
    pub namespace: String,
    pub binding_reveal_allowed: bool,
    pub resource: String,
    pub profile_id: String,
    pub engine: Option<String>,
    pub plugin: String,
    pub plugin_session: Option<String>,
    pub statement_hmac: Option<String>,
    pub statement_bytes: u64,
    pub mfa_method: Option<String>,
    /// How the operator's identity was lent: always `operator-delegation`.
    pub delegation: String,
    pub state: String,
    pub rows_returned: u64,
    pub truncated: bool,
    pub credential_echo_redacted: bool,
    pub duration_ms: u64,
    pub transcript_id: Option<String>,
    pub operator_confirmation: Option<String>,
}

impl McpAuditEvent for SqlQueryEvent {
    const NAME: &'static str = CONNECT_AGENT_SQL_QUERY;
}

/// `connect.agent.sql.delegated`: never the ticket.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct SqlDelegatedEvent {
    pub operator: McpOperatorRef,
    pub namespace: String,
    pub resource: String,
    pub profile_id: String,
    pub pairing_id: String,
    pub tool: String,
    pub expires_at: String,
}

impl McpAuditEvent for SqlDelegatedEvent {
    const NAME: &'static str = CONNECT_AGENT_SQL_DELEGATED;
}

/// What steps 1-3 established.
#[cfg_attr(feature = "sync_handler", allow(dead_code))]
pub(crate) struct SqlGated {
    pub binding: McpBinding,
    pub sql: String,
    pub env: std::sync::Arc<dyn BrokeredSessionEnv>,
    pub settings: BrokeredSessionSettings,
    pub runtime: BrokeredSessionRuntime,
    pub timeout_secs: u64,
}

/// A required, bounded string field of the delegate body.
fn body_text(req: &Request, key: &str) -> Result<String, RvError> {
    match req.get_data(key) {
        Ok(Value::String(s)) if !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control) => Ok(s),
        _ => Err(crate::bv_error_response_status!(400, &format!("`{key}` is required: 1-128 printable characters"))),
    }
}

#[maybe_async::maybe_async]
impl super::ResourceBackendInner {
    /// `POST resources/v2/connect/agent/sql/query`.
    pub async fn handle_agent_sql_query(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let call = AgentCall::from_request(req);
        match self.agent_sql_query(req).await {
            Ok(data) => Ok(Some(Response::data_response(Some(data)))),
            Err(CallError::Refused(refusal)) => {
                emit_refused(self.core.as_ref(), req, &call, SQL_TOOL, refusal.code).await;
                Err(refusal.into_error())
            }
            Err(CallError::Vault { reason, error }) => {
                emit_refused(self.core.as_ref(), req, &call, SQL_TOOL, reason).await;
                Err(error)
            }
            Err(CallError::Ended(refusal)) => Err(refusal.into_error()),
        }
    }

    async fn agent_sql_query(&self, req: &mut Request) -> Result<Map<String, Value>, CallError> {
        let binding = check_dispatch_and_binding(req)?;
        let sql = check_sql(req)?;
        // No executor feature: the plugin runs the session. A sync build has
        // no plugin host to run it through.
        let compiled = cfg!(not(feature = "sync_handler"));
        let (env, settings, runtime) =
            crate::agent_session::check_switches(self.core.kernel().brokered_sessions(), "sql", compiled, "async")
                .await?;
        let timeout_secs = check_timeout(req, &settings)?;
        self.run_sql(req, SqlGated { binding, sql, env, settings, runtime, timeout_secs }).await
    }

    #[cfg(not(feature = "sync_handler"))]
    async fn run_sql(&self, req: &mut Request, gated: SqlGated) -> Result<Map<String, Value>, CallError> {
        query::prepare_and_run(self, req, gated).await
    }

    #[cfg(feature = "sync_handler")]
    async fn run_sql(&self, _req: &mut Request, _gated: SqlGated) -> Result<Map<String, Value>, CallError> {
        Err(CallError::Refused(SessionRefusal::new(
            "mcp_session_protocol_disabled",
            403,
            "this build has no plugin host to run SQL sessions through",
        )))
    }

    /// `POST resources/v2/connect/agent/sql/delegate` (§5): the operator's
    /// own session lends its identity to one confirmed SQL call.
    pub async fn handle_agent_sql_delegate(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let mut operator = delegation::minting_operator(req)
            .map_err(|m| crate::bv_error_response_status!(403, &format!("mcp_sql_delegation_refused: {m}")))?;
        let resource = crate::kernel_api::policy::canonical_resource(&body_text(req, "resource")?)?;
        let profile_id = body_text(req, "profile_id")?;
        let block = req.get_data("mcp_call").map_err(|_| {
            crate::bv_error_response_status!(400, "`mcp_call` is required: the call this delegation is for")
        })?;
        let mcp_call =
            McpCallBinding::from_request_block(&block).map_err(|m| crate::bv_error_response_status!(400, &m))?;
        if mcp_call.tool != SQL_QUERY_TOOL {
            return Err(crate::bv_error_response_status!(
                400,
                &format!("`mcp_call.tool` must be {SQL_QUERY_TOOL}: only SQL calls run as the operator")
            ));
        }
        let namespace = crate::connect_mfa::caller_namespace(self.core.as_ref(), req).await?;
        delegation::bind_operator_to_call_namespace(&mut operator, &namespace);
        let expect = delegation::DelegationExpect { operator, namespace, resource, profile_id, mcp_call };
        let store = delegation::DelegationStore::new(self.core.as_ref());
        // Opportunistic hygiene; expiry is enforced at redemption anyway.
        if let Err(e) = store.tidy().await {
            log::warn!(target: "security", "connect.agent.sql delegations could not be tidied: {e}");
        }
        let (ticket, record) = store.mint(&expect).await?;
        let event = SqlDelegatedEvent {
            operator: record.operator.clone(),
            namespace: record.namespace.clone(),
            resource: record.resource.clone(),
            profile_id: record.profile_id.clone(),
            pairing_id: record.mcp_call.pairing_id.clone(),
            tool: record.mcp_call.tool.clone(),
            expires_at: record.expires_at.clone(),
        };
        if let Err(e) = mcp_events::emit(self.core.as_ref(), &event, Some(req)).await {
            log::warn!(target: "security", "connect.agent.sql.delegated could not be written to the audit log: {e}");
        }
        let mut data = Map::new();
        data.insert("ticket".into(), json!(ticket));
        data.insert("expires_at".into(), json!(record.expires_at));
        Ok(Some(Response::data_response(Some(data))))
    }
}

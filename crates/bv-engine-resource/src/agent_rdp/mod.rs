//! `resources/v2/connect/agent/rdp/act`: the handler behind the MCP tool
//! `bv_resource_rdp_act` (`features/mcp-brokered-sessions.md` §3, §7,
//! §10-11). One call is one RDP logon through the vault-side worker: the
//! confirmed actions, one screenshot, disconnect.

// The chain is the SSH route's (`agent_session`), plus: the actions
// re-checked with the dispatcher's own rule, the type offering `rdp`, a
// `secret` profile, and a bastion route that hands the worker a Rustion
// ticket instead of the credential (`bastion`), never a direct dial.

use serde_json::{Map, Value};

use crate::{
    agent_session::{
        check_dispatch_and_binding, check_switches, emit_refused, AgentCall, CallError, SessionRefusal, SessionTool,
    },
    errors::RvError,
    kernel_api::mcp_sessions::{BrokeredSessionEnv, BrokeredSessionRuntime, BrokeredSessionSettings},
    logical::{Backend, McpBinding, Request, Response},
};

#[cfg(all(feature = "mcp_sessions_rdp", not(feature = "sync_handler")))]
mod bastion;
pub mod credential;
#[cfg(all(feature = "mcp_sessions_rdp", not(feature = "sync_handler")))]
pub mod frame;
#[cfg(all(feature = "mcp_sessions_rdp", not(feature = "sync_handler")))]
mod profile;
#[cfg(not(feature = "sync_handler"))]
pub mod runner;
#[cfg(all(feature = "mcp_sessions_rdp", not(feature = "sync_handler")))]
mod session;

pub use bv_mcp::dispatcher::{RdpAction, RDP_DESKTOP_HEIGHT, RDP_DESKTOP_WIDTH};

/// The MCP tool this route serves.
pub const RDP_ACT_TOOL: &str = "bv_resource_rdp_act";

/// The tool and protocol this route's refusal events name.
pub(crate) const RDP_TOOL: SessionTool = SessionTool { tool: RDP_ACT_TOOL, protocol: "rdp" };

/// Whether this build carries the RDP executor half (the screenshot
/// encoder and the session task; the worker itself is a plugin).
pub const RDP_EXECUTOR_COMPILED: bool = cfg!(all(feature = "mcp_sessions_rdp", not(feature = "sync_handler")));

/// The confirmed actions, re-validated exactly as the dispatcher validated
/// them (§7.2): the handler does not trust that it was.
pub(crate) fn check_actions(req: &Request) -> Result<Vec<RdpAction>, SessionRefusal> {
    validate_actions(req.get_data("actions").ok().as_ref())
}

fn validate_actions(value: Option<&Value>) -> Result<Vec<RdpAction>, SessionRefusal> {
    bv_mcp::dispatcher::check_rdp_actions(value).map_err(|m| SessionRefusal::new("mcp_invalid_argument", 400, m))
}

/// The optional `timeout_secs`, within the configured RDP call timeout
/// (`rdp_call_timeout_secs`, §12), which is the default.
pub(crate) fn check_rdp_timeout(req: &Request, settings: &BrokeredSessionSettings) -> Result<u64, SessionRefusal> {
    rdp_timeout(req.get_data("timeout_secs").ok(), settings)
}

fn rdp_timeout(value: Option<Value>, settings: &BrokeredSessionSettings) -> Result<u64, SessionRefusal> {
    let ceiling = settings.rdp_call_timeout_secs;
    match value {
        None | Some(Value::Null) => Ok(ceiling),
        Some(v) => match v.as_u64() {
            Some(n) if n >= 1 && n <= ceiling => Ok(n),
            _ => Err(SessionRefusal::new(
                "mcp_invalid_argument",
                400,
                format!(
                    "`timeout_secs` must be 1-{ceiling} on this server (mcp.brokered_sessions.rdp_call_timeout_secs)"
                ),
            )),
        },
    }
}

#[maybe_async::maybe_async]
impl super::ResourceBackendInner {
    /// `POST resources/v2/connect/agent/rdp/act`.
    pub async fn handle_agent_rdp_act(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let call = AgentCall::from_request(req);
        match self.agent_rdp_act(req).await {
            Ok(data) => Ok(Some(Response::data_response(Some(data)))),
            Err(CallError::Refused(refusal)) => {
                emit_refused(self.core.as_ref(), req, &call, RDP_TOOL, refusal.code).await;
                Err(refusal.into_error())
            }
            Err(CallError::Vault { reason, error }) => {
                emit_refused(self.core.as_ref(), req, &call, RDP_TOOL, reason).await;
                Err(error)
            }
            Err(CallError::Ended(refusal)) => Err(refusal.into_error()),
        }
    }

    async fn agent_rdp_act(&self, req: &mut Request) -> Result<Map<String, Value>, CallError> {
        let binding = check_dispatch_and_binding(req)?;
        let actions = check_actions(req)?;
        let (env, settings, runtime) =
            check_switches(self.core.kernel().brokered_sessions(), "rdp", RDP_EXECUTOR_COMPILED, "mcp_sessions_rdp")
                .await?;
        let timeout_secs = check_rdp_timeout(req, &settings)?;
        let gated = RdpGated { binding, actions, env, settings, runtime, timeout_secs };
        self.run_rdp_gated(req, gated).await
    }

    /// Steps 4-10 and the session itself ([`session`]).
    #[cfg(all(feature = "mcp_sessions_rdp", not(feature = "sync_handler")))]
    async fn run_rdp_gated(&self, req: &mut Request, gated: RdpGated) -> Result<Map<String, Value>, CallError> {
        session::prepare_and_run(self, req, gated).await
    }

    /// A build without the executor: `check_switches` has already refused,
    /// so this is never reached; it refuses the same way regardless.
    #[cfg(not(all(feature = "mcp_sessions_rdp", not(feature = "sync_handler"))))]
    async fn run_rdp_gated(&self, _req: &mut Request, _gated: RdpGated) -> Result<Map<String, Value>, CallError> {
        Err(CallError::Refused(SessionRefusal::new(
            "mcp_session_protocol_disabled",
            403,
            "this build has no RDP session executor (cargo feature mcp_sessions_rdp)",
        )))
    }
}

/// What steps 1-3 established.
#[cfg_attr(not(all(feature = "mcp_sessions_rdp", not(feature = "sync_handler"))), allow(dead_code))]
pub(crate) struct RdpGated {
    pub binding: McpBinding,
    pub actions: Vec<RdpAction>,
    pub env: std::sync::Arc<dyn BrokeredSessionEnv>,
    pub settings: BrokeredSessionSettings,
    pub runtime: BrokeredSessionRuntime,
    pub timeout_secs: u64,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The handler refuses what the dispatcher refuses, by the same code.
    #[test]
    fn the_actions_are_rechecked_with_the_dispatchers_rule() {
        let ok = json!([{ "type": "key", "keys": "enter" }]);
        assert_eq!(validate_actions(Some(&ok)).unwrap(), vec![RdpAction::Key { keys: "enter".into() }]);
        for actions in [
            json!(null),
            json!([{ "type": "key", "keys": "ctrl+alt+delete" }]),
            json!([{ "type": "click", "x": 5000, "y": 1 }]),
            json!([{ "type": "type", "text": "a\nb" }]),
            json!(vec![json!({ "type": "wait", "ms": 0 }); 17]),
        ] {
            let err = validate_actions(Some(&actions)).unwrap_err();
            assert_eq!(err.code, "mcp_invalid_argument", "{actions}");
        }
    }

    #[test]
    fn the_rdp_timeout_has_its_own_ceiling() {
        let settings =
            BrokeredSessionSettings { rdp_call_timeout_secs: 45, call_timeout_secs: 20, ..Default::default() };
        assert_eq!(rdp_timeout(None, &settings).unwrap(), 45, "the RDP default, not SSH's");
        assert_eq!(rdp_timeout(Some(json!(30)), &settings).unwrap(), 30);
        for bad in [json!(0), json!(46), json!("10")] {
            assert!(rdp_timeout(Some(bad.clone()), &settings).is_err(), "{bad}");
        }
    }
}

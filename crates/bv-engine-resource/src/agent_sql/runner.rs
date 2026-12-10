//! The seam to the SQL browser plugin (`features/mcp-sql.md` §6). The plugin
//! host lives in the facade, above this crate, so the facade installs the
//! runner at assembly, as it installs the SQL resource source.

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, OnceLock, RwLock},
    time::Duration,
};

use serde_json::Value;
use tokio::sync::watch;

use crate::{
    kernel_api::{mcp_events::AbortCause, VaultCtx},
    logical::Request,
};

/// One confirmed SQL call, as the handler hands it to the runner.
#[derive(Debug, Clone)]
pub struct AgentSqlRun {
    /// Canonical namespace the call runs in (`""` = root).
    pub namespace: String,
    pub resource: String,
    pub profile_id: String,
    /// The SQL text, byte for byte what the operator confirmed.
    pub sql: String,
    /// The whole open-execute-read sequence must finish within this; the
    /// close that follows has a budget of its own.
    pub timeout: Duration,
    /// Most rows read for the model.
    pub max_rows: usize,
    /// Most bytes of row JSON read for the model.
    pub max_bytes: usize,
    /// The handler redeemed the operator's MFA ticket for this exact call:
    /// the runner may satisfy the plugin's own `require_mfa` gate for this
    /// one invocation. Never set for an ungated profile.
    pub mfa_redeemed: bool,
}

/// What a run read.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AgentSqlOutput {
    /// The plugin that ran it.
    pub plugin: String,
    /// The plugin's own session id, for correlation with its events.
    pub plugin_session: Option<String>,
    pub engine: Option<String>,
    /// `done`, `failed` or `cancelled`.
    pub state: String,
    /// The plugin's per-statement messages, as it sent them.
    pub statements: Vec<Value>,
    /// The result columns, as the plugin sent them.
    pub columns: Vec<Value>,
    /// Rows as arrays of cells, at most `max_rows` / `max_bytes`.
    pub rows: Vec<Value>,
    /// The read stopped at a cap; the run was cancelled.
    pub truncated: bool,
}

/// How a run ended without output.
#[derive(Debug, Clone, PartialEq)]
pub enum AgentSqlFailure {
    /// No eligible plugin, its grants are not live, or no runner.
    Unavailable(String),
    /// The plugin refused the text, a statement, or the session: `reason`
    /// is its stable code (`no_sql_privilege`, `rustion_required`, ...).
    Refused { reason: String, message: String, statements: Vec<Value> },
    /// A statement needs a per-action step-up; nothing ran.
    StepUpRequired { action: String },
    /// The deadline passed; the session was closed.
    TimedOut,
    /// Revocation or the kill switch ended it; the session was closed.
    Aborted(AbortCause),
    /// The plugin or its process failed.
    Failed(String),
}

/// What a run's future resolves to.
pub type AgentSqlFuture<'a> = Pin<Box<dyn Future<Output = Result<AgentSqlOutput, AgentSqlFailure>> + Send + 'a>>;

/// Runs one confirmed SQL call through the plugin. `caller` is the operator
/// principal narrowed to the pairing (`features/mcp-sql.md` §6 step 2): the
/// runner builds the plugin's invocation caller from it and from nothing else.
/// It must close the plugin session on every path after a successful open.
pub trait AgentSqlRunner: Send + Sync {
    fn run<'a>(
        &'a self,
        ctx: Arc<dyn VaultCtx>,
        caller: Request,
        call: AgentSqlRun,
        abort: watch::Receiver<Option<AbortCause>>,
    ) -> AgentSqlFuture<'a>;
}

static RUNNER: OnceLock<RwLock<Option<Arc<dyn AgentSqlRunner>>>> = OnceLock::new();

fn slot() -> &'static RwLock<Option<Arc<dyn AgentSqlRunner>>> {
    RUNNER.get_or_init(|| RwLock::new(None))
}

/// Install the facade's runner. First call wins.
pub fn set_agent_sql_runner(runner: Arc<dyn AgentSqlRunner>) {
    let mut slot = slot().write().unwrap_or_else(|p| p.into_inner());
    if slot.is_none() {
        *slot = Some(runner);
    }
}

/// Replace the runner whatever was installed: end-to-end tests stand a test
/// runner in for the plugin. Not compiled into a release build.
#[cfg(any(test, feature = "test-support"))]
pub fn replace_agent_sql_runner_for_tests(runner: Arc<dyn AgentSqlRunner>) {
    *slot().write().unwrap_or_else(|p| p.into_inner()) = Some(runner);
}

/// The installed runner, `None` on a host without one.
pub fn agent_sql_runner() -> Option<Arc<dyn AgentSqlRunner>> {
    slot().read().unwrap_or_else(|p| p.into_inner()).clone()
}

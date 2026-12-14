//! Steps 4-9 of `features/mcp-sql.md` §3, the operator principal, the run
//! through the plugin, and the result's shaping, transcript and event.
//! Everything that can refuse runs before the runner is asked.

use std::sync::Arc;

use bv_kernel_api::{
    mcp_events::{self, AbortCause, AgentAborted, AgentRefused},
    mcp_sessions::BrokeredSessionEnv,
    mcp_transcripts::{
        McpSessionTranscript, SqlTranscript, TranscriptBody, TranscriptStore, TranscriptStream, TranscriptSummary,
        MAX_TRANSCRIPT_STREAM_BYTES,
    },
    VaultCtx,
};
use bv_mcp::{sanitize::sanitize_for_model, untrusted::CredentialScrubber};
use rand::RngExt;
use serde_json::{Map, Value};
use tokio::{sync::watch, time::Instant};

use super::{
    delegation::{DelegationError, DelegationExpect, DelegationStore},
    runner::{agent_sql_runner, AgentSqlFailure, AgentSqlOutput, AgentSqlRun},
    SqlGated, SqlQueryEvent, MAX_SQL_RESULT_ROWS, SQL_QUERY_TOOL,
};
use crate::{
    agent_access,
    agent_limits::{binding_limit_key, SessionPermit},
    agent_session::{
        aborted_refusal, agent_namespace, cause_str, check_destination, destination_policy, now_ms, pairing_id,
        redeem_agent_ticket, refused, resource_type, str_field, watch_revocation, without_code, CallError,
        ScrubberAdapter, SessionRefusal,
    },
    connect_mfa::{caller_namespace, find_profile, McpCallBinding},
    errors::RvError,
    logical::{McpBinding, McpBindingKind, McpOperatorRef, Request, ENTITY_ID_META, USERNAME_META},
    sql_profile::{
        parse_secret_login, parse_sql_profile, resolve_endpoint, sql_gate_flag, sql_offered_by_type,
        SqlCredentialSource, DATABASE_TYPE, SQL_PROTOCOL,
    },
    sql_resource::database_engine,
    type_config, ResourceBackendInner,
};

/// The close after a run has this budget of its own, beyond the call's.
const CLOSE_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

pub(crate) async fn prepare_and_run(
    backend: &ResourceBackendInner,
    req: &mut Request,
    gated: SqlGated,
) -> Result<Map<String, Value>, CallError> {
    // 4. The connect gate on `resources/secrets/<name>/` (policy grants of
    //    the MCP token only), then the record.
    let (resource, profile_id, meta) = backend.connect_target_record(req).await.map_err(|error| {
        let reason =
            if matches!(error, RvError::ErrPermissionDenied) { "permission_denied" } else { "connect_target_refused" };
        CallError::Vault { reason, error }
    })?;
    let not_enabled = |status: u16, m: String| refused("mcp_session_profile_not_agent_enabled", status, m);
    let meta = meta.ok_or_else(|| not_enabled(404, format!("resource `{resource}` not found")))?;
    let profile = find_profile(&meta, &profile_id)
        .ok_or_else(|| not_enabled(404, format!("profile `{profile_id}` not found on resource `{resource}`")))?;
    if str_field(&profile, "protocol") != Some(SQL_PROTOCOL) {
        return Err(not_enabled(403, format!("profile `{profile_id}` is not an sql profile")));
    }

    // 5. The type, resource and profile tiers, the strict profile, and the
    //    type still offering `sql` at all.
    let types = type_config::effective_type_config(backend.core.as_ref(), req).await.map_err(|e| match e {
        type_config::TypeConfigError::Storage(error) => CallError::Vault { reason: "type_config_unreadable", error },
        type_config::TypeConfigError::Malformed(source) => refused(
            "agent_policy_invalid",
            422,
            format!("the {} resource type configuration is not a JSON object", source.as_str()),
        ),
    })?;
    agent_access::check_agent_enabled(types.type_def(resource_type(&meta)), &meta, &profile)
        .map_err(|r| refused(r.code(), r.status(), r.to_string()))?;
    match sql_offered_by_type(types.type_def(DATABASE_TYPE)) {
        Ok(true) => {}
        Ok(false) => return Err(not_enabled(403, "the `database` type's Connect settings do not offer `sql`".into())),
        Err(m) => return Err(refused("agent_policy_invalid", 422, m)),
    }
    let engine = database_engine(&meta).map_err(|r| not_enabled(r.status, r.to_string()))?;
    let parsed = parse_sql_profile(&profile, engine).map_err(|r| not_enabled(r.status, r.to_string()))?;
    let endpoint = resolve_endpoint(&parsed, &meta, engine).map_err(|r| not_enabled(r.status, r.to_string()))?;

    // 6. The operator's delegation for this exact call (always), then the
    //    operator's MFA ticket (gated profiles): the cheap ticket first, so a
    //    bad delegation does not cost the operator a factor.
    let (operator, namespace) = redeem_delegation(backend, req, &gated.binding, &resource, &profile_id).await?;
    let mfa_method = if sql_gate_flag(&profile) {
        let ticket = redeem_agent_ticket(backend, req, &gated.binding, &resource, &profile_id, SQL_QUERY_TOOL).await?;
        Some(ticket.method)
    } else {
        None
    };

    // 8. Rate and concurrency; the permit travels with the session task.
    let permit = backend
        .agent_limiter(gated.env.as_ref())
        .try_acquire(&binding_limit_key(&gated.binding))
        .map_err(|r| refused(r.code(), 429, without_code(&r.to_string(), r.code())))?;

    // 9. The endpoint the plugin will dial, checked against the vault's
    //    destination policy. Best effort: the plugin resolves it again and
    //    applies its own `allowed_networks` (`features/mcp-sql.md` §1).
    let policy = destination_policy(gated.env.as_ref(), &gated.runtime)?;
    check_destination(&gated.env, &policy, endpoint.host.clone(), endpoint.port).await?;

    // The login, read only to scrub it from what comes back; the host
    // releases it to the plugin, never to this path's output.
    let scrubber = login_scrubber(req, &resource, &parsed.credential_source).await?;

    let runner = agent_sql_runner().ok_or_else(|| {
        refused("mcp_sql_unavailable", 503, "this server has no SQL browser plugin host to run the call through")
    })?;
    let caller = operator_request(req, &operator);
    let mut who = req.clone();
    who.body = None;
    who.data = None;
    let max_output = usize::try_from(gated.settings.max_output_bytes).unwrap_or(usize::MAX);
    let run = AgentSqlRun {
        namespace,
        resource: resource.clone(),
        profile_id: profile_id.clone(),
        sql: gated.sql.clone(),
        timeout: std::time::Duration::from_secs(gated.timeout_secs),
        max_rows: MAX_SQL_RESULT_ROWS,
        max_bytes: max_output,
        mfa_redeemed: mfa_method.is_some(),
    };
    let task = SqlTask {
        ctx: backend.core.clone(),
        env: gated.env.clone(),
        token: req.client_token.clone(),
        who,
        binding: gated.binding,
        operator_confirmation: req.mcp_audit.as_ref().and_then(|a| a.operator_confirmation.clone()),
        mfa_method,
        resource,
        profile_id,
        sql: gated.sql,
        max_output_bytes: max_output,
        scrubber,
        session_id: format!("aq_{:016x}", rand::rng().random::<u64>()),
        started_at_ms: now_ms(),
        namespace: agent_namespace(req),
        _permit: permit,
    };
    // Its own task: when the endpoint's timeout drops this request, the
    // run still closes its plugin session and records its transcript.
    match tokio::spawn(task.run(runner, caller, run)).await {
        Ok(outcome) => outcome.map_err(CallError::Ended),
        Err(e) => Err(CallError::Ended(SessionRefusal::new(
            "mcp_session_failed",
            500,
            format!("the session task ended abnormally: {e}"),
        ))),
    }
}

/// Step 6: the operator's delegation, single use, against this exact call.
/// Returns the operator principal and the namespace the call runs in.
async fn redeem_delegation(
    backend: &ResourceBackendInner,
    req: &Request,
    binding: &McpBinding,
    resource: &str,
    profile_id: &str,
) -> Result<(McpOperatorRef, String), CallError> {
    let refuse = |m: String| refused("mcp_sql_delegation_refused", 403, m);
    let operator = binding.operator.clone().filter(|o| !o.entity_id.is_empty()).ok_or_else(|| {
        refuse(
            "the operator who paired this assistant has no identity entity; SQL runs only as an identity-backed login"
                .into(),
        )
    })?;
    let ticket = req
        .get_data("operator_delegation")
        .ok()
        .and_then(|v| v.as_str().map(str::trim).filter(|t| !t.is_empty()).map(str::to_string))
        .ok_or_else(|| {
            refused(
                "mcp_sql_delegation_required",
                403,
                "a SQL call runs as the operator who confirmed it, and this call carries no delegation from the \
                 operator's session",
            )
        })?;
    let McpBindingKind::Pairing(pairing_id) = &binding.kind else {
        return Err(refused("mcp_connect_requires_local_operator", 403, "network-mode apps never run SQL"));
    };
    let args_hash = req
        .mcp_audit
        .as_ref()
        .filter(|a| a.tool == SQL_QUERY_TOOL && !a.args_hash.is_empty())
        .map(|a| a.args_hash.clone())
        .ok_or_else(|| refuse("this call carries no record of its arguments to bind the delegation to".into()))?;
    let namespace = caller_namespace(backend.core.as_ref(), req)
        .await
        .map_err(|error| CallError::Vault { reason: "namespace_unresolvable", error })?;
    let expect = DelegationExpect {
        operator,
        namespace,
        resource: resource.to_string(),
        profile_id: profile_id.to_string(),
        mcp_call: McpCallBinding { pairing_id: pairing_id.clone(), tool: SQL_QUERY_TOOL.to_string(), args_hash },
    };
    DelegationStore::new(backend.core.as_ref()).consume(&ticket, &expect).await.map_err(|e| match e {
        DelegationError::Storage(error) => CallError::Vault { reason: "delegation_store_unavailable", error },
        other => refuse(other.to_string()),
    })?;
    log::info!(
        target: "security",
        "connect.agent.sql delegation redeemed: resource={resource} profile={profile_id} operator={}{} \
         pairing_id={pairing_id}",
        expect.operator.mount_path,
        expect.operator.username
    );
    Ok((expect.operator, expect.namespace))
}

/// The operator principal narrowed to the pairing (`features/mcp-sql.md`
/// §6 step 2): the MCP token's own policies and binding, with the
/// operator's identity. Used only for this call's plugin invocations.
pub(crate) fn operator_request(req: &Request, operator: &McpOperatorRef) -> Request {
    let mut caller = req.clone();
    caller.body = None;
    caller.data = None;
    if let Some(auth) = caller.auth.as_mut() {
        auth.metadata.insert(ENTITY_ID_META.to_string(), operator.entity_id.clone());
        auth.metadata.insert(USERNAME_META.to_string(), operator.username.clone());
        auth.metadata.insert("mount_path".to_string(), operator.mount_path.clone());
        auth.display_name = operator.username.clone();
    }
    caller
}

/// A scrubber for the profile's own login. A `dynamic` source never got this
/// far (`agent_access`), and refuses here too.
async fn login_scrubber(
    req: &mut Request,
    resource: &str,
    source: &SqlCredentialSource,
) -> Result<CredentialScrubber, CallError> {
    let SqlCredentialSource::Secret { secret_id } = source else {
        return Err(refused(
            "mcp_session_login_class_unsupported",
            403,
            "dynamic database credentials are not released",
        ));
    };
    let entry = req
        .storage_get(&format!("secret/{resource}/{secret_id}"))
        .await
        .map_err(|error| CallError::Vault { reason: "credential_unreadable", error })?
        .ok_or_else(|| {
            refused(
                "mcp_sql_refused",
                403,
                format!("credential_missing: the profile's secret `{secret_id}` does not exist"),
            )
        })?;
    let raw = zeroize::Zeroizing::new(entry.value);
    let login = parse_secret_login(&raw).map_err(|r| refused("mcp_sql_refused", 422, r.to_string()))?;
    let mut scrubber = CredentialScrubber::none();
    scrubber.add_password(&login.username, &login.password);
    Ok(scrubber)
}

/// A JSON value with every string scrubbed of the login. Returns whether any
/// string was.
pub(crate) fn scrub_value(scrubber: &CredentialScrubber, value: &mut Value) -> bool {
    match value {
        Value::String(s) => {
            let (clean, hit) = scrubber.scrub(s);
            *s = clean;
            hit
        }
        Value::Array(items) => items.iter_mut().fold(false, |hit, v| scrub_value(scrubber, v) | hit),
        Value::Object(map) => map.values_mut().fold(false, |hit, v| scrub_value(scrubber, v) | hit),
        _ => false,
    }
}

fn sanitize_value(value: &mut Value) {
    match value {
        Value::String(s) => *s = sanitize_for_model(s),
        Value::Array(items) => items.iter_mut().for_each(sanitize_value),
        Value::Object(map) => map.values_mut().for_each(sanitize_value),
        _ => {}
    }
}

fn cell_text(cell: &Value) -> String {
    match cell {
        Value::String(s) => s.clone(),
        Value::Null => "NULL".into(),
        other => other.to_string(),
    }
}

/// One line per statement, for the transcript.
fn statement_lines(statements: &[Value]) -> String {
    statements
        .iter()
        .map(|st| {
            let field = |k: &str| st.get(k).map(cell_text).unwrap_or_default();
            let error = st.get("error").and_then(|e| e.get("message")).map(cell_text).unwrap_or_default();
            format!(
                "{} {} {} affected={} returned={} {}",
                field("index"),
                field("kind"),
                field("outcome"),
                field("rows_affected"),
                field("rows_returned"),
                error
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `text` cut to `limit` bytes on a character boundary; whether it was cut.
fn cut(text: &mut String, limit: usize) -> bool {
    if text.len() <= limit {
        return false;
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    true
}

/// The rows, shaped (§7): scrubbed for the transcript, then capped and
/// sanitized for the model.
pub(crate) struct ShapedRows {
    pub for_model: Vec<Value>,
    pub transcript: TranscriptStream,
    pub truncated: bool,
    pub redacted: bool,
}

pub(crate) fn shape_rows(
    scrubber: &CredentialScrubber,
    columns: &[Value],
    mut rows: Vec<Value>,
    max_rows: usize,
    max_bytes: usize,
) -> ShapedRows {
    let mut redacted = false;
    for row in &mut rows {
        redacted |= scrub_value(scrubber, row);
    }
    let header: Vec<String> =
        columns.iter().map(|c| c.get("name").map(cell_text).unwrap_or_else(|| "?".into())).collect();
    let mut text = header.join("\t");
    for row in &rows {
        let cells: Vec<String> = row.as_array().into_iter().flatten().map(cell_text).collect();
        text.push('\n');
        text.push_str(&cells.join("\t"));
    }
    let seen = text.len() as u64;
    let stored_truncated = cut(&mut text, MAX_TRANSCRIPT_STREAM_BYTES);
    let mut for_model = Vec::new();
    let mut bytes = 0usize;
    let mut truncated = false;
    for row in rows {
        let size = serde_json::to_vec(&row).map(|v| v.len()).unwrap_or(usize::MAX);
        if for_model.len() >= max_rows || bytes.saturating_add(size) > max_bytes {
            truncated = true;
            break;
        }
        bytes += size;
        let mut row = row;
        sanitize_value(&mut row);
        for_model.push(row);
    }
    let transcript = TranscriptStream {
        text,
        seen_bytes: seen,
        stored_truncated,
        model_truncated_at: truncated.then_some(bytes as u64),
        binary: false,
    };
    ShapedRows { for_model, transcript, truncated, redacted }
}

/// Everything a run needs once it is authorized, owned, so the task
/// outlives the request.
struct SqlTask {
    ctx: Arc<dyn VaultCtx>,
    env: Arc<dyn BrokeredSessionEnv>,
    /// The MCP token, re-validated every second.
    token: String,
    /// The MCP request without its body: who and from where, for events.
    who: Request,
    binding: McpBinding,
    operator_confirmation: Option<String>,
    mfa_method: Option<String>,
    resource: String,
    profile_id: String,
    sql: String,
    max_output_bytes: usize,
    scrubber: CredentialScrubber,
    session_id: String,
    started_at_ms: u64,
    namespace: String,
    _permit: SessionPermit,
}

impl SqlTask {
    async fn run(
        self,
        runner: Arc<dyn super::runner::AgentSqlRunner>,
        caller: Request,
        call: AgentSqlRun,
    ) -> Result<Map<String, Value>, SessionRefusal> {
        let started = Instant::now();
        let (abort_tx, abort_rx) = watch::channel(None);
        let watcher = tokio::spawn(watch_revocation(self.ctx.clone(), self.env.clone(), self.token.clone(), abort_tx));
        // The runner closes its session on every path; this outer bound only
        // guards against a runner that does not return.
        let bound = call.timeout + CLOSE_BUDGET * 2;
        let outcome = match tokio::time::timeout(bound, runner.run(self.ctx.clone(), caller, call, abort_rx)).await {
            Ok(outcome) => outcome,
            Err(_) => Err(AgentSqlFailure::TimedOut),
        };
        watcher.abort();
        let duration_ms = started.elapsed().as_millis() as u64;
        match outcome {
            Ok(output) => self.finish(output, duration_ms).await,
            Err(failure) => self.fail(failure).await,
        }
    }

    fn summary(&self, redacted: bool) -> TranscriptSummary {
        TranscriptSummary {
            session_id: self.session_id.clone(),
            tool: SQL_QUERY_TOOL.to_string(),
            resource: self.resource.clone(),
            profile_id: self.profile_id.clone(),
            operator: self.binding.operator.clone(),
            pairing_id: pairing_id(Some(&self.binding)).unwrap_or_default(),
            client_name: self.binding.client_name.clone(),
            namespace: self.namespace.clone(),
            binding_reveal_allowed: self.binding.reveal_allowed,
            operator_confirmation: self.operator_confirmation.clone(),
            mfa_method: self.mfa_method.clone(),
            started_at_ms: self.started_at_ms,
            finished_at_ms: now_ms(),
            credential_echo_redacted: redacted,
        }
    }

    async fn record(&self, body: SqlTranscript, redacted: bool) -> Option<String> {
        let transcript = McpSessionTranscript { summary: self.summary(redacted), body: TranscriptBody::Sql(body) };
        let adapter = ScrubberAdapter(&self.scrubber);
        let store = match TranscriptStore::from_ctx(self.ctx.as_ref()) {
            Ok(store) => store,
            Err(e) => {
                log::error!(target: "security", "MCP session {} transcript store unavailable: {e}", self.session_id);
                return None;
            }
        };
        match store.record(transcript, &adapter).await {
            Ok(id) => Some(id),
            Err(e) => {
                log::error!(target: "security", "MCP session {} transcript was not recorded: {e}", self.session_id);
                None
            }
        }
    }

    /// The run ended without output: transcript (when the plugin was asked
    /// anything), event, and the refusal.
    async fn fail(self, failure: AgentSqlFailure) -> Result<Map<String, Value>, SessionRefusal> {
        let (refusal, aborted, timed_out) = match failure {
            AgentSqlFailure::Unavailable(m) => (SessionRefusal::new("mcp_sql_unavailable", 503, m), None, false),
            AgentSqlFailure::Refused { reason, message, statements } => {
                let code =
                    if reason == "rustion_required" { "mcp_session_requires_bastion" } else { "mcp_sql_refused" };
                let mut message = message;
                let mut report = Value::Array(statements);
                let hit = scrub_value(&self.scrubber, &mut report);
                let (clean, msg_hit) = self.scrubber.scrub(&message);
                message = sanitize_for_model(&clean);
                let body = SqlTranscript {
                    sql: self.sql.clone(),
                    stopped: Some(code.to_string()),
                    statements: TranscriptStream {
                        text: statement_lines(report.as_array().map(Vec::as_slice).unwrap_or_default()),
                        ..Default::default()
                    },
                    ..Default::default()
                };
                self.record(body, hit || msg_hit).await;
                let detail = format!("{}: {message}", sanitize_for_model(&reason));
                (SessionRefusal::new(code, 403, detail), None, false)
            }
            AgentSqlFailure::StepUpRequired { action } => (
                SessionRefusal::new(
                    "mcp_sql_step_up_unsupported",
                    403,
                    format!(
                        "this statement uses {}, which the profile gates behind a per-action step-up; an assistant's \
                         call cannot step up, so nothing ran",
                        sanitize_for_model(&action)
                    ),
                ),
                None,
                false,
            ),
            AgentSqlFailure::TimedOut => (
                SessionRefusal::new(
                    "mcp_session_timeout",
                    504,
                    "the SQL call did not finish in time; its session was closed",
                ),
                Some(AbortCause::Timeout),
                true,
            ),
            AgentSqlFailure::Aborted(cause) => (aborted_refusal(cause), Some(cause), false),
            AgentSqlFailure::Failed(m) => {
                let (clean, _) = self.scrubber.scrub(&m);
                (
                    SessionRefusal::new("mcp_session_failed", 502, sanitize_for_model(&clean)),
                    Some(AbortCause::ExecutorError),
                    false,
                )
            }
        };
        if let Some(cause) = aborted {
            let body = SqlTranscript {
                sql: self.sql.clone(),
                timed_out,
                aborted: Some(cause_str(cause).to_string()),
                ..Default::default()
            };
            self.record(body, false).await;
            self.emit_aborted(cause).await;
        } else {
            self.emit_refused(refusal.code).await;
        }
        Err(refusal)
    }

    async fn emit_refused(&self, reason: &str) {
        let event = AgentRefused {
            reason: reason.to_string(),
            tool: SQL_QUERY_TOOL.to_string(),
            protocol: "sql".to_string(),
            resource: Some(self.resource.clone()),
            profile_id: Some(mcp_events::bounded_arg(&self.profile_id)),
            operator: self.binding.operator.clone(),
            pairing_id: pairing_id(Some(&self.binding)),
            client_name: self.binding.client_name.clone(),
            namespace: self.namespace.clone(),
        };
        if let Err(e) = mcp_events::emit(self.ctx.as_ref(), &event, Some(&self.who)).await {
            log::warn!(target: "security", "connect.agent.refused could not be written to the audit log: {e}");
        }
    }

    async fn emit_aborted(&self, cause: AbortCause) {
        let event = AgentAborted {
            session_id: self.session_id.clone(),
            cause,
            protocol: "sql".to_string(),
            resource: self.resource.clone(),
            profile_id: self.profile_id.clone(),
            operator: self.binding.operator.clone(),
            pairing_id: pairing_id(Some(&self.binding)),
            namespace: self.namespace.clone(),
        };
        if let Err(e) = mcp_events::emit(self.ctx.as_ref(), &event, Some(&self.who)).await {
            log::warn!(target: "security", "connect.agent.aborted could not be written to the audit log: {e}");
        }
    }

    /// The run answered: shape, record, emit, answer.
    async fn finish(self, output: AgentSqlOutput, duration_ms: u64) -> Result<Map<String, Value>, SessionRefusal> {
        let AgentSqlOutput { plugin, plugin_session, engine, state, mut statements, mut columns, rows, truncated } =
            output;
        let mut redacted = false;
        for v in statements.iter_mut().chain(columns.iter_mut()) {
            redacted |= scrub_value(&self.scrubber, v);
        }
        let rows_seen = rows.len() as u64;
        let shaped = shape_rows(&self.scrubber, &columns, rows, MAX_SQL_RESULT_ROWS, self.max_output_bytes);
        redacted |= shaped.redacted;
        let truncated = truncated || shaped.truncated;
        let body = SqlTranscript {
            sql: self.sql.clone(),
            engine: engine.clone().unwrap_or_default(),
            plugin: plugin.clone(),
            plugin_session: plugin_session.clone(),
            state: Some(state.clone()),
            statements: TranscriptStream { text: statement_lines(&statements), ..Default::default() },
            rows: shaped.transcript,
            rows_returned: rows_seen,
            ..Default::default()
        };
        let transcript_id = self.record(body, redacted).await;

        let event = SqlQueryEvent {
            session_id: self.session_id.clone(),
            operator: self.binding.operator.clone(),
            pairing_id: pairing_id(Some(&self.binding)),
            client_name: self.binding.client_name.clone(),
            namespace: self.namespace.clone(),
            binding_reveal_allowed: self.binding.reveal_allowed,
            resource: self.resource.clone(),
            profile_id: self.profile_id.clone(),
            engine: engine.clone(),
            plugin,
            plugin_session,
            statement_hmac: mcp_events::audit_hmac(self.ctx.as_ref(), self.sql.as_bytes()),
            statement_bytes: self.sql.len() as u64,
            mfa_method: self.mfa_method.clone(),
            delegation: "operator-delegation".into(),
            state: state.clone(),
            rows_returned: shaped.for_model.len() as u64,
            truncated,
            credential_echo_redacted: redacted,
            duration_ms,
            transcript_id,
            operator_confirmation: self.operator_confirmation.clone(),
        };
        if let Err(e) = mcp_events::emit(self.ctx.as_ref(), &event, Some(&self.who)).await {
            log::warn!(target: "security", "connect.agent.sql.query could not be written to the audit log: {e}");
        }
        crate::record_agent_connection(&self.who, &self.resource, &self.profile_id, "sql", &self.binding).await;

        for v in statements.iter_mut().chain(columns.iter_mut()) {
            sanitize_value(v);
        }
        let mut data = Map::new();
        data.insert("session_id".into(), Value::String(self.session_id.clone()));
        data.insert("engine".into(), engine.map(Value::String).unwrap_or(Value::Null));
        data.insert("state".into(), Value::String(sanitize_for_model(&state)));
        data.insert("statements".into(), Value::Array(statements));
        data.insert("columns".into(), Value::Array(columns));
        data.insert("rows_returned".into(), Value::from(shaped.for_model.len() as u64));
        data.insert("rows".into(), Value::Array(shaped.for_model));
        data.insert("truncated".into(), Value::Bool(truncated));
        data.insert("row_cap".into(), Value::from(MAX_SQL_RESULT_ROWS as u64));
        data.insert("credential_echo_redacted".into(), Value::Bool(redacted));
        data.insert("duration_ms".into(), Value::from(duration_ms));
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn scrubber() -> CredentialScrubber {
        let mut s = CredentialScrubber::none();
        s.add_password("svc_orders", "Tr0ub4dor&3");
        s
    }

    #[test]
    fn the_login_never_reaches_the_rows_or_their_transcript() {
        let columns = vec![json!({ "name": "note" }), json!({ "name": "n" })];
        let rows = vec![json!(["pw is Tr0ub4dor&3", 1]), json!([{ "nested": "Tr0ub4dor&3" }, null])];
        let shaped = shape_rows(&scrubber(), &columns, rows, 10, 1 << 20);
        assert!(shaped.redacted);
        let all = serde_json::to_string(&shaped.for_model).unwrap();
        assert!(!all.contains("Tr0ub4dor&3") && all.contains("<redacted:credential>"), "{all}");
        assert!(!shaped.transcript.text.contains("Tr0ub4dor&3"));
        assert!(shaped.transcript.text.starts_with("note\tn\n"));
        assert!(shaped.transcript.text.contains("NULL"));
    }

    #[test]
    fn rows_are_capped_by_count_and_bytes_with_the_offset_recorded() {
        let rows: Vec<Value> = (0..20).map(|i| json!([format!("row-{i}")])).collect();
        let shaped = shape_rows(&CredentialScrubber::none(), &[json!({ "name": "c" })], rows.clone(), 5, 1 << 20);
        assert_eq!((shaped.for_model.len(), shaped.truncated), (5, true));
        assert!(shaped.transcript.model_truncated_at.is_some());
        assert_eq!(shaped.transcript.text.lines().count(), 21, "the transcript keeps every row read");
        let shaped = shape_rows(&CredentialScrubber::none(), &[], rows.clone(), 100, 30);
        assert!(shaped.truncated && shaped.for_model.len() < 20);
        let shaped = shape_rows(&CredentialScrubber::none(), &[], rows, 100, 1 << 20);
        assert_eq!((shaped.for_model.len(), shaped.truncated), (20, false));
    }

    #[test]
    fn cells_are_sanitized_for_the_model_but_kept_for_the_transcript() {
        let rows = vec![json!(["\u{1b}[31mred\u{1b}[0m and \u{202E}gpj.exe"])];
        let shaped = shape_rows(&CredentialScrubber::none(), &[json!({ "name": "c" })], rows, 10, 1 << 20);
        assert_eq!(shaped.for_model[0][0], json!("red and gpj.exe"));
        assert!(shaped.transcript.text.contains('\u{1b}'), "forensics keep the bytes");
    }

    #[test]
    fn the_operator_principal_keeps_the_pairings_policies_and_adds_only_identity() {
        let mut req = Request::new("v2/connect/agent/sql/query");
        let mut auth = crate::logical::Auth { policies: vec!["agent-sql".into()], ..Default::default() };
        auth.metadata.insert("ns_path".into(), "".into());
        req.auth = Some(auth);
        req.client_token = "mcp-token".into();
        let mut body = Map::new();
        body.insert("sql".into(), json!("SELECT 1"));
        req.body = Some(body.clone());
        req.data = Some(body);
        let op = McpOperatorRef {
            entity_id: "e-1".into(),
            username: "felipe".into(),
            mount_path: "userpass/".into(),
            namespace: String::new(),
        };
        let caller = operator_request(&req, &op);
        let auth = caller.auth.as_ref().unwrap();
        assert_eq!(auth.policies, vec!["agent-sql".to_string()], "never the operator's other policies");
        assert_eq!(auth.metadata.get(ENTITY_ID_META).map(String::as_str), Some("e-1"));
        assert_eq!(auth.metadata.get("mount_path").map(String::as_str), Some("userpass/"));
        assert_eq!(caller.client_token, "mcp-token");
        assert!(caller.body.is_none() && caller.data.is_none(), "who asks, not what they sent");
    }
}

//! Steps 4-10 of the chain, the credential, and the session task of
//! `resources/v2/connect/agent/rdp/act`. Everything that can refuse runs
//! before the credential is read, and the target is resolved and checked
//! before that, so a refused call never touches a secret.

use std::{sync::Arc, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use bv_kernel_api::{
    engines::profile_gate_flag,
    mcp_events::{self, AbortCause, AgentAborted, AgentRefused, RdpActEvent},
    mcp_sessions::BrokeredSessionEnv,
    mcp_transcripts::{McpSessionTranscript, RdpTranscript, TranscriptBody, TranscriptStore, TranscriptSummary},
    ssh_credentials::{self, SecretResolution},
    VaultCtx,
};
use bv_mcp::{sanitize::sanitize_for_model, untrusted::CredentialScrubber};
use rand::RngExt;
use serde_json::{Map, Value};
use tokio::{sync::watch, time::Instant};

use super::{
    bastion::{
        self, BastionAgentAborted, BastionAgentRefused, BastionRdpActEvent, BastionRecord, BastionSessionRef,
        LOGIN_RUSTION_TICKET, SECURITY_RUSTION_TLS,
    },
    credential::{RdpCredentialGrant, RdpSecret, RDP_PASSWORD_SECURITY},
    frame::encode_screenshot,
    profile::AgentRdpProfile,
    runner::{agent_rdp_runner, AgentRdpFailure, AgentRdpFrame, AgentRdpRun, AgentRdpRunner, RdpDialTarget, RdpLeg},
    RdpAction, RdpGated, RDP_ACT_TOOL, RDP_DESKTOP_HEIGHT, RDP_DESKTOP_WIDTH,
};
use crate::{
    agent_access,
    agent_limits::{binding_limit_key, SessionPermit},
    agent_session::{
        aborted_refusal, agent_namespace, cause_str, check_destination, check_transport, destination_policy, now_ms,
        pairing_id, redeem_agent_ticket, refused, resource_type, str_field, watch_revocation, without_code, CallError,
        ScrubberAdapter, SessionRefusal, TransportRoute,
    },
    connect_mfa::{caller_namespace, find_profile},
    errors::RvError,
    logical::{McpBinding, Request},
    sql_profile::protocol_offered_by_type,
    type_config, ResourceBackendInner,
};

/// Beyond the call's own timeout, the time the runner has to end the
/// worker's session and answer before the task stops waiting.
const CLOSE_BUDGET: Duration = Duration::from_secs(5);

/// The `route` of a direct call's events and transcripts.
const ROUTE_DIRECT: &str = "direct";

/// The `login` of a direct call: the password, released to the worker.
const LOGIN_PASSWORD: &str = "password";

/// A bastion-routed call's bastion session, once the open granted it.
#[derive(Debug, Clone)]
struct BastionLeg {
    session: BastionSessionRef,
    /// The listener pin the worker was told to require, `sha256:<hex>`.
    listener_pin: String,
}

/// Steps 4-10, the credential, and the session.
pub(crate) async fn prepare_and_run(
    backend: &ResourceBackendInner,
    req: &mut Request,
    gated: RdpGated,
) -> Result<Map<String, Value>, CallError> {
    // 4. The connect gate on `resources/secrets/<name>/`, then the record.
    let (resource, profile_id, meta) = backend.connect_target_record(req).await.map_err(|error| {
        let reason =
            if matches!(error, RvError::ErrPermissionDenied) { "permission_denied" } else { "connect_target_refused" };
        CallError::Vault { reason, error }
    })?;
    let not_enabled = |status: u16, m: String| refused("mcp_session_profile_not_agent_enabled", status, m);
    let meta = meta.ok_or_else(|| not_enabled(404, format!("resource `{resource}` not found")))?;
    let profile = find_profile(&meta, &profile_id)
        .ok_or_else(|| not_enabled(404, format!("profile `{profile_id}` not found on resource `{resource}`")))?;
    if str_field(&profile, "protocol") != Some("rdp") {
        return Err(not_enabled(403, format!("profile `{profile_id}` is not an RDP profile")));
    }

    // 5. The type, resource and profile opt-ins, the type still offering
    //    `rdp`, and the profile's static requirements.
    let type_id = resource_type(&meta);
    let types = type_config::effective_type_config(backend.core.as_ref(), req).await.map_err(|e| match e {
        type_config::TypeConfigError::Storage(error) => CallError::Vault { reason: "type_config_unreadable", error },
        type_config::TypeConfigError::Malformed(source) => refused(
            "agent_policy_invalid",
            422,
            format!("the {} resource type configuration is not a JSON object", source.as_str()),
        ),
    })?;
    agent_access::check_agent_enabled(types.type_def(type_id), &meta, &profile)
        .map_err(|r| refused(r.code(), r.status(), r.to_string()))?;
    match protocol_offered_by_type(types.type_def(type_id), "rdp", type_id) {
        Ok(true) => {}
        Ok(false) => {
            return Err(not_enabled(403, format!("the `{type_id}` type's Connect settings do not offer `rdp`")))
        }
        Err(m) => return Err(refused("agent_policy_invalid", 422, m)),
    }
    let parsed = AgentRdpProfile::parse(&profile, &meta)?;

    // 7. The route, before MFA: a refusal here costs the operator no ticket.
    //    A bastion route (a `rustion` profile, `rustion-required`, or
    //    `rustion-preferred` naming a bastion) goes through the bastion
    //    (§7.7) and never falls back to a direct dial.
    let route = check_transport(backend, req, &resource, &meta, &profile).await?;
    // No worker, no call: checked before the operator's ticket is spent
    // and before the credential is read.
    let runner = agent_rdp_runner().ok_or_else(|| {
        refused("mcp_rdp_unavailable", 503, "this server has no RDP worker host to run the session through")
    })?;
    runner.preflight(backend.core.clone()).await.map_err(|failure| match failure {
        AgentRdpFailure::Unavailable(m) => refused("mcp_rdp_unavailable", 503, sanitize_for_model(&m)),
        other => refused("mcp_rdp_unavailable", 503, format!("the RDP worker could not be checked: {other:?}")),
    })?;

    // 6. MFA: the operator's ticket for this exact call, redeemed once. On
    //    the bastion leg the redeemed record rides to the open's own gate.
    let mfa = if profile_gate_flag(&profile) {
        Some(redeem_agent_ticket(backend, req, &gated.binding, &resource, &profile_id, RDP_ACT_TOOL).await?)
    } else {
        None
    };
    let mfa_method = mfa.as_ref().map(|t| t.method.clone());

    // 8. Rate and concurrency. The permit travels with the session task.
    let permit = backend
        .agent_limiter(gated.env.as_ref())
        .try_acquire(&binding_limit_key(&gated.binding))
        .map_err(|r| refused(r.code(), 429, without_code(&r.to_string(), r.code())))?;

    // 9. The target: resolved once, every address checked; the worker dials
    //    only the address handed to it, and the credential is bound to it.
    //    Through a bastion too: the allow-list says where an agent's input
    //    may land.
    let policy = destination_policy(gated.env.as_ref(), &gated.runtime)?;
    let target = check_destination(&gated.env, &policy, parsed.host.clone(), parsed.port).await?;
    let endpoint = target.primary();

    // 10. Only now, the credential: resolved under the server's authority.
    let ns = caller_namespace(&backend.core, req)
        .await
        .map_err(|error| CallError::Vault { reason: "namespace_unresolvable", error })?;
    let ns_prefix = if ns.is_empty() { String::new() } else { format!("{ns}/") };
    let actor = gated.binding.operator.as_ref().map(|o| o.username.clone()).unwrap_or_default();
    let resolved = ssh_credentials::resolve_secret_credential(
        backend.core.as_ref(),
        &ns_prefix,
        &resource,
        &parsed.secret_id,
        &SecretResolution { audit_label: "mcp-agent-rdp-resolve", actor: &actor },
    )
    .await
    .map_err(|e| {
        refused("mcp_session_failed", 422, format!("the profile's stored credential could not be resolved: {e}"))
    })?;
    let username =
        resolved.username.clone().or_else(|| parsed.username.clone()).filter(|u| !u.is_empty()).ok_or_else(|| {
            refused(
                "mcp_session_login_class_unsupported",
                403,
                "neither the stored secret nor the profile names the login (`username`)",
            )
        })?;
    let Some(password) = resolved.password else {
        return Err(refused(
            "mcp_session_login_class_unsupported",
            403,
            "the stored secret carries no password; an agent's RDP session logs on with a password over NLA only",
        ));
    };
    let mut scrubber = CredentialScrubber::none();
    scrubber.add_password(&username, &password);

    let session_id = format!("ar_{:016x}", rand::rng().random::<u64>());
    let timeout = Duration::from_secs(gated.timeout_secs);
    let actions_json: Vec<Value> =
        gated.actions.iter().map(|a| serde_json::to_value(a).unwrap_or(Value::Null)).collect();
    let mut who = req.clone();
    who.body = None;
    who.data = None;
    let task = RdpTask {
        ctx: backend.core.clone(),
        env: gated.env.clone(),
        token: req.client_token.clone(),
        caller: who.clone(),
        who: who.clone(),
        binding: gated.binding,
        operator_confirmation: req.mcp_audit.as_ref().and_then(|a| a.operator_confirmation.clone()),
        mfa_method,
        resource: resource.clone(),
        profile_id: profile_id.clone(),
        actions: gated.actions.clone(),
        actions_json,
        target: endpoint.to_string(),
        max_png_bytes: usize::try_from(gated.settings.rdp_max_png_bytes).unwrap_or(usize::MAX),
        scrubber,
        session_id: session_id.clone(),
        started_at_ms: now_ms(),
        namespace: agent_namespace(req),
        bastion: None,
        _permit: permit,
    };
    let run = {
        let (namespace, resource, profile_id, session_id, actions) =
            (ns.clone(), resource.clone(), profile_id.clone(), session_id.clone(), gated.actions);
        move |target: RdpDialTarget, leg: RdpLeg| AgentRdpRun {
            namespace,
            resource,
            profile_id,
            session_id,
            target,
            leg,
            actions,
            desktop_width: RDP_DESKTOP_WIDTH,
            desktop_height: RDP_DESKTOP_HEIGHT,
            timeout,
        }
    };

    // Its own task: when the endpoint's timeout drops this request, the
    // worker's session (and the bastion's) still ends and the transcript is
    // still recorded.
    let outcome = match route {
        TransportRoute::Direct => {
            let grant = RdpCredentialGrant::new(
                &ns,
                &resource,
                &profile_id,
                &session_id,
                &parsed.secret_id,
                endpoint,
                timeout,
                RdpSecret::Password { username, password },
            );
            let target =
                RdpDialTarget { endpoint, server_name: parsed.host.clone(), tls_pin_sha256: parsed.tls_pin_sha256 };
            let call = run(target, RdpLeg::Direct { credential: Box::new(grant) });
            tokio::spawn(async move { task.run(runner, call).await.map_err(CallError::Ended) }).await
        }
        TransportRoute::Bastion(route) => {
            // The password is sealed for the bastion, which logs on with it;
            // it never reaches the worker.
            let body = bastion::open_body(&bastion::OpenParams {
                resource: &resource,
                profile_id: &profile_id,
                session_id: &session_id,
                target_host: &parsed.host,
                target_port: parsed.port,
                target_pin: parsed.tls_pin_sha256.as_deref(),
                username: &username,
                password: &password,
                route: &route,
                ttl_secs: gated.timeout_secs + CLOSE_BUDGET.as_secs(),
            });
            drop(password);
            let ctx = backend.core.clone();
            // The open, the listener lookup and the worker's call run in one
            // task, so a request the MCP endpoint drops still ends the
            // bastion session it opened.
            let leg = async move {
                let ticket = bastion::open(ctx.as_ref(), &who, body, mfa, route.why).await?;
                let listener = match bastion::resolve_listener(&ticket.dial_host, ticket.dial_port).await {
                    Ok(listener) => listener,
                    Err(refusal) => {
                        bastion::kill(ctx.as_ref(), &who, &ticket.session).await;
                        return Err(CallError::Refused(refusal));
                    }
                };
                let target = RdpDialTarget {
                    endpoint: listener,
                    server_name: ticket.dial_host.clone(),
                    tls_pin_sha256: Some(ticket.tls_pin_sha256.clone()),
                };
                let bastion =
                    BastionLeg { listener_pin: format!("sha256:{}", ticket.tls_pin_sha256), session: ticket.session };
                let call = run(target, RdpLeg::Bastion { ticket: ticket.ticket });
                let task = RdpTask { target: listener.to_string(), bastion: Some(bastion), ..task };
                task.run(runner, call).await.map_err(CallError::Ended)
            };
            tokio::spawn(leg).await
        }
    };
    match outcome {
        Ok(outcome) => outcome,
        Err(e) => Err(CallError::Ended(SessionRefusal::new(
            "mcp_session_failed",
            500,
            format!("the session task ended abnormally: {e}"),
        ))),
    }
}

/// Everything a run needs once it is authorized, owned, so the task
/// outlives the request.
struct RdpTask {
    ctx: Arc<dyn VaultCtx>,
    env: Arc<dyn BrokeredSessionEnv>,
    /// The MCP token, re-validated every second.
    token: String,
    /// The invocation's caller: the MCP request without its body.
    caller: Request,
    /// The same, for the events.
    who: Request,
    binding: McpBinding,
    operator_confirmation: Option<String>,
    mfa_method: Option<String>,
    resource: String,
    profile_id: String,
    actions: Vec<RdpAction>,
    /// The confirmed actions' canonical JSON, for the transcript and the
    /// events' HMAC.
    actions_json: Vec<Value>,
    target: String,
    max_png_bytes: usize,
    scrubber: CredentialScrubber,
    session_id: String,
    started_at_ms: u64,
    namespace: String,
    /// The bastion session, when the call went through one.
    bastion: Option<BastionLeg>,
    _permit: SessionPermit,
}

/// What a worker's refusal code becomes for the model.
fn refusal_code(reason: &str) -> &'static str {
    match reason {
        "tls_pin_mismatch" => "mcp_session_host_key_mismatch",
        _ => "mcp_rdp_refused",
    }
}

impl RdpTask {
    fn pairing_id(&self) -> Option<String> {
        pairing_id(Some(&self.binding))
    }

    fn typed_chars(&self) -> u64 {
        self.actions.iter().map(|a| a.typed_chars() as u64).sum()
    }

    async fn run(
        self,
        runner: Arc<dyn AgentRdpRunner>,
        call: AgentRdpRun,
    ) -> Result<Map<String, Value>, SessionRefusal> {
        let started = Instant::now();
        let (abort_tx, abort_rx) = watch::channel(None);
        let watcher = tokio::spawn(watch_revocation(self.ctx.clone(), self.env.clone(), self.token.clone(), abort_tx));
        // The runner ends the worker's session on every path; this outer
        // bound only guards against a runner that does not return.
        let bound = call.timeout + CLOSE_BUDGET;
        let ran = runner.run(self.ctx.clone(), self.caller.clone(), call, abort_rx);
        let outcome = match tokio::time::timeout(bound, ran).await {
            Ok(outcome) => outcome,
            Err(_) => Err(AgentRdpFailure::TimedOut),
        };
        watcher.abort();
        let duration_ms = started.elapsed().as_millis() as u64;
        match outcome {
            Ok(frame) => self.finish(frame, duration_ms).await,
            Err(failure) => self.fail(failure).await,
        }
    }

    /// `direct` or `bastion`.
    fn route(&self) -> &'static str {
        if self.bastion.is_some() {
            "bastion"
        } else {
            ROUTE_DIRECT
        }
    }

    /// `password` (released to the worker) or `rustion-ticket`.
    fn login(&self) -> &'static str {
        if self.bastion.is_some() {
            LOGIN_RUSTION_TICKET
        } else {
            LOGIN_PASSWORD
        }
    }

    /// What the worker must report it negotiated on this route.
    fn expected_security(&self) -> &'static str {
        if self.bastion.is_some() {
            SECURITY_RUSTION_TLS
        } else {
            RDP_PASSWORD_SECURITY
        }
    }

    /// The bastion block of this call's records, when it has one.
    fn bastion_record(&self, outcome: &'static str, reason: Option<String>) -> Option<BastionRecord> {
        self.bastion.as_ref().map(|b| BastionRecord {
            session: b.session.clone(),
            listener_tls_pin_sha256: b.listener_pin.clone(),
            outcome,
            reason,
        })
    }

    fn transcript_base(&self) -> RdpTranscript {
        RdpTranscript {
            actions: self.actions_json.clone(),
            target: self.target.clone(),
            route: self.route().to_string(),
            login: self.login().to_string(),
            ..Default::default()
        }
    }

    /// Record the transcript; its id, or `None` when recording failed (the
    /// failure is in the log, without the image or the typed text).
    async fn record(&self, body: RdpTranscript) -> Option<String> {
        let transcript = McpSessionTranscript {
            summary: TranscriptSummary {
                session_id: self.session_id.clone(),
                tool: RDP_ACT_TOOL.to_string(),
                resource: self.resource.clone(),
                profile_id: self.profile_id.clone(),
                operator: self.binding.operator.clone(),
                pairing_id: self.pairing_id().unwrap_or_default(),
                client_name: self.binding.client_name.clone(),
                namespace: self.namespace.clone(),
                binding_reveal_allowed: self.binding.reveal_allowed,
                operator_confirmation: self.operator_confirmation.clone(),
                mfa_method: self.mfa_method.clone(),
                started_at_ms: self.started_at_ms,
                finished_at_ms: now_ms(),
                credential_echo_redacted: false,
            },
            body: TranscriptBody::Rdp(body),
        };
        let adapter = ScrubberAdapter(&self.scrubber);
        match TranscriptStore::from_ctx(self.ctx.as_ref()) {
            Ok(store) => match store.record(transcript, &adapter).await {
                Ok(id) => Some(id),
                Err(e) => {
                    log::error!(target: "security", "MCP session {} transcript was not recorded: {e}", self.session_id);
                    None
                }
            },
            Err(e) => {
                log::error!(target: "security", "MCP session {} transcript store unavailable: {e}", self.session_id);
                None
            }
        }
    }

    /// `connect.agent.refused`, with the bastion block when the bastion
    /// session was opened. `outcome` is the bastion block's.
    async fn emit_refused(&self, reason: &str, outcome: &'static str) {
        let event = AgentRefused {
            reason: reason.to_string(),
            tool: RDP_ACT_TOOL.to_string(),
            protocol: "rdp".to_string(),
            resource: Some(self.resource.clone()),
            profile_id: Some(mcp_events::bounded_arg(&self.profile_id)),
            operator: self.binding.operator.clone(),
            pairing_id: self.pairing_id(),
            client_name: self.binding.client_name.clone(),
            namespace: self.namespace.clone(),
        };
        let written = match self.bastion_record(outcome, Some(reason.to_string())) {
            Some(bastion) => {
                let event = BastionAgentRefused { refused: event, bastion };
                mcp_events::emit(self.ctx.as_ref(), &event, Some(&self.who)).await
            }
            None => mcp_events::emit(self.ctx.as_ref(), &event, Some(&self.who)).await,
        };
        if let Err(e) = written {
            log::warn!(target: "security", "connect.agent.refused could not be written to the audit log: {e}");
        }
    }

    async fn emit_aborted(&self, cause: AbortCause) {
        let event = AgentAborted {
            session_id: self.session_id.clone(),
            cause,
            protocol: "rdp".to_string(),
            resource: self.resource.clone(),
            profile_id: self.profile_id.clone(),
            operator: self.binding.operator.clone(),
            pairing_id: self.pairing_id(),
            namespace: self.namespace.clone(),
        };
        let outcome = match cause {
            AbortCause::Timeout => "timed_out",
            AbortCause::ExecutorError => "failed",
            AbortCause::TokenRevoked | AbortCause::KillSwitch => "aborted",
        };
        let written = match self.bastion_record(outcome, Some(cause_str(cause).to_string())) {
            Some(bastion) => {
                let event = BastionAgentAborted { aborted: event, bastion };
                mcp_events::emit(self.ctx.as_ref(), &event, Some(&self.who)).await
            }
            None => mcp_events::emit(self.ctx.as_ref(), &event, Some(&self.who)).await,
        };
        if let Err(e) = written {
            log::warn!(target: "security", "connect.agent.aborted could not be written to the audit log: {e}");
        }
    }

    /// A call that did not end with a screenshot ends its bastion session
    /// through the control plane, whatever the worker reached.
    async fn end_bastion_session(&self) {
        if let Some(b) = &self.bastion {
            bastion::kill(self.ctx.as_ref(), &self.who, &b.session).await;
        }
    }

    /// A worker message, made safe to return: scrubbed of the session's own
    /// credential, sanitized and bounded.
    fn clean(&self, message: &str) -> String {
        let (clean, _) = self.scrubber.scrub(message);
        mcp_events::bounded_arg(&sanitize_for_model(&clean))
    }

    /// The run ended without a frame: transcript (the worker was asked, and
    /// may have dialed), event, and the refusal.
    async fn fail(self, failure: AgentRdpFailure) -> Result<Map<String, Value>, SessionRefusal> {
        // A bastion session that produced no screenshot is ended first: a
        // ticket the worker never presented (or presented to a listener
        // whose pin did not match) must not stay redeemable.
        self.end_bastion_session().await;
        let (refusal, aborted, timed_out) = match failure {
            AgentRdpFailure::Unavailable(m) => {
                let refusal = SessionRefusal::new("mcp_rdp_unavailable", 503, self.clean(&m));
                self.emit_refused(refusal.code, "refused").await;
                return Err(refusal);
            }
            AgentRdpFailure::Refused { reason, message } => {
                let code = refusal_code(&reason);
                let detail = format!("{}: {}", self.clean(&reason), self.clean(&message));
                (SessionRefusal::new(code, 403, detail), None, false)
            }
            AgentRdpFailure::TimedOut => (
                SessionRefusal::new("mcp_session_timeout", 504, "the RDP call did not finish in time; it was ended"),
                Some(AbortCause::Timeout),
                true,
            ),
            AgentRdpFailure::Aborted(cause) => (aborted_refusal(cause), Some(cause), false),
            AgentRdpFailure::Failed(m) => {
                (SessionRefusal::new("mcp_session_failed", 502, self.clean(&m)), Some(AbortCause::ExecutorError), false)
            }
        };
        let body = RdpTranscript {
            timed_out,
            aborted: aborted.map(|c| cause_str(c).to_string()),
            stopped: aborted.is_none().then(|| refusal.code.to_string()),
            ..self.transcript_base()
        };
        self.record(body).await;
        match aborted {
            Some(cause) => self.emit_aborted(cause).await,
            None => self.emit_refused(refusal.code, "refused").await,
        }
        Err(refusal)
    }

    /// The worker answered: check what it says it did, encode the PNG,
    /// record, emit, answer.
    async fn finish(self, frame: AgentRdpFrame, duration_ms: u64) -> Result<Map<String, Value>, SessionRefusal> {
        // A password goes over NLA only, and a ticket to a bastion over its
        // pinned TLS only; a worker that says otherwise has already broken
        // the contract, and its frame is not passed on.
        let expected = self.expected_security();
        if frame.security != expected {
            let (reason, message) = if self.bastion.is_some() {
                (
                    "bastion_security",
                    format!(
                        "the worker reported `{}` security for a bastion ticket; `{expected}` is required, and the \
                         screenshot was discarded",
                        self.clean(&frame.security)
                    ),
                )
            } else {
                (
                    "nla_required",
                    format!(
                        "the worker reported `{}` security for a password logon; NLA is required, and the \
                         screenshot was discarded",
                        self.clean(&frame.security)
                    ),
                )
            };
            return self.fail(AgentRdpFailure::Refused { reason: reason.into(), message }).await;
        }
        if (frame.width, frame.height) != (RDP_DESKTOP_WIDTH, RDP_DESKTOP_HEIGHT)
            || frame.actions_applied as usize > self.actions.len()
        {
            let message = format!(
                "the worker returned a {}x{} frame after {} of {} actions; it must be the {RDP_DESKTOP_WIDTH}x\
                 {RDP_DESKTOP_HEIGHT} desktop after at most every action",
                frame.width,
                frame.height,
                frame.actions_applied,
                self.actions.len()
            );
            return self.fail(AgentRdpFailure::Failed(message)).await;
        }
        let (width, height, max) = (frame.width, frame.height, self.max_png_bytes);
        let actions_applied = frame.actions_applied;
        // Encoding a desktop is CPU work: off the async workers.
        let encoded = tokio::task::spawn_blocking(move || encode_screenshot(&frame.rgb, width, height, max)).await;
        let shot = match encoded {
            Ok(Ok(shot)) => shot,
            Ok(Err(m)) => return self.fail(AgentRdpFailure::Failed(m)).await,
            Err(e) => return self.fail(AgentRdpFailure::Failed(format!("the screenshot encoder stopped: {e}"))).await,
        };
        let png_base64 = STANDARD.encode(&shot.png);
        let png_bytes = shot.png.len() as u64;
        let body = RdpTranscript {
            security: Some(expected.to_string()),
            actions_applied,
            width: shot.width,
            height: shot.height,
            png_base64: png_base64.clone(),
            png_bytes,
            ..self.transcript_base()
        };
        let transcript_id = self.record(body).await;

        let actions_canonical = serde_json::to_vec(&self.actions_json).unwrap_or_default();
        let event = RdpActEvent {
            session_id: self.session_id.clone(),
            operator: self.binding.operator.clone(),
            pairing_id: self.pairing_id(),
            client_name: self.binding.client_name.clone(),
            namespace: self.namespace.clone(),
            binding_reveal_allowed: self.binding.reveal_allowed,
            resource: self.resource.clone(),
            profile_id: self.profile_id.clone(),
            target: self.target.clone(),
            route: self.route().to_string(),
            login: self.login().to_string(),
            security: Some(expected.to_string()),
            mfa_method: self.mfa_method.clone(),
            actions_hmac: mcp_events::audit_hmac(self.ctx.as_ref(), &actions_canonical),
            action_count: self.actions.len() as u64,
            actions_applied: u64::from(actions_applied),
            typed_chars: self.typed_chars(),
            width: shot.width,
            height: shot.height,
            png_bytes,
            duration_ms,
            transcript_id,
            operator_confirmation: self.operator_confirmation.clone(),
        };
        let written = match self.bastion_record("completed", None) {
            Some(bastion) => {
                let event = BastionRdpActEvent { act: event, bastion };
                mcp_events::emit(self.ctx.as_ref(), &event, Some(&self.who)).await
            }
            None => mcp_events::emit(self.ctx.as_ref(), &event, Some(&self.who)).await,
        };
        if let Err(e) = written {
            log::warn!(target: "security", "connect.agent.rdp.act could not be written to the audit log: {e}");
        }
        crate::record_agent_connection(&self.who, &self.resource, &self.profile_id, "rdp", &self.binding).await;

        let mut data = Map::new();
        data.insert("session_id".into(), Value::String(self.session_id.clone()));
        data.insert("width".into(), Value::from(shot.width));
        data.insert("height".into(), Value::from(shot.height));
        data.insert("desktop_width".into(), Value::from(RDP_DESKTOP_WIDTH));
        data.insert("desktop_height".into(), Value::from(RDP_DESKTOP_HEIGHT));
        data.insert("action_count".into(), Value::from(self.actions.len() as u64));
        data.insert("actions_applied".into(), Value::from(actions_applied));
        data.insert("png_bytes".into(), Value::from(png_bytes));
        data.insert("duration_ms".into(), Value::from(duration_ms));
        // Taken out by the dispatcher into the image block; never part of
        // `structuredContent`.
        data.insert("png_base64".into(), Value::String(png_base64));
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_worker_pin_refusal_is_the_host_key_mismatch_code() {
        assert_eq!(refusal_code("tls_pin_mismatch"), "mcp_session_host_key_mismatch");
        assert_eq!(refusal_code("nla_required"), "mcp_rdp_refused");
        assert_eq!(refusal_code("logon_failed"), "mcp_rdp_refused");
    }
}

//! The bastion leg of `resources/v2/connect/agent/rdp/act`
//! (`features/mcp-brokered-sessions.md` §7.7, T138): the vault resolves the
//! password, `rustion/v2/session/open` seals it with the call's identity into
//! an agent RDP ticket (`kind = "rdp-agent"`), and the worker presents the
//! ticket at the bastion's pinned RDP listener. The bastion logs on to the
//! target; the worker never holds the credential. Never falls back to direct.

// The SSH leg's helpers (`agent_ssh::bastion`) are compiled only with
// `mcp_sessions_ssh`; the few this leg shares (the sub-request, the kill,
// the listener lookup) are restated here rather than coupling the features.

use std::net::{IpAddr, SocketAddr};

use base64::Engine as _;
use bv_kernel_api::{
    mcp_events::{self, AgentAborted, AgentRefused, McpAuditEvent, RdpActEvent},
    VaultCtx,
};
use serde::Serialize;
use serde_json::{Map, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    agent_session::{refused, BastionRoute, CallError, SessionRefusal},
    connect_mfa::{attach_agent_mfa_grant, ConnectMfaTicket},
    errors::RvError,
    logical::{Operation, Request},
};

/// The Rustion engine's connect-only open, which has the agent RDP form.
pub(crate) const RUSTION_OPEN_PATH: &str = "rustion/v2/session/open";

/// The Rustion engine's control-plane kill.
const RUSTION_KILL_PATH: &str = "rustion/session/kill";

/// The session kind sealed for, and echoed by, the bastion.
pub(crate) const KIND_RDP_AGENT: &str = "rdp-agent";

/// The refusal when the bastion's RDP listener cannot be authenticated: no
/// listener, or no well-formed TLS pin for it.
pub(crate) const PIN_MISSING: &str = "mcp_session_bastion_pin_missing";

const REQUIRES_BASTION: &str = "mcp_session_requires_bastion";

/// The `login` of events and transcripts on this leg: the worker presents a
/// ticket and holds no credential.
pub(crate) const LOGIN_RUSTION_TICKET: &str = "rustion-ticket";

/// What the worker reports it negotiated with the bastion: pinned TLS, the
/// ticket in the X.224 routing cookie (the bastion runs NLA to the target).
pub(crate) const SECURITY_RUSTION_TLS: &str = "rustion-tls";

/// Longest ticket accepted. Rustion mints `tkt_` and 32 hex digits; anything
/// outside `tkt_[A-Za-z0-9_]` is refused, because the ticket is written into
/// the X.224 cookie line, where a CR or LF would forge protocol framing.
const MAX_TICKET_LEN: usize = 128;

/// What the agent RDP open asks for.
pub(crate) struct OpenParams<'a> {
    pub resource: &'a str,
    pub profile_id: &'a str,
    /// The vault's `ar_…` call id, sealed as the call's identity.
    pub session_id: &'a str,
    /// The target, from the stored records, as the bastion will dial it.
    pub target_host: &'a str,
    pub target_port: u16,
    /// The profile's pin on the target's TLS certificate, when it has one.
    pub target_pin: Option<&'a str>,
    pub username: &'a str,
    pub password: &'a str,
    pub route: &'a BastionRoute,
    /// How long the bastion session may live: the call's own budget.
    pub ttl_secs: u64,
}

/// The body of the agent RDP open. Nothing the agent types or clicks is in
/// it: the actions reach the bastion only as the RDP input it relays.
pub(crate) fn open_body(p: &OpenParams<'_>) -> Map<String, Value> {
    let mut body = Map::new();
    let mut put = |k: &str, v: Value| {
        body.insert(k.to_string(), v);
    };
    put("resource_name", Value::String(p.resource.to_string()));
    put("profile_id", Value::String(p.profile_id.to_string()));
    put("resource_id", Value::String(p.resource.to_string()));
    if let Some(t) = &p.route.resource_type {
        put("resource_type", Value::String(t.clone()));
    }
    if !p.route.asset_group_ids.is_empty() {
        put("asset_group_ids", Value::String(p.route.asset_group_ids.join(",")));
    }
    put("kind", Value::String(KIND_RDP_AGENT.into()));
    put("agent_session_id", Value::String(p.session_id.to_string()));
    put("target_host", Value::String(p.target_host.to_string()));
    put("target_port", Value::from(p.target_port));
    put("target_protocol", Value::String("rdp".into()));
    if let Some(pin) = p.target_pin {
        put("target_hostkey_pin", Value::String(format!("sha256:{pin}")));
    }
    put("credential_kind", Value::String("rdp-password".into()));
    put("credential_username", Value::String(p.username.to_string()));
    let material = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(p.password.as_bytes()));
    put("credential_material", Value::String(material.to_string()));
    put("ttl_secs", Value::from(p.ttl_secs));
    put("max_renewals", Value::from(0u64));
    put("recording", Value::String("always".into()));
    body
}

/// What identifies the bastion session once it is open: the control plane's
/// kill handle and the audit join keys. Never the ticket.
#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct BastionSessionRef {
    pub bastion_id: String,
    pub bastion_name: String,
    /// The bastion's own session id.
    pub session_id: String,
    pub correlation_id: String,
    /// Where the bastion keeps the recording (`rustion/recordings/<id>`).
    pub recording_id: String,
    /// Why it went through the bastion: `profile`, `rustion-required` or
    /// `rustion-preferred`.
    pub route: &'static str,
    /// The RDP listener dialed, `host:port`; empty before it is known.
    pub listener: String,
}

/// An agent RDP ticket the bastion granted, and where to present it.
pub(crate) struct RdpBastionTicket {
    pub session: BastionSessionRef,
    pub dial_host: String,
    pub dial_port: u16,
    /// SHA-256 of the listener's TLS leaf, 64 lower-case hex digits.
    pub tls_pin_sha256: String,
    /// The single-use ticket, wiped on drop.
    pub ticket: Zeroizing<String>,
}

impl std::fmt::Debug for RdpBastionTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdpBastionTicket")
            .field("session", &self.session)
            .field("dial", &format_args!("{}:{}", self.dial_host, self.dial_port))
            .field("tls_pin_sha256", &self.tls_pin_sha256)
            .field("ticket", &"<redacted>")
            .finish()
    }
}

/// A refusal of the open's answer, with the bastion session to end when
/// the answer named one.
#[derive(Debug)]
pub(crate) struct AnswerRefused {
    pub refusal: SessionRefusal,
    pub session: Option<BastionSessionRef>,
}

/// SHA-256 thumbprint, 64 hex digits with an optional `sha256:`, normalized
/// to lower case.
fn normalized_pin(pin: &str) -> Option<String> {
    let lower = pin.trim().to_ascii_lowercase();
    let hex = lower.strip_prefix("sha256:").unwrap_or(&lower);
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then(|| hex.to_string())
}

/// A ticket the worker may write into the X.224 cookie: `tkt_` and 1-124 of
/// `[A-Za-z0-9_]`.
fn well_formed_ticket(ticket: &str) -> bool {
    ticket.len() <= MAX_TICKET_LEN
        && ticket
            .strip_prefix("tkt_")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

/// A listener host the vault may resolve and hand the worker as SNI: a name
/// or an address, no whitespace, control, `/`, `@`, `?`, `#` or `\`.
fn well_formed_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '@' | '?' | '#' | '\\'))
}

/// Wipe every string of a JSON value that is dropped unused.
fn zeroize_strings(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(zeroize_strings),
        Value::Object(m) => m.values_mut().for_each(zeroize_strings),
        _ => {}
    }
}

/// Read the agent RDP open's answer. Refused unless the bastion echoed
/// `kind: "rdp-agent"`, the ticket is well formed, and the answer names an
/// RDP listener with a well-formed TLS pin ([`PIN_MISSING`] otherwise). The
/// ticket is moved out of the map, never copied; a refusal after the
/// session opened carries the session so the caller ends it.
pub(crate) fn ticket_from_response(
    mut data: Map<String, Value>,
    route: &'static str,
) -> Result<RdpBastionTicket, Box<AnswerRefused>> {
    let mut ticket = match data.remove("ticket") {
        Some(Value::String(t)) => Zeroizing::new(t),
        Some(mut other) => {
            zeroize_strings(&mut other);
            Zeroizing::new(String::new())
        }
        None => Zeroizing::new(String::new()),
    };
    let text = |k: &str| data.get(k).and_then(Value::as_str).unwrap_or_default().trim().to_string();
    let session = BastionSessionRef {
        bastion_id: text("bastion_id"),
        bastion_name: text("bastion_name"),
        session_id: text("session_id"),
        correlation_id: text("correlation_id"),
        recording_id: text("recording_id"),
        route,
        listener: String::new(),
    };
    let opened = (!session.session_id.is_empty() && !session.bastion_id.is_empty()).then(|| session.clone());
    let refuse = |code: &'static str, m: &str| {
        Box::new(AnswerRefused {
            refusal: SessionRefusal::new(code, 403, format!("{m}; nothing ran")),
            session: opened.clone(),
        })
    };
    if ticket.is_empty() {
        return Err(refuse(REQUIRES_BASTION, "the bastion's agent RDP open carries no ticket"));
    }
    if data.get("kind").and_then(Value::as_str) != Some(KIND_RDP_AGENT) {
        ticket.zeroize();
        return Err(refuse(
            REQUIRES_BASTION,
            "the bastion did not confirm an agent RDP session (`kind: \"rdp-agent\"`); its ticket is not used and \
             the session is ended",
        ));
    }
    if !well_formed_ticket(&ticket) {
        ticket.zeroize();
        return Err(refuse(
            REQUIRES_BASTION,
            "the bastion's ticket is not one its RDP listener recognizes (`tkt_…`); it is not presented",
        ));
    }
    let Some(tls_pin_sha256) = normalized_pin(&text("rdp_tls_pin_sha256")) else {
        ticket.zeroize();
        return Err(refuse(
            PIN_MISSING,
            "the bastion's RDP listener has no well-formed TLS pin (SHA-256 of its certificate); it is never dialed \
             unpinned",
        ));
    };
    let dial_host = text("rdp_dial_host");
    let dial_port = data.get("rdp_dial_port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).unwrap_or(0);
    if !well_formed_host(&dial_host) || dial_port == 0 {
        ticket.zeroize();
        return Err(refuse(PIN_MISSING, "the bastion's agent RDP open names no RDP listener to present its ticket at"));
    }
    let session = BastionSessionRef { listener: format!("{dial_host}:{dial_port}"), ..session };
    Ok(RdpBastionTicket { session, dial_host, dial_port, tls_pin_sha256, ticket })
}

/// The open's error, as this route answers it. Nothing ran on the target in
/// any of these, and none of them is a reason to dial direct.
pub(crate) fn refusal_for_open_error(error: RvError) -> CallError {
    let text = error.to_string();
    let detail = |m: &str| format!("{m} ({}); nothing ran and the target was not dialed direct", bounded(&text));
    if matches!(error, RvError::ErrPermissionDenied) {
        return CallError::Vault { reason: "permission_denied", error };
    }
    if text.contains("envelope_too_large: ") {
        return refused(
            "mcp_invalid_argument",
            400,
            "envelope_too_large: the profile's credential does not fit the bastion's 16384-byte envelope",
        );
    }
    if text.contains("rdp_agent_listener_unpinned: ") {
        return refused(
            PIN_MISSING,
            403,
            detail(
                "no bastion serving this resource has an RDP listener with a TLS pin on record; refresh the \
                 bastion's listeners",
            ),
        );
    }
    if text.contains("rdp_agent_unsupported: ") {
        return refused(
            REQUIRES_BASTION,
            403,
            detail(
                "no bastion serving this resource can run an agent's RDP session: it needs a Rustion that \
                 advertises `rdp_agent`",
            ),
        );
    }
    if text.contains("rdp_agent_kind_not_echoed: ") {
        return refused(
            REQUIRES_BASTION,
            403,
            detail("the bastion opened an interactive session instead of an agent RDP one; it was ended"),
        );
    }
    if text.contains("mfa_required: ") || text.contains("mfa_unavailable: ") {
        return refused("mcp_session_mfa_ticket_refused", 403, detail("the bastion open refused the operator's MFA"));
    }
    if text.contains("bastion_rejected: ") {
        return refused("mcp_session_failed", 502, detail("the bastion refused the agent RDP open"));
    }
    refused(REQUIRES_BASTION, 403, detail("the bastion route could not be opened"))
}

/// An error's text, cut to keep a refusal readable.
fn bounded(text: &str) -> String {
    const MAX: usize = 512;
    if text.len() <= MAX {
        return text.to_string();
    }
    let mut end = MAX;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// A sub-request to the Rustion engine, as the caller: its token's policies
/// and namespace, through the router (the engine runs its own gate).
fn sub_request(req: &Request, path: &str, body: Map<String, Value>) -> Request {
    let mut sub = Request::new_write_request(path, Some(body));
    sub.operation = Operation::Write;
    sub.auth = req.auth.clone();
    sub.namespace_path = req.namespace_path.clone();
    sub
}

/// Ask the Rustion engine for an agent RDP ticket. `mfa` is the operator's
/// ticket this route already redeemed for a gated profile; it rides
/// in-process to the open's gate, which would otherwise ask for it again.
/// A refused answer that named a session has that session ended here.
pub(crate) async fn open(
    ctx: &dyn VaultCtx,
    req: &Request,
    body: Map<String, Value>,
    mfa: Option<ConnectMfaTicket>,
    route: &'static str,
) -> Result<RdpBastionTicket, CallError> {
    let mut sub = sub_request(req, RUSTION_OPEN_PATH, body);
    if let Some(record) = mfa {
        attach_agent_mfa_grant(&sub, record);
    }
    let answer = ctx.router().handle_request(&mut sub).await;
    // The sealed credential's base64 is in the body; wipe it now.
    for map in [sub.body.as_mut(), sub.data.as_mut()].into_iter().flatten() {
        if let Some(Value::String(material)) = map.get_mut("credential_material") {
            material.zeroize();
        }
    }
    let data = answer.map_err(refusal_for_open_error)?.and_then(|r| r.data).unwrap_or_default();
    match ticket_from_response(data, route) {
        Ok(ticket) => Ok(ticket),
        Err(refused) => {
            let AnswerRefused { refusal, session } = *refused;
            if let Some(session) = session {
                kill(ctx, req, &session).await;
            }
            Err(CallError::Refused(refusal))
        }
    }
}

/// End the bastion session through its control plane (a refused answer, a
/// timeout, an abort, a worker failure, or a ticket never presented). Best
/// effort: the bastion also ends a session whose connection closes, and an
/// unused ticket expires on its own.
pub(crate) async fn kill(ctx: &dyn VaultCtx, who: &Request, session: &BastionSessionRef) {
    let mut body = Map::new();
    body.insert("bastion_id".into(), Value::String(session.bastion_id.clone()));
    body.insert("session_id".into(), Value::String(session.session_id.clone()));
    body.insert("correlation_id".into(), Value::String(session.correlation_id.clone()));
    let mut sub = sub_request(who, RUSTION_KILL_PATH, body);
    match ctx.router().handle_request(&mut sub).await {
        Ok(_) => log::info!(
            target: "security",
            "connect.agent.rdp bastion session ended: bastion={} session_id={}",
            session.bastion_name,
            session.session_id
        ),
        Err(e) => log::warn!(
            target: "security",
            "connect.agent.rdp bastion session {} on {} could not be ended through the control plane ({e}); it \
             expires on its own",
            session.session_id,
            session.bastion_name
        ),
    }
}

/// Resolve the bastion listener's host once; an IP literal is used as is,
/// and the worker dials only the first address. Not held to the agents'
/// destination allow-list, which governs where the agent's input lands (the
/// target, checked): the bastion is enrolled infrastructure, authenticated
/// by its pinned TLS certificate inside the handshake.
pub(crate) async fn resolve_listener(host: &str, port: u16) -> Result<SocketAddr, SessionRefusal> {
    let literal = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if let Ok(ip) = literal.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let unreachable = |m: String| SessionRefusal::new(REQUIRES_BASTION, 403, m);
    tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| unreachable(format!("the bastion's RDP listener `{host}` does not resolve ({e}); nothing ran")))?
        .next()
        .ok_or_else(|| unreachable(format!("the bastion's RDP listener `{host}` resolves to no address; nothing ran")))
}

/// The bastion block of a bastion-routed call's records.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct BastionRecord {
    #[serde(flatten)]
    pub session: BastionSessionRef,
    /// `sha256:<hex>` of the listener certificate the worker required.
    pub listener_tls_pin_sha256: String,
    /// `completed` (a screenshot came back), `refused` (the worker refused
    /// or broke its contract), `timed_out`, `aborted` or `failed`.
    pub outcome: &'static str,
    /// The worker's reason code, when there is one.
    pub reason: Option<String>,
}

/// `connect.agent.rdp.act` for a call that went through a bastion: the
/// direct path's record plus its `bastion` block. Counts and an HMAC only.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct BastionRdpActEvent {
    #[serde(flatten)]
    pub act: RdpActEvent,
    pub bastion: BastionRecord,
}

impl McpAuditEvent for BastionRdpActEvent {
    const NAME: &'static str = mcp_events::CONNECT_AGENT_RDP_ACT;
}

/// `connect.agent.refused` after the bastion session was opened.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct BastionAgentRefused {
    #[serde(flatten)]
    pub refused: AgentRefused,
    pub bastion: BastionRecord,
}

impl McpAuditEvent for BastionAgentRefused {
    const NAME: &'static str = mcp_events::CONNECT_AGENT_REFUSED;
}

/// `connect.agent.aborted` after the bastion session was opened.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct BastionAgentAborted {
    #[serde(flatten)]
    pub aborted: AgentAborted,
    pub bastion: BastionRecord,
}

impl McpAuditEvent for BastionAgentAborted {
    const NAME: &'static str = mcp_events::CONNECT_AGENT_ABORTED;
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const PIN: &str = "abababababababababababababababababababababababababababababababab";
    const TICKET: &str = "tkt_0123456789abcdef0123456789abcdef";

    fn route() -> BastionRoute {
        BastionRoute { why: "rustion-required", resource_type: Some("server".into()), asset_group_ids: vec![] }
    }

    /// The open seals the call's identity, the RDP target and the password
    /// as `rdp-password` material; nothing the agent types.
    #[test]
    fn the_open_body_names_the_call_and_never_the_actions() {
        let route = route();
        let body = open_body(&OpenParams {
            resource: "win-01",
            profile_id: "p_rdp",
            session_id: "ar_00000000000000ff",
            target_host: "win.test",
            target_port: 3389,
            target_pin: Some(PIN),
            username: "CORP\\svc",
            password: "pw",
            route: &route,
            ttl_secs: 15,
        });
        assert_eq!(body["kind"], json!("rdp-agent"));
        assert_eq!(body["agent_session_id"], json!("ar_00000000000000ff"));
        assert_eq!(body["target_protocol"], json!("rdp"));
        assert_eq!(body["target_hostkey_pin"], json!(format!("sha256:{PIN}")));
        assert_eq!(body["credential_kind"], json!("rdp-password"));
        assert_eq!(body["credential_material"], json!("cHc="));
        assert_eq!((body["max_renewals"].clone(), body["recording"].clone()), (json!(0), json!("always")));
        for absent in ["command", "actions", "credential_source"] {
            assert!(body.get(absent).is_none(), "{absent}");
        }
    }

    fn granted() -> Map<String, Value> {
        json!({
            "kind": "rdp-agent", "ticket": TICKET, "session_id": "s-1", "correlation_id": "c-1",
            "bastion_id": "rt_1", "bastion_name": "bastion-1", "recording_id": "rec_1",
            "rdp_dial_host": "127.0.0.1", "rdp_dial_port": 3390, "rdp_tls_pin_sha256": PIN,
        })
        .as_object()
        .cloned()
        .unwrap()
    }

    #[test]
    fn a_ticket_is_used_only_from_a_confirmed_pinned_agent_rdp_open() {
        let t = ticket_from_response(granted(), "rustion-required").unwrap();
        assert_eq!((t.dial_host.as_str(), t.dial_port, t.ticket.as_str()), ("127.0.0.1", 3390, TICKET));
        assert_eq!(t.tls_pin_sha256, PIN);
        assert_eq!(t.session.listener, "127.0.0.1:3390");
        assert_eq!(t.session.recording_id, "rec_1");
        assert!(!format!("{t:?}").contains(TICKET), "Debug never prints the ticket");

        // No echo: refused, and the session is handed back to be ended.
        for kind in [Value::Null, json!("interactive"), json!("exec")] {
            let mut d = granted();
            d.insert("kind".into(), kind);
            let e = ticket_from_response(d, "profile").unwrap_err();
            assert_eq!(e.refusal.code, REQUIRES_BASTION);
            assert_eq!(e.session.unwrap().session_id, "s-1");
        }
        // No pin, a malformed one, no listener: the explicit code.
        for (k, v) in [
            ("rdp_tls_pin_sha256", json!("")),
            ("rdp_tls_pin_sha256", json!("abcd")),
            ("rdp_tls_pin_sha256", json!("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU")),
            ("rdp_dial_host", json!("")),
            ("rdp_dial_host", json!("a b")),
            ("rdp_dial_port", json!(0)),
            ("rdp_dial_port", json!(70000)),
        ] {
            let mut d = granted();
            d.insert(k.into(), v.clone());
            let e = ticket_from_response(d, "profile").unwrap_err();
            assert_eq!(e.refusal.code, PIN_MISSING, "{k}={v}");
            assert!(e.session.is_some(), "{k}={v}: the opened session is ended");
        }
        let mut d = granted();
        d.remove("rdp_tls_pin_sha256");
        assert_eq!(ticket_from_response(d, "profile").unwrap_err().refusal.code, PIN_MISSING);
        // A ticket that could break the X.224 cookie line, or none at all.
        for bad in [json!(""), json!("tkt_a\r\nCookie: x"), json!("abc"), json!("tkt_"), json!(5)] {
            let mut d = granted();
            d.insert("ticket".into(), bad.clone());
            assert_eq!(ticket_from_response(d, "profile").unwrap_err().refusal.code, REQUIRES_BASTION, "{bad}");
        }
        // An answer that names no session has nothing to end.
        let mut d = granted();
        d.remove("session_id");
        d.insert("kind".into(), json!("interactive"));
        assert!(ticket_from_response(d, "profile").unwrap_err().session.is_none());
    }

    fn code(e: CallError) -> &'static str {
        match e {
            CallError::Refused(r) => r.code,
            CallError::Vault { reason, .. } => reason,
            CallError::Ended(r) => r.code,
        }
    }

    /// Every way the open fails has a stable code; none of them dials direct.
    #[test]
    fn open_errors_map_to_stable_codes() {
        let status = |s: u16, m: &str| RvError::ErrResponseStatus(s, m.to_string());
        let cases = [
            (status(409, "rdp_agent_unsupported: no candidate (b: rdp_agent_unsupported: x)"), REQUIRES_BASTION),
            (status(409, "rdp_agent_listener_unpinned: no candidate (b: x)"), PIN_MISSING),
            (status(502, "rdp_agent_kind_not_echoed: bastion `b` answered"), REQUIRES_BASTION),
            (status(503, "bastion_unavailable: no candidate Rustion targets"), REQUIRES_BASTION),
            (status(502, "bastion_rejected: b: http 400 exec_kind_invalid"), "mcp_session_failed"),
            (status(403, "mfa_required: no"), "mcp_session_mfa_ticket_refused"),
            (status(400, "envelope_too_large: the sealed open envelope"), "mcp_invalid_argument"),
            (RvError::ErrPermissionDenied, "permission_denied"),
        ];
        for (error, expected) in cases {
            let shown = error.to_string();
            assert_eq!(code(refusal_for_open_error(error)), expected, "{shown}");
        }
    }

    #[test]
    fn the_bastion_record_flattens_into_the_act_event() {
        let event = BastionRdpActEvent {
            act: RdpActEvent { session_id: "ar_1".into(), route: "bastion".into(), ..Default::default() },
            bastion: BastionRecord {
                session: BastionSessionRef {
                    bastion_id: "rt_1".into(),
                    recording_id: "rec_1".into(),
                    route: "rustion-required",
                    ..Default::default()
                },
                listener_tls_pin_sha256: format!("sha256:{PIN}"),
                outcome: "completed",
                reason: None,
            },
        };
        let fields = mcp_events::event_fields(&event);
        assert_eq!(fields["session_id"], json!("ar_1"));
        assert_eq!(fields["route"], json!("bastion"));
        assert_eq!(fields["bastion"]["recording_id"], json!("rec_1"));
        assert_eq!(fields["bastion"]["bastion_id"], json!("rt_1"));
        assert_eq!(BastionRdpActEvent::NAME, "connect.agent.rdp.act");
        assert_eq!(BastionAgentRefused::NAME, "connect.agent.refused");
        assert_eq!(BastionAgentAborted::NAME, "connect.agent.aborted");
    }
}

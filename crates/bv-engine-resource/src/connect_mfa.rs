//! Connect-time MFA re-validation gate
//! (`features/connect-mfa-and-fido2-ssh.md`).
//!
//! A connection profile marked `require_mfa` may only open a session after
//! the connecting operator has re-proved a second factor. This module owns
//! the three moving parts:
//!
//!   1. **The decision** — [`profile_requires_mfa`] reads the flag off the
//!      stored resource record. It is never taken from the request body, so
//!      a patched client cannot declare itself exempt.
//!   2. **The ticket** — [`ConnectMfaTicketStore`] mints a single-use,
//!      120-second artifact bound to one (principal, namespace, resource,
//!      profile) tuple after a successful step-up.
//!   3. **The guard** — [`enforce`] is the one function every connect path
//!      calls. It short-circuits when the profile is ungated and otherwise
//!      demands and consumes a ticket.
//!
//! The factor ceremony itself lives in the auth backend that owns the
//! factors (`bastion_vault::modules::credential::userpass::path_step_up`); this
//! module only orchestrates it and records the outcome.
//!
//! ## Storage layout (barrier root)
//!
//! ```text
//! connect/mfa-tickets/<hex(sha256(ticket))> -> ConnectMfaTicket (JSON)
//! ```
//!
//! Barrier root rather than the resource mount's view because the brokered
//! path enforces from the `rustion/` mount while the direct path enforces
//! from `resources/` — one record has to be reachable from both, exactly
//! like `bastion_vault::modules::identity::default_account`.
//!
//! Only the SHA-256 of the ticket is persisted. A dump of the barrier
//! yields no redeemable tickets.

use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::kernel_api::VaultCtx;
use crate::{
    bv_error_response_status,
    errors::RvError,
    logical::{Operation, Request},
    storage::{barrier_view::BarrierView, Storage, StorageEntry},
};

/// Barrier-root prefix for connect-MFA tickets.
pub const TICKET_PREFIX: &str = "connect/mfa-tickets/";

/// How long a minted ticket stays redeemable. Short on purpose: the ticket
/// exists to link one factor ceremony to one immediately-following connect,
/// not to grant a window of privileged access.
pub const TICKET_TTL_SECS: i64 = 120;

/// How long a ticket bound to one MCP agent call stays redeemable
/// (`features/mcp-brokered-sessions.md` §3.1): the gatekeeper relays it the
/// moment the operator approves, so half the human window is ample.
pub const MCP_CALL_TICKET_TTL_SECS: i64 = 60;

/// The one MCP agent call a ticket was minted for (§3.1 step 3): the
/// operator's step-up spent on exactly this pairing, tool and argument
/// hash. A ticket carrying one is redeemable only on the agent route; a
/// ticket without one only on a human Connect path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpCallBinding {
    pub pairing_id: String,
    pub tool: String,
    /// `bv_mcp::dispatcher::args_hash` of the call's `arguments`.
    pub args_hash: String,
}

impl McpCallBinding {
    /// Reads the `mcp_call` block of a verify body, strictly: exactly these
    /// three strings, a pairing id by the exchange's own rule, a session
    /// tool, and a BLAKE3 hex hash. Anything else is refused, never ignored.
    pub fn from_request_block(block: &Value) -> Result<Self, String> {
        let obj = block.as_object().ok_or("`mcp_call` must be an object")?;
        if let Some(extra) = obj.keys().find(|k| !matches!(k.as_str(), "pairing_id" | "tool" | "args_hash")) {
            return Err(format!("`mcp_call` has an unknown key `{extra}`"));
        }
        let field = |key: &str| -> Result<String, String> {
            obj.get(key).and_then(Value::as_str).map(str::to_string).ok_or(format!("`mcp_call.{key}` is required"))
        };
        let (pairing_id, tool, args_hash) = (field("pairing_id")?, field("tool")?, field("args_hash")?);
        let pairing_ok = (1..=64).contains(&pairing_id.len())
            && pairing_id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !pairing_ok {
            return Err("`mcp_call.pairing_id` must match [a-z0-9-]{1,64}".into());
        }
        if !crate::logical::is_open_world_mcp_tool(&tool) {
            return Err("`mcp_call.tool` must be a brokered-session tool".into());
        }
        if args_hash.len() != 64 || !args_hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err("`mcp_call.args_hash` must be 64 lowercase hex characters".into());
        }
        Ok(Self { pairing_id, tool, args_hash })
    }
}

/// A redeemed-once authorization to open a specific gated profile.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ConnectMfaTicket {
    /// Auth mount of the principal the ticket was minted for (`userpass/`).
    pub mount: String,
    /// Principal name, lowercased.
    pub principal: String,
    /// Caller's namespace path (`""` = root). Prevents a ticket minted in
    /// one tenant from opening a same-named resource in another.
    #[serde(default)]
    pub namespace: String,
    /// Canonical (lowercase) resource name.
    pub resource: String,
    /// Connection-profile id on that resource.
    pub profile_id: String,
    /// Which factor was proved (`totp` / `fido2`). Recorded so the
    /// `session.open` audit line can say *how* the operator re-validated.
    pub method: String,
    pub issued_at: String,
    pub expires_at: String,
    /// Present on a ticket minted for one MCP agent call. Absent on a human
    /// ticket, and on every record written before agent tickets existed --
    /// which therefore stay human-only. Not written when absent, so a human
    /// ticket's record is byte-for-byte what earlier releases wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_call: Option<McpCallBinding>,
    /// Present on a ticket minted for one SQL browser step-up action
    /// (features/sql-browser.md §8.3): the canonical set of `sql_*`
    /// capabilities whose use it unlocks ([`canonical_sql_action`]). Absent
    /// on a connect ticket and on every record written before T126, which
    /// therefore can never stand in for an action. Not written when absent,
    /// so a connect ticket's record is byte-for-byte what earlier releases
    /// wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

/// The tuple a ticket must match to be redeemable. Every field is compared;
/// a mismatch on any one of them is a hard failure, not a warning.
///
/// `mcp_call` is compared like the rest, which makes the human/agent split
/// structural: a human Connect path expects `None` and so refuses an agent
/// ticket, and the agent route expects `Some` and so refuses a human one.
/// `action` splits connect tickets from SQL step-up tickets the same way.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TicketBinding {
    pub mount: String,
    pub principal: String,
    pub namespace: String,
    pub resource: String,
    pub profile_id: String,
    pub mcp_call: Option<McpCallBinding>,
    /// The canonical step-up action ([`canonical_sql_action`]), or `None`
    /// for a connect.
    pub action: Option<String>,
}

/// Longest step-up action accepted: the eleven names joined by commas.
const MAX_ACTION_LEN: usize = 160;

/// Canonical form of a SQL step-up action: one or more `sql_*` capability
/// names, comma-separated, each known and named once, rewritten in
/// policy-language order (`sql_drop,sql_script`). Strict: whitespace, an
/// empty element, an unknown name or a repeat is refused, never dropped.
pub fn canonical_sql_action(raw: &str) -> Result<String, String> {
    use crate::kernel_api::policy::SqlCapability;
    if raw.is_empty() || raw.len() > MAX_ACTION_LEN {
        return Err("`action` must name 1-11 sql_* capabilities, comma-separated".into());
    }
    let mut seen: Vec<SqlCapability> = Vec::new();
    for part in raw.split(',') {
        let cap = SqlCapability::parse(part)
            .ok_or_else(|| "`action` may name only the eleven sql_* capabilities, comma-separated".to_string())?;
        if seen.contains(&cap) {
            return Err(format!("`action` names `{cap}` twice"));
        }
        seen.push(cap);
    }
    Ok(SqlCapability::ALL.iter().filter(|c| seen.contains(c)).map(|c| c.as_str()).collect::<Vec<_>>().join(","))
}

/// The `action` of a `connect/mfa/begin|verify` body: absent or `null` is a
/// connect; a string or a list of strings is canonicalized; anything else
/// is refused (never read as absent, which would mint a connect ticket for
/// a caller that asked for an action one).
fn sql_action_field(req: &Request) -> Result<Option<String>, RvError> {
    let raw = match req.get_data("action") {
        Err(RvError::ErrRequestFieldNotFound | RvError::ErrRequestNoData) | Ok(Value::Null) => return Ok(None),
        Ok(Value::String(s)) => s,
        Ok(Value::Array(items)) => {
            let names: Option<Vec<&str>> = items.iter().map(Value::as_str).collect();
            names
                .ok_or_else(|| bv_error_response_status!(400, "`action` must be a string or a list of strings"))?
                .join(",")
        }
        _ => return Err(bv_error_response_status!(400, "`action` must be a string or a list of strings")),
    };
    canonical_sql_action(&raw).map(Some).map_err(|m| bv_error_response_status!(400, &m))
}

/// Every capability of `action` must be in the profile's `sql.step_up`: a
/// step-up ticket is minted only for an action the stored profile gates.
fn require_step_up(profile: &crate::sql_profile::SqlProfile, action: &str) -> Result<(), RvError> {
    match action.split(',').find(|a| !profile.step_up.iter().any(|s| s.as_str() == *a)) {
        Some(missing) => Err(bv_error_response_status!(
            400,
            &format!(
                "step_up_not_required: the profile `{}` does not require step-up for `{missing}`; no ticket is needed",
                profile.id
            )
        )),
        None => Ok(()),
    }
}

/// Why a ticket could not be redeemed. Every variant is a refusal — there is
/// no partial-credit outcome.
#[derive(Debug)]
pub enum TicketError {
    /// No record under that hash: never minted, already consumed, or the
    /// storage entry was reaped.
    Unknown,
    Expired {
        expires_at: String,
    },
    /// The record exists but was minted for a different principal, tenant,
    /// resource, or profile.
    Mismatch(&'static str),
    Storage(RvError),
}

impl std::fmt::Display for TicketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown => write!(
                f,
                "connect MFA ticket is unknown or has already been used; \
                 re-run the MFA prompt"
            ),
            Self::Expired { expires_at } => {
                write!(f, "connect MFA ticket expired at {expires_at}; re-run the MFA prompt")
            }
            Self::Mismatch(what) => write!(
                f,
                "connect MFA ticket was not issued for this {what}; \
                 re-run the MFA prompt for the profile you are opening"
            ),
            Self::Storage(e) => write!(f, "connect MFA ticket storage error: {e}"),
        }
    }
}

impl From<TicketError> for RvError {
    fn from(e: TicketError) -> Self {
        match e {
            TicketError::Storage(inner) => inner,
            other => bv_error_response_status!(403, &other.to_string()),
        }
    }
}

/// Storage key for a ticket: hex of its SHA-256. The raw ticket is never
/// written down, so the key doubles as the lookup and the verifier.
/// The storage key a ticket hashes to.
///
/// `pub` because the ticket-store tests write a record directly at this key to
/// simulate an expiry, and they had to move to the root crate — they stand up
/// a whole vault. Safe to expose: it takes the ticket the caller already holds
/// and returns the key it hashes to, never the reverse.
pub fn ticket_key(ticket: &str) -> String {
    let digest = Sha256::digest(ticket.as_bytes());
    format!("{TICKET_PREFIX}{}", hex::encode(digest))
}

pub struct ConnectMfaTicketStore {
    view: Arc<BarrierView>,
}

#[maybe_async::maybe_async]
impl ConnectMfaTicketStore {
    pub fn new(core: &dyn VaultCtx) -> Result<Self, RvError> {
        // The view is rooted at the barrier, and `ticket_key` already carries
        // the full prefix, so the view itself takes an empty prefix.
        Ok(Self { view: Arc::new(BarrierView::new(core.barrier().clone(), "")) })
    }

    /// Mint a ticket for `binding`, proved by `method`. Returns the raw
    /// ticket (the only time it exists in plaintext) alongside the stored
    /// record.
    pub async fn mint(&self, binding: &TicketBinding, method: &str) -> Result<(String, ConnectMfaTicket), RvError> {
        // Scope the (`!Send`) ThreadRng so it is dropped before the awaits
        // below — otherwise this future stops being `Send` and no handler can
        // call it. Same pattern as the Rustion dispatcher's planning step.
        let ticket = {
            let mut raw = [0u8; 32];
            rand::rng().fill_bytes(&mut raw);
            URL_SAFE_NO_PAD.encode(raw)
        };

        let now = Utc::now();
        let ttl = if binding.mcp_call.is_some() { MCP_CALL_TICKET_TTL_SECS } else { TICKET_TTL_SECS };
        let record = ConnectMfaTicket {
            mount: binding.mount.clone(),
            principal: binding.principal.clone(),
            namespace: binding.namespace.clone(),
            resource: binding.resource.clone(),
            profile_id: binding.profile_id.clone(),
            method: method.to_string(),
            issued_at: now.to_rfc3339(),
            expires_at: (now + ChronoDuration::seconds(ttl)).to_rfc3339(),
            mcp_call: binding.mcp_call.clone(),
            action: binding.action.clone(),
        };

        let value = serde_json::to_vec(&record)?;
        self.view.put(&StorageEntry { key: ticket_key(&ticket), value }).await?;
        Ok((ticket, record))
    }

    /// Redeem a ticket exactly once.
    ///
    /// **Delete before validate.** The record is removed the moment it is
    /// read, before any field is inspected, so two concurrent redemptions of
    /// the same ticket cannot both proceed — the loser sees
    /// [`TicketError::Unknown`]. A validation failure after the delete is
    /// intentional too: a ticket presented against the wrong profile is
    /// burnt, not retried.
    pub async fn consume(&self, ticket: &str, expect: &TicketBinding) -> Result<ConnectMfaTicket, TicketError> {
        let ticket = ticket.trim();
        if ticket.is_empty() {
            return Err(TicketError::Unknown);
        }
        let key = ticket_key(ticket);

        let entry = self.view.get(&key).await.map_err(TicketError::Storage)?;
        let Some(entry) = entry else {
            return Err(TicketError::Unknown);
        };
        self.view.delete(&key).await.map_err(TicketError::Storage)?;

        let record: ConnectMfaTicket =
            serde_json::from_slice(&entry.value).map_err(|e| TicketError::Storage(e.into()))?;

        if record.mount != expect.mount || record.principal != expect.principal {
            return Err(TicketError::Mismatch("principal"));
        }
        if record.namespace != expect.namespace {
            return Err(TicketError::Mismatch("namespace"));
        }
        if record.resource != expect.resource {
            return Err(TicketError::Mismatch("resource"));
        }
        if record.profile_id != expect.profile_id {
            return Err(TicketError::Mismatch("profile"));
        }
        match (&record.mcp_call, &expect.mcp_call) {
            (None, None) => {}
            (Some(_), None) => return Err(TicketError::Mismatch("connect (it was issued for one MCP agent call)")),
            (None, Some(_)) => return Err(TicketError::Mismatch("MCP agent call (it was issued for a human connect)")),
            (Some(minted), Some(expected)) if minted != expected => {
                return Err(TicketError::Mismatch("MCP agent call"))
            }
            (Some(_), Some(_)) => {}
        }
        // A ticket written before T126 has no action, so it can never stand
        // in for a step-up; an action ticket never opens a connect.
        match (&record.action, &expect.action) {
            (None, None) => {}
            (Some(_), None) => return Err(TicketError::Mismatch("connect (it was issued for a SQL step-up action)")),
            (None, Some(_)) => return Err(TicketError::Mismatch("SQL step-up action (it was issued for a connect)")),
            (Some(minted), Some(expected)) if minted != expected => {
                return Err(TicketError::Mismatch("SQL step-up action"))
            }
            (Some(_), Some(_)) => {}
        }

        let expires: DateTime<Utc> = DateTime::parse_from_rfc3339(&record.expires_at)
            .map_err(|e| {
                TicketError::Storage(crate::bv_error_string!(&format!(
                    "connect MFA ticket has an unparseable expiry: {e}"
                )))
            })?
            .with_timezone(&Utc);
        if Utc::now() >= expires {
            return Err(TicketError::Expired { expires_at: record.expires_at.clone() });
        }

        Ok(record)
    }

    /// Drop every expired ticket. Cheap enough to run opportunistically;
    /// expiry is enforced on redemption regardless, so this is hygiene
    /// rather than a control.
    pub async fn tidy(&self) -> Result<usize, RvError> {
        let now = Utc::now();
        let mut removed = 0usize;
        for k in self.view.list(TICKET_PREFIX).await? {
            let key = format!("{TICKET_PREFIX}{}", k.trim_end_matches('/'));
            let Some(entry) = self.view.get(&key).await? else { continue };
            let stale = match serde_json::from_slice::<ConnectMfaTicket>(&entry.value) {
                Ok(rec) => DateTime::parse_from_rfc3339(&rec.expires_at)
                    .map(|e| now >= e.with_timezone(&Utc))
                    // An unparseable record can never be redeemed; reap it.
                    .unwrap_or(true),
                Err(_) => true,
            };
            if stale {
                self.view.delete(&key).await?;
                removed += 1;
            }
        }
        Ok(removed)
    }
}

// ── Principal + profile resolution ─────────────────────────────────

/// The calling principal as `(mount, name)`, normalized the way the ticket
/// binding stores it.
///
/// Only userpass tokens carry a second factor, so anything else is refused
/// here rather than being allowed through a gate it can never satisfy. The
/// error names the reason so an operator who gates a profile and then hits
/// it with an AppRole token gets a diagnosis, not a generic denial.
pub fn caller_principal(req: &Request) -> Result<(String, String), RvError> {
    let auth = req
        .auth
        .as_ref()
        .ok_or_else(|| bv_error_response_status!(401, "connect MFA requires an authenticated caller"))?;
    let mount = auth.metadata.get("mount_path").map(|s| s.as_str()).unwrap_or_default();
    let username = auth.metadata.get("username").map(|s| s.as_str()).unwrap_or_default();

    if username.is_empty() || !mount.starts_with("userpass") {
        // `mfa_unavailable:` is a stable reason, like `mfa_required:`: the
        // MCP gatekeeper reads it from `connect/mfa/begin` to refuse an agent
        // call before prompting (features/mcp-brokered-sessions.md §3.1).
        return Err(bv_error_response_status!(
            403,
            "mfa_unavailable: this connection profile requires MFA re-validation, which is only \
             available to userpass principals (they are the only ones with a TOTP \
             key or security key on file). Connect with a userpass token, or clear \
             `require_mfa` and the `sql.step_up` capabilities on the profile."
        ));
    }
    Ok((mount.to_string(), username.to_lowercase()))
}

/// Resolve the caller's namespace to the canonical path used as the ticket's
/// `namespace` binding. `""` means root.
///
/// Mirrors `RustionBackendInner::namespace_sub_request_prefix` but returns
/// the bare path (no trailing slash) so it is a stable comparison key rather
/// than a request prefix.
pub use crate::kernel_api::namespace::caller_namespace;

/// Read one connection profile off a resource record.
///
/// Goes through the router so it works from any mount (the brokered path
/// enforces from `rustion/`), under the server's own authority. Every caller
/// has already had its `connect`/`read` grant on the resource checked — this
/// read is the consequence of that check, not a substitute for it.
///
/// `ns_prefix` is the caller's namespace request prefix (`""` for root,
/// `"tenant-a/"` otherwise).
pub async fn load_profile(
    core: &dyn VaultCtx,
    ns_prefix: &str,
    resource: &str,
    profile_id: &str,
) -> Result<Option<Value>, RvError> {
    let path = format!("{ns_prefix}resources/resources/{resource}");
    let mut sub = Request::new(&path);
    sub.operation = Operation::Read;
    let Some(resp) = core.router().handle_request(&mut sub).await? else {
        return Ok(None);
    };
    let data = resp.data.unwrap_or_default();
    Ok(find_profile(&data, profile_id))
}

/// Pick a profile out of a resource metadata map by id.
pub fn find_profile(meta: &Map<String, Value>, profile_id: &str) -> Option<Value> {
    meta.get("connection_profiles")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.iter().find(|p| p.get("id").and_then(|i| i.as_str()) == Some(profile_id)).cloned())
}

/// Whether a profile value carries the gate: the profile's `require_mfa`
/// (`kernel_api::engines::profile_gate_flag`; absent or non-boolean is off,
/// so older profiles keep their behaviour), or an `sql` profile's
/// `sql.require_mfa`, read fail closed (`sql_profile::sql_gate_flag`).
pub fn profile_gate_flag(profile: &Value) -> bool {
    crate::kernel_api::engines::profile_gate_flag(profile) || crate::sql_profile::sql_gate_flag(profile)
}

/// Whether *any* connection profile on `resource` carries the gate.
///
/// The fail-closed branch for a caller that opens a session without naming a
/// profile: the gate cannot be evaluated without a profile id, so an
/// un-attributed open against a resource that has any gated profile is refused
/// rather than allowed through. A resource with no gated profiles is
/// unaffected, which keeps every pre-existing caller working unchanged.
///
/// Moved here from the Rustion transport, which is where it was written and
/// where it did not belong: the gate is the resource engine's, and the second
/// transport to need it would otherwise have copied the check.
pub async fn resource_has_gated_profile(core: &dyn VaultCtx, ns_prefix: &str, resource: &str) -> Result<bool, RvError> {
    let path = format!("{ns_prefix}resources/resources/{resource}");
    let mut sub = Request::new(&path);
    sub.operation = crate::logical::Operation::Read;
    let Some(resp) = core.router().handle_request(&mut sub).await? else {
        return Ok(false);
    };
    let data = resp.data.unwrap_or_default();
    Ok(data
        .get("connection_profiles")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().any(profile_gate_flag))
        .unwrap_or(false))
}

/// Whether the named profile on the named resource requires MFA.
///
/// A resource or profile that cannot be found reports `false`: the caller's
/// own "profile not found" handling produces a far better error than a
/// misattributed MFA failure would.
pub async fn profile_requires_mfa(
    core: &dyn VaultCtx,
    ns_prefix: &str,
    resource: &str,
    profile_id: &str,
) -> Result<bool, RvError> {
    Ok(load_profile(core, ns_prefix, resource, profile_id).await?.map(|p| profile_gate_flag(&p)).unwrap_or(false))
}

// ── The guard ──────────────────────────────────────────────────────

/// The single enforcement point. Every path that produces connect material
/// calls this before doing so.
///
/// - Profile is ungated ⇒ `Ok(None)`, no ticket demanded, no behaviour change.
/// - Profile is gated and `ticket` is a valid, unexpired, correctly-bound,
///   unused ticket ⇒ `Ok(Some(record))` and the ticket is now spent.
/// - Anything else ⇒ `Err`. There is no path through this function that
///   permits a gated connect without a redeemed ticket.
pub async fn enforce(
    core: &dyn VaultCtx,
    req: &Request,
    ns_prefix: &str,
    resource: &str,
    profile_id: &str,
    ticket: Option<&str>,
) -> Result<Option<ConnectMfaTicket>, RvError> {
    if !profile_requires_mfa(core, ns_prefix, resource, profile_id).await? {
        return Ok(None);
    }

    // The agent route's bastion leg: the operator's ticket for this exact
    // call was redeemed by `resources/v2/connect/agent/ssh/exec` before it
    // resolved any credential, and the proof rides in-process on the
    // sub-request it sends to `rustion/v2/session/open`. Spent once, and
    // only for the resource, profile and namespace it was redeemed for.
    if let Some(record) = take_agent_mfa_grant(req, resource, profile_id) {
        if record.namespace == caller_namespace(core, req).await? {
            return Ok(Some(record));
        }
        return Err(bv_error_response_status!(
            403,
            "mfa_required: the agent call's MFA was completed in another namespace than this open runs in"
        ));
    }

    let ticket = ticket.map(str::trim).filter(|t| !t.is_empty()).ok_or_else(|| {
        bv_error_response_status!(
            403,
            "mfa_required: this connection profile requires MFA re-validation. \
             Run `resources/v2/connect/mfa/begin` + `/verify` and pass the \
             resulting `connect_ticket`."
        )
    })?;

    let (mount, principal) = caller_principal(req)?;
    let binding = TicketBinding {
        mount,
        principal,
        namespace: caller_namespace(core, req).await?,
        resource: resource.to_string(),
        profile_id: profile_id.to_string(),
        // A human connect path: an agent ticket is refused here.
        mcp_call: None,
        // A connect: a step-up action ticket is refused (and burnt) here.
        action: None,
    };

    let store = ConnectMfaTicketStore::new(core)?;
    let record = store.consume(ticket, &binding).await?;
    Ok(Some(record))
}

/// Where [`AgentMfaGrant`] travels in a request's context.
const AGENT_MFA_GRANT_KEY: &str = "bv-engine-resource/agent-mfa-grant";

/// Proof that the agent route redeemed the operator's MFA ticket for one
/// call before resolving the credential it seals (`features/rustion-agent-exec.md`),
/// carried to the gate ([`enforce`]) of its `rustion/v2/session/open`
/// sub-request, which would otherwise demand the spent ticket again. Not
/// forgeable from outside: a value in the request's context of a type
/// private to this crate, never a body field; bound to one resource and
/// profile; spent once.
pub(crate) struct AgentMfaGrant {
    record: ConnectMfaTicket,
    spent: std::sync::atomic::AtomicBool,
}

/// Attach the redeemed agent ticket to the sub-request about to open the
/// bastion session.
#[cfg_attr(
    not(all(any(feature = "mcp_sessions_ssh", feature = "mcp_sessions_rdp"), not(feature = "sync_handler"))),
    allow(dead_code)
)]
pub(crate) fn attach_agent_mfa_grant(req: &Request, record: ConnectMfaTicket) {
    let grant = AgentMfaGrant { record, spent: std::sync::atomic::AtomicBool::new(false) };
    req.ctx.set(AGENT_MFA_GRANT_KEY, std::sync::Arc::new(grant));
}

/// Spend the grant on `req`, when there is one for this resource and
/// profile and it has not been spent.
fn take_agent_mfa_grant(req: &Request, resource: &str, profile_id: &str) -> Option<ConnectMfaTicket> {
    let value = req.ctx.get(AGENT_MFA_GRANT_KEY)?;
    let grant = value.downcast_ref::<AgentMfaGrant>()?;
    if !grant.record.resource.eq_ignore_ascii_case(resource) || grant.record.profile_id != profile_id {
        return None;
    }
    if grant.spent.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return None;
    }
    Some(grant.record.clone())
}

/// Redeem a SQL browser step-up ticket for exactly `action`
/// (features/sql-browser.md §8.3). Unlike [`enforce`] there is no "not
/// gated" pass: the SQL browser asks only when the session's profile gates
/// the action, and this always demands and burns a ticket bound to the
/// caller, namespace, resource, profile and that canonical action. A ticket
/// without an action (a connect ticket, or any record written before T126)
/// is refused.
pub async fn redeem_sql_action_ticket(
    core: &dyn VaultCtx,
    req: &Request,
    resource: &str,
    profile_id: &str,
    ticket: &str,
    action: &str,
) -> Result<ConnectMfaTicket, RvError> {
    let action = canonical_sql_action(action).map_err(|m| bv_error_response_status!(400, &m))?;
    let ticket = ticket.trim();
    if ticket.is_empty() {
        return Err(bv_error_response_status!(
            403,
            "mfa_required: this SQL action requires a step-up ticket. Run `resources/v2/connect/mfa/begin` + \
             `/verify` with the `action` and pass the resulting `connect_ticket`."
        ));
    }
    let (mount, principal) = caller_principal(req)?;
    let binding = TicketBinding {
        mount,
        principal,
        namespace: caller_namespace(core, req).await?,
        resource: resource.to_string(),
        profile_id: profile_id.to_string(),
        mcp_call: None,
        action: Some(action),
    };
    let store = ConnectMfaTicketStore::new(core)?;
    Ok(store.consume(ticket, &binding).await?)
}

// ── Resource-mount handlers ────────────────────────────────────────

/// The logical path of the step-up ceremony on the auth mount that minted
/// the caller's token. Every auth mount lives in the root auth table:
/// `auth/` is header-scoped and never rewritten into a namespace, and
/// `sys/auth` mounts only into the root credential router. So the ceremony
/// is addressed at root whatever namespace the token is bound to or the
/// request targets; prefixing it with either reached `<ns>/auth/<mount>/`, a
/// mount that does not exist (`Router mount not found`).
fn step_up_path(mount: &str, leaf: &str) -> String {
    let m = mount.trim_end_matches('/');
    format!("auth/{m}/v2/step-up/{leaf}")
}

/// The userpass mount the caller's token logged in through (`corp/`), where
/// its step-up runs (T532). From the token entry's path, never `mount_path`:
/// every userpass mount stamps the literal `userpass/`, which sent a second
/// mount's users to the root mount's records and factors.
async fn step_up_mount(core: &dyn VaultCtx, req: &Request) -> Result<String, RvError> {
    let tokens = core.tokens().ok_or_else(|| bv_error_response_status!(500, "connect MFA: no token service"))?;
    let token = tokens.lookup(&req.client_token).await?.ok_or(RvError::ErrPermissionDenied)?;
    let router = core.router();
    let mount = router.matching_mount(&token.path)?;
    let userpass = match router.matching_mount_entry(&mount)? {
        Some(entry) if !mount.is_empty() => {
            entry.read().map_err(|_| RvError::ErrRequestInvalid)?.logical_type == "userpass"
        }
        _ => false,
    };
    match mount.strip_prefix("auth/") {
        Some(path) if userpass => Ok(path.to_string()),
        // Same stable reason as `caller_principal`: no factor can be proved.
        _ => Err(bv_error_response_status!(
            403,
            "mfa_unavailable: the auth mount this token logged in through is not a userpass mount, or no \
             longer exists, so no second factor can be proved for it. Sign in again with a userpass login."
        )),
    }
}

/// `resource` and `profile_id` off a connect pre-flight body, trimmed and
/// required.
fn target_fields(req: &Request) -> Result<(String, String), RvError> {
    let field = |key: &str| {
        req.get_data(key)
            .ok()
            .and_then(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| bv_error_response_status!(400, &format!("`{key}` is required")))
    };
    Ok((field("resource")?, field("profile_id")?))
}

impl super::ResourceBackendInner {
    /// Verify the caller may connect to this resource at all before telling
    /// them anything about its profiles.
    ///
    /// The same probe `rustion/v2/session/open` runs — now literally the same
    /// code (`PolicyStore::may_connect_target`) rather than a second copy of
    /// it — and for the same reason: the ACL check the request pipeline
    /// already performed guards *who may call this endpoint*, not *which
    /// resource they may name in the body*.
    ///
    /// The copy this replaced probed only with the identity-less
    /// `explain_capability`, which no share-grantee can pass (scope-gated
    /// rules see no caller, no owner, and no share on a `Request::default()`).
    /// So every share-derived connect was refused here while `session/open`
    /// allowed it — the two gates disagreeing about the same question.
    pub(crate) async fn require_connect_grant(&self, req: &Request, resource: &str) -> Result<(), RvError> {
        if req.auth.is_none() {
            return Err(bv_error_response_status!(401, "no authenticated caller"));
        }
        let policy = self.core.policy().ok_or_else(|| crate::bv_error_string!("policy module not registered"))?;

        let ns = caller_namespace(&self.core, req).await?;
        let ns_prefix = if ns.is_empty() { String::new() } else { format!("{ns}/") };
        let secret_prefix = format!("{ns_prefix}resources/secrets/{resource}/");

        // The probe resolves owner / share qualifiers off the target, so it
        // needs the namespace on the request, not just in the path.
        let mut probe = req.clone();
        probe.namespace_path = if ns.is_empty() { None } else { Some(ns.clone()) };

        if !policy.may_connect_target(&probe, &secret_prefix).await {
            return Err(RvError::ErrPermissionDenied);
        }
        Ok(())
    }

    /// Front half of `connect/mfa/begin|verify`. As [`Self::connect_target_record`],
    /// except that an `sql` profile is reachable through either grant: the
    /// connect grant, or any SQL capability on the resource's `sql/server`
    /// (the SQL browser needs no `connect`, §3.3). A caller with neither
    /// gets the connect grant's own refusal. An `sql` profile must parse
    /// strictly first, so a broken one costs no factor; the parsed profile is
    /// returned for the step-up action check.
    async fn mfa_target(
        &self,
        req: &mut Request,
    ) -> Result<(String, String, Option<Value>, Option<crate::sql_profile::SqlProfile>), RvError> {
        let (raw, profile_id) = target_fields(req)?;
        let resource = super::resolve_resource_name(req, &raw).await?;
        // Read before the grant is checked, so nothing here may answer
        // differently for a caller without one: a record that does not
        // parse reads as no profile, and the grant check below decides.
        let meta = match req.storage_get(&format!("meta/{resource}")).await? {
            Some(e) => serde_json::from_slice::<Map<String, Value>>(&e.value).ok(),
            None => None,
        };
        let profile = meta.as_ref().and_then(|m| find_profile(m, &profile_id));
        let sql = profile.as_ref().is_some_and(crate::sql_resource::is_sql_profile);
        let sql_grant = sql && req.auth.is_some() && self.caller_holds_sql_privilege(req, &resource).await?;
        if !sql_grant {
            self.require_connect_grant(req, &resource).await?;
        }
        let parsed = match (sql, meta.as_ref(), profile.as_ref()) {
            (true, Some(meta), Some(p)) => {
                Some(crate::sql_resource::validate_sql_profile(meta, p).map_err(|r| r.into_rv())?)
            }
            _ => None,
        };
        Ok((resource, profile_id, profile, parsed))
    }

    /// The step-up `action` of a begin/verify body, checked against the
    /// stored profile before any factor is asked for: only an `sql` profile
    /// has actions, and every capability named must be in its `step_up`.
    fn step_up_action(
        req: &Request,
        sql_profile: Option<&crate::sql_profile::SqlProfile>,
    ) -> Result<Option<String>, RvError> {
        let Some(action) = sql_action_field(req)? else { return Ok(None) };
        let profile = sql_profile.ok_or_else(|| {
            bv_error_response_status!(400, "`action` applies only to the step-up of an `sql` connection profile")
        })?;
        require_step_up(profile, &action)?;
        Ok(Some(action))
    }

    /// Shared front half of the connect pre-flights: `resource` and
    /// `profile_id` off the body, the canonical name, the connect grant, then
    /// the whole record (`v2/connect/web/launch` also reads its type and
    /// exposure policy). The grant is checked before the record is read.
    pub(crate) async fn connect_target_record(
        &self,
        req: &mut Request,
    ) -> Result<(String, String, Option<Map<String, Value>>), RvError> {
        let (raw, profile_id) = target_fields(req)?;
        let resource = super::resolve_resource_name(req, &raw).await?;
        self.require_connect_grant(req, &resource).await?;

        // Read the record straight out of this mount's own view — we are the
        // resource backend, no router round trip needed.
        let meta = match req.storage_get(&format!("meta/{resource}")).await? {
            Some(e) => Some(serde_json::from_slice::<Map<String, Value>>(&e.value)?),
            None => None,
        };
        Ok((resource, profile_id, meta))
    }

    /// Redeem the caller's `connect_ticket` for a gated profile: the second
    /// half of every pre-flight on a `require_mfa` profile. A missing ticket
    /// is the `mfa_required` refusal; a ticket that is unknown, spent,
    /// expired or bound to anything else is refused by
    /// [`ConnectMfaTicketStore::consume`], which burns it either way.
    ///
    /// Shared by `connect/authorize` and `connect/web/launch` so the two can
    /// never disagree about what redeems a ticket.
    pub(crate) async fn redeem_connect_ticket(
        &self,
        req: &Request,
        resource: &str,
        profile_id: &str,
    ) -> Result<ConnectMfaTicket, RvError> {
        let ticket = req
            .get_data("connect_ticket")
            .ok()
            .and_then(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                bv_error_response_status!(
                    403,
                    "mfa_required: this connection profile requires MFA re-validation. \
                     Run `resources/v2/connect/mfa/begin` + `/verify` and pass the \
                     resulting `connect_ticket`."
                )
            })?;

        let (mount, principal) = caller_principal(req)?;
        let binding = TicketBinding {
            mount,
            principal,
            namespace: caller_namespace(&self.core, req).await?,
            resource: resource.to_string(),
            profile_id: profile_id.to_string(),
            // Every caller of this is a human connect path: an agent ticket
            // is refused (and burnt) here.
            mcp_call: None,
            action: None,
        };
        let store = ConnectMfaTicketStore::new(&self.core)?;
        Ok(store.consume(ticket.as_str(), &binding).await?)
    }

    /// `POST resources/v2/connect/mfa/begin`.
    ///
    /// Reports whether this profile is gated and, when it is, which factors
    /// the caller can satisfy it with — plus a FIDO2 assertion challenge if
    /// they hold a security key. An ungated profile returns
    /// `{required: false}` and mints nothing.
    pub async fn handle_connect_mfa_begin(
        &self,
        _backend: &dyn crate::logical::Backend,
        req: &mut Request,
    ) -> Result<Option<crate::logical::Response>, RvError> {
        let (resource, profile_id, profile, sql_profile) = self.mfa_target(req).await?;
        let profile = profile.ok_or_else(|| {
            bv_error_response_status!(404, &format!("profile `{profile_id}` not found on resource `{resource}`"))
        })?;
        // A step-up action (features/sql-browser.md §8.3) is gated by the
        // profile's `sql.step_up`, whatever `require_mfa` says.
        let action = Self::step_up_action(req, sql_profile.as_ref())?;

        let mut data = Map::new();
        data.insert("resource".into(), Value::String(resource));
        data.insert("profile_id".into(), Value::String(profile_id));
        if let Some(a) = &action {
            data.insert("action".into(), Value::String(a.clone()));
        }

        if action.is_none() && !profile_gate_flag(&profile) {
            data.insert("required".into(), Value::Bool(false));
            data.insert("methods".into(), Value::Array(Vec::new()));
            return Ok(Some(crate::logical::Response::data_response(Some(data))));
        }
        data.insert("required".into(), Value::Bool(true));

        caller_principal(req)?;
        let mount = step_up_mount(self.core.as_ref(), req).await?;

        let mut sub = Request::new(step_up_path(&mount, "begin"));
        sub.operation = Operation::Write;
        sub.auth = req.auth.clone();
        sub.client_token = req.client_token.clone();
        sub.data = Some(Map::new());
        let resp = self.core.router().handle_request(&mut sub).await?;
        let step_up = resp.and_then(|r| r.data).unwrap_or_default();

        let methods = step_up.get("methods").cloned().unwrap_or_else(|| Value::Array(Vec::new()));
        let has_factor = methods.as_array().map(|a| !a.is_empty()).unwrap_or(false);
        if !has_factor {
            return Err(bv_error_response_status!(
                403,
                "mfa_unavailable: this connection profile requires MFA re-validation, but you have no \
                 second factor enrolled. Enrol a TOTP key or a security key on your \
                 account, or ask an administrator to clear `require_mfa` and the \
                 `sql.step_up` capabilities on the profile."
            ));
        }
        data.insert("methods".into(), methods);
        if let Some(f) = step_up.get("fido2") {
            data.insert("fido2".into(), f.clone());
        }

        Ok(Some(crate::logical::Response::data_response(Some(data))))
    }

    /// `POST resources/v2/connect/mfa/verify`.
    ///
    /// Runs the factor ceremony and, only on success, mints the ticket. The
    /// ticket is bound here — to the profile the caller named on *this* call
    /// — so a verification for a low-value profile cannot be spent on a
    /// high-value one.
    ///
    /// With an `mcp_call` block (`features/mcp-brokered-sessions.md` §3.1)
    /// the ticket is minted for that one agent call: 60 s, redeemable only on
    /// the agent route, by the pairing, tool and argument hash it names. Only
    /// the operator's own session may ask for one; an MCP-bound token never
    /// reaches this handler (the MCP-origin gate), and is refused here too.
    pub async fn handle_connect_mfa_verify(
        &self,
        _backend: &dyn crate::logical::Backend,
        req: &mut Request,
    ) -> Result<Option<crate::logical::Response>, RvError> {
        let (resource, profile_id, profile, sql_profile) = self.mfa_target(req).await?;
        let profile = profile.ok_or_else(|| {
            bv_error_response_status!(404, &format!("profile `{profile_id}` not found on resource `{resource}`"))
        })?;
        // Read before the ceremony: a malformed or ungated action must not
        // cost the operator a factor.
        let action = Self::step_up_action(req, sql_profile.as_ref())?;
        if action.is_none() && !profile_gate_flag(&profile) {
            return Err(bv_error_response_status!(
                400,
                "this connection profile does not require MFA re-validation; \
                 no ticket is needed"
            ));
        }

        let method = req.get_data("method").ok().and_then(|v| v.as_str().map(|s| s.trim().to_lowercase()));
        let method =
            method.filter(|m| !m.is_empty()).ok_or_else(|| bv_error_response_status!(400, "`method` is required"))?;

        // Read before the ceremony: a malformed block must not cost the
        // operator a factor.
        // Absent (or null) is a human ticket; present but not an object is
        // refused -- never read as absent, which would mint a human ticket
        // for a caller that asked for an agent one.
        let mcp_call = match req.get_data("mcp_call") {
            Err(RvError::ErrRequestFieldNotFound | RvError::ErrRequestNoData) | Ok(Value::Null) => None,
            Err(_) => return Err(bv_error_response_status!(400, "`mcp_call` must be an object")),
            Ok(block) => {
                if req.auth.as_ref().is_some_and(|a| a.mcp_binding.is_some()) {
                    return Err(bv_error_response_status!(
                        403,
                        "an MCP-bound token cannot mint an MCP agent-call ticket; the operator's own session must"
                    ));
                }
                Some(McpCallBinding::from_request_block(&block).map_err(|m| bv_error_response_status!(400, &m))?)
            }
        };
        if mcp_call.is_some() && action.is_some() {
            return Err(bv_error_response_status!(
                400,
                "a ticket binds either one MCP agent call or one SQL step-up action, not both"
            ));
        }

        // The ticket binds the principal as its identity names it (`userpass/`,
        // one principal per username across mounts, T500); the ceremony runs
        // on the mount the token logged in through (T532).
        let (mount, principal) = caller_principal(req)?;
        let login_mount = step_up_mount(self.core.as_ref(), req).await?;

        let mut body = Map::new();
        body.insert("method".into(), Value::String(method.clone()));
        for field in ["totp_code", "credential"] {
            if let Ok(v) = req.get_data(field) {
                body.insert(field.into(), v.clone());
            }
        }

        let mut sub = Request::new(step_up_path(&login_mount, "verify"));
        sub.operation = Operation::Write;
        sub.auth = req.auth.clone();
        sub.client_token = req.client_token.clone();
        sub.data = Some(body);
        // A failed factor propagates as-is: the step-up path returns an error
        // rather than a falsy body, so there is no success-shaped failure to
        // mistake for a pass.
        let resp = self.core.router().handle_request(&mut sub).await?;
        let verified =
            resp.and_then(|r| r.data).and_then(|d| d.get("verified").and_then(|v| v.as_bool())).unwrap_or(false);
        if !verified {
            return Err(bv_error_response_status!(403, "second-factor verification failed"));
        }

        let binding = TicketBinding {
            mount,
            principal,
            namespace: caller_namespace(&self.core, req).await?,
            resource: resource.clone(),
            profile_id: profile_id.clone(),
            mcp_call,
            action,
        };
        let store = ConnectMfaTicketStore::new(&self.core)?;
        let (ticket, record) = store.mint(&binding, &method).await?;

        let mut data = Map::new();
        data.insert("connect_ticket".into(), Value::String(ticket));
        data.insert("expires_at".into(), Value::String(record.expires_at));
        data.insert("method".into(), Value::String(record.method));
        data.insert("resource".into(), Value::String(resource));
        data.insert("profile_id".into(), Value::String(profile_id));
        if let Some(a) = record.action {
            data.insert("action".into(), Value::String(a));
        }
        Ok(Some(crate::logical::Response::data_response(Some(data))))
    }

    /// `POST resources/v2/connect/authorize`.
    ///
    /// The direct path's pre-flight. Consumes the ticket for a gated profile
    /// (or confirms none is needed for an ungated one) and returns the
    /// authorization the Tauri host requires before it opens a session
    /// window.
    ///
    /// On a gated profile this is a genuine server-side check — the ticket is
    /// verified and burnt here, not client-side. What it cannot do is stop an
    /// operator who already holds `read` on the resource's secret from
    /// bypassing the GUI entirely; see the feature file's "where it stops"
    /// section. For that operator this call is the audit record.
    ///
    /// A profile whose credential source is `provider`
    /// (`features/self-accounts.md` §6) also **releases** here: it requires
    /// `provider_account_id`, and the response gains `credential` and
    /// `target` (see `connect_provider::authorize_provider`). Every other
    /// profile refuses `provider_account_id` and never carries a credential.
    pub async fn handle_connect_authorize(
        &self,
        _backend: &dyn crate::logical::Backend,
        req: &mut Request,
    ) -> Result<Option<crate::logical::Response>, RvError> {
        let (resource, profile_id, meta) = self.connect_target_record(req).await?;
        let profile = meta.as_ref().and_then(|m| find_profile(m, &profile_id)).ok_or_else(|| {
            bv_error_response_status!(404, &format!("profile `{profile_id}` not found on resource `{resource}`"))
        })?;

        // An `sql` session is opened by the SQL browser plugin, which redeems
        // the connect ticket itself (`connect_ticket_redeem`). Refused here,
        // before any ticket is touched, so this path cannot burn it.
        if crate::sql_resource::is_sql_profile(&profile) {
            return Err(bv_error_response_status!(
                400,
                "sql_profile_not_direct: an sql profile's session is opened by the SQL browser, which redeems the \
                 connect ticket itself; `connect/authorize` does not apply to it"
            ));
        }

        let account_id = crate::connect_provider::account_id_field(req)?;
        match crate::kernel_api::provider::profile_provider(&profile) {
            Ok(Some(provider)) => {
                let meta = meta.unwrap_or_default();
                let target = crate::connect_provider::AuthorizeTarget {
                    resource,
                    profile_id,
                    profile: &profile,
                    meta: &meta,
                    provider,
                    account_id,
                };
                return self.authorize_provider(req, target).await;
            }
            Ok(None) => {}
            Err(m) => {
                return Err(crate::kernel_api::provider::refusal(
                    422,
                    crate::kernel_api::provider::reason::INVALID_PROFILE,
                    m,
                ))
            }
        }
        if account_id.is_some() {
            return Err(crate::kernel_api::provider::refusal(
                400,
                crate::kernel_api::provider::reason::INVALID_REQUEST,
                "`provider_account_id` applies only to a profile whose credential source is `provider`",
            ));
        }

        let mut data = Map::new();
        data.insert("resource".into(), Value::String(resource.clone()));
        data.insert("profile_id".into(), Value::String(profile_id.clone()));

        if !profile_gate_flag(&profile) {
            data.insert("authorized".into(), Value::Bool(true));
            data.insert("mfa_required".into(), Value::Bool(false));
            return Ok(Some(crate::logical::Response::data_response(Some(data))));
        }

        // `consume` only returns a record whose principal equals the caller's,
        // so `record.principal` is the caller.
        let record = self.redeem_connect_ticket(req, &resource, &profile_id).await?;

        log::info!(
            "connect.mfa.authorized resource={resource} profile={profile_id} \
             principal={} method={}",
            record.principal,
            record.method
        );

        data.insert("authorized".into(), Value::Bool(true));
        data.insert("mfa_required".into(), Value::Bool(true));
        data.insert("method".into(), Value::String(record.method));
        Ok(Some(crate::logical::Response::data_response(Some(data))))
    }
}

#[cfg(test)]
mod tests {
    //! The pure half of this file's tests: gate flags, profile lookup, the
    //! ticket-key derivation and caller attribution. They need no vault, so
    //! they stayed here when the ones that do moved to the root crate's
    //! `engine_tests`. See roadmaps/workspace-decomposition.md § Phase 3.

    use super::*;
    use crate::logical::Auth;
    use serde_json::{Map, Value};
    #[test]
    fn gate_flag_defaults_off() {
        // A profile written before this feature has no `require_mfa` key.
        let legacy = serde_json::json!({ "id": "p_1", "name": "Default" });
        assert!(!profile_gate_flag(&legacy));

        // An explicit false, and a non-boolean, are both "off".
        assert!(!profile_gate_flag(&serde_json::json!({ "require_mfa": false })));
        assert!(!profile_gate_flag(&serde_json::json!({ "require_mfa": "yes" })));

        assert!(profile_gate_flag(&serde_json::json!({ "require_mfa": true })));
    }

    #[test]
    fn find_profile_matches_on_id() {
        let meta: Map<String, Value> = serde_json::from_value(serde_json::json!({
            "name": "web01",
            "connection_profiles": [
                { "id": "p_1", "name": "Default" },
                { "id": "p_2", "name": "Break-glass", "require_mfa": true }
            ]
        }))
        .unwrap();

        assert!(find_profile(&meta, "p_missing").is_none());
        let p2 = find_profile(&meta, "p_2").unwrap();
        assert!(profile_gate_flag(&p2));
        let p1 = find_profile(&meta, "p_1").unwrap();
        assert!(!profile_gate_flag(&p1));

        // A record with no profiles at all does not panic.
        let empty: Map<String, Value> = Map::new();
        assert!(find_profile(&empty, "p_1").is_none());
    }

    #[test]
    fn ticket_key_is_the_hash_not_the_ticket() {
        let k = ticket_key("some-ticket-value");
        assert!(k.starts_with(TICKET_PREFIX));
        assert!(!k.contains("some-ticket-value"));
        // Deterministic, and distinct per ticket.
        assert_eq!(k, ticket_key("some-ticket-value"));
        assert_ne!(k, ticket_key("some-ticket-valuf"));
    }

    /// The agent route's in-process MFA grant (T483) is spent once, and only
    /// for the resource and profile it was redeemed for; a request without
    /// one has none, whatever its body says.
    #[test]
    fn the_agent_mfa_grant_is_spent_once_for_its_own_profile() {
        let record = ConnectMfaTicket {
            resource: "web-01".into(),
            profile_id: "p_agent".into(),
            method: "totp".into(),
            ..Default::default()
        };
        let req = Request::new("rustion/v2/session/open");
        assert!(take_agent_mfa_grant(&req, "web-01", "p_agent").is_none());

        attach_agent_mfa_grant(&req, record.clone());
        assert!(take_agent_mfa_grant(&req, "web-02", "p_agent").is_none(), "another resource");
        assert!(take_agent_mfa_grant(&req, "web-01", "p_other").is_none(), "another profile");
        assert_eq!(take_agent_mfa_grant(&req, "WEB-01", "p_agent"), Some(record));
        assert!(take_agent_mfa_grant(&req, "web-01", "p_agent").is_none(), "spent once");

        let mut forged = Request::new("rustion/v2/session/open");
        forged.body = Some(serde_json::json!({ "agent_mfa_grant": true }).as_object().cloned().unwrap());
        assert!(take_agent_mfa_grant(&forged, "web-01", "p_agent").is_none());
    }

    #[test]
    fn caller_principal_rejects_non_userpass_tokens() {
        let mut req = Request::new("resources/v2/connect/mfa/begin");
        assert!(caller_principal(&req).is_err());

        let mut auth = Auth::default();
        auth.metadata.insert("mount_path".into(), "approle/".into());
        req.auth = Some(auth);
        let err = caller_principal(&req).unwrap_err().to_string();
        assert!(err.contains("mfa_unavailable: "), "the reason the MCP gatekeeper reads: {err}");

        let mut auth = Auth::default();
        auth.metadata.insert("mount_path".into(), "userpass/".into());
        auth.metadata.insert("username".into(), "Alice".into());
        req.auth = Some(auth);
        assert_eq!(caller_principal(&req).unwrap(), ("userpass/".to_string(), "alice".to_string()));
    }

    #[test]
    fn the_mcp_call_block_is_read_strictly() {
        let hash = "ab".repeat(32);
        let ok = serde_json::json!({ "pairing_id": "0a1b-2c", "tool": "bv_resource_ssh_exec", "args_hash": hash });
        let call = McpCallBinding::from_request_block(&ok).unwrap();
        assert_eq!((call.pairing_id.as_str(), call.tool.as_str()), ("0a1b-2c", "bv_resource_ssh_exec"));
        for bad in [
            serde_json::json!("x"),
            serde_json::json!({ "pairing_id": "p", "tool": "bv_resource_ssh_exec" }),
            serde_json::json!({ "pairing_id": "P!", "tool": "bv_resource_ssh_exec", "args_hash": hash }),
            serde_json::json!({ "pairing_id": "p", "tool": "bv_kv_read", "args_hash": hash }),
            serde_json::json!({ "pairing_id": "p", "tool": "bv_resource_ssh_exec", "args_hash": "AB".repeat(32) }),
            serde_json::json!({ "pairing_id": "p", "tool": "bv_resource_ssh_exec", "args_hash": "ab" }),
            serde_json::json!({ "pairing_id": "p", "tool": "bv_resource_ssh_exec", "args_hash": hash, "x": 1 }),
        ] {
            assert!(McpCallBinding::from_request_block(&bad).is_err(), "{bad}");
        }
    }

    /// An old ticket record reads as human-only, and a human ticket is
    /// written exactly as earlier releases wrote it.
    #[test]
    fn a_ticket_without_mcp_call_is_a_human_ticket_on_disk_and_off() {
        let old = r#"{"mount":"userpass/","principal":"felipe","namespace":"","resource":"web-01",
                      "profile_id":"p","method":"totp","issued_at":"x","expires_at":"y"}"#;
        let record: ConnectMfaTicket = serde_json::from_str(old).unwrap();
        assert!(record.mcp_call.is_none());
        assert!(!serde_json::to_string(&record).unwrap().contains("mcp_call"));
    }

    /// T126 compatibility: a record written before step-up actions existed
    /// reads with no action (so it can never stand in for one), a connect
    /// ticket is still written without the key, and an action ticket round
    /// trips with it.
    #[test]
    fn a_ticket_without_action_is_a_connect_ticket_on_disk_and_off() {
        let old = r#"{"mount":"userpass/","principal":"felipe","namespace":"","resource":"db",
                      "profile_id":"ro","method":"totp","issued_at":"x","expires_at":"y"}"#;
        let record: ConnectMfaTicket = serde_json::from_str(old).unwrap();
        assert!(record.action.is_none());
        let text = serde_json::to_string(&record).unwrap();
        assert!(!text.contains("action"), "{text}");
        let with = ConnectMfaTicket { action: Some("sql_drop,sql_script".into()), ..record };
        let back: ConnectMfaTicket = serde_json::from_str(&serde_json::to_string(&with).unwrap()).unwrap();
        assert_eq!(back.action.as_deref(), Some("sql_drop,sql_script"));
        // A malformed action value on disk does not parse as a ticket at all.
        let bad = r#"{"mount":"u","principal":"p","resource":"r","profile_id":"p","method":"totp",
                      "issued_at":"x","expires_at":"y","action":["sql_drop"]}"#;
        assert!(serde_json::from_str::<ConnectMfaTicket>(bad).is_err());
    }

    #[test]
    fn step_up_actions_are_canonical_and_strict() {
        assert_eq!(canonical_sql_action("sql_drop").unwrap(), "sql_drop");
        assert_eq!(canonical_sql_action("sql_script,sql_drop").unwrap(), "sql_drop,sql_script");
        assert_eq!(
            canonical_sql_action("sql_script,sql_export,sql_admin,sql_drop").unwrap(),
            "sql_drop,sql_admin,sql_export,sql_script"
        );
        for bad in [
            "",
            "drop",
            "sql_drop,",
            ",sql_drop",
            "sql_drop, sql_script",
            "sql_drop,sql_drop",
            "SQL_DROP",
            "sql_drop;sql_script",
            "sql_nope",
        ] {
            assert!(canonical_sql_action(bad).is_err(), "{bad:?}");
        }
        assert!(canonical_sql_action(&"sql_drop,".repeat(40)).is_err(), "over-long");
    }

    #[test]
    fn the_step_up_list_decides_which_actions_mint() {
        use crate::kernel_api::policy::SqlCapability;
        let profile = crate::sql_profile::SqlProfile {
            id: "rw".into(),
            label: None,
            target_host: None,
            target_port: None,
            catalog: None,
            instance: None,
            tls: crate::sql_profile::SqlTls {
                mode: crate::sql_profile::SqlTlsMode::VerifyFull,
                server_name: None,
                ca_pem: None,
            },
            ceiling: vec![SqlCapability::Select],
            require_mfa: false,
            step_up: vec![SqlCapability::Drop, SqlCapability::Script],
            credential_source: crate::sql_profile::SqlCredentialSource::Secret { secret_id: "s".into() },
            rustion: Default::default(),
        };
        assert!(require_step_up(&profile, "sql_drop").is_ok());
        assert!(require_step_up(&profile, "sql_drop,sql_script").is_ok());
        let e = require_step_up(&profile, "sql_drop,sql_export").unwrap_err().to_string();
        assert!(e.contains("step_up_not_required") && e.contains("sql_export"), "{e}");
    }

    /// Regression (0.44.28, and T457 Decision 1): the step-up goes to the
    /// auth mount that minted the token, in the root auth table. Addressed by
    /// the request's namespace it reached `<child>/auth/userpass/…` for a
    /// root-issued token working in a child; addressed by the token's own
    /// namespace it did the same for every operator signed in to a child.
    /// The path takes no namespace at all, so neither can return.
    #[test]
    fn step_up_is_addressed_at_the_root_auth_table() {
        assert_eq!(step_up_path("userpass/", "begin"), "auth/userpass/v2/step-up/begin");
        assert_eq!(step_up_path("userpass", "verify"), "auth/userpass/v2/step-up/verify");
    }
}

//! SQL sessions through a Rustion database relay (`features/sql-browser.md`
//! §6.6, T598). The SQL host calls [`open`] when a `database` resource's
//! effective transport is `rustion-required`: the password is sealed into
//! the envelope and the plugin gets only the relay listener and a ticket.
//! Never falls back to direct. Runs no authorization of its own: the SQL
//! host's grant, privilege and MFA rules gate it, like the two entry points
//! in front of `brokered_session_open`.

#![deny(unsafe_code)]

use std::time::Duration;

use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    envelope::{self, OperatorContext, SqlRelayExtra},
    errors::RvError,
    kernel_api::VaultCtx,
    logical::Request,
    master::MasterStore,
    policy::{self, EffectivePolicy, PolicyStore},
    recordings,
    session::{self, SessionOpenError, SessionOpenRequest, SqlDial},
    store::RustionStore,
};

/// How long a SQL relay session may live: the SQL browser's default session
/// lifetime (8 h). Rustion clamps it to the authority's `max_session_secs`;
/// it is never renewed (`max_renewals = 0`).
pub const SQL_RELAY_TTL_SECS: u32 = 8 * 3_600;

/// Timeout of one capability read for the relay status.
const STATUS_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// What the SQL host asks the relay to open.
pub struct SqlRelayOpen<'a> {
    /// The resource and its type, for the four policy tiers.
    pub resource: &'a str,
    pub resource_type: &'a str,
    pub asset_group_ids: &'a [String],
    /// `postgresql | mysql | mariadb | mssql`.
    pub engine: &'a str,
    /// The upstream database endpoint the credential was released for.
    pub upstream_host: &'a str,
    pub upstream_port: u16,
    pub username: &'a str,
    /// Sealed into the envelope, never returned.
    pub password: &'a [u8],
    pub upstream: SqlRelayExtra,
}

/// A SQL relay ticket the bastion granted, and where to present it.
pub struct SqlRelayGrant {
    pub session_id: String,
    pub bastion_id: String,
    pub bastion_name: String,
    pub correlation_id: String,
    pub recording_id: String,
    pub expires_at: String,
    pub dial: SqlDial,
    /// The single-use ticket, presented as the password of
    /// [`session::SQL_RELAY_TICKET_USER`]. Wiped on drop.
    pub ticket: Zeroizing<String>,
}

impl std::fmt::Debug for SqlRelayGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqlRelayGrant")
            .field("session_id", &self.session_id)
            .field("bastion_id", &self.bastion_id)
            .field("recording_id", &self.recording_id)
            .field("dial", &format_args!("{}:{}", self.dial.host, self.dial.port))
            .field("ticket", &"<redacted>")
            .finish()
    }
}

/// Why no relay session was opened. Every variant means nothing reached the
/// database and nothing may be dialled direct instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlRelayError {
    /// No enrolled, enabled, healthy bastion advertises the relay for the
    /// engine, or the engine is not one the relay speaks.
    Unavailable(String),
    /// A bastion refused the open or answered outside the contract.
    Rejected(String),
    /// A locked policy tier was weakened.
    Policy(String),
    /// The vault could not build or send the envelope.
    Internal(String),
}

impl SqlRelayError {
    /// The stable code the SQL host refuses with.
    pub fn code(&self) -> &'static str {
        match self {
            SqlRelayError::Unavailable(_) => "rustion_sql_unavailable",
            SqlRelayError::Rejected(_) => "rustion_sql_rejected",
            SqlRelayError::Policy(_) => "transport_policy",
            SqlRelayError::Internal(_) => "rustion_sql_failed",
        }
    }

    /// The operator-facing detail. Never a credential or a ticket.
    pub fn detail(&self) -> &str {
        match self {
            SqlRelayError::Unavailable(d)
            | SqlRelayError::Rejected(d)
            | SqlRelayError::Policy(d)
            | SqlRelayError::Internal(d) => d,
        }
    }
}

fn attempts_detail(attempts: &[session::AttemptOutcome]) -> String {
    attempts.iter().map(|a| format!("{}: {}", a.bastion_name, a.outcome)).collect::<Vec<_>>().join("; ")
}

/// The bastion list the policy pins: the nearest tier's literal list, else
/// the named group's members (shuffled when the group says `random`), else
/// `None` (the dispatcher's random pool). Shared with `brokered_session_open`.
#[maybe_async::maybe_async]
pub(crate) async fn policy_bastions(
    policy_store: &PolicyStore,
    effective: &EffectivePolicy,
) -> Result<Option<(Vec<String>, Option<String>, bool)>, RvError> {
    if !effective.bastions.is_empty() {
        return Ok(Some((effective.bastions.clone(), None, false)));
    }
    if let Some(group_name) = &effective.bastion_group {
        if let Some(grp) = policy_store.get_group(group_name).await? {
            if !grp.members.is_empty() {
                let shuffle = matches!(grp.selection, policy::Selection::Random);
                return Ok(Some((grp.members.clone(), Some(grp.name.clone()), shuffle)));
            }
        }
    }
    Ok(None)
}

/// Open a SQL relay session for an already-authorized caller. Recording is
/// always on whatever the tiers say (the relay is the evidence), the session
/// is never renewed, and the envelope is not bound to the caller's address
/// because the vault's own plugin redeems the ticket.
#[maybe_async::maybe_async]
pub async fn open(core: &dyn VaultCtx, caller: &Request, p: SqlRelayOpen<'_>) -> Result<SqlRelayGrant, SqlRelayError> {
    if !envelope::is_sql_relay_engine(p.engine) {
        return Err(SqlRelayError::Unavailable(format!(
            "the Rustion SQL relay does not support the `{}` engine (it relays postgresql, mysql, mariadb and mssql)",
            p.engine
        )));
    }
    let internal = |what: &str, e: RvError| SqlRelayError::Internal(format!("{what}: {e}"));
    let auth = caller.auth.as_ref().ok_or_else(|| SqlRelayError::Internal("no authenticated caller".into()))?;
    let store = RustionStore::new(core).await.map_err(|e| internal("rustion store", e))?;
    if store.list_target_ids().await.map_err(|e| internal("rustion targets", e))?.is_empty() {
        return Err(SqlRelayError::Unavailable("no Rustion instance is enrolled".into()));
    }
    let master_store = MasterStore::new(core).await.map_err(|e| internal("rustion master store", e))?;
    let master = master_store.get_or_init_signing_key().await.map_err(|e| internal("master signing key", e))?;
    let authority = master_store.authority_name().await.map_err(|e| internal("authority name", e))?;
    let policy_store = PolicyStore::new(core).await.map_err(|e| internal("rustion policy store", e))?;

    let global = policy_store.get_global().await.map_err(|e| internal("global policy", e))?;
    let type_policy = policy_store.get_type(p.resource_type).await.map_err(|e| internal("type policy", e))?;
    let mut group_policies = Vec::new();
    for id in p.asset_group_ids {
        if let Some(g) = policy_store.get_asset_group(id).await.map_err(|e| internal("asset-group policy", e))? {
            group_policies.push(g);
        }
    }
    let resource_policy = policy_store.get_resource(p.resource).await.map_err(|e| internal("resource policy", e))?;
    let effective = policy::resolve(&global, type_policy.as_ref(), &group_policies, resource_policy.as_ref());
    if let Some(lv) = &effective.lock_violation {
        return Err(SqlRelayError::Policy(format!(
            "rustion policy lock violation ({} locked by `{}`): {}",
            lv.field, lv.locking_tier, lv.detail
        )));
    }
    let pinned = policy_bastions(&policy_store, &effective).await.map_err(|e| internal("bastion group", e))?;
    let (bastions, bastion_group, bastion_shuffle) = match pinned {
        Some((list, group, shuffle)) => (Some(list), group, shuffle),
        None => (None, None, false),
    };

    let mut request = SessionOpenRequest {
        target_host: p.upstream_host.to_string(),
        target_port: p.upstream_port,
        target_protocol: p.engine.to_string(),
        target_hostkey_pin: None,
        credential_kind: "password".into(),
        credential_username: p.username.to_string(),
        credential_material: p.password.to_vec(),
        credential_cert: None,
        credential_key: Vec::new(),
        credential_pin: String::new(),
        credential_domain: String::new(),
        ttl_secs: SQL_RELAY_TTL_SECS,
        max_renewals: 0,
        recording: policy::Recording::Always.as_str().to_string(),
        bastions,
        bastion_group,
        bastion_shuffle,
        exec_command: None,
        rdp_agent_binding: None,
        sql_relay: Some(p.upstream),
    };
    let operator = OperatorContext {
        vault_user_id: auth.metadata.get("entity_id").cloned().unwrap_or_default(),
        vault_user_name: crate::operator_user_name(auth),
        vault_session_id: auth.metadata.get("session_id").cloned().unwrap_or_default(),
        // The vault's own SQL plugin redeems the ticket, never the caller's
        // machine (the agent exec / RDP precedent).
        src_ip: String::new(),
        deployment_id: master_store.get_or_init_deployment_id().await.unwrap_or_default(),
    };

    let result = session::open_session_v2(&store, &master, &authority, &operator, &request).await;
    // The envelope is sealed and sent; the plaintext copy goes now.
    request.credential_material.zeroize();

    let resp = match result {
        Ok(resp) => resp,
        Err(SessionOpenError::NoCandidates) => {
            return Err(SqlRelayError::Unavailable(
                "no candidate Rustion targets: every target is unhealthy, disabled or unregistered".into(),
            ))
        }
        Err(SessionOpenError::SqlRelayUnavailable { attempts }) => {
            return Err(SqlRelayError::Unavailable(format!(
                "no candidate bastion relays SQL for `{}` ({})",
                p.engine,
                attempts_detail(&attempts)
            )))
        }
        Err(SessionOpenError::AllRejected { attempts }) => {
            return Err(SqlRelayError::Rejected(format!("bastion_rejected: {}", attempts_detail(&attempts))))
        }
        Err(e @ SessionOpenError::SqlRelayProtocolNotEchoed { .. }) => {
            log::warn!(target: "security", "rustion: {e}");
            return Err(SqlRelayError::Rejected(e.to_string()));
        }
        Err(SessionOpenError::Refused(e)) => return Err(SqlRelayError::Rejected(e.to_string())),
        Err(e) => return Err(SqlRelayError::Internal(e.to_string())),
    };
    let session::SessionOpenResponse {
        session_id,
        ticket,
        expires_at,
        recording_id,
        bastion_id,
        bastion_name,
        bastion_candidates_tried,
        correlation_id,
        sql_dial,
        ..
    } = resp;
    let ticket = Zeroizing::new(ticket);
    let Some(dial) = sql_dial else {
        // Unreachable by construction; refused rather than guessed.
        return Err(SqlRelayError::Rejected("the bastion's SQL relay open named no listener".into()));
    };

    // Tracked like an interactive session, so the poller pulls the
    // recording if the `recording.ready` webhook never lands. Best effort.
    if let Ok(recs) = recordings::RecordingsStore::new(core).await {
        let now = chrono::Utc::now();
        let expected_by = chrono::DateTime::parse_from_rfc3339(&expires_at)
            .map(|d| d.with_timezone(&chrono::Utc) + chrono::Duration::minutes(5))
            .unwrap_or_else(|_| now + chrono::Duration::hours(9));
        let pending = recordings::PendingRecording {
            session_id: session_id.clone(),
            bastion_id: bastion_id.clone(),
            authority: String::new(),
            correlation_id: correlation_id.clone(),
            opened_at: now,
            expected_by,
        };
        if let Err(e) = recs.pending_insert(&pending).await {
            log::warn!("rustion: failed to insert pending recording for SQL session {session_id}: {e}");
        }
    }
    log::info!(
        "{}: transport=rustion protocol={} session_id={} bastion={} recording_id={} candidates_tried={} \
         resource={}",
        crate::audit::SESSION_OPEN,
        p.engine,
        session_id,
        bastion_name,
        recording_id,
        bastion_candidates_tried.len(),
        p.resource
    );
    Ok(SqlRelayGrant { session_id, bastion_id, bastion_name, correlation_id, recording_id, expires_at, dial, ticket })
}

/// `GET rustion/v2/sql-relay/status`: per enrolled bastion, whether the
/// dispatcher may route to it and which engines it relays, read fresh from
/// its capability document. The GUI warns from it; it decides nothing (an
/// open re-reads the capability).
#[maybe_async::maybe_async]
pub async fn status(store: &RustionStore, master_store: &MasterStore) -> Result<Value, RvError> {
    let authority = master_store.authority_name().await?;
    let mut bastions = Vec::new();
    for id in store.list_target_ids().await? {
        let Some(target) = store.get_target(&id).await? else {
            continue;
        };
        let routable = store.get_health(&target.id).await?.is_some_and(|h| h.status.is_routable());
        let (engines, reason): (Vec<String>, Option<String>) = if !target.enabled {
            (Vec::new(), Some("disabled".into()))
        } else {
            match crate::http::build_client_for(&target, STATUS_PROBE_TIMEOUT) {
                Err(e) => (Vec::new(), Some(format!("sql_relay_capability_unreadable: {e}"))),
                Ok(client) => match session::fetch_capabilities(&client, &target, &authority).await {
                    Ok(body) => {
                        let engines = session::sql_relay_engines(&body);
                        let reason = engines.is_empty().then(|| {
                            "sql_relay_unsupported: the bastion does not advertise `sql_relay` v1".to_string()
                        });
                        (engines, reason)
                    }
                    Err(e) => (Vec::new(), Some(format!("sql_relay_capability_unreadable: {e}"))),
                },
            }
        };
        bastions.push(json!({
            "bastion_id": target.id,
            "bastion_name": target.name,
            "enabled": target.enabled,
            "routable": routable,
            "sql_relay": !engines.is_empty(),
            "engines": engines,
            "reason": reason,
        }));
    }
    Ok(json!({ "engines": envelope::SQL_RELAY_ENGINES, "bastions": bastions }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_refusal_has_a_stable_code() {
        let cases = [
            (SqlRelayError::Unavailable("x".into()), "rustion_sql_unavailable"),
            (SqlRelayError::Rejected("x".into()), "rustion_sql_rejected"),
            (SqlRelayError::Policy("x".into()), "transport_policy"),
            (SqlRelayError::Internal("x".into()), "rustion_sql_failed"),
        ];
        for (e, code) in cases {
            assert_eq!(e.code(), code);
            assert_eq!(e.detail(), "x");
        }
    }

    #[test]
    fn a_grant_never_prints_its_ticket() {
        let grant = SqlRelayGrant {
            session_id: "s-1".into(),
            bastion_id: "rt_1".into(),
            bastion_name: "b".into(),
            correlation_id: "c".into(),
            recording_id: "rec_1".into(),
            expires_at: String::new(),
            dial: SqlDial {
                host: "relay".into(),
                port: 15432,
                tls: session::SqlRelayTls::VerifyFull { server_name: "relay".into() },
            },
            ticket: Zeroizing::new("tkt_0123456789abcdef".into()),
        };
        let shown = format!("{grant:?}");
        assert!(!shown.contains("tkt_0123456789abcdef"), "{shown}");
        assert!(shown.contains("relay:15432"), "{shown}");
    }
}

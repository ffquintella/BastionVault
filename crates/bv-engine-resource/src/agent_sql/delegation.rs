//! The operator delegation ticket (`features/mcp-sql.md` §5): the operator's
//! own session, after the operator confirmed one SQL call, lends the
//! operator's identity to exactly that call. Built like the connect MFA
//! ticket (`connect_mfa.rs`), in a store of its own.

use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    connect_mfa::McpCallBinding,
    errors::RvError,
    kernel_api::VaultCtx,
    logical::{McpOperatorRef, Request, ENTITY_ID_META, USERNAME_META},
    storage::{barrier_view::BarrierView, Storage, StorageEntry},
};

/// Barrier-root prefix of delegation records. Not the MFA prefix: a
/// delegation can never be redeemed as an MFA ticket, nor the reverse.
pub const DELEGATION_PREFIX: &str = "connect/agent-sql-delegations/";

/// How long a delegation stays redeemable: the gatekeeper relays it at once.
pub const DELEGATION_TTL_SECS: i64 = 60;

/// The record's format version.
pub const DELEGATION_RECORD_VERSION: u32 = 1;

/// One stored delegation. Only the SHA-256 of the ticket is a key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorDelegation {
    pub version: u32,
    /// The operator whose session minted it, as the pairing exchange records
    /// an operator (`McpBinding.operator`).
    pub operator: McpOperatorRef,
    /// The namespace the delegated call runs in (`""` = root).
    pub namespace: String,
    pub resource: String,
    pub profile_id: String,
    pub mcp_call: McpCallBinding,
    pub issued_at: String,
    pub expires_at: String,
}

/// What a redeemed delegation must say, field for field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationExpect {
    pub operator: McpOperatorRef,
    pub namespace: String,
    pub resource: String,
    pub profile_id: String,
    pub mcp_call: McpCallBinding,
}

/// Why a delegation was not redeemed. Every variant refuses.
#[derive(Debug)]
pub enum DelegationError {
    /// Never minted, already spent, or reaped.
    Unknown,
    Expired,
    /// Minted for another operator, namespace, resource, profile or call.
    Mismatch(&'static str),
    /// A record version this server does not read.
    Unsupported(u32),
    Storage(RvError),
}

impl std::fmt::Display for DelegationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown => write!(f, "the operator's SQL delegation is unknown or was already used"),
            Self::Expired => write!(f, "the operator's SQL delegation expired"),
            Self::Mismatch(what) => write!(f, "the operator's SQL delegation was not issued for this {what}"),
            Self::Unsupported(v) => write!(f, "the operator's SQL delegation has unsupported version {v}"),
            Self::Storage(e) => write!(f, "the SQL delegation store failed: {e}"),
        }
    }
}

/// The storage key a ticket hashes to.
pub fn delegation_key(ticket: &str) -> String {
    format!("{DELEGATION_PREFIX}{}", hex::encode(Sha256::digest(ticket.as_bytes())))
}

/// Compare a read record with what this call expects, then its expiry.
/// Pure, so every mismatch is tested without a store.
pub fn check_delegation(
    record: &OperatorDelegation,
    expect: &DelegationExpect,
    now: DateTime<Utc>,
) -> Result<(), DelegationError> {
    if record.version != DELEGATION_RECORD_VERSION {
        return Err(DelegationError::Unsupported(record.version));
    }
    let op = (&record.operator, &expect.operator);
    if op.0.entity_id.is_empty() || op.0.entity_id != op.1.entity_id {
        return Err(DelegationError::Mismatch("operator"));
    }
    if op.0.mount_path != op.1.mount_path || !op.0.username.eq_ignore_ascii_case(&op.1.username) {
        return Err(DelegationError::Mismatch("operator"));
    }
    if op.0.namespace != op.1.namespace {
        return Err(DelegationError::Mismatch("operator's namespace"));
    }
    if record.namespace != expect.namespace {
        return Err(DelegationError::Mismatch("namespace"));
    }
    if record.resource != expect.resource {
        return Err(DelegationError::Mismatch("resource"));
    }
    if record.profile_id != expect.profile_id {
        return Err(DelegationError::Mismatch("profile"));
    }
    if record.mcp_call != expect.mcp_call {
        return Err(DelegationError::Mismatch("MCP call (pairing, tool or SQL text)"));
    }
    let expires =
        DateTime::parse_from_rfc3339(&record.expires_at).map_err(|_| DelegationError::Expired)?.with_timezone(&Utc);
    if now >= expires {
        return Err(DelegationError::Expired);
    }
    Ok(())
}

/// The operator a minting request speaks for: an identity-backed, non-MCP
/// session, read as the pairing exchange reads `McpBinding.operator`.
pub fn minting_operator(req: &Request) -> Result<McpOperatorRef, String> {
    let auth = req.auth.as_ref().ok_or("no authenticated caller")?;
    if auth.mcp_binding.is_some() || req.mcp_dispatch {
        return Err("an MCP token cannot delegate; only the operator's own session can".into());
    }
    let meta = |k: &str| auth.metadata.get(k).cloned().unwrap_or_default();
    let (entity_id, username, mount_path) = (meta(ENTITY_ID_META), meta(USERNAME_META), meta("mount_path"));
    if entity_id.is_empty() || username.is_empty() || mount_path.is_empty() {
        return Err("the SQL browser runs as an identity-backed login; this session has no entity or login name".into());
    }
    let namespace = crate::kernel_api::namespace::bound_namespace(&auth.metadata)
        .map_err(|_| "this session's namespace binding is malformed".to_string())?;
    Ok(McpOperatorRef { entity_id, username, mount_path, namespace })
}

/// Records the operator in the namespace the delegated call runs in.
///
/// An MCP token narrowed to a child namespace carries
/// `McpBinding.operator.namespace` set to that child (the exchange does this
/// so the operator's MFA ticket binds where the calls run), while the
/// operator's own session stays bound where it signed in. Comparing the
/// session's binding with the token's therefore refused every narrowed
/// pairing with `Mismatch("operator's namespace")`. The request reaching
/// the delegate route already passed namespace routing and the token's
/// binding there, and the entity, mount and username are still compared at
/// redemption, so the call's namespace is what the operator speaks in.
pub fn bind_operator_to_call_namespace(operator: &mut McpOperatorRef, call_namespace: &str) {
    operator.namespace = call_namespace.to_string();
}

pub struct DelegationStore {
    view: Arc<BarrierView>,
}

#[maybe_async::maybe_async]
impl DelegationStore {
    pub fn new(core: &dyn VaultCtx) -> Self {
        Self { view: Arc::new(BarrierView::new(core.barrier().clone(), "")) }
    }

    /// Mint a delegation for `expect`. Returns the ticket (its only plaintext
    /// moment) and the stored record.
    pub async fn mint(&self, expect: &DelegationExpect) -> Result<(String, OperatorDelegation), RvError> {
        let ticket = {
            let mut raw = [0u8; 32];
            rand::rng().fill_bytes(&mut raw);
            URL_SAFE_NO_PAD.encode(raw)
        };
        let now = Utc::now();
        let record = OperatorDelegation {
            version: DELEGATION_RECORD_VERSION,
            operator: expect.operator.clone(),
            namespace: expect.namespace.clone(),
            resource: expect.resource.clone(),
            profile_id: expect.profile_id.clone(),
            mcp_call: expect.mcp_call.clone(),
            issued_at: now.to_rfc3339(),
            expires_at: (now + ChronoDuration::seconds(DELEGATION_TTL_SECS)).to_rfc3339(),
        };
        let value = serde_json::to_vec(&record)?;
        self.view.put(&StorageEntry { key: delegation_key(&ticket), value }).await?;
        Ok((ticket, record))
    }

    /// Redeem exactly once: deleted before any field is compared, so a
    /// ticket presented for the wrong call is burnt, and two redemptions
    /// cannot both proceed.
    pub async fn consume(
        &self,
        ticket: &str,
        expect: &DelegationExpect,
    ) -> Result<OperatorDelegation, DelegationError> {
        let ticket = ticket.trim();
        if ticket.is_empty() {
            return Err(DelegationError::Unknown);
        }
        let key = delegation_key(ticket);
        let entry = self.view.get(&key).await.map_err(DelegationError::Storage)?.ok_or(DelegationError::Unknown)?;
        self.view.delete(&key).await.map_err(DelegationError::Storage)?;
        let record: OperatorDelegation =
            serde_json::from_slice(&entry.value).map_err(|e| DelegationError::Storage(e.into()))?;
        check_delegation(&record, expect, Utc::now())?;
        Ok(record)
    }

    /// Drop every expired or unreadable record. Hygiene: expiry is enforced
    /// at redemption regardless.
    pub async fn tidy(&self) -> Result<usize, RvError> {
        let now = Utc::now();
        let mut removed = 0;
        for k in self.view.list(DELEGATION_PREFIX).await? {
            let key = format!("{DELEGATION_PREFIX}{}", k.trim_end_matches('/'));
            let Some(entry) = self.view.get(&key).await? else { continue };
            let stale = serde_json::from_slice::<OperatorDelegation>(&entry.value)
                .ok()
                .and_then(|r| DateTime::parse_from_rfc3339(&r.expires_at).ok())
                .is_none_or(|e| now >= e.with_timezone(&Utc));
            if stale {
                self.view.delete(&key).await?;
                removed += 1;
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logical::Auth;

    fn operator() -> McpOperatorRef {
        McpOperatorRef {
            entity_id: "e-1".into(),
            username: "felipe".into(),
            mount_path: "userpass/".into(),
            namespace: String::new(),
        }
    }

    /// Regression: a root-bound operator session delegating for an MCP token
    /// narrowed to `dti/esi` (whose binding carries that namespace on the
    /// operator) was refused with "operator's namespace" on every call.
    #[test]
    fn a_narrowed_token_redeems_a_delegation_minted_from_a_root_session() {
        let now = Utc::now();
        let mut expected = expect();
        expected.operator.namespace = "dti/esi".into();
        expected.namespace = "dti/esi".into();

        let mut minting = operator();
        assert_eq!(minting.namespace, "", "the operator's own session is root-bound");
        let before = OperatorDelegation { operator: minting.clone(), namespace: "dti/esi".into(), ..record(now) };
        assert!(matches!(
            check_delegation(&before, &expected, now),
            Err(DelegationError::Mismatch("operator's namespace"))
        ));

        bind_operator_to_call_namespace(&mut minting, "dti/esi");
        let after = OperatorDelegation { operator: minting, namespace: "dti/esi".into(), ..record(now) };
        assert!(check_delegation(&after, &expected, now).is_ok());

        // The other bindings still hold: another operator is refused.
        let mut stranger = operator();
        stranger.entity_id = "e-2".into();
        bind_operator_to_call_namespace(&mut stranger, "dti/esi");
        let forged = OperatorDelegation { operator: stranger, namespace: "dti/esi".into(), ..record(now) };
        assert!(matches!(check_delegation(&forged, &expected, now), Err(DelegationError::Mismatch("operator"))));
    }

    fn expect() -> DelegationExpect {
        DelegationExpect {
            operator: operator(),
            namespace: String::new(),
            resource: "orders-db".into(),
            profile_id: "agent-rw".into(),
            mcp_call: McpCallBinding {
                pairing_id: "pair-1".into(),
                tool: "bv_resource_sql_query".into(),
                args_hash: "ab".repeat(32),
            },
        }
    }

    fn record(now: DateTime<Utc>) -> OperatorDelegation {
        let e = expect();
        OperatorDelegation {
            version: DELEGATION_RECORD_VERSION,
            operator: e.operator,
            namespace: e.namespace,
            resource: e.resource,
            profile_id: e.profile_id,
            mcp_call: e.mcp_call,
            issued_at: now.to_rfc3339(),
            expires_at: (now + ChronoDuration::seconds(DELEGATION_TTL_SECS)).to_rfc3339(),
        }
    }

    #[test]
    fn only_the_exact_call_by_the_same_operator_redeems() {
        let now = Utc::now();
        assert!(check_delegation(&record(now), &expect(), now).is_ok());
        // The username is compared as the MFA ticket compares a principal.
        let mut e = expect();
        e.operator.username = "Felipe".into();
        assert!(check_delegation(&record(now), &e, now).is_ok());

        type Edit = fn(&mut DelegationExpect);
        let cases: [(&str, Edit); 9] = [
            ("operator", |e| e.operator.entity_id = "e-2".into()),
            ("operator", |e| e.operator.mount_path = "oidc/".into()),
            ("operator", |e| e.operator.username = "ana".into()),
            ("operator's namespace", |e| e.operator.namespace = "tenant".into()),
            ("namespace", |e| e.namespace = "tenant".into()),
            ("resource", |e| e.resource = "billing-db".into()),
            ("profile", |e| e.profile_id = "agent-ro".into()),
            ("MCP call (pairing, tool or SQL text)", |e| e.mcp_call.args_hash = "cd".repeat(32)),
            ("MCP call (pairing, tool or SQL text)", |e| e.mcp_call.pairing_id = "pair-2".into()),
        ];
        for (what, edit) in cases {
            let mut e = expect();
            edit(&mut e);
            let err = check_delegation(&record(now), &e, now).unwrap_err();
            assert!(matches!(err, DelegationError::Mismatch(w) if w == what), "{what}: {err}");
        }
    }

    #[test]
    fn an_expired_unversioned_or_entity_less_record_refuses() {
        let now = Utc::now();
        let later = now + ChronoDuration::seconds(DELEGATION_TTL_SECS);
        assert!(matches!(check_delegation(&record(now), &expect(), later), Err(DelegationError::Expired)));
        let mut v2 = record(now);
        v2.version = 2;
        assert!(matches!(check_delegation(&v2, &expect(), now), Err(DelegationError::Unsupported(2))));
        // A record without an entity never matches, even an entity-less
        // expectation: the plugin cannot run without one.
        let mut no_entity = record(now);
        no_entity.operator.entity_id.clear();
        let mut e = expect();
        e.operator.entity_id.clear();
        assert!(matches!(check_delegation(&no_entity, &e, now), Err(DelegationError::Mismatch("operator"))));
    }

    #[test]
    fn a_delegation_key_is_not_an_mfa_ticket_key() {
        let key = delegation_key("t");
        assert!(key.starts_with(DELEGATION_PREFIX));
        assert_ne!(key, crate::connect_mfa::ticket_key("t"));
        assert!(!key.starts_with(crate::connect_mfa::TICKET_PREFIX));
    }

    #[test]
    fn only_an_identity_backed_non_mcp_session_can_delegate() {
        let mut req = Request::new("v2/connect/agent/sql/delegate");
        assert!(minting_operator(&req).is_err(), "no caller");
        let mut auth = Auth::default();
        auth.metadata.insert(ENTITY_ID_META.into(), "e-1".into());
        auth.metadata.insert(USERNAME_META.into(), "felipe".into());
        auth.metadata.insert("mount_path".into(), "userpass/".into());
        req.auth = Some(auth.clone());
        assert_eq!(minting_operator(&req).unwrap(), operator());
        req.mcp_dispatch = true;
        assert!(minting_operator(&req).unwrap_err().contains("MCP token"));
        req.mcp_dispatch = false;
        let mut no_entity = auth.clone();
        no_entity.metadata.remove(ENTITY_ID_META);
        req.auth = Some(no_entity);
        assert!(minting_operator(&req).unwrap_err().contains("identity-backed"));
        let mut mcp = auth;
        mcp.mcp_binding = Some(crate::logical::McpBinding {
            policy_namespace: None,
            policy_namespaces: Vec::new(),
            kind: crate::logical::McpBindingKind::Pairing("p".into()),
            catalogue_hash: String::new(),
            tool_allowlist: vec![],
            path_scope: vec![],
            reveal_allowed: false,
            destructive_allowed: false,
            client_name: String::new(),
            client_version: String::new(),
            waived_until: None,
            connect_allowed: true,
            confirm_connect: true,
            operator: Some(operator()),
        });
        req.auth = Some(mcp);
        assert!(minting_operator(&req).unwrap_err().contains("MCP token"));
    }
}

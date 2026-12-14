//! The invocation in flight, as the host sees it (ABI 1.4,
//! features/sql-browser.md §9.2). Caller-bound host calls are evaluated
//! against the token of the request that reached the plugin's mount; the
//! plugin only ever sees the attested `caller` block.

use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use crate::{logical::Request, modules::resource::agent_rdp::credential::RdpCredentialGrant};

/// The one connect-MFA redemption an MCP SQL call carries into the plugin
/// (`features/mcp-sql.md` §6 step 3): the vault already redeemed the
/// operator's ticket bound to the call; this nonce lets the plugin's own
/// gate see that, once, for this exact profile.
struct AgentMfaNonce {
    namespace: String,
    resource: String,
    profile: String,
    nonce: Zeroizing<String>,
}

/// The caller of one plugin invocation. Built by the host from the routed
/// request, never from anything the plugin sends, and alive only while that
/// invocation runs. Deliberately not `Debug`: it holds the caller's token.
#[derive(Clone)]
pub struct InvocationCaller {
    req: Arc<Request>,
    /// Connect-MFA tickets redeemed during this invocation, as
    /// `(namespace, resource, profile)`; shared by every clone of it.
    mfa_redeemed: Arc<Mutex<Vec<(String, String, String)>>>,
    /// `Some` only for an invocation the MCP SQL bridge built
    /// (`features/mcp-sql.md` §6): such a caller redeems no human ticket,
    /// only its own nonce, when it holds one.
    agent: Option<Arc<Mutex<Option<AgentMfaNonce>>>>,
    /// `Some` only for an invocation the MCP RDP bridge built
    /// (`features/mcp-brokered-sessions.md` §7): the one credential that
    /// invocation may release, through `resource_rdp_credential`, once.
    rdp: Option<Arc<Mutex<Option<RdpCredentialGrant>>>>,
}

impl InvocationCaller {
    /// Snapshot the authority of `req`; `None` without an authenticated
    /// caller. The payload (body, data, storage view, handler, secret) is
    /// dropped: a host call decides on who asks, not on what they sent.
    pub fn from_request(req: &Request) -> Option<Self> {
        req.auth.as_ref()?;
        let mut snapshot = req.clone();
        snapshot.body = None;
        snapshot.data = None;
        snapshot.storage = None;
        snapshot.handler = None;
        snapshot.secret = None;
        snapshot.match_path = None;
        snapshot.mcp_audit = None;
        Some(Self { req: Arc::new(snapshot), mfa_redeemed: Arc::default(), agent: None, rdp: None })
    }

    /// The caller of an MCP SQL call's plugin invocations: the operator
    /// principal the resource engine built, snapshot like
    /// [`Self::from_request`], with the MFA nonce when the vault redeemed the
    /// operator's ticket for this call. `nonce` is `(namespace, resource,
    /// profile, value)`.
    pub fn for_agent_call(req: &Request, nonce: Option<(String, String, String, Zeroizing<String>)>) -> Option<Self> {
        let mut caller = Self::from_request(req)?;
        let nonce =
            nonce.map(|(namespace, resource, profile, nonce)| AgentMfaNonce { namespace, resource, profile, nonce });
        caller.agent = Some(Arc::new(Mutex::new(nonce)));
        Some(caller)
    }

    /// The caller of an MCP RDP call's worker invocation: the MCP request,
    /// snapshot like [`Self::from_request`], holding the call's credential
    /// grant for the worker's `resource_rdp_credential`.
    pub fn for_agent_rdp_call(req: &Request, grant: RdpCredentialGrant) -> Option<Self> {
        let mut caller = Self::from_request(req)?;
        caller.rdp = Some(Arc::new(Mutex::new(Some(grant))));
        Some(caller)
    }

    /// Take this invocation's RDP grant: `None` for any invocation the RDP
    /// bridge did not build, and on every call after the first, whatever
    /// the first presented.
    pub fn take_rdp_grant(&self) -> Option<RdpCredentialGrant> {
        self.rdp.as_ref()?.lock().unwrap_or_else(|p| p.into_inner()).take()
    }

    /// Whether the MCP SQL bridge built this caller.
    pub fn is_agent_call(&self) -> bool {
        self.agent.is_some()
    }

    /// Spend the agent call's nonce on `presented` for exactly
    /// `(namespace, resource, profile)`. The slot is emptied by the first
    /// presentation whatever it holds, so a wrong guess burns it and the
    /// plain comparison leaks nothing that a second try could use.
    pub fn take_agent_mfa_nonce(&self, namespace: &str, resource: &str, profile: &str, presented: &str) -> bool {
        let Some(slot) = &self.agent else { return false };
        let Some(held) = slot.lock().unwrap_or_else(|p| p.into_inner()).take() else { return false };
        held.namespace == namespace
            && held.resource == resource
            && held.profile == profile
            && held.nonce.as_bytes() == presented.as_bytes()
    }

    /// Record that this invocation redeemed a connect-MFA ticket for
    /// `(namespace, resource, profile)` (`connect_ticket_redeem`).
    pub fn record_mfa_redemption(&self, namespace: &str, resource: &str, profile: &str) {
        let key = (namespace.to_string(), resource.to_string(), profile.to_string());
        self.mfa_redeemed.lock().unwrap_or_else(|p| p.into_inner()).push(key);
    }

    /// Spend one redemption recorded by this invocation for exactly
    /// `(namespace, resource, profile)`. One ticket, one credential release.
    pub fn take_mfa_redemption(&self, namespace: &str, resource: &str, profile: &str) -> bool {
        let mut redeemed = self.mfa_redeemed.lock().unwrap_or_else(|p| p.into_inner());
        match redeemed.iter().position(|(n, r, p)| n == namespace && r == resource && p == profile) {
            Some(i) => {
                redeemed.swap_remove(i);
                true
            }
            None => false,
        }
    }

    /// The caller's request, for the policy gate, the connect-MFA gate and
    /// the audit actor.
    pub fn request(&self) -> &Request {
        &self.req
    }

    /// The caller's identity entity, or `""` without one.
    pub fn entity_id(&self) -> String {
        self.req.auth.as_ref().and_then(|a| a.metadata.get("entity_id").cloned()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logical::Auth;

    #[test]
    fn no_caller_without_auth() {
        assert!(InvocationCaller::from_request(&Request::new("dbms/v2/sessions")).is_none());
    }

    #[test]
    fn snapshot_keeps_the_authority_and_drops_the_payload() {
        let mut req = Request::new("dbms/v2/sessions");
        let mut auth = Auth::default();
        auth.metadata.insert("entity_id".into(), "e-1".into());
        req.auth = Some(auth);
        req.client_token = "tok".into();
        req.namespace_path = Some("dti".into());
        let mut body = serde_json::Map::new();
        body.insert("password".into(), serde_json::json!("from-the-body"));
        req.body = Some(body.clone());
        req.data = Some(body);

        let c = InvocationCaller::from_request(&req).unwrap();
        assert_eq!(c.entity_id(), "e-1");
        assert_eq!(c.request().client_token, "tok");
        assert_eq!(c.request().namespace_path.as_deref(), Some("dti"));
        assert!(c.request().body.is_none() && c.request().data.is_none());
    }

    /// The MCP SQL nonce redeems once, only for its triple and value, and
    /// only on the invocation the bridge built.
    #[test]
    fn an_agent_nonce_is_spent_once_and_only_for_its_triple() {
        let mut req = Request::new("dbms/v2/sessions");
        req.auth = Some(Auth::default());
        let nonce = || Some(("".to_string(), "orders-db".to_string(), "rw".to_string(), Zeroizing::new("n-1".into())));
        let c = InvocationCaller::for_agent_call(&req, nonce()).unwrap();
        assert!(c.is_agent_call());
        assert!(c.take_agent_mfa_nonce("", "orders-db", "rw", "n-1"));
        assert!(!c.take_agent_mfa_nonce("", "orders-db", "rw", "n-1"), "spent");
        for (ns, r, p, v) in [("t", "orders-db", "rw", "n-1"), ("", "x", "rw", "n-1"), ("", "orders-db", "ro", "n-1")] {
            let c = InvocationCaller::for_agent_call(&req, nonce()).unwrap();
            assert!(!c.take_agent_mfa_nonce(ns, r, p, v));
            assert!(!c.take_agent_mfa_nonce("", "orders-db", "rw", "n-1"), "a wrong try burns it");
        }
        let c = InvocationCaller::for_agent_call(&req, nonce()).unwrap();
        assert!(!c.take_agent_mfa_nonce("", "orders-db", "rw", "n-2"));
        let plain = InvocationCaller::from_request(&req).unwrap();
        assert!(!plain.is_agent_call() && !plain.take_agent_mfa_nonce("", "orders-db", "rw", "n-1"));
        let ungated = InvocationCaller::for_agent_call(&req, None).unwrap();
        assert!(ungated.is_agent_call() && !ungated.take_agent_mfa_nonce("", "orders-db", "rw", ""));
    }

    /// A redemption is shared by the invocation's clones, bound to its
    /// exact `(namespace, resource, profile)`, and spent once.
    #[test]
    fn an_mfa_redemption_is_spent_once_and_only_for_its_profile() {
        let mut req = Request::new("dbms/v2/sessions");
        req.auth = Some(Auth::default());
        let c = InvocationCaller::from_request(&req).unwrap();
        let clone = c.clone();
        clone.record_mfa_redemption("", "netrisk-db", "ro");
        assert!(!c.take_mfa_redemption("", "netrisk-db", "rw"));
        assert!(!c.take_mfa_redemption("tenant", "netrisk-db", "ro"));
        assert!(c.take_mfa_redemption("", "netrisk-db", "ro"));
        assert!(!clone.take_mfa_redemption("", "netrisk-db", "ro"), "spent");
        let other = InvocationCaller::from_request(&req).unwrap();
        clone.record_mfa_redemption("", "netrisk-db", "ro");
        assert!(!other.take_mfa_redemption("", "netrisk-db", "ro"), "another invocation never sees it");
    }
}

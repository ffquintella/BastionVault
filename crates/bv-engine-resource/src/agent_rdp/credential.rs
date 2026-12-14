//! The RDP credential release (`features/mcp-brokered-sessions.md` §7.1-7.2):
//! the one secret an agent's RDP call hands the vault-side worker. The RDP
//! analogue of T124's `resource_sql_credential`, decided by the vault for one
//! call: bound to its resource and profile, to the endpoint the destination
//! policy checked, to a random handle and to the call's deadline. The worker
//! gets it only through the caller-bound, audited `resource_rdp_credential`
//! host call (the plugin host keeps the grant on the invocation it builds).

// Single use, burnt on any presentation: `release` takes the secret before it
// compares anything, so a wrong guess spends it like a right one. A password
// is released for an NLA (CredSSP) logon only (§7.2).

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::Rng;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

/// The host call the worker redeems a grant with.
pub const RDP_CREDENTIAL_HOST_CALL: &str = "resource_rdp_credential";

/// The only security protocol a released password may be sent over.
pub const RDP_PASSWORD_SECURITY: &str = "nla";

/// What the grant releases.
pub enum RdpSecret {
    /// The profile's stored login, for a direct NLA logon. `username` is
    /// what the secret (or the profile) names, verbatim: a `DOMAIN\user` or
    /// `user@domain` form is the worker's to split.
    Password { username: String, password: Zeroizing<String> },
}

/// One call's credential, waiting for the worker. Deliberately not `Clone`:
/// there is one, and it is spent once.
pub struct RdpCredentialGrant {
    namespace: String,
    resource: String,
    profile_id: String,
    session_id: String,
    secret_id: String,
    handle: Zeroizing<String>,
    endpoint: SocketAddr,
    expires_at: Instant,
    secret: Option<RdpSecret>,
}

impl std::fmt::Debug for RdpCredentialGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdpCredentialGrant")
            .field("resource", &self.resource)
            .field("profile_id", &self.profile_id)
            .field("session_id", &self.session_id)
            .field("endpoint", &self.endpoint)
            .field("handle", &"<redacted>")
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// What the worker presents.
#[derive(Debug, Clone, Copy)]
pub struct RdpReleaseRequest<'a> {
    pub resource: &'a str,
    pub profile: &'a str,
    pub handle: &'a str,
    /// The `ip:port` the worker is about to dial; it must be the one the
    /// vault checked and handed it.
    pub endpoint: &'a str,
}

/// Why a release was refused. Each one has burnt the grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdpReleaseRefusal {
    /// Already released or already refused once.
    Spent,
    /// The handle is not this call's.
    HandleMismatch,
    /// The resource or profile is not this call's.
    TargetMismatch,
    /// The endpoint is not the one the destination policy checked.
    EndpointMismatch,
    /// The call's deadline passed.
    Expired,
}

impl RdpReleaseRefusal {
    /// The stable reason, as the host's release audit records it.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Spent => "grant_spent",
            Self::HandleMismatch => "handle_mismatch",
            Self::TargetMismatch => "target_mismatch",
            Self::EndpointMismatch => "endpoint_mismatch",
            Self::Expired => "grant_expired",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::Spent => "this call's credential was already released or refused; it is single-use",
            Self::HandleMismatch => "the handle is not this call's; the credential was burnt",
            Self::TargetMismatch => "the resource or profile is not this call's; the credential was burnt",
            Self::EndpointMismatch => {
                "the endpoint is not the address the vault checked for this call; the credential was burnt"
            }
            Self::Expired => "the call's deadline passed; the credential was burnt",
        }
    }
}

/// A released credential: what the host call answers, once.
pub struct RdpReleased {
    pub resource: String,
    pub profile: String,
    pub endpoint: SocketAddr,
    pub secret_id: String,
    pub session_id: String,
    pub secret: RdpSecret,
}

impl std::fmt::Debug for RdpReleased {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdpReleased")
            .field("resource", &self.resource)
            .field("profile", &self.profile)
            .field("endpoint", &self.endpoint)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl RdpReleased {
    /// The host call's reply. The secret is moved into the map; the host's
    /// writer wipes every string of a reply once it is sent.
    pub fn into_reply(self) -> Map<String, Value> {
        let mut reply = Map::new();
        reply.insert("resource".into(), json!(self.resource));
        reply.insert("profile".into(), json!(self.profile));
        reply.insert("endpoint".into(), json!(self.endpoint.to_string()));
        reply.insert("session_id".into(), json!(self.session_id));
        match self.secret {
            RdpSecret::Password { username, password } => {
                reply.insert("kind".into(), json!("password"));
                reply.insert("username".into(), json!(username));
                reply.insert("password".into(), Value::String(String::from(password.as_str())));
                reply.insert("security".into(), json!(RDP_PASSWORD_SECURITY));
            }
        }
        reply
    }
}

impl RdpCredentialGrant {
    /// A grant for one call, valid for `ttl` (the call's own timeout) from
    /// now, with a fresh random handle.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        namespace: &str,
        resource: &str,
        profile_id: &str,
        session_id: &str,
        secret_id: &str,
        endpoint: SocketAddr,
        ttl: Duration,
        secret: RdpSecret,
    ) -> Self {
        let mut raw = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(raw.as_mut());
        Self {
            namespace: namespace.to_string(),
            resource: resource.to_string(),
            profile_id: profile_id.to_string(),
            session_id: session_id.to_string(),
            secret_id: secret_id.to_string(),
            handle: Zeroizing::new(URL_SAFE_NO_PAD.encode(raw.as_ref())),
            endpoint,
            expires_at: Instant::now() + ttl,
            secret: Some(secret),
        }
    }

    /// The handle the worker must present. It releases nothing outside the
    /// invocation that holds the grant.
    pub fn handle(&self) -> &str {
        &self.handle
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn resource(&self) -> &str {
        &self.resource
    }

    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn secret_id(&self) -> &str {
        &self.secret_id
    }

    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    /// Whether the secret is still held.
    pub fn is_unspent(&self) -> bool {
        self.secret.is_some()
    }

    /// Release the secret for exactly this call's resource, profile, handle
    /// and endpoint, before the deadline. The secret is taken first, so any
    /// presentation -- right or wrong -- spends it.
    pub fn release(&mut self, req: &RdpReleaseRequest<'_>, now: Instant) -> Result<RdpReleased, RdpReleaseRefusal> {
        let secret = self.secret.take().ok_or(RdpReleaseRefusal::Spent)?;
        if req.handle.as_bytes() != self.handle.as_bytes() {
            return Err(RdpReleaseRefusal::HandleMismatch);
        }
        if req.resource != self.resource || req.profile != self.profile_id {
            return Err(RdpReleaseRefusal::TargetMismatch);
        }
        if req.endpoint.parse::<SocketAddr>().ok() != Some(self.endpoint) {
            return Err(RdpReleaseRefusal::EndpointMismatch);
        }
        if now >= self.expires_at {
            return Err(RdpReleaseRefusal::Expired);
        }
        Ok(RdpReleased {
            resource: self.resource.clone(),
            profile: self.profile_id.clone(),
            endpoint: self.endpoint,
            secret_id: self.secret_id.clone(),
            session_id: self.session_id.clone(),
            secret,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENDPOINT: &str = "10.0.0.20:3389";

    fn grant() -> RdpCredentialGrant {
        RdpCredentialGrant::new(
            "",
            "win-01",
            "agent-ops",
            "ar_1",
            "login",
            ENDPOINT.parse().unwrap(),
            Duration::from_secs(45),
            RdpSecret::Password { username: "CORP\\svc".into(), password: Zeroizing::new("Tr0ub4dor&3".into()) },
        )
    }

    #[test]
    fn a_grant_releases_once_for_its_own_call() {
        let mut g = grant();
        let handle = g.handle().to_string();
        let req = RdpReleaseRequest { resource: "win-01", profile: "agent-ops", handle: &handle, endpoint: ENDPOINT };
        let reply = g.release(&req, Instant::now()).unwrap().into_reply();
        assert_eq!(reply["kind"], json!("password"));
        assert_eq!(reply["security"], json!("nla"));
        assert_eq!(reply["endpoint"], json!(ENDPOINT));
        assert_eq!(reply["username"], json!("CORP\\svc"));
        assert_eq!(reply["password"], json!("Tr0ub4dor&3"));
        assert!(!g.is_unspent());
        assert_eq!(g.release(&req, Instant::now()).unwrap_err(), RdpReleaseRefusal::Spent);
    }

    /// Every mismatch refuses and burns the grant: the right presentation
    /// afterwards gets nothing.
    #[test]
    fn any_wrong_presentation_burns_the_grant() {
        type Ask = (&'static str, &'static str, bool, &'static str, RdpReleaseRefusal);
        let cases: [Ask; 5] = [
            ("win-01", "agent-ops", false, ENDPOINT, RdpReleaseRefusal::HandleMismatch),
            ("win-02", "agent-ops", true, ENDPOINT, RdpReleaseRefusal::TargetMismatch),
            ("win-01", "admin", true, ENDPOINT, RdpReleaseRefusal::TargetMismatch),
            ("win-01", "agent-ops", true, "10.0.0.21:3389", RdpReleaseRefusal::EndpointMismatch),
            ("win-01", "agent-ops", true, "win-01.corp:3389", RdpReleaseRefusal::EndpointMismatch),
        ];
        for (resource, profile, right_handle, endpoint, expected) in cases {
            let mut g = grant();
            let handle = if right_handle { g.handle().to_string() } else { format!("{}x", g.handle()) };
            let req = RdpReleaseRequest { resource, profile, handle: &handle, endpoint };
            assert_eq!(g.release(&req, Instant::now()).unwrap_err(), expected);
            let handle = g.handle().to_string();
            let right =
                RdpReleaseRequest { resource: "win-01", profile: "agent-ops", handle: &handle, endpoint: ENDPOINT };
            assert_eq!(g.release(&right, Instant::now()).unwrap_err(), RdpReleaseRefusal::Spent, "{expected:?}");
        }
        let mut g = grant();
        let handle = g.handle().to_string();
        let req = RdpReleaseRequest { resource: "win-01", profile: "agent-ops", handle: &handle, endpoint: ENDPOINT };
        let late = Instant::now() + Duration::from_secs(46);
        assert_eq!(g.release(&req, late).unwrap_err(), RdpReleaseRefusal::Expired);
    }

    /// The grant's `Debug` never shows the handle or the secret.
    #[test]
    fn debug_redacts_the_handle_and_the_secret() {
        let g = grant();
        let shown = format!("{g:?}");
        assert!(!shown.contains("Tr0ub4dor") && !shown.contains(g.handle()), "{shown}");
        assert_ne!(grant().handle(), g.handle(), "a fresh handle per grant");
    }
}

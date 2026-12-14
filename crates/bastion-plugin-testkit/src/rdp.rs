//! Mock of the RDP worker's credential release (`resource_rdp_credential`,
//! features/mcp-brokered-sessions.md §7, T138). Same check order, codes and
//! single-use rule as `src/plugins/rdp_host.rs`: the grant is taken on the
//! first presentation, right or wrong.

use serde_json::{json, Value};

use crate::{TestHost, TestHostBuilder};

/// The grant the vault's RDP bridge puts on the invocation it builds.
#[derive(Debug, Clone)]
pub struct MockRdpGrant {
    pub resource: String,
    pub profile: String,
    pub handle: String,
    /// The `ip:port` the vault checked; the only endpoint released for.
    pub endpoint: String,
    pub username: String,
    pub password: String,
}

/// Mocked RDP release state.
#[derive(Debug, Clone, Default)]
pub(crate) struct RdpMock {
    /// The manifest declares `resource_credentials = ["rdp"]`.
    pub declared: bool,
    /// The admin `resource-credentials` grant.
    pub granted: bool,
    pub grant: Option<MockRdpGrant>,
}

impl TestHostBuilder {
    /// Declare `resource_credentials = ["rdp"]` (`granted` is the admin
    /// `resource-credentials` grant) and put `grant` on every invocation, as
    /// the vault's RDP bridge does for one agent call. Spent once.
    pub fn rdp_grant(mut self, granted: bool, grant: MockRdpGrant) -> Self {
        self.rdp = RdpMock { declared: true, granted, grant: Some(grant) };
        self
    }
}

fn err(code: &str, detail: impl std::fmt::Display) -> String {
    format!("{code}: {detail}")
}

impl TestHost {
    /// `resource_rdp_credential`, in the host's check order.
    pub(crate) fn rdp_call(&self, params: &Value) -> Result<Value, String> {
        let mut st = self.state.lock().unwrap();
        if !st.rdp.declared {
            return Err("forbidden".into());
        }
        if st.invocation_caller.is_none() {
            return Err("no_invocation".into());
        }
        if !st.rdp.granted {
            return Err(err("not_granted", "the `resource-credentials` grant is absent or voided"));
        }
        let Some(grant) = st.rdp.grant.take() else {
            return Err(err("refused", "no_rdp_grant: this invocation carries no RDP credential"));
        };
        let obj = params.as_object().ok_or_else(|| err("bad_request", "parameters must be an object"))?;
        let known = ["resource", "profile", "handle", "endpoint"];
        if obj.keys().any(|k| !known.contains(&k.as_str())) || known.iter().any(|k| !obj.contains_key(*k)) {
            return Err(err("bad_request", "exactly resource, profile, handle and endpoint"));
        }
        let text = |k: &str| obj.get(k).and_then(Value::as_str).unwrap_or_default();
        if text("handle") != grant.handle {
            return Err(err("refused", "handle_mismatch: the handle is not this call's"));
        }
        if text("resource") != grant.resource || text("profile") != grant.profile {
            return Err(err("refused", "target_mismatch: the resource or profile is not this call's"));
        }
        if text("endpoint") != grant.endpoint {
            return Err(err("refused", "endpoint_mismatch: the endpoint is not the one the vault checked"));
        }
        Ok(json!({
            "kind": "password", "resource": grant.resource, "profile": grant.profile, "endpoint": grant.endpoint,
            "session_id": "ar_testkit", "username": grant.username, "password": grant.password, "security": "nla",
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant() -> MockRdpGrant {
        MockRdpGrant {
            resource: "win-01".into(),
            profile: "agent-ops".into(),
            handle: "h-1".into(),
            endpoint: "10.0.0.20:3389".into(),
            username: "svc".into(),
            password: "pw".into(),
        }
    }

    fn params(handle: &str) -> Value {
        json!({ "resource": "win-01", "profile": "agent-ops", "handle": handle, "endpoint": "10.0.0.20:3389" })
    }

    #[test]
    fn the_mock_releases_once_and_burns_on_a_wrong_handle() {
        let caller = crate::TestCaller::new("e-1");
        let host = TestHost::builder("rdp-worker").rdp_grant(true, grant()).build();
        host.state.lock().unwrap().invocation_caller = Some(caller.clone());
        let ok = host.rdp_call(&params("h-1")).unwrap();
        assert_eq!((ok["password"].as_str(), ok["security"].as_str()), (Some("pw"), Some("nla")));
        assert!(host.rdp_call(&params("h-1")).unwrap_err().contains("no_rdp_grant"));

        let host = TestHost::builder("rdp-worker").rdp_grant(true, grant()).build();
        host.state.lock().unwrap().invocation_caller = Some(caller);
        assert!(host.rdp_call(&params("guess")).unwrap_err().contains("handle_mismatch"));
        assert!(host.rdp_call(&params("h-1")).unwrap_err().contains("no_rdp_grant"));

        let host = TestHost::builder("rdp-worker").build();
        assert_eq!(host.rdp_call(&params("h-1")).unwrap_err(), "forbidden");
    }
}

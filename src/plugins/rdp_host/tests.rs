//! `resource_rdp_credential` (T138): refusal order, the grant's single use
//! and endpoint binding, and the release audit, which never carries the
//! password or the handle.

use std::{sync::Arc, time::Duration};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::*;
use crate::{
    logical::{Auth, Request},
    modules::resource::agent_rdp::credential::{RdpCredentialGrant, RdpSecret},
    plugins::{sql_grants::tests_support::sql_manifest, sql_host::RELEASE_EVENT},
    test_utils::{new_unseal_test_bastion_vault, test_write_api},
};

const PASSWORD: &str = "Rdp-P4ssw0rd-never-logged";
const ENDPOINT: &str = "10.0.0.20:3389";

fn rdp_manifest() -> PluginManifest {
    let mut m = sql_manifest();
    m.name = "rdp-worker".into();
    m.capabilities.sql_gate = false;
    m.capabilities.resource_credentials = vec![ResourceCredentialKind::Rdp];
    m
}

fn mcp_request() -> Request {
    let mut req = Request::new("resources/v2/connect/agent/rdp/act");
    req.auth = Some(Auth { policies: vec!["agent".into()], ..Default::default() });
    req.client_token = "mcp-token".into();
    req
}

fn grant() -> RdpCredentialGrant {
    RdpCredentialGrant::new(
        "",
        "win-01",
        "agent-ops",
        "ar_00000000000000aa",
        "login",
        ENDPOINT.parse().unwrap(),
        Duration::from_secs(45),
        RdpSecret::Password { username: "svc".into(), password: Zeroizing::new(PASSWORD.into()) },
    )
}

fn params(handle: &str, endpoint: &str) -> Value {
    json!({ "resource": "win-01", "profile": "agent-ops", "handle": handle, "endpoint": endpoint })
}

fn code(e: &str) -> &str {
    e.split(':').next().unwrap_or(e)
}

#[tokio::test]
async fn the_rdp_release_is_bound_to_its_call_and_spent_once() {
    let (_bv, core, root) = new_unseal_test_bastion_vault("rdp_host_release").await;
    let log_path = std::env::temp_dir().join(format!(
        "bv-rdp-release-{}.log",
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    test_write_api(
        core.as_ref(),
        &root,
        "sys/audit/primary",
        true,
        json!({"type": "file", "options": {"file_path": log_path.display().to_string()}}).as_object().cloned(),
    )
    .await
    .unwrap();
    let vault: Arc<dyn VaultCtx> = core.clone();
    let m = rdp_manifest();

    // Not an RDP worker: forbidden, whatever the invocation holds.
    let g = grant();
    let handle = g.handle().to_string();
    let caller = InvocationCaller::for_agent_rdp_call(&mcp_request(), g).unwrap();
    let e = handle_call(&sql_manifest(), Some(&vault), &params(&handle, ENDPOINT), Some(&caller)).await.unwrap_err();
    assert_eq!(e, codes::FORBIDDEN);
    // Outside an invocation.
    let e = handle_call(&m, Some(&vault), &params(&handle, ENDPOINT), None).await.unwrap_err();
    assert_eq!(e, codes::NO_INVOCATION);
    // No admin grant yet: refused, and the call's grant is not spent.
    let e = handle_call(&m, Some(&vault), &params(&handle, ENDPOINT), Some(&caller)).await.unwrap_err();
    assert_eq!(code(&e), codes::NOT_GRANTED, "{e}");
    sql_grants::put(core.barrier().as_storage(), SqlGrantKind::ResourceCredentials, &m, "admin", "t".into())
        .await
        .unwrap();

    // The right presentation releases the password, for NLA, once.
    let ok = handle_call(&m, Some(&vault), &params(&handle, ENDPOINT), Some(&caller)).await.unwrap();
    assert_eq!((ok["kind"].as_str(), ok["security"].as_str()), (Some("password"), Some("nla")));
    assert_eq!(ok["password"], json!(PASSWORD));
    assert_eq!(ok["endpoint"], json!(ENDPOINT));
    let e = handle_call(&m, Some(&vault), &params(&handle, ENDPOINT), Some(&caller)).await.unwrap_err();
    assert!(e.contains("no_rdp_grant"), "spent: {e}");

    // An invocation the bridge did not build holds nothing.
    let plain = InvocationCaller::from_request(&mcp_request()).unwrap();
    let e = handle_call(&m, Some(&vault), &params(&handle, ENDPOINT), Some(&plain)).await.unwrap_err();
    assert!(e.contains("no_rdp_grant"), "{e}");

    // A wrong endpoint, handle or parameter set burns the grant.
    let cases: [(fn(&str) -> Value, &str); 3] = [
        (|h| params(h, "10.0.0.21:3389"), "endpoint_mismatch"),
        (|_| params("guess", ENDPOINT), "handle_mismatch"),
        (
            |h| json!({ "resource": "win-01", "profile": "agent-ops", "handle": h, "endpoint": ENDPOINT, "x": 1 }),
            "unknown field",
        ),
    ];
    for (bad, reason) in cases {
        let g = grant();
        let handle = g.handle().to_string();
        let caller = InvocationCaller::for_agent_rdp_call(&mcp_request(), g).unwrap();
        let e = handle_call(&m, Some(&vault), &bad(&handle), Some(&caller)).await.unwrap_err();
        assert!(e.contains(reason), "{reason}: {e}");
        assert!(!e.contains(PASSWORD));
        let e = handle_call(&m, Some(&vault), &params(&handle, ENDPOINT), Some(&caller)).await.unwrap_err();
        assert!(e.contains("no_rdp_grant"), "{reason} burnt it: {e}");
    }

    // Every release is audited; the password and the handle never are.
    let log = tokio::fs::read_to_string(&log_path).await.unwrap();
    let _ = std::fs::remove_file(&log_path);
    assert!(!log.contains(PASSWORD), "a released RDP password reached the audit log");
    assert!(!log.contains(&handle), "a grant handle reached the audit log");
    let releases: Vec<Value> = log
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|e| e["request"]["path"] == RELEASE_EVENT)
        .map(|e| e["request"]["data"].clone())
        .collect();
    assert!(releases.iter().any(|d| d["outcome"] == json!("released")), "{releases:?}");
    assert!(releases.iter().all(|d| d["kind"] == json!("rdp")), "{releases:?}");
}

async fn handle_call(
    manifest: &PluginManifest,
    core: Option<&Arc<dyn VaultCtx>>,
    params: &Value,
    caller: Option<&InvocationCaller>,
) -> Result<Value, String> {
    handle(manifest, core, RDP_CREDENTIAL_HOST_CALL, params, caller).await
}

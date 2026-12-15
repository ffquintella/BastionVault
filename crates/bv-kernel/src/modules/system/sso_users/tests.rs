use std::collections::HashMap;

use serde_json::{json, Value};

use crate::logical::{Auth, Request};
use crate::modules::credential::login_audit_store::sso_users::{
    sso_token_policies, SsoFido2Credential, SsoLogin, SsoUserEdit, SsoUserStore,
};
use crate::test_utils::TestHttpServer;

/// What a successful OIDC/SAML callback writes, without an IdP.
#[maybe_async::maybe_async]
async fn seed(server: &TestHttpServer, mount: &str, name: &str, email: Option<&str>) {
    let store = SsoUserStore::from_core(server.core.as_ref()).unwrap();
    let login = SsoLogin::new(mount, mount.trim_end_matches('/'), name, "default", "sub-1", email).unwrap();
    store.record_login(&login).await.unwrap();
}

/// Sys responses carry their payload either top-level or under `data`.
fn data(v: &Value) -> &Value {
    v.get("data").filter(|d| d.is_object()).unwrap_or(v)
}

fn body(v: Value) -> Option<serde_json::Map<String, Value>> {
    v.as_object().cloned()
}

#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn test_sso_user_directory_routes() {
    let mut server = TestHttpServer::new("test_sso_user_directory_routes", true).await;
    let root = server.root_token.clone();
    server.token = root.clone();
    server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

    seed(&server, "oidc/", "felipe.quintella@fgv.br", Some("felipe.quintella@fgv.br")).await;
    seed(&server, "saml/", "bob", None).await;

    let (s, r) = server.read("v2/sys/sso/users", Some(&root)).unwrap();
    assert_eq!(s, 200, "{r:?}");
    let d = data(&r);
    assert_eq!(d["total"], json!(2), "{r:?}");
    assert_eq!(d["keys"], json!(["oidc/felipe.quintella@fgv.br", "saml/bob"]));
    assert_eq!(d["records"][0]["email_source"], json!("idp"));
    assert_eq!(d["records"][0]["login_count"], json!(1));
    assert!(d["records"][0].get("version").is_none(), "version stays internal: {r:?}");

    let (s, r) = server.list("v2/sys/sso/users", Some(&root)).unwrap();
    assert_eq!(s, 200, "{r:?}");
    assert_eq!(data(&r)["keys"], json!(["oidc/felipe.quintella@fgv.br", "saml/bob"]));

    let one = "v2/sys/sso/users/oidc/felipe.quintella@fgv.br";
    let (s, r) = server.read(one, Some(&root)).unwrap();
    assert_eq!(s, 200, "{r:?}");
    assert_eq!(data(&r)["username"], json!("felipe.quintella@fgv.br"));
    assert_eq!(data(&r)["mount"], json!("oidc/"));

    let (s, r) = server.write(one, body(json!({ "email": "felipe@corp.example" })), Some(&root)).unwrap();
    assert_eq!(s, 200, "{r:?}");
    assert_eq!(data(&r)["email"], json!("felipe@corp.example"));
    assert_eq!(data(&r)["email_source"], json!("admin"));

    let (s, r) = server.write(one, body(json!({ "email": "not-an-address" })), Some(&root)).unwrap();
    assert_eq!(s, 400, "{r:?}");
    let (s, r) = server.write("v2/sys/sso/users/oidc/nobody", body(json!({ "email": "" })), Some(&root)).unwrap();
    assert_eq!(s, 404, "only principals that have logged in can be edited: {r:?}");

    // A namespace-scoped request is refused: the directory spans every tenant.
    let (s, r) = server.write("v1/sys/namespaces/t1", body(json!({})), Some(&root)).unwrap();
    assert!((200..300).contains(&s), "ns create: {s} {r:?}");
    let (s, r) = server
        .request_with_headers("GET", "v2/sys/sso/users", None, Some(&root), None, &[("X-BastionVault-Namespace", "t1")])
        .unwrap();
    assert!((400..500).contains(&s), "namespace-scoped listing must be refused: {s} {r:?}");

    let (s, r) = server.delete(one, None, Some(&root)).unwrap();
    assert!((200..300).contains(&s), "delete: {s} {r:?}");
    let (s, _) = server.delete(one, None, Some(&root)).unwrap();
    assert_eq!(s, 404, "second delete");
    let (s, _) = server.read(one, Some(&root)).unwrap();
    assert_eq!(s, 404, "read after delete");
    let (_, r) = server.read("v2/sys/sso/users", Some(&root)).unwrap();
    assert_eq!(data(&r)["keys"], json!(["saml/bob"]));
}

/// The directory is policy-gated like `auth/<mount>/users-info`, and a
/// directory record is never a credential: a userpass login under the same
/// name must fail.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn test_sso_user_directory_gating_and_no_userpass_login() {
    let mut server = TestHttpServer::new("test_sso_user_directory_gating", true).await;
    let root = server.root_token.clone();
    server.token = root.clone();
    server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

    seed(&server, "oidc/", "ssobob", Some("ssobob@example.com")).await;

    let (s, r) = server.write("v1/sys/auth/userpass", body(json!({ "type": "userpass" })), Some(&root)).unwrap();
    assert!((200..300).contains(&s), "mount userpass: {s} {r:?}");
    let policy = r#"path "sys/sso/users" { capabilities = ["read", "list"] }"#;
    let (s, r) =
        server.write("v1/sys/policies/acl/sso-dir-reader", body(json!({ "policy": policy })), Some(&root)).unwrap();
    assert!((200..300).contains(&s), "policy: {s} {r:?}");
    for (user, policies) in [("reader", "sso-dir-reader"), ("plain", "default")] {
        let (s, r) = server
            .write(
                &format!("v1/auth/userpass/users/{user}"),
                body(json!({ "password": "hunter22XX!", "token_policies": policies })),
                Some(&root),
            )
            .unwrap();
        assert!((200..300).contains(&s), "user {user}: {s} {r:?}");
    }
    let login = |user: &str| -> String {
        let (s, r) = server
            .write(&format!("v1/auth/userpass/login/{user}"), body(json!({ "password": "hunter22XX!" })), None)
            .unwrap();
        assert_eq!(s, 200, "login {user}: {r:?}");
        r["auth"]["client_token"].as_str().unwrap().to_string()
    };
    let plain = login("plain");
    let reader = login("reader");

    let (s, r) = server.read("v2/sys/sso/users", Some(&plain)).unwrap();
    assert_eq!(s, 403, "no grant, no directory: {r:?}");
    let (s, r) = server.read("v2/sys/sso/users", Some(&reader)).unwrap();
    assert_eq!(s, 200, "{r:?}");
    assert_eq!(data(&r)["keys"], json!(["oidc/ssobob"]));
    let (s, r) =
        server.write("v2/sys/sso/users/oidc/ssobob", body(json!({ "email": "x@example.com" })), Some(&reader)).unwrap();
    assert_eq!(s, 403, "read grant does not cover edits: {r:?}");
    let (s, r) = server.delete("v2/sys/sso/users/oidc/ssobob", None, Some(&reader)).unwrap();
    assert_eq!(s, 403, "read grant does not cover removal: {r:?}");
    // T571: assigning policies is the same `update` as the e-mail edit.
    let (s, r) = server
        .write("v2/sys/sso/users/oidc/ssobob", body(json!({ "policies": ["sso-dir-reader"] })), Some(&reader))
        .unwrap();
    assert_eq!(s, 403, "read grant does not cover assigning policies: {r:?}");
    let (_, r) = server.read("v2/sys/sso/users/oidc/ssobob", Some(&root)).unwrap();
    assert_eq!(data(&r)["policies"], json!([]), "the refused write changed nothing: {r:?}");

    // Regression: the SSO record is passwordless and lives outside the
    // userpass mount, so no password authenticates `ssobob` there. (A
    // rejected userpass login may answer 200 with an `error` body; the
    // property is that no token is issued.)
    for password in ["hunter22XX!", "", "ssobob@example.com"] {
        let (_, r) =
            server.write("v1/auth/userpass/login/ssobob", body(json!({ "password": password })), None).unwrap();
        let token = r.get("auth").and_then(|a| a.get("client_token")).and_then(Value::as_str).unwrap_or("");
        assert!(token.is_empty(), "userpass login as an SSO principal must not issue a token: {r:?}");
    }
    let (_, r) = server.list("v1/auth/userpass/users", Some(&root)).unwrap();
    let keys = data(&r)["keys"].as_array().cloned().unwrap_or_default();
    assert!(!keys.contains(&json!("ssobob")), "the SSO record is not a userpass user: {r:?}");
}

/// T571: `policies` on the same write as `email` — normalized, validated
/// before anything is written, shown on read and list, and refused for
/// `root` and malformed input.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn test_sso_user_policy_assignment_route() {
    let mut server = TestHttpServer::new("test_sso_user_policy_assignment_route", true).await;
    let root = server.root_token.clone();
    server.token = root.clone();
    server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();
    seed(&server, "oidc/", "alice", Some("alice@idp.example")).await;
    let one = "v2/sys/sso/users/oidc/alice";

    let (s, r) =
        server.write(one, body(json!({ "policies": ["Ops-Extra", "kv.read", "ops-extra"] })), Some(&root)).unwrap();
    assert_eq!(s, 200, "{r:?}");
    assert_eq!(data(&r)["policies"], json!(["kv.read", "ops-extra"]));
    assert_eq!(data(&r)["email"], json!("alice@idp.example"), "a policies-only write leaves the e-mail alone");
    assert_eq!(data(&r)["email_source"], json!("idp"));

    // Comma-separated form, and e-mail plus policies in one write.
    let (s, r) = server
        .write(one, body(json!({ "policies": "dev, kv.read", "email": "alice@corp.example" })), Some(&root))
        .unwrap();
    assert_eq!(s, 200, "{r:?}");
    assert_eq!(data(&r)["policies"], json!(["dev", "kv.read"]));
    assert_eq!(data(&r)["email_source"], json!("admin"));

    // Malformed or forbidden input: 400, and nothing is written — not even a
    // valid e-mail sent alongside.
    for bad in [
        json!({ "policies": ["root"] }),
        json!({ "policies": ["ok", "ROOT"] }),
        json!({ "policies": [""] }),
        json!({ "policies": "ok,,dev" }),
        json!({ "policies": ["has space"] }),
        json!({ "policies": ["ns/child"] }),
        json!({ "policies": [1] }),
        json!({ "policies": { "a": "b" } }),
        json!({ "policies": ["x".repeat(129)] }),
        json!({ "policies": (0..65).map(|i| format!("p{i}")).collect::<Vec<_>>() }),
        json!({ "policies": ["root"], "email": "changed@corp.example" }),
        json!({ "policies": ["ops"], "email": "not-an-address" }),
        json!({ "email": 5 }),
        json!({}),
    ] {
        let (s, r) = server.write(one, body(bad.clone()), Some(&root)).unwrap();
        assert_eq!(s, 400, "{bad} must be refused: {r:?}");
    }
    let (s, r) = server.read(one, Some(&root)).unwrap();
    assert_eq!(s, 200, "{r:?}");
    assert_eq!(data(&r)["policies"], json!(["dev", "kv.read"]), "unchanged by the refused writes");
    assert_eq!(data(&r)["email"], json!("alice@corp.example"));

    let (_, r) = server.read("v2/sys/sso/users", Some(&root)).unwrap();
    assert_eq!(data(&r)["records"][0]["policies"], json!(["dev", "kv.read"]));

    // Only principals that have logged in.
    let (s, r) =
        server.write("v2/sys/sso/users/oidc/nobody", body(json!({ "policies": ["dev"] })), Some(&root)).unwrap();
    assert_eq!(s, 404, "{r:?}");

    // `[]` clears.
    let (s, r) = server.write(one, body(json!({ "policies": [] })), Some(&root)).unwrap();
    assert_eq!(s, 200, "{r:?}");
    assert_eq!(data(&r)["policies"], json!([]));
}

/// What an OIDC/SAML token carries in `auth`, as the callback builds it.
fn sso_auth(role: &str, username: &str, mount: &str, policies: &[&str]) -> Auth {
    let mut auth = Auth::default();
    auth.policies = policies.iter().map(|p| p.to_string()).collect();
    auth.metadata = HashMap::from([
        ("role".to_string(), role.to_string()),
        ("username".to_string(), username.to_string()),
        ("mount_path".to_string(), mount.to_string()),
    ]);
    auth
}

/// Drive the backend's renew handler the way the expiration manager does.
#[maybe_async::maybe_async]
async fn renew(server: &TestHttpServer, path: &str, auth: Auth) -> Result<Vec<String>, String> {
    let mut req = Request::new_renew_auth_request(path, Some(auth), None);
    match server.core.router.handle_request(&mut req).await {
        Ok(Some(resp)) => Ok(resp.auth.map(|a| a.policies).unwrap_or_default()),
        Ok(None) => Err("no response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// T571: the OIDC and SAML backends issue `role ∪ assigned` and renew a
/// token only while its policies still equal that — so a token minted before
/// an assignment change keeps its policies until it expires, but is not
/// renewed past the change.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn test_sso_assigned_policies_reach_login_and_gate_renewal() {
    let mut server = TestHttpServer::new("test_sso_assigned_policies_renewal", true).await;
    let root = server.root_token.clone();
    server.token = root.clone();
    server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

    for kind in ["oidc", "saml"] {
        let (s, r) = server.write(&format!("v1/sys/auth/{kind}"), body(json!({ "type": kind })), Some(&root)).unwrap();
        assert!((200..300).contains(&s), "mount {kind}: {s} {r:?}");
        let (s, r) = server
            .write(&format!("v1/auth/{kind}/role/dev"), body(json!({ "policies": "default,dev" })), Some(&root))
            .unwrap();
        assert!((200..300).contains(&s), "{kind} role: {s} {r:?}");
    }
    seed(&server, "oidc/", "alice", None).await;
    seed(&server, "saml/", "bob", None).await;

    let role: Vec<String> = vec!["default".into(), "dev".into()];
    for (kind, user) in [("oidc", "alice"), ("saml", "bob")] {
        let mount = format!("{kind}/");
        let path = format!("auth/{kind}/callback");

        // No assignment: the role's policies, and a role-only token renews.
        let login = sso_token_policies(server.core.as_ref(), &mount, user, &role, "").await.unwrap();
        assert_eq!(login, role, "{kind}");
        let before: Vec<&str> = vec!["default", "dev"];
        let renewed = renew(&server, &path, sso_auth("dev", user, &mount, &before)).await;
        assert_eq!(renewed.unwrap(), role, "{kind}: an unassigned principal renews as before");

        // Assign: the login half issues role ∪ assigned, and that token renews.
        let (s, r) = server
            .write(&format!("v2/sys/sso/users/{kind}/{user}"), body(json!({ "policies": ["ops-extra"] })), Some(&root))
            .unwrap();
        assert_eq!(s, 200, "{r:?}");
        let login = sso_token_policies(server.core.as_ref(), &mount, user, &role, "").await.unwrap();
        assert_eq!(login, vec!["default", "dev", "ops-extra"], "{kind}");
        let minted: Vec<&str> = login.iter().map(String::as_str).collect();
        let renewed = renew(&server, &path, sso_auth("dev", user, &mount, &minted)).await;
        assert_eq!(renewed.unwrap(), login, "{kind}: a token with the assigned policies renews");

        // The token minted before the assignment is not renewed past it.
        let err = renew(&server, &path, sso_auth("dev", user, &mount, &before)).await.unwrap_err();
        assert!(err.contains("assigned policies changed"), "{kind}: {err}");

        // Another principal's assignment never leaks: same mount, other name.
        let other = renew(&server, &path, sso_auth("dev", "someone-else", &mount, &before)).await;
        assert_eq!(other.unwrap(), role, "{kind}");
        // A token claiming extras its principal lacks is not renewed.
        let forged = renew(&server, &path, sso_auth("dev", "someone-else", &mount, &minted)).await;
        assert!(forged.is_err(), "{kind}: {forged:?}");

        // Revoking the assignment (or removing the record) stops renewal of
        // the token that carried it.
        let (s, r) = server.delete(&format!("v2/sys/sso/users/{kind}/{user}"), None, Some(&root)).unwrap();
        assert!((200..300).contains(&s), "{r:?}");
        let err = renew(&server, &path, sso_auth("dev", user, &mount, &minted)).await.unwrap_err();
        assert!(err.contains("assigned policies changed"), "{kind}: {err}");
    }
}

/// T602: an identity group lists an SSO principal as `sso:<mount>:<name>` and
/// its policies reach the token; a group naming the bare username (a userpass
/// member) never does, and the member form is bound to the mount.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn test_sso_identity_group_policies_reach_the_token() {
    let mut server = TestHttpServer::new("test_sso_identity_group_policies", true).await;
    let root = server.root_token.clone();
    server.token = root.clone();
    server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

    let (s, r) = server.write("v1/sys/auth/oidc", body(json!({ "type": "oidc" })), Some(&root)).unwrap();
    assert!((200..300).contains(&s), "{s} {r:?}");
    for (name, members, policy) in [
        ("sso-grp", "sso:oidc/:alice", "grp-pol"),
        ("bare-grp", "alice", "bare-pol"),
        ("other-mount", "sso:saml/:alice", "saml-pol"),
    ] {
        let (s, r) = server
            .write(
                &format!("v1/identity/group/user/{name}"),
                body(json!({ "members": members, "policies": policy })),
                Some(&root),
            )
            .unwrap();
        assert!((200..300).contains(&s), "group {name}: {s} {r:?}");
    }

    let role: Vec<String> = vec!["default".into()];
    let core = server.core.as_ref();
    let alice = sso_token_policies(core, "oidc/", "alice", &role, "").await.unwrap();
    assert_eq!(alice, vec!["default", "grp-pol"]);
    let bob = sso_token_policies(core, "oidc/", "bob", &role, "").await.unwrap();
    assert_eq!(bob, role);
}

/// T590: the second-factor fields on the admin route — validated, applied,
/// and read back without anything secret.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn test_sso_user_mfa_fields_on_the_admin_route() {
    let mut server = TestHttpServer::new("test_sso_user_mfa_fields_on_the_admin_route", true).await;
    let root = server.root_token.clone();
    server.token = root.clone();
    server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();
    seed(&server, "oidc/", "dora", None).await;
    let one = "v2/sys/sso/users/oidc/dora";

    for bad in [
        json!({ "totp_mount": "totp" }),
        json!({ "totp_key": "k" }),
        json!({ "totp_mount": "../x", "totp_key": "k" }),
        json!({ "mfa_required": "yes" }),
        json!({ "revoke_fido2": ["nope"] }),
    ] {
        let (s, r) = server.write(one, body(bad.clone()), Some(&root)).unwrap();
        assert_eq!(s, 400, "{bad}: {r:?}");
    }
    let (_, r) = server.read(one, Some(&root)).unwrap();
    assert_eq!(data(&r)["mfa_required"], json!(false), "refused writes changed nothing: {r:?}");

    let (s, r) = server
        .write(one, body(json!({ "mfa_required": true, "totp_mount": "totp", "totp_key": "dora-key" })), Some(&root))
        .unwrap();
    assert_eq!(s, 200, "{r:?}");
    let d = data(&r);
    assert_eq!(d["mfa_required"], json!(true));
    assert_eq!(d["totp_mount"], json!("totp/"));
    assert_eq!(d["totp_key"], json!("dora-key"));
    assert_eq!(d["fido2_credentials"], json!([]));

    // A key enrolled through a login is listed by id and label only.
    let store = SsoUserStore::from_core(server.core.as_ref()).unwrap();
    store
        .apply_edit("oidc/", "dora", &SsoUserEdit { totp: Some(Default::default()), ..Default::default() })
        .await
        .unwrap();
    let key = SsoFido2Credential {
        id: "Y3JlZC1pZA".into(),
        label: "desk key".into(),
        created: "2026-12-01T00:00:00+00:00".into(),
        last_used: String::new(),
        passkey: json!({ "cred_id": "Y3JlZC1pZA", "cose_pub_key": "SECRET-COSE", "sign_count": 42, "created_at": 1 }),
    };
    assert!(store.enroll_first_fido2_credential("oidc/", "dora", key).await.unwrap());
    for path in [one, "v2/sys/sso/users"] {
        let (s, r) = server.read(path, Some(&root)).unwrap();
        assert_eq!(s, 200, "{r:?}");
        let text = r.to_string();
        for leaked in ["SECRET-COSE", "sign_count", "passkey", "totp_used", "cose_pub_key"] {
            assert!(!text.contains(leaked), "{path} leaks {leaked}: {text}");
        }
    }
    let (_, r) = server.read(one, Some(&root)).unwrap();
    assert_eq!(data(&r)["fido2_credentials"][0]["id"], json!("Y3JlZC1pZA"));
    assert_eq!(data(&r)["fido2_credentials"][0]["label"], json!("desk key"));

    let (s, r) = server.write(one, body(json!({ "revoke_fido2": ["Y3JlZC1pZA"] })), Some(&root)).unwrap();
    assert_eq!(s, 200, "{r:?}");
    assert_eq!(data(&r)["fido2_credentials"], json!([]));
    assert_eq!(data(&r)["mfa_required"], json!(true), "revoking a key leaves the requirement on");
}

/// T590: a login parked for its second factor, released through the real
/// router by a TOTP code from a real TOTP engine; the parked id is never a
/// vault token, is single use, and the token it yields renews.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn test_sso_mfa_totp_login_end_to_end() {
    let mut server = TestHttpServer::new("test_sso_mfa_totp_login_end_to_end", true).await;
    let root = server.root_token.clone();
    server.token = root.clone();
    server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

    for (path, payload) in [
        ("v1/sys/auth/oidc", json!({ "type": "oidc" })),
        ("v1/sys/mounts/totp", json!({ "type": "totp" })),
        ("v1/totp/keys/carol-key", json!({ "generate": true, "issuer": "BV", "account_name": "carol" })),
        ("v1/auth/oidc/role/staff", json!({ "policies": "default" })),
    ] {
        let (s, r) = server.write(path, body(payload), Some(&root)).unwrap();
        assert!((200..300).contains(&s), "{path}: {s} {r:?}");
    }
    seed(&server, "oidc/", "carol", None).await;
    let (s, r) = server
        .write(
            "v2/sys/sso/users/oidc/carol",
            body(json!({ "mfa_required": true, "totp_mount": "totp", "totp_key": "carol-key" })),
            Some(&root),
        )
        .unwrap();
    assert_eq!(s, 200, "{r:?}");

    // What the OIDC callback does once the IdP login is decided.
    let mut req = Request::new("auth/oidc/callback");
    let view = server.core.router.matching_view("auth/oidc/").unwrap().expect("the oidc mount's view");
    req.storage = Some(view as std::sync::Arc<dyn crate::storage::Storage>);
    let mut auth = sso_auth("staff", "carol", "oidc/", &["default"]);
    auth.display_name = "carol".into();
    let login = SsoLogin::new("oidc/", "oidc", "carol", "staff", "sub-1", None);
    let parked =
        bv_auth_sso_mfa::hold_or_issue(server.core.as_ref(), &req, "oidc/", "carol", login, auth).await.unwrap();
    assert!(parked.auth.is_none(), "no token before the second factor");
    let d = parked.data.unwrap();
    assert_eq!(d["factors"], json!(["totp"]));
    let mfa_token = d["mfa_token"].as_str().unwrap().to_string();

    // The parked id is not a vault token.
    let (s, r) = server.read("v1/auth/token/lookup-self", Some(&mfa_token)).unwrap();
    assert!(s == 403 || s == 400, "an mfa_token must not authenticate: {s} {r:?}");

    // The factor path needs no token; a wrong code is refused.
    let factor = "v2/auth/oidc/v2/mfa/totp";
    let (s, r) = server.write(factor, body(json!({ "mfa_token": mfa_token, "code": "abcdef" })), Some("")).unwrap();
    assert_eq!(s, 400, "{r:?}");
    assert!(r.to_string().contains("invalid TOTP code"), "{r:?}");

    let (s, r) = server.read("v1/totp/code/carol-key", Some(&root)).unwrap();
    assert_eq!(s, 200, "{r:?}");
    let code = data(&r)["code"].as_str().unwrap().to_string();
    let (s, r) = server.write(factor, body(json!({ "mfa_token": mfa_token, "code": code })), Some("")).unwrap();
    assert_eq!(s, 200, "{r:?}");
    let token = r["auth"]["client_token"].as_str().unwrap().to_string();
    assert!(!token.is_empty());

    let (s, r) = server.read("v1/auth/token/lookup-self", Some(&token)).unwrap();
    assert_eq!(s, 200, "{r:?}");
    assert_eq!(data(&r)["display_name"], json!("oidc-carol"));
    assert_eq!(data(&r)["meta"]["role"], json!("staff"));

    // Single use: the same id and code cannot mint a second token.
    let (s, r) = server.write(factor, body(json!({ "mfa_token": mfa_token, "code": code })), Some("")).unwrap();
    assert_eq!(s, 400, "{r:?}");

    // The token renews through the OIDC backend like a callback's would.
    let (s, r) =
        server.write(&format!("v1/auth/token/renew/{token}"), body(json!({ "increment": 60 })), Some(&root)).unwrap();
    assert_eq!(s, 200, "renewal of an MFA-issued token: {r:?}");

    // The directory counts the completed login, not the parked one twice.
    let rec = SsoUserStore::from_core(server.core.as_ref()).unwrap().get("oidc/", "carol").await.unwrap().unwrap();
    assert_eq!(rec.login_count, 2, "seed + the completed MFA login");
}

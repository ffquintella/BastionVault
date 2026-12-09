//! The `share` and `unsharable` policy capabilities (T588): who may create and
//! manage the shares of a KV secret, through real tokens and the share API.

use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};

use super::{
    kernel_policy_deny::{write, write_policy},
    kv_secret_keys::{is_denied, login, send},
};
use crate::{
    core::Core,
    errors::RvError,
    logical::{Operation, Response},
    test_utils::new_unseal_test_bastion_vault,
};

const SHARER: &str =
    r#"path "identity/sharing/by-target/*" { capabilities = ["create", "update", "read", "list", "delete"] }"#;

type Reply = Result<Option<Response>, RvError>;

async fn vault(name: &str) -> (crate::BastionVault, Arc<Core>, String) {
    let (bvault, core, root) = new_unseal_test_bastion_vault(name).await;
    write(&core, &root, "sys/auth/pass", json!({ "type": "userpass" })).await;
    write_policy(&core, &root, "sharer", SHARER).await;
    (bvault, core, root)
}

/// The share API route for `grantee` on the KV secret `target` (`<mount>/<name>`).
fn share_route(target: &str, grantee: &str) -> String {
    format!("identity/sharing/by-target/kv-secret/{}/{grantee}", URL_SAFE_NO_PAD.encode(target))
}

async fn grant(core: &Arc<Core>, token: &str, target: &str, grantee: &str, caps: &[&str]) -> Reply {
    let body = json!({ "grantee_kind": "entity", "capabilities": caps });
    send(core, token, 1, Operation::Write, &share_route(target, grantee), None, body).await
}

async fn revoke(core: &Arc<Core>, token: &str, target: &str, grantee: &str) -> Reply {
    send(core, token, 1, Operation::Delete, &share_route(target, grantee), None, json!({})).await
}

async fn list(core: &Arc<Core>, token: &str, target: &str) -> Reply {
    let route = format!("identity/sharing/by-target/kv-secret/{}", URL_SAFE_NO_PAD.encode(target));
    send(core, token, 1, Operation::List, &route, None, json!({})).await
}

async fn read(core: &Arc<Core>, token: &str, name: &str) -> Reply {
    send(core, token, 1, Operation::Read, &format!("secret/data/{name}"), None, json!({})).await
}

async fn put_secret(core: &Arc<Core>, token: &str, name: &str) {
    let path = format!("secret/data/{name}");
    let r = send(core, token, 1, Operation::Write, &path, None, json!({ "data": { "v": 1 } })).await;
    ok(r, &format!("write {name}"));
}

fn ok(r: Reply, what: &str) -> Option<Response> {
    r.unwrap_or_else(|e| panic!("{what}: expected success, got {e:?}"))
}

/// A 403 whose message carries every one of `words`.
fn refused(r: Reply, what: &str, words: &[&str]) {
    assert!(is_denied(&r), "{what}: expected 403, got {r:?}");
    if let Err(RvError::ErrResponseStatus(_, message)) = &r {
        for word in words {
            assert!(message.contains(word), "{what}: {message:?} does not say {word:?}");
        }
    }
}

/// A non-owner may share only with `share` on the secret's own path, only
/// what it holds there, and never a sibling; `share` alone reads nothing.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn a_non_owner_shares_only_with_share_and_only_what_it_holds() {
    let (_bvault, core, root) = vault("share_capability_delegate").await;
    write_policy(&core, &root, "delegate", r#"path "secret/data/team/*" { capabilities = ["read", "share"] }"#).await;
    write_policy(&core, &root, "share-only", r#"path "secret/data/team/*" { capabilities = ["share"] }"#).await;
    let (alice, _) = login(&core, &root, "alice", "secret-author,default,sharer").await;
    let (dan, _) = login(&core, &root, "dan", "default,sharer,delegate").await;
    let (eve, _) = login(&core, &root, "eve", "default,sharer").await;
    let (sid, _) = login(&core, &root, "sid", "default,sharer,share-only").await;
    let (carol, carol_id) = login(&core, &root, "carol", "default").await;
    put_secret(&core, &alice, "team/db").await;
    put_secret(&core, &alice, "other/x").await;

    refused(grant(&core, &eve, "secret/team/db", &carol_id, &["read"]).await, "eve, no share", &["`share`"]);
    assert!(is_denied(&read(&core, &carol, "team/db").await), "carol before any share");

    ok(grant(&core, &dan, "secret/team/db", &carol_id, &["read"]).await, "dan delegates read");
    ok(read(&core, &carol, "team/db").await, "carol reads through dan's share");
    let listed = ok(list(&core, &dan, "secret/team/db").await, "dan lists the target's shares");
    let entries = listed.and_then(|r| r.data).and_then(|d| d.get("entries").cloned()).unwrap_or(Value::Null);
    assert_eq!(entries.as_array().map(Vec::len), Some(1), "{entries}");

    let escalation = grant(&core, &dan, "secret/team/db", &carol_id, &["read", "update"]).await;
    refused(escalation, "dan grants update he lacks", &["not held", "update"]);
    refused(grant(&core, &dan, "secret/other/x", &carol_id, &["read"]).await, "dan on a sibling", &["`share`"]);

    assert!(is_denied(&read(&core, &sid, "team/db").await), "share alone does not read");
    refused(grant(&core, &sid, "secret/team/db", &carol_id, &["read"]).await, "sid holds no read", &["not held"]);

    // The owner is unbounded, as before.
    ok(grant(&core, &alice, "secret/team/db", &carol_id, &["read", "update"]).await, "alice grants update");
    ok(revoke(&core, &dan, "secret/team/db", &carol_id).await, "dan revokes");
    assert!(is_denied(&read(&core, &carol, "team/db").await), "carol after the revoke");
}

/// `unsharable` refuses a new or changed share from the owner and from a
/// `share` holder, explicitly; existing shares keep working and can still be
/// listed and revoked; root is not bound.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn unsharable_refuses_new_shares_and_keeps_existing_ones() {
    let (_bvault, core, root) = vault("share_capability_unsharable").await;
    write_policy(&core, &root, "lock", r#"path "secret/data/hr/*" { capabilities = ["unsharable"] }"#).await;
    write_policy(&core, &root, "hr-delegate", r#"path "secret/data/hr/*" { capabilities = ["read", "share"] }"#).await;
    let (alice, _) = login(&core, &root, "alice", "secret-author,default,sharer").await;
    let (carol, carol_id) = login(&core, &root, "carol", "default").await;
    let (_, dave_id) = login(&core, &root, "dave", "default").await;
    put_secret(&core, &alice, "hr/pay").await;
    ok(grant(&core, &alice, "secret/hr/pay", &carol_id, &["read"]).await, "a share made before the lock");

    // Alice's next session carries the lock.
    let (alice, _) = login(&core, &root, "alice", "secret-author,default,sharer,lock").await;
    let words = ["unsharable", "secret/data/hr/pay"];
    refused(grant(&core, &alice, "secret/hr/pay", &dave_id, &["read"]).await, "owner, new share", &words);
    refused(grant(&core, &alice, "secret/hr/pay", &carol_id, &["read", "update"]).await, "owner, change", &words);
    ok(read(&core, &alice, "hr/pay").await, "the lock takes nothing but sharing from the owner");

    // A `share` holder under the same lock: `unsharable` wins over `share`.
    let (dora, _) = login(&core, &root, "dora", "default,sharer,hr-delegate,lock").await;
    refused(grant(&core, &dora, "secret/hr/pay", &dave_id, &["read"]).await, "share + unsharable", &words);
    let (hal, _) = login(&core, &root, "hal", "default,sharer,hr-delegate").await;
    ok(grant(&core, &hal, "secret/hr/pay", &dave_id, &["read"]).await, "the same delegate without the lock");

    // The existing share still works, and the owner can still clean up.
    ok(read(&core, &carol, "hr/pay").await, "carol keeps her existing share");
    let listed = ok(list(&core, &alice, "secret/hr/pay").await, "owner lists under the lock");
    let entries = listed.and_then(|r| r.data).and_then(|d| d.get("entries").cloned()).unwrap_or(Value::Null);
    assert_eq!(entries.as_array().map(Vec::len), Some(2), "{entries}");
    ok(revoke(&core, &alice, "secret/hr/pay", &carol_id).await, "owner revokes under the lock");
    assert!(is_denied(&read(&core, &carol, "hr/pay").await), "carol after the revoke");

    // Root is bound by nothing, as with `deny`.
    ok(grant(&core, &root, "secret/hr/pay", &carol_id, &["read"]).await, "root shares under the lock");
}

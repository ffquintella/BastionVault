//! The `share` policy capability (T588): who may create and manage the shares
//! of a KV secret, through real tokens and the share API; and the retired
//! `unsharable` (T591): stored policies still load, new writes are refused.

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

async fn read_secret(core: &Arc<Core>, token: &str, name: &str) -> Reply {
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
    assert!(is_denied(&read_secret(&core, &carol, "team/db").await), "carol before any share");

    ok(grant(&core, &dan, "secret/team/db", &carol_id, &["read"]).await, "dan delegates read");
    ok(read_secret(&core, &carol, "team/db").await, "carol reads through dan's share");
    let listed = ok(list(&core, &dan, "secret/team/db").await, "dan lists the target's shares");
    let entries = listed.and_then(|r| r.data).and_then(|d| d.get("entries").cloned()).unwrap_or(Value::Null);
    assert_eq!(entries.as_array().map(Vec::len), Some(1), "{entries}");

    let escalation = grant(&core, &dan, "secret/team/db", &carol_id, &["read", "update"]).await;
    refused(escalation, "dan grants update he lacks", &["not held", "update"]);
    refused(grant(&core, &dan, "secret/other/x", &carol_id, &["read"]).await, "dan on a sibling", &["`share`"]);

    assert!(is_denied(&read_secret(&core, &sid, "team/db").await), "share alone does not read");
    refused(grant(&core, &sid, "secret/team/db", &carol_id, &["read"]).await, "sid holds no read", &["not held"]);

    // The owner is unbounded, as before.
    ok(grant(&core, &alice, "secret/team/db", &carol_id, &["read", "update"]).await, "alice grants update");
    ok(revoke(&core, &dan, "secret/team/db", &carol_id).await, "dan revokes");
    assert!(is_denied(&read_secret(&core, &carol, "team/db").await), "carol after the revoke");
}

/// Regression (T591): a policy 0.53.0 stored with `unsharable` still loads,
/// grants exactly what it did otherwise and refuses nothing (the owner and a
/// `share` holder under it share as without it), its read carries a
/// deprecation warning, and writing a policy that names it is refused with a
/// 400 pointing at sharing rules.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn a_stored_unsharable_has_no_effect_and_new_writes_are_refused() {
    use std::str::FromStr;

    use crate::modules::policy::{Policy, PolicyModule};

    let (_bvault, core, root) = vault("share_capability_unsharable").await;
    let lock = r#"path "secret/data/hr/*" { capabilities = ["unsharable"] }"#;
    let delegate = r#"path "secret/data/hr/*" { capabilities = ["read", "share", "unsharable"] }"#;
    for (name, hcl) in [("lock", lock), ("hr-delegate", delegate)] {
        let r = send(
            &core,
            &root,
            1,
            Operation::Write,
            &format!("sys/policies/acl/{name}"),
            None,
            json!({ "policy": hcl }),
        )
        .await;
        match r {
            Err(RvError::ErrResponseStatus(400, m)) => {
                assert!(m.contains("unsharable") && m.contains("sharing rules"), "{m}")
            }
            other => panic!("{name}: expected 400, got {other:?}"),
        }
        // As 0.53.0 stored it.
        let store = core.module_manager().get_module::<PolicyModule>("policy").unwrap().policy_store.load_full();
        let mut stored = Policy::from_str(hcl).unwrap();
        stored.name = name.to_string();
        store.set_policy(stored).await.unwrap();
    }
    let read = ok(send(&core, &root, 1, Operation::Read, "sys/policies/acl/lock", None, json!({})).await, "read lock");
    let read = read.expect("a response");
    assert!(read.warnings.iter().any(|w| w.contains("unsharable") && w.contains("no effect")), "{:?}", read.warnings);
    assert_eq!(read.data.as_ref().and_then(|d| d.get("policy")).and_then(Value::as_str), Some(lock), "kept as written");

    let (alice, _) = login(&core, &root, "alice", "secret-author,default,sharer,lock").await;
    let (carol, carol_id) = login(&core, &root, "carol", "default").await;
    let (_, dave_id) = login(&core, &root, "dave", "default").await;
    put_secret(&core, &alice, "hr/pay").await;
    ok(grant(&core, &alice, "secret/hr/pay", &carol_id, &["read"]).await, "the owner under the old lock");
    ok(read_secret(&core, &carol, "hr/pay").await, "carol reads the share");
    let (dora, _) = login(&core, &root, "dora", "default,sharer,hr-delegate,lock").await;
    ok(grant(&core, &dora, "secret/hr/pay", &dave_id, &["read"]).await, "a share holder under the old lock");
    ok(read_secret(&core, &dora, "hr/pay").await, "the old rule's read still holds");
}

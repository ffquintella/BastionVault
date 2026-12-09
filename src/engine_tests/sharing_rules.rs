//! Sharing rules and item locks (T591, features/sharing-rules.md) end to end:
//! through real tokens, the share API, `sys/sharing-rules` and the lock route.

use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};

use super::{
    kernel_policy_deny::{write, write_policy},
    kv_secret_keys::{is_denied, login, send, status},
};
use crate::{
    core::Core,
    errors::RvError,
    logical::{Operation, Response},
    modules::identity::{IdentityModule, ShareTargetKind},
    test_utils::new_unseal_test_bastion_vault,
};

const SHARER: &str = r#"path "identity/sharing/*" { capabilities = ["create", "update", "read", "list", "delete"] }"#;

type Reply = Result<Option<Response>, RvError>;

async fn vault(name: &str) -> (crate::BastionVault, Arc<Core>, String) {
    let (bvault, core, root) = new_unseal_test_bastion_vault(name).await;
    write(&core, &root, "sys/auth/pass", json!({ "type": "userpass" })).await;
    write_policy(&core, &root, "sharer", SHARER).await;
    write_policy(&core, &root, "admin", r#"path "secret/*" { capabilities = ["read", "list"] }"#).await;
    write_policy(&core, &root, "hr-delegate", r#"path "secret/data/hr/*" { capabilities = ["read", "share"] }"#).await;
    (bvault, core, root)
}

fn share_route(target: &str, grantee: &str) -> String {
    format!("identity/sharing/by-target/kv-secret/{}/{grantee}", URL_SAFE_NO_PAD.encode(target))
}

fn lock_route(target: &str) -> String {
    format!("identity/sharing/locks/kv-secret/{}", URL_SAFE_NO_PAD.encode(target))
}

async fn grant(core: &Arc<Core>, token: &str, target: &str, grantee: &str, body: Value) -> Reply {
    let mut body = body;
    body["grantee_kind"] = json!("entity");
    send(core, token, 1, Operation::Write, &share_route(target, grantee), None, body).await
}

async fn rule(core: &Arc<Core>, token: &str, name: &str, body: Value) -> Reply {
    send(core, token, 2, Operation::Write, &format!("sys/sharing-rules/{name}"), None, body).await
}

async fn put_secret(core: &Arc<Core>, token: &str, name: &str) {
    let path = format!("secret/data/{name}");
    let r = send(core, token, 1, Operation::Write, &path, None, json!({ "data": { "v": 1 } })).await;
    ok(r, &format!("write {name}"));
}

fn ok(r: Reply, what: &str) -> Option<Response> {
    r.unwrap_or_else(|e| panic!("{what}: expected success, got {e:?}"))
}

fn data(r: Option<Response>) -> Value {
    r.and_then(|r| r.data).map(Value::Object).unwrap_or(Value::Null)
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

/// A `deny` rule refuses every grant on the items it matches, whatever path
/// form it is written in: the owner's, a `share` holder's, an `admin`
/// token's and root's. Existing shares survive it and stay listable and
/// revocable; deleting the rule (break-glass, sudo) lifts it.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn a_deny_rule_binds_everyone_and_keeps_existing_shares() {
    let (_bvault, core, root) = vault("sharing_rules_deny").await;
    let (alice, _) = login(&core, &root, "alice", "secret-author,default,sharer").await;
    let (carol, carol_id) = login(&core, &root, "carol", "default").await;
    let (_, dave_id) = login(&core, &root, "dave", "default").await;
    let (dora, _) = login(&core, &root, "dora", "default,sharer,hr-delegate").await;
    let (adam, _) = login(&core, &root, "adam", "default,sharer,admin").await;
    put_secret(&core, &alice, "hr/pay").await;
    ok(grant(&core, &alice, "secret/hr/pay", &carol_id, json!({ "capabilities": ["read"] })).await, "pre-rule");

    // The short kv-v2 form matches the secret as `secret/data/...` would.
    ok(rule(&core, &root, "hr-closed", json!({ "path": "secret/hr/*", "share": "deny" })).await, "write rule");
    let read = json!({ "capabilities": ["read"] });
    let words = ["sharing rule hr-closed", "secret/hr/*"];
    refused(grant(&core, &alice, "secret/hr/pay", &dave_id, read.clone()).await, "owner", &words);
    refused(grant(&core, &dora, "secret/hr/pay", &dave_id, read.clone()).await, "share holder", &words);
    refused(grant(&core, &adam, "secret/hr/pay", &dave_id, read.clone()).await, "admin", &words);
    refused(grant(&core, &root, "secret/hr/pay", &dave_id, read.clone()).await, "root", &words);
    refused(
        grant(&core, &alice, "secret/hr/pay", &carol_id, json!({ "capabilities": ["read", "update"] })).await,
        "change",
        &words,
    );

    // The share made before the rule keeps working and can be cleaned up.
    ok(send(&core, &carol, 1, Operation::Read, "secret/data/hr/pay", None, json!({})).await, "carol keeps reading");
    let route = format!("identity/sharing/by-target/kv-secret/{}", URL_SAFE_NO_PAD.encode("secret/hr/pay"));
    let listed = data(ok(send(&core, &alice, 1, Operation::List, &route, None, json!({})).await, "owner lists"));
    assert_eq!(listed["entries"].as_array().map(Vec::len), Some(1), "{listed}");

    // An owner without sudo cannot touch the rule, even with `update` there.
    write_policy(
        &core,
        &root,
        "rule-editor",
        r#"path "sys/sharing-rules/*" { capabilities = ["create", "update", "read", "delete", "list"] }"#,
    )
    .await;
    let (edith, _) = login(&core, &root, "edith", "secret-author,default,sharer,rule-editor").await;
    // (The pipeline's refusal of a sudo-gated root path without `sudo`.)
    let no_sudo = |r: &Reply| is_denied(r) || matches!(r, Err(RvError::ErrString(m)) if m.contains("root path"));
    let by_owner = rule(&core, &edith, "hr-closed", json!({ "path": "secret/hr/*", "share": "allow" })).await;
    assert!(no_sudo(&by_owner), "a rule edit without sudo: {by_owner:?}");
    let delete = send(&core, &edith, 2, Operation::Delete, "sys/sharing-rules/hr-closed", None, json!({})).await;
    assert!(no_sudo(&delete), "a rule delete without sudo: {delete:?}");

    // An `allow` never overrides the `deny`.
    ok(rule(&core, &root, "hr-pay-open", json!({ "path": "secret/data/hr/pay", "share": "allow" })).await, "allow");
    refused(grant(&core, &alice, "secret/hr/pay", &dave_id, read.clone()).await, "allow vs deny", &["hr-closed"]);

    // Break-glass: a sudo holder deletes the rule; recorded in the share history.
    ok(send(&core, &root, 2, Operation::Delete, "sys/sharing-rules/hr-closed", None, json!({})).await, "delete");
    ok(grant(&core, &alice, "secret/hr/pay", &dave_id, read).await, "after the rule is gone");
    let history = core.module_manager().get_module::<IdentityModule>("identity").unwrap().share_store().unwrap();
    let ops: Vec<String> = history.list_all_history().await.unwrap().into_iter().map(|h| h.op).collect();
    assert!(ops.iter().any(|o| o == "rule-write") && ops.iter().any(|o| o == "rule-delete"), "{ops:?}");
}

/// `restrict` ceilings bind the grant: grantee, capabilities, expiry and
/// TTL, accumulated across rules; a rule is refused when malformed.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn restrict_rules_cap_grantee_capabilities_and_lifetime() {
    let (_bvault, core, root) = vault("sharing_rules_restrict").await;
    let (alice, _) = login(&core, &root, "alice", "secret-author,default,sharer").await;
    let (_, carol_id) = login(&core, &root, "carol", "default").await;
    let (_, dave_id) = login(&core, &root, "dave", "default").await;
    put_secret(&core, &alice, "prod/db").await;

    let bad = rule(&core, &root, "x", json!({ "path": "secret/*", "share": "restrict" })).await;
    assert_eq!(status(&bad), 400, "{bad:?}");
    let restrict = json!({
        "rule": format!(
            "sharing_rule \"prod\" {{\n  match {{\n    path = \"secret/data/prod/*\"\n  }}\n  share = \"restrict\"\n  \
             allowed_grantees = [\"entity:{carol_id}\"]\n  max_capabilities = [\"read\", \"list\"]\n  max_ttl = \"1h\"\n}}"
        )
    });
    let written = data(ok(rule(&core, &root, "prod", restrict).await, "restrict rule"));
    assert_eq!(written["require_expiry"], true, "{written}");

    let soon = (chrono::Utc::now() + chrono::Duration::minutes(30)).to_rfc3339();
    let late = (chrono::Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
    let r =
        grant(&core, &alice, "secret/prod/db", &dave_id, json!({ "capabilities": ["read"], "expires_at": soon })).await;
    refused(r, "dave is not listed", &["prod", "not with entity:"]);
    let r = grant(
        &core,
        &alice,
        "secret/prod/db",
        &carol_id,
        json!({ "capabilities": ["read", "update"], "expires_at": soon }),
    )
    .await;
    refused(r, "update over the ceiling", &["refused: update"]);
    refused(
        grant(&core, &alice, "secret/prod/db", &carol_id, json!({ "capabilities": ["read"] })).await,
        "no expiry",
        &["expiry"],
    );
    let r = grant(&core, &alice, "secret/prod/db", &carol_id, json!({ "capabilities": ["read"], "expires_at": late }))
        .await;
    refused(r, "past max_ttl", &["1h"]);
    let r = grant(
        &core,
        &alice,
        "secret/prod/db",
        &carol_id,
        json!({ "capabilities": ["read"], "expires_at": soon.clone() }),
    )
    .await;
    ok(r, "within every ceiling");

    // A second rule accumulates: the capability lists intersect.
    ok(
        rule(
            &core,
            &root,
            "list-only",
            json!({ "path": "secret/*", "share": "restrict", "max_capabilities": ["list"] }),
        )
        .await,
        "2nd",
    );
    let r = grant(
        &core,
        &alice,
        "secret/prod/db",
        &carol_id,
        json!({ "capabilities": ["read"], "expires_at": soon.clone() }),
    )
    .await;
    refused(r, "intersection", &["refused: read"]);
    ok(
        grant(&core, &alice, "secret/prod/db", &carol_id, json!({ "capabilities": ["list"], "expires_at": soon }))
            .await,
        "list",
    );

    // Listing returns the rules; a namespace rule must stay in its namespace.
    let listed = data(ok(send(&core, &root, 2, Operation::List, "sys/sharing-rules", None, json!({})).await, "list"));
    assert_eq!(listed["keys"], json!(["list-only", "prod"]), "{listed}");
}

/// A lock refuses every grant, root's included, until the owner or an
/// administrator clears it; a `share` holder may not lock; every change is
/// recorded; the route is v2 only and reports the sharing status.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn a_lock_makes_an_item_unsharable_for_everyone_until_cleared() {
    let (_bvault, core, root) = vault("sharing_rules_lock").await;
    let (alice, alice_id) = login(&core, &root, "alice", "secret-author,default,sharer").await;
    let (dora, _) = login(&core, &root, "dora", "default,sharer,hr-delegate").await;
    let (_, carol_id) = login(&core, &root, "carol", "default").await;
    put_secret(&core, &alice, "hr/pay").await;
    let route = lock_route("secret/hr/pay");

    let v1 = send(&core, &alice, 1, Operation::Write, &route, None, json!({})).await;
    assert_eq!(status(&v1), 400, "the lock route is v2 only: {v1:?}");
    let by_delegate = send(&core, &dora, 2, Operation::Write, &route, None, json!({})).await;
    refused(by_delegate, "a share holder cannot lock", &["owner or an administrator"]);

    let locked =
        data(ok(send(&core, &alice, 2, Operation::Write, &route, None, json!({ "reason": "audit" })).await, "lock"));
    assert_eq!((locked["locked"].as_bool(), locked["shareable"].as_str()), (Some(true), Some("no")), "{locked}");
    assert_eq!(locked["locked_by"], json!(alice_id));
    let read = json!({ "capabilities": ["read"] });
    for (who, token) in [("owner", &alice), ("share holder", &dora), ("root", &root)] {
        refused(grant(&core, token, "secret/hr/pay", &carol_id, read.clone()).await, who, &["locked", "audit"]);
    }
    let seen = data(ok(send(&core, &dora, 2, Operation::Read, &route, None, json!({})).await, "a share holder reads"));
    assert_eq!(seen["refused_by"]["kind"], "lock");

    let cleared = data(ok(send(&core, &alice, 2, Operation::Delete, &route, None, json!({})).await, "unlock"));
    assert_eq!(cleared["shareable"], "yes");
    ok(grant(&core, &alice, "secret/hr/pay", &carol_id, read).await, "after unlock");

    let store = core.module_manager().get_module::<IdentityModule>("identity").unwrap().share_store().unwrap();
    let ops: Vec<String> = store.list_all_history().await.unwrap().into_iter().map(|h| h.op).collect();
    assert!(ops.iter().any(|o| o == "lock") && ops.iter().any(|o| o == "unlock"), "{ops:?}");
    // Deleting the item clears its lock with its shares.
    store.set_lock(ShareTargetKind::KvSecret, "secret/hr/pay", &alice_id, "").await.unwrap();
    ok(send(&core, &alice, 1, Operation::Delete, "secret/metadata/hr/pay", None, json!({})).await, "delete secret");
    assert!(store.get_lock(ShareTargetKind::KvSecret, "secret/hr/pay").await.unwrap().is_none());
}

/// A rule written inside a namespace may only name that namespace's paths;
/// a child sees its parent's rules as inherited.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn namespace_rules_are_confined_and_inherited() {
    let (_bvault, core, root) = vault("sharing_rules_ns").await;
    write(&core, &root, "sys/namespaces/tenant", json!({})).await;
    ok(rule(&core, &root, "global", json!({ "path": "*", "share": "restrict", "require_expiry": true })).await, "root");
    let body = json!({ "path": "secret/*", "share": "deny" });
    let outside = send(&core, &root, 2, Operation::Write, "sys/sharing-rules/t", Some("tenant"), body).await;
    assert_eq!(status(&outside), 400, "{outside:?}");
    let body = json!({ "path": "tenant/secret/*", "share": "deny" });
    ok(send(&core, &root, 2, Operation::Write, "sys/sharing-rules/t", Some("tenant"), body).await, "inside");
    let listed = send(&core, &root, 2, Operation::List, "sys/sharing-rules", Some("tenant"), json!({})).await;
    let listed = data(ok(listed, "list in tenant"));
    assert_eq!(listed["keys"], json!(["t"]), "{listed}");
    assert_eq!(listed["inherited"][0]["name"], "global", "{listed}");
    let root_list =
        data(ok(send(&core, &root, 2, Operation::List, "sys/sharing-rules", None, json!({})).await, "root list"));
    assert_eq!(root_list["keys"], json!(["global"]), "{root_list}");
}

/// A grant on an asset group reaches its members, so a member's `deny` rule
/// or lock refuses it, naming the member; a group without one may be shared.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn an_asset_group_share_meets_its_members_rules_and_locks() {
    let (_bvault, core, root) = vault("sharing_rules_asset_group").await;
    let (_, carol_id) = login(&core, &root, "carol", "default").await;
    write(&core, &root, "resource-group/groups/club", json!({ "secrets": "secret/hr/pay" })).await;
    write(&core, &root, "resource-group/groups/open", json!({ "secrets": "secret/ok" })).await;
    ok(rule(&core, &root, "hr-closed", json!({ "path": "secret/data/hr/*", "share": "deny" })).await, "rule");
    let route =
        |group: &str| format!("identity/sharing/by-target/asset-group/{}/{carol_id}", URL_SAFE_NO_PAD.encode(group));
    let body = json!({ "grantee_kind": "entity", "capabilities": ["read"] });
    let r = send(&core, &root, 1, Operation::Write, &route("club"), None, body.clone()).await;
    refused(r, "a group holding a denied member", &["through its member secret secret/hr/pay", "hr-closed"]);
    ok(send(&core, &root, 1, Operation::Write, &route("open"), None, body.clone()).await, "a group without one");

    let store = core.module_manager().get_module::<IdentityModule>("identity").unwrap().share_store().unwrap();
    store.set_lock(ShareTargetKind::KvSecret, "secret/ok", "e-owner", "").await.unwrap();
    let r = send(&core, &root, 1, Operation::Write, &route("open"), None, body).await;
    refused(r, "a group holding a locked member", &["locked", "through its member secret secret/ok"]);
}

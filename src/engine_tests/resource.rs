//! Tests for the resource engine, which lives in `crates/bv-engine-resource`.
//!
//! Lifted out of the engine because they stand up a whole vault through
//! `crate::test_utils`; the engine's pure unit tests stayed with it.
//!
//! See roadmaps/workspace-decomposition.md § Phase 3.

mod brokered_enforcement_tests {
    use crate::test_utils::TestHttpServer;
    use serde_json::json;

    /// End-to-end proof of the brokered attach guard + the four-tier
    /// login-class lock:
    ///   - A resource whose type is pinned `brokered` rejects a static SSH
    ///     credential (private_key / password) with 409.
    ///   - A resource on the default (`shared-credential`) tier still
    ///     accepts a static credential.
    ///   - A per-resource attempt to weaken a locked global `brokered`
    ///     floor is refused with 403 `login_class_locked`.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_brokered_attach_guard_and_lock() {
        let mut server = TestHttpServer::new("test_brokered_attach_guard", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();

        // Pin the `database` resource type to brokered.
        let (st, _) = server
            .write(
                "ssh-broker/policy/type/database",
                json!({ "login_class": "brokered", "lock": true }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert!(st == 200 || st == 204, "type policy write status: {st}");

        // Create a database-typed resource and a web-typed one.
        for (name, ty) in [("db01", "database"), ("web01", "web")] {
            let (st, _) = server
                .write(
                    &format!("resources/resources/{name}"),
                    json!({ "name": name, "type": ty }).as_object().cloned(),
                    Some(&root),
                )
                .unwrap();
            assert!(st == 200 || st == 204, "resource {name} write status: {st}");
        }

        // The effective class for db01 resolves to brokered via the type tier.
        let (st, resp) = server
            .write(
                "ssh-broker/policy/effective",
                json!({ "resource_id": "db01", "resource_type": "database" }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert_eq!(st, 200, "effective resolve status: {st} {resp:?}");
        assert_eq!(resp["data"]["login_class"], json!("brokered"), "{resp:?}");

        // Attaching a static SSH credential to the brokered resource → 409.
        let (st, resp) = server
            .write(
                "resources/secrets/db01/sshkey",
                json!({ "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n" }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert_eq!(st, 409, "brokered attach must be refused: {resp:?}");

        // The same secret on a shared-credential resource succeeds.
        let (st, _) = server
            .write("resources/secrets/web01/sshkey", json!({ "password": "hunter2" }).as_object().cloned(), Some(&root))
            .unwrap();
        assert!(st == 200 || st == 204, "shared-credential attach status: {st}");

        // Lock the global tier at brokered, then try to relax it per-resource.
        let (st, _) = server
            .write(
                "ssh-broker/policy/global",
                json!({ "login_class_default": "brokered", "login_class_lock": true }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert!(st == 200 || st == 204, "global lock write status: {st}");
        let (st, resp) = server
            .write(
                "ssh-broker/policy/resource/db01",
                json!({ "login_class": "shared-credential" }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert_eq!(st, 403, "relaxing a locked tier must be refused: {resp:?}");
    }
}
mod connection_log_tests {
    use crate::test_utils::{new_unseal_test_bastion_vault, test_read_api, test_write_api};
    use serde_json::json;

    /// Every connection is recorded in the resource's history with the
    /// authenticated caller and a timestamp, for a resource of any type, and
    /// a client cannot choose the recorded user. An unknown resource is refused.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_connection_is_recorded_in_history() {
        let (_bvault, core, root) = new_unseal_test_bastion_vault("test_connection_is_recorded_in_history").await;
        let _ = test_write_api(
            &core,
            &root,
            "resources/resources/db01",
            true,
            json!({ "name": "db01", "type": "database" }).as_object().cloned(),
        )
        .await;

        for _ in 0..2 {
            let _ = test_write_api(
                &core,
                &root,
                "resources/resources/db01/connections",
                true,
                json!({ "profile_id": "p1", "protocol": "sql", "user": "mallory" }).as_object().cloned(),
            )
            .await;
        }

        let resp = test_read_api(&core, &root, "resources/resources/db01/history", true).await.unwrap().unwrap();
        let entries = resp.data.unwrap()["entries"].as_array().cloned().unwrap();
        let connects: Vec<_> = entries.iter().filter(|e| e["op"] == json!("connect")).collect();
        assert_eq!(connects.len(), 2, "{entries:?}");
        for c in connects {
            assert_eq!(c["protocol"], json!("sql"));
            assert_eq!(c["profile"], json!("p1"));
            assert_ne!(c["user"], json!("mallory"), "the user comes from the token: {c:?}");
            assert!(c["ts"].as_str().is_some_and(|t| !t.is_empty()));
        }

        let _ =
            test_write_api(&core, &root, "resources/resources/nope/connections", false, json!({}).as_object().cloned())
                .await;
    }
}

mod rename_tests {
    use crate::test_utils::{new_unseal_test_bastion_vault, test_read_api, test_write_api};
    use serde_json::json;

    /// End-to-end proof that a rename moves the resource's identity and all
    /// data reachable through the logical API: metadata, secret (+version),
    /// change history, asset-group membership, and attached files. Shares
    /// and ownership are covered by store-level tests in the identity module.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_resource_rename_migrates_everything() {
        let (_bvault, core, root) = new_unseal_test_bastion_vault("test_resource_rename_migrates_everything").await;

        // Metadata.
        let _ = test_write_api(
            &core,
            &root,
            "resources/resources/old01",
            true,
            json!({ "name": "old01", "type": "server", "hostname": "h.example" }).as_object().cloned(),
        )
        .await;

        // Secret (creates secret/, smeta/, sver/ entries).
        let _ = test_write_api(
            &core,
            &root,
            "resources/secrets/old01/login",
            true,
            json!({ "username": "u", "password": "p" }).as_object().cloned(),
        )
        .await;

        // Asset-group membership.
        let _ = test_write_api(
            &core,
            &root,
            "resource-group/groups/alpha",
            true,
            json!({ "members": "old01" }).as_object().cloned(),
        )
        .await;

        // A file attached to the resource ("hello" base64).
        let create = test_write_api(
            &core,
            &root,
            "files/files",
            true,
            json!({ "name": "key.pem", "resource": "old01", "content_base64": "aGVsbG8=" }).as_object().cloned(),
        )
        .await
        .unwrap()
        .unwrap();
        let file_id = create.data.unwrap()["id"].as_str().unwrap().to_string();

        // ── Rename ──────────────────────────────────────────────────
        let _ = test_write_api(
            &core,
            &root,
            "resources/resources/old01/rename",
            true,
            json!({ "new_name": "new01" }).as_object().cloned(),
        )
        .await;
        // Files live in a separate mount — re-point them explicitly, as
        // the Tauri orchestrator does.
        let _ = test_write_api(
            &core,
            &root,
            "files/files/repoint-resource",
            true,
            json!({ "old_resource": "old01", "new_resource": "new01" }).as_object().cloned(),
        )
        .await;

        // Old metadata is gone (a missing read returns `Ok(None)`).
        let gone = test_read_api(&core, &root, "resources/resources/old01", true).await.unwrap();
        assert!(gone.is_none(), "old metadata should be gone: {gone:?}");

        // New metadata exists and carries the new name.
        let resp = test_read_api(&core, &root, "resources/resources/new01", true).await.unwrap().unwrap();
        assert_eq!(resp.data.unwrap()["name"], json!("new01"));

        // Secret moved to the new name.
        let resp = test_read_api(&core, &root, "resources/secrets/new01/login", true).await.unwrap().unwrap();
        assert_eq!(resp.data.unwrap()["password"], json!("p"));
        // ...and is gone under the old name (missing read → `Ok(None)`).
        let gone = test_read_api(&core, &root, "resources/secrets/old01/login", true).await.unwrap();
        assert!(gone.is_none(), "old secret should be gone: {gone:?}");

        // History carried forward, ending with the rename entry.
        let resp = test_read_api(&core, &root, "resources/resources/new01/history", true).await.unwrap().unwrap();
        let entries = resp.data.unwrap()["entries"].as_array().cloned().unwrap();
        let rename_entry = entries
            .iter()
            .find(|e| e["op"] == json!("rename"))
            .unwrap_or_else(|| panic!("expected a rename history entry: {entries:?}"));
        // Audit record: who (user), when (ts), what (old -> new).
        assert!(
            rename_entry["user"].as_str().map(|u| !u.is_empty()).unwrap_or(false),
            "rename entry must record the actor: {rename_entry:?}"
        );
        assert!(
            rename_entry["ts"].as_str().map(|t| !t.is_empty()).unwrap_or(false),
            "rename entry must record a timestamp: {rename_entry:?}"
        );
        assert_eq!(
            rename_entry["changed_fields"],
            json!(["old01 -> new01"]),
            "rename entry must record the old -> new change: {rename_entry:?}"
        );

        // Asset-group membership re-pointed.
        let resp = test_read_api(&core, &root, "resource-group/by-resource/new01", true).await.unwrap().unwrap();
        assert_eq!(resp.data.unwrap()["groups"], json!(["alpha"]));
        let resp = test_read_api(&core, &root, "resource-group/by-resource/old01", true).await.unwrap().unwrap();
        assert_eq!(resp.data.unwrap()["groups"], json!([] as [String; 0]));

        // File re-pointed to the new resource name; blob untouched.
        let resp = test_read_api(&core, &root, &format!("files/files/{file_id}"), true).await.unwrap().unwrap();
        assert_eq!(resp.data.unwrap()["resource"], json!("new01"));
    }

    /// Renaming onto an existing name must be refused so a rename can never
    /// silently clobber another resource.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_resource_rename_rejects_collision() {
        let (_bvault, core, root) = new_unseal_test_bastion_vault("test_resource_rename_rejects_collision").await;

        for name in ["a01", "b01"] {
            let _ = test_write_api(
                &core,
                &root,
                &format!("resources/resources/{name}"),
                true,
                json!({ "name": name, "type": "server" }).as_object().cloned(),
            )
            .await;
        }

        // a01 -> b01 collides.
        let _ = test_write_api(
            &core,
            &root,
            "resources/resources/a01/rename",
            false,
            json!({ "new_name": "b01" }).as_object().cloned(),
        )
        .await;
        // a01 still exists.
        let _ = test_read_api(&core, &root, "resources/resources/a01", true).await;
    }

    /// An invalid or same-name target is refused.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_resource_rename_rejects_invalid_and_noop() {
        let (_bvault, core, root) =
            new_unseal_test_bastion_vault("test_resource_rename_rejects_invalid_and_noop").await;

        let _ = test_write_api(
            &core,
            &root,
            "resources/resources/host01",
            true,
            json!({ "name": "host01", "type": "server" }).as_object().cloned(),
        )
        .await;

        // Path-escaping name.
        let _ = test_write_api(
            &core,
            &root,
            "resources/resources/host01/rename",
            false,
            json!({ "new_name": "bad/name" }).as_object().cloned(),
        )
        .await;
        // No-op (same canonical name).
        let _ = test_write_api(
            &core,
            &root,
            "resources/resources/host01/rename",
            false,
            json!({ "new_name": "HOST01" }).as_object().cloned(),
        )
        .await;
        // Empty.
        let _ = test_write_api(
            &core,
            &root,
            "resources/resources/host01/rename",
            false,
            json!({ "new_name": "  " }).as_object().cloned(),
        )
        .await;
    }
}
mod search_visibility_tests {
    use crate::logical::{Operation, Request};
    use crate::test_utils::{new_unseal_test_bastion_vault, test_read_api, test_write_api};
    use bv_kernel_api::VaultCtx;
    use serde_json::json;

    async fn login_pass(core: &dyn VaultCtx, user: &str) -> String {
        let mut req = Request::new(&format!("auth/pass/login/{user}"));
        req.operation = Operation::Write;
        req.body = json!({ "password": "hunter22XX!" }).as_object().cloned();
        let resp = core.handle_request(&mut req).await.unwrap().unwrap();
        resp.auth.unwrap().client_token
    }

    /// Create a userpass user carrying `policy_hcl` and return its token.
    async fn user_with_policy(core: &dyn VaultCtx, root: &str, user: &str, policy_hcl: &str) -> String {
        let policy_name = format!("p-{user}");
        let _ = test_write_api(
            core,
            root,
            &format!("sys/policy/{policy_name}"),
            true,
            json!({ "policy": policy_hcl }).as_object().cloned(),
        )
        .await;
        let _ =
            test_write_api(core, root, "sys/auth/pass", true, json!({ "type": "userpass" }).as_object().cloned()).await;
        let _ = test_write_api(
            core,
            root,
            &format!("auth/pass/users/{user}"),
            true,
            json!({
                "password": "hunter22XX!",
                "token_policies": policy_name,
                "ttl": 0,
            })
            .as_object()
            .cloned(),
        )
        .await;
        login_pass(core, user).await
    }

    async fn search_names(core: &dyn VaultCtx, token: &str) -> (Vec<String>, u64) {
        let resp = test_write_api(
            core,
            token,
            "resources/resources/search",
            true,
            json!({ "limit": 50 }).as_object().cloned(),
        )
        .await
        .unwrap()
        .unwrap();
        let data = resp.data.unwrap();
        let names =
            data["items"].as_array().unwrap().iter().filter_map(|v| v["name"].as_str().map(str::to_string)).collect();
        (names, data["total"].as_u64().unwrap())
    }

    async fn create_resources(core: &dyn VaultCtx, root: &str, names: &[&str]) {
        for n in names {
            let _ = test_write_api(
                core,
                root,
                &format!("resources/resources/{n}"),
                true,
                json!({ "type": "server", "hostname": format!("{n}.example") }).as_object().cloned(),
            )
            .await;
        }
    }

    /// A caller granted search plus `read` on exactly one resource sees
    /// exactly that resource — not the names, hostnames, tags, or
    /// connection-profile shapes of the others. `total` and `has_more`
    /// describe the filtered set, so paging stays honest.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_search_returns_only_readable_resources() {
        let (_bvault, core, root) = new_unseal_test_bastion_vault("test_search_returns_only_readable_resources").await;
        create_resources(&core, &root, &["r-alpha", "r-beta", "r-gamma"]).await;

        let alice = user_with_policy(
            &core,
            &root,
            "alice",
            r#"
                path "resources/resources/search" {
                    capabilities = ["create", "update"]
                }
                path "resources/resources/r-alpha" {
                    capabilities = ["read"]
                }
            "#,
        )
        .await;

        let (names, total) = search_names(&core, &alice).await;
        assert_eq!(names, vec!["r-alpha".to_string()], "alice must see only r-alpha");
        assert_eq!(total, 1, "total must count the filtered set, not the vault");

        // Root's view is unchanged — the filter short-circuits on root privs.
        let (names, total) = search_names(&core, &root).await;
        assert_eq!(total, 3, "root must still see every resource: {names:?}");
    }

    /// The filter must resolve access that comes from a *share*, not just from
    /// an ungated policy grant. This is the case that would silently break if
    /// the check were built on `ACL::explain_capability`, which probes with an
    /// identity-less request and so fails every `scopes`-gated rule closed.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_search_surfaces_a_shared_resource() {
        let (_bvault, core, root) = new_unseal_test_bastion_vault("test_search_surfaces_a_shared_resource").await;
        create_resources(&core, &root, &["r-private", "r-shared"]).await;

        // Bob's only read grant on resources is gated on `shared`, so he sees
        // nothing until a share exists.
        let bob = user_with_policy(
            &core,
            &root,
            "bob",
            r#"
                path "resources/resources/search" {
                    capabilities = ["create", "update"]
                }
                path "resources/resources/*" {
                    capabilities = ["read"]
                    scopes = ["shared"]
                }
            "#,
        )
        .await;

        let (names, total) = search_names(&core, &bob).await;
        assert!(names.is_empty(), "bob must see nothing before the share: {names:?}");
        assert_eq!(total, 0);

        // Root shares r-shared with bob.
        let self_rec = test_read_api(&core, &bob, "identity/entity/self", true).await.unwrap().unwrap();
        let bob_id = self_rec.data.unwrap()["entity_id"].as_str().unwrap().to_string();
        assert!(!bob_id.is_empty(), "bob must have an entity_id to be a share grantee");
        // The URL segment is base64url(canonical path) even though
        // `target_path` in the body is authoritative — the route validates the
        // segment before reading the body.
        let target_b64 = {
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
            URL_SAFE_NO_PAD.encode("r-shared")
        };
        let _ = test_write_api(
            &core,
            &root,
            &format!("identity/sharing/by-target/resource/{target_b64}/{bob_id}"),
            true,
            json!({
                "target_kind": "resource",
                "target_path": "r-shared",
                "capabilities": "read",
            })
            .as_object()
            .cloned(),
        )
        .await;

        let (names, total) = search_names(&core, &bob).await;
        assert_eq!(names, vec!["r-shared".to_string()], "the shared resource must appear once the share exists");
        assert_eq!(total, 1, "r-private must stay hidden");
    }
}
mod ticket_store_tests {
    use crate::modules::resource::connect_mfa::*;
    // Mirrors the imports `connect_mfa.rs` had when this block lived inside
    // it as a `#[cfg(test)] mod` reaching them through `use super::*` — a glob
    // sees a module's private `use` statements only from inside the crate.
    use chrono::{Duration as ChronoDuration, Utc};

    use crate::storage::{barrier_view::BarrierView, Storage, StorageEntry};
    use bv_kernel_api::VaultCtx;

    fn binding() -> TicketBinding {
        TicketBinding {
            mount: "userpass/".into(),
            principal: "alice".into(),
            namespace: String::new(),
            resource: "web01".into(),
            profile_id: "p_abc".into(),
            mcp_call: None,
            action: None,
        }
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn ticket_mint_consume_is_single_use_and_bound() {
        let (_bvault, core, _root) = crate::test_utils::new_unseal_test_bastion_vault("test_connect_mfa_ticket").await;
        let store = ConnectMfaTicketStore::new(&core).unwrap();

        let (ticket, record) = store.mint(&binding(), "totp").await.unwrap();
        assert_eq!(record.method, "totp");
        assert_eq!(record.resource, "web01");

        // Redeems once…
        let got = store.consume(&ticket, &binding()).await.unwrap();
        assert_eq!(got.profile_id, "p_abc");

        // …and never again.
        assert!(matches!(store.consume(&ticket, &binding()).await, Err(TicketError::Unknown)));

        // A ticket that was never minted is unknown, and an empty one too.
        assert!(matches!(store.consume("nope", &binding()).await, Err(TicketError::Unknown)));
        assert!(matches!(store.consume("", &binding()).await, Err(TicketError::Unknown)));
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn ticket_binding_mismatches_are_refused() {
        let (_bvault, core, _root) = crate::test_utils::new_unseal_test_bastion_vault("test_connect_mfa_binding").await;
        let store = ConnectMfaTicketStore::new(&core).unwrap();

        // Wrong resource.
        let (t, _) = store.mint(&binding(), "fido2").await.unwrap();
        let mut other = binding();
        other.resource = "db01".into();
        assert!(matches!(store.consume(&t, &other).await, Err(TicketError::Mismatch("resource"))));

        // Wrong profile.
        let (t, _) = store.mint(&binding(), "fido2").await.unwrap();
        let mut other = binding();
        other.profile_id = "p_other".into();
        assert!(matches!(store.consume(&t, &other).await, Err(TicketError::Mismatch("profile"))));

        // Wrong principal.
        let (t, _) = store.mint(&binding(), "fido2").await.unwrap();
        let mut other = binding();
        other.principal = "mallory".into();
        assert!(matches!(store.consume(&t, &other).await, Err(TicketError::Mismatch("principal"))));

        // Wrong namespace — a same-named resource in another tenant.
        let (t, _) = store.mint(&binding(), "fido2").await.unwrap();
        let mut other = binding();
        other.namespace = "tenant-b".into();
        assert!(matches!(store.consume(&t, &other).await, Err(TicketError::Mismatch("namespace"))));

        // Every failed redemption still burnt its ticket.
        assert_eq!(store.tidy().await.unwrap(), 0);
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn expired_tickets_are_refused_and_reaped() {
        let (_bvault, core, _root) = crate::test_utils::new_unseal_test_bastion_vault("test_connect_mfa_expiry").await;
        let store = ConnectMfaTicketStore::new(&core).unwrap();

        // Mint, then rewrite the record with an expiry in the past. Going
        // through storage directly keeps the test deterministic without a
        // clock abstraction.
        let (ticket, mut record) = store.mint(&binding(), "totp").await.unwrap();
        record.expires_at = (Utc::now() - ChronoDuration::seconds(1)).to_rfc3339();
        let view = BarrierView::new(core.barrier().clone(), "");
        view.put(&StorageEntry { key: ticket_key(&ticket), value: serde_json::to_vec(&record).unwrap() })
            .await
            .unwrap();

        assert!(matches!(store.consume(&ticket, &binding()).await, Err(TicketError::Expired { .. })));

        // tidy() removes stale records that were never presented.
        let (_unused, mut stale) = store.mint(&binding(), "totp").await.unwrap();
        stale.expires_at = (Utc::now() - ChronoDuration::seconds(1)).to_rfc3339();
        view.put(&StorageEntry { key: ticket_key(&_unused), value: serde_json::to_vec(&stale).unwrap() })
            .await
            .unwrap();
        assert_eq!(store.tidy().await.unwrap(), 1);
    }
}

mod gate_tests {
    use crate::test_utils::TestHttpServer;

    /// End-to-end proof that the gate is decided and enforced server-side,
    /// on both the direct pre-flight and the brokered open.
    ///
    /// The profiles live on the resource record exactly as the GUI writes
    /// them, so this also pins the storage shape the server reads
    /// `require_mfa` out of.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn connect_gate_is_enforced_server_side() {
        let mut server = TestHttpServer::new("test_connect_mfa_gate", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();

        server
            .write(
                "resources/secrets/db/ssh",
                serde_json::json!({ "password": "hunter2", "username": "deploy" }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();

        // One gated profile, one ungated, on the same resource.
        server
            .write(
                "resources/resources/db",
                serde_json::json!({
                    "name": "db",
                    "type": "server",
                    "os_type": "linux",
                    "hostname": "db.internal",
                    "connection_profiles": [
                        {
                            "id": "p_open",
                            "name": "Default",
                            "protocol": "ssh",
                            "username": "deploy",
                            "credential_source": { "kind": "secret", "secret_id": "ssh" }
                        },
                        {
                            "id": "p_gated",
                            "name": "Break-glass",
                            "protocol": "ssh",
                            "username": "root",
                            "require_mfa": true,
                            "credential_source": { "kind": "secret", "secret_id": "ssh" }
                        }
                    ]
                })
                .as_object()
                .cloned(),
                Some(&root),
            )
            .unwrap();

        let authorize = |token: &str, profile_id: &str, ticket: Option<&str>| -> u16 {
            let mut body = serde_json::Map::new();
            body.insert("resource".into(), serde_json::Value::String("db".into()));
            body.insert("profile_id".into(), serde_json::Value::String(profile_id.into()));
            if let Some(t) = ticket {
                body.insert("connect_ticket".into(), serde_json::Value::String(t.into()));
            }
            server.write("resources/v2/connect/authorize", Some(body), Some(token)).unwrap().0
        };

        // Ungated profile: authorized with no ticket, no behaviour change.
        assert!(
            (200..300).contains(&authorize(&root, "p_open", None)),
            "an ungated profile must authorize without a ticket"
        );

        // Gated profile with no ticket: refused. This is the whole feature.
        assert_eq!(authorize(&root, "p_gated", None), 403, "a gated profile must be refused without a connect ticket");

        // A fabricated ticket does not help — the server checks its own store,
        // not the caller's claim.
        assert_eq!(authorize(&root, "p_gated", Some("not-a-real-ticket")), 403, "an unknown ticket must be refused");

        // The brokered path refuses too, before it resolves any credential or
        // contacts a bastion. A 502/503 here would mean it had sailed past the
        // gate and failed later at dispatch.
        let brokered = |profile_id: &str| -> u16 {
            server
                .write(
                    "rustion/v2/session/open",
                    serde_json::json!({
                        "resource_name": "db",
                        "profile_id": profile_id,
                        "credential_source": { "kind": "secret", "secret_id": "ssh" },
                        "target_host": "10.0.0.5",
                        "target_port": 22,
                        "target_protocol": "ssh"
                    })
                    .as_object()
                    .cloned(),
                    Some(&root),
                )
                .unwrap()
                .0
        };
        assert_eq!(brokered("p_gated"), 403, "the brokered open must refuse a gated profile before dispatch");

        // An un-attributed brokered open (no profile_id) against a resource
        // that carries a gated profile is refused rather than routed around
        // the gate.
        let unattributed = server
            .write(
                "rustion/v2/session/open",
                serde_json::json!({
                    "resource_name": "db",
                    "credential_source": { "kind": "secret", "secret_id": "ssh" },
                    "target_host": "10.0.0.5",
                    "target_port": 22,
                    "target_protocol": "ssh"
                })
                .as_object()
                .cloned(),
                Some(&root),
            )
            .unwrap()
            .0;
        assert_eq!(unattributed, 400, "omitting profile_id on a resource with a gated profile must fail closed");

        // The ungated profile still reaches dispatch on the brokered path —
        // proof the gate did not become a blanket refusal.
        let open = brokered("p_open");
        assert!(
            open == 502 || open == 503,
            "an ungated profile must pass the gate and fail only at dispatch (no bastion), got {open}"
        );
    }

    /// `GET resources/v2/connect/providers` (features/self-accounts.md
    /// Phase 4) over HTTP: the profile editor's provider list. A principal
    /// with nothing but the baseline `default` policy can read it, it cannot
    /// be written, and a server with no approved provider lists none.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn the_provider_listing_is_a_baseline_read() {
        let mut server = TestHttpServer::new("test_connect_providers_listing", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();
        let obj = |v: serde_json::Value| v.as_object().cloned();

        server.write("sys/auth/userpass/", obj(serde_json::json!({ "type": "userpass" })), Some(&root)).unwrap();
        // A user whose own policy grants nothing: only `default` applies.
        server
            .write(
                "sys/policy/nothing",
                obj(serde_json::json!({ "policy": "path \"nothing/*\" { capabilities = [\"deny\"] }" })),
                Some(&root),
            )
            .unwrap();
        server
            .write(
                "auth/userpass/users/carol",
                obj(serde_json::json!({ "password": "correct-horse-battery-staple", "policies": "nothing" })),
                Some(&root),
            )
            .unwrap();
        let (status, login) = server
            .write(
                "auth/userpass/login/carol",
                obj(serde_json::json!({ "password": "correct-horse-battery-staple" })),
                None,
            )
            .unwrap();
        assert_eq!(status, 200, "login failed: {login}");
        let carol = login["auth"]["client_token"].as_str().expect("token").to_string();

        let (status, body) = server.read("resources/v2/connect/providers", Some(&carol)).unwrap();
        assert_eq!(status, 200, "the default policy must grant the provider listing: {body}");
        assert_eq!(body["data"]["providers"], serde_json::json!([]), "no provider is approved here: {body}");

        // Read-only: neither the route nor the baseline takes a write.
        let (status, body) =
            server.write("resources/v2/connect/providers", obj(serde_json::json!({})), Some(&carol)).unwrap();
        assert!(!(200..300).contains(&status), "a write to the provider listing must be refused: {status} {body}");
    }
}

mod broker_namespace_scope_tests {
    use std::collections::HashMap;

    use serde_json::json;

    use crate::kernel_api::VaultCtx;
    use crate::logical::{Operation, Request};
    use crate::modules::namespace::store::NamespaceQuotas;
    use crate::modules::namespace::{NamespaceModule, NAMESPACE_MODULE_NAME};
    use crate::test_utils::new_unseal_test_bastion_vault;

    /// `ssh-broker/` is a deployment-global mount that exists only in the root
    /// mount table (it is deliberately absent from
    /// `SystemBackendInner::DEFAULT_NAMESPACE_MOUNTS`), so the namespace router
    /// must leave its paths un-rewritten — `is_header_scoped_path`.
    ///
    /// Regression for a production report: every Connect made with a namespace
    /// selected logged
    /// `ssh-broker/policy/effective unavailable (HTTP 404: Router mount not
    /// found); defaulting login_class to shared-credential`. The request had
    /// been rewritten to `<ns>/ssh-broker/policy/effective`, which no mount
    /// serves, and the GUI read that error as "brokering is not configured" —
    /// so a resource an admin had pinned `brokered` was dialled with its
    /// shared credential resolved onto the operator's machine. The login class
    /// was invisible, and therefore unenforced client-side, for every tenant.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_ssh_broker_resolver_is_reachable_with_a_namespace_header() {
        let (_bvault, core, root) = new_unseal_test_bastion_vault("test_broker_ns_header_scope").await;

        let ns_store = core
            .module_manager()
            .get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME)
            .and_then(|m| m.store())
            .expect("namespace store");
        ns_store.create("dti", NamespaceQuotas::default(), false).await.unwrap();
        ns_store.create("dti/esi", NamespaceQuotas::default(), false).await.unwrap();

        let call = |path: &str, ns: &str, body: Option<serde_json::Map<String, serde_json::Value>>| {
            let core = core.clone();
            let token = root.clone();
            let path = path.to_string();
            let ns = ns.to_string();
            async move {
                let mut req = Request::new(&path);
                req.operation = Operation::Write;
                req.client_token = token;
                req.body = body;
                if !ns.is_empty() {
                    let mut h = HashMap::new();
                    h.insert("x-bastionvault-namespace".to_string(), ns);
                    req.headers = Some(h);
                }
                core.handle_request(&mut req).await
            }
        };

        // Admin-authored, at root: the only place the login-class tiers live.
        call("ssh-broker/policy/resource/db01", "", json!({ "login_class": "brokered" }).as_object().cloned())
            .await
            .expect("root must be able to pin a resource's login class");

        // The resolver, called the way the GUI calls it — mount-relative path,
        // namespace in the header. It must reach the global mount and report
        // the pinned class, not 404 and not the `shared-credential` default.
        let resp = call(
            "ssh-broker/policy/effective",
            "dti/esi",
            json!({ "resource_id": "db01", "resource_type": "server" }).as_object().cloned(),
        )
        .await
        .expect("a namespaced caller must reach the deployment-global resolver")
        .and_then(|r| r.data)
        .expect("resolver response carries data");
        assert_eq!(
            resp.get("login_class").and_then(|v| v.as_str()),
            Some("brokered"),
            "the namespaced caller must see the resource tier, not the default: {resp:?}"
        );

        // And the root caller is unchanged.
        let at_root = call(
            "ssh-broker/policy/effective",
            "",
            json!({ "resource_id": "db01", "resource_type": "server" }).as_object().cloned(),
        )
        .await
        .expect("root resolve")
        .and_then(|r| r.data)
        .expect("resolver response carries data");
        assert_eq!(at_root.get("login_class").and_then(|v| v.as_str()), Some("brokered"));
    }
}

mod type_config_namespace_fallback_tests {
    use std::collections::HashMap;

    use serde_json::{json, Map, Value};

    use crate::errors::RvError;
    use crate::kernel_api::VaultCtx;
    use crate::logical::Request;
    use crate::logical::{Operation, Response};
    use crate::test_utils::new_unseal_test_bastion_vault;

    async fn call(
        core: &dyn VaultCtx,
        token: &str,
        op: Operation,
        path: &str,
        ns: &str,
        body: Option<Value>,
    ) -> Result<Option<Response>, RvError> {
        let mut req = Request::new(path);
        req.operation = op;
        req.client_token = token.to_string();
        req.body = body.and_then(|b| b.as_object().cloned());
        if !ns.is_empty() {
            req.headers = Some(HashMap::from([("x-bastionvault-namespace".to_string(), ns.to_string())]));
        }
        core.handle_request(&mut req).await
    }

    async fn effective(core: &dyn VaultCtx, token: &str, ns: &str) -> Map<String, Value> {
        call(core, token, Operation::Read, "resources/v2/config/types/effective", ns, None)
            .await
            .expect("effective type config read")
            .and_then(|r| r.data)
            .expect("effective type config carries data")
    }

    fn website(cap: Option<&str>) -> Value {
        let mut connect = json!({ "protocols": ["web"] });
        if let Some(c) = cap {
            connect["web_exposure_max"] = json!(c);
        }
        json!({ "website": { "id": "website", "fields": [], "connect": connect } })
    }

    /// Regression: Settings (where resource types are edited) is a
    /// root-namespace page, and the connect path read `config/types` only from
    /// the namespace's own `resources/` mount — so a `website` opted in to
    /// `dom` at root was still refused `exposure_not_permitted` for every
    /// resource in a child namespace. A namespace with nothing saved now
    /// inherits the root's configuration; one that saved its own is
    /// authoritative, so a tenant can still deny where the root allows.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_namespace_inherits_root_type_config_until_it_saves_its_own() {
        let (_bvault, core, root) = new_unseal_test_bastion_vault("test_type_config_ns_fallback").await;
        call(&core, &root, Operation::Write, "sys/namespaces/tenant", "", Some(json!({})))
            .await
            .expect("create namespace");

        // Nothing saved anywhere: no source, no types — deny.
        let e = effective(&core, &root, "tenant").await;
        assert_eq!(e["source"], json!("none"), "{e:?}");
        assert_eq!(e["types"], Value::Null);

        // Root opts `website` in; the namespace has saved nothing → inherits.
        call(&core, &root, Operation::Write, "resources/config/types", "", Some(website(Some("dom"))))
            .await
            .expect("root types write");
        let e = effective(&core, &root, "tenant").await;
        assert_eq!(e["source"], json!("root"), "{e:?}");
        assert_eq!(e["types"]["website"]["connect"]["web_exposure_max"], json!("dom"));

        // The root itself reads its own mount, not a fallback.
        let e = effective(&core, &root, "").await;
        assert_eq!(e["source"], json!("mount"), "{e:?}");

        // The namespace's own raw config is still empty: the fallback is a
        // read-time view, never a copy into the tenant's mount.
        let own = call(&core, &root, Operation::Read, "resources/config/types", "tenant", None)
            .await
            .expect("namespace types read");
        assert!(own.and_then(|r| r.data).is_none(), "the namespace must not have a saved config yet");

        // The namespace saves its own config without the cap: authoritative,
        // no per-type fallback to the root's `dom`.
        call(&core, &root, Operation::Write, "resources/config/types", "tenant", Some(website(None)))
            .await
            .expect("namespace types write");
        let e = effective(&core, &root, "tenant").await;
        assert_eq!(e["source"], json!("mount"), "{e:?}");
        assert_eq!(e["types"]["website"]["connect"].get("web_exposure_max"), None);

        // A namespace config that omits the type entirely also does not fall
        // back per key.
        call(&core, &root, Operation::Write, "resources/config/types", "tenant", Some(json!({})))
            .await
            .expect("namespace types write (empty)");
        let e = effective(&core, &root, "tenant").await;
        assert_eq!(e["source"], json!("mount"), "{e:?}");
        assert_eq!(e["types"], json!({}));
    }
}

/// `resources/v2/transfer/import/<name>` through the whole vault: the
/// write-time gates that need the ssh-broker and resource-group modules.
/// The bundle handling itself is tested in the engine crate.
mod transfer_import_tests {
    use std::sync::Arc;

    use serde_json::{json, Map, Value};

    use crate::{
        core::Core,
        errors::RvError,
        logical::{Operation, Request, Response},
        test_utils::{new_unseal_test_bastion_vault, test_read_api, test_write_api},
    };

    /// `path` written as the transfer writes it: marked as its own import.
    async fn import(
        core: &Arc<Core>,
        token: &str,
        path: &str,
        body: Option<Map<String, Value>>,
    ) -> Result<Option<Response>, RvError> {
        let mut req = Request::new(path);
        req.operation = Operation::Write;
        req.client_token = token.to_string();
        req.body = body;
        req.mark_internal_transfer_import();
        core.handle_request(&mut req).await
    }

    fn version(n: u64, data: Value) -> Value {
        json!({ "version": n, "created_time": "2025-01-01T00:00:00Z", "deleted": false, "data": data })
    }

    fn bundle(resource_type: &str, versions: Vec<Value>, on_conflict: &str) -> Option<Map<String, Value>> {
        json!({
            "meta": { "type": resource_type, "hostname": "h.example" },
            "secrets": [{ "key": "login", "current": versions.len(), "versions": versions }],
            "history": [],
            "on_conflict": on_conflict,
            "origin": "origin-ns/resources/x",
            "origin_owner": ""
        })
        .as_object()
        .cloned()
    }

    /// A brokered resource may not carry a static SSH credential in *any*
    /// version: an old one stays readable at
    /// `secrets/<name>/<key>/version/<n>`.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_import_refuses_static_credential_in_older_version_on_brokered_type() {
        let (_bvault, core, root) = new_unseal_test_bastion_vault("test_import_refuses_static_old_version").await;
        let policy = json!({ "login_class": "brokered" }).as_object().cloned();
        test_write_api(&core, &root, "ssh-broker/policy/type/database", true, policy).await.unwrap();

        // Only v1 holds a password; the live v2 is clean.
        let versions = vec![version(1, json!({ "password": "old-S3CRET" })), version(2, json!({ "username": "u" }))];
        let body = bundle("database", versions, "");
        let err = import(&core, &root, "resources/v2/transfer/import/db01", body).await.unwrap_err();
        let RvError::ErrResponseStatus(409, message) = &err else { panic!("expected 409, got {err:?}") };
        assert!(message.contains("brokered_resource_no_static_credential"), "{message}");
        assert!(message.contains("`login`") && message.contains("version 1"), "names key and version: {message}");
        assert!(!message.contains("old-S3CRET"), "never the value: {message}");

        // Refused before anything was written.
        assert!(test_read_api(&core, &root, "resources/resources/db01", true).await.unwrap().is_none());
        assert!(test_read_api(&core, &root, "resources/secrets/db01/login", true).await.unwrap().is_none());
    }

    /// Overwrite and rename are refused through the whole vault (400 naming
    /// `refuse`): the existing resource, its secrets and its asset-group
    /// membership stay, and no `-2` is created. `refuse` still answers 409.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_import_refuses_overwrite_and_rename_and_keeps_the_existing_resource() {
        let (_bvault, core, root) = new_unseal_test_bastion_vault("test_import_refuses_overwrite").await;
        let meta = json!({ "name": "srv1", "type": "server", "hostname": "old" }).as_object().cloned();
        test_write_api(&core, &root, "resources/resources/srv1", true, meta).await.unwrap();
        let secret = json!({ "password": "old" }).as_object().cloned();
        test_write_api(&core, &root, "resources/secrets/srv1/login", true, secret).await.unwrap();
        let group = json!({ "members": "srv1" }).as_object().cloned();
        test_write_api(&core, &root, "resource-group/groups/alpha", true, group).await.unwrap();

        for mode in ["overwrite", "rename"] {
            let body = bundle("server", vec![version(1, json!({ "password": "new" }))], mode);
            let err = import(&core, &root, "resources/v2/transfer/import/srv1", body).await.unwrap_err();
            let RvError::ErrResponseStatus(400, message) = &err else { panic!("{mode}: expected 400, got {err:?}") };
            assert!(message.contains("on_conflict must be refuse"), "{mode}: {message}");
        }
        assert!(test_read_api(&core, &root, "resources/resources/srv1-2", true).await.unwrap().is_none());

        let resp = test_read_api(&core, &root, "resources/resources/srv1", true).await.unwrap().unwrap();
        assert_eq!(resp.data.unwrap()["hostname"], json!("old"));
        let resp = test_read_api(&core, &root, "resources/secrets/srv1/login", true).await.unwrap().unwrap();
        assert_eq!(resp.data.unwrap()["password"], json!("old"));
        let resp = test_read_api(&core, &root, "resource-group/by-resource/srv1", true).await.unwrap().unwrap();
        assert_eq!(resp.data.unwrap()["groups"], json!(["alpha"]), "membership kept");

        let body = bundle("server", vec![version(1, json!({ "password": "new" }))], "refuse");
        let err = import(&core, &root, "resources/v2/transfer/import/srv1", body).await.unwrap_err();
        assert!(matches!(err, RvError::ErrResponseStatus(409, _)), "{err:?}");
    }
}

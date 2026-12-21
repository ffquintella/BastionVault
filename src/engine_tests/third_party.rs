//! Third Party Sharing (`crates/bv-engine-third-party`) through a whole
//! vault: the mount, v2-only routing, the unauthenticated viewer paths, the
//! KV read through the router and the `share-external` policy check, none of
//! which the crate's own tests can reach.

mod third_party_tests {
    use std::collections::HashMap;

    use base64::{engine::general_purpose::STANDARD, Engine};
    use bv_crypto::{KemProvider, MlDsa65Keypair, MlDsa65Provider, MlKem768Provider};
    use serde_json::{json, Map, Value};

    use crate::{
        errors::RvError,
        kernel_api::VaultCtx,
        logical::{Operation, Request, Response},
        modules::third_party::{
            keys::viewer_fingerprint,
            token::{self, TokenBody, ViewerIdentity},
            viewer_request::{self, ViewerAction, ViewerRequest, VIEWER_REQUEST_V1},
        },
        test_utils::{new_unseal_test_bastion_vault, test_mount_api, test_write_api},
    };

    async fn call(
        core: &dyn VaultCtx,
        token: &str,
        op: Operation,
        path: &str,
        body: Option<Value>,
        api_version: u8,
    ) -> Result<Option<Response>, RvError> {
        call_ns(core, token, op, path, body, api_version, None).await
    }

    /// `namespace`: sent as the `X-BastionVault-Namespace` header.
    async fn call_ns(
        core: &dyn VaultCtx,
        token: &str,
        op: Operation,
        path: &str,
        body: Option<Value>,
        api_version: u8,
        namespace: Option<&str>,
    ) -> Result<Option<Response>, RvError> {
        let mut req = Request::new(path);
        req.operation = op;
        req.client_token = token.to_string();
        req.api_version = api_version;
        req.body = body.and_then(|b| b.as_object().cloned());
        if let Some(ns) = namespace {
            req.headers = Some(HashMap::from([("x-bastionvault-namespace".to_string(), ns.to_string())]));
        }
        core.handle_request(&mut req).await
    }

    async fn v2(
        core: &dyn VaultCtx,
        token: &str,
        op: Operation,
        path: &str,
        body: Option<Value>,
    ) -> Result<Option<Response>, RvError> {
        call(core, token, op, path, body, 2).await
    }

    async fn token_for(core: &dyn VaultCtx, root: &str, policy: &str) -> String {
        let body = json!({ "policies": [policy], "ttl": "1h" });
        let created = call(core, root, Operation::Write, "auth/token/create", Some(body), 1).await.unwrap();
        created.unwrap().auth.unwrap().client_token
    }

    fn data(r: Result<Option<Response>, RvError>) -> Map<String, Value> {
        r.expect("request failed").expect("no response").data.expect("no data")
    }

    fn status(r: Result<Option<Response>, RvError>) -> u16 {
        match r {
            Ok(_) => 200,
            Err(RvError::ErrResponseStatus(s, _)) => s,
            Err(RvError::ErrPermissionDenied) => 403,
            Err(RvError::ErrRequestClientTokenMissing) => 401,
            Err(e) => panic!("unexpected error {e:?}"),
        }
    }

    /// `audience`: the mount's grant-signing key fingerprint, as the viewer
    /// pinned it from `signing-key`.
    fn signed(dsa: &MlDsa65Keypair, audience: &str, action: ViewerAction, body: &TokenBody, n: u64) -> Value {
        let req = ViewerRequest {
            v: VIEWER_REQUEST_V1,
            audience: audience.to_string(),
            viewer_id: body.viewer_id.clone(),
            viewer_epoch: body.viewer_epoch,
            action,
            grant_id: Some(body.grant_id.clone()),
            token_nonce: Some(body.nonce.clone()),
            claim_code: None,
            since: None,
            client_addr: None,
            request_nonce: format!("{n:064x}"),
            issued_at: chrono::Utc::now().timestamp(),
        };
        let (bytes, sig) = viewer_request::sign(&req, dsa.secret_seed()).unwrap();
        json!({ "request": viewer_request::encode_b64(&bytes), "signature": viewer_request::encode_b64(&sig) })
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn a_kv_secret_is_shared_with_a_viewer_and_revealed_once() {
        let (_bvault, core, root) = new_unseal_test_bastion_vault("third_party_share_flow").await;
        let ctx: &dyn VaultCtx = core.as_ref();
        test_mount_api(ctx, &root, "kv-v2", "kv").await;
        test_mount_api(ctx, &root, "third-party", "third-party").await;
        for value in ["old", "new"] {
            let body = json!({ "data": { "password": value } });
            call(ctx, &root, Operation::Write, "kv/data/team/db", Some(body), 1).await.unwrap();
        }

        assert_eq!(status(call(ctx, &root, Operation::Read, "third-party/signing-key", None, 1).await), 400);
        let signer = data(v2(ctx, &root, Operation::Read, "third-party/signing-key", None).await);
        let vault_pk = STANDARD.decode(signer["public_key"].as_str().unwrap()).unwrap();
        let audience = signer["fingerprint"].as_str().unwrap();

        let kem = MlKem768Provider.generate_keypair().unwrap();
        let dsa = MlDsa65Provider.generate_keypair().unwrap();
        let viewer = json!({
            "kem_public_key": STANDARD.encode(kem.public_key()),
            "dsa_public_key": STANDARD.encode(dsa.public_key()),
            "fingerprint": viewer_fingerprint(kem.public_key(), dsa.public_key()),
        });
        data(v2(ctx, &root, Operation::Write, "third-party/viewers/acme", Some(viewer)).await);

        // `read` alone, or `share` without `share-external`, does not publish.
        let reader = r#"
            path "kv/data/team/*" { capabilities = ["read", "share"] }
            path "third-party/grants" { capabilities = ["create", "update"] }
        "#;
        call(ctx, &root, Operation::Write, "sys/policy/tp-reader", Some(json!({ "policy": reader })), 1).await.unwrap();
        let publisher = reader.replace(r#""share"]"#, r#""share-external"]"#);
        call(ctx, &root, Operation::Write, "sys/policy/tp-publisher", Some(json!({ "policy": publisher })), 1)
            .await
            .unwrap();
        let reader_token = token_for(ctx, &root, "tp-reader").await;
        let publisher_token = token_for(ctx, &root, "tp-publisher").await;

        let grant = json!({
            "viewer": "acme", "item_path": "kv/team/db", "field": "password", "version": 1,
            "acknowledge_static_risk": true, "label": "for ACME",
        });
        let refused = v2(ctx, &reader_token, Operation::Write, "third-party/grants", Some(grant.clone())).await;
        assert_eq!(status(refused), 403);
        let created = data(v2(ctx, &publisher_token, Operation::Write, "third-party/grants", Some(grant)).await);
        let text = created["token"].as_str().unwrap();
        let id = ViewerIdentity { id: "acme", epoch: 1, kem_secret_key: kem.secret_key() };
        let body = token::open(&token::decode_text(text).unwrap(), &id, &vault_pk).unwrap();
        assert_eq!(body.grant_id, created["id"].as_str().unwrap());

        // The viewer paths take no vault token; the operator paths do.
        assert_eq!(status(v2(ctx, "", Operation::List, "third-party/grants", None).await), 401);
        let out = data(
            v2(
                ctx,
                "",
                Operation::Write,
                "third-party/redeem",
                Some(signed(&dsa, audience, ViewerAction::Activate, &body, 1)),
            )
            .await,
        );
        assert_eq!(out["state"], "activated");
        let out = data(
            v2(
                ctx,
                "",
                Operation::Write,
                "third-party/redeem",
                Some(signed(&dsa, audience, ViewerAction::Reveal, &body, 2)),
            )
            .await,
        );
        assert_eq!(out["payload"], json!({ "password": "old" }), "the pinned version, read at reveal time");
        let again = v2(
            ctx,
            "",
            Operation::Write,
            "third-party/redeem",
            Some(signed(&dsa, audience, ViewerAction::Reveal, &body, 3)),
        )
        .await;
        assert_eq!(status(again), 410);

        let path = format!("third-party/grants/{}", body.grant_id);
        let stored = data(v2(ctx, &root, Operation::Read, &path, None).await);
        assert_eq!((stored["state"].as_str(), stored["uses"].as_u64()), (Some("exhausted"), Some(1)));
        assert!(stored.get("token").is_none() && stored.get("token_nonce").is_none());
    }

    /// The engine serves the root namespace only (`backend.rs`, `guard`): a
    /// request from a child namespace, and one through a `third-party` mount
    /// a child namespace created, is refused with `403`, for an operator path
    /// and for the viewer's `redeem` alike, even when the request itself is
    /// valid for the root mount.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn third_party_is_root_namespace_only() {
        let (_bvault, core, root) = new_unseal_test_bastion_vault("third_party_root_namespace_only").await;
        let ctx: &dyn VaultCtx = core.as_ref();
        test_mount_api(ctx, &root, "kv-v2", "kv").await;
        test_mount_api(ctx, &root, "third-party", "third-party").await;
        call(ctx, &root, Operation::Write, "kv/data/team/db", Some(json!({ "data": { "password": "p" } })), 1)
            .await
            .unwrap();
        test_write_api(ctx, &root, "sys/namespaces/tenant", true, json!({}).as_object().cloned()).await.unwrap();
        let tenant_mount = json!({ "type": "third-party" });
        call_ns(ctx, &root, Operation::Write, "sys/mounts/third-party/", Some(tenant_mount), 1, Some("tenant"))
            .await
            .unwrap();

        // A grant on the root mount, so the viewer requests below are valid there.
        let signer = data(v2(ctx, &root, Operation::Read, "third-party/signing-key", None).await);
        let vault_pk = STANDARD.decode(signer["public_key"].as_str().unwrap()).unwrap();
        let audience = signer["fingerprint"].as_str().unwrap();
        let kem = MlKem768Provider.generate_keypair().unwrap();
        let dsa = MlDsa65Provider.generate_keypair().unwrap();
        let viewer = json!({
            "kem_public_key": STANDARD.encode(kem.public_key()),
            "dsa_public_key": STANDARD.encode(dsa.public_key()),
            "fingerprint": viewer_fingerprint(kem.public_key(), dsa.public_key()),
        });
        data(v2(ctx, &root, Operation::Write, "third-party/viewers/acme", Some(viewer.clone())).await);
        let grant = json!({ "viewer": "acme", "item_path": "kv/team/db", "acknowledge_static_risk": true });
        let created = data(v2(ctx, &root, Operation::Write, "third-party/grants", Some(grant)).await);
        let id = ViewerIdentity { id: "acme", epoch: 1, kem_secret_key: kem.secret_key() };
        let text = created["token"].as_str().unwrap();
        let body = token::open(&token::decode_text(text).unwrap(), &id, &vault_pk).unwrap();

        // Operator paths: header form, then through the tenant's own mount.
        for (op, path, payload) in [
            (Operation::Read, "third-party/signing-key", None),
            (Operation::List, "third-party/grants", None),
            (Operation::Write, "third-party/viewers/acme", Some(viewer.clone())),
        ] {
            let header = call_ns(ctx, &root, op, path, payload.clone(), 2, Some("tenant")).await;
            assert_eq!(status(header), 403, "header form: {path}");
            let prefixed = format!("tenant/{path}");
            assert_eq!(status(call_ns(ctx, &root, op, &prefixed, payload, 2, None).await), 403, "{prefixed}");
        }

        // The viewer's `redeem`, no vault token: header form, then path prefix.
        let activate = |n| signed(&dsa, audience, ViewerAction::Activate, &body, n);
        let header = call_ns(ctx, "", Operation::Write, "third-party/redeem", Some(activate(1)), 2, Some("tenant"));
        assert_eq!(status(header.await), 403, "redeem from a child namespace");
        let prefixed = call_ns(ctx, "", Operation::Write, "tenant/third-party/redeem", Some(activate(2)), 2, None);
        assert_eq!(status(prefixed.await), 403, "redeem through a child namespace's mount");

        // Nothing above touched the grant; the root mount still serves.
        let stored =
            data(v2(ctx, &root, Operation::Read, &format!("third-party/grants/{}", body.grant_id), None).await);
        assert_eq!(stored["state"], "issued");
        let out = data(v2(ctx, "", Operation::Write, "third-party/redeem", Some(activate(3))).await);
        assert_eq!(out["state"], "activated");
    }
}

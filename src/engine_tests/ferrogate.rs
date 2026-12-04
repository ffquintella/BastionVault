//! Tests for the ferrogate auth backend, which lives in `crates/bv-auth-ferrogate`.
//!
//! Lifted out of the backend because they stand up a whole vault through
//! `crate::test_utils`; its pure unit tests stayed with it.
//!
//! See roadmaps/workspace-decomposition.md § Phase 3.

mod test {
    use crate::kernel_api::VaultCtx;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use ed25519_dalek::{Signer, SigningKey};
    use ferro_child_verify::{jwk_thumbprint_ed25519, CHILD_ALG, CHILD_SIGNING_CONTEXT, CHILD_TYP};
    use ferro_crypto::composite::{CompositePublicKey, CompositeSecretKey};
    use serde_json::json;

    use std::collections::HashMap;

    use crate::{
        errors::RvError,
        logical::{Operation, Request, Response},
        modules::credential::ferrogate::{machine_id, status},
        modules::namespace::{
            ns_assignment::NsAssignmentStore, store::NamespaceQuotas, NamespaceModule, NAMESPACE_MODULE_NAME,
        },
        test_utils::{new_unseal_test_bastion_vault, test_mount_auth_api, test_read_api, test_write_api},
    };

    const SPIFFE: &str = "spiffe://ferrogate.test/host/11111111-1111-1111-1111-111111111111";

    fn b64(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    /// Mint a composite-signed child token, replicating the MIA wire format.
    fn mint_child(sk: &CompositeSecretKey, kid: &str, iss: &str, aud: &str, jkt: &str, iat: i64, exp: i64) -> String {
        let header = json!({ "alg": CHILD_ALG, "typ": CHILD_TYP, "kid": kid });
        let claims = json!({
            "iss": iss,
            "sub": format!("{iss}#app:abababababababab"),
            "aud": aud,
            "exp": exp,
            "iat": iat,
            "jti": "0123456789abcdef0123456789abcdef",
            "cnf": { "jkt": jkt },
            "ferrogate": {
                "parent_svid": "33".repeat(48),
                "actor_pid": 1234u32,
                "actor_uid": 1001u32,
                "actor_bin": "ab".repeat(48),
            },
        });
        let h = b64(&serde_json::to_vec(&header).unwrap());
        let p = b64(&serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{h}.{p}");
        let sig = sk.sign(CHILD_SIGNING_CONTEXT, signing_input.as_bytes()).unwrap();
        format!("{signing_input}.{}", b64(&sig.to_concat_bytes()))
    }

    /// Build a DPoP proof for `(htm, htu, iat)`; return `(proof_jws, jkt)`.
    fn mint_dpop(ed_sk: &SigningKey, htm: &str, htu: &str, iat: i64) -> (String, String) {
        let x = b64(ed_sk.verifying_key().as_bytes());
        let jkt = jwk_thumbprint_ed25519(&x);
        let header = json!({ "typ": "dpop+jwt", "alg": "EdDSA", "jwk": { "kty": "OKP", "crv": "Ed25519", "x": x } });
        let claims = json!({ "jti": "dpop-jti-0001", "htm": htm, "htu": htu, "iat": iat });
        let h = b64(&serde_json::to_vec(&header).unwrap());
        let p = b64(&serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{h}.{p}");
        let sig = ed_sk.sign(signing_input.as_bytes());
        (format!("{signing_input}.{}", b64(&sig.to_bytes())), jkt)
    }

    fn jwks_json(kid: &str, pk: &CompositePublicKey) -> String {
        json!({ "keys": [ { "kty": "FERROGATE-COMPOSITE", "kid": kid, "pub": b64(&pk.to_concat_bytes()) } ] })
            .to_string()
    }

    #[maybe_async::maybe_async]
    async fn do_login(core: &dyn VaultCtx, token: &str, dpop: Option<&str>) -> Option<Response> {
        do_request(core, "auth/ferrogate/login", token, dpop, "").await
    }

    #[maybe_async::maybe_async]
    async fn do_request(
        core: &dyn VaultCtx,
        path: &str,
        token: &str,
        dpop: Option<&str>,
        client_token: &str,
    ) -> Option<Response> {
        let mut req = Request::new(path);
        req.operation = Operation::Write;
        if !client_token.is_empty() {
            req.client_token = client_token.to_string();
        }
        let mut body = serde_json::Map::new();
        body.insert("token".to_string(), json!(token));
        if let Some(d) = dpop {
            body.insert("dpop".to_string(), json!(d));
        }
        req.body = Some(body);
        core.handle_request(&mut req).await.unwrap()
    }

    fn now_secs() -> i64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_ferrogate_login_child_token() {
        let (_bvault, core, root_token) = new_unseal_test_bastion_vault("test_ferrogate_login_child_token").await;
        test_mount_auth_api(&core, &root_token, "ferrogate", "ferrogate").await;

        let (sk, pk) = CompositeSecretKey::generate().unwrap();
        let kid = "host-test-1";
        let aud = "https://vault.example.com";
        let iss = "spiffe://ferrogate.test/host/abc";
        let now = now_secs();
        let ed_sk = SigningKey::from_bytes(&[7u8; 32]);
        let (proof, jkt) = mint_dpop(&ed_sk, "POST", aud, now);
        let jws = mint_child(&sk, kid, iss, aud, &jkt, now, now + 3600);

        // configure the trust anchor (static JWKS)
        let cfg = json!({
            "trust_domain": "ferrogate.test",
            "expected_audience": aud,
            "jwks_source": "static_jwks",
            "static_jwks": jwks_json(kid, &pk),
        })
        .as_object()
        .cloned();
        test_write_api(&core, &root_token, "auth/ferrogate/config", true, cfg).await.unwrap();

        // 1) unknown but attested machine → denied + recorded pending
        let r = do_login(&core, &jws, Some(&proof)).await.unwrap();
        assert!(r.auth.is_none(), "unknown machine must be denied");
        let id = machine_id(iss);
        let show =
            test_read_api(&core, &root_token, &format!("auth/ferrogate/machines/{id}"), true).await.unwrap().unwrap();
        let data = show.data.unwrap();
        assert_eq!(data["status"], status::PENDING);
        assert_eq!(data["spiffe_id"], iss);
        assert_eq!(data["parent_svid"], "33".repeat(48));

        // 2) admin approves with a policy + ttl
        let appr = json!({ "policies": "default", "ttl_seconds": 600 }).as_object().cloned();
        test_write_api(&core, &root_token, &format!("auth/ferrogate/machines/{id}/approve"), true, appr).await.unwrap();

        // 3) login again → token minted with the approved policies
        let r = do_login(&core, &jws, Some(&proof)).await.unwrap();
        let auth = r.auth.expect("approved machine mints a token");
        // The token store prefixes display_name with the mount type ("ferrogate-").
        assert!(auth.display_name.ends_with(iss), "display_name = {}", auth.display_name);
        assert!(auth.policies.contains(&"default".to_string()));
        assert_eq!(auth.lease.ttl.as_secs(), 600);
        assert_eq!(auth.metadata.get("spiffe_id").map(String::as_str), Some(iss));

        // 4) a captured token replayed WITHOUT a DPoP proof is rejected
        let r = do_login(&core, &jws, None).await.unwrap();
        assert!(r.auth.is_none(), "bare bearer token (no DPoP) must be rejected");

        // 5) wrong audience is rejected even with a valid signature
        let (proof2, jkt2) = mint_dpop(&ed_sk, "POST", "https://evil.example.com", now);
        let jws2 = mint_child(&sk, kid, iss, "https://evil.example.com", &jkt2, now, now + 3600);
        let r = do_login(&core, &jws2, Some(&proof2)).await.unwrap();
        assert!(r.auth.is_none(), "audience mismatch must be rejected");
    }

    /// Mint a userpass user with `policies` and log in, returning its token.
    #[maybe_async::maybe_async]
    async fn make_user_token(core: &dyn VaultCtx, root_token: &str, user: &str, policies: &str) -> String {
        let body = json!({ "password": "pw", "policies": policies, "ttl": 7200 }).as_object().cloned();
        test_write_api(core, root_token, &format!("auth/userpass/users/{user}"), true, body).await.unwrap();
        let mut req = Request::new(format!("auth/userpass/login/{user}"));
        req.operation = Operation::Write;
        req.body = Some(json!({ "password": "pw" }).as_object().cloned().unwrap());
        let resp = core.handle_request(&mut req).await.unwrap().expect("userpass login response");
        resp.auth.expect("userpass login mints a token").client_token
    }

    /// Combined machine+user auth: binding a user token intersects policies,
    /// revokes the user token, and `require_user_token` denies a bare machine
    /// login.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_ferrogate_combined_user_binding() {
        let (_bvault, core, root_token) = new_unseal_test_bastion_vault("test_ferrogate_combined_user_binding").await;
        test_mount_auth_api(&core, &root_token, "ferrogate", "ferrogate").await;
        test_mount_auth_api(&core, &root_token, "userpass", "userpass").await;

        let (sk, pk) = CompositeSecretKey::generate().unwrap();
        let kid = "host-test-combined";
        let aud = "https://vault.example.com";
        let iss = "spiffe://ferrogate.test/host/combined";
        let now = now_secs();
        let ed_sk = SigningKey::from_bytes(&[9u8; 32]);
        let (proof, jkt) = mint_dpop(&ed_sk, "POST", aud, now);
        let jws = mint_child(&sk, kid, iss, aud, &jkt, now, now + 3600);

        let cfg = json!({
            "trust_domain": "ferrogate.test",
            "expected_audience": aud,
            "jwks_source": "static_jwks",
            "static_jwks": jwks_json(kid, &pk),
        })
        .as_object()
        .cloned();
        test_write_api(&core, &root_token, "auth/ferrogate/config", true, cfg).await.unwrap();

        // Record (pending) then approve the machine with two named policies.
        do_login(&core, &jws, Some(&proof)).await.unwrap();
        let id = machine_id(iss);
        let appr = json!({ "policies": "shared,machineonly", "ttl_seconds": 600 }).as_object().cloned();
        test_write_api(&core, &root_token, &format!("auth/ferrogate/machines/{id}/approve"), true, appr).await.unwrap();

        // A user whose policies overlap the machine's only on "shared".
        let user_token = make_user_token(&core, &root_token, "alice", "shared,useronly").await;

        // `make_user_token` gives users a 2h session, well above the machine's 600s.
        let user_ttl: i64 = 7200;

        // Bind: the minted token's named policies = intersection ("shared"),
        // never the machine-only or user-only ones. "default" is baseline.
        let mut req = Request::new("auth/ferrogate/login");
        req.operation = Operation::Write;
        req.body = Some(json!({ "token": jws, "dpop": proof, "user_token": user_token }).as_object().cloned().unwrap());
        let resp = core.handle_request(&mut req).await.unwrap().unwrap();
        let auth = resp.auth.expect("combined login mints a token");
        assert!(auth.policies.contains(&"shared".to_string()), "policies = {:?}", auth.policies);
        assert!(!auth.policies.contains(&"machineonly".to_string()), "machine-only must be dropped");
        assert!(!auth.policies.contains(&"useronly".to_string()), "user-only must be dropped");

        // Regression: the combined session replaces the user token, so it must
        // not be cut short by the machine's own (shorter) approval TTL — that
        // logged operators out of a machine-bound server long before their
        // user session was due to end.
        let combined_ttl = auth.lease.ttl.as_secs() as i64;
        assert!(
            combined_ttl > 600 && combined_ttl <= user_ttl,
            "combined ttl {combined_ttl}s must follow the user's {user_ttl}s, not the machine's 600s"
        );

        // The intermediate user token is revoked — a self-lookup with it fails.
        let mut lk = Request::new("auth/token/lookup-self");
        lk.operation = Operation::Read;
        lk.client_token = user_token.clone();
        assert!(
            core.handle_request(&mut lk).await.is_err() || core.handle_request(&mut lk).await.ok().flatten().is_none(),
            "bound user token must be revoked after binding"
        );

        // Enforce server-side: require_user_token denies a bare machine login.
        let cfg2 = json!({ "require_user_token": true }).as_object().cloned();
        test_write_api(&core, &root_token, "auth/ferrogate/config", true, cfg2).await.unwrap();
        let r = do_login(&core, &jws, Some(&proof)).await.unwrap();
        assert!(r.auth.is_none(), "require_user_token must deny a login with no user_token");
    }

    /// Server-enforced machine identity: with `require_machine_identity` set,
    /// the unauthenticated `requirement` endpoint advertises it, a plain user
    /// token is rejected on a protected path, a root token is exempt, and a
    /// FerroGate machine-bound token is accepted.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_ferrogate_require_machine_identity_enforced() {
        let (_bvault, core, root_token) =
            new_unseal_test_bastion_vault("test_ferrogate_require_machine_identity_enforced").await;
        test_mount_auth_api(&core, &root_token, "ferrogate", "ferrogate").await;
        test_mount_auth_api(&core, &root_token, "userpass", "userpass").await;

        let (sk, pk) = CompositeSecretKey::generate().unwrap();
        let kid = "host-test-rmi";
        let aud = "https://vault.example.com";
        let iss = "spiffe://ferrogate.test/host/rmi";
        let now = now_secs();
        let ed_sk = SigningKey::from_bytes(&[5u8; 32]);
        let (proof, jkt) = mint_dpop(&ed_sk, "POST", aud, now);
        let jws = mint_child(&sk, kid, iss, aud, &jkt, now, now + 3600);

        // Configure the trust anchor AND turn on server-enforced machine identity.
        let cfg = json!({
            "trust_domain": "ferrogate.test",
            "expected_audience": aud,
            "jwks_source": "static_jwks",
            "static_jwks": jwks_json(kid, &pk),
            "require_machine_identity": true,
        })
        .as_object()
        .cloned();
        test_write_api(&core, &root_token, "auth/ferrogate/config", true, cfg).await.unwrap();

        // The flag round-trips through read_config.
        let rc = test_read_api(&core, &root_token, "auth/ferrogate/config", true).await.unwrap().unwrap();
        assert_eq!(rc.data.unwrap()["require_machine_identity"], true);

        // The unauthenticated requirement endpoint advertises it (no token).
        let mut rq = Request::new("auth/ferrogate/requirement");
        rq.operation = Operation::Read;
        let resp = core.handle_request(&mut rq).await.unwrap().expect("requirement response");
        let data = resp.data.unwrap();
        assert_eq!(data["require_machine_identity"], true);
        assert_eq!(data["expected_audience"], aud);

        // A plain userpass token is now rejected on a protected (non-unauth,
        // non-root) path.
        let user_token = make_user_token(&core, &root_token, "bob", "default").await;
        let mut lk = Request::new("auth/token/lookup-self");
        lk.operation = Operation::Read;
        lk.client_token = user_token.clone();
        assert!(
            core.handle_request(&mut lk).await.is_err(),
            "plain user token must be denied when the server requires machine identity"
        );

        // A root token stays exempt (bootstrap / break-glass).
        let mut lkr = Request::new("auth/token/lookup-self");
        lkr.operation = Operation::Read;
        lkr.client_token = root_token.clone();
        assert!(
            core.handle_request(&mut lkr).await.is_ok(),
            "root token must remain exempt from the machine-identity gate"
        );

        // A FerroGate machine-bound token is accepted. Record (pending) → approve
        // with root → combined login mints a token carrying `spiffe_id`.
        do_login(&core, &jws, Some(&proof)).await.unwrap();
        let id = machine_id(iss);
        let appr = json!({ "policies": "default", "ttl_seconds": 600 }).as_object().cloned();
        test_write_api(&core, &root_token, &format!("auth/ferrogate/machines/{id}/approve"), true, appr).await.unwrap();
        let machine_token = {
            let mut req = Request::new("auth/ferrogate/login");
            req.operation = Operation::Write;
            req.body =
                Some(json!({ "token": jws, "dpop": proof, "user_token": user_token }).as_object().cloned().unwrap());
            let resp = core.handle_request(&mut req).await.unwrap().unwrap();
            resp.auth.expect("combined login mints a machine-bound token").client_token
        };
        let mut lkm = Request::new("auth/token/lookup-self");
        lkm.operation = Operation::Read;
        lkm.client_token = machine_token;
        assert!(core.handle_request(&mut lkm).await.is_ok(), "a FerroGate machine-bound token must be accepted");
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_ferrogate_root_bootstrap() {
        let (_bvault, core, root_token) = new_unseal_test_bastion_vault("test_ferrogate_root_bootstrap").await;
        test_mount_auth_api(&core, &root_token, "ferrogate", "ferrogate").await;

        let (sk, pk) = CompositeSecretKey::generate().unwrap();
        let kid = "host-test-1";
        let aud = "https://vault.example.com";
        let now = now_secs();
        let ed_sk = SigningKey::from_bytes(&[7u8; 32]);
        let (proof, jkt) = mint_dpop(&ed_sk, "POST", aud, now);

        let cfg = json!({
            "trust_domain": "ferrogate.test",
            "expected_audience": aud,
            "jwks_source": "static_jwks",
            "static_jwks": jwks_json(kid, &pk),
        })
        .as_object()
        .cloned();
        test_write_api(&core, &root_token, "auth/ferrogate/config", true, cfg).await.unwrap();

        let iss1 = "spiffe://ferrogate.test/host/first";
        let jws1 = mint_child(&sk, kid, iss1, aud, &jkt, now, now + 3600);

        // First machine logs in WITH the root token while none are approved →
        // auto-approved and a token is minted immediately (bootstrap_policies).
        let r = do_request(&core, "auth/ferrogate/login", &jws1, Some(&proof), &root_token).await.unwrap();
        let auth = r.auth.expect("first machine is bootstrap-approved and minted");
        assert!(auth.policies.contains(&"default".to_string()));
        let id1 = machine_id(iss1);
        let show =
            test_read_api(&core, &root_token, &format!("auth/ferrogate/machines/{id1}"), true).await.unwrap().unwrap();
        let data = show.data.unwrap();
        assert_eq!(data["status"], status::APPROVED);
        assert_eq!(data["approver"], "bootstrap(root)");

        // Second machine, same conditions (root token presented) → NOT
        // auto-approved, because one machine is already approved. Goes pending.
        let iss2 = "spiffe://ferrogate.test/host/second";
        let jws2 = mint_child(&sk, kid, iss2, aud, &jkt, now, now + 3600);
        let r = do_request(&core, "auth/ferrogate/login", &jws2, Some(&proof), &root_token).await.unwrap();
        assert!(r.auth.is_none(), "second machine must not bootstrap");
        let id2 = machine_id(iss2);
        let show =
            test_read_api(&core, &root_token, &format!("auth/ferrogate/machines/{id2}"), true).await.unwrap().unwrap();
        assert_eq!(show.data.unwrap()["status"], status::PENDING);

        // Self-poll status endpoint: first machine is approved, an unseen one is unknown.
        let r = do_request(&core, "auth/ferrogate/status", &jws1, Some(&proof), "").await.unwrap();
        assert_eq!(r.data.unwrap()["status"], status::APPROVED);

        let iss3 = "spiffe://ferrogate.test/host/never";
        let jws3 = mint_child(&sk, kid, iss3, aud, &jkt, now, now + 3600);
        let r = do_request(&core, "auth/ferrogate/status", &jws3, Some(&proof), "").await.unwrap();
        assert_eq!(r.data.unwrap()["status"], "unknown");
    }

    /// The verifier must consume the *real* JWKS served by the live dev CMIS
    /// (captured from `ferrogate.v1.MachineIdentity/JWKS` on segdc1vds0005,
    /// CMIS 0.13.1). Proves BastionVault's vendored `ferro-child-verify` parses
    /// production CMIS output — including the `x-ferrogate-crl` extension it
    /// ignores — and that the composite public key decodes.
    #[test]
    fn test_real_cmis_jwks_parses() {
        use ferro_child_verify::JwkSet;
        use ferro_crypto::composite::CompositePublicKey;

        let raw = include_str!("../../crates/bv-auth-ferrogate/src/testdata/cmis_dev_jwks.json");
        let jwks = JwkSet::from_json(raw).expect("real CMIS JWKS parses");
        assert_eq!(jwks.keys.len(), 1);
        let k = &jwks.keys[0];
        assert_eq!(k.kty, "FERROGATE-COMPOSITE");
        assert_eq!(k.kid, "cmis-dev-1");
        let pk_bytes = URL_SAFE_NO_PAD.decode(k.public.as_bytes()).expect("pub is base64url");
        CompositePublicKey::from_concat_bytes(&pk_bytes).expect("composite public key decodes");
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_ferrogate_login_svid_accept() {
        use ferro_svid_verify::{CRL_SIGNING_CONTEXT, SVID_SIGNING_CONTEXT, SVID_TYP};

        let (_bvault, core, root_token) = new_unseal_test_bastion_vault("test_ferrogate_login_svid_accept").await;
        test_mount_auth_api(&core, &root_token, "ferrogate", "ferrogate").await;

        let (sk, pk) = CompositeSecretKey::generate().unwrap();
        let kid = "cmis-dev-1";
        let now = now_secs();
        let iss = "spiffe://ferrogate.test/cmis";
        let sub = "spiffe://ferrogate.test/host/svidhost";

        // Mint a host SVID (typ ferrogate-svid+jwt) signed by the composite key.
        let header = json!({ "alg": CHILD_ALG, "typ": SVID_TYP, "kid": kid });
        let claims = json!({
            "iss": iss, "sub": sub, "iat": now, "nbf": now - 60, "exp": now + 3600,
            "cnf": { "jkt": "x" },
            "attest": { "ek_cert_sha384": "ab".repeat(48), "pcr_digest_sha384": "cd".repeat(48), "policy_id": "1" },
        });
        let h = b64(&serde_json::to_vec(&header).unwrap());
        let p = b64(&serde_json::to_vec(&claims).unwrap());
        let si = format!("{h}.{p}");
        let svid_sig = sk.sign(SVID_SIGNING_CONTEXT, si.as_bytes()).unwrap();
        let svid = format!("{si}.{}", b64(&svid_sig.to_concat_bytes()));

        // Mint a fresh, signed, empty CRL. The signed payload is the struct-
        // ordered compact JSON of CrlBody (issued_at, number, entries).
        let crl_body = format!("{{\"issued_at\":{now},\"number\":1,\"entries\":[]}}");
        let crl_sig = sk.sign(CRL_SIGNING_CONTEXT, crl_body.as_bytes()).unwrap();
        let jwks = format!(
            "{{\"keys\":[{{\"kty\":\"FERROGATE-COMPOSITE\",\"kid\":\"{kid}\",\"pub\":\"{}\"}}],\
             \"x-ferrogate-crl\":{{\"body\":{crl_body},\"signer_kid\":\"{kid}\",\"signature_b64\":\"{}\"}}}}",
            b64(&pk.to_concat_bytes()),
            b64(&crl_sig.to_concat_bytes()),
        );

        // Configure with accept_svid OFF first.
        let cfg = json!({
            "trust_domain": "ferrogate.test",
            "expected_audience": "https://vault.example.com",
            "jwks_source": "static_jwks",
            "static_jwks": jwks,
            "accept_svid": false,
        })
        .as_object()
        .cloned();
        test_write_api(&core, &root_token, "auth/ferrogate/config", true, cfg).await.unwrap();

        // 1) SVID presented while accept_svid is off → denied.
        let r = do_login(&core, &svid, None).await.unwrap();
        assert!(r.auth.is_none(), "direct SVID must be denied when accept_svid is off");

        // 2) Enable accept_svid → unknown SVID host recorded pending.
        let on = json!({ "accept_svid": true }).as_object().cloned();
        test_write_api(&core, &root_token, "auth/ferrogate/config", true, on).await.unwrap();
        let r = do_login(&core, &svid, None).await.unwrap();
        assert!(r.auth.is_none(), "unknown SVID host must be pending");

        // 3) Approve, then the SVID login mints a token (CRL checked, host not revoked).
        let id = machine_id(sub);
        let appr = json!({ "policies": "default", "ttl_seconds": 600 }).as_object().cloned();
        test_write_api(&core, &root_token, &format!("auth/ferrogate/machines/{id}/approve"), true, appr).await.unwrap();
        let r = do_login(&core, &svid, None).await.unwrap();
        let auth = r.auth.expect("approved SVID host mints a token");
        assert!(auth.policies.contains(&"default".to_string()));
    }

    /// Live end-to-end fetch of the JWKS from a real CMIS over the `cmis_grpc`
    /// source (plaintext — the dev CMIS speaks cleartext gRPC). Ignored by
    /// default; run against the dev CMIS with an SSH tunnel:
    ///
    /// ```text
    /// ssh -f -N -L 18443:127.0.0.1:8443 felipe@segdc1vds0005.fgv.br
    /// FERROGATE_CMIS_ENDPOINT=127.0.0.1:18443 \
    ///   cargo test --lib ferrogate::test::test_cmis_grpc_live_fetch -- --ignored --nocapture
    /// ```
    #[cfg(not(feature = "sync_handler"))]
    #[tokio::test]
    #[ignore = "requires a live CMIS at $FERROGATE_CMIS_ENDPOINT or $FERROGATE_CMIS_SRV (e.g. an SSH tunnel to segdc1vds0005:8443, or the HML SRV _ferrogate-hml._tcp.esi.fgv.br)"]
    async fn test_cmis_grpc_live_fetch() {
        use ferro_child_verify::JwkSet;

        // Either FERROGATE_CMIS_SRV (a DNS SRV owner name → HA failover path) or
        // FERROGATE_CMIS_ENDPOINT (a single host:port) must be set; SRV takes
        // precedence, matching the mount.
        let srv = std::env::var("FERROGATE_CMIS_SRV").unwrap_or_default();
        let endpoint = std::env::var("FERROGATE_CMIS_ENDPOINT").unwrap_or_default();
        assert!(!srv.is_empty() || !endpoint.is_empty(), "set FERROGATE_CMIS_SRV or FERROGATE_CMIS_ENDPOINT");
        // If FERROGATE_CMIS_SPKI_PIN (hex SHA-384) is set, exercise the hybrid
        // PQ-TLS path; otherwise plaintext. CMIS >= 0.15.0 is TLS-only.
        let pin = std::env::var("FERROGATE_CMIS_SPKI_PIN").ok();
        let cfg = crate::modules::credential::ferrogate::FerroGateConfig {
            jwks_source: crate::modules::credential::ferrogate::jwks_source::CMIS_GRPC.to_string(),
            cmis_endpoint: endpoint,
            cmis_srv: srv,
            cmis_tls_enable: pin.is_some(),
            cmis_spki_pins: pin.into_iter().collect(),
            // With FERROGATE_CMIS_SAME_HOST set, exercises the host-local
            // candidate fallback (host.containers.internal → loopback →
            // configured) — from a dev laptop the first two fail and the
            // configured endpoint must still win.
            cmis_same_host: std::env::var("FERROGATE_CMIS_SAME_HOST").is_ok(),
            ..Default::default()
        };

        let json = crate::modules::credential::ferrogate::cmis::fetch_jwks_json(&cfg, "")
            .await
            .expect("fetch JWKS from live CMIS");
        let jwks = JwkSet::from_json(&json).expect("live JWKS parses");
        assert!(jwks.keys.iter().any(|k| k.kty == "FERROGATE-COMPOSITE"), "expected a composite key");
        eprintln!(
            "live CMIS JWKS: {} key(s), kids={:?}",
            jwks.keys.len(),
            jwks.keys.iter().map(|k| k.kid.clone()).collect::<Vec<_>>()
        );
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_ferrogate_admin_lifecycle() {
        let (_bvault, core, root_token) = new_unseal_test_bastion_vault("test_ferrogate_admin_lifecycle").await;

        // mount ferrogate at auth/ferrogate
        test_mount_auth_api(&core, &root_token, "ferrogate", "ferrogate").await;

        // write + read config
        let cfg = json!({
            "trust_domain": "ferrogate.test",
            "expected_audience": "https://vault.example.com",
            "jwks_source": "static_jwks",
        })
        .as_object()
        .cloned();
        let resp = test_write_api(&core, &root_token, "auth/ferrogate/config", true, cfg).await;
        assert!(resp.is_ok());
        let resp = test_read_api(&core, &root_token, "auth/ferrogate/config", true).await.unwrap().unwrap();
        let data = resp.data.unwrap();
        assert_eq!(data["trust_domain"], "ferrogate.test");
        assert_eq!(data["bootstrap_root_auto_approve"], true);

        // register a machine (admin pre-registration / Phase-1 seed)
        let reg = json!({ "spiffe_id": SPIFFE }).as_object().cloned();
        let resp = test_write_api(&core, &root_token, "auth/ferrogate/register", true, reg).await.unwrap().unwrap();
        let id = resp.data.unwrap()["id"].as_str().unwrap().to_string();
        assert_eq!(id, machine_id(SPIFFE));

        // show → pending
        let resp =
            test_read_api(&core, &root_token, &format!("auth/ferrogate/machines/{id}"), true).await.unwrap().unwrap();
        assert_eq!(resp.data.unwrap()["status"], status::PENDING);

        // approve with policies + ttl
        let appr = json!({ "policies": "default,reader", "ttl_seconds": 3600 }).as_object().cloned();
        let resp =
            test_write_api(&core, &root_token, &format!("auth/ferrogate/machines/{id}/approve"), true, appr).await;
        assert!(resp.is_ok());
        let resp =
            test_read_api(&core, &root_token, &format!("auth/ferrogate/machines/{id}"), true).await.unwrap().unwrap();
        let data = resp.data.unwrap();
        assert_eq!(data["status"], status::APPROVED);
        assert_eq!(data["ttl_seconds"], 3600);

        // revoke
        let resp =
            test_write_api(&core, &root_token, &format!("auth/ferrogate/machines/{id}/revoke"), true, None).await;
        assert!(resp.is_ok());
        let resp =
            test_read_api(&core, &root_token, &format!("auth/ferrogate/machines/{id}"), true).await.unwrap().unwrap();
        assert_eq!(resp.data.unwrap()["status"], status::REVOKED);

        // login is stubbed in Phase 1
        let mut req = Request::new("auth/ferrogate/login");
        req.operation = Operation::Write;
        req.body = json!({ "token": "x" }).as_object().cloned();
        let resp = core.handle_request(&mut req).await;
        assert!(resp.is_err() || matches!(resp, Ok(Some(Response { auth: None, .. }))));
    }

    // ── self-enrolment (unauthenticated) ───────────────────────────────────

    /// POST an unauthenticated self-enrolment request from source `ip`.
    #[maybe_async::maybe_async]
    async fn do_enroll(core: &dyn VaultCtx, spiffe_id: &str, ip: &str) -> Response {
        let mut req = Request::new("auth/ferrogate/enroll");
        req.operation = Operation::Write;
        let mut body = serde_json::Map::new();
        body.insert("spiffe_id".to_string(), json!(spiffe_id));
        req.body = Some(body);
        if !ip.is_empty() {
            req.connection =
                Some(crate::logical::connection::Connection { peer_addr: ip.to_string(), ..Default::default() });
        }
        core.handle_request(&mut req).await.unwrap().expect("enroll response")
    }

    fn enroll_error(resp: &Response) -> String {
        resp.data.as_ref().and_then(|d| d.get("error")).and_then(|e| e.as_str()).unwrap_or_default().to_string()
    }

    /// End-to-end: a machine self-enrols (pending), an admin approves it, and
    /// the machine then authenticates through the normal attested `login` flow.
    /// Self-enrol never mints a token; re-enrolling never downgrades the record.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_ferrogate_self_enroll_lifecycle() {
        let (_bvault, core, root_token) = new_unseal_test_bastion_vault("test_ferrogate_self_enroll_lifecycle").await;
        test_mount_auth_api(&core, &root_token, "ferrogate", "ferrogate").await;

        let (sk, pk) = CompositeSecretKey::generate().unwrap();
        let kid = "host-enroll-1";
        let aud = "https://vault.example.com";
        let iss = "spiffe://ferrogate.test/host/enroll";
        let now = now_secs();
        let ed_sk = SigningKey::from_bytes(&[3u8; 32]);
        let (proof, jkt) = mint_dpop(&ed_sk, "POST", aud, now);
        let jws = mint_child(&sk, kid, iss, aud, &jkt, now, now + 3600);

        let cfg = json!({
            "trust_domain": "ferrogate.test",
            "expected_audience": aud,
            "jwks_source": "static_jwks",
            "static_jwks": jwks_json(kid, &pk),
            "self_enroll_enabled": true,
        })
        .as_object()
        .cloned();
        test_write_api(&core, &root_token, "auth/ferrogate/config", true, cfg).await.unwrap();

        // Self-enrol → pending, flagged self_enrolled.
        let r = do_enroll(&core, iss, "203.0.113.9").await;
        let data = r.data.unwrap();
        assert_eq!(data["status"], status::PENDING);
        assert_eq!(data["spiffe_id"], iss);
        let id = machine_id(iss);
        assert_eq!(data["id"], id);

        let show =
            test_read_api(&core, &root_token, &format!("auth/ferrogate/machines/{id}"), true).await.unwrap().unwrap();
        let sd = show.data.unwrap();
        assert_eq!(sd["status"], status::PENDING);
        assert_eq!(sd["self_enrolled"], true);

        // Still pending → attested login is denied.
        let r = do_login(&core, &jws, Some(&proof)).await.unwrap();
        assert!(r.auth.is_none(), "a pending self-enrolled machine must not authenticate");

        // Admin approves; the pre-approved machine now authenticates via login.
        let appr = json!({ "policies": "default", "ttl_seconds": 600 }).as_object().cloned();
        test_write_api(&core, &root_token, &format!("auth/ferrogate/machines/{id}/approve"), true, appr).await.unwrap();
        let r = do_login(&core, &jws, Some(&proof)).await.unwrap();
        let auth = r.auth.expect("approved self-enrolled machine mints a token");
        assert!(auth.policies.contains(&"default".to_string()));

        // Re-enrol is idempotent and never downgrades the approved record.
        let r = do_enroll(&core, iss, "203.0.113.9").await;
        assert_eq!(r.data.unwrap()["status"], status::APPROVED);
    }

    /// Self-enrolment is refused (and records nothing) unless the mount opts in.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_ferrogate_self_enroll_disabled_by_default() {
        let (_bvault, core, root_token) =
            new_unseal_test_bastion_vault("test_ferrogate_self_enroll_disabled_by_default").await;
        test_mount_auth_api(&core, &root_token, "ferrogate", "ferrogate").await;

        let iss = "spiffe://ferrogate.test/host/nope";
        let r = do_enroll(&core, iss, "10.0.0.1").await;
        assert!(enroll_error(&r).starts_with("self_enroll_disabled"), "got: {}", enroll_error(&r));

        // Nothing was persisted.
        let id = machine_id(iss);
        let show = test_read_api(&core, &root_token, &format!("auth/ferrogate/machines/{id}"), true).await.unwrap();
        assert!(show.is_none(), "a disabled endpoint must not create a record");
    }

    /// Allow-list / block-list gating: a block-list match wins over the
    /// allow-list, and a non-empty allow-list rejects unmatched callers. Rules
    /// match either the source IP (IP/CIDR entries) or the claimed identity.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_ferrogate_self_enroll_allow_block_lists() {
        let (_bvault, core, root_token) =
            new_unseal_test_bastion_vault("test_ferrogate_self_enroll_allow_block_lists").await;
        test_mount_auth_api(&core, &root_token, "ferrogate", "ferrogate").await;

        let cfg = json!({
            "self_enroll_enabled": true,
            "self_enroll_allowlist": "10.0.0.0/24,spiffe://ferrogate.test/host/good",
            "self_enroll_blocklist": "203.0.113.66,spiffe://ferrogate.test/host/bad*",
        })
        .as_object()
        .cloned();
        test_write_api(&core, &root_token, "auth/ferrogate/config", true, cfg).await.unwrap();

        // Blocked by source IP even though the id would otherwise be allowed.
        let r = do_enroll(&core, "spiffe://ferrogate.test/host/good", "203.0.113.66").await;
        assert!(enroll_error(&r).starts_with("self_enroll_denied"), "IP block: {}", enroll_error(&r));

        // Block-list (id prefix) wins over an allow-listed IP.
        let r = do_enroll(&core, "spiffe://ferrogate.test/host/badactor", "10.0.0.5").await;
        assert!(enroll_error(&r).starts_with("self_enroll_denied"), "id block wins: {}", enroll_error(&r));

        // Allowed by CIDR.
        let r = do_enroll(&core, "spiffe://ferrogate.test/host/viacidr", "10.0.0.5").await;
        assert_eq!(r.data.unwrap()["status"], status::PENDING);

        // Allowed by exact id from an out-of-range IP.
        let r = do_enroll(&core, "spiffe://ferrogate.test/host/good", "198.51.100.1").await;
        assert_eq!(r.data.unwrap()["status"], status::PENDING);

        // Non-empty allow-list rejects an unmatched caller.
        let r = do_enroll(&core, "spiffe://ferrogate.test/host/other", "198.51.100.1").await;
        assert!(enroll_error(&r).starts_with("self_enroll_denied"), "not allow-listed: {}", enroll_error(&r));
    }

    /// The per-source-IP rate limit blunts pending-queue flooding; a different
    /// IP keeps its own budget.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_ferrogate_self_enroll_rate_limit() {
        let (_bvault, core, root_token) = new_unseal_test_bastion_vault("test_ferrogate_self_enroll_rate_limit").await;
        test_mount_auth_api(&core, &root_token, "ferrogate", "ferrogate").await;

        let cfg = json!({ "self_enroll_enabled": true, "self_enroll_rate_limit_per_min": 2 }).as_object().cloned();
        test_write_api(&core, &root_token, "auth/ferrogate/config", true, cfg).await.unwrap();

        let ip = "192.0.2.7";
        assert_eq!(
            do_enroll(&core, "spiffe://ferrogate.test/host/r1", ip).await.data.unwrap()["status"],
            status::PENDING
        );
        assert_eq!(
            do_enroll(&core, "spiffe://ferrogate.test/host/r2", ip).await.data.unwrap()["status"],
            status::PENDING
        );
        let r = do_enroll(&core, "spiffe://ferrogate.test/host/r3", ip).await;
        assert!(enroll_error(&r).starts_with("rate_limited"), "3rd from same IP: {}", enroll_error(&r));

        // A different source IP has its own budget.
        let r = do_enroll(&core, "spiffe://ferrogate.test/host/r4", "192.0.2.8").await;
        assert_eq!(r.data.unwrap()["status"], status::PENDING);
    }

    // ── namespaces (T574) ──────────────────────────────────────────────────

    /// Configure the mount for a fresh composite key and approve machine `iss`
    /// with `policies`; returns its child token, DPoP proof and machine id.
    #[maybe_async::maybe_async]
    async fn approved_machine(
        core: &dyn VaultCtx,
        root_token: &str,
        iss: &str,
        seed: u8,
        policies: &str,
    ) -> (String, String, String) {
        let (sk, pk) = CompositeSecretKey::generate().unwrap();
        let kid = format!("host-ns-{seed}");
        let aud = "https://vault.example.com";
        let now = now_secs();
        let (proof, jkt) = mint_dpop(&SigningKey::from_bytes(&[seed; 32]), "POST", aud, now);
        let jws = mint_child(&sk, &kid, iss, aud, &jkt, now, now + 3600);
        let cfg = json!({
            "trust_domain": "ferrogate.test",
            "expected_audience": aud,
            "jwks_source": "static_jwks",
            "static_jwks": jwks_json(&kid, &pk),
        })
        .as_object()
        .cloned();
        test_write_api(core, root_token, "auth/ferrogate/config", true, cfg).await.unwrap();
        let reg = json!({ "spiffe_id": iss }).as_object().cloned();
        test_write_api(core, root_token, "auth/ferrogate/register", true, reg).await.unwrap();
        let id = machine_id(iss);
        let appr = json!({ "policies": policies, "ttl_seconds": 600 }).as_object().cloned();
        test_write_api(core, root_token, &format!("auth/ferrogate/machines/{id}/approve"), true, appr).await.unwrap();
        (jws, proof, id)
    }

    /// A FerroGate login naming namespace `ns` (none when `None`), optionally
    /// binding `user_token`. The handler's error is returned, not unwrapped.
    #[maybe_async::maybe_async]
    async fn login_in(
        core: &dyn VaultCtx,
        jws: &str,
        proof: &str,
        ns: Option<&str>,
        user_token: Option<&str>,
    ) -> Result<Option<Response>, RvError> {
        let mut req = Request::new("auth/ferrogate/login");
        req.operation = Operation::Write;
        let mut body = json!({ "token": jws, "dpop": proof }).as_object().cloned().unwrap();
        if let Some(ut) = user_token {
            body.insert("user_token".to_string(), json!(ut));
        }
        req.body = Some(body);
        if let Some(ns) = ns {
            req.headers = Some(HashMap::from([("x-bastionvault-namespace".to_string(), ns.to_string())]));
        }
        core.handle_request(&mut req).await
    }

    fn bound_ns(auth: &crate::logical::Auth) -> String {
        auth.metadata.get("namespace_path").cloned().unwrap_or_default()
    }

    fn refused_with(r: Result<Option<Response>, RvError>, code: &str) {
        match r {
            Err(RvError::ErrResponseStatus(403, msg)) => assert!(msg.starts_with(code), "{msg}"),
            other => panic!("expected a 403 {code}, got {:?}", other.map(|o| o.map(|r| r.data))),
        }
    }

    /// Whether `token` still resolves (a refused combined login must not have
    /// revoked the user's session).
    #[maybe_async::maybe_async]
    async fn token_is_live(core: &dyn VaultCtx, token: &str) -> bool {
        let mut lk = Request::new("auth/token/lookup-self");
        lk.operation = Operation::Read;
        lk.client_token = token.to_string();
        matches!(core.handle_request(&mut lk).await, Ok(Some(_)))
    }

    /// A machine-only login: no assignment keeps today's root binding; an
    /// assignment sends the unscoped login to the machine's first namespace,
    /// refuses a namespace outside it, and is keyed by the machine id.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_ferrogate_machine_namespace_assignment() {
        let (_bvault, core, root_token) = new_unseal_test_bastion_vault("test_ferrogate_machine_ns").await;
        test_mount_auth_api(&core, &root_token, "ferrogate", "ferrogate").await;
        let ns_store =
            core.module_manager().get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME).and_then(|m| m.store()).unwrap();
        ns_store.create("dti", NamespaceQuotas::default(), false).await.unwrap();
        ns_store.create("dti/esi", NamespaceQuotas::default(), false).await.unwrap();
        let assignments = NsAssignmentStore::new(&core).unwrap();
        let (jws, proof, id) =
            approved_machine(&core, &root_token, "spiffe://ferrogate.test/host/ns-m", 21, "default").await;

        // No record: root-bound, as before, and the session names its machine.
        let auth = login_in(&core, &jws, &proof, None, None).await.unwrap().unwrap().auth.unwrap();
        assert_eq!(bound_ns(&auth), "");
        assert_eq!(auth.metadata.get("machine_id"), Some(&id));
        assert_eq!(auth.metadata.get("mount_path").map(String::as_str), Some("ferrogate/"));

        // Assigned to dti/esi: an unscoped login lands there.
        assignments.set(&ns_store, "ferrogate/", &id, vec!["dti/esi".into()]).await.unwrap().unwrap();
        let auth = login_in(&core, &jws, &proof, None, None).await.unwrap().unwrap().auth.unwrap();
        assert_eq!(bound_ns(&auth), "dti/esi");
        assert!(!auth.metadata.get("namespace_id").cloned().unwrap_or_default().is_empty());

        // Explicitly named: inside the assignment binds, outside is refused.
        let auth = login_in(&core, &jws, &proof, Some("dti/esi"), None).await.unwrap().unwrap().auth.unwrap();
        assert_eq!(bound_ns(&auth), "dti/esi");
        refused_with(login_in(&core, &jws, &proof, Some("dti"), None).await, "namespace_not_assigned");
        refused_with(login_in(&core, &jws, &proof, Some("/"), None).await, "namespace_not_assigned");
        assert!(login_in(&core, &jws, &proof, Some("nope"), None).await.is_err(), "unknown namespace fails closed");

        // The assignment is the machine's: one keyed by another name is ignored.
        assignments.delete("ferrogate/", &id).await.unwrap();
        assignments.set(&ns_store, "ferrogate/", "someone-else", vec!["dti".into()]).await.unwrap().unwrap();
        let auth = login_in(&core, &jws, &proof, None, None).await.unwrap().unwrap().auth.unwrap();
        assert_eq!(bound_ns(&auth), "", "no record for this machine: back to root");
    }

    /// A combined login is bound to the user session's namespace, so tenant
    /// policies resolve where the user's did; the machine's assignment must
    /// permit it, the login cannot move the session elsewhere, and a refused
    /// combined login leaves the user's token alive.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_ferrogate_combined_login_follows_the_user_namespace() {
        let (_bvault, core, root_token) = new_unseal_test_bastion_vault("test_ferrogate_combined_ns").await;
        test_mount_auth_api(&core, &root_token, "ferrogate", "ferrogate").await;
        test_mount_auth_api(&core, &root_token, "userpass", "userpass").await;
        let ns_store =
            core.module_manager().get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME).and_then(|m| m.store()).unwrap();
        for ns in ["dti", "dti/esi", "other"] {
            ns_store.create(ns, NamespaceQuotas::default(), false).await.unwrap();
        }
        let assignments = NsAssignmentStore::new(&core).unwrap();
        // The user is assigned dti/esi, so their unscoped login lands there.
        assignments.set(&ns_store, "userpass/", "alice", vec!["dti/esi".into()]).await.unwrap().unwrap();
        let (jws, proof, id) =
            approved_machine(&core, &root_token, "spiffe://ferrogate.test/host/ns-c", 22, "esi-admin,machineonly")
                .await;

        // Unassigned machine: the combined session stays in dti/esi with the
        // intersection, owned by the user and not naming the machine.
        let user_token = make_user_token(&core, &root_token, "alice", "esi-admin,useronly").await;
        let auth = login_in(&core, &jws, &proof, None, Some(&user_token)).await.unwrap().unwrap().auth.unwrap();
        assert_eq!(bound_ns(&auth), "dti/esi", "the combined session must not fall back to root");
        assert!(auth.policies.contains(&"esi-admin".to_string()), "{:?}", auth.policies);
        assert_eq!(auth.metadata.get("username").map(String::as_str), Some("alice"));
        assert!(!auth.metadata.contains_key("machine_id"), "a combined session must not look machine-only");
        // T575: both principals, so the kernel can require both assignments.
        assert_eq!(auth.metadata.get("combined_machine_id"), Some(&id));
        assert_eq!(auth.metadata.get("combined_user_mount").map(String::as_str), Some("userpass/"));
        assert!(!token_is_live(&core, &user_token).await, "the bound user token is revoked");

        // Machine assigned elsewhere: refused, and the user's session survives.
        assignments.set(&ns_store, "ferrogate/", &id, vec!["other".into()]).await.unwrap().unwrap();
        let user_token = make_user_token(&core, &root_token, "alice", "esi-admin,useronly").await;
        refused_with(login_in(&core, &jws, &proof, None, Some(&user_token)).await, "namespace_not_assigned");
        assert!(token_is_live(&core, &user_token).await, "a refused combined login must not revoke the user token");

        // Naming another namespace cannot move the session out of the user's.
        assignments.set(&ns_store, "ferrogate/", &id, vec!["dti".into()]).await.unwrap().unwrap();
        refused_with(login_in(&core, &jws, &proof, Some("dti"), Some(&user_token)).await, "namespace_mismatch");
        assert!(token_is_live(&core, &user_token).await);

        // Assigned to an ancestor: dti/esi is covered, the login succeeds.
        let auth =
            login_in(&core, &jws, &proof, Some("dti/esi"), Some(&user_token)).await.unwrap().unwrap().auth.unwrap();
        assert_eq!(bound_ns(&auth), "dti/esi");
    }

    /// `sys/capabilities-self`'s `namespace_operable` for `token` in `ns`: the
    /// request pipeline's own operability verdict.
    #[maybe_async::maybe_async]
    async fn operable_in(core: &dyn VaultCtx, token: &str, ns: &str) -> bool {
        let mut req = Request::new("sys/capabilities-self");
        req.operation = Operation::Write;
        req.client_token = token.to_string();
        req.body = json!({ "paths": ["sys/mounts"] }).as_object().cloned();
        req.headers = Some(HashMap::from([("x-bastionvault-namespace".to_string(), ns.to_string())]));
        let data = core.handle_request(&mut req).await.unwrap().and_then(|r| r.data).expect("capabilities-self data");
        data["namespace_operable"].as_bool().expect("namespace_operable is a bool")
    }

    /// T575, end to end: a combined session bound in `dti` reaches the sibling
    /// `other` through assignment only while the user's and the machine's
    /// records both cover it, and the open session follows the records live.
    /// (Bound in a tenant, not at root: a root entry covers every namespace.)
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_ferrogate_combined_session_reaches_a_namespace_both_principals_allow() {
        let (_bvault, core, root_token) = new_unseal_test_bastion_vault("test_ferrogate_combined_both").await;
        test_mount_auth_api(&core, &root_token, "ferrogate", "ferrogate").await;
        test_mount_auth_api(&core, &root_token, "userpass", "userpass").await;
        let ns_store =
            core.module_manager().get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME).and_then(|m| m.store()).unwrap();
        for ns in ["dti", "other", "third"] {
            ns_store.create(ns, NamespaceQuotas::default(), false).await.unwrap();
        }
        let assignments = NsAssignmentStore::new(&core).unwrap();
        // felipe may use dti and other; his unscoped login lands in dti.
        assignments.set(&ns_store, "userpass/", "felipe", vec!["dti".into(), "other".into()]).await.unwrap().unwrap();
        let (jws, proof, id) =
            approved_machine(&core, &root_token, "spiffe://ferrogate.test/host/ns-b", 23, "esi-admin").await;
        assignments.set(&ns_store, "ferrogate/", &id, vec!["dti".into()]).await.unwrap().unwrap();

        let user_token = make_user_token(&core, &root_token, "felipe", "esi-admin").await;
        let resp = login_in(&core, &jws, &proof, None, Some(&user_token)).await.unwrap().unwrap();
        let auth = resp.auth.unwrap();
        assert_eq!(bound_ns(&auth), "dti", "the combined session follows the user's login namespace");
        let token = auth.client_token.clone();
        assert!(operable_in(&core, &token, "dti").await);

        // Only the user may use `other`: the combined session may not.
        assert!(!operable_in(&core, &token, "other").await, "the user's record alone must not widen");

        // Both may: widened, on the open session, without a new login.
        assignments.set(&ns_store, "ferrogate/", &id, vec!["dti".into(), "other".into()]).await.unwrap().unwrap();
        assert!(operable_in(&core, &token, "other").await, "both principals allow other");
        assert!(!operable_in(&core, &token, "third").await, "neither record covers third");

        // The user's record gone: only the machine's remains, strict again.
        assignments.delete("userpass/", "felipe").await.unwrap();
        assert!(!operable_in(&core, &token, "other").await, "the machine's record alone must not widen");
    }
}

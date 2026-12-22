//! The viewer against the real engine (`bv_engine_third_party::service`) over
//! an in-memory store, with only the HTTP hop left out: what the viewer
//! signs is what the vault verifies, and the vault's answers mean what the
//! viewer takes them to mean.

use std::{
    collections::BTreeMap,
    future::Future,
    sync::{
        atomic::{AtomicI64, Ordering},
        Arc, Mutex,
    },
};

use bv_engine_third_party::{
    model::{GrantKind, GrantMode, GrantRecord, GrantState, ItemRef, ItemType},
    service::{AuditSink, ItemSource, NewGrant, Service, ShareAuthorizer},
    viewer_request,
};
use bv_errors::RvError;
use bv_kernel_api::policy::ExternalShareLimits;
use bv_storage::{Storage, StorageEntry};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::{
    app::{App, AppConfig, CLAIM_CODE_REFUSAL},
    config::pin_vault_key,
    keystore::{self, ViewerKeys},
    lockout::delay_after,
    tests::{
        enroll_form, label, nonce, open_store, operator_key, pin_form, reveal_form, revealed_secret, token_form, wrong,
        CLIENT, NOW, PIN, SECRET, VIEWER,
    },
    vault::{LinkError, VaultLink, VaultReply},
};

const ITEM: &str = "secret/team/db";

// ── The engine's seams ───────────────────────────────────────────────

#[derive(Default)]
struct MemStorage {
    map: Mutex<BTreeMap<String, Vec<u8>>>,
}

#[maybe_async::maybe_async]
impl Storage for MemStorage {
    async fn list(&self, prefix: &str) -> Result<Vec<String>, RvError> {
        let map = self.map.lock().unwrap();
        let mut out: Vec<String> = Vec::new();
        for key in map.keys().filter(|k| k.starts_with(prefix)) {
            let rest = &key[prefix.len()..];
            let child = match rest.find('/') {
                Some(i) => rest[..=i].to_string(),
                None => rest.to_string(),
            };
            if !out.contains(&child) {
                out.push(child);
            }
        }
        Ok(out)
    }

    async fn get(&self, key: &str) -> Result<Option<StorageEntry>, RvError> {
        Ok(self.map.lock().unwrap().get(key).map(|v| StorageEntry { key: key.to_string(), value: v.clone() }))
    }

    async fn get_uncached(&self, key: &str) -> Result<Option<StorageEntry>, RvError> {
        self.get(key).await
    }

    async fn put(&self, entry: &StorageEntry) -> Result<(), RvError> {
        self.map.lock().unwrap().insert(entry.key.clone(), entry.value.clone());
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), RvError> {
        self.map.lock().unwrap().remove(key);
        Ok(())
    }
}

struct Items;

#[maybe_async::maybe_async]
impl ItemSource for Items {
    async fn read(&self, item: &ItemRef) -> Result<Option<Map<String, Value>>, RvError> {
        Ok((item.path == ITEM).then(|| Map::from_iter([("password".to_string(), json!(SECRET))])))
    }
}

#[derive(Default)]
struct Audit {
    events: Mutex<Vec<(String, Map<String, Value>)>>,
}

#[maybe_async::maybe_async]
impl AuditSink for Audit {
    async fn record(&self, event: &'static str, fields: Map<String, Value>) -> Result<(), RvError> {
        self.events.lock().unwrap().push((event.to_string(), fields));
        Ok(())
    }
}

struct Allow;

#[maybe_async::maybe_async]
impl ShareAuthorizer for Allow {
    async fn authorize(&self, _kv_key: &str) -> Result<ExternalShareLimits, RvError> {
        Ok(ExternalShareLimits::default())
    }
}

// ── The link: the engine called in process ───────────────────────────

struct Vault {
    svc: Service,
    items: Items,
    audit: Audit,
    clock: Arc<AtomicI64>,
}

impl Vault {
    fn now(&self) -> i64 {
        self.clock.load(Ordering::SeqCst)
    }

    fn events(&self, name: &str) -> Vec<Map<String, Value>> {
        self.audit.events.lock().unwrap().iter().filter(|(n, _)| n == name).map(|(_, f)| f.clone()).collect()
    }
}

struct InProcessLink(Arc<Vault>);

/// What `handle_redeem` / `handle_revocations` take from the JSON body.
fn split(body: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), LinkError> {
    let envelope: Value = serde_json::from_slice(body).map_err(|_| LinkError("body is not JSON".into()))?;
    let field = |name: &str| {
        viewer_request::decode_b64(envelope[name].as_str().unwrap_or_default())
            .map_err(|_| LinkError(format!("{name} is not base64url")))
    };
    Ok((Zeroizing::new(field("request")?), field("signature")?))
}

/// The HTTP layer's mapping: a status error becomes that status and its
/// text as `{"error"}`; anything else would be a 500.
fn reply(result: Result<Map<String, Value>, RvError>) -> Result<VaultReply, LinkError> {
    match result {
        Ok(data) => Ok(VaultReply::ok(data)),
        Err(RvError::ErrResponseStatus(status, text)) => Ok(VaultReply::refused(status, Some(text))),
        Err(other) => Ok(VaultReply::refused(500, Some(other.to_string()))),
    }
}

impl VaultLink for InProcessLink {
    fn redeem(&self, body: Zeroizing<Vec<u8>>) -> impl Future<Output = Result<VaultReply, LinkError>> + Send {
        let vault = self.0.clone();
        async move {
            let (request, signature) = split(&body)?;
            reply(vault.svc.redeem(&request, &signature, &vault.items, &vault.audit, vault.now()).await)
        }
    }

    fn revocations(&self, body: Zeroizing<Vec<u8>>) -> impl Future<Output = Result<VaultReply, LinkError>> + Send {
        let vault = self.0.clone();
        async move {
            let (request, signature) = split(&body)?;
            reply(vault.svc.revocations(&request, &signature, vault.now()).await)
        }
    }
}

// ── Fixture ──────────────────────────────────────────────────────────

struct Fx {
    _dir: tempfile::TempDir,
    vault: Arc<Vault>,
    app: Arc<App<InProcessLink>>,
}

async fn fx() -> Fx {
    fx_with(false).await
}

/// A viewer started with `--allow-offline`, registered as accepting offline
/// shares at the vault too.
async fn fx_offline() -> Fx {
    let fx = fx_with(true).await;
    let v = &fx.vault;
    v.svc.set_viewer_offline(VIEWER, true, &v.audit, NOW).await.unwrap();
    fx
}

async fn fx_with(allow_offline: bool) -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(AtomicI64::new(NOW));
    let svc = Service::new(Arc::new(MemStorage::default()));
    let (keys, _) = keystore::load_or_create(dir.path(), &operator_key(), NOW).unwrap();
    // The registration the operator does with the viewer's printed keys.
    svc.register_viewer(VIEWER, &keys.kem_public_b64(), &keys.dsa_public_b64(), &keys.fingerprint(), NOW)
        .await
        .unwrap();
    // And the pin the viewer's operator does with the mount's signing key.
    let signing = svc.signing_key(NOW).await.unwrap();
    let pinned = pin_vault_key(&signing.public_key, &signing.fingerprint).unwrap();
    let vault = Arc::new(Vault { svc, items: Items, audit: Audit::default(), clock: clock.clone() });
    let cfg = AppConfig {
        viewer_id: VIEWER.into(),
        viewer_epoch: 1,
        vault_dsa_public_key: pinned.public_key,
        audience: pinned.fingerprint,
        reveal_hide_secs: 60,
        allow_offline,
    };
    let store = open_store(dir.path(), &keys);
    let app = Arc::new(App::new(
        cfg,
        keys,
        store,
        InProcessLink(vault.clone()),
        Arc::new(move || clock.load(Ordering::SeqCst)),
    ));
    Fx { _dir: dir, vault, app }
}

impl Fx {
    fn advance(&self, secs: i64) {
        self.vault.clock.fetch_add(secs, Ordering::SeqCst);
    }

    async fn create(&self, viewer: &str, max_uses: i64, claim_code: Option<&str>) -> (String, String) {
        self.create_in(GrantMode::Online, viewer, max_uses, claim_code).await
    }

    async fn create_offline(&self, max_uses: i64) -> (String, String) {
        self.create_in(GrantMode::Offline, VIEWER, max_uses, None).await
    }

    async fn create_in(
        &self,
        mode: GrantMode,
        viewer: &str,
        max_uses: i64,
        claim_code: Option<&str>,
    ) -> (String, String) {
        let input = NewGrant {
            viewer: viewer.into(),
            item: ItemRef { item_type: ItemType::Kv, path: ITEM.into(), field: Some("password".into()), version: None },
            max_uses: Some(max_uses),
            ttl_secs: Some(3600),
            kind: GrantKind::Static,
            acknowledge_static_risk: true,
            label: "db password for ACME".into(),
            claim_code: claim_code.map(|c| Zeroizing::new(c.to_string())),
            created_by: "entity-1".into(),
            mode,
            acknowledge_offline_risk: mode == GrantMode::Offline,
        };
        let v = &self.vault;
        let (grant, token) = v.svc.create_grant(input, &Allow, &v.items, &v.audit, v.now()).await.unwrap();
        (token, grant.id)
    }

    async fn grant(&self, id: &str) -> GrantRecord {
        self.vault.svc.get_grant(id).await.unwrap().unwrap()
    }
}

// ── Flows ────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_share_goes_from_grant_to_secret_through_the_viewer() {
    let fx = fx().await;
    let (token, id) = fx.create(VIEWER, 2, None).await;
    assert_eq!(label(&fx.app.open(&token_form(&token))), "enroll 200 ");
    assert_eq!(fx.grant(&id).await.state, GrantState::Issued, "opening consumes nothing");

    let n = nonce(fx.app.pin(enroll_form(&token, PIN, PIN, None), CLIENT).await);
    assert_eq!(fx.grant(&id).await.state, GrantState::Activated);
    assert_eq!(revealed_secret(fx.app.reveal(reveal_form(&token, &n), CLIENT).await), (SECRET.to_string(), 1));
    let g = fx.grant(&id).await;
    assert_eq!((g.state, g.uses), (GrantState::Active, 1));

    fx.advance(10);
    assert_eq!(label(&fx.app.open(&token_form(&token))), "unlock 200 ");
    let n = nonce(fx.app.pin(pin_form(&token, PIN), CLIENT).await);
    assert_eq!(revealed_secret(fx.app.reveal(reveal_form(&token, &n), CLIENT).await).1, 0);
    assert_eq!(fx.grant(&id).await.state, GrantState::Exhausted);
    assert_eq!(label(&fx.app.open(&token_form(&token))), "gone");

    let reveals = fx.vault.events("grant.reveal");
    assert_eq!(reveals.len(), 2);
    assert!(reveals.iter().all(|f| f["client_addr"] == json!(CLIENT)), "the vault audits the recipient's address");
    assert_eq!(fx.vault.events("grant.activate").len(), 1);
}

#[tokio::test]
async fn pin_failures_reach_the_vault_and_the_tenth_locks_both_sides() {
    let fx = fx().await;
    let (token, id) = fx.create(VIEWER, 1, None).await;
    nonce(fx.app.pin(enroll_form(&token, PIN, PIN, None), CLIENT).await);
    for i in 1..=10u32 {
        let o = fx.app.pin(pin_form(&token, &wrong(i)), CLIENT).await;
        let want_gone = i == 10;
        assert_eq!(label(&o) == "gone", want_gone, "attempt {i}: {}", label(&o));
        assert_eq!(fx.grant(&id).await.failures, i, "attempt {i} reached the vault");
        fx.advance(delay_after(i) as i64);
    }
    assert_eq!(fx.grant(&id).await.state, GrantState::Locked);
    assert_eq!(fx.vault.events("grant.lock").len(), 1);
    assert_eq!(fx.app.sync_revocations().await.unwrap(), 1, "the lock is on the viewer's revocation list");
    assert_eq!(label(&fx.app.open(&token_form(&token))), "gone");
    assert_eq!(fx.app.health().unreported_failures, 0);
}

#[tokio::test]
async fn the_engines_claim_code_refusal_is_the_one_the_viewer_matches() {
    let fx = fx().await;
    let (token, id) = fx.create(VIEWER, 1, Some("orange-falcon-42")).await;
    let o = fx.app.pin(enroll_form(&token, PIN, PIN, Some("orange-falcon-41")), CLIENT).await;
    assert!(label(&o).starts_with("enroll 403 The claim code is missing or wrong."), "{}", label(&o));
    let g = fx.grant(&id).await;
    assert_eq!((g.state, g.failures), (GrantState::Issued, 1));

    // Pinned directly too, so a rewording in the engine fails here.
    let o = fx.app.pin(enroll_form(&token, PIN, PIN, None), CLIENT).await;
    assert!(label(&o).starts_with("enroll 403 "));
    assert!(CLAIM_CODE_REFUSAL.starts_with("the claim code does not match"));

    let o = fx.app.pin(enroll_form(&token, PIN, PIN, Some("orange-falcon-42")), CLIENT).await;
    assert_eq!(label(&o), "ready");
    assert_eq!(fx.grant(&id).await.state, GrantState::Activated);
}

#[tokio::test]
async fn a_grant_revoked_at_the_vault_is_gone_at_the_viewer() {
    let fx = fx().await;
    let (a, ida) = fx.create(VIEWER, 2, None).await;
    let (b, idb) = fx.create(VIEWER, 1, None).await;
    nonce(fx.app.pin(enroll_form(&a, PIN, PIN, None), CLIENT).await);
    let v = &fx.vault;
    v.svc.revoke_grant(&ida, &v.audit, v.now()).await.unwrap();

    // Before any sync, the vault's own 410 at reveal time ends it here.
    let n = nonce(fx.app.pin(pin_form(&a, PIN), CLIENT).await);
    assert_eq!(label(&fx.app.reveal(reveal_form(&a, &n), CLIENT).await), "gone");
    assert_eq!(label(&fx.app.open(&token_form(&a))), "gone");

    v.svc.revoke_grant(&idb, &v.audit, v.now()).await.unwrap();
    assert_eq!(label(&fx.app.open(&token_form(&b))), "enroll 200 ", "not synced yet");
    assert_eq!(fx.app.sync_revocations().await.unwrap(), 2);
    assert_eq!(label(&fx.app.open(&token_form(&b))), "gone");
    assert_eq!(fx.app.sync_revocations().await.unwrap(), 0);
    assert_eq!(fx.grant(&idb).await.uses, 0);
}

#[tokio::test]
async fn a_token_for_another_viewer_is_gone_and_a_rotated_viewer_is_refused() {
    let fx = fx().await;
    let other = ViewerKeys::ephemeral();
    let v = &fx.vault;
    v.svc
        .register_viewer("other-viewer", &other.kem_public_b64(), &other.dsa_public_b64(), &other.fingerprint(), NOW)
        .await
        .unwrap();
    let (theirs, _) = fx.create("other-viewer", 1, None).await;
    assert_eq!(label(&fx.app.open(&token_form(&theirs))), "gone");

    // Once the vault holds new keys for this viewer, its old key's requests
    // are refused: an outage for the operator, never the claim-code message.
    let (token, id) = fx.create(VIEWER, 1, None).await;
    let next = ViewerKeys::ephemeral();
    v.svc
        .rotate_viewer(VIEWER, &next.kem_public_b64(), &next.dsa_public_b64(), &next.fingerprint(), &v.audit, v.now())
        .await
        .unwrap();
    assert_eq!(label(&fx.app.pin(enroll_form(&token, PIN, PIN, None), CLIENT).await), "unavailable");
    assert!(fx.app.sync_revocations().await.is_err());
    assert_eq!(fx.grant(&id).await.state, GrantState::Revoked);
}

// ── Offline shares (T615) ────────────────────────────────────────────

#[tokio::test]
async fn an_offline_share_goes_from_grant_to_secret_without_a_redeem() {
    let fx = fx_offline().await;
    let (token, id) = fx.create_offline(2).await;
    assert_eq!(fx.grant(&id).await.state, GrantState::Released);
    assert_eq!(fx.vault.events("grant.offline_release").len(), 1);

    assert_eq!(label(&fx.app.open(&token_form(&token))), "enroll 200 ");
    let n = nonce(fx.app.pin(enroll_form(&token, PIN, PIN, None), CLIENT).await);
    assert_eq!(revealed_secret(fx.app.reveal(reveal_form(&token, &n), CLIENT).await), (SECRET.to_string(), 1));
    let n = nonce(fx.app.pin(pin_form(&token, PIN), CLIENT).await);
    assert_eq!(revealed_secret(fx.app.reveal(reveal_form(&token, &n), CLIENT).await).1, 0);
    assert_eq!(label(&fx.app.open(&token_form(&token))), "gone");

    // The vault saw none of it, and counts nothing it cannot see.
    let g = fx.grant(&id).await;
    assert_eq!((g.state, g.uses, g.failures), (GrantState::Released, 0, 0));
    assert!(fx.vault.events("grant.activate").is_empty() && fx.vault.events("grant.reveal").is_empty());
}

#[tokio::test]
async fn an_offline_share_revoked_at_the_vault_ends_at_the_viewers_next_sync() {
    let fx = fx_offline().await;
    let (token, id) = fx.create_offline(3).await;
    let n = nonce(fx.app.pin(enroll_form(&token, PIN, PIN, None), CLIENT).await);
    revealed_secret(fx.app.reveal(reveal_form(&token, &n), CLIENT).await);
    let v = &fx.vault;
    v.svc.revoke_grant(&id, &v.audit, v.now()).await.unwrap();
    // Best effort: until the viewer syncs, it does not know.
    assert_eq!(label(&fx.app.open(&token_form(&token))), "unlock 200 ");
    assert_eq!(fx.app.sync_revocations().await.unwrap(), 1);
    assert_eq!(label(&fx.app.open(&token_form(&token))), "gone");

    // Turning offline off at the vault revokes the rest the same way.
    let (other, _) = fx.create_offline(1).await;
    v.svc.set_viewer_offline(VIEWER, false, &v.audit, v.now()).await.unwrap();
    assert_eq!(fx.app.sync_revocations().await.unwrap(), 1);
    assert_eq!(label(&fx.app.open(&token_form(&other))), "gone");
}

#[tokio::test]
async fn a_viewer_without_allow_offline_refuses_the_vaults_offline_token() {
    let fx = fx().await;
    let v = &fx.vault;
    v.svc.set_viewer_offline(VIEWER, true, &v.audit, NOW).await.unwrap();
    let (token, _) = fx.create_offline(1).await;
    assert_eq!(label(&fx.app.open(&token_form(&token))), "gone");
    assert_eq!(label(&fx.app.pin(enroll_form(&token, PIN, PIN, None), CLIENT).await), "gone");
}

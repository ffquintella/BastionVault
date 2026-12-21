//! Service tests over an in-memory store, with fake item, audit and policy
//! seams. The token format's own tests are in `token.rs`.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use base64::{engine::general_purpose::STANDARD, Engine};
use bv_crypto::{KemKeypair, KemProvider, MlDsa65Keypair, MlDsa65Provider, MlKem768Provider};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::{
    errors::RvError,
    kernel_api::policy::ExternalShareLimits,
    keys::viewer_fingerprint,
    model::{GrantKind, GrantRecord, GrantState, ItemRef, ItemType, GRANT_PREFIX, REVOCATION_PREFIX},
    service::{AuditSink, ItemSource, NewGrant, Service, ShareAuthorizer},
    storage::{Storage, StorageEntry},
    token::{self, TokenBody, ViewerIdentity},
    viewer_request::{self, ViewerAction, ViewerRequest, VIEWER_REQUEST_V1},
};

const NOW: i64 = 1_900_000_000;
const SECRET: &str = "s3cr3t-db-password";
const ITEM: &str = "secret/team/db";

// ── Fakes ────────────────────────────────────────────────────────────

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
        tokio::task::yield_now().await;
        let map = self.map.lock().unwrap();
        Ok(map.get(key).map(|v| StorageEntry { key: key.to_string(), value: v.clone() }))
    }

    /// No cache here, so the uncached read is the read.
    async fn get_uncached(&self, key: &str) -> Result<Option<StorageEntry>, RvError> {
        self.get(key).await
    }

    async fn put(&self, entry: &StorageEntry) -> Result<(), RvError> {
        tokio::task::yield_now().await;
        self.map.lock().unwrap().insert(entry.key.clone(), entry.value.clone());
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), RvError> {
        self.map.lock().unwrap().remove(key);
        Ok(())
    }
}

/// A second node over the same store, behind a read cache another node's
/// write does not invalidate (`features/caching.md`): `get` answers from a
/// snapshot taken by [`CachedNode::freeze`], as `CachingBackend` would until
/// its TTL; `get_uncached` and this node's own writes reach the store.
struct CachedNode {
    store: Arc<MemStorage>,
    cached: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl CachedNode {
    fn freeze(&self) {
        *self.cached.lock().unwrap() = self.store.map.lock().unwrap().clone();
    }
}

#[maybe_async::maybe_async]
impl Storage for CachedNode {
    async fn list(&self, prefix: &str) -> Result<Vec<String>, RvError> {
        self.store.list(prefix).await
    }

    async fn get(&self, key: &str) -> Result<Option<StorageEntry>, RvError> {
        if let Some(v) = self.cached.lock().unwrap().get(key) {
            return Ok(Some(StorageEntry { key: key.to_string(), value: v.clone() }));
        }
        self.store.get(key).await
    }

    async fn get_uncached(&self, key: &str) -> Result<Option<StorageEntry>, RvError> {
        self.store.get(key).await
    }

    async fn put(&self, entry: &StorageEntry) -> Result<(), RvError> {
        self.cached.lock().unwrap().remove(&entry.key);
        self.store.put(entry).await
    }

    async fn delete(&self, key: &str) -> Result<(), RvError> {
        self.cached.lock().unwrap().remove(key);
        self.store.delete(key).await
    }
}

impl MemStorage {
    fn contains_bytes(&self, needle: &[u8]) -> bool {
        let map = self.map.lock().unwrap();
        map.values().any(|v| v.windows(needle.len()).any(|w| w == needle))
    }
}

#[derive(Default)]
struct Items {
    data: Mutex<HashMap<String, Map<String, Value>>>,
    reads: AtomicUsize,
}

#[maybe_async::maybe_async]
impl ItemSource for Items {
    async fn read(&self, item: &ItemRef) -> Result<Option<Map<String, Value>>, RvError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(self.data.lock().unwrap().get(&item.path).cloned())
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

impl Audit {
    fn names(&self) -> Vec<String> {
        self.events.lock().unwrap().iter().map(|(n, _)| n.clone()).collect()
    }
}

/// The policy seam: allow with `limits`, or refuse with 403.
struct Authz {
    allow: Option<ExternalShareLimits>,
    calls: Mutex<Vec<String>>,
}

#[maybe_async::maybe_async]
impl ShareAuthorizer for Authz {
    async fn authorize(&self, kv_key: &str) -> Result<ExternalShareLimits, RvError> {
        self.calls.lock().unwrap().push(kv_key.to_string());
        self.allow.clone().ok_or_else(|| RvError::ErrResponseStatus(403, "needs share-external".into()))
    }
}

fn allow() -> Authz {
    Authz { allow: Some(ExternalShareLimits::default()), calls: Mutex::new(Vec::new()) }
}

// ── Fixture ──────────────────────────────────────────────────────────

struct ViewerKeys {
    name: String,
    epoch: u32,
    kem: KemKeypair,
    dsa: MlDsa65Keypair,
}

impl ViewerKeys {
    fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            epoch: 1,
            kem: MlKem768Provider.generate_keypair().unwrap(),
            dsa: MlDsa65Provider.generate_keypair().unwrap(),
        }
    }

    fn b64(&self) -> (String, String, String) {
        (
            STANDARD.encode(self.kem.public_key()),
            STANDARD.encode(self.dsa.public_key()),
            viewer_fingerprint(self.kem.public_key(), self.dsa.public_key()),
        )
    }
}

struct Fx {
    store: Arc<MemStorage>,
    svc: Arc<Service>,
    items: Arc<Items>,
    audit: Arc<Audit>,
    viewer: ViewerKeys,
    /// This mount's grant-signing key fingerprint: the audience every viewer
    /// request names.
    audience: String,
    nonce: AtomicU64,
}

async fn fx() -> Fx {
    let store = Arc::new(MemStorage::default());
    let svc = Arc::new(Service::new(store.clone()));
    let items = Arc::new(Items::default());
    items.data.lock().unwrap().insert(ITEM.into(), Map::from_iter([("password".to_string(), json!(SECRET))]));
    let viewer = ViewerKeys::new("acme-viewer");
    let (kem, dsa, fp) = viewer.b64();
    svc.register_viewer(&viewer.name, &kem, &dsa, &fp, NOW).await.unwrap();
    let audience = svc.signing_key(NOW).await.unwrap().fingerprint.clone();
    Fx { store, svc, items, audit: Arc::new(Audit::default()), viewer, audience, nonce: AtomicU64::new(1) }
}

fn new_grant(viewer: &str) -> NewGrant {
    NewGrant {
        viewer: viewer.into(),
        item: ItemRef { item_type: ItemType::Kv, path: ITEM.into(), field: Some("password".into()), version: None },
        max_uses: None,
        ttl_secs: None,
        kind: GrantKind::Static,
        acknowledge_static_risk: true,
        label: "db password for ACME".into(),
        claim_code: None,
        created_by: "entity-1".into(),
    }
}

fn status(err: RvError) -> u16 {
    match err {
        RvError::ErrResponseStatus(code, _) => code,
        other => panic!("expected a status error, got {other:?}"),
    }
}

impl Fx {
    async fn create(&self, input: NewGrant) -> Result<(GrantRecord, String), RvError> {
        self.svc.create_grant(input, &allow(), self.items.as_ref(), self.audit.as_ref(), NOW).await
    }

    async fn open(&self, text: &str, viewer: &ViewerKeys) -> Result<TokenBody, token::TokenError> {
        let pk = STANDARD.decode(&self.svc.signing_key(NOW).await.unwrap().public_key).unwrap();
        let bytes = token::decode_text(text)?;
        let id = ViewerIdentity { id: &viewer.name, epoch: viewer.epoch, kem_secret_key: viewer.kem.secret_key() };
        token::open(&bytes, &id, &pk)
    }

    fn request(
        &self,
        viewer: &ViewerKeys,
        action: ViewerAction,
        grant: Option<&TokenBody>,
        at: i64,
    ) -> (Vec<u8>, Vec<u8>) {
        self.request_with(viewer, action, grant, None, None, at)
    }

    fn request_with(
        &self,
        viewer: &ViewerKeys,
        action: ViewerAction,
        grant: Option<&TokenBody>,
        claim_code: Option<&str>,
        since: Option<u64>,
        at: i64,
    ) -> (Vec<u8>, Vec<u8>) {
        let req = ViewerRequest {
            v: VIEWER_REQUEST_V1,
            audience: self.audience.clone(),
            viewer_id: viewer.name.clone(),
            viewer_epoch: viewer.epoch,
            action,
            grant_id: grant.map(|g| g.grant_id.clone()),
            token_nonce: grant.map(|g| g.nonce.clone()),
            claim_code: claim_code.map(str::to_string),
            since,
            client_addr: Some("203.0.113.7".into()),
            request_nonce: format!("{:064x}", self.nonce.fetch_add(1, Ordering::SeqCst)),
            issued_at: at,
        };
        viewer_request::sign(&req, viewer.dsa.secret_seed()).unwrap()
    }

    async fn redeem(&self, signed: &(Vec<u8>, Vec<u8>), at: i64) -> Result<Map<String, Value>, RvError> {
        self.redeem_at(&self.svc, signed, at).await
    }

    /// `redeem` on another service over this mount's records: another node.
    async fn redeem_on(&self, svc: &Service, signed: &(Vec<u8>, Vec<u8>)) -> Result<Map<String, Value>, RvError> {
        self.redeem_at(svc, signed, NOW).await
    }

    async fn redeem_at(
        &self,
        svc: &Service,
        signed: &(Vec<u8>, Vec<u8>),
        at: i64,
    ) -> Result<Map<String, Value>, RvError> {
        svc.redeem(&signed.0, &signed.1, self.items.as_ref(), self.audit.as_ref(), at).await
    }

    async fn act(&self, action: ViewerAction, body: &TokenBody) -> Result<Map<String, Value>, RvError> {
        let signed = self.request(&self.viewer, action, Some(body), NOW);
        self.redeem(&signed, NOW).await
    }

    async fn grant(&self, id: &str) -> GrantRecord {
        self.svc.get_grant(id).await.unwrap().unwrap()
    }
}

// ── Creation, limits and the token ───────────────────────────────────

#[tokio::test]
async fn the_token_opens_for_its_viewer_only_carries_a_reference_and_is_not_stored() {
    let f = fx().await;
    let (grant, text) = f.create(new_grant("acme-viewer")).await.unwrap();
    assert_eq!(grant.state, GrantState::Issued);
    assert_eq!((grant.max_uses, grant.not_after), (1, NOW + 86_400), "defaults: 1 use, 1 day");

    let body = f.open(&text, &f.viewer).await.unwrap();
    assert_eq!(body.grant_id, grant.id);
    assert_eq!(body.item.path, ITEM);
    assert_eq!(body.nonce, grant.token_nonce);

    let other = ViewerKeys::new("acme-viewer");
    assert!(f.open(&text, &other).await.is_err(), "another key pair cannot open it");

    let raw = token::decode_text(&text).unwrap();
    assert!(!raw.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()), "the token never carries the secret");
    assert!(!f.store.contains_bytes(text.as_bytes()), "the token is not stored");
    assert!(!f.store.contains_bytes(&raw[raw.len() - 64..]), "no part of the sealed token is stored");
    assert!(!f.store.contains_bytes(SECRET.as_bytes()), "the secret is not copied into the engine");
    assert_eq!(f.audit.names(), ["grant.create"]);
    let logged = serde_json::to_string(&f.audit.events.lock().unwrap()[0].1).unwrap();
    assert!(!logged.contains(&text) && !logged.contains(SECRET) && !logged.contains(&grant.token_nonce));
}

#[tokio::test]
async fn uses_are_1_to_100_and_anything_else_is_refused_without_a_grant() {
    let f = fx().await;
    for uses in [1, 100] {
        let (g, _) = f.create(NewGrant { max_uses: Some(uses), ..new_grant("acme-viewer") }).await.unwrap();
        assert_eq!(i64::from(g.max_uses), uses);
    }
    for uses in [0, 101, -1] {
        let err = f.create(NewGrant { max_uses: Some(uses), ..new_grant("acme-viewer") }).await.unwrap_err();
        assert_eq!(status(err), 400, "{uses}");
    }
    assert_eq!(f.svc.list_grants().await.unwrap().len(), 2);
}

#[tokio::test]
async fn lifetime_is_up_to_30_days_and_a_rule_cap_binds() {
    let f = fx().await;
    let (g, _) = f.create(NewGrant { ttl_secs: Some(86_400), ..new_grant("acme-viewer") }).await.unwrap();
    assert_eq!(g.not_after, NOW + 86_400);
    let (g, _) = f.create(NewGrant { ttl_secs: Some(30 * 86_400), ..new_grant("acme-viewer") }).await.unwrap();
    assert_eq!(g.not_after, NOW + 30 * 86_400);
    let err = f.create(NewGrant { ttl_secs: Some(30 * 86_400 + 1), ..new_grant("acme-viewer") }).await.unwrap_err();
    assert_eq!(status(err), 400);

    let capped = Authz { allow: Some(ExternalShareLimits { max_ttl_secs: Some(3600) }), calls: Mutex::new(vec![]) };
    let input = NewGrant { ttl_secs: Some(7200), ..new_grant("acme-viewer") };
    let err = f.svc.create_grant(input, &capped, f.items.as_ref(), f.audit.as_ref(), NOW).await.unwrap_err();
    assert_eq!(status(err), 403);
}

#[tokio::test]
async fn without_share_external_nothing_is_read_or_stored() {
    let f = fx().await;
    let deny = Authz { allow: None, calls: Mutex::new(vec![]) };
    let err =
        f.svc.create_grant(new_grant("acme-viewer"), &deny, f.items.as_ref(), f.audit.as_ref(), NOW).await.unwrap_err();
    assert_eq!(status(err), 403);
    assert_eq!(deny.calls.lock().unwrap().as_slice(), [ITEM.to_string()], "asked about the item's share key");
    assert_eq!(f.items.reads.load(Ordering::SeqCst), 0, "a refusal does not reveal whether the item exists");
    assert!(f.svc.list_grants().await.unwrap().is_empty());
    assert!(f.audit.names().is_empty());
}

/// The claim code is hashed (Argon2id, 19 MiB in a release build) only for
/// a caller `share-external` allows. `claim_code::hash` is also where a code
/// is length-checked, so a too-short code refused with `403` rather than
/// `400` shows the hash was never reached.
#[tokio::test]
async fn an_unauthorized_caller_never_reaches_the_claim_code_hash() {
    let f = fx().await;
    let deny = Authz { allow: None, calls: Mutex::new(vec![]) };
    let short = NewGrant { claim_code: Some(Zeroizing::new("12345".into())), ..new_grant("acme-viewer") };
    let err = f.svc.create_grant(short, &deny, f.items.as_ref(), f.audit.as_ref(), NOW).await.unwrap_err();
    assert_eq!(status(err), 403, "refused by authorization before the claim code is looked at");
    assert_eq!(deny.calls.lock().unwrap().len(), 1);

    let short = NewGrant { claim_code: Some(Zeroizing::new("12345".into())), ..new_grant("acme-viewer") };
    assert_eq!(status(f.create(short).await.unwrap_err()), 400, "an authorized caller gets the code checked");
    assert!(f.svc.list_grants().await.unwrap().is_empty());
}

#[tokio::test]
async fn dynamic_shares_wait_for_t613_and_static_ones_need_the_acknowledgement() {
    let f = fx().await;
    let err = f.create(NewGrant { kind: GrantKind::Dynamic, ..new_grant("acme-viewer") }).await.unwrap_err();
    assert_eq!(status(err), 400);
    let err = f.create(NewGrant { acknowledge_static_risk: false, ..new_grant("acme-viewer") }).await.unwrap_err();
    assert_eq!(status(err), 400);
}

#[tokio::test]
async fn a_missing_item_field_or_viewer_is_refused() {
    let f = fx().await;
    let mut missing = new_grant("acme-viewer");
    missing.item.field = Some("nope".into());
    assert_eq!(status(f.create(missing).await.unwrap_err()), 400);
    let mut missing = new_grant("acme-viewer");
    missing.item.path = "secret/team/other".into();
    assert_eq!(status(f.create(missing).await.unwrap_err()), 400);
    assert_eq!(status(f.create(new_grant("nobody")).await.unwrap_err()), 400);
    let mut traversal = new_grant("acme-viewer");
    traversal.item.path = "secret/../sys/raw".into();
    assert_eq!(status(f.create(traversal).await.unwrap_err()), 400);
}

// ── Redeem ───────────────────────────────────────────────────────────

#[tokio::test]
async fn activate_then_reveal_until_exhausted() {
    let f = fx().await;
    let (g, text) = f.create(NewGrant { max_uses: Some(2), ..new_grant("acme-viewer") }).await.unwrap();
    let body = f.open(&text, &f.viewer).await.unwrap();

    assert_eq!(status(f.act(ViewerAction::Reveal, &body).await.unwrap_err()), 410, "reveal needs activation");
    let out = f.act(ViewerAction::Activate, &body).await.unwrap();
    assert_eq!(out["state"], "activated");
    assert_eq!(f.grant(&g.id).await.uses, 0, "activation consumes nothing");

    let out = f.act(ViewerAction::Reveal, &body).await.unwrap();
    assert_eq!(out["payload"], json!({ "password": SECRET }));
    assert_eq!((out["state"].clone(), out["uses"].clone()), (json!("active"), json!(1)));
    let out = f.act(ViewerAction::Reveal, &body).await.unwrap();
    assert_eq!(out["state"], "exhausted");
    assert_eq!(status(f.act(ViewerAction::Reveal, &body).await.unwrap_err()), 410);
    assert_eq!(f.grant(&g.id).await.uses, 2);
    let names = f.audit.names();
    assert_eq!(names, ["grant.create", "grant.activate", "grant.reveal", "grant.reveal"]);
    let logged = serde_json::to_string(&*f.audit.events.lock().unwrap()).unwrap();
    assert!(!logged.contains(SECRET), "no audit field carries the secret");
}

#[tokio::test]
async fn an_unreadable_item_consumes_nothing() {
    let f = fx().await;
    let (g, text) = f.create(new_grant("acme-viewer")).await.unwrap();
    let body = f.open(&text, &f.viewer).await.unwrap();
    f.act(ViewerAction::Activate, &body).await.unwrap();
    f.items.data.lock().unwrap().clear();
    assert_eq!(status(f.act(ViewerAction::Reveal, &body).await.unwrap_err()), 409);
    assert_eq!(f.grant(&g.id).await.uses, 0);
}

#[tokio::test]
async fn a_replayed_or_stale_request_is_refused() {
    let f = fx().await;
    let (_, text) = f.create(NewGrant { max_uses: Some(5), ..new_grant("acme-viewer") }).await.unwrap();
    let body = f.open(&text, &f.viewer).await.unwrap();
    let signed = f.request(&f.viewer, ViewerAction::Activate, Some(&body), NOW);
    f.redeem(&signed, NOW).await.unwrap();
    assert_eq!(status(f.redeem(&signed, NOW + 1).await.unwrap_err()), 403, "same request twice");

    for at in [NOW - 301, NOW + 301, i64::MIN, i64::MAX] {
        let stale = f.request(&f.viewer, ViewerAction::Reveal, Some(&body), at);
        assert_eq!(status(f.redeem(&stale, NOW).await.unwrap_err()), 403, "{at}");
    }
    let mut tampered = f.request(&f.viewer, ViewerAction::Reveal, Some(&body), NOW);
    tampered.1[0] ^= 1;
    assert_eq!(status(f.redeem(&tampered, NOW).await.unwrap_err()), 403);
    assert_eq!(
        status(f.svc.redeem(b"garbage", &[0; 3309], f.items.as_ref(), f.audit.as_ref(), NOW).await.unwrap_err()),
        403
    );
}

#[tokio::test]
async fn another_viewer_cannot_redeem_and_cannot_forge_this_one() {
    let f = fx().await;
    let other = ViewerKeys::new("other-viewer");
    let (kem, dsa, fp) = other.b64();
    f.svc.register_viewer(&other.name, &kem, &dsa, &fp, NOW).await.unwrap();
    let (_, text) = f.create(new_grant("acme-viewer")).await.unwrap();
    let body = f.open(&text, &f.viewer).await.unwrap();

    let theirs = f.request(&other, ViewerAction::Activate, Some(&body), NOW);
    assert_eq!(status(f.redeem(&theirs, NOW).await.unwrap_err()), 410, "the grant is not theirs");

    let forged_as = ViewerKeys { name: "acme-viewer".into(), ..ViewerKeys::new("x") };
    let forged = f.request(&forged_as, ViewerAction::Activate, Some(&body), NOW);
    assert_eq!(status(f.redeem(&forged, NOW).await.unwrap_err()), 403, "signed with the wrong key");

    let mut wrong_nonce = body.clone();
    wrong_nonce.nonce = "00".repeat(32);
    assert_eq!(status(f.act(ViewerAction::Activate, &wrong_nonce).await.unwrap_err()), 410);
    f.act(ViewerAction::Activate, &body).await.unwrap();
}

#[tokio::test]
async fn an_expired_grant_is_refused_and_written_down() {
    let f = fx().await;
    let (g, text) = f.create(NewGrant { ttl_secs: Some(3600), ..new_grant("acme-viewer") }).await.unwrap();
    let body = f.open(&text, &f.viewer).await.unwrap();
    let late = NOW + 3600;
    let signed = f.request(&f.viewer, ViewerAction::Activate, Some(&body), late);
    assert_eq!(status(f.redeem(&signed, late).await.unwrap_err()), 410);
    assert_eq!(f.grant(&g.id).await.state, GrantState::Expired);
    assert!(f.audit.names().contains(&"grant.expire".to_string()));
}

#[tokio::test]
async fn a_revoked_grant_is_refused_listed_for_its_viewer_and_revoking_twice_is_fine() {
    let f = fx().await;
    let (g, text) = f.create(new_grant("acme-viewer")).await.unwrap();
    let body = f.open(&text, &f.viewer).await.unwrap();
    f.act(ViewerAction::Activate, &body).await.unwrap();

    let revoked = f.svc.revoke_grant(&g.id, f.audit.as_ref(), NOW).await.unwrap().unwrap();
    assert_eq!(revoked.state, GrantState::Revoked);
    assert_eq!(f.svc.revoke_grant(&g.id, f.audit.as_ref(), NOW).await.unwrap().unwrap().state, GrantState::Revoked);
    assert!(f.svc.revoke_grant("not-a-grant", f.audit.as_ref(), NOW).await.unwrap().is_none());
    assert_eq!(status(f.act(ViewerAction::Reveal, &body).await.unwrap_err()), 410);

    let signed = f.request_with(&f.viewer, ViewerAction::Revocations, None, None, Some(0), NOW);
    let list = f.svc.revocations(&signed.0, &signed.1, NOW).await.unwrap();
    assert_eq!(list["revocations"], json!([{ "seq": 1, "grant_id": g.id, "reason": "revoked", "at": NOW }]));
    assert_eq!(list["cursor"], 1);
    let signed = f.request_with(&f.viewer, ViewerAction::Revocations, None, None, Some(1), NOW);
    assert_eq!(f.svc.revocations(&signed.0, &signed.1, NOW).await.unwrap()["revocations"], json!([]));
    assert_eq!(f.audit.names().iter().filter(|n| *n == "grant.revoke").count(), 1);
}

#[tokio::test]
async fn revocation_lists_are_per_viewer() {
    let f = fx().await;
    let other = ViewerKeys::new("other-viewer");
    let (kem, dsa, fp) = other.b64();
    f.svc.register_viewer(&other.name, &kem, &dsa, &fp, NOW).await.unwrap();
    let (g, _) = f.create(new_grant("acme-viewer")).await.unwrap();
    f.svc.revoke_grant(&g.id, f.audit.as_ref(), NOW).await.unwrap();
    let signed = f.request_with(&other, ViewerAction::Revocations, None, None, None, NOW);
    assert_eq!(f.svc.revocations(&signed.0, &signed.1, NOW).await.unwrap()["revocations"], json!([]));
    let wrong_action = f.request(&f.viewer, ViewerAction::Activate, None, NOW);
    assert_eq!(status(f.svc.revocations(&wrong_action.0, &wrong_action.1, NOW).await.unwrap_err()), 400);
}

#[tokio::test]
async fn a_claim_code_gates_activation_and_ten_failures_lock_the_grant() {
    let f = fx().await;
    let code = "correct horse";
    let input = NewGrant { claim_code: Some(Zeroizing::new(code.into())), ..new_grant("acme-viewer") };
    let (g, text) = f.create(input).await.unwrap();
    assert!(!f.store.contains_bytes(code.as_bytes()), "only a hash of the claim code is stored");
    let body = f.open(&text, &f.viewer).await.unwrap();

    for attempt in 1..=9 {
        let signed = f.request_with(&f.viewer, ViewerAction::Activate, Some(&body), Some("wrong guess"), None, NOW);
        assert_eq!(status(f.redeem(&signed, NOW).await.unwrap_err()), 403, "attempt {attempt}");
    }
    let without = f.request(&f.viewer, ViewerAction::Activate, Some(&body), NOW);
    assert_eq!(status(f.redeem(&without, NOW).await.unwrap_err()), 410, "the tenth failure locks it");
    assert_eq!(f.grant(&g.id).await.state, GrantState::Locked);

    let right = f.request_with(&f.viewer, ViewerAction::Activate, Some(&body), Some(code), None, NOW);
    assert_eq!(status(f.redeem(&right, NOW).await.unwrap_err()), 410, "locked for good");
    assert!(f.audit.names().contains(&"grant.lock".to_string()));
    let logged = serde_json::to_string(&*f.audit.events.lock().unwrap()).unwrap();
    assert!(!logged.contains("wrong guess") && !logged.contains(code));
    assert!(f.store.map.lock().unwrap().keys().any(|k| k.starts_with(REVOCATION_PREFIX)));
}

#[tokio::test]
async fn the_right_claim_code_activates() {
    let f = fx().await;
    let input = NewGrant { claim_code: Some(Zeroizing::new("123456".into())), ..new_grant("acme-viewer") };
    let (_, text) = f.create(input).await.unwrap();
    let body = f.open(&text, &f.viewer).await.unwrap();
    let signed = f.request_with(&f.viewer, ViewerAction::Activate, Some(&body), Some("123456"), None, NOW);
    assert_eq!(f.redeem(&signed, NOW).await.unwrap()["state"], "activated");
    let short = NewGrant { claim_code: Some(Zeroizing::new("12345".into())), ..new_grant("acme-viewer") };
    assert_eq!(status(f.create(short).await.unwrap_err()), 400);
}

#[tokio::test]
async fn reported_pin_failures_lock_the_grant() {
    let f = fx().await;
    let (g, text) = f.create(new_grant("acme-viewer")).await.unwrap();
    let body = f.open(&text, &f.viewer).await.unwrap();
    assert_eq!(status(f.act(ViewerAction::ReportFailure, &body).await.unwrap_err()), 410, "not activated yet");
    f.act(ViewerAction::Activate, &body).await.unwrap();
    for n in 1..10u32 {
        assert_eq!(f.act(ViewerAction::ReportFailure, &body).await.unwrap()["failures_left"], 10 - n);
    }
    assert_eq!(f.act(ViewerAction::ReportFailure, &body).await.unwrap()["state"], "locked");
    assert_eq!(f.grant(&g.id).await.state, GrantState::Locked);
    assert_eq!(status(f.act(ViewerAction::Reveal, &body).await.unwrap_err()), 410);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_reveals_never_exceed_max_uses() {
    let f = Arc::new(fx().await);
    let (g, text) = f.create(NewGrant { max_uses: Some(5), ..new_grant("acme-viewer") }).await.unwrap();
    let body = f.open(&text, &f.viewer).await.unwrap();
    f.act(ViewerAction::Activate, &body).await.unwrap();

    let mut tasks = Vec::new();
    for _ in 0..20 {
        let signed = f.request(&f.viewer, ViewerAction::Reveal, Some(&body), NOW);
        let f = f.clone();
        tasks.push(tokio::spawn(async move { f.redeem(&signed, NOW).await.is_ok() }));
    }
    let mut ok = 0;
    for t in tasks {
        ok += usize::from(t.await.unwrap());
    }
    assert_eq!(ok, 5);
    let stored = f.grant(&g.id).await;
    assert_eq!((stored.uses, stored.state), (5, GrantState::Exhausted));
}

// ── Cluster: the per-node read cache ─────────────────────────────────

/// Security regression: node B's read cache still holds the grant as it
/// was before node A revealed or revoked it. Under the lock B reads past
/// that copy, so it neither reveals an exhausted grant again nor a revoked
/// one at all. With a plain `get` both reveals below would succeed.
#[tokio::test]
async fn a_stale_cached_grant_on_another_node_reveals_nothing() {
    let f = fx().await;
    let node_b = Arc::new(CachedNode { store: f.store.clone(), cached: Mutex::new(BTreeMap::new()) });
    let svc_b = Service::new(node_b.clone());
    let cached_on_b = |id: &str| {
        let key = format!("{GRANT_PREFIX}{id}");
        let bytes = node_b.cached.lock().unwrap().get(&key).cloned().unwrap();
        serde_json::from_slice::<GrantRecord>(&bytes).unwrap()
    };

    let (used, text) = f.create(new_grant("acme-viewer")).await.unwrap();
    let used_body = f.open(&text, &f.viewer).await.unwrap();
    f.act(ViewerAction::Activate, &used_body).await.unwrap();
    let (revoked, text) = f.create(NewGrant { max_uses: Some(3), ..new_grant("acme-viewer") }).await.unwrap();
    let revoked_body = f.open(&text, &f.viewer).await.unwrap();
    f.act(ViewerAction::Activate, &revoked_body).await.unwrap();
    node_b.freeze();

    assert_eq!(f.act(ViewerAction::Reveal, &used_body).await.unwrap()["state"], "exhausted", "node A");
    f.svc.revoke_grant(&revoked.id, f.audit.as_ref(), NOW).await.unwrap();
    assert_eq!((cached_on_b(&used.id).uses, cached_on_b(&used.id).state), (0, GrantState::Activated));
    assert_eq!(cached_on_b(&revoked.id).state, GrantState::Activated, "the stale copies this test is about");

    let again = f.request(&f.viewer, ViewerAction::Reveal, Some(&used_body), NOW);
    assert_eq!(status(f.redeem_on(&svc_b, &again).await.unwrap_err()), 410, "no second reveal of a one-use grant");
    let after = f.request(&f.viewer, ViewerAction::Reveal, Some(&revoked_body), NOW);
    assert_eq!(status(f.redeem_on(&svc_b, &after).await.unwrap_err()), 410, "no reveal after revoke");
    assert_eq!((f.grant(&used.id).await.uses, f.grant(&revoked.id).await.uses), (1, 0));
    assert_eq!(f.grant(&revoked.id).await.state, GrantState::Revoked, "B wrote nothing back over A's revoke");
}

// ── Viewer requests: audience and check order ────────────────────────

/// Security regression: a request names the mount it is for. The same
/// signed bytes, sent to another mount where the same viewer keys are
/// registered, are refused there and still accepted where they belong.
#[tokio::test]
async fn a_request_for_one_mount_is_refused_by_another() {
    let a = fx().await;
    let store_b = Arc::new(MemStorage::default());
    let svc_b = Service::new(store_b.clone());
    let (kem, dsa, fp) = a.viewer.b64();
    svc_b.register_viewer(&a.viewer.name, &kem, &dsa, &fp, NOW).await.unwrap();
    assert_ne!(svc_b.signing_key(NOW).await.unwrap().fingerprint, a.audience);

    // `revocations` needs no grant, so without the audience B would answer.
    let listed = a.request_with(&a.viewer, ViewerAction::Revocations, None, None, Some(0), NOW);
    assert_eq!(status(svc_b.revocations(&listed.0, &listed.1, NOW).await.unwrap_err()), 403);
    assert!(a.svc.revocations(&listed.0, &listed.1, NOW).await.is_ok());

    let (_, text) = a.create(new_grant("acme-viewer")).await.unwrap();
    let body = a.open(&text, &a.viewer).await.unwrap();
    let activate = a.request(&a.viewer, ViewerAction::Activate, Some(&body), NOW);
    let err = svc_b.redeem(&activate.0, &activate.1, a.items.as_ref(), a.audit.as_ref(), NOW).await.unwrap_err();
    assert_eq!(status(err), 403, "refused as a request, before any grant lookup");
    assert_eq!(a.redeem(&activate, NOW).await.unwrap()["state"], "activated");

    // A mount with no signing key yet has no audience and issued no grant.
    let svc_c = Service::new(Arc::new(MemStorage::default()));
    svc_c.register_viewer(&a.viewer.name, &kem, &dsa, &fp, NOW).await.unwrap();
    let listed = a.request_with(&a.viewer, ViewerAction::Revocations, None, None, Some(0), NOW);
    assert_eq!(status(svc_c.revocations(&listed.0, &listed.1, NOW).await.unwrap_err()), 403);
}

/// The clock window and the audience are checked before the ML-DSA-65
/// verification. With the viewer's stored key made undecodable, reaching
/// verification is an internal error rather than the plain `403`, so a
/// `403` for a stale or misaddressed request shows it stopped earlier.
#[tokio::test]
async fn the_cheap_checks_run_before_the_signature_check() {
    let f = fx().await;
    {
        let mut map = f.store.map.lock().unwrap();
        let key = format!("viewer/{}", f.viewer.name);
        let mut record: Value = serde_json::from_slice(&map[&key]).unwrap();
        record["dsa_public_key"] = json!("not base64 !");
        map.insert(key, serde_json::to_vec(&record).unwrap());
    }
    let stale = f.request_with(&f.viewer, ViewerAction::Revocations, None, None, None, NOW - 301);
    assert_eq!(status(f.svc.revocations(&stale.0, &stale.1, NOW).await.unwrap_err()), 403);

    let misaddressed = ViewerRequest {
        v: VIEWER_REQUEST_V1,
        audience: "ab".repeat(32),
        viewer_id: f.viewer.name.clone(),
        viewer_epoch: 1,
        action: ViewerAction::Revocations,
        grant_id: None,
        token_nonce: None,
        claim_code: None,
        since: None,
        client_addr: None,
        request_nonce: "77".repeat(32),
        issued_at: NOW,
    };
    let misaddressed = viewer_request::sign(&misaddressed, f.viewer.dsa.secret_seed()).unwrap();
    assert_eq!(status(f.svc.revocations(&misaddressed.0, &misaddressed.1, NOW).await.unwrap_err()), 403);

    let fresh = f.request_with(&f.viewer, ViewerAction::Revocations, None, None, None, NOW);
    let reached = f.svc.revocations(&fresh.0, &fresh.1, NOW).await.unwrap_err();
    assert!(!matches!(reached, RvError::ErrResponseStatus(..)), "a well-formed request reaches the key: {reached:?}");
}

// ── Viewers ──────────────────────────────────────────────────────────

#[tokio::test]
async fn registration_needs_the_confirmed_fingerprint_and_a_free_name() {
    let f = fx().await;
    let v = ViewerKeys::new("second");
    let (kem, dsa, _) = v.b64();
    let err = f.svc.register_viewer("second", &kem, &dsa, &"00".repeat(32), NOW).await.unwrap_err();
    assert_eq!(status(err), 400);
    let (_, _, fp) = v.b64();
    let colon_fp: String =
        fp.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap().to_uppercase()).collect::<Vec<_>>().join(":");
    f.svc.register_viewer("second", &kem, &dsa, &colon_fp, NOW).await.unwrap();
    assert_eq!(status(f.svc.register_viewer("second", &kem, &dsa, &fp, NOW).await.unwrap_err()), 409);
    assert_eq!(status(f.svc.register_viewer("second", "AAAA", &dsa, &fp, NOW).await.unwrap_err()), 400);
}

#[tokio::test]
async fn rotation_and_disabling_end_the_old_grants() {
    let f = fx().await;
    let other = ViewerKeys::new("other-viewer");
    let (kem, dsa, fp) = other.b64();
    f.svc.register_viewer(&other.name, &kem, &dsa, &fp, NOW).await.unwrap();
    let (issued, text) = f.create(NewGrant { max_uses: Some(2), ..new_grant("acme-viewer") }).await.unwrap();
    let body = f.open(&text, &f.viewer).await.unwrap();
    f.act(ViewerAction::Activate, &body).await.unwrap();
    let (used_up, text) = f.create(new_grant("acme-viewer")).await.unwrap();
    let used_up_body = f.open(&text, &f.viewer).await.unwrap();
    f.act(ViewerAction::Activate, &used_up_body).await.unwrap();
    f.act(ViewerAction::Reveal, &used_up_body).await.unwrap();
    let (theirs, _) = f.create(new_grant("other-viewer")).await.unwrap();

    let mut rotated = ViewerKeys::new("acme-viewer");
    let (kem, dsa, fp) = rotated.b64();
    let viewer = f.svc.rotate_viewer("acme-viewer", &kem, &dsa, &fp, f.audit.as_ref(), NOW).await.unwrap();
    assert_eq!((viewer.epoch, viewer.next_revocation_seq), (2, 2), "one live grant ended, one entry listed");
    let ended = f.grant(&issued.id).await;
    assert_eq!((ended.state, ended.ended_at), (GrantState::Revoked, Some(NOW)), "the stored record says so");
    assert_eq!(f.grant(&used_up.id).await.state, GrantState::Exhausted, "a finished grant keeps its end");
    assert_eq!(f.grant(&theirs.id).await.state, GrantState::Issued, "another viewer's grant is untouched");
    let revokes: Vec<_> =
        f.audit.events.lock().unwrap().iter().filter(|(n, _)| n == "grant.revoke").map(|(_, m)| m.clone()).collect();
    assert_eq!(revokes.len(), 1);
    assert_eq!(
        (revokes[0]["grant_id"].clone(), revokes[0]["cause"].clone()),
        (json!(issued.id), json!("viewer_rotated"))
    );

    assert_eq!(status(f.act(ViewerAction::Activate, &body).await.unwrap_err()), 403, "old key epoch");
    rotated.epoch = 2;
    let signed = f.request(&rotated, ViewerAction::Reveal, Some(&body), NOW);
    assert_eq!(status(f.redeem(&signed, NOW).await.unwrap_err()), 410, "the grant was sealed to epoch 1");
    let signed = f.request_with(&rotated, ViewerAction::Revocations, None, None, Some(0), NOW);
    let list = f.svc.revocations(&signed.0, &signed.1, NOW).await.unwrap();
    assert_eq!(list["revocations"], json!([{ "seq": 1, "grant_id": issued.id, "reason": "revoked", "at": NOW }]));

    // A grant made for the new keys ends with the viewer.
    let (fresh, _) = f.create(new_grant("acme-viewer")).await.unwrap();
    let viewer = f.svc.disable_viewer("acme-viewer", f.audit.as_ref(), NOW + 1).await.unwrap();
    assert!(viewer.disabled);
    assert_eq!(viewer.next_revocation_seq, 3);
    assert_eq!(f.grant(&fresh.id).await.state, GrantState::Revoked);
    let last = f.audit.events.lock().unwrap().last().cloned().unwrap();
    assert_eq!((last.0.as_str(), last.1["cause"].clone()), ("grant.revoke", json!("viewer_disabled")));
    assert_eq!(f.grant(&theirs.id).await.state, GrantState::Issued);
    assert_eq!(status(f.create(new_grant("acme-viewer")).await.unwrap_err()), 400);
    let signed = f.request(&rotated, ViewerAction::Activate, Some(&body), NOW);
    assert_eq!(status(f.redeem(&signed, NOW).await.unwrap_err()), 403);
    let again = f.svc.disable_viewer("acme-viewer", f.audit.as_ref(), NOW + 2).await.unwrap();
    assert_eq!(again.next_revocation_seq, 3, "disabling twice ends nothing twice");
}

/// A live grant already past its expiry when its viewer rotates is written
/// down as expired, not revoked, and is not listed as a revocation.
#[tokio::test]
async fn rotation_settles_an_expired_grant_as_expired() {
    let f = fx().await;
    let (g, _) = f.create(NewGrant { ttl_secs: Some(60), ..new_grant("acme-viewer") }).await.unwrap();
    let rotated = ViewerKeys::new("acme-viewer");
    let (kem, dsa, fp) = rotated.b64();
    let viewer = f.svc.rotate_viewer("acme-viewer", &kem, &dsa, &fp, f.audit.as_ref(), NOW + 60).await.unwrap();
    assert_eq!(viewer.next_revocation_seq, 1);
    assert_eq!(f.grant(&g.id).await.state, GrantState::Expired);
    assert!(f.audit.names().contains(&"grant.expire".to_string()));
    assert!(!f.audit.names().contains(&"grant.revoke".to_string()));
}

// ── Persisted format ─────────────────────────────────────────────────

/// A version 1 grant record exactly as this release writes it. If this
/// stops decoding, stored grants stop working: add a migration instead.
const GRANT_V1: &str = r#"{"version":1,"id":"3f2b8c1e-0d4a-4c1b-9e7f-2a6b5c4d3e21","viewer":"acme-viewer",
"viewer_epoch":1,"kind":"static","item":{"type":"kv","path":"secret/team/db","field":"password","version":null},
"label":"x","max_uses":3,"uses":1,"created_at":1900000000,"not_after":1900086400,"state":"active","failures":0,
"token_nonce":"abab","claim_code":null,"acknowledged_static_risk":true,"created_by":"entity-1",
"activated_at":1900000001,"last_reveal_at":1900000002,"ended_at":null}"#;

#[tokio::test]
async fn version_1_records_read_and_other_versions_are_refused() {
    let f = fx().await;
    let id = "3f2b8c1e-0d4a-4c1b-9e7f-2a6b5c4d3e21";
    let put = |json: &str| {
        f.store.map.lock().unwrap().insert(format!("{GRANT_PREFIX}{id}"), json.as_bytes().to_vec());
    };
    put(GRANT_V1);
    let g = f.grant(id).await;
    assert_eq!((g.uses, g.state, g.item.field.as_deref()), (1, GrantState::Active, Some("password")));

    put(&GRANT_V1.replacen(r#""version":1"#, r#""version":2"#, 1));
    assert!(f.svc.get_grant(id).await.is_err(), "a newer record is not guessed at");
    put(&GRANT_V1.replacen(r#""version":1,"#, "", 1));
    assert!(f.svc.get_grant(id).await.is_err(), "an unversioned record is refused");
    put(&GRANT_V1.replacen(r#""max_uses":3"#, r#""max_uses":"3""#, 1));
    let err = f.svc.get_grant(id).await.unwrap_err().to_string();
    assert!(!err.contains("\"3\""), "the error does not quote stored values: {err}");
}

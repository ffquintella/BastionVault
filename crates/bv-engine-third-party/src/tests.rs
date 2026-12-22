//! Service tests over an in-memory store, with fake item, audit and policy
//! seams. The token format's own tests are in `token.rs`.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD, Engine};
use bv_crypto::{KemKeypair, KemProvider, MlDsa65Keypair, MlDsa65Provider, MlKem768Provider};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::{
    errors::RvError,
    kernel_api::{
        leases::{DelegatedCredential, LeaseRevocation},
        policy::ExternalShareLimits,
    },
    keys::viewer_fingerprint,
    model::{
        GrantKind, GrantMode, GrantRecord, GrantState, ItemRef, ItemType, LeaseState, GRANT_PREFIX, REVOCATION_PREFIX,
        VIEWER_PREFIX,
    },
    notice::SenderEvent,
    service::{
        AuditSink, DynamicSource, ItemSource, NewGrant, Service, ShareAuthorizer, OFFLINE_RISK_WARNING,
        STATIC_RISK_WARNING,
    },
    storage::{Storage, StorageEntry},
    token::{self, TokenBody, ViewerIdentity, TOKEN_FORMAT_V1, TOKEN_FORMAT_V2},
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
    /// This event cannot be written (a broker device is down).
    fail_on: Mutex<Option<&'static str>>,
}

#[maybe_async::maybe_async]
impl AuditSink for Audit {
    async fn record(&self, event: &'static str, fields: Map<String, Value>) -> Result<(), RvError> {
        if *self.fail_on.lock().unwrap() == Some(event) {
            return Err(RvError::ErrResponseStatus(500, "the audit device is unavailable".into()));
        }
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

const ROLE: &str = "database/creds/readonly";
const ROLE_TTL: u64 = 600;

/// The lease manager seam: mints numbered credentials, tracks which leases
/// are live, and can fail or refuse revokes.
#[derive(Default)]
struct Dyn {
    next: AtomicU64,
    live: Mutex<BTreeSet<String>>,
    /// `(lease_id, max_ttl_secs)` per mint.
    minted: Mutex<Vec<(String, u64)>>,
    revokes: AtomicUsize,
    fail_mint: AtomicBool,
    /// Revokes are deferred (the lease manager keeps retrying).
    defer_revokes: AtomicBool,
    /// Revokes are refused outright (e.g. a row an older node rewrote).
    refuse_revokes: AtomicBool,
    /// Mints wait for `release` after signalling `entered`: a slow target.
    hold_mints: AtomicBool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl Dyn {
    fn live(&self) -> Vec<String> {
        self.live.lock().unwrap().iter().cloned().collect()
    }

    fn minted(&self) -> Vec<(String, u64)> {
        self.minted.lock().unwrap().clone()
    }
}

fn password(n: u64) -> String {
    format!("dyn-pw-{n:04}-never-logged")
}

#[maybe_async::maybe_async]
impl DynamicSource for Dyn {
    async fn role_exists(&self, item: &ItemRef) -> Result<bool, RvError> {
        Ok(item.path == ROLE)
    }

    async fn mint(&self, item: &ItemRef, max_ttl_secs: u64) -> Result<DelegatedCredential, RvError> {
        if self.hold_mints.load(Ordering::SeqCst) {
            self.entered.notify_one();
            self.release.notified().await;
        }
        if self.fail_mint.load(Ordering::SeqCst) {
            return Err(RvError::ErrResponseStatus(502, "plugin unreachable".into()));
        }
        let n = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let id = format!("{}/lease-{n}", item.path);
        self.live.lock().unwrap().insert(id.clone());
        self.minted.lock().unwrap().push((id.clone(), max_ttl_secs));
        let data = Map::from_iter([
            ("username".to_string(), json!(format!("v-share-{n}"))),
            ("password".to_string(), json!(password(n))),
        ]);
        Ok(DelegatedCredential::new(id, Duration::from_secs(ROLE_TTL.min(max_ttl_secs)), data))
    }

    async fn revoke(&self, lease_id: &str) -> Result<LeaseRevocation, RvError> {
        self.revokes.fetch_add(1, Ordering::SeqCst);
        if self.refuse_revokes.load(Ordering::SeqCst) {
            return Err(RvError::ErrPermissionDenied);
        }
        if self.defer_revokes.load(Ordering::SeqCst) {
            return Ok(LeaseRevocation::Deferred { attempts: 1 });
        }
        match self.live.lock().unwrap().remove(lease_id) {
            true => Ok(LeaseRevocation::Revoked),
            false => Err(RvError::ErrLeaseNotFound),
        }
    }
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
    dynamic: Arc<Dyn>,
    audit: Arc<Audit>,
    viewer: ViewerKeys,
    /// This mount's grant-signing key fingerprint: the audience every viewer
    /// request names.
    audience: String,
    nonce: AtomicU64,
}

async fn fx() -> Fx {
    let store = Arc::new(MemStorage::default());
    let dynamic = Arc::new(Dyn::default());
    let svc = Arc::new(Service::new(store.clone()).with_dynamic(dynamic.clone()));
    let items = Arc::new(Items::default());
    items.data.lock().unwrap().insert(ITEM.into(), Map::from_iter([("password".to_string(), json!(SECRET))]));
    let viewer = ViewerKeys::new("acme-viewer");
    let (kem, dsa, fp) = viewer.b64();
    svc.register_viewer(&viewer.name, &kem, &dsa, &fp, NOW).await.unwrap();
    let audience = svc.signing_key(NOW).await.unwrap().fingerprint.clone();
    Fx { store, svc, items, dynamic, audit: Arc::new(Audit::default()), viewer, audience, nonce: AtomicU64::new(1) }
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
        mode: GrantMode::Online,
        acknowledge_offline_risk: false,
    }
}

fn dynamic_grant(viewer: &str, max_uses: i64) -> NewGrant {
    NewGrant {
        item: ItemRef { item_type: ItemType::DynamicRole, path: ROLE.into(), field: None, version: None },
        max_uses: Some(max_uses),
        kind: GrantKind::Dynamic,
        acknowledge_static_risk: false,
        ..new_grant(viewer)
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

    let capped = Authz {
        allow: Some(ExternalShareLimits { max_ttl_secs: Some(3600), ..Default::default() }),
        calls: Mutex::new(vec![]),
    };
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

/// A static share is refused without the acknowledgement, and the refusal
/// carries the spec's warning; the acknowledgement is audited.
#[tokio::test]
async fn a_static_share_needs_the_acknowledgement_and_it_is_audited() {
    let f = fx().await;
    let err = f.create(NewGrant { acknowledge_static_risk: false, ..new_grant("acme-viewer") }).await.unwrap_err();
    match err {
        RvError::ErrResponseStatus(400, msg) => assert!(msg.contains(STATIC_RISK_WARNING), "{msg}"),
        other => panic!("{other:?}"),
    }
    assert!(f.svc.list_grants().await.unwrap().is_empty() && f.audit.names().is_empty());
    let (g, _) = f.create(new_grant("acme-viewer")).await.unwrap();
    assert!(g.acknowledged_static_risk);
    assert_eq!(f.audit.events.lock().unwrap()[0].1["acknowledged_static_risk"], true);
    // A kind and an item that do not agree are refused.
    let mixed = NewGrant { kind: GrantKind::Dynamic, ..new_grant("acme-viewer") };
    assert_eq!(status(f.create(mixed).await.unwrap_err()), 400);
    let mixed = NewGrant { kind: GrantKind::Static, acknowledge_static_risk: true, ..dynamic_grant("acme-viewer", 1) };
    assert_eq!(status(f.create(mixed).await.unwrap_err()), 400);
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

    assert!(g.leases.is_empty() && !serde_json::to_string(&g).unwrap().contains("leases"));

    put(&GRANT_V1.replacen(r#""version":1"#, r#""version":2"#, 1));
    assert!(f.svc.get_grant(id).await.is_err(), "a static grant is version 1, never 2");
    put(&GRANT_V1.replacen(r#""version":1"#, r#""version":3"#, 1));
    assert!(f.svc.get_grant(id).await.is_err(), "version 3 is an offline grant, and this one is online");
    put(&GRANT_V1.replacen(r#""version":1"#, r#""version":4"#, 1));
    assert!(f.svc.get_grant(id).await.is_err(), "a newer record is not guessed at");
    let dynamic = GRANT_V1
        .replacen(r#""version":1"#, r#""version":2"#, 1)
        .replacen(r#""kind":"static""#, r#""kind":"dynamic""#, 1)
        .replacen(r#""type":"kv""#, r#""type":"dynamic_role""#, 1);
    put(&dynamic);
    assert_eq!(f.grant(id).await.item.item_type, ItemType::DynamicRole, "a T613 dynamic grant reads");
    put(&dynamic.replacen(r#""version":2"#, r#""version":1"#, 1));
    assert!(f.svc.get_grant(id).await.is_err(), "a dynamic grant is never version 1");
    put(&GRANT_V1.replacen(r#""version":1,"#, "", 1));
    assert!(f.svc.get_grant(id).await.is_err(), "an unversioned record is refused");
    put(&GRANT_V1.replacen(r#""max_uses":3"#, r#""max_uses":"3""#, 1));
    let err = f.svc.get_grant(id).await.unwrap_err().to_string();
    assert!(!err.contains("\"3\""), "the error does not quote stored values: {err}");
}

// ── Dynamic grants (T613) ────────────────────────────────────────────

impl Fx {
    async fn dynamic(&self, max_uses: i64, ttl: u64) -> (GrantRecord, TokenBody) {
        let input = NewGrant { ttl_secs: Some(ttl), ..dynamic_grant("acme-viewer", max_uses) };
        let (g, text) = self.create(input).await.unwrap();
        let body = self.open(&text, &self.viewer).await.unwrap();
        self.act(ViewerAction::Activate, &body).await.unwrap();
        (g, body)
    }

    async fn reveal_at(&self, body: &TokenBody, at: i64) -> Result<Map<String, Value>, RvError> {
        let signed = self.request(&self.viewer, ViewerAction::Reveal, Some(body), at);
        self.redeem(&signed, at).await
    }

    fn events(&self, name: &str) -> Vec<Map<String, Value>> {
        self.audit.events.lock().unwrap().iter().filter(|(n, _)| n == name).map(|(_, m)| m.clone()).collect()
    }

    fn lease_states(g: &GrantRecord) -> Vec<LeaseState> {
        g.leases.iter().map(|l| l.state).collect()
    }
}

#[tokio::test]
async fn a_dynamic_grant_mints_a_credential_per_reveal_and_keeps_only_its_lease() {
    let f = fx().await;
    let (g, body) = f.dynamic(3, 3600).await;
    assert_eq!((g.version, g.kind, g.acknowledged_static_risk), (2, GrantKind::Dynamic, false));
    assert!(f.dynamic.minted().is_empty(), "nothing is minted before a reveal");

    let out = f.act(ViewerAction::Reveal, &body).await.unwrap();
    assert_eq!(out["payload"]["password"], password(1));
    assert_eq!(out["credential_expires_at"], NOW + ROLE_TTL as i64);
    assert_eq!(f.dynamic.minted()[0].1, 3600, "bounded by the grant's remaining time");
    let out = f.act(ViewerAction::Reveal, &body).await.unwrap();
    assert_eq!(out["payload"]["password"], password(2), "a fresh credential per reveal");
    let out = f.act(ViewerAction::Reveal, &body).await.unwrap();
    assert_eq!((out["state"].clone(), out["payload"]["password"].clone()), (json!("exhausted"), json!(password(3))));

    // One live credential per grant: each reveal ended the one before.
    let stored = f.grant(&g.id).await;
    assert_eq!(Fx::lease_states(&stored), [LeaseState::Revoked, LeaseState::Revoked, LeaseState::Live]);
    assert_eq!(f.dynamic.live(), [format!("{ROLE}/lease-3")]);
    let superseded = f.events("grant.lease_revoke");
    assert!(superseded.iter().all(|e| e["cause"] == "superseded") && superseded.len() == 2);
    assert_eq!(f.events("grant.lease_mint").len(), 3);

    // The last credential ends with an operator revoke of the exhausted grant.
    let ended = f.svc.revoke_grant(&g.id, f.audit.as_ref(), NOW).await.unwrap().unwrap();
    assert_eq!((ended.state, ended.leases[2].state), (GrantState::Exhausted, LeaseState::Revoked));
    assert!(f.dynamic.live().is_empty());
    assert_eq!(f.events("grant.lease_revoke").last().unwrap()["cause"], "operator");
    let revokes = f.dynamic.revokes.load(Ordering::SeqCst);
    f.svc.revoke_grant(&g.id, f.audit.as_ref(), NOW).await.unwrap();
    assert_eq!(f.dynamic.revokes.load(Ordering::SeqCst), revokes, "nothing outstanding, nothing revoked");

    // Never stored, never audited.
    for n in 1..=3 {
        assert!(!f.store.contains_bytes(password(n).as_bytes()), "credential {n} is not stored");
    }
    let logged = serde_json::to_string(&*f.audit.events.lock().unwrap()).unwrap();
    assert!(!logged.contains("dyn-pw-"), "no audit field carries a credential");
}

#[tokio::test]
async fn a_dynamic_credential_never_outlives_its_grant_and_expiry_revokes_it() {
    let f = fx().await;
    let (g, body) = f.dynamic(2, 300).await;
    let out = f.reveal_at(&body, NOW + 100).await.unwrap();
    assert_eq!(f.dynamic.minted()[0].1, 200);
    assert_eq!(out["credential_expires_at"], NOW + 300, "cut to the grant's not_after");

    assert_eq!(status(f.reveal_at(&body, NOW + 300).await.unwrap_err()), 410);
    let stored = f.grant(&g.id).await;
    assert_eq!((stored.state, Fx::lease_states(&stored)), (GrantState::Expired, vec![LeaseState::Revoked]));
    assert!(f.dynamic.live().is_empty());
    assert_eq!(f.events("grant.lease_revoke")[0]["cause"], "expired");
}

#[tokio::test]
async fn a_failed_lease_revoke_never_blocks_the_grant_and_is_never_silent() {
    let f = fx().await;
    let (deferred, body) = f.dynamic(2, 3600).await;
    f.act(ViewerAction::Reveal, &body).await.unwrap();
    f.dynamic.defer_revokes.store(true, Ordering::SeqCst);
    let g = f.svc.revoke_grant(&deferred.id, f.audit.as_ref(), NOW).await.unwrap().unwrap();
    assert_eq!((g.state, Fx::lease_states(&g)), (GrantState::Revoked, vec![LeaseState::RevokeDeferred]));
    let failed = f.events("grant.lease_revoke_failed");
    assert_eq!((failed[0]["outcome"].clone(), failed[0]["cause"].clone()), (json!("deferred"), json!("operator")));
    f.dynamic.defer_revokes.store(false, Ordering::SeqCst);

    // Refused outright (a lease row an older node rewrote): kept, retried.
    let (refused, body) = f.dynamic(2, 3600).await;
    f.act(ViewerAction::Reveal, &body).await.unwrap();
    f.dynamic.refuse_revokes.store(true, Ordering::SeqCst);
    let g = f.svc.revoke_grant(&refused.id, f.audit.as_ref(), NOW).await.unwrap().unwrap();
    assert_eq!(
        (g.state, g.leases[0].state, g.leases[0].failed_attempts),
        (GrantState::Revoked, LeaseState::RevokeFailed, 1)
    );
    assert_eq!(f.events("grant.lease_revoke_failed")[1]["outcome"], "failed");
    assert_eq!(status(f.act(ViewerAction::Reveal, &body).await.unwrap_err()), 410, "the grant ended regardless");
    f.dynamic.refuse_revokes.store(false, Ordering::SeqCst);
    let g = f.svc.revoke_grant(&refused.id, f.audit.as_ref(), NOW).await.unwrap().unwrap();
    assert_eq!(Fx::lease_states(&g), [LeaseState::Revoked], "revoking again retried it");
    assert_eq!(f.dynamic.live(), [format!("{ROLE}/lease-1")], "only the deferred one, the lease manager's now");
}

#[tokio::test]
async fn locking_rotation_and_disabling_end_a_dynamic_grants_leases() {
    let f = fx().await;
    let (locked, body) = f.dynamic(2, 3600).await;
    f.act(ViewerAction::Reveal, &body).await.unwrap();
    for _ in 0..10 {
        f.act(ViewerAction::ReportFailure, &body).await.unwrap();
    }
    let g = f.grant(&locked.id).await;
    assert_eq!((g.state, Fx::lease_states(&g)), (GrantState::Locked, vec![LeaseState::Revoked]));
    assert_eq!(f.events("grant.lease_revoke").last().unwrap()["cause"], "locked");

    let (exhausted, body) = f.dynamic(1, 3600).await;
    f.act(ViewerAction::Reveal, &body).await.unwrap();
    let (active, body) = f.dynamic(3, 3600).await;
    f.act(ViewerAction::Reveal, &body).await.unwrap();
    assert_eq!(f.dynamic.live().len(), 2);
    let rotated = ViewerKeys::new("acme-viewer");
    let (kem, dsa, fp) = rotated.b64();
    f.svc.rotate_viewer("acme-viewer", &kem, &dsa, &fp, f.audit.as_ref(), NOW).await.unwrap();
    assert!(f.dynamic.live().is_empty(), "both credentials ended with the old keys");
    let g = f.grant(&exhausted.id).await;
    assert_eq!((g.state, Fx::lease_states(&g)), (GrantState::Exhausted, vec![LeaseState::Revoked]));
    assert_eq!(f.grant(&active.id).await.state, GrantState::Revoked);
    assert!(f.events("grant.lease_revoke").iter().rev().take(2).all(|e| e["cause"] == "viewer_rotated"));

    // A grant for the new keys: disabling the viewer ends its credential.
    let (g, text) = f.create(dynamic_grant("acme-viewer", 2)).await.unwrap();
    let mut current = rotated;
    current.epoch = 2;
    let body = f.open(&text, &current).await.unwrap();
    for action in [ViewerAction::Activate, ViewerAction::Reveal] {
        let signed = f.request(&current, action, Some(&body), NOW);
        f.redeem(&signed, NOW).await.unwrap();
    }
    f.svc.disable_viewer("acme-viewer", f.audit.as_ref(), NOW).await.unwrap();
    assert_eq!(Fx::lease_states(&f.grant(&g.id).await), [LeaseState::Revoked]);
    assert!(f.dynamic.live().is_empty());
}

#[tokio::test]
async fn a_failed_mint_consumes_nothing() {
    let f = fx().await;
    let (g, body) = f.dynamic(1, 3600).await;
    f.dynamic.fail_mint.store(true, Ordering::SeqCst);
    assert_eq!(status(f.act(ViewerAction::Reveal, &body).await.unwrap_err()), 409);
    let stored = f.grant(&g.id).await;
    assert_eq!((stored.uses, stored.leases.len(), stored.state), (0, 0, GrantState::Activated));
    assert!(f.events("grant.lease_mint").is_empty());
    f.dynamic.fail_mint.store(false, Ordering::SeqCst);
    assert_eq!(f.act(ViewerAction::Reveal, &body).await.unwrap()["state"], "exhausted");
}

#[tokio::test]
async fn sharing_rules_can_forbid_static_shares_and_cap_uses() {
    let f = fx().await;
    let limits = ExternalShareLimits { static_denied_by: vec!["no-static".into()], ..Default::default() };
    let rule = Authz { allow: Some(limits), calls: Mutex::new(vec![]) };
    let err = f.svc.create_grant(new_grant("acme-viewer"), &rule, f.items.as_ref(), f.audit.as_ref(), NOW).await;
    match err.unwrap_err() {
        RvError::ErrResponseStatus(403, msg) => assert!(msg.contains("no-static") && msg.contains("dynamic"), "{msg}"),
        other => panic!("{other:?}"),
    }
    let ok = f.svc.create_grant(dynamic_grant("acme-viewer", 1), &rule, f.items.as_ref(), f.audit.as_ref(), NOW);
    assert!(ok.await.is_ok(), "a dynamic share of the same item is allowed");
    assert_eq!(rule.calls.lock().unwrap().as_slice(), [ITEM, ROLE], "each asked about its own path");

    let capped = Authz {
        allow: Some(ExternalShareLimits { max_uses: Some(2), ..Default::default() }),
        calls: Mutex::new(vec![]),
    };
    for input in [NewGrant { max_uses: Some(3), ..new_grant("acme-viewer") }, dynamic_grant("acme-viewer", 3)] {
        let err = f.svc.create_grant(input, &capped, f.items.as_ref(), f.audit.as_ref(), NOW).await.unwrap_err();
        assert_eq!(status(err), 403, "refused, never clamped");
    }
    let ok = f.svc.create_grant(dynamic_grant("acme-viewer", 2), &capped, f.items.as_ref(), f.audit.as_ref(), NOW);
    assert_eq!(ok.await.unwrap().0.max_uses, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_dynamic_reveals_never_exceed_max_uses_nor_leak_leases() {
    let f = Arc::new(fx().await);
    let (g, body) = f.dynamic(5, 3600).await;
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let (f, body) = (f.clone(), body.clone());
        // A reveal told another is minting retries, as a viewer would.
        tasks.push(tokio::spawn(async move {
            loop {
                let signed = f.request(&f.viewer, ViewerAction::Reveal, Some(&body), NOW);
                match f.redeem(&signed, NOW).await {
                    Ok(_) => return true,
                    Err(RvError::ErrResponseStatus(409, msg)) if msg.contains("in progress") => {
                        tokio::task::yield_now().await
                    }
                    Err(_) => return false,
                }
            }
        }));
    }
    let mut ok = 0;
    for t in tasks {
        ok += usize::from(t.await.unwrap());
    }
    assert_eq!(ok, 5);
    assert_eq!(f.dynamic.minted().len(), 5, "a refused reveal mints nothing");
    let stored = f.grant(&g.id).await;
    assert_eq!((stored.uses, stored.state, stored.leases.len()), (5, GrantState::Exhausted, 5));
    assert_eq!(f.dynamic.live(), [stored.leases[4].lease_id.clone()], "every earlier credential was ended");
}

#[tokio::test]
async fn malformed_or_unknown_dynamic_items_are_refused() {
    let f = fx().await;
    let with = |path: &str, field: Option<&str>, version: Option<u64>| {
        let mut g = dynamic_grant("acme-viewer", 1);
        g.item = ItemRef { item_type: ItemType::DynamicRole, path: path.into(), field: field.map(Into::into), version };
        g
    };
    for bad in ["database/readonly", "creds/readonly", "database/creds/", "database/creds/../x", "/database/creds/r"] {
        assert_eq!(status(f.create(with(bad, None, None)).await.unwrap_err()), 400, "{bad}");
    }
    assert_eq!(status(f.create(with(ROLE, Some("password"), None)).await.unwrap_err()), 400);
    assert_eq!(status(f.create(with(ROLE, None, Some(2))).await.unwrap_err()), 400);
    assert_eq!(status(f.create(with("database/creds/nope", None, None)).await.unwrap_err()), 400);
    assert!(f.dynamic.minted().is_empty() && f.svc.list_grants().await.unwrap().is_empty());

    // A mount without a lease manager refuses dynamic grants explicitly.
    let plain = Service::new(f.store.clone());
    let authz = allow();
    let err = plain.create_grant(dynamic_grant("acme-viewer", 1), &authz, f.items.as_ref(), f.audit.as_ref(), NOW);
    assert_eq!(status(err.await.unwrap_err()), 503);
}

// ── A mint never runs under the lock; an undelivered reveal costs nothing ─

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_mint_never_holds_the_lock_and_an_operator_revoke_wins_over_it() {
    let f = Arc::new(fx().await);
    let (g, body) = f.dynamic(3, 3600).await;
    f.dynamic.hold_mints.store(true, Ordering::SeqCst);
    let signed = f.request(&f.viewer, ViewerAction::Reveal, Some(&body), NOW);
    let viewer = {
        let f = f.clone();
        tokio::spawn(async move { f.redeem(&signed, NOW).await })
    };
    f.dynamic.entered.notified().await;

    // Meanwhile another reveal is told to retry, and consumes nothing.
    match f.act(ViewerAction::Reveal, &body).await.unwrap_err() {
        RvError::ErrResponseStatus(409, msg) => assert!(msg.contains("in progress"), "{msg}"),
        other => panic!("{other:?}"),
    }
    // The operator's revoke does not queue behind the mint.
    let revoke = f.svc.revoke_grant(&g.id, f.audit.as_ref(), NOW);
    let revoked = tokio::time::timeout(Duration::from_secs(10), revoke).await.expect("not behind the mint");
    assert_eq!(revoked.unwrap().unwrap().state, GrantState::Revoked);

    f.dynamic.release.notify_one();
    assert_eq!(status(viewer.await.unwrap().unwrap_err()), 410, "nothing is handed out for a revoked grant");
    assert_eq!(f.dynamic.minted().len(), 1);
    assert!(f.dynamic.live().is_empty(), "the credential minted meanwhile was taken back");
    let stored = f.grant(&g.id).await;
    assert_eq!((stored.uses, stored.leases.len(), stored.pending_mint.clone()), (0, 0, None));
    assert!(f.events("grant.reveal").is_empty() && f.events("grant.lease_mint").is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_abandoned_reservation_lapses_and_its_late_mint_is_discarded() {
    let f = Arc::new(fx().await);
    let (g, body) = f.dynamic(1, 3600).await;
    f.dynamic.hold_mints.store(true, Ordering::SeqCst);
    let signed = f.request(&f.viewer, ViewerAction::Reveal, Some(&body), NOW);
    let slow = {
        let f = f.clone();
        tokio::spawn(async move { f.redeem(&signed, NOW).await })
    };
    f.dynamic.entered.notified().await;

    // Past the reservation's life, the next reveal takes the grant over.
    let later = NOW + crate::model::MINT_RESERVATION_SECS;
    f.dynamic.hold_mints.store(false, Ordering::SeqCst);
    let out = f.reveal_at(&body, later).await.unwrap();
    // The held mint numbers its credential only once it is released.
    assert_eq!((out["state"].clone(), out["payload"]["password"].clone()), (json!("exhausted"), json!(password(1))));

    f.dynamic.release.notify_one();
    assert_eq!(status(slow.await.unwrap().unwrap_err()), 410);
    let stored = f.grant(&g.id).await;
    assert_eq!((stored.uses, stored.leases.len()), (1, 1), "max_uses held");
    assert_eq!(f.dynamic.live(), [stored.leases[0].lease_id.clone()], "the late credential was taken back");
}

#[tokio::test]
async fn a_reveal_that_cannot_be_audited_is_not_counted_and_its_credential_is_taken_back() {
    let f = fx().await;
    let (g, body) = f.dynamic(2, 3600).await;
    *f.audit.fail_on.lock().unwrap() = Some("grant.reveal");
    assert_eq!(status(f.act(ViewerAction::Reveal, &body).await.unwrap_err()), 500);
    let stored = f.grant(&g.id).await;
    assert_eq!((stored.uses, stored.state, stored.last_reveal_at), (0, GrantState::Activated, None));
    assert_eq!(Fx::lease_states(&stored), [LeaseState::Revoked], "on record, and ended");
    assert!(f.dynamic.live().is_empty() && stored.pending_mint.is_none());

    *f.audit.fail_on.lock().unwrap() = None;
    f.act(ViewerAction::Reveal, &body).await.unwrap();
    // The superseded credential's audit fails: the new one is not handed out.
    *f.audit.fail_on.lock().unwrap() = Some("grant.lease_revoke");
    assert_eq!(status(f.act(ViewerAction::Reveal, &body).await.unwrap_err()), 500);
    let stored = f.grant(&g.id).await;
    assert_eq!((stored.uses, stored.state), (1, GrantState::Active), "only the delivered reveal counts");
    assert!(f.dynamic.live().is_empty(), "the undelivered credential was taken back");
    *f.audit.fail_on.lock().unwrap() = None;
    assert_eq!(f.act(ViewerAction::Reveal, &body).await.unwrap()["state"], "exhausted");

    // The lease_mint event cannot be written: nothing is minted for good.
    let (g, body) = f.dynamic(1, 3600).await;
    *f.audit.fail_on.lock().unwrap() = Some("grant.lease_mint");
    assert_eq!(status(f.act(ViewerAction::Reveal, &body).await.unwrap_err()), 500);
    let stored = f.grant(&g.id).await;
    assert_eq!((stored.uses, stored.leases.len(), stored.pending_mint.clone()), (0, 0, None));
}

#[tokio::test]
async fn a_static_reveal_that_cannot_be_audited_is_not_counted() {
    let f = fx().await;
    let (g, text) = f.create(NewGrant { max_uses: Some(1), ..new_grant("acme-viewer") }).await.unwrap();
    let body = f.open(&text, &f.viewer).await.unwrap();
    f.act(ViewerAction::Activate, &body).await.unwrap();
    *f.audit.fail_on.lock().unwrap() = Some("grant.reveal");
    assert_eq!(status(f.act(ViewerAction::Reveal, &body).await.unwrap_err()), 500);
    let stored = f.grant(&g.id).await;
    assert_eq!((stored.uses, stored.state, stored.ended_at), (0, GrantState::Activated, None));
    *f.audit.fail_on.lock().unwrap() = None;
    let out = f.act(ViewerAction::Reveal, &body).await.unwrap();
    assert_eq!((out["state"].clone(), out["payload"]["password"].clone()), (json!("exhausted"), json!(SECRET)));
}

// ── Sender notices (T614) ────────────────────────────────────────────

impl Fx {
    fn notices(&self) -> Vec<(SenderEvent, u32)> {
        self.svc.take_notices().into_iter().map(|n| (n.event, n.uses)).collect()
    }
}

#[tokio::test]
async fn the_sender_hears_of_the_activation_each_reveal_and_the_last_one() {
    let f = fx().await;
    let (g, text) = f.create(NewGrant { max_uses: Some(2), ..new_grant("acme-viewer") }).await.unwrap();
    assert!(f.svc.take_notices().is_empty(), "creating a grant notifies nobody");
    let body = f.open(&text, &f.viewer).await.unwrap();

    f.act(ViewerAction::Activate, &body).await.unwrap();
    let activated = f.svc.take_notices();
    assert_eq!(activated.len(), 1);
    assert_eq!((activated[0].event, activated[0].sender.as_str()), (SenderEvent::Activated, "entity-1"));
    assert_eq!(
        (activated[0].grant_id.as_str(), activated[0].client_addr.as_deref()),
        (g.id.as_str(), Some("203.0.113.7"))
    );

    f.act(ViewerAction::Reveal, &body).await.unwrap();
    assert_eq!(f.notices(), [(SenderEvent::Revealed, 1)]);
    let last = f.act(ViewerAction::Reveal, &body).await.unwrap();
    assert_eq!(last["state"], "exhausted");
    let exhausted = f.svc.take_notices();
    assert_eq!(exhausted.iter().map(|n| (n.event, n.uses)).collect::<Vec<_>>(), [(SenderEvent::Exhausted, 2)]);

    // A refused reveal of the ended grant tells the sender nothing more, and
    // no notice ever carries the secret or the token.
    assert_eq!(status(f.act(ViewerAction::Reveal, &body).await.unwrap_err()), 410);
    assert!(f.svc.take_notices().is_empty());
    let rendered = serde_json::to_string(&exhausted[0].to_notification()).unwrap();
    assert!(!rendered.contains(SECRET) && !rendered.contains(&text) && !rendered.contains(&body.nonce));
}

#[tokio::test]
async fn a_lock_is_noticed_once_and_an_ordinary_failure_is_not() {
    let f = fx().await;
    let (_, text) = f.create(new_grant("acme-viewer")).await.unwrap();
    let body = f.open(&text, &f.viewer).await.unwrap();
    f.act(ViewerAction::Activate, &body).await.unwrap();
    f.svc.take_notices();

    for _ in 1..=9 {
        f.act(ViewerAction::ReportFailure, &body).await.unwrap();
    }
    assert!(f.svc.take_notices().is_empty(), "failures below the lock are audited, not notified");
    f.act(ViewerAction::ReportFailure, &body).await.unwrap();
    assert_eq!(f.notices(), [(SenderEvent::Locked, 0)]);
    assert_eq!(status(f.act(ViewerAction::ReportFailure, &body).await.unwrap_err()), 410);
    assert!(f.svc.take_notices().is_empty(), "a locked grant is noticed once");
}

#[tokio::test]
async fn a_lock_by_claim_code_failures_is_noticed_although_the_request_fails() {
    let f = fx().await;
    let input = NewGrant { claim_code: Some(Zeroizing::new("correct horse".into())), ..new_grant("acme-viewer") };
    let (_, text) = f.create(input).await.unwrap();
    let body = f.open(&text, &f.viewer).await.unwrap();
    for _ in 1..=10 {
        let signed = f.request_with(&f.viewer, ViewerAction::Activate, Some(&body), Some("wrong guess"), None, NOW);
        assert!(f.redeem(&signed, NOW).await.is_err());
    }
    assert_eq!(f.notices(), [(SenderEvent::Locked, 0)], "never an activation");
}

#[tokio::test]
async fn a_reveal_that_is_taken_back_is_not_noticed() {
    let f = fx().await;
    let (_, text) = f.create(NewGrant { max_uses: Some(2), ..new_grant("acme-viewer") }).await.unwrap();
    let body = f.open(&text, &f.viewer).await.unwrap();
    f.act(ViewerAction::Activate, &body).await.unwrap();
    f.svc.take_notices();
    *f.audit.fail_on.lock().unwrap() = Some("grant.reveal");
    assert_eq!(status(f.act(ViewerAction::Reveal, &body).await.unwrap_err()), 500);
    assert!(f.svc.take_notices().is_empty(), "static: the use was given back");

    *f.audit.fail_on.lock().unwrap() = None;
    let (_, body) = f.dynamic(1, 3600).await;
    f.svc.take_notices();
    *f.audit.fail_on.lock().unwrap() = Some("grant.reveal");
    assert_eq!(status(f.act(ViewerAction::Reveal, &body).await.unwrap_err()), 500);
    assert!(f.svc.take_notices().is_empty(), "dynamic: the credential was revoked");
    *f.audit.fail_on.lock().unwrap() = None;
    f.act(ViewerAction::Reveal, &body).await.unwrap();
    assert_eq!(f.notices(), [(SenderEvent::Exhausted, 1)]);
}

// ── Offline grants (T615) ────────────────────────────────────────────

fn offline_grant(viewer: &str) -> NewGrant {
    NewGrant { mode: GrantMode::Offline, acknowledge_offline_risk: true, ..new_grant(viewer) }
}

fn refusal(err: RvError) -> (u16, String) {
    match err {
        RvError::ErrResponseStatus(code, msg) => (code, msg),
        other => panic!("expected a status error, got {other:?}"),
    }
}

impl Fx {
    async fn set_offline(&self, allowed: bool, at: i64) -> Result<crate::model::ViewerRecord, RvError> {
        self.svc.set_viewer_offline("acme-viewer", allowed, self.audit.as_ref(), at).await
    }

    fn logged(&self) -> String {
        serde_json::to_string(&*self.audit.events.lock().unwrap()).unwrap()
    }
}

#[tokio::test]
async fn an_offline_grant_seals_the_secret_into_the_token_and_the_vault_serves_nothing_for_it() {
    let f = fx().await;
    let viewer = f.set_offline(true, NOW).await.unwrap();
    assert!(viewer.offline_allowed);
    let (g, text) = f.create(NewGrant { max_uses: Some(3), ..offline_grant("acme-viewer") }).await.unwrap();
    assert_eq!((g.mode, g.state, g.version), (GrantMode::Offline, GrantState::Released, 3));
    assert!(g.acknowledged_offline_risk && g.acknowledged_static_risk);

    let body = f.open(&text, &f.viewer).await.unwrap();
    assert_eq!(body.v, TOKEN_FORMAT_V2);
    assert_eq!((body.max_uses, body.not_after, body.grant_id.as_str()), (3, NOW + 86_400, g.id.as_str()));
    let payload = body.offline.as_ref().expect("an offline token carries its payload");
    assert_eq!(payload.fields.get("password").map(String::as_str), Some(SECRET));
    assert_eq!(payload.fields.len(), 1, "only the field the grant names");

    assert!(!f.store.contains_bytes(SECRET.as_bytes()), "the secret is not copied into the engine");
    assert!(!f.store.contains_bytes(text.as_bytes()), "the token is not stored");
    assert_eq!(f.audit.names(), ["viewer.offline", "grant.create", "grant.offline_release"]);
    let logged = f.logged();
    assert!(!logged.contains(SECRET) && !logged.contains(&text) && !logged.contains(&g.token_nonce), "{logged}");
    let release = f.audit.events.lock().unwrap()[2].1.clone();
    assert_eq!((release["mode"].clone(), release["payload_fields"].clone()), (json!("offline"), json!(1)));

    // The viewer enforces an offline grant alone: every redeem is refused
    // and nothing is counted on the vault side.
    for action in [ViewerAction::Activate, ViewerAction::Reveal, ViewerAction::ReportFailure] {
        assert_eq!(status(f.act(action, &body).await.unwrap_err()), 410);
    }
    let after = f.grant(&g.id).await;
    assert_eq!((after.state, after.uses, after.failures), (GrantState::Released, 0, 0));
    assert!(f.svc.take_notices().is_empty(), "the vault sees no use of an offline grant to notice");
}

#[tokio::test]
async fn an_online_token_never_carries_a_payload_even_for_an_offline_viewer() {
    let f = fx().await;
    f.set_offline(true, NOW).await.unwrap();
    let (g, text) = f.create(new_grant("acme-viewer")).await.unwrap();
    assert_eq!((g.mode, g.state, g.version), (GrantMode::Online, GrantState::Issued, 1));
    let body = f.open(&text, &f.viewer).await.unwrap();
    assert_eq!((body.v, body.offline.is_none()), (TOKEN_FORMAT_V1, true));
    let raw = token::decode_text(&text).unwrap();
    assert!(!raw.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()));
}

#[tokio::test]
async fn offline_is_refused_unless_the_viewer_the_rules_and_the_sender_all_allow_it() {
    let f = fx().await;
    let (code, msg) = refusal(f.create(offline_grant("acme-viewer")).await.unwrap_err());
    assert!(code == 400 && msg.contains("does not accept offline"), "{msg}");

    f.set_offline(true, NOW).await.unwrap();
    let no_ack = NewGrant { acknowledge_offline_risk: false, ..offline_grant("acme-viewer") };
    let (code, msg) = refusal(f.create(no_ack).await.unwrap_err());
    assert!(code == 400 && msg.contains(OFFLINE_RISK_WARNING) && msg.contains("acknowledge_offline_risk"), "{msg}");
    let no_static_ack = NewGrant { acknowledge_static_risk: false, ..offline_grant("acme-viewer") };
    assert_eq!(status(f.create(no_static_ack).await.unwrap_err()), 400);
    let dynamic =
        NewGrant { mode: GrantMode::Offline, acknowledge_offline_risk: true, ..dynamic_grant("acme-viewer", 1) };
    let (code, msg) = refusal(f.create(dynamic).await.unwrap_err());
    assert!(code == 400 && msg.contains("dynamic"), "{msg}");
    let claimed = NewGrant { claim_code: Some(Zeroizing::new("123456".into())), ..offline_grant("acme-viewer") };
    let (code, msg) = refusal(f.create(claimed).await.unwrap_err());
    assert!(code == 400 && msg.contains("claim code"), "{msg}");

    // A rule that forbids static external shares forbids offline ones.
    let limits = ExternalShareLimits { static_denied_by: vec!["no-static".into()], ..Default::default() };
    let rule = Authz { allow: Some(limits), calls: Mutex::new(vec![]) };
    let err = f.svc.create_grant(offline_grant("acme-viewer"), &rule, f.items.as_ref(), f.audit.as_ref(), NOW).await;
    assert_eq!(status(err.unwrap_err()), 403);
    let capped = Authz {
        allow: Some(ExternalShareLimits { max_uses: Some(2), ..Default::default() }),
        calls: Mutex::new(vec![]),
    };
    let input = NewGrant { max_uses: Some(3), ..offline_grant("acme-viewer") };
    let err = f.svc.create_grant(input, &capped, f.items.as_ref(), f.audit.as_ref(), NOW).await;
    assert_eq!(status(err.unwrap_err()), 403, "a rule's use cap binds an offline grant too");
    let refused = Authz { allow: None, calls: Mutex::new(vec![]) };
    let err = f.svc.create_grant(offline_grant("acme-viewer"), &refused, f.items.as_ref(), f.audit.as_ref(), NOW);
    assert_eq!(status(err.await.unwrap_err()), 403, "share-external is still required");

    assert!(f.svc.list_grants().await.unwrap().is_empty(), "no refusal left a grant behind");
    assert!(!f.logged().contains("grant.offline_release"));
}

#[tokio::test]
async fn a_secret_too_large_for_a_token_is_refused_offline_only() {
    let f = fx().await;
    f.set_offline(true, NOW).await.unwrap();
    let big = "x".repeat(crate::model::MAX_OFFLINE_PAYLOAD_BYTES + 1);
    f.items.data.lock().unwrap().insert(ITEM.into(), Map::from_iter([("password".to_string(), json!(big))]));
    let (code, msg) = refusal(f.create(offline_grant("acme-viewer")).await.unwrap_err());
    assert!(code == 400 && msg.contains("offline token"), "{msg}");
    assert!(!msg.contains("xxxx"), "the refusal does not quote the secret");
    assert!(f.svc.list_grants().await.unwrap().is_empty());
    assert!(f.create(new_grant("acme-viewer")).await.is_ok(), "online, the size does not matter");
}

#[tokio::test]
async fn an_offline_release_that_cannot_be_audited_hands_out_no_token() {
    let f = fx().await;
    f.set_offline(true, NOW).await.unwrap();
    *f.audit.fail_on.lock().unwrap() = Some("grant.offline_release");
    assert_eq!(status(f.create(offline_grant("acme-viewer")).await.unwrap_err()), 500);
}

#[tokio::test]
async fn an_offline_grant_is_revoked_onto_the_list_and_expires_like_any_other() {
    let f = fx().await;
    f.set_offline(true, NOW).await.unwrap();
    let (g, _) = f.create(offline_grant("acme-viewer")).await.unwrap();
    let revoked = f.svc.revoke_grant(&g.id, f.audit.as_ref(), NOW).await.unwrap().unwrap();
    assert_eq!((revoked.state, revoked.version), (GrantState::Revoked, 3));
    let signed = f.request_with(&f.viewer, ViewerAction::Revocations, None, None, Some(0), NOW);
    let list = f.svc.revocations(&signed.0, &signed.1, NOW).await.unwrap();
    assert_eq!(list["revocations"], json!([{ "seq": 1, "grant_id": g.id, "reason": "revoked", "at": NOW }]));

    let (g, _) = f.create(NewGrant { ttl_secs: Some(60), ..offline_grant("acme-viewer") }).await.unwrap();
    let expired = f.svc.revoke_grant(&g.id, f.audit.as_ref(), NOW + 60).await.unwrap().unwrap();
    assert_eq!(expired.state, GrantState::Expired);
    assert!(f.audit.names().contains(&"grant.expire".to_string()));
}

#[tokio::test]
async fn turning_offline_off_revokes_the_offline_grants_only() {
    let f = fx().await;
    assert_eq!(status(f.svc.set_viewer_offline("nobody", true, f.audit.as_ref(), NOW).await.unwrap_err()), 404);
    f.set_offline(true, NOW).await.unwrap();
    let stored = f.store.map.lock().unwrap().get(&format!("{VIEWER_PREFIX}acme-viewer")).cloned().unwrap();
    assert!(String::from_utf8(stored).unwrap().contains(r#""version":2"#), "an opted-in viewer is version 2");
    let (offline, _) = f.create(offline_grant("acme-viewer")).await.unwrap();
    let (online, _) = f.create(new_grant("acme-viewer")).await.unwrap();

    let viewer = f.set_offline(false, NOW + 1).await.unwrap();
    assert!(!viewer.offline_allowed);
    assert_eq!(viewer.next_revocation_seq, 2, "one grant ended, one entry listed");
    assert_eq!(f.grant(&offline.id).await.state, GrantState::Revoked);
    assert_eq!(f.grant(&online.id).await.state, GrantState::Issued, "online grants are untouched");
    let revoke = f.audit.events.lock().unwrap().iter().find(|(n, _)| n == "grant.revoke").cloned().unwrap();
    assert_eq!(revoke.1["cause"], json!("viewer_offline_disabled"));
    let stored = f.store.map.lock().unwrap().get(&format!("{VIEWER_PREFIX}acme-viewer")).cloned().unwrap();
    assert!(String::from_utf8(stored).unwrap().contains(r#""version":1"#), "back to a version 1 viewer");
    assert_eq!(status(f.create(offline_grant("acme-viewer")).await.unwrap_err()), 400);

    let again = f.set_offline(false, NOW + 2).await.unwrap();
    assert_eq!(again.next_revocation_seq, 2, "turning it off twice ends nothing twice");
    let last = f.audit.events.lock().unwrap().last().cloned().unwrap();
    assert_eq!((last.0.as_str(), last.1["changed"].clone()), ("viewer.offline", json!(false)));

    f.svc.disable_viewer("acme-viewer", f.audit.as_ref(), NOW + 3).await.unwrap();
    assert_eq!(status(f.set_offline(true, NOW + 4).await.unwrap_err()), 400, "a disabled viewer stays off");
}

#[tokio::test]
async fn new_viewer_keys_ask_for_the_offline_opt_in_again() {
    let f = fx().await;
    f.set_offline(true, NOW).await.unwrap();
    let (g, _) = f.create(offline_grant("acme-viewer")).await.unwrap();
    let rotated = ViewerKeys::new("acme-viewer");
    let (kem, dsa, fp) = rotated.b64();
    let viewer = f.svc.rotate_viewer("acme-viewer", &kem, &dsa, &fp, f.audit.as_ref(), NOW).await.unwrap();
    assert!(!viewer.offline_allowed && viewer.version == 1);
    assert_eq!(f.grant(&g.id).await.state, GrantState::Revoked, "the old keys' offline grant ends");
    assert_eq!(status(f.create(offline_grant("acme-viewer")).await.unwrap_err()), 400);
}

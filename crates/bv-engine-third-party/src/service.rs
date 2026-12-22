//! The engine's logic over one mount's barrier-encrypted storage.
//!
//! Writes run under a process-local mutex plus the storage lock, as the idp
//! stores do, and records are read past the per-node read cache (`get`), so a
//! reveal's check-and-increment of the use counter is atomic across requests
//! and, where the lock is cluster-wide (hiqlite), across nodes, cache or not.
//! The handlers in `backend.rs` are thin.

use std::{any::Any, sync::Arc};

use base64::{engine::general_purpose::STANDARD, Engine};
use bv_crypto::MlDsa65Provider;
use rand::Rng;
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Map, Value};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    bv_error_response_status, bv_error_string, claim_code,
    errors::RvError,
    kernel_api::{
        leases::{wipe_fields, DelegatedCredential, LeaseRevocation},
        policy::ExternalShareLimits,
    },
    keys::{self, signer_fingerprint, viewer_fingerprint},
    model::{
        decode_grant, decode_versioned, decode_viewer, valid_grant_id, valid_viewer_name, validate_label, validate_ttl,
        validate_uses, GrantKind, GrantLease, GrantMode, GrantRecord, GrantState, ItemRef, ItemType, LeaseState,
        PendingMint, ReplayMarker, RevocationEntry, RevocationReason, SigningKeyRecord, ViewerRecord, GRANT_PREFIX,
        MAX_FAILURES, MAX_OFFLINE_PAYLOAD_BYTES, RECORD_VERSION, REPLAY_PREFIX, REQUEST_SKEW_SECS, REVOCATION_PREFIX,
        SIGNING_KEY, VIEWER_PREFIX,
    },
    notice::{NoticeQueue, SenderEvent, SenderNotice},
    storage::{Storage, StorageEntry},
    token::{self, OfflinePayload, TokenBody, TOKEN_FORMAT_V1, TOKEN_FORMAT_V2},
    viewer_request::{self, ViewerAction, ViewerRequest},
};

static LOCAL_WRITE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const STORAGE_LOCK_NAME: &str = "third-party";
const REPLAY_BUCKET_SECS: i64 = 300;
const MAX_REVOCATIONS_PER_PAGE: usize = 1000;

/// The warning the spec puts in front of every static share.
pub const STATIC_RISK_WARNING: &str = "Static passwords stay valid after this share ends and cannot be taken back. \
     Dynamic credentials are safer: they are created for this share and revoked when it ends.";

/// The warning in front of every offline share (T615): what the viewer
/// enforces alone, and what that is worth on a viewer that is not honest.
pub const OFFLINE_RISK_WARNING: &str = "An offline share carries the secret inside the token. The viewer alone \
     counts its uses, checks its PIN and expiry, and learns of a revocation only when it next reaches the vault: \
     on a compromised or cloned viewer, use counts and revocation are best effort. Online shares keep the vault \
     as the authority.";

/// Both halves of the write lock. Field order is drop order: the storage lock
/// is released before the process-local one.
struct WriteLock {
    _cluster: Box<dyn Any + Send>,
    _local: tokio::sync::MutexGuard<'static, ()>,
}

/// Reads the shared item at reveal time (and once at creation, to check the
/// reference resolves). `None`: the item, version or field is gone.
#[maybe_async::maybe_async]
pub trait ItemSource: Send + Sync {
    async fn read(&self, item: &ItemRef) -> Result<Option<Map<String, Value>>, RvError>;
}

/// Where `grant.*` events go. An error fails the request closed.
#[maybe_async::maybe_async]
pub trait AuditSink: Send + Sync {
    async fn record(&self, event: &'static str, fields: Map<String, Value>) -> Result<(), RvError>;
}

/// The `share-external` check for the caller creating a grant.
#[maybe_async::maybe_async]
pub trait ShareAuthorizer: Send + Sync {
    async fn authorize(&self, kv_key: &str) -> Result<ExternalShareLimits, RvError>;
}

/// Credentials for dynamic grants (T613), minted through the lease manager
/// for this mount and ended by it. The engine never stores what `mint`
/// returns; it keeps the lease id only.
#[maybe_async::maybe_async]
pub trait DynamicSource: Send + Sync {
    /// At creation: does the item name a dynamic-secrets role? Mints nothing.
    async fn role_exists(&self, item: &ItemRef) -> Result<bool, RvError>;
    /// One fresh credential whose lease ends within `max_ttl_secs`.
    async fn mint(&self, item: &ItemRef, max_ttl_secs: u64) -> Result<DelegatedCredential, RvError>;
    /// End a lease `mint` issued. `ErrLeaseNotFound`: it is already gone.
    async fn revoke(&self, lease_id: &str) -> Result<LeaseRevocation, RvError>;
}

/// The one refusal a viewer gets for a grant that is unknown, for another
/// viewer, expired, exhausted, revoked or locked: no oracle between them.
pub fn gone() -> RvError {
    bv_error_response_status!(410, "this share is not available")
}

/// The one refusal for a viewer request that does not authenticate: unknown
/// or disabled viewer, stale key epoch, bad signature, clock skew, replay.
pub fn viewer_refused() -> RvError {
    bv_error_response_status!(403, "viewer request refused")
}

/// A grant as the operator asked for it.
pub struct NewGrant {
    pub viewer: String,
    pub item: ItemRef,
    pub max_uses: Option<i64>,
    pub ttl_secs: Option<u64>,
    pub kind: GrantKind,
    pub acknowledge_static_risk: bool,
    pub label: String,
    pub claim_code: Option<Zeroizing<String>>,
    pub created_by: String,
    /// Online (the default) or offline (T615): a static value sealed into
    /// the token, for a viewer that opted in.
    pub mode: GrantMode,
    /// Required, with `acknowledge_static_risk`, for an offline share.
    pub acknowledge_offline_risk: bool,
}

pub struct Service {
    storage: Arc<dyn Storage>,
    dynamic: Option<Arc<dyn DynamicSource>>,
    /// The sender notices this request produced (T614), for the backend to
    /// deliver once the request is done; see `notice.rs`.
    notices: NoticeQueue,
}

fn dynamic_unavailable() -> RvError {
    bv_error_response_status!(503, "dynamic credentials are not available on this mount")
}

/// What a lease event says happened, for the audit record.
struct LeaseEvent {
    event: &'static str,
    lease_id: String,
    use_number: u32,
    outcome: &'static str,
}

/// What a dynamic reveal carries out of the lock to mint with: the grant,
/// the reservation it holds there and the credential's longest life.
struct MintReservation {
    grant_id: String,
    id: String,
    item: ItemRef,
    remaining: u64,
}

/// A grant's use counter and what moves with it, to give an undelivered
/// reveal's use back.
type Counted = (u32, GrantState, Option<i64>, Option<i64>);

fn counted(grant: &GrantRecord) -> Counted {
    (grant.uses, grant.state, grant.ended_at, grant.last_reveal_at)
}

fn restore_counted(grant: &mut GrantRecord, before: Counted) {
    (grant.uses, grant.state, grant.ended_at, grant.last_reveal_at) = before;
}

fn grant_key(id: &str) -> String {
    format!("{GRANT_PREFIX}{id}")
}

fn viewer_key(name: &str) -> String {
    format!("{VIEWER_PREFIX}{name}")
}

fn random_hex_32() -> String {
    let mut bytes = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(bytes.as_mut());
    hex::encode(bytes.as_ref())
}

fn validate_item(item: &ItemRef) -> Result<(), RvError> {
    let path = item.path.as_str();
    let bad_segment = path.split('/').any(|s| s.is_empty() || s == "." || s == "..");
    let malformed =
        path.is_empty() || path.len() > 512 || bad_segment || path.trim() != path || path.contains(char::is_control);
    if item.item_type == ItemType::DynamicRole {
        let segments: Vec<&str> = path.split('/').collect();
        if malformed || segments.len() < 3 || segments[segments.len() - 2] != "creds" {
            return Err(bv_error_response_status!(
                400,
                "item_path must name a dynamic-secrets role as <mount>/creds/<role>"
            ));
        }
        if item.field.is_some() || item.version.is_some() {
            return Err(bv_error_response_status!(400, "field and version apply to a KV secret, not a dynamic role"));
        }
        return Ok(());
    }
    if malformed {
        return Err(bv_error_response_status!(400, "item_path must name a KV secret as <mount>/<name>"));
    }
    if item.field.as_deref().is_some_and(|f| f.is_empty() || f.len() > 256) {
        return Err(bv_error_response_status!(400, "field must be a non-empty field name"));
    }
    if item.version == Some(0) {
        return Err(bv_error_response_status!(400, "version starts at 1; leave it out for the current version"));
    }
    Ok(())
}

/// The part of the item a reveal releases: one field, or the whole map.
fn select(data: Map<String, Value>, field: Option<&str>) -> Option<Map<String, Value>> {
    match field {
        None => Some(data),
        Some(f) => {
            let mut data = data;
            let picked = data.get(f).cloned().map(|v| Map::from_iter([(f.to_string(), v)]));
            wipe_fields(&mut data);
            picked
        }
    }
}

/// What an offline token carries: each field's value as the viewer shows it
/// (a JSON string as is, anything else as its JSON text). Refused when it is
/// empty or too large to fit a usable token.
fn offline_payload(data: &Map<String, Value>) -> Result<OfflinePayload, RvError> {
    let fields = data
        .iter()
        .map(|(name, value)| {
            let text = match value {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            (name.clone(), text)
        })
        .collect();
    let payload = OfflinePayload { fields };
    if payload.fields.is_empty() {
        return Err(bv_error_response_status!(400, "the secret has no field to share"));
    }
    let size = token::cbor(&payload).map_err(|_| bv_error_string!("could not encode the offline payload"))?.len();
    if size > MAX_OFFLINE_PAYLOAD_BYTES {
        return Err(bv_error_response_status!(
            400,
            format!(
                "the secret takes {size} bytes in an offline token; at most {MAX_OFFLINE_PAYLOAD_BYTES} fit. Share it \
                 online, or one field at a time"
            )
        ));
    }
    Ok(payload)
}

/// Fields every `grant.*` event carries. Never the token, the claim code,
/// the PIN or the secret.
pub fn grant_fields(grant: &GrantRecord) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("grant_id".into(), json!(grant.id));
    m.insert("viewer".into(), json!(grant.viewer));
    m.insert("viewer_epoch".into(), json!(grant.viewer_epoch));
    m.insert("kind".into(), json!(grant.kind.as_str()));
    m.insert("mode".into(), json!(grant.mode.as_str()));
    m.insert("state".into(), json!(grant.state.as_str()));
    m.insert("uses".into(), json!(grant.uses));
    m.insert("max_uses".into(), json!(grant.max_uses));
    m.insert("not_after".into(), json!(grant.not_after));
    m
}

#[maybe_async::maybe_async]
impl Service {
    pub fn new(storage: Arc<dyn Storage>) -> Self {
        Self { storage, dynamic: None, notices: NoticeQueue::default() }
    }

    /// The notices queued so far for grants' senders, handed over once.
    pub fn take_notices(&self) -> Vec<SenderNotice> {
        self.notices.take()
    }

    /// A reveal that stands: `Exhausted` when it used the last use.
    fn notice_reveal(&self, grant: &GrantRecord, req: &ViewerRequest) {
        let event = if grant.state == GrantState::Exhausted { SenderEvent::Exhausted } else { SenderEvent::Revealed };
        self.notices.push(SenderNotice::new(event, grant, req.client_addr.as_deref()));
    }

    /// Serve dynamic grants through `source`. Without one, creating or
    /// revealing a dynamic grant is refused and its leases cannot be ended.
    pub fn with_dynamic(mut self, source: Arc<dyn DynamicSource>) -> Self {
        self.dynamic = Some(source);
        self
    }

    fn dynamic_source(&self) -> Result<&dyn DynamicSource, RvError> {
        self.dynamic.as_deref().ok_or_else(dynamic_unavailable)
    }

    async fn lock(&self) -> Result<WriteLock, RvError> {
        let local = LOCAL_WRITE_LOCK.lock().await;
        let cluster = self.storage.lock(STORAGE_LOCK_NAME).await?;
        Ok(WriteLock { _cluster: cluster, _local: local })
    }

    /// Every record this engine reads, inside the lock or not, comes from the
    /// physical store (`Storage::get_uncached`). The ciphertext read cache is
    /// per node and another node's write does not invalidate it
    /// (`features/caching.md`), so a cached grant could be one whose uses,
    /// revocation or failures another node has already moved on.
    async fn get<T: DeserializeOwned>(&self, what: &str, key: &str) -> Result<Option<T>, RvError> {
        match self.storage.get_uncached(key).await? {
            Some(entry) => Ok(Some(decode_versioned(what, &entry.value)?)),
            None => Ok(None),
        }
    }

    async fn put<T: Serialize>(&self, key: &str, value: &T) -> Result<(), RvError> {
        let bytes = Zeroizing::new(serde_json::to_vec(value)?);
        self.storage.put(&StorageEntry { key: key.to_string(), value: bytes.to_vec() }).await
    }

    // ── Viewers ──────────────────────────────────────────────────────

    pub async fn get_viewer(&self, name: &str) -> Result<Option<ViewerRecord>, RvError> {
        if !valid_viewer_name(name) {
            return Ok(None);
        }
        match self.storage.get_uncached(&viewer_key(name)).await? {
            Some(entry) => Ok(Some(decode_viewer(&entry.value)?)),
            None => Ok(None),
        }
    }

    /// Every viewer write goes through here: the record's version follows
    /// what it holds, so an older build refuses a viewer it cannot honour.
    async fn put_viewer(&self, viewer: &mut ViewerRecord) -> Result<(), RvError> {
        viewer.version = viewer.record_version();
        self.put(&viewer_key(&viewer.name), viewer).await
    }

    pub async fn list_viewers(&self) -> Result<Vec<String>, RvError> {
        self.storage.list(VIEWER_PREFIX).await
    }

    /// Check both keys and the operator-confirmed fingerprint. Returns the
    /// computed fingerprint.
    fn check_keys(kem_b64: &str, dsa_b64: &str, fingerprint: &str) -> Result<String, RvError> {
        let kem = keys::decode_b64("kem_public_key", kem_b64)?;
        let dsa = keys::decode_b64("dsa_public_key", dsa_b64)?;
        keys::check_kem_public_key(&kem)?;
        keys::check_dsa_public_key(&dsa)?;
        let computed = viewer_fingerprint(&kem, &dsa);
        if keys::normalize_fingerprint(fingerprint) != computed {
            return Err(bv_error_response_status!(
                400,
                "fingerprint does not match these keys; confirm it with the viewer's operator out of band"
            ));
        }
        Ok(computed)
    }

    pub async fn register_viewer(
        &self,
        name: &str,
        kem_b64: &str,
        dsa_b64: &str,
        fingerprint: &str,
        now: i64,
    ) -> Result<ViewerRecord, RvError> {
        if !valid_viewer_name(name) {
            return Err(bv_error_response_status!(400, "invalid viewer name"));
        }
        let computed = Self::check_keys(kem_b64, dsa_b64, fingerprint)?;
        let _lock = self.lock().await?;
        if self.get_viewer(name).await?.is_some() {
            return Err(bv_error_response_status!(
                409,
                format!("viewer {name} is already registered; change its keys at viewers/{name}/rotate")
            ));
        }
        let mut record = ViewerRecord {
            version: RECORD_VERSION,
            name: name.to_string(),
            kem_public_key: kem_b64.trim().to_string(),
            dsa_public_key: dsa_b64.trim().to_string(),
            fingerprint: computed,
            epoch: 1,
            disabled: false,
            created_at: now,
            updated_at: now,
            next_revocation_seq: 1,
            offline_allowed: false,
        };
        self.put_viewer(&mut record).await?;
        Ok(record)
    }

    /// New keys for a viewer: the epoch moves on, and every live grant sealed
    /// to the old keys is revoked ([`Self::end_viewer_grants`]).
    pub async fn rotate_viewer(
        &self,
        name: &str,
        kem_b64: &str,
        dsa_b64: &str,
        fingerprint: &str,
        audit: &dyn AuditSink,
        now: i64,
    ) -> Result<ViewerRecord, RvError> {
        let computed = Self::check_keys(kem_b64, dsa_b64, fingerprint)?;
        let _lock = self.lock().await?;
        let viewer = self
            .get_viewer(name)
            .await?
            .ok_or_else(|| bv_error_response_status!(404, format!("no viewer named {name}")))?;
        if viewer.disabled {
            return Err(bv_error_response_status!(
                400,
                format!("viewer {name} is disabled; register a new viewer instead")
            ));
        }
        if viewer.fingerprint == computed {
            return Err(bv_error_response_status!(400, format!("these are viewer {name}'s current keys")));
        }
        let epoch = viewer.epoch.checked_add(1).ok_or_else(|| bv_error_string!("viewer key epoch is exhausted"))?;
        // Grants first: a rotation cut short leaves the old keys with their
        // grants ended, and the operator's retry finishes it.
        self.end_viewer_grants(name, "viewer_rotated", false, audit, now).await?;
        let mut viewer = self.current_viewer(name).await?;
        viewer.epoch = epoch;
        viewer.kem_public_key = kem_b64.trim().to_string();
        viewer.dsa_public_key = dsa_b64.trim().to_string();
        viewer.fingerprint = computed;
        viewer.updated_at = now;
        // New keys may be a new machine: its offline opt-in is asked again.
        viewer.offline_allowed = false;
        self.put_viewer(&mut viewer).await?;
        Ok(viewer)
    }

    /// The vault side of the offline opt-in (T615), off by default. Turning
    /// it off revokes the viewer's live offline grants, which reach it on its
    /// revocation list: best effort, as everything offline is.
    pub async fn set_viewer_offline(
        &self,
        name: &str,
        allowed: bool,
        audit: &dyn AuditSink,
        now: i64,
    ) -> Result<ViewerRecord, RvError> {
        let _lock = self.lock().await?;
        let viewer = self
            .get_viewer(name)
            .await?
            .ok_or_else(|| bv_error_response_status!(404, format!("no viewer named {name}")))?;
        if allowed && viewer.disabled {
            return Err(bv_error_response_status!(400, format!("viewer {name} is disabled")));
        }
        if !allowed {
            self.end_viewer_grants(name, "viewer_offline_disabled", true, audit, now).await?;
        }
        let mut viewer = self.current_viewer(name).await?;
        let changed = viewer.offline_allowed != allowed;
        if changed {
            viewer.offline_allowed = allowed;
            viewer.updated_at = now;
            self.put_viewer(&mut viewer).await?;
        }
        let mut fields = Map::new();
        fields.insert("viewer".into(), json!(viewer.name));
        fields.insert("viewer_epoch".into(), json!(viewer.epoch));
        fields.insert("offline_allowed".into(), json!(allowed));
        fields.insert("changed".into(), json!(changed));
        audit.record("viewer.offline", fields).await?;
        Ok(viewer)
    }

    /// Retire a viewer: no new grant targets it, its requests are refused and
    /// its live grants are revoked. Disabling again finishes a cut-short run.
    pub async fn disable_viewer(&self, name: &str, audit: &dyn AuditSink, now: i64) -> Result<ViewerRecord, RvError> {
        let _lock = self.lock().await?;
        self.get_viewer(name)
            .await?
            .ok_or_else(|| bv_error_response_status!(404, format!("no viewer named {name}")))?;
        self.end_viewer_grants(name, "viewer_disabled", false, audit, now).await?;
        let mut viewer = self.current_viewer(name).await?;
        if !viewer.disabled {
            viewer.disabled = true;
            viewer.updated_at = now;
            self.put_viewer(&mut viewer).await?;
        }
        Ok(viewer)
    }

    /// The viewer record as it is now, under the lock: ending its grants
    /// moved its revocation sequence on.
    async fn current_viewer(&self, name: &str) -> Result<ViewerRecord, RvError> {
        self.get_viewer(name).await?.ok_or_else(|| bv_error_string!(format!("viewer {name} vanished under the lock")))
    }

    /// Under the write lock: revoke every grant of `viewer` that is still
    /// live, each on the viewer's revocation list and audited as
    /// `grant.revoke` with `cause`. One already past its expiry is written
    /// down as expired instead. Reads every grant record. `offline_only`
    /// leaves its online grants alone.
    async fn end_viewer_grants(
        &self,
        viewer: &str,
        cause: &'static str,
        offline_only: bool,
        audit: &dyn AuditSink,
        now: i64,
    ) -> Result<(), RvError> {
        for id in self.list_grants().await? {
            let Some(mut grant) = self.get_grant(&id).await? else {
                continue;
            };
            if grant.viewer != viewer || (offline_only && !grant.is_offline()) {
                continue;
            }
            if self.settle_expiry(&mut grant, audit, now).await? {
                continue;
            }
            if grant.state.is_terminal() {
                // An exhausted dynamic grant's last credential ends here too.
                self.end_outstanding(&mut grant, cause, audit, now).await?;
                continue;
            }
            self.revoke_locked(&mut grant, cause, audit, now).await?;
        }
        Ok(())
    }

    // ── The vault's grant-signing key ────────────────────────────────

    async fn ensure_signing_key_locked(&self, now: i64) -> Result<SigningKeyRecord, RvError> {
        if let Some(record) = self.get::<SigningKeyRecord>("signing key", SIGNING_KEY).await? {
            return Ok(record);
        }
        let keypair =
            MlDsa65Provider.generate_keypair().map_err(|_| bv_error_string!("ML-DSA-65 key generation failed"))?;
        let record = SigningKeyRecord {
            version: RECORD_VERSION,
            seed: STANDARD.encode(keypair.secret_seed()),
            public_key: STANDARD.encode(keypair.public_key()),
            fingerprint: signer_fingerprint(keypair.public_key()),
            created_at: now,
        };
        self.put(SIGNING_KEY, &record).await?;
        Ok(record)
    }

    /// The grant-signing key's public half, created on first use. The viewer
    /// pins it.
    pub async fn signing_key(&self, now: i64) -> Result<SigningKeyRecord, RvError> {
        if let Some(record) = self.get::<SigningKeyRecord>("signing key", SIGNING_KEY).await? {
            return Ok(record);
        }
        let _lock = self.lock().await?;
        self.ensure_signing_key_locked(now).await
    }

    // ── Grants (operator side) ───────────────────────────────────────

    pub async fn get_grant(&self, id: &str) -> Result<Option<GrantRecord>, RvError> {
        if !valid_grant_id(id) {
            return Ok(None);
        }
        match self.storage.get_uncached(&grant_key(id)).await? {
            Some(entry) => Ok(Some(decode_grant(&entry.value)?)),
            None => Ok(None),
        }
    }

    pub async fn list_grants(&self) -> Result<Vec<String>, RvError> {
        self.storage.list(GRANT_PREFIX).await
    }

    /// Create a grant and return it with its token, which is shown once and
    /// never stored. The caller's `share-external` is checked before the
    /// item is touched, so a refusal says nothing about whether it exists.
    pub async fn create_grant(
        &self,
        input: NewGrant,
        authz: &dyn ShareAuthorizer,
        items: &dyn ItemSource,
        audit: &dyn AuditSink,
        now: i64,
    ) -> Result<(GrantRecord, String), RvError> {
        validate_label(&input.label)?;
        validate_item(&input.item)?;
        let max_uses = validate_uses(input.max_uses)?;
        match (input.kind, input.item.item_type) {
            (GrantKind::Static, ItemType::Kv) | (GrantKind::Dynamic, ItemType::DynamicRole) => {}
            (GrantKind::Static, _) => return Err(bv_error_response_status!(400, "a static share names a KV secret")),
            (GrantKind::Dynamic, _) => {
                return Err(bv_error_response_status!(400, "a dynamic share names a role as <mount>/creds/<role>"))
            }
        }
        if input.kind == GrantKind::Static && !input.acknowledge_static_risk {
            return Err(bv_error_response_status!(
                400,
                format!("{STATIC_RISK_WARNING} Set acknowledge_static_risk=true to share it anyway.")
            ));
        }
        let offline = input.mode == GrantMode::Offline;
        if offline {
            Self::check_offline_request(&input)?;
        }
        let dynamic = match input.kind {
            GrantKind::Dynamic => Some(self.dynamic_source()?),
            GrantKind::Static => None,
        };
        let limits = authz.authorize(&input.item.path).await?;
        if input.kind == GrantKind::Static && !limits.static_denied_by.is_empty() {
            return Err(bv_error_response_status!(
                403,
                format!(
                    "sharing rule(s) {} allow only dynamic third-party shares of {}",
                    limits.static_denied_by.join(", "),
                    input.item.path
                )
            ));
        }
        if let Some(cap) = limits.max_uses.filter(|cap| max_uses > *cap) {
            return Err(bv_error_response_status!(
                403,
                format!("a sharing rule caps third-party shares of this item at {cap} uses; asked for {max_uses}")
            ));
        }
        let ttl = validate_ttl(input.ttl_secs, limits.max_ttl_secs)?;
        // Argon2id (19 MiB) only for an authorized caller, and outside the lock.
        let claim = match input.claim_code.as_deref() {
            Some(code) => Some(claim_code::hash(code)?),
            None => None,
        };

        let _lock = self.lock().await?;
        let viewer = self
            .get_viewer(&input.viewer)
            .await?
            .ok_or_else(|| bv_error_response_status!(400, "no viewer named {}", input.viewer))?;
        if viewer.disabled {
            return Err(bv_error_response_status!(400, "viewer {} is disabled", viewer.name));
        }
        if offline && !viewer.offline_allowed {
            return Err(bv_error_response_status!(
                400,
                format!(
                    "viewer {} does not accept offline shares; enable it at viewers/{}/offline first",
                    viewer.name, viewer.name
                )
            ));
        }
        let mut payload = None;
        match dynamic {
            Some(source) => {
                if !source.role_exists(&input.item).await? {
                    return Err(bv_error_response_status!(400, "the dynamic-secrets role to share does not exist"));
                }
            }
            None => {
                let data = items.read(&input.item).await?;
                let Some(mut selected) = data.and_then(|d| select(d, input.item.field.as_deref())) else {
                    return Err(bv_error_response_status!(400, "the item, version or field to share does not exist"));
                };
                // An offline token carries the value as it is now; an online
                // one reads it again at every reveal.
                let built = if offline { Some(offline_payload(&selected)) } else { None };
                wipe_fields(&mut selected);
                payload = built.transpose()?;
            }
        }
        let signer = self.ensure_signing_key_locked(now).await?;
        let seed =
            Zeroizing::new(STANDARD.decode(&signer.seed).map_err(|_| bv_error_string!("signing key is corrupt"))?);
        let kem_public_key = keys::decode_b64("stored viewer key", &viewer.kem_public_key)?;

        let not_after = now.checked_add(ttl as i64).ok_or_else(|| bv_error_response_status!(400, "ttl overflows"))?;
        let body = TokenBody {
            v: if offline { TOKEN_FORMAT_V2 } else { TOKEN_FORMAT_V1 },
            grant_id: uuid::Uuid::new_v4().to_string(),
            viewer_id: viewer.name.clone(),
            viewer_epoch: viewer.epoch,
            kind: input.kind,
            max_uses,
            not_after,
            created_at: now,
            nonce: random_hex_32(),
            item: input.item.clone(),
            label: input.label.clone(),
            offline: payload,
        };
        let sealed = token::seal(&body, &seed, &kem_public_key)
            .map_err(|e| bv_error_string!(format!("could not seal the share token: {e}")))?;
        let payload_fields = body.offline.as_ref().map_or(0, |p| p.fields.len());
        drop(body.offline);
        let mut grant = GrantRecord {
            version: RECORD_VERSION,
            id: body.grant_id.clone(),
            viewer: viewer.name.clone(),
            viewer_epoch: viewer.epoch,
            kind: input.kind,
            item: input.item,
            label: input.label,
            max_uses,
            uses: 0,
            created_at: now,
            not_after,
            // The vault never sees an offline grant again: it is released.
            state: if offline { GrantState::Released } else { GrantState::Issued },
            failures: 0,
            token_nonce: body.nonce.clone(),
            claim_code: claim,
            // Recorded, and audited, only where it means something.
            acknowledged_static_risk: input.kind == GrantKind::Static && input.acknowledge_static_risk,
            created_by: input.created_by,
            activated_at: None,
            last_reveal_at: None,
            ended_at: None,
            leases: Vec::new(),
            pending_mint: None,
            mode: input.mode,
            acknowledged_offline_risk: offline && input.acknowledge_offline_risk,
        };
        grant.version = grant.record_version();
        self.put(&grant_key(&grant.id), &grant).await?;
        let mut fields = grant_fields(&grant);
        fields.insert("item_path".into(), json!(grant.item.path));
        fields.insert("claim_code_required".into(), json!(grant.claim_code.is_some()));
        fields.insert("acknowledged_static_risk".into(), json!(grant.acknowledged_static_risk));
        fields.insert("created_by".into(), json!(grant.created_by));
        if offline {
            fields.insert("acknowledged_offline_risk".into(), json!(grant.acknowledged_offline_risk));
        }
        audit.record("grant.create", fields).await?;
        if offline {
            // The secret leaves the vault here, not at a reveal: say so, and
            // hand out no token whose release is not on the record.
            let mut fields = grant_fields(&grant);
            fields.insert("item_path".into(), json!(grant.item.path));
            fields.insert("item_field".into(), json!(grant.item.field));
            fields.insert("item_version".into(), json!(grant.item.version));
            fields.insert("payload_fields".into(), json!(payload_fields));
            audit.record("grant.offline_release", fields).await?;
        }
        Ok((grant, token::encode_text(&sealed)))
    }

    /// What an offline share must be before anything is read: a static
    /// secret, both risks acknowledged, and no claim code.
    fn check_offline_request(input: &NewGrant) -> Result<(), RvError> {
        if input.kind != GrantKind::Static {
            return Err(bv_error_response_status!(
                400,
                "an offline share carries a static secret; a dynamic share is always online"
            ));
        }
        if input.claim_code.is_some() {
            // The vault checks a claim code when the grant is activated, and
            // it never sees an offline grant activated.
            return Err(bv_error_response_status!(
                400,
                "an offline share takes no claim code: the vault never sees it activated. Send the token over a \
                 channel only the recipient reads"
            ));
        }
        if !input.acknowledge_offline_risk {
            return Err(bv_error_response_status!(
                400,
                format!("{OFFLINE_RISK_WARNING} Set acknowledge_offline_risk=true to share it offline anyway.")
            ));
        }
        Ok(())
    }

    /// Revoke a grant. A terminal grant is returned as it is; revoking twice
    /// is not an error. Never refused by an item lock or a sharing rule.
    pub async fn revoke_grant(
        &self,
        id: &str,
        audit: &dyn AuditSink,
        now: i64,
    ) -> Result<Option<GrantRecord>, RvError> {
        let _lock = self.lock().await?;
        let Some(mut grant) = self.get_grant(id).await? else {
            return Ok(None);
        };
        if self.settle_expiry(&mut grant, audit, now).await? {
            return Ok(Some(grant));
        }
        if grant.state.is_terminal() {
            // An exhausted grant's last credential, or a revoke that failed
            // before: revoking again ends what is still outstanding.
            self.end_outstanding(&mut grant, "operator", audit, now).await?;
            return Ok(Some(grant));
        }
        self.revoke_locked(&mut grant, "operator", audit, now).await?;
        Ok(Some(grant))
    }

    /// Under the write lock: end a terminal grant's outstanding leases and
    /// write the outcome down.
    async fn end_outstanding(
        &self,
        grant: &mut GrantRecord,
        cause: &'static str,
        audit: &dyn AuditSink,
        now: i64,
    ) -> Result<(), RvError> {
        if !grant.has_outstanding_leases() {
            return Ok(());
        }
        let events = self.end_leases(grant, now).await;
        self.put(&grant_key(&grant.id), grant).await?;
        self.audit_lease_events(grant, events, cause, audit).await
    }

    /// End every outstanding lease of a dynamic grant through the lease
    /// manager and record each outcome on the grant (the caller writes it).
    /// A failure never stops the rest and is never silent: it is kept on
    /// the grant, logged, and audited as `grant.lease_revoke_failed`.
    async fn end_leases(&self, grant: &mut GrantRecord, now: i64) -> Vec<LeaseEvent> {
        let mut events = Vec::new();
        let grant_id = grant.id.clone();
        for lease in grant.leases.iter_mut().filter(|l| l.state.outstanding()) {
            events.push(self.end_lease(&grant_id, lease, now).await);
        }
        events
    }

    /// End one lease of `grant_id` and record the outcome on it.
    async fn end_lease(&self, grant_id: &str, lease: &mut GrantLease, now: i64) -> LeaseEvent {
        let outcome = match self.dynamic.as_deref() {
            Some(source) => source.revoke(&lease.lease_id).await,
            None => Err(dynamic_unavailable()),
        };
        let (event, label) = match outcome {
            Ok(LeaseRevocation::Revoked) => {
                lease.state = LeaseState::Revoked;
                lease.ended_at = Some(now);
                ("grant.lease_revoke", "revoked")
            }
            Err(RvError::ErrLeaseNotFound) => {
                lease.state = LeaseState::Gone;
                lease.ended_at = Some(now);
                ("grant.lease_revoke", "already_ended")
            }
            Ok(LeaseRevocation::Deferred { attempts }) => {
                lease.state = LeaseState::RevokeDeferred;
                lease.failed_attempts = lease.failed_attempts.saturating_add(1);
                log::warn!(
                    target: "security",
                    "grant {grant_id}: revoking lease {} failed ({attempts} attempt(s)); the lease manager retries it",
                    lease.lease_id
                );
                ("grant.lease_revoke_failed", "deferred")
            }
            Err(e) => {
                lease.state = LeaseState::RevokeFailed;
                lease.failed_attempts = lease.failed_attempts.saturating_add(1);
                log::warn!(
                    target: "security",
                    "grant {grant_id}: lease {} could not be revoked ({e}); it ends at its TTL, and revoking \
                     the grant again retries it",
                    lease.lease_id
                );
                ("grant.lease_revoke_failed", "failed")
            }
        };
        LeaseEvent { event, lease_id: lease.lease_id.clone(), use_number: lease.use_number, outcome: label }
    }

    async fn audit_lease_events(
        &self,
        grant: &GrantRecord,
        events: Vec<LeaseEvent>,
        cause: &'static str,
        audit: &dyn AuditSink,
    ) -> Result<(), RvError> {
        for e in events {
            let mut fields = grant_fields(grant);
            fields.insert("lease_id".into(), json!(e.lease_id));
            fields.insert("use".into(), json!(e.use_number));
            fields.insert("cause".into(), json!(cause));
            fields.insert("outcome".into(), json!(e.outcome));
            audit.record(e.event, fields).await?;
        }
        Ok(())
    }

    /// Take back a credential that was minted but cannot be handed out. Not
    /// on the grant's record, so a failure here is logged loudly; its lease
    /// still ends at its TTL, which never outlives the grant.
    async fn discard_minted(&self, grant_id: &str, lease_id: &str) {
        let outcome = match self.dynamic.as_deref() {
            Some(source) => source.revoke(lease_id).await,
            None => Err(dynamic_unavailable()),
        };
        match outcome {
            Ok(LeaseRevocation::Revoked) | Err(RvError::ErrLeaseNotFound) => {}
            Ok(LeaseRevocation::Deferred { .. }) => log::warn!(
                target: "security",
                "grant {grant_id}: discarding unrecorded lease {lease_id} failed; the lease manager retries it"
            ),
            Err(e) => log::error!(
                target: "security",
                "grant {grant_id}: unrecorded lease {lease_id} could not be revoked ({e}); it ends at its TTL"
            ),
        }
    }

    /// Under the write lock: a live grant becomes `revoked`, goes on its
    /// viewer's revocation list and is audited with why.
    async fn revoke_locked(
        &self,
        grant: &mut GrantRecord,
        cause: &'static str,
        audit: &dyn AuditSink,
        now: i64,
    ) -> Result<(), RvError> {
        grant.state = GrantState::Revoked;
        grant.ended_at = Some(now);
        self.append_revocation(grant, RevocationReason::Revoked, now).await?;
        let events = self.end_leases(grant, now).await;
        self.put(&grant_key(&grant.id), grant).await?;
        let mut fields = grant_fields(grant);
        fields.insert("cause".into(), json!(cause));
        audit.record("grant.revoke", fields).await?;
        self.audit_lease_events(grant, events, cause, audit).await
    }

    /// Write down an expiry the clock has already decided. `true` when the
    /// grant just became expired.
    async fn settle_expiry(&self, grant: &mut GrantRecord, audit: &dyn AuditSink, now: i64) -> Result<bool, RvError> {
        if grant.effective_state(now) != GrantState::Expired || grant.state == GrantState::Expired {
            return Ok(false);
        }
        grant.state = GrantState::Expired;
        grant.ended_at = Some(now);
        let events = self.end_leases(grant, now).await;
        self.put(&grant_key(&grant.id), grant).await?;
        audit.record("grant.expire", grant_fields(grant)).await?;
        self.audit_lease_events(grant, events, "expired", audit).await?;
        Ok(true)
    }

    async fn append_revocation(&self, grant: &GrantRecord, reason: RevocationReason, now: i64) -> Result<(), RvError> {
        let Some(mut viewer) = self.get_viewer(&grant.viewer).await? else {
            return Ok(());
        };
        let seq = viewer.next_revocation_seq;
        viewer.next_revocation_seq =
            seq.checked_add(1).ok_or_else(|| bv_error_string!("revocation sequence is exhausted"))?;
        // Reserve the number before using it: a write cut short between the
        // two leaves a gap in the list, never an entry a later one overwrites.
        self.put_viewer(&mut viewer).await?;
        let entry = RevocationEntry { version: RECORD_VERSION, seq, grant_id: grant.id.clone(), reason, at: now };
        self.put(&format!("{REVOCATION_PREFIX}{}/{seq:020}", viewer.name), &entry).await
    }

    // ── The viewer side ──────────────────────────────────────────────

    /// The checks a viewer request passes before any lock is taken, so an
    /// unauthenticated caller cannot queue on it, cheapest first: an issue
    /// time inside the window, a known, enabled viewer at its current epoch,
    /// this mount as the audience, and only then the ML-DSA-65 signature
    /// under the viewer's pinned key. Every refusal is the same `403`.
    async fn verify_request(&self, bytes: &[u8], signature: &[u8], now: i64) -> Result<ViewerRequest, RvError> {
        let req = viewer_request::parse_unverified(bytes).map_err(|_| viewer_refused())?;
        if req.issued_at.abs_diff(now) > REQUEST_SKEW_SECS.unsigned_abs() {
            return Err(viewer_refused());
        }
        let viewer = self.get_viewer(&req.viewer_id).await?.ok_or_else(viewer_refused)?;
        if viewer.disabled || viewer.epoch != req.viewer_epoch {
            return Err(viewer_refused());
        }
        // The audience is this mount's grant-signing key fingerprint, which
        // the viewer pins: a request captured on its way to another mount or
        // vault, where the same viewer keys are registered, is refused here.
        let signer = self.get::<SigningKeyRecord>("signing key", SIGNING_KEY).await?.ok_or_else(viewer_refused)?;
        if req.audience != signer.fingerprint {
            return Err(viewer_refused());
        }
        drop(signer);
        let dsa =
            STANDARD.decode(&viewer.dsa_public_key).map_err(|_| bv_error_string!("stored viewer key is corrupt"))?;
        viewer_request::verify(bytes, signature, &dsa).map_err(|_| viewer_refused())?;
        Ok(req)
    }

    /// Under the write lock: the viewer is still current (a rotation or a
    /// disable may have landed since [`Self::verify_request`]) and the
    /// request nonce has not been seen.
    async fn claim_nonce(&self, req: &ViewerRequest, now: i64) -> Result<ViewerRecord, RvError> {
        let viewer = self.get_viewer(&req.viewer_id).await?.ok_or_else(viewer_refused)?;
        if viewer.disabled || viewer.epoch != req.viewer_epoch {
            return Err(viewer_refused());
        }
        let bucket = req.issued_at.div_euclid(REPLAY_BUCKET_SECS);
        let marker = format!("{REPLAY_PREFIX}{}/{bucket:020}/{}", viewer.name, req.request_nonce.to_ascii_lowercase());
        if self.storage.get_uncached(&marker).await?.is_some() {
            return Err(viewer_refused());
        }
        self.put(&marker, &ReplayMarker { version: RECORD_VERSION, issued_at: req.issued_at }).await?;
        self.prune_replay(&viewer.name, now).await?;
        Ok(viewer)
    }

    /// Drop nonce buckets no request can fall into any more.
    async fn prune_replay(&self, viewer: &str, now: i64) -> Result<(), RvError> {
        let prefix = format!("{REPLAY_PREFIX}{viewer}/");
        for bucket in self.storage.list(&prefix).await? {
            let Ok(b) = bucket.trim_end_matches('/').parse::<i64>() else {
                continue;
            };
            let closes = b.saturating_add(1).saturating_mul(REPLAY_BUCKET_SECS).saturating_add(REQUEST_SKEW_SECS);
            if closes >= now {
                continue;
            }
            let bucket_prefix = format!("{prefix}{bucket}");
            let bucket_prefix = if bucket_prefix.ends_with('/') { bucket_prefix } else { format!("{bucket_prefix}/") };
            for nonce in self.storage.list(&bucket_prefix).await? {
                self.storage.delete(&format!("{bucket_prefix}{nonce}")).await?;
            }
        }
        Ok(())
    }

    /// `redeem`: activate, reveal or report a failure, for the viewer the
    /// signed grant names and nobody else.
    pub async fn redeem(
        &self,
        bytes: &[u8],
        signature: &[u8],
        items: &dyn ItemSource,
        audit: &dyn AuditSink,
        now: i64,
    ) -> Result<Map<String, Value>, RvError> {
        let req = self.verify_request(bytes, signature, now).await?;
        if req.action == ViewerAction::Revocations {
            return Err(bv_error_response_status!(400, "redeem takes activate, reveal or report_failure"));
        }
        let lock = self.lock().await?;
        let viewer = self.claim_nonce(&req, now).await?;
        let grant_id = req.grant_id.as_deref().ok_or_else(gone)?;
        let Some(mut grant) = self.get_grant(grant_id).await? else {
            return Err(gone());
        };
        if grant.viewer != viewer.name || grant.viewer_epoch != viewer.epoch {
            return Err(gone());
        }
        let nonce = req.token_nonce.as_deref().unwrap_or("");
        if !bool::from(nonce.as_bytes().ct_eq(grant.token_nonce.as_bytes())) {
            return Err(gone());
        }
        if grant.is_offline() {
            // The viewer enforces an offline grant alone; the vault serves
            // nothing for it and counts nothing.
            log::warn!(
                target: "security",
                "grant {}: viewer {} sent a redeem request for an offline grant; refused",
                grant.id,
                viewer.name
            );
            return Err(gone());
        }
        self.settle_expiry(&mut grant, audit, now).await?;
        if grant.state.is_terminal() {
            return Err(gone());
        }
        match req.action {
            ViewerAction::Activate => self.activate(grant, &req, audit, now).await,
            ViewerAction::Reveal if grant.kind == GrantKind::Dynamic => {
                let held = self.reserve_mint(&mut grant, now).await?;
                // The mint reaches another mount and its target system: never
                // under the lock, so no operator action or other grant waits.
                drop(lock);
                self.reveal_dynamic(held, &req, audit, now).await
            }
            ViewerAction::Reveal => self.reveal(grant, &req, items, audit, now).await,
            ViewerAction::ReportFailure => {
                if !matches!(grant.state, GrantState::Activated | GrantState::Active) {
                    return Err(gone());
                }
                let grant = self.count_failure(grant, "pin", audit, now).await?;
                Ok(Self::state_map(&grant))
            }
            ViewerAction::Revocations => Err(gone()),
        }
    }

    fn state_map(grant: &GrantRecord) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("state".into(), json!(grant.state.as_str()));
        m.insert("uses".into(), json!(grant.uses));
        m.insert("max_uses".into(), json!(grant.max_uses));
        m.insert("not_after".into(), json!(grant.not_after));
        m.insert("failures".into(), json!(grant.failures));
        m.insert("failures_left".into(), json!(MAX_FAILURES.saturating_sub(grant.failures)));
        m
    }

    async fn activate(
        &self,
        mut grant: GrantRecord,
        req: &ViewerRequest,
        audit: &dyn AuditSink,
        now: i64,
    ) -> Result<Map<String, Value>, RvError> {
        if grant.state != GrantState::Issued {
            return Err(gone());
        }
        if let Some(stored) = grant.claim_code.as_ref() {
            let matches = match req.claim_code.as_deref() {
                Some(code) => claim_code::verify(code, stored)?,
                None => false,
            };
            if !matches {
                let grant = self.count_failure(grant, "claim_code", audit, now).await?;
                if grant.state == GrantState::Locked {
                    return Err(gone());
                }
                return Err(bv_error_response_status!(
                    403,
                    "the claim code does not match; {} attempts left",
                    MAX_FAILURES.saturating_sub(grant.failures)
                ));
            }
        }
        grant.state = GrantState::Activated;
        grant.activated_at = Some(now);
        self.put(&grant_key(&grant.id), &grant).await?;
        self.notices.push(SenderNotice::new(SenderEvent::Activated, &grant, req.client_addr.as_deref()));
        audit.record("grant.activate", grant_fields(&grant)).await?;
        Ok(Self::state_map(&grant))
    }

    async fn reveal(
        &self,
        mut grant: GrantRecord,
        req: &ViewerRequest,
        items: &dyn ItemSource,
        audit: &dyn AuditSink,
        now: i64,
    ) -> Result<Map<String, Value>, RvError> {
        if !matches!(grant.state, GrantState::Activated | GrantState::Active) || grant.uses >= grant.max_uses {
            return Err(gone());
        }
        // Read before counting: an item that cannot be read consumes nothing.
        let mut payload = items
            .read(&grant.item)
            .await?
            .and_then(|d| select(d, grant.item.field.as_deref()))
            .ok_or_else(|| bv_error_response_status!(409, "the shared item is no longer available"))?;
        let before = counted(&grant);
        Self::count_use(&mut grant, now);
        if let Err(e) = self.put(&grant_key(&grant.id), &grant).await {
            wipe_fields(&mut payload);
            return Err(e);
        }
        let mut fields = grant_fields(&grant);
        fields.insert("use".into(), json!(grant.uses));
        fields.insert("client_addr".into(), json!(req.client_addr.as_deref().unwrap_or("")));
        if let Err(e) = audit.record("grant.reveal", fields).await {
            // Not audited, so not handed out: the use is given back.
            wipe_fields(&mut payload);
            restore_counted(&mut grant, before);
            if let Err(put) = self.put(&grant_key(&grant.id), &grant).await {
                log::error!(
                    target: "security",
                    "grant {}: a reveal that was not audited was not handed out, but giving its use back failed \
                     ({put}); the use stays counted",
                    grant.id
                );
            }
            return Err(e);
        }
        self.notice_reveal(&grant, req);
        let mut out = Self::state_map(&grant);
        out.insert("payload".into(), Value::Object(payload));
        Ok(out)
    }

    /// Count one use of `grant`, as a reveal does.
    fn count_use(grant: &mut GrantRecord, now: i64) {
        grant.uses += 1;
        grant.last_reveal_at = Some(now);
        if grant.uses >= grant.max_uses {
            grant.state = GrantState::Exhausted;
            grant.ended_at = Some(now);
        } else {
            grant.state = GrantState::Active;
        }
    }

    /// Under the write lock: hold one use of a dynamic grant for the reveal
    /// about to mint its credential outside the lock. Refused with `409`,
    /// nothing consumed, while another reveal of the grant is minting.
    async fn reserve_mint(&self, grant: &mut GrantRecord, now: i64) -> Result<MintReservation, RvError> {
        if !matches!(grant.state, GrantState::Activated | GrantState::Active) || grant.uses >= grant.max_uses {
            return Err(gone());
        }
        self.dynamic_source()?;
        let remaining = u64::try_from(grant.not_after.saturating_sub(now)).ok().filter(|r| *r > 0).ok_or_else(gone)?;
        if grant.pending_mint.as_ref().is_some_and(|p| p.is_live(now)) {
            return Err(bv_error_response_status!(
                409,
                "a reveal of this share is already in progress; nothing was consumed, retry shortly"
            ));
        }
        let id = random_hex_32();
        grant.pending_mint = Some(PendingMint { id: id.clone(), reserved_at: now });
        self.put(&grant_key(&grant.id), grant).await?;
        Ok(MintReservation { grant_id: grant.id.clone(), id, item: grant.item.clone(), remaining })
    }

    /// A dynamic grant's reveal (T613): a fresh credential, its lease cut to
    /// the grant's remaining time and recorded on the grant, never the
    /// credential. Minted with no lock held, then recorded under the lock
    /// only if the reservation is still this reveal's. The previous reveal's
    /// credential is revoked, so a grant has at most one live credential;
    /// the last one lives until its TTL, the grant's end or a revoke.
    async fn reveal_dynamic(
        &self,
        held: MintReservation,
        req: &ViewerRequest,
        audit: &dyn AuditSink,
        now: i64,
    ) -> Result<Map<String, Value>, RvError> {
        let minted = self.dynamic_source()?.mint(&held.item, held.remaining).await;
        let lock = match self.lock().await {
            Ok(lock) => lock,
            Err(e) => {
                if let Ok(credential) = &minted {
                    self.discard_minted(&held.grant_id, &credential.lease_id).await;
                }
                return Err(e);
            }
        };
        let result = self.commit_mint(&held, minted, req, audit, now).await;
        drop(lock);
        result
    }

    /// Under the write lock: record a minted credential on its grant and hand
    /// it out, or take it back. Never consumes a use for a credential that is
    /// not handed out.
    async fn commit_mint(
        &self,
        held: &MintReservation,
        minted: Result<DelegatedCredential, RvError>,
        req: &ViewerRequest,
        audit: &dyn AuditSink,
        now: i64,
    ) -> Result<Map<String, Value>, RvError> {
        let current = match self.get_grant(&held.grant_id).await {
            Ok(current) => current,
            Err(e) => {
                if let Ok(credential) = &minted {
                    self.discard_minted(&held.grant_id, &credential.lease_id).await;
                }
                return Err(e);
            }
        };
        // Only the reveal still holding the reservation records anything: a
        // newer reveal may have taken over an abandoned one.
        let Some(mut grant) = current.filter(|g| g.pending_mint.as_ref().is_some_and(|p| p.id == held.id)) else {
            if let Ok(credential) = &minted {
                self.discard_minted(&held.grant_id, &credential.lease_id).await;
            }
            return Err(gone());
        };
        grant.pending_mint = None;
        let mut credential = match minted {
            Ok(credential) => credential,
            Err(e) => {
                log::warn!(target: "security", "grant {}: no credential was minted from {} ({e})", grant.id, grant.item.path);
                self.put(&grant_key(&grant.id), &grant).await?;
                return Err(bv_error_response_status!(409, "the shared item is no longer available"));
            }
        };
        // Revoked, locked or ended while the credential was minted.
        if grant.state.is_terminal() || grant.uses >= grant.max_uses {
            self.discard_minted(&grant.id, &credential.lease_id).await;
            self.put(&grant_key(&grant.id), &grant).await?;
            return Err(gone());
        }
        let use_number = grant.uses + 1;
        let ttl = credential.lease_duration.as_secs().min(held.remaining);
        let lease = GrantLease {
            lease_id: credential.lease_id.clone(),
            use_number,
            issued_at: now,
            expires_at: now.saturating_add(ttl as i64),
            state: LeaseState::Live,
            ended_at: None,
            failed_attempts: 0,
        };
        let mut fields = grant_fields(&grant);
        fields.insert("use".into(), json!(use_number));
        fields.insert("lease_id".into(), json!(lease.lease_id));
        fields.insert("ttl".into(), json!(ttl));
        if let Err(e) = audit.record("grant.lease_mint", fields).await {
            self.discard_minted(&grant.id, &lease.lease_id).await;
            if let Err(put) = self.put(&grant_key(&grant.id), &grant).await {
                log::warn!("grant {}: releasing a failed reveal's reservation failed ({put}); it lapses", grant.id);
            }
            return Err(e);
        }
        let before = counted(&grant);
        let superseded = self.end_leases(&mut grant, now).await;
        grant.leases.push(lease.clone());
        Self::count_use(&mut grant, now);
        if let Err(e) = self.put(&grant_key(&grant.id), &grant).await {
            self.discard_minted(&grant.id, &lease.lease_id).await;
            return Err(e);
        }
        if let Err(e) = self.audit_reveal(&grant, superseded, &lease.lease_id, req, audit).await {
            self.take_back_reveal(&mut grant, before, now).await;
            return Err(e);
        }
        self.notice_reveal(&grant, req);
        let mut out = Self::state_map(&grant);
        out.insert("payload".into(), Value::Object(credential.take_data()));
        out.insert("credential_expires_at".into(), json!(lease.expires_at));
        Ok(out)
    }

    async fn audit_reveal(
        &self,
        grant: &GrantRecord,
        superseded: Vec<LeaseEvent>,
        lease_id: &str,
        req: &ViewerRequest,
        audit: &dyn AuditSink,
    ) -> Result<(), RvError> {
        self.audit_lease_events(grant, superseded, "superseded", audit).await?;
        let mut fields = grant_fields(grant);
        fields.insert("use".into(), json!(grant.uses));
        fields.insert("lease_id".into(), json!(lease_id));
        fields.insert("client_addr".into(), json!(req.client_addr.as_deref().unwrap_or("")));
        audit.record("grant.reveal", fields).await
    }

    /// A reveal whose audit failed after its use was written: its credential
    /// is not handed out, so it is revoked (kept on the grant's record with
    /// the outcome) and the use is given back. What it superseded stays
    /// ended.
    async fn take_back_reveal(&self, grant: &mut GrantRecord, before: Counted, now: i64) {
        let grant_id = grant.id.clone();
        if let Some(lease) = grant.leases.last_mut() {
            let ended = self.end_lease(&grant_id, lease, now).await;
            log::warn!(
                target: "security",
                "grant {grant_id}: the reveal could not be audited, so its credential was not handed out; lease {} \
                 {} and the use was not counted",
                ended.lease_id,
                ended.outcome
            );
        }
        restore_counted(grant, before);
        if let Err(e) = self.put(&grant_key(&grant_id), grant).await {
            log::error!(
                target: "security",
                "grant {grant_id}: giving back an undelivered reveal's use failed ({e}); the use stays counted"
            );
        }
    }

    /// One PIN or claim-code failure. The tenth locks the grant for good and
    /// puts it on the viewer's revocation list.
    async fn count_failure(
        &self,
        mut grant: GrantRecord,
        factor: &'static str,
        audit: &dyn AuditSink,
        now: i64,
    ) -> Result<GrantRecord, RvError> {
        grant.failures = grant.failures.saturating_add(1);
        let locked = grant.failures >= MAX_FAILURES;
        let mut events = Vec::new();
        if locked {
            grant.state = GrantState::Locked;
            grant.ended_at = Some(now);
            self.append_revocation(&grant, RevocationReason::Locked, now).await?;
            events = self.end_leases(&mut grant, now).await;
        }
        self.put(&grant_key(&grant.id), &grant).await?;
        if locked {
            self.notices.push(SenderNotice::new(SenderEvent::Locked, &grant, None));
        }
        let mut fields = grant_fields(&grant);
        fields.insert("factor".into(), json!(factor));
        fields.insert("failures".into(), json!(grant.failures));
        audit.record("grant.pin_failure", fields).await?;
        if locked {
            audit.record("grant.lock", grant_fields(&grant)).await?;
            self.audit_lease_events(&grant, events, "locked", audit).await?;
        }
        Ok(grant)
    }

    /// `revocations`: the calling viewer's own list since `since`.
    pub async fn revocations(&self, bytes: &[u8], signature: &[u8], now: i64) -> Result<Map<String, Value>, RvError> {
        let req = self.verify_request(bytes, signature, now).await?;
        if req.action != ViewerAction::Revocations {
            return Err(bv_error_response_status!(400, "revocations takes the revocations action only"));
        }
        let _lock = self.lock().await?;
        let viewer = self.claim_nonce(&req, now).await?;
        let since = req.since.unwrap_or(0);
        let prefix = format!("{REVOCATION_PREFIX}{}/", viewer.name);
        let mut seqs: Vec<u64> = self
            .storage
            .list(&prefix)
            .await?
            .iter()
            .filter_map(|k| k.parse::<u64>().ok())
            .filter(|s| *s > since)
            .collect();
        seqs.sort_unstable();
        let more = seqs.len() > MAX_REVOCATIONS_PER_PAGE;
        seqs.truncate(MAX_REVOCATIONS_PER_PAGE);
        let mut list = Vec::with_capacity(seqs.len());
        for seq in &seqs {
            let key = format!("{prefix}{seq:020}");
            if let Some(entry) = self.get::<RevocationEntry>("revocation", &key).await? {
                list.push(json!({ "seq": entry.seq, "grant_id": entry.grant_id, "reason": entry.reason.as_str(), "at": entry.at }));
            }
        }
        let mut out = Map::new();
        out.insert("revocations".into(), Value::Array(list));
        out.insert("cursor".into(), json!(seqs.last().copied().unwrap_or(since)));
        out.insert("more".into(), json!(more));
        Ok(out)
    }
}

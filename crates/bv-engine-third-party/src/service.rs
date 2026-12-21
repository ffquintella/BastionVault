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
    kernel_api::policy::ExternalShareLimits,
    keys::{self, signer_fingerprint, viewer_fingerprint},
    model::{
        decode_versioned, valid_grant_id, valid_viewer_name, validate_label, validate_ttl, validate_uses, GrantKind,
        GrantRecord, GrantState, ItemRef, ReplayMarker, RevocationEntry, RevocationReason, SigningKeyRecord,
        ViewerRecord, GRANT_PREFIX, MAX_FAILURES, RECORD_VERSION, REPLAY_PREFIX, REQUEST_SKEW_SECS, REVOCATION_PREFIX,
        SIGNING_KEY, VIEWER_PREFIX,
    },
    storage::{Storage, StorageEntry},
    token::{self, TokenBody, TOKEN_FORMAT_V1},
    viewer_request::{self, ViewerAction, ViewerRequest},
};

static LOCAL_WRITE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const STORAGE_LOCK_NAME: &str = "third-party";
const REPLAY_BUCKET_SECS: i64 = 300;
const MAX_REVOCATIONS_PER_PAGE: usize = 1000;

/// The warning the spec puts in front of every static share.
pub const STATIC_RISK_WARNING: &str = "Static passwords stay valid after this share ends and cannot be taken back. \
     Dynamic credentials are safer: they are created for this share and revoked when it ends.";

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
}

pub struct Service {
    storage: Arc<dyn Storage>,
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
    if path.is_empty() || path.len() > 512 || bad_segment || path.trim() != path || path.contains(char::is_control) {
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
        Some(f) => data.get(f).cloned().map(|v| Map::from_iter([(f.to_string(), v)])),
    }
}

/// Fields every `grant.*` event carries. Never the token, the claim code,
/// the PIN or the secret.
pub fn grant_fields(grant: &GrantRecord) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("grant_id".into(), json!(grant.id));
    m.insert("viewer".into(), json!(grant.viewer));
    m.insert("viewer_epoch".into(), json!(grant.viewer_epoch));
    m.insert("kind".into(), json!(grant.kind.as_str()));
    m.insert("state".into(), json!(grant.state.as_str()));
    m.insert("uses".into(), json!(grant.uses));
    m.insert("max_uses".into(), json!(grant.max_uses));
    m.insert("not_after".into(), json!(grant.not_after));
    m
}

#[maybe_async::maybe_async]
impl Service {
    pub fn new(storage: Arc<dyn Storage>) -> Self {
        Self { storage }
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
        self.get("viewer", &viewer_key(name)).await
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
        let record = ViewerRecord {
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
        };
        self.put(&viewer_key(name), &record).await?;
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
        self.end_viewer_grants(name, "viewer_rotated", audit, now).await?;
        let mut viewer = self.current_viewer(name).await?;
        viewer.epoch = epoch;
        viewer.kem_public_key = kem_b64.trim().to_string();
        viewer.dsa_public_key = dsa_b64.trim().to_string();
        viewer.fingerprint = computed;
        viewer.updated_at = now;
        self.put(&viewer_key(name), &viewer).await?;
        Ok(viewer)
    }

    /// Retire a viewer: no new grant targets it, its requests are refused and
    /// its live grants are revoked. Disabling again finishes a cut-short run.
    pub async fn disable_viewer(&self, name: &str, audit: &dyn AuditSink, now: i64) -> Result<ViewerRecord, RvError> {
        let _lock = self.lock().await?;
        self.get_viewer(name)
            .await?
            .ok_or_else(|| bv_error_response_status!(404, format!("no viewer named {name}")))?;
        self.end_viewer_grants(name, "viewer_disabled", audit, now).await?;
        let mut viewer = self.current_viewer(name).await?;
        if !viewer.disabled {
            viewer.disabled = true;
            viewer.updated_at = now;
            self.put(&viewer_key(name), &viewer).await?;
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
    /// down as expired instead. Reads every grant record.
    async fn end_viewer_grants(
        &self,
        viewer: &str,
        cause: &'static str,
        audit: &dyn AuditSink,
        now: i64,
    ) -> Result<(), RvError> {
        for id in self.list_grants().await? {
            let Some(mut grant) = self.get_grant(&id).await? else {
                continue;
            };
            if grant.viewer != viewer || self.settle_expiry(&mut grant, audit, now).await? || grant.state.is_terminal()
            {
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
        self.get("grant", &grant_key(id)).await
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
        match input.kind {
            GrantKind::Dynamic => {
                return Err(bv_error_response_status!(
                    400,
                    "dynamic credentials cannot be shared externally yet; share a static secret instead"
                ))
            }
            GrantKind::Static if !input.acknowledge_static_risk => {
                return Err(bv_error_response_status!(
                    400,
                    format!("{STATIC_RISK_WARNING} Set acknowledge_static_risk=true to share it anyway.")
                ))
            }
            GrantKind::Static => {}
        }
        let limits = authz.authorize(&input.item.path).await?;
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
        let data = items.read(&input.item).await?;
        if data.and_then(|d| select(d, input.item.field.as_deref())).is_none() {
            return Err(bv_error_response_status!(400, "the item, version or field to share does not exist"));
        }
        let signer = self.ensure_signing_key_locked(now).await?;
        let seed =
            Zeroizing::new(STANDARD.decode(&signer.seed).map_err(|_| bv_error_string!("signing key is corrupt"))?);
        let kem_public_key = keys::decode_b64("stored viewer key", &viewer.kem_public_key)?;

        let not_after = now.checked_add(ttl as i64).ok_or_else(|| bv_error_response_status!(400, "ttl overflows"))?;
        let body = TokenBody {
            v: TOKEN_FORMAT_V1,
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
        };
        let sealed = token::seal(&body, &seed, &kem_public_key)
            .map_err(|e| bv_error_string!(format!("could not seal the share token: {e}")))?;
        let grant = GrantRecord {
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
            state: GrantState::Issued,
            failures: 0,
            token_nonce: body.nonce.clone(),
            claim_code: claim,
            acknowledged_static_risk: input.acknowledge_static_risk,
            created_by: input.created_by,
            activated_at: None,
            last_reveal_at: None,
            ended_at: None,
        };
        self.put(&grant_key(&grant.id), &grant).await?;
        let mut fields = grant_fields(&grant);
        fields.insert("item_path".into(), json!(grant.item.path));
        fields.insert("claim_code_required".into(), json!(grant.claim_code.is_some()));
        fields.insert("acknowledged_static_risk".into(), json!(grant.acknowledged_static_risk));
        fields.insert("created_by".into(), json!(grant.created_by));
        audit.record("grant.create", fields).await?;
        Ok((grant, token::encode_text(&sealed)))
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
        if self.settle_expiry(&mut grant, audit, now).await? || grant.state.is_terminal() {
            return Ok(Some(grant));
        }
        self.revoke_locked(&mut grant, "operator", audit, now).await?;
        Ok(Some(grant))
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
        self.put(&grant_key(&grant.id), grant).await?;
        let mut fields = grant_fields(grant);
        fields.insert("cause".into(), json!(cause));
        audit.record("grant.revoke", fields).await
    }

    /// Write down an expiry the clock has already decided. `true` when the
    /// grant just became expired.
    async fn settle_expiry(&self, grant: &mut GrantRecord, audit: &dyn AuditSink, now: i64) -> Result<bool, RvError> {
        if grant.effective_state(now) != GrantState::Expired || grant.state == GrantState::Expired {
            return Ok(false);
        }
        grant.state = GrantState::Expired;
        grant.ended_at = Some(now);
        self.put(&grant_key(&grant.id), grant).await?;
        audit.record("grant.expire", grant_fields(grant)).await?;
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
        self.put(&viewer_key(&viewer.name), &viewer).await?;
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
        let _lock = self.lock().await?;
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
        self.settle_expiry(&mut grant, audit, now).await?;
        if grant.state.is_terminal() {
            return Err(gone());
        }
        match req.action {
            ViewerAction::Activate => self.activate(grant, &req, audit, now).await,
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
        let payload = items
            .read(&grant.item)
            .await?
            .and_then(|d| select(d, grant.item.field.as_deref()))
            .ok_or_else(|| bv_error_response_status!(409, "the shared item is no longer available"))?;
        grant.uses += 1;
        grant.last_reveal_at = Some(now);
        if grant.uses >= grant.max_uses {
            grant.state = GrantState::Exhausted;
            grant.ended_at = Some(now);
        } else {
            grant.state = GrantState::Active;
        }
        self.put(&grant_key(&grant.id), &grant).await?;
        let mut fields = grant_fields(&grant);
        fields.insert("use".into(), json!(grant.uses));
        fields.insert("client_addr".into(), json!(req.client_addr.as_deref().unwrap_or("")));
        audit.record("grant.reveal", fields).await?;
        let mut out = Self::state_map(&grant);
        out.insert("payload".into(), Value::Object(payload));
        Ok(out)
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
        if locked {
            grant.state = GrantState::Locked;
            grant.ended_at = Some(now);
            self.append_revocation(&grant, RevocationReason::Locked, now).await?;
        }
        self.put(&grant_key(&grant.id), &grant).await?;
        let mut fields = grant_fields(&grant);
        fields.insert("factor".into(), json!(factor));
        fields.insert("failures".into(), json!(grant.failures));
        audit.record("grant.pin_failure", fields).await?;
        if locked {
            audit.record("grant.lock", grant_fields(&grant)).await?;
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

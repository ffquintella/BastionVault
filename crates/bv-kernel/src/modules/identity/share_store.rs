//! Share store for explicit access grants on KV secrets and resources.
//!
//! Implements the `SecretShare` record consumed by ownership-aware ACL
//! rules with `scopes = ["shared"]`. A share grants a specific entity
//! (the *grantee*) a subset of capabilities on a single target secret
//! or resource. See `features/per-user-scoping.md` §5 for design.
//!
//! Storage layout (all under the system barrier view):
//!
//!   sys/sharing/primary/<target_hash>/<grantee>   -> SecretShare JSON
//!   sys/sharing/by-grantee/<grantee>/<target_hash> -> { kind, path }
//!
//! `target_hash` is `base64url("<kind>|<canonical_path>")` so both
//! reverse-lookup directions are O(1) and the path is recoverable for
//! audit tooling.
//!
//! Keys: a KV target is the owner store's key (`<ns>/<mount>/<name>`), taken
//! as given and never transformed again (T499). Resource names are lowercased.

use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::kernel_api::VaultCtx;
use crate::{
    bv_error_string,
    errors::RvError,
    storage::{barrier_view::BarrierView, Storage, StorageEntry},
};

use super::owner_store::OwnerStore;
use crate::modules::policy::sharing_rules::{SharingLock, SHARING_LOCK_VERSION};

const SHARE_PRIMARY_SUB_PATH: &str = "sharing/primary/";
const SHARE_BY_GRANTEE_SUB_PATH: &str = "sharing/by-grantee/";
/// Append-only audit trail for share grants, revocations, and
/// cascade-revokes triggered by target deletion. Keyed by
/// `<20-digit-nanos>` so a natural sort yields chronological order;
/// the aggregator in the system backend walks this flat view.
pub(crate) const SHARE_HISTORY_SUB_PATH: &str = "sharing/history/";
/// Per-item sharing locks (T591, features/sharing-rules.md), keyed by the
/// share store's own `target_hash`: `sys/sharing/locks/<target_hash>`.
const SHARE_LOCK_SUB_PATH: &str = "sharing/locks/";
/// History ops of a lock change and of a sharing-rule change (T591).
pub const SHARE_OP_LOCK: &str = "lock";
pub const SHARE_OP_UNLOCK: &str = "unlock";
pub const SHARE_OP_RULE_WRITE: &str = "rule-write";
pub const SHARE_OP_RULE_DELETE: &str = "rule-delete";

/// History op of a share written through the share API.
pub const SHARE_OP_GRANT: &str = "grant";
/// History op of a share a namespace transfer copied with its item (T494).
pub const SHARE_OP_COPY: &str = "copy";
/// History op of a share a namespace transfer moved with its item (T494).
pub const SHARE_OP_MOVE: &str = "move";

/// Target object for a share — a KV secret (by logical path) or a
/// resource (by resource name).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShareTargetKind {
    KvSecret,
    Resource,
    /// Share is against an asset group (a named collection of KV
    /// secrets and resources). At authorize time the evaluator
    /// expands an asset-group share to every current member of the
    /// group, so sharing a bundle scales without per-object grants.
    /// The `target_path` is the group name (lowercased, canonical).
    AssetGroup,
    /// Share is against a file resource (see `src/modules/files/`).
    /// The `target_path` is the server-assigned UUID.
    File,
}

impl ShareTargetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ShareTargetKind::KvSecret => "kv-secret",
            ShareTargetKind::Resource => "resource",
            ShareTargetKind::AssetGroup => "asset-group",
            ShareTargetKind::File => "file",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "kv-secret" | "kv" => Some(ShareTargetKind::KvSecret),
            "resource" => Some(ShareTargetKind::Resource),
            "asset-group" | "group" => Some(ShareTargetKind::AssetGroup),
            "file" => Some(ShareTargetKind::File),
            _ => None,
        }
    }
}

/// Discriminator on `SecretShare.grantee_kind`. Defaults to `Entity`
/// for backward compatibility with shares persisted before this field
/// existed — those records have `grantee_kind: ""` which deserializes
/// via `#[serde(default)]` into `Entity` semantics.
///
/// Group grantees name a flat identity group; access depends on the
/// caller being a current member of that group AND carrying at least
/// one policy whose `metadata.group_shared_resources = "true"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum ShareGranteeKind {
    #[default]
    Entity,
    GroupUser,
    GroupApp,
}

impl ShareGranteeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ShareGranteeKind::Entity => "entity",
            ShareGranteeKind::GroupUser => "group_user",
            ShareGranteeKind::GroupApp => "group_app",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "" | "entity" => Some(ShareGranteeKind::Entity),
            "group_user" | "group-user" => Some(ShareGranteeKind::GroupUser),
            "group_app" | "group-app" => Some(ShareGranteeKind::GroupApp),
            _ => None,
        }
    }

    pub fn is_group(self) -> bool {
        matches!(self, ShareGranteeKind::GroupUser | ShareGranteeKind::GroupApp)
    }
}

/// Explicit share grant. `capabilities` is the subset of operations the
/// grantee may perform on the target — intersection with the policy
/// rule's own capability list is the effective grant.
///
/// `expires_at` is optional RFC3339; when set and in the past, the
/// share is treated as inert by the evaluator and all list/get helpers
/// below filter it out.
///
/// `grantee_kind` distinguishes entity grantees (the original schema,
/// where `grantee_entity_id` holds an `EntityStore` UUID) from group
/// grantees (`grantee_entity_id` holds a lowercased identity-group
/// name). Group grantees only resolve to access when the caller is
/// both a member of the group *and* carries a policy whose
/// `metadata.group_shared_resources = "true"`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecretShare {
    pub target_kind: String,
    pub target_path: String,
    #[serde(default)]
    pub grantee_kind: String,
    pub grantee_entity_id: String,
    pub granted_by_entity_id: String,
    pub capabilities: Vec<String>,
    pub granted_at: String,
    #[serde(default)]
    pub expires_at: String,
}

impl SecretShare {
    /// True when the share has a non-empty `expires_at` and the
    /// timestamp has already passed. Unparseable timestamps are treated
    /// as "not expired" so a malformed record is not silently dropped
    /// from the audit trail — the evaluator errs on the side of
    /// surfacing it.
    pub fn is_expired(&self) -> bool {
        if self.expires_at.is_empty() {
            return false;
        }
        match chrono::DateTime::parse_from_rfc3339(&self.expires_at) {
            Ok(exp) => exp.with_timezone(&Utc) < Utc::now(),
            Err(_) => false,
        }
    }
}

/// One row in the share audit trail. Captures enough state to
/// reconstruct a grant/revoke decision after the fact, including
/// who performed it and which capabilities were involved.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ShareHistoryEntry {
    pub ts: String,
    /// `entity_id` of the caller that triggered the event. Empty
    /// for `cascade-revoke` events driven by target deletion when
    /// the underlying request has no resolved entity (root token).
    pub actor_entity_id: String,
    /// `"grant" | "revoke" | "cascade-revoke" | "rename" | "copy" |
    /// "move"`. `grant` covers both create and update (both go through
    /// `set_share`); `copy` / `move` mark a share a namespace transfer
    /// re-created on the item's copy (T494).
    pub op: String,
    pub target_kind: String,
    pub target_path: String,
    #[serde(default)]
    pub grantee_kind: String,
    pub grantee_entity_id: String,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub expires_at: String,
}

pub struct ShareStore {
    primary_view: Arc<BarrierView>,
    by_grantee_view: Arc<BarrierView>,
    history_view: Arc<BarrierView>,
    lock_view: Arc<BarrierView>,
}

#[maybe_async::maybe_async]
impl ShareStore {
    pub async fn new(core: &dyn VaultCtx) -> Result<Arc<Self>, RvError> {
        let Some(system_view) = core.system_view() else {
            return Err(RvError::ErrBarrierSealed);
        };

        let primary_view = Arc::new(system_view.new_sub_view(SHARE_PRIMARY_SUB_PATH));
        let by_grantee_view = Arc::new(system_view.new_sub_view(SHARE_BY_GRANTEE_SUB_PATH));
        let history_view = Arc::new(system_view.new_sub_view(SHARE_HISTORY_SUB_PATH));
        let lock_view = Arc::new(system_view.new_sub_view(SHARE_LOCK_SUB_PATH));

        Ok(Arc::new(Self { primary_view, by_grantee_view, history_view, lock_view }))
    }

    /// Canonicalize a share target's path. A KV target is already the owner
    /// store's key and is only checked (`OwnerStore::checked_kv_key`), so a
    /// key passed back in resolves to itself (T499).
    ///
    /// Name-keyed kinds (resource, asset group, file) are lowercased and
    /// trimmed. They accept either a bare root name (`db1`) or the
    /// namespace-scoped form `<ns>/<name>` produced by
    /// `OwnerStore::scope_target_name` (`dti/esi/db1`) — without the latter a
    /// tenant's `db1` and root's `db1` would resolve to one set of shares, so
    /// a grant on either would unlock both. `target_hash` base64s the whole
    /// canonical string, so the `/` never reaches a storage key segment and
    /// `resource|db1` can never hash to the same slot as `resource|dti/esi/db1`.
    ///
    /// `..` and empty segments stay rejected: they are the only way a caller
    /// could walk out of its own namespace's key space.
    pub fn canonicalize(kind: ShareTargetKind, raw: &str) -> Option<String> {
        match kind {
            ShareTargetKind::KvSecret => OwnerStore::checked_kv_key(raw),
            ShareTargetKind::Resource | ShareTargetKind::AssetGroup | ShareTargetKind::File => {
                Self::canonicalize_name(raw)
            }
        }
    }

    /// Shared canonicalizer for the name-keyed target kinds. Permits the
    /// `<ns>/<name>` scoping separator but nothing else that could redirect
    /// the key: no `..`, no empty segment, no leading/trailing slash.
    fn canonicalize_name(raw: &str) -> Option<String> {
        let k = raw.trim().to_lowercase();
        if k.is_empty() || k.starts_with('/') || k.ends_with('/') {
            return None;
        }
        if k.split('/').any(|s| s.is_empty() || s == "..") {
            return None;
        }
        Some(k)
    }

    /// Base64url(no-pad) of `<kind>|<canonical_path>`. Deterministic
    /// and reversible — audit tooling can decode for display.
    pub fn target_hash(kind: ShareTargetKind, canonical: &str) -> String {
        let raw = format!("{}|{}", kind.as_str(), canonical);
        URL_SAFE_NO_PAD.encode(raw.as_bytes())
    }

    fn primary_key(target_hash: &str, grantee: &str) -> String {
        format!("{target_hash}/{grantee}")
    }

    /// By-grantee storage prefix for a kind. Entity grantees keep the
    /// legacy unprefixed `<entity_id>/...` layout so existing shares
    /// (persisted before group grantees existed) keep resolving with
    /// no migration. Group grantees use a synthetic two-segment prefix
    /// that cannot collide with an entity UUID.
    fn by_grantee_prefix(kind: ShareGranteeKind) -> &'static str {
        match kind {
            ShareGranteeKind::Entity => "",
            ShareGranteeKind::GroupUser => "g:user:",
            ShareGranteeKind::GroupApp => "g:app:",
        }
    }

    fn by_grantee_key(kind: ShareGranteeKind, grantee: &str, target_hash: &str) -> String {
        format!("{}{grantee}/{target_hash}", Self::by_grantee_prefix(kind))
    }

    /// Upsert a share. Validates inputs, canonicalizes the target, and
    /// writes both the primary and by-grantee records. Capabilities
    /// are normalized (trimmed, lowercased, deduped, non-empty).
    pub async fn set_share(&self, share: SecretShare) -> Result<SecretShare, RvError> {
        self.set_share_recorded(share, SHARE_OP_GRANT).await
    }

    /// [`Self::set_share`], recording `op` in the share history: `grant`, or
    /// `copy` / `move` for a share a namespace transfer carried (T494). Any
    /// other op is refused before anything is written.
    pub async fn set_share_recorded(&self, mut share: SecretShare, op: &str) -> Result<SecretShare, RvError> {
        if ![SHARE_OP_GRANT, SHARE_OP_COPY, SHARE_OP_MOVE].contains(&op) {
            return Err(bv_error_string!(format!("invalid share history op: {op}")));
        }
        let kind = ShareTargetKind::parse(&share.target_kind)
            .ok_or_else(|| bv_error_string!(format!("invalid share target_kind: {}", share.target_kind)))?;
        let grantee_kind = ShareGranteeKind::parse(&share.grantee_kind)
            .ok_or_else(|| bv_error_string!(format!("invalid grantee_kind: {}", share.grantee_kind)))?;
        let canonical = Self::canonicalize(kind, &share.target_path)
            .ok_or_else(|| bv_error_string!("invalid share target_path"))?;
        let grantee_raw = share.grantee_entity_id.trim().to_string();
        if grantee_raw.is_empty() {
            return Err(bv_error_string!("share grantee_entity_id is required"));
        }
        // Group grantees are lowercased to match `GroupStore::sanitize_name`
        // semantics so a share on "Eng" and a share on "eng" land on the
        // same group row. Entity grantees are UUIDs — leave as-is.
        let grantee = if grantee_kind.is_group() { grantee_raw.to_lowercase() } else { grantee_raw };
        share.target_kind = kind.as_str().to_string();
        share.target_path = canonical.clone();
        share.grantee_kind = grantee_kind.as_str().to_string();
        share.grantee_entity_id = grantee.clone();
        share.capabilities = normalize_capabilities(kind, share.capabilities)?;
        if share.capabilities.is_empty() {
            return Err(bv_error_string!("share must grant at least one capability (read, list, update, delete)"));
        }
        if share.granted_at.is_empty() {
            share.granted_at = Utc::now().to_rfc3339();
        }

        let target_hash = Self::target_hash(kind, &canonical);
        let primary_key = Self::primary_key(&target_hash, &grantee);
        let value = serde_json::to_vec(&share)?;
        self.primary_view.put(&StorageEntry { key: primary_key, value }).await?;

        let pointer = ShareByGranteePointer {
            target_kind: share.target_kind.clone(),
            target_path: canonical.clone(),
            grantee_kind: share.grantee_kind.clone(),
        };
        let p_key = Self::by_grantee_key(grantee_kind, &grantee, &target_hash);
        let p_value = serde_json::to_vec(&pointer)?;
        self.by_grantee_view.put(&StorageEntry { key: p_key, value: p_value }).await?;

        // Audit: append a history row for the grant. History failures
        // must not fail the write — the admin audit page is a
        // convenience, not a block on share operations.
        let hist = ShareHistoryEntry {
            ts: Utc::now().to_rfc3339(),
            actor_entity_id: share.granted_by_entity_id.clone(),
            op: op.to_string(),
            target_kind: share.target_kind.clone(),
            target_path: share.target_path.clone(),
            grantee_kind: share.grantee_kind.clone(),
            grantee_entity_id: share.grantee_entity_id.clone(),
            capabilities: share.capabilities.clone(),
            expires_at: share.expires_at.clone(),
        };
        let _ = self.append_history(hist).await;

        Ok(share)
    }

    pub async fn get_share(
        &self,
        kind: ShareTargetKind,
        target_path: &str,
        grantee: &str,
    ) -> Result<Option<SecretShare>, RvError> {
        let Some(canonical) = Self::canonicalize(kind, target_path) else {
            return Ok(None);
        };
        let grantee = grantee.trim();
        if grantee.is_empty() {
            return Ok(None);
        }
        let target_hash = Self::target_hash(kind, &canonical);
        let key = Self::primary_key(&target_hash, grantee);
        let Some(raw) = self.primary_view.get(&key).await? else {
            return Ok(None);
        };
        let share: SecretShare = serde_json::from_slice(&raw.value)?;
        Ok(Some(share))
    }

    /// Remove a single share. Removes both the primary record and the
    /// by-grantee pointer. Idempotent — missing records are not errors.
    /// Defaults to the legacy entity grantee semantics; use
    /// [`Self::delete_share_with_kind`] for group grantees.
    pub async fn delete_share(&self, kind: ShareTargetKind, target_path: &str, grantee: &str) -> Result<(), RvError> {
        self.delete_share_audited(kind, target_path, grantee, "", "revoke").await
    }

    /// Group-grantee–aware variant of [`Self::delete_share`].
    pub async fn delete_share_with_kind(
        &self,
        kind: ShareTargetKind,
        target_path: &str,
        grantee_kind: ShareGranteeKind,
        grantee: &str,
    ) -> Result<(), RvError> {
        self.delete_share_with_kind_audited(kind, target_path, grantee_kind, grantee, "", "revoke").await
    }

    /// Same as `delete_share` but carries an actor `entity_id` (for
    /// audit logging) and lets the caller tag the event op — used by
    /// `cascade_delete_target` to distinguish explicit revokes from
    /// automatic cascade-revokes triggered by target deletion.
    /// Defaults to Entity grantee kind.
    pub async fn delete_share_audited(
        &self,
        kind: ShareTargetKind,
        target_path: &str,
        grantee: &str,
        actor_entity_id: &str,
        op: &str,
    ) -> Result<(), RvError> {
        self.delete_share_with_kind_audited(kind, target_path, ShareGranteeKind::Entity, grantee, actor_entity_id, op)
            .await
    }

    pub async fn delete_share_with_kind_audited(
        &self,
        kind: ShareTargetKind,
        target_path: &str,
        grantee_kind: ShareGranteeKind,
        grantee: &str,
        actor_entity_id: &str,
        op: &str,
    ) -> Result<(), RvError> {
        let Some(canonical) = Self::canonicalize(kind, target_path) else {
            return Ok(());
        };
        let grantee = grantee.trim();
        if grantee.is_empty() {
            return Ok(());
        }
        let target_hash = Self::target_hash(kind, &canonical);

        // Snapshot the share before deletion so the audit row can
        // record which capabilities were revoked. A missing record
        // (already deleted) is not an error — we still drop the
        // by-grantee pointer and omit the audit entry.
        let pk = Self::primary_key(&target_hash, grantee);
        let prior: Option<SecretShare> = match self.primary_view.get(&pk).await? {
            Some(raw) => serde_json::from_slice(&raw.value).ok(),
            None => None,
        };

        self.primary_view.delete(&pk).await?;
        let bg = Self::by_grantee_key(grantee_kind, grantee, &target_hash);
        self.by_grantee_view.delete(&bg).await?;

        if let Some(prior) = prior {
            let hist = ShareHistoryEntry {
                ts: Utc::now().to_rfc3339(),
                actor_entity_id: actor_entity_id.to_string(),
                op: op.to_string(),
                target_kind: prior.target_kind,
                target_path: prior.target_path,
                grantee_kind: prior.grantee_kind,
                grantee_entity_id: prior.grantee_entity_id,
                capabilities: prior.capabilities,
                expires_at: prior.expires_at,
            };
            let _ = self.append_history(hist).await;
        }
        Ok(())
    }

    /// Return every share on `target`, newest first (by `granted_at`).
    /// Expired entries are still returned — callers decide whether to
    /// hide them. The evaluator skips expired shares at allow time.
    pub async fn list_shares_for_target(
        &self,
        kind: ShareTargetKind,
        target_path: &str,
    ) -> Result<Vec<SecretShare>, RvError> {
        let Some(canonical) = Self::canonicalize(kind, target_path) else {
            return Ok(Vec::new());
        };
        let target_hash = Self::target_hash(kind, &canonical);
        let prefix = format!("{target_hash}/");
        let keys = self.primary_view.list(&prefix).await?;
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            let full = format!("{prefix}{k}");
            if let Some(raw) = self.primary_view.get(&full).await? {
                if let Ok(share) = serde_json::from_slice::<SecretShare>(&raw.value) {
                    out.push(share);
                }
            }
        }
        out.sort_by(|a, b| b.granted_at.cmp(&a.granted_at));
        Ok(out)
    }

    /// Re-key every share on `old_path` (of `kind`) so it now targets
    /// `new_path`, preserving the grantee, capabilities, expiry, and
    /// grant metadata. Used when a share target is renamed — e.g. a
    /// resource rename, where the resource name is baked into the
    /// `target_hash` and every share record must be rewritten under the
    /// new hash.
    ///
    /// Unlike a `set_share` + `delete_share` pair (which would log a
    /// grant then a revoke), this emits a single `"rename"` history row
    /// per share so the audit trail reflects a move rather than a loss
    /// and re-grant of access. Returns the number of shares moved.
    ///
    /// Idempotent-ish: a `new_path` that canonicalizes to `old_path` is a
    /// no-op. An invalid `new_path` is a hard error (the caller must not
    /// silently drop shares).
    pub async fn rename_target(
        &self,
        kind: ShareTargetKind,
        old_path: &str,
        new_path: &str,
        actor_entity_id: &str,
    ) -> Result<usize, RvError> {
        let Some(old_canonical) = Self::canonicalize(kind, old_path) else {
            return Ok(0);
        };
        let new_canonical =
            Self::canonicalize(kind, new_path).ok_or_else(|| bv_error_string!("invalid new share target_path"))?;
        if old_canonical == new_canonical {
            return Ok(0);
        }

        let old_hash = Self::target_hash(kind, &old_canonical);
        let new_hash = Self::target_hash(kind, &new_canonical);
        // A lock is the item's, so it moves with it (T591); written before
        // the old one is removed, like the shares below.
        if let Some(mut lock) = self.get_lock(kind, &old_canonical).await? {
            lock.target_path = new_canonical.clone();
            self.lock_view.put(&StorageEntry { key: new_hash.clone(), value: serde_json::to_vec(&lock)? }).await?;
            self.lock_view.delete(&old_hash).await?;
        }
        let shares = self.list_shares_for_target(kind, &old_canonical).await?;
        let mut moved = 0usize;

        for share in shares {
            let grantee_kind = ShareGranteeKind::parse(&share.grantee_kind).unwrap_or(ShareGranteeKind::Entity);
            let grantee = share.grantee_entity_id.clone();

            // Write the record + by-grantee pointer under the new target
            // hash. Keep all other fields (grantee, caps, expiry, grant
            // provenance) untouched.
            let mut moved_share = share.clone();
            moved_share.target_path = new_canonical.clone();
            let new_primary_key = Self::primary_key(&new_hash, &grantee);
            self.primary_view
                .put(&StorageEntry { key: new_primary_key, value: serde_json::to_vec(&moved_share)? })
                .await?;

            let pointer = ShareByGranteePointer {
                target_kind: moved_share.target_kind.clone(),
                target_path: new_canonical.clone(),
                grantee_kind: moved_share.grantee_kind.clone(),
            };
            let new_ptr_key = Self::by_grantee_key(grantee_kind, &grantee, &new_hash);
            self.by_grantee_view.put(&StorageEntry { key: new_ptr_key, value: serde_json::to_vec(&pointer)? }).await?;

            // Remove the old primary + pointer only after the new pair is
            // durably written, so a mid-loop failure leaves a resolvable
            // duplicate rather than an orphaned grantee.
            let old_primary_key = Self::primary_key(&old_hash, &grantee);
            self.primary_view.delete(&old_primary_key).await?;
            let old_ptr_key = Self::by_grantee_key(grantee_kind, &grantee, &old_hash);
            self.by_grantee_view.delete(&old_ptr_key).await?;

            let hist = ShareHistoryEntry {
                ts: Utc::now().to_rfc3339(),
                actor_entity_id: actor_entity_id.to_string(),
                op: "rename".to_string(),
                target_kind: moved_share.target_kind.clone(),
                target_path: new_canonical.clone(),
                grantee_kind: moved_share.grantee_kind.clone(),
                grantee_entity_id: grantee,
                capabilities: moved_share.capabilities.clone(),
                expires_at: moved_share.expires_at.clone(),
            };
            let _ = self.append_history(hist).await;
            moved += 1;
        }

        Ok(moved)
    }

    /// Write `shares` (another target's records) under `new_path`, keeping
    /// grantee, capabilities, expiry and grant provenance; history op `copy`.
    /// Migration support only (the T499 datafix). Returns how many it wrote.
    pub(crate) async fn copy_shares_to(
        &self,
        kind: ShareTargetKind,
        shares: &[SecretShare],
        new_path: &str,
        actor_entity_id: &str,
    ) -> Result<usize, RvError> {
        let new_canonical =
            Self::canonicalize(kind, new_path).ok_or_else(|| bv_error_string!("invalid new share target_path"))?;
        let new_hash = Self::target_hash(kind, &new_canonical);
        for share in shares {
            let grantee_kind = ShareGranteeKind::parse(&share.grantee_kind).unwrap_or(ShareGranteeKind::Entity);
            let grantee = share.grantee_entity_id.clone();
            let mut copied = share.clone();
            copied.target_path = new_canonical.clone();
            let key = Self::primary_key(&new_hash, &grantee);
            self.primary_view.put(&StorageEntry { key, value: serde_json::to_vec(&copied)? }).await?;
            let pointer = ShareByGranteePointer {
                target_kind: copied.target_kind.clone(),
                target_path: new_canonical.clone(),
                grantee_kind: copied.grantee_kind.clone(),
            };
            let key = Self::by_grantee_key(grantee_kind, &grantee, &new_hash);
            self.by_grantee_view.put(&StorageEntry { key, value: serde_json::to_vec(&pointer)? }).await?;
            let hist = ShareHistoryEntry {
                ts: Utc::now().to_rfc3339(),
                actor_entity_id: actor_entity_id.to_string(),
                op: SHARE_OP_COPY.to_string(),
                target_kind: copied.target_kind.clone(),
                target_path: new_canonical.clone(),
                grantee_kind: copied.grantee_kind.clone(),
                grantee_entity_id: grantee,
                capabilities: copied.capabilities.clone(),
                expires_at: copied.expires_at.clone(),
            };
            let _ = self.append_history(hist).await;
        }
        Ok(shares.len())
    }

    /// Every distinct canonical target path of `kind` that currently has at
    /// least one share.
    ///
    /// Migration support only — see `identity::ns_scope_migrate`. Walks the
    /// primary view (`<target_hash>/<grantee>`), decodes each `target_hash`
    /// back to `<kind>|<canonical>`, and keeps the ones matching `kind`.
    /// Undecodable or foreign-kind hashes are skipped rather than failing the
    /// walk, so one corrupt key cannot block a migration pass.
    pub async fn list_target_canonicals(&self, kind: ShareTargetKind) -> Result<Vec<String>, RvError> {
        let want = format!("{}|", kind.as_str());
        let mut out: Vec<String> = Vec::new();
        for key in self.primary_view.list("").await? {
            let hash = key.trim_end_matches('/');
            if hash.is_empty() {
                continue;
            }
            let Ok(raw) = URL_SAFE_NO_PAD.decode(hash.as_bytes()) else {
                continue;
            };
            let Ok(decoded) = String::from_utf8(raw) else {
                continue;
            };
            let Some(canonical) = decoded.strip_prefix(&want) else {
                continue;
            };
            if !canonical.is_empty() && !out.iter().any(|c| c == canonical) {
                out.push(canonical.to_string());
            }
        }
        Ok(out)
    }

    /// Return every target shared with `grantee` (entity grantee). The
    /// pointer carries the kind+path; caller can load the full record
    /// via `get_share`.
    pub async fn list_shares_for_grantee(&self, grantee: &str) -> Result<Vec<ShareByGranteePointer>, RvError> {
        self.list_shares_for_grantee_kinded(ShareGranteeKind::Entity, grantee).await
    }

    /// Grantee-kind-aware variant. Use this when listing shares
    /// targeting an identity group (`group_user` / `group_app`).
    pub async fn list_shares_for_grantee_kinded(
        &self,
        grantee_kind: ShareGranteeKind,
        grantee: &str,
    ) -> Result<Vec<ShareByGranteePointer>, RvError> {
        let grantee = grantee.trim();
        if grantee.is_empty() {
            return Ok(Vec::new());
        }
        let grantee = if grantee_kind.is_group() { grantee.to_lowercase() } else { grantee.to_string() };
        let prefix = format!("{}{grantee}/", Self::by_grantee_prefix(grantee_kind));
        let keys = self.by_grantee_view.list(&prefix).await?;
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            let full = format!("{prefix}{k}");
            if let Some(raw) = self.by_grantee_view.get(&full).await? {
                if let Ok(mut ptr) = serde_json::from_slice::<ShareByGranteePointer>(&raw.value) {
                    // Older pointers (pre-group-grantee) have an empty
                    // grantee_kind. Default to the kind we just walked,
                    // which for an entity-prefix walk is "entity".
                    if ptr.grantee_kind.is_empty() {
                        ptr.grantee_kind = grantee_kind.as_str().to_string();
                    }
                    out.push(ptr);
                }
            }
        }
        Ok(out)
    }

    /// Capabilities the grantee has on the target via any non-expired
    /// share. Used by the ACL evaluator to answer the `shared` scope
    /// check in a single lookup. Empty when nothing matches.
    pub async fn shared_capabilities(
        &self,
        kind: ShareTargetKind,
        target_path: &str,
        grantee: &str,
    ) -> Result<Vec<String>, RvError> {
        let Some(share) = self.get_share(kind, target_path, grantee).await? else {
            return Ok(Vec::new());
        };
        if share.is_expired() {
            return Ok(Vec::new());
        }
        Ok(share.capabilities.clone())
    }

    /// Whether `grantee` holds a live share on a target of `kind` under
    /// `prefix` — a canonical folder path with a trailing `/`
    /// (`"dti/esi/secret/trend/"`). Walks the caller's own by-grantee
    /// index, so the cost is their share count, not the vault's size;
    /// candidates are re-checked through `shared_capabilities` so an
    /// expired share never counts.
    pub async fn has_share_under(&self, kind: ShareTargetKind, prefix: &str, grantee: &str) -> Result<bool, RvError> {
        if prefix.is_empty() || grantee.trim().is_empty() {
            return Ok(false);
        }
        let want_kind = kind.as_str();
        for ptr in self.list_shares_for_grantee(grantee).await? {
            if ptr.target_kind != want_kind || !ptr.target_path.starts_with(prefix) {
                continue;
            }
            if !self.shared_capabilities(kind, &ptr.target_path, grantee).await?.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Drop every share on `target`. Called from `PolicyStore::post_route`
    /// on successful delete of a KV secret or a resource so dangling
    /// share rows do not outlive the target. Failures are logged by
    /// the caller; returning `Err` does not block the delete.
    pub async fn cascade_delete_target(&self, kind: ShareTargetKind, target_path: &str) -> Result<usize, RvError> {
        self.cascade_delete_target_audited(kind, target_path, "").await
    }

    /// Same as `cascade_delete_target` but carries the actor
    /// `entity_id` of the caller whose delete triggered the cascade.
    /// Each removed share is recorded as a `cascade-revoke` event in
    /// the audit trail.
    pub async fn cascade_delete_target_audited(
        &self,
        kind: ShareTargetKind,
        target_path: &str,
        actor_entity_id: &str,
    ) -> Result<usize, RvError> {
        // The item is gone, so is its lock (T591): a new item of the same
        // name must not inherit it. Recorded like the revokes below.
        if Self::canonicalize(kind, target_path).is_some() {
            self.clear_lock(kind, target_path, actor_entity_id).await?;
        }
        let shares = self.list_shares_for_target(kind, target_path).await?;
        let count = shares.len();
        for s in shares {
            // Use the share's recorded grantee_kind so we tear down
            // the right by-grantee pointer prefix; legacy rows with no
            // grantee_kind fall back to Entity, matching the pre-group
            // schema.
            let gk = ShareGranteeKind::parse(&s.grantee_kind).unwrap_or(ShareGranteeKind::Entity);
            self.delete_share_with_kind_audited(
                kind,
                &s.target_path,
                gk,
                &s.grantee_entity_id,
                actor_entity_id,
                "cascade-revoke",
            )
            .await?;
        }
        Ok(count)
    }

    /// The lock on `(kind, target_path)`, if any (T591). A record that does not
    /// parse or has another version is an error, never "unlocked".
    pub async fn get_lock(&self, kind: ShareTargetKind, target_path: &str) -> Result<Option<SharingLock>, RvError> {
        let Some(canonical) = Self::canonicalize(kind, target_path) else {
            return Err(bv_error_string!("invalid share target_path"));
        };
        let key = Self::target_hash(kind, &canonical);
        let Some(entry) = self.lock_view.get(&key).await? else {
            return Ok(None);
        };
        let lock: SharingLock = serde_json::from_slice(&entry.value)
            .map_err(|e| bv_error_string!(format!("the sharing lock of {canonical} is malformed ({e})")))?;
        if lock.v != SHARING_LOCK_VERSION {
            return Err(bv_error_string!(format!(
                "the sharing lock of {canonical} has version {} and this build reads version {SHARING_LOCK_VERSION}",
                lock.v
            )));
        }
        Ok(Some(lock))
    }

    /// Lock sharing on `(kind, target_path)` (idempotent: a new reason or
    /// actor replaces the old), recorded in the history as `lock`.
    pub async fn set_lock(
        &self,
        kind: ShareTargetKind,
        target_path: &str,
        actor_entity_id: &str,
        reason: &str,
    ) -> Result<SharingLock, RvError> {
        let canonical =
            Self::canonicalize(kind, target_path).ok_or_else(|| bv_error_string!("invalid share target_path"))?;
        let lock = SharingLock {
            v: SHARING_LOCK_VERSION,
            target_kind: kind.as_str().to_string(),
            target_path: canonical.clone(),
            locked_by: actor_entity_id.to_string(),
            locked_at: Utc::now().to_rfc3339(),
            reason: reason.to_string(),
        };
        let key = Self::target_hash(kind, &canonical);
        self.lock_view.put(&StorageEntry { key, value: serde_json::to_vec(&lock)? }).await?;
        self.record(SHARE_OP_LOCK, kind.as_str(), &canonical, actor_entity_id).await;
        Ok(lock)
    }

    /// Unlock `(kind, target_path)`; `false` when it was not locked. Recorded
    /// as `unlock` when it was.
    pub async fn clear_lock(
        &self,
        kind: ShareTargetKind,
        target_path: &str,
        actor_entity_id: &str,
    ) -> Result<bool, RvError> {
        let canonical =
            Self::canonicalize(kind, target_path).ok_or_else(|| bv_error_string!("invalid share target_path"))?;
        let key = Self::target_hash(kind, &canonical);
        if self.lock_view.get(&key).await?.is_none() {
            return Ok(false);
        }
        self.lock_view.delete(&key).await?;
        self.record(SHARE_OP_UNLOCK, kind.as_str(), &canonical, actor_entity_id).await;
        Ok(true)
    }

    /// One history row with no grantee: a lock change or a sharing-rule change
    /// (`target_kind` `sharing-rule`, `target_path` `<ns>/<name>`). A history
    /// failure does not fail the change (as for grants), but is logged.
    pub async fn record(&self, op: &str, target_kind: &str, target_path: &str, actor_entity_id: &str) {
        let hist = ShareHistoryEntry {
            ts: Utc::now().to_rfc3339(),
            actor_entity_id: actor_entity_id.to_string(),
            op: op.to_string(),
            target_kind: target_kind.to_string(),
            target_path: target_path.to_string(),
            ..Default::default()
        };
        if let Err(e) = self.append_history(hist).await {
            log::warn!("share history: the {op} of {target_kind} {target_path} was not recorded: {e}");
        }
    }

    /// Append an audit entry to the share-history sub-view. Keyed by
    /// `<20-digit-nanos>` (from `hist_seq`) so `list_all_history`
    /// returns rows in chronological order with a plain sort.
    pub async fn append_history(&self, entry: ShareHistoryEntry) -> Result<(), RvError> {
        let key = hist_seq();
        let value = serde_json::to_vec(&entry)?;
        self.history_view.put(&StorageEntry { key, value }).await
    }

    /// Full share audit trail, newest-first. Consumed by the admin
    /// audit aggregator in the system backend.
    pub async fn list_all_history(&self) -> Result<Vec<ShareHistoryEntry>, RvError> {
        Ok(Self::decode(self.history_view.get_entries("").await?))
    }

    /// Share audit trail from `since_key` onward (inclusive), newest-first.
    ///
    /// Keys are the bare zero-padded nanoseconds of [`hist_seq`], so a time
    /// bound is a key bound: the scan reads only the recent tail instead of
    /// the whole trail.
    pub async fn list_history_since(&self, since_key: &str) -> Result<Vec<ShareHistoryEntry>, RvError> {
        Ok(Self::decode(self.history_view.get_entries_since("", since_key).await?))
    }

    /// Sort newest-first (keys are monotonic nanoseconds) and decode,
    /// skipping rows that fail to parse.
    fn decode(mut entries: Vec<StorageEntry>) -> Vec<ShareHistoryEntry> {
        entries.sort_by(|a, b| b.key.cmp(&a.key));
        entries.into_iter().filter_map(|e| serde_json::from_slice::<ShareHistoryEntry>(&e.value).ok()).collect()
    }
}

/// Monotonic-ish 20-digit zero-padded nanoseconds since UNIX epoch,
/// used as history keys so `get_keys` + sort yields chronological
/// order. Mirrors the helper in other history stores.
fn hist_seq() -> String {
    let n = Utc::now().timestamp_nanos_opt().unwrap_or_else(|| Utc::now().timestamp_millis() * 1_000_000);
    format!("{:020}", n.max(0) as u128)
}

/// Pointer record written under `sys/sharing/by-grantee/<grantee>/<target_hash>`.
/// Carries just enough to reload the primary record; kept separate from
/// `SecretShare` so listing "what is shared with me?" is a single
/// prefix scan without deserializing every full share.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ShareByGranteePointer {
    pub target_kind: String,
    pub target_path: String,
    /// Mirrors `SecretShare.grantee_kind`. Defaults to `"entity"` via
    /// `serde(default)` semantics on the empty string so legacy pointers
    /// written before group grantees existed still deserialize cleanly.
    #[serde(default)]
    pub grantee_kind: String,
}

/// Normalize a capabilities list: trim each entry, lowercase, drop
/// empties, dedup, reject anything outside the allowed subset. Order
/// is preserved on the first occurrence.
///
/// `connect` is the one entry with no matching `Operation`: it authorizes
/// opening a session against a resource's credential, which the connect
/// gates probe as a capability (`PolicyStore::may_connect_target`) rather
/// than as a request op. It has to be grantable here, or a connect-only
/// share is unexpressible and every grantee needs `read` — handing them the
/// credential itself to let them use it. Until this landed the entry was
/// silently dropped by the filter below, for API and CLI callers as much as
/// for the GUI.
///
/// The eleven `sql_*` names (features/sql-browser.md §3.3) are probed the same
/// way, and only mean something on a database: they are accepted for
/// `resource` and `asset-group` targets and refused, with an error naming the
/// entry, on any other kind — never dropped silently, which would turn a
/// mistaken grant into a share that quietly grants less than it says.
pub(crate) fn normalize_capabilities(kind: ShareTargetKind, caps: Vec<String>) -> Result<Vec<String>, RvError> {
    const ALLOWED: &[&str] = &["read", "list", "update", "delete", "create", "connect"];
    let sql_target = matches!(kind, ShareTargetKind::Resource | ShareTargetKind::AssetGroup);
    let mut out: Vec<String> = Vec::new();
    for c in caps {
        let c = c.trim().to_lowercase();
        if c.is_empty() {
            continue;
        }
        if crate::kernel_api::policy::SqlCapability::parse(&c).is_some() {
            if !sql_target {
                return Err(crate::bv_error_response_status!(
                    400,
                    "share capability {c} can only be granted on resource and asset-group targets, not on a {} target",
                    kind.as_str()
                ));
            }
        } else if !ALLOWED.contains(&c.as_str()) {
            continue;
        }
        if !out.iter().any(|x| x == &c) {
            out.push(c);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod normalize_capability_tests {
    use super::{normalize_capabilities, SecretShare, ShareTargetKind};
    use crate::kernel_api::policy::SqlCapability;
    use bv_policy_core::ShareCap;

    fn norm(caps: &[&str]) -> Vec<String> {
        normalize_capabilities(ShareTargetKind::Resource, caps.iter().map(|s| s.to_string()).collect()).unwrap()
    }

    fn norm_on(kind: ShareTargetKind, caps: &[&str]) -> Result<Vec<String>, crate::errors::RvError> {
        normalize_capabilities(kind, caps.iter().map(|s| s.to_string()).collect())
    }

    /// T611: no share record carries `share` or `share-external`, so a
    /// `shared`-scoped rule can never pass either sharing capability on.
    #[test]
    fn sharing_capabilities_are_never_recorded_on_a_share() {
        for kind in [ShareTargetKind::KvSecret, ShareTargetKind::Resource, ShareTargetKind::File] {
            assert_eq!(norm_on(kind, &["read", "share-external", "share", "SHARE-EXTERNAL"]).unwrap(), vec!["read"]);
        }
    }

    /// Every SQL capability is grantable on a resource and on an asset group,
    /// case-folded and deduplicated like the rest of the vocabulary.
    #[test]
    fn sql_capabilities_are_grantable_on_resources_and_asset_groups() {
        let all: Vec<&str> = SqlCapability::ALL.iter().map(|c| c.as_str()).collect();
        for kind in [ShareTargetKind::Resource, ShareTargetKind::AssetGroup] {
            let got = norm_on(kind, &all).unwrap();
            assert_eq!(got, all.iter().map(|s| s.to_string()).collect::<Vec<_>>(), "{kind:?}");
        }
        assert_eq!(norm(&["SQL_SELECT", " sql_select ", "connect"]), vec!["sql_select", "connect"]);
    }

    /// The share store's SQL vocabulary (the kernel contract's names) is
    /// exactly the verified core's: every name maps onto one `ShareCap` and
    /// back, so the scope gate sees each SQL share entry the store accepts.
    #[test]
    fn sql_share_names_are_the_share_cap_sql_names() {
        let all: Vec<&str> = SqlCapability::ALL.iter().map(|c| c.as_str()).collect();
        let caps = ShareCap::from_names(&all).expect("every SQL share name is a ShareCap");
        assert_eq!(ShareCap::to_names(&caps), all);
        let plain = ShareCap::from_names(&["read", "list", "update", "delete"]).unwrap();
        assert!(caps.iter().all(|c| !plain.contains(c)));
    }

    /// On a KV secret or a file a SQL capability is refused with an error that
    /// names it — the share is not written with the entry quietly removed.
    #[test]
    fn sql_capabilities_are_refused_on_other_target_kinds() {
        for kind in [ShareTargetKind::KvSecret, ShareTargetKind::File] {
            for caps in [&["sql_select"][..], &["read", "sql_drop"][..]] {
                let err = norm_on(kind, caps).unwrap_err().to_string();
                assert!(err.contains("can only be granted on resource and asset-group targets"), "{kind:?}: {err}");
                assert!(err.contains(kind.as_str()), "{kind:?}: {err}");
            }
            // The ordinary vocabulary is unchanged there.
            assert_eq!(norm_on(kind, &["read", "list"]).unwrap(), vec!["read", "list"]);
        }
    }

    /// `connect` must survive normalization. It used to be silently dropped,
    /// which made a connect-only share unexpressible through every entry
    /// point — GUI, API and CLI alike — and forced grantors to hand out
    /// `read` (the credential itself) just to let someone open a session.
    #[test]
    fn connect_is_grantable() {
        assert_eq!(norm(&["connect"]), vec!["connect".to_string()]);
        assert_eq!(norm(&["read", "connect"]), vec!["read".to_string(), "connect".to_string()]);
        assert_eq!(norm(&["CONNECT", " connect "]), vec!["connect".to_string()]);
    }

    /// The filter still rejects anything outside the vocabulary — `connect`
    /// widened the set, it did not remove the guard.
    #[test]
    fn unknown_capabilities_are_still_dropped() {
        assert!(norm(&["root"]).is_empty());
        assert!(norm(&["sudo"]).is_empty());
        assert!(norm(&["conect"]).is_empty());
        assert_eq!(norm(&["read", "deny"]), vec!["read".to_string()]);
    }

    /// T124 widened `ShareCap` from four entries to fifteen. A share record
    /// as the store has always written it (the original schema: no
    /// `grantee_kind`, no `expires_at`) must still read back, normalize and
    /// map onto the four pre-T124 variants, in order, and back to the same
    /// names.
    #[test]
    fn pre_t124_share_record_maps_onto_share_cap_unchanged() {
        let stored = br#"{"target_kind":"resource","target_path":"db-1","grantee_entity_id":"e-2","granted_by_entity_id":"e-1","capabilities":["read","list","update","delete"],"granted_at":"2026-01-01T00:00:00Z"}"#;
        let share: SecretShare = serde_json::from_slice(stored).expect("a pre-T124 share record parses");
        assert_eq!(
            normalize_capabilities(ShareTargetKind::Resource, share.capabilities.clone()).unwrap(),
            share.capabilities
        );
        let names: Vec<&str> = share.capabilities.iter().map(String::as_str).collect();
        let caps = ShareCap::from_names(&names).expect("every pre-T124 share name is a ShareCap");
        assert_eq!(caps, [ShareCap::Read, ShareCap::List, ShareCap::Update, ShareCap::Delete]);
        assert_eq!(ShareCap::to_names(&caps), names);
    }
}

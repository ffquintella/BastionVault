//! Persisted records and the limits a grant is held to.
//!
//! Every record carries `version` from its first release and is read through
//! [`decode_versioned`], which refuses a version this build does not know
//! rather than guessing at its shape (read-old/write-new: a version 2 adds a
//! migration arm there; this build fails closed on it).

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{bv_error_response_status, bv_error_string, errors::RvError};

/// The record version this build writes for everything but a dynamic grant,
/// an offline grant and a viewer that accepts offline grants.
pub const RECORD_VERSION: u32 = 1;
/// A dynamic grant (T613): its item names a dynamic-secrets role and it
/// records the leases minted for it. A build older than T613 refuses it
/// rather than read it as a static share; a static grant stays version 1.
pub const GRANT_RECORD_VERSION_DYNAMIC: u32 = 2;
/// An offline grant (T615): its secret left the vault sealed inside the
/// token and the viewer alone counts its uses. A build older than T615
/// refuses it rather than read it as an online grant it could redeem.
pub const GRANT_RECORD_VERSION_OFFLINE: u32 = 3;
/// A viewer that accepts offline grants (T615). A build older than T615
/// refuses the record rather than rewrite it without the opt-in.
pub const VIEWER_RECORD_VERSION_OFFLINE: u32 = 2;

/// The largest offline payload, as CBOR inside the token. It keeps the token
/// usable as a link (the fragment) and well under `token::MAX_TOKEN_BYTES`.
pub const MAX_OFFLINE_PAYLOAD_BYTES: usize = 16 * 1024;

// Storage keys under the mount's barrier-encrypted view.
pub const VIEWER_PREFIX: &str = "viewer/";
pub const GRANT_PREFIX: &str = "grant/";
pub const SIGNING_KEY: &str = "signing-key";
pub const REVOCATION_PREFIX: &str = "revocation/";
pub const REPLAY_PREFIX: &str = "replay/";

/// Uses per grant: 1 to 100, default 1 (features/third-party-sharing.md).
pub const MIN_USES: u32 = 1;
pub const MAX_USES: u32 = 100;
pub const DEFAULT_USES: u32 = 1;

/// Lifetime per grant: up to 30 days, default 1 day. The floor keeps a typo
/// (`ttl=10`) from minting a grant that dies before anyone can open it.
pub const MIN_TTL_SECS: u64 = 60;
pub const MAX_TTL_SECS: u64 = 30 * 86_400;
pub const DEFAULT_TTL_SECS: u64 = 86_400;

/// Vault-side failure budget, PIN and claim-code failures together: the
/// tenth locks the grant for good. It survives a wiped viewer disk.
pub const MAX_FAILURES: u32 = 10;

pub const MAX_LABEL_LEN: usize = 128;
pub const MIN_CLAIM_CODE_LEN: usize = 6;
pub const MAX_CLAIM_CODE_LEN: usize = 128;

/// How far a viewer request's `issued_at` may be from the vault's clock.
pub const REQUEST_SKEW_SECS: i64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantKind {
    /// The stored value is revealed.
    Static,
    /// A credential minted per reveal through the dynamic-secrets framework
    /// and revoked when the grant ends (T613).
    Dynamic,
}

impl GrantKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "static" => Some(Self::Static),
            "dynamic" => Some(Self::Dynamic),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Dynamic => "dynamic",
        }
    }
}

/// Who enforces a grant's limits (T615). Online, the default, keeps the
/// vault the authority on uses, failures, revocation and dynamic minting;
/// offline seals the static value inside the token and leaves all of that to
/// the viewer, best effort.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantMode {
    #[default]
    Online,
    Offline,
}

impl GrantMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "online" => Some(Self::Online),
            "offline" => Some(Self::Offline),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Offline => "offline",
        }
    }

    pub fn is_online(&self) -> bool {
        *self == Self::Online
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantState {
    /// Token emitted, not yet opened.
    Issued,
    /// Offline grants only (T615): the secret left the vault inside the
    /// token. The vault never sees the activation, a reveal or a PIN
    /// failure; the grant stays here until it is revoked or expires.
    Released,
    /// The recipient set a PIN (and gave the claim code, when one is set).
    Activated,
    /// At least one reveal done, uses left, not expired.
    Active,
    Exhausted,
    Expired,
    Revoked,
    Locked,
}

impl GrantState {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Exhausted | Self::Expired | Self::Revoked | Self::Locked)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Issued => "issued",
            Self::Released => "released",
            Self::Activated => "activated",
            Self::Active => "active",
            Self::Exhausted => "exhausted",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Locked => "locked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ItemType {
    /// A KV secret (kv or kv-v2 mount), optionally one field and one version.
    Kv,
    /// A dynamic-secrets role, by its `<mount>/creds/<role>` path (T613).
    #[serde(rename = "dynamic_role")]
    DynamicRole,
}

/// What a grant shares: a **reference**, never the value (online mode). The
/// vault reads the item at reveal time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemRef {
    #[serde(rename = "type")]
    pub item_type: ItemType,
    /// The share store's key for the secret, `<router mount><name>`: e.g.
    /// `secret/team/db` for the kv-v2 secret `team/db` on `secret/`. For a
    /// dynamic role, the path its credentials are read at, `<mount>/creds/<role>`.
    pub path: String,
    /// One field of the secret's data; `None` reveals the whole map.
    pub field: Option<String>,
    /// A pinned kv-v2 version; `None` reveals the current version.
    pub version: Option<u64>,
}

/// A registered Share Viewer and its pinned public keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewerRecord {
    pub version: u32,
    pub name: String,
    /// ML-KEM-768 encapsulation key (base64): tokens are encrypted to it.
    pub kem_public_key: String,
    /// ML-DSA-65 verifying key (base64): the viewer signs its requests with it.
    pub dsa_public_key: String,
    /// SHA-256 over both keys, as the viewer printed it and the operator
    /// confirmed it out of band ([`crate::keys::viewer_fingerprint`]).
    pub fingerprint: String,
    /// 1, then +1 per rotation. A grant is refused under any other epoch.
    pub epoch: u32,
    pub disabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
    /// Next sequence number of this viewer's revocation list.
    pub next_revocation_seq: u64,
    /// The vault-side opt-in to offline grants (T615), off by default and
    /// cleared by a key rotation. A record that sets it is version
    /// [`VIEWER_RECORD_VERSION_OFFLINE`]; absent otherwise, so a viewer that
    /// never opted in keeps its version-1 record unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub offline_allowed: bool,
}

impl ViewerRecord {
    /// The version this viewer is written as.
    pub fn record_version(&self) -> u32 {
        if self.offline_allowed {
            VIEWER_RECORD_VERSION_OFFLINE
        } else {
            RECORD_VERSION
        }
    }
}

/// Argon2id parameters and output for a claim code; never the code.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ClaimCodeHash {
    pub alg: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    /// Hex.
    pub salt: String,
    /// Hex.
    pub hash: String,
}

impl std::fmt::Debug for ClaimCodeHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimCodeHash").field("alg", &self.alg).finish_non_exhaustive()
    }
}

/// One share grant. Metadata only: in online mode no payload is stored, and
/// the token is returned once at creation and never kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRecord {
    pub version: u32,
    pub id: String,
    pub viewer: String,
    pub viewer_epoch: u32,
    pub kind: GrantKind,
    pub item: ItemRef,
    pub label: String,
    pub max_uses: u32,
    pub uses: u32,
    pub created_at: i64,
    pub not_after: i64,
    pub state: GrantState,
    /// Vault-side PIN and claim-code failures, as reported by the viewer.
    pub failures: u32,
    /// Hex of the token body's nonce. A viewer request must name it, which
    /// shows the viewer opened this grant's token.
    pub token_nonce: String,
    pub claim_code: Option<ClaimCodeHash>,
    pub acknowledged_static_risk: bool,
    /// Who created it: entity id, else display name, else empty.
    pub created_by: String,
    pub activated_at: Option<i64>,
    pub last_reveal_at: Option<i64>,
    /// When it reached a terminal state.
    pub ended_at: Option<i64>,
    /// Dynamic grants (T613): one entry per credential minted, never the
    /// credential itself. Absent from a static grant's record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leases: Vec<GrantLease>,
    /// A dynamic reveal minting its credential now, outside the engine's
    /// lock. At most one per grant; one older than [`MINT_RESERVATION_SECS`]
    /// is abandoned. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_mint: Option<PendingMint>,
    /// Offline grants (T615) carry their static value in the token and are
    /// counted by the viewer; absent for an online grant, whose record is
    /// unchanged.
    #[serde(default, skip_serializing_if = "GrantMode::is_online")]
    pub mode: GrantMode,
    /// Recorded, and audited, for offline grants only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub acknowledged_offline_risk: bool,
}

/// How long a dynamic reveal's reservation holds off the next reveal. A node
/// that stopped mid-mint leaves one behind; after this it no longer counts.
pub const MINT_RESERVATION_SECS: i64 = 120;

/// A reveal's claim on a dynamic grant while its credential is minted: only
/// the reveal holding `id` may record a credential on the grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingMint {
    pub id: String,
    pub reserved_at: i64,
}

impl PendingMint {
    /// Still holding off other reveals at `now`.
    pub fn is_live(&self, now: i64) -> bool {
        now < self.reserved_at.saturating_add(MINT_RESERVATION_SECS)
    }
}

/// What became of a credential minted for a dynamic grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    /// Issued and not yet ended by this grant.
    Live,
    /// Ended by this grant.
    Revoked,
    /// Already gone when the grant ended it (its own TTL, or an operator).
    Gone,
    /// The revoke failed; the lease manager keeps retrying it
    /// (`sys/leases/revoke-failed`).
    RevokeDeferred,
    /// The revoke could not be handed to the lease manager; the next
    /// grant-ending operation (an operator revoke included) tries again.
    RevokeFailed,
}

impl LeaseState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Revoked => "revoked",
            Self::Gone => "gone",
            Self::RevokeDeferred => "revoke_deferred",
            Self::RevokeFailed => "revoke_failed",
        }
    }

    /// Still this grant's to end.
    pub fn outstanding(self) -> bool {
        matches!(self, Self::Live | Self::RevokeFailed)
    }
}

/// One credential minted for a dynamic grant: its lease, never its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantLease {
    pub lease_id: String,
    /// The reveal that minted it (1-based).
    pub use_number: u32,
    pub issued_at: i64,
    /// When its lease ends on its own; never after the grant's `not_after`.
    pub expires_at: i64,
    pub state: LeaseState,
    pub ended_at: Option<i64>,
    /// Revoke attempts that failed.
    pub failed_attempts: u32,
}

impl GrantRecord {
    /// The version this grant is written as.
    pub fn record_version(&self) -> u32 {
        match (self.mode, self.kind) {
            (GrantMode::Offline, _) => GRANT_RECORD_VERSION_OFFLINE,
            (GrantMode::Online, GrantKind::Static) => RECORD_VERSION,
            (GrantMode::Online, GrantKind::Dynamic) => GRANT_RECORD_VERSION_DYNAMIC,
        }
    }

    pub fn is_offline(&self) -> bool {
        self.mode == GrantMode::Offline
    }

    pub fn has_outstanding_leases(&self) -> bool {
        self.leases.iter().any(|l| l.state.outstanding())
    }

    /// The state as of `now`: a live grant past `not_after` is expired, even
    /// before anything has written that down.
    pub fn effective_state(&self, now: i64) -> GrantState {
        if !self.state.is_terminal() && now >= self.not_after {
            GrantState::Expired
        } else {
            self.state
        }
    }
}

/// The vault's ML-DSA-65 grant-signing key. The seed is the whole private
/// key: wiped on drop, never returned, never logged.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SigningKeyRecord {
    pub version: u32,
    /// Base64 of the 32-byte ML-DSA-65 seed.
    pub seed: String,
    /// Base64 of the verifying key.
    pub public_key: String,
    pub fingerprint: String,
    pub created_at: i64,
}

impl std::fmt::Debug for SigningKeyRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKeyRecord")
            .field("fingerprint", &self.fingerprint)
            .field("seed", &"<redacted>")
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RevocationReason {
    Revoked,
    Locked,
}

impl RevocationReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Locked => "locked",
        }
    }
}

/// One entry of a viewer's revocation list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationEntry {
    pub version: u32,
    pub seq: u64,
    pub grant_id: String,
    pub reason: RevocationReason,
    pub at: i64,
}

/// A viewer request nonce seen inside the clock window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayMarker {
    pub version: u32,
    pub issued_at: i64,
}

/// Decode a stored record, refusing any version but [`RECORD_VERSION`].
pub fn decode_versioned<T: DeserializeOwned>(what: &str, bytes: &[u8]) -> Result<T, RvError> {
    decode_versions(what, bytes, &[RECORD_VERSION])
}

/// Decode a stored grant: version 1, 2 for a dynamic grant (T613) or 3 for an
/// offline grant (T615). The version must agree with the kind and the mode,
/// so none can be read as another, and an offline grant is static only.
pub fn decode_grant(bytes: &[u8]) -> Result<GrantRecord, RvError> {
    let accepted = [RECORD_VERSION, GRANT_RECORD_VERSION_DYNAMIC, GRANT_RECORD_VERSION_OFFLINE];
    let grant: GrantRecord = decode_versions("grant", bytes, &accepted)?;
    // The vault sees no activation, reveal or failure of an offline grant,
    // so it is released until revoked or expired; an online one never is.
    let offline_state_ok = match grant.mode {
        GrantMode::Offline => matches!(grant.state, GrantState::Released | GrantState::Revoked | GrantState::Expired),
        GrantMode::Online => grant.state != GrantState::Released,
    };
    let consistent = grant.version == grant.record_version()
        && !(grant.is_offline() && grant.kind != GrantKind::Static)
        && offline_state_ok;
    if !consistent {
        return Err(bv_error_string!(format!(
            "stored third-party grant record has version {} for a {} {} grant in state {}",
            grant.version,
            grant.mode.as_str(),
            grant.kind.as_str(),
            grant.state.as_str()
        )));
    }
    Ok(grant)
}

/// Decode a stored viewer: version 1, or 2 for one that accepts offline
/// grants (T615). The version must agree with the opt-in.
pub fn decode_viewer(bytes: &[u8]) -> Result<ViewerRecord, RvError> {
    let viewer: ViewerRecord = decode_versions("viewer", bytes, &[RECORD_VERSION, VIEWER_RECORD_VERSION_OFFLINE])?;
    if viewer.version != viewer.record_version() {
        return Err(bv_error_string!(format!(
            "stored third-party viewer record has version {} with offline_allowed={}",
            viewer.version, viewer.offline_allowed
        )));
    }
    Ok(viewer)
}

fn decode_versions<T: DeserializeOwned>(what: &str, bytes: &[u8], accepted: &[u32]) -> Result<T, RvError> {
    #[derive(Deserialize)]
    struct Probe {
        version: Option<u32>,
    }
    // serde's message can quote a field's value, and a record can hold a key
    // seed: report where it broke, never what was there.
    let located = |e: serde_json::Error| format!("{:?} at line {} column {}", e.classify(), e.line(), e.column());
    let probe: Probe = serde_json::from_slice(bytes).map_err(|e| {
        bv_error_string!(format!("stored third-party {what} record is not valid JSON ({})", located(e)))
    })?;
    match probe.version {
        Some(v) if accepted.contains(&v) => {}
        Some(v) => {
            return Err(bv_error_string!(format!(
                "stored third-party {what} record has version {v}; this build reads version(s) {accepted:?}"
            )))
        }
        None => return Err(bv_error_string!(format!("stored third-party {what} record carries no version"))),
    }
    serde_json::from_slice(bytes)
        .map_err(|e| bv_error_string!(format!("stored third-party {what} record is malformed ({})", located(e))))
}

/// Viewer names: what the path pattern accepts, re-checked for callers that
/// do not come through a path.
pub fn valid_viewer_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Grant ids are lowercase hyphenated UUIDs.
pub fn valid_grant_id(id: &str) -> bool {
    id.len() == 36 && uuid::Uuid::parse_str(id).is_ok() && id.bytes().all(|b| !b.is_ascii_uppercase())
}

/// The sender's label: bounded, no control characters, so it cannot break a
/// log line or a rendered message.
pub fn validate_label(label: &str) -> Result<(), RvError> {
    if label.chars().count() > MAX_LABEL_LEN {
        return Err(bv_error_response_status!(400, "label is longer than {} characters", MAX_LABEL_LEN));
    }
    if label.chars().any(char::is_control) {
        return Err(bv_error_response_status!(400, "label must not contain control characters"));
    }
    Ok(())
}

/// `max_uses`: absent is the default; out of range is refused, never clamped.
pub fn validate_uses(requested: Option<i64>) -> Result<u32, RvError> {
    match requested {
        None => Ok(DEFAULT_USES),
        Some(n) if (MIN_USES as i64..=MAX_USES as i64).contains(&n) => Ok(n as u32),
        Some(n) => {
            Err(bv_error_response_status!(400, format!("max_uses must be between {MIN_USES} and {MAX_USES}, got {n}")))
        }
    }
}

/// The lifetime: absent is the default; out of range is refused, never
/// clamped. `rule_cap` is the tightest `max_ttl` of a matching sharing rule.
pub fn validate_ttl(requested: Option<u64>, rule_cap: Option<u64>) -> Result<u64, RvError> {
    let ttl = requested.unwrap_or(DEFAULT_TTL_SECS);
    if !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&ttl) {
        return Err(bv_error_response_status!(
            400,
            format!(
                "ttl must be between {MIN_TTL_SECS} seconds and 30 days ({MAX_TTL_SECS} seconds), got {ttl} seconds"
            )
        ));
    }
    if let Some(cap) = rule_cap {
        if ttl > cap {
            return Err(bv_error_response_status!(
                403,
                format!("a sharing rule caps shares of this secret at {cap} seconds; asked for {ttl}")
            ));
        }
    }
    Ok(ttl)
}

/// Parse a `ttl` field: whole seconds, or a duration such as `24h` or `30d`.
pub fn parse_ttl(raw: &serde_json::Value) -> Result<u64, RvError> {
    let invalid = || bv_error_response_status!(400, "ttl must be whole seconds or a duration such as 24h or 7d");
    match raw {
        serde_json::Value::Number(n) => n.as_u64().ok_or_else(invalid),
        serde_json::Value::String(s) => {
            let s = s.trim();
            if let Ok(secs) = s.parse::<u64>() {
                return Ok(secs);
            }
            humantime::parse_duration(s).map(|d| d.as_secs()).map_err(|_| invalid())
        }
        _ => Err(invalid()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn uses_limits_are_1_to_100_default_1() {
        assert_eq!(validate_uses(None).unwrap(), 1);
        assert_eq!(validate_uses(Some(1)).unwrap(), 1);
        assert_eq!(validate_uses(Some(100)).unwrap(), 100);
        for bad in [0, -1, 101, i64::MAX] {
            assert!(matches!(validate_uses(Some(bad)), Err(RvError::ErrResponseStatus(400, _))), "{bad}");
        }
    }

    #[test]
    fn ttl_limits_are_up_to_30_days_default_1_day() {
        assert_eq!(validate_ttl(None, None).unwrap(), 86_400);
        assert_eq!(validate_ttl(Some(86_400), None).unwrap(), 86_400);
        assert_eq!(validate_ttl(Some(30 * 86_400), None).unwrap(), 30 * 86_400);
        assert_eq!(validate_ttl(Some(60), None).unwrap(), 60);
        for bad in [0, 59, 30 * 86_400 + 1, u64::MAX] {
            assert!(matches!(validate_ttl(Some(bad), None), Err(RvError::ErrResponseStatus(400, _))), "{bad}");
        }
        assert!(matches!(validate_ttl(Some(7201), Some(7200)), Err(RvError::ErrResponseStatus(403, _))));
        assert_eq!(validate_ttl(Some(7200), Some(7200)).unwrap(), 7200);
    }

    #[test]
    fn ttl_parses_seconds_and_durations() {
        assert_eq!(parse_ttl(&serde_json::json!(3600)).unwrap(), 3600);
        assert_eq!(parse_ttl(&serde_json::json!("3600")).unwrap(), 3600);
        assert_eq!(parse_ttl(&serde_json::json!("24h")).unwrap(), 86_400);
        assert_eq!(parse_ttl(&serde_json::json!("30d")).unwrap(), 30 * 86_400);
        assert!(parse_ttl(&serde_json::json!("soon")).is_err());
        assert!(parse_ttl(&serde_json::json!(-5)).is_err());
        assert!(parse_ttl(&serde_json::json!(true)).is_err());
    }

    #[test]
    fn labels_are_bounded_and_single_line() {
        assert!(validate_label("db password for ACME").is_ok());
        assert!(validate_label(&"x".repeat(MAX_LABEL_LEN)).is_ok());
        assert!(validate_label(&"x".repeat(MAX_LABEL_LEN + 1)).is_err());
        assert!(validate_label("two\nlines").is_err());
    }

    #[test]
    fn unknown_or_missing_record_versions_are_refused() {
        let v2 = br#"{"version":2,"seq":1,"grant_id":"g","reason":"revoked","at":1}"#;
        assert!(decode_versioned::<RevocationEntry>("revocation", v2).is_err());
        let none = br#"{"seq":1,"grant_id":"g","reason":"revoked","at":1}"#;
        assert!(decode_versioned::<RevocationEntry>("revocation", none).is_err());
        let v1 = br#"{"version":1,"seq":1,"grant_id":"g","reason":"revoked","at":1}"#;
        assert_eq!(decode_versioned::<RevocationEntry>("revocation", v1).unwrap().seq, 1);
    }

    #[test]
    fn a_live_grant_past_its_expiry_reads_as_expired() {
        let mut g = sample_grant();
        assert_eq!(g.effective_state(g.not_after - 1), GrantState::Issued);
        assert_eq!(g.effective_state(g.not_after), GrantState::Expired);
        g.state = GrantState::Revoked;
        assert_eq!(g.effective_state(g.not_after + 10), GrantState::Revoked);
    }

    #[test]
    fn names_and_ids_are_checked() {
        assert!(valid_viewer_name("dmz-viewer.01"));
        assert!(!valid_viewer_name("-lead"));
        assert!(!valid_viewer_name("a/b"));
        assert!(!valid_viewer_name(&"a".repeat(65)));
        assert!(valid_grant_id("3f2b8c1e-0d4a-4c1b-9e7f-2a6b5c4d3e21"));
        assert!(!valid_grant_id("3F2B8C1E-0D4A-4C1B-9E7F-2A6B5C4D3E21"));
        assert!(!valid_grant_id("not-a-uuid"));
    }

    pub(crate) fn sample_grant() -> GrantRecord {
        GrantRecord {
            version: RECORD_VERSION,
            id: "3f2b8c1e-0d4a-4c1b-9e7f-2a6b5c4d3e21".into(),
            viewer: "dmz".into(),
            viewer_epoch: 1,
            kind: GrantKind::Static,
            item: ItemRef { item_type: ItemType::Kv, path: "secret/team/db".into(), field: None, version: None },
            label: String::new(),
            max_uses: 1,
            uses: 0,
            created_at: 1_000,
            not_after: 1_000 + 86_400,
            state: GrantState::Issued,
            failures: 0,
            token_nonce: "00".repeat(32),
            claim_code: None,
            acknowledged_static_risk: true,
            created_by: String::new(),
            activated_at: None,
            last_reveal_at: None,
            ended_at: None,
            leases: Vec::new(),
            pending_mint: None,
            mode: GrantMode::Online,
            acknowledged_offline_risk: false,
        }
    }

    pub(crate) fn sample_viewer() -> ViewerRecord {
        ViewerRecord {
            version: RECORD_VERSION,
            name: "dmz".into(),
            kem_public_key: "a2Vt".into(),
            dsa_public_key: "ZHNh".into(),
            fingerprint: "ab".repeat(32),
            epoch: 1,
            disabled: false,
            created_at: 1,
            updated_at: 1,
            next_revocation_seq: 1,
            offline_allowed: false,
        }
    }

    fn json_with(value: &impl Serialize, change: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
        let mut v = serde_json::to_value(value).unwrap();
        change(&mut v);
        serde_json::to_vec(&v).unwrap()
    }

    /// Old records still read: a version-1 grant and viewer written before
    /// T615 carry no `mode` and no `offline_allowed`, and are online.
    #[test]
    fn records_written_before_offline_mode_still_read_as_online() {
        let g = sample_grant();
        let bytes = serde_json::to_vec(&g).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(!text.contains("mode") && !text.contains("offline"), "{text}");
        let read = decode_grant(&bytes).unwrap();
        assert_eq!((read.mode, read.version), (GrantMode::Online, 1));
        let v = sample_viewer();
        let bytes = serde_json::to_vec(&v).unwrap();
        assert!(!String::from_utf8(bytes.clone()).unwrap().contains("offline"));
        assert!(!decode_viewer(&bytes).unwrap().offline_allowed);
    }

    /// The version names the mode: an offline grant is version 3, static,
    /// and released (or ended); any disagreement is refused, never guessed.
    #[test]
    fn an_offline_grant_is_version_3_and_nothing_else_reads_as_one() {
        let mut g = sample_grant();
        g.mode = GrantMode::Offline;
        g.state = GrantState::Released;
        g.acknowledged_offline_risk = true;
        g.version = g.record_version();
        assert_eq!(g.version, GRANT_RECORD_VERSION_OFFLINE);
        assert_eq!(decode_grant(&serde_json::to_vec(&g).unwrap()).unwrap(), g);

        let as_v1 = json_with(&g, |v| v["version"] = 1.into());
        assert!(decode_grant(&as_v1).is_err(), "an offline grant labelled version 1");
        let online_v3 = json_with(&sample_grant(), |v| v["version"] = 3.into());
        assert!(decode_grant(&online_v3).is_err(), "an online grant labelled version 3");
        let dynamic = json_with(&g, |v| v["kind"] = "dynamic".into());
        assert!(decode_grant(&dynamic).is_err(), "offline is static only");
        let activated = json_with(&g, |v| v["state"] = "activated".into());
        assert!(decode_grant(&activated).is_err(), "the vault never sees an offline activation");
        let released_online = json_with(&sample_grant(), |v| v["state"] = "released".into());
        assert!(decode_grant(&released_online).is_err());
        let revoked = json_with(&g, |v| v["state"] = "revoked".into());
        assert_eq!(decode_grant(&revoked).unwrap().state, GrantState::Revoked);
        let unknown = json_with(&g, |v| v["mode"] = "sideways".into());
        assert!(decode_grant(&unknown).is_err());
    }

    #[test]
    fn a_viewer_that_accepts_offline_grants_is_version_2_and_only_that() {
        let mut v = sample_viewer();
        v.offline_allowed = true;
        v.version = v.record_version();
        assert_eq!(v.version, VIEWER_RECORD_VERSION_OFFLINE);
        assert!(decode_viewer(&serde_json::to_vec(&v).unwrap()).unwrap().offline_allowed);
        assert!(decode_viewer(&json_with(&v, |j| j["version"] = 1.into())).is_err());
        let not_opted_in_v2 = json_with(&sample_viewer(), |j| j["version"] = 2.into());
        assert!(decode_viewer(&not_opted_in_v2).is_err());
        assert!(decode_viewer(&json_with(&v, |j| j["version"] = 3.into())).is_err());
    }
}

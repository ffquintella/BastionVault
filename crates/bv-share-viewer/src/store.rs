//! The viewer's small authenticated local store: grant id to PIN hash,
//! failure counters and state, plus the vault's revocation list.
//!
//! One file, rewritten whole on every change: written to a temporary file,
//! fsynced, renamed over the old one, and the directory fsynced. The file is
//! `magic | format | generation | length | CBOR body | HMAC-SHA256`, keyed
//! with a random key kept in the encrypted keystore.

// Fail closed: a short, altered or unknown file refuses to load, and before
// every write the file on disk must still be the one this process wrote last
// (same generation, valid MAC), so a copy rolled back under a running viewer
// is caught at the next attempt. A rollback across a restart cannot be seen
// here; the vault's own failure count bounds it. Nothing bounds it for an
// offline grant (T615), whose counts are best effort and documented as such.

use std::{
    collections::BTreeMap,
    fmt, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{lockout::LockoutState, pin::PinHash};

pub const STORE_FILE: &str = "store.bin";
const MAGIC: &[u8; 8] = b"BVSVSTOR";
/// The format before offline grants (T612). Still read; never written.
pub const STORE_FORMAT_V1: u8 = 1;
/// The format this build writes (T615): offline use counters, the offline
/// floor and the clock high-water mark. A build older than T615 refuses it.
pub const STORE_FORMAT_V2: u8 = 2;
const MAC_LEN: usize = 32;
const HEADER_LEN: usize = MAGIC.len() + 1 + 8 + 4;
/// Refuse to read anything larger before parsing it.
pub const MAX_STORE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LocalState {
    /// PIN set and the vault confirmed the activation.
    Active,
    /// Ten failures: permanent.
    Locked,
    /// The vault answered that the grant is over (exhausted, expired,
    /// revoked, locked).
    Gone,
}

/// The uses of an offline grant (T615), which only this viewer counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineUses {
    pub uses: u32,
    /// From the signed token.
    pub max_uses: u32,
}

/// One grant as this viewer knows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantLocal {
    pub state: LocalState,
    pub pin: PinHash,
    /// From the signed token; the record is pruned some time after it.
    pub not_after: i64,
    pub enrolled_at: i64,
    pub lockout: LockoutState,
    /// Hex of the hash of the last wrong PIN: an identical wrong PIN in a row
    /// counts once. As strong as `pin.hash` itself.
    pub last_wrong: Option<String>,
    /// Failures counted here that the vault has not acknowledged yet. A reveal
    /// is refused until they are delivered.
    pub unreported_failures: u32,
    /// Present for an offline grant only: its use counter lives here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline: Option<OfflineUses>,
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreBody {
    pub v: u8,
    /// The store belongs to one viewer identity; another one refuses it.
    pub viewer_id: String,
    pub viewer_epoch: u32,
    pub grants: BTreeMap<String, GrantLocal>,
    /// Grant id to when the vault listed it as revoked or locked.
    pub revoked: BTreeMap<String, i64>,
    /// The last revocation sequence number seen.
    pub revocation_cursor: u64,
    /// Unix seconds of the last successful revocation sync; 0 before one.
    pub last_revocation_sync: i64,
    /// Offline tokens sealed before this store was created are refused: a
    /// deleted or replaced store cannot reset their use counters. 0 in a
    /// store from before T615, which no offline token has reached.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub offline_floor: i64,
    /// The latest clock reading this store has written down. Offline expiry
    /// is checked against it as well, so turning the clock back does not
    /// bring an expired offline token back.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub clock_high_water: i64,
}

impl StoreBody {
    fn empty(viewer_id: &str, viewer_epoch: u32, now: i64) -> Self {
        Self {
            v: STORE_FORMAT_V2,
            viewer_id: viewer_id.to_string(),
            viewer_epoch,
            grants: BTreeMap::new(),
            revoked: BTreeMap::new(),
            revocation_cursor: 0,
            last_revocation_sync: 0,
            offline_floor: now,
            clock_high_water: now,
        }
    }

    /// The time offline checks use: never earlier than a reading already
    /// written down.
    pub fn offline_now(&self, now: i64) -> i64 {
        now.max(self.clock_high_water)
    }

    pub fn observe_clock(&mut self, now: i64) {
        self.clock_high_water = self.clock_high_water.max(now);
    }

    /// Drop what no token can reach any more: a grant past its expiry plus
    /// `grace`, and revocations older than the longest grant lifetime plus
    /// `grace` (a token that old is refused by its own expiry). The clock
    /// reading is kept, so a pruned offline grant cannot come back with the
    /// clock turned back.
    pub fn prune(&mut self, now: i64, max_lifetime: i64, grace: i64) {
        self.observe_clock(now);
        self.grants.retain(|_, g| g.not_after.saturating_add(grace) > now);
        let horizon = now.saturating_sub(max_lifetime.saturating_add(grace));
        self.revoked.retain(|_, at| *at > horizon);
    }

    pub fn unreported_failures(&self) -> u64 {
        self.grants.values().map(|g| u64::from(g.unreported_failures)).sum()
    }
}

#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    /// No store where one is expected.
    Missing,
    /// A store already exists where a new one was to be created.
    Exists,
    /// Shorter or longer than its own header says.
    Truncated,
    /// Not this viewer's store, or altered: the MAC or the body is wrong.
    Tampered,
    UnknownVersion,
    /// Written by another viewer id or key epoch.
    WrongIdentity,
    /// The file on disk is not the one this process wrote last.
    Rollback,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "local store I/O error: {e}"),
            Self::Missing => f.write_str("local store is missing"),
            Self::Exists => f.write_str("a local store already exists"),
            Self::Truncated => f.write_str("local store is truncated or has trailing bytes"),
            Self::Tampered => f.write_str("local store does not authenticate (altered, or not this viewer's)"),
            Self::UnknownVersion => f.write_str("local store has a format version this build does not know"),
            Self::WrongIdentity => f.write_str("local store belongs to another viewer id or key epoch"),
            Self::Rollback => f.write_str("local store on disk is not the one this viewer wrote last"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn mac_of(key: &[u8; 32], bytes: &[u8]) -> [u8; MAC_LEN] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(bytes);
    mac.finalize().into_bytes().into()
}

fn encode_with(key: &[u8; 32], format: u8, generation: u64, body: &StoreBody) -> Result<Vec<u8>, StoreError> {
    let mut cbor = Zeroizing::new(Vec::new());
    ciborium::into_writer(body, &mut *cbor).map_err(|_| StoreError::Tampered)?;
    let len = u32::try_from(cbor.len()).map_err(|_| StoreError::Truncated)?;
    let mut out = Vec::with_capacity(HEADER_LEN + cbor.len() + MAC_LEN);
    out.extend_from_slice(MAGIC);
    out.push(format);
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&cbor);
    let tag = mac_of(key, &out);
    out.extend_from_slice(&tag);
    Ok(out)
}

fn decode(key: &[u8; 32], bytes: &[u8]) -> Result<(u64, StoreBody), StoreError> {
    if bytes.len() < HEADER_LEN + MAC_LEN {
        return Err(StoreError::Truncated);
    }
    let (header, rest) = bytes.split_at(HEADER_LEN);
    let body_len = u32::from_be_bytes(header[17..21].try_into().map_err(|_| StoreError::Truncated)?) as usize;
    if rest.len() != body_len.checked_add(MAC_LEN).ok_or(StoreError::Truncated)? {
        return Err(StoreError::Truncated);
    }
    let (signed, tag) = bytes.split_at(bytes.len() - MAC_LEN);
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(signed);
    mac.verify_slice(tag).map_err(|_| StoreError::Tampered)?;
    if &header[..8] != MAGIC {
        return Err(StoreError::Tampered);
    }
    let format = header[8];
    if format != STORE_FORMAT_V1 && format != STORE_FORMAT_V2 {
        return Err(StoreError::UnknownVersion);
    }
    let generation = u64::from_be_bytes(header[9..17].try_into().map_err(|_| StoreError::Truncated)?);
    let cbor = &signed[HEADER_LEN..];
    let mut cursor = io::Cursor::new(cbor);
    let body: StoreBody = ciborium::from_reader(&mut cursor).map_err(|_| StoreError::Tampered)?;
    if cursor.position() as usize != cbor.len() {
        return Err(StoreError::Tampered);
    }
    // The body names the same format as the header; a version 1 store holds
    // nothing only version 2 can hold.
    let v1_holds_v2 =
        body.offline_floor != 0 || body.clock_high_water != 0 || body.grants.values().any(|g| g.offline.is_some());
    if body.v != format || (format == STORE_FORMAT_V1 && v1_holds_v2) {
        return Err(StoreError::UnknownVersion);
    }
    Ok((generation, body))
}

/// Write `bytes` to `path` so that a crash leaves either the old file or the
/// new one: temporary file, fsync, rename, fsync of the directory.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    {
        if let Some(dir) = path.parent() {
            fs::File::open(dir)?.sync_all()?;
        }
    }
    Ok(())
}

pub(crate) fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, StoreError> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(StoreError::Missing),
        Err(e) => return Err(e.into()),
    };
    if meta.len() > max {
        return Err(StoreError::Truncated);
    }
    Ok(fs::read(path)?)
}

pub struct Store {
    path: PathBuf,
    mac_key: Zeroizing<[u8; 32]>,
    generation: u64,
    body: StoreBody,
}

impl Store {
    /// A new, empty store in `dir`. Refuses to replace an existing one.
    /// `now` is its offline floor: no offline token sealed before it opens.
    pub fn create(
        dir: &Path,
        mac_key: &[u8; 32],
        viewer_id: &str,
        viewer_epoch: u32,
        now: i64,
    ) -> Result<Self, StoreError> {
        let path = dir.join(STORE_FILE);
        if path.exists() {
            return Err(StoreError::Exists);
        }
        let body = StoreBody::empty(viewer_id, viewer_epoch, now);
        let generation = 1;
        write_atomic(&path, &encode_with(mac_key, STORE_FORMAT_V2, generation, &body)?)?;
        Ok(Self { path, mac_key: Zeroizing::new(*mac_key), generation, body })
    }

    /// Load and authenticate the store in `dir` for this viewer identity.
    pub fn open(dir: &Path, mac_key: &[u8; 32], viewer_id: &str, viewer_epoch: u32) -> Result<Self, StoreError> {
        let path = dir.join(STORE_FILE);
        let bytes = read_bounded(&path, MAX_STORE_BYTES)?;
        let (generation, body) = decode(mac_key, &bytes)?;
        if body.viewer_id != viewer_id || body.viewer_epoch != viewer_epoch {
            return Err(StoreError::WrongIdentity);
        }
        Ok(Self { path, mac_key: Zeroizing::new(*mac_key), generation, body })
    }

    pub fn body(&self) -> &StoreBody {
        &self.body
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Apply `change` and make it durable before it takes effect in memory.
    /// Refuses, changing nothing, when the file on disk is no longer the one
    /// this process wrote last, or when the write does not complete. Always
    /// writes format 2: a version 1 store is migrated by its first change.
    pub fn update<R>(&mut self, change: impl FnOnce(&mut StoreBody) -> R) -> Result<R, StoreError> {
        let on_disk = read_bounded(&self.path, MAX_STORE_BYTES)?;
        let (generation, _) = decode(&self.mac_key, &on_disk)?;
        if generation != self.generation {
            return Err(StoreError::Rollback);
        }
        let mut next = self.body.clone();
        let out = change(&mut next);
        next.v = STORE_FORMAT_V2;
        let generation = self.generation.checked_add(1).ok_or(StoreError::Rollback)?;
        write_atomic(&self.path, &encode_with(&self.mac_key, STORE_FORMAT_V2, generation, &next)?)?;
        self.generation = generation;
        self.body = next;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pin;

    const KEY: [u8; 32] = [9u8; 32];

    fn record(not_after: i64) -> GrantLocal {
        GrantLocal {
            state: LocalState::Active,
            pin: pin::hash("48291736", &[1u8; 32]).unwrap(),
            not_after,
            enrolled_at: 1,
            lockout: LockoutState::default(),
            last_wrong: None,
            unreported_failures: 0,
            offline: None,
        }
    }

    fn fresh() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::create(dir.path(), &KEY, "dmz", 1, 1_000).unwrap();
        (dir, store)
    }

    #[test]
    fn counters_survive_a_restart() {
        let (dir, mut store) = fresh();
        store
            .update(|b| {
                let mut r = record(100);
                r.lockout.record_failure(10);
                r.lockout.record_failure(11);
                b.grants.insert("g1".into(), r);
            })
            .unwrap();
        drop(store);
        let reopened = Store::open(dir.path(), &KEY, "dmz", 1).unwrap();
        assert_eq!(reopened.generation(), 2);
        assert_eq!(reopened.body().grants["g1"].lockout.total_failures, 2);
        assert!(!dir.path().join("store.tmp").exists(), "no temporary file left behind");
    }

    #[test]
    fn create_refuses_to_replace_and_open_refuses_a_missing_store() {
        let (dir, _store) = fresh();
        assert!(matches!(Store::create(dir.path(), &KEY, "dmz", 1, 1_000), Err(StoreError::Exists)));
        let empty = tempfile::tempdir().unwrap();
        assert!(matches!(Store::open(empty.path(), &KEY, "dmz", 1), Err(StoreError::Missing)));
    }

    #[test]
    fn a_truncated_or_extended_store_fails_closed() {
        let (dir, mut store) = fresh();
        store.update(|b| b.grants.insert("g1".into(), record(100))).unwrap();
        let path = dir.path().join(STORE_FILE);
        let good = fs::read(&path).unwrap();
        for cut in [0, 5, HEADER_LEN, HEADER_LEN + 3, good.len() - MAC_LEN, good.len() - 1] {
            fs::write(&path, &good[..cut]).unwrap();
            let err = Store::open(dir.path(), &KEY, "dmz", 1).err().unwrap();
            assert!(matches!(err, StoreError::Truncated | StoreError::Tampered), "cut {cut}: {err}");
        }
        let mut longer = good.clone();
        longer.push(0);
        fs::write(&path, &longer).unwrap();
        assert!(matches!(Store::open(dir.path(), &KEY, "dmz", 1), Err(StoreError::Truncated)));
        // Truncated under a running viewer: the next change is refused.
        fs::write(&path, &good[..good.len() / 2]).unwrap();
        assert!(store.update(|_| ()).is_err());
        assert_eq!(store.body().grants.len(), 1, "memory is unchanged by a refused update");
    }

    #[test]
    fn any_altered_byte_or_another_key_fails_closed() {
        let (dir, mut store) = fresh();
        store.update(|b| b.grants.insert("g1".into(), record(100))).unwrap();
        let path = dir.path().join(STORE_FILE);
        let good = fs::read(&path).unwrap();
        for at in [0, 8, 9, 16, HEADER_LEN, HEADER_LEN + 10, good.len() - 1] {
            let mut bad = good.clone();
            bad[at] ^= 0x01;
            fs::write(&path, &bad).unwrap();
            let err = Store::open(dir.path(), &KEY, "dmz", 1).err().unwrap();
            assert!(matches!(err, StoreError::Tampered | StoreError::Truncated), "byte {at}: {err}");
        }
        fs::write(&path, &good).unwrap();
        assert!(matches!(Store::open(dir.path(), &[8u8; 32], "dmz", 1), Err(StoreError::Tampered)));
    }

    #[test]
    fn a_store_rolled_back_under_a_running_viewer_is_refused() {
        let (dir, mut store) = fresh();
        let path = dir.path().join(STORE_FILE);
        let before_failures = fs::read(&path).unwrap();
        store
            .update(|b| {
                let mut r = record(100);
                for _ in 0..4 {
                    r.lockout.record_failure(10);
                }
                b.grants.insert("g1".into(), r);
            })
            .unwrap();
        // An attacker puts back the copy from before the four failures.
        fs::write(&path, &before_failures).unwrap();
        assert!(matches!(store.update(|_| ()), Err(StoreError::Rollback)));
        assert_eq!(store.body().grants["g1"].lockout.total_failures, 4);
    }

    #[test]
    fn another_identity_or_format_version_is_refused() {
        let (dir, _store) = fresh();
        assert!(matches!(Store::open(dir.path(), &KEY, "other", 1), Err(StoreError::WrongIdentity)));
        assert!(matches!(Store::open(dir.path(), &KEY, "dmz", 2), Err(StoreError::WrongIdentity)));
        let path = dir.path().join(STORE_FILE);
        let body = StoreBody::empty("dmz", 1, 1_000);
        for format in [0, 3, 0xff] {
            let mut newer = body.clone();
            newer.v = format;
            fs::write(&path, encode_with(&KEY, format, 5, &newer).unwrap()).unwrap();
            assert!(matches!(Store::open(dir.path(), &KEY, "dmz", 1), Err(StoreError::UnknownVersion)), "{format}");
        }
        // Header and body must name the same format.
        fs::write(&path, encode_with(&KEY, STORE_FORMAT_V1, 5, &body).unwrap()).unwrap();
        assert!(matches!(Store::open(dir.path(), &KEY, "dmz", 1), Err(StoreError::UnknownVersion)));
        // A version 1 store cannot carry what only version 2 holds.
        let mut v1 = body.clone();
        v1.v = STORE_FORMAT_V1;
        fs::write(&path, encode_with(&KEY, STORE_FORMAT_V1, 5, &v1).unwrap()).unwrap();
        assert!(matches!(Store::open(dir.path(), &KEY, "dmz", 1), Err(StoreError::UnknownVersion)));
    }

    /// A version 1 store, byte for byte as a T612 viewer writes it (no
    /// offline fields), opens and is rewritten as version 2 by its first
    /// change, keeping every record. If this stops passing, add a migration.
    #[test]
    fn a_version_1_store_opens_and_its_first_change_writes_version_2() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(STORE_FILE);
        let mut old = StoreBody::empty("dmz", 1, 0);
        old.v = STORE_FORMAT_V1;
        let mut r = record(5_000);
        r.lockout.record_failure(10);
        old.grants.insert("g1".into(), r);
        old.revoked.insert("g2".into(), 40);
        old.revocation_cursor = 3;
        let bytes = encode_with(&KEY, STORE_FORMAT_V1, 7, &old).unwrap();
        let mut cbor = Vec::new();
        ciborium::into_writer(&old, &mut cbor).unwrap();
        let text = String::from_utf8_lossy(&cbor);
        assert!(!text.contains("offline") && !text.contains("clock_high_water"), "the T612 shape");
        fs::write(&path, &bytes).unwrap();

        let mut store = Store::open(dir.path(), &KEY, "dmz", 1).unwrap();
        assert_eq!((store.generation(), store.body().v, store.body().offline_floor), (7, 1, 0));
        assert_eq!(store.body().grants["g1"].lockout.total_failures, 1);
        assert_eq!(store.body().grants["g1"].offline, None, "a T612 grant is online");
        store.update(|b| b.observe_clock(2_000)).unwrap();
        let on_disk = fs::read(&path).unwrap();
        assert_eq!(on_disk[MAGIC.len()], STORE_FORMAT_V2);
        drop(store);
        let reopened = Store::open(dir.path(), &KEY, "dmz", 1).unwrap();
        assert_eq!((reopened.body().v, reopened.body().clock_high_water), (STORE_FORMAT_V2, 2_000));
        assert_eq!(reopened.body().revoked["g2"], 40);
        assert_eq!(reopened.body().revocation_cursor, 3);
    }

    #[test]
    fn offline_counters_the_floor_and_the_clock_survive_a_restart() {
        let (dir, mut store) = fresh();
        assert_eq!((store.body().offline_floor, store.body().clock_high_water), (1_000, 1_000));
        store
            .update(|b| {
                let mut r = record(9_000);
                r.offline = Some(OfflineUses { uses: 3, max_uses: 5 });
                b.grants.insert("g1".into(), r);
                b.observe_clock(4_000);
                b.observe_clock(3_000);
            })
            .unwrap();
        drop(store);
        let reopened = Store::open(dir.path(), &KEY, "dmz", 1).unwrap();
        assert_eq!(reopened.body().grants["g1"].offline, Some(OfflineUses { uses: 3, max_uses: 5 }));
        assert_eq!(reopened.body().offline_floor, 1_000);
        assert_eq!(reopened.body().offline_now(2_500), 4_000, "the clock never runs back");
        assert_eq!(reopened.body().offline_now(5_000), 5_000);
    }

    #[test]
    fn pruning_drops_only_what_no_token_can_reach() {
        let mut body = StoreBody::empty("dmz", 1, 1);
        body.grants.insert("old".into(), record(1_000));
        body.grants.insert("live".into(), record(5_000));
        body.revoked.insert("old-rev".into(), 10);
        body.revoked.insert("new-rev".into(), 4_000);
        body.prune(4_500, 3_000, 100);
        assert_eq!(body.grants.keys().collect::<Vec<_>>(), ["live"]);
        assert_eq!(body.revoked.keys().collect::<Vec<_>>(), ["new-rev"]);
        assert_eq!(body.clock_high_water, 4_500, "what was pruned stays past the clock");
    }

    #[cfg(unix)]
    #[test]
    fn the_store_file_is_private_to_the_viewer() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, _store) = fresh();
        let mode = fs::metadata(dir.path().join(STORE_FILE)).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "mode {mode:o}");
    }
}

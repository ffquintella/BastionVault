//! The viewer's private keys, created on first start and kept encrypted under
//! a key the operator supplies at every start (environment secret or file).

// `keystore.bin`: magic | format | Argon2id m,t,p | salt | nonce | length |
// ChaCha20-Poly1305 ciphertext, everything before the ciphertext bound as
// associated data. Inside, CBOR: the ML-KEM-768 seed (tokens are sealed to
// it), the ML-DSA-65 seed (redeem requests), the PIN pepper, the store MAC key.

use std::{fmt, path::Path};

use base64::{engine::general_purpose::STANDARD, Engine};
use bv_crypto::{
    AeadCipher, Chacha20Poly1305Cipher, KemKeypair, MlDsa65Keypair, MlDsa65Provider, MlKem768Provider, Nonce,
    SymmetricKey, ML_DSA_65_SEED_LEN, ML_KEM_768_SEED_LEN,
};
use bv_engine_third_party::{keys::viewer_fingerprint, token::ViewerIdentity};
use rand::Rng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::store::{read_bounded, write_atomic, StoreError};

pub const KEYSTORE_FILE: &str = "keystore.bin";
/// The public half, written next to the keystore for registration.
pub const PUBLIC_FILE: &str = "viewer-public.json";
const MAGIC: &[u8; 8] = b"BVSVKEYS";
pub const KEYSTORE_FORMAT_V1: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const SECRET_LEN: usize = 32;
const KDF_AT: usize = MAGIC.len() + 1;
const SALT_AT: usize = KDF_AT + 12;
const NONCE_AT: usize = SALT_AT + SALT_LEN;
const HEADER_LEN: usize = NONCE_AT + NONCE_LEN + 4;
const MAX_KEYSTORE_BYTES: u64 = 64 * 1024;
pub const MIN_OPERATOR_KEY_LEN: usize = 32;
pub const MAX_OPERATOR_KEY_LEN: usize = 4096;

/// Argon2id over the operator's secret. Startup-only, so heavier than a PIN.
#[cfg(not(test))]
const KDF: (u32, u32, u32) = (64 * 1024, 3, 1);
#[cfg(test)]
const KDF: (u32, u32, u32) = (64, 1, 1);
/// A keystore asking for less than OWASP's floor is refused, not obeyed.
#[cfg(not(test))]
const KDF_FLOOR: (u32, u32) = (19 * 1024, 2);
#[cfg(test)]
const KDF_FLOOR: (u32, u32) = (8, 1);

#[derive(Debug)]
pub enum KeystoreError {
    Store(StoreError),
    /// The operator key does not open this keystore (or it was altered).
    WrongKeyOrTampered,
    UnknownVersion,
    WeakKdf,
    Malformed,
    Crypto,
}

impl fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(e) => write!(f, "keystore: {e}"),
            Self::WrongKeyOrTampered => f.write_str("keystore does not open with this operator key, or was altered"),
            Self::UnknownVersion => f.write_str("keystore has a format version this build does not know"),
            Self::WeakKdf => f.write_str("keystore asks for Argon2id parameters below the floor"),
            Self::Malformed => f.write_str("keystore is malformed or truncated"),
            Self::Crypto => f.write_str("key generation or encryption failed"),
        }
    }
}

impl std::error::Error for KeystoreError {}

impl From<StoreError> for KeystoreError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

/// The operator's secret: 32 to 4096 bytes, wiped on drop, never printed.
pub struct OperatorKey(Zeroizing<Vec<u8>>);

impl fmt::Debug for OperatorKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OperatorKey(<redacted>)")
    }
}

impl OperatorKey {
    /// Trailing newlines (a file written by `echo`) are dropped; anything
    /// shorter than 32 bytes, or one repeated byte, is refused.
    pub fn new(mut raw: Zeroizing<Vec<u8>>) -> Result<Self, &'static str> {
        while raw.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
            raw.pop();
        }
        if raw.len() < MIN_OPERATOR_KEY_LEN || raw.len() > MAX_OPERATOR_KEY_LEN {
            return Err("the operator key must be 32 to 4096 bytes; generate one with `openssl rand -hex 32`");
        }
        if raw.iter().all(|b| *b == raw[0]) {
            return Err("the operator key is one repeated character");
        }
        Ok(Self(raw))
    }

    fn derive(&self, salt: &[u8], m: u32, t: u32, p: u32) -> Result<SymmetricKey, KeystoreError> {
        use argon2::{Algorithm, Argon2, Params, Version};
        let params = Params::new(m, t, p, Some(SECRET_LEN)).map_err(|_| KeystoreError::Malformed)?;
        let mut out = Zeroizing::new([0u8; SECRET_LEN]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(&self.0, salt, out.as_mut())
            .map_err(|_| KeystoreError::Crypto)?;
        SymmetricKey::try_from_slice(out.as_ref()).map_err(|_| KeystoreError::Crypto)
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct SecretsV1 {
    v: u8,
    kem_seed: Vec<u8>,
    dsa_seed: Vec<u8>,
    pepper: Vec<u8>,
    store_mac_key: Vec<u8>,
    created_at: i64,
}

/// The decrypted keys. Secret halves are wiped on drop and never printed.
pub struct ViewerKeys {
    kem: KemKeypair,
    dsa: MlDsa65Keypair,
    pepper: Zeroizing<[u8; SECRET_LEN]>,
    store_mac_key: Zeroizing<[u8; SECRET_LEN]>,
}

impl fmt::Debug for ViewerKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ViewerKeys").field("fingerprint", &self.fingerprint()).finish_non_exhaustive()
    }
}

fn array32(bytes: &[u8]) -> Result<Zeroizing<[u8; SECRET_LEN]>, KeystoreError> {
    let mut out = Zeroizing::new([0u8; SECRET_LEN]);
    if bytes.len() != SECRET_LEN {
        return Err(KeystoreError::Malformed);
    }
    out.copy_from_slice(bytes);
    Ok(out)
}

impl ViewerKeys {
    fn from_secrets(s: &SecretsV1) -> Result<Self, KeystoreError> {
        if s.v != KEYSTORE_FORMAT_V1
            || s.kem_seed.len() != ML_KEM_768_SEED_LEN
            || s.dsa_seed.len() != ML_DSA_65_SEED_LEN
        {
            return Err(KeystoreError::Malformed);
        }
        Ok(Self {
            kem: MlKem768Provider.keypair_from_seed(&s.kem_seed).map_err(|_| KeystoreError::Crypto)?,
            dsa: MlDsa65Provider.keypair_from_seed(&s.dsa_seed).map_err(|_| KeystoreError::Crypto)?,
            pepper: array32(&s.pepper)?,
            store_mac_key: array32(&s.store_mac_key)?,
        })
    }

    /// Keys for tests only: generated in memory, never written anywhere.
    #[cfg(test)]
    pub(crate) fn ephemeral() -> Self {
        let secrets = SecretsV1 {
            v: KEYSTORE_FORMAT_V1,
            kem_seed: random::<ML_KEM_768_SEED_LEN>().to_vec(),
            dsa_seed: random::<ML_DSA_65_SEED_LEN>().to_vec(),
            pepper: random::<SECRET_LEN>().to_vec(),
            store_mac_key: random::<SECRET_LEN>().to_vec(),
            created_at: 0,
        };
        Self::from_secrets(&secrets).expect("fresh seeds")
    }

    /// SHA-256 over both public keys, as the vault computes it at
    /// registration; the operator confirms it out of band.
    pub fn fingerprint(&self) -> String {
        viewer_fingerprint(self.kem.public_key(), self.dsa.public_key())
    }

    pub fn kem_public_b64(&self) -> String {
        STANDARD.encode(self.kem.public_key())
    }

    pub fn dsa_public_b64(&self) -> String {
        STANDARD.encode(self.dsa.public_key())
    }

    pub fn identity<'a>(&'a self, id: &'a str, epoch: u32) -> ViewerIdentity<'a> {
        ViewerIdentity { id, epoch, kem_secret_key: self.kem.secret_key() }
    }

    pub fn dsa_seed(&self) -> &[u8] {
        self.dsa.secret_seed()
    }

    pub fn pepper(&self) -> &[u8; SECRET_LEN] {
        &self.pepper
    }

    pub fn store_mac_key(&self) -> &[u8; SECRET_LEN] {
        &self.store_mac_key
    }

    /// The public half as JSON, for `v2/third-party/viewers/<name>`.
    pub fn public_json(&self) -> String {
        serde_json::json!({
            "fingerprint": self.fingerprint(),
            "kem_public_key": self.kem_public_b64(),
            "dsa_public_key": self.dsa_public_b64(),
        })
        .to_string()
    }
}

fn random<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    rand::rng().fill_bytes(out.as_mut());
    out
}

fn seal(op: &OperatorKey, secrets: &SecretsV1) -> Result<Vec<u8>, KeystoreError> {
    let mut plain = Zeroizing::new(Vec::new());
    ciborium::into_writer(secrets, &mut *plain).map_err(|_| KeystoreError::Crypto)?;
    let (m, t, p) = KDF;
    let salt = random::<SALT_LEN>();
    let nonce = Nonce::generate();
    let key = op.derive(salt.as_ref(), m, t, p)?;
    // The ciphertext is the plaintext plus a 16-byte tag.
    let ct_len = u32::try_from(plain.len() + 16).map_err(|_| KeystoreError::Malformed)?;
    let mut out = Vec::with_capacity(HEADER_LEN + plain.len() + 16);
    out.extend_from_slice(MAGIC);
    out.push(KEYSTORE_FORMAT_V1);
    for v in [m, t, p] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(salt.as_ref());
    out.extend_from_slice(nonce.as_bytes());
    out.extend_from_slice(&ct_len.to_be_bytes());
    let ct = Chacha20Poly1305Cipher.encrypt(&key, &nonce, &out, &plain).map_err(|_| KeystoreError::Crypto)?;
    if ct.len() != ct_len as usize {
        return Err(KeystoreError::Crypto);
    }
    out.extend_from_slice(&ct);
    Ok(out)
}

fn be_u32(bytes: &[u8], at: usize) -> Result<u32, KeystoreError> {
    let slice = bytes.get(at..at + 4).ok_or(KeystoreError::Malformed)?;
    Ok(u32::from_be_bytes(slice.try_into().map_err(|_| KeystoreError::Malformed)?))
}

fn unseal(op: &OperatorKey, bytes: &[u8]) -> Result<ViewerKeys, KeystoreError> {
    if bytes.len() < HEADER_LEN || &bytes[..MAGIC.len()] != MAGIC {
        return Err(KeystoreError::Malformed);
    }
    if bytes[MAGIC.len()] != KEYSTORE_FORMAT_V1 {
        return Err(KeystoreError::UnknownVersion);
    }
    let (m, t, p) = (be_u32(bytes, KDF_AT)?, be_u32(bytes, KDF_AT + 4)?, be_u32(bytes, KDF_AT + 8)?);
    if m < KDF_FLOOR.0 || t < KDF_FLOOR.1 || p == 0 || m > 4 * 1024 * 1024 || t > 64 || p > 16 {
        return Err(KeystoreError::WeakKdf);
    }
    let salt = &bytes[SALT_AT..NONCE_AT];
    let nonce = Nonce::try_from_slice(&bytes[NONCE_AT..NONCE_AT + NONCE_LEN]).map_err(|_| KeystoreError::Malformed)?;
    let ct_len = be_u32(bytes, HEADER_LEN - 4)? as usize;
    if bytes.len() != HEADER_LEN + ct_len {
        return Err(KeystoreError::Malformed);
    }
    let (aad, ct) = bytes.split_at(HEADER_LEN);
    let key = op.derive(salt, m, t, p)?;
    let plain = Zeroizing::new(
        Chacha20Poly1305Cipher.decrypt(&key, &nonce, aad, ct).map_err(|_| KeystoreError::WrongKeyOrTampered)?,
    );
    let mut cursor = std::io::Cursor::new(plain.as_slice());
    let secrets: SecretsV1 = ciborium::from_reader(&mut cursor).map_err(|_| KeystoreError::Malformed)?;
    if cursor.position() as usize != plain.len() {
        return Err(KeystoreError::Malformed);
    }
    ViewerKeys::from_secrets(&secrets)
}

/// Open the keystore in `dir`, or create one on first start. Returns the
/// keys and whether they were just created.
pub fn load_or_create(dir: &Path, op: &OperatorKey, now: i64) -> Result<(ViewerKeys, bool), KeystoreError> {
    let path = dir.join(KEYSTORE_FILE);
    match read_bounded(&path, MAX_KEYSTORE_BYTES) {
        Ok(bytes) => Ok((unseal(op, &bytes)?, false)),
        Err(StoreError::Missing) => {
            let secrets = SecretsV1 {
                v: KEYSTORE_FORMAT_V1,
                kem_seed: random::<ML_KEM_768_SEED_LEN>().to_vec(),
                dsa_seed: random::<ML_DSA_65_SEED_LEN>().to_vec(),
                pepper: random::<SECRET_LEN>().to_vec(),
                store_mac_key: random::<SECRET_LEN>().to_vec(),
                created_at: now,
            };
            let keys = ViewerKeys::from_secrets(&secrets)?;
            write_atomic(&path, &seal(op, &secrets)?).map_err(StoreError::Io)?;
            write_atomic(&dir.join(PUBLIC_FILE), keys.public_json().as_bytes()).map_err(StoreError::Io)?;
            Ok((keys, true))
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use bv_crypto::KemProvider;

    use super::*;

    fn op(text: &str) -> OperatorKey {
        OperatorKey::new(Zeroizing::new(text.as_bytes().to_vec())).unwrap()
    }

    const OP: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn first_start_creates_keys_and_later_starts_load_the_same_keys() {
        let dir = tempfile::tempdir().unwrap();
        let (keys, created) = load_or_create(dir.path(), &op(OP), 1).unwrap();
        assert!(created);
        let (again, created) = load_or_create(dir.path(), &op(OP), 2).unwrap();
        assert!(!created);
        assert_eq!(keys.fingerprint(), again.fingerprint());
        assert_eq!(keys.pepper(), again.pepper());
        assert_eq!(keys.fingerprint().len(), 64);
        let public: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join(PUBLIC_FILE)).unwrap()).unwrap();
        assert_eq!(public["fingerprint"], keys.fingerprint());
        assert_eq!(public["kem_public_key"], keys.kem_public_b64());
    }

    #[test]
    fn the_kem_key_opens_what_its_public_key_seals() {
        let dir = tempfile::tempdir().unwrap();
        let (keys, _) = load_or_create(dir.path(), &op(OP), 1).unwrap();
        let pk = STANDARD.decode(keys.kem_public_b64()).unwrap();
        let (ct, shared) = MlKem768Provider.encapsulate(&pk).unwrap();
        let id = keys.identity("dmz", 1);
        let opened = MlKem768Provider.decapsulate(id.kem_secret_key, ct.as_bytes()).unwrap();
        assert_eq!(opened.as_bytes(), shared.as_bytes());
    }

    #[test]
    fn nothing_secret_is_on_disk_in_the_clear() {
        let dir = tempfile::tempdir().unwrap();
        let (keys, _) = load_or_create(dir.path(), &op(OP), 1).unwrap();
        let disk = std::fs::read(dir.path().join(KEYSTORE_FILE)).unwrap();
        for secret in [keys.dsa_seed(), keys.pepper().as_slice(), keys.store_mac_key().as_slice()] {
            assert!(!disk.windows(secret.len()).any(|w| w == secret));
        }
        assert!(!format!("{keys:?}").contains(&hex::encode(keys.pepper())));
        assert_eq!(format!("{:?}", op(OP)), "OperatorKey(<redacted>)");
    }

    #[test]
    fn the_wrong_operator_key_or_an_altered_keystore_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        load_or_create(dir.path(), &op(OP), 1).unwrap();
        let err = load_or_create(dir.path(), &op("fedcba9876543210fedcba9876543210"), 2).err().unwrap();
        assert!(matches!(err, KeystoreError::WrongKeyOrTampered), "{err}");
        let path = dir.path().join(KEYSTORE_FILE);
        let good = std::fs::read(&path).unwrap();
        // The salt, the nonce and the ciphertext are all bound.
        for at in [SALT_AT + 1, NONCE_AT + 2, good.len() - 1] {
            let mut bad = good.clone();
            bad[at] ^= 1;
            std::fs::write(&path, &bad).unwrap();
            assert!(load_or_create(dir.path(), &op(OP), 2).is_err(), "byte {at}");
        }
        std::fs::write(&path, &good[..good.len() - 1]).unwrap();
        assert!(matches!(load_or_create(dir.path(), &op(OP), 2), Err(KeystoreError::Malformed)));
        let mut v2 = good.clone();
        v2[MAGIC.len()] = 2;
        std::fs::write(&path, &v2).unwrap();
        assert!(matches!(load_or_create(dir.path(), &op(OP), 2), Err(KeystoreError::UnknownVersion)));
    }

    #[test]
    fn kdf_parameters_below_the_floor_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        load_or_create(dir.path(), &op(OP), 1).unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        let mut weak = std::fs::read(&path).unwrap();
        weak[KDF_AT..KDF_AT + 4].copy_from_slice(&1u32.to_be_bytes());
        std::fs::write(&path, &weak).unwrap();
        assert!(matches!(load_or_create(dir.path(), &op(OP), 2), Err(KeystoreError::WeakKdf)));
    }

    #[test]
    fn short_or_trivial_operator_keys_are_refused() {
        assert!(OperatorKey::new(Zeroizing::new(b"short".to_vec())).is_err());
        assert!(OperatorKey::new(Zeroizing::new(vec![b'a'; 64])).is_err());
        assert!(OperatorKey::new(Zeroizing::new(vec![b'a'; MAX_OPERATOR_KEY_LEN + 1])).is_err());
        let with_newline = format!("{OP}\n");
        assert!(OperatorKey::new(Zeroizing::new(with_newline.into_bytes())).is_ok());
    }
}

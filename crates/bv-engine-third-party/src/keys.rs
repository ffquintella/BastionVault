//! Public-key handling: validation, fingerprints, ML-DSA-65 verification.
//!
//! Signing and KEM come from `bv_crypto`. Verification against a public key
//! goes through `fips204`, because `bv_crypto` verifies only from a seed;
//! the transit, PKI and Rustion engines do the same.

use base64::{engine::general_purpose::STANDARD, Engine};
use bv_crypto::{KemProvider, MlKem768Provider, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN};
use fips204::{ml_dsa_65, traits::SerDes, traits::Verifier};
use sha2::{Digest, Sha256};

use crate::{bv_error_response_status, errors::RvError};

/// ML-KEM-768 encapsulation key length (FIPS 203).
pub const ML_KEM_768_PUBLIC_KEY_LEN: usize = 1184;

const VIEWER_FP_DOMAIN: &[u8] = b"bv-third-party/viewer-fingerprint/v1\0";
const SIGNER_FP_DOMAIN: &[u8] = b"bv-third-party/signing-key-fingerprint/v1\0";

fn length_prefixed(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u32).to_be_bytes());
    h.update(bytes);
}

/// The fingerprint a viewer prints and the operator confirms: SHA-256 over a
/// domain tag and both public keys, length-prefixed, as lowercase hex.
pub fn viewer_fingerprint(kem_public_key: &[u8], dsa_public_key: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(VIEWER_FP_DOMAIN);
    length_prefixed(&mut h, kem_public_key);
    length_prefixed(&mut h, dsa_public_key);
    hex::encode(h.finalize())
}

/// The fingerprint of the vault's grant-signing key, for the viewer to pin.
pub fn signer_fingerprint(dsa_public_key: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(SIGNER_FP_DOMAIN);
    length_prefixed(&mut h, dsa_public_key);
    hex::encode(h.finalize())
}

/// An operator-typed fingerprint, normalised: case, `:` and spaces ignored.
pub fn normalize_fingerprint(input: &str) -> String {
    input.chars().filter(|c| !matches!(c, ':' | ' ' | '-')).collect::<String>().to_ascii_lowercase()
}

pub fn decode_b64(what: &str, value: &str) -> Result<Vec<u8>, RvError> {
    STANDARD.decode(value.trim()).map_err(|_| bv_error_response_status!(400, format!("{what} is not valid base64")))
}

/// Refuse anything that is not a usable ML-KEM-768 encapsulation key.
pub fn check_kem_public_key(bytes: &[u8]) -> Result<(), RvError> {
    if bytes.len() != ML_KEM_768_PUBLIC_KEY_LEN {
        return Err(bv_error_response_status!(
            400,
            "kem_public_key must be an ML-KEM-768 encapsulation key ({ML_KEM_768_PUBLIC_KEY_LEN} bytes), got {}",
            bytes.len()
        ));
    }
    MlKem768Provider
        .encapsulate(bytes)
        .map(|_| ())
        .map_err(|_| bv_error_response_status!(400, "kem_public_key is not a valid ML-KEM-768 encapsulation key"))
}

/// Refuse anything that is not a usable ML-DSA-65 verifying key.
pub fn check_dsa_public_key(bytes: &[u8]) -> Result<(), RvError> {
    parse_dsa_public_key(bytes).map(|_| ()).ok_or_else(|| {
        bv_error_response_status!(
            400,
            format!("dsa_public_key must be an ML-DSA-65 verifying key ({ML_DSA_65_PUBLIC_KEY_LEN} bytes)")
        )
    })
}

fn parse_dsa_public_key(bytes: &[u8]) -> Option<ml_dsa_65::PublicKey> {
    let arr: [u8; ML_DSA_65_PUBLIC_KEY_LEN] = bytes.try_into().ok()?;
    ml_dsa_65::PublicKey::try_from_bytes(arr).ok()
}

/// ML-DSA-65 verification of `signature` over `message` under `context`.
/// Every malformed input is `false`, never a panic.
pub fn verify_ml_dsa_65(public_key: &[u8], message: &[u8], signature: &[u8], context: &[u8]) -> bool {
    let Some(pk) = parse_dsa_public_key(public_key) else {
        return false;
    };
    let Ok(sig): Result<[u8; ML_DSA_65_SIGNATURE_LEN], _> = signature.try_into() else {
        return false;
    };
    pk.verify(message, &sig, context)
}

#[cfg(test)]
mod tests {
    use bv_crypto::MlDsa65Provider;

    use super::*;

    #[test]
    fn fingerprints_bind_both_keys_and_normalise_operator_input() {
        let a = viewer_fingerprint(b"kem-a", b"dsa-a");
        assert_eq!(a.len(), 64);
        assert_ne!(a, viewer_fingerprint(b"kem-b", b"dsa-a"));
        assert_ne!(a, viewer_fingerprint(b"kem-a", b"dsa-b"));
        // Moving a byte across the boundary changes the fingerprint.
        assert_ne!(viewer_fingerprint(b"ab", b"c"), viewer_fingerprint(b"a", b"bc"));
        let upper = a.to_uppercase();
        let typed = upper.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>();
        assert_eq!(normalize_fingerprint(&typed.join(":")), a);
        assert_ne!(signer_fingerprint(b"dsa-a"), viewer_fingerprint(b"", b"dsa-a"));
    }

    #[test]
    fn keys_of_the_wrong_kind_or_length_are_refused() {
        let kem = MlKem768Provider.generate_keypair().unwrap();
        let dsa = MlDsa65Provider.generate_keypair().unwrap();
        assert!(check_kem_public_key(kem.public_key()).is_ok());
        assert!(check_dsa_public_key(dsa.public_key()).is_ok());
        assert!(check_kem_public_key(dsa.public_key()).is_err());
        assert!(check_dsa_public_key(kem.public_key()).is_err());
        assert!(check_kem_public_key(&[0u8; 32]).is_err());
        assert!(check_dsa_public_key(&[]).is_err());
    }

    #[test]
    fn verification_is_bound_to_key_message_and_context() {
        let dsa = MlDsa65Provider.generate_keypair().unwrap();
        let sig = MlDsa65Provider.sign(dsa.secret_seed(), b"m", b"ctx").unwrap();
        assert!(verify_ml_dsa_65(dsa.public_key(), b"m", &sig, b"ctx"));
        assert!(!verify_ml_dsa_65(dsa.public_key(), b"m2", &sig, b"ctx"));
        assert!(!verify_ml_dsa_65(dsa.public_key(), b"m", &sig, b"other"));
        assert!(!verify_ml_dsa_65(dsa.public_key(), b"m", &sig[..10], b"ctx"));
        let other = MlDsa65Provider.generate_keypair().unwrap();
        assert!(!verify_ml_dsa_65(other.public_key(), b"m", &sig, b"ctx"));
        assert!(!verify_ml_dsa_65(&[1, 2, 3], b"m", &sig, b"ctx"));
    }
}

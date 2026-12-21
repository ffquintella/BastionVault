//! The optional out-of-band claim code: chosen by the sender, told to the
//! recipient over another channel, required before the viewer accepts a PIN.
//! Stored only as an Argon2id hash with a per-grant salt; compared in
//! constant time; never logged or returned.

use argon2::{Algorithm, Argon2, Params, Version};
use rand::Rng;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    bv_error_response_status, bv_error_string,
    errors::RvError,
    model::{ClaimCodeHash, MAX_CLAIM_CODE_LEN, MIN_CLAIM_CODE_LEN},
};

const ALG: &str = "argon2id";
const OUTPUT_LEN: usize = 32;
const SALT_LEN: usize = 16;

/// OWASP's Argon2id floor (19 MiB, 2 passes). Tests use a cheap setting so a
/// debug build stays fast; the parameters travel in the record either way.
#[cfg(not(test))]
const PARAMS: (u32, u32, u32) = (19 * 1024, 2, 1);
#[cfg(test)]
const PARAMS: (u32, u32, u32) = (64, 1, 1);

/// Refuse a claim code that is too short to resist a guess or long enough to
/// be abuse; no control characters.
pub fn validate(code: &str) -> Result<(), RvError> {
    let len = code.chars().count();
    if !(MIN_CLAIM_CODE_LEN..=MAX_CLAIM_CODE_LEN).contains(&len) || code.chars().any(char::is_control) {
        return Err(bv_error_response_status!(
            400,
            format!(
                "claim_code must be {MIN_CLAIM_CODE_LEN} to {MAX_CLAIM_CODE_LEN} characters with no control characters"
            )
        ));
    }
    Ok(())
}

fn derive(code: &str, salt: &[u8], m: u32, t: u32, p: u32) -> Result<Zeroizing<[u8; OUTPUT_LEN]>, RvError> {
    let params = Params::new(m, t, p, Some(OUTPUT_LEN)).map_err(|_| bv_error_string!("invalid Argon2id parameters"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; OUTPUT_LEN]);
    argon
        .hash_password_into(code.as_bytes(), salt, out.as_mut())
        .map_err(|_| bv_error_string!("claim code hashing failed"))?;
    Ok(out)
}

pub fn hash(code: &str) -> Result<ClaimCodeHash, RvError> {
    validate(code)?;
    let mut salt = [0u8; SALT_LEN];
    rand::rng().fill_bytes(&mut salt);
    let (m, t, p) = PARAMS;
    let out = derive(code, &salt, m, t, p)?;
    Ok(ClaimCodeHash {
        alg: ALG.to_string(),
        m_cost_kib: m,
        t_cost: t,
        p_cost: p,
        salt: hex::encode(salt),
        hash: hex::encode(out.as_ref()),
    })
}

/// Does `code` match `stored`? A record this build cannot read is an error,
/// never a match.
pub fn verify(code: &str, stored: &ClaimCodeHash) -> Result<bool, RvError> {
    if stored.alg != ALG {
        return Err(bv_error_string!("stored claim code uses an unknown algorithm"));
    }
    let salt = hex::decode(&stored.salt).map_err(|_| bv_error_string!("stored claim code salt is corrupt"))?;
    let expected =
        Zeroizing::new(hex::decode(&stored.hash).map_err(|_| bv_error_string!("stored claim code is corrupt"))?);
    if expected.len() != OUTPUT_LEN {
        return Err(bv_error_string!("stored claim code is corrupt"));
    }
    let got = derive(code, &salt, stored.m_cost_kib, stored.t_cost, stored.p_cost)?;
    Ok(bool::from(got.as_ref().ct_eq(expected.as_slice())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_claim_code_is_stored_salted_and_verified() {
        let a = hash("482916").unwrap();
        let b = hash("482916").unwrap();
        assert_ne!(a.salt, b.salt, "per-grant salt");
        assert_ne!(a.hash, b.hash);
        assert!(!a.hash.contains("482916") && !a.salt.contains("482916"));
        assert!(verify("482916", &a).unwrap());
        assert!(!verify("482917", &a).unwrap());
        assert!(!verify("", &a).unwrap());
    }

    #[test]
    fn bad_codes_and_corrupt_records_are_refused() {
        assert!(hash("12345").is_err());
        assert!(hash(&"9".repeat(MAX_CLAIM_CODE_LEN + 1)).is_err());
        assert!(hash("1234\n56").is_err());
        let mut corrupt = hash("482916").unwrap();
        corrupt.alg = "md5".into();
        assert!(verify("482916", &corrupt).is_err());
        let mut short = hash("482916").unwrap();
        short.hash = "00".into();
        assert!(verify("482916", &short).is_err());
    }
}

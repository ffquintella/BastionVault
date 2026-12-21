//! The recipient's PIN: exactly 8 digits, chosen at first open, never sent
//! anywhere. Stored only as an Argon2id hash with a per-grant random salt and
//! the viewer's pepper as Argon2's secret input (RFC 9106 `K`), so a copy of
//! the local store without the keystore cannot even be brute-forced offline.

use argon2::{Algorithm, Argon2, Params, Version};
use rand::Rng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const PIN_LEN: usize = 8;
const ALG: &str = "argon2id";
pub const HASH_LEN: usize = 32;
const SALT_LEN: usize = 16;

/// OWASP's Argon2id floor (19 MiB, 2 passes), as the vault's claim code. Tests
/// use a cheap setting; the parameters travel in the record either way.
#[cfg(not(test))]
const PARAMS: (u32, u32, u32) = (19 * 1024, 2, 1);
#[cfg(test)]
const PARAMS: (u32, u32, u32) = (64, 1, 1);

/// Why a PIN was not accepted. Never carries the PIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinRejection {
    /// Not exactly 8 ASCII digits.
    Format,
    /// The two entries differ.
    Mismatch,
    /// All one digit, or a run up or down (wrapping 9 to 0 included).
    Weak,
}

impl PinRejection {
    pub fn message(self) -> &'static str {
        match self {
            Self::Format => "The PIN must be exactly 8 digits.",
            Self::Mismatch => "The two PINs you typed are different.",
            Self::Weak => "That PIN is too easy to guess. Avoid one repeated digit and runs such as 12345678.",
        }
    }
}

/// Exactly 8 ASCII digits.
pub fn check_format(pin: &str) -> Result<(), PinRejection> {
    if pin.len() == PIN_LEN && pin.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(PinRejection::Format)
    }
}

/// All one digit (`00000000` included), or every step +1 or every step -1,
/// modulo 10, so `12345678`, `87654321` and `78901234` are all refused.
pub fn is_weak(pin: &str) -> bool {
    let d: Vec<u16> = pin.bytes().map(|b| u16::from(b) % 10).collect();
    let steps: Vec<u16> = d.windows(2).map(|w| (w[1] + 10 - w[0]) % 10).collect();
    steps.iter().all(|&s| s == 0) || steps.iter().all(|&s| s == 1) || steps.iter().all(|&s| s == 9)
}

/// A new PIN, typed twice: right format, both entries equal, not weak.
pub fn check_new(pin: &str, confirm: &str) -> Result<(), PinRejection> {
    check_format(pin)?;
    if !bool::from(pin.as_bytes().ct_eq(confirm.as_bytes())) {
        return Err(PinRejection::Mismatch);
    }
    if is_weak(pin) {
        return Err(PinRejection::Weak);
    }
    Ok(())
}

/// The stored form. Hex strings, so a record this build cannot read is an
/// error, never a match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinHash {
    pub alg: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: String,
    pub hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinHashError;

fn derive_with(
    pin: &str,
    pepper: &[u8],
    salt: &[u8],
    m: u32,
    t: u32,
    p: u32,
) -> Result<Zeroizing<[u8; HASH_LEN]>, PinHashError> {
    let params = Params::new(m, t, p, Some(HASH_LEN)).map_err(|_| PinHashError)?;
    let argon =
        Argon2::new_with_secret(pepper, Algorithm::Argon2id, Version::V0x13, params).map_err(|_| PinHashError)?;
    let mut out = Zeroizing::new([0u8; HASH_LEN]);
    argon.hash_password_into(pin.as_bytes(), salt, out.as_mut()).map_err(|_| PinHashError)?;
    Ok(out)
}

/// Hash a new PIN under a fresh salt.
pub fn hash(pin: &str, pepper: &[u8]) -> Result<PinHash, PinHashError> {
    let mut salt = [0u8; SALT_LEN];
    rand::rng().fill_bytes(&mut salt);
    let (m, t, p) = PARAMS;
    let out = derive_with(pin, pepper, &salt, m, t, p)?;
    Ok(PinHash {
        alg: ALG.to_string(),
        m_cost_kib: m,
        t_cost: t,
        p_cost: p,
        salt: hex::encode(salt),
        hash: hex::encode(out.as_ref()),
    })
}

/// The hash of an entered `pin` under `stored`'s salt and parameters. Equal
/// to `stored.hash` exactly when the PIN is right.
pub fn derive(pin: &str, pepper: &[u8], stored: &PinHash) -> Result<Zeroizing<[u8; HASH_LEN]>, PinHashError> {
    if stored.alg != ALG {
        return Err(PinHashError);
    }
    let salt = hex::decode(&stored.salt).map_err(|_| PinHashError)?;
    derive_with(pin, pepper, &salt, stored.m_cost_kib, stored.t_cost, stored.p_cost)
}

/// Constant-time comparison of a derived hash with a stored hex hash.
pub fn same_hash(derived: &[u8; HASH_LEN], stored_hex: &str) -> bool {
    let Ok(stored) = hex::decode(stored_hex) else {
        return false;
    };
    let stored = Zeroizing::new(stored);
    stored.len() == HASH_LEN && bool::from(derived.as_slice().ct_eq(stored.as_slice()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEPPER: &[u8] = &[7u8; 32];

    #[test]
    fn exactly_eight_digits() {
        assert!(check_format("48291736").is_ok());
        for bad in ["", "4829173", "482917365", "4829173a", " 4829173", "４８２９１７３６", "48291736\n"] {
            assert_eq!(check_format(bad), Err(PinRejection::Format), "{bad:?}");
        }
    }

    #[test]
    fn weak_pins_are_refused() {
        for weak in ["00000000", "11111111", "99999999", "12345678", "23456789", "87654321", "98765432", "78901234"] {
            assert!(is_weak(weak), "{weak}");
            assert_eq!(check_new(weak, weak), Err(PinRejection::Weak), "{weak}");
        }
        for fine in ["48291736", "12345679", "11111112", "13572468"] {
            assert!(!is_weak(fine), "{fine}");
            assert_eq!(check_new(fine, fine), Ok(()), "{fine}");
        }
    }

    #[test]
    fn the_confirmation_must_match() {
        assert_eq!(check_new("48291736", "48291737"), Err(PinRejection::Mismatch));
        assert_eq!(check_new("48291736", ""), Err(PinRejection::Mismatch));
        assert_eq!(check_new("4829173", "4829173"), Err(PinRejection::Format));
    }

    #[test]
    fn the_hash_is_salted_peppered_and_verifies_only_the_right_pin() {
        let a = hash("48291736", PEPPER).unwrap();
        let b = hash("48291736", PEPPER).unwrap();
        assert_ne!(a.salt, b.salt, "per-grant salt");
        assert_ne!(a.hash, b.hash);
        assert!(!a.hash.contains("48291736") && !a.salt.contains("48291736"));
        assert!(same_hash(&derive("48291736", PEPPER, &a).unwrap(), &a.hash));
        assert!(!same_hash(&derive("48291737", PEPPER, &a).unwrap(), &a.hash));
        // The pepper is part of the hash: the store alone is not enough.
        assert!(!same_hash(&derive("48291736", &[8u8; 32], &a).unwrap(), &a.hash));
    }

    #[test]
    fn a_record_this_build_cannot_read_never_matches() {
        let mut stored = hash("48291736", PEPPER).unwrap();
        stored.alg = "md5".into();
        assert_eq!(derive("48291736", PEPPER, &stored), Err(PinHashError));
        let good = hash("48291736", PEPPER).unwrap();
        let derived = derive("48291736", PEPPER, &good).unwrap();
        assert!(!same_hash(&derived, "zz"));
        assert!(!same_hash(&derived, &good.hash[..10]));
    }
}

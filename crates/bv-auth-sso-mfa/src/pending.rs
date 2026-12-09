//! The pending login: the fully prepared `Auth` of an SSO login whose second
//! factor is still owed. Stored in the SSO mount's own view under
//! `mfa/pending/<sha256(id)>`; the id itself (`mfa_token`) is returned to the
//! client once and stored nowhere. It is not a vault token: the token store
//! never sees it, and only the `v2/mfa/*` handlers read this prefix.

use std::{collections::HashMap, time::Duration};

use bv_auth_audit::sso_users::SsoLogin;
use bv_auth_fido2::rp::{AuthenticationState, RegistrationState};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    errors::RvError,
    logical::{Auth, Lease},
    storage::{Storage, StorageEntry},
};

/// Storage prefix in the SSO mount's view.
pub const PENDING_PREFIX: &str = "mfa/pending/";

/// How long a pending login can be completed.
pub const PENDING_TTL_SECS: u64 = 300;

/// Failed factor attempts after which the pending login is deleted.
pub const MAX_FAILED_ATTEMPTS: u32 = 5;

/// Version this build writes; a newer pending login is refused.
const PENDING_VERSION: u32 = 1;

/// `mfa_token` = this prefix + 64 lower-case hex digits (256 random bits).
const TOKEN_PREFIX: &str = "bvmfa_";

const KEY_DOMAIN: &[u8] = b"bastionvault/sso-mfa-pending/v1\0";

/// Prefix of the per-pending-login lock name. Not a storage key.
const LOCK_PREFIX: &str = "bv-auth/sso-mfa/pending/";

/// Pending logins examined for expiry each time one is created.
const SWEEP_LIMIT: usize = 256;

/// The parts of an `Auth` a login sets. Not `Auth` itself: its `Lease` does
/// not serialize `max_ttl`, which the token's lifetime depends on.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PreparedAuth {
    pub display_name: String,
    pub policies: Vec<String>,
    #[serde(default)]
    pub no_default_policy: bool,
    #[serde(default)]
    pub internal_data: HashMap<String, String>,
    pub metadata: HashMap<String, String>,
    pub ttl_secs: u64,
    pub max_ttl_secs: u64,
    pub renewable: bool,
    #[serde(default)]
    pub period_secs: u64,
    #[serde(default)]
    pub explicit_max_ttl_secs: u64,
    #[serde(default)]
    pub bound_cidrs: Vec<String>,
}

impl PreparedAuth {
    pub fn from_auth(auth: &Auth) -> Self {
        Self {
            display_name: auth.display_name.clone(),
            policies: auth.policies.clone(),
            no_default_policy: auth.no_default_policy,
            internal_data: auth.internal_data.clone(),
            metadata: auth.metadata.clone(),
            ttl_secs: auth.lease.ttl.as_secs(),
            max_ttl_secs: auth.lease.max_ttl.as_secs(),
            renewable: auth.lease.renewable,
            period_secs: auth.period.as_secs(),
            explicit_max_ttl_secs: auth.explicit_max_ttl.as_secs(),
            bound_cidrs: auth.bound_cidrs.clone(),
        }
    }

    pub fn to_auth(&self) -> Auth {
        let mut auth = Auth::default();
        auth.display_name = self.display_name.clone();
        auth.policies = self.policies.clone();
        auth.no_default_policy = self.no_default_policy;
        auth.internal_data = self.internal_data.clone();
        auth.metadata = self.metadata.clone();
        auth.lease = Lease::default();
        auth.lease.ttl = Duration::from_secs(self.ttl_secs);
        auth.lease.max_ttl = Duration::from_secs(self.max_ttl_secs);
        auth.lease.renewable = self.renewable;
        auth.period = Duration::from_secs(self.period_secs);
        auth.explicit_max_ttl = Duration::from_secs(self.explicit_max_ttl_secs);
        auth.bound_cidrs = self.bound_cidrs.clone();
        auth
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingLogin {
    pub version: u32,
    /// The directory mount label (`oidc/`, `saml/`) and principal name.
    pub mount: String,
    pub username: String,
    pub created_at: u64,
    pub expires_at: u64,
    #[serde(default)]
    pub failed_attempts: u32,
    pub auth: PreparedAuth,
    /// What to record in the SSO user directory once the login completes.
    #[serde(default)]
    pub login: Option<SsoLogin>,
    /// The outstanding assertion challenge; single use.
    #[serde(default)]
    pub fido2_challenge: Option<AuthenticationState>,
    /// The outstanding enrollment challenge; single use.
    #[serde(default)]
    pub enrollment_challenge: Option<RegistrationState>,
    /// Credential id enrolled during this login, for the audit trail.
    #[serde(default)]
    pub enrolled_credential: Option<String>,
}

impl PendingLogin {
    pub fn new(mount: &str, username: &str, auth: &Auth, login: Option<SsoLogin>, now: u64) -> Self {
        Self {
            version: PENDING_VERSION,
            mount: mount.to_string(),
            username: username.to_string(),
            created_at: now,
            expires_at: now.saturating_add(PENDING_TTL_SECS),
            failed_attempts: 0,
            auth: PreparedAuth::from_auth(auth),
            login,
            fido2_challenge: None,
            enrollment_challenge: None,
            enrolled_credential: None,
        }
    }

    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }
}

/// A fresh `mfa_token`: 32 bytes from the thread CSPRNG, hex-encoded.
pub fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    format!("{TOKEN_PREFIX}{}", hex(&bytes))
}

/// The storage key for `token`, or `None` when it is not shaped like one (so
/// a malformed value is never hashed into a lookup).
pub fn storage_key(token: &str) -> Option<String> {
    let digits = token.trim().strip_prefix(TOKEN_PREFIX)?;
    if digits.len() != 64 || !digits.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut h = Sha256::new();
    h.update(KEY_DOMAIN);
    h.update(digits.as_bytes());
    Some(format!("{PENDING_PREFIX}{}", hex(&h.finalize())))
}

/// The lock serialising every step of one pending login, so parallel guesses
/// cannot each see the same attempt count.
pub fn lock_name(key: &str) -> String {
    let digest = key.strip_prefix(PENDING_PREFIX).unwrap_or(key);
    format!("{LOCK_PREFIX}{}", &digest[..digest.len().min(32)])
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[maybe_async::maybe_async]
impl PendingLogin {
    pub async fn load(storage: &dyn Storage, key: &str) -> Result<Option<Self>, RvError> {
        let Some(entry) = storage.get(key).await? else {
            return Ok(None);
        };
        let pending: Self = serde_json::from_slice(&entry.value)?;
        if pending.version > PENDING_VERSION {
            return Err(RvError::ErrString("pending MFA login from a newer build; sign in again".into()));
        }
        Ok(Some(pending))
    }

    pub async fn save(&self, storage: &dyn Storage, key: &str) -> Result<(), RvError> {
        storage.put(&StorageEntry { key: key.to_string(), value: serde_json::to_vec(self)? }).await
    }
}

/// Delete pending logins that expired without being completed. Best-effort
/// and bounded: an undecodable entry is deleted too, a storage error ends the
/// sweep without failing the login that triggered it.
#[maybe_async::maybe_async]
pub async fn sweep_expired(storage: &dyn Storage, now: u64) {
    let keys = match storage.list(PENDING_PREFIX).await {
        Ok(keys) => keys,
        Err(e) => {
            log::warn!(target: "sso", "sso mfa: could not list pending logins to expire them: {e}");
            return;
        }
    };
    for name in keys.into_iter().take(SWEEP_LIMIT) {
        let key = format!("{PENDING_PREFIX}{name}");
        let stale = match PendingLogin::load(storage, &key).await {
            Ok(Some(p)) => p.is_expired(now),
            Ok(None) => false,
            Err(_) => true,
        };
        if stale {
            if let Err(e) = storage.delete(&key).await {
                log::warn!(target: "sso", "sso mfa: could not delete an expired pending login: {e}");
                return;
            }
        }
    }
}

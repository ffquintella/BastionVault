//! The mount's FIDO2 relying party (`v2/mfa/config`). Without one, security
//! keys can be neither enrolled nor verified on that mount.

use bv_auth_fido2::rp::RelyingParty;
use serde::{Deserialize, Serialize};

use crate::{
    errors::RvError,
    storage::{Storage, StorageEntry},
};

/// Storage key in the SSO mount's own view.
pub const MFA_CONFIG_KEY: &str = "mfa/config";

/// Version this build writes; a newer one is refused, never reinterpreted.
const MFA_CONFIG_VERSION: u32 = 1;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaRpConfig {
    #[serde(default)]
    pub version: u32,
    pub rp_id: String,
    pub rp_origin: String,
    #[serde(default)]
    pub rp_name: String,
}

impl MfaRpConfig {
    /// Checked like the relying party checks itself: a parseable origin whose
    /// host is `rp_id` or a subdomain of it.
    pub fn new(rp_id: &str, rp_origin: &str, rp_name: &str) -> Result<Self, RvError> {
        let cfg = Self {
            version: MFA_CONFIG_VERSION,
            rp_id: rp_id.trim().to_string(),
            rp_origin: rp_origin.trim().trim_end_matches('/').to_string(),
            rp_name: if rp_name.trim().is_empty() { "BastionVault".into() } else { rp_name.trim().to_string() },
        };
        if cfg.rp_id.is_empty() || cfg.rp_origin.is_empty() {
            return Err(RvError::ErrResponse("rp_id and rp_origin are required".into()));
        }
        cfg.rp().validate().map_err(|e| RvError::ErrResponse(e.to_string()))?;
        Ok(cfg)
    }

    pub fn rp(&self) -> RelyingParty<'_> {
        RelyingParty { rp_id: &self.rp_id, rp_origin: &self.rp_origin, rp_name: &self.rp_name }
    }
}

#[maybe_async::maybe_async]
impl MfaRpConfig {
    /// `None` when the mount has none. One that does not decode, or comes
    /// from a newer build, is an error: FIDO2 is refused, not guessed.
    pub async fn load(storage: &dyn Storage) -> Result<Option<Self>, RvError> {
        let Some(entry) = storage.get(MFA_CONFIG_KEY).await? else {
            return Ok(None);
        };
        let cfg: Self = serde_json::from_slice(&entry.value)?;
        if cfg.version > MFA_CONFIG_VERSION {
            return Err(RvError::ErrString(format!(
                "the mount's MFA config is version {} (this build reads {MFA_CONFIG_VERSION})",
                cfg.version
            )));
        }
        Ok(Some(cfg))
    }

    pub async fn save(&self, storage: &dyn Storage) -> Result<(), RvError> {
        storage.put(&StorageEntry { key: MFA_CONFIG_KEY.to_string(), value: serde_json::to_vec(self)? }).await
    }
}

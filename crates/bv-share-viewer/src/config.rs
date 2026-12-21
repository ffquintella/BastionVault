//! Startup checks on what the operator configured. Each refuses to start
//! with a message that names the setting, rather than running half-pinned.

use std::path::Path;

use base64::{engine::general_purpose::STANDARD, Engine};
use bv_engine_third_party::{
    keys::{check_dsa_public_key, normalize_fingerprint, signer_fingerprint},
    model::valid_viewer_name,
};
use zeroize::Zeroizing;

use crate::keystore::OperatorKey;

/// The environment variable that may carry the operator key.
pub const OPERATOR_KEY_ENV: &str = "BV_SHARE_VIEWER_KEY";

/// The vault's grant-signing key, pinned: the public key and the audience
/// (its fingerprint) every signed request names.
pub struct PinnedVaultKey {
    pub public_key: Vec<u8>,
    pub fingerprint: String,
}

/// Read the vault's ML-DSA-65 grant-signing public key (standard base64, the
/// `public_key` of `GET v2/third-party/signing-key`) and check it against the
/// fingerprint the operator confirmed out of band.
pub fn pin_vault_key(key_text: &str, expected_fingerprint: &str) -> Result<PinnedVaultKey, String> {
    let public_key =
        STANDARD.decode(key_text.trim()).map_err(|_| "the vault signing key is not standard base64".to_string())?;
    if check_dsa_public_key(&public_key).is_err() {
        return Err("the vault signing key is not an ML-DSA-65 public key".into());
    }
    let fingerprint = signer_fingerprint(&public_key);
    if normalize_fingerprint(expected_fingerprint) != fingerprint {
        return Err(format!(
            "the vault signing key's fingerprint is {fingerprint}, not the one configured; confirm it with the \
             vault's operator"
        ));
    }
    Ok(PinnedVaultKey { public_key, fingerprint })
}

pub fn check_viewer_id(id: &str, epoch: u32) -> Result<(), String> {
    if !valid_viewer_name(id) {
        return Err(format!("{id:?} is not a valid viewer name; use the name registered in the vault"));
    }
    if epoch == 0 {
        return Err("the viewer key epoch starts at 1".into());
    }
    Ok(())
}

/// The operator key, from exactly one of the environment variable or a file.
pub fn operator_key(env_value: Option<Zeroizing<Vec<u8>>>, file: Option<&Path>) -> Result<OperatorKey, String> {
    let raw = match (env_value, file) {
        (Some(_), Some(_)) => {
            return Err(format!("give the operator key in {OPERATOR_KEY_ENV} or --key-file, not both"));
        }
        (None, None) => {
            return Err(format!("the operator key is required: set {OPERATOR_KEY_ENV} or pass --key-file"));
        }
        (Some(v), None) => v,
        (None, Some(path)) => {
            warn_if_readable_by_others(path);
            Zeroizing::new(std::fs::read(path).map_err(|e| format!("key file {}: {e}", path.display()))?)
        }
    };
    OperatorKey::new(raw).map_err(str::to_string)
}

#[cfg(unix)]
fn warn_if_readable_by_others(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.permissions().mode() & 0o077 != 0 {
            log::warn!("key file {} is readable by group or others; restrict it to the viewer's user", path.display());
        }
    }
}

#[cfg(not(unix))]
fn warn_if_readable_by_others(_path: &Path) {}

#[cfg(test)]
mod tests {
    use bv_crypto::MlDsa65Provider;

    use super::*;

    #[test]
    fn the_vault_key_is_pinned_by_its_fingerprint() {
        let key = MlDsa65Provider.generate_keypair().unwrap();
        let b64 = STANDARD.encode(key.public_key());
        let fp = signer_fingerprint(key.public_key());
        let pinned = pin_vault_key(&b64, &fp.to_uppercase()).unwrap();
        assert_eq!(pinned.fingerprint, fp);
        assert!(pin_vault_key(&b64, &"00".repeat(32)).is_err());
        assert!(pin_vault_key("not base64!", &fp).is_err());
        assert!(pin_vault_key(&STANDARD.encode([1u8; 32]), &fp).is_err());
    }

    #[test]
    fn the_operator_key_comes_from_exactly_one_place() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("key");
        std::fs::write(&file, "0123456789abcdef0123456789abcdef\n").unwrap();
        let env = || Some(Zeroizing::new(b"fedcba9876543210fedcba9876543210".to_vec()));
        assert!(operator_key(env(), None).is_ok());
        assert!(operator_key(None, Some(&file)).is_ok());
        assert!(operator_key(env(), Some(&file)).is_err());
        assert!(operator_key(None, None).is_err());
        assert!(operator_key(None, Some(&dir.path().join("missing"))).is_err());
    }

    #[test]
    fn viewer_ids_follow_the_vault_rules() {
        assert!(check_viewer_id("dmz-viewer", 1).is_ok());
        assert!(check_viewer_id("", 1).is_err());
        assert!(check_viewer_id("a/b", 1).is_err());
        assert!(check_viewer_id("dmz", 0).is_err());
    }
}

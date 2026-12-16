//! The SSO second factor in the GUI (T590, features/sso-mfa.md): finish an
//! OIDC/SAML login the vault held after `oidc_login_complete` returned an
//! MFA challenge. Each command POSTs to the mount's `v2/mfa/*` paths with no
//! vault token (they are unauth paths) and, once a factor is verified,
//! installs the minted token exactly as `oidc_login_complete` does. The
//! `mfa_token`, codes and assertions are never logged.

use serde::Serialize;
use serde_json::{Map, Value};
use tauri::{AppHandle, Emitter, State};

use crate::{
    commands::{
        auth::LoginResponse,
        fido2_native::{assert_webauthn_for_rp, register_webauthn},
        oidc::{dispatch_vault_write, token_from_auth},
    },
    error::{CmdResult, CommandError},
    state::AppState,
};

/// `auth/<mount>/v2/mfa/<step>` for a bare mount name.
fn mfa_path(mount: &str, step: &str) -> CmdResult<String> {
    let mount = mount.trim().trim_matches('/');
    if mount.is_empty() || mount.contains('/') || mount.contains("..") {
        return Err(CommandError::from("sso mfa: `mount` must be a single mount name, e.g. `oidc`"));
    }
    Ok(format!("auth/{mount}/v2/mfa/{step}"))
}

fn body(mfa_token: &str, extra: &[(&str, String)]) -> Map<String, Value> {
    let mut b = Map::new();
    b.insert("mfa_token".into(), Value::String(mfa_token.to_string()));
    for (k, v) in extra {
        b.insert((*k).to_string(), Value::String(v.clone()));
    }
    b
}

/// The relying party the mount's challenge reply names (T590 adds `rp_id`
/// and `rp_origin` beside `publicKey`), so the ceremony hashes the origin
/// this mount verifies rather than the userpass FIDO2 config's.
fn reply_rp(data: &Map<String, Value>) -> CmdResult<(String, String, String)> {
    let get = |k: &str| data.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let (rp_id, rp_origin, rp_name) = (get("rp_id"), get("rp_origin"), get("rp_name"));
    if rp_id.is_empty() || rp_origin.is_empty() {
        return Err(CommandError::from("sso mfa: the vault's challenge names no relying party"));
    }
    Ok((rp_id, rp_origin, if rp_name.is_empty() { "BastionVault".into() } else { rp_name }))
}

/// Install a verified login's token as the session, like `oidc_login_complete`.
async fn adopt(state: &State<'_, AppState>, resp: Map<String, Value>) -> CmdResult<LoginResponse> {
    let auth = resp
        .get("auth")
        .and_then(Value::as_object)
        .ok_or_else(|| CommandError::from("sso mfa: the vault issued no token"))?;
    let (token, policies) = token_from_auth(auth).map_err(CommandError::from)?;
    *state.token.lock().await = Some(token.clone());
    Ok(LoginResponse { token, policies })
}

/// Finish a held SSO login with a TOTP code.
#[tauri::command]
pub async fn sso_mfa_totp(
    state: State<'_, AppState>,
    mount: String,
    mfa_token: String,
    code: String,
) -> CmdResult<LoginResponse> {
    let path = mfa_path(&mount, "totp")?;
    let resp = dispatch_vault_write(&state, &path, body(&mfa_token, &[("code", code.trim().to_string())])).await?;
    adopt(&state, resp).await
}

/// Finish a held SSO login with an enrolled security key: challenge, the
/// native assertion ceremony, then verification.
#[tauri::command]
pub async fn sso_mfa_fido2(
    state: State<'_, AppState>,
    app_handle: AppHandle,
    mount: String,
    mfa_token: String,
) -> CmdResult<LoginResponse> {
    let challenge = dispatch_vault_write(&state, &mfa_path(&mount, "fido2/begin")?, body(&mfa_token, &[])).await?;
    let (rp_id, rp_origin, _) = reply_rp(&challenge)?;
    let credential = assert_webauthn_for_rp(&state, &app_handle, &Value::Object(challenge), &rp_id, rp_origin).await?;
    let resp = dispatch_vault_write(
        &state,
        &mfa_path(&mount, "fido2/complete")?,
        body(&mfa_token, &[("credential", credential)]),
    )
    .await?;
    let login = adopt(&state, resp).await?;
    let _ = app_handle.emit("fido2-status", "complete");
    Ok(login)
}

/// What enrolling the first security key left owed.
#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SsoMfaEnrollResult {
    pub factors: Vec<String>,
    pub needs_enrollment: bool,
}

/// Enroll the first security key of a held SSO login (only offered when the
/// vault said `needs_enrollment`). Issues no token: the key must then sign
/// through [`sso_mfa_fido2`].
#[tauri::command]
pub async fn sso_mfa_enroll(
    state: State<'_, AppState>,
    app_handle: AppHandle,
    mount: String,
    mfa_token: String,
    label: String,
) -> CmdResult<SsoMfaEnrollResult> {
    let challenge =
        dispatch_vault_write(&state, &mfa_path(&mount, "fido2/register/begin")?, body(&mfa_token, &[])).await?;
    let (rp_id, rp_origin, rp_name) = reply_rp(&challenge)?;
    let username = challenge
        .get("publicKey")
        .and_then(|p| p.get("user"))
        .and_then(|u| u.get("name"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let credential =
        register_webauthn(&state, &app_handle, &Value::Object(challenge), &username, rp_id, rp_name, rp_origin).await?;
    let resp = dispatch_vault_write(
        &state,
        &mfa_path(&mount, "fido2/register/complete")?,
        body(&mfa_token, &[("credential", credential), ("label", label.trim().to_string())]),
    )
    .await?;
    let _ = app_handle.emit("fido2-status", "complete");
    Ok(SsoMfaEnrollResult {
        factors: resp
            .get("factors")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|f| f.as_str().map(str::to_string)).collect())
            .unwrap_or_default(),
        needs_enrollment: resp.get("needs_enrollment").and_then(Value::as_bool).unwrap_or(false),
    })
}

/// An administrator registers a security key for an existing SSO user
/// (the Edit SSO User dialog). Runs the same ceremony as the user's own
/// enrollment, but against the signed-in operator's token and the mount's
/// ACL-gated `v2/mfa/admin/register/*` paths, with the key held by whoever is
/// at this machine. Needs no pending login and works whether or not the user
/// is required to use MFA.
#[tauri::command]
pub async fn sso_user_register_key(
    state: State<'_, AppState>,
    app_handle: AppHandle,
    mount: String,
    username: String,
    label: String,
) -> CmdResult<()> {
    use bv_client::Operation;

    let username = username.trim().to_string();
    let call = |step: &'static str, extra: Vec<(&'static str, String)>| {
        let path = mfa_path(&mount, &format!("admin/register/{step}"));
        let mut b = Map::new();
        b.insert("username".into(), Value::String(username.clone()));
        for (k, v) in extra {
            b.insert(k.to_string(), Value::String(v));
        }
        (path, b)
    };

    let (path, b) = call("begin", vec![]);
    let challenge = crate::commands::make_request(&state, Operation::Write, path?, Some(b))
        .await?
        .and_then(|r| r.data)
        .ok_or_else(|| CommandError::from("sso mfa: the vault returned no registration challenge"))?;
    let (rp_id, rp_origin, rp_name) = reply_rp(&challenge)?;
    let credential =
        register_webauthn(&state, &app_handle, &Value::Object(challenge), &username, rp_id, rp_name, rp_origin).await?;
    let (path, b) = call("complete", vec![("credential", credential), ("label", label.trim().to_string())]);
    crate::commands::make_request(&state, Operation::Write, path?, Some(b)).await?;
    let _ = app_handle.emit("fido2-status", "complete");
    Ok(())
}

/// The mount's FIDO2 relying party (`v2/mfa/config`), as the dialog edits it.
#[derive(Debug, Serialize, Default)]
pub struct SsoMfaRp {
    pub rp_id: String,
    pub rp_origin: String,
    pub rp_name: String,
}

/// `true` for the bare 404 a read of an unset `v2/mfa/config` returns over
/// HTTP. A 404 that says the *mount* is missing is a real error, not "unset".
fn is_rp_not_configured(msg: &str) -> bool {
    (msg.contains("HTTP 404") || msg.contains("404 (no body)")) && !msg.to_lowercase().contains("mount not found")
}

/// Read the mount's relying party; `None` when none is configured yet.
#[tauri::command]
pub async fn sso_mfa_rp_read(state: State<'_, AppState>, mount: String) -> CmdResult<Option<SsoMfaRp>> {
    use bv_client::Operation;

    let path = mfa_path(&mount, "config")?;
    // A remote vault answers "nothing configured" with a bare 404 (the
    // embedded one with an empty response); both mean "none yet".
    let data = match crate::commands::make_request(&state, Operation::Read, path, None).await {
        Ok(r) => r.and_then(|r| r.data),
        Err(e) if is_rp_not_configured(&e.message) => None,
        Err(e) => return Err(e),
    };
    let Some(data) = data else { return Ok(None) };
    let get = |k: &str| data.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    Ok(Some(SsoMfaRp { rp_id: get("rp_id"), rp_origin: get("rp_origin"), rp_name: get("rp_name") }))
}

/// Set the mount's relying party. The vault validates it (origin host must
/// be `rp_id` or a subdomain of it); the call is ACL-gated.
#[tauri::command]
pub async fn sso_mfa_rp_write(
    state: State<'_, AppState>,
    mount: String,
    rp_id: String,
    rp_origin: String,
    rp_name: String,
) -> CmdResult<()> {
    use bv_client::Operation;

    let mut b = Map::new();
    b.insert("rp_id".into(), Value::String(rp_id.trim().to_string()));
    b.insert("rp_origin".into(), Value::String(rp_origin.trim().to_string()));
    b.insert("rp_name".into(), Value::String(rp_name.trim().to_string()));
    crate::commands::make_request(&state, Operation::Write, mfa_path(&mount, "config")?, Some(b)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mfa_paths_take_one_mount_name() {
        assert_eq!(mfa_path("oidc", "totp").unwrap(), "auth/oidc/v2/mfa/totp");
        assert!(is_rp_not_configured("HTTP 404: HTTP 404 (no body)"));
        assert!(!is_rp_not_configured("HTTP 404: Router mount not found."));
        assert!(!is_rp_not_configured("HTTP 403: permission denied"));
        assert_eq!(mfa_path(" okta/ ", "fido2/begin").unwrap(), "auth/okta/v2/mfa/fido2/begin");
        for bad in ["", "/", "a/b", "..", "sys/../oidc"] {
            assert!(mfa_path(bad, "totp").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_challenge_must_name_its_relying_party() {
        let ok = serde_json::json!({ "publicKey": {}, "rp_id": "vault.example.com", "rp_origin": "https://vault.example.com" });
        let (id, origin, name) = reply_rp(ok.as_object().unwrap()).unwrap();
        assert_eq!(
            (id.as_str(), origin.as_str(), name.as_str()),
            ("vault.example.com", "https://vault.example.com", "BastionVault")
        );
        assert!(reply_rp(serde_json::json!({ "publicKey": {} }).as_object().unwrap()).is_err());
    }
}

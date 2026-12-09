use bv_client::Operation;
use serde::Serialize;
use serde_json::{Map, Value};
use tauri::State;

use crate::error::CmdResult;
use crate::state::AppState;

use super::{make_request, make_request_root, paginated_path};

#[derive(Serialize)]
pub struct UserListResult {
    pub users: Vec<String>,
}

#[derive(Serialize)]
pub struct UserInfo {
    pub username: String,
    pub policies: Vec<String>,
    /// Admin enable/disable switch.
    pub disabled: bool,
    /// Whether the account is currently locked out (server-computed).
    pub locked: bool,
    /// Consecutive failed password attempts since the last success/unlock.
    pub failed_login_count: u64,
    /// Whether a TOTP second factor is required for this user.
    pub totp_mfa_enabled: bool,
    /// TOTP engine mount bound for MFA (empty = global default).
    pub totp_mount: String,
    /// TOTP key name bound for MFA.
    pub totp_key: String,
    /// Optional contact email (informational only; empty = not set).
    pub email: String,
    /// Optional contact phone number (informational only; empty = not set).
    pub phone: String,
}

/// Mount-level lockout policy (mirrors `config/lockout`).
#[derive(Serialize, serde::Deserialize)]
pub struct LockoutConfigDto {
    pub enabled: bool,
    pub max_failed_attempts: u64,
    pub lockout_duration_secs: u64,
}

/// Mount-level TOTP MFA policy (mirrors `config/mfa`).
#[derive(Serialize, serde::Deserialize)]
pub struct MfaConfigDto {
    pub enabled: bool,
    pub default_mount: String,
}

#[tauri::command]
pub async fn list_users(state: State<'_, AppState>, mount_path: String) -> CmdResult<UserListResult> {
    let path = format!("auth/{mount_path}users/");
    let resp = make_request(&state, Operation::List, path, None).await?;

    match resp {
        Some(r) => {
            if let Some(data) = &r.data {
                if let Some(Value::Array(keys)) = data.get("keys") {
                    let users: Vec<String> = keys.iter().filter_map(|v| v.as_str().map(String::from)).collect();
                    return Ok(UserListResult { users });
                }
            }
            Ok(UserListResult { users: vec![] })
        }
        None => Ok(UserListResult { users: vec![] }),
    }
}

#[tauri::command]
pub async fn get_user(state: State<'_, AppState>, mount_path: String, username: String) -> CmdResult<UserInfo> {
    let path = format!("auth/{mount_path}users/{username}");
    let resp = make_request(&state, Operation::Read, path, None).await?;

    match resp {
        Some(r) => match r.data.as_ref() {
            Some(data) => Ok(user_info_from_map(username, data)),
            None => Err("User not found".into()),
        },
        None => Err("User not found".into()),
    }
}

/// One user, mapped out of a response data map.
///
/// Shared by `get_user` and the bulk `list_users_info`, because the server
/// returns the identical projection to both — the engine renders a user
/// through one function precisely so the redactions cannot drift, and the
/// client should not undo that by mapping the two shapes separately.
fn user_info_from_map(username: String, data: &Map<String, Value>) -> UserInfo {
    let policies = data
        .get("policies")
        .map(|v| match v {
            // Array of strings (from token_policies serialization)
            Value::Array(arr) => arr
                .iter()
                .filter_map(|item| item.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect(),
            // Comma-separated string
            Value::String(s) => s.split(',').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect(),
            _ => vec![],
        })
        .unwrap_or_default();
    let get_bool = |k: &str| data.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
    let get_str = |k: &str| data.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    UserInfo {
        username,
        policies,
        disabled: get_bool("disabled"),
        locked: get_bool("locked"),
        failed_login_count: data.get("failed_login_count").and_then(|v| v.as_u64()).unwrap_or(0),
        totp_mfa_enabled: get_bool("totp_mfa_enabled"),
        totp_mount: get_str("totp_mount"),
        totp_key: get_str("totp_key"),
        email: get_str("email"),
        phone: get_str("phone"),
    }
}

/// One row of the admin Users table: the record plus the FIDO2 key count
/// that used to cost a second request per user.
#[derive(Serialize)]
pub struct UserRow {
    #[serde(flatten)]
    pub info: UserInfo,
    pub registered_keys: u64,
    pub fido2_enabled: bool,
}

/// One page of user rows plus the cursor for the next.
#[derive(Serialize)]
pub struct UserPage {
    pub records: Vec<UserRow>,
    pub total: u64,
    pub next: String,
}

/// `auth/<mount>/users-info` — one page of user records.
///
/// Replaces `list_users` followed by *two* reads per user — `get_user` for
/// the flags and `fido2_list_credentials` for the key count — which cost
/// `1 + 2N` requests to render the admin table. Both come off the same
/// stored record, so one page answers both.
#[tauri::command]
pub async fn list_users_info(
    state: State<'_, AppState>,
    mount_path: String,
    after: Option<String>,
    limit: Option<u64>,
) -> CmdResult<UserPage> {
    let path = paginated_path(&format!("auth/{mount_path}users-info"), after, limit);
    let resp = make_request(&state, Operation::Read, path, None).await?;
    let Some(r) = resp else {
        return Ok(UserPage { records: vec![], total: 0, next: String::new() });
    };
    let map = r.data.unwrap_or_default();
    let records = map
        .get("records")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_object())
                .map(|rec| {
                    let username = rec.get("username").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    UserRow {
                        info: user_info_from_map(username, rec),
                        registered_keys: rec.get("registered_keys").and_then(|v| v.as_u64()).unwrap_or(0),
                        fido2_enabled: rec.get("fido2_enabled").and_then(|v| v.as_bool()).unwrap_or(false),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(UserPage {
        records,
        total: map.get("total").and_then(|v| v.as_u64()).unwrap_or(0),
        next: map.get("next").and_then(|v| v.as_str()).unwrap_or("").to_string(),
    })
}

#[tauri::command]
pub async fn create_user(
    state: State<'_, AppState>,
    mount_path: String,
    username: String,
    password: String,
    policies: String,
    email: String,
    phone: String,
) -> CmdResult<()> {
    let path = format!("auth/{mount_path}users/{username}");
    let mut body = Map::new();
    body.insert("password".to_string(), Value::String(password));
    if !policies.is_empty() {
        body.insert("policies".to_string(), Value::String(policies));
    }
    if !email.is_empty() {
        body.insert("email".to_string(), Value::String(email));
    }
    if !phone.is_empty() {
        body.insert("phone".to_string(), Value::String(phone));
    }

    make_request(&state, Operation::Write, path, Some(body)).await?;
    Ok(())
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn update_user(
    state: State<'_, AppState>,
    mount_path: String,
    username: String,
    password: String,
    policies: String,
    // Account-state and MFA fields. `None` leaves the stored value untouched
    // so an unrelated update (e.g. a policy change) never resets a flag.
    disabled: Option<bool>,
    totp_mfa_enabled: Option<bool>,
    totp_mount: Option<String>,
    totp_key: Option<String>,
    email: Option<String>,
    phone: Option<String>,
) -> CmdResult<()> {
    let path = format!("auth/{mount_path}users/{username}");
    let mut body = Map::new();
    if !password.is_empty() {
        body.insert("password".to_string(), Value::String(password));
    }
    body.insert("policies".to_string(), Value::String(policies));
    if let Some(v) = disabled {
        body.insert("disabled".to_string(), Value::Bool(v));
    }
    if let Some(v) = totp_mfa_enabled {
        body.insert("totp_mfa_enabled".to_string(), Value::Bool(v));
    }
    if let Some(v) = totp_mount {
        body.insert("totp_mount".to_string(), Value::String(v));
    }
    if let Some(v) = totp_key {
        body.insert("totp_key".to_string(), Value::String(v));
    }
    if let Some(v) = email {
        body.insert("email".to_string(), Value::String(v));
    }
    if let Some(v) = phone {
        body.insert("phone".to_string(), Value::String(v));
    }

    make_request(&state, Operation::Write, path, Some(body)).await?;
    Ok(())
}

#[tauri::command]
pub async fn unlock_user(state: State<'_, AppState>, mount_path: String, username: String) -> CmdResult<()> {
    let path = format!("auth/{mount_path}users/{username}/unlock");
    make_request(&state, Operation::Write, path, Some(Map::new())).await?;
    Ok(())
}

#[tauri::command]
pub async fn get_lockout_config(state: State<'_, AppState>, mount_path: String) -> CmdResult<LockoutConfigDto> {
    let path = format!("auth/{mount_path}config/lockout");
    let resp = make_request(&state, Operation::Read, path, None).await?;
    let data = resp.and_then(|r| r.data).map(Value::Object).unwrap_or(Value::Null);
    Ok(serde_json::from_value(data).unwrap_or(LockoutConfigDto {
        enabled: true,
        max_failed_attempts: 5,
        lockout_duration_secs: 900,
    }))
}

#[tauri::command]
pub async fn set_lockout_config(
    state: State<'_, AppState>,
    mount_path: String,
    enabled: bool,
    max_failed_attempts: u64,
    lockout_duration_secs: u64,
) -> CmdResult<()> {
    let path = format!("auth/{mount_path}config/lockout");
    let mut body = Map::new();
    body.insert("enabled".to_string(), Value::Bool(enabled));
    body.insert("max_failed_attempts".to_string(), Value::Number(max_failed_attempts.into()));
    body.insert("lockout_duration_secs".to_string(), Value::Number(lockout_duration_secs.into()));
    make_request(&state, Operation::Write, path, Some(body)).await?;
    Ok(())
}

#[tauri::command]
pub async fn get_mfa_config(state: State<'_, AppState>, mount_path: String) -> CmdResult<MfaConfigDto> {
    let path = format!("auth/{mount_path}config/mfa");
    let resp = make_request(&state, Operation::Read, path, None).await?;
    let data = resp.and_then(|r| r.data).map(Value::Object).unwrap_or(Value::Null);
    Ok(serde_json::from_value(data).unwrap_or(MfaConfigDto { enabled: false, default_mount: "totp/".to_string() }))
}

#[tauri::command]
pub async fn set_mfa_config(
    state: State<'_, AppState>,
    mount_path: String,
    enabled: bool,
    default_mount: String,
) -> CmdResult<()> {
    let path = format!("auth/{mount_path}config/mfa");
    let mut body = Map::new();
    body.insert("enabled".to_string(), Value::Bool(enabled));
    if !default_mount.is_empty() {
        body.insert("default_mount".to_string(), Value::String(default_mount));
    }
    make_request(&state, Operation::Write, path, Some(body)).await?;
    Ok(())
}

#[tauri::command]
pub async fn delete_user(state: State<'_, AppState>, mount_path: String, username: String) -> CmdResult<()> {
    let path = format!("auth/{mount_path}users/{username}");
    make_request(&state, Operation::Delete, path, None).await?;
    Ok(())
}

/// One SSO user directory record (`sys/sso/users`, T555): a principal that
/// has completed an OIDC or SAML login. Passwordless; never a credential.
#[derive(Serialize, Default, Debug, PartialEq)]
pub struct SsoUserInfo {
    pub username: String,
    /// `oidc/` or `saml/`: the mount the namespace assignment is keyed by.
    pub mount: String,
    pub auth_method: String,
    pub role: String,
    pub subject: String,
    pub email: String,
    /// `none`, `idp` or `admin`.
    pub email_source: String,
    pub first_login: String,
    pub last_login: String,
    pub login_count: u64,
    /// Admin-assigned policies added to the role's at each login (T571).
    /// Empty from a server that predates them.
    pub policies: Vec<String>,
    /// T590: the token is withheld until a second factor is verified.
    /// `false` from a server that predates it.
    pub mfa_required: bool,
    /// T590: the admin-bound TOTP key (engine mount + key name), empty when
    /// none is bound.
    pub totp_mount: String,
    pub totp_key: String,
    /// T590: security keys the principal enrolled; public metadata only.
    pub fido2_credentials: Vec<SsoFido2CredentialInfo>,
}

/// One enrolled security key as the admin route lists it (T590): never the
/// public key or its counter.
#[derive(Serialize, Default, Debug, PartialEq)]
pub struct SsoFido2CredentialInfo {
    pub id: String,
    pub label: String,
    pub created: String,
    pub last_used: String,
}

fn sso_user_from_map(data: &Map<String, Value>) -> SsoUserInfo {
    let get_str = |k: &str| data.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    SsoUserInfo {
        username: get_str("username"),
        mount: get_str("mount"),
        auth_method: get_str("auth_method"),
        role: get_str("role"),
        subject: get_str("subject"),
        email: get_str("email"),
        email_source: get_str("email_source"),
        first_login: get_str("first_login"),
        last_login: get_str("last_login"),
        login_count: data.get("login_count").and_then(|v| v.as_u64()).unwrap_or(0),
        policies: data
            .get("policies")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
            .unwrap_or_default(),
        mfa_required: data.get("mfa_required").and_then(Value::as_bool).unwrap_or(false),
        totp_mount: get_str("totp_mount"),
        totp_key: get_str("totp_key"),
        fido2_credentials: data
            .get("fido2_credentials")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_object())
                    .map(|c| {
                        let s = |k: &str| c.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
                        SsoFido2CredentialInfo {
                            id: s("id"),
                            label: s("label"),
                            created: s("created"),
                            last_used: s("last_used"),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default(),
    }
}

/// `sys/sso/users/<mount>/<name>`; `mount` may carry its trailing slash.
fn sso_user_path(mount: &str, username: &str) -> String {
    format!("sys/sso/users/{}/{username}", mount.trim_end_matches('/'))
}

/// `v2/sys/sso/users`: the whole SSO user directory. Root-namespace scoped,
/// like the namespace assignments it is edited alongside.
#[tauri::command]
pub async fn list_sso_users(state: State<'_, AppState>) -> CmdResult<Vec<SsoUserInfo>> {
    let resp = make_request_root(&state, Operation::Read, "sys/sso/users".to_string(), None).await?;
    let data = resp.and_then(|r| r.data).unwrap_or_default();
    Ok(data
        .get("records")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_object()).map(sso_user_from_map).collect())
        .unwrap_or_default())
}

/// What `update_sso_user` changes; `None` leaves a field alone.
#[derive(Default)]
struct SsoUserChanges {
    email: Option<String>,
    policies: Option<Vec<String>>,
    mfa_required: Option<bool>,
    /// Sent as a pair; both empty clears the binding (T590).
    totp: Option<(String, String)>,
    revoke_fido2: Option<Vec<String>>,
}

/// The write body of `update_sso_user`: only the fields being changed, so a
/// policies-only edit cannot clear the e-mail and vice versa.
fn sso_user_update_body(changes: SsoUserChanges) -> Result<Map<String, Value>, String> {
    let mut body = Map::new();
    if let Some(email) = changes.email {
        body.insert("email".to_string(), Value::String(email));
    }
    if let Some(policies) = changes.policies {
        body.insert("policies".to_string(), Value::Array(policies.into_iter().map(Value::String).collect()));
    }
    if let Some(required) = changes.mfa_required {
        body.insert("mfa_required".to_string(), Value::Bool(required));
    }
    if let Some((mount, key)) = changes.totp {
        body.insert("totp_mount".to_string(), Value::String(mount));
        body.insert("totp_key".to_string(), Value::String(key));
    }
    if let Some(ids) = changes.revoke_fido2.filter(|ids| !ids.is_empty()) {
        body.insert("revoke_fido2".to_string(), Value::Array(ids.into_iter().map(Value::String).collect()));
    }
    if body.is_empty() {
        return Err("nothing to update".to_string());
    }
    Ok(body)
}

/// Set (or, with `""`, clear) an SSO user's contact e-mail, and/or set (or,
/// with `[]`, clear) the policies added to the role's at their next login
/// (T571), and/or the second factor (T590): the MFA switch, a TOTP binding
/// (`totp_mount` + `totp_key`, both empty clear it) and security keys to
/// revoke. An admin-set address is kept across later logins.
// Each argument is a named IPC field the frontend sends; folding them into a
// struct would change the command's wire shape for every caller.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn update_sso_user(
    state: State<'_, AppState>,
    mount: String,
    username: String,
    email: Option<String>,
    policies: Option<Vec<String>>,
    mfa_required: Option<bool>,
    totp_mount: Option<String>,
    totp_key: Option<String>,
    revoke_fido2: Option<Vec<String>>,
) -> CmdResult<SsoUserInfo> {
    let totp = match (totp_mount, totp_key) {
        (None, None) => None,
        (m, k) => Some((m.unwrap_or_default(), k.unwrap_or_default())),
    };
    let body = sso_user_update_body(SsoUserChanges { email, policies, mfa_required, totp, revoke_fido2 })?;
    let resp = make_request_root(&state, Operation::Write, sso_user_path(&mount, &username), Some(body)).await?;
    let data = resp.and_then(|r| r.data).ok_or("sys/sso/users returned no record")?;
    Ok(sso_user_from_map(&data))
}

/// Remove an SSO user's directory record. Their namespace assignment and
/// identity entity are kept; the next SSO login recreates the record.
#[tauri::command]
pub async fn delete_sso_user(state: State<'_, AppState>, mount: String, username: String) -> CmdResult<()> {
    make_request_root(&state, Operation::Delete, sso_user_path(&mount, &username), None).await?;
    Ok(())
}

/// A principal's per-OS default resource accounts (Resource Connect). Empty
/// login-name fields mean "unconfigured" for that OS family. The Windows RDP
/// password is never returned as plaintext on this admin path — only
/// `has_windows_password` reports whether one is stored.
#[derive(Serialize, Default)]
pub struct DefaultAccountResult {
    pub linux: String,
    pub macos: String,
    pub windows: String,
    pub has_windows_password: bool,
}

fn default_account_path(mount_path: &str, username: &str) -> String {
    // Mirror the ns-assignment shape: `<mount>` carries its trailing slash so
    // the sys route splits `mount` from `name` on the first slash after it.
    format!("sys/identity/default-account/{mount_path}{username}")
}

fn account_field(data: &Option<&Map<String, Value>>, key: &str) -> String {
    data.and_then(|d| d.get(key)).and_then(|v| v.as_str()).unwrap_or("").trim().to_string()
}

fn account_bool(data: &Option<&Map<String, Value>>, key: &str) -> bool {
    data.and_then(|d| d.get(key)).and_then(|v| v.as_bool()).unwrap_or(false)
}

#[tauri::command]
pub async fn get_default_account(
    state: State<'_, AppState>,
    mount_path: String,
    username: String,
) -> CmdResult<DefaultAccountResult> {
    let resp = make_request_root(&state, Operation::Read, default_account_path(&mount_path, &username), None).await?;
    let data = resp.and_then(|r| r.data);
    let data_ref = data.as_ref();
    Ok(DefaultAccountResult {
        linux: account_field(&data_ref, "linux"),
        macos: account_field(&data_ref, "macos"),
        windows: account_field(&data_ref, "windows"),
        has_windows_password: account_bool(&data_ref, "has_windows_password"),
    })
}

/// The *calling* operator's own default accounts, resolved server-side from the
/// request token. Used by the Connect flow to decide whether to prompt for the
/// RDP password. The stored password itself is intentionally **not** surfaced
/// to the frontend — only `has_windows_password` — even though the underlying
/// `self` endpoint reveals it to the host (the connect path consumes it
/// directly in Rust).
#[tauri::command]
pub async fn get_default_account_self(state: State<'_, AppState>) -> CmdResult<DefaultAccountResult> {
    let resp = make_request(&state, Operation::Read, "sys/identity/default-account/self".to_string(), None).await?;
    let data = resp.and_then(|r| r.data);
    let data_ref = data.as_ref();
    Ok(DefaultAccountResult {
        linux: account_field(&data_ref, "linux"),
        macos: account_field(&data_ref, "macos"),
        windows: account_field(&data_ref, "windows"),
        has_windows_password: account_bool(&data_ref, "has_windows_password"),
    })
}

#[tauri::command]
pub async fn set_default_account(
    state: State<'_, AppState>,
    mount_path: String,
    username: String,
    linux: String,
    macos: String,
    windows: String,
    // `None` keeps the stored password untouched; `Some("")` clears it;
    // `Some(pw)` sets a new one. The GUI sends `None` unless the admin typed a
    // new password or asked to clear it.
    windows_password: Option<String>,
) -> CmdResult<()> {
    let mut body = Map::new();
    body.insert("linux".to_string(), Value::String(linux));
    body.insert("macos".to_string(), Value::String(macos));
    body.insert("windows".to_string(), Value::String(windows));
    if let Some(pw) = windows_password {
        body.insert("windows_password".to_string(), Value::String(pw));
    }
    make_request_root(&state, Operation::Write, default_account_path(&mount_path, &username), Some(body)).await?;
    Ok(())
}

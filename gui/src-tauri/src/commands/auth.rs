use bv_client::Operation;
use serde::Serialize;
use serde_json::{Map, Value};
use tauri::State;

use crate::error::CmdResult;
use crate::state::AppState;

use super::dispatch_with_token;

#[derive(Serialize)]
pub struct LoginResponse {
    pub token: String,
    pub policies: Vec<String>,
}

/// Liveness probe for the active session, consumed by the GUI's
/// session monitor. Reports whether the stored token still
/// authenticates, separating a genuinely expired/revoked token
/// (`reachable: true, valid: false` — the UI should bounce to login)
/// from a transient backend hiccup (`reachable: false` — the UI must
/// NOT log the operator out over a momentary network blip or a vault
/// that is briefly sealed).
#[derive(Serialize)]
pub struct TokenStatus {
    /// The token authenticated against `auth/token/lookup-self`.
    pub valid: bool,
    /// We got a definitive answer from the backend. When false, the
    /// probe could not reach the server / the vault was unavailable;
    /// `valid` is meaningless and the UI should leave auth untouched.
    pub reachable: bool,
    /// Remaining time-to-live in seconds, when the backend reports it.
    /// `0` (or absent) means a non-expiring token — NOT an expiry.
    pub ttl_seconds: Option<i64>,
    /// RFC3339 absolute expiry, when the backend reports it.
    pub expire_time: Option<String>,
}

#[tauri::command]
pub async fn token_status(state: State<'_, AppState>) -> CmdResult<TokenStatus> {
    let token = state.token.lock().await.clone();
    let Some(token) = token else {
        // No token on the Rust side but the UI thinks it is logged in
        // — a definitive "you are signed out".
        return Ok(TokenStatus { valid: false, reachable: true, ttl_seconds: None, expire_time: None });
    };

    match dispatch_with_token(&state, Operation::Read, "auth/token/lookup-self".to_string(), None, &token).await {
        Ok(Some(resp)) => {
            let data = resp.data.as_ref();
            let ttl_seconds = data.and_then(|d| d.get("ttl")).and_then(|v| v.as_i64());
            let expire_time = data
                .and_then(|d| d.get("expire_time"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            Ok(TokenStatus { valid: true, reachable: true, ttl_seconds, expire_time })
        }
        // A 200 with no body is not a valid lookup-self result.
        Ok(None) => Ok(TokenStatus { valid: false, reachable: true, ttl_seconds: None, expire_time: None }),
        Err(e) => {
            // Classify: an auth failure is a definitive expired/revoked
            // token (reachable, invalid). Anything else (connection
            // refused, timeout, sealed vault) is transient — report
            // unreachable so the UI keeps the session as-is.
            let msg = e.to_string().to_ascii_lowercase();
            let is_auth_failure = msg.contains("permission denied")
                || msg.contains("invalid token")
                || msg.contains("invalid")
                || msg.contains("expired")
                || msg.contains("unauthorized")
                || msg.contains("403");
            Ok(TokenStatus { valid: false, reachable: is_auth_failure, ttl_seconds: None, expire_time: None })
        }
    }
}

#[tauri::command]
pub async fn login_token(state: State<'_, AppState>, token: String) -> CmdResult<LoginResponse> {
    // Validate the token up-front by calling `auth/token/lookup-self`
    // with it. This is the Vault-compatible "introspect my own token"
    // endpoint — any valid token can read its own metadata, an
    // invalid one gets a "permission denied" / "invalid" error. Doing
    // the round-trip here turns a wrong token into an immediate
    // "Invalid token" login failure instead of letting the user
    // navigate to a page and get a confusing "Permission denied"
    // toast on the first data fetch.
    //
    // The response also carries the token's `policies`, which we
    // surface to the UI so role-gated routes (Admin sections, etc.)
    // render correctly from the moment of login rather than waiting
    // on a follow-up fetch.
    let resp = dispatch_with_token(&state, Operation::Read, "auth/token/lookup-self".to_string(), None, &token)
        .await
        .map_err(|e| {
            // Surface a more operator-friendly message than the raw
            // vault error for the common case — "permission denied"
            // on lookup-self means the token string didn't match
            // anything known, not that policy blocked the introspect.
            let msg = e.to_string().to_ascii_lowercase();
            if msg.contains("permission denied") || msg.contains("invalid") {
                crate::error::CommandError::from("Invalid token")
            } else {
                e
            }
        })?
        .ok_or_else(|| crate::error::CommandError::from("Invalid token"))?;

    // Extract policies from the response data. The shape is
    // `{data: {policies: [...], ...}}`. Missing/empty policies is
    // unusual but not fatal — we fall back to the default-policy
    // list so the UI still renders, and any policy-gated operation
    // will still be blocked server-side by ACL anyway.
    let policies: Vec<String> = resp
        .data
        .as_ref()
        .and_then(|d| d.get("policies"))
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|p| p.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_else(|| vec!["default".to_string()]);

    *state.token.lock().await = Some(token.clone());

    // Record the token sign-in on the server's login-audit trail so it
    // surfaces on the Admin → Audit page alongside password / FIDO2 /
    // SSO logins. Presenting a token is not a credential-backend login,
    // so the server has no other signal that a sign-in happened; this
    // explicit call after a successful `lookup-self` provides it. The
    // liveness probe (`token_status`) deliberately does NOT call this,
    // so repeated probes don't spam the trail. Best-effort — a failure
    // here (e.g. a token whose policy lacks the grant) must not block a
    // valid login.
    let _ = dispatch_with_token(&state, Operation::Write, "auth/token/audit-login".to_string(), None, &token).await;

    Ok(LoginResponse { token, policies })
}

#[tauri::command]
pub async fn login_userpass(
    state: State<'_, AppState>,
    username: String,
    password: String,
    totp_code: Option<String>,
) -> CmdResult<LoginResponse> {
    let mut body = Map::new();
    body.insert("password".to_string(), Value::String(password));
    // Second factor for accounts with TOTP MFA enabled; the server ignores it
    // otherwise, and refuses the login when it is required but absent.
    if let Some(code) = totp_code.map(|c| c.trim().to_string()).filter(|c| !c.is_empty()) {
        body.insert("totp_code".to_string(), Value::String(code));
    }

    // The username is a URI path segment. Trim accidental surrounding
    // whitespace (a stray space/newline from paste or autofill would
    // otherwise build an invalid URI -> `InvalidUriChar`) and
    // percent-encode it so any legitimate special character can't break
    // URL construction.
    let username = urlencoding::encode(username.trim());

    // Login endpoints take no token. Pass an empty string; both
    // EmbeddedBackend (just stores it on the Request) and
    // RemoteBackend (skips the X-BastionVault-Token header for
    // /login paths) handle it correctly.
    let resp = dispatch_with_token(&state, Operation::Write, format!("auth/userpass/login/{username}"), Some(body), "")
        .await?;

    match resp {
        Some(r) => {
            if let Some(auth) = r.auth {
                let token = auth.get("client_token").and_then(|v| v.as_str()).unwrap_or_default().to_string();
                let policies = auth
                    .get("policies")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                    .unwrap_or_default();
                if token.is_empty() {
                    return Err("Login failed: no token in auth response".into());
                }
                *state.token.lock().await = Some(token.clone());
                Ok(LoginResponse { token, policies })
            } else {
                // A refused login (bad credentials, missing/invalid TOTP code,
                // lockout) comes back as a data-only response carrying `error`.
                let reason = r.data.as_ref().and_then(|d| d.get("error")).and_then(|v| v.as_str());
                match reason {
                    Some(reason) => Err(format!("Login failed: {reason}").into()),
                    None => Err("Login failed: no auth in response".into()),
                }
            }
        }
        None => Err("Login failed: empty response".into()),
    }
}

#[tauri::command]
pub async fn get_current_token(state: State<'_, AppState>) -> CmdResult<Option<String>> {
    Ok(state.token.lock().await.clone())
}

#[tauri::command]
pub async fn logout(app: tauri::AppHandle, state: State<'_, AppState>) -> CmdResult<()> {
    // Revoke the session token server-side so it can't be reused after
    // logout, and so the revocation is recorded as a `logout` audit
    // event. Best-effort: a failed revoke (token already expired,
    // backend briefly unreachable) must not trap the user in a
    // logged-in UI, so we clear local state regardless. Routes through
    // the active backend, so it works in both embedded and remote mode.
    // The AI-assistant server serves this session only: stop it first, so
    // no assistant call races the revocation below.
    crate::mcp_host::session_ending(Some(&app), &state, "signed out");
    let token = state.token.lock().await.clone();
    if let Some(token) = token.filter(|t| !t.is_empty()) {
        let _ = dispatch_with_token(&state, Operation::Write, "auth/token/revoke-self".to_string(), None, &token).await;
    }
    *state.token.lock().await = None;
    // Reset the session's active namespace to root. It is otherwise sticky
    // for the whole process lifetime (only the switcher ever changes it), so
    // without this a sign-out inside a child namespace leaves the header in
    // place: the next login silently lands back in that namespace, and the
    // only recovery is a full app restart (which drops the AppState).
    *state.active_namespace.lock().await = None;
    state.active_namespace_generation.fetch_add(1, std::sync::atomic::Ordering::Release);
    // Extensibility v2: drop app-module instances + their windows.
    crate::plugin_apps::teardown_all(&app, &state).await;
    Ok(())
}

/// The `(mount, name)` pair the current session's token identifies its
/// principal by — the same pair a namespace assignment is keyed on.
///
/// Read straight off `auth/token/lookup-self`, which every valid token may
/// call, and keyed by the server's own `token_binding` functions (`username` /
/// `role_name`; a machine-only FerroGate session by its machine id; a combined
/// one by the user *and* the machine, T575). A token it cannot key (a raw root
/// token, a legacy token, a combined session minted before T575) reports
/// `known: false` — the caller must then explain the situation rather than
/// offer a fix that cannot be applied, because `token_operable_resolved`
/// cannot match an assignment to such a token either.
#[derive(Serialize)]
pub struct SessionPrincipal {
    /// Auth mount with its trailing slash (`"userpass/"`, `"approle/"`, …).
    /// For a combined FerroGate session, the user's mount.
    pub mount: String,
    /// Principal name within that mount.
    pub name: String,
    /// Both fields are non-empty and usable as an assignment key.
    pub known: bool,
    /// A combined FerroGate session's machine (`ferrogate/`, machine id); its
    /// assignment must cover a namespace as well as the user's. `None` otherwise.
    pub machine: Option<PrincipalKey>,
}

/// One namespace-assignment key.
#[derive(Serialize)]
pub struct PrincipalKey {
    pub mount: String,
    pub name: String,
}

#[tauri::command]
pub async fn session_principal(state: State<'_, AppState>) -> CmdResult<SessionPrincipal> {
    let resp = super::make_request_root(&state, Operation::Read, "auth/token/lookup-self".to_string(), None).await?;
    let meta = resp
        .and_then(|r| r.data)
        .and_then(|d| d.get("meta").cloned())
        .and_then(|v| match v {
            Value::Object(m) => Some(m),
            _ => None,
        })
        .unwrap_or_default();
    let meta: std::collections::HashMap<String, String> =
        meta.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.trim().to_string()))).collect();
    use bastion_vault::modules::namespace::token_binding::{assignment_principal, combined_assignment_principals};
    if let Some(combined) = combined_assignment_principals(&meta) {
        let ((mount, name), (machine_mount, machine_name)) = (combined.user, combined.machine);
        return Ok(SessionPrincipal {
            mount,
            name,
            known: true,
            machine: Some(PrincipalKey { mount: machine_mount, name: machine_name }),
        });
    }
    let (mount, name) = assignment_principal(&meta).unwrap_or_default();
    let known = !mount.is_empty() && !name.is_empty();
    Ok(SessionPrincipal { mount, name, known, machine: None })
}

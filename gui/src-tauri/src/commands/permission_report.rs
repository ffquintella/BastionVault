//! Permission validator (T573, `features/permission-validator.md`): thin
//! wrappers over the v2-only, sudo-gated `sys/permission-report` route. The
//! server computes everything; these commands only forward the request in the
//! session's active namespace (which scopes the report) and return its data.

use bv_client::Operation;
use serde_json::{Map, Value};
use tauri::State;

use crate::error::CmdResult;
use crate::state::AppState;

use super::make_request;

/// `GET sys/permission-report`: `{ user_mounts, approle_mounts, sso_mounts, machine_mounts,
/// machine_auth_available }`, the inputs of the page's pickers.
#[tauri::command]
pub async fn permission_report_options(state: State<'_, AppState>) -> CmdResult<Value> {
    let resp = make_request(&state, Operation::Read, "sys/permission-report".to_string(), None).await?;
    Ok(resp.and_then(|r| r.data).map(Value::Object).unwrap_or(Value::Null))
}

/// `POST sys/permission-report`: the report for a userpass user and, when
/// `machine_id` is given, a FerroGate machine; or, with `subject_type`
/// `approle`, for an AppRole role (`approle_mount`, `role_name`); with `sso`,
/// for an OIDC/SAML principal (`sso_mount`, `username`, optional `role_name`).
/// `login_namespace: None` lets the server pick where the login would land;
/// `Some("")` is the root. `share_paths` (T591) asks for a sharing check of each
/// namespace-qualified policy path (`share_checks` in the answer); blank entries
/// are dropped and an empty list is not sent.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn permission_report(
    state: State<'_, AppState>,
    subject_type: Option<String>,
    user_mount: Option<String>,
    username: Option<String>,
    approle_mount: Option<String>,
    sso_mount: Option<String>,
    role_name: Option<String>,
    login_namespace: Option<String>,
    machine_mount: Option<String>,
    machine_id: Option<String>,
    share_paths: Option<Vec<String>>,
) -> CmdResult<Value> {
    let mut body = Map::new();
    let mut put = |key: &str, value: Option<String>| {
        if let Some(v) = value.filter(|v| !v.trim().is_empty()) {
            body.insert(key.into(), Value::String(v));
        }
    };
    put("subject_type", subject_type);
    put("user_mount", user_mount);
    put("username", username);
    put("approle_mount", approle_mount);
    put("sso_mount", sso_mount);
    put("role_name", role_name);
    if machine_id.as_deref().is_some_and(|id| !id.trim().is_empty()) {
        put("machine_id", machine_id);
        put("machine_mount", machine_mount);
    }
    // `Some("")` names the root namespace, so it is sent as is (`put` skips blanks).
    if let Some(ns) = login_namespace {
        body.insert("login_namespace".into(), Value::String(ns));
    }
    let share_paths: Vec<Value> = share_paths
        .unwrap_or_default()
        .into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .map(Value::String)
        .collect();
    if !share_paths.is_empty() {
        body.insert("share_paths".into(), Value::Array(share_paths));
    }
    let resp = make_request(&state, Operation::Write, "sys/permission-report".to_string(), Some(body)).await?;
    Ok(resp.and_then(|r| r.data).map(Value::Object).unwrap_or(Value::Null))
}

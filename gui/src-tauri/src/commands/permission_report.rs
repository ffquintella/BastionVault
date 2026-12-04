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

/// `GET sys/permission-report`: `{ user_mounts, machine_mounts,
/// machine_auth_available }`, the inputs of the page's pickers.
#[tauri::command]
pub async fn permission_report_options(state: State<'_, AppState>) -> CmdResult<Value> {
    let resp = make_request(&state, Operation::Read, "sys/permission-report".to_string(), None).await?;
    Ok(resp.and_then(|r| r.data).map(Value::Object).unwrap_or(Value::Null))
}

/// `POST sys/permission-report`: the report for a userpass user and, when
/// `machine_id` is given, a FerroGate machine. `login_namespace: None` lets the
/// server pick where the user's login would land; `Some("")` is the root.
#[tauri::command]
pub async fn permission_report(
    state: State<'_, AppState>,
    user_mount: String,
    username: String,
    login_namespace: Option<String>,
    machine_mount: Option<String>,
    machine_id: Option<String>,
) -> CmdResult<Value> {
    let mut body = Map::new();
    body.insert("user_mount".into(), Value::String(user_mount));
    body.insert("username".into(), Value::String(username));
    if let Some(ns) = login_namespace {
        body.insert("login_namespace".into(), Value::String(ns));
    }
    if let Some(id) = machine_id.filter(|id| !id.trim().is_empty()) {
        body.insert("machine_id".into(), Value::String(id));
        if let Some(mount) = machine_mount.filter(|m| !m.trim().is_empty()) {
            body.insert("machine_mount".into(), Value::String(mount));
        }
    }
    let resp = make_request(&state, Operation::Write, "sys/permission-report".to_string(), Some(body)).await?;
    Ok(resp.and_then(|r| r.data).map(Value::Object).unwrap_or(Value::Null))
}

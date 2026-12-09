//! Tauri commands for the per-user-scoping GUI: entity introspection,
//! owner lookup, sharing CRUD, and admin ownership transfer.
//!
//! All calls route through the embedded vault's logical layer so the
//! same policy/scope/share evaluation a remote client sees applies to
//! local GUI calls too.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use bv_client::Operation;
use serde::Serialize;
use serde_json::{Map, Value};
use tauri::State;

use crate::error::CmdResult;
use crate::state::AppState;

use super::make_request;

fn b64url(path: &str) -> String {
    URL_SAFE_NO_PAD.encode(path.as_bytes())
}

// ── Entity self ────────────────────────────────────────────────────

#[derive(Serialize, Default)]
pub struct EntitySelf {
    pub entity_id: String,
    pub username: String,
    pub mount_path: String,
    pub role_name: String,
    pub primary_mount: String,
    pub primary_name: String,
    pub created_at: String,
}

/// Lightweight alias record for the GUI user-picker. Mirrors the
/// `EntityStore::AliasRecord` shape on the backend but kept separate
/// so the Tauri surface doesn't leak internal types.
#[derive(Serialize)]
pub struct EntityAliasInfo {
    pub mount: String,
    pub name: String,
    pub entity_id: String,
    /// Namespace the alias was read from (`""` = root). A namespaced
    /// listing also carries root's aliases, so the picker needs this
    /// to tell two same-named principals apart.
    pub namespace: String,
}

/// Enumerate every known alias so the frontend can resolve a login
/// to an `entity_id` without making operators paste raw UUIDs into
/// the share dialog. Hits `identity/entity/aliases`, which is ACL-
/// gated; callers without access get an empty list rather than a
/// leak.
///
/// Scoped to the session's active namespace, which the backend
/// answers with that namespace's aliases *plus* root's — see
/// `handle_entity_aliases_list`. Each record's `namespace` says which
/// keyspace it came from.
#[tauri::command]
pub async fn list_entity_aliases(state: State<'_, AppState>) -> CmdResult<Vec<EntityAliasInfo>> {
    let resp = make_request(&state, Operation::List, "identity/entity/aliases".into(), None).await?;
    let data = resp.and_then(|r| r.data).unwrap_or_default();
    let arr = data.get("aliases").and_then(|v| v.as_array()).cloned();
    let out = arr
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| {
            let o = v.as_object()?;
            Some(EntityAliasInfo {
                mount: o.get("mount").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                name: o.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                entity_id: o.get("entity_id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                namespace: o.get("namespace").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            })
        })
        .collect();
    Ok(out)
}

#[tauri::command]
pub async fn get_entity_self(state: State<'_, AppState>) -> CmdResult<EntitySelf> {
    let resp = make_request(&state, Operation::Read, "identity/entity/self".into(), None).await?;
    let data = resp.and_then(|r| r.data).ok_or("no data returned for entity/self")?;

    fn s(d: &Map<String, Value>, k: &str) -> String {
        d.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string()
    }

    Ok(EntitySelf {
        entity_id: s(&data, "entity_id"),
        username: s(&data, "username"),
        mount_path: s(&data, "mount_path"),
        role_name: s(&data, "role_name"),
        primary_mount: s(&data, "primary_mount"),
        primary_name: s(&data, "primary_name"),
        created_at: s(&data, "created_at"),
    })
}

// ── Owner lookup ───────────────────────────────────────────────────

#[derive(Serialize)]
pub struct OwnerInfo {
    pub target_kind: String,
    pub target: String,
    pub entity_id: String,
    pub owned: bool,
    pub created_at: String,
}

fn parse_owner(data: &Map<String, Value>) -> OwnerInfo {
    OwnerInfo {
        target_kind: data.get("target_kind").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        target: data.get("target").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        entity_id: data.get("entity_id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        owned: data.get("owned").and_then(|v| v.as_bool()).unwrap_or(false),
        created_at: data.get("created_at").and_then(|v| v.as_str()).unwrap_or("").to_string(),
    }
}

#[tauri::command]
pub async fn get_kv_owner(state: State<'_, AppState>, path: String) -> CmdResult<OwnerInfo> {
    let segment = b64url(&path);
    let resp = make_request(&state, Operation::Read, format!("identity/owner/kv/{segment}"), None).await?;
    let data = resp.and_then(|r| r.data).unwrap_or_default();
    Ok(parse_owner(&data))
}

#[tauri::command]
pub async fn get_resource_owner(state: State<'_, AppState>, name: String) -> CmdResult<OwnerInfo> {
    let resp = make_request(&state, Operation::Read, format!("identity/owner/resource/{name}"), None).await?;
    let data = resp.and_then(|r| r.data).unwrap_or_default();
    Ok(parse_owner(&data))
}

#[tauri::command]
pub async fn get_file_owner(state: State<'_, AppState>, id: String) -> CmdResult<OwnerInfo> {
    let resp = make_request(&state, Operation::Read, format!("identity/owner/file/{id}"), None).await?;
    let data = resp.and_then(|r| r.data).unwrap_or_default();
    Ok(parse_owner(&data))
}

// ── Sharing ────────────────────────────────────────────────────────

#[derive(Serialize)]
pub struct ShareEntry {
    pub target_kind: String,
    pub target_path: String,
    /// "entity" (default) | "group_user" | "group_app".
    pub grantee_kind: String,
    pub grantee_entity_id: String,
    pub granted_by_entity_id: String,
    pub capabilities: Vec<String>,
    pub granted_at: String,
    pub expires_at: String,
    pub expired: bool,
}

#[derive(Serialize, Default)]
pub struct SharePointer {
    pub target_kind: String,
    pub target_path: String,
    /// "entity" (default) | "group_user" | "group_app".
    pub grantee_kind: String,
}

fn parse_share(v: &Value) -> Option<ShareEntry> {
    let o = v.as_object()?;
    fn s(o: &Map<String, Value>, k: &str) -> String {
        o.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string()
    }
    let grantee_kind = {
        let s = s(o, "grantee_kind");
        if s.is_empty() {
            "entity".to_string()
        } else {
            s
        }
    };
    Some(ShareEntry {
        target_kind: s(o, "target_kind"),
        target_path: s(o, "target_path"),
        grantee_kind,
        grantee_entity_id: s(o, "grantee_entity_id"),
        granted_by_entity_id: s(o, "granted_by_entity_id"),
        capabilities: o
            .get("capabilities")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default(),
        granted_at: s(o, "granted_at"),
        expires_at: s(o, "expires_at"),
        expired: o.get("expired").and_then(|v| v.as_bool()).unwrap_or(false),
    })
}

#[tauri::command]
pub async fn list_shares_for_grantee(state: State<'_, AppState>, grantee: String) -> CmdResult<Vec<SharePointer>> {
    let resp = make_request(&state, Operation::List, format!("identity/sharing/by-grantee/{grantee}"), None).await?;
    let data = resp.and_then(|r| r.data).unwrap_or_default();
    let arr = data.get("entries").and_then(|v| v.as_array()).cloned();
    let out = arr
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| {
            let o = v.as_object()?;
            let gk = o.get("grantee_kind").and_then(|v| v.as_str()).unwrap_or("entity");
            Some(SharePointer {
                target_kind: o.get("target_kind").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                target_path: o.get("target_path").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                grantee_kind: if gk.is_empty() { "entity".to_string() } else { gk.to_string() },
            })
        })
        .collect();
    Ok(out)
}

/// Caller-introspecting "Shared with me" feed. Resolves the caller's
/// entity_id by alias when missing from the token, then unions direct
/// entity shares with group shares the caller is entitled to via the
/// `group_shared_resources` policy meta tag. See
/// `features/identity-groups.md` for the policy snippet.
#[derive(Serialize, Default)]
pub struct ShareForMeResponse {
    pub entity_id: String,
    pub group_shared_resources: bool,
    pub entries: Vec<SharePointer>,
}

#[tauri::command]
pub async fn list_shares_for_me(state: State<'_, AppState>) -> CmdResult<ShareForMeResponse> {
    let resp = make_request(&state, Operation::List, "identity/sharing/for-me".into(), None).await?;
    let data = resp.and_then(|r| r.data).unwrap_or_default();

    let entity_id = data.get("entity_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let group_shared_resources = data.get("group_shared_resources").and_then(|v| v.as_bool()).unwrap_or(false);
    let arr = data.get("entries").and_then(|v| v.as_array()).cloned();
    let entries = arr
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| {
            let o = v.as_object()?;
            let gk = o.get("grantee_kind").and_then(|v| v.as_str()).unwrap_or("entity");
            Some(SharePointer {
                target_kind: o.get("target_kind").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                target_path: o.get("target_path").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                grantee_kind: if gk.is_empty() { "entity".to_string() } else { gk.to_string() },
            })
        })
        .collect();

    Ok(ShareForMeResponse { entity_id, group_shared_resources, entries })
}

#[tauri::command]
pub async fn list_shares_for_target(
    state: State<'_, AppState>,
    kind: String,
    target_path: String,
) -> CmdResult<Vec<ShareEntry>> {
    let target = b64url(&target_path);
    let resp =
        make_request(&state, Operation::List, format!("identity/sharing/by-target/{kind}/{target}"), None).await?;
    let data = resp.and_then(|r| r.data).unwrap_or_default();
    let arr = data.get("entries").and_then(|v| v.as_array()).cloned();
    Ok(arr.unwrap_or_default().iter().filter_map(parse_share).collect())
}

#[tauri::command]
pub async fn put_share(
    state: State<'_, AppState>,
    kind: String,
    target_path: String,
    grantee: String,
    grantee_kind: Option<String>,
    capabilities: Vec<String>,
    expires_at: String,
) -> CmdResult<ShareEntry> {
    let target = b64url(&target_path);
    let grantee_kind = grantee_kind.unwrap_or_else(|| "entity".to_string());
    let mut body = Map::new();
    body.insert("target_kind".into(), Value::String(kind.clone()));
    body.insert("target_path".into(), Value::String(target_path));
    body.insert("grantee_kind".into(), Value::String(grantee_kind));
    body.insert("capabilities".into(), Value::Array(capabilities.into_iter().map(Value::String).collect()));
    if !expires_at.is_empty() {
        body.insert("expires_at".into(), Value::String(expires_at));
    }

    let resp = make_request(
        &state,
        Operation::Write,
        format!("identity/sharing/by-target/{kind}/{target}/{grantee}"),
        Some(body),
    )
    .await?;
    let data = resp.and_then(|r| r.data).ok_or("share write returned no data")?;
    parse_share(&Value::Object(data)).ok_or_else(|| "malformed share response".into())
}

#[tauri::command]
pub async fn delete_share(
    state: State<'_, AppState>,
    kind: String,
    target_path: String,
    grantee: String,
    grantee_kind: Option<String>,
) -> CmdResult<()> {
    let target = b64url(&target_path);
    let mut body = Map::new();
    if let Some(gk) = grantee_kind {
        body.insert("grantee_kind".into(), Value::String(gk));
    }
    make_request(
        &state,
        Operation::Delete,
        format!("identity/sharing/by-target/{kind}/{target}/{grantee}"),
        if body.is_empty() { None } else { Some(body) },
    )
    .await?;
    Ok(())
}

// ── Ownership transfer ────────────────────────────────────────────

#[tauri::command]
pub async fn transfer_kv_owner(state: State<'_, AppState>, path: String, new_owner_entity_id: String) -> CmdResult<()> {
    let mut body = Map::new();
    body.insert("path".into(), Value::String(path));
    body.insert("new_owner_entity_id".into(), Value::String(new_owner_entity_id));
    make_request(&state, Operation::Write, "sys/kv-owner/transfer".into(), Some(body)).await?;
    Ok(())
}

#[tauri::command]
pub async fn claim_kv_owner(state: State<'_, AppState>, path: String) -> CmdResult<()> {
    let mut body = Map::new();
    body.insert("path".into(), Value::String(path));
    make_request(&state, Operation::Write, "sys/kv-owner/claim".into(), Some(body)).await?;
    Ok(())
}

#[tauri::command]
pub async fn transfer_asset_group_owner(
    state: State<'_, AppState>,
    name: String,
    new_owner_entity_id: String,
) -> CmdResult<()> {
    let mut body = Map::new();
    body.insert("name".into(), Value::String(name));
    body.insert("new_owner_entity_id".into(), Value::String(new_owner_entity_id));
    make_request(&state, Operation::Write, "sys/asset-group-owner/transfer".into(), Some(body)).await?;
    Ok(())
}

/// Admin-only: overwrite the owner record of a file resource. There is
/// no `claim` endpoint for files (unlike KV), so the Files page rides
/// this one to claim by naming the caller's own entity.
#[tauri::command]
pub async fn transfer_file_owner(state: State<'_, AppState>, id: String, new_owner_entity_id: String) -> CmdResult<()> {
    let mut body = Map::new();
    body.insert("id".into(), Value::String(id));
    body.insert("new_owner_entity_id".into(), Value::String(new_owner_entity_id));
    make_request(&state, Operation::Write, "sys/file-owner/transfer".into(), Some(body)).await?;
    Ok(())
}

#[tauri::command]
pub async fn transfer_resource_owner(
    state: State<'_, AppState>,
    resource: String,
    new_owner_entity_id: String,
) -> CmdResult<()> {
    let mut body = Map::new();
    body.insert("resource".into(), Value::String(resource));
    body.insert("new_owner_entity_id".into(), Value::String(new_owner_entity_id));
    make_request(&state, Operation::Write, "sys/resource-owner/transfer".into(), Some(body)).await?;
    Ok(())
}

// ── Sharing rules and item locks (T591, features/sharing-rules.md) ──
//
// Leading-slash `/v2/` paths: the embedded backend reads `/v2/` as API
// version 2 and the remote backend sends a leading-slash path verbatim.
// The server is the enforcer; these only forward and return its data.

fn data_value(resp: Option<bv_client::JsonResponse>) -> Value {
    resp.and_then(|r| r.data).map(Value::Object).unwrap_or(Value::Null)
}

/// `LIST /v2/sys/sharing-rules`: `{ keys, rules, inherited }`. A missing
/// field is returned as an empty array so the page never branches on it.
#[tauri::command]
pub async fn list_sharing_rules(state: State<'_, AppState>) -> CmdResult<Value> {
    let resp = make_request(&state, Operation::List, "/v2/sys/sharing-rules".to_string(), None).await?;
    let mut data = resp.and_then(|r| r.data).unwrap_or_default();
    for key in ["keys", "rules", "inherited"] {
        if !data.get(key).is_some_and(Value::is_array) {
            data.insert(key.into(), Value::Array(Vec::new()));
        }
    }
    Ok(Value::Object(data))
}

/// `GET /v2/sys/sharing-rules/{name}`: one rule (see `SharingRule` in `types.ts`).
#[tauri::command]
pub async fn read_sharing_rule(state: State<'_, AppState>, name: String) -> CmdResult<Value> {
    let resp = make_request(&state, Operation::Read, format!("/v2/sys/sharing-rules/{name}"), None).await?;
    Ok(data_value(resp))
}

/// `POST /v2/sys/sharing-rules/{name}`. With `rule` the body is
/// `{"rule": "<HCL or JSON>"}`; otherwise `fields` (a JSON object with
/// `path`, `share`, `allowed_grantees`, ...) is sent as the body. Returns
/// `{ "rule": <written rule or null>, "warnings": [string] }`.
#[tauri::command]
pub async fn write_sharing_rule(
    state: State<'_, AppState>,
    name: String,
    rule: Option<String>,
    fields: Option<Value>,
) -> CmdResult<Value> {
    let mut body = Map::new();
    match (rule.filter(|r| !r.trim().is_empty()), fields) {
        (Some(text), _) => {
            body.insert("rule".into(), Value::String(text));
        }
        (None, Some(Value::Object(f))) => body = f,
        _ => return Err("a sharing rule needs `rule` text or `fields`".into()),
    }
    let resp = make_request(&state, Operation::Write, format!("/v2/sys/sharing-rules/{name}"), Some(body)).await?;
    let warnings = resp.as_ref().map(|r| r.warnings.clone()).unwrap_or_default();
    let mut out = Map::new();
    out.insert("rule".into(), data_value(resp));
    out.insert("warnings".into(), Value::Array(warnings.into_iter().map(Value::String).collect()));
    Ok(Value::Object(out))
}

/// `DELETE /v2/sys/sharing-rules/{name}`.
#[tauri::command]
pub async fn delete_sharing_rule(state: State<'_, AppState>, name: String) -> CmdResult<()> {
    make_request(&state, Operation::Delete, format!("/v2/sys/sharing-rules/{name}"), None).await?;
    Ok(())
}

fn lock_path(kind: &str, target_path: &str) -> String {
    format!("/v2/identity/sharing/locks/{kind}/{}", b64url(target_path))
}

/// `GET /v2/identity/sharing/locks/{kind}/{target}`: the target's sharing
/// status (`SharingStatus` in `types.ts`).
#[tauri::command]
pub async fn get_sharing_lock(state: State<'_, AppState>, kind: String, target_path: String) -> CmdResult<Value> {
    let resp = make_request(&state, Operation::Read, lock_path(&kind, &target_path), None).await?;
    Ok(data_value(resp))
}

/// `PUT` the lock (optional `reason`); answers the new sharing status.
#[tauri::command]
pub async fn set_sharing_lock(
    state: State<'_, AppState>,
    kind: String,
    target_path: String,
    reason: Option<String>,
) -> CmdResult<Value> {
    let mut body = Map::new();
    if let Some(r) = reason.filter(|r| !r.trim().is_empty()) {
        body.insert("reason".into(), Value::String(r));
    }
    let resp = make_request(
        &state,
        Operation::Write,
        lock_path(&kind, &target_path),
        if body.is_empty() { None } else { Some(body) },
    )
    .await?;
    Ok(data_value(resp))
}

/// `DELETE` the lock; answers the new sharing status.
#[tauri::command]
pub async fn clear_sharing_lock(state: State<'_, AppState>, kind: String, target_path: String) -> CmdResult<Value> {
    let resp = make_request(&state, Operation::Delete, lock_path(&kind, &target_path), None).await?;
    Ok(data_value(resp))
}

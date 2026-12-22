//! Tauri commands for Third Party Sharing (T614; routes in `docs/api.md`,
//! "Third Party Sharing"). The engine answers `/v2` only, from the root
//! namespace only, so every path is an absolute `/v2/third-party/...` sent
//! through [`make_request_root`], and a caller's name or id is one segment.

// The grant's token comes back once in `create`'s data and passes through to
// the dialog untouched: never logged, stored or cached here. No request type
// in this module derives `Debug`, so neither it nor a claim code can be
// formatted into a log line by accident.

use bv_client::{JsonResponse, Operation};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tauri::State;

use super::{idp::segment, make_request_root};
use crate::error::CmdResult;
use crate::state::AppState;

/// Mount path and type of the engine, as `docs/api.md` documents them.
const MOUNT: &str = "third-party";
/// The engine answers `v2` only; see the module docs.
const PREFIX: &str = "/v2/third-party";

/// Data plus the engine's warnings (the static-risk warning, "the token is
/// shown once", lease revokes that did not complete). The GUI shows them.
#[derive(Serialize, Default)]
pub struct ThirdPartyResponse {
    pub data: Value,
    pub warnings: Vec<String>,
}

impl From<Option<JsonResponse>> for ThirdPartyResponse {
    fn from(resp: Option<JsonResponse>) -> Self {
        match resp {
            Some(r) => {
                ThirdPartyResponse { data: r.data.map(Value::Object).unwrap_or(Value::Null), warnings: r.warnings }
            }
            None => ThirdPartyResponse::default(),
        }
    }
}

/// A `LIST` answer: the keys and the engine's per-key summary.
#[derive(Serialize, Default)]
pub struct ThirdPartyList {
    pub keys: Vec<String>,
    pub key_info: Map<String, Value>,
}

/// A viewer's public keys and the fingerprint its operator confirmed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewerKeys {
    pub kem_public_key: String,
    pub dsa_public_key: String,
    pub fingerprint: String,
}

impl ViewerKeys {
    fn body(self) -> Map<String, Value> {
        let mut body = Map::new();
        body.insert("kem_public_key".into(), Value::String(self.kem_public_key.trim().to_string()));
        body.insert("dsa_public_key".into(), Value::String(self.dsa_public_key.trim().to_string()));
        body.insert("fingerprint".into(), Value::String(self.fingerprint.trim().to_string()));
        body
    }
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GrantKind {
    Static,
    Dynamic,
}

/// Online (the default) or offline (T615): the static value sealed into the
/// token, for a viewer that allows it.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum GrantMode {
    #[default]
    Online,
    Offline,
}

/// `POST grants`. The engine validates every bound and refuses, never
/// clamps; this only shapes the body. The kind is always sent, so the
/// engine's static default never applies to a request the dialog built.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewGrant {
    pub viewer: String,
    pub item_path: String,
    pub kind: GrantKind,
    pub field: Option<String>,
    pub version: Option<u64>,
    pub max_uses: Option<u32>,
    /// Seconds.
    pub ttl: Option<u64>,
    #[serde(default)]
    pub acknowledge_static_risk: bool,
    pub label: Option<String>,
    pub claim_code: Option<String>,
    #[serde(default)]
    pub mode: GrantMode,
    #[serde(default)]
    pub acknowledge_offline_risk: bool,
}

impl NewGrant {
    fn body(self) -> Map<String, Value> {
        let mut body = Map::new();
        body.insert("viewer".into(), Value::String(self.viewer));
        body.insert("item_path".into(), Value::String(self.item_path));
        let kind = match self.kind {
            GrantKind::Static => "static",
            GrantKind::Dynamic => "dynamic",
        };
        body.insert("kind".into(), Value::String(kind.into()));
        if let Some(field) = self.field.filter(|f| !f.is_empty()) {
            body.insert("field".into(), Value::String(field));
        }
        if let Some(version) = self.version {
            body.insert("version".into(), Value::from(version));
        }
        if let Some(max_uses) = self.max_uses {
            body.insert("max_uses".into(), Value::from(max_uses));
        }
        if let Some(ttl) = self.ttl {
            body.insert("ttl".into(), Value::from(ttl));
        }
        // Only a static share carries the acknowledgement; the engine
        // records it for static grants only.
        if self.kind == GrantKind::Static {
            body.insert("acknowledge_static_risk".into(), Value::Bool(self.acknowledge_static_risk));
        }
        if let Some(label) = self.label.map(|l| l.trim().to_string()).filter(|l| !l.is_empty()) {
            body.insert("label".into(), Value::String(label));
        }
        if let Some(code) = self.claim_code.filter(|c| !c.is_empty()) {
            body.insert("claim_code".into(), Value::String(code));
        }
        // Sent only for an offline share; the engine's default is online.
        if self.mode == GrantMode::Offline {
            body.insert("mode".into(), Value::String("offline".into()));
            body.insert("acknowledge_offline_risk".into(), Value::Bool(self.acknowledge_offline_risk));
        }
        body
    }
}

fn path(rest: &str) -> String {
    format!("{PREFIX}/{rest}")
}

async fn call(
    state: &State<'_, AppState>,
    operation: Operation,
    rest: &str,
    body: Option<Map<String, Value>>,
) -> CmdResult<ThirdPartyResponse> {
    Ok(make_request_root(state, operation, path(rest), body).await?.into())
}

async fn list(state: &State<'_, AppState>, rest: &str) -> CmdResult<ThirdPartyList> {
    let resp = make_request_root(state, Operation::List, path(rest), None).await?;
    let data = resp.and_then(|r| r.data).unwrap_or_default();
    let keys = data
        .get("keys")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|k| k.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let key_info = match data.get("key_info") {
        Some(Value::Object(m)) => m.clone(),
        _ => Map::new(),
    };
    Ok(ThirdPartyList { keys, key_info })
}

/// Mount the engine at `third-party/` in the root namespace
/// (`sys/mounts/third-party`, `type = third-party`).
#[tauri::command]
pub async fn third_party_enable_mount(state: State<'_, AppState>) -> CmdResult<()> {
    let mut body = Map::new();
    body.insert("type".into(), Value::String(MOUNT.into()));
    body.insert("description".into(), Value::String("Third-party sharing (Share Viewers and grants)".into()));
    make_request_root(&state, Operation::Write, format!("sys/mounts/{MOUNT}"), Some(body)).await?;
    Ok(())
}

#[tauri::command]
pub async fn third_party_list_viewers(state: State<'_, AppState>) -> CmdResult<ThirdPartyList> {
    list(&state, "viewers").await
}

#[tauri::command]
pub async fn third_party_read_viewer(state: State<'_, AppState>, name: String) -> CmdResult<ThirdPartyResponse> {
    let name = segment("viewer name", &name)?;
    call(&state, Operation::Read, &format!("viewers/{name}"), None).await
}

#[tauri::command]
pub async fn third_party_register_viewer(
    state: State<'_, AppState>,
    name: String,
    keys: ViewerKeys,
) -> CmdResult<ThirdPartyResponse> {
    let name = segment("viewer name", &name)?;
    call(&state, Operation::Write, &format!("viewers/{name}"), Some(keys.body())).await
}

/// New keys, epoch + 1; the engine revokes the viewer's live grants.
#[tauri::command]
pub async fn third_party_rotate_viewer(
    state: State<'_, AppState>,
    name: String,
    keys: ViewerKeys,
) -> CmdResult<ThirdPartyResponse> {
    let name = segment("viewer name", &name)?;
    call(&state, Operation::Write, &format!("viewers/{name}/rotate"), Some(keys.body())).await
}

/// No new grant targets it, its requests are refused, its live grants are revoked.
#[tauri::command]
pub async fn third_party_disable_viewer(state: State<'_, AppState>, name: String) -> CmdResult<ThirdPartyResponse> {
    let name = segment("viewer name", &name)?;
    call(&state, Operation::Write, &format!("viewers/{name}/disable"), Some(Map::new())).await
}

/// Allow or forbid offline grants for a viewer (T615). Forbidding them
/// revokes the viewer's live offline grants.
#[tauri::command]
pub async fn third_party_set_viewer_offline(
    state: State<'_, AppState>,
    name: String,
    allowed: bool,
) -> CmdResult<ThirdPartyResponse> {
    let name = segment("viewer name", &name)?;
    let mut body = Map::new();
    body.insert("allowed".into(), Value::Bool(allowed));
    call(&state, Operation::Write, &format!("viewers/{name}/offline"), Some(body)).await
}

/// The public half of the vault's grant-signing key, for viewers to pin.
#[tauri::command]
pub async fn third_party_signing_key(state: State<'_, AppState>) -> CmdResult<ThirdPartyResponse> {
    call(&state, Operation::Read, "signing-key", None).await
}

#[tauri::command]
pub async fn third_party_list_grants(state: State<'_, AppState>) -> CmdResult<ThirdPartyList> {
    list(&state, "grants").await
}

/// The response's `token` is returned once and never stored by the vault;
/// it is handed to the dialog as is.
#[tauri::command]
pub async fn third_party_create_grant(state: State<'_, AppState>, request: NewGrant) -> CmdResult<ThirdPartyResponse> {
    segment("viewer name", &request.viewer)?;
    call(&state, Operation::Write, "grants", Some(request.body())).await
}

#[tauri::command]
pub async fn third_party_read_grant(state: State<'_, AppState>, id: String) -> CmdResult<ThirdPartyResponse> {
    let id = segment("grant id", &id)?;
    call(&state, Operation::Read, &format!("grants/{id}"), None).await
}

/// Revoke (`DELETE`). Never refused by an item lock or a sharing rule.
#[tauri::command]
pub async fn third_party_revoke_grant(state: State<'_, AppState>, id: String) -> CmdResult<ThirdPartyResponse> {
    let id = segment("grant id", &id)?;
    call(&state, Operation::Delete, &format!("grants/{id}"), None).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(kind: GrantKind) -> NewGrant {
        NewGrant {
            viewer: "acme".into(),
            item_path: "secret/team/db".into(),
            kind,
            field: Some(String::new()),
            version: None,
            max_uses: Some(3),
            ttl: Some(3600),
            acknowledge_static_risk: true,
            label: Some("  for ACME ".into()),
            claim_code: Some(String::new()),
            mode: GrantMode::Online,
            acknowledge_offline_risk: false,
        }
    }

    #[test]
    fn every_route_is_an_absolute_v2_third_party_path() {
        for rest in ["viewers", "viewers/acme/rotate", "viewers/acme/offline", "signing-key", "grants", "grants/x"] {
            assert!(path(rest).starts_with("/v2/third-party/"), "{rest}");
        }
    }

    #[test]
    fn a_grant_body_always_names_its_kind_and_drops_empty_optionals() {
        let body = grant(GrantKind::Static).body();
        assert_eq!(body["kind"], "static");
        assert_eq!(body["acknowledge_static_risk"], true);
        assert_eq!(body["label"], "for ACME");
        assert_eq!((body["max_uses"].as_u64(), body["ttl"].as_u64()), (Some(3), Some(3600)));
        assert!(!body.contains_key("field") && !body.contains_key("claim_code") && !body.contains_key("version"));

        assert!(!body.contains_key("mode") && !body.contains_key("acknowledge_offline_risk"), "online by default");

        let body = grant(GrantKind::Dynamic).body();
        assert_eq!(body["kind"], "dynamic");
        assert!(!body.contains_key("acknowledge_static_risk"), "only a static share carries it");
    }

    #[test]
    fn an_offline_grant_body_names_its_mode_and_acknowledgement() {
        let input = NewGrant { mode: GrantMode::Offline, acknowledge_offline_risk: true, ..grant(GrantKind::Static) };
        let body = input.body();
        assert_eq!((body["mode"].as_str(), body["acknowledge_offline_risk"].as_bool()), (Some("offline"), Some(true)));
        assert_eq!(body["acknowledge_static_risk"], true);
        let parsed: NewGrant = serde_json::from_str(
            r#"{"viewer":"a","item_path":"s/x","kind":"static","field":null,"version":null,"max_uses":null,
                "ttl":null,"label":null,"claim_code":null,"mode":"offline","acknowledge_offline_risk":true}"#,
        )
        .unwrap();
        assert!(parsed.mode == GrantMode::Offline && parsed.acknowledge_offline_risk);
        let bad = r#"{"viewer":"a","item_path":"s/x","kind":"static","mode":"sealed"}"#;
        assert!(serde_json::from_str::<NewGrant>(bad).is_err(), "an unknown mode is refused");
    }

    #[test]
    fn unknown_fields_and_kinds_are_refused() {
        let ok = r#"{"viewer":"a","item_path":"s/x","kind":"dynamic","field":null,"version":null,
                    "max_uses":null,"ttl":null,"label":null,"claim_code":null}"#;
        assert!(serde_json::from_str::<NewGrant>(ok).is_ok());
        assert!(serde_json::from_str::<NewGrant>(&ok.replace("dynamic", "offline")).is_err());
        assert!(serde_json::from_str::<NewGrant>(&ok.replace("\"ttl\"", "\"token\"")).is_err());
    }
}

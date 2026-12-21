//! Sharing rules (T591, `features/sharing-rules.md`): rules that describe data
//! by path and say whether its items may be shared (`deny` / `allow` /
//! `restrict`). Never attached to a principal; matched against the target of
//! a share and binding everyone. Stored in the system view under
//! `sharing/rules/root/<name>` and `sharing/rules/ns/<b64url(ns)>/<name>`.

use std::collections::BTreeSet;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use hcl::{Body, Expression, Structure};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::{
    bv_error_response_status, bv_error_string,
    errors::RvError,
    kernel_api::policy::SqlCapability,
    storage::{barrier_view::BarrierView, Storage, StorageEntry},
};

/// Version of a stored [`SharingRule`]. A record with another `v` is refused
/// on read, never skipped: an unreadable rule must not read as "no rule".
pub const SHARING_RULE_VERSION: u32 = 1;
/// Version of a rule that carries a third-party constraint (T613:
/// `deny_external_static`, `max_external_uses`). A rule without one is still
/// written as version 1; a build older than T613 refuses version 2, so it
/// refuses grants under the rule rather than ignore what it says.
pub const SHARING_RULE_VERSION_EXTERNAL: u32 = 2;
/// Most reveals a third-party grant may allow (`bv-engine-third-party`).
const MAX_EXTERNAL_USES: u64 = 100;
/// Version of a stored [`SharingLock`].
pub const SHARING_LOCK_VERSION: u32 = 1;
/// Sub-path of the system view holding every namespace's rules.
pub const RULES_SUB_PATH: &str = "sharing/rules/";
/// Longest rule name.
pub const MAX_NAME_LEN: usize = 128;
/// Longest `description`.
pub const MAX_DESCRIPTION_LEN: usize = 1024;
/// The share capabilities a `max_capabilities` list may name, besides `sql_*`.
const PLAIN_SHARE_CAPABILITIES: [&str; 6] = ["read", "list", "update", "delete", "create", "connect"];

/// What a rule says about sharing the targets it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShareEffect {
    /// Nobody may create or change a share.
    Deny,
    /// Neutral: documents intent; never overrides a `deny` or a `restrict`.
    Allow,
    /// Shares are allowed within the rule's ceilings.
    Restrict,
}

impl ShareEffect {
    pub fn as_str(self) -> &'static str {
        match self {
            ShareEffect::Deny => "deny",
            ShareEffect::Allow => "allow",
            ShareEffect::Restrict => "restrict",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "deny" => Some(ShareEffect::Deny),
            "allow" => Some(ShareEffect::Allow),
            "restrict" => Some(ShareEffect::Restrict),
            _ => None,
        }
    }
}

/// What a rule matches. A block so other selectors (tags) can be added; only
/// `path` exists. Unknown keys are refused, never ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleMatch {
    pub path: String,
}

/// One stored sharing rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharingRule {
    pub v: u32,
    pub name: String,
    /// The namespace the rule belongs to; `""` is the root namespace.
    #[serde(default)]
    pub namespace: String,
    #[serde(rename = "match")]
    pub matcher: RuleMatch,
    pub share: ShareEffect,
    /// `restrict` only: `entity:<id>`, `group_user:<name>`, `group_app:<name>`.
    #[serde(default)]
    pub allowed_grantees: Vec<String>,
    /// `restrict` only: share capability names.
    #[serde(default)]
    pub max_capabilities: Vec<String>,
    /// `restrict` only; implied by `max_ttl_secs`.
    #[serde(default)]
    pub require_expiry: bool,
    /// `restrict` only.
    #[serde(default)]
    pub max_ttl_secs: Option<u64>,
    /// `restrict` only (T613): a third-party share of a matching item must be
    /// a dynamic credential, never the stored (static) value.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deny_external_static: bool,
    /// `restrict` only (T613): the most reveals a third-party share of a
    /// matching item may allow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_external_uses: Option<u32>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub updated_by: String,
}

/// `name` in namespace `ns` as messages print it.
pub fn rule_label(ns: &str, name: &str) -> String {
    match ns.trim_matches('/') {
        "" => name.to_string(),
        ns => format!("{ns}/{name}"),
    }
}

fn ns_label(ns: &str) -> String {
    match ns.trim_matches('/') {
        "" => "(root)".to_string(),
        ns => ns.to_string(),
    }
}

/// `72h`, `90m`, `45s`: the largest whole unit up to hours, so `72h` round-trips.
pub fn format_ttl(secs: u64) -> String {
    if secs.is_multiple_of(3600) {
        format!("{}h", secs / 3600)
    } else if secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// HCL string literal: JSON quoting plus HCL's template escapes.
fn hcl_string(s: &str) -> String {
    let quoted = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string());
    quoted.replace("${", "$${").replace("%{", "%%{")
}

fn hcl_list(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|i| hcl_string(i)).collect();
    format!("[{}]", inner.join(", "))
}

impl SharingRule {
    /// Canonical HCL rendering; it parses back to the same rule.
    pub fn to_hcl(&self) -> String {
        let mut out = format!("sharing_rule {} {{\n", hcl_string(&self.name));
        out.push_str(&format!("  match {{\n    path = {}\n  }}\n", hcl_string(&self.matcher.path)));
        out.push_str(&format!("  share = {}\n", hcl_string(self.share.as_str())));
        if !self.allowed_grantees.is_empty() {
            out.push_str(&format!("  allowed_grantees = {}\n", hcl_list(&self.allowed_grantees)));
        }
        if !self.max_capabilities.is_empty() {
            out.push_str(&format!("  max_capabilities = {}\n", hcl_list(&self.max_capabilities)));
        }
        if self.require_expiry {
            out.push_str("  require_expiry = true\n");
        }
        if let Some(ttl) = self.max_ttl_secs {
            out.push_str(&format!("  max_ttl = {}\n", hcl_string(&format_ttl(ttl))));
        }
        if self.deny_external_static {
            out.push_str("  deny_external_static = true\n");
        }
        if let Some(uses) = self.max_external_uses {
            out.push_str(&format!("  max_external_uses = {uses}\n"));
        }
        if !self.description.is_empty() {
            out.push_str(&format!("  description = {}\n", hcl_string(&self.description)));
        }
        out.push_str("}\n");
        out
    }

    /// The rule as the admin API returns it.
    pub fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "namespace": self.namespace,
            "version": self.v,
            "match": { "path": self.matcher.path },
            "path": self.matcher.path,
            "share": self.share.as_str(),
            "allowed_grantees": self.allowed_grantees,
            "max_capabilities": self.max_capabilities,
            "require_expiry": self.require_expiry,
            "max_ttl": self.max_ttl_secs.map(format_ttl),
            "max_ttl_seconds": self.max_ttl_secs,
            "deny_external_static": self.deny_external_static,
            "max_external_uses": self.max_external_uses,
            "description": self.description,
            "hcl": self.to_hcl(),
            "updated_at": self.updated_at,
            "updated_by": self.updated_by,
        })
    }

    /// Does the rule constrain third-party shares (T613)? Such a rule is
    /// stored as [`SHARING_RULE_VERSION_EXTERNAL`].
    pub fn has_external_constraints(&self) -> bool {
        self.deny_external_static || self.max_external_uses.is_some()
    }

    /// Does the rule match any of `forms` (a target's policy paths)?
    pub fn matches_any(&self, forms: &[String]) -> bool {
        forms.iter().any(|f| pattern_matches(&self.matcher.path, f))
    }

    pub fn reference(&self) -> RuleRef {
        RuleRef {
            name: self.name.clone(),
            namespace: self.namespace.clone(),
            path: self.matcher.path.clone(),
            share: self.share,
        }
    }
}

// ── Parsing and validation ────────────────────────────────────────────────

/// The fields a rule is written with (HCL, JSON text or the API's fields).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleDraft {
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "match", default)]
    matcher: Option<RuleMatch>,
    /// Shorthand for `match { path = ... }`.
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    share: Option<String>,
    #[serde(default)]
    allowed_grantees: Vec<String>,
    #[serde(default)]
    max_capabilities: Vec<String>,
    #[serde(default)]
    require_expiry: bool,
    #[serde(default)]
    max_ttl: Option<String>,
    #[serde(default)]
    deny_external_static: bool,
    #[serde(default)]
    max_external_uses: Option<u64>,
    #[serde(default)]
    description: Option<String>,
}

fn invalid(msg: impl std::fmt::Display) -> RvError {
    bv_error_response_status!(400, format!("invalid sharing rule: {msg}"))
}

/// An HCL expression as JSON: strings, numbers, booleans, lists of those.
fn hcl_value(key: &str, expr: &Expression) -> Result<Value, RvError> {
    match expr {
        Expression::String(s) => Ok(Value::String(s.clone())),
        Expression::Bool(b) => Ok(Value::Bool(*b)),
        Expression::Number(n) => serde_json::to_value(n).map_err(|e| invalid(format!("{key}: {e}"))),
        Expression::Array(items) => {
            items.iter().map(|i| hcl_value(key, i)).collect::<Result<Vec<_>, _>>().map(Value::Array)
        }
        _ => Err(invalid(format!("{key} must be a literal string, boolean, number or list"))),
    }
}

/// The attributes and `match` block of one `sharing_rule` body as JSON. A
/// repeated key, an unknown block or a block label is refused.
fn hcl_body_to_json(body: &Body) -> Result<Map<String, Value>, RvError> {
    let mut out = Map::new();
    for structure in body.0.iter() {
        match structure {
            Structure::Attribute(attr) => {
                let key = attr.key.as_str();
                if out.contains_key(key) {
                    return Err(invalid(format!("{key} is set twice")));
                }
                out.insert(key.to_string(), hcl_value(key, &attr.expr)?);
            }
            Structure::Block(block) => {
                if block.identifier() != "match" || !block.labels().is_empty() {
                    return Err(invalid(format!(
                        "unexpected block {:?}: a sharing rule has one unlabelled `match` block",
                        block.identifier()
                    )));
                }
                if out.contains_key("match") {
                    return Err(invalid("`match` is set twice"));
                }
                let mut inner = Map::new();
                for s in block.body().0.iter() {
                    let Structure::Attribute(attr) = s else {
                        return Err(invalid("`match` takes attributes only"));
                    };
                    let key = attr.key.as_str();
                    if inner.contains_key(key) {
                        return Err(invalid(format!("match.{key} is set twice")));
                    }
                    inner.insert(key.to_string(), hcl_value(key, &attr.expr)?);
                }
                out.insert("match".into(), Value::Object(inner));
            }
        }
    }
    Ok(out)
}

/// A rule document: one `sharing_rule "<name>" { ... }` HCL block, or a JSON
/// object with the same fields (and optionally `name`).
fn parse_document(text: &str) -> Result<Map<String, Value>, RvError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(invalid("the rule document is empty"));
    }
    if trimmed.starts_with('{') {
        return match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Object(map)) => Ok(map),
            Ok(_) => Err(invalid("a JSON rule must be an object")),
            Err(e) => Err(invalid(format!("JSON: {e}"))),
        };
    }
    let body: Body = hcl::from_str(trimmed).map_err(|e| invalid(format!("HCL: {e}")))?;
    let mut blocks = Vec::new();
    for structure in body.0.iter() {
        match structure {
            Structure::Block(b) if b.identifier() == "sharing_rule" => blocks.push(b),
            Structure::Block(b) => {
                return Err(invalid(format!("unexpected block {:?}: expected `sharing_rule`", b.identifier())))
            }
            Structure::Attribute(a) => {
                return Err(invalid(format!("unexpected top-level attribute {:?}", a.key.as_str())))
            }
        }
    }
    let [block] = blocks.as_slice() else {
        return Err(invalid("a rule document holds exactly one `sharing_rule` block"));
    };
    let [label] = block.labels() else {
        return Err(invalid("`sharing_rule` takes exactly one label, the rule name"));
    };
    let mut map = hcl_body_to_json(block.body())?;
    if map.contains_key("name") {
        return Err(invalid("the name is the block label, not an attribute"));
    }
    map.insert("name".into(), Value::String(label.as_str().to_string()));
    Ok(map)
}

/// Lowercase, trimmed; `[a-z0-9]` then `[a-z0-9._-]`, at most [`MAX_NAME_LEN`].
pub fn validate_name(raw: &str) -> Result<String, RvError> {
    let name = raw.trim().to_lowercase();
    let ok_first = name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric());
    let ok_rest = name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !ok_first || !ok_rest || name.len() > MAX_NAME_LEN {
        return Err(invalid(format!(
            "name {raw:?}: use 1-{MAX_NAME_LEN} of a-z, 0-9, '.', '_' and '-', starting with a letter or digit"
        )));
    }
    Ok(name)
}

/// A policy-style glob: a trailing `*` (prefix), `+` segments, nothing else
/// special. Namespace-qualified: inside `ns` it must start with `<ns>/`.
pub fn validate_path(raw: &str, ns: &str) -> Result<String, RvError> {
    let path = raw.trim();
    if path.is_empty() {
        return Err(invalid("match.path is required"));
    }
    if path.starts_with('/') {
        return Err(invalid(format!("path {path:?}: no leading '/'")));
    }
    let body = path.strip_suffix('*').unwrap_or(path);
    if body.contains('*') {
        return Err(invalid(format!("path {path:?}: '*' is allowed only at the end")));
    }
    if path.ends_with("+*") {
        return Err(invalid(format!("path {path:?}: '+*' is forbidden")));
    }
    let segments: Vec<&str> = body.split('/').collect();
    for (i, seg) in segments.iter().enumerate() {
        let last = i + 1 == segments.len();
        if *seg == ".." || (seg.is_empty() && !last) {
            return Err(invalid(format!("path {path:?}: empty and '..' segments are refused")));
        }
    }
    let ns = ns.trim_matches('/');
    if !ns.is_empty() && !path.starts_with(&format!("{ns}/")) {
        return Err(invalid(format!(
            "path {path:?}: a rule in namespace {ns:?} must name a path under {ns}/ (rule paths are \
             namespace-qualified, like policy paths)"
        )));
    }
    Ok(path.to_string())
}

/// `entity:<id>` / `group:<name>` / `group_user:<name>` / `group_app:<name>`
/// → the stored form; group names lowercased.
pub fn normalize_grantee(raw: &str) -> Result<String, RvError> {
    let raw = raw.trim();
    let Some((kind, id)) = raw.split_once(':') else {
        return Err(invalid(format!(
            "grantee {raw:?}: write entity:<id>, group:<name> (a user group) or group_app:<name>"
        )));
    };
    let id = id.trim();
    if id.is_empty() || id.contains('/') {
        return Err(invalid(format!("grantee {raw:?}: the id or name is empty or holds '/'")));
    }
    match kind.trim() {
        "entity" => Ok(format!("entity:{id}")),
        "group" | "group_user" | "group-user" => Ok(format!("group_user:{}", id.to_lowercase())),
        "group_app" | "group-app" => Ok(format!("group_app:{}", id.to_lowercase())),
        other => Err(invalid(format!("grantee {raw:?}: unknown kind {other:?}"))),
    }
}

/// The stored-form grantee of a share: `grantee_kind` as the share API takes it.
pub fn grantee_key(grantee_kind: &str, id: &str) -> String {
    match grantee_kind.trim() {
        "group_user" | "group-user" => format!("group_user:{}", id.trim().to_lowercase()),
        "group_app" | "group-app" => format!("group_app:{}", id.trim().to_lowercase()),
        _ => format!("entity:{}", id.trim()),
    }
}

fn normalize_capability(raw: &str) -> Result<String, RvError> {
    let c = raw.trim().to_lowercase();
    if PLAIN_SHARE_CAPABILITIES.contains(&c.as_str()) || SqlCapability::parse(&c).is_some() {
        return Ok(c);
    }
    Err(invalid(format!(
        "capability {raw:?} is not a share capability (read, list, update, delete, create, connect, sql_*)"
    )))
}

fn sorted_unique(items: Vec<String>) -> Vec<String> {
    let set: BTreeSet<String> = items.into_iter().collect();
    set.into_iter().collect()
}

/// Parse a rule from `fields` (the API's body): either `rule` (an HCL or JSON
/// document) or the JSON fields themselves. `url_name` is the route's name;
/// a document naming another is refused. `ns` is the writer's namespace.
pub fn parse_rule(url_name: &str, ns: &str, fields: &Map<String, Value>) -> Result<SharingRule, RvError> {
    let url_name = validate_name(url_name)?;
    let doc = match fields.get("rule") {
        Some(Value::String(text)) => {
            if fields.keys().any(|k| k != "rule" && k != "name") {
                return Err(invalid("send either `rule` (a document) or the rule's fields, not both"));
            }
            parse_document(text)?
        }
        Some(_) => return Err(invalid("`rule` must be a string holding an HCL or JSON document")),
        None => fields.clone(),
    };
    let draft: RuleDraft = serde_json::from_value(Value::Object(doc)).map_err(|e| invalid(e.to_string()))?;
    if let Some(name) = &draft.name {
        if validate_name(name)? != url_name {
            return Err(invalid(format!("the document names rule {name:?} but the route names {url_name:?}")));
        }
    }
    let path = match (&draft.matcher, &draft.path) {
        (Some(_), Some(_)) => return Err(invalid("give `match.path` or `path`, not both")),
        (Some(m), None) => m.path.clone(),
        (None, Some(p)) => p.clone(),
        (None, None) => return Err(invalid("match.path is required")),
    };
    let path = validate_path(&path, ns)?;
    let share = draft.share.as_deref().map(str::trim).unwrap_or("");
    let share = ShareEffect::parse(share)
        .ok_or_else(|| invalid(format!("share = {share:?}: use \"deny\", \"allow\" or \"restrict\"")))?;

    let allowed_grantees =
        sorted_unique(draft.allowed_grantees.iter().map(|g| normalize_grantee(g)).collect::<Result<_, _>>()?);
    let max_capabilities =
        sorted_unique(draft.max_capabilities.iter().map(|c| normalize_capability(c)).collect::<Result<_, _>>()?);
    let max_ttl_secs = match draft.max_ttl.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        None => None,
        Some(t) => {
            let d = humantime::parse_duration(t).map_err(|e| invalid(format!("max_ttl {t:?}: {e}")))?;
            if d.as_secs() == 0 {
                return Err(invalid("max_ttl must be at least one second"));
            }
            Some(d.as_secs())
        }
    };
    let max_external_uses = match draft.max_external_uses {
        None => None,
        Some(n) if (1..=MAX_EXTERNAL_USES).contains(&n) => Some(n as u32),
        Some(n) => {
            return Err(invalid(format!("max_external_uses must be between 1 and {MAX_EXTERNAL_USES}, got {n}")))
        }
    };
    let constrained = !allowed_grantees.is_empty()
        || !max_capabilities.is_empty()
        || draft.require_expiry
        || max_ttl_secs.is_some()
        || draft.deny_external_static
        || max_external_uses.is_some();
    match share {
        ShareEffect::Restrict if !constrained => {
            return Err(invalid(
                "a `restrict` rule needs at least one of allowed_grantees, max_capabilities, require_expiry, \
                 max_ttl, deny_external_static, max_external_uses (a rule without one restricts nothing: use \
                 `allow`)",
            ))
        }
        ShareEffect::Deny | ShareEffect::Allow if constrained => {
            return Err(invalid(format!(
                "allowed_grantees, max_capabilities, require_expiry, max_ttl, deny_external_static and \
                 max_external_uses apply to `restrict` only, not to `{}`",
                share.as_str()
            )))
        }
        _ => {}
    }
    let description = draft.description.unwrap_or_default().trim().to_string();
    if description.len() > MAX_DESCRIPTION_LEN || description.chars().any(|c| c.is_control() && c != '\n') {
        return Err(invalid(format!("description: at most {MAX_DESCRIPTION_LEN} bytes, no control characters")));
    }
    let external = draft.deny_external_static || max_external_uses.is_some();
    Ok(SharingRule {
        // Write-new only where needed: a rule without a third-party
        // constraint stays readable by every build.
        v: if external { SHARING_RULE_VERSION_EXTERNAL } else { SHARING_RULE_VERSION },
        name: url_name,
        namespace: ns.trim_matches('/').to_string(),
        matcher: RuleMatch { path },
        share,
        allowed_grantees,
        max_capabilities,
        // `max_ttl` bounds an expiry, so it implies one.
        require_expiry: draft.require_expiry || max_ttl_secs.is_some(),
        max_ttl_secs,
        deny_external_static: draft.deny_external_static,
        max_external_uses,
        description,
        updated_at: String::new(),
        updated_by: String::new(),
    })
}

/// Does a rule `pattern` match the policy path `path`? The policy matcher:
/// a trailing `*` is a prefix match, `+` one non-empty segment
/// (`bv_policy_core::segments_match`), anything else literal.
pub fn pattern_matches(pattern: &str, path: &str) -> bool {
    let (body, prefix) = match pattern.strip_suffix('*') {
        Some(b) => (b, true),
        None => (pattern, false),
    };
    if !body.split('/').any(|s| s == "+") {
        return if prefix { path.starts_with(body) } else { path == body };
    }
    let rule: Vec<&str> = body.split('/').collect();
    let segs: Vec<&str> = path.split('/').collect();
    bv_policy_core::segments_match(&rule, prefix, &segs).is_some()
}

/// Can `pattern` match `prefix` (a mount path ending in `/`) or a path under
/// it? For the Permission Validator's per-mount listing.
pub fn pattern_reaches(pattern: &str, prefix: &str) -> bool {
    let body = pattern.strip_suffix('*').unwrap_or(pattern);
    let literal = body.split('+').next().unwrap_or("");
    literal.starts_with(prefix) || prefix.starts_with(literal)
}

/// Does `pattern` match every path under `prefix`? A prefix rule whose body
/// (no `+`) is a prefix of `prefix`.
pub fn pattern_covers(pattern: &str, prefix: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(body) if !body.split('/').any(|s| s == "+") => prefix.starts_with(body),
        _ => false,
    }
}

// ── Evaluation ────────────────────────────────────────────────────────────

/// A rule as a verdict names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRef {
    pub name: String,
    pub namespace: String,
    pub path: String,
    pub share: ShareEffect,
}

impl RuleRef {
    pub fn label(&self) -> String {
        rule_label(&self.namespace, &self.name)
    }

    pub fn to_json(&self) -> Value {
        json!({ "name": self.name, "namespace": self.namespace, "path": self.path, "share": self.share.as_str() })
    }
}

/// A per-item lock (T591), as the share store keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharingLock {
    pub v: u32,
    pub target_kind: String,
    pub target_path: String,
    pub locked_by: String,
    pub locked_at: String,
    #[serde(default)]
    pub reason: String,
}

/// The accumulated `restrict` ceilings that apply to one target.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ceiling {
    /// Labels of the `restrict` rules that contributed.
    pub rules: Vec<String>,
    /// `None`: unconstrained. `Some`: the intersection (may be empty).
    pub allowed_grantees: Option<BTreeSet<String>>,
    pub max_capabilities: Option<BTreeSet<String>>,
    pub require_expiry: bool,
    pub max_ttl_secs: Option<u64>,
    /// Labels of the rules that set `deny_external_static` (T613).
    pub deny_external_static_by: Vec<String>,
    /// The smallest `max_external_uses` (T613).
    pub max_external_uses: Option<u32>,
}

fn push_unique(list: &mut Vec<String>, label: &str) {
    if !list.iter().any(|l| l == label) {
        list.push(label.to_string());
    }
}

fn min_uses(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn intersect(acc: &mut Option<BTreeSet<String>>, next: BTreeSet<String>) {
    *acc = Some(match acc.take() {
        None => next,
        Some(prev) => prev.intersection(&next).cloned().collect(),
    });
}

fn min_ttl(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

impl Ceiling {
    fn add(&mut self, rule: &SharingRule) {
        let label = rule_label(&rule.namespace, &rule.name);
        if rule.deny_external_static {
            push_unique(&mut self.deny_external_static_by, &label);
        }
        if !self.rules.contains(&label) {
            self.rules.push(label);
        }
        // An empty list in a rule is "no constraint on this dimension".
        if !rule.allowed_grantees.is_empty() {
            intersect(&mut self.allowed_grantees, rule.allowed_grantees.iter().cloned().collect());
        }
        if !rule.max_capabilities.is_empty() {
            intersect(&mut self.max_capabilities, rule.max_capabilities.iter().cloned().collect());
        }
        self.require_expiry |= rule.require_expiry;
        self.max_ttl_secs = min_ttl(self.max_ttl_secs, rule.max_ttl_secs);
        self.max_external_uses = min_uses(self.max_external_uses, rule.max_external_uses);
    }

    fn merge(&mut self, other: &Ceiling) {
        for r in &other.rules {
            if !self.rules.contains(r) {
                self.rules.push(r.clone());
            }
        }
        if let Some(g) = &other.allowed_grantees {
            intersect(&mut self.allowed_grantees, g.clone());
        }
        if let Some(c) = &other.max_capabilities {
            intersect(&mut self.max_capabilities, c.clone());
        }
        self.require_expiry |= other.require_expiry;
        self.max_ttl_secs = min_ttl(self.max_ttl_secs, other.max_ttl_secs);
        for label in &other.deny_external_static_by {
            push_unique(&mut self.deny_external_static_by, label);
        }
        self.max_external_uses = min_uses(self.max_external_uses, other.max_external_uses);
    }

    pub fn to_json(&self) -> Value {
        let set = |s: &Option<BTreeSet<String>>| s.as_ref().map(|s| s.iter().cloned().collect::<Vec<_>>());
        json!({
            "rules": self.rules,
            "allowed_grantees": set(&self.allowed_grantees),
            "max_capabilities": set(&self.max_capabilities),
            "require_expiry": self.require_expiry,
            "max_ttl": self.max_ttl_secs.map(format_ttl),
            "max_ttl_seconds": self.max_ttl_secs,
            "deny_external_static": !self.deny_external_static_by.is_empty(),
            "max_external_uses": self.max_external_uses,
        })
    }

    /// Refuse a share outside the ceiling. `grantees` are the stored-form ids
    /// the share would name (as requested, and as re-pointed); one listed is
    /// enough. `capabilities` are normalized share capabilities; `expires_at`
    /// the share's RFC 3339 expiry (`""` for none). `start` is when the share
    /// counts from (now for a grant, `granted_at` for an existing share).
    pub fn check(
        &self,
        grantees: &[String],
        capabilities: &[String],
        expires_at: &str,
        start: DateTime<Utc>,
    ) -> Result<(), RvError> {
        let rules = self.rules.join(", ");
        if let Some(allowed) = &self.allowed_grantees {
            if !grantees.iter().any(|g| allowed.contains(g)) {
                let named = grantees.first().cloned().unwrap_or_default();
                let list = match allowed.is_empty() {
                    true => "no grantee (the rules' lists do not intersect)".to_string(),
                    false => allowed.iter().cloned().collect::<Vec<_>>().join(", "),
                };
                return Err(bv_error_response_status!(
                    403,
                    format!("sharing rule(s) {rules} allow sharing this target with {list} only, not with {named}")
                ));
            }
        }
        if let Some(max) = &self.max_capabilities {
            let over: Vec<&str> =
                capabilities.iter().filter(|c| !max.contains(c.as_str())).map(String::as_str).collect();
            if !over.is_empty() {
                let list = match max.is_empty() {
                    true => "nothing (the rules' lists do not intersect)".to_string(),
                    false => max.iter().cloned().collect::<Vec<_>>().join(", "),
                };
                return Err(bv_error_response_status!(
                    403,
                    format!(
                        "sharing rule(s) {rules} let a share of this target grant {list} only; refused: {}",
                        over.join(", ")
                    )
                ));
            }
        }
        let expires_at = expires_at.trim();
        if expires_at.is_empty() {
            if self.require_expiry {
                return Err(bv_error_response_status!(
                    403,
                    format!("sharing rule(s) {rules} require an expiry (`expires_at`) on every share of this target")
                ));
            }
            return Ok(());
        }
        if let Some(max) = self.max_ttl_secs {
            let exp = DateTime::parse_from_rfc3339(expires_at)
                .map_err(|e| bv_error_response_status!(400, format!("expires_at {expires_at:?}: {e}")))?
                .with_timezone(&Utc);
            let limit = start + chrono::Duration::seconds(i64::try_from(max).unwrap_or(i64::MAX / 4));
            if exp > limit {
                return Err(bv_error_response_status!(
                    403,
                    format!(
                        "sharing rule(s) {rules} cap a share of this target at {}; expires_at {expires_at} is later",
                        format_ttl(max)
                    )
                ));
            }
        }
        Ok(())
    }
}

/// What the lock and the rules say about sharing one target.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharingVerdict {
    pub lock: Option<SharingLock>,
    /// The asset-group member whose lock or rule refuses, when not the target.
    pub via_member: Option<String>,
    /// The first `deny` rule that matched (namespace order, then name).
    pub denied_by: Option<RuleRef>,
    /// Every rule that matched, any effect.
    pub matched: Vec<RuleRef>,
    pub ceiling: Option<Ceiling>,
}

/// Evaluate `rules` (the target's namespace chain) against the target's
/// policy paths `forms`, with its `lock`.
pub fn evaluate(rules: &[SharingRule], forms: &[String], lock: Option<SharingLock>) -> SharingVerdict {
    let mut verdict = SharingVerdict { lock, ..Default::default() };
    for rule in rules.iter().filter(|r| r.matches_any(forms)) {
        verdict.matched.push(rule.reference());
        match rule.share {
            ShareEffect::Deny if verdict.denied_by.is_none() => verdict.denied_by = Some(rule.reference()),
            ShareEffect::Restrict => verdict.ceiling.get_or_insert_with(Ceiling::default).add(rule),
            _ => {}
        }
    }
    verdict
}

impl SharingVerdict {
    /// `no` (locked or a `deny`), `restricted` (a ceiling applies) or `yes`.
    pub fn shareable(&self) -> &'static str {
        if self.lock.is_some() || self.denied_by.is_some() {
            "no"
        } else if self.ceiling.is_some() {
            "restricted"
        } else {
            "yes"
        }
    }

    /// Fold a member's verdict into an asset group's: a share of the group
    /// reaches the member, so its lock, `deny` and ceilings apply.
    pub fn absorb_member(&mut self, member: &str, other: SharingVerdict) {
        if self.lock.is_none() && self.denied_by.is_none() && (other.lock.is_some() || other.denied_by.is_some()) {
            self.via_member = Some(member.to_string());
            self.lock = other.lock;
            self.denied_by = other.denied_by;
        }
        for r in other.matched {
            if !self.matched.contains(&r) {
                self.matched.push(r);
            }
        }
        if let Some(c) = other.ceiling {
            self.ceiling.get_or_insert_with(Ceiling::default).merge(&c);
        }
    }

    /// The `403` a grant on this target gets, or `Ok` when neither a lock nor
    /// a `deny` applies. Binds every caller: no root, owner or administrator
    /// exception. `target` names it for the message.
    pub fn refuse_grant(&self, target: &str) -> Result<(), RvError> {
        let member = match &self.via_member {
            Some(m) => format!(" (through its member {m})"),
            None => String::new(),
        };
        if let Some(lock) = &self.lock {
            let reason = if lock.reason.is_empty() { String::new() } else { format!(" ({})", lock.reason) };
            return Err(bv_error_response_status!(
                403,
                format!(
                    "sharing is locked on {target}{member} since {}{reason}: nobody may create or change a share on \
                     it, its owner and administrators included; its owner or an administrator can unlock it \
                     (existing shares stay in effect and may still be listed and revoked)",
                    lock.locked_at
                )
            ));
        }
        if let Some(rule) = &self.denied_by {
            return Err(bv_error_response_status!(
                403,
                format!(
                    "sharing is refused on {target}{member} by sharing rule {} (namespace {}, path {}); it binds \
                     everyone, root and owners included, and only a sudo holder may change it (existing shares \
                     stay in effect and may still be listed and revoked)",
                    rule.name,
                    ns_label(&rule.namespace),
                    rule.path
                )
            ));
        }
        Ok(())
    }

    /// The target's sharing status as the lock route and the validator return it.
    pub fn to_json(&self) -> Map<String, Value> {
        let own_lock = self.lock.as_ref().filter(|_| self.via_member.is_none());
        let mut m = Map::new();
        m.insert("locked".into(), Value::Bool(own_lock.is_some()));
        m.insert("locked_by".into(), json!(own_lock.map(|l| l.locked_by.clone()).unwrap_or_default()));
        m.insert("locked_at".into(), json!(own_lock.map(|l| l.locked_at.clone()).unwrap_or_default()));
        m.insert("reason".into(), json!(own_lock.map(|l| l.reason.clone()).unwrap_or_default()));
        m.insert("shareable".into(), Value::String(self.shareable().to_string()));
        let refused_by = match (&self.lock, &self.denied_by) {
            (Some(_), _) => json!({ "kind": "lock", "member": self.via_member }),
            (None, Some(r)) => json!({
                "kind": "rule", "rule": r.name, "namespace": r.namespace, "path": r.path, "member": self.via_member,
            }),
            (None, None) => Value::Null,
        };
        m.insert("refused_by".into(), refused_by);
        m.insert("rules".into(), Value::Array(self.matched.iter().map(RuleRef::to_json).collect()));
        m.insert("ceiling".into(), self.ceiling.as_ref().map(Ceiling::to_json).unwrap_or(Value::Null));
        m
    }
}

// ── Storage ───────────────────────────────────────────────────────────────

/// The namespaces whose rules apply to a target in `ns`: the root, every
/// ancestor, `ns` itself, outermost first.
pub fn namespace_chain(ns: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut acc = String::new();
    for seg in ns.trim_matches('/').split('/').filter(|s| !s.is_empty()) {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        out.push(acc.clone());
    }
    out
}

fn ns_key_prefix(ns: &str) -> String {
    match ns.trim_matches('/') {
        "" => "root/".to_string(),
        ns => format!("ns/{}/", URL_SAFE_NO_PAD.encode(ns.as_bytes())),
    }
}

fn decode_rule(key: &str, bytes: &[u8]) -> Result<SharingRule, RvError> {
    let rule: SharingRule = serde_json::from_slice(bytes)
        .map_err(|e| bv_error_string!(format!("sharing rule record {key} is malformed ({e})")))?;
    if rule.v != SHARING_RULE_VERSION && rule.v != SHARING_RULE_VERSION_EXTERNAL {
        return Err(bv_error_string!(format!(
            "sharing rule record {key} has version {} and this build reads versions {SHARING_RULE_VERSION} and \
             {SHARING_RULE_VERSION_EXTERNAL}",
            rule.v
        )));
    }
    Ok(rule)
}

/// Every namespace's sharing rules, in the system view.
pub struct SharingRuleStore {
    view: BarrierView,
}

#[maybe_async::maybe_async]
impl SharingRuleStore {
    /// The store over `system_view` (the `sys/` barrier view).
    pub fn new(system_view: &BarrierView) -> Self {
        Self { view: system_view.new_sub_view(RULES_SUB_PATH) }
    }

    pub async fn get(&self, ns: &str, name: &str) -> Result<Option<SharingRule>, RvError> {
        let key = format!("{}{name}", ns_key_prefix(ns));
        match self.view.get(&key).await? {
            Some(entry) => decode_rule(&key, &entry.value).map(Some),
            None => Ok(None),
        }
    }

    /// The rules of `ns` itself, by name. Any unreadable record is an error.
    pub async fn list(&self, ns: &str) -> Result<Vec<SharingRule>, RvError> {
        let prefix = ns_key_prefix(ns);
        let mut keys = self.view.list(&prefix).await?;
        keys.sort();
        let mut out = Vec::new();
        for k in keys {
            if k.is_empty() || k.ends_with('/') {
                continue;
            }
            let key = format!("{prefix}{k}");
            if let Some(entry) = self.view.get(&key).await? {
                out.push(decode_rule(&key, &entry.value)?);
            }
        }
        Ok(out)
    }

    /// The rules that apply to a target in `ns`, in [`namespace_chain`] order.
    pub async fn chain(&self, ns: &str) -> Result<Vec<SharingRule>, RvError> {
        let mut out = Vec::new();
        for n in namespace_chain(ns) {
            out.extend(self.list(&n).await?);
        }
        Ok(out)
    }

    pub async fn put(&self, rule: &SharingRule) -> Result<(), RvError> {
        let key = format!("{}{}", ns_key_prefix(&rule.namespace), rule.name);
        self.view.put(&StorageEntry { key, value: serde_json::to_vec(rule)? }).await
    }

    /// Remove a rule; `false` when there was none.
    pub async fn delete(&self, ns: &str, name: &str) -> Result<bool, RvError> {
        let key = format!("{}{name}", ns_key_prefix(ns));
        if self.view.get(&key).await?.is_none() {
            return Ok(false);
        }
        self.view.delete(&key).await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests;

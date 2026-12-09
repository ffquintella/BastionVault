use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VersionMetadata {
    pub created_time: String,
    pub deletion_time: String,
    pub destroyed: bool,
    /// Username (or display name) of the token that created this version.
    /// `#[serde(default)]` keeps older on-disk metadata deserializable.
    #[serde(default)]
    pub username: String,
    /// "create" for the first version, "update" for subsequent versions,
    /// "restore" when the version is a copy of an earlier version.
    #[serde(default)]
    pub operation: String,
}

impl VersionMetadata {
    pub fn is_soft_deleted(&self) -> bool {
        !self.deletion_time.is_empty() && !self.destroyed
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub current_version: u64,
    pub oldest_version: u64,
    pub max_versions: u64,
    pub cas_required: bool,
    pub delete_version_after: String,
    pub created_time: String,
    pub updated_time: String,
    pub versions: HashMap<String, VersionMetadata>,
    /// Free-form labels an operator attaches to the secret for search and
    /// filtering (never part of a version, so editing them does not create
    /// one). `#[serde(default)]` keeps older on-disk metadata deserializable;
    /// the empty list is not written, so untagged records stay byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// Most tags one secret may carry.
pub const MAX_TAGS: usize = 32;
/// Longest single tag, in characters.
pub const MAX_TAG_LEN: usize = 48;

/// Validate and canonicalise a tag list: trimmed, lower-cased (tags match
/// case-insensitively), no control characters, duplicates dropped in order.
/// Errors are explicit rather than silently truncating the operator's input.
pub fn normalize_tags(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for t in raw {
        let t = t.trim().to_lowercase();
        if t.is_empty() {
            continue;
        }
        if t.chars().count() > MAX_TAG_LEN {
            return Err(format!("tag exceeds {MAX_TAG_LEN} characters"));
        }
        if t.chars().any(|c| c.is_control()) {
            return Err("tag contains a control character".to_string());
        }
        if !out.contains(&t) {
            out.push(t);
        }
    }
    if out.len() > MAX_TAGS {
        return Err(format!("a secret may carry at most {MAX_TAGS} tags"));
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineConfig {
    pub max_versions: u64,
    pub cas_required: bool,
    pub delete_version_after: String,
    /// Advisory list of environment names the GUI offers as a dropdown when
    /// editing per-environment secret values. Free-form env names are still
    /// accepted on writes — this list is a convenience, not a constraint.
    /// `#[serde(default)]` keeps older on-disk config deserializable.
    #[serde(default)]
    pub environments: Vec<String>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self { max_versions: 0, cas_required: false, delete_version_after: "0s".to_string(), environments: Vec::new() }
    }
}

#[cfg(test)]
mod tag_tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn normalize_trims_lowercases_and_dedupes() {
        assert_eq!(normalize_tags(&s(&[" Prod ", "prod", "DB", ""])).unwrap(), s(&["prod", "db"]));
    }

    #[test]
    fn normalize_rejects_oversize_control_and_too_many() {
        assert!(normalize_tags(&s(&[&"x".repeat(MAX_TAG_LEN + 1)])).is_err());
        assert!(normalize_tags(&s(&["a\nb"])).is_err());
        let many: Vec<String> = (0..=MAX_TAGS).map(|i| format!("t{i}")).collect();
        assert!(normalize_tags(&many).is_err());
    }

    #[test]
    fn old_metadata_without_tags_still_loads_and_untagged_stays_byte_identical() {
        let old = r#"{"current_version":1,"oldest_version":1,"max_versions":0,"cas_required":false,
            "delete_version_after":"0s","created_time":"t","updated_time":"t","versions":{}}"#;
        let m: SecretMetadata = serde_json::from_str(old).unwrap();
        assert!(m.tags.is_empty());
        assert!(!serde_json::to_string(&m).unwrap().contains("tags"));
        let mut m = m;
        m.tags = s(&["a"]);
        let back: SecretMetadata = serde_json::from_str(&serde_json::to_string(&m).unwrap()).unwrap();
        assert_eq!(back.tags, s(&["a"]));
    }
}

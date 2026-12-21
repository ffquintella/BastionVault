//! This file defines structures and implementations for handling security policies.
//!
//! The core components include:
//! - `PolicyType`: An enum representing different types of policies such as ACL, RGP, EGP, and Token.
//! - `Policy`: A struct that represents a security policy, encompassing a name, type, and rules associated with specific paths.
//! - `PolicyPathRules`: A struct that defines rules and permissions for individual paths within a policy.
//! - `Permissions`: A struct managing capabilities and parameter rules for policies, including allowed, denied, and required parameters.
//! - `Capability`: An enum representing various capabilities (e.g., Read, Write, Delete) that can be associated with a policy path.
//!
//! Key functionality:
//! - Parsing policies from strings using the `FromStr` trait, supporting HCL formats.
//! - Checking permissions against requests to determine allowed operations.
//! - Merging permissions from multiple sources, ensuring correct precedence and handling of capabilities.
//! - Managing and querying capabilities as bitmaps, converting between bit representations and string lists.
//! - Handling parameter rules, including merging and checking against allowed and denied lists.

use std::{collections::HashMap, str::FromStr, time::Duration};

use better_default::Default;
use bv_policy_core::Merge;
use dashmap::DashMap;
use derive_more::Display;
use hcl::{Body, Expression};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use strum::IntoEnumIterator;
use strum_macros::{Display as StrumDisplay, EnumIter, EnumString};

use super::{acl::ACLResults, core_bridge};
// `Permissions::check` no longer names an operation itself (the decision is
// `bv_policy_core::check`), but the tests below reach `Operation` through
// `use super::*`.
#[cfg(test)]
use crate::logical::Operation;
use crate::{
    bv_error_string,
    errors::RvError,
    logical::{auth::PolicyInfo, Request, Response},
    utils::{deserialize_duration, string::ensure_no_leading_slash},
};

#[derive(Display, Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyType {
    #[display("acl")]
    Acl,
    #[display("rgp")]
    Rgp,
    #[display("egp")]
    Egp,
    #[display("token")]
    Token,
}

#[derive(Debug, Copy, Clone, Default, Serialize, Deserialize)]
pub struct SentinelPolicy {}

/// The `Policy` struct holds the main policy details including its rules and configurations.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub sentinal_policy: SentinelPolicy,
    pub name: String,
    pub paths: Vec<PolicyPathRules>,
    pub raw: String,
    #[default(PolicyType::Acl)]
    pub policy_type: PolicyType,
    pub templated: bool,
    /// Free-form tag map populated from the optional top-level
    /// `metadata { key = "value" ... }` block in HCL. Used for
    /// declarative opt-ins that the ACL evaluator looks up by key —
    /// today only `group_shared_resources = "true"` is consumed (see
    /// `features/identity-groups.md`), but additional flags can land
    /// here without changing the on-disk format.
    pub metadata: HashMap<String, String>,
    /// `(path, capability)` for every [`RETIRED_CAPABILITIES`] name the text
    /// carried (T591). Dropped from the rules, so it grants and refuses
    /// nothing; kept so a read can warn and a write can refuse it.
    pub retired_capabilities: Vec<(String, String)>,
}

/// Describes rules associated with specific paths in a policy.
#[derive(Debug, Clone, Default)]
pub struct PolicyPathRules {
    pub path: String,
    pub permissions: Permissions,
    pub capabilities: Vec<Capability>,
    pub is_prefix: bool,
    pub has_segment_wildcards: bool,
    pub min_wrapping_ttl: Duration,
    pub max_wrapping_ttl: Duration,
    /// Asset-group membership filter. When non-empty, the rule's
    /// capabilities apply only if the request target is a member of at
    /// least one listed asset-group. Empty means the rule is ungated and
    /// behaves like a literal path rule (legacy semantics).
    pub groups: Vec<String>,
    /// Ownership-scope filter. When non-empty, the rule's
    /// capabilities apply only when the target's owner matches one of
    /// the listed scopes. Supported values:
    ///   - "owner"  — target's `owner_entity_id` == caller's entity_id
    ///   - "shared" — (future) an explicit SecretShare exists
    ///   - "any"    — equivalent to omitting `scopes` entirely
    ///
    /// Multiple scopes are additive (OR). Empty means legacy
    /// unscoped semantics (no ownership check).
    pub scopes: Vec<String>,
}

/// Structure holding permissions and associated configurations.
#[derive(Debug, Clone, Default)]
pub struct Permissions {
    pub capabilities_bitmap: u32,
    pub min_wrapping_ttl: Duration,
    pub max_wrapping_ttl: Duration,
    pub allowed_parameters: HashMap<String, Vec<Value>>,
    pub denied_parameters: HashMap<String, Vec<Value>>,
    pub required_parameters: Vec<String>,
    pub granting_policies_map: DashMap<u32, Vec<PolicyInfo>>,
    /// Asset-group filter for this permission. Empty means ungated.
    /// Set from the policy path rule's `groups = [...]` attribute.
    /// Evaluated at authorize time against `Request::asset_groups`.
    pub groups: Vec<String>,
    /// Ownership-scope filter. Empty means unscoped. Set from the
    /// policy path rule's `scopes = [...]` attribute. Evaluated at
    /// authorize time against `Request::asset_owner` and (future)
    /// share records.
    pub scopes: Vec<String>,
}

// Configuration struct used to parse policy data from HCL.
#[derive(Debug, Default, Deserialize)]
struct PolicyConfig {
    pub name: String,
    pub path: HashMap<String, PolicyPathConfig>,
    /// Top-level `metadata { ... }` block. Captured during parsing
    /// from a sibling `metadata` HCL block (see `Policy::parse`) and
    /// surfaced on `Policy::metadata` for downstream consumers.
    pub metadata: HashMap<String, String>,
    /// Retired capability names found in path blocks, `(path, name)` (T591).
    #[serde(skip)]
    pub retired: Vec<(String, String)>,
}

// Path-specific configuration used in policy definitions.
#[derive(Debug, Deserialize)]
struct PolicyPathConfig {
    #[serde(default)]
    pub policy: Option<OldPathPolicy>,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    #[serde(default, deserialize_with = "deserialize_duration")]
    pub min_wrapping_ttl: Duration,
    #[serde(default, deserialize_with = "deserialize_duration")]
    pub max_wrapping_ttl: Duration,
    #[serde(default)]
    pub allowed_parameters: HashMap<String, Vec<Value>>,
    #[serde(default)]
    pub denied_parameters: HashMap<String, Vec<Value>>,
    #[serde(default)]
    pub required_parameters: Vec<String>,
    /// Asset-group membership filter. When non-empty, the rule's
    /// capabilities only grant when the request target is a member of
    /// at least one listed group. See `features/resource-groups.md`.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Ownership-scope filter. See `features/per-user-scoping.md`.
    /// Supported values: "owner", "shared", "any".
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// Enumeration of backwards capabilities, old-style policies.
#[derive(Debug, StrumDisplay, Copy, Clone, PartialEq, Eq, EnumString, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OldPathPolicy {
    #[strum(to_string = "deny")]
    Deny,
    #[strum(to_string = "read")]
    Read,
    #[strum(to_string = "write")]
    Write,
    #[strum(to_string = "sudo")]
    Sudo,
}

/// Enumeration of possible capabilities, supporting string conversion and iteration.
#[derive(Debug, StrumDisplay, Copy, Clone, PartialEq, Eq, EnumString, EnumIter, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u32)]
pub enum Capability {
    #[strum(to_string = "deny")]
    Deny = 1 << 0,
    #[strum(to_string = "create")]
    Create = 1 << 1,
    #[strum(to_string = "read")]
    Read = 1 << 2,
    #[strum(to_string = "update")]
    Update = 1 << 3,
    #[strum(to_string = "delete")]
    Delete = 1 << 4,
    #[strum(to_string = "list")]
    List = 1 << 5,
    #[strum(to_string = "sudo")]
    Sudo = 1 << 6,
    #[strum(to_string = "patch")]
    Patch = 1 << 7,
    #[strum(to_string = "root")]
    Root = 1 << 8,
    #[strum(to_string = "connect")]
    Connect = 1 << 9,
    // SQL browser capabilities (features/sql-browser.md §3.1, §9.1). Probe-only
    // like `connect`: no request operation requires one, and no old-style
    // `policy = ...` expands to one. Each needs its own serde name, because
    // HCL reaches this enum through serde and `rename_all = "lowercase"` would
    // spell `SqlSelect` as `sqlselect`.
    #[strum(to_string = "sql_select")]
    #[serde(rename = "sql_select")]
    SqlSelect = 1 << 10,
    #[strum(to_string = "sql_insert")]
    #[serde(rename = "sql_insert")]
    SqlInsert = 1 << 11,
    #[strum(to_string = "sql_update")]
    #[serde(rename = "sql_update")]
    SqlUpdate = 1 << 12,
    #[strum(to_string = "sql_delete")]
    #[serde(rename = "sql_delete")]
    SqlDelete = 1 << 13,
    #[strum(to_string = "sql_alter")]
    #[serde(rename = "sql_alter")]
    SqlAlter = 1 << 14,
    #[strum(to_string = "sql_create")]
    #[serde(rename = "sql_create")]
    SqlCreate = 1 << 15,
    #[strum(to_string = "sql_drop")]
    #[serde(rename = "sql_drop")]
    SqlDrop = 1 << 16,
    #[strum(to_string = "sql_execute")]
    #[serde(rename = "sql_execute")]
    SqlExecute = 1 << 17,
    #[strum(to_string = "sql_admin")]
    #[serde(rename = "sql_admin")]
    SqlAdmin = 1 << 18,
    #[strum(to_string = "sql_export")]
    #[serde(rename = "sql_export")]
    SqlExport = 1 << 19,
    #[strum(to_string = "sql_script")]
    #[serde(rename = "sql_script")]
    SqlScript = 1 << 20,
    // Sharing capability (T588, features/per-user-scoping.md §5). Probe-only
    // like `connect`: no request operation requires it, no old-style
    // `policy = ...` expands to it, and it implies no read or write. Bit 22
    // (`unsharable` until T591) is reserved: see `RETIRED_CAPABILITIES`.
    #[strum(to_string = "share")]
    Share = 1 << 21,
    // External sharing capability (T611, features/third-party-sharing.md).
    // Probe-only like `share`, and separate from it: `share` shares with
    // identities, `share-external` publishes to a person outside the vault
    // through a third-party grant. Neither implies the other, and no share
    // record conveys it. The hyphenated name needs its own serde spelling.
    #[strum(to_string = "share-external")]
    #[serde(rename = "share-external")]
    ShareExternal = 1 << 23,
}

/// Capability names a stored policy may still carry but that no longer mean
/// anything: `unsharable` (T588, shipped in 0.53.0) left user policies with
/// T591, because whether an item may be shared is a property of the item
/// (sharing rules and item locks, features/sharing-rules.md). The parser drops
/// them and records them in [`Policy::retired_capabilities`] (read-old); the
/// policy write API refuses a policy naming one (write-new).
pub const RETIRED_CAPABILITIES: [&str; 1] = ["unsharable"];

impl Capability {
    /// Converts a capability to its bit representation.
    pub fn to_bits(&self) -> u32 {
        *self as u32
    }

    /// One of the eleven SQL capabilities (features/sql-browser.md §3.1).
    pub fn is_sql(&self) -> bool {
        self.to_bits() & bv_policy_core::CAP_SQL_ALL != 0
    }

    /// The policy capability for a SQL capability named in the kernel contract.
    /// Exhaustive, so a new contract variant does not compile until mapped.
    pub fn from_sql(cap: crate::kernel_api::policy::SqlCapability) -> Capability {
        use crate::kernel_api::policy::SqlCapability as S;
        match cap {
            S::Select => Capability::SqlSelect,
            S::Insert => Capability::SqlInsert,
            S::Update => Capability::SqlUpdate,
            S::Delete => Capability::SqlDelete,
            S::Alter => Capability::SqlAlter,
            S::Create => Capability::SqlCreate,
            S::Drop => Capability::SqlDrop,
            S::Execute => Capability::SqlExecute,
            S::Admin => Capability::SqlAdmin,
            S::Export => Capability::SqlExport,
            S::Script => Capability::SqlScript,
        }
    }
}

/// Drop every [`RETIRED_CAPABILITIES`] string from a path block's
/// `capabilities` list (T591, read-old). Returns the names dropped and whether
/// the block is left with nothing else to say: its list held only retired
/// names and it has no old-style `policy = ...`. Only a literal array is
/// inspected: that is the only shape serde accepts for the field, so anything
/// else fails its normal deserialization afterwards.
fn strip_retired_capabilities(body: &mut Body) -> (Vec<String>, bool) {
    let mut dropped = Vec::new();
    let mut left_empty = false;
    let has_old_style = body.0.iter().any(|s| matches!(s, hcl::Structure::Attribute(a) if a.key.as_str() == "policy"));
    for structure in body.0.iter_mut() {
        let hcl::Structure::Attribute(attr) = structure else {
            continue;
        };
        if attr.key.as_str() != "capabilities" {
            continue;
        }
        if let Expression::Array(items) = &mut attr.expr {
            items.retain(|item| match item {
                Expression::String(name) if RETIRED_CAPABILITIES.contains(&name.as_str()) => {
                    if !dropped.contains(name) {
                        dropped.push(name.clone());
                    }
                    false
                }
                _ => true,
            });
            left_empty = items.is_empty();
        }
    }
    let emptied = !dropped.is_empty() && left_empty && !has_old_style;
    (dropped, emptied)
}

impl FromStr for Policy {
    type Err = RvError;

    /// Parses a string into a Policy struct. The input string can be in HCL format.
    /// It constructs a `Policy` object by parsing paths and associated configurations from the input.
    ///
    /// # Arguments
    ///
    /// * `s` - A string slice that holds the representation of the policy configuration.
    ///
    /// # Returns
    ///
    /// * `Ok(Policy)` if parsing succeeds.
    /// * `Err(RvError)` if the input string is malformed or if there are invalid configurations.
    ///
    /// # Errors
    ///
    /// * Returns an error if path contains invalid wildcards (`+*`).
    /// * Returns an error if `allowed_parameters` or `denied_parameters` are not arrays.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::str::FromStr;
    /// use bastion_vault::modules::policy::Policy;
    ///
    /// let policy_str = r#"
    /// path "secret/*" {
    ///     capabilities = ["read", "list"]
    ///     min_wrapping_ttl = "1h"
    ///     max_wrapping_ttl = "24h"
    ///     allowed_parameters = {"key1" = ["value1", "value2"]}
    ///     denied_parameters = {"key2" = ["value3", "value4"]}
    ///     required_parameters = ["param1", "param2"]
    /// }
    /// "#;
    ///
    /// let policy = Policy::from_str(policy_str);
    /// assert!(policy.is_ok());
    /// ```
    fn from_str(s: &str) -> Result<Self, RvError> {
        let policy_config = Policy::parse(s)?;

        let mut policy = Policy::default();
        policy.raw = s.to_string();
        policy.name.clone_from(&policy_config.name);

        policy.init(&policy_config)?;
        policy.retired_capabilities.clone_from(&policy_config.retired);

        // Auto-detect templated paths (e.g. `secret/data/users/{{username}}/*`)
        // so callers don't need to set `templated = true` explicitly. The
        // PolicyStore consults this flag in `new_acl_for_request` to decide
        // whether to run substitution. False positives are harmless — the
        // substitution pass is a no-op for policies with literal `{{` inside
        // strings that don't happen to match any known placeholder.
        if policy.paths.iter().any(|r| r.path.contains("{{")) {
            policy.templated = true;
        }

        Ok(policy)
    }
}

impl Policy {
    /// What [`Self::retired_capabilities`] holds, in one sentence for an
    /// operator (T591), or `None` when the policy names none. The write API
    /// refuses with it; reads and the validators warn with it.
    pub fn retired_capabilities_note(&self) -> Option<String> {
        if self.retired_capabilities.is_empty() {
            return None;
        }
        let mut names: Vec<&str> = self.retired_capabilities.iter().map(|(_, n)| n.as_str()).collect();
        names.dedup();
        let paths: Vec<&str> = self.retired_capabilities.iter().map(|(p, _)| p.as_str()).collect();
        let label = if self.name.is_empty() { "the policy".to_string() } else { format!("policy {:?}", self.name) };
        Some(format!(
            "{label} names `{}` on {}: it is no longer a policy capability (T591). Whether an item may be shared is \
             decided by sharing rules (`v2/sys/sharing-rules`) and per-item locks, which bind everyone; write a `deny` \
             sharing rule for those paths to keep refusing shares there",
            names.join("`, `"),
            paths.join(", ")
        ))
    }

    /// Dummy method to input sentinel policy data; currently does nothing.
    pub fn input_sentinel_policy_data(&mut self, _req: &Request) -> Result<(), RvError> {
        Ok(())
    }

    /// Dummy method to add sentinel policy data; currently does nothing.
    pub fn add_sentinel_policy_data(&self, _resp: &Response) -> Result<(), RvError> {
        Ok(())
    }

    fn parse(s: &str) -> Result<PolicyConfig, RvError> {
        let body: Body = hcl::from_str(s)?;

        let mut policy_config = PolicyConfig::default();

        for attribute in body.attributes() {
            if attribute.key.as_str() == "name" {
                if let Expression::String(name) = &attribute.expr {
                    policy_config.name.clone_from(name);
                }
            }
        }

        for block in body.blocks() {
            if block.identifier() == "metadata" {
                // `metadata { foo = "bar" ... }`. Coerce every
                // attribute value into a string — booleans, numbers,
                // and strings all flatten so `group_shared_resources = true`
                // and `group_shared_resources = "true"` are both accepted.
                // Unsupported expression shapes (lists, objects) are
                // skipped; downstream code looks up flat string keys.
                for attribute in block.body().attributes() {
                    let key = attribute.key.as_str().to_string();
                    let value = match &attribute.expr {
                        Expression::String(s) => s.clone(),
                        Expression::Bool(b) => b.to_string(),
                        Expression::Number(n) => n.to_string(),
                        _ => continue,
                    };
                    policy_config.metadata.insert(key, value);
                }
                continue;
            }
            if block.identifier() == "path" {
                if let Some(path_label) = block.labels().first() {
                    let path_str = path_label.as_str().to_string();
                    if path_str.contains("+*") {
                        return Err(bv_error_string!(&format!(
                            "path {path_str}: invalid use of wildcards ('+*' is forbidden)"
                        )));
                    }

                    let mut body = block.body().clone();
                    let (dropped, emptied) = strip_retired_capabilities(&mut body);
                    for name in &dropped {
                        if !policy_config.retired.iter().any(|(p, n)| p == &path_str && n == name) {
                            policy_config.retired.push((path_str.clone(), name.clone()));
                        }
                    }
                    // A rule that carried only retired names is dropped whole,
                    // as `ACL::new` skipped an `unsharable`-only rule (T588):
                    // kept with no capabilities it would govern its path and
                    // hide a broader rule's grants, changing old access.
                    if emptied {
                        continue;
                    }
                    let mut path_config: PolicyPathConfig = hcl::from_body(body)?;
                    let allowed_parameters: HashMap<String, Vec<Value>> = path_config
                        .allowed_parameters
                        .iter()
                        .map(|(key, value)| (key.to_lowercase(), value.clone()))
                        .collect();
                    path_config.allowed_parameters = allowed_parameters;

                    let denied_parameters: HashMap<String, Vec<Value>> = path_config
                        .denied_parameters
                        .iter()
                        .map(|(key, value)| (key.to_lowercase(), value.clone()))
                        .collect();
                    path_config.denied_parameters = denied_parameters;

                    if let Some(existing_path) = policy_config.path.get_mut(&path_str) {
                        // Collect new required parameters to be added
                        let new_params: Vec<String> = path_config
                            .required_parameters
                            .into_iter()
                            .filter(|x| !existing_path.required_parameters.contains(x))
                            .collect();

                        // Extend required_parameters with the new parameters
                        existing_path.required_parameters.extend(new_params);

                        // Merge allowed_parameters
                        for (key, mut value) in path_config.allowed_parameters {
                            if let Some(dst_vec) = existing_path.allowed_parameters.get_mut(&key) {
                                if value.is_empty() {
                                    dst_vec.clear();
                                } else if !dst_vec.is_empty() {
                                    dst_vec.append(&mut value);
                                }
                            } else {
                                existing_path.allowed_parameters.insert(key.to_lowercase(), value);
                            }
                        }

                        // Merge denied_parameters
                        for (key, mut value) in path_config.denied_parameters {
                            if let Some(dst_vec) = existing_path.denied_parameters.get_mut(&key) {
                                if value.is_empty() {
                                    dst_vec.clear();
                                } else if !dst_vec.is_empty() {
                                    dst_vec.append(&mut value);
                                }
                            } else {
                                existing_path.denied_parameters.insert(key.to_lowercase(), value);
                            }
                        }
                    } else {
                        policy_config.path.insert(path_str, path_config);
                    }
                }
            }
        }

        Ok(policy_config)
    }

    fn init(&mut self, policy_config: &PolicyConfig) -> Result<(), RvError> {
        for (path, pc) in policy_config.path.iter() {
            // A SQL capability is only ever probed, and a probe never reads
            // request parameters, so a parameter constraint beside one would be
            // silently ignored: refuse the rule instead (features/sql-browser.md §9.1).
            if pc.capabilities.iter().any(Capability::is_sql)
                && (!pc.allowed_parameters.is_empty()
                    || !pc.denied_parameters.is_empty()
                    || !pc.required_parameters.is_empty())
            {
                return Err(bv_error_string!(&format!(
                    "path {path}: sql_* capabilities cannot be combined with allowed_parameters, \
                     denied_parameters or required_parameters; narrow a SQL grant by its path instead"
                )));
            }
            let mut rules = PolicyPathRules::default();
            rules.path = ensure_no_leading_slash(path);
            rules.capabilities.clone_from(&pc.capabilities);
            rules.min_wrapping_ttl = pc.min_wrapping_ttl;
            rules.max_wrapping_ttl = pc.max_wrapping_ttl;

            if rules.path == "+" || rules.path.contains("/+") || rules.path.starts_with("+/") {
                rules.has_segment_wildcards = true;
            }

            // If there are segment wildcards, don't actually strip the
            // trailing asterisk, but don't want to hit the default case
            if rules.path.ends_with('*') && !rules.has_segment_wildcards {
                rules.path = rules.path.trim_end_matches('*').to_string();
                rules.is_prefix = true;
            }

            if let Some(old_path_policy) = pc.policy {
                match old_path_policy {
                    OldPathPolicy::Deny => {
                        rules.capabilities = vec![Capability::Deny];
                    }
                    OldPathPolicy::Read => {
                        rules.capabilities.extend(vec![Capability::Read, Capability::List]);
                    }
                    OldPathPolicy::Write => {
                        rules.capabilities.extend(vec![
                            Capability::Read,
                            Capability::List,
                            Capability::Create,
                            Capability::Update,
                            Capability::Delete,
                        ]);
                    }
                    OldPathPolicy::Sudo => {
                        rules.capabilities.extend(vec![
                            Capability::Read,
                            Capability::List,
                            Capability::Create,
                            Capability::Update,
                            Capability::Delete,
                            Capability::Sudo,
                        ]);
                    }
                }
            }

            let permissions = &mut rules.permissions;
            permissions.capabilities_bitmap = rules.capabilities.iter().fold(0u32, |acc, cap| acc | cap.to_bits());
            if permissions.capabilities_bitmap & Capability::Deny.to_bits() != 0 {
                // If it's deny, don't include any other capability
                permissions.capabilities_bitmap = Capability::Deny.to_bits();
                rules.capabilities = vec![Capability::Deny];
            }

            permissions.min_wrapping_ttl = pc.min_wrapping_ttl;
            permissions.max_wrapping_ttl = pc.max_wrapping_ttl;

            permissions.allowed_parameters.clone_from(&pc.allowed_parameters);
            permissions.denied_parameters.clone_from(&pc.denied_parameters);
            permissions.required_parameters.clone_from(&pc.required_parameters);

            // Normalize the asset-group filter on both the rule and the
            // inner Permissions: trim, lowercase (group names are stored
            // lowercased by the resource-group backend), drop empties,
            // dedup, preserve first-seen order.
            let mut groups: Vec<String> = Vec::new();
            for g in pc.groups.iter() {
                let t = g.trim().to_lowercase();
                if !t.is_empty() && !groups.iter().any(|x| x == &t) {
                    groups.push(t);
                }
            }
            rules.groups = groups.clone();
            permissions.groups = groups;

            // Normalize scopes: lowercase, trim, drop empties + "any"
            // (which is the default), dedup.
            let mut scopes: Vec<String> = Vec::new();
            for s in pc.scopes.iter() {
                let t = s.trim().to_lowercase();
                if t.is_empty() || t == "any" {
                    continue;
                }
                if !scopes.iter().any(|x| x == &t) {
                    scopes.push(t);
                }
            }
            rules.scopes = scopes.clone();
            permissions.scopes = scopes;

            self.paths.push(rules);
        }

        // Copy the parsed top-level metadata onto the Policy. Keys are
        // lowercased so policy authors can write
        // `Group_Shared_Resources = true` if they want — matches the
        // case-insensitive ergonomics already applied to capability /
        // parameter keys elsewhere.
        self.metadata = policy_config.metadata.iter().map(|(k, v)| (k.trim().to_lowercase(), v.clone())).collect();

        Ok(())
    }
}

impl Permissions {
    /// Checks the permissions against a request to determine if it is allowed.
    /// Evaluates capabilities, wrapping TTLs, required parameters, and
    /// allowed/denied parameters.
    ///
    /// The decision is `bv_policy_core::check` (theorem T8 in
    /// `docs/verification.md`); this only answers its questions about the
    /// request's parameters and reports the granting policies for the
    /// capability it names. Wrapping TTLs are not enforced beyond refusing a
    /// rule whose maximum is below its minimum.
    pub fn check(&self, req: &Request, check_only: bool) -> Result<ACLResults, RvError> {
        let verdict = bv_policy_core::check(
            &self.core_facts(),
            core_bridge::core_op(req.operation),
            check_only,
            &core_bridge::ParamView { perm: self, req },
        );

        let mut ret = ACLResults {
            allowed: verdict.allowed,
            root_privs: verdict.root_privs,
            capabilities_bitmap: verdict.caps,
            ..Default::default()
        };
        if let Some(cap) = verdict.granting {
            if let Some(value) = self.granting_policies_map.get(&cap) {
                ret.granting_policies.clone_from(&value);
            }
        }

        Ok(ret)
    }

    /// Merges another set of permissions into the current set.
    /// Ensures that deny capabilities override others and merges parameter rules.
    /// The capability half is `bv_policy_core::merge_caps` (theorem T3).
    pub fn merge(&mut self, other: &Permissions) -> Result<(), RvError> {
        match bv_policy_core::merge_caps(self.capabilities_bitmap, other.capabilities_bitmap) {
            // If we are explicitly denied in the existing capability set, don't save anything else
            Merge::KeepExisting => return Ok(()),
            // If this new policy explicitly denies, only save the deny value
            Merge::Deny => {
                self.capabilities_bitmap = Capability::Deny.to_bits();
                self.allowed_parameters.clear();
                self.denied_parameters.clear();
                return Ok(());
            }
            Merge::Union(capabilities_bitmap) => self.capabilities_bitmap = capabilities_bitmap,
        }

        let zero_ttl = Duration::from_secs(0);

        // If we have an existing max, and we either don't have a current max, or the current is
        // greater than the previous, use the existing.
        if other.max_wrapping_ttl > zero_ttl
            && (self.max_wrapping_ttl == zero_ttl || self.max_wrapping_ttl < other.max_wrapping_ttl)
        {
            self.max_wrapping_ttl = other.max_wrapping_ttl;
        }

        // If we have an existing min, and we either don't have a current min, or the current is
        // greater than the previous, use the existing
        if other.min_wrapping_ttl > zero_ttl
            && (self.min_wrapping_ttl == zero_ttl || self.min_wrapping_ttl < other.min_wrapping_ttl)
        {
            self.min_wrapping_ttl = other.min_wrapping_ttl;
        }

        if !other.allowed_parameters.is_empty() {
            if self.allowed_parameters.is_empty() {
                self.allowed_parameters.clone_from(&other.allowed_parameters);
            } else {
                for (key, value) in other.allowed_parameters.iter() {
                    if let Some(dst_vec) = self.allowed_parameters.get_mut(key) {
                        if value.is_empty() {
                            dst_vec.clear();
                        } else if !dst_vec.is_empty() {
                            dst_vec.extend(value.iter().cloned());
                        }
                    } else {
                        self.allowed_parameters.insert(key.clone(), value.clone());
                    }
                }
            }
        }

        if !other.denied_parameters.is_empty() {
            if self.denied_parameters.is_empty() {
                self.denied_parameters.clone_from(&other.denied_parameters);
            } else {
                for (key, value) in other.denied_parameters.iter() {
                    if let Some(dst_vec) = self.denied_parameters.get_mut(key) {
                        if value.is_empty() {
                            dst_vec.clear();
                        } else if !dst_vec.is_empty() {
                            dst_vec.extend(value.iter().cloned());
                        }
                    } else {
                        self.denied_parameters.insert(key.clone(), value.clone());
                    }
                }
            }
        }

        if !other.required_parameters.is_empty() {
            for param in other.required_parameters.iter() {
                if !self.required_parameters.contains(param) {
                    self.required_parameters.push(param.clone());
                }
            }
        }

        Ok(())
    }

    pub fn add_granting_policy_to_map(&mut self, policy: &Policy, capabilities_bitmap: u32) -> Result<(), RvError> {
        for cap in Capability::iter() {
            if cap.to_bits() & capabilities_bitmap == 0 {
                continue;
            }

            let pi = PolicyInfo { name: policy.name.clone(), policy_type: "acl".into(), ..Default::default() };

            self.granting_policies_map.entry(cap.to_bits()).or_default().push(pi);
        }

        Ok(())
    }

    pub fn get_granting_capabilities(&self) -> Vec<String> {
        to_granting_capabilities(self.capabilities_bitmap)
    }
}

/// Converts a bitmask to a vector of capability strings.
///
/// This function takes a 32-bit integer representing a bitmask of capabilities and converts it into
/// a vector of string representations of the enabled capabilities. The capabilities are defined in
/// the `Capability` enum, and each capability has a corresponding bit position.
///
/// # Arguments
///
/// * `value` - A 32-bit integer representing the bitmask of capabilities.
///
/// # Returns
///
/// A vector of strings, where each string is the name of an enabled capability.
///
/// # Examples
///
/// ```
/// use bastion_vault::modules::policy::policy::{Capability, to_granting_capabilities};
///
/// let bitmask = Capability::Read.to_bits() | Capability::Update.to_bits();
/// let capabilities = to_granting_capabilities(bitmask);
/// assert_eq!(capabilities, vec!["read", "update"]);
/// ```
pub fn to_granting_capabilities(value: u32) -> Vec<String> {
    let mut ret = Vec::new();
    let deny = Capability::Deny;
    if value & deny.to_bits() != 0 {
        ret.push(deny.to_string());
        return ret;
    }

    for cap in Capability::iter() {
        if cap.to_bits() & value != 0 {
            ret.push(cap.to_string());
        }
    }

    ret
}

#[cfg(test)]
mod mod_policy_tests {
    use std::str::FromStr;

    use super::*;

    #[test]
    fn test_policy_from_str_hcl() {
        let hcl_policy = r#"
        path "secret/*" {
            capabilities = ["read", "list"]
            min_wrapping_ttl = "1h"
            max_wrapping_ttl = "24h"
            allowed_parameters = {"key1" = ["value1", "value2"]}
            denied_parameters = {"key2" = ["value3", "value4"]}
            required_parameters = ["param1", "param2"]
        }"#;

        let policy: Result<Policy, RvError> = Policy::from_str(hcl_policy);
        assert!(policy.is_ok());

        let policy = policy.unwrap();
        assert_eq!(policy.name, "");
        assert_eq!(policy.raw, hcl_policy);
        assert_eq!(policy.paths.len(), 1);
        assert_eq!(policy.paths[0].path, "secret/");
        assert!(policy.paths[0].is_prefix);
        assert_eq!(
            policy.paths[0].permissions.capabilities_bitmap,
            Capability::Read.to_bits() | Capability::List.to_bits()
        );
        assert_eq!(policy.paths[0].permissions.min_wrapping_ttl, Duration::from_secs(3600));
        assert_eq!(policy.paths[0].permissions.max_wrapping_ttl, Duration::from_secs(86400));
        assert_eq!(policy.paths[0].permissions.allowed_parameters.len(), 1);
        assert_eq!(policy.paths[0].permissions.denied_parameters.len(), 1);
        assert_eq!(policy.paths[0].permissions.required_parameters, vec!["param1", "param2"]);
    }

    #[test]
    fn test_env_required_and_allowed_parameter() {
        // Mirrors the field policy on `secret/data/apps/netrisk/*`: `env` is
        // required and constrained to a value set. The ACL check runs in the
        // pre-route phase, so at check time `req.data` holds only the seeded
        // query params (`env`) — path captures like `name` aren't there yet.
        let hcl = r#"
        path "secret/data/apps/netrisk/*" {
            capabilities = ["read", "list"]
            required_parameters = ["env"]
            allowed_parameters = {"env" = ["prod", "staging"]}
        }"#;
        let policy = Policy::from_str(hcl).unwrap();
        let perms = &policy.paths[0].permissions;

        let make = |env: Option<&str>| {
            let mut req = Request::new("secret/data/apps/netrisk/db");
            req.operation = Operation::Read;
            if let Some(e) = env {
                let mut d = serde_json::Map::new();
                d.insert("env".to_string(), Value::String(e.to_string()));
                req.data = Some(d);
            }
            req
        };

        // Missing env -> required_parameters denies (this is the 403 a plain
        // GET without `?env=` currently hits).
        assert!(!perms.check(&make(None), false).unwrap().allowed);
        // env=prod -> required satisfied and value allowed.
        assert!(perms.check(&make(Some("prod")), false).unwrap().allowed);
        // env=dev -> required satisfied but value not in the allowed set.
        assert!(!perms.check(&make(Some("dev")), false).unwrap().allowed);
    }

    #[test]
    fn test_connect_capability_round_trip() {
        // String <-> enum round-trip and bit value for the connect capability.
        assert_eq!(Capability::from_str("connect").unwrap(), Capability::Connect);
        assert_eq!(Capability::Connect.to_string(), "connect");
        assert_eq!(Capability::Connect.to_bits(), 1 << 9);
        // `connect` must surface through the EnumIter-driven reverse mapping
        // used by ACL::capabilities / the capabilities-self endpoint.
        assert!(to_granting_capabilities(Capability::Connect.to_bits()).contains(&"connect".to_string()));
    }

    #[test]
    fn test_policy_from_str_hcl_with_connect() {
        // A connect-only grant: the caller may open a brokered session to the
        // resource but must NOT receive `read` on its stored credential.
        let hcl_policy = r#"
        path "resources/secrets/db-prod/*" {
            capabilities = ["connect"]
        }"#;

        let policy = Policy::from_str(hcl_policy).unwrap();
        assert_eq!(policy.paths.len(), 1);
        assert_eq!(policy.paths[0].path, "resources/secrets/db-prod/");
        assert_eq!(policy.paths[0].permissions.capabilities_bitmap, Capability::Connect.to_bits());
        // Crucially, connect-only does not imply read.
        assert_eq!(policy.paths[0].permissions.capabilities_bitmap & Capability::Read.to_bits(), 0);
    }

    #[test]
    fn sql_capabilities_have_spec_names_and_disjoint_bits() {
        assert_eq!(Capability::from_str("sql_select").unwrap(), Capability::SqlSelect);
        assert_eq!(Capability::SqlSelect.to_bits(), 1 << 10);
        assert_eq!(Capability::SqlScript.to_bits(), 1 << 20);
        let all: Vec<u32> = [
            Capability::SqlSelect,
            Capability::SqlInsert,
            Capability::SqlUpdate,
            Capability::SqlDelete,
            Capability::SqlAlter,
            Capability::SqlCreate,
            Capability::SqlDrop,
            Capability::SqlExecute,
            Capability::SqlAdmin,
            Capability::SqlExport,
            Capability::SqlScript,
        ]
        .iter()
        .map(|c| c.to_bits())
        .collect();
        let mut seen = 0u32;
        for bit in &all {
            assert_eq!(bit.count_ones(), 1);
            assert_eq!(seen & bit, 0);
            seen |= bit;
        }
        assert_eq!(bv_policy_core::CAP_SQL_SELECT, 1 << 10);
        assert_eq!(bv_policy_core::CAP_CONNECT & seen, 0);
    }

    /// features/sql-browser.md §9.1: the SQL capabilities are spelled
    /// `sql_select` … `sql_script` in HCL. HCL reaches `Capability` through
    /// serde (`hcl::from_body`), not strum, so both names must agree.
    #[test]
    fn sql_capabilities_parse_from_hcl_by_their_spec_names() {
        let named = [
            ("sql_select", Capability::SqlSelect),
            ("sql_insert", Capability::SqlInsert),
            ("sql_update", Capability::SqlUpdate),
            ("sql_delete", Capability::SqlDelete),
            ("sql_alter", Capability::SqlAlter),
            ("sql_create", Capability::SqlCreate),
            ("sql_drop", Capability::SqlDrop),
            ("sql_execute", Capability::SqlExecute),
            ("sql_admin", Capability::SqlAdmin),
            ("sql_export", Capability::SqlExport),
            ("sql_script", Capability::SqlScript),
        ];
        for (name, cap) in named {
            assert_eq!(Capability::from_str(name).unwrap(), cap, "{name}");
            assert_eq!(cap.to_string(), name);
            let hcl = format!(r#"path "resources/resources/r/sql/*" {{ capabilities = ["{name}"] }}"#);
            let policy = Policy::from_str(&hcl).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(policy.paths[0].permissions.capabilities_bitmap, cap.to_bits(), "{name}");
        }
        // The spelling `rename_all = "lowercase"` would derive is not an alias.
        let lowercase_alias = r#"path "resources/resources/r/sql/*" { capabilities = ["sqlselect"] }"#;
        assert!(Policy::from_str(lowercase_alias).is_err());
    }

    /// An unknown capability name is a hard parse error for the whole
    /// policy: the valid `secret/*` block beside it is not kept, so a typo
    /// can never leave an operator with a silently narrower (or wider)
    /// policy than the text they wrote. The error must name the offending
    /// capability so the operator can find it.
    #[test]
    fn unknown_sql_like_name_refuses_the_whole_policy() {
        let hcl = r#"path "resources/resources/r/sql/*" { capabilities = ["sql_selekt"] }
                 path "secret/*" { capabilities = ["read"] }"#;
        let err = Policy::from_str(hcl).expect_err("an unknown capability name must refuse the policy");
        assert!(err.to_string().contains("sql_selekt"), "error does not name the capability: {err}");

        // The same document with the correct spelling parses, so the refusal
        // above comes from the capability name and not from the layout.
        let valid = hcl.replace("sql_selekt", "sql_select");
        let policy = Policy::from_str(&valid).unwrap_or_else(|e| panic!("valid sql_select policy refused: {e}"));
        assert_eq!(policy.paths.len(), 2);
        let sql = policy.paths.iter().find(|p| p.path == "resources/resources/r/sql/").unwrap();
        assert_eq!(sql.permissions.capabilities_bitmap, Capability::SqlSelect.to_bits());
        let secret = policy.paths.iter().find(|p| p.path == "secret/").unwrap();
        assert_eq!(secret.permissions.capabilities_bitmap, Capability::Read.to_bits());
    }

    /// The capability listing (`ACL::capabilities`,
    /// `Permissions::get_granting_capabilities`) names a SQL capability only
    /// when its own bit is set: no plain grant surfaces a `sql_*` name, and
    /// `deny` still short-circuits the list.
    #[test]
    fn sql_names_list_only_when_their_bits_are_granted() {
        use bv_policy_core::{
            CAP_CONNECT, CAP_CREATE, CAP_DELETE, CAP_DENY, CAP_LIST, CAP_PATCH, CAP_READ, CAP_ROOT, CAP_SQL_ADMIN,
            CAP_SQL_ALTER, CAP_SQL_CREATE, CAP_SQL_DELETE, CAP_SQL_DROP, CAP_SQL_EXECUTE, CAP_SQL_EXPORT,
            CAP_SQL_INSERT, CAP_SQL_SCRIPT, CAP_SQL_SELECT, CAP_SQL_UPDATE, CAP_SUDO, CAP_UPDATE,
        };

        let names = to_granting_capabilities(CAP_SQL_SELECT);
        assert_eq!(names, vec!["sql_select".to_string()]);

        let plain =
            CAP_CREATE | CAP_READ | CAP_UPDATE | CAP_DELETE | CAP_LIST | CAP_SUDO | CAP_PATCH | CAP_ROOT | CAP_CONNECT;
        let plain_names = to_granting_capabilities(plain);
        assert!(plain_names.iter().all(|n| !n.starts_with("sql_")), "plain grant listed a SQL name: {plain_names:?}");

        let all_sql = CAP_SQL_SELECT
            | CAP_SQL_INSERT
            | CAP_SQL_UPDATE
            | CAP_SQL_DELETE
            | CAP_SQL_ALTER
            | CAP_SQL_CREATE
            | CAP_SQL_DROP
            | CAP_SQL_EXECUTE
            | CAP_SQL_ADMIN
            | CAP_SQL_EXPORT
            | CAP_SQL_SCRIPT;
        assert_eq!(
            to_granting_capabilities(all_sql),
            vec![
                "sql_select",
                "sql_insert",
                "sql_update",
                "sql_delete",
                "sql_alter",
                "sql_create",
                "sql_drop",
                "sql_execute",
                "sql_admin",
                "sql_export",
                "sql_script",
            ]
        );
        assert_eq!(to_granting_capabilities(CAP_READ | CAP_SQL_SELECT), vec!["read", "sql_select"]);
        assert_eq!(to_granting_capabilities(CAP_DENY | all_sql), vec!["deny"]);
    }

    /// The kernel contract's SQL names (`SqlCapability`) map onto the policy
    /// capabilities one to one, in bit order, and `is_sql` marks exactly them.
    #[test]
    fn sql_contract_names_map_onto_the_policy_capabilities() {
        use crate::kernel_api::policy::SqlCapability;
        for (i, sql) in SqlCapability::ALL.into_iter().enumerate() {
            let cap = Capability::from_sql(sql);
            assert_eq!(cap.to_string(), sql.as_str());
            assert_eq!(cap.to_bits(), 1 << (10 + i), "{cap}");
            assert!(cap.is_sql());
        }
        assert_eq!(Capability::iter().filter(Capability::is_sql).count(), SqlCapability::ALL.len());
        assert!(!Capability::Connect.is_sql() && !Capability::Read.is_sql() && !Capability::Sudo.is_sql());
    }

    // ── Sharing capability (T588) and the retired `unsharable` (T591) ───

    #[test]
    fn share_has_its_name_and_bit_and_unsharable_is_no_capability() {
        assert_eq!(Capability::from_str("share").unwrap(), Capability::Share);
        assert_eq!(Capability::Share.to_string(), "share");
        assert_eq!(Capability::Share.to_bits(), bv_policy_core::CAP_SHARE);
        assert!(!Capability::Share.is_sql());
        // `unsharable` names no capability any more; bit 22 stays reserved.
        assert!(Capability::from_str("unsharable").is_err());
        assert!(Capability::iter().all(|c| c.to_bits() & bv_policy_core::CAP_RESERVED_22 == 0));
        // Every earlier capability keeps its bit (granting-policy maps and
        // the core key on them).
        let earlier = Capability::iter().filter(|c| !matches!(c, Capability::Share | Capability::ShareExternal));
        assert!(earlier.map(|c| c.to_bits()).all(|b| b < Capability::Share.to_bits()));
        let names: Vec<String> = Capability::iter().map(|c| c.to_string()).collect();
        assert_eq!(names[names.len() - 2..], ["share".to_string(), "share-external".to_string()]);
    }

    // ── External sharing capability (T611) ─────────────────────────────

    #[test]
    fn share_external_has_its_own_name_and_bit() {
        assert_eq!(Capability::from_str("share-external").unwrap(), Capability::ShareExternal);
        assert_eq!(Capability::ShareExternal.to_string(), "share-external");
        assert_eq!(Capability::ShareExternal.to_bits(), bv_policy_core::CAP_SHARE_EXTERNAL);
        assert!(!Capability::ShareExternal.is_sql());
        for typo in ["share_external", "shareexternal", "external", "Share-External"] {
            assert!(Capability::from_str(typo).is_err(), "{typo}");
        }
    }

    #[test]
    fn share_external_parses_from_hcl_and_is_separate_from_share() {
        let policy =
            Policy::from_str(r#"path "secret/data/team/*" { capabilities = ["read", "share-external"] }"#).unwrap();
        let team = &policy.paths[0];
        assert_eq!(team.capabilities, vec![Capability::Read, Capability::ShareExternal]);
        let bits = team.permissions.capabilities_bitmap;
        assert!(bv_policy_core::share_external_granted(bits));
        assert!(!bv_policy_core::share_granted(bits), "share-external does not imply share");
        assert_eq!(to_granting_capabilities(bits), vec!["read", "share-external"]);

        let share_only = Policy::from_str(r#"path "a/*" { capabilities = ["share"] }"#).unwrap();
        assert!(!bv_policy_core::share_external_granted(share_only.paths[0].permissions.capabilities_bitmap));

        let denied = Policy::from_str(r#"path "a/*" { capabilities = ["share-external", "deny"] }"#).unwrap();
        assert_eq!(denied.paths[0].permissions.capabilities_bitmap, Capability::Deny.to_bits());

        let legacy = Policy::from_str(r#"path "old/*" { policy = "sudo" }"#).unwrap();
        assert_eq!(legacy.paths[0].permissions.capabilities_bitmap & bv_policy_core::CAP_SHARE_EXTERNAL, 0);
    }

    #[test]
    fn share_parses_from_hcl_and_grants_nothing_else() {
        let policy = Policy::from_str(r#"path "secret/data/team/*" { capabilities = ["share"] }"#).unwrap();
        let team = &policy.paths[0];
        assert_eq!(team.permissions.capabilities_bitmap, Capability::Share.to_bits());
        assert_eq!(team.capabilities, vec![Capability::Share]);
        // `share` alone carries no read, list, update, create, delete or sudo bit.
        let plain = bv_policy_core::CAP_PROBE_ONLY | Capability::Deny.to_bits();
        assert_eq!(team.permissions.capabilities_bitmap & !plain, 0);
        assert!(policy.retired_capabilities.is_empty());
    }

    /// Regression (T591, read-old): a policy stored by 0.53.0 naming
    /// `unsharable` still parses, the word is dropped and recorded, and the
    /// rule grants exactly what it would without it: nothing extra, no
    /// refusal, no reserved bit.
    #[test]
    fn a_stored_unsharable_still_parses_and_has_no_effect() {
        let old = r#"path "secret/data/hr/*" { capabilities = ["read", "share", "unsharable"] }
                     path "secret/data/lock/*" { capabilities = ["unsharable"] }
                     path "secret/data/plain/*" { capabilities = ["read"] }"#;
        let policy = Policy::from_str(old).unwrap();
        let hr = policy.paths.iter().find(|p| p.path == "secret/data/hr/").unwrap();
        assert_eq!(hr.capabilities, vec![Capability::Read, Capability::Share]);
        assert_eq!(hr.permissions.capabilities_bitmap, Capability::Read.to_bits() | Capability::Share.to_bits());
        assert!(bv_policy_core::share_granted(hr.permissions.capabilities_bitmap), "nothing withholds `share` now");
        // An `unsharable`-only rule is dropped whole: kept empty it would
        // govern its path and hide a broader grant (T588 never let it).
        assert!(policy.paths.iter().all(|p| p.path != "secret/data/lock/"));
        for rule in &policy.paths {
            assert_eq!(rule.permissions.capabilities_bitmap & bv_policy_core::CAP_RESERVED_22, 0, "{}", rule.path);
        }
        let mut retired = policy.retired_capabilities.clone();
        retired.sort();
        assert_eq!(
            retired,
            vec![
                ("secret/data/hr/*".to_string(), "unsharable".to_string()),
                ("secret/data/lock/*".to_string(), "unsharable".to_string()),
            ]
        );
        assert_eq!(policy.raw, old, "the stored text is kept as written");
    }

    /// Stored policies written before T588 keep parsing to the same bitmap,
    /// and an old-style `policy = "..."` never expands to a sharing capability.
    #[test]
    fn existing_policies_parse_unchanged_and_old_style_implies_no_sharing() {
        let legacy = r#"path "secret/*" { capabilities = ["create", "read", "update", "delete", "list", "sudo"] }
                    path "resources/secrets/db/*" { capabilities = ["connect"] }
                    path "old/*" { policy = "sudo" }
                    path "gone/*" { policy = "deny" }"#;
        let policy = Policy::from_str(legacy).unwrap();
        for rule in &policy.paths {
            let sharing = bv_policy_core::CAP_SHARE | bv_policy_core::CAP_RESERVED_22;
            assert_eq!(rule.permissions.capabilities_bitmap & sharing, 0, "{}", rule.path);
        }
        let old = policy.paths.iter().find(|p| p.path == "old/").unwrap();
        let sudo_expansion = [
            Capability::Read,
            Capability::List,
            Capability::Create,
            Capability::Update,
            Capability::Delete,
            Capability::Sudo,
        ];
        assert_eq!(old.permissions.capabilities_bitmap, sudo_expansion.iter().fold(0, |acc, c| acc | c.to_bits()));
    }

    /// `deny` beside `share` (or a stored `unsharable`) leaves exactly `deny`.
    #[test]
    fn deny_wins_in_the_bitmap_and_the_listing() {
        let denied = Policy::from_str(r#"path "a/*" { capabilities = ["share", "unsharable", "deny"] }"#).unwrap();
        assert_eq!(denied.paths[0].permissions.capabilities_bitmap, Capability::Deny.to_bits());
        let both = Policy::from_str(r#"path "a/*" { capabilities = ["read", "share"] }"#).unwrap();
        let bits = both.paths[0].permissions.capabilities_bitmap;
        assert_eq!(to_granting_capabilities(bits), vec!["read", "share"]);
        assert_eq!(to_granting_capabilities(Capability::Share.to_bits()), vec!["share"]);
        assert!(to_granting_capabilities(bv_policy_core::CAP_RESERVED_22).is_empty());
        assert!(bv_policy_core::share_granted(bits));
    }

    /// A misspelling refuses the whole policy and names itself, as for SQL.
    /// Only the exact retired name is dropped; its variants are typos.
    #[test]
    fn a_misspelled_sharing_capability_refuses_the_policy() {
        for typo in ["shared", "unshareable", "Share", "un_sharable", "Unsharable"] {
            let hcl = format!(r#"path "secret/*" {{ capabilities = ["read", "{typo}"] }}"#);
            let err = Policy::from_str(&hcl).expect_err(typo).to_string();
            assert!(err.contains(typo), "{typo}: {err}");
        }
    }

    /// Probes never read request parameters, so a constraint beside a SQL
    /// capability would be silently ignored. The rule is refused instead.
    #[test]
    fn test_sql_capabilities_refuse_parameter_constraints() {
        for constraint in [
            r#"allowed_parameters = {"schema" = ["public"]}"#,
            r#"denied_parameters = {"schema" = ["pci"]}"#,
            r#"required_parameters = ["schema"]"#,
        ] {
            let text = format!(
                "path \"resources/resources/db/sql/*\" {{\n capabilities = [\"read\", \"sql_select\"]\n {constraint}\n}}"
            );
            let err = Policy::from_str(&text).unwrap_err().to_string();
            assert!(err.contains("sql_* capabilities cannot be combined"), "{constraint}: {err}");
            // The same constraint beside ordinary capabilities is unchanged.
            let plain = format!("path \"resources/resources/db/*\" {{\n capabilities = [\"read\"]\n {constraint}\n}}");
            assert!(Policy::from_str(&plain).is_ok(), "{constraint}");
        }
        // A second block with the same raw path merges its parameters into
        // the first, so a constraint written apart from the SQL grant is
        // refused as well.
        let split = "path \"resources/resources/db/sql/*\" { capabilities = [\"sql_select\"] }\n\
                     path \"resources/resources/db/sql/*\" {\n capabilities = [\"read\"]\n required_parameters = [\"schema\"]\n}";
        assert!(Policy::from_str(split).is_err());
    }

    #[test]
    fn test_policy_from_str_invalid_wildcards() {
        let invalid_policy = r#"
        path "secret/+*" {
            capabilities = ["read", "list"]
        }"#;

        let policy: Result<Policy, RvError> = Policy::from_str(invalid_policy);
        assert!(policy.is_err());
    }

    #[test]
    fn test_policy_from_str_invalid_allowed_parameters() {
        let invalid_policy = r#"
        path "secret/*" {
            capabilities = ["read", "list"]
            allowed_parameters = {"key1": "value1"}
        }
        "#;

        let policy: Result<Policy, RvError> = Policy::from_str(invalid_policy);
        assert!(policy.is_err());
    }

    #[test]
    fn test_policy_from_str_hcl_with_multi_path() {
        let hcl_policy = r#"
        path "secret/ak1" {
            capabilities = ["read", "list", "create"]
            min_wrapping_ttl = "1h"
            max_wrapping_ttl = "24h"
            allowed_parameters = {
                "key1" = ["value1", "value2"]
                "key2" = ["value2"]
            }
            denied_parameters = {"key2" = ["value3", "value4"]}
        }
        path "secret/ak2" {
            capabilities = ["read", "list", "create", "update"]
            min_wrapping_ttl = "2h"
            max_wrapping_ttl = "24h"
            allowed_parameters = {
                "key1" = ["value1", "value2"]
                "key2" = ["value2"]
            }
            required_parameters = ["param1"]
        }
        path "secret/akn/*" {
            capabilities = ["read", "list", "create", "update", "delete"]
            min_wrapping_ttl = "3h"
            denied_parameters = {
                "key1" = ["value1", "value2"]
                "key2" = ["value2"]
            }
            required_parameters = ["param1", "param2"]
        }"#;

        let policy: Result<Policy, RvError> = Policy::from_str(hcl_policy);
        assert!(policy.is_ok());

        let policy = policy.unwrap();
        assert_eq!(policy.name, "");
        assert_eq!(policy.paths.len(), 3);

        let (mut i, mut j, mut k) = (0, 1, 2);
        for n in 0..3 {
            if policy.paths[n].path == "secret/ak1" {
                i = n;
            }
            if policy.paths[n].path == "secret/ak2" {
                j = n;
            }
            if policy.paths[n].path == "secret/akn/" {
                k = n;
            }
        }

        assert_eq!(policy.paths[i].path, "secret/ak1");
        assert!(!policy.paths[i].is_prefix);
        assert_eq!(
            policy.paths[i].permissions.capabilities_bitmap,
            Capability::Read.to_bits() | Capability::List.to_bits() | Capability::Create.to_bits()
        );
        assert_eq!(policy.paths[i].permissions.min_wrapping_ttl, Duration::from_secs(3600));
        assert_eq!(policy.paths[i].permissions.max_wrapping_ttl, Duration::from_secs(86400));
        assert_eq!(policy.paths[i].permissions.allowed_parameters.len(), 2);
        assert_eq!(policy.paths[i].permissions.denied_parameters.len(), 1);
        assert_eq!(policy.paths[i].permissions.required_parameters.len(), 0);
        assert_eq!(policy.paths[i].capabilities, vec![Capability::Read, Capability::List, Capability::Create]);
        assert!(!policy.paths[i].has_segment_wildcards);

        assert_eq!(policy.paths[j].path, "secret/ak2");
        assert!(!policy.paths[j].is_prefix);
        assert_eq!(
            policy.paths[j].permissions.capabilities_bitmap,
            Capability::Read.to_bits()
                | Capability::List.to_bits()
                | Capability::Create.to_bits()
                | Capability::Update.to_bits()
        );
        assert_eq!(policy.paths[j].permissions.min_wrapping_ttl, Duration::from_secs(3600 * 2));
        assert_eq!(policy.paths[j].permissions.max_wrapping_ttl, Duration::from_secs(86400));
        assert_eq!(policy.paths[j].permissions.allowed_parameters.len(), 2);
        assert_eq!(policy.paths[j].permissions.denied_parameters.len(), 0);
        assert_eq!(policy.paths[j].permissions.required_parameters, vec!["param1"]);
        assert_eq!(
            policy.paths[j].capabilities,
            vec![Capability::Read, Capability::List, Capability::Create, Capability::Update]
        );
        assert!(!policy.paths[j].has_segment_wildcards);

        assert_eq!(policy.paths[k].path, "secret/akn/");
        assert!(policy.paths[k].is_prefix);
        assert_eq!(
            policy.paths[k].permissions.capabilities_bitmap,
            Capability::Read.to_bits()
                | Capability::List.to_bits()
                | Capability::Create.to_bits()
                | Capability::Update.to_bits()
                | Capability::Delete.to_bits()
        );
        assert_eq!(policy.paths[k].permissions.min_wrapping_ttl, Duration::from_secs(3600 * 3));
        assert_eq!(policy.paths[k].permissions.max_wrapping_ttl, Duration::from_secs(0));
        assert_eq!(policy.paths[k].permissions.allowed_parameters.len(), 0);
        assert_eq!(policy.paths[k].permissions.denied_parameters.len(), 2);
        assert_eq!(policy.paths[k].permissions.required_parameters, vec!["param1", "param2"]);
        assert_eq!(
            policy.paths[k].capabilities,
            vec![Capability::Read, Capability::List, Capability::Create, Capability::Update, Capability::Delete]
        );
        assert!(!policy.paths[k].has_segment_wildcards);
    }
}

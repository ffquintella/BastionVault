//! This Rust file defines the implementation of Access Control Lists (ACLs) for handling
//! authorization and permissions within a security context.
//!
//! The primary structures include:
//! - `AuthResults`: Stores the results of authentication checks, including ACL and sentinel results.
//! - `ACLResults`: Contains detailed results from ACL checks, such as permissions and capabilities.
//! - `SentinelResults`: Holds information about granting policies determined by sentinels.
//! - `ACL`: Manages rules and policies related to access control, using data structures like `Trie`
//!   and `DashMap` for efficient storage and retrieval.
//!
//! Key Functionality:
//! - Constructing an ACL from a list of policies.
//! - Checking if a requested operation is allowed based on the defined ACL rules.
//! - Managing permission rules with support for exact, prefix, and segment wildcard path matching.
//! - Storing and retrieving permissions with efficiency using data structures optimized for this purpose.
//!
//! External Dependencies:
//! - Uses `radix_trie` for efficient storage and retrieval of path rules.
//! - Relies on `dashmap` for concurrent access to wildcard path permissions.

use std::sync::Arc;

use better_default::Default;
use bv_policy_core::{Merge, MostSpecific, Query, Ranked, Specificity};
use dashmap::DashMap;
use radix_trie::{Trie, TrieCommon};
use strum::IntoEnumIterator;

use super::{
    core_bridge::{self, GatedLayer, Payload, ScopeCaller, ScopedLayer, UngatedIndex},
    policy::{to_granting_capabilities, Capability},
    Permissions, Policy, PolicyPathRules, PolicyType,
};
use crate::{
    bv_error_string,
    errors::RvError,
    logical::{auth::PolicyInfo, Operation, Request},
    utils::string::ensure_no_leading_slash,
};

/// Stores the results of an authentication check, including ACL and sentinel results.
#[derive(Debug, Clone, Default)]
pub struct AuthResults {
    pub acl_results: ACLResults,
    pub sentinel_results: SentinelResults,
    pub allowed: bool,
    pub root_privs: bool,
    pub denied_error: bool,
}

/// Contains the outcome of an ACL check, including capabilities and granting policies.
#[derive(Debug, Clone, Default)]
pub struct ACLResults {
    pub allowed: bool,
    pub root_privs: bool,
    pub is_root: bool,
    pub capabilities_bitmap: u32,
    pub granting_policies: Vec<PolicyInfo>,
    /// For `LIST` ops, the union of `groups` from every group-gated
    /// rule that matched the request path. An empty vec means the list
    /// was either granted ungated (return everything) or denied.
    /// Non-empty means the caller was granted LIST, but the response
    /// keys must be filtered to members of these asset groups.
    pub list_filter_groups: Vec<String>,
    /// Parallel to `list_filter_groups` but for the ownership-scope
    /// filter. Non-empty means the LIST was only granted via a
    /// `scopes = [...]` rule; `post_route` narrows the response keys
    /// to entries matching any listed scope (currently only "owner"
    /// is enforceable; "shared" is a future phase).
    pub list_filter_scopes: Vec<String>,
}

/// Stores results specific to sentinel checks.
#[derive(Debug, Clone, Default)]
pub struct SentinelResults {
    pub granting_policies: Vec<PolicyInfo>,
}

/// Represents an ACL system, containing rules for exact matches, prefixes, and segment wildcards.
#[derive(Debug, Clone, Default)]
pub struct ACL {
    pub exact_rules: Trie<String, Permissions>,
    pub prefix_rules: Trie<String, Permissions>,
    pub segment_wildcard_paths: DashMap<String, Permissions>,
    /// Group-gated rules, stored unmerged. A rule lands here when it has
    /// a non-empty `groups = [...]` filter in the policy HCL. These are
    /// evaluated per-request against `Request::asset_groups`: a rule
    /// contributes its capabilities only if the request target is a
    /// member of at least one listed asset group. Kept separate from the
    /// ungated tries because merging would lose the per-rule gate.
    pub grouped_rules: Vec<GroupGatedRule>,
    /// Scope-filtered rules (ownership-aware ACL). A rule lands here
    /// when it has a non-empty `scopes = [...]` filter. Each rule is
    /// evaluated against the caller's entity_id and the target's
    /// owner (resolved in `post_auth`). Kept separate for the same
    /// reason as `grouped_rules`: merging would break the per-rule
    /// filter.
    pub scoped_rules: Vec<ScopedRule>,
    /// Rules carrying `unsharable` (T586), kept out of the tries and the
    /// layers: it restricts sharing only, so it must never govern a path (an
    /// `unsharable`-only rule would hide a broader rule's grants), and it
    /// applies on every path its rule matches, however specific another is.
    pub unsharable_rules: Vec<UnsharableRule>,
    pub rgp_policies: Vec<Arc<Policy>>,
    #[default(false)]
    pub root: bool,
}

/// A single policy path rule with a non-empty `groups = [...]` filter.
/// Preserves the originating path shape (exact / prefix / segment
/// wildcards) because path matching must happen at authorize time
/// against the same shape the operator wrote. `permissions.groups`
/// carries the asset-group filter.
#[derive(Debug, Clone, Default)]
pub struct GroupGatedRule {
    /// Built by [`RuleShape::of`], like every layered rule's.
    pub shape: RuleShape,
    pub permissions: Permissions,
}

/// A policy path rule with a non-empty `scopes = [...]` filter. Same
/// shape as `GroupGatedRule`; evaluated against the caller's
/// entity_id and the target's owner at authorize time.
/// `permissions.scopes` carries the filter.
#[derive(Debug, Clone, Default)]
pub struct ScopedRule {
    /// Built by [`RuleShape::of`], like every layered rule's.
    pub shape: RuleShape,
    pub permissions: Permissions,
}

/// One rule carrying `unsharable` (T586): its shape, its gate (`groups`
/// first, then `scopes`, as `ACL::new` files a rule carrying both) and the
/// policy that wrote it.
#[derive(Debug, Clone, Default)]
pub struct UnsharableRule {
    pub shape: RuleShape,
    pub groups: Vec<String>,
    pub scopes: Vec<String>,
    pub policy: String,
}

impl UnsharableRule {
    /// Its gate passes for `req`: always when ungated; else the asset-group
    /// or scope gate, decided as for a layered rule (theorems T5, T6).
    fn gate_passes(&self, req: &Request) -> bool {
        if !self.groups.is_empty() {
            return bv_policy_core::group_gate_passes(self.groups.iter(), !req.asset_groups.is_empty(), |g| {
                let gl = g.trim().to_lowercase();
                req.asset_groups.iter().any(|x| x.trim().to_lowercase() == gl)
            });
        }
        if !self.scopes.is_empty() {
            return bv_policy_core::scope_passes(
                self.scopes.iter().map(|s| core_bridge::parse_scope(s)),
                core_bridge::core_op(req.operation),
                &ScopeCaller::of(req),
            );
        }
        true
    }

    fn ungated(&self) -> bool {
        self.groups.is_empty() && self.scopes.is_empty()
    }
}

/// The path shape a layered (`groups`- or `scopes`-qualified) rule is matched
/// with: the path without its trailing glob, whether it had one (its last
/// segment is then a string prefix), and whether it has `+` segments.
///
/// Build it with [`RuleShape::of`], which reads `Policy::init`'s two encodings
/// of a trailing `*` exactly as the ungated index does, so one rule matches
/// the same paths ungated, gated or scoped (finding F8, closed by T121).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleShape {
    pub path: String,
    pub is_prefix: bool,
    pub has_segment_wildcards: bool,
}

impl RuleShape {
    /// The shape `pr` is matched with. A rule without `+` arrives with its
    /// glob already stripped and `is_prefix` set. A segment-wildcard rule
    /// keeps its `*` in `path` with `is_prefix` false, as in Vault: the
    /// ungated map is keyed by that string, so `a/+/b` and `a/+/b*` stay two
    /// rules, and its lookup reads the glob back with `segment_wildcard_glob`.
    pub fn of(pr: &PolicyPathRules) -> Self {
        if !pr.has_segment_wildcards {
            return RuleShape { path: pr.path.clone(), is_prefix: pr.is_prefix, has_segment_wildcards: false };
        }
        // Copying `path` / `is_prefix` verbatim compared the `*` as a literal
        // segment, so a qualified `secret/+/data/*` matched no real path and
        // neither its grant nor its `deny` ever applied (F8).
        let (path, is_prefix) = segment_wildcard_glob(&pr.path);
        RuleShape { path: path.to_string(), is_prefix, has_segment_wildcards: true }
    }

    /// Does `path` match this shape? Exact for a literal rule, string prefix
    /// for a globbed one (as the prefix trie's ancestor lookup), and
    /// `segment_wildcard_matches` — `bv_policy_core::segments_match`, the
    /// ungated matcher's own decision — for `+` rules.
    pub fn matches(&self, path: &str) -> bool {
        if self.has_segment_wildcards {
            segment_wildcard_matches(&self.path, self.is_prefix, path)
        } else if self.is_prefix {
            path.starts_with(&self.path)
        } else {
            self.path == path
        }
    }

    /// The rule as written: the path with its trailing `*` when it had one.
    pub fn written(&self) -> String {
        if self.is_prefix {
            format!("{}*", self.path)
        } else {
            self.path.clone()
        }
    }
}

/// A segment-wildcard rule's stored path (its `ACL::segment_wildcard_paths`
/// key, i.e. `PolicyPathRules::path`) split into the path it matches and
/// whether its last segment is a prefix (it ended in `*`). The one reading of
/// that glob: the ungated lookup, `locate_match` and [`RuleShape::of`].
pub(super) fn segment_wildcard_glob(stored: &str) -> (&str, bool) {
    match stored.strip_suffix('*') {
        Some(path) => (path, true),
        None => (stored, false),
    }
}

/// An ungated rule's permissions and rank, as [`RankIndex`] finds it.
struct RankedCand {
    perms: Permissions,
    spec: Specificity,
}

/// Selection only: `bv_policy_core::governing` never checks parameters, so
/// these answer as a refusal would, should anything ever ask.
impl bv_policy_core::Params for RankedCand {
    fn any_required_missing(&self) -> bool {
        true
    }
    fn is_empty(&self) -> bool {
        false
    }
    fn any_denied_value(&self) -> bool {
        true
    }
    fn any_listed_value_rejected(&self) -> bool {
        true
    }
    fn any_unlisted(&self) -> bool {
        true
    }
}

impl bv_policy_core::Candidate for RankedCand {
    fn perm(&self) -> bv_policy_core::Perm {
        self.perms.core_facts()
    }
}

/// The ungated rules looked up as `UngatedIndex` looks them up, each with its
/// rank, so `bv_policy_core::governing` over it picks the rule `decide` picks.
struct RankIndex<'a> {
    acl: &'a ACL,
    path: &'a str,
}

impl RankIndex<'_> {
    /// An exact rule outranks every glob.
    fn exact_rank(perms: &Permissions) -> RankedCand {
        let spec = Specificity { first_wildcard: isize::MAX, is_prefix: false, wildcards: 0, len: 0 };
        RankedCand { perms: perms.clone(), spec }
    }
}

impl bv_policy_core::Ungated for RankIndex<'_> {
    type Cand = RankedCand;

    fn exact(&self) -> Option<RankedCand> {
        self.acl.exact_rules.get(self.path).map(Self::exact_rank)
    }

    fn exact_trimmed(&self) -> Option<RankedCand> {
        self.acl.exact_rules.get(self.path.trim_end_matches('/')).map(Self::exact_rank)
    }

    fn non_exact(&self) -> Option<RankedCand> {
        let winner = self.acl.most_specific_non_exact(self.path)?;
        let spec = winner.specificity();
        winner.perms.map(|perms| RankedCand { perms, spec })
    }
}

/// No ungated rule: `decide` over it runs the gated and scoped layers alone.
struct NoUngated<'a>(std::marker::PhantomData<&'a ()>);

impl<'a> bv_policy_core::Ungated for NoUngated<'a> {
    type Cand = core_bridge::Cand<'a>;

    fn exact(&self) -> Option<Self::Cand> {
        None
    }

    fn exact_trimmed(&self) -> Option<Self::Cand> {
        None
    }

    fn non_exact(&self) -> Option<Self::Cand> {
        None
    }
}

/// How specific a governing rule is, measured from a KV secret's name, and
/// whether it denies ([`ACL::governing_rule_on_name`]). Ordered by the
/// verified specificity order (`bv_policy_core::compare`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NameRank {
    spec: Specificity,
    pub denies: bool,
}

impl NameRank {
    /// Added to a rule's length so one shorter than the name's offset stays
    /// comparable (lengths are unsigned).
    const LEN_BASE: usize = 1 << 20;

    /// Whether this rule is at least as specific as `other`.
    pub(crate) fn at_least_as_specific_as(&self, other: &NameRank) -> bool {
        bv_policy_core::compare(self, other) != std::cmp::Ordering::Less
    }
}

impl Ranked for NameRank {
    type Tiebreak = str;

    fn specificity(&self) -> Specificity {
        self.spec
    }

    fn tiebreak(&self) -> &str {
        ""
    }
}

#[derive(Debug, Clone, Default)]
struct WcPathDescr {
    first_wc_or_glob: isize,
    wc_path: String,
    is_prefix: bool,
    wildcards: usize,
    perms: Option<Permissions>,
}

impl PartialEq for WcPathDescr {
    fn eq(&self, other: &Self) -> bool {
        self.first_wc_or_glob == other.first_wc_or_glob
            && self.wc_path == other.wc_path
            && self.is_prefix == other.is_prefix
            && self.wildcards == other.wildcards
    }
}

impl Eq for WcPathDescr {}

impl PartialOrd for WcPathDescr {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// The specificity order is the verified one (`bv_policy_core::compare`,
/// theorem T4); this impl only supplies its inputs.
impl Ord for WcPathDescr {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        bv_policy_core::compare(self, other)
    }
}

impl Ranked for WcPathDescr {
    type Tiebreak = str;

    fn specificity(&self) -> Specificity {
        Specificity {
            first_wildcard: self.first_wc_or_glob,
            is_prefix: self.is_prefix,
            wildcards: self.wildcards,
            len: self.wc_path.len(),
        }
    }

    fn tiebreak(&self) -> &str {
        &self.wc_path
    }
}

impl ACL {
    /// Constructs a new `ACL` from a slice of policies.
    ///
    /// This method processes each policy, checking for `Rgp` and `Acl` types. It inserts rules into
    /// appropriate structures based on the path rules, managing exact matches, prefixes, and segment wildcards.
    ///
    /// # Arguments
    ///
    /// * `policies` - A slice of shared policies to initialize the ACL with.
    ///
    /// # Returns
    ///
    /// * `Result<Self, RvError>` - Returns an initialized `ACL` or an error if a policy type is incorrect.
    pub fn new(policies: &[Arc<Policy>]) -> Result<Self, RvError> {
        let mut acl = ACL::default();
        for policy in policies.iter() {
            if policy.policy_type == PolicyType::Rgp {
                acl.rgp_policies.push(policy.clone());
                continue;
            } else if policy.policy_type != PolicyType::Acl {
                return Err(bv_error_string!("unable to parse policy (wrong type)"));
            }

            if policy.name == "root" {
                if policies.len() != 1 {
                    return Err(bv_error_string!("other policies present along with root"));
                }
                acl.root = true;
            }

            for pr in policy.paths.iter() {
                // `unsharable` goes to its own list (see `unsharable_rules`);
                // the rest of the rule, if any, is filed as usual.
                let stripped;
                let unsharable = Capability::Unsharable.to_bits();
                let pr = if pr.permissions.capabilities_bitmap & unsharable != 0 {
                    acl.unsharable_rules.push(UnsharableRule {
                        shape: RuleShape::of(pr),
                        groups: pr.groups.clone(),
                        scopes: pr.scopes.clone(),
                        policy: policy.name.clone(),
                    });
                    let rest = pr.permissions.capabilities_bitmap & !unsharable;
                    if rest == 0 {
                        continue;
                    }
                    let mut rule = pr.clone();
                    rule.permissions.capabilities_bitmap = rest;
                    rule.capabilities.retain(|c| *c != Capability::Unsharable);
                    stripped = rule;
                    &stripped
                } else {
                    pr
                };

                // Group-gated rules skip the merge path: merging with an
                // ungated rule would either widen the ungated rule's
                // caps (if we dropped the gate) or narrow them (if we
                // kept it). Keeping each gated rule as its own entry
                // preserves per-rule gate semantics — at authorize time
                // each gated rule is evaluated independently and its
                // caps are OR'd into the result.
                if !pr.groups.is_empty() {
                    let mut cloned_perms = pr.permissions.clone();
                    cloned_perms.add_granting_policy_to_map(policy, pr.permissions.capabilities_bitmap)?;
                    acl.grouped_rules.push(GroupGatedRule { shape: RuleShape::of(pr), permissions: cloned_perms });
                    continue;
                }

                // Scope-filtered rules use the same unmerged-storage
                // strategy as group-gated rules. The per-rule scope
                // filter (owner / shared) is checked at authorize
                // time against the target's owner_entity_id.
                if !pr.scopes.is_empty() {
                    let mut cloned_perms = pr.permissions.clone();
                    cloned_perms.add_granting_policy_to_map(policy, pr.permissions.capabilities_bitmap)?;
                    acl.scoped_rules.push(ScopedRule { shape: RuleShape::of(pr), permissions: cloned_perms });
                    continue;
                }

                if let Some(mut existing_perms) = acl.get_permissions(pr)? {
                    if bv_policy_core::merge_caps(
                        existing_perms.capabilities_bitmap,
                        pr.permissions.capabilities_bitmap,
                    ) == Merge::KeepExisting
                    {
                        // If we are explicitly denied in the existing capability set, don't save anything else
                        continue;
                    }

                    existing_perms.merge(&pr.permissions)?;
                    existing_perms.add_granting_policy_to_map(policy, pr.permissions.capabilities_bitmap)?;
                    acl.insert_permissions(pr, existing_perms)?;
                } else {
                    let mut cloned_perms = pr.permissions.clone();
                    cloned_perms.add_granting_policy_to_map(policy, pr.permissions.capabilities_bitmap)?;
                    acl.insert_permissions(pr, cloned_perms)?;
                }
            }
        }

        Ok(acl)
    }

    /// Retrieves permissions for a given path rule.
    ///
    /// This method checks for both segment wildcard paths and exact/prefix rules, returning the permissions
    /// if they exist for the given path.
    ///
    /// # Arguments
    ///
    /// * `pr` - A reference to a `PolicyPathRules` to find permissions for.
    ///
    /// # Returns
    ///
    /// * `Result<Option<Permissions>, RvError>` - Returns the permissions if found, otherwise `None`.
    pub fn get_permissions(&self, pr: &PolicyPathRules) -> Result<Option<Permissions>, RvError> {
        if pr.has_segment_wildcards {
            if let Some(existing_perms) = self.segment_wildcard_paths.get(&pr.path) {
                return Ok(Some(existing_perms.value().clone()));
            }
        } else {
            let tree = if pr.is_prefix { &self.prefix_rules } else { &self.exact_rules };

            if let Some(existing_perms) = tree.get(&pr.path) {
                return Ok(Some(existing_perms.clone()));
            }
        }

        Ok(None)
    }

    /// Inserts permissions into the appropriate rule set based on path rules.
    ///
    /// Depending on whether the path uses segment wildcards or is an exact/prefix rule, it inserts the
    /// permissions into the respective storage structure.
    ///
    /// # Arguments
    ///
    /// * `pr` - A reference to `PolicyPathRules` providing path info.
    /// * `perm` - The `Permissions` to insert.
    ///
    /// # Returns
    ///
    /// * `Result<(), RvError>` - Returns an error if insertion fails.
    pub fn insert_permissions(&mut self, pr: &PolicyPathRules, perm: Permissions) -> Result<(), RvError> {
        if pr.has_segment_wildcards {
            self.segment_wildcard_paths.insert(pr.path.clone(), perm);
        } else {
            let tree = if pr.is_prefix { &mut self.prefix_rules } else { &mut self.exact_rules };

            tree.insert(pr.path.clone(), perm);
        }

        Ok(())
    }

    /// Checks if an operation is allowed based on the ACL rules.
    ///
    /// The decision is `bv_policy_core::decide` — the model-checked core
    /// (`cargo kani -p bv-policy-core`, theorems T1–T8 in
    /// `docs/verification.md`). This ACL only answers its questions: which
    /// exact, prefix and segment-wildcard rule the tries find for the path,
    /// which group-gated and scope-filtered rules match (by the shape the
    /// same rule has ungated, [`RuleShape`]), whether their gates
    /// pass, and how the request's parameters compare with each rule's lists
    /// (see `core_bridge`). In order, the core:
    ///
    /// - allows everything for the root ACL, and `help` always;
    /// - checks the governing ungated rule: the exact rule, for LIST the
    ///   exact rule without the trailing `/`, else the most specific prefix
    ///   or segment-wildcard rule;
    /// - unless that rule carries `deny`, layers in each group-gated rule whose
    ///   gate passes, then each scope-filtered rule. Capabilities are OR'd in;
    ///   a rule carrying `deny` wipes the result. LIST is a special case: a
    ///   list op targets a *collection*, not a single object, so the gate is
    ///   not consulted; the list is granted and the rule's `groups` /
    ///   `scopes` recorded as a filter the post-route pass narrows the
    ///   response keys to;
    /// - drops that filter only when the governing ungated rule's own check
    ///   reported LIST.
    ///
    /// Whether a rule carries `deny` is read from its bitmap, not from what
    /// its check reported, so a deny decides identically on enforcement
    /// (`check_only = false`) and in a capability probe: the result is
    /// exactly `deny`, and on enforcement `root_privs` is cleared too
    /// (finding F6, closed by T119). A broader ungated rule that does not
    /// govern the path cannot lift the filter, so a gated LIST stays narrowed
    /// under an exact rule that withholds LIST (finding F7, closed by T120);
    /// see `roadmaps/formal-verification-and-type-driven-security.md`.
    ///
    /// # Arguments
    ///
    /// * `req` - A reference to the `Request` being checked.
    /// * `check_only` - A capability probe: report the governing bitmap without testing the operation,
    ///   TTLs or parameters.
    ///
    /// # Returns
    ///
    /// * `Result<ACLResults, RvError>` - The result of the ACL check, indicating allowed operations and other details.
    pub fn allow_operation(&self, req: &Request, check_only: bool) -> Result<ACLResults, RvError> {
        let query = Query { acl_is_root: self.root, op: core_bridge::core_op(req.operation), probe: check_only };
        let path = ensure_no_leading_slash(&req.path);

        let mut payload = Payload::new(self);
        let decision = bv_policy_core::decide(
            &query,
            &UngatedIndex { acl: self, path: &path, req },
            &GatedLayer { rules: &self.grouped_rules, path: &path, req },
            &ScopedLayer { rules: &self.scoped_rules, path: &path, req },
            &mut payload,
        );

        Ok(payload.into_results(decision))
    }

    /// Retrieves permissions for a path that does not have an exact match.
    /// This function checks the prefix rules and segment wildcard paths to determine
    /// if any permissions apply to the given path.
    ///
    /// # Arguments
    ///
    /// * `path` - The path to check for permissions.
    /// * `bare_mount` - A flag indicating whether to use bare mount logic, affecting path matching.
    ///
    /// # Returns
    ///
    /// * `Option<Permissions>` - Returns permissions if found, otherwise `None`.
    pub fn get_none_exact_paths_permissions(&self, path: &str, bare_mount: bool) -> Option<Permissions> {
        if !bare_mount {
            return self.most_specific_non_exact(path).and_then(|pd| pd.perms);
        }

        // `bare_mount`: mount visibility for `has_mount_access` only, not
        // authorization, and deliberately looser — it matches a rule
        // against a *shorter* mount path, so that `secret/foo/+` makes
        // the `secret/` mount visible, and an empty segment satisfies
        // `+`. Unchanged; not covered by the proofs.
        if let Some(item) = self.prefix_rules.get_ancestor(path) {
            if self.segment_wildcard_paths.is_empty() {
                return Some(item.value().unwrap().clone());
            }
        }

        if self.segment_wildcard_paths.is_empty() {
            return None;
        }

        let path_parts: Vec<&str> = path.split('/').collect();

        for item in self.segment_wildcard_paths.iter() {
            let (full_wc_path, permissions) = (item.key(), item.value());

            if full_wc_path.is_empty() {
                continue;
            }

            let (curr_wc_path, is_prefix) = segment_wildcard_glob(full_wc_path);
            let split_curr_wc_path: Vec<&str> = curr_wc_path.split('/').collect();
            let mut segments = Vec::with_capacity(split_curr_wc_path.len());

            for (i, acl_part) in split_curr_wc_path.iter().enumerate() {
                match *acl_part {
                    "+" => {
                        segments.push(path_parts[i]);
                    }
                    _ if *acl_part == path_parts[i] => {
                        segments.push(path_parts[i]);
                    }
                    _ if is_prefix && i == split_curr_wc_path.len() - 1 && path_parts[i].starts_with(acl_part) => {
                        segments.extend_from_slice(&path_parts[i..]);
                    }
                    _ => {}
                }

                if i == path_parts.len() - 2 {
                    let joined_path = segments.join("/") + "/";
                    if joined_path.starts_with(path)
                        && permissions.capabilities_bitmap & Capability::Deny.to_bits() == 0
                        && permissions.capabilities_bitmap > 0
                    {
                        return Some(permissions.clone());
                    }
                    break;
                }
            }
        }

        None
    }

    /// The most specific prefix or segment-wildcard rule matching `path`, by
    /// the verified order (`bv_policy_core::compare`, T4): a single winner,
    /// never a union. The one selection both authorization and the T504
    /// ranking ([`Self::governing_rule_on_name`]) read.
    fn most_specific_non_exact(&self, path: &str) -> Option<WcPathDescr> {
        let mut best = MostSpecific::new();

        if let Some(item) = self.prefix_rules.get_ancestor(path) {
            let prefix = item.key().unwrap().clone();
            best.offer(WcPathDescr {
                first_wc_or_glob: prefix.len() as isize,
                wc_path: prefix,
                is_prefix: true,
                perms: item.value().cloned(),
                ..Default::default()
            });
        }

        let path_parts: Vec<&str> = path.split('/').collect();

        for item in self.segment_wildcard_paths.iter() {
            let (full_wc_path, permissions) = (item.key(), item.value());

            if full_wc_path.is_empty() {
                continue;
            }

            let (curr_wc_path, is_prefix) = segment_wildcard_glob(full_wc_path);
            let split_curr_wc_path: Vec<&str> = curr_wc_path.split('/').collect();

            // Authorization. `+` is exactly one *non-empty* segment
            // (`bv_policy_core::segments_match`, proved for every shape
            // up to MAX_SEGMENTS). The LIST form of a collection path
            // (`rustion/targets/`) splits to a trailing empty segment;
            // matching it let a rule written for a named child
            // out-specify -- and therefore *replace*, since a single
            // winner is picked rather than a union -- any broader grant
            // on the collection itself. `default`'s read-only
            // `rustion/targets/+` silently downgraded every non-root
            // token holding `path "*"` to read on `rustion/targets/`, so
            // LIST 403'd for administrators as well as the share-grantees
            // it was written to withhold it from.
            if let Some(wildcards) = bv_policy_core::segments_match(&split_curr_wc_path, is_prefix, &path_parts) {
                best.offer(WcPathDescr {
                    first_wc_or_glob: full_wc_path.find('+').map(|i| i as isize).unwrap_or(-1),
                    wc_path: curr_wc_path.to_string(),
                    is_prefix,
                    wildcards,
                    perms: Some(permissions.clone()),
                });
            }
        }

        best.into_winner()
    }

    /// The ungated rule that governs `path` for a request that is (`list`) or
    /// is not a LIST, chosen by `bv_policy_core::governing` exactly as
    /// `decide` chooses it, ranked from byte `name_at` (where a KV secret's
    /// name starts), and whether it carries `deny`. For comparing the rules
    /// that govern two spellings of one secret (T504).
    pub(crate) fn governing_rule_on_name(&self, path: &str, name_at: usize, list: bool) -> Option<NameRank> {
        let path = ensure_no_leading_slash(path);
        let winner = bv_policy_core::governing(list, &RankIndex { acl: self, path: &path })?;
        let mut spec = winner.spec;
        // Measured from the name: a rule ending before it ranks below one
        // inside it. An exact rule outranks every glob and stays as it is.
        if spec.first_wildcard != isize::MAX {
            spec.first_wildcard = spec.first_wildcard.saturating_sub(name_at as isize);
            spec.len = (spec.len + NameRank::LEN_BASE).saturating_sub(name_at);
        }
        let denies = winner.perms.capabilities_bitmap & Capability::Deny.to_bits() != 0;
        Some(NameRank { spec, denies })
    }

    /// Whether a group-gated or scope-filtered rule refuses `req` (its path):
    /// `decide` run over those two layers alone, as a probe, so a layered deny
    /// decides exactly as it does in [`Self::allow_operation`] (T504).
    pub(crate) fn layers_deny(&self, req: &Request) -> bool {
        let query = Query { acl_is_root: false, op: core_bridge::core_op(req.operation), probe: true };
        let path = ensure_no_leading_slash(&req.path);
        let mut payload = Payload::new(self);
        let decision = bv_policy_core::decide(
            &query,
            &NoUngated(std::marker::PhantomData),
            &GatedLayer { rules: &self.grouped_rules, path: &path, req },
            &ScopedLayer { rules: &self.scoped_rules, path: &path, req },
            &mut payload,
        );
        decision.caps & Capability::Deny.to_bits() != 0
    }

    /// [`Capability::Unsharable`]'s bit when an `unsharable` rule applies to
    /// `req` (T586), else 0: its shape matches `req.path` and its gate passes,
    /// a LIST waiving the gate as `decide` does. Never on the root ACL.
    pub fn unsharable_bit(&self, req: &Request) -> u32 {
        if self.root {
            return 0;
        }
        let path = ensure_no_leading_slash(&req.path);
        let list = req.operation == Operation::List;
        match self.unsharable_rules.iter().any(|r| r.shape.matches(&path) && (list || r.gate_passes(req))) {
            true => Capability::Unsharable.to_bits(),
            false => 0,
        }
    }

    /// Whether a verdict for this ACL can depend on the target's asset groups,
    /// owner or shares: a `groups`/`scopes` rule, granting or `unsharable`.
    /// A caller probing without resolving them must not skip that otherwise.
    pub fn has_qualified_rules(&self) -> bool {
        !self.grouped_rules.is_empty()
            || !self.scoped_rules.is_empty()
            || self.unsharable_rules.iter().any(|r| !r.ungated())
    }

    pub fn capabilities<S: Into<String>>(&self, path: S) -> Vec<String> {
        let mut req = Request::new(path);
        req.operation = Operation::List;

        let deny_response: Vec<String> = vec![Capability::Deny.to_string()];
        let res = match self.allow_operation(&req, true) {
            Ok(result) => result,
            Err(_) => return deny_response.clone(),
        };

        if res.is_root {
            return vec![Capability::Root.to_string()];
        }

        let capabilities = res.capabilities_bitmap;

        if capabilities & Capability::Deny.to_bits() > 0 {
            return deny_response.clone();
        }

        let path_capabilities = to_granting_capabilities(capabilities | self.unsharable_bit(&req));

        if path_capabilities.is_empty() {
            return deny_response.clone();
        }

        path_capabilities
    }

    /// [`Self::capabilities`] over the ungated rules alone: what the policies
    /// grant `path` with no group filter and no `scopes = [owner|shared]` rule
    /// in play. A capability probe is a LIST, which never consults a layered
    /// rule's gate, so `capabilities` reports a share-only grant as if held;
    /// the difference between the two is what is conditional. Diagnostics
    /// only (the permission validator): never an authorization decision.
    pub fn capabilities_ungated<S: Into<String>>(&self, path: S) -> Vec<String> {
        let mut req = Request::new(path);
        req.operation = Operation::List;
        let deny_response: Vec<String> = vec![Capability::Deny.to_string()];

        let query = Query { acl_is_root: self.root, op: core_bridge::core_op(req.operation), probe: true };
        let path = ensure_no_leading_slash(&req.path);
        let mut payload = Payload::new(self);
        let decision = bv_policy_core::decide(
            &query,
            &UngatedIndex { acl: self, path: &path, req: &req },
            &GatedLayer { rules: &[], path: &path, req: &req },
            &ScopedLayer { rules: &[], path: &path, req: &req },
            &mut payload,
        );
        let res = payload.into_results(decision);
        if res.is_root {
            return vec![Capability::Root.to_string()];
        }
        if res.capabilities_bitmap & Capability::Deny.to_bits() > 0 {
            return deny_response;
        }
        let unsharable = match self.unsharable_rules.iter().any(|r| r.ungated() && r.shape.matches(&path)) {
            true => Capability::Unsharable.to_bits(),
            false => 0,
        };
        let caps = to_granting_capabilities(res.capabilities_bitmap | unsharable);
        if caps.is_empty() {
            deny_response
        } else {
            caps
        }
    }

    pub fn has_mount_access(&self, path: &str) -> bool {
        // If a policy is giving us direct access to the mount path then we can do a fast return.
        let capabilities = self.capabilities(path);
        if !capabilities.contains(&Capability::Deny.to_string()) {
            return true;
        }

        let mut acl_cap_given = check_path_capability(&self.exact_rules, path);
        if !acl_cap_given {
            acl_cap_given = check_path_capability(&self.prefix_rules, path);
        }

        if !acl_cap_given && self.get_none_exact_paths_permissions(path, true).is_some() {
            return true;
        }

        acl_cap_given
    }

    /// Scope-gated rules whose *path* matches `path` but whose scope gate did
    /// not pass for this request, so they contributed nothing.
    ///
    /// Diagnostics only, and only worth computing on a denial. A rule like
    /// `default`'s `secret/data/*` with `scopes = ["shared"]` grants access
    /// exclusively when an active `SecretShare` exists for the (target,
    /// caller) pair; with no share it matches and grants nothing, which in the
    /// audit trail was indistinguishable from no rule at all. An operator
    /// reading `reason=policy` had no way to tell "your policy does not cover
    /// this path" from "your policy covers it but the share expired".
    pub fn scope_gated_non_contributors(&self, req: &Request) -> Vec<String> {
        let path = ensure_no_leading_slash(&req.path);
        self.scoped_rules
            .iter()
            .filter(|rule| scoped_rule_matches(rule, &path) && !scope_passes(rule, req))
            .map(|rule| format!("{} (scopes = [{}])", rule.shape.written(), rule.permissions.scopes.join(", ")))
            .collect()
    }

    /// Stateless dry-run: does this ACL grant `capability` on `path`?
    ///
    /// The verdict (`allowed`, `denied_by_deny`, `is_root`) is produced by
    /// the production matcher via `allow_operation(check_only)`, so it can
    /// never silently drift from live authorization. `matched_path`,
    /// `match_kind` and `granting_policies` are *advisory* — a best-effort
    /// identification of the rule that decided the verdict and of the
    /// policies that wrote it, surfaced so operators can reason about
    /// precedence; see [`ACL::locate_match`].
    ///
    /// Group- and scope-gated rules cannot fully resolve without a caller
    /// identity and a concrete request target, so a stateless dry-run
    /// reflects only the ungated grant for those rules (LIST is the one
    /// exception the matcher already special-cases). This is documented in
    /// `features/policy-builder-validator.md`.
    pub fn explain_capability(&self, path: &str, capability: Capability) -> CapabilityExplain {
        let path = ensure_no_leading_slash(path);

        // `check_only` returns the full capability bitmap for the matched
        // permission set without running data/parameter checks. LIST uses
        // a slightly different lookup (trailing-slash handling); every
        // other capability resolves identically, so map LIST to a List op
        // and all others to Read.
        let op = if capability == Capability::List { Operation::List } else { Operation::Read };
        let req = Request { operation: op, path: path.clone(), ..Default::default() };

        let result = self.allow_operation(&req, true).unwrap_or_default();

        if result.is_root {
            return CapabilityExplain {
                allowed: true,
                is_root: true,
                matched_path: Some("*".to_string()),
                match_kind: MatchKind::Prefix,
                denied_by_deny: false,
                granting_policies: vec!["root".to_string()],
            };
        }

        let bitmap = result.capabilities_bitmap | self.unsharable_bit(&req);
        let denied_by_deny = bitmap & Capability::Deny.to_bits() != 0;
        let allowed = !denied_by_deny && bitmap_grants(bitmap, capability);

        let loc = self.locate_match(&path);

        CapabilityExplain {
            allowed,
            matched_path: loc.path,
            match_kind: loc.kind,
            denied_by_deny,
            is_root: false,
            granting_policies: loc.granting_policies,
        }
    }

    /// Identity-carrying counterpart to [`ACL::explain_capability`]: does
    /// this ACL grant `capability` on `req.path` *for this caller*?
    ///
    /// Same matcher, same bitmap test — the difference is that the caller
    /// supplies the request, so group- and scope-gated rules can actually
    /// resolve. The caller is responsible for populating `asset_owner`,
    /// `asset_groups` and `target_shared_caps` (as `readable_targets` and
    /// `can_operate` do); the gates fail closed on whatever is left empty.
    ///
    /// Set `req.share_capability_override` when probing a capability no
    /// `Operation` maps to — `connect` is the one that exists today, and
    /// without the override a `scopes = ["shared"]` rule would consult the
    /// share's `read` grant, since the probe rides on a Read op.
    pub fn explain_capability_for_request(&self, req: &Request, capability: Capability) -> CapabilityExplain {
        let path = ensure_no_leading_slash(&req.path);

        let result = self.allow_operation(req, true).unwrap_or_default();

        if result.is_root {
            return CapabilityExplain {
                allowed: true,
                is_root: true,
                matched_path: Some("*".to_string()),
                match_kind: MatchKind::Prefix,
                denied_by_deny: false,
                granting_policies: vec!["root".to_string()],
            };
        }

        let bitmap = result.capabilities_bitmap | self.unsharable_bit(req);
        let denied_by_deny = bitmap & Capability::Deny.to_bits() != 0;
        let allowed = !denied_by_deny && bitmap_grants(bitmap, capability);

        let loc = self.locate_match(&path);

        CapabilityExplain {
            allowed,
            matched_path: loc.path,
            match_kind: loc.kind,
            denied_by_deny,
            is_root: false,
            granting_policies: loc.granting_policies,
        }
    }

    /// Parameter-aware stateless dry-run. Like [`ACL::explain_capability`],
    /// but the caller supplies request parameters (e.g. `env`) so the
    /// matcher evaluates the governing rule's `required_parameters` /
    /// `allowed_parameters` / `denied_parameters` — the constraints the
    /// visual builder's "Restrict to environments" writes into the HCL.
    ///
    /// When `params` is empty this is *exactly* [`ACL::explain_capability`]
    /// (bitmap-only, `check_only = true`), so env-less cases and the
    /// save-time regression gate keep their existing behavior verbatim.
    /// When params are present the capability is mapped to a concrete
    /// request [`Operation`] and the production matcher runs with
    /// `check_only = false` — the only path that exercises the parameter
    /// maps in [`Permissions::check`]. Production only consults those maps
    /// for Read/Write operations, so a capability that maps to neither
    /// (sudo/deny/patch/…) falls back to the bitmap verdict.
    pub fn explain_capability_with_params(
        &self,
        path: &str,
        capability: Capability,
        params: &serde_json::Map<String, serde_json::Value>,
    ) -> CapabilityExplain {
        if params.is_empty() {
            return self.explain_capability(path, capability);
        }

        let op = match capability {
            Capability::Read => Operation::Read,
            Capability::List => Operation::List,
            Capability::Create | Capability::Update => Operation::Write,
            Capability::Delete => Operation::Delete,
            // No request operation to carry the params on; the parameter
            // maps would be ignored anyway, so keep the bitmap verdict.
            _ => return self.explain_capability(path, capability),
        };

        let path = ensure_no_leading_slash(path);
        let req = Request { operation: op, path: path.clone(), data: Some(params.clone()), ..Default::default() };

        let result = self.allow_operation(&req, false).unwrap_or_default();

        if result.is_root {
            return CapabilityExplain {
                allowed: true,
                is_root: true,
                matched_path: Some("*".to_string()),
                match_kind: MatchKind::Prefix,
                denied_by_deny: false,
                granting_policies: vec!["root".to_string()],
            };
        }

        let denied_by_deny = result.capabilities_bitmap & Capability::Deny.to_bits() != 0;
        let loc = self.locate_match(&path);

        CapabilityExplain {
            allowed: result.allowed && !denied_by_deny,
            matched_path: loc.path,
            match_kind: loc.kind,
            denied_by_deny,
            is_root: false,
            granting_policies: loc.granting_policies,
        }
    }

    /// Best-effort identification of the rule that governs `path`, used
    /// only for the advisory `matched_path` / `match_kind` /
    /// `granting_policies` fields of the dry-run. Mirrors the production
    /// precedence — exact beats the winner among prefix and
    /// segment-wildcard rules — but is purely diagnostic: the
    /// authoritative verdict is computed separately by the real matcher in
    /// [`ACL::explain_capability`].
    fn locate_match(&self, path: &str) -> MatchLocation {
        if let Some(perm) = self.exact_rules.get(path) {
            return MatchLocation::found(path.to_string(), MatchKind::Exact, perm);
        }
        // The matcher also probes the trailing-slash-trimmed exact key for
        // LIST; mirror that so a list rule isn't misreported as a prefix.
        let trimmed = path.trim_end_matches('/');
        if trimmed != path {
            if let Some(perm) = self.exact_rules.get(trimmed) {
                return MatchLocation::found(trimmed.to_string(), MatchKind::Exact, perm);
            }
        }

        // Longest matching prefix rule (the radix-trie ancestor is the
        // longest prefix). Stored keys have the trailing `*` stripped at
        // parse time, so re-append it for display.
        let prefix_match: Option<(String, usize, Vec<String>)> =
            self.prefix_rules.get_ancestor(path).and_then(|item| {
                let key = item.key()?.clone();
                let perm = item.value()?;
                let len = key.len();
                Some((format!("{key}*"), len, granting_policy_names(perm)))
            });

        // Best matching segment-wildcard rule. Rank by the count of
        // literal (non-`+`) characters so the most specific wildcard wins,
        // approximating the WcPathDescr ordering used by the live matcher.
        let mut seg_best: Option<(String, usize, Vec<String>)> = None;
        for item in self.segment_wildcard_paths.iter() {
            let key = item.key();
            if key.is_empty() {
                continue;
            }
            let (rule_path, is_prefix) = segment_wildcard_glob(key);
            if segment_wildcard_matches(rule_path, is_prefix, path) {
                let literal_len = rule_path.chars().filter(|c| *c != '+').count();
                if seg_best.as_ref().map(|(_, l, _)| literal_len > *l).unwrap_or(true) {
                    seg_best = Some((key.clone(), literal_len, granting_policy_names(item.value())));
                }
            }
        }

        match (prefix_match, seg_best) {
            (Some((pp, pl, pg)), Some((sp, sl, sg))) => {
                if pl >= sl {
                    MatchLocation { path: Some(pp), kind: MatchKind::Prefix, granting_policies: pg }
                } else {
                    MatchLocation { path: Some(sp), kind: MatchKind::SegmentWildcard, granting_policies: sg }
                }
            }
            (Some((pp, _, pg)), None) => {
                MatchLocation { path: Some(pp), kind: MatchKind::Prefix, granting_policies: pg }
            }
            (None, Some((sp, _, sg))) => {
                MatchLocation { path: Some(sp), kind: MatchKind::SegmentWildcard, granting_policies: sg }
            }
            (None, None) => MatchLocation::none(),
        }
    }
}

impl ACL {
    /// Every rule of this ACL that can govern a path under `mount_prefix` (a
    /// mount path with its trailing `/`, namespace-qualified as the pipeline
    /// authorizes it), as the ACL holds it: merged per path string, with the
    /// policies that wrote it. Diagnostics for `sys/permission-report` (T573):
    /// verdicts come from [`ACL::capabilities`], never from this list.
    pub fn rules_under_mount(&self, mount_prefix: &str) -> Vec<AclRuleView> {
        if self.root {
            return vec![AclRuleView {
                path: "*".to_string(),
                kind: MatchKind::Prefix,
                capabilities: vec![Capability::Root.to_string()],
                policies: vec!["root".to_string()],
                qualifier: None,
            }];
        }
        let view = |path: String, kind: MatchKind, perms: &Permissions, qualifier: Option<String>| AclRuleView {
            path,
            kind,
            capabilities: to_granting_capabilities(perms.capabilities_bitmap),
            policies: granting_policy_names(perms),
            qualifier,
        };
        let mut out = Vec::new();
        for (key, perms) in self.exact_rules.iter() {
            if rule_reaches_mount(key, false, false, mount_prefix) {
                out.push(view(key.clone(), MatchKind::Exact, perms, None));
            }
        }
        for (key, perms) in self.prefix_rules.iter() {
            if rule_reaches_mount(key, true, false, mount_prefix) {
                out.push(view(format!("{key}*"), MatchKind::Prefix, perms, None));
            }
        }
        for item in self.segment_wildcard_paths.iter() {
            let (rule_path, is_prefix) = segment_wildcard_glob(item.key());
            if rule_reaches_mount(rule_path, is_prefix, true, mount_prefix) {
                out.push(view(item.key().clone(), MatchKind::SegmentWildcard, item.value(), None));
            }
        }
        let layered = self
            .grouped_rules
            .iter()
            .map(|r| (&r.shape, &r.permissions, format!("groups = [{}]", r.permissions.groups.join(", "))))
            .chain(
                self.scoped_rules
                    .iter()
                    .map(|r| (&r.shape, &r.permissions, format!("scopes = [{}]", r.permissions.scopes.join(", ")))),
            );
        for (shape, perms, qualifier) in layered {
            if rule_reaches_mount(&shape.path, shape.is_prefix, shape.has_segment_wildcards, mount_prefix) {
                let kind = match (shape.has_segment_wildcards, shape.is_prefix) {
                    (true, _) => MatchKind::SegmentWildcard,
                    (false, true) => MatchKind::Prefix,
                    (false, false) => MatchKind::Exact,
                };
                out.push(view(shape.written(), kind, perms, Some(qualifier)));
            }
        }
        for rule in &self.unsharable_rules {
            let shape = &rule.shape;
            if !rule_reaches_mount(&shape.path, shape.is_prefix, shape.has_segment_wildcards, mount_prefix) {
                continue;
            }
            let kind = match (shape.has_segment_wildcards, shape.is_prefix) {
                (true, _) => MatchKind::SegmentWildcard,
                (false, true) => MatchKind::Prefix,
                (false, false) => MatchKind::Exact,
            };
            let qualifier = match (rule.groups.is_empty(), rule.scopes.is_empty()) {
                (false, _) => Some(format!("groups = [{}]", rule.groups.join(", "))),
                (true, false) => Some(format!("scopes = [{}]", rule.scopes.join(", "))),
                (true, true) => None,
            };
            out.push(AclRuleView {
                path: shape.written(),
                kind,
                capabilities: vec![Capability::Unsharable.to_string()],
                policies: vec![rule.policy.clone()],
                qualifier,
            });
        }
        out.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.qualifier.cmp(&b.qualifier)));
        out
    }
}

/// One ACL rule as [`ACL::rules_under_mount`] reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclRuleView {
    /// The rule as written: its path, with the trailing `*` when it had one.
    pub path: String,
    pub kind: MatchKind,
    /// The merged capabilities of every rule with this exact path string
    /// (`["deny"]` when any of them denies).
    pub capabilities: Vec<String>,
    /// The policies that wrote it.
    pub policies: Vec<String>,
    /// `groups = [...]` or `scopes = [...]` for a layered rule, which applies
    /// only when its gate passes for the target; `None` for an ungated rule.
    pub qualifier: Option<String>,
}

/// Can a rule with this shape match some path under `mount_prefix`
/// (`"<mount>/"`)? True for a rule inside the mount, one on the mount path
/// itself, and a glob that covers the mount (`*`, `<ns>/*`, `+/data/*`). A
/// filter for the report's rule list only; it decides no request.
fn rule_reaches_mount(rule_path: &str, is_prefix: bool, has_segment_wildcards: bool, mount_prefix: &str) -> bool {
    let mount_root = mount_prefix.trim_end_matches('/');
    if !has_segment_wildcards {
        return rule_path.starts_with(mount_prefix)
            || rule_path == mount_root
            || (is_prefix && mount_prefix.starts_with(rule_path));
    }
    // `+` stands for exactly one segment, so walk the mount's segments.
    let rule: Vec<&str> = rule_path.split('/').collect();
    for (i, seg) in mount_root.split('/').enumerate() {
        let Some(r) = rule.get(i) else {
            // The rule ends above the mount and is not a glob.
            return false;
        };
        if i + 1 == rule.len() && is_prefix {
            return *r == "+" || seg.starts_with(r);
        }
        if *r != "+" && r != &seg {
            return false;
        }
    }
    true
}

/// Where [`ACL::locate_match`] landed, and which policies wrote the rule
/// it landed on.
#[derive(Debug, Clone, Default)]
struct MatchLocation {
    path: Option<String>,
    kind: MatchKind,
    granting_policies: Vec<String>,
}

impl MatchLocation {
    fn found(path: String, kind: MatchKind, perm: &Permissions) -> Self {
        Self { path: Some(path), kind, granting_policies: granting_policy_names(perm) }
    }

    fn none() -> Self {
        Self { path: None, kind: MatchKind::None, granting_policies: Vec::new() }
    }
}

/// Names of the policies that contributed a merged permission set, in
/// [`Capability`] declaration order and deduped.
///
/// `Permissions::granting_policies_map` is keyed per capability bit and is
/// populated in [`ACL::new`], where rules sharing an identical path string
/// are merged across policies. Unioning over *every* bit — rather than
/// looking up only the capability under test — is deliberate: the case that
/// needs explaining is the one where the capability was **withheld**, and
/// there the tested bit has no entry at all. What the operator needs to
/// know then is who wrote the rule that won, not who granted a bit nobody
/// granted.
fn granting_policy_names(perm: &Permissions) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for cap in Capability::iter() {
        let Some(entry) = perm.granting_policies_map.get(&cap.to_bits()) else {
            continue;
        };
        for pi in entry.value().iter() {
            if !out.iter().any(|n| n == &pi.name) {
                out.push(pi.name.clone());
            }
        }
    }
    out
}

/// Does a probed `bitmap` grant `capability`? Its own bit, except `share`,
/// which `unsharable` (and `deny`) withhold: `bv_policy_core::share_granted`
/// (T586). The callers test `deny` themselves for every other capability.
pub(crate) fn bitmap_grants(bitmap: u32, capability: Capability) -> bool {
    match capability {
        Capability::Share => bv_policy_core::share_granted(bitmap),
        _ => bitmap & capability.to_bits() != 0,
    }
}

/// Outcome of a stateless dry-run evaluation of one `(path, capability)`
/// case against an [`ACL`]. See [`ACL::explain_capability`].
#[derive(Debug, Clone, Default)]
pub struct CapabilityExplain {
    pub allowed: bool,
    pub matched_path: Option<String>,
    pub match_kind: MatchKind,
    pub denied_by_deny: bool,
    pub is_root: bool,
    /// Names of the policies that contributed the rule identified by
    /// `matched_path`, deduped. Advisory, like `matched_path` itself.
    ///
    /// When the ACL was built from more than one policy this is what
    /// answers "why was this capability withheld": ACL precedence picks a
    /// single winning rule rather than unioning across policies, so a
    /// narrow rule in an attached policy (`default` is attached to every
    /// token) out-specifies and *replaces* a broad rule in the policy
    /// under test. Capabilities union only between rules whose path
    /// string is identical, which is why this is a list rather than a
    /// single name. See the "One winner, not a union" section of
    /// `features/policy-builder-validator.md`.
    pub granting_policies: Vec<String>,
}

/// How the matched rule's path related to the evaluated path. Serialized
/// to the snake-case strings the dry-run endpoint returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MatchKind {
    Exact,
    Prefix,
    SegmentWildcard,
    #[default]
    None,
}

impl MatchKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            MatchKind::Exact => "exact",
            MatchKind::Prefix => "prefix",
            MatchKind::SegmentWildcard => "segment_wildcard",
            MatchKind::None => "none",
        }
    }
}

/// Does `path` match this group-gated rule's path shape? The same shape the
/// ungated index reads for the same rule ([`RuleShape`]): a qualified
/// `secret/+/data/*` is a prefix rule on its last segment, as it is ungated
/// (finding F8, closed by T121; see
/// `roadmaps/formal-verification-and-type-driven-security.md`).
pub(super) fn grouped_rule_matches(rule: &GroupGatedRule, path: &str) -> bool {
    rule.shape.matches(path)
}

/// Segment-wildcard matcher for group-gated and share-scoped rules: `+`
/// matches exactly one *non-empty* path segment; if `is_prefix` is true the
/// rule's final segment only needs to be a prefix of the path's.
///
/// The decision is `bv_policy_core::segments_match` — the same function the
/// ungated matcher in [`ACL::get_none_exact_paths_permissions`] uses, so the
/// two cannot disagree on the same rule (letting `+` swallow the trailing
/// empty segment of a LIST path here while the ungated matcher rejected it
/// once did).
pub(super) fn segment_wildcard_matches(rule_path: &str, is_prefix: bool, req_path: &str) -> bool {
    let rule_parts: Vec<&str> = rule_path.split('/').collect();
    let req_parts: Vec<&str> = req_path.split('/').collect();
    bv_policy_core::segments_match(&rule_parts, is_prefix, &req_parts).is_some()
}

/// Does `path` match this scoped rule's path shape? The same
/// [`RuleShape::matches`] as `grouped_rule_matches`.
pub(super) fn scoped_rule_matches(rule: &ScopedRule, path: &str) -> bool {
    rule.shape.matches(path)
}

/// Does the caller pass any of the rule's listed scopes? Decided by
/// `bv_policy_core::scope_passes` (theorem T6):
///   - "owner": target's `asset_owner` equals caller's entity_id, *or*
///     the target has no owner record yet and the request is a `Write`
///     (first-write captures ownership via the owner-store hook in
///     `PolicyStore::post_route`). The exception is necessary so a
///     user granted only `scopes = ["owner"]` can create their very
///     first object — without it, ownership-gated policies would be
///     unusable for all-new deployments. Read / Delete / List / Update on
///     an unowned target are *not* granted.
///   - "shared": grants the rule's capabilities iff an explicit
///     `SecretShare` exists for `(target, caller)` with the capability
///     that corresponds to the current operation
///     (`bv_policy_core::share_capability`: read / list / update / delete;
///     help, renew, revoke and rollback are not shareable) — or with
///     `req.share_capability_override` when the caller set one, which
///     is how `connect` (a capability with no operation of its own) is
///     required explicitly rather than inferred from `read`. Resolved
///     once during `post_auth` and stashed on `req.target_shared_caps`.
///     Expired shares are excluded at resolution time.
///
/// Unknown scope values are ignored (treated as not matching) so a
/// typo doesn't silently widen access.
pub(super) fn scope_passes(rule: &ScopedRule, req: &Request) -> bool {
    bv_policy_core::scope_passes(
        rule.permissions.scopes.iter().map(|s| core_bridge::parse_scope(s)),
        core_bridge::core_op(req.operation),
        &ScopeCaller::of(req),
    )
}

/// Is the request target in any of the rule's listed asset groups?
/// `groups` is always non-empty here (gated rules live in `grouped_rules`
/// only when they carry a filter). Comparison is case-insensitive. Decided
/// by `bv_policy_core::group_gate_passes` (theorem T5).
pub(super) fn rule_gate_passes(rule: &GroupGatedRule, req: &Request) -> bool {
    bv_policy_core::group_gate_passes(rule.permissions.groups.iter(), !req.asset_groups.is_empty(), |g| {
        let gl = g.trim().to_lowercase();
        req.asset_groups.iter().any(|x| x.trim().to_lowercase() == gl)
    })
}

fn check_path_capability(rules: &Trie<String, Permissions>, path: &str) -> bool {
    !path.is_empty()
        && rules
            .iter()
            .filter(|(p, perms)| p.starts_with(path) && perms.capabilities_bitmap & Capability::Deny.to_bits() == 0)
            .any(|(_key, perms)| {
                perms.capabilities_bitmap
                    & (Capability::Create.to_bits()
                        | Capability::Delete.to_bits()
                        | Capability::List.to_bits()
                        | Capability::Read.to_bits()
                        | Capability::Sudo.to_bits()
                        | Capability::Update.to_bits()
                        | Capability::Patch.to_bits())
                    > 0
            })
}

#[cfg(test)]
mod mod_policy_acl_tests {
    use std::{
        str::FromStr,
        sync::Arc,
        thread,
        time::{Duration, Instant},
    };

    use serde_json::{json, Map, Value};

    use super::*;
    use crate::logical::{Auth, Operation, Request};

    static TEST_ACL_POLICY: &str = r#"
name = "DeV"
path "dev/*" {
    policy = "sudo"
}
path "stage/*" {
    policy = "write"
}
path "stage/aws/*" {
    policy = "read"
    capabilities = ["update", "sudo"]
}
path "stage/aws/policy/*" {
    policy = "sudo"
}
path "prod/*" {
    policy = "read"
}
path "prod/aws/*" {
    policy = "deny"
}
path "sys/*" {
    policy = "deny"
}
path "foo/bar" {
    capabilities = ["read", "create", "sudo"]
}
path "baz/quux" {
    capabilities = ["read", "create", "patch"]
}
path "test/+/segment" {
    capabilities = ["read"]
}
path "+/segment/at/front" {
    capabilities = ["read"]
}
path "test/segment/at/end/+" {
    capabilities = ["read"]
}
path "test/segment/at/end/v2/+/" {
    capabilities = ["read"]
}
path "test/+/wildcard/+/*" {
    capabilities = ["read"]
}
path "test/+/wildcardglob/+/end*" {
    capabilities = ["read"]
}
path "1/2/*" {
    capabilities = ["create"]
}
path "1/2/+" {
    capabilities = ["read"]
}
path "1/2/+/+" {
    capabilities = ["update"]
}
    "#;

    static TEST_ACL_POLICY2: &str = r#"
name = "OpS"
path "dev/hide/*" {
    policy = "deny"
}
path "stage/aws/policy/*" {
    policy = "deny"
    # This should have no effect
    capabilities = ["read", "update", "sudo"]
}
path "prod/*" {
    policy = "write"
}
path "sys/seal" {
    policy = "sudo"
}
path "foo/bar" {
    capabilities = ["deny"]
}
path "baz/quux" {
    capabilities = ["deny"]
}
    "#;

    static TEST_MERGING_POLICIES: &str = r#"
name = "ops"
path "foo/bar" {
    policy = "write"
    denied_parameters = {
        "baz" = []
    }
    required_parameters = ["baz"]
}
path "foo/bar" {
    policy = "write"
    denied_parameters = {
        "zip" = []
    }
}
path "hello/universe" {
    policy = "write"
    allowed_parameters = {
        "foo" = []
    }
    required_parameters = ["foo"]
    max_wrapping_ttl = 300
    min_wrapping_ttl = 100
}
path "hello/universe" {
    policy = "write"
    allowed_parameters = {
        "bar" = []
    }
    required_parameters = ["bar"]
    max_wrapping_ttl = 200
    min_wrapping_ttl = 50
}
path "allow/all" {
    policy = "write"
    allowed_parameters = {
        "test" = []
        "test1" = ["foo"]
    }
}
path "allow/all" {
    policy = "write"
    allowed_parameters = {
        "*" = []
    }
}
path "allow/all1" {
    policy = "write"
    allowed_parameters = {
        "*" = []
    }
}
path "allow/all1" {
    policy = "write"
    allowed_parameters = {
        "test" = []
        "test1" = ["foo"]
    }
}
path "deny/all" {
    policy = "write"
    denied_parameters = {
        "test" = []
    }
}
path "deny/all" {
    policy = "write"
    denied_parameters = {
        "*" = []
    }
}
path "deny/all1" {
    policy = "write"
    denied_parameters = {
        "*" = []
    }
}
path "deny/all1" {
    policy = "write"
    denied_parameters = {
        "test" = []
    }
}
path "value/merge" {
    policy = "write"
    allowed_parameters = {
        "test" = [1, 2]
    }
    denied_parameters = {
        "test" = [1, 2]
    }
}
path "value/merge" {
    policy = "write"
    allowed_parameters = {
        "test" = [3, 4]
    }
    denied_parameters = {
        "test" = [3, 4]
    }
}
path "value/empty" {
    policy = "write"
    allowed_parameters = {
        "empty" = []
    }
    denied_parameters = {
        "empty" = [1]
    }
}
path "value/empty" {
    policy = "write"
    allowed_parameters = {
        "empty" = [1]
    }
    denied_parameters = {
        "empty" = []
    }
}
    "#;

    static TEST_PERMISSIONS_POLICY: &str = r#"
name = "dev"
path "dev/*" {
    policy = "write"
    allowed_parameters = {
        "zip" = []
    }
}
path "foo/bar" {
    policy = "write"
    denied_parameters = {
        "zap" = []
    }
    min_wrapping_ttl = 300
    max_wrapping_ttl = 400
}
path "foo/baz" {
    policy = "write"
    allowed_parameters = {
        "hello" = []
    }
    denied_parameters = {
        "zap" = []
    }
    min_wrapping_ttl = 300
}
path "working/phone" {
    policy = "write"
    max_wrapping_ttl = 400
}
path "broken/phone" {
    policy = "write"
    allowed_parameters = {
      "steve" = []
    }
    denied_parameters = {
      "steve" = []
    }
}
path "hello/world" {
    policy = "write"
    allowed_parameters = {
        "*" = []
    }
    denied_parameters = {
        "*" = []
    }
}
path "tree/fort" {
    policy = "write"
    allowed_parameters = {
        "*" = []
    }
    denied_parameters = {
        "foo" = []
    }
}
path "fruit/apple" {
    policy = "write"
    allowed_parameters = {
        "pear" = []
    }
    denied_parameters = {
        "*" = []
    }
}
path "cold/weather" {
    policy = "write"
    allowed_parameters = {}
    denied_parameters = {}
}
path "var/aws" {
    policy = "write"
    allowed_parameters = {
        "*" = []
    }
    denied_parameters = {
        "soft" = []
        "warm" = []
        "kitty" = []
    }
}
path "var/req" {
    policy = "write"
    required_parameters = ["foo"]
}
    "#;

    static TEST_VALUE_PERMISSIONS_POLICY: &str = r#"
name = "op"
path "dev/*" {
    policy = "write"
    allowed_parameters = {
        "allow" = ["good"]
    }
}
path "foo/bar" {
    policy = "write"
    denied_parameters = {
        "deny" = ["bad*"]
    }
}
path "foo/baz" {
    policy = "write"
    allowed_parameters = {
        "ALLOW" = ["good"]
    }
    denied_parameters = {
        "dEny" = ["bad"]
    }
}
path "fizz/buzz" {
    policy = "write"
    allowed_parameters = {
        "allow_multi" = ["good", "good1", "good2", "*good3"]
        "allow" = ["good"]
    }
    denied_parameters = {
        "deny_multi" = ["bad", "bad1", "bad2"]
    }
}
path "test/types" {
    policy = "write"
    allowed_parameters = {
        "map" = [{"good" = "one"}]
        "int" = [1, 2]
        "bool" = [false]
    }
    denied_parameters = {
    }
}
path "test/star" {
    policy = "write"
    allowed_parameters = {
        "*" = []
        "foo" = []
        "bar" = [false]
    }
    denied_parameters = {
    }
}
    "#;

    static TEST_GRANTING_TEST_POLICY: &str = r#"
name = "granting_policy"
path "kv/foo" {
    capabilities = ["update", "read"]
}

path "kv/path/*" {
    capabilities = ["read"]
}

path "kv/path/longer" {
    capabilities = ["update", "read"]
}

path "kv/path/longer2" {
    capabilities = ["update"]
}

path "kv/deny" {
    capabilities = ["deny"]
}

path "ns1/kv/foo" {
    capabilities = ["update", "read"]
}
    "#;

    static TEST_GRANTING_TEST_POLICY_MERGED: &str = r#"
name = "granting_policy_merged"
path "kv/foo" {
    capabilities = ["update", "read"]
}

path "kv/bar" {
    capabilities = ["update", "read"]
}

path "kv/path/*" {
    capabilities = ["read"]
}

path "kv/path/longer" {
    capabilities = ["read"]
}

path "kv/path/longer3" {
    capabilities = ["read"]
}

path "kv/deny" {
    capabilities = ["update"]
}
    "#;

    fn create_test_policy(name: &str, policy_str: &str) -> Policy {
        let policy: Result<Policy, RvError> = Policy::from_str(policy_str);
        assert!(policy.is_ok());
        let mut policy = policy.unwrap();
        if !name.is_empty() {
            policy.name = name.into();
        }
        policy
    }

    #[derive(Debug)]
    struct BatchTestCase(Operation, &'static str, bool, bool);

    fn acl_batch_test(acl: &ACL, cases: &[BatchTestCase]) {
        for case in cases.iter() {
            let req = Request { operation: case.0, path: case.1.to_string(), ..Default::default() };

            let result = acl.allow_operation(&req, false).unwrap();
            assert_eq!(case.2, result.allowed);
            assert_eq!(case.3, result.root_privs);
        }
    }

    /// Rule shape × request shape, against the canonical (namespace-prefixed)
    /// path space.
    ///
    /// The incident's policy is the second block: three prefixed rules, one of
    /// which (`docker/hub/*`) is a descendant of another (`docker/*`). The
    /// report suspected the descendant rule of shadowing its parent and
    /// swallowing the request for the parent path itself; it does not, and
    /// this table is what says so. The divergence was upstream of the
    /// matcher — in which policies reached the ACL and which string was
    /// matched against it — so the matcher's behaviour is pinned here to keep
    /// the next investigation from re-deriving it.
    #[test]
    fn rule_shape_against_request_shape() {
        // (label, policy HCL, request path, expected `read`)
        struct Case(&'static str, &'static str, &'static str, bool);

        const PREFIXED: &str = r#"
path "dti/esi/secret/data/github/*"     { capabilities = ["read"] }
path "dti/esi/secret/data/docker/*"     { capabilities = ["read"] }
path "dti/esi/secret/data/docker/hub/*" { capabilities = ["read"] }
"#;
        // The same rules written mount-relative — the shape a tenant cannot
        // author (`refuse_cross_namespace_paths` rejects it) and which the
        // router's rewriting makes unreachable.
        const RELATIVE: &str = r#"
path "secret/data/github/*"     { capabilities = ["read"] }
path "secret/data/docker/*"     { capabilities = ["read"] }
path "secret/data/docker/hub/*" { capabilities = ["read"] }
"#;
        // A lone descendant rule with no parent rule above it.
        const LEAF_ONLY: &str = r#"
path "secret/data/docker/hub/*" { capabilities = ["read"] }
"#;

        let cases = [
            // --- Prefixed rule + prefixed (post-router) request: the
            //     production combination. -------------------------------------
            Case("prefixed rule, prefixed request", PREFIXED, "dti/esi/secret/data/docker/hub", true),
            Case("prefixed rule, prefixed child", PREFIXED, "dti/esi/secret/data/docker/hub/nested", true),
            Case("prefixed rule, prefixed sibling", PREFIXED, "dti/esi/secret/data/github/nessus", true),
            Case("prefixed rule, unmatched leaf", PREFIXED, "dti/esi/secret/data/gitlab/token", false),
            // --- Prefixed rule + mount-relative request: what the request
            //     would look like if the router had NOT rewritten it. Nothing
            //     matches, which is why the prefix is mandatory. --------------
            Case("prefixed rule, relative request", PREFIXED, "secret/data/docker/hub", false),
            // --- Relative rule + relative request: correct at root, and the
            //     reason a root-authored policy works there unchanged. --------
            Case("relative rule, relative request", RELATIVE, "secret/data/docker/hub", true),
            // --- Relative rule + prefixed request: the dead combination. A
            //     rule authored without the prefix inside a namespace can
            //     never match, because the router always prefixes. -----------
            Case("relative rule, prefixed request", RELATIVE, "dti/esi/secret/data/docker/hub", false),
            // --- A trailing `/*` rule against the parent path itself. The
            //     report flagged this as matching nothing; it is correct that
            //     `docker/hub/*` alone does not cover `docker/hub`, and
            //     equally correct that in the shipped policy the parent rule
            //     `docker/*` covers it. --------------------------------------
            Case("leaf glob does not cover its own parent", LEAF_ONLY, "secret/data/docker/hub", false),
            Case("leaf glob covers its children", LEAF_ONLY, "secret/data/docker/hub/nested", true),
            Case("parent glob covers the leaf path", RELATIVE, "secret/data/docker/hub", true),
        ];

        for Case(label, hcl, path, want) in cases {
            let policy = create_test_policy("under-test", hcl);
            let acl = ACL::new(&[Arc::new(policy)]).unwrap();

            // The advisory dry-run and the production matcher must agree, on
            // every row, for the same ACL and the same string. `explain_*`
            // delegates its verdict to `allow_operation`, and this keeps that
            // delegation honest.
            let explained = acl.explain_capability(path, Capability::Read);
            let req = Request { operation: Operation::Read, path: path.to_string(), ..Default::default() };
            let live = acl.allow_operation(&req, false).unwrap();

            assert_eq!(explained.allowed, want, "{label}: explain_capability on {path:?}");
            assert_eq!(live.allowed, want, "{label}: allow_operation on {path:?}");
            assert_eq!(
                explained.allowed, live.allowed,
                "{label}: the dry-run and the production matcher disagree on {path:?}"
            );
        }
    }

    #[test]
    fn test_sort_wc_path_descrs() {
        let mut wc_path_descrs = vec![
            WcPathDescr {
                first_wc_or_glob: 3,
                wc_path: String::from("path/a"),
                is_prefix: false,
                wildcards: 1,
                perms: None,
            },
            WcPathDescr {
                first_wc_or_glob: 1,
                wc_path: String::from("path/b"),
                is_prefix: true,
                wildcards: 0,
                perms: None,
            },
            WcPathDescr {
                first_wc_or_glob: 1,
                wc_path: String::from("path/c"),
                is_prefix: false,
                wildcards: 2,
                perms: None,
            },
            WcPathDescr {
                first_wc_or_glob: 2,
                wc_path: String::from("path/d"),
                is_prefix: true,
                wildcards: 0,
                perms: None,
            },
            WcPathDescr {
                first_wc_or_glob: 4,
                wc_path: String::from("path/e"),
                is_prefix: true,
                wildcards: 0,
                perms: None,
            },
            WcPathDescr {
                first_wc_or_glob: 4,
                wc_path: String::from("path/f"),
                is_prefix: true,
                wildcards: 1,
                perms: None,
            },
        ];

        wc_path_descrs.sort();

        let expected = vec![
            WcPathDescr {
                first_wc_or_glob: 1,
                wc_path: String::from("path/b"),
                is_prefix: true,
                wildcards: 0,
                perms: None,
            },
            WcPathDescr {
                first_wc_or_glob: 1,
                wc_path: String::from("path/c"),
                is_prefix: false,
                wildcards: 2,
                perms: None,
            },
            WcPathDescr {
                first_wc_or_glob: 2,
                wc_path: String::from("path/d"),
                is_prefix: true,
                wildcards: 0,
                perms: None,
            },
            WcPathDescr {
                first_wc_or_glob: 3,
                wc_path: String::from("path/a"),
                is_prefix: false,
                wildcards: 1,
                perms: None,
            },
            WcPathDescr {
                first_wc_or_glob: 4,
                wc_path: String::from("path/f"),
                is_prefix: true,
                wildcards: 1,
                perms: None,
            },
            WcPathDescr {
                first_wc_or_glob: 4,
                wc_path: String::from("path/e"),
                is_prefix: true,
                wildcards: 0,
                perms: None,
            },
        ];

        assert_eq!(wc_path_descrs, expected);
    }

    #[test]
    fn test_new_acl() {
        let policy1 = create_test_policy(
            "policy1",
            r#"
            path "path1/" {
                capabilities = ["read", "list"]
            }
            "#,
        );

        let policy2 = create_test_policy(
            "policy2",
            r#"
            path "path2/*" {
                capabilities = ["update", "delete"]
            }
            "#,
        );

        let acl = ACL::new(&[Arc::new(policy1), Arc::new(policy2)]).unwrap();

        assert!(!acl.root);
        assert_eq!(
            acl.exact_rules.get("path1/").unwrap().capabilities_bitmap,
            Capability::Read.to_bits() | Capability::List.to_bits()
        );
        assert_eq!(
            acl.prefix_rules.get_ancestor_value("path2/kk").unwrap().capabilities_bitmap,
            Capability::Update.to_bits() | Capability::Delete.to_bits()
        );
    }

    #[test]
    fn test_get_permissions() {
        let policy1 = create_test_policy(
            "policy1",
            r#"
            path "path1/" {
                capabilities = ["read", "list"]
            }

            path "path2*" {
                capabilities = ["update", "delete"]
            }
            "#,
        );

        let policy2 = create_test_policy(
            "policy2",
            r#"
            path "path2/*" {
                capabilities = ["update", "delete"]
            }
            "#,
        );

        let (policy1, policy2) = (Arc::new(policy1), Arc::new(policy2));

        let acl = ACL::new(&[policy1.clone(), policy2.clone()]).unwrap();

        let perm1 = acl.get_permissions(&policy1.paths[0]).unwrap().unwrap();
        if policy1.paths[0].path == "path1/" {
            assert_eq!(perm1.capabilities_bitmap, Capability::Read.to_bits() | Capability::List.to_bits());
        } else {
            assert_eq!(perm1.capabilities_bitmap, Capability::Update.to_bits() | Capability::Delete.to_bits());
        }

        let perm2 = acl.get_permissions(&policy2.paths[0]).unwrap().unwrap();
        assert_eq!(perm2.capabilities_bitmap, Capability::Update.to_bits() | Capability::Delete.to_bits());
    }

    #[test]
    fn test_insert_permissions() {
        let mut acl = ACL::default();
        let perm = Permissions { capabilities_bitmap: Capability::Read.to_bits(), ..Default::default() };

        acl.insert_permissions(
            &PolicyPathRules {
                path: "path1/".to_string(),
                is_prefix: false,
                has_segment_wildcards: false,
                ..Default::default()
            },
            perm.clone(),
        )
        .unwrap();

        assert_eq!(acl.exact_rules.get("path1/").unwrap().capabilities_bitmap, Capability::Read.to_bits());

        acl.insert_permissions(
            &PolicyPathRules {
                path: "path2".to_string(),
                is_prefix: true,
                has_segment_wildcards: false,
                ..Default::default()
            },
            perm,
        )
        .unwrap();

        assert_eq!(
            acl.prefix_rules.get_ancestor_value("path222").unwrap().capabilities_bitmap,
            Capability::Read.to_bits()
        );
    }

    #[test]
    fn test_get_none_exact_paths_permissions() {
        let policy = create_test_policy(
            "policy1",
            r#"
            path "path1/*" {
                capabilities = ["read"]
            }
            "#,
        );

        let acl = ACL::new(&[Arc::new(policy)]).unwrap();

        let result = acl.get_none_exact_paths_permissions("path1/subpath", false);
        assert!(result.is_some());
        assert_eq!(result.unwrap().capabilities_bitmap, Capability::Read.to_bits());
    }

    #[test]
    fn test_simple_allow_operation() {
        let policy = create_test_policy(
            "policy1",
            r#"
            path "path1/" {
                capabilities = ["read"]
            }
            "#,
        );

        let acl = ACL::new(&[Arc::new(policy)]).unwrap();

        let mut req = Request { operation: Operation::Read, path: "path1/".to_string(), ..Default::default() };

        let result = acl.allow_operation(&req, false).unwrap();
        assert!(result.allowed);
        assert!(!result.root_privs);
        assert!(!result.is_root);
        assert_eq!(result.capabilities_bitmap, Capability::Read.to_bits());

        req.path = "path2/".to_string();
        let result = acl.allow_operation(&req, false).unwrap();
        assert!(!result.allowed);
        assert!(!result.root_privs);
        assert!(!result.is_root);
        assert_eq!(result.capabilities_bitmap, 0);
    }

    #[test]
    fn test_acl_root() {
        let acl = ACL::new(&[Arc::new(Policy { name: "root".into(), ..Default::default() })]).unwrap();

        let req = Request { operation: Operation::Write, path: "sys/mount/foo".to_string(), ..Default::default() };

        let result = acl.allow_operation(&req, false).unwrap();
        assert!(result.allowed);
        assert!(result.root_privs);
        assert!(result.is_root);
    }

    #[test]
    fn test_acl_single() {
        let policy = create_test_policy("", TEST_ACL_POLICY);
        let acl = ACL::new(&[Arc::new(policy)]).unwrap();

        let cases = [
            BatchTestCase(Operation::Read, "root", false, false),
            BatchTestCase(Operation::Help, "root", true, false),
            BatchTestCase(Operation::Read, "dev/foo", true, true),
            BatchTestCase(Operation::Write, "dev/foo", true, true),
            BatchTestCase(Operation::Delete, "stage/foo", true, false),
            BatchTestCase(Operation::List, "stage/aws/foo", true, true),
            BatchTestCase(Operation::Write, "stage/aws/foo", true, true),
            BatchTestCase(Operation::Write, "stage/aws/policy/foo", true, true),
            BatchTestCase(Operation::Delete, "prod/foo", false, false),
            BatchTestCase(Operation::Write, "prod/foo", false, false),
            BatchTestCase(Operation::Read, "prod/foo", true, false),
            BatchTestCase(Operation::List, "prod/foo", true, false),
            BatchTestCase(Operation::Read, "prod/aws/foo", false, false),
            BatchTestCase(Operation::Read, "foo/bar", true, true),
            BatchTestCase(Operation::List, "foo/bar", false, true),
            //TODO
            //BatchTestCase(Operation::Update, "foo/bar", true, true),
            //BatchTestCase(Operation::Create, "foo/bar", false, true),
            BatchTestCase(Operation::Write, "foo/bar", true, true),
            BatchTestCase(Operation::Read, "baz/quux", true, false),
            //TODO
            //BatchTestCase(Operation::Patch, "baz/quux", true, false),
            BatchTestCase(Operation::List, "baz/quux", false, false),
            BatchTestCase(Operation::Write, "baz/quux", true, false),
            //TODO
            //BatchTestCase(Operation::Create, "baz/quux", true, false),
            //BatchTestCase(Operation::Update, "baz/quux", false, false),

            // Path segment wildcards
            BatchTestCase(Operation::Read, "test/foo/bar/segment", false, false),
            BatchTestCase(Operation::Read, "test/foo/segment", true, false),
            BatchTestCase(Operation::Read, "test/bar/segment", true, false),
            BatchTestCase(Operation::Read, "test/segment/at/frond", false, false),
            BatchTestCase(Operation::Read, "test/segment/at/front", true, false),
            BatchTestCase(Operation::Read, "test/segment/at/end/foo", true, false),
            BatchTestCase(Operation::Read, "test/segment/at/end/foo/", false, false),
            BatchTestCase(Operation::Read, "test/segment/at/end/v2/foo/", true, false),
            BatchTestCase(Operation::Read, "test/segment/wildcard/at/foo/", true, false),
            BatchTestCase(Operation::Read, "test/segment/wildcard/at/end", true, false),
            BatchTestCase(Operation::Read, "test/segment/wildcard/at/end/", true, false),
            // Path segment wildcards vs glob
            BatchTestCase(Operation::Read, "1/2/3/4", false, false),
            BatchTestCase(Operation::Read, "1/2/3", true, false),
            BatchTestCase(Operation::Write, "1/2/3", false, false),
            BatchTestCase(Operation::Write, "1/2/3/4", true, false),
            BatchTestCase(Operation::Write, "1/2/3/4/5", true, false),
        ];

        acl_batch_test(&acl, &cases);
    }

    #[test]
    fn test_acl_layered() {
        let policy1 = create_test_policy("", TEST_ACL_POLICY);
        let policy2 = create_test_policy("", TEST_ACL_POLICY2);
        let acl = ACL::new(&[Arc::new(policy1), Arc::new(policy2)]).unwrap();

        let cases = [
            BatchTestCase(Operation::Read, "root", false, false),
            BatchTestCase(Operation::Help, "root", true, false),
            BatchTestCase(Operation::Read, "dev/foo", true, true),
            BatchTestCase(Operation::Write, "dev/foo", true, true),
            BatchTestCase(Operation::Read, "dev/hide/foo", false, false),
            BatchTestCase(Operation::Write, "dev/hide/foo", false, false),
            BatchTestCase(Operation::Delete, "stage/foo", true, false),
            BatchTestCase(Operation::List, "stage/aws/foo", true, true),
            BatchTestCase(Operation::Write, "stage/aws/foo", true, true),
            BatchTestCase(Operation::Write, "stage/aws/policy/foo", false, false),
            BatchTestCase(Operation::Delete, "prod/foo", true, false),
            BatchTestCase(Operation::Write, "prod/foo", true, false),
            BatchTestCase(Operation::Read, "prod/foo", true, false),
            BatchTestCase(Operation::List, "prod/foo", true, false),
            BatchTestCase(Operation::Read, "prod/aws/foo", false, false),
            BatchTestCase(Operation::Read, "sys/status", false, false),
            BatchTestCase(Operation::Write, "sys/seal", true, true),
            BatchTestCase(Operation::Read, "foo/bar", false, false),
            BatchTestCase(Operation::List, "foo/bar", false, false),
            BatchTestCase(Operation::Write, "foo/bar", false, false),
            //TODO
            //BatchTestCase(Operation::Create, "foo/bar", false, false),
            BatchTestCase(Operation::Read, "baz/quux", false, false),
            BatchTestCase(Operation::List, "baz/quux", false, false),
            BatchTestCase(Operation::Write, "baz/quux", false, false),
            //TODO
            //BatchTestCase(Operation::Write, "baz/quux", false, false),
            //BatchTestCase(Operation::Patch, "baz/quux", false, false),
        ];

        acl_batch_test(&acl, &cases);
    }

    #[test]
    fn test_acl_policy_merge() {
        let policy = create_test_policy("", TEST_MERGING_POLICIES);
        let acl = ACL::new(&[Arc::new(policy)]).unwrap();

        #[derive(Debug)]
        struct Case(&'static str, Option<Value>, Option<Value>, Vec<&'static str>);

        let cases = [
            Case("foo/bar", None, Some(json!({"zip": [], "baz": []})), ["baz"].to_vec()),
            Case("hello/universe", Some(json!({"foo": [], "bar": []})), None, ["foo", "bar"].to_vec()),
            Case("allow/all", Some(json!({"*": [], "test": [], "test1": ["foo"]})), None, vec![]),
            Case("allow/all1", Some(json!({"*": [], "test": [], "test1": ["foo"]})), None, vec![]),
            Case("deny/all", None, Some(json!({"*": [], "test": []})), vec![]),
            Case("deny/all1", None, Some(json!({"*": [], "test": []})), vec![]),
            Case("value/merge", Some(json!({"test": [1, 2, 3, 4]})), Some(json!({"test": [1, 2, 3, 4]})), vec![]),
            Case("value/empty", Some(json!({"empty": []})), Some(json!({"empty": []})), vec![]),
        ];

        for case in cases.iter() {
            let result = acl.exact_rules.get(case.0);
            assert!(result.is_some());
            let result = result.unwrap();
            if let Some(allow) = &case.1 {
                let allowed_parameters = result
                    .allowed_parameters
                    .iter()
                    .map(|(key, value)| {
                        let array: Vec<Value> = value.to_vec();
                        (key.clone(), Value::Array(array))
                    })
                    .collect();
                assert_eq!(allow.as_object().unwrap(), &allowed_parameters);
            }
            if let Some(deny) = &case.2 {
                let denied_parameters = result
                    .denied_parameters
                    .iter()
                    .map(|(key, value)| {
                        let array: Vec<Value> = value.to_vec();
                        (key.clone(), Value::Array(array))
                    })
                    .collect();
                assert_eq!(deny.as_object().unwrap(), &denied_parameters);
            }
            if !case.3.is_empty() {
                let required: Vec<String> = case.3.iter().map(|s| s.to_string()).collect();
                assert_eq!(&required, &result.required_parameters);
            }
        }
    }

    #[test]
    fn test_acl_allow_operation() {
        let policy = create_test_policy("", TEST_PERMISSIONS_POLICY);
        let acl = ACL::new(&[Arc::new(policy)]).unwrap();

        #[derive(Debug)]
        struct Case(&'static str, Vec<&'static str>, bool);

        let cases = [
            Case("dev/ops", ["zip"].to_vec(), true),
            Case("foo/bar", ["zap"].to_vec(), false),
            Case("foo/bar", ["zip"].to_vec(), true),
            //TODO: add req ttl test
            //Case("foo/bar", ["zip"].to_vec(), false),
            //Case("foo/bar", ["zip"].to_vec(), false),
            //Case("foo/bar", ["zip"].to_vec(), true),
            Case("foo/baz", ["hello"].to_vec(), true),
            //TODO: add req ttl test
            //Case("foo/baz", ["hello"].to_vec(), false),
            //Case("foo/baz", ["hello"].to_vec(), true),
            //Case("foo/baz", ["zap"].to_vec(), false),
            Case("broken/phone", ["steve"].to_vec(), false),
            Case("working/phone", [""].to_vec(), true),
            //TODO: add req ttl test
            //Case("working/phone", [""].to_vec(), false),
            //Case("working/phone", [""].to_vec(), true),
            Case("hello/world", ["one"].to_vec(), false),
            Case("tree/fort", ["one"].to_vec(), true),
            Case("tree/fort", ["foo"].to_vec(), false),
            Case("fruit/apple", ["pear"].to_vec(), false),
            Case("fruit/apple", ["one"].to_vec(), false),
            Case("cold/weather", ["four"].to_vec(), true),
            Case("var/aws", ["cold", "warm", "kitty"].to_vec(), false),
            Case("var/req", ["cold", "warm", "kitty"].to_vec(), false),
            Case("var/req", ["cold", "warm", "kitty", "foo"].to_vec(), true),
        ];

        for case in cases.iter() {
            let mut req = Request { operation: Operation::Write, path: case.0.to_string(), ..Default::default() };

            let mut data: Map<String, Value> = Map::new();
            for parameter in case.1.iter() {
                data.insert(parameter.to_string(), Value::String("".into()));
            }

            req.body = Some(data);

            let result = acl.allow_operation(&req, false).unwrap();
            assert_eq!(case.2, result.allowed);
        }
    }

    #[test]
    fn test_acl_value_permissions() {
        let policy = create_test_policy("", TEST_VALUE_PERMISSIONS_POLICY);
        let acl = ACL::new(&[Arc::new(policy)]).unwrap();

        #[derive(Debug)]
        struct Case(&'static str, Vec<&'static str>, Vec<Value>, bool);

        let cases = [
            Case("dev/ops", ["allow"].to_vec(), [json!("good")].to_vec(), true),
            Case("dev/ops", ["allow"].to_vec(), [json!("bad")].to_vec(), false),
            Case("foo/bar", ["deny"].to_vec(), [json!("bad")].to_vec(), false),
            Case("foo/bar", ["deny"].to_vec(), [json!("bad glob")].to_vec(), false),
            Case("foo/bar", ["deny"].to_vec(), [json!("good")].to_vec(), true),
            Case("foo/bar", ["allow"].to_vec(), [json!("good")].to_vec(), true),
            Case("foo/bar", ["deny"].to_vec(), [Value::Null].to_vec(), true),
            Case("foo/bar", ["allow"].to_vec(), [Value::Null].to_vec(), true),
            Case("foo/baz", ["aLLow"].to_vec(), [json!("good")].to_vec(), true),
            Case("foo/baz", ["deny"].to_vec(), [json!("bad")].to_vec(), false),
            Case("foo/baz", ["deny"].to_vec(), [json!("good")].to_vec(), false),
            Case("foo/baz", ["allow", "deny"].to_vec(), [json!("good"), json!("bad")].to_vec(), false),
            Case("foo/baz", ["deny", "allow"].to_vec(), [json!("good"), json!("bad")].to_vec(), false),
            Case("foo/baz", ["deNy", "allow"].to_vec(), [json!("bad"), json!("good")].to_vec(), false),
            Case("foo/baz", ["aLLow"].to_vec(), [json!("bad")].to_vec(), false),
            Case("foo/baz", ["Neither"].to_vec(), [json!("bad")].to_vec(), false),
            Case("foo/baz", ["allow"].to_vec(), [Value::Null].to_vec(), false),
            Case("fizz/buzz", ["allow_multi"].to_vec(), [json!("good")].to_vec(), true),
            Case("fizz/buzz", ["allow_multi"].to_vec(), [json!("good1")].to_vec(), true),
            Case("fizz/buzz", ["allow_multi"].to_vec(), [json!("good2")].to_vec(), true),
            Case("fizz/buzz", ["allow_multi"].to_vec(), [json!("glob good2")].to_vec(), false),
            Case("fizz/buzz", ["allow_multi"].to_vec(), [json!("glob good3")].to_vec(), true),
            Case("fizz/buzz", ["allow_multi"].to_vec(), [json!("bad")].to_vec(), false),
            Case("fizz/buzz", ["allow_multi"].to_vec(), [json!("bad")].to_vec(), false),
            Case("fizz/buzz", ["allow_multi", "allow"].to_vec(), [json!("good1"), json!("good")].to_vec(), true),
            Case("fizz/buzz", ["deny_multi"].to_vec(), [json!("bad2")].to_vec(), false),
            Case("fizz/buzz", ["deny_multi", "allow_multi"].to_vec(), [json!("good"), json!("good2")].to_vec(), false),
            Case("test/types", ["map"].to_vec(), [json!({"good": "one"})].to_vec(), true),
            Case("test/types", ["map"].to_vec(), [json!({"bad": "one"})].to_vec(), false),
            Case("test/types", ["int"].to_vec(), [json!(1)].to_vec(), true),
            Case("test/types", ["int"].to_vec(), [json!(3)].to_vec(), false),
            Case("test/types", ["bool"].to_vec(), [json!(false)].to_vec(), true),
            Case("test/types", ["bool"].to_vec(), [json!(true)].to_vec(), false),
            Case("test/star", ["anything"].to_vec(), [json!(true)].to_vec(), true),
            Case("test/star", ["foo"].to_vec(), [json!(true)].to_vec(), true),
            Case("test/star", ["bar"].to_vec(), [json!(false)].to_vec(), true),
            Case("test/star", ["bar"].to_vec(), [json!(true)].to_vec(), false),
        ];

        for case in cases.iter() {
            let mut req = Request { operation: Operation::Write, path: case.0.to_string(), ..Default::default() };

            let mut data: Map<String, Value> = Map::new();
            for (i, parameter) in case.1.iter().enumerate() {
                data.insert(parameter.to_string(), case.2[i].clone());
            }

            req.body = Some(data);

            let result = acl.allow_operation(&req, false).unwrap();
            assert_eq!(case.3, result.allowed);
        }
    }

    #[test]
    fn test_acl_segment_wildcard_priority() {
        #[derive(Debug)]
        struct Case(&'static str, &'static str);

        // These test cases should each have a read rule and an update rule, where
        // the update rule wins out due to being more specific.
        let cases = [
            Case(
                // Verify edge conditions.  Here '*' is more specific both because
                // of first wildcard position (0 vs -1/infinity) and #wildcards.
                r#"
                    path "+/*" { capabilities = ["read"] }
                    path "*" { capabilities = ["update"] }
                "#,
                "foo/bar/bar/baz",
            ),
            Case(
                // Verify edge conditions.  Here '+/*' is less specific because of
                // first wildcard position.
                r#"
                    path "+/*" { capabilities = ["read"] }
                    path "foo/+/*" { capabilities = ["update"] }
                "#,
                "foo/bar/bar/baz",
            ),
            Case(
                // Verify that more wildcard segments is lower priority.
                r#"
                    path "foo/+/+/*" { capabilities = ["read"] }
                    path "foo/+/bar/baz" { capabilities = ["update"] }
                "#,
                "foo/bar/bar/baz",
            ),
            Case(
                // Verify that more wildcard segments is lower priority.
                r#"
                    path "foo/+/+/baz" { capabilities = ["read"] }
                    path "foo/+/bar/baz" { capabilities = ["update"] }
                "#,
                "foo/bar/bar/baz",
            ),
            Case(
                // Verify that first wildcard position is lower priority.
                // '(' is used here because it is lexicographically smaller than "+"
                r#"
                    path "foo/+/(ar/baz" { capabilities = ["read"] }
                    path "foo/(ar/+/baz" { capabilities = ["update"] }
                "#,
                "foo/(ar/(ar/baz",
            ),
            Case(
                // Verify that a glob has lower priority, even if the prefix is the
                // same otherwise.
                r#"
                    path "foo/bar/+/baz*" { capabilities = ["read"] }
                    path "foo/bar/+/baz" { capabilities = ["update"] }
                "#,
                "foo/bar/bar/baz",
            ),
            Case(
                // Verify that a shorter prefix has lower priority.
                r#"
                    path "foo/bar/+/b*" { capabilities = ["read"] }
                    path "foo/bar/+/ba*" { capabilities = ["update"] }
                "#,
                "foo/bar/bar/baz",
            ),
        ];

        for case in cases.iter() {
            let policy = create_test_policy("", case.0);
            let acl = ACL::new(&[Arc::new(policy)]).unwrap();

            let mut req = Request { operation: Operation::Write, path: case.1.to_string(), ..Default::default() };

            let result = acl.allow_operation(&req, false).unwrap();
            assert!(result.allowed);

            req.operation = Operation::Read;
            let result = acl.allow_operation(&req, false).unwrap();
            assert!(!result.allowed);
        }
    }

    #[test]
    fn test_acl_segment_wildcard_priority_bare_mount() {
        #[derive(Debug)]
        struct Case(&'static str, &'static str, bool);

        // These test cases should have one or more rules and a mount prefix.
        // hasperms should be true if there are non-deny perms that apply
        // to the mount prefix or something below it.
        let cases = [
            Case(r#"path "+" { capabilities = ["read"] }"#, "foo/", true),
            Case(r#"path "+/*" { capabilities = ["read"] }"#, "foo/", true),
            Case(r#"path "foo/+/+/*" { capabilities = ["read"] }"#, "foo/", true),
            Case(r#"path "foo/+/+/*" { capabilities = ["read"] }"#, "foo/bar/", true),
            Case(r#"path "foo/+/+/*" { capabilities = ["read"] }"#, "foo/bar/bar/", true),
            Case(r#"path "foo/+/+/*" { capabilities = ["read"] }"#, "foo/bar/bar/baz/", true),
            Case(r#"path "foo/+/+/baz" { capabilities = ["read"] }"#, "foo/bar/bar/baz/", true),
            Case(r#"path "foo/+/bar/baz" { capabilities = ["read"] }"#, "foo/bar/bar/baz/", true),
            Case(r#"path "foo/bar/+/baz*" { capabilities = ["read"] }"#, "foo/bar/bar/baz/", true),
            Case(r#"path "foo/bar/+/b*" { capabilities = ["read"] }"#, "foo/bar/bar/baz/", true),
            Case(r#"path "foo/+" { capabilities = ["read"] }"#, "foo/", true),
        ];

        for case in cases.iter() {
            let policy = create_test_policy("", case.0);
            let acl = ACL::new(&[Arc::new(policy)]).unwrap();

            let result = acl.get_none_exact_paths_permissions(case.1, true);
            println!("case: {:?}", case);
            println!("result: {:?}", result);
            assert_eq!(result.is_some(), case.2);
        }
    }

    #[test]
    fn test_acl_creation_race() {
        let policy = Arc::new(create_test_policy("", TEST_VALUE_PERMISSIONS_POLICY));

        let mut threads = Vec::new();
        let stop_time = Instant::now() + Duration::from_secs(20);

        for _i in 0..50 {
            let p = policy.clone();
            threads.push(thread::spawn(move || loop {
                if Instant::now() >= stop_time {
                    break;
                }
                assert!(ACL::new(std::slice::from_ref(&p)).is_ok());
            }));
        }

        for thread in threads {
            thread.join().unwrap();
        }
    }

    #[test]
    fn test_acl_granting_policies() {
        let policy = Arc::new(create_test_policy("", TEST_GRANTING_TEST_POLICY));
        let merged = Arc::new(create_test_policy("", TEST_GRANTING_TEST_POLICY_MERGED));

        let policy_info = PolicyInfo {
            name: "granting_policy".into(),
            namespace_id: "".into(),
            namespace_path: "".into(),
            policy_type: "acl".into(),
        };
        let merged_info = PolicyInfo {
            name: "granting_policy_merged".into(),
            namespace_id: "".into(),
            namespace_path: "".into(),
            policy_type: "acl".into(),
        };

        #[derive(Debug)]
        struct Case(&'static str, Operation, Vec<Arc<Policy>>, Vec<PolicyInfo>, bool);

        let cases = [
            Case("kv/foo", Operation::Read, [policy.clone()].to_vec(), [policy_info.clone()].to_vec(), true),
            Case("kv/foo", Operation::Write, [policy.clone()].to_vec(), [policy_info.clone()].to_vec(), true),
            Case("kv/bad", Operation::Read, [policy.clone()].to_vec(), vec![], false),
            Case("kv/deny", Operation::Read, [policy.clone()].to_vec(), vec![], false),
            Case("kv/path/foo", Operation::Read, [policy.clone()].to_vec(), [policy_info.clone()].to_vec(), true),
            Case("kv/path/longer", Operation::Read, [policy.clone()].to_vec(), [policy_info.clone()].to_vec(), true),
            Case(
                "kv/foo",
                Operation::Read,
                [policy.clone(), merged.clone()].to_vec(),
                [policy_info.clone(), merged_info.clone()].to_vec(),
                true,
            ),
            Case(
                "kv/path/longer3",
                Operation::Read,
                [policy.clone(), merged.clone()].to_vec(),
                [merged_info.clone()].to_vec(),
                true,
            ),
            Case(
                "kv/bar",
                Operation::Read,
                [policy.clone(), merged.clone()].to_vec(),
                [merged_info.clone()].to_vec(),
                true,
            ),
            Case("kv/deny", Operation::Read, [policy.clone(), merged.clone()].to_vec(), vec![], false),
            Case(
                "kv/path/longer",
                Operation::Write,
                [policy.clone(), merged.clone()].to_vec(),
                [policy_info.clone()].to_vec(),
                true,
            ),
            Case(
                "kv/path/foo",
                Operation::Read,
                [policy.clone(), merged.clone()].to_vec(),
                [policy_info.clone(), merged_info.clone()].to_vec(),
                true,
            ),
        ];
        for case in cases.iter() {
            let acl = ACL::new(&case.2).unwrap();

            let req = Request { operation: case.1, path: case.0.to_string(), ..Default::default() };

            let result = acl.allow_operation(&req, false).unwrap();
            assert_eq!(case.3, result.granting_policies);
            assert_eq!(case.4, result.allowed);
        }
    }

    #[test]
    fn test_acl_capabilities() {
        let policy = create_test_policy("", TEST_ACL_POLICY);
        let acl = ACL::new(&[Arc::new(policy)]).unwrap();

        let caps = acl.capabilities("dev");
        assert_eq!(caps, vec![Capability::Deny.to_string()]);

        let caps = acl.capabilities("dev/");
        assert_eq!(
            caps,
            vec![
                Capability::Create.to_string(),
                Capability::Read.to_string(),
                Capability::Update.to_string(),
                Capability::Delete.to_string(),
                Capability::List.to_string(),
                Capability::Sudo.to_string()
            ]
        );

        let caps = acl.capabilities("stage/aws/foo");
        assert_eq!(
            caps,
            vec![
                Capability::Read.to_string(),
                Capability::Update.to_string(),
                Capability::List.to_string(),
                Capability::Sudo.to_string()
            ]
        );

        let caps = acl.capabilities("prod/foo");
        assert_eq!(caps, vec![Capability::Read.to_string(), Capability::List.to_string()]);

        let caps = acl.capabilities("sys/mount");
        assert_eq!(caps, vec![Capability::Deny.to_string()]);
    }

    #[test]
    fn test_acl_connect_only_capability() {
        // A connect-only grant must expose `connect` on the resource secret
        // path but NOT `read` — this is the property the connect-only model
        // (open a brokered session without reading the credential) relies on.
        let policy = create_test_policy(
            "connect-only",
            r#"
            path "resources/secrets/db-prod/*" {
                capabilities = ["connect"]
            }
            "#,
        );
        let acl = ACL::new(&[Arc::new(policy)]).unwrap();
        let caps = acl.capabilities("resources/secrets/db-prod/");
        assert_eq!(caps, vec![Capability::Connect.to_string()]);
        assert!(!caps.contains(&Capability::Read.to_string()));

        // A read+connect grant exposes both, so the GUI shows credentials.
        let policy = create_test_policy(
            "read-connect",
            r#"
            path "resources/secrets/db-prod/*" {
                capabilities = ["read", "list", "connect"]
            }
            "#,
        );
        let acl = ACL::new(&[Arc::new(policy)]).unwrap();
        let caps = acl.capabilities("resources/secrets/db-prod/");
        assert!(caps.contains(&Capability::Read.to_string()));
        assert!(caps.contains(&Capability::Connect.to_string()));
    }

    #[test]
    fn test_default_policy_shared_resource_rule() {
        // Locks in the share-recipient fix: the `default` policy's
        // `path "resources/*" { capabilities=["read","list","update"];
        // scopes=["shared"] }` rule must grant Read on a resource *only*
        // when an active share for the caller exists (surfaced as
        // `target_shared_caps`), and deny it otherwise.
        let policy = create_test_policy(
            "default-like",
            r#"
            path "resources/*" {
                capabilities = ["read", "list", "update"]
                scopes       = ["shared"]
            }
            "#,
        );
        let acl = ACL::new(&[Arc::new(policy)]).unwrap();

        let mut auth = Auth::default();
        auth.metadata.insert("entity_id".to_string(), "entity-felipe2".to_string());

        // No share → no access (scope_passes sees empty target_shared_caps).
        let req_no_share = Request {
            operation: Operation::Read,
            path: "resources/resources/apldc1vds0045".to_string(),
            auth: Some(auth.clone()),
            ..Default::default()
        };
        let res = acl.allow_operation(&req_no_share, false).unwrap();
        assert!(
            !res.allowed && res.capabilities_bitmap & Capability::Read.to_bits() == 0,
            "default user with no share must NOT read the resource",
        );

        // Active read-share → Read granted.
        let req_shared = Request {
            operation: Operation::Read,
            path: "resources/resources/apldc1vds0045".to_string(),
            auth: Some(auth.clone()),
            target_shared_caps: vec!["read".to_string()],
            ..Default::default()
        };
        let res = acl.allow_operation(&req_shared, false).unwrap();
        assert!(
            res.allowed && res.capabilities_bitmap & Capability::Read.to_bits() != 0,
            "default user WITH a read-share must be able to read the resource",
        );

        // A share that only grants `list` must not unlock Read.
        let req_list_only = Request {
            operation: Operation::Read,
            path: "resources/resources/apldc1vds0045".to_string(),
            auth: Some(auth),
            target_shared_caps: vec!["list".to_string()],
            ..Default::default()
        };
        let res = acl.allow_operation(&req_list_only, false).unwrap();
        assert!(!res.allowed, "a list-only share must not grant Read (level of the share is honored)",);
    }

    #[test]
    fn test_shared_scope_requires_explicit_connect() {
        // A share conveys `connect` only when it says `connect`. `read` must
        // not stand in for it — that is the whole distinction between "may
        // see this credential" and "may open sessions as it".
        let policy = create_test_policy(
            "shared-connect",
            r#"
            path "resources/*" {
                capabilities = ["read", "list", "update", "connect"]
                scopes       = ["shared"]
            }
            "#,
        );
        let acl = ACL::new(&[Arc::new(policy)]).unwrap();

        let mut auth = Auth::default();
        auth.metadata.insert("entity_id".to_string(), "entity-felipe2".to_string());

        let probe = |shared: Vec<String>| Request {
            operation: Operation::Read,
            path: "resources/secrets/segdc1vhm0004/".to_string(),
            auth: Some(auth.clone()),
            target_shared_caps: shared,
            share_capability_override: Some("connect".to_string()),
            ..Default::default()
        };

        // Read-only share: the rule lists `connect`, but the gate demands it
        // on the share and does not find it.
        let read_only = acl.explain_capability_for_request(&probe(vec!["read".to_string()]), Capability::Connect);
        assert!(!read_only.allowed, "a read-only share must NOT convey connect",);

        // Share carrying connect: allowed.
        let with_connect = acl.explain_capability_for_request(&probe(vec!["connect".to_string()]), Capability::Connect);
        assert!(with_connect.allowed, "a share carrying `connect` must convey connect",);

        // No share at all: denied.
        let none = acl.explain_capability_for_request(&probe(Vec::new()), Capability::Connect);
        assert!(!none.allowed, "no share must convey nothing");
    }

    #[test]
    fn test_share_capability_override_leaves_other_ops_alone() {
        // The override is opt-in: with `None`, the operation still decides,
        // so no existing share evaluation changes shape.
        let policy = create_test_policy(
            "shared-default",
            r#"
            path "resources/*" {
                capabilities = ["read", "list", "update", "connect"]
                scopes       = ["shared"]
            }
            "#,
        );
        let acl = ACL::new(&[Arc::new(policy)]).unwrap();

        let mut auth = Auth::default();
        auth.metadata.insert("entity_id".to_string(), "entity-felipe2".to_string());

        let req = Request {
            operation: Operation::Read,
            path: "resources/resources/segdc1vhm0004".to_string(),
            auth: Some(auth),
            target_shared_caps: vec!["read".to_string()],
            ..Default::default()
        };
        let res = acl.allow_operation(&req, false).unwrap();
        assert!(res.allowed, "a read-share still authorizes a Read op");
    }

    #[test]
    fn test_owner_scope_conveys_connect_without_a_share() {
        // Ownership is not delegation: the owner of a resource connects to it
        // without anyone sharing anything with them. Guards the regression
        // risk in tightening the share arm.
        let policy = create_test_policy(
            "owner-connect",
            r#"
            path "resources/*" {
                capabilities = ["create", "read", "list", "update", "connect"]
                scopes       = ["owner", "shared"]
            }
            "#,
        );
        let acl = ACL::new(&[Arc::new(policy)]).unwrap();

        let mut auth = Auth::default();
        auth.metadata.insert("entity_id".to_string(), "entity-owner".to_string());

        let req = Request {
            operation: Operation::Read,
            path: "resources/secrets/segdc1vhm0004/".to_string(),
            auth: Some(auth),
            asset_owner: "entity-owner".to_string(),
            share_capability_override: Some("connect".to_string()),
            ..Default::default()
        };
        let verdict = acl.explain_capability_for_request(&req, Capability::Connect);
        assert!(verdict.allowed, "the owner must connect with no share present");
    }

    #[test]
    fn test_identity_less_probe_still_ignores_scoped_rules() {
        // `explain_capability` keeps its stateless contract: scope-gated
        // rules contribute nothing without a caller. This is what makes the
        // first two arms of `may_connect_target` mean "ungated grant".
        let policy = create_test_policy(
            "shared-only",
            r#"
            path "resources/*" {
                capabilities = ["read", "list", "update", "connect"]
                scopes       = ["shared"]
            }
            "#,
        );
        let acl = ACL::new(&[Arc::new(policy)]).unwrap();

        assert!(!acl.explain_capability("resources/secrets/segdc1vhm0004/", Capability::Connect).allowed,);
        assert!(!acl.explain_capability("resources/secrets/segdc1vhm0004/", Capability::Read).allowed,);
    }

    // ── `share` / `unsharable` (T586) ──────────────────────────────────

    fn acl_from(policies: &[(&str, &str)]) -> ACL {
        let parsed: Vec<Arc<Policy>> =
            policies.iter().map(|(name, hcl)| Arc::new(create_test_policy(name, hcl))).collect();
        ACL::new(&parsed).unwrap()
    }

    /// `share` holds on the paths its rule matches and on no sibling.
    #[test]
    fn share_is_granted_only_where_its_rule_matches() {
        let acl = acl_from(&[("delegate", r#"path "secret/data/team/*" { capabilities = ["share"] }"#)]);
        assert!(acl.explain_capability("secret/data/team/db", Capability::Share).allowed);
        for sibling in ["secret/data/teams/db", "secret/data/other/db", "secret/metadata/team/db", "kv/data/team/db"] {
            assert!(!acl.explain_capability(sibling, Capability::Share).allowed, "{sibling}");
        }
    }

    /// `share` alone grants no operation: not read, list, update, delete.
    #[test]
    fn share_alone_grants_no_read_or_write() {
        let acl = acl_from(&[("delegate", r#"path "secret/data/team/*" { capabilities = ["share"] }"#)]);
        for (op, cap) in [
            (Operation::Read, Capability::Read),
            (Operation::List, Capability::List),
            (Operation::Write, Capability::Update),
            (Operation::Delete, Capability::Delete),
        ] {
            let req = Request { operation: op, path: "secret/data/team/db".to_string(), ..Default::default() };
            assert!(!acl.allow_operation(&req, false).unwrap().allowed, "{op:?}");
            assert!(!acl.explain_capability("secret/data/team/db", cap).allowed, "{cap}");
        }
        assert_eq!(acl.capabilities("secret/data/team/db"), vec!["share"]);
    }

    /// `unsharable` wins over `share` on one rule, merged across policies on
    /// one path, and from a layered rule whose gate passes.
    #[test]
    fn unsharable_wins_over_share() {
        let target = "secret/data/team/db";
        let one_rule = acl_from(&[("p", r#"path "secret/data/team/*" { capabilities = ["share", "unsharable"] }"#)]);
        let merged = acl_from(&[
            ("grant", r#"path "secret/data/team/*" { capabilities = ["read", "share"] }"#),
            ("lock", r#"path "secret/data/team/*" { capabilities = ["unsharable"] }"#),
        ]);
        for acl in [&one_rule, &merged] {
            let share = acl.explain_capability(target, Capability::Share);
            assert!(!share.allowed && !share.denied_by_deny);
            assert!(acl.explain_capability(target, Capability::Unsharable).allowed);
            let caps = acl.capabilities(target);
            assert!(caps.contains(&"unsharable".to_string()) && !caps.contains(&"share".to_string()), "{caps:?}");
        }
        // The lock does not touch the other capabilities on the path.
        assert!(merged.explain_capability(target, Capability::Read).allowed);

        let gated = acl_from(&[
            ("grant", r#"path "secret/data/*" { capabilities = ["share"] }"#),
            ("lock", "path \"secret/data/team/*\" {\n capabilities = [\"unsharable\"]\n groups = [\"hr\"]\n}"),
        ]);
        let mut req = Request { operation: Operation::Read, path: target.to_string(), ..Default::default() };
        assert!(gated.explain_capability_for_request(&req, Capability::Share).allowed, "gate fails: share holds");
        req.asset_groups = vec!["hr".to_string()];
        assert!(!gated.explain_capability_for_request(&req, Capability::Share).allowed, "gate passes: locked");
    }

    /// `unsharable` applies on every path its rule matches, however specific
    /// a `share` rule is, and never governs a path: a narrower
    /// `unsharable`-only rule does not hide a broader rule's grants.
    #[test]
    fn unsharable_applies_wherever_it_matches_and_hides_no_grant() {
        let acl = acl_from(&[
            ("lock", r#"path "secret/data/hr/*" { capabilities = ["unsharable"] }"#),
            ("grant", r#"path "secret/data/hr/team/*" { capabilities = ["share"] }"#),
            ("read", r#"path "secret/*" { capabilities = ["read", "list", "share"] }"#),
        ]);
        // Wins over the narrower `share` rule.
        assert!(!acl.explain_capability("secret/data/hr/team/db", Capability::Share).allowed);
        assert!(acl.explain_capability("secret/data/hr/team/db", Capability::Unsharable).allowed);
        // The broader `read` still governs `hr/pay`: the lock took nothing else.
        // (`hr/team/` is governed by the narrower `share` rule, as any grant.)
        let req = Request { operation: Operation::Read, path: "secret/data/hr/pay".to_string(), ..Default::default() };
        assert!(acl.allow_operation(&req, false).unwrap().allowed, "read survives the lock");
        assert_eq!(acl.capabilities("secret/data/hr/pay"), vec!["read", "list", "unsharable"]);
        // Outside the lock, `share` holds.
        assert!(acl.explain_capability("secret/data/other/db", Capability::Share).allowed);
        assert!(!acl.explain_capability("secret/data/other/db", Capability::Unsharable).allowed);
        // A deny wipes `share` wherever it applies.
        let denied = acl_from(&[
            ("grant", r#"path "secret/data/*" { capabilities = ["share"] }"#),
            ("deny", r#"path "secret/data/team/*" { capabilities = ["deny"] }"#),
        ]);
        let v = denied.explain_capability("secret/data/team/db", Capability::Share);
        assert!(!v.allowed && v.denied_by_deny);
    }

    /// The rule list names an `unsharable` rule with its policy and gate.
    #[test]
    fn unsharable_rules_are_listed_under_their_mount() {
        let acl = acl_from(&[
            ("lock", r#"path "secret/data/hr/*" { capabilities = ["read", "unsharable"] }"#),
            ("scoped", "path \"secret/data/x/*\" {\n capabilities = [\"unsharable\"]\n scopes = [\"owner\"]\n}"),
        ]);
        let rules = acl.rules_under_mount("secret/");
        let lock: Vec<_> = rules.iter().filter(|r| r.path == "secret/data/hr/*").collect();
        assert_eq!(lock.len(), 2, "{rules:?}");
        assert!(lock.iter().any(|r| r.capabilities == ["read"] && r.qualifier.is_none()));
        assert!(lock.iter().any(|r| r.capabilities == ["unsharable"] && r.policies == ["lock"]));
        let scoped = rules.iter().find(|r| r.path == "secret/data/x/*").unwrap();
        assert_eq!(scoped.qualifier.as_deref(), Some("scopes = [owner]"));
        // The scoped lock applies to the owner only.
        let mut req = Request { operation: Operation::Read, path: "secret/data/x/a".into(), ..Default::default() };
        assert_eq!(acl.unsharable_bit(&req), 0);
        let mut auth = Auth::default();
        auth.metadata.insert("entity_id".into(), "e1".into());
        req.auth = Some(auth);
        req.asset_owner = "e1".into();
        assert_eq!(acl.unsharable_bit(&req), Capability::Unsharable.to_bits());
    }

    /// A `groups`/`scopes` `unsharable` rule is a qualified rule even when no
    /// granting rule is: the qualifiers must be resolved for it (fail closed).
    #[test]
    fn a_qualified_unsharable_rule_needs_the_qualifiers() {
        let plain = acl_from(&[("lock", r#"path "secret/*" { capabilities = ["unsharable"] }"#)]);
        assert!(!plain.has_qualified_rules());
        let gated =
            acl_from(&[("lock", "path \"secret/*\" {\n capabilities = [\"unsharable\"]\n groups = [\"hr\"]\n}")]);
        assert!(gated.grouped_rules.is_empty() && gated.scoped_rules.is_empty());
        assert!(gated.has_qualified_rules());
    }

    /// The root ACL carries no rule, so nothing it holds is `unsharable`;
    /// mirrors `deny`, which never binds root.
    #[test]
    fn the_root_acl_is_never_unsharable() {
        let mut root = create_test_policy("root", r#"path "*" { capabilities = ["read"] }"#);
        root.name = "root".to_string();
        let acl = ACL::new(&[Arc::new(root)]).unwrap();
        let v = acl.explain_capability("secret/data/team/db", Capability::Share);
        assert!(v.allowed && v.is_root);
        let req = Request { operation: Operation::Read, path: "secret/data/team/db".into(), ..Default::default() };
        assert_eq!(acl.allow_operation(&req, true).unwrap().capabilities_bitmap & Capability::Unsharable.to_bits(), 0);
    }

    #[test]
    fn test_check_path_capability() {
        let mut rules = Trie::new();
        rules.insert(
            "/api".to_string(),
            Permissions { capabilities_bitmap: Capability::Deny.to_bits(), ..Default::default() },
        );
        rules.insert(
            "/api/v1".to_string(),
            Permissions {
                capabilities_bitmap: Capability::Read.to_bits() | Capability::List.to_bits(),
                ..Default::default()
            },
        );
        rules.insert(
            "/api/v2".to_string(),
            Permissions { capabilities_bitmap: Capability::Create.to_bits(), ..Default::default() },
        );
        rules.insert(
            "/api/v3".to_string(),
            Permissions { capabilities_bitmap: Capability::Deny.to_bits(), ..Default::default() },
        );
        rules.insert(
            "/admin".to_string(),
            Permissions { capabilities_bitmap: Capability::Sudo.to_bits(), ..Default::default() },
        );
        rules.insert(
            "/root".to_string(),
            Permissions { capabilities_bitmap: Capability::Deny.to_bits(), ..Default::default() },
        );
        rules.insert(
            "".to_string(),
            Permissions { capabilities_bitmap: Capability::Read.to_bits(), ..Default::default() },
        );

        assert!(check_path_capability(&rules, "/api/v1"));
        assert!(check_path_capability(&rules, "/api/v2"));
        assert!(!check_path_capability(&rules, "/api/v3"));
        assert!(!check_path_capability(&rules, "/unknown/path"));
        assert!(check_path_capability(&rules, "/admin"));
        assert!(!check_path_capability(&rules, "/root"));
        assert!(!check_path_capability(&rules, ""));
        assert!(check_path_capability(&rules, "/api"));
    }

    #[test]
    fn test_explain_capability_match_kinds_and_verdicts() {
        let policy = create_test_policy(
            "explain",
            r#"
            path "secret/data/exact" {
                capabilities = ["read", "list"]
            }
            path "secret/data/team/*" {
                capabilities = ["read", "create", "update"]
            }
            path "secret/data/team/+/config" {
                capabilities = ["read"]
            }
            path "secret/data/locked/*" {
                capabilities = ["deny"]
            }
            "#,
        );
        let acl = ACL::new(&[Arc::new(policy)]).unwrap();

        // Exact rule, capability granted.
        let ex = acl.explain_capability("secret/data/exact", Capability::Read);
        assert!(ex.allowed);
        assert!(!ex.denied_by_deny);
        assert_eq!(ex.match_kind, MatchKind::Exact);
        assert_eq!(ex.matched_path.as_deref(), Some("secret/data/exact"));

        // Exact rule, capability NOT granted (no create on the exact rule).
        let ex = acl.explain_capability("secret/data/exact", Capability::Create);
        assert!(!ex.allowed);
        assert!(!ex.denied_by_deny);
        assert_eq!(ex.match_kind, MatchKind::Exact);

        // Prefix rule.
        let ex = acl.explain_capability("secret/data/team/anything/here", Capability::Create);
        assert!(ex.allowed);
        assert_eq!(ex.match_kind, MatchKind::Prefix);
        assert_eq!(ex.matched_path.as_deref(), Some("secret/data/team/*"));

        // Segment-wildcard rule wins on an exact-arity path it matches.
        let ex = acl.explain_capability("secret/data/team/alpha/config", Capability::Read);
        assert!(ex.allowed);
        assert_eq!(ex.match_kind, MatchKind::SegmentWildcard);
        assert_eq!(ex.matched_path.as_deref(), Some("secret/data/team/+/config"));

        // Explicit deny.
        let ex = acl.explain_capability("secret/data/locked/thing", Capability::Read);
        assert!(!ex.allowed);
        assert!(ex.denied_by_deny);
        assert_eq!(ex.match_kind, MatchKind::Prefix);

        // No matching rule at all.
        let ex = acl.explain_capability("nowhere/at/all", Capability::Read);
        assert!(!ex.allowed);
        assert!(!ex.denied_by_deny);
        assert_eq!(ex.match_kind, MatchKind::None);
        assert!(ex.matched_path.is_none());
    }

    #[test]
    fn test_explain_capability_root_grants_all() {
        let acl = ACL::new(&[Arc::new(Policy { name: "root".into(), ..Default::default() })]).unwrap();
        let ex = acl.explain_capability("any/path/at/all", Capability::Sudo);
        assert!(ex.allowed);
        assert!(ex.is_root);
        assert!(!ex.denied_by_deny);
    }

    #[test]
    fn test_explain_capability_with_params_env_restriction() {
        // A rule restricting reads to specific environments, exactly as the
        // visual builder's "Restrict to environments" emits it.
        let policy = create_test_policy(
            "env",
            r#"
            path "secret/data/team/*" {
                capabilities = ["read"]
                required_parameters = ["env"]
                allowed_parameters = {
                    "env" = ["develop", "staging"]
                }
            }
            path "secret/data/open/*" {
                capabilities = ["read"]
            }
            "#,
        );
        let acl = ACL::new(&[Arc::new(policy)]).unwrap();

        let with_env = |e: &str| {
            let mut p = Map::new();
            p.insert("env".into(), Value::String(e.into()));
            p
        };

        // An allowed environment passes the parameter check.
        let ex = acl.explain_capability_with_params("secret/data/team/x", Capability::Read, &with_env("develop"));
        assert!(ex.allowed, "develop is in allowed_parameters.env");
        assert!(!ex.denied_by_deny);
        assert_eq!(ex.match_kind, MatchKind::Prefix);

        // An environment outside the allow-list is denied by the param check.
        let ex = acl.explain_capability_with_params("secret/data/team/x", Capability::Read, &with_env("prod"));
        assert!(!ex.allowed, "prod is not in allowed_parameters.env");
        assert!(!ex.denied_by_deny);

        // Empty params delegate to the bitmap-only path: the capability is
        // granted and required_parameters is NOT enforced (documented dry-run
        // limitation preserved for env-less cases and the regression gate).
        let ex = acl.explain_capability_with_params("secret/data/team/x", Capability::Read, &Map::new());
        assert!(ex.allowed);

        // A rule with no parameter constraints is unaffected by a stray env.
        let ex = acl.explain_capability_with_params("secret/data/open/y", Capability::Read, &with_env("prod"));
        assert!(ex.allowed);
    }

    /// Cross-policy attribution: which policy wrote the rule that won?
    ///
    /// ACL precedence picks one winning rule; capabilities union only
    /// between rules whose path string is identical. So a narrow rule in an
    /// attached policy *replaces* a broad rule in the policy under test,
    /// and the only way an operator can see why a capability vanished is
    /// being told whose rule won. This is the shape of the `default`
    /// narrowing fixed in `policy_store.rs`.
    #[test]
    fn test_explain_capability_names_granting_policies() {
        let admin = create_test_policy(
            "administrator",
            r#"
            path "*" {
                capabilities = ["create", "read", "update", "delete", "list", "sudo"]
            }
            "#,
        );
        let default = create_test_policy(
            "default",
            r#"
            path "sys/capabilities-self" {
                capabilities = ["update"]
            }
            path "rustion/targets/+" {
                capabilities = ["read"]
            }
            "#,
        );
        let acl = ACL::new(&[Arc::new(admin.clone()), Arc::new(default.clone())]).unwrap();

        // `administrator` alone grants delete everywhere.
        let solo = ACL::new(&[Arc::new(admin.clone())]).unwrap();
        let ex = solo.explain_capability("rustion/targets/abc", Capability::Delete);
        assert!(ex.allowed, "administrator's `path \"*\"` grants delete");
        assert_eq!(ex.granting_policies, vec!["administrator".to_string()]);

        // With `default` attached, its narrower segment-wildcard rule wins
        // and delete is withheld — attributed to `default`, not to the
        // policy the operator is editing.
        let ex = acl.explain_capability("rustion/targets/abc", Capability::Delete);
        assert!(!ex.allowed, "default's read-only rule out-specifies path \"*\"");
        assert_eq!(ex.match_kind, MatchKind::SegmentWildcard);
        assert_eq!(ex.matched_path.as_deref(), Some("rustion/targets/+"));
        assert_eq!(ex.granting_policies, vec!["default".to_string()]);

        // Same story on an exact rule.
        let ex = acl.explain_capability("sys/capabilities-self", Capability::Read);
        assert!(!ex.allowed);
        assert_eq!(ex.match_kind, MatchKind::Exact);
        assert_eq!(ex.granting_policies, vec!["default".to_string()]);

        // Restating the path in the broad policy makes the strings
        // identical, so `Permissions::merge` unions them — and both
        // contributors are named. This is the documented remedy.
        let restating = create_test_policy(
            "administrator",
            r#"
            path "*" {
                capabilities = ["create", "read", "update", "delete", "list", "sudo"]
            }
            path "rustion/targets/+" {
                capabilities = ["create", "read", "update", "delete", "list", "sudo"]
            }
            "#,
        );
        let acl = ACL::new(&[Arc::new(restating), Arc::new(default)]).unwrap();
        let ex = acl.explain_capability("rustion/targets/abc", Capability::Delete);
        assert!(ex.allowed, "restated path unions instead of being replaced");
        assert_eq!(ex.matched_path.as_deref(), Some("rustion/targets/+"));
        let mut names = ex.granting_policies.clone();
        names.sort();
        assert_eq!(names, vec!["administrator".to_string(), "default".to_string()]);

        // A path no rule matches has no granting policy. (Checked against
        // an ACL with no `path "*"`, which would otherwise match.)
        let narrow = ACL::new(&[Arc::new(create_test_policy(
            "default",
            r#"path "sys/capabilities-self" { capabilities = ["update"] }"#,
        ))])
        .unwrap();
        let ex = narrow.explain_capability("nowhere/at/all", Capability::Read);
        assert_eq!(ex.match_kind, MatchKind::None);
        assert!(ex.granting_policies.is_empty());

        // Root is attributed to root.
        let root = ACL::new(&[Arc::new(Policy { name: "root".into(), ..Default::default() })]).unwrap();
        let ex = root.explain_capability("any/path", Capability::Sudo);
        assert_eq!(ex.granting_policies, vec!["root".to_string()]);
    }

    /// `+` matches exactly one *non-empty* segment.
    ///
    /// A LIST on a collection (`rustion/targets/`) splits to a trailing
    /// empty segment. Letting `+` match it made a rule written for a named
    /// child (`rustion/targets/+`) the most specific match for the
    /// collection path — and because the wildcard sort picks a single
    /// winner instead of unioning, that rule *replaced* a broader grant
    /// rather than adding to it. `default`'s read-only `rustion/targets/+`
    /// therefore downgraded every non-root token holding `path "*"` to
    /// read on `rustion/targets/`, and the GUI's target list 403'd for
    /// administrators as well as for the share-grantees the withheld LIST
    /// was aimed at.
    mod segment_wildcard_empty_segment_tests {
        use super::*;

        fn acl_of(policy_str: &str) -> ACL {
            ACL::new(&[Arc::new(create_test_policy("p", policy_str))]).unwrap()
        }

        fn caps(acl: &ACL, path: &str) -> Vec<String> {
            let mut c = acl.capabilities(path);
            c.sort();
            c
        }

        /// The reported bug, end to end: `administrator` + `default`.
        #[test]
        fn a_broad_grant_survives_a_narrow_rule_on_the_collection_path() {
            let acl = acl_of(
                r#"
                path "*"                 { capabilities = ["create", "read", "update", "delete", "list", "sudo"] }
                path "rustion/targets/+" { capabilities = ["read"] }
                "#,
            );

            let req =
                Request { operation: Operation::List, path: "rustion/targets/".to_string(), ..Default::default() };
            assert!(
                acl.allow_operation(&req, false).unwrap().allowed,
                "LIST rustion/targets/ must fall through to `path \"*\"`"
            );

            assert!(caps(&acl, "rustion/targets/").contains(&Capability::List.to_string()));
        }

        /// The withheld LIST is still withheld from a caller whose only
        /// grant is the named-child rule — that is what the rule is for.
        #[test]
        fn the_narrow_rule_alone_still_withholds_list_on_the_collection() {
            let acl = acl_of(r#"path "rustion/targets/+" { capabilities = ["read"] }"#);

            let req =
                Request { operation: Operation::List, path: "rustion/targets/".to_string(), ..Default::default() };
            assert!(!acl.allow_operation(&req, false).unwrap().allowed);

            let req =
                Request { operation: Operation::Read, path: "rustion/targets/".to_string(), ..Default::default() };
            assert!(
                !acl.allow_operation(&req, false).unwrap().allowed,
                "the collection path is not a target named \"\""
            );
        }

        /// What `+` is actually for keeps working.
        #[test]
        fn a_named_child_still_matches() {
            let acl = acl_of(r#"path "rustion/targets/+" { capabilities = ["read"] }"#);

            let req = Request {
                operation: Operation::Read,
                path: "rustion/targets/bastion-1".to_string(),
                ..Default::default()
            };
            assert!(acl.allow_operation(&req, false).unwrap().allowed);
        }

        /// `+` in a non-final position is held to the same rule.
        #[test]
        fn an_interior_empty_segment_does_not_match_either() {
            let acl = acl_of(r#"path "pki/issuer/+/pem" { capabilities = ["read"] }"#);

            for (path, want) in [("pki/issuer/default/pem", true), ("pki/issuer//pem", false)] {
                let req = Request { operation: Operation::Read, path: path.to_string(), ..Default::default() };
                assert_eq!(acl.allow_operation(&req, false).unwrap().allowed, want, "{path}");
            }
        }

        /// `bare_mount` is exempt on purpose: it matches a rule against a
        /// *shorter* mount path so that a grant below a mount still makes
        /// the mount itself visible in the UI.
        #[test]
        fn mount_visibility_is_unchanged() {
            let acl = acl_of(r#"path "secret/foo/+" { capabilities = ["read"] }"#);
            assert!(acl.has_mount_access("secret/"), "a grant below the mount keeps the mount visible");
            assert!(acl.get_none_exact_paths_permissions("secret/", true).is_some());
            assert!(acl.get_none_exact_paths_permissions("secret/", false).is_none());
        }

        /// The advisory matcher behind `matched_path` / `match_kind` must
        /// agree with the enforcement matcher, or the policy-builder
        /// dry-run panel names a rule that did not decide the verdict.
        #[test]
        fn the_dry_run_matcher_agrees() {
            let acl = acl_of(
                r#"
                path "*"                 { capabilities = ["create", "read", "update", "delete", "list", "sudo"] }
                path "rustion/targets/+" { capabilities = ["read"] }
                "#,
            );

            let ex = acl.explain_capability("rustion/targets/", Capability::List);
            assert!(ex.allowed);
            assert_eq!(ex.matched_path.as_deref(), Some("*"));
            assert_eq!(ex.match_kind, MatchKind::Prefix);

            let ex = acl.explain_capability("rustion/targets/bastion-1", Capability::Read);
            assert!(ex.allowed);
            assert_eq!(ex.matched_path.as_deref(), Some("rustion/targets/+"));
            assert_eq!(ex.match_kind, MatchKind::SegmentWildcard);
        }

        /// A share-scoped `+` rule routes through `segment_wildcard_matches`
        /// rather than the ungated matcher, so it needs its own gate.
        #[test]
        fn a_scoped_rule_does_not_match_the_collection_path_either() {
            assert!(!segment_wildcard_matches("resource-group/groups/+", false, "resource-group/groups/"));
            assert!(segment_wildcard_matches("resource-group/groups/+", false, "resource-group/groups/g1"));
        }
    }
}

/// `ACL::rules_under_mount`, the rule list of `sys/permission-report` (T573).
#[cfg(test)]
mod rules_under_mount_tests {
    use std::{str::FromStr, sync::Arc};

    use super::{AclRuleView, MatchKind, ACL};
    use crate::modules::policy::Policy;

    fn policy(name: &str, hcl: &str) -> Arc<Policy> {
        let mut p = Policy::from_str(hcl).expect("policy parses");
        p.name = name.to_string();
        Arc::new(p)
    }

    fn paths(rules: &[AclRuleView]) -> Vec<&str> {
        rules.iter().map(|r| r.path.as_str()).collect()
    }

    #[test]
    fn lists_rules_inside_on_and_covering_the_mount_only() {
        let acl = ACL::new(&[
            policy(
                "app",
                r#"
                path "secret/data/app/*" { capabilities = ["read", "list"] }
                path "secret" { capabilities = ["read"] }
                path "kv/*" { capabilities = ["read"] }
                path "secretive/*" { capabilities = ["read"] }
                path "+/metadata/*" { capabilities = ["list"] }
                path "kv/+/x" { capabilities = ["read"] }
                "#,
            ),
            policy("everything", r#"path "*" { capabilities = ["list"] }"#),
        ])
        .unwrap();

        let rules = acl.rules_under_mount("secret/");
        assert_eq!(paths(&rules), vec!["*", "+/metadata/*", "secret", "secret/data/app/*"]);
        let app = rules.iter().find(|r| r.path == "secret/data/app/*").unwrap();
        assert_eq!(app.kind, MatchKind::Prefix);
        assert_eq!(app.capabilities, vec!["read", "list"]);
        assert_eq!(app.policies, vec!["app"]);
        assert_eq!(rules.iter().find(|r| r.path == "*").unwrap().policies, vec!["everything"]);
        assert_eq!(rules.iter().find(|r| r.path == "+/metadata/*").unwrap().kind, MatchKind::SegmentWildcard);

        assert_eq!(paths(&acl.rules_under_mount("kv/")), vec!["*", "+/metadata/*", "kv/*", "kv/+/x"]);
    }

    #[test]
    fn a_deny_on_the_same_path_merges_into_one_deny_rule() {
        let acl = ACL::new(&[
            policy("grant", r#"path "secret/data/x" { capabilities = ["read"] }"#),
            policy("block", r#"path "secret/data/x" { capabilities = ["deny"] }"#),
        ])
        .unwrap();
        let rules = acl.rules_under_mount("secret/");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].capabilities, vec!["deny"]);
        assert_eq!(acl.capabilities("secret/data/x"), vec!["deny"]);
    }

    #[test]
    fn layered_rules_carry_their_qualifier() {
        let acl = ACL::new(&[policy(
            "owned",
            r#"
            path "secret/data/*" {
                capabilities = ["read"]
                scopes = ["owner"]
            }
            "#,
        )])
        .unwrap();
        let rules = acl.rules_under_mount("secret/");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].qualifier.as_deref(), Some("scopes = [owner]"));
        assert_eq!(rules[0].policies, vec!["owned"]);
    }

    #[test]
    fn namespace_qualified_mounts_do_not_see_root_rules() {
        let acl = ACL::new(&[policy(
            "tenant",
            r#"
            path "dti/secret/*" { capabilities = ["read"] }
            path "secret/*" { capabilities = ["read"] }
            "#,
        )])
        .unwrap();
        assert_eq!(paths(&acl.rules_under_mount("dti/secret/")), vec!["dti/secret/*"]);
    }
}

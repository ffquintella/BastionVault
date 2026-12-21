//! Who may create and manage the shares of a target (T588, T591;
//! features/per-user-scoping.md §5, features/sharing-rules.md).
//!
//! A grant is refused first by the target's lock or a `deny` sharing rule
//! (binding everyone, root included), then judged by the caller's ACL:
//! root, `admin` and the owner pass; `share` lets a caller manage the shares
//! of targets it does not own, bounded to what it holds there.

use std::str::FromStr;

use super::{
    acl::ACL,
    kv_target,
    policy::Capability,
    policy_store::{resolve_asset_groups, resolve_asset_owner, resolve_target_shared_caps},
    sharing_rules::{self, SharingRuleStore, SharingVerdict},
    PolicyStore,
};
use crate::{
    bv_error_response_status, bv_error_string,
    errors::RvError,
    kernel_api::policy::{ExternalShareLimits, SqlCapability},
    logical::{Operation, Request},
    modules::identity::{OwnerStore, ShareTargetKind},
    router::Router,
};

/// The share operation being authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareAction {
    /// List a target's shares, read one, or revoke one: never widens access.
    Manage,
    /// Create or change a share: the share API's write, a transfer's copy or move.
    Grant,
}

/// What the caller's own policies say about sharing one target. Built by
/// [`PolicyStore::share_authority`], decided by [`decide_share`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShareAuthority {
    /// The caller's ACL is the root ACL. It carries no rule, so no ACL rule
    /// binds it; sharing rules and locks still do.
    pub is_root: bool,
    /// `share` holds on the target's policy path, and no `deny` applies.
    pub share: bool,
    /// The target's policy path, as the refusals name it.
    pub acl_path: String,
    /// What a `share` holder may grant (share-store names): the capabilities
    /// it holds on the target itself. Empty unless `share`.
    pub held: Vec<String>,
}

/// The verdict of [`decide_share`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareDecision {
    /// Root, an administrator or the owner: any capability may be granted.
    Unrestricted,
    /// A `share` holder that does not own the target: only `held` may be
    /// granted; `acl_path` is the path its `share` was read on.
    Delegated { held: Vec<String>, acl_path: String },
}

/// Decide `action` on one target. A grant is refused first by the target's
/// lock or a `deny` sharing rule (`rules`, T591), whoever asks: root, the
/// owner and administrators included. Then root, administrators and owners
/// pass; a `share` holder passes with what it holds. A share holder never
/// grants on an asset group: that share reaches every present and future
/// member, which a capability check on the group cannot bound. Listing,
/// reading and revoking (`Manage`) are never refused by a lock or a rule.
pub fn decide_share(
    action: ShareAction,
    kind: ShareTargetKind,
    is_admin: bool,
    is_owner: bool,
    authority: &ShareAuthority,
    rules: &SharingVerdict,
) -> Result<ShareDecision, RvError> {
    if action == ShareAction::Grant {
        rules.refuse_grant(&authority.acl_path)?;
    }
    if authority.is_root {
        return Ok(ShareDecision::Unrestricted);
    }
    if is_admin || is_owner {
        return Ok(ShareDecision::Unrestricted);
    }
    if authority.share {
        if kind == ShareTargetKind::AssetGroup && action == ShareAction::Grant {
            return Err(bv_error_response_status!(
                403,
                "a share on an asset group reaches every member the group has or will have, so only its owner or \
                 an administrator may grant one; `share` does not delegate it"
            ));
        }
        return Ok(ShareDecision::Delegated { held: authority.held.clone(), acl_path: authority.acl_path.clone() });
    }
    Err(bv_error_response_status!(
        403,
        "only the target's owner, an administrator, or a caller whose policy grants `share` on {} can manage its \
         shares",
        authority.acl_path
    ))
}

/// What `req`'s caller's policies say about publishing one KV secret to a
/// person outside the vault (T611, features/third-party-sharing.md
/// § Authorization). Built by [`PolicyStore::authorize_share_external`],
/// decided by [`decide_share_external`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExternalShareAuthority {
    /// The caller's ACL is the root ACL.
    pub is_root: bool,
    /// `share-external` holds on the secret's policy path, no `deny` applies.
    pub share_external: bool,
    /// `read` holds on the secret's policy path, no `deny` applies: nobody
    /// publishes what they could not read themselves.
    pub read: bool,
    /// The secret's policy path, as the refusals name it.
    pub acl_path: String,
}

/// Decide an external share of one secret. The item's lock and a `deny`
/// sharing rule refuse first, whoever asks, root included, exactly as for
/// `share` (S126). A `restrict` rule that names its grantees refuses an
/// outsider, who is none of them, and one whose capability ceiling leaves out
/// `read` refuses a grant that exists to reveal the secret. Then root passes;
/// anyone else needs `share-external` and `read`. Owning the secret or being
/// an administrator is not enough on its own: `share` lets an operator share
/// with a colleague, and must not let them publish outside.
pub fn decide_share_external(
    authority: &ExternalShareAuthority,
    rules: &SharingVerdict,
) -> Result<ExternalShareLimits, RvError> {
    rules.refuse_grant(&authority.acl_path)?;
    if let Some(ceiling) = &rules.ceiling {
        if ceiling.allowed_grantees.is_some() {
            return Err(bv_error_response_status!(
                403,
                "sharing {} is restricted to named grantees by sharing rule(s) {}; a person outside the vault is \
                 none of them, so it cannot be shared externally",
                authority.acl_path,
                ceiling.rules.join(", ")
            ));
        }
        if ceiling.max_capabilities.as_ref().is_some_and(|caps| !caps.contains("read")) {
            return Err(bv_error_response_status!(
                403,
                "sharing rule(s) {} cap the shares of {} below `read`, and an external share reveals the secret",
                ceiling.rules.join(", "),
                authority.acl_path
            ));
        }
    }
    let ceiling = rules.ceiling.as_ref();
    let limits = ExternalShareLimits {
        max_ttl_secs: ceiling.and_then(|c| c.max_ttl_secs),
        max_uses: ceiling.and_then(|c| c.max_external_uses),
        static_denied_by: ceiling.map(|c| c.deny_external_static_by.clone()).unwrap_or_default(),
    };
    if authority.is_root || (authority.share_external && authority.read) {
        return Ok(limits);
    }
    Err(bv_error_response_status!(
        403,
        "publishing {} outside the vault needs both `share-external` and `read` on it; owning it or holding \
         `share` is not enough",
        authority.acl_path
    ))
}

/// Refuse a delegated grant that names a capability its grantor does not
/// hold on the target itself: a `share` holder cannot hand out more than it has.
pub fn check_delegated_grant(requested: &[String], held: &[String], acl_path: &str) -> Result<(), RvError> {
    let missing: Vec<&str> = requested.iter().filter(|c| !held.contains(c)).map(String::as_str).collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(bv_error_response_status!(
        403,
        "a `share` holder may grant only the capabilities it holds on the target itself; not held on {}: {}",
        acl_path,
        missing.join(", ")
    ))
}

/// The policy paths one share target is authorized on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SharePaths {
    /// Where the target's own rules are written; `share` is read here.
    pub primary: String,
    /// Every path that names the target; `deny` and sharing rules are read on each.
    pub forms: Vec<String>,
    /// A resource's credential prefix, which its shares reach too.
    pub credentials: Option<String>,
}

/// `<ns>/`, or nothing at root.
fn ns_prefix(ns: Option<&str>) -> String {
    match ns.map(|n| n.trim().trim_matches('/')).filter(|n| !n.is_empty()) {
        Some(n) => format!("{n}/"),
        None => String::new(),
    }
}

/// The policy paths of a resource, file or asset-group share key (`<ns>/<name>`
/// in a namespace), as the request in namespace `ns` addresses the target.
pub(crate) fn named_share_paths(kind: ShareTargetKind, key: &str, ns: Option<&str>) -> Result<SharePaths, RvError> {
    let bare = OwnerStore::unscope_target_name(key, ns)
        .ok_or_else(|| bv_error_response_status!(400, "the share target does not belong to the request's namespace"))?;
    let prefix = ns_prefix(ns);
    let single = |primary: String| SharePaths { forms: vec![primary.clone()], primary, credentials: None };
    Ok(match kind {
        ShareTargetKind::Resource => {
            let primary = format!("{prefix}resources/resources/{bare}");
            let credentials = format!("{prefix}resources/secrets/{bare}/");
            SharePaths { forms: vec![primary.clone(), credentials.clone()], primary, credentials: Some(credentials) }
        }
        ShareTargetKind::File => single(format!("{prefix}files/files/{bare}")),
        ShareTargetKind::AssetGroup => single(format!("{prefix}resource-group/groups/{bare}")),
        ShareTargetKind::KvSecret => {
            return Err(bv_error_response_status!(500, "a KV share key is not a name-keyed target"));
        }
    })
}

/// The policy paths of any share target. A KV key no KV mount serves (its
/// mount was removed) is evaluated as written, the shape a rule would name.
pub(crate) fn share_paths(
    router: &Router,
    kind: ShareTargetKind,
    key: &str,
    ns: Option<&str>,
) -> Result<SharePaths, RvError> {
    if kind != ShareTargetKind::KvSecret {
        return named_share_paths(kind, key, ns);
    }
    Ok(match kv_target::acl_paths_of_key(router, key)? {
        Some((primary, forms)) => SharePaths { primary, forms, credentials: None },
        None => SharePaths { primary: key.to_string(), forms: vec![key.to_string()], credentials: None },
    })
}

/// The share-store capabilities a `share` holder may grant, from the grant
/// bitmaps of the target's own path and, for a resource, its credential
/// prefix (both reached by the share) and SQL server path. `connect` is
/// enforced on the credentials, `sql_*` on the SQL path.
fn delegable_names(primary: u32, credentials: Option<u32>, sql: Option<u32>) -> Vec<String> {
    const PLAIN: [&str; 6] = ["read", "list", "update", "delete", "create", "connect"];
    let names = PLAIN.into_iter().chain(SqlCapability::ALL.iter().map(|c| c.as_str()));
    let mut out = Vec::new();
    for name in names {
        let Ok(cap) = Capability::from_str(name) else {
            continue;
        };
        let bit = cap.to_bits();
        let held = match credentials {
            Some(cred) if cap == Capability::Connect => cred & bit != 0,
            Some(_) if cap.is_sql() => sql.is_some_and(|s| s & bit != 0),
            Some(cred) => primary & bit != 0 && cred & bit != 0,
            None => !cap.is_sql() && primary & bit != 0,
        };
        if held {
            out.push(name.to_string());
        }
    }
    out
}

#[maybe_async::maybe_async]
impl PolicyStore {
    /// `(restrict, grant)`: two capability probes on `path` for `req`'s
    /// caller, gates judged as for a read of the target. `grant` carries the
    /// share override `share`, which no share record names, so a share never
    /// conveys `share` nor anything a grantee could pass on.
    async fn share_probe(&self, acl: &ACL, req: &Request, path: &str) -> Result<(u32, u32), RvError> {
        self.sharing_probe(acl, req, path, Capability::Share).await
    }

    /// [`Self::share_probe`] with the share override `sharing_cap`: `share`,
    /// or `share-external` (T611), which no share record names either.
    async fn sharing_probe(
        &self,
        acl: &ACL,
        req: &Request,
        path: &str,
        sharing_cap: Capability,
    ) -> Result<(u32, u32), RvError> {
        let ns = req.namespace_path.as_deref();
        let mut probe = Request::new(path);
        probe.operation = Operation::Read;
        probe.auth = req.auth.clone();
        probe.namespace_path = req.namespace_path.clone();
        probe.api_version = req.api_version;
        if acl.has_qualified_rules() {
            probe.asset_groups = resolve_asset_groups(&self.core, path, ns).await;
            probe.asset_owner = resolve_asset_owner(&self.core, path, ns, Operation::Read).await;
            probe.target_shared_caps = resolve_target_shared_caps(&self.core, &probe).await;
        }
        let restrict = acl.allow_operation(&probe, true)?.capabilities_bitmap;
        probe.share_capability_override = Some(sharing_cap.to_string());
        let grant = acl.allow_operation(&probe, true)?.capabilities_bitmap;
        Ok((restrict, grant))
    }

    /// May `req`'s caller publish the KV secret `kv_key` (a share-store key)
    /// to a third party (T611)? See [`decide_share_external`]. Every read
    /// failure is an error: an unreadable lock, rule or ACL never passes.
    pub async fn authorize_share_external(&self, req: &Request, kv_key: &str) -> Result<ExternalShareLimits, RvError> {
        let auth = req.auth.as_ref().ok_or_else(|| bv_error_response_status!(401, "no authenticated caller"))?;
        let ns = req.namespace_path.as_deref();
        let kind = ShareTargetKind::KvSecret;
        let verdict = self.sharing_verdict(kind, kv_key, ns).await?;
        let paths = share_paths(&self.router, kind, kv_key, ns)?;
        let mut authority = ExternalShareAuthority { acl_path: paths.primary.clone(), ..Default::default() };
        let acl = self.new_acl_for_request(&auth.policies, None, auth, ns).await?;
        if acl.root {
            authority.is_root = true;
            return decide_share_external(&authority, &verdict);
        }
        let mut denied = false;
        for form in &paths.forms {
            let (restrict, grant) = self.sharing_probe(&acl, req, form, Capability::ShareExternal).await?;
            denied |= restrict & Capability::Deny.to_bits() != 0;
            if *form == paths.primary {
                authority.read = restrict & Capability::Read.to_bits() != 0;
                authority.share_external = bv_policy_core::share_external_granted(grant);
            }
        }
        if denied {
            authority.read = false;
            authority.share_external = false;
        }
        decide_share_external(&authority, &verdict)
    }

    /// What `req`'s caller's policies say about sharing the target `key` of
    /// `kind` (a share-store key, namespace-scoped as the share API scopes it).
    /// Fails, rather than guessing, when the caller's ACL cannot be built.
    pub async fn share_authority(
        &self,
        req: &Request,
        kind: ShareTargetKind,
        key: &str,
    ) -> Result<ShareAuthority, RvError> {
        let auth = req.auth.as_ref().ok_or_else(|| bv_error_response_status!(401, "no authenticated caller"))?;
        let ns = req.namespace_path.as_deref();
        let paths = share_paths(&self.router, kind, key, ns)?;
        let mut out = ShareAuthority { acl_path: paths.primary.clone(), ..Default::default() };
        let acl = self.new_acl_for_request(&auth.policies, None, auth, ns).await?;
        if acl.root {
            out.is_root = true;
            return Ok(out);
        }

        let (mut denied, mut primary_grant) = (false, 0u32);
        for form in &paths.forms {
            let (restrict, grant) = self.share_probe(&acl, req, form).await?;
            denied |= restrict & Capability::Deny.to_bits() != 0;
            if *form == paths.primary {
                primary_grant = grant;
            }
        }
        out.share = !denied && bv_policy_core::share_granted(primary_grant);
        if out.share {
            let credentials = match &paths.credentials {
                Some(path) => Some(self.share_probe(&acl, req, path).await?.1),
                None => None,
            };
            let sql = match kind {
                ShareTargetKind::Resource => {
                    Some(self.share_probe(&acl, req, &format!("{}/sql/server", paths.primary)).await?.1)
                }
                _ => None,
            };
            out.held = delegable_names(primary_grant, credentials, sql);
        }
        Ok(out)
    }

    /// Does `share` hold for `req`'s caller on `path`, with no `deny` applying?
    /// For `sys/capabilities-self`, whose LIST probe skips the gates a
    /// `scopes = [...]` rule carries. Fails closed. The caller's capability
    /// only: whether the item may be shared is [`Self::sharing_verdict`].
    pub async fn may_share_path(&self, req: &Request, path: &str) -> bool {
        let Some(auth) = req.auth.as_ref() else {
            return false;
        };
        let Ok(acl) = self.new_acl_for_request(&auth.policies, None, auth, req.namespace_path.as_deref()).await else {
            return false;
        };
        if acl.root {
            return true;
        }
        match self.share_probe(&acl, req, path).await {
            Ok((restrict, grant)) => restrict & Capability::Deny.to_bits() == 0 && bv_policy_core::share_granted(grant),
            Err(_) => false,
        }
    }

    /// Every namespace's sharing rules (T591), over the system view.
    pub fn sharing_rule_store(&self) -> Result<SharingRuleStore, RvError> {
        let view = self
            .system_view
            .as_ref()
            .ok_or_else(|| bv_error_string!("system view unavailable: sharing rules cannot be read"))?;
        Ok(SharingRuleStore::new(view))
    }

    /// What the lock and the sharing rules say about sharing the target `key`
    /// of `kind` (a share-store key, scoped to namespace `ns` as the share API
    /// scopes it). Every read failure is an error: an unreadable rule or lock
    /// never reads as "shareable" (T591).
    pub async fn sharing_verdict(
        &self,
        kind: ShareTargetKind,
        key: &str,
        ns: Option<&str>,
    ) -> Result<SharingVerdict, RvError> {
        let rules = self.sharing_rule_store()?.chain(ns.unwrap_or("")).await?;
        let shares = self
            .share_store()
            .ok_or_else(|| bv_error_string!("the share store is unavailable: sharing locks cannot be read"))?;
        let paths = share_paths(&self.router, kind, key, ns)?;
        let lock = shares.get_lock(kind, key).await?;
        let mut verdict = sharing_rules::evaluate(&rules, &paths.forms, lock);
        if kind == ShareTargetKind::AssetGroup {
            for (member_kind, member_key, label) in self.asset_group_members(key, ns).await? {
                let paths = share_paths(&self.router, member_kind, &member_key, ns)?;
                let lock = shares.get_lock(member_kind, &member_key).await?;
                verdict.absorb_member(&label, sharing_rules::evaluate(&rules, &paths.forms, lock));
            }
        }
        Ok(verdict)
    }

    /// The current members of the asset group `key` as share-store keys:
    /// `(kind, key, label)`. Fails rather than guessing when the group store
    /// is unavailable; an unknown group has no members.
    async fn asset_group_members(
        &self,
        key: &str,
        ns: Option<&str>,
    ) -> Result<Vec<(ShareTargetKind, String, String)>, RvError> {
        let bare = OwnerStore::unscope_target_name(key, ns).ok_or_else(|| {
            bv_error_response_status!(400, "the share target does not belong to the request's namespace")
        })?;
        let store = self.resource_group_store().ok_or_else(|| {
            bv_error_string!("the asset-group store is unavailable: the group's members cannot be checked")
        })?;
        let ns_path = ns.map(|n| n.trim().trim_matches('/')).unwrap_or("");
        let Some(group) = store.get_group(&bare, ns_path).await? else {
            return Ok(Vec::new());
        };
        let scope = |name: &str| OwnerStore::scope_target_name(name, ns).unwrap_or_else(|| name.to_string());
        let prefix = ns_prefix(ns);
        let mut out = Vec::new();
        for r in &group.members {
            out.push((ShareTargetKind::Resource, scope(r), format!("resource {r}")));
        }
        for f in &group.files {
            out.push((ShareTargetKind::File, scope(f), format!("file {f}")));
        }
        for s in group.secrets.iter().chain(group.secrets_legacy_kept.iter()) {
            out.push((ShareTargetKind::KvSecret, format!("{prefix}{s}"), format!("secret {s}")));
        }
        Ok(out)
    }
}

/// The share target a namespace-qualified policy path names, as the share API
/// keys it: `(kind, key)`. A KV secret on a KV mount (any kv-v2 form),
/// `resources/resources/<n>`, `files/files/<id>`, `resource-group/groups/<n>`;
/// `None` for any other path (T591, the Permission Validator's checks).
pub(crate) fn target_of_policy_path(
    router: &Router,
    path: &str,
    ns: Option<&str>,
) -> Result<Option<(ShareTargetKind, String)>, RvError> {
    let prefix = ns_prefix(ns);
    let path = path.trim().trim_start_matches('/');
    let Some(rel) = path.strip_prefix(prefix.as_str()) else {
        return Ok(None);
    };
    let named = [
        ("resources/resources/", ShareTargetKind::Resource),
        ("files/files/", ShareTargetKind::File),
        ("resource-group/groups/", ShareTargetKind::AssetGroup),
    ];
    for (head, kind) in named {
        if let Some(name) = rel.strip_prefix(head).filter(|n| !n.is_empty() && !n.contains('/')) {
            let key = OwnerStore::scope_target_name(name, ns).unwrap_or_else(|| name.to_string());
            return Ok(Some((kind, key)));
        }
    }
    let Ok(mount) = router.matching_mount(path) else {
        return Ok(None);
    };
    if mount.is_empty() {
        return Ok(None);
    }
    let Some(entry) = router.matching_mount_entry(&mount)? else {
        return Ok(None);
    };
    let logical_type = entry.read()?.logical_type.clone();
    let rel = &path[mount.len()..];
    match kv_target::KvItem::from_route(&mount, &logical_type, rel) {
        Ok(Some(item)) if !item.folder() => Ok(item.key().map(|k| (ShareTargetKind::KvSecret, k))),
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::policy::sharing_rules::{evaluate, RuleMatch, ShareEffect, SharingLock, SharingRule};

    fn authority(share: bool) -> ShareAuthority {
        ShareAuthority {
            share,
            acl_path: "secret/data/team/db".into(),
            held: vec!["read".into()],
            ..Default::default()
        }
    }

    fn status(r: &Result<ShareDecision, RvError>) -> Option<(u16, String)> {
        match r {
            Err(RvError::ErrResponseStatus(s, m)) => Some((*s, m.clone())),
            _ => None,
        }
    }

    fn open() -> SharingVerdict {
        SharingVerdict::default()
    }

    fn denied() -> SharingVerdict {
        let rule = SharingRule {
            v: 1,
            name: "no-team".into(),
            namespace: String::new(),
            matcher: RuleMatch { path: "secret/data/team/*".into() },
            share: ShareEffect::Deny,
            allowed_grantees: vec![],
            max_capabilities: vec![],
            require_expiry: false,
            max_ttl_secs: None,
            deny_external_static: false,
            max_external_uses: None,
            description: String::new(),
            updated_at: String::new(),
            updated_by: String::new(),
        };
        evaluate(&[rule], &["secret/data/team/db".into()], None)
    }

    fn locked() -> SharingVerdict {
        let lock = SharingLock {
            v: 1,
            target_kind: "kv-secret".into(),
            target_path: "secret/team/db".into(),
            locked_by: "e-owner".into(),
            locked_at: "2026-12-09T00:00:00Z".into(),
            reason: String::new(),
        };
        evaluate(&[], &["secret/data/team/db".into()], Some(lock))
    }

    use ShareAction::{Grant, Manage};
    use ShareTargetKind::{AssetGroup, KvSecret, Resource};

    fn external(is_root: bool, share_external: bool, read: bool) -> ExternalShareAuthority {
        ExternalShareAuthority { is_root, share_external, read, acl_path: "secret/data/team/db".into() }
    }

    fn restrict(allowed_grantees: &[&str], max_capabilities: &[&str], max_ttl_secs: Option<u64>) -> SharingVerdict {
        let rule = SharingRule {
            v: 1,
            name: "bounded".into(),
            namespace: String::new(),
            matcher: RuleMatch { path: "secret/data/team/*".into() },
            share: ShareEffect::Restrict,
            allowed_grantees: allowed_grantees.iter().map(|s| s.to_string()).collect(),
            max_capabilities: max_capabilities.iter().map(|s| s.to_string()).collect(),
            require_expiry: max_ttl_secs.is_some(),
            max_ttl_secs,
            deny_external_static: false,
            max_external_uses: None,
            description: String::new(),
            updated_at: String::new(),
            updated_by: String::new(),
        };
        evaluate(&[rule], &["secret/data/team/db".into()], None)
    }

    /// T611: `share-external` and `read` are both needed; neither alone,
    /// nor `share`, nor ownership (which this decision never consults).
    #[test]
    fn an_external_share_needs_share_external_and_read() {
        assert!(decide_share_external(&external(false, true, true), &open()).is_ok());
        for (share_external, read) in [(true, false), (false, true), (false, false)] {
            let err = decide_share_external(&external(false, share_external, read), &open()).unwrap_err();
            assert!(matches!(err, RvError::ErrResponseStatus(403, _)), "{share_external} {read}: {err:?}");
        }
        assert!(decide_share_external(&external(true, false, false), &open()).is_ok(), "root passes the ACL");
    }

    /// T611: a lock or a `deny` rule refuses an external share, root included.
    #[test]
    fn a_lock_or_a_deny_rule_refuses_an_external_share_root_included() {
        for verdict in [denied(), locked()] {
            for authority in [external(true, false, false), external(false, true, true)] {
                let err = decide_share_external(&authority, &verdict).unwrap_err();
                assert!(matches!(err, RvError::ErrResponseStatus(403, _)), "{err:?}");
            }
        }
    }

    /// T611: a `restrict` rule naming grantees, or capping below `read`,
    /// refuses an outsider; a lifetime cap is handed to the engine.
    #[test]
    fn restrict_rules_bound_an_external_share() {
        let grantees = restrict(&["group_user:sre"], &[], None);
        assert!(decide_share_external(&external(true, false, false), &grantees).is_err());
        let list_only = restrict(&[], &["list"], None);
        assert!(decide_share_external(&external(false, true, true), &list_only).is_err());
        let with_read = restrict(&[], &["read", "list"], None);
        assert_eq!(decide_share_external(&external(false, true, true), &with_read).unwrap().max_ttl_secs, None);
        let ttl = restrict(&[], &[], Some(7200));
        let limits = decide_share_external(&external(false, true, true), &ttl).unwrap();
        assert_eq!(limits.max_ttl_secs, Some(7200));
    }

    /// The owner keeps every right while no lock or rule applies.
    #[test]
    fn the_owner_manages_and_grants_as_before() {
        for action in [Manage, Grant] {
            let d = decide_share(action, KvSecret, false, true, &authority(false), &open());
            assert_eq!(d.unwrap(), ShareDecision::Unrestricted, "{action:?}");
        }
    }

    /// A `deny` sharing rule and a lock refuse every grant, root's, an
    /// administrator's, the owner's and a `share` holder's, with an explicit
    /// 403 naming the cause; never listing, reading or revoking (T591).
    #[test]
    fn a_lock_or_a_deny_rule_refuses_every_grant_root_included_but_not_cleanup() {
        let root = ShareAuthority { is_root: true, acl_path: "secret/data/team/db".into(), ..Default::default() };
        for (verdict, want) in [(denied(), "sharing rule no-team"), (locked(), "locked")] {
            for (is_admin, is_owner) in [(false, true), (true, false), (true, true), (false, false)] {
                let r = decide_share(Grant, KvSecret, is_admin, is_owner, &authority(true), &verdict);
                let (code, msg) = status(&r).expect("refused");
                assert_eq!(code, 403);
                assert!(msg.contains(want) && msg.contains("secret/data/team/db"), "{msg}");
            }
            let (code, _) =
                status(&decide_share(Grant, KvSecret, false, false, &root, &verdict)).expect("root refused");
            assert_eq!(code, 403);
            assert_eq!(
                decide_share(Manage, KvSecret, false, true, &authority(false), &verdict).unwrap(),
                ShareDecision::Unrestricted
            );
            assert_eq!(
                decide_share(Manage, KvSecret, false, false, &root, &verdict).unwrap(),
                ShareDecision::Unrestricted
            );
        }
    }

    /// Root is bound by no ACL rule, as `deny` never binds root.
    #[test]
    fn root_passes_the_acl() {
        let root = ShareAuthority { is_root: true, ..Default::default() };
        for action in [Manage, Grant] {
            assert_eq!(
                decide_share(action, AssetGroup, false, false, &root, &open()).unwrap(),
                ShareDecision::Unrestricted
            );
        }
    }

    /// A non-owner needs `share`; with it, the grant is limited to what it holds.
    #[test]
    fn a_non_owner_needs_share_and_is_bounded_by_it() {
        let r = decide_share(Grant, KvSecret, false, false, &authority(false), &open());
        let (code, msg) = status(&r).expect("refused");
        assert_eq!(code, 403);
        assert!(msg.contains("`share`") && msg.contains("secret/data/team/db"), "{msg}");
        for action in [Manage, Grant] {
            let d = decide_share(action, Resource, false, false, &authority(true), &open()).unwrap();
            let want = ShareDecision::Delegated { held: vec!["read".into()], acl_path: "secret/data/team/db".into() };
            assert_eq!(d, want, "{action:?}");
        }
    }

    #[test]
    fn share_never_delegates_an_asset_group_grant() {
        let r = decide_share(Grant, AssetGroup, false, false, &authority(true), &open());
        assert_eq!(status(&r).map(|(c, _)| c), Some(403));
        assert!(decide_share(Manage, AssetGroup, false, false, &authority(true), &open()).is_ok());
        assert!(decide_share(Grant, AssetGroup, false, true, &authority(false), &open()).is_ok(), "owner");
    }

    #[test]
    fn a_delegated_grant_names_only_what_its_grantor_holds() {
        let held: Vec<String> = vec!["read".into(), "list".into()];
        assert!(check_delegated_grant(&["read".into()], &held, "p").is_ok());
        assert!(check_delegated_grant(&[], &held, "p").is_ok());
        let err = check_delegated_grant(&["read".into(), "update".into(), "delete".into()], &held, "p").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("update, delete") && !msg.contains("read,"), "{msg}");
    }

    #[test]
    fn delegable_capabilities_follow_where_each_is_enforced() {
        let bits = |caps: &[Capability]| caps.iter().fold(0, |acc, c| acc | c.to_bits());
        use Capability::*;
        // KV and file: the target's own path decides; no SQL.
        let kv = delegable_names(bits(&[Read, List, Share, SqlSelect]), None, None);
        assert_eq!(kv, ["read", "list"]);
        // Resource: plain capabilities need the record and the credentials.
        let record = bits(&[Read, Update, Share]);
        let creds = bits(&[Read, Connect]);
        let sql = bits(&[SqlSelect]);
        assert_eq!(delegable_names(record, Some(creds), Some(sql)), ["read", "connect", "sql_select"]);
        // A deny reduces a bitmap to exactly `deny`: nothing is delegable.
        assert!(delegable_names(Deny.to_bits(), Some(Deny.to_bits()), Some(Deny.to_bits())).is_empty());
    }

    #[test]
    fn named_targets_map_to_their_policy_paths() {
        let r = named_share_paths(Resource, "dti/esi/db1", Some("dti/esi")).unwrap();
        assert_eq!(r.primary, "dti/esi/resources/resources/db1");
        assert_eq!(r.credentials.as_deref(), Some("dti/esi/resources/secrets/db1/"));
        assert_eq!(r.forms, ["dti/esi/resources/resources/db1", "dti/esi/resources/secrets/db1/"]);
        let f = named_share_paths(ShareTargetKind::File, "abc-123", None).unwrap();
        assert_eq!((f.primary.as_str(), f.credentials), ("files/files/abc-123", None));
        let g = named_share_paths(AssetGroup, "ops/prod", Some("ops")).unwrap();
        assert_eq!(g.primary, "ops/resource-group/groups/prod");
        // Another namespace's key is refused, never read as this one's.
        assert!(named_share_paths(Resource, "other/db1", Some("dti")).is_err());
        assert!(named_share_paths(KvSecret, "secret/x", None).is_err());
    }
}

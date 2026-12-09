//! Who may create and manage the shares of a target (T588,
//! features/per-user-scoping.md §5, "Delegated and refused sharing").
//!
//! `share` lets a caller manage the shares of targets it does not own, under
//! the paths its policies grant it on. `unsharable` refuses every new or
//! changed share on the targets under its paths, the owner's included. Both
//! are probe-only capabilities read off the caller's own ACL, as `deny` is.

use std::str::FromStr;

use super::{
    acl::ACL,
    kv_target,
    policy::Capability,
    policy_store::{resolve_asset_groups, resolve_asset_owner, resolve_target_shared_caps},
    PolicyStore,
};
use crate::{
    bv_error_response_status,
    errors::RvError,
    kernel_api::policy::SqlCapability,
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
    /// The caller's ACL is the root ACL. It carries no rule, so nothing binds it.
    pub is_root: bool,
    /// A rule carrying `unsharable` applies to one of the target's policy paths.
    pub unsharable: bool,
    /// `share` holds on the target's policy path, and no `unsharable` or `deny` applies.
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

/// Decide `action` on one target. Root passes; `unsharable` refuses a grant
/// from anyone else, owner and administrator included; administrators and
/// owners pass; a `share` holder passes with what it holds. A share holder
/// never grants on an asset group: that share reaches every present and
/// future member, which a capability check on the group cannot bound.
pub fn decide_share(
    action: ShareAction,
    kind: ShareTargetKind,
    is_admin: bool,
    is_owner: bool,
    authority: &ShareAuthority,
) -> Result<ShareDecision, RvError> {
    if authority.is_root {
        return Ok(ShareDecision::Unrestricted);
    }
    if action == ShareAction::Grant && authority.unsharable {
        return Err(bv_error_response_status!(
            403,
            "sharing is refused on this target: a policy rule carrying `unsharable` applies to {} (existing shares \
             stay in effect and may still be listed and revoked)",
            authority.acl_path
        ));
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
    /// Every path that names the target; `unsharable` and `deny` are read on each.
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
        let restrict = acl.allow_operation(&probe, true)?.capabilities_bitmap | acl.unsharable_bit(&probe);
        probe.share_capability_override = Some(Capability::Share.to_string());
        let grant = acl.allow_operation(&probe, true)?.capabilities_bitmap | acl.unsharable_bit(&probe);
        Ok((restrict, grant))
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
            out.unsharable |= restrict & Capability::Unsharable.to_bits() != 0;
            denied |= restrict & Capability::Deny.to_bits() != 0;
            if *form == paths.primary {
                primary_grant = grant;
            }
        }
        out.share = !out.unsharable && !denied && bv_policy_core::share_granted(primary_grant);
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

    /// Does `share` hold for `req`'s caller on `path`, with no `unsharable` or
    /// `deny` applying? For `sys/capabilities-self`, whose LIST probe skips
    /// the gates a `scopes = [...]` rule carries. Fails closed.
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
        let blocking = Capability::Unsharable.to_bits() | Capability::Deny.to_bits();
        match self.share_probe(&acl, req, path).await {
            Ok((restrict, grant)) => restrict & blocking == 0 && bv_policy_core::share_granted(grant),
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authority(share: bool, unsharable: bool) -> ShareAuthority {
        ShareAuthority {
            share,
            unsharable,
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

    use ShareAction::{Grant, Manage};
    use ShareTargetKind::{AssetGroup, KvSecret, Resource};

    /// The owner keeps every right while no `unsharable` applies.
    #[test]
    fn the_owner_manages_and_grants_as_before() {
        for action in [Manage, Grant] {
            let d = decide_share(action, KvSecret, false, true, &authority(false, false));
            assert_eq!(d.unwrap(), ShareDecision::Unrestricted, "{action:?}");
        }
    }

    /// `unsharable` refuses the owner's and an administrator's grant, with an
    /// explicit 403 naming the path, but not listing or revoking.
    #[test]
    fn unsharable_refuses_every_grant_but_not_cleanup() {
        for (is_admin, is_owner) in [(false, true), (true, false), (true, true), (false, false)] {
            let r = decide_share(Grant, KvSecret, is_admin, is_owner, &authority(true, true));
            let (code, msg) = status(&r).expect("refused");
            assert_eq!(code, 403);
            assert!(msg.contains("unsharable") && msg.contains("secret/data/team/db"), "{msg}");
        }
        let d = decide_share(Manage, KvSecret, false, true, &authority(false, true));
        assert_eq!(d.unwrap(), ShareDecision::Unrestricted, "the owner may still list and revoke");
        // A `share` holder's grant is void under `unsharable`: `share` is
        // never set beside it, so it is refused as any non-owner.
        let r = decide_share(Manage, KvSecret, false, false, &authority(false, true));
        assert_eq!(status(&r).map(|(c, _)| c), Some(403));
    }

    /// Root is bound by nothing, as `deny` never binds root.
    #[test]
    fn root_is_never_refused() {
        let root = ShareAuthority { is_root: true, unsharable: true, ..Default::default() };
        for action in [Manage, Grant] {
            assert_eq!(decide_share(action, AssetGroup, false, false, &root).unwrap(), ShareDecision::Unrestricted);
        }
    }

    /// A non-owner needs `share`; with it, the grant is limited to what it holds.
    #[test]
    fn a_non_owner_needs_share_and_is_bounded_by_it() {
        let r = decide_share(Grant, KvSecret, false, false, &authority(false, false));
        let (code, msg) = status(&r).expect("refused");
        assert_eq!(code, 403);
        assert!(msg.contains("`share`") && msg.contains("secret/data/team/db"), "{msg}");
        for action in [Manage, Grant] {
            let d = decide_share(action, Resource, false, false, &authority(true, false)).unwrap();
            let want = ShareDecision::Delegated { held: vec!["read".into()], acl_path: "secret/data/team/db".into() };
            assert_eq!(d, want, "{action:?}");
        }
    }

    #[test]
    fn share_never_delegates_an_asset_group_grant() {
        let r = decide_share(Grant, AssetGroup, false, false, &authority(true, false));
        assert_eq!(status(&r).map(|(c, _)| c), Some(403));
        assert!(decide_share(Manage, AssetGroup, false, false, &authority(true, false)).is_ok());
        assert!(decide_share(Grant, AssetGroup, false, true, &authority(false, false)).is_ok(), "owner");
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

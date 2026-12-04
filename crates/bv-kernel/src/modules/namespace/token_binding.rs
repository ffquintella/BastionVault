//! Namespace token binding (Phase 2).
//!
//! Every token records the namespace it was issued in and whether it is
//! *child-visible*. The binding is carried in the token's metadata map (which
//! flows into `Auth.metadata` on lookup), so no token storage-format change is
//! needed and pre-existing tokens deserialize as root-bound, non-child-visible
//! — the safe default.
//!
//! ## Usage rules (enforced by [`token_may_operate`])
//!
//! A token bound to namespace `T` may be used:
//! - in `T` itself — always;
//! - in a **descendant** of `T` — only if `child_visible == true` (lets a
//!   parent admin operate inside a child without a separate login);
//! - in a **parent**, **sibling**, or unrelated namespace — never.
//!
//! `child_visible` is opt-in at create time and immutable.

use std::collections::HashMap;

use crate::errors::RvError;

/// Token metadata keys carrying a token's namespace binding: the issuing
/// namespace path (canonical, no trailing slash; `""` = root; absent ⇒ root),
/// its UUID (informational — enforcement keys off the path so descendant
/// checks are cheap), and the child-visible flag.
///
/// Re-exported from `kernel_api::namespace`, where they moved so `src/audit`
/// can read a token's namespace without reaching into `crate::modules` for one
/// constant — a cross-layer wart the decomposition roadmap tracked separately.
pub use crate::kernel_api::namespace::{CHILD_VISIBLE_META, NS_ID_META, NS_PATH_META};

/// True if `descendant` is a strict descendant of `ancestor` in the namespace
/// tree. The root (`""`) is an ancestor of every non-root namespace.
pub fn is_descendant(descendant: &str, ancestor: &str) -> bool {
    if descendant == ancestor {
        return false;
    }
    if ancestor.is_empty() {
        return !descendant.is_empty();
    }
    descendant.starts_with(&format!("{ancestor}/"))
}

/// Core token-binding decision. `token_ns_path` is the namespace the token was
/// issued in; `request_ns_path` is the namespace the request targets.
pub fn token_may_operate(token_ns_path: &str, child_visible: bool, request_ns_path: &str) -> bool {
    if token_ns_path == request_ns_path {
        return true; // same namespace — always allowed
    }
    // Child namespace, only with the opt-in flag.
    child_visible && is_descendant(request_ns_path, token_ns_path)
}

/// Decide whether an already-authenticated `auth` may operate in the namespace
/// `request_ns_path`. Encapsulates the two exemptions the request-time enforcer
/// applies so other call sites (e.g. `sys/capabilities-self`, which is a `sys/`
/// path and therefore skipped by [`enforce_request_token_binding`]) reach the
/// exact same verdict instead of re-deriving it:
/// - a `root`-policy token operates in every namespace;
/// - otherwise the token's stored binding governs via [`token_may_operate`].
pub fn token_operable(auth: &crate::logical::Auth, request_ns_path: &str) -> bool {
    if auth.policies.iter().any(|p| p == "root") {
        return true;
    }
    let (token_ns_path, child_visible) = binding_from_metadata(&auth.metadata);
    token_may_operate(&token_ns_path, child_visible, request_ns_path)
}

/// Metadata key holding the auth mount a token was minted by (`"userpass/"`,
/// `"approle/"`, …). Stamped by every login backend; mirrored here so the
/// request-time assignment lookup keys off the exact same `(mount, name)` the
/// login handed to [`super::ns_assignment::enforce_login_assignment`].
pub const MOUNT_PATH_META: &str = "mount_path";

/// The mount FerroGate stamps under [`MOUNT_PATH_META`] on every session it
/// mints. Its namespace assignments are keyed by *machine*, not by user.
pub const FERROGATE_MOUNT: &str = "ferrogate/";

/// Token metadata key naming the machine of a machine-only FerroGate session
/// (the 64-hex id of its SPIFFE id). Reserved in
/// `bv_logical::RESERVED_TOKEN_META_KEYS`, so it cannot be forged through
/// `auth/token/create` or an IdP claim mapping. AppRole stamps the same key on
/// machine-bound logins, so it is read only under [`FERROGATE_MOUNT`].
pub const MACHINE_ID_META: &str = "machine_id";

/// The two principals of a combined FerroGate session (T575): reserved like
/// [`MACHINE_ID_META`] and read only by [`combined_assignment_principals`].
pub use crate::logical::{COMBINED_MACHINE_ID_META, COMBINED_USER_MOUNT_META};

/// Recover the `(mount, principal_name)` an assignment record is keyed by from a
/// token's metadata. `userpass`/FIDO2 stamp the principal under `username`;
/// `approle` stamps it under `role_name`; both stamp the mount under
/// [`MOUNT_PATH_META`]. `None` when the token lacks these keys (a legacy or
/// non-principal token, or a combined FerroGate session, which has two — see
/// [`combined_assignment_principals`]): the caller keeps the strict verdict.
/// Public so the GUI host's `session_principal` gives the same answer.
pub fn assignment_principal(meta: &HashMap<String, String>) -> Option<(String, String)> {
    let mount = meta.get(MOUNT_PATH_META)?.clone();
    if mount == FERROGATE_MOUNT {
        return ferrogate_assignment_principal(meta).map(|machine| (mount, machine));
    }
    let name = meta.get("username").or_else(|| meta.get("role_name"))?.clone();
    Some((mount, name))
}

/// A FerroGate session's single principal: its machine, named only by a
/// machine-only session. A combined session carries `username` and has none
/// here, since widening it by either principal alone could take it where the
/// other may not go. `username` is never read here, so a user named like a
/// machine id cannot match that machine's record.
fn ferrogate_assignment_principal(meta: &HashMap<String, String>) -> Option<String> {
    if meta.contains_key("username") {
        return None;
    }
    meta.get(MACHINE_ID_META).filter(|id| !id.is_empty()).cloned()
}

/// The two `(mount, name)` assignment keys of a combined FerroGate session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CombinedPrincipals {
    /// The user, keyed as the user's own session was: `("userpass/", "felipe")`.
    pub user: (String, String),
    /// The machine: `("ferrogate/", <machine id>)`.
    pub machine: (String, String),
}

/// The principals whose assignments must **both** cover a namespace for a
/// combined FerroGate session to operate there by assignment (T575). `None`
/// (strict verdict) unless the token is `ferrogate/` with a `username` and
/// both combined keys; pre-T575 combined tokens lack them and stay strict until
/// the next login (nothing to migrate: the keys come only from a fresh login).
/// A user mount of `ferrogate/` is refused, so the user half never reads the
/// machines' key space, and `machine_id` is never read here.
pub fn combined_assignment_principals(meta: &HashMap<String, String>) -> Option<CombinedPrincipals> {
    if meta.get(MOUNT_PATH_META).map(String::as_str) != Some(FERROGATE_MOUNT) {
        return None;
    }
    let username = meta.get(crate::logical::USERNAME_META).filter(|u| !u.is_empty())?;
    let user_mount = meta.get(COMBINED_USER_MOUNT_META).filter(|m| !m.is_empty() && m.as_str() != FERROGATE_MOUNT)?;
    let machine_id = meta.get(COMBINED_MACHINE_ID_META).filter(|id| !id.is_empty())?;
    Some(CombinedPrincipals {
        user: (user_mount.clone(), username.clone()),
        machine: (FERROGATE_MOUNT.to_string(), machine_id.clone()),
    })
}

/// Whether `(mount, name)`'s record covers `request_ns_path`. No record is
/// `false`: "no record ⇒ unrestricted" applies to login only, never here.
#[maybe_async::maybe_async]
async fn assignment_covers(
    store: &super::ns_assignment::NsAssignmentStore,
    mount: &str,
    name: &str,
    request_ns_path: &str,
) -> Result<bool, crate::errors::RvError> {
    match store.get(mount, name).await? {
        Some(assignment) => Ok(super::ns_assignment::namespace_allowed(&assignment.namespaces, request_ns_path)),
        None => Ok(false),
    }
}

/// Request-time operability verdict that also honors the principal's
/// operator-authored **namespace assignment**.
///
/// The pure [`token_operable`] verdict (root bypass, same-namespace, or a
/// child-visible token reaching a descendant) is evaluated first — it needs no
/// storage, so the common case stays a cheap in-memory check. Only when that
/// denies do we consult the principal's assignment record: an admin
/// **explicitly assigned** a namespace (or an ancestor of it) may operate there
/// from any session, so the assignment governs *authorization*, not merely
/// where the credential may authenticate.
///
/// This widens access **only on an explicit record**. The login-time
/// "no record ⇒ unrestricted" convenience is deliberately NOT applied here: a
/// token with no assignment keeps the strict binding verdict, so an absent
/// record can never promote a bound token into a cross-tenant superuser. The
/// lookup is **live** (not a login-time snapshot), so granting or revoking an
/// assignment takes effect on the next request without re-minting the token,
/// and it **fails closed** on any store error.
///
/// A store error is logged, never silent: it denies the request exactly like a
/// missing assignment would, but it is not one. Callers that *report* the
/// verdict to a client (`sys/capabilities-self`, `sys/namespaces-self`) must
/// use [`token_operable_checked`] instead, so a storage outage surfaces as an
/// error rather than as a claim that the principal has no assignment.
#[maybe_async::maybe_async]
pub async fn token_operable_resolved(
    core: &crate::core::Core,
    auth: &crate::logical::Auth,
    request_ns_path: &str,
) -> bool {
    match token_operable_checked(core, auth, request_ns_path).await {
        Ok(operable) => operable,
        Err(e) => {
            log::warn!(
                target: "security",
                "namespace operability for {request_ns_path:?} denied: the namespace \
                 assignment could not be read ({e}); failing closed"
            );
            false
        }
    }
}

/// [`token_operable_resolved`], with the assignment-store error propagated
/// instead of folded into `false`.
///
/// `Ok(false)` means the token's binding does not cover `request_ns_path` and
/// no assignment record grants it. `Err` means the record could not be read
/// (e.g. the storage cluster timed out), so the answer is unknown. A combined
/// FerroGate session needs the user's and the machine's records to cover it,
/// each by the single-principal rule, so it is never wider than either alone.
#[maybe_async::maybe_async]
pub async fn token_operable_checked(
    core: &crate::core::Core,
    auth: &crate::logical::Auth,
    request_ns_path: &str,
) -> Result<bool, crate::errors::RvError> {
    if token_operable(auth, request_ns_path) {
        return Ok(true);
    }
    if let Some((mount, name)) = assignment_principal(&auth.metadata) {
        let store = super::ns_assignment::NsAssignmentStore::new(core)?;
        return assignment_covers(&store, &mount, &name, request_ns_path).await;
    }
    if let Some(combined) = combined_assignment_principals(&auth.metadata) {
        let store = super::ns_assignment::NsAssignmentStore::new(core)?;
        let (user_mount, user_name) = &combined.user;
        if !assignment_covers(&store, user_mount, user_name, request_ns_path).await? {
            return Ok(false);
        }
        let (machine_mount, machine_id) = &combined.machine;
        return assignment_covers(&store, machine_mount, machine_id, request_ns_path).await;
    }
    // No principal an assignment could be keyed on: strict binding verdict.
    Ok(false)
}

/// Extract `(namespace_path, child_visible)` from a token/auth metadata map.
/// Defaults to root + not-child-visible when the keys are absent (legacy
/// tokens), which preserves pre-namespace behaviour.
pub fn binding_from_metadata(meta: &HashMap<String, String>) -> (String, bool) {
    let ns_path = meta.get(NS_PATH_META).cloned().unwrap_or_default();
    let child_visible = meta.get(CHILD_VISIBLE_META).map(|v| v == "true").unwrap_or(false);
    (ns_path, child_visible)
}

/// The namespace `auth`'s policy names resolve in, as `(path, id)`: also the
/// one its `{{namespace.path|id}}` templates and implicit tenant policies
/// follow. An MCP token narrowed to another namespace carries its issuing
/// session's (`McpBinding::policy_namespace`, T470); every other token uses
/// its own binding, exactly as before. A recorded path that is not canonical
/// is refused, never read as another namespace.
pub fn acl_namespace(auth: &crate::logical::Auth) -> Result<(String, String), RvError> {
    if let Some(recorded) = auth.mcp_binding.as_ref().and_then(|b| b.policy_namespace.as_ref()) {
        if crate::kernel_api::namespace::normalize_path(&recorded.path).ok().as_deref() != Some(recorded.path.as_str())
        {
            return Err(crate::bv_error_response_status!(
                403,
                "mcp_namespace_unavailable: the MCP token's policy namespace is malformed; no ACL is built for it"
            ));
        }
        return Ok((recorded.path.clone(), recorded.id.clone()));
    }
    let (path, _) = binding_from_metadata(&auth.metadata);
    let id = auth.metadata.get(NS_ID_META).cloned().unwrap_or_default();
    Ok((path, id))
}

/// Stamp a namespace binding into a token metadata map at create time.
pub fn stamp_binding(meta: &mut HashMap<String, String>, ns_path: &str, ns_uuid: &str, child_visible: bool) {
    meta.insert(NS_PATH_META.to_string(), ns_path.to_string());
    meta.insert(NS_ID_META.to_string(), ns_uuid.to_string());
    meta.insert(CHILD_VISIBLE_META.to_string(), child_visible.to_string());
}

/// Resolve the namespace an auth-backend login targets, from the request's
/// `X-BastionVault-Namespace` header. Returns `(path, uuid)` — root is
/// `("", "")`. Fails closed: a header naming a namespace that does not exist
/// (or set while namespaces are unavailable) is a hard error, so a login can
/// never silently fall back to root when the caller asked for a tenant.
///
/// Used by auth backends to bind the issued token to the login namespace and to
/// scope entity/group resolution. Login paths are not namespace-rewritten, so
/// the header is read directly here.
#[maybe_async::maybe_async]
pub async fn resolve_login_namespace(
    core: &crate::core::Core,
    req: &crate::logical::Request,
) -> Result<(String, String), crate::errors::RvError> {
    use super::router::namespace_header_from_map;

    let raw = namespace_header_from_map(req.headers.as_ref()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let Some(raw) = raw else {
        return Ok((String::new(), String::new()));
    };

    resolve_namespace_by_path(core, &raw).await
}

/// Resolve a namespace path to its canonical `(path, uuid)`. Fails closed: an
/// unknown path (or an unavailable namespace module/store) is a hard error, so no
/// caller can silently fall back to root after asking for a tenant.
#[maybe_async::maybe_async]
async fn resolve_namespace_by_path(
    core: &crate::core::Core,
    raw: &str,
) -> Result<(String, String), crate::errors::RvError> {
    use super::{NamespaceModule, NAMESPACE_MODULE_NAME};

    let module = core
        .module_manager()
        .get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME)
        .ok_or_else(|| crate::bv_error_string!("namespace header set but the namespace module is unavailable"))?;
    let store = module.store().ok_or_else(|| crate::bv_error_string!("namespace store not initialized"))?;
    let ns = store.get_by_path(raw).await?.ok_or_else(|| {
        let p = super::store::normalize_path(raw).unwrap_or_else(|_| raw.to_string());
        crate::bv_error_response_status!(404, &format!("no such namespace: {p:?}"))
    })?;
    Ok((ns.path, ns.uuid))
}

/// [`resolve_login_namespace`], plus the principal's *default* namespace when the
/// client named none.
///
/// A login request that carries no `X-BastionVault-Namespace` header is asking
/// for the deployment default, not for root specifically. For a principal whose
/// namespace assignment excludes root, binding that login to root only to deny it
/// a moment later in
/// [`enforce_login_assignment`](super::ns_assignment::enforce_login_assignment)
/// leaves the credential unable to authenticate at all through a client that has
/// no namespace picker (the GUI login page, the CLI without `-namespace`). So the
/// login instead binds to the principal's first assigned namespace.
///
/// This cannot widen access: the chosen path always comes from the principal's
/// own assignment, so the subsequent `enforce_login_assignment` still holds. An
/// **explicitly** named namespace is never rewritten — it resolves exactly as
/// [`resolve_login_namespace`] does and fails closed when the assignment
/// excludes it.
#[maybe_async::maybe_async]
pub async fn resolve_login_namespace_for_principal(
    core: &crate::core::Core,
    req: &crate::logical::Request,
    mount: &str,
    name: &str,
) -> Result<(String, String), crate::errors::RvError> {
    use super::router::namespace_header_from_map;

    let explicit =
        namespace_header_from_map(req.headers.as_ref()).map(|s| s.trim().to_string()).is_some_and(|s| !s.is_empty());
    if explicit {
        return resolve_login_namespace(core, req).await;
    }

    match super::ns_assignment::default_login_namespace_for(core, mount, name).await? {
        Some(path) => {
            let resolved = resolve_namespace_by_path(core, &path).await?;
            log::info!(
                target: "security",
                "login for '{mount}{name}' defaulted to assigned namespace {:?} \
                 (no namespace requested; root is not assigned)",
                resolved.0
            );
            Ok(resolved)
        }
        None => Ok((String::new(), String::new())),
    }
}

/// Enforce token namespace binding for a routed request. Called after the
/// pre-route auth phase (so `req.auth` is populated) and before dispatch. A
/// request whose token may not operate in the target namespace is rejected
/// with `permission_denied` before any backend sees it.
///
/// `sys/` and `auth/` paths are root-scoped in the current phase and skipped.
/// Legacy/root-bound tokens operating at root are always allowed, so this is a
/// no-op for non-multi-tenant deployments.
#[maybe_async::maybe_async]
pub async fn enforce_request_token_binding(
    core: &crate::core::Core,
    req: &crate::logical::Request,
) -> Result<(), crate::errors::RvError> {
    use super::{NamespaceModule, NAMESPACE_MODULE_NAME};

    // Header-scoped paths carry no namespace prefix by design, so resolving a
    // target namespace from the path below would always answer "root" and refuse
    // every namespace-bound token — on paths whose own handlers do the
    // per-namespace scoping. Exempt exactly the set the router leaves
    // un-rewritten; the two must not drift apart (see `is_header_scoped_path`).
    if super::router::is_header_scoped_path(&req.path) {
        return Ok(());
    }
    let Some(auth) = req.auth.as_ref() else {
        return Ok(());
    };
    // Root is superuser and operates in every namespace.
    if auth.policies.iter().any(|p| p == "root") {
        return Ok(());
    }

    let Some(module) = core.module_manager().get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME) else {
        return Ok(());
    };
    let Some(store) = module.store() else {
        return Ok(());
    };

    // The request path has already been normalised to its namespaced form by
    // `router::rewrite_request_for_namespace`, so resolve the target namespace
    // directly from it.
    let resolved = store.resolve_request(None, &req.path).await?;
    if token_operable_resolved(core, auth, &resolved.namespace.path).await {
        Ok(())
    } else {
        Err(crate::errors::RvError::ErrPermissionDenied)
    }
}

/// The `child_visible` value a token minted at login in `ns_path` should carry:
/// the login namespace's stored `child_visible_default` flag. Fails safe to
/// `false` when the namespace module/store is unavailable or the record can't
/// be read, so a lookup hiccup never silently *widens* a token's reach. Handles
/// the root namespace (`""`) transparently — it has a stored record too (minted
/// by `NamespaceStore::ensure_root`).
#[maybe_async::maybe_async]
pub async fn login_child_visible(core: &crate::core::Core, ns_path: &str) -> bool {
    use super::{NamespaceModule, NAMESPACE_MODULE_NAME};

    let Some(module) = core.module_manager().get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME) else {
        return false;
    };
    let Some(store) = module.store() else {
        return false;
    };
    store.get_by_path(ns_path).await.ok().flatten().map(|ns| ns.child_visible_default).unwrap_or(false)
}

/// Which principal(s) a token's namespace assignment is looked up under. The
/// store-backed widening is exercised in `src/engine_tests/kernel_token_binding.rs`
/// (it needs a whole vault); these pin the keys themselves.
#[cfg(test)]
mod tests {
    use super::*;

    const MACHINE: &str = "4f2a0c1e9b7d3a5f6e8c0b2d4a6f8e1c3b5d7f9a0c2e4b6d8f1a3c5e7b9d0f2a";

    fn meta(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn principal(mount: &str, name: &str) -> Option<(String, String)> {
        Some((mount.to_string(), name.to_string()))
    }

    #[test]
    fn user_and_approle_principals_are_unchanged() {
        let user = meta(&[(MOUNT_PATH_META, "userpass/"), ("username", "felipe")]);
        assert_eq!(assignment_principal(&user), principal("userpass/", "felipe"));
        let role = meta(&[(MOUNT_PATH_META, "approle/"), ("role_name", "ci-deploy")]);
        assert_eq!(assignment_principal(&role), principal("approle/", "ci-deploy"));
        // A machine-bound AppRole login also stamps `machine_id`; the role stays
        // the principal there.
        let bound_role = meta(&[(MOUNT_PATH_META, "approle/"), ("role_name", "ci-deploy"), (MACHINE_ID_META, MACHINE)]);
        assert_eq!(assignment_principal(&bound_role), principal("approle/", "ci-deploy"));
    }

    #[test]
    fn a_machine_only_ferrogate_session_is_keyed_by_its_machine() {
        let machine =
            meta(&[(MOUNT_PATH_META, FERROGATE_MOUNT), ("spiffe_id", "spiffe://t/host/a"), (MACHINE_ID_META, MACHINE)]);
        assert_eq!(assignment_principal(&machine), principal(FERROGATE_MOUNT, MACHINE));
    }

    /// A combined session as FerroGate's login stamps it since T575.
    fn combined(username: &str, user_mount: &str, machine: &str) -> HashMap<String, String> {
        meta(&[
            (MOUNT_PATH_META, FERROGATE_MOUNT),
            ("spiffe_id", "spiffe://t/host/a"),
            ("username", username),
            (COMBINED_USER_MOUNT_META, user_mount),
            (COMBINED_MACHINE_ID_META, machine),
        ])
    }

    fn both(user: (&str, &str), machine: &str) -> Option<CombinedPrincipals> {
        Some(CombinedPrincipals {
            user: (user.0.to_string(), user.1.to_string()),
            machine: (FERROGATE_MOUNT.to_string(), machine.to_string()),
        })
    }

    #[test]
    fn a_combined_ferrogate_session_has_no_single_assignment_principal() {
        // Neither principal alone may widen it, so no single key exists.
        assert_eq!(assignment_principal(&combined("felipe", "userpass/", MACHINE)), None);
        // Not even with the machine-only key present: the user's presence wins.
        let with_machine_id =
            meta(&[(MOUNT_PATH_META, FERROGATE_MOUNT), ("username", "felipe"), (MACHINE_ID_META, MACHINE)]);
        assert_eq!(assignment_principal(&with_machine_id), None);
    }

    #[test]
    fn a_combined_ferrogate_session_is_keyed_by_the_user_and_the_machine() {
        let felipe = combined("felipe", "userpass/", MACHINE);
        assert_eq!(combined_assignment_principals(&felipe), both(("userpass/", "felipe"), MACHINE));
        // The user mount is whatever the user's session carried.
        let sso = combined("felipe@fgv.br", "oidc/", MACHINE);
        assert_eq!(combined_assignment_principals(&sso), both(("oidc/", "felipe@fgv.br"), MACHINE));
        // Machine-only, user-only and AppRole sessions are not combined.
        let machine_only = meta(&[(MOUNT_PATH_META, FERROGATE_MOUNT), (MACHINE_ID_META, MACHINE)]);
        assert_eq!(combined_assignment_principals(&machine_only), None);
        let user = meta(&[(MOUNT_PATH_META, "userpass/"), ("username", "felipe")]);
        assert_eq!(combined_assignment_principals(&user), None);
    }

    #[test]
    fn a_combined_session_without_both_keys_stays_strict() {
        // Minted before T575: the user's name and no combined keys.
        let legacy = meta(&[(MOUNT_PATH_META, FERROGATE_MOUNT), ("username", "felipe")]);
        assert_eq!(combined_assignment_principals(&legacy), None);
        // One key missing or empty, or no user name: not keyed.
        for drop in [COMBINED_USER_MOUNT_META, COMBINED_MACHINE_ID_META, "username"] {
            let mut m = combined("felipe", "userpass/", MACHINE);
            m.remove(drop);
            assert_eq!(combined_assignment_principals(&m), None, "without {drop}");
            m.insert(drop.to_string(), String::new());
            assert_eq!(combined_assignment_principals(&m), None, "with an empty {drop}");
        }
        // The machine-only key never stands in for the combined one.
        let mut m = combined("felipe", "userpass/", MACHINE);
        m.remove(COMBINED_MACHINE_ID_META);
        m.insert(MACHINE_ID_META.to_string(), MACHINE.to_string());
        assert_eq!(combined_assignment_principals(&m), None);
    }

    #[test]
    fn combined_keys_on_a_non_ferrogate_token_are_ignored() {
        let mut m = combined("felipe", "userpass/", MACHINE);
        m.insert(MOUNT_PATH_META.to_string(), "userpass/".to_string());
        assert_eq!(combined_assignment_principals(&m), None);
        assert_eq!(assignment_principal(&m), principal("userpass/", "felipe"));
    }

    #[test]
    fn the_combined_keys_are_reserved() {
        // Reserved keys are refused on `auth/token/create` and as IdP claim
        // mapping targets, so they can only come from FerroGate's login.
        for key in [COMBINED_MACHINE_ID_META, COMBINED_USER_MOUNT_META] {
            assert!(crate::logical::is_reserved_token_meta_key(key), "{key} must be reserved");
        }
        assert_ne!(COMBINED_MACHINE_ID_META, MACHINE_ID_META, "a combined session must not look machine-only");
    }

    #[test]
    fn a_user_named_like_a_machine_never_reaches_the_machine_record() {
        // A userpass user whose name equals a machine id is keyed under
        // `userpass/`, not the machine's `ferrogate/` record.
        let user = meta(&[(MOUNT_PATH_META, "userpass/"), ("username", MACHINE)]);
        assert_eq!(assignment_principal(&user), principal("userpass/", MACHINE));
        // In a combined session the user half stays under the user's mount,
        // and the machine half is the session's own machine, not the name.
        let other_machine = "0".repeat(64);
        let as_machine = combined(MACHINE, "userpass/", &other_machine);
        assert_eq!(assignment_principal(&as_machine), None);
        assert_eq!(combined_assignment_principals(&as_machine), both(("userpass/", MACHINE), &other_machine));
        // A user mount of `ferrogate/` would put the user half in the
        // machines' key space: refused.
        assert_eq!(combined_assignment_principals(&combined(MACHINE, FERROGATE_MOUNT, MACHINE)), None);
    }

    #[test]
    fn a_ferrogate_session_without_a_machine_id_is_not_keyed() {
        // Sessions minted before machine ids were stamped (and malformed ones)
        // keep the strict binding verdict.
        assert_eq!(assignment_principal(&meta(&[(MOUNT_PATH_META, FERROGATE_MOUNT)])), None);
        let empty = meta(&[(MOUNT_PATH_META, FERROGATE_MOUNT), (MACHINE_ID_META, "")]);
        assert_eq!(assignment_principal(&empty), None);
    }
}

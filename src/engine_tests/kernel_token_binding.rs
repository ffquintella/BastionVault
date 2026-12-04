//! Lifted from `crates/bv-kernel/src/modules/namespace/token_binding.rs`.
//!
//! These tests build a whole vault through `test_utils`, then look modules and
//! stores back up by type. That only works where the vault is *constructed* —
//! `bv-kernel`'s own test binary is a separate compilation of the crate from
//! the rlib `bastion_vault` links, so `get_module::<T>()` sees two different
//! `TypeId`s for the same type and every lookup returns `None`. Fifth instance
//! of "tests that could not travel", and the first caused by type identity
//! rather than by a missing dependency. See
//! roadmaps/workspace-decomposition.md § Phase 4.5.

// The parent's import list, written out. A `use super::*` glob sees a module's
// *private* `use` statements only from inside the same crate, so lifting these
// blocks out of `bv-kernel` cost them every name the parent had imported. This
// is the fourth time this decomposition has hit that (Phase 3 § "The alias
// preamble"); the fix is the same one.
#[allow(unused_imports)]
use crate::{
    core::Core,
    errors::RvError,
    kernel_api::VaultCtx,
    logical::{Operation, Request},
    storage::StorageEntry,
};
#[allow(unused_imports)]
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
#[allow(unused_imports)]
use serde_json::Value;
#[allow(unused_imports)]
use std::{collections::HashMap, sync::Arc};

use crate::modules::namespace::token_binding::*;

#[test]
fn test_is_descendant() {
    assert!(is_descendant("engineering", "")); // root is ancestor of all
    assert!(is_descendant("engineering/platform", "engineering"));
    assert!(is_descendant("a/b/c", "a"));
    assert!(!is_descendant("engineering", "engineering")); // strict
    assert!(!is_descendant("", "")); // root is not its own descendant
    assert!(!is_descendant("marketing", "engineering")); // sibling
    assert!(!is_descendant("engineering", "engineering/platform")); // parent
                                                                    // Prefix that is not a path-segment boundary must not count.
    assert!(!is_descendant("engineering-x", "engineering"));
}

#[test]
fn test_token_may_operate() {
    // Same namespace always allowed.
    assert!(token_may_operate("engineering", false, "engineering"));
    assert!(token_may_operate("", false, "")); // root token at root
                                               // Child only with child_visible.
    assert!(token_may_operate("engineering", true, "engineering/platform"));
    assert!(!token_may_operate("engineering", false, "engineering/platform"));
    // Child-visible root token can reach any child.
    assert!(token_may_operate("", true, "tenant-a"));
    assert!(!token_may_operate("", false, "tenant-a"));
    // Parent and sibling never.
    assert!(!token_may_operate("engineering/platform", true, "engineering"));
    assert!(!token_may_operate("tenant-a", true, "tenant-b"));
}

#[test]
fn test_token_operable() {
    use crate::logical::Auth;

    // A root-policy token operates in every namespace, regardless of its
    // stored binding (mirrors the request-time enforcer's exemption).
    let mut root = Auth { policies: vec!["root".into()], ..Default::default() };
    stamp_binding(&mut root.metadata, "engineering", "u1", false);
    assert!(token_operable(&root, "engineering"));
    assert!(token_operable(&root, "marketing"));
    assert!(token_operable(&root, ""));

    // A non-root token bound to `engineering`, not child-visible: itself
    // yes, descendants/siblings/root no.
    let mut eng = Auth { policies: vec!["eng-admin".into()], ..Default::default() };
    stamp_binding(&mut eng.metadata, "engineering", "u2", false);
    assert!(token_operable(&eng, "engineering"));
    assert!(!token_operable(&eng, "engineering/platform"));
    assert!(!token_operable(&eng, "marketing"));
    assert!(!token_operable(&eng, ""));

    // Same token, child-visible: descendants become operable, siblings/
    // parent still not.
    let mut engcv = Auth { policies: vec!["eng-admin".into()], ..Default::default() };
    stamp_binding(&mut engcv.metadata, "engineering", "u3", true);
    assert!(token_operable(&engcv, "engineering/platform"));
    assert!(!token_operable(&engcv, "marketing"));

    // The concrete GUI bug: a non-root token bound to root, not
    // child-visible, is denied in every child namespace.
    let mut rootbound = Auth { policies: vec!["felipe".into()], ..Default::default() };
    stamp_binding(&mut rootbound.metadata, "", "u4", false);
    assert!(token_operable(&rootbound, ""));
    assert!(!token_operable(&rootbound, "dti"));
    assert!(!token_operable(&rootbound, "dti/esi"));

    // A child-visible root-bound admin token reaches every descendant.
    let mut rootcv = Auth { policies: vec!["felipe".into()], ..Default::default() };
    stamp_binding(&mut rootcv.metadata, "", "u5", true);
    assert!(token_operable(&rootcv, "dti"));
    assert!(token_operable(&rootcv, "dti/esi"));
}

#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn test_token_operable_resolved_honors_assignment() {
    use crate::logical::Auth;
    use crate::modules::namespace::ns_assignment::NsAssignmentStore;
    use crate::modules::namespace::store::NamespaceQuotas;
    use crate::modules::namespace::{NamespaceModule, NAMESPACE_MODULE_NAME};
    use crate::test_utils::new_unseal_test_bastion_vault;

    let (_bvault, core, _root) = new_unseal_test_bastion_vault("test_token_operable_resolved").await;
    let ns_store =
        core.module_manager().get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME).and_then(|m| m.store()).unwrap();
    ns_store.create("dti", NamespaceQuotas::default(), false).await.unwrap();
    ns_store.create("dti/esi", NamespaceQuotas::default(), false).await.unwrap();

    // A root-bound, non-child-visible userpass admin — exactly felipe's
    // session. Metadata mirrors what the login backend stamps.
    let mut felipe = Auth { policies: vec!["administrator".into()], ..Default::default() };
    stamp_binding(&mut felipe.metadata, "", "root-uuid", false);
    felipe.metadata.insert(MOUNT_PATH_META.into(), "userpass/".into());
    felipe.metadata.insert("username".into(), "felipe".into());

    // No assignment record yet: binding alone governs. Root-bound ⇒ operable
    // at root itself, but NOT in any descendant (absence must never widen a
    // bound token).
    assert!(token_operable_resolved(&core, &felipe, "").await);
    assert!(!token_operable_resolved(&core, &felipe, "dti").await);
    assert!(!token_operable_resolved(&core, &felipe, "dti/esi").await);

    // Assign felipe → dti/esi. Now the descendant is operable, but a
    // non-assigned sibling/parent stays denied.
    let store = NsAssignmentStore::new(&core).unwrap();
    store.set(&ns_store, "userpass/", "felipe", vec!["dti/esi".into()]).await.unwrap().unwrap();
    assert!(token_operable_resolved(&core, &felipe, "dti/esi").await);
    assert!(token_operable_resolved(&core, &felipe, "dti/esi/sub").await);
    // `dti` is the *parent* of the assigned namespace, not covered.
    assert!(!token_operable_resolved(&core, &felipe, "dti").await);

    // A principal with no identifying metadata never widens.
    let mut anon = Auth { policies: vec!["administrator".into()], ..Default::default() };
    stamp_binding(&mut anon.metadata, "", "root-uuid", false);
    assert!(!token_operable_resolved(&core, &anon, "dti/esi").await);
}

/// Regression: an unreadable assignment store is not "no assignment".
///
/// On a degraded hiqlite cluster the assignment read timed out, the error was
/// folded into `false`, and `sys/capabilities-self` reported
/// `namespace_operable = false` — which the GUI renders as "has no
/// allowed-namespace entry covering dti/esi" for a principal whose record
/// plainly lists it. The request-time verdict still fails closed; the
/// *reported* verdict must surface the error. A sealed barrier stands in for
/// the cluster timeout: both make `NsAssignmentStore::get` return `Err`.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn test_token_operable_checked_surfaces_store_error() {
    use crate::logical::Auth;
    use crate::modules::namespace::ns_assignment::NsAssignmentStore;
    use crate::modules::namespace::store::NamespaceQuotas;
    use crate::modules::namespace::{NamespaceModule, NAMESPACE_MODULE_NAME};
    use crate::test_utils::new_unseal_test_bastion_vault;

    let (_bvault, core, _root) = new_unseal_test_bastion_vault("test_token_operable_checked_err").await;
    let ns_store =
        core.module_manager().get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME).and_then(|m| m.store()).unwrap();
    ns_store.create("dti", NamespaceQuotas::default(), false).await.unwrap();
    ns_store.create("dti/esi", NamespaceQuotas::default(), false).await.unwrap();

    let mut felipe = Auth { policies: vec!["administrator".into()], ..Default::default() };
    stamp_binding(&mut felipe.metadata, "", "root-uuid", false);
    felipe.metadata.insert(MOUNT_PATH_META.into(), "userpass/".into());
    felipe.metadata.insert("username".into(), "felipe".into());

    let store = NsAssignmentStore::new(&core).unwrap();
    store.set(&ns_store, "userpass/", "felipe", vec!["".into(), "dti".into(), "dti/esi".into()]).await.unwrap();
    assert_eq!(token_operable_checked(&core, &felipe, "dti/esi").await.unwrap(), true);

    core.barrier().seal().unwrap();

    // Binding alone still answers without storage.
    assert_eq!(token_operable_checked(&core, &felipe, "").await.unwrap(), true);
    // The assignment lookup cannot be answered: an error, not `Ok(false)`.
    assert!(
        token_operable_checked(&core, &felipe, "dti/esi").await.is_err(),
        "a storage error must not be reported as 'no assignment'"
    );
    // Enforcement keeps failing closed.
    assert!(!token_operable_resolved(&core, &felipe, "dti/esi").await);
}

/// The identifying metadata contract every auth backend owes
/// [`token_operable_resolved`]: a token widens onto an assignment only when
/// it carries both `mount_path` and a principal name. `userpass`/FIDO2 and
/// the SSO backends stamp the name under `username`, `approle` under
/// `role_name`.
///
/// This is written down here because the failure mode is silent and
/// backend-local: `oidc/`, `saml/` and the standalone `fido2/` mount used to
/// stamp neither key, so an operator could grant those principals three
/// namespaces on the Users page and watch every one of them stay read-only,
/// with nothing in the response saying why. A backend that drops the stamp
/// again reintroduces exactly that.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn test_assignment_widening_covers_every_principal_mount() {
    use crate::logical::Auth;
    use crate::modules::namespace::ns_assignment::NsAssignmentStore;
    use crate::modules::namespace::store::NamespaceQuotas;
    use crate::modules::namespace::{NamespaceModule, NAMESPACE_MODULE_NAME};
    use crate::test_utils::new_unseal_test_bastion_vault;

    let (_bvault, core, _root) = new_unseal_test_bastion_vault("test_assignment_widening_mounts").await;
    let ns_store =
        core.module_manager().get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME).and_then(|m| m.store()).unwrap();
    ns_store.create("dti", NamespaceQuotas::default(), false).await.unwrap();
    ns_store.create("dti/esi", NamespaceQuotas::default(), false).await.unwrap();
    let store = NsAssignmentStore::new(&core).unwrap();

    // A root-bound, non-child-visible token per auth mount, shaped exactly
    // as that mount's login handler stamps it.
    let bound = |mount: &str, name_key: &str, name: &str| {
        let mut auth = Auth { policies: vec!["administrator".into()], ..Default::default() };
        stamp_binding(&mut auth.metadata, "", "root-uuid", false);
        auth.metadata.insert(MOUNT_PATH_META.into(), mount.into());
        auth.metadata.insert(name_key.into(), name.into());
        auth
    };

    for (mount, name_key, name) in [
        ("userpass/", "username", "felipe"),
        ("fido2/", "username", "felipe"),
        ("oidc/", "username", "felipe@fgv.br"),
        ("saml/", "username", "felipe@fgv.br"),
        ("approle/", "role_name", "ci-deploy"),
        // A machine-only FerroGate session is keyed by its machine (T574).
        ("ferrogate/", "machine_id", "machine-1"),
    ] {
        let auth = bound(mount, name_key, name);

        // No record: the strict binding verdict stands. Absence must never
        // widen a bound token, whatever the mount.
        assert!(
            !token_operable_resolved(&core, &auth, "dti/esi").await,
            "{mount}{name} must stay bound with no assignment"
        );

        store.set(&ns_store, mount, name, vec!["dti/esi".into()]).await.unwrap().unwrap();
        assert!(
            token_operable_resolved(&core, &auth, "dti/esi").await,
            "{mount}{name} must be widened by its assignment"
        );
        assert!(
            token_operable_resolved(&core, &auth, "dti/esi/sub").await,
            "{mount}{name} must reach descendants of an assigned namespace"
        );
        assert!(
            !token_operable_resolved(&core, &auth, "dti").await,
            "{mount}{name} must not reach the assigned namespace's parent"
        );
    }

    // The regression the SSO backends used to be: the same principal, with
    // the same assignment, but no `mount_path` on the token. Nothing can key
    // the lookup, so the widening silently never happens.
    let mut unstamped = Auth { policies: vec!["administrator".into()], ..Default::default() };
    stamp_binding(&mut unstamped.metadata, "", "root-uuid", false);
    unstamped.metadata.insert("username".into(), "felipe@fgv.br".into());
    assert!(
        !token_operable_resolved(&core, &unstamped, "dti/esi").await,
        "a token without mount_path cannot be matched to an assignment"
    );
}

/// T574 regression: under `ferrogate/` assignments are keyed by machine id,
/// so a combined machine+user session is never widened by one principal alone
/// — not by a record keyed by the user's name there, and not by the machine's
/// own record, even when the user's name *is* the machine's id. A machine-only
/// session never reaches a user's record either. (A pre-T575 combined token,
/// without the combined keys, stays strict even with both records.)
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn test_ferrogate_assignment_principal_isolation() {
    use crate::logical::Auth;
    use crate::modules::namespace::ns_assignment::NsAssignmentStore;
    use crate::modules::namespace::store::NamespaceQuotas;
    use crate::modules::namespace::{NamespaceModule, NAMESPACE_MODULE_NAME};
    use crate::test_utils::new_unseal_test_bastion_vault;

    const MACHINE: &str = "4f2a0c1e9b7d3a5f6e8c0b2d4a6f8e1c3b5d7f9a0c2e4b6d8f1a3c5e7b9d0f2a";

    let (_bvault, core, _root) = new_unseal_test_bastion_vault("test_ferrogate_assignment_isolation").await;
    let ns_store =
        core.module_manager().get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME).and_then(|m| m.store()).unwrap();
    ns_store.create("dti", NamespaceQuotas::default(), false).await.unwrap();
    ns_store.create("dti/esi", NamespaceQuotas::default(), false).await.unwrap();
    let store = NsAssignmentStore::new(&core).unwrap();

    let session = |pairs: &[(&str, &str)]| {
        let mut auth = Auth { policies: vec!["administrator".into()], ..Default::default() };
        stamp_binding(&mut auth.metadata, "", "", false);
        auth.metadata.insert(MOUNT_PATH_META.into(), "ferrogate/".into());
        for (k, v) in pairs {
            auth.metadata.insert(k.to_string(), v.to_string());
        }
        auth
    };
    const OTHER_MACHINE: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    let machine_only = session(&[("spiffe_id", "spiffe://t/host/a"), ("machine_id", MACHINE)]);
    // Pre-T575 combined sessions: the user's name, no combined keys.
    let legacy_combined = session(&[("spiffe_id", "spiffe://t/host/a"), ("username", "felipe")]);
    let legacy_as_machine = session(&[("spiffe_id", "spiffe://t/host/a"), ("username", MACHINE)]);
    // A T575 combined session of a user named like MACHINE, on OTHER_MACHINE.
    let combined_as_machine = session(&[
        ("spiffe_id", "spiffe://t/host/b"),
        ("username", MACHINE),
        (COMBINED_USER_MOUNT_META, "userpass/"),
        (COMBINED_MACHINE_ID_META, OTHER_MACHINE),
    ]);

    // A legacy record keyed by a user's name under `ferrogate/` widens nothing.
    store.set(&ns_store, "ferrogate/", "felipe", vec!["dti/esi".into()]).await.unwrap().unwrap();
    store.set(&ns_store, "userpass/", "felipe", vec!["dti/esi".into()]).await.unwrap().unwrap();
    assert!(
        !token_operable_resolved(&core, &legacy_combined, "dti/esi").await,
        "a pre-T575 combined token stays strict, whatever records exist"
    );

    // The machine's record widens the machine-only session...
    store.set(&ns_store, "ferrogate/", MACHINE, vec!["dti/esi".into()]).await.unwrap().unwrap();
    assert!(token_operable_resolved(&core, &machine_only, "dti/esi").await);
    // ...but not the pre-T575 combined token, though the user's and the
    // machine's records now both cover dti/esi: it names no machine to key on.
    assert!(!token_operable_resolved(&core, &legacy_combined, "dti/esi").await, "old combined tokens stay strict");
    // ...and no combined session on the strength of its user's name.
    assert!(
        !token_operable_resolved(&core, &legacy_as_machine, "dti/esi").await,
        "a user named like the machine must not inherit its assignment"
    );
    store.set(&ns_store, "ferrogate/", OTHER_MACHINE, vec!["dti".into()]).await.unwrap().unwrap();
    assert!(
        !token_operable_resolved(&core, &combined_as_machine, "dti/esi").await,
        "the user half is read under userpass/ (no record), never as the machine named like the user"
    );

    // A user's own record is keyed under the user's mount; the machine-only
    // session never reaches it.
    store.delete("ferrogate/", MACHINE).await.unwrap();
    store.set(&ns_store, "userpass/", MACHINE, vec!["dti".into()]).await.unwrap().unwrap();
    assert!(!token_operable_resolved(&core, &machine_only, "dti").await, "a machine must not inherit a user's record");
}

/// T575: a combined FerroGate machine+user session reaches a namespace through
/// assignment only when the user's record **and** the machine's record each
/// cover it. Never wider than either alone: denied with neither, with only
/// one, and where the two records cover different namespaces.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn test_combined_session_needs_both_assignments() {
    use crate::logical::Auth;
    use crate::modules::namespace::ns_assignment::NsAssignmentStore;
    use crate::modules::namespace::store::NamespaceQuotas;
    use crate::modules::namespace::{NamespaceModule, NAMESPACE_MODULE_NAME};
    use crate::test_utils::new_unseal_test_bastion_vault;

    const MACHINE: &str = "4f2a0c1e9b7d3a5f6e8c0b2d4a6f8e1c3b5d7f9a0c2e4b6d8f1a3c5e7b9d0f2a";

    let (_bvault, core, _root) = new_unseal_test_bastion_vault("test_combined_needs_both").await;
    let ns_store =
        core.module_manager().get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME).and_then(|m| m.store()).unwrap();
    for ns in ["dti", "dti/esi", "other"] {
        ns_store.create(ns, NamespaceQuotas::default(), false).await.unwrap();
    }
    let store = NsAssignmentStore::new(&core).unwrap();

    // felipe's combined session at root, as FerroGate's login stamps it.
    let mut combined = Auth { policies: vec!["administrator".into()], ..Default::default() };
    stamp_binding(&mut combined.metadata, "", "", false);
    for (k, v) in [
        (MOUNT_PATH_META, FERROGATE_MOUNT),
        ("spiffe_id", "spiffe://t/host/a"),
        ("username", "felipe"),
        (COMBINED_USER_MOUNT_META, "userpass/"),
        (COMBINED_MACHINE_ID_META, MACHINE),
    ] {
        combined.metadata.insert(k.into(), v.into());
    }
    #[maybe_async::maybe_async]
    async fn operable(core: &Core, auth: &crate::logical::Auth, ns: &str) -> bool {
        token_operable_checked(core, auth, ns).await.expect("the assignment store is readable")
    }
    let c = &combined;

    // Its own binding is unaffected by assignments.
    assert!(operable(&core, c, "").await);
    // Neither record: strict.
    assert!(!operable(&core, c, "dti").await, "no record for either principal");
    // Only the machine: strict.
    store.set(&ns_store, "ferrogate/", MACHINE, vec!["dti".into()]).await.unwrap().unwrap();
    assert!(!operable(&core, c, "dti").await, "the machine's record alone must not widen");
    // Only the user: strict.
    store.delete("ferrogate/", MACHINE).await.unwrap();
    store.set(&ns_store, "userpass/", "felipe", vec!["dti".into()]).await.unwrap().unwrap();
    assert!(!operable(&core, c, "dti").await, "the user's record alone must not widen");
    // Both: widened, descendants included, the parent and siblings not.
    store.set(&ns_store, "ferrogate/", MACHINE, vec!["dti".into()]).await.unwrap().unwrap();
    assert!(operable(&core, c, "dti").await, "both records cover dti");
    assert!(operable(&core, c, "dti/esi").await, "both records cover dti's descendants");
    assert!(!operable(&core, c, "other").await);
    // Narrower machine: the intersection, never the user's wider reach.
    store.set(&ns_store, "ferrogate/", MACHINE, vec!["dti/esi".into()]).await.unwrap().unwrap();
    assert!(operable(&core, c, "dti/esi").await);
    assert!(!operable(&core, c, "dti").await, "the machine does not cover dti");
    // Disjoint records: nothing.
    store.set(&ns_store, "userpass/", "felipe", vec!["other".into()]).await.unwrap().unwrap();
    assert!(!operable(&core, c, "dti/esi").await, "disjoint records cover nothing together");
    assert!(!operable(&core, c, "other").await, "disjoint records cover nothing together");
    // Live: removing one record takes effect on the next check.
    store.set(&ns_store, "userpass/", "felipe", vec!["dti".into()]).await.unwrap().unwrap();
    assert!(operable(&core, c, "dti/esi").await);
    store.delete("userpass/", "felipe").await.unwrap();
    assert!(!operable(&core, c, "dti/esi").await, "removing the user's record narrows the open session");
}

/// T575: the combined-session keys can only come from FerroGate's login. A
/// caller with a grant on `auth/token/create` (root included) cannot write
/// them, so it cannot mint itself a token the two-record check would key.
#[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
async fn test_combined_session_keys_cannot_be_forged_on_token_create() {
    use crate::test_utils::new_unseal_test_bastion_vault;

    let (_bvault, core, root) = new_unseal_test_bastion_vault("test_combined_keys_forgery").await;
    for key in [COMBINED_MACHINE_ID_META, COMBINED_USER_MOUNT_META] {
        let mut req = Request::new("auth/token/create");
        req.operation = Operation::Write;
        req.client_token = root.clone();
        req.body = serde_json::json!({ "policies": ["default"], "meta": { key: "forged" } }).as_object().cloned();
        let err = core.handle_request(&mut req).await.expect_err(&format!("`meta.{key}` must be refused"));
        assert!(err.to_string().contains(key), "the refusal must name {key}: {err}");
    }
}

#[test]
fn test_metadata_roundtrip() {
    let mut m = HashMap::new();
    stamp_binding(&mut m, "engineering", "uuid-1", true);
    let (path, cv) = binding_from_metadata(&m);
    assert_eq!(path, "engineering");
    assert!(cv);
    // Legacy token (no keys) → root, not child-visible.
    let (path, cv) = binding_from_metadata(&HashMap::new());
    assert_eq!(path, "");
    assert!(!cv);
}

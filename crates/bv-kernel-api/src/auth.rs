//! Tokens and auth mounts, as an engine sees them.
//!
//! Two separate concerns, deliberately two traits:
//!
//! * [`TokenService`] answers "who does this bearer token belong to, and
//!   revoke it". Its consumers are the FerroGate machine-binding path and the
//!   sys-level audit emitter — neither of which has any business holding a
//!   `TokenStore`, which owns the salt, the token cache and the expiration
//!   manager.
//! * [`AuthMountRegistry`] is how a credential backend installs itself under
//!   `auth/<type>/`, and how a reader walks the mounts of a given type. Twelve
//!   of the fifteen `get_module::<AuthModule>` sites in the engines were the
//!   two-line `add_auth_backend` / `delete_auth_backend` pair.

use std::{collections::HashMap, sync::Arc, time::Duration};

use bv_errors::RvError;
use bv_logical::handler::AuthHandler;
use bv_storage::barrier_view::BarrierView;

use crate::ctx::LogicalBackendNewFunc;

/// Ceiling on any lease or token TTL: 30 days.
///
/// Lives here rather than in the expiration manager because auth backends
/// clamp their own configured TTLs against it — the AppRole `secret_id_ttl`
/// validator is the reason — and a backend that had to import the expiration
/// manager for one `Duration` pulled the whole lease subsystem in with it.
pub const MAX_LEASE_DURATION_SECS: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Lease/token TTL used when none is configured: 24 hours.
pub const DEFAULT_LEASE_DURATION_SECS: Duration = Duration::from_secs(24 * 60 * 60);

/// What a caller's token says about them.
///
/// The readable half of `modules::auth::token_store::TokenEntry`. The stored
/// entry also carries the parent link, use counter, TTLs and creation time —
/// lifecycle state owned by the token store, which is why it is not here.
#[derive(Debug, Clone, Default)]
pub struct TokenInfo {
    pub display_name: String,
    pub policies: Vec<String>,
    pub meta: HashMap<String, String>,
    /// Auth mount path the token was issued from, e.g. `"auth/userpass/"`.
    pub path: String,
    /// How long the token has left to live, computed at lookup. Zero when it
    /// has no TTL (root) or is already due. Read-only: it exists so a caller
    /// that replaces a token with a successor can size the successor, not so
    /// it can act on the token's lifecycle.
    pub remaining_ttl: Duration,
}

impl TokenInfo {
    /// Whether the token carries the `root` policy.
    ///
    /// Its own method because both callers got this subtly differently and one
    /// of them gates a bootstrap path.
    pub fn is_root(&self) -> bool {
        self.policies.iter().any(|p| p == "root")
    }

    /// A `meta` value, or empty.
    pub fn meta_or_empty(&self, key: &str) -> String {
        self.meta.get(key).cloned().unwrap_or_default()
    }
}

/// Token lookup and revocation.
#[maybe_async::maybe_async]
pub trait TokenService: Send + Sync {
    /// Resolve a bearer token. `Ok(None)` = not a valid token. Never returns
    /// the raw stored entry, and never logs the token.
    async fn lookup(&self, token: &str) -> Result<Option<TokenInfo>, RvError>;

    /// Revoke a token and its lease tree.
    async fn revoke(&self, token: &str) -> Result<(), RvError>;

    /// Mint the initial root token, returning its id.
    ///
    /// Called once, from `Core::init`, immediately after the first unseal.
    /// Returns only the id because that is all the caller puts in the
    /// `InitResult` — the `TokenEntry` itself stays inside the token store,
    /// which is the point: a caller that could see the entry could also
    /// forge one.
    async fn mint_root_token(&self) -> Result<String, RvError>;

    /// Replace the auth-handler chain the token store consults on `pre_route`.
    ///
    /// `Core` owns the canonical list (`Core::add_auth_handler` /
    /// `delete_auth_handler`) and pushes it here on every change. It lives on
    /// this trait rather than [`AuthMountRegistry`] because the list is the
    /// *token store's* state — the handlers are what turn a bearer token into
    /// an identity — not part of mounting a backend.
    fn set_auth_handlers(&self, handlers: Arc<Vec<Arc<dyn AuthHandler>>>);
}

/// One auth mount of a given type, as [`AuthMountRegistry::auth_mounts_of_type`]
/// lists it.
pub struct AuthMountView {
    /// The mount's path in the auth table, without `auth/` and with the
    /// trailing `/`: `userpass/`, `corp-users/`.
    pub path: String,
    /// The mount's own storage.
    pub view: BarrierView,
}

/// The principals one mount of a credential backend holds, named as their
/// entity aliases, so disabling the mount can forget those aliases (T522).
#[maybe_async::maybe_async]
pub trait AuthMountPrincipals: Send + Sync {
    /// The alias mount every mount of this type logs in as, e.g. `userpass/`.
    fn alias_mount(&self) -> String;

    /// Every principal one mount's storage (`view`) holds, by alias name.
    async fn principals(&self, view: &BarrierView) -> Result<Vec<String>, RvError>;

    /// Whether one mount's storage (`view`) holds the principal `name`.
    async fn holds(&self, view: &BarrierView, name: &str) -> Result<bool, RvError>;
}

/// Registration and inspection of `auth/` mounts.
#[maybe_async::maybe_async]
pub trait AuthMountRegistry: Send + Sync {
    /// Register a credential backend factory under an auth mount type.
    fn add_auth_backend(&self, logical_type: &str, backend: Arc<LogicalBackendNewFunc>) -> Result<(), RvError>;

    fn delete_auth_backend(&self, logical_type: &str) -> Result<(), RvError>;

    /// A barrier view over the storage of every auth mount of `logical_type`.
    ///
    /// For readers that need to sweep the principals of a credential backend
    /// they do not own — the notification service reading contact addresses
    /// off `userpass` user records is the only one today. Returns an empty
    /// vector, not an error, when no such mount exists.
    fn auth_mount_views(&self, logical_type: &str) -> Result<Vec<BarrierView>, RvError>;

    /// [`Self::auth_mount_views`] with each mount's path, for a backend that
    /// must find its sibling mounts and name them to an operator (userpass
    /// refuses a username another userpass mount holds, T500). The default
    /// is an error, so a registry that cannot list paths fails such a check
    /// closed instead of reporting no sibling.
    fn auth_mounts_of_type(&self, logical_type: &str) -> Result<Vec<AuthMountView>, RvError> {
        Err(RvError::ErrString(format!("this auth mount registry cannot list the '{logical_type}' mounts by path")))
    }

    /// Say how mounts of `logical_type` name their principals (`None`
    /// removes it), so disabling one forgets their entity aliases (T522). The
    /// default refuses, so a backend can log that its aliases outlive a disable.
    fn set_auth_mount_principals(
        &self,
        logical_type: &str,
        _principals: Option<Arc<dyn AuthMountPrincipals>>,
    ) -> Result<(), RvError> {
        Err(RvError::ErrString(format!("this auth mount registry cannot forget the '{logical_type}' principals")))
    }
}

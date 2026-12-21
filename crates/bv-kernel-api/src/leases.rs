//! Secret leases, as an engine sees them (T62, `features/dynamic-secrets.md`).
//!
//! Deliberately narrow: a mount ending early a lease **it issued**, and a
//! quota pre-check before it creates a credential. Registration, renewal and
//! the operator surface stay in the kernel: through this trait an engine
//! cannot list, renew or force-clear leases, nor revoke a token's lease or
//! another mount's. [`DelegatedLeases`] (T613) is the one, as narrow, exception.

use std::{fmt, time::Duration};

use bv_errors::RvError;
use serde_json::{Map, Value};
use zeroize::Zeroize;

/// What became of an early revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseRevocation {
    /// The issuing backend revoked the credential and the lease record is gone.
    Revoked,
    /// The issuing backend's revoke failed. The record is kept as
    /// `revoke_failed` and retried with backoff; `attempts` revokes of it have
    /// failed so far. Operators see it in `LIST v2/sys/leases/revoke-failed`.
    Deferred { attempts: u32 },
}

/// Early revocation of a secret lease by the mount that issued it.
#[maybe_async::maybe_async]
pub trait OwnedLeaseRevoker: Send + Sync {
    /// Revoke `lease_id` now for the mount at router path `owner_mount` (e.g.
    /// `"database/"`), which the host supplies from what it knows of the
    /// caller, never from request data: the ownership check trusts it.
    /// [`RvError::ErrPermissionDenied`] unless the lease is a secret lease
    /// whose path routes to exactly `owner_mount` (not a parent mount);
    /// [`RvError::ErrLeaseNotFound`] for an unknown id; `409` when a revoke or
    /// renew of the same lease is already running.
    async fn revoke_owned_lease(&self, owner_mount: &str, lease_id: &str) -> Result<LeaseRevocation, RvError>;

    /// Refuse, with the quota error registration would give, when the
    /// namespace `namespace_path` (`Request::namespace_path`; empty for root)
    /// is already at its `max_leases`. A pre-check for a backend about to
    /// create a credential in an external system: registration still enforces.
    async fn check_lease_quota(&self, namespace_path: &str) -> Result<(), RvError>;
}

/// A dynamic-secrets credential the kernel minted for another mount
/// ([`DelegatedLeases::issue_delegated`]). The fields are the credential:
/// `Debug` names none of them, and their strings are wiped on drop.
pub struct DelegatedCredential {
    /// The lease the kernel registered, with the delegate recorded on it.
    pub lease_id: String,
    /// The lease's TTL from now, after every clamp.
    pub lease_duration: Duration,
    data: Map<String, Value>,
}

impl DelegatedCredential {
    pub fn new(lease_id: String, lease_duration: Duration, data: Map<String, Value>) -> Self {
        Self { lease_id, lease_duration, data }
    }

    /// The credential's fields, as the issuing mount answered them.
    pub fn data(&self) -> &Map<String, Value> {
        &self.data
    }

    /// Move the fields out, leaving this value empty. They must never reach
    /// a log line.
    pub fn take_data(&mut self) -> Map<String, Value> {
        std::mem::take(&mut self.data)
    }
}

fn wipe(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Object(map) => map.values_mut().for_each(wipe),
        _ => {}
    }
}

/// Zeroize every string in `fields`, nested ones included, before the map is
/// dropped: for a credential's fields on a path that will not hand them out.
pub fn wipe_fields(fields: &mut Map<String, Value>) {
    fields.values_mut().for_each(wipe);
}

impl Drop for DelegatedCredential {
    fn drop(&mut self) {
        wipe_fields(&mut self.data);
    }
}

impl fmt::Debug for DelegatedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DelegatedCredential")
            .field("lease_id", &self.lease_id)
            .field("lease_duration", &self.lease_duration)
            .field("fields", &self.data.len())
            .finish()
    }
}

/// The mount a delegated credential is minted for (T613). The lease row
/// records `mount_uuid` and the ownership check compares it: it survives
/// `sys/remount`, and a mount enabled later at the same path has another.
/// `mount_path` is the mount's router path now (e.g. `"third-party/"`). The
/// host fills both from the root mount table, never from request data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseDelegate {
    pub mount_uuid: String,
    pub mount_path: String,
}

/// Dynamic credentials minted for another mount (T613): the third-party
/// engine hands a credential to someone the vault does not know, so the
/// lease belongs to that hand-over, not to a token, and is indexed under no
/// caller's token. It is ended by its delegate, by the mount that issued it
/// ([`OwnedLeaseRevoker`]), by an operator (`sys/revoke`, or
/// `sys/revoke-prefix` over the issuing mount's path), by disabling the
/// delegate's mount, or at its own expiry. The kernel records the delegate
/// on the lease row, so the ownership check never trusts the caller's word.
#[maybe_async::maybe_async]
pub trait DelegatedLeases: Send + Sync {
    /// Read `creds_path` (e.g. `"database/creds/readonly"`) under the vault's
    /// own authority and register the answer's lease for `delegate`, which
    /// must be a live mount of the root mount table (`403` otherwise). The
    /// TTL and the renewal ceiling are cut to `max_ttl`. Only a
    /// dynamic-secrets credential is accepted; any other answer, a
    /// credential-cache hit included, is `400` with nothing registered. A
    /// lease that cannot be registered is taken back through its backend.
    async fn issue_delegated(
        &self,
        delegate: &LeaseDelegate,
        creds_path: &str,
        max_ttl: Duration,
    ) -> Result<DelegatedCredential, RvError>;

    /// End now a lease [`Self::issue_delegated`] minted for `delegate`.
    /// [`RvError::ErrPermissionDenied`] unless the row names that mount;
    /// [`RvError::ErrLeaseNotFound`] when it is already gone; `409` while a
    /// revoke or renew of it runs. A failed backend revoke keeps the lease as
    /// `revoke_failed` and answers [`LeaseRevocation::Deferred`].
    async fn revoke_delegated(&self, delegate: &LeaseDelegate, lease_id: &str) -> Result<LeaseRevocation, RvError>;
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_delegated_credential_never_prints_its_fields() {
        let data = json!({ "username": "v-x", "password": "hunter2-very-secret" }).as_object().cloned().unwrap();
        let mut cred = DelegatedCredential::new("db/creds/ro/1".into(), Duration::from_secs(60), data);
        let debug = format!("{cred:?}");
        assert!(!debug.contains("hunter2") && !debug.contains("v-x"), "{debug}");
        assert!(debug.contains("db/creds/ro/1"));
        let taken = cred.take_data();
        assert_eq!(taken["password"], "hunter2-very-secret");
        assert!(cred.data().is_empty());
    }

    #[test]
    fn wiping_reaches_nested_strings() {
        let mut value = json!({ "a": ["secret-one", { "b": "secret-two" }], "n": 5 });
        wipe(&mut value);
        let text = value.to_string();
        assert!(!text.contains("secret"), "{text}");
        assert_eq!(value["n"], 5);

        let mut fields = json!({ "password": "secret-three", "n": 1 }).as_object().cloned().unwrap();
        wipe_fields(&mut fields);
        assert!(!Value::Object(fields).to_string().contains("secret"));
    }
}

//! The decision core of BastionVault's ACL evaluator, small enough to model-check.
//!
//! `bv-kernel`'s `ACL::allow_operation` and `Permissions::check` delegate their
//! verdicts to this crate. What stays in the host is the *index*: the radix
//! tries and the segment-wildcard map that find candidate rules for a path,
//! string normalization, JSON parameter matching, and the asynchronous
//! resolution of asset groups, owners and shares. What lives here is every
//! decision taken over the facts the index produces:
//!
//! - [`check`] — one permission set against one operation: the capability
//!   bit, the wrapping-TTL sanity check, and the order in which
//!   `required_parameters`, `denied_parameters` and `allowed_parameters` are
//!   applied.
//! - [`decide`] — the layering: root and help short-circuits, the governing
//!   ungated rule (exact, then the trailing-slash-trimmed exact rule for LIST,
//!   then the most specific prefix / segment-wildcard rule), then group-gated
//!   rules, then scope-filtered rules, deny wiping the result, the LIST
//!   carve-out and its post-route filter, and dropping that filter when an
//!   ungated rule grants LIST.
//! - [`group_gate_passes`] and [`scope_passes`] — the `groups = [...]` and
//!   `scopes = ["owner" | "shared"]` gates.
//! - [`segments_match`] — how a segment-wildcard rule (`+`) matches a path.
//! - [`compare`] / [`MostSpecific`] — which non-exact rule is the most specific.
//! - [`merge_caps`] — how two rules with an identical path combine.
//! - [`CAP_PROBE_ONLY`] — `connect`, the eleven SQL capabilities and the
//!   sharing pair (`share`, `share-external`), which no operation requires
//!   and the decision treats as plain bits (theorem T9); [`share_granted`]
//!   and [`share_external_granted`] read the sharing pair.
//!
//! The crate is `no_std`, `unsafe`-free and has no dependencies, so
//! `cargo kani -p bv-policy-core` builds and verifies it in isolation. The
//! decision code is allocation-free: the only items that allocate are the
//! share-name conversions [`ShareCap::from_names`] and
//! [`ShareCap::to_names`], which no decision calls. The harnesses are in
//! `src/proofs.rs` (compiled only under `cfg(kani)`); `docs/verification.md`
//! states what they prove, the bounds, and what is therefore *not* proved.
//!
//! Every generic parameter here is instantiated twice: by the host with real
//! strings and JSON, and by the proofs with the abstract model in
//! `src/model.rs`. The decision code is the same source in both, which is the
//! point: the proofs are statements about the code production runs, not
//! about a hand-written model of it.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

// Only for `ShareCap::from_names` / `to_names`, which return a `Vec`. The
// decision code does not allocate.
extern crate alloc;

mod check;
mod decide;
mod gate;
mod merge;
mod path;
mod rank;

#[cfg(any(kani, test))]
pub(crate) mod model;
#[cfg(kani)]
mod proofs;

pub use check::{check, Check, Params, Perm};
pub use decide::{decide, governing, Candidate, Decision, Effects, Layer, LayerKind, Query, Ungated};
pub use gate::{group_gate_passes, scope_passes, share_capability, Caller, Scope, ShareCap};
pub use merge::{merge_caps, Merge};
pub use path::{segments_match, Segment};
pub use rank::{compare, MostSpecific, Ranked, Specificity};

/// `deny` — wins over every other capability (see [`check`] and [`decide`]
/// for exactly where). Same bit layout as `Capability::to_bits()` in
/// `bv-kernel`; a host test (`capability_bit_layout_matches_core`) asserts it.
pub const CAP_DENY: u32 = 1 << 0;
/// `create`.
pub const CAP_CREATE: u32 = 1 << 1;
/// `read`.
pub const CAP_READ: u32 = 1 << 2;
/// `update`.
pub const CAP_UPDATE: u32 = 1 << 3;
/// `delete`.
pub const CAP_DELETE: u32 = 1 << 4;
/// `list`.
pub const CAP_LIST: u32 = 1 << 5;
/// `sudo` — the capability `root_privs` is derived from.
pub const CAP_SUDO: u32 = 1 << 6;
/// `patch`.
pub const CAP_PATCH: u32 = 1 << 7;
/// `root`.
pub const CAP_ROOT: u32 = 1 << 8;
/// `connect`.
pub const CAP_CONNECT: u32 = 1 << 9;
/// `sql_select` — read rows and metadata (features/sql-browser.md §3.1).
/// Probe-only, like every `CAP_SQL_*` (§9.1):
/// [`Op::required_capability`] never names it.
pub const CAP_SQL_SELECT: u32 = 1 << 10;
/// `sql_insert` — add rows (features/sql-browser.md §3.1).
pub const CAP_SQL_INSERT: u32 = 1 << 11;
/// `sql_update` — change rows, take row and table locks (features/sql-browser.md §3.1).
pub const CAP_SQL_UPDATE: u32 = 1 << 12;
/// `sql_delete` — remove rows (features/sql-browser.md §3.1).
pub const CAP_SQL_DELETE: u32 = 1 << 13;
/// `sql_alter` — change existing objects (features/sql-browser.md §3.1).
pub const CAP_SQL_ALTER: u32 = 1 << 14;
/// `sql_create` — create objects (features/sql-browser.md §3.1).
pub const CAP_SQL_CREATE: u32 = 1 << 15;
/// `sql_drop` — destroy objects or all their rows (features/sql-browser.md §3.1).
pub const CAP_SQL_DROP: u32 = 1 << 16;
/// `sql_execute` — run code whose effect cannot be determined statically
/// (features/sql-browser.md §3.1).
pub const CAP_SQL_EXECUTE: u32 = 1 << 17;
/// `sql_admin` — server-level administration (features/sql-browser.md §3.1).
pub const CAP_SQL_ADMIN: u32 = 1 << 18;
/// `sql_export` — bulk export of a result set (features/sql-browser.md §3.1).
pub const CAP_SQL_EXPORT: u32 = 1 << 19;
/// `sql_script` — multi-statement batches and script files (features/sql-browser.md §3.1).
pub const CAP_SQL_SCRIPT: u32 = 1 << 20;

/// Every SQL capability bit, `sql_select` … `sql_script` (bits 10–20).
pub const CAP_SQL_ALL: u32 = CAP_SQL_SELECT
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

/// `share` — the caller may create and manage shares of the targets under
/// the path without owning them (T588, features/per-user-scoping.md §5).
/// Probe-only: no [`Op`] requires it, and nothing implies it.
pub const CAP_SHARE: u32 = 1 << 21;
/// Bit 22 is **reserved and never reused**. It was `unsharable` (T588,
/// shipped in 0.53.0) until T591 moved "may this item be shared" out of user
/// policies into sharing rules and item locks (features/sharing-rules.md).
/// No capability carries it; a stored policy naming `unsharable` is parsed
/// with the word dropped, so no bitmap ever holds this bit again.
pub const CAP_RESERVED_22: u32 = 1 << 22;
/// `share-external` — the caller may publish the targets under the path to a
/// person outside the vault through a third-party share grant (T611,
/// features/third-party-sharing.md). Separate from [`CAP_SHARE`], which shares
/// with identities: holding one says nothing about the other. Probe-only like
/// `share`: no [`Op`] requires it, nothing implies it, and no share record can
/// convey it (a share names only [`ShareCap`]s).
pub const CAP_SHARE_EXTERNAL: u32 = 1 << 23;

/// The capabilities no [`Op`] requires: `connect`, the SQL family, `share`
/// and `share-external`. They are only ever asked about in a capability
/// probe, never granted as an operation. Theorem T9 (`docs/verification.md`)
/// proves the decision core treats them as inert everywhere except in their
/// own bit.
pub const CAP_PROBE_ONLY: u32 = CAP_CONNECT | CAP_SQL_ALL | CAP_SHARE | CAP_SHARE_EXTERNAL;

/// Does a probed bitmap grant `share`? Only with `share` and without `deny`.
/// A probe's deny is already exactly [`CAP_DENY`]; testing it here keeps a
/// bitmap read off one rule right too. Whether the *target* may be shared at
/// all is not a capability: sharing rules and item locks decide it (T591).
pub const fn share_granted(caps: u32) -> bool {
    caps & CAP_SHARE != 0 && caps & CAP_DENY == 0
}

/// Does a probed bitmap grant `share-external`? Only with that bit and
/// without `deny`; `share` does not imply it, nor it `share` (T611).
pub const fn share_external_granted(caps: u32) -> bool {
    caps & CAP_SHARE_EXTERNAL != 0 && caps & CAP_DENY == 0
}

/// Verification bound, not a production limit: the proofs consider every
/// group-gated layer and every scope-filtered layer of up to this many rules.
/// Production layers are unbounded; see `docs/verification.md` § Limits.
pub const MAX_RULES: usize = 4;

/// Verification bound, not a production limit: the path-shape proofs consider
/// every rule path and request path of up to this many segments.
pub const MAX_SEGMENTS: usize = 4;

/// The request operation, one-to-one with `bv_logical::Operation`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Op {
    /// `list`
    List,
    /// `read`
    Read,
    /// `write` (create or update)
    Write,
    /// `delete`
    Delete,
    /// `help` — always allowed, never consults a rule.
    Help,
    /// `renew`
    Renew,
    /// `revoke`
    Revoke,
    /// `rollback`
    Rollback,
}

impl Op {
    /// The capability bit an enforcing [`check`] requires for this operation.
    /// `Write` is also satisfied by `create`; `Help` requires nothing and is
    /// never granted by a rule.
    pub const fn required_capability(self) -> Option<u32> {
        match self {
            Op::Read => Some(CAP_READ),
            Op::List => Some(CAP_LIST),
            Op::Write | Op::Renew | Op::Revoke | Op::Rollback => Some(CAP_UPDATE),
            Op::Delete => Some(CAP_DELETE),
            Op::Help => None,
        }
    }

    /// Whether [`check`] applies the parameter constraints to this operation.
    /// Only `Read` and `Write` carry request parameters the constraints are
    /// written for; every other operation ignores them.
    pub const fn checks_parameters(self) -> bool {
        matches!(self, Op::Read | Op::Write)
    }
}

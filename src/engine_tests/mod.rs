//! Tests for engines that now live in their own crates.
//!
//! Each of these was a `#[cfg(test)] mod` inside its engine, and each stands
//! up a whole vault through [`crate::test_utils`] — so it could not travel
//! into the engine crate, which sits below the root in the dependency graph.
//! They are here rather than in `tests/` because `test_utils` is a
//! `#[cfg(test)]` module of this crate, not part of its public API.
//!
//! Same pattern as `src/storage_backend_tests.rs` and
//! `src/dos/store_tests.rs`. See roadmaps/workspace-decomposition.md § Phase 3.

mod approle;
mod approle_reserved_meta;
mod audit_events_window;
mod bulk_info_endpoints;
mod cache_version;
mod connect_session_open;
mod ferrogate;
mod files;
mod idp;
mod kv_version_read;
mod mcp_access;
mod mcp_sessions_rdp;
mod mcp_sessions_ssh;
mod mcp_sessions_web;
mod mcp_sql;
mod mcp_transcripts;
mod notifications;
mod oidc;
mod pki_certs_info;
mod pki_export;
mod pki_issuer_renew;
mod pki_key_ref_policy;
mod pki_managed_role_key;
mod pki_tidy_key_refs;
mod rdp_clipboard;
mod resource;
mod resource_connect_web;
mod resource_sql;
mod rustion;
mod saml;
mod self_accounts_connect;
mod self_accounts_host;
// Third Party Sharing: grant, viewer redeem and `share-external` (T611).
mod third_party;
mod userpass;
// A username is held by at most one userpass mount (T500), even when two
// creations race (T530).
mod userpass_mounts;
// A role name is held by at most one AppRole mount (T533).
mod approle_mounts;
// Connect-MFA step-up runs on the mount the token logged in through (T532).
mod connect_mfa_mounts;
// A self-service profile write never re-creates a deleted user (T531).
mod self_profile_writes;
// Nor does userpass's own counter, unlock or passkey write-back (T544).
mod userpass_record_writes;

// ── Kernel-tier tests lifted in Phase 4.5 ────────────────────────────
//
// These construct a vault and then look modules and stores back up by type.
// `bv-kernel`'s own test binary is a separate compilation of that crate from
// the rlib `bastion_vault` links, so the two disagree on `TypeId` and every
// `get_module::<T>()` returns `None`. They have to live where the vault is
// built. See roadmaps/workspace-decomposition.md § Phase 4.5.
mod audit_retention;
mod dashboard_stats;
mod kernel_identity;
mod kernel_identity_link;
mod kernel_migrate;
mod kernel_namespace;
mod kernel_ns_assignment;
mod kernel_policy_deny;
mod kernel_policy_segment_glob;
mod kernel_policy_sql;
mod kernel_policy_sql_gate;
mod kernel_resource_group;
mod kernel_token_binding;
// The transfer import routes authorized as the item they write (T494).
mod transfer_import_acl;
// A KV secret's owner and share key is derived once (T499).
mod kv_secret_keys;
// The `share` policy capability on the share API (T588); `unsharable` retired (T591).
mod share_capability;
// Sharing rules and item locks: whether an item may be shared (T591).
mod sharing_rules;
// KV v2 deny rules hold in either path form (T504).
mod kv_v2_deny_forms;
// A KV path that names no secret has no owner, shares or groups (T506).
mod kv_no_secret_paths;
// A KV key-split datafix that fails at unseal is retried in the background (T511).
mod kv_key_split_retry;
// An asset group's KV-secret member is the secret's own name (T507).
mod asset_group_secret_names;
// Cross-namespace copy and move through `sys/namespace-transfer` (T494).
mod namespace_transfer;
// A namespace policy names only its own paths, imported ones included (T519, T520).
mod namespace_policy_rule;
// A deleted principal's entity aliases are forgotten in every namespace (T522).
mod backup_restore_resource;
mod principal_aliases;
// Policy evaluation x user profiles x machine identity, end to end.
mod policy_machine_behavior;

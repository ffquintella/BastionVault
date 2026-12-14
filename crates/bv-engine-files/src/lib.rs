//! File Resources — dedicated storage engine for binary-blob "files"
//! that live alongside secrets and resources in the vault.
//!
//! Phase 1 (this file) delivers the engine scaffold, metadata + content
//! CRUD, and the v2 HTTP surface described in `features/file-resources.md`.
//! Everything lives under the `files/` mount inside a dedicated
//! barrier-encrypted engine, independent of the KV secret engine and the
//! resource engine.
//!
//! Storage layout inside the mount's barrier view:
//!
//!   meta/<id>      -> `FileEntry` JSON (metadata + SHA-256 of the bytes)
//!   blob/<id>      -> raw content bytes (single-blob in Phase 1; the
//!                     chunking layout from the feature file — chunks/<id>/<seq>
//!                     — will land in a later slice when the 32 MiB
//!                     inline cap becomes limiting)
//!   hist/<id>/<ns> -> `FileHistoryEntry` JSON (who/when/op/changed-fields;
//!                     never content bytes or their hash)
//!
//! Phase 1 scope — shipped here:
//!   * module + logical-backend + `files/` default mount
//!   * v2/files POST / LIST / GET{meta,content} / PUT / DELETE / history
//!   * 32 MiB hard cap enforced server-side (configurable later)
//!   * SHA-256 over plaintext recorded in metadata for whole-file integrity
//!   * per-file history log
//!
//! Intentionally deferred to later slices — see `features/file-resources.md`:
//!   * chunking for files above the inline cap
//!   * ownership / sharing / asset-group wiring via `OwnerStore` and
//!     `ShareStore` (Phase 2 of the feature)
//!   * sync targets (local FS / SMB / SCP / SFTP) (Phases 3, 5, 6)
//!   * GUI (Phase 4)
//!   * content-versioning (Phase 8)

// The substrate, under the names this engine already spells it by. Private:
// `crate::errors::RvError` and `crate::logical::Path` keep resolving inside
// the crate, and none of it leaks into the public API, so the extraction
// stayed a file move rather than an import rewrite.
// See roadmaps/workspace-decomposition.md § Phase 3.
use bv_context as context;
use bv_errors as errors;
use bv_kernel_api as kernel_api;
use bv_logical as logical;
use bv_storage as storage;
use bv_utils as utils;

// The eight backend-definition macros are `#[macro_export]`ed by `bv-logical`,
// which places them at *that* crate's root; the call sites import them as
// `crate::new_path` and friends. The `_internal` halves are the recursive arms
// the public macros expand into, so they must travel with them.
pub use bv_errors::{bv_error_response, bv_error_response_status, bv_error_string};
pub use bv_logical::{
    new_fields, new_fields_internal, new_logical_backend, new_logical_backend_internal, new_path, new_path_internal,
    new_secret, new_secret_internal,
};

use std::{any::Any, collections::HashMap, sync::Arc, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use derive_more::Deref;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::kernel_api::{identity::ObjectKind, VaultCtx};
use crate::{
    context::Context,
    errors::RvError,
    logical::{
        secret::Secret, Backend, Field, FieldType, LogicalBackend, Operation, Path, PathOperation, Request, Response,
    },
    storage::StorageEntry,
    utils::generate_uuid,
};
use bv_kernel_api::Module;

pub mod files_audit_store;
pub mod scheduler;
#[cfg(feature = "files_smb")]
pub mod smb;
#[cfg(feature = "files_ssh_sync")]
pub mod ssh_sync;
use files_audit_store::{FileAuditEntry, FileAuditStore};

static FILES_BACKEND_HELP: &str = r#"
The files backend provides dedicated storage for binary files
(certificates, keys, configs, small archives) behind the vault barrier.
Each file is addressed by a server-assigned UUID; its metadata and
content bytes are encrypted at rest. A SHA-256 hash over the plaintext
is stored in metadata so readers can verify integrity after decryption.

A bounded hard cap on file size is enforced server-side to keep a
secrets manager from being repurposed as a general-purpose blob store.
"#;

// Storage key prefixes within this mount's barrier view.
pub(crate) const META_PREFIX: &str = "meta/";
pub(crate) const BLOB_PREFIX: &str = "blob/";
pub(crate) const HIST_PREFIX: &str = "hist/";
pub(crate) const SYNC_PREFIX: &str = "sync/";
pub(crate) const SYNC_STATE_PREFIX: &str = "sync-state/";
pub(crate) const VMETA_PREFIX: &str = "vmeta/";
pub(crate) const VBLOB_PREFIX: &str = "vblob/";
/// Registry of explicitly created folders (so an empty folder survives).
/// Key is `folder/<hex(path)>`; folders that only exist because a file
/// names them are derived at list time and need no record.
pub(crate) const FOLDER_PREFIX: &str = "folder/";

/// Folder-path limits. Folders are an organisational label on a file, not
/// a filesystem path, so the limits are about keeping the tree readable.
const MAX_FOLDER_DEPTH: usize = 10;
const MAX_FOLDER_SEGMENT_LEN: usize = 100;

/// How many previous content versions to retain per file. On each
/// write, the pre-write blob is snapshotted; when the retained-version
/// count exceeds this limit, the oldest version is pruned. Set to `0`
/// to disable versioning — pre-write snapshots stop being taken and
/// any existing version records are left in place until the file is
/// deleted.
/// `pub` so the relocated integration tests can assert against it: they had
/// to leave this crate (they stand up a whole vault) and now name it through
/// `bastion_vault::modules::files`.
pub const DEFAULT_VERSION_RETENTION: usize = 5;

/// Hard upper bound on file content size in Phase 1. Rejections happen
/// server-side before any bytes are persisted. Matches the default in
/// `features/file-resources.md`.
/// `pub` for the same reason as [`DEFAULT_VERSION_RETENTION`].
pub const MAX_FILE_BYTES: usize = 32 * 1024 * 1024;

/// Fields in `FileEntry` that are noisy in a change-log diff (timestamps
/// always move; `id` and `sha256` are derived from content and identity).
const HIST_IGNORED_FIELDS: &[&str] = &["created_at", "updated_at", "id", "sha256", "size_bytes"];

// ── Data types ─────────────────────────────────────────────────────

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileEntry {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub resource: String,
    /// Slash-separated folder path (`"infra/prod"`); empty = root. Purely
    /// organisational: ownership, sharing and ACLs stay per file.
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub mime_type: String,
    #[serde(default)]
    pub size_bytes: u64,
    /// Hex-encoded SHA-256 over the plaintext content. Re-computed on
    /// every write; readers can re-hash after decryption to verify
    /// integrity.
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

/// Record of an explicitly created folder.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FolderEntry {
    pub path: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub created_by: String,
}

/// One sync target attached to a file. `kind` selects the transport;
/// `target_path` is interpreted by the transport (a filesystem path
/// for `local-fs`, a UNC-style URL for `smb`).
///
/// `local-fs` ships in Phase 3. `smb` ships in Phase 5 behind the
/// `files_smb` Cargo feature; without that feature the engine still
/// accepts `kind = "smb"` configs (so config round-trips don't break
/// across builds with different feature sets) but `push` returns a
/// clear "compiled without files_smb support" error. SCP / SFTP
/// remain Phase 6 follow-ons.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileSyncTarget {
    pub name: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub target_path: String,
    /// Unix-style mode. Applied on `local-fs` after write. Empty leaves
    /// the OS default (umask-derived) alone. Ignored by other transports.
    #[serde(default)]
    pub mode: String,
    // ── SMB-specific fields ─────────────────────────────────────────
    // Stored barrier-encrypted at rest like every other sync-target
    // field. Only relevant when `kind = "smb"`; serde defaults keep
    // the wire format clean for non-SMB targets.
    /// Username for NTLM bind. Local SAM accounts work as `username`;
    /// AD accounts can be supplied as `DOMAIN\username` or just
    /// `username` with `smb_domain` set separately.
    #[serde(default)]
    pub smb_username: String,
    /// Password for NTLM bind. Returned **redacted** by the read API
    /// (same pattern as the LDAP engine's `bindpass`).
    #[serde(default)]
    pub smb_password: String,
    /// Optional NetBIOS / AD domain. When empty, NTLM uses an empty
    /// domain field — fine for local SAM auth and most workgroup
    /// shares. Required for AD member servers that enforce
    /// domain-qualified logon.
    #[serde(default)]
    pub smb_domain: String,
    // ── SSH (sftp / scp) credentials ─────────────────────────────
    // Stored barrier-encrypted at rest like everything else. Either
    // password or private_key (or both) must be set; the credential
    // resolver tries the key first and falls back to the password.
    #[serde(default)]
    pub ssh_username: String,
    /// Password for password-auth. Write-only on read; redacted.
    #[serde(default)]
    pub ssh_password: String,
    /// PEM-encoded SSH private key. OpenSSH / PKCS#8 / RFC 8410 /
    /// legacy RSA all parsed by `russh-keys::decode_secret_key`.
    /// Write-only on read; redacted with a `_set` boolean.
    #[serde(default)]
    pub ssh_private_key: String,
    /// Optional passphrase if the private key is encrypted.
    /// Write-only on read; redacted with a `_set` boolean.
    #[serde(default)]
    pub ssh_passphrase: String,
    /// Optional pinned host-key fingerprint in OpenSSH `SHA256:<b64>`
    /// format. When set, the connection refuses any server key
    /// whose fingerprint doesn't match. When empty, accepts any
    /// server key on first connect (TOFU-without-pinning) and logs
    /// the observed fingerprint at WARN.
    #[serde(default)]
    pub ssh_host_key_fingerprint: String,
    /// When true, every successful file-content write fires an
    /// immediate push to this target as part of the same request.
    /// Failure of the inline push does not roll back the content
    /// write — the failure is recorded on the target's `FileSyncState`
    /// and the next periodic tick (or manual push) retries.
    #[serde(default)]
    pub sync_on_write: bool,
    /// Periodic re-sync cadence in seconds. `0` (default) means the
    /// target is push-on-demand only — the scheduler skips it.
    /// Otherwise the scheduler runs a push when
    /// `now - state.last_attempt_at >= auto_sync_interval_seconds`
    /// and `now >= state.next_retry_at` (the latter implements
    /// exponential-backoff after consecutive failures).
    #[serde(default)]
    pub auto_sync_interval_seconds: u64,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

/// Per-target sync state. Captures the last-push outcome so operators
/// can see at a glance whether a file has been pushed since its last
/// content change, and what the last transport error (if any) was.
/// Never stores content bytes or their hash beyond what the metadata
/// already holds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileSyncState {
    #[serde(default)]
    pub last_success_at: String,
    #[serde(default)]
    pub last_success_sha256: String,
    #[serde(default)]
    pub last_failure_at: String,
    #[serde(default)]
    pub last_error: String,
    /// Unix-second timestamp of the most recent attempt (success or
    /// failure). The scheduler uses this to decide whether the
    /// target's `auto_sync_interval_seconds` window has elapsed.
    /// Zero means "never attempted."
    #[serde(default)]
    pub last_attempt_at_unix: u64,
    /// Earliest unix-second timestamp at which the scheduler is
    /// allowed to retry this target after a failure. Set by the
    /// exponential-backoff logic; zero means "no backoff in effect."
    #[serde(default)]
    pub next_retry_at_unix: u64,
    /// Number of consecutive failed pushes since the last success.
    /// Drives the exponential backoff: backoff seconds =
    /// `min(2 ** consecutive_failures, MAX_BACKOFF_SECS)`.
    #[serde(default)]
    pub consecutive_failures: u32,
    /// Source of the most recent attempt: `"manual"`, `"on_write"`,
    /// or `"scheduler"`. Useful for an operator triaging a flapping
    /// target.
    #[serde(default)]
    pub last_attempt_source: String,
}

/// Per-version metadata for a historical snapshot of a file's
/// content. Captures the state of the bytes that were displaced by a
/// later write so an operator can roll forward or back.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileVersionInfo {
    pub version: u64,
    pub size_bytes: u64,
    pub sha256: String,
    /// The file's metadata `name` at the time the snapshot was taken
    /// — useful when a rename happened between versions.
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub mime_type: String,
    pub created_at: String,
    pub user: String,
}

/// Version index for a single file. `current_version` is the latest
/// content version; `versions` is the ordered list of retained
/// historical snapshots (oldest first). `current_version` is never in
/// the list — only *previous* content is versioned.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileVersionMeta {
    #[serde(default)]
    pub current_version: u64,
    #[serde(default)]
    pub versions: Vec<FileVersionInfo>,
}

/// Per-write change-log entry. Captures *which* top-level metadata
/// fields moved; never the content bytes or their hash. Matches the
/// shape of `ResourceHistoryEntry` in the resource module.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileHistoryEntry {
    pub ts: String,
    pub user: String,
    /// "create" | "update" | "delete"
    pub op: String,
    #[serde(default)]
    pub changed_fields: Vec<String>,
}

// ── Module boilerplate ─────────────────────────────────────────────

pub struct FilesModule {
    pub name: String,
    pub backend: Arc<FilesBackend>,
}

pub struct FilesBackendInner {
    pub core: Arc<dyn VaultCtx>,
}

#[derive(Deref)]
pub struct FilesBackend {
    #[deref]
    pub inner: Arc<FilesBackendInner>,
}

impl FilesBackend {
    pub fn new(core: Arc<dyn VaultCtx>) -> Self {
        Self { inner: Arc::new(FilesBackendInner { core }) }
    }

    pub fn new_backend(&self) -> LogicalBackend {
        let h_list = self.inner.clone();
        let h_create = self.inner.clone();
        let h_read = self.inner.clone();
        let h_write = self.inner.clone();
        let h_delete = self.inner.clone();
        let h_content = self.inner.clone();
        let h_history = self.inner.clone();
        let h_sync_list = self.inner.clone();
        let h_sync_write = self.inner.clone();
        let h_sync_delete = self.inner.clone();
        let h_sync_push = self.inner.clone();
        let h_sync_tick = self.inner.clone();
        let h_repoint = self.inner.clone();
        let h_versions_list = self.inner.clone();
        let h_version_read = self.inner.clone();
        let h_version_content = self.inner.clone();
        let h_version_restore = self.inner.clone();
        let h_folder_list = self.inner.clone();
        let h_folder_create = self.inner.clone();
        let h_folder_rename = self.inner.clone();
        let h_folder_delete = self.inner.clone();
        let h_move = self.inner.clone();
        let h_noop1 = self.inner.clone();
        let h_noop2 = self.inner.clone();

        let backend = new_logical_backend!({
            paths: [
                {
                    // `LIST files/` returns ids; `POST files/` creates
                    // a new file (server assigns the id).
                    pattern: "files/?$",
                    fields: {
                        "name": {
                            field_type: FieldType::Str,
                            description: "Human-readable file name."
                        },
                        "resource": {
                            field_type: FieldType::Str,
                            description: "Optional resource this file belongs to."
                        },
                        "folder": {
                            field_type: FieldType::Str,
                            description: "Folder path (slash-separated); empty = root."
                        },
                        "mime_type": {
                            field_type: FieldType::Str,
                            description: "MIME type of the content."
                        },
                        "tags": {
                            field_type: FieldType::CommaStringSlice,
                            description: "Comma-separated list of tags."
                        },
                        "notes": {
                            field_type: FieldType::Str,
                            description: "Free-form notes."
                        },
                        "content_base64": {
                            field_type: FieldType::Str,
                            description: "Base64-encoded content bytes."
                        }
                    },
                    operations: [
                        {op: Operation::List, handler: h_list.handle_list},
                        {op: Operation::Write, handler: h_create.handle_create}
                    ],
                    help: "List file ids, or create a new file."
                },
                {
                    // Re-point every file attached to `old_resource` at
                    // `new_resource`. Rewrites only the `resource`
                    // metadata field — blobs and versions are untouched.
                    // Registered before the `files/<id>` pattern so the
                    // literal path is not captured as an id.
                    pattern: "files/repoint-resource$",
                    fields: {
                        "old_resource": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Current resource name attached to the files."
                        },
                        "new_resource": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "New resource name to attach the files to."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_repoint.handle_repoint_resource}
                    ],
                    help: "Re-point files from one resource name to another (used on resource rename)."
                },
                {
                    // Content stream for a file. `GET` returns the
                    // content as base64 in the JSON response envelope.
                    pattern: r"files/(?P<id>[^/]+)/content$",
                    fields: {
                        "id": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "File id (UUID)."
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_content.handle_content_read}
                    ],
                    help: "Read the content bytes of a file as base64."
                },
                {
                    // Change-log for a single file (metadata-only;
                    // never content bytes).
                    pattern: r"files/(?P<id>[^/]+)/history/?$",
                    fields: {
                        "id": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "File id."
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_history.handle_history}
                    ],
                    help: "Read the change history for a file."
                },
                {
                    // List retained content versions for a file.
                    pattern: r"files/(?P<id>[^/]+)/versions/?$",
                    fields: {
                        "id": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "File id."
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_versions_list.handle_versions_list}
                    ],
                    help: "List the retained historical versions of a file's content."
                },
                {
                    // Read content bytes of a specific historical version.
                    pattern: r"files/(?P<id>[^/]+)/versions/(?P<version>\d+)/content$",
                    fields: {
                        "id": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "File id."
                        },
                        "version": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Historical version number."
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_version_content.handle_version_content_read}
                    ],
                    help: "Read the content bytes of a specific historical version as base64."
                },
                {
                    // Restore a historical version as the current
                    // content. Takes another snapshot (of the
                    // about-to-be-displaced current) before swapping.
                    pattern: r"files/(?P<id>[^/]+)/versions/(?P<version>\d+)/restore$",
                    fields: {
                        "id": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "File id."
                        },
                        "version": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Historical version to restore."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_version_restore.handle_version_restore}
                    ],
                    help: "Restore a historical version as the file's current content. Snapshots the displaced content as a new version, so restore is itself versioned and reversible."
                },
                {
                    // Read metadata of a specific historical version.
                    pattern: r"files/(?P<id>[^/]+)/versions/(?P<version>\d+)$",
                    fields: {
                        "id": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "File id."
                        },
                        "version": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Historical version number."
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_version_read.handle_version_read}
                    ],
                    help: "Read metadata for a specific historical version (sha256, size, author, name-at-time)."
                },
                {
                    // List sync targets attached to a file.
                    pattern: r"files/(?P<id>[^/]+)/sync/?$",
                    fields: {
                        "id": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "File id."
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_sync_list.handle_sync_list}
                    ],
                    help: "List the configured sync targets for a file."
                },
                {
                    // On-demand push: re-sync the file's current
                    // content to the named target. POST so it matches
                    // mutative semantics (state gets updated).
                    pattern: r"files/(?P<id>[^/]+)/sync/(?P<name>[^/]+)/push$",
                    fields: {
                        "id": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "File id."
                        },
                        "name": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Sync target name."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_sync_push.handle_sync_push}
                    ],
                    help: "Push the file's current content to the named sync target. Fails the request only on transport error; the target's sync-state record is updated either way."
                },
                {
                    // Mount-wide manual scheduler tick. Runs the same
                    // sweep the periodic scheduler runs every 60 s,
                    // but on demand. Operators that disable the
                    // internal scheduler (acme/config-style master
                    // switch) drive the sweep externally via cron
                    // hitting this endpoint.
                    pattern: r"sync-tick$",
                    operations: [
                        {op: Operation::Write, handler: h_sync_tick.handle_sync_tick}
                    ],
                    help: "Run the periodic sync sweep across this mount on demand."
                },
                {
                    // CRUD a single sync target attached to a file.
                    pattern: r"files/(?P<id>[^/]+)/sync/(?P<name>[^/]+)$",
                    fields: {
                        "id": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "File id."
                        },
                        "name": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Sync target name."
                        },
                        "kind": {
                            field_type: FieldType::Str,
                            description: "Transport kind: `local-fs` or `smb` (the latter requires the `files_smb` build feature)."
                        },
                        "target_path": {
                            field_type: FieldType::Str,
                            description: "Destination path interpreted by the transport. local-fs: a filesystem path. smb: `smb://server[:port]/share/path/to/file` or a backslash UNC `\\\\server\\share\\path`."
                        },
                        "mode": {
                            field_type: FieldType::Str,
                            description: "Optional Unix mode applied after write (e.g., \"0600\"). Ignored by transports other than local-fs."
                        },
                        "sync_on_write": {
                            field_type: FieldType::Bool,
                            default: false,
                            description: "Push to this target as part of every successful file content write. Failure does not roll back the write."
                        },
                        "auto_sync_interval_seconds": {
                            field_type: FieldType::Int,
                            default: 0,
                            description: "Periodic re-sync cadence in seconds. 0 = push-on-demand only (scheduler skips this target)."
                        },
                        "smb_username": {
                            field_type: FieldType::Str,
                            description: "Username for NTLM bind (smb only). Local SAM accounts work as bare `username`; AD accounts can be `DOMAIN\\\\username` or `username` + `smb_domain`."
                        },
                        "smb_password": {
                            field_type: FieldType::Str,
                            description: "Password for NTLM bind (smb only). Write-only on read; redacted in responses."
                        },
                        "smb_domain": {
                            field_type: FieldType::Str,
                            description: "Optional NetBIOS / AD domain for NTLM bind (smb only)."
                        },
                        "ssh_username": {
                            field_type: FieldType::Str,
                            description: "Username for SSH auth (sftp / scp). Alternative: `user@` in target_path."
                        },
                        "ssh_password": {
                            field_type: FieldType::Str,
                            description: "Password for SSH password-auth. Write-only on read."
                        },
                        "ssh_private_key": {
                            field_type: FieldType::Str,
                            description: "PEM-encoded SSH private key (OpenSSH / PKCS#8 / RFC 8410 / legacy RSA). Write-only on read."
                        },
                        "ssh_passphrase": {
                            field_type: FieldType::Str,
                            description: "Optional passphrase for an encrypted private key. Write-only on read."
                        },
                        "ssh_host_key_fingerprint": {
                            field_type: FieldType::Str,
                            description: "Pinned host-key fingerprint, OpenSSH SHA256:<base64> form. Empty = TOFU on first connect."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_sync_write.handle_sync_write},
                        {op: Operation::Delete, handler: h_sync_delete.handle_sync_delete}
                    ],
                    help: "Create, replace, or delete a sync target attached to a file."
                },
                {
                    // Folders. `Read` lists every folder (registered +
                    // implied by files); `Write` creates one. Literal
                    // `rename` / `delete` paths avoid capturing a
                    // slash-bearing folder path in the URL.
                    pattern: "folders/?$",
                    fields: {
                        "path": {
                            field_type: FieldType::Str,
                            description: "Folder path (slash-separated)."
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_folder_list.handle_folder_list},
                        {op: Operation::Write, handler: h_folder_create.handle_folder_create}
                    ],
                    help: "List folders, or create one (parents are created too)."
                },
                {
                    pattern: "folders/rename$",
                    fields: {
                        "old_path": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Existing folder path."
                        },
                        "new_path": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "New folder path. Moves the whole subtree."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_folder_rename.handle_folder_rename}
                    ],
                    help: "Rename or move a folder together with its subfolders and files."
                },
                {
                    pattern: "folders/delete$",
                    fields: {
                        "path": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Folder path to delete (must be empty)."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_folder_delete.handle_folder_delete}
                    ],
                    help: "Delete an empty folder."
                },
                {
                    // Metadata-only move of one file between folders.
                    pattern: r"files/(?P<id>[^/]+)/move$",
                    fields: {
                        "id": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "File id."
                        },
                        "folder": {
                            field_type: FieldType::Str,
                            description: "Destination folder; empty = root."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: h_move.handle_file_move}
                    ],
                    help: "Move a file to another folder without touching its content."
                },
                {
                    // CRUD on a single file (metadata + content). `PUT`
                    // / `POST` replaces both; `DELETE` drops metadata
                    // + bytes + history.
                    pattern: r"files/(?P<id>[^/]+)$",
                    fields: {
                        "id": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "File id."
                        },
                        "name": {
                            field_type: FieldType::Str,
                            description: "Human-readable file name."
                        },
                        "resource": {
                            field_type: FieldType::Str,
                            description: "Resource this file belongs to."
                        },
                        "folder": {
                            field_type: FieldType::Str,
                            description: "Folder path (slash-separated); empty = root."
                        },
                        "mime_type": {
                            field_type: FieldType::Str,
                            description: "MIME type of the content."
                        },
                        "tags": {
                            field_type: FieldType::CommaStringSlice,
                            description: "Comma-separated tags."
                        },
                        "notes": {
                            field_type: FieldType::Str,
                            description: "Free-form notes."
                        },
                        "content_base64": {
                            field_type: FieldType::Str,
                            description: "Base64-encoded content bytes (required on write)."
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: h_read.handle_read},
                        {op: Operation::Write, handler: h_write.handle_write},
                        {op: Operation::Delete, handler: h_delete.handle_delete}
                    ],
                    help: "Read metadata, replace, or delete a file."
                }
            ],
            secrets: [{
                secret_type: "files",
                renew_handler: h_noop1.handle_noop,
                revoke_handler: h_noop2.handle_noop,
            }],
            help: FILES_BACKEND_HELP,
        });

        backend
    }
}

// ── Helpers ────────────────────────────────────────────────────────

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}

fn hist_seq() -> String {
    let n = Utc::now().timestamp_nanos_opt().unwrap_or_else(|| Utc::now().timestamp_millis() * 1_000_000);
    format!("{:020}", n.max(0) as u128)
}

/// Record one entry in the admin-facing file audit log.
///
/// Failure to write the audit entry is logged and swallowed — we do
/// not want a write-through error on the audit side to block the
/// primary operation from succeeding, since the per-file history log
/// inside the mount still captures the event for the operator-facing
/// timeline. Matches the fail-soft pattern used for `UserAuditStore`
/// writes in `path_users.rs` / `path_role.rs`.
async fn record_file_audit(core: &dyn VaultCtx, actor: &str, op: &str, file_id: &str, name: &str, details: &str) {
    let store = match FileAuditStore::from_core(core) {
        Ok(s) => s,
        Err(e) => {
            log::warn!("file audit: could not open store: {e}");
            return;
        }
    };
    let entry = FileAuditEntry {
        ts: String::new(),
        actor_entity_id: actor.to_string(),
        op: op.to_string(),
        file_id: file_id.to_string(),
        name: name.to_string(),
        details: details.to_string(),
    };
    if let Err(e) = store.append(entry).await {
        log::warn!("file audit: append failed: {e}");
    }
}

fn caller_username(req: &Request) -> String {
    if let Some(auth) = req.auth.as_ref() {
        if let Some(u) = auth.metadata.get("username") {
            if !u.is_empty() {
                return u.clone();
            }
        }
        if !auth.display_name.is_empty() {
            return auth.display_name.clone();
        }
    }
    "unknown".to_string()
}

/// `pub` for the same reason as [`DEFAULT_VERSION_RETENTION`].
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest.iter() {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn diff_field_names(old: Option<&FileEntry>, new: &FileEntry) -> Vec<String> {
    let mut changed: Vec<String> = Vec::new();
    macro_rules! cmp {
        ($field:ident) => {
            if !HIST_IGNORED_FIELDS.contains(&stringify!($field)) {
                let old_v = old.map(|e| &e.$field);
                let new_v = &new.$field;
                if old_v != Some(new_v) {
                    changed.push(stringify!($field).to_string());
                }
            }
        };
    }
    cmp!(name);
    cmp!(resource);
    cmp!(folder);
    cmp!(mime_type);
    cmp!(tags);
    cmp!(notes);
    changed.sort();
    changed.dedup();
    changed
}

/// Validate and canonicalise a folder path: trims surrounding slashes and
/// whitespace, rejects empty/`.`/`..` segments, control characters and
/// backslashes, and bounds depth and segment length. Empty input is the
/// root and returns `""`.
fn normalize_folder(raw: &str) -> Result<String, RvError> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let mut segments: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        let seg = seg.trim();
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(bv_error_string!("invalid folder path: empty, '.' and '..' segments are not allowed"));
        }
        if seg.chars().any(|c| c.is_control() || c == '\\') {
            return Err(bv_error_string!("invalid folder path: control characters and backslashes are not allowed"));
        }
        if seg.chars().count() > MAX_FOLDER_SEGMENT_LEN {
            return Err(bv_error_string!("invalid folder path: a segment exceeds {MAX_FOLDER_SEGMENT_LEN} characters"));
        }
        segments.push(seg);
    }
    if segments.len() > MAX_FOLDER_DEPTH {
        return Err(bv_error_string!("invalid folder path: deeper than {MAX_FOLDER_DEPTH} levels"));
    }
    Ok(segments.join("/"))
}

/// `path` plus every ancestor, shallowest first (`a/b/c` -> `a`, `a/b`, `a/b/c`).
fn folder_with_ancestors(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut acc = String::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        out.push(acc.clone());
    }
    out
}

/// True when `candidate` is `folder` itself or lives underneath it.
fn folder_in_subtree(candidate: &str, folder: &str) -> bool {
    candidate == folder
        || (candidate.len() > folder.len()
            && candidate.starts_with(folder)
            && candidate.as_bytes()[folder.len()] == b'/')
}

fn folder_key(path: &str) -> String {
    let hex: String = path.bytes().map(|b| format!("{b:02x}")).collect();
    format!("{FOLDER_PREFIX}{hex}")
}

/// Decode and length-check the caller's base64 content. Returns `Err`
/// with a clear message on malformed base64 or size overrun.
fn decode_content(content_b64: &str) -> Result<Vec<u8>, RvError> {
    if content_b64.is_empty() {
        return Err(RvError::ErrString("content_base64 is required and must not be empty".into()));
    }
    let bytes = STANDARD
        .decode(content_b64.as_bytes())
        .map_err(|e| RvError::ErrString(format!("content_base64: invalid base64: {e}")))?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(RvError::ErrString(format!(
            "content is {} bytes, exceeds hard cap of {} bytes",
            bytes.len(),
            MAX_FILE_BYTES
        )));
    }
    Ok(bytes)
}

fn get_str(req: &Request, key: &str) -> String {
    req.get_data(key).ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default()
}

/// Write `bytes` to `target.target_path` on the local filesystem,
/// applying `target.mode` if non-empty. Returns a descriptive
/// `RvError::ErrString` on any IO / permission / parse error; the
/// caller records this into the file's sync-state record.
///
/// Creates parent directories as needed so operators don't need to
/// pre-create the directory structure. Writes atomically via a
/// Outcome of a successful sync push. The error case carries an
/// `RvError` directly via the `Result`, which is why this struct
/// only describes the success shape.
pub struct SyncPushOutcome {
    pub sha256: String,
}

/// Per-mount tick report. Surfaced to operators via the manual
/// `sync-tick` endpoint and to logs by the periodic scheduler.
#[derive(Debug, Clone, Default)]
pub struct SyncTickReport {
    pub attempted: u64,
    pub succeeded: u64,
    pub failed: u64,
    /// Targets considered by the sweep but not pushed this tick
    /// (auto_sync_interval_seconds == 0, or window not elapsed, or
    /// in backoff).
    pub skipped: u64,
}

/// Run one mount-wide sweep using the storage view bound to `req`.
/// Walks every file id, every sync target, and pushes each that is
/// due (`auto_sync_interval_seconds > 0` AND the window has elapsed
/// AND any backoff has cleared). Used by both the manual
/// `sync-tick` endpoint and the periodic scheduler — keeping a
/// single implementation guarantees the operator-driven and
/// scheduler-driven sweeps behave identically.
pub async fn run_sync_tick_for_storage(
    inner: &FilesBackendInner,
    req: &mut Request,
) -> Result<SyncTickReport, RvError> {
    let mut report = SyncTickReport::default();
    let now = unix_now();
    let file_ids = req.storage_list(META_PREFIX).await.unwrap_or_default();
    for id in file_ids {
        let target_prefix = format!("{SYNC_PREFIX}{id}/");
        let target_names = req.storage_list(&target_prefix).await.unwrap_or_default();
        for name in target_names {
            let cfg_key = format!("{SYNC_PREFIX}{id}/{name}");
            let target: FileSyncTarget = match req.storage_get(&cfg_key).await? {
                Some(e) => match serde_json::from_slice(&e.value) {
                    Ok(t) => t,
                    Err(_) => {
                        report.skipped += 1;
                        continue;
                    }
                },
                None => {
                    report.skipped += 1;
                    continue;
                }
            };
            if target.auto_sync_interval_seconds == 0 {
                report.skipped += 1;
                continue;
            }
            let state_key = format!("{SYNC_STATE_PREFIX}{id}/{name}");
            let state: FileSyncState = match req.storage_get(&state_key).await? {
                Some(e) => serde_json::from_slice(&e.value).unwrap_or_default(),
                None => FileSyncState::default(),
            };
            if !sync_target_due(now, target.auto_sync_interval_seconds, &state) {
                report.skipped += 1;
                continue;
            }
            report.attempted += 1;
            match inner.run_sync_push(req, &id, &name, "scheduler").await {
                Ok(_) => report.succeeded += 1,
                Err(e) => {
                    report.failed += 1;
                    log::warn!("files/sync: tick push {id}/{name} failed: {e:?}");
                }
            }
        }
    }
    Ok(report)
}

/// True when the scheduler should fire this target on the current
/// tick: cadence window elapsed AND any exponential-backoff window
/// has cleared. Pure function so the scheduler tests can drive it
/// without a mount.
pub fn sync_target_due(now: u64, interval_secs: u64, state: &FileSyncState) -> bool {
    if state.next_retry_at_unix > now {
        return false;
    }
    if state.last_attempt_at_unix == 0 {
        return true;
    }
    now.saturating_sub(state.last_attempt_at_unix) >= interval_secs
}

/// Dispatch a push by transport kind. Single source of truth shared
/// by the manual handler, the `sync_on_write` inline-push path, and
/// the periodic scheduler.
fn dispatch_push(target: &FileSyncTarget, bytes: &[u8]) -> Result<(), RvError> {
    match target.kind.as_str() {
        "local-fs" => push_local_fs(target, bytes),
        "smb" => {
            #[cfg(feature = "files_smb")]
            {
                crate::smb::push_smb(target, bytes)
            }
            #[cfg(not(feature = "files_smb"))]
            {
                Err(RvError::ErrString("sync target kind `smb` requires building with --features files_smb".into()))
            }
        }
        "sftp" => {
            #[cfg(feature = "files_ssh_sync")]
            {
                crate::ssh_sync::push_sftp(target, bytes)
            }
            #[cfg(not(feature = "files_ssh_sync"))]
            {
                Err(RvError::ErrString(
                    "sync target kind `sftp` requires building with --features files_ssh_sync".into(),
                ))
            }
        }
        "scp" => {
            #[cfg(feature = "files_ssh_sync")]
            {
                crate::ssh_sync::push_scp(target, bytes)
            }
            #[cfg(not(feature = "files_ssh_sync"))]
            {
                Err(RvError::ErrString(
                    "sync target kind `scp` requires building with --features files_ssh_sync".into(),
                ))
            }
        }
        other => Err(RvError::ErrString(format!("sync target kind `{other}` is not supported yet"))),
    }
}

/// Maximum backoff after a streak of failed pushes — 15 minutes.
/// Picked so a target that's been broken for hours isn't slamming
/// the network every tick, while still recovering reasonably quickly
/// once the underlying issue is fixed.
const MAX_BACKOFF_SECS: u64 = 15 * 60;

/// Exponential backoff: `2^failures` seconds, capped at
/// `MAX_BACKOFF_SECS`. First failure waits 2s before the next
/// scheduler-driven retry; tenth failure caps at 15 minutes.
pub fn backoff_secs(consecutive_failures: u32) -> u64 {
    if consecutive_failures == 0 {
        return 0;
    }
    let shift = consecutive_failures.min(20); // u64 wraparound guard
    let candidate = 1u64.checked_shl(shift).unwrap_or(MAX_BACKOFF_SECS);
    candidate.min(MAX_BACKOFF_SECS)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// `<path>.<pid>.tmp` + rename so a concurrent reader of the target
/// never sees a partially-written file.
fn push_local_fs(target: &FileSyncTarget, bytes: &[u8]) -> Result<(), RvError> {
    use std::{fs, io::Write, path::PathBuf};
    if target.target_path.trim().is_empty() {
        return Err(RvError::ErrString("target_path is empty".into()));
    }
    let dest = PathBuf::from(&target.target_path);
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| RvError::ErrString(format!("create_dir_all({}): {e}", parent.display())))?;
        }
    }
    let tmp = dest.with_extension(format!("bvsync.{}.tmp", std::process::id()));
    {
        let mut f =
            fs::File::create(&tmp).map_err(|e| RvError::ErrString(format!("create({}): {e}", tmp.display())))?;
        f.write_all(bytes).map_err(|e| RvError::ErrString(format!("write({}): {e}", tmp.display())))?;
        f.sync_all().ok();
    }
    fs::rename(&tmp, &dest)
        .map_err(|e| RvError::ErrString(format!("rename({} -> {}): {e}", tmp.display(), dest.display())))?;

    if !target.mode.is_empty() {
        apply_unix_mode(&dest, &target.mode)?;
    }
    Ok(())
}

#[cfg(unix)]
fn apply_unix_mode(path: &std::path::Path, mode: &str) -> Result<(), RvError> {
    use std::{fs, os::unix::fs::PermissionsExt};
    let trimmed = mode.trim_start_matches("0o").trim_start_matches('0');
    let m = if trimmed.is_empty() {
        0
    } else {
        u32::from_str_radix(trimmed, 8).map_err(|e| RvError::ErrString(format!("invalid mode `{mode}`: {e}")))?
    };
    let perms = fs::Permissions::from_mode(m);
    fs::set_permissions(path, perms).map_err(|e| RvError::ErrString(format!("chmod({}): {e}", path.display())))
}

#[cfg(not(unix))]
fn apply_unix_mode(_path: &std::path::Path, _mode: &str) -> Result<(), RvError> {
    // On Windows the `mode` field is advisory and skipped. Operators
    // who need ACLs should manage them out-of-band.
    Ok(())
}

fn get_tags(req: &Request) -> Vec<String> {
    // `CommaStringSlice` resolves to a JSON array of strings at the
    // field layer, but callers can also pass a plain comma string; be
    // lenient in both directions.
    match req.get_data("tags") {
        Ok(Value::Array(a)) => {
            a.into_iter().filter_map(|v| v.as_str().map(|s| s.trim().to_string())).filter(|s| !s.is_empty()).collect()
        }
        Ok(Value::String(s)) => s.split(',').map(|p| p.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        _ => Vec::new(),
    }
}

// ── Handlers ───────────────────────────────────────────────────────

#[maybe_async::maybe_async]
impl FilesBackendInner {
    pub async fn handle_list(&self, _backend: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let keys = req.storage_list(META_PREFIX).await?;
        Ok(Some(Response::list_response(&keys)))
    }

    /// Re-point every file whose `resource` field matches `old_resource`
    /// (case-insensitive) at `new_resource`. Only the `resource` field
    /// and `updated_at` are rewritten — the blob, sha256, versions, and
    /// sync targets are left exactly as they are (files are keyed by
    /// UUID, which does not change). Used by the resource-rename flow so
    /// a renamed resource keeps its attached files.
    ///
    /// Returns `{ "moved": <count> }`. A no-op (no matches, or old ==
    /// new) returns `moved: 0` without error.
    pub async fn handle_repoint_resource(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let old_resource = get_str(req, "old_resource");
        let new_resource = get_str(req, "new_resource");
        if old_resource.trim().is_empty() {
            return Err(bv_error_string!("old_resource is required"));
        }
        if new_resource.trim().is_empty() {
            return Err(bv_error_string!("new_resource is required"));
        }

        let mut moved = 0u64;
        if !old_resource.eq_ignore_ascii_case(&new_resource) {
            // Resolve the audit actor once — the admin file audit log
            // records who re-pointed each file (parallel to create /
            // update / delete / restore).
            let audit_actor = crate::kernel_api::identity::caller_audit_actor(req);
            let ids = req.storage_list(META_PREFIX).await?;
            for id in ids {
                let Some(mut entry) = self.load_entry(req, &id).await? else {
                    continue;
                };
                if !entry.resource.eq_ignore_ascii_case(&old_resource) {
                    continue;
                }
                entry.resource = new_resource.clone();
                entry.updated_at = now_rfc3339();
                let meta_key = format!("{META_PREFIX}{id}");
                req.storage_put(&StorageEntry { key: meta_key, value: serde_json::to_vec(&entry)? }).await?;

                // Operator-facing per-file timeline.
                let hist = FileHistoryEntry {
                    ts: now_rfc3339(),
                    user: caller_username(req),
                    op: "rename".to_string(),
                    changed_fields: vec!["resource".to_string()],
                };
                let hist_key = format!("{HIST_PREFIX}{id}/{}", hist_seq());
                req.storage_put(&StorageEntry { key: hist_key, value: serde_json::to_vec(&hist)? }).await?;

                // Admin audit log — who moved the file, when, and the
                // old → new resource it moved between.
                if let Some(core) = Some(self.core.clone()) {
                    record_file_audit(
                        &core,
                        &audit_actor,
                        "rename",
                        &id,
                        &entry.name,
                        &format!("resource {old_resource} -> {new_resource}"),
                    )
                    .await;
                }
                moved += 1;
            }
        }

        let mut data = Map::new();
        data.insert("moved".to_string(), Value::from(moved));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_create(&self, _backend: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let content_b64 = get_str(req, "content_base64");
        let bytes = decode_content(&content_b64)?;

        let id = generate_uuid();
        let now = now_rfc3339();

        let entry = FileEntry {
            id: id.clone(),
            name: get_str(req, "name"),
            resource: get_str(req, "resource"),
            folder: normalize_folder(&get_str(req, "folder"))?,
            mime_type: get_str(req, "mime_type"),
            size_bytes: bytes.len() as u64,
            sha256: sha256_hex(&bytes),
            tags: get_tags(req),
            notes: get_str(req, "notes"),
            created_at: now.clone(),
            updated_at: now,
        };

        self.write_entry_and_blob(req, &id, &entry, &bytes, None, "create").await?;

        // Stamp ownership inline — post_route cannot because the new
        // id is only known here. Uses the same caller_audit_actor
        // fallback as KV / resource owners so root-token writes stamp
        // `"root"` rather than orphan the record.
        // The namespace scoping of the owner-record key happens inside the
        // identity service: a file created inside a namespace must not stamp
        // (or collide with) a root owner record, and that keying is the
        // identity module's to know.
        let audit_actor = crate::kernel_api::identity::caller_audit_actor(req);
        if let Some(identity) = self.core.identity() {
            let _ = identity
                .record_owner_if_absent(ObjectKind::File, &id, req.namespace_path.as_deref(), &audit_actor)
                .await;
        }

        // Admin audit log — parallel to the per-file history write
        // in `write_entry_and_blob`. Uses the same caller_audit_actor
        // fallback so root-token writes show up as `"root"`.
        if let Some(core) = Some(self.core.clone()) {
            record_file_audit(&core, &audit_actor, "create", &id, &entry.name, "").await;
        }

        let mut data = Map::new();
        data.insert("id".into(), Value::String(id));
        data.insert("size_bytes".into(), Value::from(entry.size_bytes));
        data.insert("sha256".into(), Value::String(entry.sha256));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_read(&self, _backend: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let id = get_str(req, "id");
        match self.load_entry(req, &id).await? {
            Some(entry) => {
                let data = serde_json::to_value(&entry)?.as_object().cloned().unwrap_or_default();
                Ok(Some(Response::data_response(Some(data))))
            }
            None => Ok(None),
        }
    }

    pub async fn handle_content_read(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let id = get_str(req, "id");
        let Some(entry) = self.load_entry(req, &id).await? else {
            return Ok(None);
        };
        let blob_key = format!("{BLOB_PREFIX}{id}");
        let blob = req
            .storage_get(&blob_key)
            .await?
            .ok_or(RvError::ErrResponse("file content missing from storage".into()))?;

        // Integrity check: the metadata's SHA-256 must match the blob
        // we just read. A mismatch here means either storage corruption
        // or an out-of-band write; surface it as an error rather than
        // returning potentially-wrong bytes.
        let computed = sha256_hex(&blob.value);
        if !entry.sha256.is_empty() && computed != entry.sha256 {
            return Err(RvError::ErrString(format!(
                "file {id}: content hash mismatch (metadata={}, actual={})",
                entry.sha256, computed
            )));
        }

        let mut data = Map::new();
        data.insert("id".into(), Value::String(id));
        data.insert("mime_type".into(), Value::String(entry.mime_type));
        data.insert("size_bytes".into(), Value::from(entry.size_bytes));
        data.insert("content_base64".into(), Value::String(STANDARD.encode(&blob.value)));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_write(&self, _backend: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let id = get_str(req, "id");
        let content_b64 = get_str(req, "content_base64");
        let bytes = decode_content(&content_b64)?;

        let previous = self.load_entry(req, &id).await?;

        let now = now_rfc3339();
        let created_at = previous.as_ref().map(|e| e.created_at.clone()).unwrap_or_else(|| now.clone());

        // For a metadata field that the caller omitted, fall back to
        // the previous value so `PUT` with only `content_base64` works
        // as "replace content, keep metadata". Empty-string on a first
        // write just stays empty.
        let merge_str = |new: &str, old: Option<&str>| -> String {
            if !new.is_empty() {
                new.to_string()
            } else {
                old.unwrap_or("").to_string()
            }
        };
        let new_tags_raw = get_tags(req);
        let tags = if !new_tags_raw.is_empty() || previous.is_none() {
            new_tags_raw
        } else {
            previous.as_ref().map(|e| e.tags.clone()).unwrap_or_default()
        };

        let entry = FileEntry {
            id: id.clone(),
            name: merge_str(&get_str(req, "name"), previous.as_ref().map(|e| e.name.as_str())),
            resource: merge_str(&get_str(req, "resource"), previous.as_ref().map(|e| e.resource.as_str())),
            // Omitted/empty keeps the current folder; moving to the root
            // goes through `files/<id>/move`.
            folder: merge_str(
                &normalize_folder(&get_str(req, "folder"))?,
                previous.as_ref().map(|e| e.folder.as_str()),
            ),
            mime_type: merge_str(&get_str(req, "mime_type"), previous.as_ref().map(|e| e.mime_type.as_str())),
            size_bytes: bytes.len() as u64,
            sha256: sha256_hex(&bytes),
            tags,
            notes: merge_str(&get_str(req, "notes"), previous.as_ref().map(|e| e.notes.as_str())),
            created_at,
            updated_at: now,
        };
        let op_label = if previous.is_some() { "update" } else { "create" };

        self.write_entry_and_blob(req, &id, &entry, &bytes, previous.as_ref(), op_label).await?;

        // Admin audit log. Summarize the change set the same way the
        // per-file history does: metadata field names + "content" when
        // the hash moved. Record nothing on a no-op write (same
        // fields, same SHA) so the audit page stays signal-heavy.
        if let Some(core) = Some(self.core.clone()) {
            let actor = crate::kernel_api::identity::caller_audit_actor(req);
            let mut changed = diff_field_names(previous.as_ref(), &entry);
            let content_changed = previous.as_ref().map(|p| p.sha256 != entry.sha256).unwrap_or(false);
            if content_changed {
                changed.push("content".to_string());
                changed.sort();
                changed.dedup();
            }
            if op_label == "create" || !changed.is_empty() {
                let details = if changed.is_empty() { String::new() } else { format!("fields={}", changed.join(",")) };
                record_file_audit(&core, &actor, op_label, &id, &entry.name, &details).await;
            }
        }

        // sync_on_write: fire an inline push to every target whose
        // flag is set. Failure does NOT roll back the content write
        // (the bytes are already persisted) — the failure lands on
        // the target's FileSyncState and the next periodic tick
        // retries with backoff. We surface the per-target outcome
        // in the response so an operator-driven write knows whether
        // the inline push succeeded without a separate poll.
        let inline_pushes = self.run_sync_on_write(req, &id).await;

        let mut data = Map::new();
        data.insert("id".into(), Value::String(id));
        data.insert("size_bytes".into(), Value::from(entry.size_bytes));
        data.insert("sha256".into(), Value::String(entry.sha256));
        if !inline_pushes.is_empty() {
            data.insert(
                "sync_on_write".into(),
                Value::Array(
                    inline_pushes
                        .into_iter()
                        .map(|(name, ok, err)| {
                            let mut o = Map::new();
                            o.insert("name".into(), Value::String(name));
                            o.insert("ok".into(), Value::Bool(ok));
                            if let Some(e) = err {
                                o.insert("error".into(), Value::String(e));
                            }
                            Value::Object(o)
                        })
                        .collect(),
                ),
            );
        }
        Ok(Some(Response::data_response(Some(data))))
    }

    /// Run the inline `sync_on_write` push for every target on this
    /// file that has the flag set. Returns one tuple per target:
    /// `(name, ok, optional_error_message)`. Never errors — the
    /// caller carries the report into the response so the operator
    /// sees per-target outcomes, but no individual transport failure
    /// rolls back the file write that just happened.
    pub async fn run_sync_on_write(&self, req: &mut Request, id: &str) -> Vec<(String, bool, Option<String>)> {
        let mut out: Vec<(String, bool, Option<String>)> = Vec::new();
        let prefix = format!("{SYNC_PREFIX}{id}/");
        let names = match req.storage_list(&prefix).await {
            Ok(v) => v,
            Err(_) => return out,
        };
        for name in names {
            let cfg_key = format!("{SYNC_PREFIX}{id}/{name}");
            let target: FileSyncTarget = match req.storage_get(&cfg_key).await {
                Ok(Some(e)) => match serde_json::from_slice(&e.value) {
                    Ok(t) => t,
                    Err(_) => continue,
                },
                _ => continue,
            };
            if !target.sync_on_write {
                continue;
            }
            match self.run_sync_push(req, id, &name, "on_write").await {
                Ok(_) => out.push((name, true, None)),
                Err(e) => out.push((name, false, Some(format!("{e}")))),
            }
        }
        out
    }

    pub async fn handle_delete(&self, _backend: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let id = get_str(req, "id");

        // Snapshot the name before wiping metadata so the admin
        // audit entry still has a usable label after the delete.
        let name_snapshot = self.load_entry(req, &id).await.ok().flatten().map(|e| e.name).unwrap_or_default();

        // Record the delete in the history log *before* wiping the
        // metadata — consistent with the resource module. The entry
        // stays available until the `hist/<id>/` prefix is purged.
        let hist = FileHistoryEntry {
            ts: now_rfc3339(),
            user: caller_username(req),
            op: "delete".to_string(),
            changed_fields: Vec::new(),
        };
        let hist_key = format!("{HIST_PREFIX}{id}/{}", hist_seq());
        let hist_entry = StorageEntry { key: hist_key, value: serde_json::to_string(&hist)?.into_bytes() };
        req.storage_put(&hist_entry).await?;

        let meta_key = format!("{META_PREFIX}{id}");
        let blob_key = format!("{BLOB_PREFIX}{id}");
        req.storage_delete(&meta_key).await?;
        req.storage_delete(&blob_key).await?;

        // Clean up any sync-target configs + sync-state records so a
        // later file with the same id (unlikely with UUIDs, but
        // deterministic) wouldn't inherit stale sync history. Uses
        // `storage_list` to enumerate because there's no "delete
        // prefix" primitive on the view. Errors are logged and
        // swallowed — the file delete itself already succeeded, and
        // leaving a dangling sync record never widens access.
        let sync_prefix = format!("{SYNC_PREFIX}{id}/");
        if let Ok(names) = req.storage_list(&sync_prefix).await {
            for n in names {
                let _ = req.storage_delete(&format!("{sync_prefix}{n}")).await;
            }
        }
        let state_prefix = format!("{SYNC_STATE_PREFIX}{id}/");
        if let Ok(names) = req.storage_list(&state_prefix).await {
            for n in names {
                let _ = req.storage_delete(&format!("{state_prefix}{n}")).await;
            }
        }

        // Version index + historical blobs. Same contract as sync
        // records: errors during the sweep are logged implicitly
        // (swallowed here) because the file delete already succeeded,
        // and a dangling version blob can never widen access — its
        // owner/share records are gone.
        let _ = req.storage_delete(&format!("{VMETA_PREFIX}{id}")).await;
        let vblob_prefix = format!("{VBLOB_PREFIX}{id}/");
        if let Ok(names) = req.storage_list(&vblob_prefix).await {
            for n in names {
                let _ = req.storage_delete(&format!("{vblob_prefix}{n}")).await;
            }
        }

        // Admin audit.
        if let Some(core) = Some(self.core.clone()) {
            let actor = crate::kernel_api::identity::caller_audit_actor(req);
            record_file_audit(&core, &actor, "delete", &id, &name_snapshot, "").await;
        }

        Ok(None)
    }

    pub async fn handle_history(&self, _backend: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let id = get_str(req, "id");
        let prefix = format!("{HIST_PREFIX}{id}/");
        let keys = req.storage_list(&prefix).await?;

        let mut entries: Vec<FileHistoryEntry> = Vec::with_capacity(keys.len());
        for k in keys {
            let full = format!("{prefix}{k}");
            if let Some(se) = req.storage_get(&full).await? {
                if let Ok(h) = serde_json::from_slice::<FileHistoryEntry>(&se.value) {
                    entries.push(h);
                }
            }
        }
        // Newest first (hist keys sort oldest-first by construction).
        entries.reverse();

        let mut data = Map::new();
        data.insert("id".into(), Value::String(id));
        data.insert("entries".into(), serde_json::to_value(&entries)?);
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_sync_list(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let id = get_str(req, "id");
        let prefix = format!("{SYNC_PREFIX}{id}/");
        let names = req.storage_list(&prefix).await?;

        let mut targets: Vec<Map<String, Value>> = Vec::with_capacity(names.len());
        for n in &names {
            let key = format!("{prefix}{n}");
            if let Some(se) = req.storage_get(&key).await? {
                if let Ok(t) = serde_json::from_slice::<FileSyncTarget>(&se.value) {
                    let mut entry = serde_json::to_value(&t)?.as_object().cloned().unwrap_or_default();
                    // Never re-disclose secret-shaped fields; surface
                    // booleans so the GUI can show "set / not set"
                    // without round-tripping the secret.
                    let smb_pw_set = !t.smb_password.is_empty();
                    let ssh_pw_set = !t.ssh_password.is_empty();
                    let ssh_key_set = !t.ssh_private_key.is_empty();
                    let ssh_passphrase_set = !t.ssh_passphrase.is_empty();
                    entry.remove("smb_password");
                    entry.remove("ssh_password");
                    entry.remove("ssh_private_key");
                    entry.remove("ssh_passphrase");
                    entry.insert("smb_password_set".into(), Value::Bool(smb_pw_set));
                    entry.insert("ssh_password_set".into(), Value::Bool(ssh_pw_set));
                    entry.insert("ssh_private_key_set".into(), Value::Bool(ssh_key_set));
                    entry.insert("ssh_passphrase_set".into(), Value::Bool(ssh_passphrase_set));
                    // Attach state so the GUI doesn't need a second call.
                    let state_key = format!("{SYNC_STATE_PREFIX}{id}/{n}");
                    let state: FileSyncState = match req.storage_get(&state_key).await? {
                        Some(ss) => serde_json::from_slice(&ss.value).unwrap_or_default(),
                        None => FileSyncState::default(),
                    };
                    entry.insert("state".into(), serde_json::to_value(&state).unwrap_or(Value::Null));
                    targets.push(entry);
                }
            }
        }

        let mut data = Map::new();
        data.insert("id".into(), Value::String(id));
        data.insert("targets".into(), Value::Array(targets.into_iter().map(Value::Object).collect()));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_sync_write(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let id = get_str(req, "id");
        let name = get_str(req, "name");
        if id.trim().is_empty() || name.trim().is_empty() {
            return Err(RvError::ErrString("id and name are required".into()));
        }
        let kind = get_str(req, "kind");
        let target_path = get_str(req, "target_path");
        let mode = get_str(req, "mode");
        let sync_on_write = req.get_data("sync_on_write").ok().and_then(|v| v.as_bool()).unwrap_or(false);
        let auto_sync_interval_seconds =
            req.get_data("auto_sync_interval_seconds").ok().and_then(|v| v.as_u64()).unwrap_or(0);
        let smb_username = get_str(req, "smb_username");
        let smb_password = get_str(req, "smb_password");
        let smb_domain = get_str(req, "smb_domain");
        let ssh_username = get_str(req, "ssh_username");
        let ssh_password = get_str(req, "ssh_password");
        let ssh_private_key = get_str(req, "ssh_private_key");
        let ssh_passphrase = get_str(req, "ssh_passphrase");
        let ssh_host_key_fingerprint = get_str(req, "ssh_host_key_fingerprint");

        if kind.is_empty() || target_path.is_empty() {
            return Err(RvError::ErrString("kind and target_path are required".into()));
        }
        // Validate kind up front so operators don't save configs that
        // fail later. `local-fs` and `smb` are supported; SCP / SFTP
        // remain Phase 6 follow-ons.
        match kind.as_str() {
            "local-fs" => {}
            "smb" => {
                if smb_username.trim().is_empty() {
                    return Err(RvError::ErrString("smb: smb_username is required when kind = smb".into()));
                }
                if smb_password.is_empty() {
                    return Err(RvError::ErrString("smb: smb_password is required when kind = smb".into()));
                }
                // Validate the URL shape now so the operator gets an
                // immediate config error instead of a push-time
                // failure later.
                #[cfg(feature = "files_smb")]
                {
                    let _ = super::files::smb::validate_target_path(&target_path)?;
                }
                // When the build doesn't include `files_smb`, we
                // still accept `kind = "smb"` so configs round-trip
                // across builds with different feature sets — the
                // push handler emits the not-compiled-in error.
            }
            "sftp" | "scp" => {
                if ssh_username.trim().is_empty() && !target_path.contains('@') {
                    return Err(RvError::ErrString(format!("{kind}: ssh_username (or user@ in URL) is required")));
                }
                if ssh_password.is_empty() && ssh_private_key.is_empty() {
                    return Err(RvError::ErrString(format!(
                        "{kind}: at least one of ssh_password / ssh_private_key is required"
                    )));
                }
                #[cfg(feature = "files_ssh_sync")]
                {
                    if kind == "sftp" {
                        crate::ssh_sync::validate_target_path_sftp(&target_path)?;
                    } else {
                        crate::ssh_sync::validate_target_path_scp(&target_path)?;
                    }
                }
                // Same pattern as smb: configs round-trip across
                // builds; the push handler emits the not-compiled-in
                // error if the feature is off.
            }
            other => {
                return Err(RvError::ErrString(format!(
                    "sync target kind `{other}` is not supported yet; available: local-fs, smb, sftp, scp"
                )));
            }
        }

        // The file must exist — don't create dangling sync records.
        if self.load_entry(req, &id).await?.is_none() {
            return Err(RvError::ErrString(format!("file {id} not found")));
        }

        let now = now_rfc3339();
        let existing_key = format!("{SYNC_PREFIX}{id}/{name}");
        let created_at = match req.storage_get(&existing_key).await? {
            Some(se) => serde_json::from_slice::<FileSyncTarget>(&se.value)
                .map(|t| t.created_at)
                .unwrap_or_else(|_| now.clone()),
            None => now.clone(),
        };

        // Preserve the existing barrier-encrypted secret fields if
        // the operator did not supply new values — same
        // write-only-on-update pattern the LDAP engine uses for
        // `bindpass`. We do this for every secret-shaped field
        // across every transport in one pass so the read API can
        // safely redact the lot.
        let existing_target: Option<FileSyncTarget> = req
            .storage_get(&existing_key)
            .await?
            .and_then(|se| serde_json::from_slice::<FileSyncTarget>(&se.value).ok());
        let smb_password = if smb_password.is_empty() {
            existing_target.as_ref().map(|t| t.smb_password.clone()).unwrap_or_default()
        } else {
            smb_password
        };
        let ssh_password = if ssh_password.is_empty() {
            existing_target.as_ref().map(|t| t.ssh_password.clone()).unwrap_or_default()
        } else {
            ssh_password
        };
        let ssh_private_key = if ssh_private_key.is_empty() {
            existing_target.as_ref().map(|t| t.ssh_private_key.clone()).unwrap_or_default()
        } else {
            ssh_private_key
        };
        let ssh_passphrase = if ssh_passphrase.is_empty() {
            existing_target.as_ref().map(|t| t.ssh_passphrase.clone()).unwrap_or_default()
        } else {
            ssh_passphrase
        };

        let target = FileSyncTarget {
            name: name.clone(),
            kind,
            target_path,
            auto_sync_interval_seconds,
            smb_username,
            smb_password,
            smb_domain,
            ssh_username,
            ssh_password,
            ssh_private_key,
            ssh_passphrase,
            ssh_host_key_fingerprint,
            mode,
            sync_on_write,
            created_at,
            updated_at: now,
        };
        let entry = StorageEntry { key: existing_key, value: serde_json::to_vec(&target)? };
        req.storage_put(&entry).await?;
        Ok(None)
    }

    pub async fn handle_sync_delete(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let id = get_str(req, "id");
        let name = get_str(req, "name");
        let key = format!("{SYNC_PREFIX}{id}/{name}");
        let state_key = format!("{SYNC_STATE_PREFIX}{id}/{name}");
        req.storage_delete(&key).await?;
        req.storage_delete(&state_key).await?;
        Ok(None)
    }

    /// Manual scheduler tick. Same sweep the periodic scheduler
    /// runs, but on demand. Returns the count of pushes attempted /
    /// succeeded / failed for operator visibility.
    pub async fn handle_sync_tick(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let report = run_sync_tick_for_storage(self, req).await?;
        let mut data = Map::new();
        data.insert("attempted".into(), Value::Number(report.attempted.into()));
        data.insert("succeeded".into(), Value::Number(report.succeeded.into()));
        data.insert("failed".into(), Value::Number(report.failed.into()));
        data.insert("skipped".into(), Value::Number(report.skipped.into()));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_sync_push(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let id = get_str(req, "id");
        let name = get_str(req, "name");
        if id.trim().is_empty() || name.trim().is_empty() {
            return Err(RvError::ErrString("id and name are required".into()));
        }
        let outcome = self.run_sync_push(req, &id, &name, "manual").await?;
        let mut data = Map::new();
        data.insert("id".into(), Value::String(id));
        data.insert("name".into(), Value::String(name));
        data.insert("status".into(), Value::String("pushed".into()));
        data.insert("sha256".into(), Value::String(outcome.sha256));
        Ok(Some(Response::data_response(Some(data))))
    }

    /// Reusable push-and-update-state helper. Used by the manual
    /// `POST /sync/<name>/push` endpoint, by the `sync_on_write`
    /// inline-push path on file content updates, and by the periodic
    /// scheduler tick. `source` is recorded on the state record so an
    /// operator can tell which path produced the most recent attempt.
    pub async fn run_sync_push(
        &self,
        req: &mut Request,
        id: &str,
        name: &str,
        source: &str,
    ) -> Result<SyncPushOutcome, RvError> {
        let cfg_key = format!("{SYNC_PREFIX}{id}/{name}");
        let Some(cfg_raw) = req.storage_get(&cfg_key).await? else {
            return Err(RvError::ErrString(format!("sync target `{name}` not configured for file {id}")));
        };
        let target: FileSyncTarget = serde_json::from_slice(&cfg_raw.value)?;

        let entry =
            self.load_entry(req, id).await?.ok_or_else(|| RvError::ErrString(format!("file {id} not found")))?;
        let blob = req
            .storage_get(&format!("{BLOB_PREFIX}{id}"))
            .await?
            .ok_or_else(|| RvError::ErrString("file content missing".into()))?;

        let state_key = format!("{SYNC_STATE_PREFIX}{id}/{name}");
        let mut state: FileSyncState = match req.storage_get(&state_key).await? {
            Some(ss) => serde_json::from_slice(&ss.value).unwrap_or_default(),
            None => FileSyncState::default(),
        };

        let push_result = dispatch_push(&target, &blob.value);
        let now_rfc = now_rfc3339();
        let now_unix = unix_now();
        state.last_attempt_at_unix = now_unix;
        state.last_attempt_source = source.to_string();
        match push_result {
            Ok(()) => {
                state.last_success_at = now_rfc;
                state.last_success_sha256 = entry.sha256.clone();
                state.last_error.clear();
                state.last_failure_at.clear();
                state.consecutive_failures = 0;
                state.next_retry_at_unix = 0;
                let ss = StorageEntry { key: state_key, value: serde_json::to_vec(&state)? };
                req.storage_put(&ss).await?;
                Ok(SyncPushOutcome { sha256: entry.sha256 })
            }
            Err(e) => {
                state.last_failure_at = now_rfc;
                state.last_error = e.to_string();
                state.consecutive_failures = state.consecutive_failures.saturating_add(1);
                state.next_retry_at_unix = now_unix.saturating_add(backoff_secs(state.consecutive_failures));
                let ss = StorageEntry { key: state_key, value: serde_json::to_vec(&state)? };
                // Record failure state before surfacing the error so
                // the GUI's Sync tab + the scheduler's next decision
                // both see the latest attempt outcome.
                let _ = req.storage_put(&ss).await;
                Err(e)
            }
        }
    }

    pub async fn handle_versions_list(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let id = get_str(req, "id");
        let vmeta = self.load_version_meta(req, &id).await?;
        let mut data = Map::new();
        data.insert("id".into(), Value::String(id));
        data.insert("current_version".into(), Value::from(vmeta.current_version));
        data.insert("versions".into(), serde_json::to_value(&vmeta.versions)?);
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_version_read(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let id = get_str(req, "id");
        let version: u64 = get_str(req, "version")
            .parse()
            .map_err(|_| RvError::ErrString("version must be a positive integer".into()))?;
        let vmeta = self.load_version_meta(req, &id).await?;
        let Some(v) = vmeta.versions.iter().find(|v| v.version == version) else {
            return Ok(None);
        };
        let data = serde_json::to_value(v)?.as_object().cloned().unwrap_or_default();
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_version_content_read(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let id = get_str(req, "id");
        let version: u64 = get_str(req, "version")
            .parse()
            .map_err(|_| RvError::ErrString("version must be a positive integer".into()))?;
        let vmeta = self.load_version_meta(req, &id).await?;
        let Some(info) = vmeta.versions.iter().find(|v| v.version == version).cloned() else {
            return Ok(None);
        };
        let blob_key = format!("{VBLOB_PREFIX}{id}/{version:020}");
        let blob = req
            .storage_get(&blob_key)
            .await?
            .ok_or(RvError::ErrString("historical content missing from storage".into()))?;
        // Integrity: recompute and compare against the recorded hash.
        let computed = sha256_hex(&blob.value);
        if computed != info.sha256 {
            return Err(RvError::ErrString(format!(
                "file {id} version {version}: content hash mismatch (metadata={}, actual={computed})",
                info.sha256
            )));
        }
        let mut data = Map::new();
        data.insert("id".into(), Value::String(id));
        data.insert("version".into(), Value::from(version));
        data.insert("mime_type".into(), Value::String(info.mime_type));
        data.insert("size_bytes".into(), Value::from(info.size_bytes));
        data.insert("content_base64".into(), Value::String(STANDARD.encode(&blob.value)));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_version_restore(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let id = get_str(req, "id");
        let version: u64 = get_str(req, "version")
            .parse()
            .map_err(|_| RvError::ErrString("version must be a positive integer".into()))?;

        let vmeta = self.load_version_meta(req, &id).await?;
        let Some(info) = vmeta.versions.iter().find(|v| v.version == version).cloned() else {
            return Err(RvError::ErrString(format!("no version {version} retained for file {id}")));
        };
        let blob_key = format!("{VBLOB_PREFIX}{id}/{version:020}");
        let blob = req
            .storage_get(&blob_key)
            .await?
            .ok_or(RvError::ErrString("historical content missing from storage".into()))?;

        // Build the restored FileEntry by combining the current
        // metadata (to preserve tags / notes / resource / name as they
        // are today) with the restored version's size_bytes / sha256
        // / mime_type. Name from the snapshot is informational only —
        // we keep the current name to avoid surprise renames on
        // restore. Operators who want the old name can rename after.
        let previous =
            self.load_entry(req, &id).await?.ok_or_else(|| RvError::ErrString(format!("file {id} not found")))?;
        let now = now_rfc3339();
        let restored = FileEntry {
            id: previous.id.clone(),
            name: previous.name.clone(),
            resource: previous.resource.clone(),
            folder: previous.folder.clone(),
            mime_type: if !info.mime_type.is_empty() { info.mime_type.clone() } else { previous.mime_type.clone() },
            size_bytes: info.size_bytes,
            sha256: info.sha256.clone(),
            tags: previous.tags.clone(),
            notes: previous.notes.clone(),
            created_at: previous.created_at.clone(),
            updated_at: now,
        };
        // Piggyback on the regular write path so the displaced
        // content is itself snapshotted (restore is reversible).
        self.write_entry_and_blob(req, &id, &restored, &blob.value, Some(&previous), "restore").await?;

        // Admin audit — include the version number so the operator
        // can see which snapshot was promoted.
        if let Some(core) = Some(self.core.clone()) {
            let actor = crate::kernel_api::identity::caller_audit_actor(req);
            let details = format!("version=v{version}");
            record_file_audit(&core, &actor, "restore", &id, &restored.name, &details).await;
        }

        let mut data = Map::new();
        data.insert("id".into(), Value::String(id));
        data.insert("restored_version".into(), Value::from(version));
        data.insert("sha256".into(), Value::String(restored.sha256));
        Ok(Some(Response::data_response(Some(data))))
    }

    // ── Folders ───────────────────────────────────────────────────

    /// Every folder: registered ones plus those implied by a file's
    /// `folder` field, each with its ancestors. Sorted.
    async fn collect_folders(&self, req: &mut Request) -> Result<std::collections::BTreeSet<String>, RvError> {
        let mut all = std::collections::BTreeSet::new();
        for k in req.storage_list(FOLDER_PREFIX).await? {
            if let Some(se) = req.storage_get(&format!("{FOLDER_PREFIX}{k}")).await? {
                if let Ok(f) = serde_json::from_slice::<FolderEntry>(&se.value) {
                    all.extend(folder_with_ancestors(&f.path));
                }
            }
        }
        for id in req.storage_list(META_PREFIX).await? {
            if let Some(entry) = self.load_entry(req, &id).await? {
                all.extend(folder_with_ancestors(&entry.folder));
            }
        }
        Ok(all)
    }

    pub async fn handle_folder_list(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let folders = self.collect_folders(req).await?;
        let mut data = Map::new();
        data.insert("folders".into(), Value::Array(folders.into_iter().map(Value::String).collect()));
        Ok(Some(Response::data_response(Some(data))))
    }

    async fn register_folder(&self, req: &mut Request, path: &str, actor: &str) -> Result<(), RvError> {
        let key = folder_key(path);
        if req.storage_get(&key).await?.is_some() {
            return Ok(());
        }
        let rec = FolderEntry { path: path.to_string(), created_at: now_rfc3339(), created_by: actor.to_string() };
        req.storage_put(&StorageEntry { key, value: serde_json::to_vec(&rec)? }).await
    }

    pub async fn handle_folder_create(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let path = normalize_folder(&get_str(req, "path"))?;
        if path.is_empty() {
            return Err(bv_error_string!("path is required"));
        }
        let actor = crate::kernel_api::identity::caller_audit_actor(req);
        for p in folder_with_ancestors(&path) {
            self.register_folder(req, &p, &actor).await?;
        }
        let mut data = Map::new();
        data.insert("path".into(), Value::String(path));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_folder_rename(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let old = normalize_folder(&get_str(req, "old_path"))?;
        let new = normalize_folder(&get_str(req, "new_path"))?;
        if old.is_empty() || new.is_empty() {
            return Err(bv_error_string!("old_path and new_path are required"));
        }
        if old == new {
            return Err(bv_error_string!("new_path is the same as old_path"));
        }
        if folder_in_subtree(&new, &old) {
            return Err(bv_error_string!("a folder cannot be moved into itself"));
        }
        let existing = self.collect_folders(req).await?;
        if !existing.contains(&old) {
            return Err(bv_error_string!("folder {old} not found"));
        }
        if existing.contains(&new) {
            return Err(bv_error_string!("folder {new} already exists"));
        }
        let remap = |p: &str| -> String { format!("{new}{}", &p[old.len()..]) };
        let actor = crate::kernel_api::identity::caller_audit_actor(req);

        // Registry: drop old records in the subtree, re-register under the new path.
        for k in req.storage_list(FOLDER_PREFIX).await? {
            let key = format!("{FOLDER_PREFIX}{k}");
            let Some(se) = req.storage_get(&key).await? else { continue };
            let Ok(rec) = serde_json::from_slice::<FolderEntry>(&se.value) else { continue };
            if folder_in_subtree(&rec.path, &old) {
                req.storage_delete(&key).await?;
                let moved = FolderEntry { path: remap(&rec.path), ..rec };
                req.storage_put(&StorageEntry { key: folder_key(&moved.path), value: serde_json::to_vec(&moved)? })
                    .await?;
            }
        }
        for p in folder_with_ancestors(&new) {
            self.register_folder(req, &p, &actor).await?;
        }

        // Files in the subtree.
        let mut moved_files = 0u64;
        for id in req.storage_list(META_PREFIX).await? {
            let Some(mut entry) = self.load_entry(req, &id).await? else { continue };
            if !folder_in_subtree(&entry.folder, &old) {
                continue;
            }
            let from = entry.folder.clone();
            entry.folder = remap(&entry.folder);
            entry.updated_at = now_rfc3339();
            req.storage_put(&StorageEntry { key: format!("{META_PREFIX}{id}"), value: serde_json::to_vec(&entry)? })
                .await?;
            self.record_move(req, &id, &entry.name, &actor, &from, &entry.folder).await?;
            moved_files += 1;
        }

        let mut data = Map::new();
        data.insert("moved_files".into(), Value::from(moved_files));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_folder_delete(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let path = normalize_folder(&get_str(req, "path"))?;
        if path.is_empty() {
            return Err(bv_error_string!("path is required"));
        }
        let existing = self.collect_folders(req).await?;
        if !existing.contains(&path) {
            return Err(bv_error_string!("folder {path} not found"));
        }
        // Refuse rather than cascade: deleting a folder must never delete files.
        if existing.iter().any(|f| f != &path && folder_in_subtree(f, &path)) {
            return Err(bv_error_string!("folder {path} has subfolders; delete or move them first"));
        }
        for id in req.storage_list(META_PREFIX).await? {
            if let Some(entry) = self.load_entry(req, &id).await? {
                if entry.folder == path {
                    return Err(bv_error_string!("folder {path} still contains files; move or delete them first"));
                }
            }
        }
        req.storage_delete(&folder_key(&path)).await?;
        Ok(None)
    }

    pub async fn handle_file_move(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let id = get_str(req, "id");
        let dest = normalize_folder(&get_str(req, "folder"))?;
        let mut entry =
            self.load_entry(req, &id).await?.ok_or_else(|| RvError::ErrString(format!("file {id} not found")))?;
        if entry.folder != dest {
            let from = entry.folder.clone();
            entry.folder = dest.clone();
            entry.updated_at = now_rfc3339();
            req.storage_put(&StorageEntry { key: format!("{META_PREFIX}{id}"), value: serde_json::to_vec(&entry)? })
                .await?;
            let actor = crate::kernel_api::identity::caller_audit_actor(req);
            self.record_move(req, &id, &entry.name, &actor, &from, &dest).await?;
        }
        let mut data = Map::new();
        data.insert("id".into(), Value::String(id));
        data.insert("folder".into(), Value::String(dest));
        Ok(Some(Response::data_response(Some(data))))
    }

    /// Per-file history + admin audit record for a folder move.
    async fn record_move(
        &self,
        req: &mut Request,
        id: &str,
        name: &str,
        actor: &str,
        from: &str,
        to: &str,
    ) -> Result<(), RvError> {
        let hist = FileHistoryEntry {
            ts: now_rfc3339(),
            user: caller_username(req),
            op: "move".to_string(),
            changed_fields: vec!["folder".to_string()],
        };
        let hist_key = format!("{HIST_PREFIX}{id}/{}", hist_seq());
        req.storage_put(&StorageEntry { key: hist_key, value: serde_json::to_vec(&hist)? }).await?;
        record_file_audit(&self.core.clone(), actor, "move", id, name, &format!("folder '{from}' -> '{to}'")).await;
        Ok(())
    }

    pub async fn handle_noop(&self, _backend: &dyn Backend, _req: &mut Request) -> Result<Option<Response>, RvError> {
        Ok(None)
    }

    // ── Internal helpers on the backend (not route handlers) ──────

    async fn load_entry(&self, req: &mut Request, id: &str) -> Result<Option<FileEntry>, RvError> {
        let meta_key = format!("{META_PREFIX}{id}");
        match req.storage_get(&meta_key).await? {
            Some(se) => Ok(Some(serde_json::from_slice(&se.value)?)),
            None => Ok(None),
        }
    }

    async fn load_version_meta(&self, req: &mut Request, id: &str) -> Result<FileVersionMeta, RvError> {
        let key = format!("{VMETA_PREFIX}{id}");
        match req.storage_get(&key).await? {
            Some(se) => Ok(serde_json::from_slice(&se.value).unwrap_or_default()),
            None => Ok(FileVersionMeta::default()),
        }
    }

    async fn save_version_meta(&self, req: &mut Request, id: &str, meta: &FileVersionMeta) -> Result<(), RvError> {
        let entry = StorageEntry { key: format!("{VMETA_PREFIX}{id}"), value: serde_json::to_vec(meta)? };
        req.storage_put(&entry).await
    }

    /// Snapshot the current-on-disk content + metadata of a file into
    /// a new historical version, then prune older versions beyond the
    /// retention window. Called from `write_entry_and_blob` before an
    /// update overwrites the live blob.
    async fn snapshot_current_as_version(
        &self,
        req: &mut Request,
        id: &str,
        prev: &FileEntry,
        blob: &[u8],
        user: String,
    ) -> Result<(), RvError> {
        let mut vmeta = self.load_version_meta(req, id).await?;
        // Assign a monotonically increasing version number. The
        // `current_version` field tracks the *live* version (1-based
        // after the first update); snapshots get the version the old
        // content *used to be*.
        if vmeta.current_version == 0 {
            // First-ever snapshot: the pre-existing blob was v1.
            vmeta.current_version = 1;
        }
        let snapshot_version = vmeta.current_version;
        let next_version = snapshot_version + 1;

        // Write the displaced blob under its version key.
        let blob_key = format!("{VBLOB_PREFIX}{id}/{snapshot_version:020}");
        let blob_entry = StorageEntry { key: blob_key, value: blob.to_vec() };
        req.storage_put(&blob_entry).await?;

        // Record the snapshot in the version index.
        vmeta.versions.push(FileVersionInfo {
            version: snapshot_version,
            size_bytes: prev.size_bytes,
            sha256: prev.sha256.clone(),
            name: prev.name.clone(),
            mime_type: prev.mime_type.clone(),
            created_at: prev.updated_at.clone(),
            user,
        });
        vmeta.current_version = next_version;

        // Prune. Versions are appended in order, so the oldest are at
        // the front. Keep the newest `DEFAULT_VERSION_RETENTION`.
        while vmeta.versions.len() > DEFAULT_VERSION_RETENTION {
            let dropped = vmeta.versions.remove(0);
            let _ = req.storage_delete(&format!("{VBLOB_PREFIX}{id}/{:020}", dropped.version)).await;
        }

        self.save_version_meta(req, id, &vmeta).await
    }

    async fn write_entry_and_blob(
        &self,
        req: &mut Request,
        id: &str,
        entry: &FileEntry,
        bytes: &[u8],
        previous: Option<&FileEntry>,
        op: &str,
    ) -> Result<(), RvError> {
        let meta_key = format!("{META_PREFIX}{id}");
        let blob_key = format!("{BLOB_PREFIX}{id}");

        // On update: snapshot the current-on-disk blob + metadata into
        // a new historical version *before* overwriting. `previous`
        // carries the metadata state; we pull the live blob straight
        // from storage so a concurrent read-through-cache doesn't
        // return stale bytes. Versioning is skipped entirely on create,
        // and when the content hash matches (a metadata-only write).
        if let Some(prev) = previous {
            let content_changed = prev.sha256 != entry.sha256;
            if content_changed && DEFAULT_VERSION_RETENTION > 0 {
                if let Some(old_blob) = req.storage_get(&blob_key).await? {
                    self.snapshot_current_as_version(req, id, prev, &old_blob.value, caller_username(req)).await?;
                }
            }
        }

        let meta_entry = StorageEntry { key: meta_key, value: serde_json::to_vec(entry)? };
        req.storage_put(&meta_entry).await?;

        let blob_entry = StorageEntry { key: blob_key, value: bytes.to_vec() };
        req.storage_put(&blob_entry).await?;

        // History: always record on create; on update only when
        // something moved or the content hash changed. Content movement
        // surfaces as "content" in `changed_fields` so the timeline
        // reflects that even when no metadata edit happened.
        let mut changed = diff_field_names(previous, entry);
        let content_changed = previous.map(|p| p.sha256 != entry.sha256).unwrap_or(false);
        if content_changed {
            changed.push("content".to_string());
            changed.sort();
            changed.dedup();
        }
        let record = op == "create" || !changed.is_empty();
        if record {
            let hist = FileHistoryEntry {
                ts: now_rfc3339(),
                user: caller_username(req),
                op: op.to_string(),
                changed_fields: changed,
            };
            let hist_key = format!("{HIST_PREFIX}{id}/{}", hist_seq());
            let hist_entry = StorageEntry { key: hist_key, value: serde_json::to_vec(&hist)? };
            req.storage_put(&hist_entry).await?;
        }

        Ok(())
    }
}

// ── Module registration ────────────────────────────────────────────

impl FilesModule {
    pub fn new(core: Arc<dyn VaultCtx>) -> Self {
        Self { name: "files".to_string(), backend: Arc::new(FilesBackend::new(core)) }
    }
}

impl Module for FilesModule {
    fn name(&self) -> String {
        self.name.clone()
    }

    fn as_any_arc(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }

    /// Boot the periodic sync sweep. Single-process posture: every node in a
    /// Hiqlite cluster runs its own, and the sync push is idempotent
    /// (tmp+rename), so a double-push is wasteful but not incorrect.
    fn start_background(&self, core: Arc<dyn VaultCtx>) {
        // Detached on purpose: dropping the handle does not stop the task.
        drop(scheduler::start_files_sync_scheduler(core));
    }

    fn setup(&self, core: &dyn VaultCtx) -> Result<(), RvError> {
        let backend = self.backend.clone();
        let backend_new_func = move |_c: Arc<dyn VaultCtx>| -> Result<Arc<dyn Backend>, RvError> {
            let mut b = backend.new_backend();
            b.init()?;
            Ok(Arc::new(b))
        };
        core.add_logical_backend("files", Arc::new(backend_new_func))
    }

    fn cleanup(&self, core: &dyn VaultCtx) -> Result<(), RvError> {
        core.delete_logical_backend("files")
    }
}

// ── Unit tests ─────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_is_deterministic_and_lowercase() {
        let a = sha256_hex(b"");
        // Known SHA-256 of the empty string.
        assert_eq!(a, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn decode_content_rejects_empty_and_oversized() {
        assert!(decode_content("").is_err(), "empty content is rejected");

        // Synthesize a base64 string that decodes to MAX_FILE_BYTES + 1.
        let oversized = vec![0u8; MAX_FILE_BYTES + 1];
        let b64 = STANDARD.encode(&oversized);
        let err = decode_content(&b64);
        assert!(err.is_err(), "must reject content above the cap");
    }

    #[test]
    fn decode_content_roundtrip_under_cap() {
        let bytes = b"gateway-tls.pem contents here".to_vec();
        let b64 = STANDARD.encode(&bytes);
        let decoded = decode_content(&b64).unwrap();
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn diff_field_names_ignores_noisy_fields() {
        let old = FileEntry {
            id: "id1".into(),
            name: "a".into(),
            sha256: "old".into(),
            size_bytes: 1,
            created_at: "t0".into(),
            updated_at: "t0".into(),
            ..Default::default()
        };
        let new = FileEntry {
            id: "id1".into(),
            name: "a".into(),        // unchanged
            sha256: "new".into(),    // IGNORED in field diff
            size_bytes: 2,           // IGNORED in field diff
            created_at: "t0".into(), // IGNORED
            updated_at: "t1".into(), // IGNORED
            ..Default::default()
        };
        let changed = diff_field_names(Some(&old), &new);
        assert!(changed.is_empty(), "only noisy fields moved; field diff must be empty, got: {changed:?}");
    }

    #[test]
    fn diff_field_names_flags_real_changes() {
        let old = FileEntry { name: "a".into(), notes: "old".into(), tags: vec!["x".into()], ..Default::default() };
        let new = FileEntry {
            name: "a-renamed".into(),
            notes: "new".into(),
            tags: vec!["x".into(), "y".into()],
            ..Default::default()
        };
        let mut changed = diff_field_names(Some(&old), &new);
        changed.sort();
        assert_eq!(changed, vec!["name", "notes", "tags"]);
    }

    #[test]
    fn normalize_folder_accepts_and_canonicalises() {
        assert_eq!(normalize_folder("").unwrap(), "");
        assert_eq!(normalize_folder(" / ").unwrap(), "");
        assert_eq!(normalize_folder("/infra/prod/").unwrap(), "infra/prod");
        assert_eq!(normalize_folder("a / b").unwrap(), "a/b");
    }

    #[test]
    fn normalize_folder_rejects_bad_paths() {
        for bad in ["a//b", "a/../b", "..", "a/./b", "a\\b", "a/\u{0007}b"] {
            assert!(normalize_folder(bad).is_err(), "{bad:?} must be rejected");
        }
        assert!(normalize_folder(&"x/".repeat(MAX_FOLDER_DEPTH + 1)).is_err());
        assert!(normalize_folder(&"y".repeat(MAX_FOLDER_SEGMENT_LEN + 1)).is_err());
    }

    #[test]
    fn folder_subtree_and_ancestors() {
        assert_eq!(folder_with_ancestors("a/b/c"), vec!["a", "a/b", "a/b/c"]);
        assert!(folder_in_subtree("a/b", "a"));
        assert!(folder_in_subtree("a", "a"));
        assert!(!folder_in_subtree("ab", "a"), "prefix without separator is a sibling");
        assert!(!folder_in_subtree("", "a"));
    }

    #[test]
    fn diff_field_names_flags_folder_move() {
        let old = FileEntry { folder: "a".into(), ..Default::default() };
        let new = FileEntry { folder: "b".into(), ..Default::default() };
        assert_eq!(diff_field_names(Some(&old), &new), vec!["folder"]);
    }

    #[test]
    fn caller_username_prefers_metadata() {
        use crate::logical::Auth;
        use std::collections::HashMap;

        let mut meta = HashMap::new();
        meta.insert("username".to_string(), "alice".to_string());
        let mut req = Request::default();
        req.auth = Some(Auth { display_name: "fallback".into(), metadata: meta, ..Auth::default() });
        assert_eq!(caller_username(&req), "alice");
    }

    #[test]
    fn caller_username_falls_back_to_display_name() {
        use crate::logical::Auth;
        let mut req = Request::default();
        req.auth = Some(Auth { display_name: "root".into(), ..Auth::default() });
        assert_eq!(caller_username(&req), "root");
    }

    #[test]
    fn caller_username_final_fallback_is_unknown() {
        let req = Request::default();
        assert_eq!(caller_username(&req), "unknown");
    }
}

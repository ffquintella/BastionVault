//! SSO user directory (T555): one passwordless record per principal that
//! completed an OIDC or SAML login. Since T571 it carries admin-assigned
//! policies the callbacks add to the role's ([`sso_token_policies`]); since
//! T590 the principal's second factor ([`SsoUserStore::mfa_settings`]), so a
//! login reads it before a token is issued. Design and storage layout:
//! features/sso-user-directory.md and features/sso-mfa.md.

use std::sync::Arc;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::kernel_api::VaultCtx;
use crate::{
    errors::RvError,
    storage::{barrier_view::BarrierView, Storage, StorageEntry},
};

/// System-view sub-path: `sys/sso-users/<hex(mount)>-<hex(username)>`.
pub const SSO_USERS_SUB_PATH: &str = "sso-users/";

/// Version this build writes. A newer record is read but never overwritten.
/// 1: T555. 2: T571 added `policies`. 3: T590 added the second factor
/// (`mfa_required`, `totp_*`, `fido2_credentials`, `totp_used`). An older
/// record reads with the newer fields empty (no MFA, logins unchanged); an
/// older build refuses to overwrite, and so drop, a newer record's fields.
pub const SSO_USER_RECORD_VERSION: u32 = 3;

/// Most FIDO2 security keys one SSO principal may hold (T590).
pub const MAX_SSO_FIDO2_CREDENTIALS: usize = 16;

/// Longest admin-set TOTP mount path or key name, in bytes (T590).
pub const MAX_SSO_TOTP_NAME_LEN: usize = 256;

/// Longest security-key label, in bytes (T590).
pub const MAX_SSO_FIDO2_LABEL_LEN: usize = 64;

/// Most remembered TOTP code digests (T590 replay guard).
const MAX_TOTP_USED: usize = 16;

/// How long an accepted TOTP code stays refused (T590): longer than any
/// sensible `period * (2 * skew + 1)`. A genuine repeat inside it costs the
/// user one retry.
pub const TOTP_USED_TTL_SECS: u64 = 900;

/// Prefix of the per-record lock name. Not a storage key.
const RECORD_LOCK_PREFIX: &str = "bv-auth/sso-user/";

/// Hashed with the record key, so the lock name space is this module's.
const RECORD_LOCK_DOMAIN: &str = "bastionvault/sso-user-record-lock/v1\0";

/// Most admin-assigned policies one SSO user may carry (T571).
pub const MAX_SSO_USER_POLICIES: usize = 64;

/// Longest admin-assigned policy name, in bytes (T571).
pub const MAX_SSO_POLICY_NAME_LEN: usize = 128;

/// Longest principal name stored, in bytes. Refused, never truncated.
pub const MAX_SSO_USERNAME_LEN: usize = 512;

/// Longest e-mail address stored (RFC 5321's path limit).
pub const MAX_SSO_EMAIL_LEN: usize = 320;

/// What the callbacks write to the login audit for a rejected attempt.
const UNKNOWN_PRINCIPAL: &str = "(unknown)";

/// Where `email` came from. A login never overwrites an admin-set address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmailSource {
    #[default]
    None,
    Idp,
    Admin,
}

/// One SSO principal. Fields added later must be `#[serde(default)]`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SsoUserRecord {
    #[serde(default)]
    pub version: u32,
    /// The name the login was decided for; the namespace-assignment key.
    pub username: String,
    /// The `mount_path` stamped on the token: `oidc/` or `saml/`.
    pub mount: String,
    #[serde(default)]
    pub auth_method: String,
    /// Role of the most recent login.
    #[serde(default)]
    pub role: String,
    /// OIDC `sub` or SAML NameID of the most recent login.
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub email_source: EmailSource,
    /// RFC 3339.
    #[serde(default)]
    pub first_login: String,
    /// RFC 3339.
    #[serde(default)]
    pub last_login: String,
    #[serde(default)]
    pub login_count: u64,
    /// Admin-assigned policies (T571), added to the role's at each login.
    /// Normalized by [`normalize_sso_policies`]; never `root`. Logins never
    /// change it.
    #[serde(default)]
    pub policies: Vec<String>,
    /// Admin switch (T590): a login of this principal gets no token until a
    /// second factor is verified. Logins never change it.
    #[serde(default)]
    pub mfa_required: bool,
    /// Admin-bound TOTP engine mount (T590), e.g. `totp/`. Empty with
    /// `totp_key` when no TOTP factor is bound.
    #[serde(default)]
    pub totp_mount: String,
    /// Admin-bound key name inside `totp_mount` (T590). A name, not a secret.
    #[serde(default)]
    pub totp_key: String,
    /// Security keys the principal enrolled itself (T590). The public key and
    /// counter live in `passkey`; the API never returns that field.
    #[serde(default)]
    pub fido2_credentials: Vec<SsoFido2Credential>,
    /// Digests of recently accepted TOTP codes (T590 replay guard). Internal:
    /// never returned by the API.
    #[serde(default)]
    pub totp_used: Vec<UsedTotpCode>,
}

/// One enrolled FIDO2 security key (T590). `passkey` is the relying party's
/// own `Passkey` JSON (`bv_auth_fido2::rp::Passkey`), opaque here because this
/// crate sits below the FIDO2 crate; only the second-factor flow decodes it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SsoFido2Credential {
    /// Credential id, base64url without padding. Public.
    pub id: String,
    #[serde(default)]
    pub label: String,
    /// RFC 3339.
    #[serde(default)]
    pub created: String,
    /// RFC 3339; empty until the key is first used to sign in.
    #[serde(default)]
    pub last_used: String,
    pub passkey: serde_json::Value,
}

/// One accepted TOTP code, as a salted digest and the time it stops being
/// refused. The code itself is never stored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsedTotpCode {
    pub digest: String,
    pub until: u64,
}

/// An admin-bound TOTP key: a TOTP engine mount and a key name in it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsoTotpBinding {
    pub mount: String,
    pub key: String,
}

/// What the second-factor flow needs to know about one principal (T590).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SsoMfaSettings {
    pub required: bool,
    pub totp: Option<SsoTotpBinding>,
    pub fido2_credentials: Vec<SsoFido2Credential>,
}

impl SsoMfaSettings {
    /// A second factor is owed at login: the admin switch is on, or the
    /// principal has a security key enrolled. An enrolled key is never
    /// optional, so turning the switch off (or never turning it on) cannot
    /// let a login past a key the user has registered.
    pub fn is_required(&self) -> bool {
        self.required || !self.fido2_credentials.is_empty()
    }

    /// Required, with nothing to verify: the principal may only enroll a
    /// security key, and must then still sign with it.
    pub fn needs_enrollment(&self) -> bool {
        self.required && self.totp.is_none() && self.fido2_credentials.is_empty()
    }
}

/// An admin edit of one record. `None` leaves that field as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsoUserEdit {
    /// `Some("")` clears the e-mail and lets the next login supply one.
    pub email: Option<String>,
    /// `Some(vec![])` clears the assigned policies.
    pub policies: Option<Vec<String>>,
    /// Turn the second-factor requirement on or off (T590).
    pub mfa_required: Option<bool>,
    /// Bind a TOTP key; `Some` with both fields empty clears the binding.
    pub totp: Option<SsoTotpBinding>,
    /// Credential ids of security keys to remove. Every id must exist.
    pub revoke_fido2: Option<Vec<String>>,
}

/// What a successful SSO login contributes. Built only by [`SsoLogin::new`].
/// Serializable so a login held for its second factor (T590) can be recorded
/// once that factor is verified.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SsoLogin {
    mount: String,
    auth_method: String,
    username: String,
    role: String,
    subject: String,
    email: Option<String>,
}

impl SsoLogin {
    /// `None` for an unusable `username` or `mount`; a bad e-mail is dropped.
    pub fn new(
        mount: &str,
        auth_method: &str,
        username: &str,
        role: &str,
        subject: &str,
        email: Option<&str>,
    ) -> Option<Self> {
        let mount = normalize_mount(mount)?;
        let username = validate_username(username)?;
        Some(Self {
            mount,
            auth_method: auth_method.to_string(),
            username,
            role: role.to_string(),
            subject: subject.to_string(),
            email: email.and_then(normalize_email),
        })
    }

    pub fn mount(&self) -> &str {
        &self.mount
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn email(&self) -> Option<&str> {
        self.email.as_deref()
    }

    /// The same login re-checked through [`SsoLogin::new`], for one read back
    /// from storage (T590) rather than built by a callback.
    pub fn revalidated(&self) -> Option<Self> {
        Self::new(&self.mount, &self.auth_method, &self.username, &self.role, &self.subject, self.email.as_deref())
    }
}

/// `oidc` or `oidc/` -> `oidc/`. `None` for an empty or multi-segment mount.
pub fn normalize_mount(mount: &str) -> Option<String> {
    let bare = mount.trim().trim_end_matches('/');
    if bare.is_empty() || bare.len() > 128 {
        return None;
    }
    if !bare.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') {
        return None;
    }
    Some(format!("{bare}/"))
}

/// The name as stored, or `None`: empty, the rejected-attempt placeholder,
/// padded, too long or with control characters. Never trimmed into another
/// name, since the login keyed its assignment and entity on the exact string.
pub fn validate_username(username: &str) -> Option<String> {
    if username.is_empty() || username.trim() != username || username == UNKNOWN_PRINCIPAL {
        return None;
    }
    if username.len() > MAX_SSO_USERNAME_LEN || username.chars().any(char::is_control) {
        return None;
    }
    Some(username.to_string())
}

/// Trimmed address, or `None` when it does not look like one.
pub fn normalize_email(email: &str) -> Option<String> {
    let email = email.trim();
    if email.is_empty() || email.len() > MAX_SSO_EMAIL_LEN || email.chars().any(|c| c.is_control() || c == ' ') {
        return None;
    }
    let (local, domain) = email.split_once('@')?;
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return None;
    }
    Some(email.to_string())
}

/// Admin-assigned policy names as stored (T571): trimmed, ASCII-lowercased
/// (the token store lowercases policy names the same way), sorted and
/// deduplicated. Refuses rather than drops: an empty entry, a name outside
/// `[a-z0-9_.-]` (Vault's policy-name grammar) or longer than
/// [`MAX_SSO_POLICY_NAME_LEN`], `root`, or more than [`MAX_SSO_USER_POLICIES`]
/// names. Whether each policy exists is not checked here: like a role's
/// policies, a name resolves in the token's namespace when it is used.
pub fn normalize_sso_policies<S: AsRef<str>>(raw: &[S]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::with_capacity(raw.len());
    for entry in raw {
        let name = entry.as_ref().trim().to_ascii_lowercase();
        if name.is_empty() {
            return Err("policies: an entry is empty".into());
        }
        if name.len() > MAX_SSO_POLICY_NAME_LEN {
            return Err(format!("policies: a name is longer than {MAX_SSO_POLICY_NAME_LEN} bytes"));
        }
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') {
            return Err("policies: a name may contain only letters, digits, '-', '_' and '.'".into());
        }
        if name == "root" {
            return Err("policies: the root policy cannot be assigned to an SSO user".into());
        }
        out.push(name);
    }
    out.sort();
    out.dedup();
    if out.len() > MAX_SSO_USER_POLICIES {
        return Err(format!("policies: at most {MAX_SSO_USER_POLICIES} may be assigned"));
    }
    Ok(out)
}

/// The token's policies: the role's in their order, then each assigned one
/// the role does not already name. Pure, so a login and a later renewal of
/// the same token compute the same list from the same inputs.
pub fn merge_sso_policies(role_policies: &[String], assigned: &[String]) -> Vec<String> {
    let mut out: Vec<String> = role_policies.to_vec();
    for p in assigned {
        if !out.contains(p) {
            out.push(p.clone());
        }
    }
    out
}

/// A TOTP binding as stored (T590); `Ok(None)` means "clear". Both empty
/// clears, one without the other is refused. The mount is a router path of
/// `[A-Za-z0-9_.-]` segments, stored with a trailing slash; the key follows
/// the TOTP engine's key-name grammar (word characters and `-`).
pub fn normalize_totp_binding(mount: &str, key: &str) -> Result<Option<SsoTotpBinding>, String> {
    let (mount, key) = (mount.trim(), key.trim());
    match (mount.is_empty(), key.is_empty()) {
        (true, true) => return Ok(None),
        (true, false) => return Err("totp_mount: required when totp_key is set".into()),
        (false, true) => return Err("totp_key: required when totp_mount is set".into()),
        (false, false) => {}
    }
    if mount.len() > MAX_SSO_TOTP_NAME_LEN || key.len() > MAX_SSO_TOTP_NAME_LEN {
        return Err(format!("totp_mount and totp_key are at most {MAX_SSO_TOTP_NAME_LEN} bytes"));
    }
    let bare = mount.trim_end_matches('/');
    let segment_ok = |s: &str| {
        !s.is_empty() && s != "." && s != ".." && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    };
    if bare.is_empty() || !bare.split('/').all(segment_ok) {
        return Err("totp_mount: expected a mount path such as `totp/`".into());
    }
    if !key.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-') {
        return Err("totp_key: a key name may contain only letters, digits, '_' and '-'".into());
    }
    Ok(Some(SsoTotpBinding { mount: format!("{bare}/"), key: key.to_string() }))
}

/// A security-key label as stored: trimmed, no control characters, at most
/// [`MAX_SSO_FIDO2_LABEL_LEN`] bytes. Empty is allowed.
pub fn normalize_fido2_label(label: &str) -> Result<String, String> {
    let label = label.trim();
    if label.len() > MAX_SSO_FIDO2_LABEL_LEN || label.chars().any(char::is_control) {
        return Err(format!("label: at most {MAX_SSO_FIDO2_LABEL_LEN} bytes, no control characters"));
    }
    Ok(label.to_string())
}

/// The salted digest a TOTP code is remembered by (T590 replay guard). Keyed
/// to the binding, so the same digits under another key are another code.
pub fn totp_code_digest(binding: &SsoTotpBinding, code: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"bastionvault/sso-totp-used/v1\0");
    for part in [binding.mount.as_str(), binding.key.as_str(), code.trim()] {
        h.update(part.as_bytes());
        h.update([0u8]);
    }
    hex_bytes(&h.finalize())
}

fn hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The backend lock name for one record: fixed length, never a path, within
/// MySQL's 64-character `GET_LOCK` limit.
fn record_lock_name(mount: &str, username: &str) -> String {
    let digest = Sha256::digest(format!("{RECORD_LOCK_DOMAIN}{}", record_key(mount, username)).as_bytes());
    format!("{RECORD_LOCK_PREFIX}{}", &hex_bytes(&digest)[..32])
}

fn hex(s: &str) -> String {
    use std::fmt::Write as _;
    s.bytes().fold(String::with_capacity(s.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Flat storage key; hex never contains `-`, so the separator is unforgeable.
fn record_key(mount: &str, username: &str) -> String {
    format!("{}-{}", hex(mount), hex(username))
}

fn newer_version_error(version: u32) -> RvError {
    RvError::ErrString(format!(
        "sso user record is version {version} (this build writes {SSO_USER_RECORD_VERSION}); not overwriting it"
    ))
}

pub struct SsoUserStore {
    storage: Arc<dyn Storage>,
}

#[maybe_async::maybe_async]
impl SsoUserStore {
    pub fn from_core(core: &dyn VaultCtx) -> Result<Self, RvError> {
        let Some(system_view) = core.system_view() else {
            return Err(RvError::ErrBarrierSealed);
        };
        Ok(Self::from_system_view(&system_view))
    }

    pub fn from_system_view(system_view: &Arc<BarrierView>) -> Self {
        Self::from_storage(Arc::new(system_view.new_sub_view(SSO_USERS_SUB_PATH)))
    }

    /// Over any storage already rooted at the directory (tests).
    pub fn from_storage(storage: Arc<dyn Storage>) -> Self {
        Self { storage }
    }

    /// One record; an unusable `mount` or `username` reads as absent.
    pub async fn get(&self, mount: &str, username: &str) -> Result<Option<SsoUserRecord>, RvError> {
        let (Some(mount), Some(username)) = (normalize_mount(mount), validate_username(username)) else {
            return Ok(None);
        };
        self.get_normalized(&mount, &username).await
    }

    async fn get_normalized(&self, mount: &str, username: &str) -> Result<Option<SsoUserRecord>, RvError> {
        match self.storage.get(&record_key(mount, username)).await? {
            Some(entry) => Ok(Some(serde_json::from_slice(&entry.value)?)),
            None => Ok(None),
        }
    }

    /// Every record sorted by `(mount, username)`, in one bulk read. An
    /// undecodable record is skipped and logged by its hex key (no name).
    pub async fn list(&self) -> Result<Vec<SsoUserRecord>, RvError> {
        let mut out: Vec<SsoUserRecord> = Vec::new();
        for entry in self.storage.scan("", None).await? {
            match serde_json::from_slice::<SsoUserRecord>(&entry.value) {
                Ok(record) => out.push(record),
                Err(e) => log::error!(target: "sso", "sso user directory: undecodable record {}: {e}", entry.key),
            }
        }
        out.sort_by(|a, b| (a.mount.as_str(), a.username.as_str()).cmp(&(b.mount.as_str(), b.username.as_str())));
        Ok(out)
    }

    /// Take the record's lock (T590): every read-modify-write of one record
    /// holds it, so a login's refresh cannot drop an admin's MFA edit or a
    /// security key's new counter. Cluster-wide on hiqlite and MySQL. Never
    /// hold two at once.
    async fn lock_record(&self, mount: &str, username: &str) -> Result<Box<dyn std::any::Any + Send>, RvError> {
        self.storage.lock(&record_lock_name(mount, username)).await
    }

    /// Upsert after a successful login: keeps `first_login`, an admin-set
    /// e-mail and every admin-set field, refreshes the rest, increments
    /// `login_count`. Under the record lock (T590).
    pub async fn record_login(&self, login: &SsoLogin) -> Result<SsoUserRecord, RvError> {
        let _lock = self.lock_record(&login.mount, &login.username).await?;
        let now = Utc::now().to_rfc3339();
        let mut record = match self.get_normalized(&login.mount, &login.username).await? {
            Some(r) if r.version > SSO_USER_RECORD_VERSION => return Err(newer_version_error(r.version)),
            Some(r) => {
                if !r.subject.is_empty() && !login.subject.is_empty() && r.subject != login.subject {
                    // A re-keyed IdP user or a non-unique `user_claim`.
                    log::warn!(
                        target: "security",
                        "sso user directory: a principal on {} logged in with a different subject than \
                         recorded; check that the role's user claim is unique",
                        login.mount
                    );
                }
                r
            }
            None => SsoUserRecord { first_login: now.clone(), ..Default::default() },
        };
        record.version = SSO_USER_RECORD_VERSION;
        record.username = login.username.clone();
        record.mount = login.mount.clone();
        record.auth_method = login.auth_method.clone();
        record.role = login.role.clone();
        record.subject = login.subject.clone();
        record.last_login = now;
        record.login_count = record.login_count.saturating_add(1);
        if let Some(email) = &login.email {
            if record.email_source != EmailSource::Admin {
                record.email = email.clone();
                record.email_source = EmailSource::Idp;
            }
        }
        self.put(&record).await?;
        Ok(record)
    }

    /// [`record_login`](Self::record_login) that never fails the login: an
    /// error is logged at ERROR (mount and error only) and returned as `false`.
    pub async fn record_login_best_effort(&self, login: &SsoLogin) -> bool {
        match self.record_login(login).await {
            Ok(_) => true,
            Err(e) => {
                log::error!(
                    target: "sso",
                    "sso user directory: could not record a successful {} login; the login continues \
                     but the user is missing from the Users page until a later login is recorded: {e}",
                    login.mount
                );
                false
            }
        }
    }

    /// Admin edit of the e-mail; `None` when no such record exists. An empty
    /// `email` clears it and lets the next login supply one again.
    pub async fn set_email(&self, mount: &str, username: &str, email: &str) -> Result<Option<SsoUserRecord>, RvError> {
        self.apply_edit(mount, username, &SsoUserEdit { email: Some(email.to_string()), ..Default::default() }).await
    }

    /// Admin edit of the assigned policies (T571); `None` when no such record
    /// exists. An empty list clears them.
    pub async fn set_policies(
        &self,
        mount: &str,
        username: &str,
        policies: &[String],
    ) -> Result<Option<SsoUserRecord>, RvError> {
        self.apply_edit(mount, username, &SsoUserEdit { policies: Some(policies.to_vec()), ..Default::default() }).await
    }

    /// Apply every field `edit` sets, in one write under the record lock;
    /// `None` when no such record exists. Every field is validated before
    /// anything is written, so a bad one leaves the record untouched; a
    /// `revoke_fido2` id the record does not hold is refused, not skipped.
    pub async fn apply_edit(
        &self,
        mount: &str,
        username: &str,
        edit: &SsoUserEdit,
    ) -> Result<Option<SsoUserRecord>, RvError> {
        let email = match edit.email.as_deref().map(str::trim) {
            None => None,
            Some("") => Some(None),
            Some(raw) => match normalize_email(raw) {
                Some(email) => Some(Some(email)),
                None => return Err(RvError::ErrString("email: not a valid e-mail address".into())),
            },
        };
        let policies = match &edit.policies {
            None => None,
            Some(raw) => Some(normalize_sso_policies(raw).map_err(RvError::ErrString)?),
        };
        let totp = match &edit.totp {
            None => None,
            Some(b) => Some(normalize_totp_binding(&b.mount, &b.key).map_err(RvError::ErrString)?),
        };
        let (Some(mount), Some(username)) = (normalize_mount(mount), validate_username(username)) else {
            return Ok(None);
        };
        let _lock = self.lock_record(&mount, &username).await?;
        let Some(mut record) = self.get_normalized(&mount, &username).await? else {
            return Ok(None);
        };
        if record.version > SSO_USER_RECORD_VERSION {
            return Err(newer_version_error(record.version));
        }
        if let Some(ids) = &edit.revoke_fido2 {
            for id in ids {
                if !record.fido2_credentials.iter().any(|c| &c.id == id) {
                    return Err(RvError::ErrResponseStatus(400, "revoke_fido2: no security key with that id".into()));
                }
            }
            record.fido2_credentials.retain(|c| !ids.contains(&c.id));
        }
        if let Some(required) = edit.mfa_required {
            record.mfa_required = required;
        }
        if let Some(binding) = totp {
            let changed = binding.as_ref().map(|b| (b.mount.as_str(), b.key.as_str()))
                != Some((record.totp_mount.as_str(), record.totp_key.as_str()));
            let (m, k) = binding.map(|b| (b.mount, b.key)).unwrap_or_default();
            record.totp_mount = m;
            record.totp_key = k;
            if changed {
                record.totp_used.clear();
            }
        }
        match email {
            None => {}
            Some(None) => {
                record.email = String::new();
                record.email_source = EmailSource::None;
            }
            Some(Some(email)) => {
                record.email = email;
                record.email_source = EmailSource::Admin;
            }
        }
        if let Some(policies) = policies {
            record.policies = policies;
        }
        record.version = SSO_USER_RECORD_VERSION;
        self.put(&record).await?;
        Ok(Some(record))
    }

    /// The policies an admin assigned to `(mount, username)` (T571): empty
    /// when there is no record, or the name cannot have one. A record that
    /// cannot be read or decoded, or whose stored names no longer validate,
    /// is an error, never "none": the caller refuses the login instead of
    /// issuing a token that silently differs from what the admin set. A
    /// record from a newer build is read too; its `policies` keep their
    /// meaning.
    pub async fn assigned_policies(&self, mount: &str, username: &str) -> Result<Vec<String>, RvError> {
        let Some(record) = self.get(mount, username).await? else {
            return Ok(Vec::new());
        };
        if record.policies.is_empty() {
            return Ok(Vec::new());
        }
        normalize_sso_policies(&record.policies)
            .map_err(|e| RvError::ErrString(format!("the stored SSO user record is invalid: {e}")))
    }

    /// [`merge_sso_policies`] of the role's and the assigned policies, with
    /// the refusal [`assigned_policies`](Self::assigned_policies) documents.
    /// The error names the mount only, never the principal.
    pub async fn token_policies(
        &self,
        mount: &str,
        username: &str,
        role_policies: &[String],
    ) -> Result<Vec<String>, RvError> {
        match self.assigned_policies(mount, username).await {
            Ok(assigned) => Ok(merge_sso_policies(role_policies, &assigned)),
            Err(e) => {
                log::error!(
                    target: "sso",
                    "sso user directory: the assigned policies of a {mount} principal could not be read; \
                     refusing to issue or renew its token without them: {e}"
                );
                Err(RvError::ErrString(format!(
                    "{mount}: the SSO user's assigned policies could not be read, so no token is issued; \
                     an administrator can remove the user's directory record (sys/sso/users) to clear them: {e}"
                )))
            }
        }
    }

    /// The principal's second factor (T590). No record, or a name that cannot
    /// have one: not required. A record that cannot be read or decoded, or
    /// whose stored TOTP binding no longer validates, is an error and never
    /// "not required": the caller refuses the login instead of downgrading it.
    pub async fn mfa_settings(&self, mount: &str, username: &str) -> Result<SsoMfaSettings, RvError> {
        let Some(record) = self.get(mount, username).await? else {
            return Ok(SsoMfaSettings::default());
        };
        let totp = normalize_totp_binding(&record.totp_mount, &record.totp_key)
            .map_err(|e| RvError::ErrString(format!("the stored SSO user record is invalid: {e}")))?;
        Ok(SsoMfaSettings { required: record.mfa_required, totp, fido2_credentials: record.fido2_credentials })
    }

    /// Add the first security key of a principal that [needs
    /// enrollment](SsoMfaSettings::needs_enrollment), under the record lock.
    /// `Ok(false)` (nothing written) when it no longer does: a TOTP key was
    /// bound, a key was enrolled meanwhile, or MFA was turned off.
    pub async fn enroll_first_fido2_credential(
        &self,
        mount: &str,
        username: &str,
        credential: SsoFido2Credential,
    ) -> Result<bool, RvError> {
        let (Some(mount), Some(username)) = (normalize_mount(mount), validate_username(username)) else {
            return Ok(false);
        };
        let _lock = self.lock_record(&mount, &username).await?;
        let Some(mut record) = self.get_normalized(&mount, &username).await? else {
            return Ok(false);
        };
        if record.version > SSO_USER_RECORD_VERSION {
            return Err(newer_version_error(record.version));
        }
        let still_needed = record.mfa_required && record.fido2_credentials.is_empty() && record.totp_key.is_empty();
        if !still_needed {
            return Ok(false);
        }
        record.fido2_credentials.push(credential);
        record.version = SSO_USER_RECORD_VERSION;
        self.put(&record).await?;
        Ok(true)
    }

    /// Add a security key an administrator enrolled for the principal, under
    /// the record lock. Unlike [`enroll_first_fido2_credential`], this does not
    /// need the principal to be owed enrollment. `Ok(false)` when there is no
    /// record to attach it to; a duplicate id or a full record is refused.
    pub async fn add_fido2_credential(
        &self,
        mount: &str,
        username: &str,
        credential: SsoFido2Credential,
    ) -> Result<bool, RvError> {
        let (Some(mount), Some(username)) = (normalize_mount(mount), validate_username(username)) else {
            return Ok(false);
        };
        let _lock = self.lock_record(&mount, &username).await?;
        let Some(mut record) = self.get_normalized(&mount, &username).await? else {
            return Ok(false);
        };
        if record.version > SSO_USER_RECORD_VERSION {
            return Err(newer_version_error(record.version));
        }
        if record.fido2_credentials.iter().any(|c| c.id == credential.id) {
            return Err(RvError::ErrResponseStatus(400, "that security key is already registered".into()));
        }
        if record.fido2_credentials.len() >= MAX_SSO_FIDO2_CREDENTIALS {
            return Err(RvError::ErrResponseStatus(
                400,
                format!("a user may hold at most {MAX_SSO_FIDO2_CREDENTIALS} security keys"),
            ));
        }
        record.fido2_credentials.push(credential);
        record.version = SSO_USER_RECORD_VERSION;
        self.put(&record).await?;
        Ok(true)
    }

    /// Run `update` on the stored security key `id`, under the record lock,
    /// and write the record back when it returns `Ok`. `Ok(false)` when the
    /// record or the key is gone. The caller checks the signature counter in
    /// `update` against the key *as stored now*, so a counter never goes back.
    pub async fn update_fido2_credential<F>(
        &self,
        mount: &str,
        username: &str,
        id: &str,
        update: F,
    ) -> Result<bool, RvError>
    where
        F: FnOnce(&mut SsoFido2Credential) -> Result<(), RvError> + Send,
    {
        let (Some(mount), Some(username)) = (normalize_mount(mount), validate_username(username)) else {
            return Ok(false);
        };
        let _lock = self.lock_record(&mount, &username).await?;
        let Some(mut record) = self.get_normalized(&mount, &username).await? else {
            return Ok(false);
        };
        if record.version > SSO_USER_RECORD_VERSION {
            return Err(newer_version_error(record.version));
        }
        let Some(credential) = record.fido2_credentials.iter_mut().find(|c| c.id == id) else {
            return Ok(false);
        };
        update(credential)?;
        record.version = SSO_USER_RECORD_VERSION;
        self.put(&record).await?;
        Ok(true)
    }

    /// Mark a verified TOTP code as used (T590), under the record lock.
    /// `Ok(false)` when the same code under the same binding was already
    /// accepted within [`TOTP_USED_TTL_SECS`]: a replay. The record must
    /// exist and still carry `binding`, or this refuses.
    pub async fn consume_totp_code(
        &self,
        mount: &str,
        username: &str,
        binding: &SsoTotpBinding,
        code: &str,
        now_secs: u64,
    ) -> Result<bool, RvError> {
        let refused = || RvError::ErrString("the SSO user's TOTP binding changed during the login".into());
        let (Some(mount), Some(username)) = (normalize_mount(mount), validate_username(username)) else {
            return Err(refused());
        };
        let _lock = self.lock_record(&mount, &username).await?;
        let Some(mut record) = self.get_normalized(&mount, &username).await? else {
            return Err(refused());
        };
        if record.version > SSO_USER_RECORD_VERSION {
            return Err(newer_version_error(record.version));
        }
        if record.totp_mount != binding.mount || record.totp_key != binding.key {
            return Err(refused());
        }
        let digest = totp_code_digest(binding, code);
        record.totp_used.retain(|u| u.until > now_secs);
        if record.totp_used.iter().any(|u| u.digest == digest) {
            return Ok(false);
        }
        record.totp_used.push(UsedTotpCode { digest, until: now_secs.saturating_add(TOTP_USED_TTL_SECS) });
        if record.totp_used.len() > MAX_TOTP_USED {
            let excess = record.totp_used.len() - MAX_TOTP_USED;
            record.totp_used.drain(..excess);
        }
        record.version = SSO_USER_RECORD_VERSION;
        self.put(&record).await?;
        Ok(true)
    }

    /// Remove a record; `true` when one existed. Its assigned policies (T571)
    /// and second factor (T590: requirement, TOTP binding, security keys) go
    /// with it. Leaves the namespace assignment (removing it would
    /// *widen* where the principal may log in) and the identity entity
    /// (shares stay attached). Works on a record that no longer decodes.
    pub async fn delete(&self, mount: &str, username: &str) -> Result<bool, RvError> {
        let (Some(mount), Some(username)) = (normalize_mount(mount), validate_username(username)) else {
            return Ok(false);
        };
        let key = record_key(&mount, &username);
        if self.storage.get(&key).await?.is_none() {
            return Ok(false);
        }
        self.storage.delete(&key).await?;
        Ok(true)
    }

    async fn put(&self, record: &SsoUserRecord) -> Result<(), RvError> {
        let value = serde_json::to_vec(record)?;
        self.storage.put(&StorageEntry { key: record_key(&record.mount, &record.username), value }).await
    }
}

/// Record a successful SSO login. Never fails the login (errors are logged
/// at ERROR), so the directory cannot become a second authentication gate.
#[maybe_async::maybe_async]
pub async fn record_sso_login(core: &dyn VaultCtx, login: &SsoLogin) {
    match SsoUserStore::from_core(core) {
        Ok(store) => {
            store.record_login_best_effort(login).await;
        }
        Err(e) => {
            log::error!(target: "sso", "sso user directory: store unavailable, {} login not recorded: {e}", login.mount)
        }
    }
}

/// The member string identity groups use for an SSO principal (T602):
/// `sso:<mount>:<username>`, e.g. `sso:oidc/:alice`. The prefix keeps it apart
/// from a userpass member of the same bare name, so an IdP-controlled
/// principal name can never inherit the policies of a userpass user.
pub fn sso_group_member(mount: &str, username: &str) -> Option<String> {
    Some(format!("sso:{}:{}", normalize_mount(mount)?, validate_username(username)?))
}

/// The policies an OIDC/SAML token is issued (or renewed) with (T571): the
/// role's, plus those an admin assigned to `(mount, username)`, plus those of
/// every identity group of kind `user` listing the principal as
/// [`sso_group_member`] (T602), resolved in `ns_path`, the namespace the token
/// is bound to. Unlike [`record_sso_login`] this can refuse: a directory or a
/// group store that cannot be read fails the login or renewal rather than
/// silently dropping the assignment.
#[maybe_async::maybe_async]
pub async fn sso_token_policies(
    core: &dyn VaultCtx,
    mount: &str,
    username: &str,
    role_policies: &[String],
    ns_path: &str,
) -> Result<Vec<String>, RvError> {
    let direct = SsoUserStore::from_core(core)?.token_policies(mount, username, role_policies).await?;
    let (Some(identity), Some(member)) = (core.identity(), sso_group_member(mount, username)) else {
        return Ok(direct);
    };
    identity
        .expand_group_policies(crate::kernel_api::identity::GroupKind::User, &member, &direct, ns_path)
        .await
        .map_err(|e| {
            log::error!(
                target: "sso",
                "{mount} login: identity group policies of a principal could not be read; refusing to issue or renew its token without them: {e}"
            );
            RvError::ErrString(format!("{mount}: the SSO user's identity group policies could not be read, so no token is issued"))
        })
}

/// Resolve or create the SSO principal's identity entity, so the token carries
/// the `entity_id` that owner-scoped rules and shares key on. Never refuses
/// the login: an exhausted `max_entities` quota, an absent identity module or
/// a store error means no entity (token issued without `entity_id`), a WARN.
#[maybe_async::maybe_async]
pub async fn ensure_sso_entity(core: &dyn VaultCtx, mount: &str, username: &str, ns_path: &str) -> Option<String> {
    validate_username(username)?;
    let identity = core.identity()?;
    if let Ok(Some(id)) = identity.entity_id_for_alias(mount, username, ns_path).await {
        return Some(id);
    }
    if let Err(e) = crate::kernel_api::namespace::check_entity_create(core, mount, username, ns_path).await {
        log::warn!(target: "sso", "{mount} login: identity entity not created ({e}); token issued without entity_id");
        return None;
    }
    match identity.ensure_entity_id(mount, username, ns_path).await {
        Ok(id) => Some(id),
        Err(e) => {
            log::warn!(target: "sso", "{mount} login: identity entity unavailable ({e}); token issued without entity_id");
            None
        }
    }
}

#[cfg(all(test, not(feature = "sync_handler")))]
mod tests;

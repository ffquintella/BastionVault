//! SSO user directory (T555): one passwordless record per principal that
//! completed an OIDC or SAML login. Not a credential — nothing reads it while
//! deciding *whether* a login succeeds. Since T571 it carries admin-assigned
//! policies that the callbacks add to the role's when they build the token
//! ([`sso_token_policies`]). Design and storage layout:
//! features/sso-user-directory.md.

use std::sync::Arc;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::kernel_api::VaultCtx;
use crate::{
    errors::RvError,
    storage::{barrier_view::BarrierView, Storage, StorageEntry},
};

/// System-view sub-path: `sys/sso-users/<hex(mount)>-<hex(username)>`.
pub const SSO_USERS_SUB_PATH: &str = "sso-users/";

/// Version this build writes. A newer record is read but never overwritten.
/// 1: T555. 2: T571 added `policies`; a version-1 record reads with none, and
/// a version-1 build refuses to overwrite (and so drop) a version-2 record's.
pub const SSO_USER_RECORD_VERSION: u32 = 2;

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
}

/// An admin edit of one record. `None` leaves that field as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsoUserEdit {
    /// `Some("")` clears the e-mail and lets the next login supply one.
    pub email: Option<String>,
    /// `Some(vec![])` clears the assigned policies.
    pub policies: Option<Vec<String>>,
}

/// What a successful SSO login contributes. Built only by [`SsoLogin::new`].
#[derive(Debug, Clone, PartialEq)]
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

    /// Upsert after a successful login: keeps `first_login` and an admin-set
    /// e-mail, refreshes the rest, increments `login_count`. No storage lock,
    /// so two concurrent logins of one principal may undercount by one.
    pub async fn record_login(&self, login: &SsoLogin) -> Result<SsoUserRecord, RvError> {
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
        self.apply_edit(mount, username, &SsoUserEdit { email: Some(email.to_string()), policies: None }).await
    }

    /// Admin edit of the assigned policies (T571); `None` when no such record
    /// exists. An empty list clears them.
    pub async fn set_policies(
        &self,
        mount: &str,
        username: &str,
        policies: &[String],
    ) -> Result<Option<SsoUserRecord>, RvError> {
        self.apply_edit(mount, username, &SsoUserEdit { email: None, policies: Some(policies.to_vec()) }).await
    }

    /// Apply every field `edit` sets, in one write; `None` when no such record
    /// exists. Every field is validated before anything is read or written,
    /// so a bad one leaves the record untouched.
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
        let (Some(mount), Some(username)) = (normalize_mount(mount), validate_username(username)) else {
            return Ok(None);
        };
        let Some(mut record) = self.get_normalized(&mount, &username).await? else {
            return Ok(None);
        };
        if record.version > SSO_USER_RECORD_VERSION {
            return Err(newer_version_error(record.version));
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

    /// Remove a record; `true` when one existed. Its assigned policies go
    /// with it (T571). Leaves the namespace assignment (removing it would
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

/// The policies an OIDC/SAML token is issued (or renewed) with (T571): the
/// role's, plus those an admin assigned to `(mount, username)`. Unlike
/// [`record_sso_login`] this can refuse: a directory that cannot be read
/// fails the login or renewal rather than silently dropping the assignment.
#[maybe_async::maybe_async]
pub async fn sso_token_policies(
    core: &dyn VaultCtx,
    mount: &str,
    username: &str,
    role_policies: &[String],
) -> Result<Vec<String>, RvError> {
    SsoUserStore::from_core(core)?.token_policies(mount, username, role_policies).await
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

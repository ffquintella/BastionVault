//! The second-factor steps, over an [`Env`] so the tests can run them on
//! in-memory storage. Every step re-reads the principal's settings: an admin
//! edit made while a login is pending applies to it.

use std::{any::Any, sync::Arc};

use bv_auth_audit::sso_users::{record_sso_login, SsoFido2Credential, SsoLogin, SsoMfaSettings, SsoUserStore};
use bv_auth_fido2::rp::{Passkey, PublicKeyCredentialAssertion, PublicKeyCredentialAttestation, RpError};
use rand::Rng;
use serde_json::{Map, Value};

use crate::{
    config::MfaRpConfig,
    errors::RvError,
    kernel_api::{engines::TotpMfa, VaultCtx},
    logical::{Auth, Request, Response},
    pending::{lock_name, new_token, storage_key, sweep_expired, PendingLogin, MAX_FAILED_ATTEMPTS, PENDING_TTL_SECS},
    storage::Storage,
    FACTOR_FIDO2, FACTOR_TOTP,
};

/// What one step runs against.
pub(crate) struct Env<'a> {
    /// The SSO mount's own view: pending logins and the relying party.
    pub storage: &'a dyn Storage,
    pub users: &'a SsoUserStore,
    pub totp: Option<Arc<dyn TotpMfa>>,
    pub now: u64,
}

/// A login whose factor was verified: issue `auth`.
pub(crate) struct Completed {
    pub auth: Auth,
    pub login: Option<SsoLogin>,
    pub username: String,
    pub enrolled: bool,
}

pub(crate) enum Step {
    Completed(Box<Completed>),
    Data(Map<String, Value>),
}

/// A refused step, with the principal it was for (`(unknown)` before the
/// pending login is found) so the login audit can name it.
pub(crate) struct FlowError {
    pub username: String,
    pub error: RvError,
}

impl FlowError {
    fn new(username: &str, error: RvError) -> Self {
        Self { username: username.to_string(), error }
    }

    fn msg(username: &str, msg: &str) -> Self {
        Self::new(username, RvError::ErrResponse(msg.to_string()))
    }
}

pub(crate) type FlowResult = Result<Step, FlowError>;

const UNKNOWN: &str = "(unknown)";

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// `true` for the callback's "second factor owed" reply, which carries no
/// token and is not a failed login.
pub fn is_mfa_pending(resp: &Response) -> bool {
    resp.auth.is_none()
        && resp.data.as_ref().and_then(|d| d.get("mfa_required")).and_then(Value::as_bool).unwrap_or(false)
}

struct Offer {
    factors: Vec<&'static str>,
    needs_enrollment: bool,
}

/// The factors a pending login can be released with right now. Something
/// configured that cannot be verified here is never skipped: with no other
/// factor it refuses the login.
fn offer(settings: &SsoMfaSettings, totp_loaded: bool, rp: Option<&MfaRpConfig>) -> Result<Offer, RvError> {
    let mut factors = Vec::new();
    if !settings.fido2_credentials.is_empty() && rp.is_some() {
        factors.push(FACTOR_FIDO2);
    }
    if settings.totp.is_some() && totp_loaded {
        factors.push(FACTOR_TOTP);
    }
    if !factors.is_empty() {
        return Ok(Offer { factors, needs_enrollment: false });
    }
    if settings.needs_enrollment() {
        if rp.is_some() {
            return Ok(Offer { factors, needs_enrollment: true });
        }
        return Err(RvError::ErrResponse(
            "MFA is required for this user, who has no second factor yet, and this mount has no FIDO2 relying \
             party (v2/mfa/config) to enroll one; no token is issued"
                .into(),
        ));
    }
    let mut why = Vec::new();
    if settings.totp.is_some() {
        why.push("a TOTP key is bound but the TOTP engine is not loaded");
    }
    if !settings.fido2_credentials.is_empty() {
        why.push("security keys are enrolled but this mount has no FIDO2 relying party (v2/mfa/config)");
    }
    Err(RvError::ErrResponse(format!(
        "MFA is required for this user but no factor can be verified ({}); no token is issued",
        why.join("; ")
    )))
}

/// Decide what a decided SSO login gets: its token now (`Ok(None)`), or a
/// pending login and the reply that tells the client which factor to send.
#[maybe_async::maybe_async]
pub(crate) async fn begin(
    env: &Env<'_>,
    mount: &str,
    username: &str,
    login: Option<SsoLogin>,
    auth: &Auth,
) -> Result<Option<Map<String, Value>>, RvError> {
    let settings = env.users.mfa_settings(mount, username).await.map_err(|e| {
        log::error!(target: "sso", "sso mfa: the second-factor settings of a {mount} principal could not be read: {e}");
        RvError::ErrResponse(format!(
            "{mount}: the SSO user's MFA settings could not be read, so no token is issued: {e}"
        ))
    })?;
    if !settings.is_required() {
        return Ok(None);
    }
    let rp = MfaRpConfig::load(env.storage).await?;
    let offer = offer(&settings, env.totp.is_some(), rp.as_ref())?;

    sweep_expired(env.storage, env.now).await;
    let token = new_token();
    let key = storage_key(&token).ok_or_else(|| RvError::ErrString("sso mfa: generated an unusable id".into()))?;
    PendingLogin::new(mount, username, auth, login, env.now).save(env.storage, &key).await?;
    log::info!(target: "sso", "sso mfa: a {mount} login is waiting for its second factor");

    let mut data = Map::new();
    data.insert("mfa_required".into(), Value::Bool(true));
    data.insert("mfa_token".into(), Value::String(token));
    data.insert("factors".into(), Value::Array(offer.factors.iter().map(|f| Value::String(f.to_string())).collect()));
    data.insert("needs_enrollment".into(), Value::Bool(offer.needs_enrollment));
    data.insert("expires_in".into(), Value::from(PENDING_TTL_SECS));
    data.insert("username".into(), Value::String(username.to_string()));
    Ok(Some(data))
}

/// The SSO callbacks' last step: issue `auth` when the principal needs no
/// second factor (recording the login in the directory, as before), or hold
/// it and answer `{mfa_required, mfa_token, factors, needs_enrollment}`.
#[maybe_async::maybe_async]
pub async fn hold_or_issue(
    core: &dyn VaultCtx,
    req: &Request,
    mount: &str,
    username: &str,
    login: Option<SsoLogin>,
    auth: Auth,
) -> Result<Response, RvError> {
    let storage = req.storage.clone().ok_or(RvError::ErrRequestNotReady)?;
    let users = SsoUserStore::from_core(core)?;
    let env = Env { storage: storage.as_ref(), users: &users, totp: core.totp_mfa(), now: unix_now() };
    match begin(&env, mount, username, login.clone(), &auth).await? {
        None => {
            if let Some(login) = &login {
                record_sso_login(core, login).await;
            }
            Ok(Response { auth: Some(auth), ..Default::default() })
        }
        Some(data) => Ok(Response::data_response(Some(data))),
    }
}

/// Load the pending login for `token` under its lock. An expired one is
/// deleted and refused.
#[maybe_async::maybe_async]
async fn open(env: &Env<'_>, token: &str) -> Result<(Box<dyn Any + Send>, String, PendingLogin), FlowError> {
    let unknown = || FlowError::msg(UNKNOWN, "unknown or expired MFA session; sign in again");
    let key = storage_key(token).ok_or_else(unknown)?;
    let lock = env.storage.lock(&lock_name(&key)).await.map_err(|e| FlowError::new(UNKNOWN, e))?;
    let pending =
        PendingLogin::load(env.storage, &key).await.map_err(|e| FlowError::new(UNKNOWN, e))?.ok_or_else(unknown)?;
    if pending.is_expired(env.now) {
        if let Err(e) = env.storage.delete(&key).await {
            log::warn!(target: "sso", "sso mfa: could not delete an expired pending login: {e}");
        }
        return Err(FlowError::msg(&pending.username, "MFA session expired; sign in again"));
    }
    Ok((lock, key, pending))
}

/// A wrong factor: count it, and delete the pending login on the last one.
#[maybe_async::maybe_async]
async fn count_failure(env: &Env<'_>, key: &str, mut pending: PendingLogin, error: RvError) -> FlowError {
    pending.failed_attempts = pending.failed_attempts.saturating_add(1);
    if pending.failed_attempts >= MAX_FAILED_ATTEMPTS {
        return discard(env, key, &pending, &format!("{error}; too many failed attempts, sign in again")).await;
    }
    if let Err(e) = pending.save(env.storage, key).await {
        return FlowError::new(&pending.username, e);
    }
    FlowError::new(&pending.username, error)
}

/// End the pending login without a token (lockout, a counter regression).
#[maybe_async::maybe_async]
async fn discard(env: &Env<'_>, key: &str, pending: &PendingLogin, msg: &str) -> FlowError {
    log::warn!(target: "security", "sso mfa: a pending {} login was ended without a token: {msg}", pending.mount);
    if let Err(e) = env.storage.delete(key).await {
        return FlowError::new(&pending.username, e);
    }
    FlowError::msg(&pending.username, msg)
}

/// Single use: the pending login is gone before its `Auth` is handed back.
#[maybe_async::maybe_async]
async fn complete(env: &Env<'_>, key: &str, pending: PendingLogin) -> FlowResult {
    env.storage.delete(key).await.map_err(|e| FlowError::new(&pending.username, e))?;
    Ok(Step::Completed(Box::new(Completed {
        auth: pending.auth.to_auth(),
        login: pending.login.as_ref().and_then(SsoLogin::revalidated),
        username: pending.username,
        enrolled: pending.enrolled_credential.is_some(),
    })))
}

#[maybe_async::maybe_async]
async fn settings_for(env: &Env<'_>, pending: &PendingLogin) -> Result<SsoMfaSettings, FlowError> {
    env.users.mfa_settings(&pending.mount, &pending.username).await.map_err(|e| FlowError::new(&pending.username, e))
}

#[maybe_async::maybe_async]
async fn rp_for(env: &Env<'_>, username: &str) -> Result<MfaRpConfig, FlowError> {
    MfaRpConfig::load(env.storage)
        .await
        .map_err(|e| FlowError::new(username, e))?
        .ok_or_else(|| FlowError::msg(username, "this mount has no FIDO2 relying party configured (v2/mfa/config)"))
}

/// The stored keys as the relying party's type. One that does not decode
/// refuses the step: a key is never silently left out.
fn passkeys(username: &str, credentials: &[SsoFido2Credential]) -> Result<Vec<Passkey>, FlowError> {
    credentials
        .iter()
        .map(|c| serde_json::from_value::<Passkey>(c.passkey.clone()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| FlowError::new(username, RvError::ErrString(format!("a stored security key is unreadable: {e}"))))
}

fn challenge_data(challenge: Value, rp: &MfaRpConfig) -> Map<String, Value> {
    let mut data = challenge.as_object().cloned().unwrap_or_default();
    data.insert("rp_id".into(), Value::String(rp.rp_id.clone()));
    data.insert("rp_origin".into(), Value::String(rp.rp_origin.clone()));
    data.insert("rp_name".into(), Value::String(rp.rp_name.clone()));
    data
}

fn rp_error(username: &str, e: RpError) -> FlowError {
    FlowError::new(username, RvError::ErrResponse(format!("security key: {e}")))
}

/// `v2/mfa/totp`: verify a code against the admin-bound key.
#[maybe_async::maybe_async]
pub(crate) async fn verify_totp(env: &Env<'_>, token: &str, code: &str) -> FlowResult {
    let (_lock, key, pending) = open(env, token).await?;
    let user = pending.username.clone();
    let code = code.trim();
    if code.is_empty() {
        return Err(FlowError::msg(&user, "code is required"));
    }
    let settings = settings_for(env, &pending).await?;
    let binding = settings.totp.ok_or_else(|| FlowError::msg(&user, "no TOTP key is bound to this user"))?;
    let totp = env.totp.clone().ok_or_else(|| FlowError::msg(&user, "the TOTP engine is not loaded"))?;
    let totp_mount = totp.normalize_mount(&binding.mount);
    // `Err` is a misconfiguration (no mount, no key): refused, not counted.
    let valid =
        totp.verify_code(&totp_mount, &binding.key, code, env.now).await.map_err(|e| FlowError::new(&user, e))?;
    if !valid {
        return Err(count_failure(env, &key, pending, RvError::ErrResponse("invalid TOTP code".into())).await);
    }
    let fresh = env
        .users
        .consume_totp_code(&pending.mount, &user, &binding, code, env.now)
        .await
        .map_err(|e| FlowError::new(&user, e))?;
    if !fresh {
        let replay = RvError::ErrResponse("this TOTP code was already used; wait for the next one".into());
        return Err(count_failure(env, &key, pending, replay).await);
    }
    complete(env, &key, pending).await
}

/// `v2/mfa/fido2/begin`: an assertion challenge over the enrolled keys.
#[maybe_async::maybe_async]
pub(crate) async fn fido2_begin(env: &Env<'_>, token: &str) -> FlowResult {
    let (_lock, key, mut pending) = open(env, token).await?;
    let user = pending.username.clone();
    let rp = rp_for(env, &user).await?;
    let settings = settings_for(env, &pending).await?;
    let keys = passkeys(&user, &settings.fido2_credentials)?;
    if keys.is_empty() {
        let msg = if settings.needs_enrollment() {
            "no security key is enrolled yet; enroll one first (v2/mfa/fido2/register/begin)"
        } else {
            "no security key is enrolled for this user"
        };
        return Err(FlowError::msg(&user, msg));
    }
    let (challenge, state) = rp.rp().begin_authentication(&keys).map_err(|e| rp_error(&user, e))?;
    pending.fido2_challenge = Some(state);
    pending.save(env.storage, &key).await.map_err(|e| FlowError::new(&user, e))?;
    let challenge = serde_json::to_value(&challenge).map_err(|e| FlowError::new(&user, e.into()))?;
    Ok(Step::Data(challenge_data(challenge, &rp)))
}

/// `v2/mfa/fido2/complete`: verify the assertion, store the new counter
/// against the key as stored now, and release the login.
#[maybe_async::maybe_async]
pub(crate) async fn fido2_complete(env: &Env<'_>, token: &str, credential: &str) -> FlowResult {
    let (_lock, key, mut pending) = open(env, token).await?;
    let user = pending.username.clone();
    let state = pending
        .fido2_challenge
        .take()
        .ok_or_else(|| FlowError::msg(&user, "no security-key challenge is outstanding; call v2/mfa/fido2/begin"))?;
    // Single use: the challenge is gone before the response is looked at.
    pending.save(env.storage, &key).await.map_err(|e| FlowError::new(&user, e))?;
    let rp = rp_for(env, &user).await?;
    let settings = settings_for(env, &pending).await?;
    let keys = passkeys(&user, &settings.fido2_credentials)?;

    let assertion: PublicKeyCredentialAssertion = match serde_json::from_str(credential) {
        Ok(a) => a,
        Err(_) => {
            let bad = RvError::ErrResponse("the security-key response is malformed".into());
            return Err(count_failure(env, &key, pending, bad).await);
        }
    };
    let result = match rp.rp().finish_authentication(&assertion, &state, &keys) {
        Ok(r) => r,
        Err(e @ RpError::CounterRegression { .. }) => {
            return Err(discard(env, &key, &pending, &format!("security key refused ({e}); it may be cloned")).await);
        }
        Err(e) => {
            let failed = RvError::ErrResponse(format!("security key verification failed: {e}"));
            return Err(count_failure(env, &key, pending, failed).await);
        }
    };
    let id = settings
        .fido2_credentials
        .iter()
        .zip(keys.iter())
        .find(|(_, pk)| pk.cred_id_bytes().is_ok_and(|b| b == result.cred_id))
        .map(|(c, _)| c.id.clone())
        .ok_or_else(|| FlowError::msg(&user, "the security key was removed during the login"))?;

    let presented = result.new_sign_count;
    let used_at = chrono::Utc::now().to_rfc3339();
    let mut regression = false;
    let stored = env
        .users
        .update_fido2_credential(&pending.mount, &user, &id, |c| {
            let mut pk: Passkey = serde_json::from_value(c.passkey.clone())?;
            // The relying party's rule, against the counter as stored now.
            if (pk.sign_count != 0 || presented != 0) && presented <= pk.sign_count {
                regression = true;
                return Err(RvError::ErrResponse(format!(
                    "signature counter regression: stored {}, presented {presented}",
                    pk.sign_count
                )));
            }
            pk.sign_count = presented;
            c.passkey = serde_json::to_value(&pk)?;
            c.last_used = used_at;
            Ok(())
        })
        .await;
    match stored {
        Ok(true) => complete(env, &key, pending).await,
        Ok(false) => Err(FlowError::msg(&user, "the security key was removed during the login")),
        Err(e) if regression => {
            Err(discard(env, &key, &pending, &format!("security key refused ({e}); it may be cloned")).await)
        }
        Err(e) => Err(FlowError::new(&user, e)),
    }
}

/// `v2/mfa/fido2/register/begin`: open to a principal that must use MFA and
/// has no factor at all; anyone else is refused.
#[maybe_async::maybe_async]
pub(crate) async fn register_begin(env: &Env<'_>, token: &str) -> FlowResult {
    let (_lock, key, mut pending) = open(env, token).await?;
    let user = pending.username.clone();
    let settings = settings_for(env, &pending).await?;
    if !settings.needs_enrollment() {
        return Err(enrollment_closed(&user));
    }
    let rp = rp_for(env, &user).await?;
    let mut handle = [0u8; 16];
    rand::rng().fill_bytes(&mut handle);
    let (challenge, state) = rp.rp().begin_registration(&user, &user, handle, &[]).map_err(|e| rp_error(&user, e))?;
    pending.enrollment_challenge = Some(state);
    pending.save(env.storage, &key).await.map_err(|e| FlowError::new(&user, e))?;
    let challenge = serde_json::to_value(&challenge).map_err(|e| FlowError::new(&user, e.into()))?;
    Ok(Step::Data(challenge_data(challenge, &rp)))
}

fn enrollment_closed(user: &str) -> FlowError {
    FlowError::new(
        user,
        RvError::ErrResponseStatus(
            403,
            "security-key enrollment during login is only open to a user who must use MFA and has no factor yet".into(),
        ),
    )
}

/// `v2/mfa/fido2/register/complete`: store the first key. The login stays
/// pending: the new key must still sign through `v2/mfa/fido2/*`.
#[maybe_async::maybe_async]
pub(crate) async fn register_complete(env: &Env<'_>, token: &str, credential: &str, label: &str) -> FlowResult {
    let (_lock, key, mut pending) = open(env, token).await?;
    let user = pending.username.clone();
    let state = pending.enrollment_challenge.take().ok_or_else(|| {
        FlowError::msg(&user, "no enrollment challenge is outstanding; call v2/mfa/fido2/register/begin")
    })?;
    pending.save(env.storage, &key).await.map_err(|e| FlowError::new(&user, e))?;
    let label = bv_auth_audit::sso_users::normalize_fido2_label(label)
        .map_err(|e| FlowError::new(&user, RvError::ErrResponse(e)))?;
    let rp = rp_for(env, &user).await?;
    if !settings_for(env, &pending).await?.needs_enrollment() {
        return Err(enrollment_closed(&user));
    }
    let attestation: PublicKeyCredentialAttestation = match serde_json::from_str(credential) {
        Ok(a) => a,
        Err(_) => {
            let bad = RvError::ErrResponse("the security-key response is malformed".into());
            return Err(count_failure(env, &key, pending, bad).await);
        }
    };
    let passkey = match rp.rp().finish_registration(&attestation, &state) {
        Ok(p) => p,
        Err(e) => {
            let failed = RvError::ErrResponse(format!("security key enrollment failed: {e}"));
            return Err(count_failure(env, &key, pending, failed).await);
        }
    };
    let id = passkey.cred_id.clone();
    let credential = SsoFido2Credential {
        id: id.clone(),
        label,
        created: chrono::Utc::now().to_rfc3339(),
        last_used: String::new(),
        passkey: serde_json::to_value(&passkey).map_err(|e| FlowError::new(&user, e.into()))?,
    };
    let added = env
        .users
        .enroll_first_fido2_credential(&pending.mount, &user, credential)
        .await
        .map_err(|e| FlowError::new(&user, e))?;
    if !added {
        return Err(enrollment_closed(&user));
    }
    log::warn!(
        target: "security",
        "sso mfa: a {} principal enrolled its first security key during a login; it must now sign with it",
        pending.mount
    );
    pending.enrolled_credential = Some(id);
    pending.save(env.storage, &key).await.map_err(|e| FlowError::new(&user, e))?;

    let mut data = Map::new();
    data.insert("registered".into(), Value::Bool(true));
    data.insert("factors".into(), Value::Array(vec![Value::String(FACTOR_FIDO2.into())]));
    data.insert("needs_enrollment".into(), Value::Bool(false));
    Ok(Step::Data(data))
}

/// Storage prefix, in the SSO mount's view, of an administrator's outstanding
/// enrollment challenge for one principal.
const ADMIN_ENROLL_PREFIX: &str = "mfa/admin-enroll/";

#[derive(serde::Serialize, serde::Deserialize)]
struct AdminEnrollment {
    expires_at: u64,
    state: bv_auth_fido2::rp::RegistrationState,
}

fn admin_enroll_key(mount: &str, username: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"bastionvault/sso-mfa-admin-enroll/v1\0");
    h.update(mount.as_bytes());
    h.update([0u8]);
    h.update(username.as_bytes());
    let digest: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    format!("{ADMIN_ENROLL_PREFIX}{digest}")
}

/// `v2/mfa/admin/register/begin`: an administrator starts enrolling a
/// security key for an existing SSO user. The caller's ACL, not a pending
/// login, authorises it. The user's current keys are excluded so the same
/// authenticator cannot be added twice.
#[maybe_async::maybe_async]
pub(crate) async fn admin_register_begin(env: &Env<'_>, mount: &str, username: &str) -> FlowResult {
    let user = username.trim();
    let record = env.users.get(mount, user).await.map_err(|e| FlowError::new(user, e))?;
    if record.is_none() {
        return Err(FlowError::msg(user, "no such SSO user"));
    }
    let rp = rp_for(env, user).await?;
    let settings = env.users.mfa_settings(mount, user).await.map_err(|e| FlowError::new(user, e))?;
    let existing = passkeys(user, &settings.fido2_credentials)?;
    let exclude: Vec<Vec<u8>> = existing.iter().filter_map(|p| p.cred_id_bytes().ok()).collect();
    let mut handle = [0u8; 16];
    rand::rng().fill_bytes(&mut handle);
    let (challenge, state) = rp.rp().begin_registration(user, user, handle, &exclude).map_err(|e| rp_error(user, e))?;
    let entry = AdminEnrollment { expires_at: env.now.saturating_add(PENDING_TTL_SECS), state };
    let value = serde_json::to_vec(&entry).map_err(|e| FlowError::new(user, e.into()))?;
    env.storage
        .put(&crate::storage::StorageEntry { key: admin_enroll_key(mount, user), value })
        .await
        .map_err(|e| FlowError::new(user, e))?;
    let challenge = serde_json::to_value(&challenge).map_err(|e| FlowError::new(user, e.into()))?;
    Ok(Step::Data(challenge_data(challenge, &rp)))
}

/// `v2/mfa/admin/register/complete`: verify the attestation against the
/// challenge `admin_register_begin` left (single use) and add the key.
#[maybe_async::maybe_async]
pub(crate) async fn admin_register_complete(
    env: &Env<'_>,
    mount: &str,
    username: &str,
    credential: &str,
    label: &str,
) -> FlowResult {
    let user = username.trim();
    let key = admin_enroll_key(mount, user);
    let none = || FlowError::msg(user, "no enrollment is in progress for this user; start it again");
    let entry = env.storage.get(&key).await.map_err(|e| FlowError::new(user, e))?.ok_or_else(none)?;
    // Single use: the challenge is gone before the response is looked at.
    env.storage.delete(&key).await.map_err(|e| FlowError::new(user, e))?;
    let pending: AdminEnrollment = serde_json::from_slice(&entry.value).map_err(|e| FlowError::new(user, e.into()))?;
    if env.now >= pending.expires_at {
        return Err(FlowError::msg(user, "the enrollment expired; start it again"));
    }
    let label = bv_auth_audit::sso_users::normalize_fido2_label(label)
        .map_err(|e| FlowError::new(user, RvError::ErrResponse(e)))?;
    let rp = rp_for(env, user).await?;
    let attestation: PublicKeyCredentialAttestation =
        serde_json::from_str(credential).map_err(|_| FlowError::msg(user, "the security-key response is malformed"))?;
    let passkey = rp
        .rp()
        .finish_registration(&attestation, &pending.state)
        .map_err(|e| FlowError::new(user, RvError::ErrResponse(format!("security key enrollment failed: {e}"))))?;
    let credential = SsoFido2Credential {
        id: passkey.cred_id.clone(),
        label,
        created: chrono::Utc::now().to_rfc3339(),
        last_used: String::new(),
        passkey: serde_json::to_value(&passkey).map_err(|e| FlowError::new(user, e.into()))?,
    };
    let added = env.users.add_fido2_credential(mount, user, credential).await.map_err(|e| FlowError::new(user, e))?;
    if !added {
        return Err(FlowError::msg(user, "no such SSO user"));
    }
    log::warn!(
        target: "security",
        "sso mfa: an administrator registered a security key for a {mount} principal"
    );
    let mut data = Map::new();
    data.insert("registered".into(), Value::Bool(true));
    Ok(Step::Data(data))
}

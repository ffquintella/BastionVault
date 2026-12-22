//! The viewer's logic, apart from HTTP: open a token, enroll or check a PIN,
//! reveal. The vault is the authority on the grant; this side holds the PIN,
//! its own failure budget and the revocation list, and fails closed whenever
//! one of them cannot be read or written.

// PIN attempts on one grant run one at a time. Each one is written down as a
// failure, and the write made durable, *before* the hashes are compared; a
// correct PIN then takes that failure back. A crash in between leaves the
// failure standing. A wrong PIN is reported to the vault, and a reveal waits
// until every counted failure has been delivered.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
};

use bv_engine_third_party::{
    model::{valid_grant_id, MAX_CLAIM_CODE_LEN, MAX_TTL_SECS},
    token::{self, TokenBody},
    viewer_request::ViewerAction,
};
use rand::Rng;
use serde_json::Value;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    html::GrantView,
    keystore::ViewerKeys,
    lockout::{Gate, LockoutState},
    pin::{self, PinHash},
    store::{GrantLocal, LocalState, OfflineUses, Store, StoreBody, StoreError},
    vault::{RequestFor, RequestSigner, VaultLink, VaultReply},
};

/// A reveal nonce is good for this long after the PIN was accepted.
pub const NONCE_TTL_SECS: i64 = 300;
const MAX_PENDING_NONCES: usize = 10_000;
/// Concurrent Argon2id computations (19 MiB each).
const ARGON_SLOTS: usize = 4;
/// Records and revocations outlive their grant's expiry by this much.
const PRUNE_GRACE_SECS: i64 = 86_400;
/// The engine's text for a wrong or missing claim code at `activate`, the one
/// 403 that is the recipient's to fix. `engine_tests` pins it to the engine.
pub const CLAIM_CODE_REFUSAL: &str = "the claim code does not match";

pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
    })
}

pub struct AppConfig {
    pub viewer_id: String,
    pub viewer_epoch: u32,
    /// The vault's grant-signing ML-DSA-65 public key, pinned.
    pub vault_dsa_public_key: Vec<u8>,
    /// Its fingerprint: the `audience` of every request.
    pub audience: String,
    pub reveal_hide_secs: u64,
    /// The viewer side of the offline opt-in (T615), off by default. Without
    /// it an offline token answers the uniform 410.
    pub allow_offline: bool,
}

/// What a request comes to, before it is HTML.
pub enum Outcome {
    /// The one answer for every share that cannot be opened.
    Gone,
    Enroll {
        view: GrantView,
        token: Zeroizing<String>,
        error: Option<String>,
        status: u16,
    },
    Unlock {
        view: GrantView,
        token: Zeroizing<String>,
        error: Option<String>,
        status: u16,
    },
    Wait(u64),
    RevealReady {
        view: GrantView,
        token: Zeroizing<String>,
        nonce: Zeroizing<String>,
    },
    Revealed {
        fields: Vec<(String, Zeroizing<String>)>,
        uses_left: u32,
    },
    /// The vault or the local store could not be used; nothing was consumed.
    Unavailable,
}

/// The forms. PIN, confirmation, claim code and nonce are wiped on drop.
#[derive(Default)]
pub struct Form {
    pub token: Zeroizing<String>,
    pub pin: Zeroizing<String>,
    pub pin_confirm: Option<Zeroizing<String>>,
    pub claim_code: Option<Zeroizing<String>>,
    pub nonce: Zeroizing<String>,
}

struct PendingReveal {
    grant_id: String,
    expires_at: i64,
}

enum Flush {
    Delivered,
    Pending,
    Gone,
}

pub struct Health {
    pub unreported_failures: u64,
    pub last_revocation_sync: i64,
}

pub struct App<L: VaultLink> {
    cfg: AppConfig,
    keys: ViewerKeys,
    signer: RequestSigner,
    store: Mutex<Store>,
    link: L,
    grant_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    nonces: Mutex<HashMap<String, PendingReveal>>,
    argon: tokio::sync::Semaphore,
    clock: Clock,
}

/// The token as pasted, with line breaks and spaces a mail client or an
/// editor may have added taken out.
fn compact(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.chars().filter(|c| !c.is_whitespace()).collect())
}

fn view(body: &TokenBody) -> GrantView {
    GrantView { label: body.label.clone(), not_after: body.not_after, max_uses: body.max_uses }
}

fn wrong_pin(lockout: &LockoutState, now: i64) -> String {
    let left = lockout.failures_left();
    match lockout.gate(now) {
        Gate::Wait(secs) => format!("Wrong PIN. {left} attempt(s) left. Wait {secs} seconds before the next one."),
        _ => format!("Wrong PIN. {left} attempt(s) left."),
    }
}

fn payload_fields(reply: &mut VaultReply) -> Option<Vec<(String, Zeroizing<String>)>> {
    let Value::Object(map) = reply.data.as_mut()?.remove("payload")? else {
        return None;
    };
    let mut out = Vec::with_capacity(map.len());
    for (name, value) in map {
        let text = match value {
            Value::String(s) => Zeroizing::new(s),
            other => Zeroizing::new(other.to_string()),
        };
        out.push((name, text));
    }
    Some(out)
}

impl<L: VaultLink> App<L> {
    pub fn new(cfg: AppConfig, keys: ViewerKeys, store: Store, link: L, clock: Clock) -> Self {
        let signer = RequestSigner {
            viewer_id: cfg.viewer_id.clone(),
            viewer_epoch: cfg.viewer_epoch,
            audience: cfg.audience.clone(),
        };
        Self {
            cfg,
            keys,
            signer,
            store: Mutex::new(store),
            link,
            grant_locks: Mutex::new(HashMap::new()),
            nonces: Mutex::new(HashMap::new()),
            argon: tokio::sync::Semaphore::new(ARGON_SLOTS),
            clock,
        }
    }

    pub fn now(&self) -> i64 {
        (self.clock)()
    }

    pub fn reveal_hide_secs(&self) -> u64 {
        self.cfg.reveal_hide_secs
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        // `Store::update` changes memory only after the write is durable, so a
        // panic inside one leaves a consistent store behind.
        self.store.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn update<R>(&self, change: impl FnOnce(&mut StoreBody) -> R) -> Result<R, StoreError> {
        let result = self.store().update(change);
        if let Err(e) = &result {
            log::error!("local store refused a change, failing closed: {e}");
        }
        result
    }

    fn record(&self, grant_id: &str) -> Option<GrantLocal> {
        self.store().body().grants.get(grant_id).cloned()
    }

    pub fn health(&self) -> Health {
        let store = self.store();
        Health {
            unreported_failures: store.body().unreported_failures(),
            last_revocation_sync: store.body().last_revocation_sync,
        }
    }

    fn grant_lock(&self, grant_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.grant_locks.lock().unwrap_or_else(|p| p.into_inner());
        locks.entry(grant_id.to_string()).or_default().clone()
    }

    /// Decrypt and verify a token, then the checks that need no vault: the
    /// clock, the revocation list and this viewer's own record. `None` for
    /// anything wrong; the caller answers the uniform 410.
    fn open_token(&self, text: &str, now: i64) -> Option<TokenBody> {
        let bytes = Zeroizing::new(token::decode_text(text).ok()?);
        let identity = self.keys.identity(&self.cfg.viewer_id, self.cfg.viewer_epoch);
        let body = token::open(&bytes, &identity, &self.cfg.vault_dsa_public_key).ok()?;
        if now >= body.not_after || !valid_grant_id(&body.grant_id) {
            return None;
        }
        let offline = body.offline.is_some();
        if offline && !self.cfg.allow_offline {
            log::info!("grant {}: an offline share, and this viewer does not accept them", body.grant_id);
            return None;
        }
        let store = self.store();
        let local = store.body();
        if local.revoked.contains_key(&body.grant_id) {
            return None;
        }
        // Offline, this viewer is the only check: the clock may not run back,
        // and a token older than this store may have been counted in a lost one.
        if offline && (local.offline_now(now) >= body.not_after || body.created_at < local.offline_floor) {
            return None;
        }
        match local.grants.get(&body.grant_id) {
            Some(g) if g.state != LocalState::Active || g.lockout.is_locked() => None,
            Some(g) if g.offline.is_some() != offline => None,
            _ => Some(body),
        }
    }

    fn request(&self, what: RequestFor<'_>, now: i64) -> Option<Zeroizing<Vec<u8>>> {
        match self.signer.body(&self.keys, what, now) {
            Ok(body) => Some(body),
            Err(e) => {
                log::error!("{e}");
                None
            }
        }
    }

    fn issue_nonce(&self, grant_id: &str, now: i64) -> Option<Zeroizing<String>> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(bytes.as_mut());
        let nonce = Zeroizing::new(hex::encode(bytes.as_ref()));
        let mut nonces = self.nonces.lock().unwrap_or_else(|p| p.into_inner());
        nonces.retain(|_, p| p.expires_at > now);
        if nonces.len() >= MAX_PENDING_NONCES {
            log::warn!("too many pending reveals; refusing a new one");
            return None;
        }
        nonces.insert(
            nonce.to_string(),
            PendingReveal { grant_id: grant_id.to_string(), expires_at: now + NONCE_TTL_SECS },
        );
        Some(nonce)
    }

    /// Single use: the nonce is gone after this call, whatever it answers.
    fn take_nonce(&self, nonce: &str, grant_id: &str, now: i64) -> bool {
        if nonce.len() != 64 {
            return false;
        }
        let mut nonces = self.nonces.lock().unwrap_or_else(|p| p.into_inner());
        match nonces.remove(nonce) {
            Some(p) => p.expires_at > now && bool::from(p.grant_id.as_bytes().ct_eq(grant_id.as_bytes())),
            None => false,
        }
    }

    async fn argon<T: Send + 'static>(&self, work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        let _slot = self.argon.acquire().await.ok()?;
        tokio::task::spawn_blocking(work).await.ok()
    }

    /// `POST /s/open`: which form comes next. Consumes nothing.
    pub fn open(&self, form: &Form) -> Outcome {
        let now = self.now();
        let token = compact(&form.token);
        let Some(body) = self.open_token(&token, now) else {
            return Outcome::Gone;
        };
        if self.record(&body.grant_id).is_some() {
            Outcome::Unlock { view: view(&body), token, error: None, status: 200 }
        } else {
            Outcome::Enroll { view: view(&body), token, error: None, status: 200 }
        }
    }

    /// `POST /s/pin`: set the PIN on first use, check it afterwards.
    pub async fn pin(&self, form: Form, client_addr: &str) -> Outcome {
        let now = self.now();
        let token = compact(&form.token);
        let Some(body) = self.open_token(&token, now) else {
            return Outcome::Gone;
        };
        let lock = self.grant_lock(&body.grant_id);
        let _one_attempt_at_a_time = lock.lock().await;
        match self.record(&body.grant_id) {
            None => self.enroll(&body, token, form, client_addr, now).await,
            Some(record) => self.unlock(&body, token, record, form.pin, client_addr, now).await,
        }
    }

    async fn enroll(
        &self,
        body: &TokenBody,
        token: Zeroizing<String>,
        form: Form,
        client_addr: &str,
        now: i64,
    ) -> Outcome {
        let enroll_again = |error: &str, status: u16| Outcome::Enroll {
            view: view(body),
            token: token.clone(),
            error: Some(error.to_string()),
            status,
        };
        let confirm = form.pin_confirm.unwrap_or_default();
        if let Err(rejection) = pin::check_new(&form.pin, &confirm) {
            return enroll_again(rejection.message(), 400);
        }
        let claim_code = form.claim_code.filter(|c| !c.trim().is_empty());
        if claim_code.as_ref().is_some_and(|c| c.chars().count() > MAX_CLAIM_CODE_LEN) {
            return enroll_again("The claim code is too long.", 400);
        }
        let pepper = Zeroizing::new(*self.keys.pepper());
        let new_pin = form.pin;
        let Some(Ok(hash)) = self.argon(move || pin::hash(&new_pin, pepper.as_ref())).await else {
            log::error!("could not hash a new PIN");
            return Outcome::Unavailable;
        };
        if body.offline.is_some() {
            // Nothing to activate at the vault, and no claim code to check.
            return self.record_enrollment(body, token, hash, now);
        }
        let what = RequestFor {
            action: ViewerAction::Activate,
            grant_id: Some(&body.grant_id),
            token_nonce: Some(&body.nonce),
            claim_code: claim_code.as_ref().map(|c| c.trim()),
            since: None,
            client_addr: Some(client_addr),
        };
        let Some(request) = self.request(what, now) else {
            return Outcome::Unavailable;
        };
        let reply = match self.link.redeem(request).await {
            Ok(reply) => reply,
            Err(e) => {
                log::warn!("grant {}: activation did not reach the vault: {e}", body.grant_id);
                return Outcome::Unavailable;
            }
        };
        match reply.status {
            200 => {}
            410 => return Outcome::Gone,
            403 if reply.error.as_deref().is_some_and(|e| e.starts_with(CLAIM_CODE_REFUSAL)) => {
                return enroll_again(
                    "The claim code is missing or wrong. Each wrong attempt counts; too many end this share.",
                    403,
                );
            }
            status => {
                log::warn!("grant {}: the vault refused the activation with {status}", body.grant_id);
                return Outcome::Unavailable;
            }
        }
        self.record_enrollment(body, token, hash, now)
    }

    fn record_enrollment(&self, body: &TokenBody, token: Zeroizing<String>, hash: PinHash, now: i64) -> Outcome {
        let record = GrantLocal {
            state: LocalState::Active,
            pin: hash,
            not_after: body.not_after,
            enrolled_at: now,
            lockout: LockoutState::default(),
            last_wrong: None,
            unreported_failures: 0,
            offline: body.offline.as_ref().map(|_| OfflineUses { uses: 0, max_uses: body.max_uses }),
        };
        let stored = self.update(|b| {
            b.prune(now, MAX_TTL_SECS as i64, PRUNE_GRACE_SECS);
            b.grants.insert(body.grant_id.clone(), record);
        });
        if stored.is_err() {
            // The vault has the grant activated; without the PIN record this
            // viewer cannot serve it, and says so rather than guess.
            log::error!("grant {}: activated at the vault but the PIN could not be recorded", body.grant_id);
            return Outcome::Unavailable;
        }
        log::info!("grant {}: PIN set", body.grant_id);
        match self.issue_nonce(&body.grant_id, now) {
            Some(nonce) => Outcome::RevealReady { view: view(body), token, nonce },
            None => Outcome::Unavailable,
        }
    }

    async fn unlock(
        &self,
        body: &TokenBody,
        token: Zeroizing<String>,
        record: GrantLocal,
        entered: Zeroizing<String>,
        client_addr: &str,
        now: i64,
    ) -> Outcome {
        let grant_id = body.grant_id.as_str();
        if record.state != LocalState::Active {
            return Outcome::Gone;
        }
        match record.lockout.gate(now) {
            Gate::Locked => return Outcome::Gone,
            Gate::Wait(secs) => return Outcome::Wait(secs),
            Gate::Open => {}
        }
        if let Err(rejection) = pin::check_format(&entered) {
            return Outcome::Unlock { view: view(body), token, error: Some(rejection.message().into()), status: 400 };
        }
        let pepper = Zeroizing::new(*self.keys.pepper());
        let stored = record.pin.clone();
        let Some(Ok(derived)) = self.argon(move || pin::derive(&entered, pepper.as_ref(), &stored)).await else {
            log::error!("grant {grant_id}: the stored PIN hash cannot be used");
            return Outcome::Unavailable;
        };
        let derived_hex = Zeroizing::new(hex::encode(derived.as_ref()));
        // Nothing is answered on this until the attempt is counted below.
        let correct = pin::same_hash(&derived, &record.pin.hash);

        // The same wrong PIN again: already counted, so it is not counted twice.
        // Never for the right PIN: an attempt cut short between the two writes
        // below leaves its hash in `last_wrong`, and it must still unlock.
        let repeated =
            record.last_wrong.as_deref().is_some_and(|w| bool::from(w.as_bytes().ct_eq(derived_hex.as_bytes())));
        if repeated && !correct {
            return Outcome::Unlock {
                view: view(body),
                token,
                error: Some(wrong_pin(&record.lockout, now)),
                status: 403,
            };
        }

        // Count first, durably; act on the comparison second.
        let before = record.lockout;
        let counted = self.update(|b| {
            b.observe_clock(now);
            let g = b.grants.get_mut(grant_id)?;
            g.lockout.record_failure(now);
            g.last_wrong = Some(derived_hex.to_string());
            // An offline grant's failures stay here: the vault takes none.
            if g.offline.is_none() {
                g.unreported_failures = g.unreported_failures.saturating_add(1);
            }
            let locked_here = g.lockout.is_locked() && g.state == LocalState::Active;
            if locked_here {
                g.state = LocalState::Locked;
            }
            Some(locked_here)
        });
        let Ok(Some(locked_here)) = counted else {
            return Outcome::Unavailable;
        };

        if correct {
            // Take back exactly what this attempt wrote. A state another writer
            // set in between (a revocation sync) is kept.
            let restored = self.update(|b| {
                let g = b.grants.get_mut(grant_id)?;
                g.lockout = LockoutState::after_success(&before);
                g.last_wrong = None;
                if g.offline.is_none() {
                    g.unreported_failures = g.unreported_failures.saturating_sub(1);
                }
                if locked_here && g.state == LocalState::Locked {
                    g.state = record.state;
                }
                Some(g.state)
            });
            return match restored {
                Ok(Some(LocalState::Active)) => match self.issue_nonce(grant_id, now) {
                    Some(nonce) => Outcome::RevealReady { view: view(body), token, nonce },
                    None => Outcome::Unavailable,
                },
                Ok(_) => Outcome::Gone,
                // The provisional failure stands: fail closed.
                Err(_) => Outcome::Unavailable,
            };
        }

        log::info!("grant {grant_id}: wrong PIN");
        if record.offline.is_none() {
            if let Flush::Gone = self.flush_failures(body, client_addr, now).await {
                return Outcome::Gone;
            }
        }
        match self.record(grant_id) {
            Some(g) if g.state == LocalState::Active && !g.lockout.is_locked() => {
                Outcome::Unlock { view: view(body), token, error: Some(wrong_pin(&g.lockout, now)), status: 403 }
            }
            _ => {
                log::info!("grant {grant_id}: locked after too many wrong PINs");
                Outcome::Gone
            }
        }
    }

    /// Deliver every counted, unreported failure to the vault, one signed
    /// `report_failure` each, taking the vault's own count back.
    async fn flush_failures(&self, body: &TokenBody, client_addr: &str, now: i64) -> Flush {
        let grant_id = body.grant_id.as_str();
        loop {
            match self.record(grant_id) {
                Some(g) if g.unreported_failures > 0 => {}
                Some(_) => return Flush::Delivered,
                None => return Flush::Gone,
            }
            let what = RequestFor {
                action: ViewerAction::ReportFailure,
                grant_id: Some(grant_id),
                token_nonce: Some(&body.nonce),
                claim_code: None,
                since: None,
                client_addr: Some(client_addr),
            };
            let Some(request) = self.request(what, now) else {
                return Flush::Pending;
            };
            let reply = match self.link.redeem(request).await {
                Ok(reply) => reply,
                Err(e) => {
                    log::warn!("grant {grant_id}: a PIN failure is waiting for the vault: {e}");
                    return Flush::Pending;
                }
            };
            match reply.status {
                200 => {
                    let vault_failures = reply.u32_field("failures").unwrap_or(0);
                    let vault_locked = reply.str_field("state") == Some("locked");
                    let applied = self.update(|b| {
                        if let Some(g) = b.grants.get_mut(grant_id) {
                            g.unreported_failures = g.unreported_failures.saturating_sub(1);
                            g.lockout.adopt_vault_count(vault_failures);
                            if vault_locked || g.lockout.is_locked() {
                                g.state = LocalState::Locked;
                            }
                        }
                    });
                    if applied.is_err() {
                        return Flush::Pending;
                    }
                }
                410 => {
                    let _ = self.update(|b| {
                        if let Some(g) = b.grants.get_mut(grant_id) {
                            g.state = LocalState::Gone;
                            g.unreported_failures = 0;
                        }
                    });
                    return Flush::Gone;
                }
                status => {
                    log::warn!("grant {grant_id}: the vault refused a PIN failure report with {status}");
                    return Flush::Pending;
                }
            }
        }
    }

    /// `POST /s/reveal`: with a nonce from a page that followed a correct
    /// PIN, ask the vault for the payload. This is the only step that uses
    /// up an access.
    pub async fn reveal(&self, form: Form, client_addr: &str) -> Outcome {
        let now = self.now();
        let token = compact(&form.token);
        let Some(body) = self.open_token(&token, now) else {
            return Outcome::Gone;
        };
        let grant_id = body.grant_id.as_str();
        let nonce_ok = self.take_nonce(&form.nonce, grant_id, now);
        let lock = self.grant_lock(grant_id);
        let _one_attempt_at_a_time = lock.lock().await;
        let Some(record) = self.record(grant_id) else {
            return Outcome::Enroll { view: view(&body), token, error: None, status: 200 };
        };
        if record.state != LocalState::Active {
            return Outcome::Gone;
        }
        match record.lockout.gate(now) {
            Gate::Locked => return Outcome::Gone,
            Gate::Wait(secs) => return Outcome::Wait(secs),
            Gate::Open => {}
        }
        if !nonce_ok {
            return Outcome::Unlock {
                view: view(&body),
                token,
                error: Some("Enter your PIN again to reveal the secret.".into()),
                status: 403,
            };
        }
        if body.offline.is_some() {
            return self.reveal_offline(&body, now);
        }
        match self.flush_failures(&body, client_addr, now).await {
            Flush::Delivered => {}
            Flush::Gone => return Outcome::Gone,
            // Never reveal while a counted failure has not reached the vault.
            Flush::Pending => return Outcome::Unavailable,
        }
        let what = RequestFor {
            action: ViewerAction::Reveal,
            grant_id: Some(grant_id),
            token_nonce: Some(&body.nonce),
            claim_code: None,
            since: None,
            client_addr: Some(client_addr),
        };
        let Some(request) = self.request(what, now) else {
            return Outcome::Unavailable;
        };
        let mut reply = match self.link.redeem(request).await {
            Ok(reply) => reply,
            Err(e) => {
                log::warn!("grant {grant_id}: reveal did not reach the vault: {e}");
                return Outcome::Unavailable;
            }
        };
        match reply.status {
            200 => {}
            410 => {
                let _ = self.update(|b| {
                    if let Some(g) = b.grants.get_mut(grant_id) {
                        g.state = LocalState::Gone;
                    }
                });
                return Outcome::Gone;
            }
            // The item can no longer be read; the vault consumed nothing.
            409 => return Outcome::Gone,
            status => {
                log::warn!("grant {grant_id}: the vault refused the reveal with {status}");
                return Outcome::Unavailable;
            }
        }
        let uses = reply.u32_field("uses").unwrap_or(body.max_uses);
        let max_uses = reply.u32_field("max_uses").unwrap_or(body.max_uses);
        let exhausted = reply.str_field("state") == Some("exhausted") || uses >= max_uses;
        let Some(fields) = payload_fields(&mut reply) else {
            log::error!("grant {grant_id}: the vault's reveal carried no payload");
            return Outcome::Unavailable;
        };
        drop(reply);
        if exhausted {
            let _ = self.update(|b| {
                if let Some(g) = b.grants.get_mut(grant_id) {
                    g.state = LocalState::Gone;
                }
            });
        }
        log::info!("grant {grant_id}: revealed (use {uses} of {max_uses})");
        Outcome::Revealed { fields, uses_left: max_uses.saturating_sub(uses) }
    }

    /// An offline reveal: the use is counted and made durable first, and the
    /// payload is shown only once that write stands. A store that cannot be
    /// written shows nothing.
    fn reveal_offline(&self, body: &TokenBody, now: i64) -> Outcome {
        let grant_id = body.grant_id.as_str();
        let Some(payload) = body.offline.as_ref() else {
            return Outcome::Gone;
        };
        let counted = self.update(|b| {
            b.observe_clock(now);
            let g = b.grants.get_mut(grant_id)?;
            let limit = body.max_uses.min(g.offline?.max_uses);
            let o = g.offline.as_mut()?;
            if g.state != LocalState::Active || o.uses >= limit {
                return None;
            }
            o.uses += 1;
            let uses = o.uses;
            if uses >= limit {
                g.state = LocalState::Gone;
            }
            Some((uses, limit))
        });
        let (uses, limit) = match counted {
            Ok(Some(counted)) => counted,
            Ok(None) => return Outcome::Gone,
            Err(_) => return Outcome::Unavailable,
        };
        let fields = payload.fields.iter().map(|(name, value)| (name.clone(), Zeroizing::new(value.clone()))).collect();
        log::info!("grant {grant_id}: revealed offline (use {uses} of {limit}, counted by this viewer)");
        Outcome::Revealed { fields, uses_left: limit.saturating_sub(uses) }
    }

    /// Write the clock down while the vault cannot be reached, so offline
    /// expiry holds against a clock turned back later. A no-op unless this
    /// viewer accepts offline shares.
    pub fn note_clock(&self) -> Result<(), StoreError> {
        if !self.cfg.allow_offline {
            return Ok(());
        }
        let now = self.now();
        self.update(|b| b.observe_clock(now))
    }

    /// Pull this viewer's revocation list from the vault and apply it.
    /// Returns how many entries were new.
    pub async fn sync_revocations(&self) -> Result<usize, String> {
        let mut applied = 0;
        loop {
            let now = self.now();
            let since = self.store().body().revocation_cursor;
            let what = RequestFor {
                action: ViewerAction::Revocations,
                grant_id: None,
                token_nonce: None,
                claim_code: None,
                since: Some(since),
                client_addr: None,
            };
            let request = self.request(what, now).ok_or("could not sign the revocations request")?;
            let reply = self.link.revocations(request).await.map_err(|e| e.to_string())?;
            if reply.status != 200 {
                return Err(format!("the vault refused the revocations request with {}", reply.status));
            }
            let data = reply.data.as_ref().ok_or("the revocations reply has no data")?;
            let cursor = data.get("cursor").and_then(Value::as_u64).ok_or("the revocations reply has no cursor")?;
            let more = data.get("more").and_then(Value::as_bool).unwrap_or(false);
            let mut entries = Vec::new();
            for entry in data.get("revocations").and_then(Value::as_array).into_iter().flatten() {
                let (Some(id), Some(at)) =
                    (entry.get("grant_id").and_then(Value::as_str), entry.get("at").and_then(Value::as_i64))
                else {
                    continue;
                };
                if valid_grant_id(id) {
                    let locked = entry.get("reason").and_then(Value::as_str) == Some("locked");
                    entries.push((id.to_string(), at, locked));
                }
            }
            if cursor < since {
                return Err("the vault's revocation cursor went backwards".into());
            }
            applied += entries.len();
            self.update(|b| {
                for (id, at, locked) in &entries {
                    b.revoked.insert(id.clone(), *at);
                    if let Some(g) = b.grants.get_mut(id) {
                        g.state = if *locked { LocalState::Locked } else { LocalState::Gone };
                    }
                }
                b.revocation_cursor = cursor;
                b.last_revocation_sync = now;
                b.prune(now, MAX_TTL_SECS as i64, PRUNE_GRACE_SECS);
            })
            .map_err(|e| e.to_string())?;
            if !more || cursor == since {
                return Ok(applied);
            }
        }
    }
}

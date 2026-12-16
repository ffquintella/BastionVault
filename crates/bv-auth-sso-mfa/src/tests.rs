//! The second-factor steps on in-memory storage, with a stub TOTP engine and
//! an Ed25519 software authenticator.

use std::{
    any::Any,
    collections::BTreeMap,
    future::Future,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use bv_auth_audit::sso_users::{SsoLogin, SsoTotpBinding, SsoUserEdit, SsoUserRecord, SsoUserStore};
use ciborium::value::Value as Cbor;
use ed25519_dalek::Signer as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    config::MfaRpConfig,
    errors::RvError,
    flow::{self, Env, FlowResult, Step},
    kernel_api::engines::TotpMfa,
    logical::{Auth, Response},
    pending::{PENDING_PREFIX, PENDING_TTL_SECS},
    storage::{Storage, StorageEntry},
    MAX_FAILED_ATTEMPTS,
};

const RP_ID: &str = "vault.example.com";
const ORIGIN: &str = "https://vault.example.com";
const NOW: u64 = 1_800_000_000;
const GOOD: &str = "246810";

#[derive(Default)]
struct MemStorage {
    map: Mutex<BTreeMap<String, Vec<u8>>>,
}

#[async_trait::async_trait]
impl Storage for MemStorage {
    async fn list(&self, prefix: &str) -> Result<Vec<String>, RvError> {
        let map = self.map.lock().unwrap();
        let mut out: Vec<String> = Vec::new();
        for key in map.keys().filter(|k| k.starts_with(prefix)) {
            let rest = &key[prefix.len()..];
            let child = match rest.find('/') {
                Some(i) => rest[..=i].to_string(),
                None => rest.to_string(),
            };
            if !out.contains(&child) {
                out.push(child);
            }
        }
        Ok(out)
    }
    async fn get(&self, key: &str) -> Result<Option<StorageEntry>, RvError> {
        Ok(self.map.lock().unwrap().get(key).map(|v| StorageEntry { key: key.to_string(), value: v.clone() }))
    }
    async fn put(&self, entry: &StorageEntry) -> Result<(), RvError> {
        self.map.lock().unwrap().insert(entry.key.clone(), entry.value.clone());
        Ok(())
    }
    async fn delete(&self, key: &str) -> Result<(), RvError> {
        self.map.lock().unwrap().remove(key);
        Ok(())
    }
    async fn lock(&self, _lock_name: &str) -> Result<Box<dyn Any + Send>, RvError> {
        Ok(Box::new(true))
    }
}

/// Accepts exactly [`GOOD`]; any other code is wrong.
struct StubTotp;

#[maybe_async::maybe_async]
impl TotpMfa for StubTotp {
    fn normalize_mount(&self, mount: &str) -> String {
        format!("{}/", mount.trim().trim_end_matches('/'))
    }
    async fn verify_code(&self, mount: &str, key_name: &str, code: &str, _now: u64) -> Result<bool, RvError> {
        if mount != "totp/" || key_name != "alice-key" {
            return Err(RvError::ErrResponse("TOTP MFA misconfigured".into()));
        }
        Ok(code.trim() == GOOD)
    }
}

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

struct World {
    mount: Arc<MemStorage>,
    sys: Arc<MemStorage>,
    users: SsoUserStore,
    totp: bool,
}

impl World {
    fn new() -> Self {
        let sys = Arc::new(MemStorage::default());
        Self { mount: Arc::new(MemStorage::default()), users: SsoUserStore::from_storage(sys.clone()), sys, totp: true }
    }

    fn env(&self, now: u64) -> Env<'_> {
        let totp: Option<Arc<dyn TotpMfa>> = if self.totp { Some(Arc::new(StubTotp)) } else { None };
        Env { storage: self.mount.as_ref(), users: &self.users, totp, now }
    }

    /// Alice has logged in once (so she has a directory record).
    fn with_user(self) -> Self {
        block_on(self.users.record_login(&login())).unwrap();
        self
    }

    fn edit(self, edit: SsoUserEdit) -> Self {
        block_on(self.users.apply_edit("oidc/", "alice", &edit)).unwrap().unwrap();
        self
    }

    fn require(self) -> Self {
        self.edit(SsoUserEdit { mfa_required: Some(true), ..Default::default() })
    }

    fn bind_totp(self) -> Self {
        self.edit(SsoUserEdit {
            totp: Some(SsoTotpBinding { mount: "totp".into(), key: "alice-key".into() }),
            ..Default::default()
        })
    }

    fn with_rp(self) -> Self {
        block_on(MfaRpConfig::new(RP_ID, ORIGIN, "Test").unwrap().save(self.mount.as_ref())).unwrap();
        self
    }

    fn record(&self) -> SsoUserRecord {
        block_on(self.users.get("oidc/", "alice")).unwrap().unwrap()
    }

    /// Run the callback's last step; the `mfa_token` when one is owed.
    fn begin(&self, now: u64) -> Result<Option<serde_json::Map<String, Value>>, RvError> {
        block_on(flow::begin(&self.env(now), "oidc/", "alice", Some(login()), &prepared_auth()))
    }

    fn token(&self) -> String {
        let data = self.begin(NOW).unwrap().expect("MFA owed");
        data["mfa_token"].as_str().unwrap().to_string()
    }

    fn pending_count(&self) -> usize {
        self.mount.map.lock().unwrap().keys().filter(|k| k.starts_with(PENDING_PREFIX)).count()
    }
}

fn login() -> SsoLogin {
    SsoLogin::new("oidc/", "oidc", "alice", "staff", "sub-1", Some("alice@example.com")).unwrap()
}

fn prepared_auth() -> Auth {
    let mut auth = Auth::default();
    auth.display_name = "alice".into();
    auth.policies = vec!["default".into(), "ops".into()];
    auth.metadata.insert("role".into(), "staff".into());
    auth.metadata.insert("mount_path".into(), "oidc/".into());
    auth.metadata.insert("namespace_path".into(), "".into());
    auth.lease.ttl = Duration::from_secs(600);
    auth.lease.max_ttl = Duration::from_secs(3600);
    auth.period = Duration::from_secs(120);
    auth
}

fn completed(result: FlowResult) -> Box<flow::Completed> {
    match result {
        Ok(Step::Completed(c)) => c,
        Ok(Step::Data(d)) => panic!("expected a completed login, got data {d:?}"),
        Err(e) => panic!("expected a completed login, got {}", e.error),
    }
}

fn data(result: FlowResult) -> serde_json::Map<String, Value> {
    match result {
        Ok(Step::Data(d)) => d,
        Ok(Step::Completed(_)) => panic!("expected data, got a completed login"),
        Err(e) => panic!("expected data, got {}", e.error),
    }
}

fn error(result: FlowResult) -> String {
    match result {
        Err(e) => e.error.to_string(),
        Ok(_) => panic!("expected the step to be refused"),
    }
}

// ── software authenticator ─────────────────────────────────────────────

struct SoftKey {
    sk: ed25519_dalek::SigningKey,
    cred_id: Vec<u8>,
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

impl SoftKey {
    fn new(seed: u8) -> Self {
        Self { sk: ed25519_dalek::SigningKey::from_bytes(&[seed; 32]), cred_id: vec![seed; 16] }
    }

    fn cose(&self) -> Vec<u8> {
        let key = Cbor::Map(vec![
            (Cbor::Integer(1.into()), Cbor::Integer(1.into())),
            (Cbor::Integer(3.into()), Cbor::Integer((-8).into())),
            (Cbor::Integer((-1).into()), Cbor::Integer(6.into())),
            (Cbor::Integer((-2).into()), Cbor::Bytes(self.sk.verifying_key().to_bytes().to_vec())),
        ]);
        let mut out = Vec::new();
        ciborium::ser::into_writer(&key, &mut out).unwrap();
        out
    }

    fn credential(&self, sign_count: u32) -> bv_auth_audit::sso_users::SsoFido2Credential {
        bv_auth_audit::sso_users::SsoFido2Credential {
            id: b64(&self.cred_id),
            label: "soft".into(),
            created: "2026-12-01T00:00:00+00:00".into(),
            last_used: String::new(),
            passkey: json!({
                "v": 1, "cred_id": b64(&self.cred_id), "cose_pub_key": b64(&self.cose()),
                "sign_count": sign_count, "user_handle": "", "transports": [], "created_at": 1
            }),
        }
    }

    fn assertion(&self, challenge: &str, sign_count: u32) -> String {
        let cdj =
            serde_json::to_vec(&json!({"type": "webauthn.get", "challenge": challenge, "origin": ORIGIN})).unwrap();
        let mut ad = Sha256::digest(RP_ID.as_bytes()).to_vec();
        ad.push(0x01);
        ad.extend_from_slice(&sign_count.to_be_bytes());
        let mut signed = ad.clone();
        signed.extend_from_slice(&Sha256::digest(&cdj));
        let sig = self.sk.sign(&signed);
        json!({
            "id": b64(&self.cred_id), "rawId": b64(&self.cred_id), "type": "public-key",
            "response": {"clientDataJSON": b64(&cdj), "authenticatorData": b64(&ad), "signature": b64(&sig.to_bytes())}
        })
        .to_string()
    }

    fn attestation(&self, challenge: &str) -> String {
        self.attestation_with("none", Cbor::Map(vec![]), challenge)
    }

    /// An attestation in format `fmt` with statement `stmt`.
    fn attestation_with(&self, fmt: &str, stmt: Cbor, challenge: &str) -> String {
        let cdj =
            serde_json::to_vec(&json!({"type": "webauthn.create", "challenge": challenge, "origin": ORIGIN})).unwrap();
        let mut ad = Sha256::digest(RP_ID.as_bytes()).to_vec();
        ad.push(0x41);
        ad.extend_from_slice(&0u32.to_be_bytes());
        ad.extend_from_slice(&[0u8; 16]);
        ad.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
        ad.extend_from_slice(&self.cred_id);
        ad.extend_from_slice(&self.cose());
        let att = Cbor::Map(vec![
            (Cbor::Text("fmt".into()), Cbor::Text(fmt.into())),
            (Cbor::Text("attStmt".into()), stmt),
            (Cbor::Text("authData".into()), Cbor::Bytes(ad)),
        ]);
        let mut att_bytes = Vec::new();
        ciborium::ser::into_writer(&att, &mut att_bytes).unwrap();
        json!({
            "id": b64(&self.cred_id), "rawId": b64(&self.cred_id), "type": "public-key",
            "response": {"clientDataJSON": b64(&cdj), "attestationObject": b64(&att_bytes)}
        })
        .to_string()
    }
}

fn challenge_of(d: &serde_json::Map<String, Value>) -> String {
    d["publicKey"]["challenge"].as_str().expect("challenge").to_string()
}

/// Put `key` on Alice's record as her only security key.
fn enroll_directly(w: &World, key: &SoftKey, sign_count: u32) {
    assert!(block_on(w.users.enroll_first_fido2_credential("oidc/", "alice", key.credential(sign_count))).unwrap());
}

// ── not required: unchanged behaviour ─────────────────────────────────

#[test]
fn without_a_requirement_the_token_is_issued_as_before() {
    let w = World::new();
    assert!(w.begin(NOW).unwrap().is_none(), "no record at all");
    let w = w.with_user().bind_totp();
    assert!(w.begin(NOW).unwrap().is_none(), "a bound key alone does not require MFA");
    assert_eq!(w.pending_count(), 0);
}

#[test]
fn a_version_2_record_issues_the_token_as_before() {
    let w = World::new();
    let v2 = json!({"version": 2, "username": "alice", "mount": "oidc/", "policies": ["ops"], "login_count": 3});
    let key = block_on(w.sys.list("")).unwrap();
    assert!(key.is_empty());
    // Written the way a T571 build wrote it, under the directory's own key.
    block_on(w.users.record_login(&login())).unwrap();
    let stored_key = w.sys.map.lock().unwrap().keys().next().unwrap().clone();
    w.sys.map.lock().unwrap().insert(stored_key, serde_json::to_vec(&v2).unwrap());
    assert!(w.begin(NOW).unwrap().is_none());
}

#[test]
fn an_unreadable_record_refuses_the_login() {
    let w = World::new().with_user();
    let stored_key = w.sys.map.lock().unwrap().keys().next().unwrap().clone();
    w.sys.map.lock().unwrap().insert(stored_key, b"{garbage".to_vec());
    let err = w.begin(NOW).unwrap_err().to_string();
    assert!(err.contains("no token is issued"), "{err}");
    assert_eq!(w.pending_count(), 0);
}

// ── TOTP ───────────────────────────────────────────────────────────────

#[test]
fn a_good_totp_code_releases_the_prepared_auth_exactly() {
    let w = World::new().with_user().require().bind_totp();
    let d = w.begin(NOW).unwrap().unwrap();
    assert_eq!(d["mfa_required"], json!(true));
    assert_eq!(d["factors"], json!(["totp"]));
    assert_eq!(d["needs_enrollment"], json!(false));
    assert_eq!(d["expires_in"], json!(PENDING_TTL_SECS));
    let token = d["mfa_token"].as_str().unwrap();
    assert!(token.starts_with("bvmfa_") && token.len() == 6 + 64, "{token}");

    let done = completed(block_on(flow::verify_totp(&w.env(NOW + 5), token, GOOD)));
    let want = prepared_auth();
    assert_eq!(done.auth.policies, want.policies);
    assert_eq!(done.auth.metadata, want.metadata);
    assert_eq!(done.auth.display_name, "alice");
    assert_eq!(done.auth.lease.ttl, want.lease.ttl);
    assert_eq!(done.auth.lease.max_ttl, want.lease.max_ttl, "max_ttl survives the round trip");
    assert_eq!(done.auth.period, want.period);
    assert_eq!(done.login, Some(login()));
    assert_eq!(w.pending_count(), 0, "single use");
    let again = error(block_on(flow::verify_totp(&w.env(NOW + 6), token, GOOD)));
    assert!(again.contains("unknown or expired"), "{again}");
}

#[test]
fn a_wrong_totp_code_is_counted_and_the_last_one_ends_the_login() {
    let w = World::new().with_user().require().bind_totp();
    let token = w.token();
    for attempt in 1..MAX_FAILED_ATTEMPTS {
        let e = error(block_on(flow::verify_totp(&w.env(NOW), &token, "000000")));
        assert!(e.contains("invalid TOTP code"), "attempt {attempt}: {e}");
        assert_eq!(w.pending_count(), 1);
    }
    let last = error(block_on(flow::verify_totp(&w.env(NOW), &token, "000000")));
    assert!(last.contains("too many failed attempts"), "{last}");
    assert_eq!(w.pending_count(), 0);
    // Even the right code is useless now.
    assert!(error(block_on(flow::verify_totp(&w.env(NOW), &token, GOOD))).contains("unknown or expired"));
}

#[test]
fn a_used_totp_code_cannot_release_a_second_login() {
    let w = World::new().with_user().require().bind_totp();
    let first = w.token();
    completed(block_on(flow::verify_totp(&w.env(NOW), &first, GOOD)));
    let second = w.token();
    let e = error(block_on(flow::verify_totp(&w.env(NOW + 10), &second, GOOD)));
    assert!(e.contains("already used"), "{e}");
    assert_eq!(w.pending_count(), 1, "a replay is a counted failure, not the end of the login");
}

#[test]
fn an_expired_pending_login_is_refused_and_deleted() {
    let w = World::new().with_user().require().bind_totp();
    let token = w.token();
    let e = error(block_on(flow::verify_totp(&w.env(NOW + PENDING_TTL_SECS), &token, GOOD)));
    assert!(e.contains("expired"), "{e}");
    assert_eq!(w.pending_count(), 0);
}

#[test]
fn malformed_and_unknown_tokens_are_refused() {
    let w = World::new().with_user().require().bind_totp();
    let _ = w.token();
    for t in ["", "bvmfa_", "hvs.abc", &format!("bvmfa_{}", "0".repeat(64)), &format!("bvmfa_{}", "G".repeat(64))] {
        assert!(error(block_on(flow::verify_totp(&w.env(NOW), t, GOOD))).contains("unknown or expired"), "{t:?}");
    }
}

#[test]
fn the_mfa_token_is_stored_only_as_a_hash() {
    let w = World::new().with_user().require().bind_totp();
    let token = w.token();
    let digits = token.trim_start_matches("bvmfa_");
    for (k, v) in w.mount.map.lock().unwrap().iter().chain(w.sys.map.lock().unwrap().iter()) {
        assert!(!k.contains(digits), "raw id in a key: {k}");
        assert!(!String::from_utf8_lossy(v).contains(digits), "raw id in the value under {k}");
    }
}

#[test]
fn a_bound_key_without_the_totp_engine_refuses_instead_of_skipping() {
    let mut w = World::new().with_user().require().bind_totp();
    w.totp = false;
    let e = w.begin(NOW).unwrap_err().to_string();
    assert!(e.contains("TOTP engine is not loaded") && e.contains("no token is issued"), "{e}");
    assert_eq!(w.pending_count(), 0);
}

#[test]
fn a_totp_misconfiguration_refuses_without_counting() {
    let w = World::new().with_user().require().edit(SsoUserEdit {
        totp: Some(SsoTotpBinding { mount: "other".into(), key: "alice-key".into() }),
        ..Default::default()
    });
    let token = w.token();
    for _ in 0..MAX_FAILED_ATTEMPTS + 1 {
        assert!(error(block_on(flow::verify_totp(&w.env(NOW), &token, GOOD))).contains("misconfigured"));
    }
    assert_eq!(w.pending_count(), 1);
}

// ── FIDO2 ──────────────────────────────────────────────────────────────

/// Regression: an enrolled security key made no difference while the admin
/// `mfa_required` switch was off, so an SSO user with a YubiKey got a token
/// from the callback without ever being asked for it.
#[test]
fn an_enrolled_security_key_is_required_even_when_the_admin_switch_is_off() {
    let w = World::new().with_user().require().with_rp();
    enroll_directly(&w, &SoftKey::new(7), 3);
    let w = w.edit(SsoUserEdit { mfa_required: Some(false), ..Default::default() });
    assert!(!w.record().mfa_required && !w.record().fido2_credentials.is_empty());
    let d = w.begin(NOW).unwrap().expect("a token must not be issued without the key");
    assert_eq!(d["mfa_required"], json!(true));
    assert_eq!(d["factors"], json!(["fido2"]));
    assert_eq!(w.pending_count(), 1);
}

#[test]
fn an_enrolled_security_key_without_a_relying_party_refuses_instead_of_skipping() {
    let w = World::new().with_user().require().with_rp();
    enroll_directly(&w, &SoftKey::new(7), 3);
    let w = w.edit(SsoUserEdit { mfa_required: Some(false), ..Default::default() });
    w.mount.map.lock().unwrap().remove(crate::config::MFA_CONFIG_KEY);
    assert!(w.begin(NOW).is_err(), "no token without a verifiable key");
}

#[test]
fn a_valid_assertion_releases_the_login_and_stores_the_counter() {
    let w = World::new().with_user().require().with_rp();
    let key = SoftKey::new(7);
    enroll_directly(&w, &key, 3);
    let d = w.begin(NOW).unwrap().unwrap();
    assert_eq!(d["factors"], json!(["fido2"]));
    let token = d["mfa_token"].as_str().unwrap().to_string();

    let challenge = data(block_on(flow::fido2_begin(&w.env(NOW), &token)));
    assert_eq!(challenge["rp_origin"], json!(ORIGIN));
    let assertion = key.assertion(&challenge_of(&challenge), 4);
    let done = completed(block_on(flow::fido2_complete(&w.env(NOW), &token, &assertion)));
    assert_eq!(done.auth.policies, prepared_auth().policies);
    let stored = &w.record().fido2_credentials[0];
    assert_eq!(stored.passkey["sign_count"], json!(4));
    assert!(!stored.last_used.is_empty());
    assert_eq!(w.pending_count(), 0);
}

#[test]
fn a_bad_assertion_is_counted_and_the_challenge_is_single_use() {
    let w = World::new().with_user().require().with_rp();
    let key = SoftKey::new(7);
    enroll_directly(&w, &key, 0);
    let token = w.token();
    let challenge = challenge_of(&data(block_on(flow::fido2_begin(&w.env(NOW), &token))));
    let impostor = SoftKey { sk: ed25519_dalek::SigningKey::from_bytes(&[9; 32]), cred_id: key.cred_id.clone() };
    let e = error(block_on(flow::fido2_complete(&w.env(NOW), &token, &impostor.assertion(&challenge, 1))));
    assert!(e.contains("verification failed"), "{e}");
    // The challenge is gone: the genuine key cannot reuse it.
    let e = error(block_on(flow::fido2_complete(&w.env(NOW), &token, &key.assertion(&challenge, 1))));
    assert!(e.contains("no security-key challenge"), "{e}");
    // A fresh challenge works.
    let fresh = challenge_of(&data(block_on(flow::fido2_begin(&w.env(NOW), &token))));
    completed(block_on(flow::fido2_complete(&w.env(NOW), &token, &key.assertion(&fresh, 1))));
}

#[test]
fn a_counter_regression_ends_the_pending_login() {
    let w = World::new().with_user().require().with_rp();
    let key = SoftKey::new(7);
    enroll_directly(&w, &key, 10);
    let token = w.token();
    let challenge = challenge_of(&data(block_on(flow::fido2_begin(&w.env(NOW), &token))));
    let e = error(block_on(flow::fido2_complete(&w.env(NOW), &token, &key.assertion(&challenge, 5))));
    assert!(e.contains("may be cloned"), "{e}");
    assert_eq!(w.pending_count(), 0);
    assert_eq!(w.record().fido2_credentials[0].passkey["sign_count"], json!(10), "counter never goes back");
}

#[test]
fn enrolled_keys_without_a_relying_party_refuse_the_login() {
    let w = World::new().with_user().require();
    enroll_directly(&w, &SoftKey::new(7), 0);
    let e = w.begin(NOW).unwrap_err().to_string();
    assert!(e.contains("no FIDO2 relying party"), "{e}");
}

// ── enrollment ─────────────────────────────────────────────────────────

#[test]
fn a_user_without_a_factor_must_enroll_a_key_and_then_still_sign_with_it() {
    let w = World::new().with_user().require().with_rp();
    let d = w.begin(NOW).unwrap().unwrap();
    assert_eq!(d["needs_enrollment"], json!(true));
    assert_eq!(d["factors"], json!([]));
    let token = d["mfa_token"].as_str().unwrap().to_string();

    // Nothing to sign with yet, and TOTP is not an option.
    assert!(error(block_on(flow::fido2_begin(&w.env(NOW), &token))).contains("enroll one first"));
    assert!(error(block_on(flow::verify_totp(&w.env(NOW), &token, GOOD))).contains("no TOTP key"));

    let key = SoftKey::new(5);
    let reg = data(block_on(flow::register_begin(&w.env(NOW), &token)));
    assert_eq!(reg["publicKey"]["rp"]["id"], json!(RP_ID));
    let att = key.attestation(&challenge_of(&reg));
    let enrolled = data(block_on(flow::register_complete(&w.env(NOW), &token, &att, " My key ")));
    assert_eq!(enrolled["registered"], json!(true));
    assert_eq!(enrolled["factors"], json!(["fido2"]));
    assert_eq!(w.record().fido2_credentials[0].label, "My key");
    assert_eq!(w.pending_count(), 1, "enrolling issues no token");

    // A second enrollment is closed now that a key exists.
    let e = error(block_on(flow::register_begin(&w.env(NOW), &token)));
    assert!(e.contains("only open to a user"), "{e}");

    let challenge = challenge_of(&data(block_on(flow::fido2_begin(&w.env(NOW), &token))));
    let done = completed(block_on(flow::fido2_complete(&w.env(NOW), &token, &key.assertion(&challenge, 1))));
    assert!(done.enrolled);
}

#[test]
fn an_admin_can_register_a_key_for_a_user_who_is_not_owed_enrollment() {
    // MFA is not required and a TOTP key is bound: the login-time path is closed.
    let w = World::new().with_user().bind_totp().with_rp();
    let key = SoftKey::new(6);
    let reg = data(block_on(flow::admin_register_begin(&w.env(NOW), "oidc/", "alice")));
    assert_eq!(reg["publicKey"]["rp"]["id"], json!(RP_ID));
    let att = key.attestation(&challenge_of(&reg));
    let done = data(block_on(flow::admin_register_complete(&w.env(NOW), "oidc/", "alice", &att, " Desk key ")));
    assert_eq!(done["registered"], json!(true));
    assert_eq!(w.record().fido2_credentials.len(), 1);
    assert_eq!(w.record().fido2_credentials[0].label, "Desk key");

    // The challenge is single use.
    let e = error(block_on(flow::admin_register_complete(&w.env(NOW), "oidc/", "alice", &att, "")));
    assert!(e.contains("no enrollment is in progress"), "{e}");

    // The same authenticator cannot be added twice.
    let reg = data(block_on(flow::admin_register_begin(&w.env(NOW), "oidc/", "alice")));
    let att = key.attestation(&challenge_of(&reg));
    let e = error(block_on(flow::admin_register_complete(&w.env(NOW), "oidc/", "alice", &att, "")));
    assert!(e.contains("already registered"), "{e}");
    assert_eq!(w.record().fido2_credentials.len(), 1);
}

#[test]
fn a_yubikey_style_packed_attestation_is_accepted() {
    // YubiKeys answer with `packed` and a statement (alg, sig, x5c) rather
    // than `none`; the relying party must take the credential regardless.
    let w = World::new().with_user().with_rp();
    let key = SoftKey::new(8);
    let reg = data(block_on(flow::admin_register_begin(&w.env(NOW), "oidc/", "alice")));
    let stmt = Cbor::Map(vec![
        (Cbor::Text("alg".into()), Cbor::Integer((-7).into())),
        (Cbor::Text("sig".into()), Cbor::Bytes(vec![0x30; 70])),
        (Cbor::Text("x5c".into()), Cbor::Array(vec![Cbor::Bytes(vec![0x30; 300])])),
    ]);
    let att = key.attestation_with("packed", stmt, &challenge_of(&reg));
    let done = data(block_on(flow::admin_register_complete(&w.env(NOW), "oidc/", "alice", &att, "YubiKey 5")));
    assert_eq!(done["registered"], json!(true));
    assert_eq!(w.record().fido2_credentials[0].label, "YubiKey 5");
}

#[test]
fn admin_enrollment_needs_an_existing_user_a_relying_party_and_a_fresh_challenge() {
    let w = World::new().with_rp();
    assert!(error(block_on(flow::admin_register_begin(&w.env(NOW), "oidc/", "alice"))).contains("no such SSO user"));

    let w = World::new().with_user();
    assert!(error(block_on(flow::admin_register_begin(&w.env(NOW), "oidc/", "alice"))).contains("relying party"));

    let w = World::new().with_user().with_rp();
    let key = SoftKey::new(7);
    let reg = data(block_on(flow::admin_register_begin(&w.env(NOW), "oidc/", "alice")));
    let att = key.attestation(&challenge_of(&reg));
    let later = NOW + PENDING_TTL_SECS + 1;
    let e = error(block_on(flow::admin_register_complete(&w.env(later), "oidc/", "alice", &att, "")));
    assert!(e.contains("expired"), "{e}");
    assert!(w.record().fido2_credentials.is_empty());
}

#[test]
fn enrollment_without_a_relying_party_refuses_the_login() {
    let w = World::new().with_user().require();
    let e = w.begin(NOW).unwrap_err().to_string();
    assert!(e.contains("no FIDO2 relying party") && e.contains("no token is issued"), "{e}");
    assert_eq!(w.pending_count(), 0);
}

#[test]
fn enrollment_is_closed_to_a_user_with_a_bound_totp_key() {
    let w = World::new().with_user().require().bind_totp().with_rp();
    let token = w.token();
    let e = error(block_on(flow::register_begin(&w.env(NOW), &token)));
    assert!(e.contains("only open to a user"), "{e}");
}

#[test]
fn an_admin_binding_totp_mid_login_closes_enrollment() {
    let w = World::new().with_user().require().with_rp();
    let token = w.token();
    let reg = data(block_on(flow::register_begin(&w.env(NOW), &token)));
    let w = w.bind_totp();
    let att = SoftKey::new(5).attestation(&challenge_of(&reg));
    let e = error(block_on(flow::register_complete(&w.env(NOW), &token, &att, "")));
    assert!(e.contains("only open to a user"), "{e}");
    assert!(w.record().fido2_credentials.is_empty());
}

#[test]
fn the_pending_reply_is_recognised_and_a_token_reply_is_not() {
    let w = World::new().with_user().require().bind_totp();
    let d = w.begin(NOW).unwrap().unwrap();
    assert!(crate::is_mfa_pending(&Response::data_response(Some(d))));
    assert!(!crate::is_mfa_pending(&Response { auth: Some(prepared_auth()), ..Default::default() }));
    assert!(!crate::is_mfa_pending(&Response::default()));
}

#[test]
fn the_relying_party_config_is_validated() {
    assert!(MfaRpConfig::new("example.com", "https://evil.org", "").is_err());
    assert!(MfaRpConfig::new("", ORIGIN, "").is_err());
    let cfg = MfaRpConfig::new(RP_ID, "https://vault.example.com/", "").unwrap();
    assert_eq!((cfg.rp_origin.as_str(), cfg.rp_name.as_str()), (ORIGIN, "BastionVault"));
}

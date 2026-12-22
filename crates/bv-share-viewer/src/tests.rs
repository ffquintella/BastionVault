//! The viewer against a simulated vault: the uniform 410, the headers, the
//! POST-only reveal, PIN enrollment, lockout across restarts and rollback,
//! failure delivery, revocations, and the mTLS link to the vault.
//! `engine_tests` runs the main flows against the real engine.

use std::{
    collections::HashMap,
    convert::Infallible,
    future::Future,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::{
        atomic::{AtomicI64, AtomicU64, Ordering},
        Arc, Mutex,
    },
};

use base64::{engine::general_purpose::STANDARD, Engine};
use bv_crypto::{MlDsa65Keypair, MlDsa65Provider};
use bv_engine_third_party::{
    keys::signer_fingerprint,
    model::{GrantKind, ItemRef, ItemType},
    token::{self, OfflinePayload, TokenBody, TOKEN_FORMAT_V1, TOKEN_FORMAT_V2},
    viewer_request::{self, ViewerAction},
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    body::Incoming,
    header::{self, HeaderMap, HeaderValue},
    server::conn::http1,
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use rustls::{
    crypto::{aws_lc_rs, SupportedKxGroup},
    pki_types::ServerName,
    server::WebPkiClientVerifier,
    ClientConfig, RootCertStore, ServerConfig,
};
use serde_json::{json, Map, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

use crate::{
    app::{App, AppConfig, Form, Outcome, CLAIM_CODE_REFUSAL, NONCE_TTL_SECS},
    html,
    http::{self, Server, MAX_FORM_BYTES, POSTS_PER_MINUTE},
    keystore::{self, OperatorKey, ViewerKeys},
    pin,
    store::{LocalState, OfflineUses, Store, StoreBody, StoreError, STORE_FILE},
    tls,
    vault::{HttpsVaultLink, LinkError, VaultAddr, VaultLink, VaultReply},
};

pub(crate) const NOW: i64 = 1_900_000_000;
pub(crate) const VIEWER: &str = "acme-viewer";
pub(crate) const SECRET: &str = "s3cr3t-db-password";
pub(crate) const PIN: &str = "48291637";
pub(crate) const CLIENT: &str = "203.0.113.9";
const AGAIN: &str = "Enter your PIN again to reveal the secret.";

use ViewerAction::{Activate, ReportFailure, Reveal, Revocations};

// ── Shared helpers (also used by engine_tests) ────────────────────────

pub(crate) fn operator_key() -> OperatorKey {
    OperatorKey::new(Zeroizing::new(b"a test operator key, long enough to be accepted".to_vec())).unwrap()
}

pub(crate) fn open_store(dir: &Path, keys: &ViewerKeys) -> Store {
    match Store::open(dir, keys.store_mac_key(), VIEWER, 1) {
        Ok(store) => store,
        Err(StoreError::Missing) => Store::create(dir, keys.store_mac_key(), VIEWER, 1, NOW).unwrap(),
        Err(e) => panic!("store: {e}"),
    }
}

/// The store as it is on disk now, and its generation.
pub(crate) fn on_disk(dir: &Path) -> (StoreBody, u64) {
    let (keys, _) = keystore::load_or_create(dir, &operator_key(), NOW).unwrap();
    let store = Store::open(dir, keys.store_mac_key(), VIEWER, 1).unwrap();
    (store.body().clone(), store.generation())
}

pub(crate) fn token_form(token: &str) -> Form {
    Form { token: Zeroizing::new(token.to_string()), ..Form::default() }
}

pub(crate) fn enroll_form(token: &str, pin: &str, confirm: &str, claim_code: Option<&str>) -> Form {
    Form {
        pin: Zeroizing::new(pin.to_string()),
        pin_confirm: Some(Zeroizing::new(confirm.to_string())),
        claim_code: claim_code.map(|c| Zeroizing::new(c.to_string())),
        ..token_form(token)
    }
}

pub(crate) fn pin_form(token: &str, pin: &str) -> Form {
    Form { pin: Zeroizing::new(pin.to_string()), ..token_form(token) }
}

pub(crate) fn reveal_form(token: &str, nonce: &str) -> Form {
    Form { nonce: Zeroizing::new(nonce.to_string()), ..token_form(token) }
}

/// An outcome as one comparable line.
pub(crate) fn label(o: &Outcome) -> String {
    match o {
        Outcome::Gone => "gone".into(),
        Outcome::Enroll { status, error, .. } => format!("enroll {status} {}", error.as_deref().unwrap_or("")),
        Outcome::Unlock { status, error, .. } => format!("unlock {status} {}", error.as_deref().unwrap_or("")),
        Outcome::Wait(secs) => format!("wait {secs}"),
        Outcome::RevealReady { .. } => "ready".into(),
        Outcome::Revealed { uses_left, .. } => format!("revealed {uses_left}"),
        Outcome::Unavailable => "unavailable".into(),
    }
}

pub(crate) fn nonce(o: Outcome) -> Zeroizing<String> {
    match o {
        Outcome::RevealReady { nonce, .. } => nonce,
        other => panic!("expected the reveal page, got {}", label(&other)),
    }
}

pub(crate) fn revealed_secret(o: Outcome) -> (String, u32) {
    match o {
        Outcome::Revealed { fields, uses_left } => {
            assert_eq!(fields.len(), 1);
            assert_eq!(fields[0].0, "password");
            (fields[0].1.to_string(), uses_left)
        }
        other => panic!("expected the secret, got {}", label(&other)),
    }
}

/// A valid-format PIN that is not [`PIN`].
pub(crate) fn wrong(i: u32) -> String {
    format!("{:08}", 13_579_000 + i)
}

// ── A simulated vault ─────────────────────────────────────────────────

#[derive(Default)]
struct FakeGrant {
    max_uses: u32,
    uses: u32,
    failures: u32,
    activated: bool,
    ended: bool,
    locked: bool,
    claim_code: Option<String>,
}

#[derive(Default)]
struct FakeVault {
    grants: HashMap<String, FakeGrant>,
    calls: Vec<ViewerAction>,
    offline: bool,
    /// Answer every `redeem` with this instead.
    forced: Option<(u16, &'static str)>,
    revocations: Vec<(u64, String, &'static str)>,
}

fn gone_reply() -> VaultReply {
    VaultReply::refused(410, Some("this share is not available".into()))
}

fn state(g: &FakeGrant, state: &str) -> Map<String, Value> {
    Map::from_iter([
        ("state".to_string(), json!(state)),
        ("uses".to_string(), json!(g.uses)),
        ("max_uses".to_string(), json!(g.max_uses)),
        ("failures".to_string(), json!(g.failures)),
        ("failures_left".to_string(), json!(10u32.saturating_sub(g.failures))),
    ])
}

struct FakeLink {
    vault: Arc<Mutex<FakeVault>>,
    viewer_dsa_public_key: Vec<u8>,
}

impl FakeLink {
    fn answer(&self, body: &[u8], endpoint: &str) -> Result<VaultReply, LinkError> {
        let envelope: Value = serde_json::from_slice(body).expect("the viewer sends JSON");
        let bytes = viewer_request::decode_b64(envelope["request"].as_str().unwrap()).unwrap();
        let signature = viewer_request::decode_b64(envelope["signature"].as_str().unwrap()).unwrap();
        viewer_request::verify(&bytes, &signature, &self.viewer_dsa_public_key)
            .expect("every request carries the viewer's signature");
        let req = viewer_request::parse_unverified(&bytes).unwrap();
        let mut vault = self.vault.lock().unwrap();
        if vault.offline {
            return Err(LinkError("vault unreachable".into()));
        }
        vault.calls.push(req.action);
        if endpoint == "revocations" {
            assert_eq!(req.action, Revocations);
            let since = req.since.unwrap_or(0);
            let newer: Vec<_> = vault.revocations.iter().filter(|(seq, ..)| *seq > since).collect();
            let cursor = newer.iter().map(|(seq, ..)| *seq).max().unwrap_or(since);
            let list: Vec<Value> = newer
                .iter()
                .map(|(seq, id, reason)| json!({ "seq": seq, "grant_id": id, "reason": reason, "at": NOW }))
                .collect();
            return Ok(VaultReply::ok(Map::from_iter([
                ("revocations".to_string(), Value::Array(list)),
                ("cursor".to_string(), json!(cursor)),
                ("more".to_string(), json!(false)),
            ])));
        }
        if let Some((status, text)) = vault.forced {
            return Ok(VaultReply::refused(status, Some(text.into())));
        }
        let id = req.grant_id.clone().unwrap_or_default();
        let Some(g) = vault.grants.get_mut(&id) else {
            return Ok(gone_reply());
        };
        if g.ended {
            return Ok(gone_reply());
        }
        match req.action {
            Activate => {
                if g.activated {
                    return Ok(gone_reply());
                }
                if let Some(code) = &g.claim_code {
                    if req.claim_code.as_deref() != Some(code.as_str()) {
                        g.failures += 1;
                        if g.failures >= 10 {
                            (g.ended, g.locked) = (true, true);
                            return Ok(gone_reply());
                        }
                        let text = format!("the claim code does not match; {} attempts left", 10 - g.failures);
                        return Ok(VaultReply::refused(403, Some(text)));
                    }
                }
                g.activated = true;
                Ok(VaultReply::ok(state(g, "activated")))
            }
            ReportFailure => {
                if !g.activated {
                    return Ok(gone_reply());
                }
                g.failures += 1;
                if g.failures >= 10 {
                    (g.ended, g.locked) = (true, true);
                }
                Ok(VaultReply::ok(state(g, if g.locked { "locked" } else { "active" })))
            }
            Reveal => {
                if !g.activated || g.uses >= g.max_uses {
                    return Ok(gone_reply());
                }
                g.uses += 1;
                let exhausted = g.uses >= g.max_uses;
                g.ended = exhausted;
                let mut out = state(g, if exhausted { "exhausted" } else { "active" });
                out.insert("payload".into(), json!({ "password": SECRET }));
                Ok(VaultReply::ok(out))
            }
            Revocations => Ok(VaultReply::refused(400, None)),
        }
    }
}

impl VaultLink for FakeLink {
    fn redeem(&self, body: Zeroizing<Vec<u8>>) -> impl Future<Output = Result<VaultReply, LinkError>> + Send {
        std::future::ready(self.answer(&body, "redeem"))
    }

    fn revocations(&self, body: Zeroizing<Vec<u8>>) -> impl Future<Output = Result<VaultReply, LinkError>> + Send {
        std::future::ready(self.answer(&body, "revocations"))
    }
}

// ── Fixture ──────────────────────────────────────────────────────────

struct Fx {
    dir: tempfile::TempDir,
    vault: Arc<Mutex<FakeVault>>,
    signer: MlDsa65Keypair,
    kem_public_key: Vec<u8>,
    clock: Arc<AtomicI64>,
    app: Arc<App<FakeLink>>,
    next_id: AtomicU64,
    allow_offline: bool,
}

fn start(
    dir: &Path,
    vault: &Arc<Mutex<FakeVault>>,
    signer: &MlDsa65Keypair,
    clock: &Arc<AtomicI64>,
    allow_offline: bool,
) -> (Arc<App<FakeLink>>, Vec<u8>) {
    let (keys, _) = keystore::load_or_create(dir, &operator_key(), NOW).unwrap();
    let store = open_store(dir, &keys);
    let kem_public_key = STANDARD.decode(keys.kem_public_b64()).unwrap();
    let link =
        FakeLink { vault: vault.clone(), viewer_dsa_public_key: STANDARD.decode(keys.dsa_public_b64()).unwrap() };
    let cfg = AppConfig {
        viewer_id: VIEWER.into(),
        viewer_epoch: 1,
        vault_dsa_public_key: signer.public_key().to_vec(),
        audience: signer_fingerprint(signer.public_key()),
        reveal_hide_secs: 60,
        allow_offline,
    };
    let c = clock.clone();
    (Arc::new(App::new(cfg, keys, store, link, Arc::new(move || c.load(Ordering::SeqCst)))), kem_public_key)
}

impl Fx {
    fn new() -> Self {
        Self::with(false)
    }

    /// A viewer started with `--allow-offline`.
    fn offline() -> Self {
        Self::with(true)
    }

    fn with(allow_offline: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(Mutex::new(FakeVault::default()));
        let signer = MlDsa65Provider.generate_keypair().unwrap();
        let clock = Arc::new(AtomicI64::new(NOW));
        let (app, kem_public_key) = start(dir.path(), &vault, &signer, &clock, allow_offline);
        Fx { dir, vault, signer, kem_public_key, clock, app, next_id: AtomicU64::new(1), allow_offline }
    }

    /// Stop the viewer and start it again on the same data directory.
    fn restart(&mut self) {
        self.app = start(self.dir.path(), &self.vault, &self.signer, &self.clock, self.allow_offline).0;
    }

    fn advance(&self, secs: i64) {
        self.clock.fetch_add(secs, Ordering::SeqCst);
    }

    fn body(&self, max_uses: u32) -> TokenBody {
        let n = self.next_id.fetch_add(1, Ordering::SeqCst);
        TokenBody {
            v: TOKEN_FORMAT_V1,
            grant_id: format!("00000000-0000-4000-8000-{n:012x}"),
            viewer_id: VIEWER.into(),
            viewer_epoch: 1,
            kind: GrantKind::Static,
            max_uses,
            not_after: NOW + 3600,
            created_at: NOW,
            nonce: format!("{n:064x}"),
            item: ItemRef {
                item_type: ItemType::Kv,
                path: "secret/team/db".into(),
                field: Some("password".into()),
                version: None,
            },
            label: "db password for ACME".into(),
            offline: None,
        }
    }

    /// An offline token's body (T615): the secret rides inside it.
    fn offline_body(&self, max_uses: u32) -> TokenBody {
        let payload = OfflinePayload { fields: [("password".to_string(), SECRET.to_string())].into() };
        TokenBody { v: TOKEN_FORMAT_V2, offline: Some(payload), ..self.body(max_uses) }
    }

    /// An offline grant's token. The vault serves nothing for it, so the
    /// simulated one does not know it.
    fn offline_grant(&self, max_uses: u32) -> (String, String) {
        let body = self.offline_body(max_uses);
        (self.seal(&body), body.grant_id.clone())
    }

    fn seal(&self, body: &TokenBody) -> String {
        token::encode_text(&token::seal(body, self.signer.secret_seed(), &self.kem_public_key).unwrap())
    }

    /// A grant the simulated vault knows, and its token.
    fn grant(&self, max_uses: u32) -> (String, String) {
        let body = self.body(max_uses);
        self.vault.lock().unwrap().grants.insert(body.grant_id.clone(), FakeGrant { max_uses, ..FakeGrant::default() });
        (self.seal(&body), body.grant_id)
    }

    async fn enroll(&self, token: &str) -> Zeroizing<String> {
        nonce(self.app.pin(enroll_form(token, PIN, PIN, None), CLIENT).await)
    }

    async fn unlock(&self, token: &str, pin: &str) -> Outcome {
        self.app.pin(pin_form(token, pin), CLIENT).await
    }

    async fn reveal(&self, token: &str, nonce: &str) -> Outcome {
        self.app.reveal(reveal_form(token, nonce), CLIENT).await
    }

    fn calls(&self) -> Vec<ViewerAction> {
        self.vault.lock().unwrap().calls.clone()
    }

    fn count(&self, action: ViewerAction) -> usize {
        self.calls().iter().filter(|a| **a == action).count()
    }

    fn vault_failures(&self, id: &str) -> u32 {
        self.vault.lock().unwrap().grants[id].failures
    }

    fn on_disk(&self) -> (StoreBody, u64) {
        on_disk(self.dir.path())
    }
}

// ── HTTP helpers ─────────────────────────────────────────────────────

fn peer(n: u8) -> SocketAddr {
    SocketAddr::from(([203, 0, 113, n], 40_000))
}

fn form_headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-www-form-urlencoded"));
    h
}

fn encode(pairs: &[(&str, &str)]) -> String {
    let mut s = form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    s.finish()
}

async fn parts(resp: Response<Full<Bytes>>) -> (StatusCode, HeaderMap, Bytes) {
    let (head, body) = resp.into_parts();
    (head.status, head.headers, body.collect().await.unwrap().to_bytes())
}

async fn call(
    server: &Server<FakeLink>,
    method: Method,
    path: &str,
    headers: &HeaderMap,
    body: &str,
    from: SocketAddr,
) -> (StatusCode, HeaderMap, Bytes) {
    parts(http::route(server, &method, path, headers, Zeroizing::new(body.as_bytes().to_vec()), from).await).await
}

// ── The uniform 410 ──────────────────────────────────────────────────

#[tokio::test]
async fn every_share_that_cannot_be_opened_gets_the_same_410() {
    let fx = Fx::new();
    let (good, _) = fx.grant(1);
    let variant = |change: &dyn Fn(&mut TokenBody)| {
        let mut body = fx.body(1);
        change(&mut body);
        fx.seal(&body)
    };
    let other_viewer = variant(&|b| b.viewer_id = "other-viewer".into());
    let other_epoch = variant(&|b| b.viewer_epoch = 2);
    let expired = variant(&|b| b.not_after = NOW);
    let bad_grant_id = variant(&|b| b.grant_id = "not-a-uuid".into());
    let other_signer = {
        let impostor = MlDsa65Provider.generate_keypair().unwrap();
        token::encode_text(&token::seal(&fx.body(1), impostor.secret_seed(), &fx.kem_public_key).unwrap())
    };
    let newer_format = {
        let mut bytes = token::decode_text(&good).unwrap();
        bytes[4] = TOKEN_FORMAT_V2 + 1;
        token::encode_text(&bytes)
    };
    let tampered = {
        let mut chars: Vec<char> = good.chars().collect();
        let i = chars.len() / 2;
        chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
        chars.into_iter().collect::<String>()
    };
    let revoked = {
        let (token, id) = fx.grant(1);
        fx.vault.lock().unwrap().revocations.push((1, id, "revoked"));
        assert_eq!(fx.app.sync_revocations().await.unwrap(), 1);
        token
    };
    let cases = [
        ("empty", String::new()),
        ("garbage", "this is not a share token".to_string()),
        ("truncated", good[..good.len() / 2].to_string()),
        ("tampered", tampered),
        ("newer format", newer_format),
        ("another viewer", other_viewer),
        ("another key epoch", other_epoch),
        ("expired", expired),
        ("malformed grant id", bad_grant_id),
        ("another signer", other_signer),
        ("revoked here", revoked),
        ("offline, not accepted here", fx.seal(&fx.offline_body(1))),
    ];

    let server = Server::new(fx.app.clone());
    let want = parts(http::gone()).await;
    assert_eq!(want.0, StatusCode::GONE);
    let mut n = 1;
    for path in ["/s/open", "/s/pin", "/s/reveal"] {
        for (what, token) in &cases {
            n += 1;
            let body = encode(&[("token", token), ("pin", PIN), ("pin_confirm", PIN), ("nonce", &"0".repeat(64))]);
            let got = call(&server, Method::POST, path, &form_headers(), &body, peer(n)).await;
            assert_eq!(got, want, "{path}: {what}");
        }
    }
    // The fixture's good token does open, so the cases fail for their reason.
    let got = call(&server, Method::POST, "/s/open", &form_headers(), &encode(&[("token", &good)]), peer(1)).await;
    assert_eq!(got.0, StatusCode::OK);
    assert_eq!(fx.calls(), [Revocations], "none of them reached the vault");
}

// ── Headers and methods ──────────────────────────────────────────────

fn assert_hardened(headers: &HeaderMap, what: &str) {
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    assert_eq!(get("cache-control"), "no-store, max-age=0", "{what}");
    assert_eq!(get("referrer-policy"), "no-referrer", "{what}");
    assert!(get("x-robots-tag").contains("noindex"), "{what}");
    assert_eq!(get("x-content-type-options"), "nosniff", "{what}");
    assert_eq!(get("x-frame-options"), "DENY", "{what}");
    assert_eq!(get("content-security-policy"), html::csp(), "{what}");
}

#[tokio::test]
async fn every_response_carries_the_hardening_headers_and_no_third_party_asset() {
    let fx = Fx::new();
    let (token, _) = fx.grant(1);
    let server = Server::new(fx.app.clone());
    let csp = html::csp();
    for directive in ["default-src 'none'", "connect-src 'none'", "frame-ancestors 'none'", "form-action 'self'"] {
        assert!(csp.contains(directive), "{directive}");
    }
    assert!(!csp.contains("http") && !csp.contains('*') && !csp.contains("unsafe"), "{csp}");

    let weak = encode(&[("token", &token), ("pin", "12345678"), ("pin_confirm", "12345678")]);
    let cases: [(Method, &str, &str); 8] = [
        (Method::GET, "/s", ""),
        (Method::GET, "/healthz", ""),
        (Method::GET, "/favicon.ico", ""),
        (Method::GET, "/s/reveal", ""),
        (Method::POST, "/s/open", &encode(&[("token", &token)])),
        (Method::POST, "/s/open", "unknown=1"),
        (Method::POST, "/s/open", "token=garbage"),
        (Method::POST, "/s/pin", &weak),
    ];
    for (i, (method, path, body)) in cases.into_iter().enumerate() {
        let what = format!("{method} {path}");
        let (status, headers, bytes) = call(&server, method, path, &form_headers(), body, peer(i as u8 + 1)).await;
        assert_hardened(&headers, &what);
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        for asset in ["http://", "https://", "src=", "<link", "@import"] {
            assert!(!text.contains(asset), "{what} ({status}) loads {asset}");
        }
    }
}

#[tokio::test]
async fn the_reveal_is_post_only_and_a_get_consumes_nothing() {
    let fx = Fx::new();
    let (token, _) = fx.grant(1);
    let n = fx.enroll(&token).await;
    let server = Server::new(fx.app.clone());
    let wrong_method = [
        (Method::GET, "/s/reveal", "POST"),
        (Method::HEAD, "/s/reveal", "POST"),
        (Method::PUT, "/s/reveal", "POST"),
        (Method::GET, "/s/pin", "POST"),
        (Method::GET, "/s/open", "POST"),
        (Method::POST, "/s", "GET"),
        (Method::POST, "/healthz", "GET"),
    ];
    let body = encode(&[("token", &token), ("nonce", &n)]);
    for (method, path, allow) in wrong_method {
        let (status, headers, _) = call(&server, method.clone(), path, &form_headers(), &body, peer(1)).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
        assert_eq!(headers.get(header::ALLOW).unwrap(), allow, "{method} {path}");
    }
    assert_eq!(fx.calls(), [Activate], "no reveal reached the vault");

    // The same nonce, POSTed, still works: the GETs did not use it up.
    let (status, headers, bytes) = call(&server, Method::POST, "/s/reveal", &form_headers(), &body, peer(1)).await;
    assert_eq!(status, StatusCode::OK);
    assert_hardened(&headers, "revealed page");
    assert!(String::from_utf8(bytes.to_vec()).unwrap().contains(SECRET));
    assert_eq!(fx.calls(), [Activate, Reveal]);
}

// ── Enrollment and reveal ────────────────────────────────────────────

#[tokio::test]
async fn a_recipient_sets_a_pin_and_sees_the_secret_once_per_access() {
    let fx = Fx::new();
    let (token, id) = fx.grant(2);
    // A token wrapped by a mail client still opens.
    let wrapped: String =
        token.as_bytes().chunks(60).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\r\n ");
    assert_eq!(label(&fx.app.open(&token_form(&wrapped))), "enroll 200 ");

    let n = fx.enroll(&wrapped).await;
    assert_eq!(revealed_secret(fx.reveal(&token, &n).await), (SECRET.to_string(), 1));

    // Every later access asks for the PIN.
    assert_eq!(label(&fx.app.open(&token_form(&token))), "unlock 200 ");
    let n = nonce(fx.unlock(&token, PIN).await);
    assert_eq!(revealed_secret(fx.reveal(&token, &n).await), (SECRET.to_string(), 0));

    // Used up: the uniform answer from here on, without asking the vault.
    assert_eq!(label(&fx.app.open(&token_form(&token))), "gone");
    assert_eq!(label(&fx.unlock(&token, PIN).await), "gone");
    assert_eq!(fx.calls(), [Activate, Reveal, Reveal]);
    assert_eq!(fx.on_disk().0.grants[&id].state, LocalState::Gone);

    // Neither the secret, the PIN nor the token is on disk.
    for entry in std::fs::read_dir(fx.dir.path()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        for needle in [SECRET.as_bytes(), PIN.as_bytes(), &token.as_bytes()[..48]] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle));
        }
    }
}

#[tokio::test]
async fn weak_or_mismatched_pins_are_refused_before_anything_is_sent() {
    let fx = Fx::new();
    let (token, _) = fx.grant(1);
    let cases = [
        ("00000000", "00000000"),
        ("77777777", "77777777"),
        ("12345678", "12345678"),
        ("87654321", "87654321"),
        ("89012345", "89012345"),
        ("21098765", "21098765"),
        ("1234567", "1234567"),
        ("123456789", "123456789"),
        ("4829163a", "4829163a"),
        ("48291637", "48291638"),
        ("48291637", ""),
    ];
    for (pin, confirm) in cases {
        let o = fx.app.pin(enroll_form(&token, pin, confirm, None), CLIENT).await;
        assert!(label(&o).starts_with("enroll 400 "), "{pin}/{confirm}: {}", label(&o));
    }
    assert!(fx.calls().is_empty());
    assert!(fx.on_disk().0.grants.is_empty());
    fx.enroll(&token).await;
}

#[tokio::test]
async fn a_reveal_nonce_is_single_use_expires_and_belongs_to_one_grant() {
    let fx = Fx::new();
    let (a, _) = fx.grant(3);
    let (b, _) = fx.grant(3);
    let na = fx.enroll(&a).await;
    let nb = fx.enroll(&b).await;
    let again = format!("unlock 403 {AGAIN}");

    assert_eq!(label(&fx.reveal(&b, &na).await), again, "a nonce of another grant");
    assert_eq!(label(&fx.reveal(&a, &na).await), again, "used up by the attempt above");
    assert_eq!(revealed_secret(fx.reveal(&b, &nb).await).1, 2);
    assert_eq!(label(&fx.reveal(&b, &nb).await), again, "single use");
    assert_eq!(label(&fx.reveal(&a, &"ab".repeat(32)).await), again, "made up");
    assert_eq!(label(&fx.reveal(&a, "").await), again, "missing");

    let n = nonce(fx.unlock(&a, PIN).await);
    fx.advance(NONCE_TTL_SECS + 1);
    assert_eq!(label(&fx.reveal(&a, &n).await), again, "expired");
    assert_eq!(fx.count(Reveal), 1);
}

// ── Lockout ──────────────────────────────────────────────────────────

#[tokio::test]
async fn wrong_pins_back_off_after_five_and_lock_for_good_at_ten() {
    let fx = Fx::new();
    let (token, id) = fx.grant(1);
    fx.enroll(&token).await;
    for i in 1..=4 {
        let want = format!("unlock 403 Wrong PIN. {} attempt(s) left.", 10 - i);
        assert_eq!(label(&fx.unlock(&token, &wrong(i)).await), want);
    }
    let want = "unlock 403 Wrong PIN. 5 attempt(s) left. Wait 30 seconds before the next one.";
    assert_eq!(label(&fx.unlock(&token, &wrong(5)).await), want);
    // Inside the delay even the right PIN is not looked at.
    assert_eq!(label(&fx.unlock(&token, PIN).await), "wait 30");
    assert_eq!(label(&fx.reveal(&token, &"0".repeat(64)).await), "wait 30");
    fx.advance(29);
    assert_eq!(label(&fx.unlock(&token, PIN).await), "wait 1");

    let mut delay = 30;
    fx.advance(1);
    for i in 6..=9 {
        let o = fx.unlock(&token, &wrong(i)).await;
        delay *= 2;
        let want =
            format!("unlock 403 Wrong PIN. {} attempt(s) left. Wait {delay} seconds before the next one.", 10 - i);
        assert_eq!(label(&o), want);
        fx.advance(delay);
    }
    assert_eq!(label(&fx.unlock(&token, &wrong(10)).await), "gone");

    // Locked for good, here and at the vault, whatever comes next.
    fx.advance(60);
    assert_eq!(label(&fx.unlock(&token, PIN).await), "gone");
    assert_eq!(label(&fx.app.open(&token_form(&token))), "gone");
    assert_eq!(fx.vault_failures(&id), 10);
    assert!(fx.vault.lock().unwrap().grants[&id].locked);
    assert_eq!(fx.count(ReportFailure), 10);
    let (body, _) = fx.on_disk();
    assert_eq!(body.grants[&id].state, LocalState::Locked);
    assert_eq!(body.grants[&id].lockout.total_failures, 10);
    let server = Server::new(fx.app.clone());
    let body = encode(&[("token", &token), ("pin", PIN)]);
    let got = call(&server, Method::POST, "/s/pin", &form_headers(), &body, peer(1)).await;
    assert_eq!(got, parts(http::gone()).await);
}

#[tokio::test]
async fn the_same_wrong_pin_in_a_row_counts_once() {
    let fx = Fx::new();
    let (token, id) = fx.grant(1);
    fx.enroll(&token).await;
    let left = |n: u32| format!("unlock 403 Wrong PIN. {n} attempt(s) left.");
    assert_eq!(label(&fx.unlock(&token, &wrong(1)).await), left(9));
    assert_eq!(label(&fx.unlock(&token, &wrong(1)).await), left(9));
    assert_eq!(label(&fx.unlock(&token, &wrong(1)).await), left(9));
    assert_eq!((fx.vault_failures(&id), fx.count(ReportFailure)), (1, 1));
    assert_eq!(label(&fx.unlock(&token, &wrong(2)).await), left(8));
    // Not in a row any more: counted again.
    assert_eq!(label(&fx.unlock(&token, &wrong(1)).await), left(7));
    assert_eq!(fx.on_disk().0.grants[&id].lockout.total_failures, 3);
}

#[tokio::test]
async fn a_right_pin_ends_the_delay_but_not_the_count() {
    let fx = Fx::new();
    let (token, id) = fx.grant(1);
    fx.enroll(&token).await;
    for i in 1..=5 {
        fx.unlock(&token, &wrong(i)).await;
    }
    fx.advance(30);
    nonce(fx.unlock(&token, PIN).await);
    let lockout = fx.on_disk().0.grants[&id].lockout;
    assert_eq!((lockout.total_failures, lockout.consecutive_failures, lockout.next_attempt_at), (5, 0, 0));
    assert_eq!(label(&fx.unlock(&token, &wrong(6)).await), "unlock 403 Wrong PIN. 4 attempt(s) left.");
}

#[tokio::test]
async fn every_attempt_is_written_down_before_the_pin_is_compared() {
    let fx = Fx::new();
    let (token, id) = fx.grant(1);
    fx.enroll(&token).await;
    let (_, before) = fx.on_disk();
    nonce(fx.unlock(&token, PIN).await);
    let (body, after) = fx.on_disk();
    assert_eq!(after, before + 2, "the provisional failure, then its reversal");
    assert_eq!(body.grants[&id].lockout.total_failures, 0);

    // A store that cannot be written: even the right PIN gets nothing.
    let path = fx.dir.path().join(STORE_FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(label(&fx.unlock(&token, PIN).await), "unavailable");
    assert_eq!(label(&fx.unlock(&token, &wrong(1)).await), "unavailable");
    assert_eq!(fx.count(ReportFailure), 0);
}

#[tokio::test]
async fn an_attempt_cut_short_after_the_provisional_write_still_lets_the_right_pin_in() {
    let mut fx = Fx::new();
    let (token, id) = fx.grant(1);
    fx.enroll(&token).await;
    // The store as a viewer that died between counting a correct PIN and
    // taking the count back leaves it: that PIN's hash in `last_wrong`.
    {
        let (keys, _) = keystore::load_or_create(fx.dir.path(), &operator_key(), NOW).unwrap();
        let mut store = Store::open(fx.dir.path(), keys.store_mac_key(), VIEWER, 1).unwrap();
        store
            .update(|b| {
                let g = b.grants.get_mut(&id).unwrap();
                let derived = pin::derive(PIN, keys.pepper(), &g.pin).unwrap();
                g.lockout.record_failure(NOW);
                g.last_wrong = Some(hex::encode(derived.as_ref()));
                g.unreported_failures += 1;
            })
            .unwrap();
    }
    fx.restart();

    let n = nonce(fx.unlock(&token, PIN).await);
    let g = fx.on_disk().0.grants[&id].clone();
    let lockout = (g.lockout.total_failures, g.lockout.consecutive_failures);
    assert_eq!((lockout, g.last_wrong, g.unreported_failures, g.state), ((1, 0), None, 1, LocalState::Active));
    // The cut-short attempt still reaches the vault, before the reveal.
    assert_eq!(revealed_secret(fx.reveal(&token, &n).await).0, SECRET);
    assert_eq!(fx.calls(), [Activate, ReportFailure, Reveal]);
    assert_eq!(fx.vault_failures(&id), 1);
}

#[tokio::test]
async fn a_restart_keeps_the_count_the_delay_and_the_lock() {
    let mut fx = Fx::new();
    let (token, id) = fx.grant(1);
    fx.enroll(&token).await;
    for i in 1..=5 {
        fx.unlock(&token, &wrong(i)).await;
    }
    fx.restart();
    assert_eq!(label(&fx.unlock(&token, PIN).await), "wait 30");
    let mut delay = 30;
    for i in 6..=10 {
        fx.advance(delay);
        fx.unlock(&token, &wrong(i)).await;
        fx.restart();
        delay *= 2;
    }
    assert_eq!(label(&fx.app.open(&token_form(&token))), "gone");
    assert_eq!(label(&fx.unlock(&token, PIN).await), "gone");
    assert_eq!(fx.on_disk().0.grants[&id].state, LocalState::Locked);
}

#[tokio::test]
async fn a_store_rolled_back_under_the_viewer_fails_closed_and_the_vault_bounds_an_older_copy() {
    let mut fx = Fx::new();
    let (token, id) = fx.grant(1);
    fx.enroll(&token).await;
    let path = fx.dir.path().join(STORE_FILE);
    let clean = std::fs::read(&path).unwrap();
    for i in 1..=3 {
        fx.unlock(&token, &wrong(i)).await;
    }
    // Put back the copy with no failures while the viewer runs.
    std::fs::write(&path, &clean).unwrap();
    assert_eq!(label(&fx.unlock(&token, PIN).await), "unavailable");
    assert_eq!(label(&fx.unlock(&token, &wrong(4)).await), "unavailable");

    // Across a restart the old copy is self-consistent; the vault's count is
    // taken back at the first failure, so the budget is not refilled.
    fx.restart();
    assert_eq!(fx.on_disk().0.grants[&id].lockout.total_failures, 0);
    assert_eq!(label(&fx.unlock(&token, &wrong(4)).await), "unlock 403 Wrong PIN. 6 attempt(s) left.");
    assert_eq!(fx.vault_failures(&id), 4);
}

// ── Delivery of failures to the vault ────────────────────────────────

#[tokio::test]
async fn a_failure_the_vault_has_not_heard_of_blocks_the_reveal() {
    let fx = Fx::new();
    let (token, id) = fx.grant(1);
    fx.enroll(&token).await;
    let server = Server::new(fx.app.clone());
    let health = || async { call(&server, Method::GET, "/healthz", &HeaderMap::new(), "", peer(1)).await.2 };
    assert_eq!(health().await, "ok\nunreported_failures 0\nrevocation_sync_age_secs never\n");

    fx.vault.lock().unwrap().offline = true;
    assert_eq!(label(&fx.unlock(&token, &wrong(1)).await), "unlock 403 Wrong PIN. 9 attempt(s) left.");
    assert_eq!(fx.app.health().unreported_failures, 1);
    assert_eq!(health().await, "ok\nunreported_failures 1\nrevocation_sync_age_secs never\n");
    let n = nonce(fx.unlock(&token, PIN).await);
    assert_eq!(label(&fx.reveal(&token, &n).await), "unavailable");

    fx.vault.lock().unwrap().offline = false;
    let n = nonce(fx.unlock(&token, PIN).await);
    assert_eq!(revealed_secret(fx.reveal(&token, &n).await).0, SECRET);
    assert_eq!(fx.calls(), [Activate, ReportFailure, Reveal], "the failure first, then the reveal");
    assert_eq!(fx.vault_failures(&id), 1);
    assert_eq!(fx.app.health().unreported_failures, 0);
}

#[tokio::test]
async fn the_vault_count_wins_when_it_is_higher_and_its_lock_is_final() {
    let fx = Fx::new();
    let (token, id) = fx.grant(1);
    fx.enroll(&token).await;
    fx.vault.lock().unwrap().grants.get_mut(&id).unwrap().failures = 7;
    assert_eq!(label(&fx.unlock(&token, &wrong(1)).await), "unlock 403 Wrong PIN. 2 attempt(s) left.");
    assert_eq!(fx.on_disk().0.grants[&id].lockout.total_failures, 8);
    fx.unlock(&token, &wrong(2)).await;
    assert_eq!(label(&fx.unlock(&token, &wrong(3)).await), "gone");
    assert_eq!(fx.on_disk().0.grants[&id].state, LocalState::Locked);
}

#[tokio::test]
async fn a_wrong_claim_code_is_for_the_recipient_to_fix_and_nothing_else_is() {
    let fx = Fx::new();
    let (token, id) = fx.grant(1);
    fx.vault.lock().unwrap().grants.get_mut(&id).unwrap().claim_code = Some("orange-falcon-42".into());
    for code in [None, Some("orange-falcon-41")] {
        let o = fx.app.pin(enroll_form(&token, PIN, PIN, code), CLIENT).await;
        assert!(label(&o).starts_with("enroll 403 The claim code is missing or wrong."), "{}", label(&o));
    }
    assert_eq!(fx.vault_failures(&id), 2);
    assert!(fx.on_disk().0.grants.is_empty(), "nothing is recorded before the vault agrees");
    assert!(CLAIM_CODE_REFUSAL.len() > 10);

    // Any other refusal is the viewer's problem, not the recipient's.
    fx.vault.lock().unwrap().forced = Some((403, "viewer request refused"));
    let o = fx.app.pin(enroll_form(&token, PIN, PIN, Some("orange-falcon-42")), CLIENT).await;
    assert_eq!(label(&o), "unavailable");
    fx.vault.lock().unwrap().forced = None;
    let o = fx.app.pin(enroll_form(&token, PIN, PIN, Some(" orange-falcon-42 ")), CLIENT).await;
    assert_eq!(label(&o), "ready");
}

#[tokio::test]
async fn what_the_vault_says_at_reveal_time_decides() {
    let fx = Fx::new();
    let (token, id) = fx.grant(2);
    fx.enroll(&token).await;
    for (status, want, state) in
        [(500, "unavailable", LocalState::Active), (409, "gone", LocalState::Active), (410, "gone", LocalState::Gone)]
    {
        let n = nonce(fx.unlock(&token, PIN).await);
        fx.vault.lock().unwrap().forced = Some((status, "refused"));
        assert_eq!(label(&fx.reveal(&token, &n).await), want, "{status}");
        fx.vault.lock().unwrap().forced = None;
        assert_eq!(fx.on_disk().0.grants[&id].state, state, "{status}");
    }
    assert_eq!(label(&fx.app.open(&token_form(&token))), "gone");
}

// ── Revocations ──────────────────────────────────────────────────────

#[tokio::test]
async fn revocations_from_the_vault_end_shares_here() {
    let fx = Fx::new();
    let (a, ida) = fx.grant(1);
    let (b, idb) = fx.grant(1);
    fx.enroll(&a).await;
    fx.vault.lock().unwrap().revocations = vec![(1, ida.clone(), "revoked"), (2, idb.clone(), "locked")];
    fx.advance(5);
    assert_eq!(fx.app.sync_revocations().await.unwrap(), 2);
    assert_eq!(label(&fx.app.open(&token_form(&a))), "gone");
    assert_eq!(label(&fx.app.open(&token_form(&b))), "gone");
    let (body, _) = fx.on_disk();
    assert_eq!(body.grants[&ida].state, LocalState::Gone);
    assert!(body.revoked.contains_key(&ida) && body.revoked.contains_key(&idb));
    assert_eq!((body.revocation_cursor, body.last_revocation_sync), (2, NOW + 5));

    assert_eq!(fx.app.sync_revocations().await.unwrap(), 0);
    assert_eq!(fx.count(Revocations), 2);
    fx.vault.lock().unwrap().offline = true;
    assert!(fx.app.sync_revocations().await.is_err());
    assert_eq!(fx.count(Activate), 1, "the revoked tokens never reached the vault");
}

// ── Offline shares (T615) ────────────────────────────────────────────

impl Fx {
    /// Take the simulated vault off the network.
    fn unplug(&self) {
        self.vault.lock().unwrap().offline = true;
    }

    fn offline_uses(&self, id: &str) -> Option<OfflineUses> {
        self.on_disk().0.grants[id].offline
    }
}

#[tokio::test]
async fn an_offline_share_opens_and_reveals_here_without_the_vault() {
    let fx = Fx::offline();
    fx.unplug();
    let (token, id) = fx.offline_grant(2);
    assert_eq!(label(&fx.app.open(&token_form(&token))), "enroll 200 ");
    // A claim code typed by mistake is ignored: there is nothing to check it against.
    let n = nonce(fx.app.pin(enroll_form(&token, PIN, PIN, Some("123456")), CLIENT).await);
    assert_eq!(fx.offline_uses(&id), Some(OfflineUses { uses: 0, max_uses: 2 }));
    assert_eq!(revealed_secret(fx.reveal(&token, &n).await), (SECRET.to_string(), 1));
    let n = nonce(fx.unlock(&token, PIN).await);
    assert_eq!(revealed_secret(fx.reveal(&token, &n).await), (SECRET.to_string(), 0));

    assert_eq!(label(&fx.app.open(&token_form(&token))), "gone");
    assert_eq!(label(&fx.unlock(&token, PIN).await), "gone");
    assert!(fx.calls().is_empty(), "nothing reached the vault");
    let (body, _) = fx.on_disk();
    assert_eq!(body.grants[&id].state, LocalState::Gone);
    assert_eq!(body.grants[&id].offline, Some(OfflineUses { uses: 2, max_uses: 2 }));
    for entry in std::fs::read_dir(fx.dir.path()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        for needle in [SECRET.as_bytes(), PIN.as_bytes(), &token.as_bytes()[..48]] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle), "nothing secret on disk");
        }
    }
}

#[tokio::test]
async fn offline_uses_are_enforced_here_at_1_and_at_100() {
    let fx = Fx::offline();
    fx.unplug();
    let (once, id) = fx.offline_grant(1);
    let n = fx.enroll(&once).await;
    assert_eq!(revealed_secret(fx.reveal(&once, &n).await).1, 0);
    assert_eq!(label(&fx.app.open(&token_form(&once))), "gone");
    assert_eq!(label(&fx.unlock(&once, PIN).await), "gone");
    assert_eq!(label(&fx.reveal(&once, &n).await), "gone");
    assert_eq!(fx.offline_uses(&id).unwrap().uses, 1);

    let (hundred, id) = fx.offline_grant(100);
    let mut n = fx.enroll(&hundred).await;
    for used in 1..=100u32 {
        assert_eq!(revealed_secret(fx.reveal(&hundred, &n).await).1, 100 - used, "use {used}");
        if used < 100 {
            n = nonce(fx.unlock(&hundred, PIN).await);
        }
    }
    assert_eq!(label(&fx.unlock(&hundred, PIN).await), "gone");
    assert_eq!(fx.offline_uses(&id), Some(OfflineUses { uses: 100, max_uses: 100 }));
    assert!(fx.calls().is_empty());
}

#[tokio::test]
async fn offline_counts_survive_a_restart() {
    let mut fx = Fx::offline();
    fx.unplug();
    let (token, id) = fx.offline_grant(3);
    let n = fx.enroll(&token).await;
    assert_eq!(revealed_secret(fx.reveal(&token, &n).await).1, 2);
    fx.restart();
    fx.unplug();
    assert_eq!(label(&fx.app.open(&token_form(&token))), "unlock 200 ", "enrolled before the restart");
    let n = nonce(fx.unlock(&token, PIN).await);
    assert_eq!(revealed_secret(fx.reveal(&token, &n).await).1, 1);
    fx.unlock(&token, &wrong(1)).await;
    fx.restart();
    assert_eq!(fx.on_disk().0.grants[&id].lockout.total_failures, 1, "failures too");
    let n = nonce(fx.unlock(&token, PIN).await);
    assert_eq!(revealed_secret(fx.reveal(&token, &n).await).1, 0);
    fx.restart();
    assert_eq!(label(&fx.app.open(&token_form(&token))), "gone");
}

#[tokio::test]
async fn an_offline_use_that_cannot_be_written_shows_nothing() {
    let fx = Fx::offline();
    let (token, id) = fx.offline_grant(2);
    let n = fx.enroll(&token).await;
    let path = fx.dir.path().join(STORE_FILE);
    let good = std::fs::read(&path).unwrap();
    let mut bad = good.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    std::fs::write(&path, &bad).unwrap();
    assert_eq!(label(&fx.reveal(&token, &n).await), "unavailable", "no durable count, no secret");
    std::fs::write(&path, &good).unwrap();
    assert_eq!(fx.offline_uses(&id).unwrap().uses, 0);
}

#[tokio::test]
async fn offline_expiry_is_checked_here_and_the_clock_cannot_run_back() {
    let fx = Fx::offline();
    fx.unplug();
    let (token, _) = fx.offline_grant(3);
    let n = fx.enroll(&token).await;
    revealed_secret(fx.reveal(&token, &n).await);
    fx.advance(3600);
    assert_eq!(label(&fx.app.open(&token_form(&token))), "gone", "expired by the clock");
    // The vault is unreachable, so the poll loop writes the clock down.
    assert!(fx.app.sync_revocations().await.is_err());
    fx.app.note_clock().unwrap();
    fx.advance(-3000);
    assert_eq!(label(&fx.app.open(&token_form(&token))), "gone", "a clock turned back does not revive it");
    assert_eq!(label(&fx.unlock(&token, PIN).await), "gone");
    // A token never opened before is held to the same clock.
    let (fresh, _) = fx.offline_grant(1);
    assert_eq!(label(&fx.app.open(&token_form(&fresh))), "gone");
}

#[tokio::test]
async fn an_offline_token_older_than_the_store_is_refused() {
    let mut fx = Fx::offline();
    let older = {
        let mut body = fx.offline_body(1);
        body.created_at = NOW - 1;
        fx.seal(&body)
    };
    assert_eq!(label(&fx.app.open(&token_form(&older))), "gone", "sealed before this store existed");

    // A store that was lost (or deleted to reset the counts) and started
    // again empty: what was sealed before it cannot be counted afresh.
    let (token, _) = fx.offline_grant(2);
    let n = fx.enroll(&token).await;
    revealed_secret(fx.reveal(&token, &n).await);
    fx.advance(10);
    std::fs::remove_file(fx.dir.path().join(STORE_FILE)).unwrap();
    let (keys, _) = keystore::load_or_create(fx.dir.path(), &operator_key(), NOW).unwrap();
    Store::create(fx.dir.path(), keys.store_mac_key(), VIEWER, 1, NOW + 10).unwrap();
    fx.restart();
    assert_eq!(label(&fx.app.open(&token_form(&token))), "gone");
    let (later, _) = {
        let mut body = fx.offline_body(1);
        body.created_at = NOW + 10;
        let id = body.grant_id.clone();
        (fx.seal(&body), id)
    };
    assert_eq!(label(&fx.app.open(&token_form(&later))), "enroll 200 ", "sealed after it: fine");
}

#[tokio::test]
async fn wrong_pins_on_an_offline_share_lock_it_here_and_nothing_is_reported() {
    let fx = Fx::offline();
    fx.unplug();
    let (token, id) = fx.offline_grant(1);
    fx.enroll(&token).await;
    let mut delay = 15;
    for i in 1..=10 {
        let o = fx.unlock(&token, &wrong(i)).await;
        if i == 10 {
            assert_eq!(label(&o), "gone");
        } else {
            assert!(label(&o).starts_with("unlock 403 Wrong PIN."), "{}", label(&o));
        }
        if i >= 5 {
            delay *= 2;
            fx.advance(delay);
        }
    }
    assert_eq!(label(&fx.unlock(&token, PIN).await), "gone");
    let (body, _) = fx.on_disk();
    assert_eq!((body.grants[&id].state, body.grants[&id].unreported_failures), (LocalState::Locked, 0));
    assert!(fx.calls().is_empty());
}

#[tokio::test]
async fn a_revocation_reaches_an_offline_share_at_the_next_sync() {
    let fx = Fx::offline();
    let (token, id) = fx.offline_grant(3);
    let n = fx.enroll(&token).await;
    revealed_secret(fx.reveal(&token, &n).await);
    let (unopened, unopened_id) = fx.offline_grant(1);
    {
        let mut vault = fx.vault.lock().unwrap();
        vault.revocations.push((1, id.clone(), "revoked"));
        vault.revocations.push((2, unopened_id, "revoked"));
    }
    assert_eq!(fx.app.sync_revocations().await.unwrap(), 2);
    assert_eq!(label(&fx.unlock(&token, PIN).await), "gone");
    assert_eq!(label(&fx.app.open(&token_form(&unopened))), "gone");
    assert_eq!(fx.on_disk().0.grants[&id].state, LocalState::Gone);
    assert_eq!(fx.calls(), [Revocations]);
}

#[tokio::test]
async fn an_offline_token_never_takes_over_an_online_record() {
    let fx = Fx::offline();
    let (online, id) = fx.grant(2);
    fx.enroll(&online).await;
    let forged_mode = {
        let mut body = fx.offline_body(2);
        body.grant_id = id;
        fx.seal(&body)
    };
    assert_eq!(label(&fx.app.open(&token_form(&forged_mode))), "gone");
    assert_eq!(label(&fx.unlock(&forged_mode, PIN).await), "gone");
}

/// Captures every log line, to show the offline path never writes the
/// secret or the PIN, even before the redacting logger sees it.
struct Capture(Arc<Mutex<Vec<String>>>);

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        self.0.lock().unwrap().push(record.args().to_string());
    }

    fn flush(&self) {}
}

#[tokio::test]
async fn an_offline_reveal_never_logs_the_secret_or_the_pin() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    if log::set_boxed_logger(Box::new(Capture(lines.clone()))).is_err() {
        // Another logger owns this process (not under nextest): nothing to see.
        return;
    }
    log::set_max_level(log::LevelFilter::Trace);
    let fx = Fx::offline();
    let (token, _) = fx.offline_grant(2);
    let n = fx.enroll(&token).await;
    revealed_secret(fx.reveal(&token, &n).await);
    fx.unlock(&token, &wrong(1)).await;
    let n = nonce(fx.unlock(&token, PIN).await);
    revealed_secret(fx.reveal(&token, &n).await);
    let lines = lines.lock().unwrap();
    assert!(lines.iter().any(|l| l.contains("revealed offline")), "{lines:?}");
    for line in lines.iter() {
        assert!(!line.contains(SECRET) && !line.contains(PIN) && !line.contains(&token[..40]), "{line}");
    }
}

// ── Forms and rate limits ────────────────────────────────────────────

#[tokio::test]
async fn forms_are_strict_and_same_origin() {
    let fx = Fx::new();
    let server = Server::new(fx.app.clone());
    let post = |headers: HeaderMap, body: &'static str, n: u8| {
        let server = &server;
        async move { call(server, Method::POST, "/s/open", &headers, body, peer(n)).await.0 }
    };
    assert_eq!(post(form_headers(), "token=x&evil=1", 1).await, StatusCode::BAD_REQUEST);
    assert_eq!(post(form_headers(), "token=x&token=y", 2).await, StatusCode::BAD_REQUEST);
    assert_eq!(post(HeaderMap::new(), "token=x", 3).await, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let mut text = HeaderMap::new();
    text.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    assert_eq!(post(text, "token=x", 4).await, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    for (site, want) in
        [("cross-site", StatusCode::FORBIDDEN), ("same-site", StatusCode::FORBIDDEN), ("same-origin", StatusCode::GONE)]
    {
        let mut h = form_headers();
        h.insert("sec-fetch-site", HeaderValue::from_static(site));
        assert_eq!(post(h, "token=x", 5).await, want, "{site}");
    }
    let mut charset = HeaderMap::new();
    charset.insert(header::CONTENT_TYPE, HeaderValue::from_static("Application/X-WWW-Form-Urlencoded; charset=UTF-8"));
    assert_eq!(post(charset, "token=x", 6).await, StatusCode::GONE);
}

#[tokio::test]
async fn posts_are_limited_per_client_address() {
    let fx = Fx::new();
    let server = Server::new(fx.app.clone());
    for _ in 0..POSTS_PER_MINUTE {
        assert_eq!(
            call(&server, Method::POST, "/s/open", &form_headers(), "token=x", peer(1)).await.0,
            StatusCode::GONE
        );
    }
    let (status, headers, _) = call(&server, Method::POST, "/s/open", &form_headers(), "token=x", peer(1)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.contains_key(header::RETRY_AFTER));
    assert_hardened(&headers, "rate limited");
    assert_eq!(call(&server, Method::POST, "/s/open", &form_headers(), "token=x", peer(2)).await.0, StatusCode::GONE);
    fx.advance(60);
    assert_eq!(call(&server, Method::POST, "/s/open", &form_headers(), "token=x", peer(1)).await.0, StatusCode::GONE);
    assert_eq!(call(&server, Method::GET, "/s", &HeaderMap::new(), "", peer(2)).await.0, StatusCode::OK);
}

const NET: u64 = 0x2001_0db8_0000_0001;

fn v6_peer(prefix: u64, host: u64) -> SocketAddr {
    SocketAddr::from((Ipv6Addr::from((u128::from(prefix) << 64) | u128::from(host)), 40_000))
}

#[tokio::test]
async fn an_ipv6_client_cannot_rotate_past_the_limit_inside_its_64() {
    let fx = Fx::new();
    let server = Server::new(fx.app.clone());
    let post = |from: SocketAddr| {
        let server = &server;
        async move { call(server, Method::POST, "/s/open", &form_headers(), "token=x", from).await.0 }
    };
    for host in 1..=u64::from(POSTS_PER_MINUTE) {
        assert_eq!(post(v6_peer(NET, host)).await, StatusCode::GONE);
    }
    assert_eq!(post(v6_peer(NET, 0xdead_beef)).await, StatusCode::TOO_MANY_REQUESTS, "same /64");
    assert_eq!(post(v6_peer(NET + 1, 1)).await, StatusCode::GONE, "the next /64 is another client");

    // IPv4, and IPv4 mapped into IPv6, count one address each.
    let v4: IpAddr = "203.0.113.7".parse().unwrap();
    assert_eq!(http::limit_key("::ffff:203.0.113.7".parse().unwrap()), v4);
    assert_eq!(http::limit_key(v4), v4);
    assert_ne!(http::limit_key("203.0.113.8".parse().unwrap()), v4);
}

#[test]
fn one_64_takes_one_slot_and_a_full_table_still_counts_known_clients() {
    let limiter = http::RateLimiter::default();
    for host in 0..10_000 {
        limiter.allow(v6_peer(NET, host).ip(), NOW);
    }
    assert_eq!(limiter.tracked(), 1, "a whole /64 is one entry");

    let full = http::RateLimiter::default();
    for prefix in 0..http::MAX_TRACKED_ADDRS as u64 {
        assert!(full.allow(v6_peer(prefix, 1).ip(), NOW));
    }
    assert!(!full.allow(v6_peer(NET, 1).ip(), NOW), "a newcomer is refused while the table is full");
    assert!(full.allow(v6_peer(7, 99).ip(), NOW), "a known /64 is still counted, not refused");
    assert!(full.allow(v6_peer(NET, 1).ip(), NOW + 60), "the next minute frees the table");
    assert_eq!(full.tracked(), 1);
}

// ── TLS: the listener and the mTLS link to the vault ─────────────────

/// One CA, a server leaf for 127.0.0.1 and a client leaf, as PEM.
struct SharedPki {
    ca: String,
    server: (String, String),
    client: (String, String),
}

fn shared_pki() -> SharedPki {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(DnType::CommonName, "test CA");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf = |name: &str| {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec![name.to_string()]).unwrap().signed_by(&key, &issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    };
    SharedPki { ca: ca.pem(), server: leaf("127.0.0.1"), client: leaf(VIEWER) }
}

fn provider(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = groups;
    Arc::new(provider)
}

/// A vault listener that demands a client certificate from `client_ca`.
fn vault_tls(pki: &SharedPki, client_ca: &str, groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<ServerConfig> {
    let provider = provider(groups);
    let mut roots = RootCertStore::empty();
    for c in tls::certificates(client_ca.as_bytes(), "ca").unwrap() {
        roots.add(c).unwrap();
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().unwrap();
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            tls::certificates(pki.server.0.as_bytes(), "cert").unwrap(),
            tls::private_key(pki.server.1.as_bytes(), "key").unwrap(),
        )
        .unwrap();
    Arc::new(config)
}

/// Serve `reply` with `status` to every request; record "METHOD path client-cert?".
async fn fake_vault_server(
    config: Arc<ServerConfig>,
    status: u16,
    reply: &'static str,
) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(config);
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, log) = (acceptor.clone(), log.clone());
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let client_cert = stream.get_ref().1.peer_certificates().is_some_and(|c| !c.is_empty());
                let service = service_fn(move |req: Request<Incoming>| {
                    let log = log.clone();
                    async move {
                        let ct = req.headers().get(header::CONTENT_TYPE).cloned();
                        let line = format!("{} {} {client_cert} {:?}", req.method(), req.uri().path(), ct);
                        log.lock().unwrap().push(line);
                        let mut resp = Response::new(Full::new(Bytes::from_static(reply.as_bytes())));
                        *resp.status_mut() = StatusCode::from_u16(status).unwrap();
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
            });
        }
    });
    (port, seen)
}

fn link(port: u16, ca: &str, client: &(String, String)) -> HttpsVaultLink {
    let config = tls::client_config_from_pem(ca.as_bytes(), client.0.as_bytes(), client.1.as_bytes()).unwrap();
    HttpsVaultLink::new(VaultAddr::parse(&format!("https://127.0.0.1:{port}")).unwrap(), config, "third-party").unwrap()
}

fn signed_body() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(br#"{"request":"x","signature":"y"}"#.to_vec())
}

#[tokio::test]
async fn the_vault_link_presents_its_certificate_over_post_quantum_tls() {
    let pki = shared_pki();
    let config = vault_tls(&pki, &pki.ca, vec![aws_lc_rs::kx_group::X25519MLKEM768]);
    let (port, seen) = fake_vault_server(config, 200, r#"{"data":{"state":"activated"},"request_id":"x"}"#).await;
    let link = link(port, &pki.ca, &pki.client);
    let reply = link.redeem(signed_body()).await.unwrap();
    assert_eq!((reply.status, reply.str_field("state")), (200, Some("activated")));
    link.revocations(signed_body()).await.unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        [
            "POST /v2/third-party/redeem true Some(\"application/json\")",
            "POST /v2/third-party/revocations true Some(\"application/json\")"
        ]
    );
}

#[tokio::test]
async fn a_vault_refusal_comes_back_with_its_status_and_text() {
    let pki = shared_pki();
    let config = vault_tls(&pki, &pki.ca, vec![aws_lc_rs::kx_group::X25519MLKEM768]);
    let (port, _) =
        fake_vault_server(config, 403, r#"{"error":"the claim code does not match; 9 attempts left"}"#).await;
    let reply = link(port, &pki.ca, &pki.client).redeem(signed_body()).await.unwrap();
    assert_eq!(reply.status, 403);
    assert!(reply.error.unwrap().starts_with(CLAIM_CODE_REFUSAL));
    assert!(reply.data.is_none());
}

#[tokio::test]
async fn the_vault_link_never_downgrades_or_trusts_another_ca() {
    let pki = shared_pki();
    let stranger = shared_pki();
    // A vault that only offers classical key exchange.
    let classical = vault_tls(&pki, &pki.ca, vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1]);
    let (port, seen) = fake_vault_server(classical, 200, r#"{"data":{}}"#).await;
    assert!(link(port, &pki.ca, &pki.client).redeem(signed_body()).await.is_err());
    // A vault whose certificate another CA issued.
    let pq = vault_tls(&pki, &pki.ca, vec![aws_lc_rs::kx_group::X25519MLKEM768]);
    let (port2, seen2) = fake_vault_server(pq, 200, r#"{"data":{}}"#).await;
    assert!(link(port2, &stranger.ca, &stranger.client).redeem(signed_body()).await.is_err());
    // A vault that does not trust the viewer's certificate.
    let picky = vault_tls(&pki, &stranger.ca, vec![aws_lc_rs::kx_group::X25519MLKEM768]);
    let (port3, seen3) = fake_vault_server(picky, 200, r#"{"data":{}}"#).await;
    assert!(link(port3, &pki.ca, &pki.client).redeem(signed_body()).await.is_err());
    for log in [seen, seen2, seen3] {
        assert!(log.lock().unwrap().is_empty(), "no request was sent");
    }
}

/// A recipient's browser: TLS 1.3, trusting `ca`, no client certificate.
async fn browser(port: u16, ca: &str, request: Request<Full<Bytes>>) -> (StatusCode, HeaderMap) {
    let mut roots = RootCertStore::empty();
    for c in tls::certificates(ca.as_bytes(), "ca").unwrap() {
        roots.add(c).unwrap();
    }
    let config = ClientConfig::builder_with_provider(provider(vec![aws_lc_rs::kx_group::X25519MLKEM768]))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = ServerName::try_from("127.0.0.1").unwrap();
    let stream = TlsConnector::from(Arc::new(config)).connect(name, tcp).await.unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake::<_, Full<Bytes>>(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(conn);
    let resp = sender.send_request(request).await.unwrap();
    (resp.status(), resp.headers().clone())
}

#[tokio::test]
async fn the_listener_serves_tls_and_caps_the_form_size() {
    let fx = Fx::new();
    let pki = shared_pki();
    let config = tls::server_config_from_pem(pki.server.0.as_bytes(), pki.server.1.as_bytes(), false).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = Arc::new(Server::new(fx.app.clone()));
    let task = tokio::spawn(http::serve(server, listener, config, async {
        let _ = stopped.await;
    }));

    let get = Request::get("/s").header(header::HOST, "127.0.0.1").body(Full::new(Bytes::new())).unwrap();
    let (status, headers) = browser(port, &pki.ca, get).await;
    assert_eq!(status, StatusCode::OK);
    assert_hardened(&headers, "GET /s over TLS");

    let big = Bytes::from(vec![b'a'; MAX_FORM_BYTES + 1]);
    let post = Request::post("/s/open")
        .header(header::HOST, "127.0.0.1")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Full::new(big))
        .unwrap();
    assert_eq!(browser(port, &pki.ca, post).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    let _ = stop.send(());
    task.await.unwrap();
}

//! The viewer's whole HTTP surface: `GET /s`, `POST /s/open`, `POST /s/pin`,
//! `POST /s/reveal`, `GET /healthz`. Nothing else is routed. Every response
//! carries the hardening headers; nothing in a URL is ever read as input, so
//! a token or PIN never sits in a request line or a log.

use std::{
    collections::HashMap,
    convert::Infallible,
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming,
    header::{self, HeaderMap, HeaderName, HeaderValue},
    server::conn::http1,
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::{
    app::{App, Form, Outcome},
    html,
    vault::VaultLink,
};

/// A form is a token (a few KB) and a few short fields.
pub const MAX_FORM_BYTES: usize = 128 * 1024;
/// POSTs per client address per minute, on top of the per-grant lockout.
pub const POSTS_PER_MINUTE: u32 = 30;
pub(crate) const MAX_TRACKED_ADDRS: usize = 50_000;
const MAX_CONNECTIONS: usize = 512;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_TIMEOUT: Duration = Duration::from_secs(15);

/// The paths that exist, and the one method each takes.
const ROUTES: [(&str, Method); 5] = [
    ("/s", Method::GET),
    ("/s/open", Method::POST),
    ("/s/pin", Method::POST),
    ("/s/reveal", Method::POST),
    ("/healthz", Method::GET),
];

/// What one rate-limit window counts: an IPv4 address, or an IPv6 /64. One
/// IPv6 host usually holds a whole /64, so counting its addresses one by one
/// would let it rotate past the limit and fill the table.
pub fn limit_key(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
        },
    }
}

/// A fixed one-minute window per [`limit_key`].
#[derive(Default)]
pub struct RateLimiter {
    windows: Mutex<HashMap<IpAddr, (i64, u32)>>,
}

impl RateLimiter {
    pub fn allow(&self, addr: IpAddr, now: i64) -> bool {
        let minute = now.div_euclid(60);
        let key = limit_key(addr);
        let mut windows = self.windows.lock().unwrap_or_else(|p| p.into_inner());
        if !windows.contains_key(&key) && windows.len() >= MAX_TRACKED_ADDRS {
            windows.retain(|_, (w, _)| *w == minute);
            if windows.len() >= MAX_TRACKED_ADDRS {
                // Under a flood from more addresses than the table holds,
                // refuse newcomers rather than forget who was counted.
                return false;
            }
        }
        let entry = windows.entry(key).or_insert((minute, 0));
        if entry.0 != minute {
            *entry = (minute, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= POSTS_PER_MINUTE
    }

    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.windows.lock().unwrap_or_else(|p| p.into_inner()).len()
    }
}

pub struct Server<L: VaultLink> {
    pub app: Arc<App<L>>,
    pub limiter: RateLimiter,
}

impl<L: VaultLink> Server<L> {
    pub fn new(app: Arc<App<L>>) -> Self {
        Self { app, limiter: RateLimiter::default() }
    }
}

/// The headers every response carries, whatever its status.
pub fn harden(headers: &mut HeaderMap) {
    let fixed: [(HeaderName, &str); 10] = [
        (header::CACHE_CONTROL, "no-store, max-age=0"),
        (header::PRAGMA, "no-cache"),
        (header::REFERRER_POLICY, "no-referrer"),
        (HeaderName::from_static("x-robots-tag"), "noindex, nofollow, noarchive"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::STRICT_TRANSPORT_SECURITY, "max-age=63072000"),
        (HeaderName::from_static("cross-origin-opener-policy"), "same-origin"),
        (HeaderName::from_static("cross-origin-resource-policy"), "same-origin"),
        (HeaderName::from_static("permissions-policy"), "camera=(), microphone=(), geolocation=(), payment=()"),
    ];
    for (name, value) in fixed {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if let Ok(csp) = HeaderValue::from_str(html::csp()) {
        headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    }
}

fn respond(status: StatusCode, content_type: &'static str, body: Bytes) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(body));
    *resp.status_mut() = status;
    harden(resp.headers_mut());
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}

fn page(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    respond(status, "text/html; charset=utf-8", Bytes::from(body))
}

/// The uniform `410`: the same status, headers and bytes for every share
/// that cannot be opened.
pub fn gone() -> Response<Full<Bytes>> {
    respond(StatusCode::GONE, "text/html; charset=utf-8", Bytes::from_static(html::gone().as_bytes()))
}

fn status(code: u16) -> StatusCode {
    StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST)
}

pub fn render(outcome: Outcome, hide_after: u64) -> Response<Full<Bytes>> {
    match outcome {
        Outcome::Gone => gone(),
        Outcome::Enroll { view, token, error, status: code } => {
            page(status(code), html::enroll(&view, &token, error.as_deref()))
        }
        Outcome::Unlock { view, token, error, status: code } => {
            page(status(code), html::unlock(&view, &token, error.as_deref()))
        }
        Outcome::Wait(secs) => {
            let mut resp = page(StatusCode::TOO_MANY_REQUESTS, html::wait(secs));
            resp.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(secs));
            resp
        }
        Outcome::RevealReady { view, token, nonce } => page(StatusCode::OK, html::reveal_ready(&view, &token, &nonce)),
        Outcome::Revealed { fields, uses_left } => {
            let body = html::revealed(&fields, uses_left, hide_after);
            respond(StatusCode::OK, "text/html; charset=utf-8", Bytes::from(body.as_bytes().to_vec()))
        }
        Outcome::Unavailable => page(StatusCode::SERVICE_UNAVAILABLE, html::unavailable()),
    }
}

fn bad_request(code: StatusCode) -> Response<Full<Bytes>> {
    page(code, html::bad_request())
}

/// Parse an `application/x-www-form-urlencoded` body into the known
/// fields. An unknown or repeated field is a bad request.
pub fn parse_form(body: &[u8]) -> Option<Form> {
    let mut form = Form::default();
    let mut seen: Vec<String> = Vec::new();
    for (key, value) in form_urlencoded::parse(body) {
        let key = key.into_owned();
        if seen.contains(&key) {
            return None;
        }
        let value = Zeroizing::new(value.into_owned());
        match key.as_str() {
            "token" => form.token = value,
            "pin" => form.pin = value,
            "pin_confirm" => form.pin_confirm = Some(value),
            "claim_code" => form.claim_code = Some(value),
            "nonce" => form.nonce = value,
            _ => return None,
        }
        seen.push(key);
    }
    Some(form)
}

fn same_origin(headers: &HeaderMap) -> bool {
    match headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        None => true,
        Some(site) => matches!(site, "same-origin" | "none"),
    }
}

fn is_form(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded"))
}

fn health<L: VaultLink>(server: &Server<L>) -> Response<Full<Bytes>> {
    let h = server.app.health();
    let sync = if h.last_revocation_sync == 0 {
        "never".to_string()
    } else {
        server.app.now().saturating_sub(h.last_revocation_sync).max(0).to_string()
    };
    let text = format!("ok\nunreported_failures {}\nrevocation_sync_age_secs {sync}\n", h.unreported_failures);
    respond(StatusCode::OK, "text/plain; charset=utf-8", Bytes::from(text))
}

/// Route one request whose body has been read.
pub async fn route<L: VaultLink>(
    server: &Server<L>,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    body: Zeroizing<Vec<u8>>,
    peer: SocketAddr,
) -> Response<Full<Bytes>> {
    let Some((_, allowed)) = ROUTES.iter().find(|(p, _)| *p == path) else {
        return page(StatusCode::NOT_FOUND, html::not_found());
    };
    if method != allowed {
        // GET /s/reveal and friends: refused, and nothing is consumed.
        let mut resp = page(StatusCode::METHOD_NOT_ALLOWED, html::bad_request());
        let allow = if *allowed == Method::GET { "GET" } else { "POST" };
        resp.headers_mut().insert(header::ALLOW, HeaderValue::from_static(allow));
        return resp;
    }
    match path {
        "/s" => return page(StatusCode::OK, html::start()),
        "/healthz" => return health(server),
        _ => {}
    }
    if !same_origin(headers) {
        return bad_request(StatusCode::FORBIDDEN);
    }
    if !is_form(headers) {
        return bad_request(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if !server.limiter.allow(peer.ip(), server.app.now()) {
        let mut resp = page(StatusCode::TOO_MANY_REQUESTS, html::wait(60));
        resp.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(60u64));
        return resp;
    }
    let Some(form) = parse_form(&body) else {
        return bad_request(StatusCode::BAD_REQUEST);
    };
    drop(body);
    let client = peer.ip().to_string();
    let outcome = match path {
        "/s/open" => server.app.open(&form),
        "/s/pin" => server.app.pin(form, &client).await,
        _ => server.app.reveal(form, &client).await,
    };
    render(outcome, server.app.reveal_hide_secs())
}

async fn serve_request<L: VaultLink>(
    server: &Server<L>,
    req: Request<Incoming>,
    peer: SocketAddr,
) -> Response<Full<Bytes>> {
    let (parts, incoming) = req.into_parts();
    let body = if parts.method == Method::POST {
        match tokio::time::timeout(BODY_TIMEOUT, Limited::new(incoming, MAX_FORM_BYTES).collect()).await {
            Ok(Ok(collected)) => Zeroizing::new(Vec::<u8>::from(collected.to_bytes())),
            Ok(Err(_)) => return bad_request(StatusCode::PAYLOAD_TOO_LARGE),
            Err(_) => return bad_request(StatusCode::REQUEST_TIMEOUT),
        }
    } else {
        Zeroizing::new(Vec::new())
    };
    route(server, &parts.method, parts.uri.path(), &parts.headers, body, peer).await
}

/// Accept TLS connections on `listener` until `shutdown` completes.
pub async fn serve<L: VaultLink>(
    server: Arc<Server<L>>,
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    shutdown: impl Future<Output = ()>,
) {
    let acceptor = TlsAcceptor::from(tls);
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    tokio::pin!(shutdown);
    loop {
        let (tcp, peer) = tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok(pair) => pair,
                Err(e) => {
                    log::warn!("accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            // Over the connection cap: close at once rather than queue.
            drop(tcp);
            continue;
        };
        let acceptor = acceptor.clone();
        let server = server.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(stream)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await else {
                return;
            };
            let service = service_fn(move |req| {
                let server = server.clone();
                async move { Ok::<_, Infallible>(serve_request(&server, req, peer).await) }
            });
            let mut builder = http1::Builder::new();
            builder.timer(TokioTimer::new()).header_read_timeout(HEADER_TIMEOUT).keep_alive(true);
            let _ = builder.serve_connection(TokioIo::new(stream), service).await;
        });
    }
    log::info!("listener closed");
}

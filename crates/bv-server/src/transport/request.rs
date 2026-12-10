//! The request a handler sees: method, URI, headers, the matched path
//! segments, the application data, and what the listener knew about the
//! connection (socket peer, TLS client chain, whether it is TLS at all).

use std::{
    any::{Any, TypeId},
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
};

use cookie::Cookie;
use http::{header, Extensions, HeaderMap, Method, Uri, Version};

use crate::Connection;

/// Typed application data, looked up by exact type (`web::Data<T>` is
/// stored and found as `web::Data<T>`).
#[derive(Default)]
pub struct AppData {
    map: HashMap<TypeId, Box<dyn Any + Send + Sync>>,
}

impl AppData {
    pub fn insert<T: Any + Send + Sync>(&mut self, value: T) {
        self.map.insert(TypeId::of::<T>(), Box::new(value));
    }

    pub fn get<T: Any>(&self) -> Option<&T> {
        self.map.get(&TypeId::of::<T>()).and_then(|v| v.downcast_ref::<T>())
    }
}

/// What the listener a request arrived on is: TLS or not, and the address
/// it is bound to. Set by the listener, never derived from a header.
#[derive(Debug, Clone, Copy)]
pub struct AppConfig {
    secure: bool,
    local_addr: SocketAddr,
}

impl AppConfig {
    pub fn new(secure: bool, local_addr: SocketAddr) -> Self {
        Self { secure, local_addr }
    }

    /// Whether the listener terminates TLS.
    pub fn secure(&self) -> bool {
        self.secure
    }

    /// The address the listener is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

/// The socket peer as the listener accepted it.
#[derive(Debug, Clone, Copy)]
pub struct PeerAddr(pub SocketAddr);

/// The dynamic segments a route pattern captured, as they appear in the
/// (partially decoded) matched path.
#[derive(Debug, Clone, Default)]
pub struct Params {
    segments: Vec<(String, String)>,
}

impl Params {
    pub(crate) fn push(&mut self, name: &str, value: &str) {
        self.segments.push((name.to_string(), value.to_string()));
    }

    /// The captured value of segment `name`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.segments.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    pub fn len(&self) -> usize {
        self.segments.len()
    }

    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &str> {
        self.segments.iter().map(|(_, v)| v.as_str())
    }
}

/// Body limits in force for the matched resource.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub payload: usize,
    pub json: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { payload: super::body::DEFAULT_PAYLOAD_LIMIT, json: super::body::DEFAULT_JSON_LIMIT }
    }
}

struct Inner {
    method: Method,
    uri: Uri,
    version: Version,
    headers: HeaderMap,
    extensions: Extensions,
    match_info: Params,
    app_data: Arc<AppData>,
    limits: Limits,
    peer_addr: Option<SocketAddr>,
    conn: Option<Connection>,
    app_config: AppConfig,
}

/// A request, cheap to clone: handlers and extractors share one.
#[derive(Clone)]
pub struct HttpRequest(Arc<Inner>);

/// Why the `Cookie` header could not be read.
#[derive(Debug)]
pub struct CookieParseError;

/// The listener address a request with no `AppConfig` is judged on: not a
/// loopback address, so a missing marker can never open a loopback-only
/// gate.
const UNKNOWN_LISTENER: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0));

impl HttpRequest {
    pub(crate) fn new(parts: http::request::Parts, match_info: Params, app_data: Arc<AppData>, limits: Limits) -> Self {
        let http::request::Parts { method, uri, version, headers, mut extensions, .. } = parts;
        let conn = extensions.remove::<Connection>();
        let peer_addr = extensions.get::<PeerAddr>().map(|p| p.0);
        let app_config =
            extensions.get::<AppConfig>().copied().unwrap_or_else(|| AppConfig::new(false, UNKNOWN_LISTENER));
        HttpRequest(Arc::new(Inner {
            method,
            uri,
            version,
            headers,
            extensions,
            match_info,
            app_data,
            limits,
            peer_addr,
            conn,
            app_config,
        }))
    }

    pub fn method(&self) -> &Method {
        &self.0.method
    }

    pub fn uri(&self) -> &Uri {
        &self.0.uri
    }

    pub fn version(&self) -> Version {
        self.0.version
    }

    /// The request path as sent, without percent-decoding.
    pub fn path(&self) -> &str {
        self.0.uri.path()
    }

    pub fn query_string(&self) -> &str {
        self.0.uri.query().unwrap_or_default()
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.0.headers
    }

    pub fn extensions(&self) -> &Extensions {
        &self.0.extensions
    }

    /// The segments the matched route pattern captured.
    pub fn match_info(&self) -> &Params {
        &self.0.match_info
    }

    /// Application data of type `T`, if registered.
    pub fn app_data<T: Any>(&self) -> Option<&T> {
        self.0.app_data.get::<T>()
    }

    pub(crate) fn limits(&self) -> Limits {
        self.0.limits
    }

    /// The socket peer the listener accepted.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.0.peer_addr
    }

    /// Connection data the listener captured at accept time (the socket
    /// addresses and the TLS client chain): [`Connection`].
    pub fn conn_data<T: Any>(&self) -> Option<&T> {
        self.0.conn.as_ref().and_then(|c| (c as &dyn Any).downcast_ref::<T>())
    }

    pub fn app_config(&self) -> &AppConfig {
        &self.0.app_config
    }

    /// Every cookie the `Cookie` headers carry, percent-decoded; a header
    /// that is not UTF-8 fails the whole read, an unparsable pair is skipped.
    pub fn cookies(&self) -> Result<Vec<Cookie<'static>>, CookieParseError> {
        let mut cookies = Vec::new();
        for value in self.0.headers.get_all(header::COOKIE) {
            let s = std::str::from_utf8(value.as_bytes()).map_err(|_| CookieParseError)?;
            for pair in s.split(';').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                if let Ok(cookie) = Cookie::parse_encoded(pair) {
                    cookies.push(cookie.into_owned());
                }
            }
        }
        Ok(cookies)
    }

    /// The first cookie called `name`.
    pub fn cookie(&self, name: &str) -> Option<Cookie<'static>> {
        self.cookies().ok()?.into_iter().find(|c| c.name() == name)
    }
}

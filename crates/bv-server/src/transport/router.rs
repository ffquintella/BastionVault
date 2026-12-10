//! The route table as a service. Matching is actix-web 4's, which the route
//! inventory's order depends on: services are tried in registration order on
//! the path with every `%XX` decoded except `%2F`, `%25` and `%2B`; a scope
//! that matches its prefix answers 404 itself when none of its resources
//! match; a resource whose path matches but has no route for the method
//! answers 405 with `Allow`; nothing matching is the app default.

use std::{
    convert::Infallible,
    sync::Arc,
    task::{Context, Poll},
};

use axum::body::Body;
use http::{header, HeaderValue, Method, StatusCode};
use regex::Regex;

use super::{
    body::Payload,
    extract::{boxed_handler, BoxFuture, BoxedHandler, FromRequest, Handler},
    request::{AppData, HttpRequest, Limits, Params},
    response::{HttpResponse, Responder},
    web::{JsonConfig, PayloadConfig},
};

/// Decode every valid `%XX` except those whose byte is in `protected`
/// (ASCII only); invalid sequences pass through; the result is lossy UTF-8.
fn requote(path: &str, protected: &[u8]) -> String {
    let bytes = path.as_bytes();
    if !bytes.contains(&b'%') {
        return path.to_string();
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                let ch = ((hi as u8) << 4) | lo as u8;
                if !(ch < 128 && protected.contains(&ch)) {
                    out.push(ch);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The path routes are matched against.
pub(crate) fn match_path(path: &str) -> String {
    requote(path, b"%/+")
}

/// A captured segment fully decoded, as `web::Path` hands it over.
pub(crate) fn percent_decode_lossy(segment: &str) -> String {
    requote(segment, b"")
}

/// A resource path pattern: literal text, `{name}` (one segment) and
/// `{name:.*}` (the rest of the path).
#[derive(Clone)]
enum Pattern {
    Static(String),
    Dynamic { regex: Regex, names: Vec<String> },
}

impl Pattern {
    fn parse(pattern: &str) -> Self {
        if !pattern.contains('{') {
            return Pattern::Static(pattern.to_string());
        }
        let mut re = String::from("(?s-m)^");
        let mut names = Vec::new();
        let mut rest = pattern;
        while let Some(open) = rest.find('{') {
            re.push_str(&regex::escape(&rest[..open]));
            let close = rest[open..].find('}').map(|c| c + open).expect("route pattern with an unclosed `{`");
            let param = &rest[open + 1..close];
            let (name, segment) = match param.split_once(':') {
                Some((name, custom)) => (name, custom.to_string()),
                None => (param, "[^/]+".to_string()),
            };
            re.push_str(&format!("(?P<{name}>{segment})"));
            names.push(name.to_string());
            rest = &rest[close + 1..];
        }
        re.push_str(&regex::escape(rest));
        re.push('$');
        Pattern::Dynamic { regex: Regex::new(&re).expect("route pattern compiles"), names }
    }

    fn matches(&self, path: &str) -> Option<Params> {
        match self {
            Pattern::Static(p) => (p == path).then(Params::default),
            Pattern::Dynamic { regex, names } => {
                let caps = regex.captures(path)?;
                let mut params = Params::default();
                for name in names {
                    params.push(name, caps.name(name).map(|m| m.as_str()).unwrap_or(""));
                }
                Some(params)
            }
        }
    }
}

/// One method guard and the handler behind it.
#[derive(Clone)]
pub struct Route {
    method: Option<Method>,
    handler: Option<BoxedHandler>,
}

impl Route {
    pub(crate) fn with_method(method: Method) -> Self {
        Route { method: Some(method), handler: None }
    }

    pub(crate) fn any() -> Self {
        Route { method: None, handler: None }
    }

    /// Bind `handler` to this route.
    pub fn to<H, Args>(self, handler: H) -> Route
    where
        H: Handler<Args>,
        Args: FromRequest + Send + 'static,
        H::Output: Responder + 'static,
    {
        self.handler(handler)
    }

    pub(crate) fn handler<H, Args>(mut self, handler: H) -> Route
    where
        H: Handler<Args>,
        Args: FromRequest + Send + 'static,
        H::Output: Responder + 'static,
    {
        self.handler = Some(boxed_handler(handler));
        self
    }

    fn call(&self, req: HttpRequest, payload: Payload) -> BoxFuture<HttpResponse> {
        match &self.handler {
            Some(handler) => handler(req, payload),
            None => Box::pin(async { HttpResponse::new(StatusCode::NOT_FOUND) }),
        }
    }
}

/// What a resource guard sees: the request line and headers.
pub struct RequestHead {
    pub method: Method,
    headers: http::HeaderMap,
}

impl RequestHead {
    pub fn headers(&self) -> &http::HeaderMap {
        &self.headers
    }
}

/// The argument of a resource guard.
pub struct GuardContext<'a> {
    head: &'a RequestHead,
}

impl GuardContext<'_> {
    pub fn head(&self) -> &RequestHead {
        self.head
    }
}

type Guard = Arc<dyn Fn(&GuardContext<'_>) -> bool + Send + Sync>;

/// A resource guard from a closure: a resource whose guard refuses is
/// skipped, as if not registered, and matching moves on.
pub fn fn_guard(f: impl Fn(&GuardContext<'_>) -> bool + Send + Sync + 'static) -> Guard {
    Arc::new(f)
}

#[derive(Clone, Copy, Default)]
struct LimitOverrides {
    payload: Option<usize>,
    json: Option<usize>,
}

/// Per-resource or per-scope configuration a route table sets.
pub trait ResourceData {
    #[doc(hidden)]
    fn apply(self, overrides: &mut LimitOverridesHandle<'_>);
}

/// Opaque handle `ResourceData` writes through.
pub struct LimitOverridesHandle<'a>(&'a mut LimitOverrides);

impl ResourceData for PayloadConfig {
    fn apply(self, overrides: &mut LimitOverridesHandle<'_>) {
        overrides.0.payload = Some(self.limit);
    }
}

impl ResourceData for JsonConfig {
    fn apply(self, overrides: &mut LimitOverridesHandle<'_>) {
        overrides.0.json = Some(self.limit);
    }
}

/// A path pattern and its routes.
#[derive(Clone)]
pub struct Resource {
    path: String,
    pattern: Pattern,
    routes: Vec<Route>,
    guard: Option<Guard>,
    default: Option<Route>,
    limits: LimitOverrides,
}

impl Resource {
    pub(crate) fn new(path: &str) -> Self {
        Resource {
            path: path.to_string(),
            pattern: Pattern::parse(path),
            routes: Vec::new(),
            guard: None,
            default: None,
            limits: LimitOverrides::default(),
        }
    }

    /// Add a route; routes are tried in order.
    pub fn route(mut self, route: Route) -> Self {
        self.routes.push(route);
        self
    }

    /// Set a body limit for this resource.
    pub fn app_data(mut self, data: impl ResourceData) -> Self {
        data.apply(&mut LimitOverridesHandle(&mut self.limits));
        self
    }

    /// Answer a method no route names with `route` instead of 405.
    pub fn default_service(mut self, route: Route) -> Self {
        self.default = Some(route);
        self
    }

    pub fn guard(mut self, guard: Guard) -> Self {
        self.guard = Some(guard);
        self
    }

    fn call(&self, req: HttpRequest, payload: Payload) -> BoxFuture<HttpResponse> {
        let mut registered: Vec<&Method> = Vec::new();
        for route in &self.routes {
            match &route.method {
                None => return route.call(req, payload),
                Some(m) if m == req.method() => return route.call(req, payload),
                Some(m) => {
                    if !registered.contains(&m) {
                        registered.push(m);
                    }
                }
            }
        }
        if let Some(default) = &self.default {
            return default.call(req, payload);
        }
        let mut resp = HttpResponse::new(StatusCode::METHOD_NOT_ALLOWED);
        if !registered.is_empty() {
            let allow = registered.iter().map(|m| m.as_str()).collect::<Vec<_>>().join(", ");
            if let Ok(value) = HeaderValue::from_str(&allow) {
                resp.headers_mut().insert(header::ALLOW, value);
            }
        }
        Box::pin(async move { resp })
    }
}

/// A path prefix and the resources below it.
#[derive(Clone)]
pub struct Scope {
    prefix: String,
    resources: Vec<Resource>,
    limits: LimitOverrides,
}

impl Scope {
    pub(crate) fn new(prefix: &str) -> Self {
        Scope { prefix: prefix.to_string(), resources: Vec::new(), limits: LimitOverrides::default() }
    }

    /// Add a resource below the prefix.
    pub fn service(mut self, resource: Resource) -> Self {
        self.resources.push(resource);
        self
    }

    /// Add a single-route resource below the prefix.
    pub fn route(mut self, path: &str, route: Route) -> Self {
        let mut resource = Resource::new(path);
        resource.routes.push(route);
        self.resources.push(resource);
        self
    }

    /// Set a body limit for every resource below the prefix.
    pub fn app_data(mut self, data: impl ResourceData) -> Self {
        data.apply(&mut LimitOverridesHandle(&mut self.limits));
        self
    }

    /// The rest of `path` below the prefix, at a segment boundary.
    fn strip<'p>(&self, path: &'p str) -> Option<&'p str> {
        let rest = path.strip_prefix(self.prefix.as_str())?;
        (rest.is_empty() || rest.starts_with('/')).then_some(rest)
    }
}

#[derive(Clone)]
enum Service {
    Scope(Scope),
    Resource(Resource),
}

/// What `init_service`-style functions register into.
#[derive(Default)]
pub struct ServiceConfig {
    services: Vec<Service>,
}

/// A scope or a resource.
pub trait IntoService {
    #[doc(hidden)]
    fn into_service(self) -> ServiceHandle;
}

#[doc(hidden)]
pub struct ServiceHandle(Service);

impl IntoService for Scope {
    fn into_service(self) -> ServiceHandle {
        ServiceHandle(Service::Scope(self))
    }
}

impl IntoService for Resource {
    fn into_service(self) -> ServiceHandle {
        ServiceHandle(Service::Resource(self))
    }
}

impl ServiceConfig {
    /// Register a scope or resource after those already registered.
    pub fn service(&mut self, service: impl IntoService) -> &mut Self {
        self.services.push(service.into_service().0);
        self
    }
}

/// How a request was routed.
enum Routed<'a> {
    Resource(&'a Resource, Params, Limits),
    Default,
}

struct Table {
    services: Vec<Service>,
    default: Option<Route>,
    data: Arc<AppData>,
}

impl Table {
    fn resolve(&self, path: &str, head: &RequestHead) -> Routed<'_> {
        let ctx = GuardContext { head };
        for service in &self.services {
            match service {
                Service::Scope(scope) => {
                    let Some(rest) = scope.strip(path) else { continue };
                    for resource in &scope.resources {
                        if let Some(params) = resource.pattern.matches(rest) {
                            if resource.guard.as_ref().is_none_or(|g| g(&ctx)) {
                                return Routed::Resource(resource, params, limits(&[resource.limits, scope.limits]));
                            }
                        }
                    }
                    return Routed::Default;
                }
                Service::Resource(resource) => {
                    if let Some(params) = resource.pattern.matches(path) {
                        if resource.guard.as_ref().is_none_or(|g| g(&ctx)) {
                            return Routed::Resource(resource, params, limits(&[resource.limits]));
                        }
                    }
                }
            }
        }
        Routed::Default
    }

    fn call(&self, req: http::Request<Body>) -> BoxFuture<http::Response<Body>> {
        let (parts, body) = req.into_parts();
        let path = match_path(parts.uri.path());
        let head = RequestHead { method: parts.method.clone(), headers: parts.headers.clone() };
        let payload = Payload::Stream(body);
        let fut = match self.resolve(&path, &head) {
            Routed::Resource(resource, params, limits) => {
                let req = HttpRequest::new(parts, params, self.data.clone(), limits);
                resource.call(req, payload)
            }
            Routed::Default => {
                let req = HttpRequest::new(parts, Params::default(), self.data.clone(), Limits::default());
                match &self.default {
                    Some(route) => route.call(req, payload),
                    None => Box::pin(async { HttpResponse::new(StatusCode::NOT_FOUND) }),
                }
            }
        };
        Box::pin(async move { fut.await.into_http() })
    }
}

/// The innermost override wins; unset limits take the extractor defaults.
fn limits(layers: &[LimitOverrides]) -> Limits {
    let mut out = Limits::default();
    if let Some(p) = layers.iter().find_map(|l| l.payload) {
        out.payload = p;
    }
    if let Some(j) = layers.iter().find_map(|l| l.json) {
        out.json = j;
    }
    out
}

/// The tower service at the bottom of the middleware stack.
#[derive(Clone)]
struct Dispatch(Arc<Table>);

impl tower::Service<http::Request<Body>> for Dispatch {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = std::pin::Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        let fut = self.0.call(req);
        Box::pin(async move { Ok(fut.await) })
    }
}

/// A middleware layer, applied to the router in `wrap` order (the last
/// wrapped is outermost, as in actix).
pub type Layer = fn(axum::Router) -> axum::Router;

/// The application: data, routes, the default service and middleware.
pub struct App {
    data: AppData,
    services: Vec<Service>,
    default: Option<Route>,
    layers: Vec<Layer>,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

/// Application data every request can see, middleware included.
#[derive(Clone)]
pub(crate) struct SharedAppData(pub Arc<AppData>);

impl App {
    pub fn new() -> Self {
        App { data: AppData::default(), services: Vec::new(), default: None, layers: Vec::new() }
    }

    /// Register application data, found by its exact type.
    pub fn app_data<T: std::any::Any + Send + Sync>(mut self, value: T) -> Self {
        self.data.insert(value);
        self
    }

    /// Register routes through `f`, after those already registered.
    pub fn configure(mut self, f: impl FnOnce(&mut ServiceConfig)) -> Self {
        let mut cfg = ServiceConfig::default();
        f(&mut cfg);
        self.services.extend(cfg.services);
        self
    }

    /// Register a single-route resource at `path`.
    pub fn route(mut self, path: &str, route: Route) -> Self {
        let mut resource = Resource::new(path);
        resource.routes.push(route);
        self.services.push(Service::Resource(resource));
        self
    }

    /// What answers a request no service matches (built-in: empty 404).
    pub fn default_service(mut self, route: Route) -> Self {
        self.default = Some(route);
        self
    }

    /// Wrap the application in a middleware layer.
    pub fn wrap(mut self, layer: Layer) -> Self {
        self.layers.push(layer);
        self
    }

    /// The full pattern (scope prefix and resource path) of the resource
    /// `path` routes to, ignoring guards and methods.
    pub fn match_pattern(&self, path: &str) -> Option<String> {
        for service in &self.services {
            match service {
                Service::Scope(scope) => {
                    if let Some(rest) = scope.strip(path) {
                        return scope
                            .resources
                            .iter()
                            .find(|r| r.pattern.matches(rest).is_some())
                            .map(|r| format!("{}{}", scope.prefix, r.path));
                    }
                }
                Service::Resource(resource) => {
                    if resource.pattern.matches(path).is_some() {
                        return Some(resource.path.clone());
                    }
                }
            }
        }
        None
    }

    /// The application as an axum router, middleware applied.
    pub fn into_router(self) -> axum::Router {
        let data = Arc::new(self.data);
        let table = Table { services: self.services, default: self.default, data: data.clone() };
        let mut router = axum::Router::new().fallback_service(Dispatch(Arc::new(table)));
        for layer in self.layers {
            router = layer(router);
        }
        router.layer(axum::Extension(SharedAppData(data)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_decodes_everything_but_slash_percent_and_plus() {
        assert_eq!(match_path("/v1/sys/heal%74h"), "/v1/sys/health");
        assert_eq!(match_path("/v1/sys%2Fhealth"), "/v1/sys%2Fhealth");
        assert_eq!(match_path("/a%25b%2Bc%2fd"), "/a%25b%2Bc%2fd");
        assert_eq!(match_path("/a%zz%4"), "/a%zz%4");
        assert_eq!(match_path("/a%C3%A9"), "/a\u{e9}");
        assert_eq!(match_path("/a%FF"), "/a\u{fffd}");
        assert_eq!(percent_decode_lossy("a%2Fb%25c%2Bd"), "a/b%c+d");
    }

    #[test]
    fn patterns_match_like_actix() {
        let p = Pattern::parse("/plugins/{name}/config");
        assert_eq!(p.matches("/plugins/x/config").unwrap().get("name"), Some("x"));
        assert!(p.matches("/plugins//config").is_none());
        assert!(p.matches("/plugins/a/b/config").is_none());
        let tail = Pattern::parse("/policy/{name:.*}");
        assert_eq!(tail.matches("/policy/").unwrap().get("name"), Some(""));
        assert_eq!(tail.matches("/policy/a/b").unwrap().get("name"), Some("a/b"));
        assert_eq!(tail.matches("/policy/a\nb").unwrap().get("name"), Some("a\nb"));
        assert!(Pattern::parse("/health").matches("/health/").is_none());
        let scope = Scope::new("/v1/sys");
        assert_eq!(scope.strip("/v1/sys"), Some(""));
        assert_eq!(scope.strip("/v1/sys/x"), Some("/x"));
        assert_eq!(scope.strip("/v1/system"), None);
        assert_eq!(scope.strip("/v1/sys%2Fx"), None);
    }
}

//! In-process request helpers for unit tests: build a request, run it
//! through an [`App`]'s real middleware and route table with
//! `tower::ServiceExt::oneshot`, read the answer.

use std::{any::Any, net::SocketAddr, sync::Arc};

use axum::body::Body;
use bytes::Bytes;
use cookie::Cookie;
use http::{HeaderMap, Method, StatusCode};
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

use super::{
    request::{AppConfig, AppData, HttpRequest, Limits, Params, PeerAddr},
    router::App,
    TryIntoHeaderPair,
};

/// The listener a test request claims to arrive on: plaintext, loopback.
fn test_app_config() -> AppConfig {
    AppConfig::new(false, SocketAddr::from(([127, 0, 0, 1], 8080)))
}

/// A request under construction.
pub struct TestRequest {
    method: Method,
    uri: String,
    headers: HeaderMap,
    cookies: Vec<Cookie<'static>>,
    params: Params,
    peer_addr: Option<SocketAddr>,
    app_data: AppData,
    payload: Bytes,
}

impl Default for TestRequest {
    fn default() -> Self {
        TestRequest {
            method: Method::GET,
            uri: "/".to_string(),
            headers: HeaderMap::new(),
            cookies: Vec::new(),
            params: Params::default(),
            peer_addr: None,
            app_data: AppData::default(),
            payload: Bytes::new(),
        }
    }
}

impl TestRequest {
    pub fn get() -> Self {
        Self::default()
    }

    pub fn post() -> Self {
        Self::default().method(Method::POST)
    }

    pub fn method(mut self, method: Method) -> Self {
        self.method = method;
        self
    }

    pub fn uri(mut self, uri: &str) -> Self {
        self.uri = uri.to_string();
        self
    }

    pub fn insert_header(mut self, pair: impl TryIntoHeaderPair) -> Self {
        let (name, value) = pair.try_into_pair().expect("valid test header");
        self.headers.insert(name, value);
        self
    }

    pub fn append_header(mut self, pair: impl TryIntoHeaderPair) -> Self {
        let (name, value) = pair.try_into_pair().expect("valid test header");
        self.headers.append(name, value);
        self
    }

    pub fn cookie(mut self, cookie: Cookie<'_>) -> Self {
        self.cookies.push(cookie.into_owned());
        self
    }

    /// A matched path segment, for a request built with `to_http_request`.
    pub fn param(mut self, name: &str, value: &str) -> Self {
        self.params.push(name, value);
        self
    }

    pub fn peer_addr(mut self, addr: SocketAddr) -> Self {
        self.peer_addr = Some(addr);
        self
    }

    /// Application data, for a request built with `to_http_request`.
    pub fn app_data<T: Any + Send + Sync>(mut self, data: T) -> Self {
        self.app_data.insert(data);
        self
    }

    pub fn set_payload(mut self, payload: impl Into<Bytes>) -> Self {
        self.payload = payload.into();
        self
    }

    /// A JSON body, with `Content-Type: application/json`.
    pub fn set_json(mut self, value: impl serde::Serialize) -> Self {
        self.payload = Bytes::from(serde_json::to_vec(&value).expect("serializable test body"));
        self.headers.insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static("application/json"));
        self
    }

    fn into_parts(mut self) -> (http::request::Parts, Bytes, Params, AppData) {
        if !self.cookies.is_empty() {
            let value = self.cookies.iter().map(|c| c.stripped().encoded().to_string()).collect::<Vec<_>>().join("; ");
            self.headers.insert(http::header::COOKIE, value.parse().expect("valid cookie header"));
        }
        let mut req = http::Request::builder().method(self.method).uri(&self.uri).body(()).expect("valid test request");
        *req.headers_mut() = self.headers;
        req.extensions_mut().insert(test_app_config());
        if let Some(peer) = self.peer_addr {
            req.extensions_mut().insert(PeerAddr(peer));
        }
        let (parts, ()) = req.into_parts();
        (parts, self.payload, self.params, self.app_data)
    }

    /// The request a handler sees, without routing it.
    pub fn to_http_request(self) -> HttpRequest {
        let (parts, _, params, data) = self.into_parts();
        HttpRequest::new(parts, params, Arc::new(data), Limits::default())
    }

    /// The request as the listener hands it to the application.
    pub fn to_request(self) -> http::Request<Body> {
        let (parts, payload, _, _) = self.into_parts();
        http::Request::from_parts(parts, Body::from(payload))
    }
}

/// An application ready to take requests.
pub struct TestService(axum::Router);

pub async fn init_service(app: App) -> TestService {
    TestService(app.into_router())
}

/// A response with its body unread.
pub struct ServiceResponse(http::Response<Body>);

impl ServiceResponse {
    pub fn status(&self) -> StatusCode {
        self.0.status()
    }

    pub fn headers(&self) -> &HeaderMap {
        self.0.headers()
    }
}

pub async fn call_service(app: &TestService, req: http::Request<Body>) -> ServiceResponse {
    let resp = app.0.clone().oneshot(req).await.expect("the router is infallible");
    ServiceResponse(resp)
}

pub async fn read_body(resp: ServiceResponse) -> Bytes {
    resp.0.into_body().collect().await.expect("a readable body").to_bytes()
}

pub async fn call_and_read_body_json<T: serde::de::DeserializeOwned>(app: &TestService, req: http::Request<Body>) -> T {
    let body = read_body(call_service(app, req).await).await;
    serde_json::from_slice(&body).expect("a JSON body")
}

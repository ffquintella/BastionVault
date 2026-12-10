//! Responses, the errors that render as responses, and the conversion of a
//! handler's return value into one. Defaults (`text/plain; charset=utf-8`
//! error bodies, `application/json` for `.json()`) are actix-web 4's.

use std::{fmt, sync::Mutex};

use axum::body::Body;
use bytes::Bytes;
use cookie::Cookie;
use http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use serde::Serialize;

use super::request::HttpRequest;

/// The `Debug` text of the error a response was rendered from; the access
/// log prints it at debug level, as actix's `Logger` did.
#[derive(Debug, Clone)]
pub(crate) struct ResponseErrorDebug(pub String);

/// A response ready to send. The body is buffered: no handler streams one,
/// and a buffered body keeps the response `Sync` for the audit helpers that
/// hold a `&Result<HttpResponse, _>` across an await.
pub struct HttpResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    error: Option<String>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse").field("status", &self.status).field("headers", &self.headers).finish()
    }
}

macro_rules! status_constructors {
    ($($name:ident => $status:ident),* $(,)?) => {
        $(
            #[allow(non_snake_case)]
            pub fn $name() -> HttpResponseBuilder {
                HttpResponseBuilder::new(StatusCode::$status)
            }
        )*
    };
}

impl HttpResponse {
    pub fn new(status: StatusCode) -> Self {
        HttpResponse { status, headers: HeaderMap::new(), body: Bytes::new(), error: None }
    }

    pub fn build(status: StatusCode) -> HttpResponseBuilder {
        HttpResponseBuilder::new(status)
    }

    status_constructors! {
        Ok => OK,
        NoContent => NO_CONTENT,
        Found => FOUND,
        NotModified => NOT_MODIFIED,
        BadRequest => BAD_REQUEST,
        Forbidden => FORBIDDEN,
        NotFound => NOT_FOUND,
        MethodNotAllowed => METHOD_NOT_ALLOWED,
        TooManyRequests => TOO_MANY_REQUESTS,
        InternalServerError => INTERNAL_SERVER_ERROR,
        ServiceUnavailable => SERVICE_UNAVAILABLE,
    }

    /// Render `error` as its response, remembering it for the access log.
    pub fn from_error(error: impl Into<Error>) -> Self {
        let error = error.into();
        let mut resp = error.error_response();
        resp.error = Some(format!("{error:?}"));
        resp
    }

    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    /// The body.
    pub fn body_bytes(&self) -> &Bytes {
        &self.body
    }

    /// The body, consuming the response.
    pub fn into_body(self) -> Bytes {
        self.body
    }

    /// The `http` response hyper sends.
    pub fn into_http(self) -> http::Response<Body> {
        let mut resp = http::Response::new(Body::from(self.body));
        *resp.status_mut() = self.status;
        *resp.headers_mut() = self.headers;
        if let Some(error) = self.error {
            resp.extensions_mut().insert(ResponseErrorDebug(error));
        }
        resp
    }
}

/// A header name and value, each convertible the way actix's
/// `insert_header((name, value))` accepted them.
pub trait TryIntoHeaderPair {
    fn try_into_pair(self) -> Result<(HeaderName, HeaderValue), String>;
}

/// A header value from the types the handlers pass.
pub trait TryIntoHeaderValue {
    fn try_into_value(self) -> Result<HeaderValue, String>;
}

impl TryIntoHeaderValue for HeaderValue {
    fn try_into_value(self) -> Result<HeaderValue, String> {
        Ok(self)
    }
}

impl TryIntoHeaderValue for &HeaderValue {
    fn try_into_value(self) -> Result<HeaderValue, String> {
        Ok(self.clone())
    }
}

impl TryIntoHeaderValue for &str {
    fn try_into_value(self) -> Result<HeaderValue, String> {
        HeaderValue::from_str(self).map_err(|e| e.to_string())
    }
}

impl TryIntoHeaderValue for String {
    fn try_into_value(self) -> Result<HeaderValue, String> {
        HeaderValue::try_from(self).map_err(|e| e.to_string())
    }
}

impl TryIntoHeaderValue for &String {
    fn try_into_value(self) -> Result<HeaderValue, String> {
        HeaderValue::from_str(self).map_err(|e| e.to_string())
    }
}

macro_rules! numeric_header_value {
    ($($t:ty),*) => {
        $(impl TryIntoHeaderValue for $t {
            fn try_into_value(self) -> Result<HeaderValue, String> {
                Ok(HeaderValue::from(self))
            }
        })*
    };
}

numeric_header_value!(u16, u32, u64, usize, i16, i32, i64, isize);

impl<V: TryIntoHeaderValue> TryIntoHeaderPair for (HeaderName, V) {
    fn try_into_pair(self) -> Result<(HeaderName, HeaderValue), String> {
        Ok((self.0, self.1.try_into_value()?))
    }
}

impl<V: TryIntoHeaderValue> TryIntoHeaderPair for (&HeaderName, V) {
    fn try_into_pair(self) -> Result<(HeaderName, HeaderValue), String> {
        Ok((self.0.clone(), self.1.try_into_value()?))
    }
}

impl<V: TryIntoHeaderValue> TryIntoHeaderPair for (&str, V) {
    fn try_into_pair(self) -> Result<(HeaderName, HeaderValue), String> {
        let name = HeaderName::try_from(self.0).map_err(|e| e.to_string())?;
        Ok((name, self.1.try_into_value()?))
    }
}

impl<V: TryIntoHeaderValue> TryIntoHeaderPair for (String, V) {
    fn try_into_pair(self) -> Result<(HeaderName, HeaderValue), String> {
        let name = HeaderName::try_from(self.0).map_err(|e| e.to_string())?;
        Ok((name, self.1.try_into_value()?))
    }
}

/// Builds an [`HttpResponse`]. A header that does not convert makes the
/// finished response a 500, as actix's builder did.
pub struct HttpResponseBuilder {
    status: StatusCode,
    headers: HeaderMap,
    err: Option<String>,
}

#[derive(Debug)]
struct HeaderError(String);

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl ResponseError for HeaderError {}

impl HttpResponseBuilder {
    pub fn new(status: StatusCode) -> Self {
        HttpResponseBuilder { status, headers: HeaderMap::new(), err: None }
    }

    /// Set a header, replacing any value it had.
    pub fn insert_header(&mut self, pair: impl TryIntoHeaderPair) -> &mut Self {
        match pair.try_into_pair() {
            Ok((name, value)) => {
                self.headers.insert(name, value);
            }
            Err(e) => self.err = Some(e),
        }
        self
    }

    /// Add a header value, keeping any it had.
    pub fn append_header(&mut self, pair: impl TryIntoHeaderPair) -> &mut Self {
        match pair.try_into_pair() {
            Ok((name, value)) => {
                self.headers.append(name, value);
            }
            Err(e) => self.err = Some(e),
        }
        self
    }

    pub fn content_type(&mut self, value: impl TryIntoHeaderValue) -> &mut Self {
        match value.try_into_value() {
            Ok(value) => {
                self.headers.insert(header::CONTENT_TYPE, value);
            }
            Err(e) => self.err = Some(e),
        }
        self
    }

    /// Append a `Set-Cookie` for `cookie`, formatted by the `cookie` crate.
    pub fn cookie(&mut self, cookie: Cookie<'_>) -> &mut Self {
        self.append_header((header::SET_COOKIE, cookie.to_string()))
    }

    fn take(&mut self) -> (StatusCode, HeaderMap, Option<String>) {
        (self.status, std::mem::take(&mut self.headers), self.err.take())
    }

    /// The response with `body`.
    pub fn body(&mut self, body: impl Into<Bytes>) -> HttpResponse {
        let (status, headers, err) = self.take();
        if let Some(err) = err {
            return HttpResponse::from_error(HeaderError(err));
        }
        HttpResponse { status, headers, body: body.into(), error: None }
    }

    /// The response with `value` as its JSON body; `application/json`
    /// unless a content type is already set.
    pub fn json(&mut self, value: impl Serialize) -> HttpResponse {
        match serde_json::to_string(&value) {
            Ok(body) => {
                if !self.headers.contains_key(header::CONTENT_TYPE) {
                    self.headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
                }
                self.body(body)
            }
            Err(err) => HttpResponse::from_error(JsonSerializeError(err)),
        }
    }

    /// The response with no body.
    pub fn finish(&mut self) -> HttpResponse {
        self.body(Bytes::new())
    }
}

/// A builder is a ready handler result, so `web::to(HttpResponse::NotFound)`
/// is a handler: it finishes the response with no body.
impl std::future::Future for HttpResponseBuilder {
    type Output = HttpResponse;

    fn poll(mut self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<HttpResponse> {
        std::task::Poll::Ready(self.finish())
    }
}

#[derive(Debug)]
struct JsonSerializeError(serde_json::Error);

impl fmt::Display for JsonSerializeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl ResponseError for JsonSerializeError {}

/// An error that renders as a response.
pub trait ResponseError: fmt::Debug + fmt::Display {
    fn status_code(&self) -> StatusCode {
        StatusCode::INTERNAL_SERVER_ERROR
    }

    /// The status, `text/plain; charset=utf-8`, and the `Display` text.
    fn error_response(&self) -> HttpResponse {
        let mut resp = HttpResponse::new(self.status_code());
        resp.headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
        resp.body = Bytes::from(self.to_string());
        resp
    }
}

/// Any [`ResponseError`], boxed: what extractors fail with.
pub struct Error {
    cause: Box<dyn ResponseError + Send + Sync>,
}

impl Error {
    pub fn error_response(&self) -> HttpResponse {
        self.cause.error_response()
    }

    pub fn as_response_error(&self) -> &(dyn ResponseError + Send + Sync) {
        self.cause.as_ref()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.cause, f)
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.cause, f)
    }
}

impl<T: ResponseError + Send + Sync + 'static> From<T> for Error {
    fn from(err: T) -> Self {
        Error { cause: Box::new(err) }
    }
}

/// An error whose response is a ready-made one (`InternalError::from_response`).
pub struct InternalError {
    cause: String,
    response: Mutex<Option<HttpResponse>>,
}

impl InternalError {
    pub fn from_response(cause: impl fmt::Display, response: HttpResponse) -> Self {
        InternalError { cause: cause.to_string(), response: Mutex::new(Some(response)) }
    }
}

impl fmt::Debug for InternalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.cause)
    }
}

impl fmt::Display for InternalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.cause)
    }
}

impl ResponseError for InternalError {
    fn error_response(&self) -> HttpResponse {
        let stored = self.response.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
        stored.unwrap_or_else(|| HttpResponse::new(StatusCode::INTERNAL_SERVER_ERROR))
    }
}

/// A handler's return value, turned into the response to send.
pub trait Responder {
    fn respond_to(self, req: &HttpRequest) -> HttpResponse;
}

impl Responder for HttpResponse {
    fn respond_to(self, _req: &HttpRequest) -> HttpResponse {
        self
    }
}

impl Responder for HttpResponseBuilder {
    fn respond_to(mut self, _req: &HttpRequest) -> HttpResponse {
        self.finish()
    }
}

impl<R: Responder, E: Into<Error>> Responder for Result<R, E> {
    fn respond_to(self, req: &HttpRequest) -> HttpResponse {
        match self {
            Ok(r) => r.respond_to(req),
            Err(e) => HttpResponse::from_error(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use cookie::{time::OffsetDateTime, Cookie, SameSite};

    use super::*;

    fn set_cookies(resp: &HttpResponse) -> Vec<&str> {
        resp.headers().get_all(header::SET_COOKIE).iter().map(|v| v.to_str().unwrap()).collect()
    }

    /// The auth cookie keeps the attributes, their order and the date format
    /// actix-web (cookie 0.16) gave it.
    #[test]
    fn set_cookie_is_formatted_as_before() {
        let expires = OffsetDateTime::UNIX_EPOCH + cookie::time::Duration::days(1);
        let auth = Cookie::build(("token", "hvs.abc")).path("/").expires(expires).build();
        let resp = HttpResponse::NoContent().cookie(auth).finish();
        assert_eq!(set_cookies(&resp), ["token=hvs.abc; Path=/; Expires=Fri, 02 Jan 1970 00:00:00 GMT"]);

        let removal = Cookie::build(("__Host-x", "v"))
            .path("/")
            .secure(true)
            .http_only(true)
            .same_site(SameSite::Lax)
            .max_age(cookie::time::Duration::ZERO)
            .build();
        let resp = HttpResponse::Ok().cookie(removal).insert_header(("x-a", "1")).finish();
        assert_eq!(set_cookies(&resp), ["__Host-x=v; HttpOnly; SameSite=Lax; Secure; Path=/; Max-Age=0"]);
    }

    #[test]
    fn json_sets_its_content_type_unless_one_is_set() {
        let resp = HttpResponse::Ok().json(serde_json::json!({"a": 1}));
        assert_eq!(resp.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(resp.body_bytes().as_ref(), br#"{"a":1}"#);
        let resp = HttpResponse::Ok().content_type("text/plain").json(1);
        assert_eq!(resp.headers()[header::CONTENT_TYPE], "text/plain");
    }

    #[test]
    fn a_header_that_does_not_convert_makes_a_500() {
        let resp = HttpResponse::Ok().insert_header(("bad header", "x")).finish();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}

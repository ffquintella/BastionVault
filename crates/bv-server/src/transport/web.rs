//! Extractor types and route-table constructors, under the names the
//! handlers spell them: `web::Data`, `web::Bytes`, `web::Json`, `web::Path`,
//! `web::Query`, `web::Payload`, and `web::resource` / `web::scope` /
//! `web::get` ... for the route builder.

use std::{fmt, ops::Deref, sync::Arc};

use futures_util::future::{ready, Ready};
use http::{Method, StatusCode};
use serde::de::DeserializeOwned;

pub use bytes::Bytes;

pub use super::router::{Resource, Route, Scope, ServiceConfig};
use super::{
    body::{self, BodyLimitExceeded, Payload as RawPayload, PayloadError},
    extract::{BoxFuture, FromRequest, Handler},
    request::HttpRequest,
    response::{Error, Responder, ResponseError},
};

/// Shared application data, registered with `App::app_data(Data::new(..))`
/// and extracted by type.
pub struct Data<T: ?Sized>(Arc<T>);

impl<T> Data<T> {
    pub fn new(value: T) -> Self {
        Data(Arc::new(value))
    }
}

impl<T: ?Sized> Data<T> {
    pub fn get_ref(&self) -> &T {
        self.0.as_ref()
    }

    pub fn into_inner(self) -> Arc<T> {
        self.0
    }
}

impl<T: ?Sized> Clone for Data<T> {
    fn clone(&self) -> Self {
        Data(self.0.clone())
    }
}

impl<T: ?Sized> Deref for Data<T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.0.as_ref()
    }
}

/// The 500 a handler gets when the data it asks for was never registered.
#[derive(Debug)]
struct DataNotConfigured;

impl fmt::Display for DataNotConfigured {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Requested application data is not configured correctly. View/enable debug logs for more details.")
    }
}

impl ResponseError for DataNotConfigured {}

impl<T: ?Sized + Send + Sync + 'static> FromRequest for Data<T> {
    type Error = Error;
    type Future = Ready<Result<Self, Error>>;

    fn from_request(req: &HttpRequest, _payload: &mut RawPayload) -> Self::Future {
        match req.app_data::<Data<T>>() {
            Some(data) => ready(Ok(data.clone())),
            None => {
                log::debug!(
                    "Failed to extract `Data<{}>` for `{}` handler. For the Data extractor to work correctly, wrap \
                     the data with `Data::new()` and pass it to `App::app_data()`. Ensure that types align in both \
                     the set and retrieve calls.",
                    std::any::type_name::<T>(),
                    req.path()
                );
                ready(Err(DataNotConfigured.into()))
            }
        }
    }
}

impl FromRequest for Bytes {
    type Error = Error;
    type Future = BoxFuture<Result<Self, Error>>;

    fn from_request(req: &HttpRequest, payload: &mut RawPayload) -> Self::Future {
        let limit = req.limits().payload;
        let headers = req.headers().clone();
        let payload = payload.take();
        Box::pin(async move { body::read_bytes(&headers, payload, limit).await.map_err(Error::from) })
    }
}

/// A JSON body, deserialized; refused unless the request declares JSON.
pub struct Json<T>(pub T);

impl<T> Json<T> {
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for Json<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: DeserializeOwned + Send + 'static> FromRequest for Json<T> {
    type Error = Error;
    type Future = BoxFuture<Result<Self, Error>>;

    fn from_request(req: &HttpRequest, payload: &mut RawPayload) -> Self::Future {
        let limit = req.limits().json;
        let headers = req.headers().clone();
        let path = req.path().to_string();
        let payload = payload.take();
        Box::pin(
            async move { body::read_json::<T>(&headers, &path, payload, limit).await.map(Json).map_err(Error::from) },
        )
    }
}

/// The matched path segments, percent-decoded, deserialized into `T`.
pub struct Path<T>(T);

impl<T> Path<T> {
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for Path<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: fmt::Debug> fmt::Debug for Path<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A path that does not deserialize: 404, as an unmatched route would be.
#[derive(Debug)]
struct PathError(serde::de::value::Error);

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Path deserialize error: {}", self.0)
    }
}

impl ResponseError for PathError {
    fn status_code(&self) -> StatusCode {
        StatusCode::NOT_FOUND
    }
}

impl<T: DeserializeOwned + Send + 'static> FromRequest for Path<T> {
    type Error = Error;
    type Future = Ready<Result<Self, Error>>;

    fn from_request(req: &HttpRequest, _payload: &mut RawPayload) -> Self::Future {
        let decoded: Vec<String> = req.match_info().values().map(super::router::percent_decode_lossy).collect();
        let result = if decoded.len() == 1 {
            T::deserialize(serde::de::value::StringDeserializer::<serde::de::value::Error>::new(
                decoded.into_iter().next().unwrap_or_default(),
            ))
        } else {
            T::deserialize(serde::de::value::SeqDeserializer::<_, serde::de::value::Error>::new(decoded.into_iter()))
        };
        ready(result.map(Path).map_err(|e| {
            log::debug!("Failed during Path extractor deserialization. Request path: {:?}", req.path());
            Error::from(PathError(e))
        }))
    }
}

/// A query string, deserialized.
pub struct Query<T>(T);

/// A query string that does not deserialize.
#[derive(Debug)]
pub struct QueryPayloadError(serde::de::value::Error);

impl fmt::Display for QueryPayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Query deserialize error: {}", self.0)
    }
}

impl ResponseError for QueryPayloadError {
    fn status_code(&self) -> StatusCode {
        StatusCode::BAD_REQUEST
    }
}

impl<T: DeserializeOwned> Query<T> {
    pub fn from_query(query: &str) -> Result<Self, QueryPayloadError> {
        serde_urlencoded::from_str::<T>(query).map(Query).map_err(QueryPayloadError)
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for Query<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

/// The raw body as a stream, undecoded and unlimited until read.
pub struct Payload(RawPayload);

impl Payload {
    /// The body if it fits in `limit` bytes; `Err` when it does not,
    /// `Ok(Err)` when it could not be read.
    pub async fn to_bytes_limited(self, limit: usize) -> Result<Result<Bytes, PayloadError>, BodyLimitExceeded> {
        body::to_bytes_limited(self.0, limit).await
    }
}

impl FromRequest for Payload {
    type Error = Error;
    type Future = Ready<Result<Self, Error>>;

    fn from_request(_req: &HttpRequest, payload: &mut RawPayload) -> Self::Future {
        ready(Ok(Payload(payload.take())))
    }
}

/// The `web::Bytes` limit for a resource or scope.
#[derive(Debug, Clone, Copy)]
pub struct PayloadConfig {
    pub(crate) limit: usize,
}

impl Default for PayloadConfig {
    fn default() -> Self {
        PayloadConfig { limit: body::DEFAULT_PAYLOAD_LIMIT }
    }
}

impl PayloadConfig {
    pub fn limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }
}

/// The `web::Json` limit for a resource or scope.
#[derive(Debug, Clone, Copy)]
pub struct JsonConfig {
    pub(crate) limit: usize,
}

impl Default for JsonConfig {
    fn default() -> Self {
        JsonConfig { limit: body::DEFAULT_JSON_LIMIT }
    }
}

impl JsonConfig {
    pub fn limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }
}

/// A route answering `GET`.
pub fn get() -> Route {
    Route::with_method(Method::GET)
}

/// A route answering `POST`.
pub fn post() -> Route {
    Route::with_method(Method::POST)
}

/// A route answering `PUT`.
pub fn put() -> Route {
    Route::with_method(Method::PUT)
}

/// A route answering `DELETE`.
pub fn delete() -> Route {
    Route::with_method(Method::DELETE)
}

/// A route answering `method`.
pub fn method(method: Method) -> Route {
    Route::with_method(method)
}

/// A route answering every method.
pub fn route() -> Route {
    Route::any()
}

/// A route answering every method with `handler`.
pub fn to<H, Args>(handler: H) -> Route
where
    H: Handler<Args>,
    Args: FromRequest + Send + 'static,
    H::Output: Responder + 'static,
{
    Route::any().handler(handler)
}

/// A resource at `path`.
pub fn resource(path: &str) -> Resource {
    Resource::new(path)
}

/// A scope whose resources sit below `prefix`.
pub fn scope(prefix: &str) -> Scope {
    Scope::new(prefix)
}

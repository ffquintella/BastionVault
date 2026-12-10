//! The HTTP transport the handlers are written against, on axum and hyper.
//! Request, response, extractor and route-table types keep the shapes the
//! handlers were written for under actix-web, so the handler bodies did not
//! change in the move; the semantics they relied on (ordered first-match
//! routing, 405 + `Allow`, body limits, decompression) live here.

pub mod body;
mod extract;
mod request;
mod response;
mod router;
pub mod server;
pub mod web;

#[cfg(test)]
pub mod test;

pub use extract::{FromRequest, Handler};
pub use request::{AppConfig, AppData, CookieParseError, HttpRequest, Params, PeerAddr};
pub use response::{
    Error, HttpResponse, HttpResponseBuilder, Responder, ResponseError, TryIntoHeaderPair, TryIntoHeaderValue,
};
pub use router::{App, Layer, Resource, Route, Scope, ServiceConfig};
pub use server::{HttpServer, Server, ServerHandle};

pub(crate) use response::ResponseErrorDebug;
pub(crate) use router::SharedAppData;

/// The `http` crate's types, under the path the handlers name them.
pub mod http {
    pub use ::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version};
}

/// The `cookie` crate, for `Set-Cookie` values and request cookies.
pub mod cookie {
    pub use ::cookie::{time, Cookie, CookieBuilder, SameSite};
}

/// Lower-level request types.
pub mod dev {
    pub use super::{body::Payload, router::RequestHead};
}

/// Errors that render as responses.
pub mod error {
    pub use super::{
        body::{BodyLimitExceeded, JsonPayloadError, PayloadError},
        response::{Error, InternalError, ResponseError},
        web::QueryPayloadError,
    };
}

/// Resource guards.
pub mod guard {
    pub use super::router::{fn_guard, GuardContext};
}

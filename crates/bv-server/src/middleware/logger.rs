//! The access log: one line per response, written when its body has been
//! sent, in the format and under the log target actix-web's default
//! `Logger` used, so operators' log filters and parsers keep working:
//! `<peer ip> "<request line>" <status> <body bytes> "<Referer>" "<User-Agent>" <seconds>`.

use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Instant,
};

use axum::{body::Body, extract::Request, middleware::Next, response::Response};
use bytes::Bytes;
use http::header;
use http_body::{Body as HttpBody, Frame, SizeHint};

use crate::transport::{PeerAddr, ResponseErrorDebug};

/// Kept from actix-web (`Logger`'s `module_path!()`) for log-filter
/// compatibility; it names no actix code any more.
const TARGET: &str = "actix_web::middleware::logger";

/// Wrap a router in the access log.
pub fn layer(router: axum::Router) -> axum::Router {
    router.layer(axum::middleware::from_fn(logger_middleware))
}

struct Line {
    peer: String,
    request_line: String,
    status: u16,
    referer: String,
    user_agent: String,
    start: Instant,
}

async fn logger_middleware(req: Request, next: Next) -> Response {
    let start = Instant::now();
    let peer = req.extensions().get::<PeerAddr>().map(|p| p.0.ip().to_string()).unwrap_or_else(|| "-".to_string());
    let request_line = match req.uri().query() {
        Some(query) if !query.is_empty() => {
            format!("{} {}?{} {:?}", req.method(), req.uri().path(), query, req.version())
        }
        _ => format!("{} {} {:?}", req.method(), req.uri().path(), req.version()),
    };
    let referer = header_or_dash(req.headers(), header::REFERER);
    let user_agent = header_or_dash(req.headers(), header::USER_AGENT);

    let resp = next.run(req).await;
    if let Some(error) = resp.extensions().get::<ResponseErrorDebug>() {
        log::debug!(target: TARGET, "Error in response: {}", error.0);
    }
    let line = Line { peer, request_line, status: resp.status().as_u16(), referer, user_agent, start };
    let (parts, body) = resp.into_parts();
    Response::from_parts(parts, Body::new(LoggedBody { inner: body, size: 0, line: Some(line) }))
}

fn header_or_dash(headers: &http::HeaderMap, name: header::HeaderName) -> String {
    headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_string).unwrap_or_else(|| "-".to_string())
}

/// The response body, counted as it is sent; logs the line when dropped.
struct LoggedBody {
    inner: Body,
    size: usize,
    line: Option<Line>,
}

impl HttpBody for LoggedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled {
            if let Some(data) = frame.data_ref() {
                self.size += data.len();
            }
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for LoggedBody {
    fn drop(&mut self) {
        if let Some(line) = self.line.take() {
            log::info!(
                target: TARGET,
                "{} \"{}\" {} {} \"{}\" \"{}\" {:.6}",
                line.peer,
                line.request_line,
                line.status,
                self.size,
                line.referer,
                line.user_agent,
                line.start.elapsed().as_secs_f64()
            );
        }
    }
}

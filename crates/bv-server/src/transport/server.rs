//! The listener: TCP accept, optional rustls handshake, hyper HTTP/1.1 and
//! HTTP/2 serving, the connection facts handlers read, and shutdown. The
//! runtime shape and limits are actix-web 4's defaults, kept on purpose: N
//! worker threads, each a current-thread runtime inside a `LocalSet` (the
//! AppRole tidy route calls `spawn_local`); the constants below are the rest.

use std::{
    future::Future,
    io,
    net::{SocketAddr, ToSocketAddrs},
    num::NonZeroUsize,
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use axum::body::Body;
use hyper::body::Incoming;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    server::{conn::auto, graceful::GracefulShutdown},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot, watch, Notify, OwnedSemaphorePermit, Semaphore},
};
use tower::ServiceExt as _;

use super::{
    request::{AppConfig, PeerAddr},
    router::App,
};
use crate::{Connection, TlsClientInfo};

/// Time to receive a request head, and to wait for the next one on a
/// kept-alive HTTP/1 connection; the HTTP/2 ping interval and deadline.
const KEEP_ALIVE_AND_HEAD_TIMEOUT: Duration = Duration::from_secs(5);
/// Time a client has to complete the TLS handshake.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
/// After SIGTERM, how long open connections get to finish.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);
/// TLS handshakes in flight per worker; further ones wait.
const MAX_HANDSHAKES_PER_WORKER: usize = 256;
/// Open connections per worker; past it, accepting pauses.
const MAX_CONNECTIONS_PER_WORKER: usize = 25_600;
const BACKLOG: u32 = 1024;
const MAX_WORKERS: usize = 512;
/// Blocking threads (`spawn_blocking`, e.g. request decompression) for the
/// whole listener: one Tokio runtime's default, shared out across the
/// workers as actix-web did, at least one each.
const BLOCKING_THREAD_BUDGET: usize = 512;
/// HTTP/1 request-head limits: 96 headers, 128 KiB.
const H1_MAX_HEADERS: usize = 96;
const H1_MAX_BUF: usize = 131_072;

struct Listener {
    std: std::net::TcpListener,
    addr: SocketAddr,
    tls: Option<tokio_rustls::TlsAcceptor>,
}

/// Builds and runs the listener for an [`App`].
pub struct HttpServer {
    router: axum::Router,
    listeners: Vec<Listener>,
    workers: usize,
    signals: bool,
}

impl HttpServer {
    pub fn new(app: App) -> Self {
        let workers = std::thread::available_parallelism().map_or(2, NonZeroUsize::get).min(MAX_WORKERS);
        HttpServer { router: app.into_router(), listeners: Vec::new(), workers, signals: true }
    }

    /// Number of worker threads (default: available parallelism, at most 512).
    pub fn workers(mut self, workers: usize) -> Self {
        assert!(workers > 0 && workers <= MAX_WORKERS, "workers must be between 1 and {MAX_WORKERS}");
        self.workers = workers;
        self
    }

    /// Do not stop on SIGINT / SIGTERM / SIGQUIT; for an embedded server
    /// stopped through its [`ServerHandle`].
    pub fn disable_signals(mut self) -> Self {
        self.signals = false;
        self
    }

    /// Listen in plaintext on every address `addrs` resolves to (HTTP/1.1,
    /// and HTTP/2 with prior knowledge). Fails only if none binds.
    pub fn bind(self, addrs: impl ToSocketAddrs) -> io::Result<Self> {
        self.bind_with(addrs, None)
    }

    /// Listen over TLS; the protocol is the one ALPN selects (`h2` or
    /// `http/1.1`), HTTP/1.1 when the client offers none.
    pub fn bind_rustls(self, addrs: impl ToSocketAddrs, mut config: rustls::ServerConfig) -> io::Result<Self> {
        let mut protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        protocols.extend_from_slice(&config.alpn_protocols);
        config.alpn_protocols = protocols;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        self.bind_with(addrs, Some(acceptor))
    }

    fn bind_with(mut self, addrs: impl ToSocketAddrs, tls: Option<tokio_rustls::TlsAcceptor>) -> io::Result<Self> {
        let mut last_err = None;
        let mut bound = false;
        for addr in addrs.to_socket_addrs()? {
            match bind_listener(addr) {
                Ok(std) => {
                    let addr = std.local_addr()?;
                    self.listeners.push(Listener { std, addr, tls: tls.clone() });
                    bound = true;
                }
                Err(err) => last_err = Some(err),
            }
        }
        match (bound, last_err) {
            (true, _) => Ok(self),
            (false, Some(err)) => Err(err),
            (false, None) => Err(io::Error::other("Can not bind to address.")),
        }
    }

    /// The bound addresses (resolving port 0).
    pub fn addrs(&self) -> Vec<SocketAddr> {
        self.listeners.iter().map(|l| l.addr).collect()
    }

    /// Start serving. The returned future completes once the server has
    /// stopped; it must be polled inside a Tokio runtime.
    pub fn run(self) -> Server {
        let (tx, rx) = mpsc::unbounded_channel();
        let handle = ServerHandle { tx };
        Server { handle: handle.clone(), fut: Box::pin(run(self, handle, rx)) }
    }
}

/// A listening socket, made without a runtime so it can be bound before one
/// starts (`SO_REUSEADDR` off Windows, as actix-web set it).
fn bind_listener(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(BACKLOG as i32)?;
    Ok(std::net::TcpListener::from(socket))
}

/// Stops a running [`Server`].
#[derive(Clone)]
pub struct ServerHandle {
    tx: mpsc::UnboundedSender<bool>,
}

impl ServerHandle {
    /// Stop accepting; `graceful` lets open connections finish (up to 30 s),
    /// otherwise they are dropped.
    pub fn stop(&self, graceful: bool) {
        let _ = self.tx.send(graceful);
    }
}

/// A running server; completes when it has stopped.
pub struct Server {
    handle: ServerHandle,
    fut: Pin<Box<dyn Future<Output = io::Result<()>> + Send>>,
}

impl Server {
    pub fn handle(&self) -> ServerHandle {
        self.handle.clone()
    }
}

impl Future for Server {
    type Output = io::Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.fut.as_mut().poll(cx)
    }
}

/// An accepted connection on its way to a worker.
struct Accepted {
    stream: std::net::TcpStream,
    peer: SocketAddr,
    listener_addr: SocketAddr,
    tls: Option<tokio_rustls::TlsAcceptor>,
    _permit: OwnedSemaphorePermit,
}

struct Worker {
    tx: mpsc::UnboundedSender<Accepted>,
    done: oneshot::Receiver<()>,
}

async fn run(server: HttpServer, handle: ServerHandle, mut stop_rx: mpsc::UnboundedReceiver<bool>) -> io::Result<()> {
    let HttpServer { router, listeners, workers, signals } = server;
    log::info!("starting {workers} workers");

    let (shutdown_tx, shutdown_rx) = watch::channel(None::<bool>);
    let mut pool = Vec::with_capacity(workers);
    for idx in 0..workers {
        pool.push(spawn_worker(idx, blocking_threads_per_worker(workers), router.clone(), shutdown_rx.clone())?);
    }
    let senders: Arc<Vec<mpsc::UnboundedSender<Accepted>>> = Arc::new(pool.iter().map(|w| w.tx.clone()).collect());
    let capacity = Arc::new(Semaphore::new(MAX_CONNECTIONS_PER_WORKER * workers));

    let mut accept_tasks = Vec::new();
    for (n, listener) in listeners.into_iter().enumerate() {
        log::info!("starting service: \"http-{}\", workers: {workers}, listening on: {}", listener.addr, listener.addr);
        listener.std.set_nonblocking(true)?;
        let tcp = TcpListener::from_std(listener.std)?;
        let task = accept_loop(tcp, listener.addr, listener.tls, senders.clone(), capacity.clone(), n);
        accept_tasks.push(tokio::spawn(task));
    }

    if signals {
        tokio::spawn(stop_on_signal(handle.clone()));
    }
    drop(handle);

    let graceful = stop_rx.recv().await.unwrap_or(true);
    // Stop accepting first: once these are joined every listening socket is
    // closed, before any open connection is drained or dropped.
    for task in &accept_tasks {
        task.abort();
    }
    for task in accept_tasks {
        let _ = task.await;
    }
    drop(senders);
    let _ = shutdown_tx.send(Some(graceful));
    for worker in pool {
        drop(worker.tx);
        let _ = worker.done.await;
    }
    Ok(())
}

async fn accept_loop(
    listener: TcpListener,
    listener_addr: SocketAddr,
    tls: Option<tokio_rustls::TlsAcceptor>,
    workers: Arc<Vec<mpsc::UnboundedSender<Accepted>>>,
    capacity: Arc<Semaphore>,
    offset: usize,
) {
    let mut next = offset;
    loop {
        let Ok(permit) = capacity.clone().acquire_owned().await else { return };
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) => {
                log::error!("error accepting connection: {err}");
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let stream = match stream.into_std() {
            Ok(stream) => stream,
            Err(err) => {
                log::error!("error accepting connection: {err}");
                continue;
            }
        };
        let accepted = Accepted { stream, peer, listener_addr, tls: tls.clone(), _permit: permit };
        let idx = next % workers.len();
        next = next.wrapping_add(1);
        if workers[idx].send(accepted).is_err() {
            return;
        }
    }
}

#[cfg(unix)]
async fn stop_on_signal(handle: ServerHandle) {
    use tokio::signal::unix::{signal, SignalKind};
    let (Ok(mut int), Ok(mut term), Ok(mut quit)) =
        (signal(SignalKind::interrupt()), signal(SignalKind::terminate()), signal(SignalKind::quit()))
    else {
        log::error!("cannot install the shutdown signal handlers; stop the server through its handle");
        return;
    };
    tokio::select! {
        _ = int.recv() => {
            log::info!("SIGINT received; starting forced shutdown");
            handle.stop(false);
        }
        _ = term.recv() => {
            log::info!("SIGTERM received; starting graceful shutdown");
            handle.stop(true);
        }
        _ = quit.recv() => {
            log::info!("SIGQUIT received; starting forced shutdown");
            handle.stop(false);
        }
    }
}

#[cfg(not(unix))]
async fn stop_on_signal(handle: ServerHandle) {
    if tokio::signal::ctrl_c().await.is_ok() {
        log::info!("SIGINT received; starting forced shutdown");
        handle.stop(false);
    }
}

/// Each worker's share of [`BLOCKING_THREAD_BUDGET`].
fn blocking_threads_per_worker(workers: usize) -> usize {
    (BLOCKING_THREAD_BUDGET / workers.max(1)).max(1)
}

/// A worker's runtime: current-thread, with its share of blocking threads.
fn worker_runtime(blocking_threads: usize) -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(blocking_threads).build()
}

fn spawn_worker(
    idx: usize,
    blocking_threads: usize,
    router: axum::Router,
    shutdown: watch::Receiver<Option<bool>>,
) -> io::Result<Worker> {
    let (tx, rx) = mpsc::unbounded_channel();
    let (done_tx, done) = oneshot::channel();
    // The runtime is built (and dropped) on the worker thread itself: a Tokio
    // runtime must not be dropped from inside another one's async context.
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<io::Result<()>>(1);
    std::thread::Builder::new().name(format!("bv-http-worker-{idx}")).spawn(move || {
        let rt = match worker_runtime(blocking_threads) {
            Ok(rt) => rt,
            Err(err) => {
                let _ = ready_tx.send(Err(err));
                return;
            }
        };
        let _ = ready_tx.send(Ok(()));
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, worker_loop(rx, router, shutdown));
        // A forced stop drops every open connection here, with the LocalSet.
        drop(local);
        let _ = done_tx.send(());
    })?;
    ready_rx.recv().map_err(|_| io::Error::other("an HTTP worker thread exited during startup"))??;
    Ok(Worker { tx, done })
}

async fn worker_loop(
    mut rx: mpsc::UnboundedReceiver<Accepted>,
    router: axum::Router,
    mut shutdown: watch::Receiver<Option<bool>>,
) {
    let graceful = GracefulShutdown::new();
    let handshakes = Rc::new(Semaphore::new(MAX_HANDSHAKES_PER_WORKER));
    loop {
        tokio::select! {
            accepted = rx.recv() => match accepted {
                Some(accepted) => {
                    let watcher = graceful.watcher();
                    tokio::task::spawn_local(serve(accepted, router.clone(), handshakes.clone(), watcher));
                }
                None => break,
            },
            _ = shutdown.changed() => break,
        }
    }
    let stop_gracefully = *shutdown.borrow() != Some(false);
    if stop_gracefully && tokio::time::timeout(SHUTDOWN_TIMEOUT, graceful.shutdown()).await.is_err() {
        log::info!("graceful worker shutdown timed out; dropping the remaining connections");
    }
}

/// Spawns hyper's per-stream tasks on the worker's `LocalSet`, where the
/// connection itself runs.
#[derive(Clone, Copy)]
struct LocalExec;

impl<F> hyper::rt::Executor<F> for LocalExec
where
    F: Future + 'static,
{
    fn execute(&self, fut: F) {
        tokio::task::spawn_local(fut);
    }
}

fn http_builder() -> auto::Builder<LocalExec> {
    let mut builder = auto::Builder::new(LocalExec);
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(KEEP_ALIVE_AND_HEAD_TIMEOUT)
        .keep_alive(true)
        .half_close(true)
        .max_headers(H1_MAX_HEADERS)
        .max_buf_size(H1_MAX_BUF);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(KEEP_ALIVE_AND_HEAD_TIMEOUT)
        .keep_alive_timeout(KEEP_ALIVE_AND_HEAD_TIMEOUT);
    builder
}

async fn serve(
    accepted: Accepted,
    router: axum::Router,
    handshakes: Rc<Semaphore>,
    watcher: hyper_util::server::graceful::Watcher,
) {
    let Accepted { stream, peer, listener_addr, tls, _permit } = accepted;
    let stream = match TcpStream::from_std(stream) {
        Ok(stream) => stream,
        Err(err) => {
            log::debug!("cannot register an accepted connection from {peer}: {err}");
            return;
        }
    };
    let bind = match stream.local_addr() {
        Ok(addr) => addr,
        Err(err) => {
            log::debug!("connection from {peer} closed before it was served: {err}");
            return;
        }
    };
    let ttl = stream.ttl().ok();
    let accepted_at = tokio::time::Instant::now();
    let first_request = Arc::new(Notify::new());

    let Some(acceptor) = tls else {
        // HTTP/2 with prior knowledge or HTTP/1.1, told apart by the first
        // bytes; a client that sends none is dropped after the head timeout.
        let mut stream = stream;
        let (h2, seen) = match tokio::time::timeout(KEEP_ALIVE_AND_HEAD_TIMEOUT, sniff_h2_preface(&mut stream)).await {
            Ok(Ok(sniffed)) => sniffed,
            Ok(Err(err)) => {
                log::debug!("connection from {peer} ended: {err}");
                return;
            }
            Err(_) => {
                log::debug!("connection from {peer} sent no request in time");
                return;
            }
        };
        let conn = Connection { bind, peer, ttl, tls: None };
        let svc = connection_service(router, conn, peer, AppConfig::new(false, listener_addr), first_request.clone());
        let builder = if h2 { http_builder().http2_only() } else { http_builder().http1_only() };
        let io = TokioIo::new(Prefixed { prefix: seen, inner: stream });
        // One head budget from accept: the preface (above) and the first
        // request's HEADERS share it, as one HTTP/1 request head would.
        let deadline = h2.then(|| (accepted_at + KEEP_ALIVE_AND_HEAD_TIMEOUT, first_request));
        drive(watcher.watch(builder.serve_connection(io, svc)), deadline, peer).await;
        return;
    };

    let tls_stream = {
        let Ok(_slot) = handshakes.acquire().await else { return };
        match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
            Ok(Ok(tls_stream)) => tls_stream,
            Ok(Err(err)) => {
                log::debug!("TLS handshake with {peer} failed: {err}");
                return;
            }
            Err(_) => {
                log::debug!("TLS handshake with {peer} timed out");
                return;
            }
        }
    };
    let (_, session) = tls_stream.get_ref();
    let client_cert_chain = session.peer_certificates().map(|certs| certs.to_vec());
    let h2 = session.alpn_protocol() == Some(b"h2");
    let conn = Connection { bind, peer, ttl, tls: Some(TlsClientInfo { client_cert_chain }) };
    let svc = connection_service(router, conn, peer, AppConfig::new(true, listener_addr), first_request.clone());
    let builder = if h2 { http_builder().http2_only() } else { http_builder().http1_only() };
    // From the end of the TLS handshake, as actix-web timed its HTTP/2 handshake.
    let deadline = h2.then(|| (tokio::time::Instant::now() + KEEP_ALIVE_AND_HEAD_TIMEOUT, first_request));
    drive(watcher.watch(builder.serve_connection(TokioIo::new(tls_stream), svc)), deadline, peer).await;
}

/// Serve `conn` to its end. With a deadline (HTTP/2), the connection is
/// dropped unless its first request's HEADERS reach the service by then:
/// hyper's PING keep-alive starts only after the preface and is answered by
/// any live client, so on its own it would keep an idle connection (and its
/// capacity permit) forever. Once a request has arrived the keep-alive rules.
async fn drive<F, E>(conn: F, deadline: Option<(tokio::time::Instant, Arc<Notify>)>, peer: SocketAddr)
where
    F: Future<Output = Result<(), E>>,
    E: std::fmt::Display,
{
    tokio::pin!(conn);
    if let Some((deadline, first_request)) = deadline {
        tokio::select! {
            result = &mut conn => {
                if let Err(err) = result {
                    log::debug!("connection from {peer} ended: {err}");
                }
                return;
            }
            _ = first_request.notified() => {}
            _ = tokio::time::sleep_until(deadline) => {
                log::debug!("connection from {peer} sent no HTTP/2 request in time");
                return;
            }
        }
    }
    if let Err(err) = conn.await {
        log::debug!("connection from {peer} ended: {err}");
    }
}

/// Read until the bytes seen decide the protocol: the full HTTP/2 connection
/// preface, or anything that departs from it (or end of stream).
async fn sniff_h2_preface(stream: &mut TcpStream) -> io::Result<(bool, bytes::Bytes)> {
    use tokio::io::AsyncReadExt as _;
    const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let mut seen = Vec::with_capacity(PREFACE.len());
    let mut chunk = [0u8; 24];
    loop {
        let n = stream.read(&mut chunk[..PREFACE.len() - seen.len()]).await?;
        if n == 0 {
            return Ok((false, seen.into()));
        }
        seen.extend_from_slice(&chunk[..n]);
        if seen[..] != PREFACE[..seen.len()] {
            return Ok((false, seen.into()));
        }
        if seen.len() == PREFACE.len() {
            return Ok((true, seen.into()));
        }
    }
}

/// A stream that first replays bytes already read from it.
struct Prefixed<T> {
    prefix: bytes::Bytes,
    inner: T,
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Prefixed<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            let head = self.prefix.split_to(n);
            buf.put_slice(&head);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Prefixed<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// The router with the connection's facts attached to every request.
fn connection_service(
    router: axum::Router,
    conn: Connection,
    peer: SocketAddr,
    app_config: AppConfig,
    first_request: Arc<Notify>,
) -> impl hyper::service::Service<
    http::Request<Incoming>,
    Response = http::Response<Body>,
    Error = std::convert::Infallible,
    Future = impl Future<Output = Result<http::Response<Body>, std::convert::Infallible>> + 'static,
> + Clone {
    hyper::service::service_fn(move |req: http::Request<Incoming>| {
        first_request.notify_one();
        let head = req.method() == http::Method::HEAD;
        let mut req = req.map(Body::new);
        req.extensions_mut().insert(conn.clone());
        req.extensions_mut().insert(PeerAddr(peer));
        req.extensions_mut().insert(app_config);
        let response = router.clone().oneshot(req);
        async move {
            let mut response = response.await?;
            if head {
                strip_head_body(&mut response);
            }
            Ok(response)
        }
    })
}

/// A `HEAD` answer states the length its `GET` body would have, as actix-web
/// did, and carries no body on any protocol: hyper suppresses it for HTTP/1
/// but sends it as DATA over HTTP/2, and the router serves `HEAD` itself
/// (axum's own `HEAD` handling is bypassed by its fallback service).
fn strip_head_body(response: &mut http::Response<Body>) {
    use http_body::Body as _;
    let status = response.status();
    let may_declare = !(status.is_informational()
        || status == http::StatusCode::NO_CONTENT
        || status == http::StatusCode::NOT_MODIFIED);
    if may_declare && !response.headers().contains_key(http::header::CONTENT_LENGTH) {
        if let Some(len) = response.body().size_hint().exact() {
            response.headers_mut().insert(http::header::CONTENT_LENGTH, http::HeaderValue::from(len));
        }
    }
    *response.body_mut() = Body::empty();
}

/// The listener over real sockets: ALPN (`h2`, `http/1.1`, none), HTTP/2
/// with prior knowledge in plaintext, the TLS client chain and listener kind
/// reaching the handler, the handshake and request-head timeouts, and a
/// graceful stop.
#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, sync::Arc, time::Duration};

    use bytes::Bytes;
    use http_body_util::{BodyExt as _, Empty};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use serde_json::{json, Value};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    use super::super::{web, App, HttpRequest, HttpResponse};
    use super::{HttpServer, ServerHandle};
    use crate::Connection;

    /// What the handler saw of its connection.
    async fn probe(req: HttpRequest) -> HttpResponse {
        let conn = req.conn_data::<Connection>();
        let chain = conn.and_then(|c| c.tls.as_ref()).and_then(|t| t.client_cert_chain.as_ref());
        HttpResponse::Ok().json(json!({
            "version": format!("{:?}", req.version()),
            "secure": req.app_config().secure(),
            "listener_loopback": req.app_config().local_addr().ip().is_loopback(),
            "peer_is_socket_peer": conn.map(|c| Some(c.peer) == req.peer_addr()),
            "tls": conn.map(|c| c.tls.is_some()),
            "chain": chain.map(|certs| certs.iter().map(|c| hex::encode(c.as_ref())).collect::<Vec<_>>()),
        }))
    }

    /// A route that answers every method, `HEAD` included, with a body.
    async fn with_body() -> HttpResponse {
        HttpResponse::Ok().json(json!({ "payload": "x".repeat(64) }))
    }

    fn app() -> App {
        App::new().route("/probe", web::get().to(probe)).route("/any", web::route().to(with_body))
    }

    fn provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    struct Identity {
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    }

    fn identity(name: &str) -> Identity {
        let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
        Identity { cert: ck.cert.der().clone(), key: PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap() }
    }

    /// The production shape: a client certificate is requested, not required,
    /// and trust is left to the cert auth backend.
    fn server_config(server: &Identity) -> rustls::ServerConfig {
        let mut config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(Arc::new(bastion_vault::utils::rustls::OptionalClientAuthVerifier::new()))
            .with_single_cert(vec![server.cert.clone()], server.key.clone_key())
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        config
    }

    fn client_config(server: &Identity, client: Option<&Identity>, alpn: &[&[u8]]) -> rustls::ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(server.cert.clone()).unwrap();
        let builder = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let mut config = match client {
            Some(id) => builder.with_client_auth_cert(vec![id.cert.clone()], id.key.clone_key()).unwrap(),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        config
    }

    fn start(server: HttpServer) -> (SocketAddr, ServerHandle, tokio::task::JoinHandle<std::io::Result<()>>) {
        let addr = server.addrs()[0];
        let running = server.run();
        let handle = running.handle();
        (addr, handle, tokio::spawn(running))
    }

    async fn tls_connect(addr: SocketAddr, config: rustls::ClientConfig) -> tokio_rustls::client::TlsStream<TcpStream> {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        connector.connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap()
    }

    async fn get_h1<IO>(io: IO, uri: &str) -> Value
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await.unwrap();
        tokio::spawn(conn);
        let req = http::Request::get(uri).header("host", "localhost").body(Empty::<Bytes>::new()).unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), 200);
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap()
    }

    async fn get_h2<IO>(io: IO, uri: &str) -> Value
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(io)).await.unwrap();
        tokio::spawn(conn);
        let req = http::Request::get(uri).body(Empty::<Bytes>::new()).unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), 200);
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap()
    }

    #[tokio::test]
    async fn alpn_selects_the_protocol_and_the_handler_sees_the_tls_connection() {
        let server_id = identity("localhost");
        let server = HttpServer::new(app()).disable_signals().workers(2);
        let server = server.bind_rustls("127.0.0.1:0", server_config(&server_id)).unwrap();
        let (addr, handle, task) = start(server);

        // `h2` offered: HTTP/2.
        let tls = tls_connect(addr, client_config(&server_id, None, &[b"h2", b"http/1.1"])).await;
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let seen = get_h2(tls, "https://localhost/probe").await;
        assert_eq!(seen["version"], "HTTP/2.0");
        assert_eq!(seen["secure"], true);
        assert_eq!(seen["tls"], true);
        assert_eq!(seen["listener_loopback"], true);
        assert_eq!(seen["peer_is_socket_peer"], true);
        assert_eq!(seen["chain"], Value::Null, "no client certificate was presented");

        // Only `http/1.1` offered, and no ALPN at all: HTTP/1.1.
        for alpn in [&[&b"http/1.1"[..]][..], &[][..]] {
            let tls = tls_connect(addr, client_config(&server_id, None, alpn)).await;
            let seen = get_h1(tls, "/probe").await;
            assert_eq!(seen["version"], "HTTP/1.1", "{alpn:?}");
            assert_eq!(seen["secure"], true);
        }

        handle.stop(true);
        task.await.unwrap().unwrap();
    }

    /// The cert auth backend reads the chain the handshake verified possession
    /// of; it must arrive intact on both protocols.
    #[tokio::test]
    async fn the_client_certificate_chain_reaches_the_handler() {
        let server_id = identity("localhost");
        let client_id = identity("client.example");
        let server = HttpServer::new(app()).disable_signals().workers(1);
        let server = server.bind_rustls("127.0.0.1:0", server_config(&server_id)).unwrap();
        let (addr, handle, task) = start(server);
        let expected = json!([hex::encode(client_id.cert.as_ref())]);

        let tls = tls_connect(addr, client_config(&server_id, Some(&client_id), &[b"h2"])).await;
        assert_eq!(get_h2(tls, "https://localhost/probe").await["chain"], expected);

        let tls = tls_connect(addr, client_config(&server_id, Some(&client_id), &[b"http/1.1"])).await;
        assert_eq!(get_h1(tls, "/probe").await["chain"], expected);

        handle.stop(false);
        task.await.unwrap().unwrap();
    }

    /// Plaintext serves HTTP/1.1 and HTTP/2 with prior knowledge (actix-web's
    /// `auto_h2c` default), and says it is not TLS.
    #[tokio::test]
    async fn plaintext_serves_http11_and_h2_with_prior_knowledge() {
        let server = HttpServer::new(app()).disable_signals().workers(1).bind("127.0.0.1:0").unwrap();
        let (addr, handle, task) = start(server);

        let seen = get_h1(TcpStream::connect(addr).await.unwrap(), "/probe").await;
        assert_eq!(seen["version"], "HTTP/1.1");
        assert_eq!(seen["secure"], false);
        assert_eq!(seen["tls"], false);
        assert_eq!(seen["chain"], Value::Null);

        let seen = get_h2(TcpStream::connect(addr).await.unwrap(), &format!("http://{addr}/probe")).await;
        assert_eq!(seen["version"], "HTTP/2.0");
        assert_eq!(seen["secure"], false);

        handle.stop(true);
        task.await.unwrap().unwrap();
    }

    /// A client that opens a connection and sends nothing is cut off: after 3 s
    /// in the TLS handshake, after 5 s waiting for a request head.
    #[tokio::test]
    async fn silent_clients_are_disconnected() {
        let server_id = identity("localhost");
        let tls = HttpServer::new(app()).disable_signals().workers(1);
        let tls = tls.bind_rustls("127.0.0.1:0", server_config(&server_id)).unwrap();
        let plain = HttpServer::new(app()).disable_signals().workers(1).bind("127.0.0.1:0").unwrap();
        let (tls_addr, tls_handle, tls_task) = start(tls);
        let (plain_addr, plain_handle, plain_task) = start(plain);

        for (addr, deadline) in [(tls_addr, Duration::from_secs(5)), (plain_addr, Duration::from_secs(8))] {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let mut buf = [0u8; 16];
            let read = tokio::time::timeout(deadline, stream.read(&mut buf)).await;
            assert!(matches!(read, Ok(Ok(0)) | Ok(Err(_))), "{addr}: the server kept a silent connection open");
        }

        // A request that arrives in time is served.
        let mut stream = TcpStream::connect(plain_addr).await.unwrap();
        stream.write_all(b"GET /probe HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").await.unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&answer));

        tls_handle.stop(false);
        plain_handle.stop(false);
        tls_task.await.unwrap().unwrap();
        plain_task.await.unwrap().unwrap();
    }

    /// A graceful stop completes, and the listener no longer accepts.
    #[tokio::test]
    async fn a_stopped_server_releases_its_listener() {
        let server = HttpServer::new(app()).disable_signals().workers(2).bind("127.0.0.1:0").unwrap();
        let (addr, handle, task) = start(server);
        let seen = get_h1(TcpStream::connect(addr).await.unwrap(), "/probe").await;
        assert_eq!(seen["version"], "HTTP/1.1");

        handle.stop(true);
        tokio::time::timeout(Duration::from_secs(10), task).await.expect("graceful stop completes").unwrap().unwrap();
        assert!(TcpStream::connect(addr).await.is_err(), "the listener is closed after the stop");
    }

    /// Finding: every per-CPU worker runtime used to get Tokio's default 512
    /// blocking threads, so 32 workers could grow 16 384 of them under
    /// concurrent compressed bodies. The listener now shares one budget.
    #[test]
    fn the_blocking_thread_budget_is_shared_out_across_workers() {
        assert_eq!(super::blocking_threads_per_worker(1), 512);
        assert_eq!(super::blocking_threads_per_worker(32), 16);
        assert_eq!(super::blocking_threads_per_worker(512), 1);
        assert_eq!(super::blocking_threads_per_worker(0), 512);
        for workers in 1..=super::MAX_WORKERS {
            let each = super::blocking_threads_per_worker(workers);
            assert!(each >= 1 && each * workers <= super::BLOCKING_THREAD_BUDGET, "{workers} workers");
        }

        // The runtime honours its share: six blocking jobs, two at a time.
        let rt = super::worker_runtime(2).unwrap();
        let running = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        rt.block_on(async {
            let jobs: Vec<_> = (0..6)
                .map(|_| {
                    let (running, peak) = (running.clone(), peak.clone());
                    tokio::task::spawn_blocking(move || {
                        use std::sync::atomic::Ordering::SeqCst;
                        let now = running.fetch_add(1, SeqCst) + 1;
                        peak.fetch_max(now, SeqCst);
                        std::thread::sleep(Duration::from_millis(100));
                        running.fetch_sub(1, SeqCst);
                    })
                })
                .collect();
            for job in jobs {
                job.await.unwrap();
            }
        });
        assert_eq!(peak.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// Completes when the server drops an HTTP/2 connection that finished its
    /// handshake (the client answers PINGs) but never sends a request.
    async fn idle_h2_connection_is_dropped<IO>(io: IO) -> bool
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, conn) =
            hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(TokioExecutor::new(), TokioIo::new(io))
                .await
                .unwrap();
        let conn = tokio::spawn(conn);
        let dropped = tokio::time::timeout(Duration::from_secs(9), conn).await.is_ok();
        drop(sender);
        dropped
    }

    /// A connection that sent its first request in time outlives the
    /// first-request deadline.
    async fn used_h2_connection_is_kept<IO>(io: IO, uri: &str)
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(io)).await.unwrap();
        tokio::spawn(conn);
        for round in 0..2 {
            if round == 1 {
                tokio::time::sleep(Duration::from_secs(7)).await;
            }
            sender.ready().await.expect("the connection is still open");
            let req = http::Request::get(uri).body(Empty::<Bytes>::new()).unwrap();
            assert_eq!(sender.send_request(req).await.unwrap().status(), 200, "round {round}");
        }
    }

    /// Finding: after ALPN `h2` (or the plaintext preface) a client could hold
    /// a connection open without ever sending a request. Like actix-web, the
    /// listener now drops it unless the first request's HEADERS arrive within
    /// 5 s; after that the PING keep-alive governs.
    #[tokio::test]
    async fn an_http2_connection_must_send_its_first_request_in_time() {
        let server_id = identity("localhost");
        let tls = HttpServer::new(app()).disable_signals().workers(1);
        let tls = tls.bind_rustls("127.0.0.1:0", server_config(&server_id)).unwrap();
        let plain = HttpServer::new(app()).disable_signals().workers(1).bind("127.0.0.1:0").unwrap();
        let (tls_addr, tls_handle, tls_task) = start(tls);
        let (plain_addr, plain_handle, plain_task) = start(plain);
        let h2 = || client_config(&server_id, None, &[b"h2"]);

        // TLS with `h2` negotiated and not even a preface sent.
        let silent = async {
            let mut tls = tls_connect(tls_addr, h2()).await;
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
            let mut buf = [0u8; 256];
            tokio::time::timeout(Duration::from_secs(9), async {
                while !matches!(tls.read(&mut buf).await, Ok(0) | Err(_)) {}
            })
            .await
            .is_ok()
        };
        let (silent, tls_idle, plain_idle, (), ()) = tokio::join!(
            silent,
            async { idle_h2_connection_is_dropped(tls_connect(tls_addr, h2()).await).await },
            async { idle_h2_connection_is_dropped(TcpStream::connect(plain_addr).await.unwrap()).await },
            async { used_h2_connection_is_kept(tls_connect(tls_addr, h2()).await, "https://localhost/probe").await },
            async {
                let uri = format!("http://{plain_addr}/probe");
                used_h2_connection_is_kept(TcpStream::connect(plain_addr).await.unwrap(), &uri).await
            },
        );
        assert!(silent, "a TLS h2 connection that sent no preface was kept open");
        assert!(tls_idle, "a TLS h2 connection that sent no request was kept open");
        assert!(plain_idle, "a prior-knowledge h2 connection that sent no request was kept open");

        tls_handle.stop(false);
        plain_handle.stop(false);
        tls_task.await.unwrap().unwrap();
        plain_task.await.unwrap().unwrap();
    }

    /// Finding: a `HEAD` answer kept its body, which hyper sends as DATA over
    /// HTTP/2. Every protocol now gets the `GET` length and no body.
    #[tokio::test]
    async fn head_answers_carry_the_length_but_no_body_on_every_protocol() {
        let server_id = identity("localhost");
        let tls = HttpServer::new(app()).disable_signals().workers(1);
        let tls = tls.bind_rustls("127.0.0.1:0", server_config(&server_id)).unwrap();
        let plain = HttpServer::new(app()).disable_signals().workers(1).bind("127.0.0.1:0").unwrap();
        let (tls_addr, tls_handle, tls_task) = start(tls);
        let (plain_addr, plain_handle, plain_task) = start(plain);

        async fn h2_head_and_get<IO>(io: IO, uri: &str) -> (usize, Option<String>, usize)
        where
            IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        {
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(io)).await.unwrap();
            tokio::spawn(conn);
            let get = sender.send_request(http::Request::get(uri).body(Empty::<Bytes>::new()).unwrap()).await.unwrap();
            let get_len = get.into_body().collect().await.unwrap().to_bytes().len();
            sender.ready().await.unwrap();
            let head =
                sender.send_request(http::Request::head(uri).body(Empty::<Bytes>::new()).unwrap()).await.unwrap();
            assert_eq!(head.status(), 200);
            let declared = head.headers().get(http::header::CONTENT_LENGTH).map(|v| v.to_str().unwrap().to_string());
            let body = head.into_body().collect().await.expect("a HEAD answer without DATA").to_bytes();
            (get_len, declared, body.len())
        }

        let tls_io = tls_connect(tls_addr, client_config(&server_id, None, &[b"h2"])).await;
        for (get_len, declared, head_len) in [
            h2_head_and_get(tls_io, "https://localhost/any").await,
            h2_head_and_get(TcpStream::connect(plain_addr).await.unwrap(), &format!("http://{plain_addr}/any")).await,
        ] {
            assert!(get_len > 0);
            assert_eq!(declared, Some(get_len.to_string()));
            assert_eq!(head_len, 0);
        }

        // HTTP/1.1: the same length, nothing after the head.
        let mut stream = TcpStream::connect(plain_addr).await.unwrap();
        stream.write_all(b"HEAD /any HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").await.unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.unwrap();
        let answer = String::from_utf8(answer).unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let expected = serde_json::to_string(&json!({ "payload": "x".repeat(64) })).unwrap().len();
        assert!(head.to_ascii_lowercase().contains(&format!("content-length: {expected}")), "{head}");
        assert_eq!(body, "");

        tls_handle.stop(false);
        plain_handle.stop(false);
        tls_task.await.unwrap().unwrap();
        plain_task.await.unwrap().unwrap();
    }
}

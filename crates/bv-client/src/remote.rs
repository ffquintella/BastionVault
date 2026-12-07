//! [`RemoteBackend`] — talks to a BastionVault HTTP server.
//!
//! Ported from `bastion_vault::api::client::Client` minus the chunks
//! the GUI never uses (the typed `sys` / `auth` / `secret` helpers).
//! The single dispatch method is [`Backend::handle`], which maps an
//! [`Operation`] to a HTTP method and parses the response body into
//! a [`JsonResponse`] for the GUI's command layer.

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
    time::Duration,
};

use async_trait::async_trait;
use http::Request;
use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
use serde_json::{Map, Value};
use ureq::Agent;

/// Characters that must be percent-encoded when embedding an arbitrary
/// string (a resource name, secret key, …) into a URL path segment.
/// Built from `CONTROLS` plus the ASCII characters that `http::Uri`
/// rejects outright (notably the space that broke resource clone) or
/// that carry structural meaning in a URL. `%` is encoded so a literal
/// `%` in a name can't be mistaken for an escape; `/` is encoded so a
/// name can never inject an extra path segment (defensive — `encode_path`
/// splits on `/` first, so segments never contain one).
const PATH_SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'\\')
    .add(b'^')
    .add(b'{')
    .add(b'}')
    .add(b'|')
    .add(b'[')
    .add(b']');

/// Percent-encode each `/`-delimited segment of a URL path. The `/`
/// separators are preserved as path structure; only the characters
/// inside each segment are encoded. Leading/trailing slashes and empty
/// segments are kept verbatim (so `/v1/sys/health` and `resources/`
/// round-trip unchanged). The server's Actix path extractor
/// percent-decodes, so the original bytes reach the route regex intact.
/// The embedded backend never routes through here — it hands the raw
/// logical path straight to `Core`, which is why names with spaces have
/// always worked in embedded mode and must not be double-encoded.
fn encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for (i, seg) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.extend(utf8_percent_encode(seg, PATH_SEGMENT));
    }
    out
}

/// Characters that must be percent-encoded inside a query-string key or
/// value. Same base set as [`PATH_SEGMENT`], plus the characters that carry
/// structural meaning in a query (`&`, `=`) and `+` (which the server decodes
/// back to a space). `/` is *not* encoded — it is legal in a query and
/// encoding it would corrupt values that contain one.
const QUERY_COMPONENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'&')
    .add(b'+')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'\\')
    .add(b'^')
    .add(b'{')
    .add(b'}')
    .add(b'|')
    .add(b'[')
    .add(b']');

/// True for an auth-method login endpoint (`auth/<mount>/login`, optionally
/// namespace-prefixed), which is called without a token. A bare `ends_with
/// ("/login")` test also matched data paths whose last segment is the user's
/// own name, e.g. a resource secret called `login`
/// (`resource/secrets/<res>/login`), and silently dropped the token on them.
fn is_auth_login_path(path: &str) -> bool {
    let segs: Vec<&str> = path.trim_matches('/').split('/').collect();
    let n = segs.len();
    n >= 3 && segs[n - 1] == "login" && segs[n - 3] == "auth"
}

/// Percent-encode a raw query string pair-wise, keeping `&` and `=` as
/// structure and encoding whatever sits inside each key and value. Callers
/// glue selectors onto a logical path unencoded (`secret/data/app?env=us
/// west`), and the server percent-decodes each component again
/// (`bv_logical::parse_query_allowlist`), so this round-trips exactly.
fn encode_query(query: &str) -> String {
    let mut out = String::with_capacity(query.len());
    for (i, pair) in query.split('&').enumerate() {
        if i > 0 {
            out.push('&');
        }
        match pair.split_once('=') {
            Some((k, v)) => {
                out.extend(utf8_percent_encode(k, QUERY_COMPONENT));
                out.push('=');
                out.extend(utf8_percent_encode(v, QUERY_COMPONENT));
            }
            None => out.extend(utf8_percent_encode(pair, QUERY_COMPONENT)),
        }
    }
    out
}

/// Cap on a single response body, in bytes.
///
/// ureq's own default is 10 MB, which is fine for the JSON control
/// surface and far too small for the payload-bearing reads that share
/// it: `rustion/recordings/<id>/blob` returns a session recording
/// base64-wrapped inside the JSON envelope, so a 17.8 MB artifact
/// arrives as ~23.7 MB of body and was rejected before it could be
/// played back.
///
/// The whole body is buffered in RAM (and, for a recording, copied
/// again into the webview), so this stays a bounded number rather than
/// `u64::MAX`: it is the memory-exhaustion guard against a malicious or
/// broken server, and 128 MiB of body is ~96 MiB of artifact. Callers
/// that need a different trade-off set it explicitly via
/// [`RemoteBackendBuilder::with_max_response_bytes`]. Exceeding it is a
/// hard, named error ([`ClientError::ResponseTooLarge`]) — never a
/// truncated body.
pub const DEFAULT_MAX_RESPONSE_BYTES: u64 = 128 * 1024 * 1024;

use crate::{
    backend::Backend,
    discovery::{self, DiscoveryConfig, SrvCandidate, SrvLookup, SystemResolver},
    error::{classify_node_failure, map_body_read, non_json_error_snippet, ClientError},
    health::{self, HealthConfig, Selected},
    tls::ClientTlsConfig,
    types::{JsonResponse, Operation},
};

#[cfg(test)]
mod builder_tests {
    use super::*;
    use crate::discovery::SrvRecord;
    use async_trait::async_trait;

    struct FixedResolver(Vec<SrvRecord>);

    #[async_trait]
    impl SrvLookup for FixedResolver {
        async fn lookup_srv(&self, _label: &str) -> Result<Vec<SrvRecord>, ClientError> {
            Ok(self.0.clone())
        }
    }

    /// Cluster name → SRV → probes. We aim every candidate at a
    /// guaranteed-closed port (TCP/1) so the probes uniformly fail
    /// fast, producing `NoHealthyNode`. The point of the test is
    /// that the *plumbing* works: discovery runs, probes run, pick
    /// runs, and the right error variant comes out.
    #[tokio::test]
    async fn build_with_discovery_emits_no_healthy_node_when_all_probes_fail() {
        let resolver =
            FixedResolver(vec![SrvRecord { target: "127.0.0.1.".into(), port: 1, priority: 10, weight: 50 }]);
        let res = RemoteBackend::builder()
            .with_address("test.invalid")
            .with_health_config(HealthConfig {
                probe_timeout: std::time::Duration::from_millis(200),
                parallelism: 2,
                ..Default::default()
            })
            .build_with_discovery_using(&resolver)
            .await;
        match res {
            Err(ClientError::NoHealthyNode { cluster, .. }) => {
                assert_eq!(cluster, "test.invalid");
            }
            Err(other) => panic!("expected NoHealthyNode, got error: {other}"),
            Ok(_) => panic!("expected NoHealthyNode, got Ok"),
        }
    }

    /// `with_cluster_discovery(false)` opts out — we should get a
    /// fully-formed backend pointed at the literal input without
    /// any SRV traffic or probe overhead.
    #[tokio::test]
    async fn opt_out_path_skips_discovery_entirely() {
        struct PanicResolver;
        #[async_trait]
        impl SrvLookup for PanicResolver {
            async fn lookup_srv(&self, _label: &str) -> Result<Vec<SrvRecord>, ClientError> {
                panic!("resolver must not be called when cluster_discovery=false");
            }
        }
        let be = RemoteBackend::builder()
            .with_address("https://vault.example:9999")
            .with_cluster_discovery(false)
            .build_with_discovery_using(&PanicResolver)
            .await
            .expect("opt-out path should succeed without probing");
        assert_eq!(be.address().as_str(), "https://vault.example:9999");
        assert!(be.selected().is_none());
    }
}

/// HTTP-backed implementation of [`Backend`].
///
/// Cheap to clone — internally just bumps an `Arc` on the
/// connection-pooled `ureq::Agent`. Per-request data (token, body)
/// is passed through `handle`; per-connection data (address, TLS,
/// API version) is set at construction time via
/// [`RemoteBackendBuilder`].
#[derive(Clone)]
pub struct RemoteBackend {
    inner: Arc<RemoteInner>,
}

/// The node the backend is *currently* dialing. Swappable at runtime
/// so the read-failover path (see [`RemoteInner::failover`]) can move a
/// session off a node that just went unavailable without forcing the
/// operator to reconnect. Guarded by an [`RwLock`]: request dispatch
/// takes a read lock to snapshot the address; failover takes a write
/// lock to swap it.
#[derive(Clone)]
struct ActiveNode {
    address: String,
    /// Discovery/selection metadata for the active node, if known.
    /// Carries enough info for log/UI surfacing of "Connected to
    /// <cluster> via <node>, leader, 12 ms". `None` for literal-URL
    /// constructions.
    selected: Option<Selected>,
}

/// Cached cluster topology that powers in-session read failover. Only
/// present when the backend was built with a multi-node candidate set
/// (`>= 2` candidates). Carries everything needed to re-probe and
/// re-pick a node *without* re-resolving SRV — the candidate list is
/// the part that is stable across a leader election; node health and
/// leadership are what we re-measure on failure.
struct Failover {
    /// Every node the cluster resolved to at connect time.
    candidates: Vec<SrvCandidate>,
    /// TLS material reused for the re-probe (same as the request path).
    tls: Option<ClientTlsConfig>,
    /// Probe timeouts/parallelism reused for the re-probe.
    health_cfg: HealthConfig,
    /// Serializes concurrent re-probes so a burst of failing requests
    /// triggers a single re-pick rather than a thundering herd. After
    /// acquiring it a caller re-checks the active address: if another
    /// task already moved us off the dead node, it reuses that pick.
    in_progress: tokio::sync::Mutex<()>,
}

struct RemoteInner {
    /// The node currently being dialed. See [`ActiveNode`].
    active: RwLock<ActiveNode>,
    headers: HashMap<String, String>,
    api_version: u8,
    agent: Agent,
    /// The original input the operator typed (cluster name or
    /// literal URL). Surfaced as `host` in `ClientError::NodeUnavailable`.
    input_label: String,
    /// Cached topology for in-session read failover. `None` disables
    /// failover (single-node / literal-URL backends — nothing to fail
    /// over to).
    failover: Option<Failover>,
    /// Per-response body cap. See [`DEFAULT_MAX_RESPONSE_BYTES`].
    max_response_bytes: u64,
}

#[derive(Clone, Default)]
pub struct RemoteBackendBuilder {
    address: Option<String>,
    headers: HashMap<String, String>,
    api_version: Option<u8>,
    tls: Option<ClientTlsConfig>,
    timeout_connect: Option<Duration>,
    timeout_global: Option<Duration>,
    /// `true` (default) enables SRV-based cluster discovery in
    /// `build_with_discovery`. When `false` (or when `build()` is
    /// used) discovery is bypassed and the address is treated as a
    /// literal URL.
    cluster_discovery: Option<bool>,
    discovery_config: Option<DiscoveryConfig>,
    health_config: Option<HealthConfig>,
    /// Cluster topology to enable in-session read failover. Set
    /// explicitly via [`Self::with_failover_candidates`] (the connect
    /// path, which discovers once and pins the node) or populated
    /// automatically by [`Self::build_with_discovery_using`].
    failover_candidates: Option<Vec<SrvCandidate>>,
    /// When `Some(true)`, honour the system proxy — the OS proxy (macOS
    /// System Settings, the Windows registry, GNOME) resolved via
    /// [`crate::sysproxy`], or the `ALL_PROXY` / `HTTPS_PROXY` /
    /// `HTTP_PROXY` environment variables, which take precedence. When
    /// `Some(false)` / `None` (the default) the proxy is explicitly
    /// cleared in `build()` so a stray proxy never silently reroutes
    /// traffic.
    use_system_proxy: Option<bool>,
    /// Per-response body cap; `None` uses [`DEFAULT_MAX_RESPONSE_BYTES`].
    max_response_bytes: Option<u64>,
}

impl RemoteBackendBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_address<S: Into<String>>(mut self, addr: S) -> Self {
        self.address = Some(addr.into());
        self
    }

    pub fn with_api_version(mut self, version: u8) -> Self {
        self.api_version = Some(version);
        self
    }

    pub fn with_header<K: Into<String>, V: Into<String>>(mut self, key: K, value: V) -> Self {
        self.headers.insert(key.into(), value.into());
        self
    }

    pub fn with_tls_config(mut self, tls: ClientTlsConfig) -> Self {
        self.tls = Some(tls);
        self
    }

    pub fn with_timeout_connect(mut self, d: Duration) -> Self {
        self.timeout_connect = Some(d);
        self
    }

    pub fn with_timeout_global(mut self, d: Duration) -> Self {
        self.timeout_global = Some(d);
        self
    }

    /// Override the per-response body cap (bytes). Raise it for a
    /// consumer that legitimately reads large payloads — session
    /// recordings, plugin assets — and lower it to tighten the
    /// memory-exhaustion guard. See [`DEFAULT_MAX_RESPONSE_BYTES`].
    pub fn with_max_response_bytes(mut self, bytes: u64) -> Self {
        self.max_response_bytes = Some(bytes);
        self
    }

    pub fn with_cluster_discovery(mut self, enabled: bool) -> Self {
        self.cluster_discovery = Some(enabled);
        self
    }

    pub fn with_discovery_config(mut self, cfg: DiscoveryConfig) -> Self {
        self.discovery_config = Some(cfg);
        self
    }

    pub fn with_health_config(mut self, cfg: HealthConfig) -> Self {
        self.health_config = Some(cfg);
        self
    }

    /// Supply the full cluster candidate set so the built backend can
    /// fail read-only requests over to another node in-session (see
    /// [`RemoteBackend`] docs). Used by the connect path, which runs
    /// discovery once to pick the node and then builds the production
    /// backend with discovery disabled (pinned URL) — passing the
    /// candidates here is what lets that pinned backend still recover
    /// from a node loss without a manual reconnect. Failover only
    /// engages when two or more candidates are supplied.
    pub fn with_failover_candidates(mut self, candidates: Vec<SrvCandidate>) -> Self {
        self.failover_candidates = Some(candidates);
        self
    }

    /// Enable or disable honouring the system proxy for the built backend.
    /// Defaults to disabled — see [`RemoteBackendBuilder::use_system_proxy`].
    pub fn with_system_proxy(mut self, enabled: bool) -> Self {
        self.use_system_proxy = Some(enabled);
        self
    }

    /// Run SRV discovery + `/sys/health` probing against the
    /// configured address and return a `RemoteBackend` pinned to
    /// the chosen node. The chosen node is frozen for the lifetime
    /// of the returned backend; transport failures on it surface as
    /// [`ClientError::NodeUnavailable`] and the caller is expected
    /// to call `build_with_discovery` again to pick a new one. This
    /// is the "Sticky session with failover-on-next-open" contract
    /// from the feature spec.
    ///
    /// When `with_cluster_discovery(false)` was set, or when the
    /// configured address is URL-shaped (`https://host:port`), this
    /// short-circuits and behaves exactly like [`Self::build`].
    pub async fn build_with_discovery(self) -> Result<RemoteBackend, ClientError> {
        let resolver = SystemResolver::new();
        self.build_with_discovery_using(&resolver).await
    }

    /// Variant of [`Self::build_with_discovery`] that takes an
    /// explicit resolver. Used by tests to inject a fake.
    pub async fn build_with_discovery_using(self, resolver: &dyn SrvLookup) -> Result<RemoteBackend, ClientError> {
        let input = self.address.clone().unwrap_or_else(|| "https://127.0.0.1:8200".to_string());
        let discovery_enabled = self.cluster_discovery.unwrap_or(true);
        let discovery_cfg = self.discovery_config.clone().unwrap_or_default();
        let health_cfg = self.health_config.clone().unwrap_or_default();
        let tls_for_probe = self.tls.clone();

        if !discovery_enabled {
            // Operator opt-out: act exactly like the synchronous
            // builder, no SRV traffic, no health probes.
            let mut be = self.with_address(input.clone()).build();
            // Even in opt-out mode we record the input label for
            // NodeUnavailable surfacing.
            Arc::get_mut(&mut be.inner).expect("freshly built RemoteBackend has unique Arc").input_label = input;
            return Ok(be);
        }

        let resolved = discovery::resolve(&input, &discovery_cfg, resolver).await?;
        let candidates = resolved.into_candidates();
        if candidates.is_empty() {
            return Err(ClientError::no_healthy_node(input, "no candidates resolved"));
        }

        let probes = health::probe_all(&candidates, &health_cfg, tls_for_probe.as_ref()).await;
        let selected = health::pick(&probes).ok_or_else(|| {
            // Collect a compact diagnostic of what each probe found
            // so the operator's error toast isn't just "none."
            let reasons: Vec<String> = probes.iter().map(|p| format!("{}={:?}", p.candidate.target, p.state)).collect();
            ClientError::no_healthy_node(&input, reasons.join(", "))
        })?;

        let address = selected.candidate.url();
        // Hand the full candidate set to the backend so it can fail
        // read-only requests over to another node in-session.
        let mut be = self.with_failover_candidates(candidates).with_address(address).build();
        // Stash the discovery/selection metadata after the fact
        // (the synchronous build path doesn't know about it).
        let inner = Arc::get_mut(&mut be.inner).expect("freshly built RemoteBackend has unique Arc");
        inner.active.get_mut().expect("freshly built RemoteBackend has un-poisoned lock").selected = Some(selected);
        inner.input_label = input;
        Ok(be)
    }

    pub fn build(self) -> RemoteBackend {
        let mut config_builder = ureq::Agent::config_builder()
            .timeout_connect(Some(self.timeout_connect.unwrap_or(Duration::from_secs(10))))
            .timeout_global(Some(self.timeout_global.unwrap_or(Duration::from_secs(30))))
            .http_status_as_error(false)
            .allow_non_standard_methods(true);

        // Always set a TLS config: with none, ureq falls back to the process
        // default provider, which would allow a classical key exchange.
        config_builder = config_builder.tls_config(match &self.tls {
            Some(tls) => tls.tls_config.clone(),
            None => crate::tls::default_tls_config(),
        });

        // ureq picks up the system proxy from the environment (and the
        // Windows registry) by default; clear it unless the caller opted
        // in so vault traffic isn't silently rerouted through a stray
        // `HTTP(S)_PROXY`. When opted in, also resolve the OS-level proxy
        // ureq can't read on its own (macOS System Settings, GNOME).
        if !self.use_system_proxy.unwrap_or(false) {
            config_builder = config_builder.proxy(None);
        } else if let Some(uri) = crate::sysproxy::system_proxy_uri() {
            match ureq::Proxy::new(&uri) {
                Ok(p) => config_builder = config_builder.proxy(Some(p)),
                Err(e) => log::warn!("ignoring unparseable system proxy '{uri}': {e}"),
            }
        }

        // Debug-only: an explicit interception proxy overrides both the
        // routing decided above and, when the operator supplied a CA or
        // asked for verification off, the TLS configuration. Compiled out
        // unless the `debug_proxy` feature is on; inert unless
        // `BASTION_DEBUG_PROXY` is set. See `bv_client::debug_proxy`.
        #[cfg(feature = "debug_proxy")]
        if let Some(dbg) = crate::debug_proxy::active() {
            config_builder = config_builder.proxy(Some(dbg.proxy.clone()));
            if let Some(tls) = dbg.tls.clone() {
                config_builder = config_builder.tls_config(tls);
            }
        }

        let agent = config_builder.build().new_agent();

        // Strip trailing slashes so `build_url` never emits a double
        // slash when joining a leading-slash path (`https://host:port//v1/...`),
        // which mirrors the legacy `Client::with_addr` normalization and
        // keeps both clients dialing the same well-formed URLs.
        let address = self
            .address
            .map(|a| a.trim_end_matches('/').to_string())
            .unwrap_or_else(|| "https://127.0.0.1:8200".to_string());
        let input_label = address.clone();
        // Enable in-session read failover only when there is somewhere
        // to fail over to (>= 2 candidates). Single-node / literal-URL
        // backends leave this `None`.
        let failover = self.failover_candidates.and_then(|candidates| {
            if candidates.len() >= 2 {
                Some(Failover {
                    candidates,
                    tls: self.tls.clone(),
                    health_cfg: self.health_config.clone().unwrap_or_default(),
                    in_progress: tokio::sync::Mutex::new(()),
                })
            } else {
                None
            }
        });
        RemoteBackend {
            inner: Arc::new(RemoteInner {
                active: RwLock::new(ActiveNode { address, selected: None }),
                headers: self.headers,
                api_version: self.api_version.unwrap_or(1),
                agent,
                input_label,
                failover,
                max_response_bytes: self.max_response_bytes.unwrap_or(DEFAULT_MAX_RESPONSE_BYTES),
            }),
        }
    }
}

impl RemoteBackend {
    pub fn builder() -> RemoteBackendBuilder {
        RemoteBackendBuilder::new()
    }

    /// The URL of the node currently being dialed. Returns an owned
    /// `String` (rather than a borrow) because the active node can be
    /// swapped at runtime by the read-failover path.
    pub fn address(&self) -> String {
        self.inner.active.read().expect("active-node lock poisoned").address.clone()
    }

    /// The discovery result the *currently active* node was selected
    /// from, if any. `None` for backends built via
    /// [`RemoteBackendBuilder::build`] (the legacy literal-URL path);
    /// `Some` for backends built via
    /// [`RemoteBackendBuilder::build_with_discovery`]. Carries the
    /// chosen node + state + RTT for log/UI surfacing. Tracks failover:
    /// after a re-pick it reflects the node now in use.
    pub fn selected(&self) -> Option<Selected> {
        self.inner.active.read().expect("active-node lock poisoned").selected.clone()
    }

    /// Original input the operator typed (cluster name or literal
    /// URL). Used as the `host` field in `NodeUnavailable` so the
    /// error surfaces the operator-facing label rather than the
    /// internal IP we resolved to.
    pub fn input_label(&self) -> &str {
        &self.inner.input_label
    }

    fn api_prefix(&self) -> &'static str {
        match self.inner.api_version {
            2 => "/v2",
            _ => "/v1",
        }
    }

    /// Build a request URL against the node currently being dialed.
    fn build_url(&self, path: &str) -> String {
        self.build_url_with(&self.address(), path)
    }

    /// Build a request URL against an explicit node address. Used by
    /// the failover retry so it dials the freshly-picked node rather
    /// than re-reading the active address (which a racing request may
    /// already be swapping).
    fn build_url_with(&self, address: &str, path: &str) -> String {
        // Callers may glue a query selector onto the logical path
        // (`secret/data/app?env=prod` — the KV-v2 environment read). Split it
        // off before encoding: `?` is in `PATH_SEGMENT`, so leaving it in the
        // path turns the whole selector into part of the secret's name and the
        // read 404s.
        let (raw_path, query) = match path.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path, None),
        };
        let encoded = encode_path(raw_path);
        let url = if raw_path.starts_with('/') {
            format!("{}{}", address, encoded)
        } else {
            format!("{}/{}/{}", address, self.api_prefix().trim_start_matches('/'), encoded)
        };
        match query.filter(|q| !q.is_empty()) {
            Some(q) => format!("{url}?{}", encode_query(q)),
            None => url,
        }
    }
}

impl RemoteBackend {
    /// Issue one request attempt against `address`. Transport-level
    /// failures and sealed-5xx responses are classified into
    /// [`ClientError::NodeUnavailable`] (see
    /// [`crate::error::classify_node_failure`]); everything else passes
    /// through. No retry / failover lives here — see [`Self::dispatch`].
    async fn attempt(
        &self,
        address: &str,
        operation: Operation,
        path: &str,
        body: Option<Map<String, Value>>,
        token: &str,
        namespace: Option<&str>,
    ) -> Result<Option<JsonResponse>, ClientError> {
        let namespace = namespace.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let method = match operation {
            Operation::Read => "GET",
            Operation::Write => "POST",
            Operation::Delete => "DELETE",
            Operation::List => "LIST",
        };

        let url = self.build_url_with(address, path);
        let inner = Arc::clone(&self.inner);
        let token = token.to_string();
        let path_owned = path.to_string();

        // ureq is sync. Park the call on a blocking thread so we
        // don't hold the executor while the network round-trips.
        let host_for_err = inner.input_label.clone();
        let response_result = tokio::task::spawn_blocking(move || {
            let mut builder = Request::builder().method(method).uri(&url).header("Accept", "application/json");

            if !is_auth_login_path(&path_owned) && !token.is_empty() {
                builder = builder.header("X-BastionVault-Token", &token);
            }
            if let Some(ns) = &namespace {
                builder = builder.header("X-BastionVault-Namespace", ns);
            }
            for (k, v) in &inner.headers {
                builder = builder.header(k, v);
            }

            let result = if let Some(payload) = body {
                let bytes = serde_json::to_vec(&payload).map_err(ClientError::from)?;
                let req = builder.header("Content-Type", "application/json").body(bytes).map_err(ClientError::from)?;
                inner.agent.run(req).map_err(ClientError::from)
            } else {
                let req = builder.body(()).map_err(ClientError::from)?;
                inner.agent.run(req).map_err(ClientError::from)
            };

            result.and_then(|mut response| {
                let status = response.status().as_u16();
                // Capture `Retry-After` before the body is consumed. The
                // header itself never reaches the GUI (the Tauri command
                // layer only carries a message string), so a 429 that
                // does not preserve the wait here becomes an error the
                // client cannot back off from intelligently.
                let retry_after = response
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok());
                if status == 204 {
                    return Ok((status, Value::Null, retry_after));
                }
                // Read raw bytes first — some server paths reply with
                // an empty body (notably error responses without an
                // `errors` envelope). serde_json::from_slice on `[]`
                // yields a confusing "EOF while parsing a value at
                // line 1 column 0" that masks the real status code,
                // so treat empty as Null and let the status branch
                // below produce a sensible message.
                // Explicit limit rather than `read_to_vec()`'s 10 MB
                // default: this path also carries payload reads (a
                // base64 recording blob), and an oversized body must
                // come back as `ResponseTooLarge`, not as a transport
                // error the failover path would retry.
                let limit = inner.max_response_bytes;
                let bytes = response
                    .body_mut()
                    .with_config()
                    .limit(limit)
                    .read_to_vec()
                    .map_err(|e| map_body_read(e, limit))?;
                let json = if bytes.iter().all(|b| b.is_ascii_whitespace()) {
                    Value::Null
                } else {
                    match serde_json::from_slice(&bytes) {
                        Ok(v) => v,
                        // A non-2xx reply that is not JSON (a proxy's HTML
                        // page, actix's plain-text 413) must keep its status:
                        // "json: expected value at line 1 column 1" hides it.
                        Err(_) if !(200..300).contains(&status) => Value::String(non_json_error_snippet(&bytes)),
                        Err(e) => return Err(ClientError::from(e)),
                    }
                };
                Ok((status, json, retry_after))
            })
        })
        .await
        .map_err(|e| ClientError::backend(format!("join: {e}")))?
        // Translate transport-level / sealed-shaped failures into
        // `NodeUnavailable` so the caller's sticky-session recovery
        // path can light up a "reconnect" UX instead of a generic
        // error toast. Non-node errors pass through unchanged.
        .map_err(|e| classify_node_failure(&host_for_err, e))?;

        let (status, json, retry_after) = response_result;

        if status == 204 {
            return Ok(None);
        }

        if (200..300).contains(&status) {
            // Server returns `null` body for some success cases —
            // treat as `None`. Otherwise pull out the well-known
            // top-level keys via JsonResponse::from_json.
            if json.is_null() {
                Ok(None)
            } else {
                Ok(Some(JsonResponse::from_json(json)))
            }
        } else {
            // Surface server-side errors with a best-effort message.
            // The HTTP API typically replies with `{"errors":[...]}`
            // so we pull that out when we can.
            let message = match &json {
                Value::Null => format!("HTTP {status} (no body)"),
                Value::String(text) => format!("HTTP {status}: {text}"),
                Value::Object(obj) => obj
                    .get("errors")
                    .and_then(|v| match v {
                        Value::Array(arr) => {
                            Some(arr.iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>().join("; "))
                        }
                        _ => None,
                    })
                    .or_else(|| obj.get("error").and_then(|v| v.as_str().map(String::from)))
                    .unwrap_or_else(|| json.to_string()),
                _ => json.to_string(),
            };
            // Append the server's retry window to the message so the
            // caller can back off by the amount actually asked for. The
            // GUI's request gate parses this `(retry after Ns)` suffix.
            let message = match retry_after {
                Some(secs) if status == 429 => format!("{message} (retry after {secs}s)"),
                _ => message,
            };
            Err(classify_node_failure(&host_for_err, ClientError::server(status, message)))
        }
    }

    /// Dispatch a request with single-shot read failover.
    ///
    /// For idempotent operations ([`Operation::Read`] /
    /// [`Operation::List`]) on a cluster-aware backend, a
    /// [`ClientError::NodeUnavailable`] outcome triggers one re-probe +
    /// re-pick of a different healthy node followed by exactly one
    /// retry. This narrows the deliberate "sticky session" contract:
    ///
    /// * Writes / deletes are **never** auto-retried — a dropped
    ///   connection leaves the commit state ambiguous, so a silent
    ///   retry could double-apply. They keep the explicit-reconnect
    ///   contract and surface `NodeUnavailable` to the caller.
    /// * Single-node / literal-URL backends (`failover.is_none()`) have
    ///   nowhere to move, so they behave exactly as before.
    /// * Node-local streaming surfaces (active-surface watch, asset
    ///   fetch) are dispatched on their own paths and are intentionally
    ///   not covered here.
    async fn dispatch(
        &self,
        operation: Operation,
        path: &str,
        body: Option<Map<String, Value>>,
        token: &str,
        namespace: Option<&str>,
    ) -> Result<Option<JsonResponse>, ClientError> {
        let address = self.address();

        // `body` is consumed by `attempt`; clone for the first try so
        // the original survives for a potential retry. The clone is a
        // small JSON map — negligible next to a network round-trip.
        let first = self.attempt(&address, operation, path, body.clone(), token, namespace).await;

        let node_failed = matches!(&first, Err(e) if e.is_node_unavailable());
        if !node_failed || !Self::is_idempotent(operation) || self.inner.failover.is_none() {
            return first;
        }

        match self.try_failover(&address).await {
            Some(new_address) => {
                log::warn!(
                    "bv-client: node `{address}` unavailable on {operation:?} `{path}`; \
                     failing over to `{new_address}` and retrying once"
                );
                self.attempt(&new_address, operation, path, body, token, namespace).await
            }
            // No distinct healthy node — surface the original failure
            // so the caller's reconnect UX still lights up.
            None => first,
        }
    }

    /// Only side-effect-free operations are safe to transparently
    /// retry on another node.
    fn is_idempotent(op: Operation) -> bool {
        matches!(op, Operation::Read | Operation::List)
    }

    /// Re-probe the cached candidate set and swap the active node to
    /// the best healthy one that is *not* `failed_address`. Returns the
    /// new node URL, or `None` when no distinct healthy node exists (the
    /// caller then surfaces the original error).
    ///
    /// Serialized via the failover mutex so a burst of failing requests
    /// re-picks once; a caller that finds the active node already moved
    /// off `failed_address` reuses that pick without re-probing.
    async fn try_failover(&self, failed_address: &str) -> Option<String> {
        let fo = self.inner.failover.as_ref()?;
        let _guard = fo.in_progress.lock().await;

        // A concurrent failover may have already moved us off the dead
        // node while we waited for the lock — reuse its pick.
        let current = self.address();
        if current != failed_address {
            return Some(current);
        }

        let probes = health::probe_all(&fo.candidates, &fo.health_cfg, fo.tls.as_ref()).await;
        let alternates: Vec<_> = probes.into_iter().filter(|p| p.candidate.url() != failed_address).collect();
        let selected = health::pick(&alternates)?;
        let new_address = selected.candidate.url();
        if new_address == failed_address {
            return None;
        }

        *self.inner.active.write().expect("active-node lock poisoned") =
            ActiveNode { address: new_address.clone(), selected: Some(selected) };
        Some(new_address)
    }
}

#[async_trait]
impl Backend for RemoteBackend {
    async fn handle(
        &self,
        operation: Operation,
        path: &str,
        body: Option<Map<String, Value>>,
        token: &str,
    ) -> Result<Option<JsonResponse>, ClientError> {
        self.dispatch(operation, path, body, token, None).await
    }

    async fn handle_with_namespace(
        &self,
        operation: Operation,
        path: &str,
        body: Option<Map<String, Value>>,
        token: &str,
        namespace: Option<&str>,
    ) -> Result<Option<JsonResponse>, ClientError> {
        self.dispatch(operation, path, body, token, namespace).await
    }

    async fn active_surfaces(
        &self,
        token: &str,
        etag: Option<&str>,
    ) -> Result<crate::backend::SurfaceFetch, ClientError> {
        self.fetch_active_surfaces(token, etag, false, None).await
    }

    async fn active_surfaces_with_namespace(
        &self,
        token: &str,
        etag: Option<&str>,
        namespace: Option<&str>,
    ) -> Result<crate::backend::SurfaceFetch, ClientError> {
        self.fetch_active_surfaces(token, etag, false, namespace).await
    }

    async fn watch_active_surfaces(
        &self,
        token: &str,
        etag: Option<&str>,
    ) -> Result<crate::backend::SurfaceFetch, ClientError> {
        self.fetch_active_surfaces(token, etag, true, None).await
    }

    async fn watch_active_surfaces_with_namespace(
        &self,
        token: &str,
        etag: Option<&str>,
        namespace: Option<&str>,
    ) -> Result<crate::backend::SurfaceFetch, ClientError> {
        self.fetch_active_surfaces(token, etag, true, namespace).await
    }

    async fn fetch_asset(
        &self,
        plugin: &str,
        version: &str,
        sha256: &str,
        token: &str,
    ) -> Result<Option<Vec<u8>>, ClientError> {
        self.do_fetch_asset(plugin, version, sha256, token).await
    }
}

impl RemoteBackend {
    async fn fetch_active_surfaces(
        &self,
        token: &str,
        etag: Option<&str>,
        watch: bool,
        namespace: Option<&str>,
    ) -> Result<crate::backend::SurfaceFetch, ClientError> {
        // Trailing slash + leading slash hygiene matches `build_url`.
        let url = if watch {
            format!("{}?watch=1", self.build_url("sys/plugins/active-surfaces"))
        } else {
            self.build_url("sys/plugins/active-surfaces")
        };
        let inner = Arc::clone(&self.inner);
        let token = token.to_string();
        let etag = etag.map(|s| s.to_string());
        let namespace = namespace.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);

        let (status, body, etag_header) = tokio::task::spawn_blocking(move || {
            let mut builder = Request::builder().method("GET").uri(&url).header("Accept", "application/json");
            if !token.is_empty() {
                builder = builder.header("X-BastionVault-Token", &token);
            }
            if let Some(namespace) = &namespace {
                builder = builder.header("X-BastionVault-Namespace", namespace);
            }
            for (k, v) in &inner.headers {
                builder = builder.header(k, v);
            }
            if let Some(tag) = &etag {
                builder = builder.header("If-None-Match", format!("\"{tag}\""));
            }
            let req = builder.body(()).map_err(ClientError::from)?;
            let mut resp = inner.agent.run(req).map_err(ClientError::from)?;
            let status = resp.status().as_u16();
            let etag_hdr =
                resp.headers().get("ETag").and_then(|v| v.to_str().ok()).map(|s| s.trim_matches('"').to_string());
            let limit = inner.max_response_bytes;
            let bytes =
                resp.body_mut().with_config().limit(limit).read_to_vec().map_err(|e| map_body_read(e, limit))?;
            Ok::<_, ClientError>((status, bytes, etag_hdr))
        })
        .await
        .map_err(|e| ClientError::backend(format!("join: {e}")))??;

        if status == 304 {
            return Ok(crate::backend::SurfaceFetch::NotModified);
        }
        if !(200..300).contains(&status) {
            return Err(ClientError::server(status, format!("HTTP {status}")));
        }
        // Server wraps the bundle in `{"data": ActiveSurfaceBundle}`
        // to keep the response shape consistent with `response_json_ok`.
        let v: Value =
            if body.is_empty() { Value::Null } else { serde_json::from_slice(&body).map_err(ClientError::from)? };
        let mut bundle: bv_plugin_surface::ActiveSurfaceBundle = match v {
            Value::Object(mut o) => match o.remove("data") {
                Some(d) => serde_json::from_value(d).map_err(ClientError::from)?,
                None => serde_json::from_value(Value::Object(o)).map_err(ClientError::from)?,
            },
            other => serde_json::from_value(other).map_err(ClientError::from)?,
        };
        // Prefer the server-supplied ETag header over the bundle's
        // self-computed one — they should match, but the header is
        // the wire-of-truth for cache-key purposes.
        if let Some(h) = etag_header {
            if !h.is_empty() {
                bundle.etag = h;
            }
        }
        Ok(crate::backend::SurfaceFetch::Bundle(bundle))
    }

    async fn do_fetch_asset(
        &self,
        plugin: &str,
        version: &str,
        sha256: &str,
        token: &str,
    ) -> Result<Option<Vec<u8>>, ClientError> {
        if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ClientError::backend(format!("fetch_asset: sha256 `{sha256}` is not 64 hex chars")));
        }
        let url = self.build_url(&format!("sys/plugins/{plugin}/versions/{version}/asset/{sha256}"));
        let inner = Arc::clone(&self.inner);
        let token = token.to_string();
        let sha = sha256.to_string();

        let (status, body) = tokio::task::spawn_blocking(move || {
            let mut builder = Request::builder().method("GET").uri(&url).header("Accept", "application/octet-stream");
            if !token.is_empty() {
                builder = builder.header("X-BastionVault-Token", &token);
            }
            for (k, v) in &inner.headers {
                builder = builder.header(k, v);
            }
            let req = builder.body(()).map_err(ClientError::from)?;
            let mut resp = inner.agent.run(req).map_err(ClientError::from)?;
            let status = resp.status().as_u16();
            // Plugin assets are binaries; the same explicit cap applies.
            let limit = inner.max_response_bytes;
            let bytes =
                resp.body_mut().with_config().limit(limit).read_to_vec().map_err(|e| map_body_read(e, limit))?;
            Ok::<_, ClientError>((status, bytes))
        })
        .await
        .map_err(|e| ClientError::backend(format!("join: {e}")))??;

        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(ClientError::server(status, format!("HTTP {status}")));
        }
        // Re-verify the hash before handing bytes back. The server
        // already does this, but a defence-in-depth check here
        // catches MITM / proxy corruption that survives TLS (e.g. a
        // logging proxy that incorrectly rewrites bodies).
        let computed = {
            use sha2::{Digest, Sha256};
            let digest = Sha256::digest(&body);
            hex::encode(digest)
        };
        if computed != sha {
            return Err(ClientError::backend(format!(
                "fetch_asset: server returned bytes hashing to `{computed}` for asset `{sha}`"
            )));
        }
        Ok(Some(body))
    }
}

#[cfg(test)]
mod login_path_tests {
    use super::is_auth_login_path;

    #[test]
    fn auth_logins_are_tokenless() {
        assert!(is_auth_login_path("auth/approle/login"));
        assert!(is_auth_login_path("ns1/auth/cert/login"));
        assert!(is_auth_login_path("v1/auth/oidc/login"));
    }

    #[test]
    fn data_paths_named_login_keep_their_token() {
        assert!(!is_auth_login_path("resource/secrets/BD-SQL-1/login"));
        assert!(!is_auth_login_path("secret/data/login"));
        assert!(!is_auth_login_path("auth/userpass/login/bob"));
    }
}

#[cfg(test)]
mod failover_tests {
    use super::*;
    use crate::health::NodeState;

    fn cand(target: &str) -> SrvCandidate {
        SrvCandidate { target: target.to_string(), port: 5200, scheme: "https".to_string(), priority: 10, weight: 50 }
    }

    #[test]
    fn only_reads_and_lists_are_idempotent() {
        assert!(RemoteBackend::is_idempotent(Operation::Read));
        assert!(RemoteBackend::is_idempotent(Operation::List));
        assert!(!RemoteBackend::is_idempotent(Operation::Write));
        assert!(!RemoteBackend::is_idempotent(Operation::Delete));
    }

    #[test]
    fn failover_enabled_only_with_two_or_more_candidates() {
        // Two candidates → failover armed.
        let be = RemoteBackend::builder()
            .with_address("https://a.example:5200")
            .with_failover_candidates(vec![cand("a.example"), cand("b.example")])
            .build();
        assert!(be.inner.failover.is_some(), "two candidates should arm failover");

        // One candidate → nothing to fail over to.
        let be = RemoteBackend::builder()
            .with_address("https://a.example:5200")
            .with_failover_candidates(vec![cand("a.example")])
            .build();
        assert!(be.inner.failover.is_none(), "single candidate must not arm failover");

        // No candidates supplied (literal-URL / discovery-off path).
        let be = RemoteBackend::builder().with_address("https://a.example:5200").build();
        assert!(be.inner.failover.is_none());
    }

    #[test]
    fn active_node_swap_is_observable() {
        // Simulate the swap a successful `try_failover` performs and
        // confirm the public accessors track the new node.
        let be = RemoteBackend::builder()
            .with_address("https://a.example:5200")
            .with_failover_candidates(vec![cand("a.example"), cand("b.example")])
            .build();
        assert_eq!(be.address().as_str(), "https://a.example:5200");
        assert!(be.selected().is_none());

        let new = Selected {
            candidate: cand("b.example"),
            state: NodeState::ActiveLeader,
            rtt_ms: 12,
            cluster_id: Some("cid".into()),
            version: None,
        };
        *be.inner.active.write().unwrap() =
            ActiveNode { address: "https://b.example:5200".to_string(), selected: Some(new) };

        assert_eq!(be.address().as_str(), "https://b.example:5200");
        let sel = be.selected().expect("selected should follow the swap");
        assert_eq!(sel.candidate.target, "b.example");
        assert_eq!(sel.state, NodeState::ActiveLeader);
        // Request URLs now target the failed-over node.
        assert_eq!(be.build_url("sys/internal/ui/mounts"), "https://b.example:5200/v1/sys/internal/ui/mounts");
    }

    #[test]
    fn build_url_with_honors_leading_slash_and_api_prefix() {
        let be = RemoteBackend::builder().with_address("https://a.example:5200").with_api_version(2).build();
        // Relative path picks up the versioned prefix.
        assert_eq!(be.build_url_with("https://node:5200", "sys/health"), "https://node:5200/v2/sys/health");
        // Absolute (leading-slash) path is used verbatim.
        assert_eq!(be.build_url_with("https://node:5200", "/v1/sys/health"), "https://node:5200/v1/sys/health");
    }

    #[test]
    fn build_url_percent_encodes_name_segments() {
        let be = RemoteBackend::builder().with_address("https://a.example:5200").with_api_version(1).build();
        // A resource name with a space (as produced by clone's
        // "<name> copy") must be encoded, not passed raw — a raw space
        // makes `http::Uri` reject the request ("invalid uri character").
        assert_eq!(
            be.build_url_with("https://node:5200", "resources/resources/web01 copy"),
            "https://node:5200/v1/resources/resources/web01%20copy"
        );
        // `/` separators are preserved as structure; reserved characters
        // inside a segment (here `#`) are encoded so they can't be read
        // as a fragment delimiter.
        assert_eq!(
            be.build_url_with("https://node:5200", "resources/secrets/db 01/api#key"),
            "https://node:5200/v1/resources/secrets/db%2001/api%23key"
        );
        // Trailing slash (list-style paths) survives unchanged.
        assert_eq!(be.build_url_with("https://node:5200", "resources/"), "https://node:5200/v1/resources/");
    }

    #[test]
    fn build_url_keeps_a_glued_query_as_a_query() {
        let be = RemoteBackend::builder().with_address("https://a.example:5200").with_api_version(1).build();
        // The KV-v2 environment selector arrives glued onto the logical path.
        // It must stay a query string: percent-encoding the `?` folds it into
        // the secret's name and the read 404s.
        assert_eq!(
            be.build_url_with("https://node:5200", "secret/data/trend/api-netrisk-dsv?env=development"),
            "https://node:5200/v1/secret/data/trend/api-netrisk-dsv?env=development"
        );
        // Path segments are still encoded; the query is encoded pair-wise,
        // with `&`/`=` preserved as structure.
        assert_eq!(
            be.build_url_with("https://node:5200", "secret/data/db 01?env=us west&version=2"),
            "https://node:5200/v1/secret/data/db%2001?env=us%20west&version=2"
        );
        // An empty query is dropped rather than emitting a bare `?`.
        assert_eq!(be.build_url_with("https://node:5200", "secret/data/app?"), "https://node:5200/v1/secret/data/app");
        // A value that would otherwise inject structure is encoded.
        assert_eq!(
            be.build_url_with("https://node:5200", "secret/data/app?env=a&b=c#x"),
            "https://node:5200/v1/secret/data/app?env=a&b=c%23x"
        );
    }
}

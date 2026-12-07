use std::{collections::HashMap, fmt, fs, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use better_default::Default;
use serde_json::{Map, Value};
use ureq::{
    tls::{Certificate, ClientCert, PrivateKey, RootCerts, TlsConfig},
    unversioned::{
        resolver::{ArrayVec, ResolvedSocketAddrs, Resolver},
        transport::{DefaultConnector, NextTimeout},
    },
};

use super::HttpResponse;
use crate::errors::RvError;

#[derive(Clone)]
pub struct TLSConfig {
    tls_config: TlsConfig,
}

#[derive(Default, Clone)]
pub struct TLSConfigBuilder {
    pub server_ca_pem: Option<Vec<u8>>,
    pub client_cert_pem: Option<Vec<u8>>,
    pub client_key_pem: Option<Vec<u8>>,
    pub tls_server_name: Option<String>,
    pub insecure: bool,
}

#[derive(Default, Clone)]
pub struct Client {
    #[default("https://127.0.0.1:8200".into())]
    pub address: String,
    pub token: String,
    #[default(HashMap::new())]
    pub headers: HashMap<String, String>,
    pub tls_config: Option<TLSConfig>,
    #[default(ureq::Agent::new_with_defaults())]
    pub http_client: ureq::Agent,
    #[default(1)]
    pub api_version: u8,
    /// When set, the agent is built with a static DNS resolver that returns
    /// this socket address for every URI. Lets callers point `address` at a
    /// hostname matching a cert SAN while the actual TCP connection goes to
    /// a different IP (e.g. 127.0.0.1). Wired up by
    /// `HttpOptions::client_at` when `--tls-server-name` is provided.
    pub override_socket_addr: Option<SocketAddr>,
    /// When `true`, honour the system proxy (the `ALL_PROXY`/`HTTPS_PROXY`/
    /// `HTTP_PROXY` environment variables ureq reads by default). When
    /// `false` (the default) the proxy is explicitly cleared in `build()`
    /// so a stray environment proxy never silently reroutes traffic.
    pub use_system_proxy: bool,
}

/// One-shot resolver that returns the same socket address for any URI it
/// receives. Used to honour `--tls-server-name` by separating the cert SAN
/// (encoded in the URL host so rustls picks it up as SNI) from the actual
/// connection target.
#[derive(Clone)]
struct StaticAddrResolver(SocketAddr);

impl fmt::Debug for StaticAddrResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StaticAddrResolver({})", self.0)
    }
}

impl Resolver for StaticAddrResolver {
    fn resolve(
        &self,
        _uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        // ureq's ArrayVec::from_fn populates the backing array but leaves
        // `len = 0` — the only way to make entries visible is `push`. Start
        // from the trait's default empty vec (also len=0) and push our one
        // address.
        let mut out: ResolvedSocketAddrs = ArrayVec::from_fn(|_| self.0);
        out.push(self.0);
        Ok(out)
    }
}

impl TLSConfigBuilder {
    pub fn new() -> Self {
        TLSConfigBuilder::default()
    }

    pub fn with_server_ca_path(mut self, server_ca_path: &PathBuf) -> Result<Self, RvError> {
        let cert_data = fs::read(server_ca_path)?;
        self.server_ca_pem = Some(cert_data);
        Ok(self)
    }

    pub fn with_server_ca_pem(mut self, server_ca_pem: &str) -> Self {
        self.server_ca_pem = Some(server_ca_pem.as_bytes().to_vec());
        self
    }

    pub fn with_client_cert_path(
        mut self,
        client_cert_path: &PathBuf,
        client_key_path: &PathBuf,
    ) -> Result<Self, RvError> {
        let cert_data = fs::read(client_cert_path)?;
        self.client_cert_pem = Some(cert_data);

        let key_data = fs::read(client_key_path)?;
        self.client_key_pem = Some(key_data);

        Ok(self)
    }

    pub fn with_client_cert_pem(mut self, client_cert_pem: &str, client_key_pem: &str) -> Self {
        self.client_cert_pem = Some(client_cert_pem.as_bytes().to_vec());
        self.client_key_pem = Some(client_key_pem.as_bytes().to_vec());

        self
    }

    pub fn with_insecure(mut self, insecure: bool) -> Self {
        self.insecure = insecure;

        self
    }

    pub fn build(self) -> Result<TLSConfig, RvError> {
        let mut tls_builder =
            TlsConfig::builder().unversioned_rustls_crypto_provider(bv_client::tls::pq_crypto_provider());

        if self.insecure {
            log::debug!("Certificate verification disabled");
            tls_builder = tls_builder.disable_verification(true);
        } else if let Some(server_ca) = &self.server_ca_pem {
            let root_certs: Vec<Certificate<'static>> = ureq::tls::parse_pem(server_ca)
                .filter_map(|item| match item {
                    Ok(ureq::tls::PemItem::Certificate(cert)) => Some(cert),
                    _ => None,
                })
                .collect();
            tls_builder = tls_builder.root_certs(RootCerts::Specific(Arc::new(root_certs)));
        }

        if let (Some(client_cert_pem), Some(client_key_pem)) = (&self.client_cert_pem, &self.client_key_pem) {
            let client_certs: Vec<Certificate<'static>> = ureq::tls::parse_pem(client_cert_pem)
                .filter_map(|item| match item {
                    Ok(ureq::tls::PemItem::Certificate(cert)) => Some(cert),
                    _ => None,
                })
                .collect();
            let client_key = PrivateKey::from_pem(client_key_pem).map_err(|e| RvError::ErrResponse(e.to_string()))?;
            tls_builder = tls_builder.client_cert(Some(ClientCert::new_with_certs(&client_certs, client_key)));
        }

        Ok(TLSConfig { tls_config: tls_builder.build() })
    }
}

impl Client {
    pub fn new() -> Self {
        Client::default()
    }

    pub fn with_addr(mut self, addr: &str) -> Self {
        // Strip trailing slashes so request URLs (built by appending a
        // leading-slash path like `/v1/sys/health`) never produce a
        // double slash (`https://host:port//v1/...`), which the server
        // does not route and which surfaces as an empty-body JSON parse
        // error. The operator may legitimately enter `https://host:port/`.
        self.address = addr.trim_end_matches('/').into();
        self
    }

    pub fn with_token(mut self, token: &str) -> Self {
        self.token = token.into();
        self
    }

    pub fn with_tls_config(mut self, tls_config: TLSConfig) -> Self {
        self.tls_config = Some(tls_config);
        self
    }

    pub fn with_override_socket_addr(mut self, addr: SocketAddr) -> Self {
        self.override_socket_addr = Some(addr);
        self
    }

    pub fn with_api_version(mut self, version: u8) -> Self {
        self.api_version = version;
        self
    }

    /// Enable or disable honouring the system proxy for this client. See
    /// [`Client::use_system_proxy`].
    pub fn with_system_proxy(mut self, enabled: bool) -> Self {
        self.use_system_proxy = enabled;
        self
    }

    pub fn api_prefix(&self) -> &str {
        match self.api_version {
            2 => "/v2",
            _ => "/v1",
        }
    }

    /// Add a header to every request, replacing one of the same name in any
    /// case: a later call wins, so a command's own header overrides `--header`.
    pub fn add_header(mut self, key: &str, value: &str) -> Self {
        self.headers.retain(|name, _| !name.eq_ignore_ascii_case(key));
        self.headers.insert(key.into(), value.into());
        self
    }

    /// The headers [`Self::add_header`] set, as every request sends them:
    /// all but the token header, which only the client's own token sets.
    pub fn extra_headers(&self) -> impl Iterator<Item = (&str, &str)> {
        let token = |name: &str| name.eq_ignore_ascii_case("X-BastionVault-Token");
        self.headers.iter().filter(move |(name, _)| !token(name)).map(|(name, value)| (name.as_str(), value.as_str()))
    }

    pub fn build(mut self) -> Self {
        let mut config_builder = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .allow_non_standard_methods(true);

        // Always set a TLS config so the mandatory post-quantum provider
        // applies even when the caller supplied no certificates.
        config_builder = config_builder.tls_config(match &self.tls_config {
            Some(tls_config) => tls_config.tls_config.clone(),
            None => bv_client::tls::default_tls_config(),
        });

        // ureq picks up the system proxy from the environment (and the
        // Windows registry) by default; clear it unless the operator
        // opted in so vault traffic isn't silently rerouted through a
        // stray `HTTP(S)_PROXY`. When opted in, also resolve the OS-level
        // proxy ureq can't read on its own (macOS System Settings, GNOME).
        if !self.use_system_proxy {
            config_builder = config_builder.proxy(None);
        } else if let Some(uri) = bv_client::sysproxy::system_proxy_uri() {
            match ureq::Proxy::new(&uri) {
                Ok(p) => config_builder = config_builder.proxy(Some(p)),
                Err(e) => log::warn!("ignoring unparseable system proxy '{uri}': {e}"),
            }
        }

        // Debug-only interception proxy, overriding the routing and TLS
        // decided above. Compiled out unless the `debug_proxy` feature is
        // on; inert unless `BASTION_DEBUG_PROXY` is set. The GUI drives
        // both this legacy client and `bv_client::RemoteBackend`, so both
        // have to honour it or only half the traffic would be visible.
        #[cfg(feature = "debug_proxy")]
        if let Some(dbg) = bv_client::debug_proxy::active() {
            config_builder = config_builder.proxy(Some(dbg.proxy.clone()));
            if let Some(tls) = dbg.tls.clone() {
                config_builder = config_builder.tls_config(tls);
            }
        }

        let config = config_builder.build();
        self.http_client = match self.override_socket_addr {
            Some(addr) => ureq::Agent::with_parts(config, DefaultConnector::default(), StaticAddrResolver(addr)),
            None => config.new_agent(),
        };
        self
    }

    pub fn request<S: Into<String>>(
        &self,
        method: &str,
        path: S,
        data: Option<Map<String, Value>>,
    ) -> Result<HttpResponse, RvError> {
        let path = path.into();
        let url = if path.starts_with('/') {
            format!("{}{}", self.address, path)
        } else {
            format!("{}/{}", self.address, path)
        };
        log::debug!("request url: {url}, method: {method}");
        if std::env::var("BVAULT_TLS_DEBUG").is_ok() {
            eprintln!(
                "[bvault tls-debug] dispatch method={method} url={url} client.address={} override={:?}",
                self.address, self.override_socket_addr
            );
        }

        let method_upper = method.to_uppercase();
        let build_request = |builder: http::request::Builder| -> http::request::Builder {
            let mut builder = builder.header("Accept", "application/json");
            // The caller's extra headers (`add_header`), such as the
            // namespace an operator call targets. Set by code, never from a
            // response; the token header below is not one a caller can name.
            for (name, value) in self.extra_headers() {
                builder = builder.header(name, value);
            }
            if !path.ends_with("/login") {
                builder.header("X-BastionVault-Token", &self.token)
            } else {
                builder
            }
        };

        let mut ret = HttpResponse { method: method.to_string(), url: url.clone(), ..Default::default() };

        let response_result = if let Some(send_data) = data {
            let body = serde_json::to_vec(&send_data)?;
            let req = build_request(
                http::Request::builder()
                    .method(method_upper.as_str())
                    .uri(&url)
                    .header("Content-Type", "application/json"),
            )
            .body(body)?;
            self.http_client.run(req)
        } else {
            let req = build_request(http::Request::builder().method(method_upper.as_str()).uri(&url)).body(())?;
            self.http_client.run(req)
        };

        match response_result {
            Ok(mut response) => {
                ret.response_status = response.status().as_u16();
                if ret.response_status == 204 {
                    return Ok(ret.clone());
                }
                let json: Value = response.body_mut().read_json()?;
                ret.response_data = Some(json);
                Ok(ret.clone())
            }
            Err(e) => {
                log::error!("Request failed: {e}");
                Err(RvError::UreqError { source: e })
            }
        }
    }

    pub fn request_list<S: Into<String>>(&self, path: S) -> Result<HttpResponse, RvError> {
        self.request("LIST", path, None)
    }

    pub fn request_read<S: Into<String>>(&self, path: S) -> Result<HttpResponse, RvError> {
        self.request("GET", path, None)
    }

    pub fn request_get<S: Into<String>>(&self, path: S) -> Result<HttpResponse, RvError> {
        self.request("GET", path, None)
    }

    pub fn request_write<S: Into<String>>(
        &self,
        path: S,
        data: Option<Map<String, Value>>,
    ) -> Result<HttpResponse, RvError> {
        self.request("POST", path, data)
    }

    pub fn request_put<S: Into<String>>(
        &self,
        path: S,
        data: Option<Map<String, Value>>,
    ) -> Result<HttpResponse, RvError> {
        self.request("PUT", path, data)
    }

    pub fn request_delete<S: Into<String>>(
        &self,
        path: S,
        data: Option<Map<String, Value>>,
    ) -> Result<HttpResponse, RvError> {
        self.request("DELETE", path, data)
    }
}

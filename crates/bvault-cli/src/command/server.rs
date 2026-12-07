use std::{
    default::Default,
    env, fs,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

use actix_web::{
    middleware::{self, from_fn},
    web, App, HttpResponse, HttpServer,
};
use anyhow::format_err;
use clap::Parser;
use derive_more::Deref;
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore, ServerConfig,
};
use sysexits::ExitCode;

// The HTTP surface and its two actix middleware layers live in `bv-server`
// as of Phase 4. This command is the wrap site — the one place that assembles
// an actix `App` out of them.
use bv_server as http;
use bv_server::middleware::{dos::dos_middleware, metrics::metrics_midleware};

use crate::kernel_api::VaultCtx;
use crate::{
    command, config, config::TlsVersion, errors::RvError, metrics::manager::MetricsManager, storage,
    utils::rustls::OptionalClientAuthVerifier, BastionVault, EXIT_CODE_INSUFFICIENT_PARAMS,
    EXIT_CODE_LOAD_CONFIG_FAILURE, EXIT_CODE_OK,
};

pub const WORK_DIR_PATH_DEFAULT: &str = "/tmp/bastion_vault";

#[derive(Parser, Deref)]
#[command(
    author,
    version,
    about = r#"This command starts a BastionVault server that responds to API requests. By default,
BastionVault will start in a "sealed" state. The BastionVault cluster must be initialized
before use, usually by the "bvault operator init" command. Each BastionVault server must
also be unsealed using the "bvault operator unseal" command or the API before the
server can respond to requests.

The recommended storage backend for production is "hiqlite", which provides built-in
Raft-based replication and high availability. The "file" backend is intended for
development only and does not support replication or failover.

Start a production server:

  $ bvault server --config=/etc/bvault/config.hcl

Example configurations are available in the config/ directory:

  config/dev.hcl         - Development (file backend, no TLS)
  config/single-node.hcl - Single-node hiqlite with TLS
  config/ha-cluster.hcl  - Multi-node HA cluster with hiqlite"#
)]
pub struct Server {
    #[deref]
    #[command(flatten, next_help_heading = "Command Options")]
    command_options: command::CommandOptions,
}

impl Server {
    #[inline]
    pub fn execute(&mut self) -> ExitCode {
        if let Some(config_path) = &self.config {
            return match self.main(config_path) {
                Ok(_) => EXIT_CODE_OK,
                Err(e) => {
                    println!("server error: {e:?}");
                    std::process::exit(EXIT_CODE_LOAD_CONFIG_FAILURE as i32);
                }
            };
        }

        EXIT_CODE_INSUFFICIENT_PARAMS
    }

    pub fn main(&self, config_path: &PathBuf) -> Result<(), RvError> {
        // Stamp the process start time exactly once. Read back from
        // `crate::server_info::started_at()` by the `/sys/info`
        // handler and the GUI's Server Info dialog.
        crate::server_info::record_start_now();
        let config = config::load_config(&config_path.to_string_lossy())?;

        if config.storage.len() != 1 {
            return Err(RvError::ErrConfigStorageNotFound);
        }

        if config.listener.len() != 1 {
            return Err(RvError::ErrConfigListenerNotFound);
        }

        // Publish this node's dialable API address. Cluster peers stamp it
        // into replicated metadata (scheduled-backup catalog) so another node
        // can reach this one; the listener address is typically 0.0.0.0 and
        // therefore useless for that. Unset `api_addr` simply means peers can
        // see where a backup lives but cannot fetch it for the operator.
        crate::server_info::record_api_addr(config.api_addr.as_str());
        if let Some((_, l)) = config.listener.iter().next() {
            crate::server_info::record_peer_ca_file(l.tls_publish_ca_path.as_str());
        }
        if config.api_addr.trim().is_empty() {
            log::info!(
                "api_addr is not set: this node cannot be dialled by cluster peers, so a \
                 scheduled-backup restore run against another node will not be able to fetch \
                 backups this node holds"
            );
        }

        // Stage process-plugin executables in the operator-configured
        // directory (if any). The default OS temp dir is often `noexec`
        // in hardened containers, which breaks process-runtime plugins.
        // The `BV_PLUGIN_RUNTIME_DIR` env var still overrides this at
        // runtime; here we honour the config-file value.
        if !config.plugin_runtime_dir.is_empty() {
            crate::plugins::set_plugin_runtime_dir(config.plugin_runtime_dir.as_str());
            if let Err(e) = fs::create_dir_all(config.plugin_runtime_dir.as_str()) {
                log::warn!("could not create plugin_runtime_dir {}: {e}", config.plugin_runtime_dir);
            }
        }

        env::set_var("RUST_LOG", config.log_level.as_str());
        // Custom file-fanout logger: `operations.log` gets every
        // record at or above `log_level`; `security.log` gets the
        // subset whose target is `security` (seal/unseal, login
        // failures, policy denials). When `log_dir` is empty we fall
        // back to stderr only and skip the audit-log auto-bootstrap.
        if let Err(e) = crate::logging::init(crate::logging::LogConfig {
            level: config.log_level.as_str(),
            log_dir: config.log_dir.as_str(),
            log_to_stderr: config.log_to_stderr,
            rotate_size_bytes: config.log_rotate_size_mb.saturating_mul(1024 * 1024),
            rotate_keep: config.log_rotate_keep,
        }) {
            eprintln!("logging init failed: {e}. Falling back to env_logger.");
            env_logger::init();
        }

        let (_, storage) = config.storage.iter().next().unwrap();
        let (_, listener) = config.listener.iter().next().unwrap();

        let listener = listener.clone();

        let mut work_dir = WORK_DIR_PATH_DEFAULT.to_string();
        if !config.work_dir.is_empty() {
            work_dir.clone_from(&config.work_dir);
        }

        if !Path::new(work_dir.as_str()).exists() {
            log::info!("create work_dir: {work_dir}");
            fs::create_dir_all(work_dir.as_str())?;
        }

        // `cfg(unix)`, not `cfg(not(windows))`: this block's only dependency,
        // `daemonize`, is declared under `[target.'cfg(unix)'.dependencies]`, so
        // the two gates have to name the same set of targets or a target that is
        // neither unix nor windows would compile the block without the crate.
        #[cfg(unix)]
        if config.daemon {
            // start daemon
            let log_path = format!("{work_dir}/bastion_vault.log");
            let mut pid_path = config.pid_file.clone();
            if !config.pid_file.starts_with('/') {
                pid_path = work_dir.clone() + pid_path.as_str();
            }

            let mut user = "onbody".to_owned();
            if !config.daemon_user.is_empty() {
                user.clone_from(&config.daemon_user);
            }

            let mut group = "onbody".to_owned();
            if !config.daemon_group.is_empty() {
                group.clone_from(&config.daemon_group);
            }

            let log_file = std::fs::OpenOptions::new()
                .read(true)
                .append(true)
                .create(true)
                .truncate(false)
                .open(log_path)
                .unwrap();

            let daemonize = daemonize::Daemonize::new()
                .working_directory(work_dir.as_str())
                .user(user.as_str())
                .group(group.as_str())
                .umask(0o027)
                .stdout(log_file.try_clone().unwrap())
                .stderr(log_file)
                .pid_file(pid_path.clone())
                .chown_pid_file(true)
                .privileged_action(|| log::info!("Start bastion_vault server daemon"));

            match daemonize.start() {
                Ok(_) => {
                    let pid = std::fs::read_to_string(pid_path)?;
                    log::info!("The bastion_vault server daemon process started successfully, pid is {pid}");
                    log::debug!("run user: {user}, group: {group}");
                }
                Err(e) => log::error!("Error, {e}"),
            }
        }

        log::debug!("config_path: {}, work_dir_path: {}", config_path.to_string_lossy(), work_dir.as_str());

        let server = actix_rt::System::new();

        if storage.stype == "file" {
            log::warn!(
                "Using the \"file\" storage backend. This is intended for development only \
                 and does not support replication or high availability. \
                 For production, use \"hiqlite\" storage. See config/single-node.hcl or config/ha-cluster.hcl."
            );
        }

        // Use the async backend constructor so `obfuscate_keys = true`
        // on a `file` target can bootstrap its salt against the
        // wrapped provider. Sync `new_backend` would silently drop
        // the flag with a warning. Run on a small current-thread
        // runtime — the async work is one storage round-trip; the
        // long-lived runtime is the actix system below.
        let backend = {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime for backend bootstrap");
            rt.block_on(async { storage::new_backend_async(storage.stype.as_str(), &storage.config).await })
                .expect("backend init")
        };

        let metrics_manager = MetricsManager::new(config.collection_interval);
        // Per-plugin counters live above the metrics substrate, so the
        // assembly point registers them. See `bv_metrics::manager`.
        metrics_manager.register_collector(crate::plugins::metrics::register);
        let metrics_manager = Arc::new(RwLock::new(metrics_manager));
        let system_metrics = metrics_manager.read().unwrap().system_metrics.clone();

        let bvault = BastionVault::new(backend, Some(&config))?;
        let core = bvault.core.load().clone();

        // HSM seal: if the config declares an `hsm "..."` block, resolve it now
        // so an invalid *config* aborts startup rather than silently falling
        // back to Shamir. Opening the device and unsealing happens later, on
        // the Actix system runtime (see `server.block_on` below) — never on a
        // throwaway bootstrap runtime.
        let hsm_cfg = match config.resolve_hsm() {
            Ok(cfg) => cfg,
            Err(e) => {
                log::error!("invalid HSM seal configuration: {e}");
                return Err(e);
            }
        };
        let hsm_bootstrap = hsm_cfg.map(|cfg| (cfg, core.physical().clone(), core.clone()));
        if hsm_bootstrap.is_some() {
            // The listener serves while the HSM provider opens (below), so `init`
            // must not run until it is installed: until then the seal provider is
            // the Shamir default. Set before the listener binds.
            core.begin_seal_bootstrap();
        }

        // Phase 1.5: parse BASTIONVAULT_TRUSTED_PROXIES once at start.
        // Bad CIDRs are logged at warn level but do not abort the
        // server — operators expect tail-of-startup config issues to
        // surface in logs, not crash the process during a rolling
        // restart. Parsing always returns a usable (possibly empty)
        // TrustedProxies; an empty set means "no proxy promotion,"
        // which is the safe default.
        let (trusted_proxies, bad_cidrs) = http::client_ip::TrustedProxies::from_env();
        for bad in &bad_cidrs {
            log::warn!("BASTIONVAULT_TRUSTED_PROXIES: ignoring entry `{bad}` (not a valid CIDR)");
        }
        if !trusted_proxies.is_empty() {
            log::info!(
                "BASTIONVAULT_TRUSTED_PROXIES active — X-Forwarded-For / Forwarded headers \
                 will be promoted for connections originating from configured CIDRs"
            );
        }
        // Phase 1.5: parse BASTIONVAULT_PROXY_PROTOCOL. The acceptor
        // wiring is not landed yet (the parser lives in
        // src/http/proxy_protocol.rs but isn't intercepting
        // connections); for now we just validate the env var so an
        // invalid value fails loudly at startup instead of silently
        // doing nothing.
        match http::proxy_protocol::ProxyProtocolMode::from_env() {
            Ok(http::proxy_protocol::ProxyProtocolMode::Off) => {}
            Ok(mode) => {
                log::warn!(
                    "BASTIONVAULT_PROXY_PROTOCOL={mode:?} requested, but the acceptor \
                     wiring is not yet active (Phase 1.5 ships the parser only). \
                     Use BASTIONVAULT_TRUSTED_PROXIES + X-Forwarded-For meanwhile."
                );
            }
            Err(e) => {
                log::error!("invalid BASTIONVAULT_PROXY_PROTOCOL: {e}");
            }
        }
        let trusted_proxies = web::Data::new(trusted_proxies);

        // `/metrics` access policy. Every scrape that is not cluster-local
        // or inside the configured allowlist must present a token with
        // `read` on `sys/metrics`. A bad CIDR is dropped with a warning
        // rather than aborting startup — dropping it fails closed (that
        // source then needs a token), so the rolling-restart argument that
        // applies to trusted proxies above applies here without weakening
        // the gate.
        let (metrics_access, bad_metrics_cidrs) = http::metrics_routes::MetricsAccess::parse(
            config.metrics.allow_cluster_local,
            &config.metrics.allow_unauthenticated_cidrs,
        );
        for bad in &bad_metrics_cidrs {
            log::warn!(
                "metrics.allow_unauthenticated_cidrs: ignoring entry `{bad}` (not a valid CIDR); \
                 scrapes from that source will still require a token"
            );
        }
        if !config.metrics.allow_unauthenticated_cidrs.is_empty() {
            log::warn!(
                target: "security",
                "metrics.allow_unauthenticated_cidrs is set — /metrics is served without a \
                 token to the listed CIDRs"
            );
        }
        log::info!(
            "/metrics access: cluster_local={}, extra_cidrs={}, token path=`{}`",
            config.metrics.allow_cluster_local,
            config.metrics.allow_unauthenticated_cidrs.len(),
            http::metrics_routes::METRICS_ACL_PATH,
        );
        let metrics_access = web::Data::new(metrics_access);
        // MCP Access (features/mcp-access.md): `mcp { enabled = ... }`.
        // Registered even when absent/disabled, so the routes exist and
        // answer "not enabled" rather than 404ing in a way indistinguishable
        // from a build that doesn't have them.
        let mcp_config = web::Data::new(config.mcp.clone());
        // `mcp.brokered_sessions.allowed_target_cidrs` entries that overlap an
        // always-denied class (loopback, link-local, ...) were accepted at
        // load and have no effect; say so once, now that the logger is up.
        for warning in config.mcp.brokered_sessions.startup_warnings() {
            log::warn!(target: "security", "{warning}");
        }
        // One store for the whole server: the preview token minted by one
        // worker must be redeemable by whichever worker handles the apply.
        let exchange_preview_store = web::Data::new(bastion_vault::exchange::PreviewStore::default());

        // Clone for the background DoS sweep task (see below); the original
        // `core` is moved into the per-worker `App` factory closure.
        let dos_sweep_core = core.clone();

        let mut http_server = HttpServer::new(move || {
            App::new()
                // IP-based DoS guard. Registered first so it wraps the whole
                // stack; a banned IP is rejected before routing. It reads the
                // guard from the `Arc<Core>` app data below. Ordering relative
                // to Logger/metrics is not correctness-critical — the guard
                // short-circuits regardless of layer position.
                .wrap(from_fn(dos_middleware))
                .wrap(middleware::Logger::default())
                .wrap(from_fn(metrics_midleware))
                .app_data(web::Data::new(core.clone()))
                // The exchange import preview → apply cache. App data rather
                // than a field on `Core` since Phase 4.5; `bv-server` is its
                // only reader.
                .app_data(exchange_preview_store.clone())
                .app_data(web::Data::new(metrics_manager.clone()))
                .app_data(trusted_proxies.clone())
                .app_data(metrics_access.clone())
                .app_data(mcp_config.clone())
                .configure(http::init_service)
                .default_service(web::to(HttpResponse::NotFound))
        })
        .on_connect(http::request_on_connect_handler);

        log::info!(
            "start listen, addr: {}, tls_disable: {}, tls_disable_client_certs: {}",
            listener.address,
            listener.tls_disable,
            listener.tls_disable_client_certs
        );

        if listener.tls_disable {
            http_server = http_server.bind(listener.address)?;
        } else {
            let rustls_config = build_rustls_server_config(&listener)?;
            publish_ca_for_local_clients(&listener);
            http_server = http_server.bind_rustls_0_23(listener.address, rustls_config)?;
        }

        log::info!("bastion_vault server starts, waiting for request...");

        server.block_on(async {
            // HSM auto-unseal runs on the Actix system runtime, and not on a
            // short-lived bootstrap runtime: unsealing calls
            // `Core::post_unseal`, which `tokio::task::spawn`s every
            // process-lifetime background worker (scheduled exports, PKI
            // auto-tidy, LDAP auto-rotate, files sync, cert lifecycle, Rustion
            // probes). Tasks spawned on a runtime that is then dropped are
            // discarded before their first poll, so those workers silently
            // never ran on auto-unsealing deployments. Keep this on the runtime
            // that lives as long as the process.
            //
            // It runs as a task beside the HTTP server, not before it. Opening
            // the pool and unwrapping the KEK read the cluster's storage, and a
            // read that finds the cluster slow to answer waits up to two minutes
            // each; with the listener bound but not yet serving, every client
            // (`bvault status`, health checks, a load balancer) timed out for
            // minutes after each restart. Serving meanwhile reports the node as
            // sealed, which is what it is. `Core::init` is refused until the
            // provider is installed (`begin_seal_bootstrap` above).
            //
            // Fail-closed — any error leaves the vault sealed and is logged
            // loudly; the process still serves requests so the condition is
            // diagnosable via `/sys/seal-status`, and `init` stays refused so a
            // provider that failed to open can never be bypassed by a Shamir
            // initialization.
            if let Some((hsm_cfg, physical, hsm_core)) = hsm_bootstrap {
                actix_rt::spawn(async move {
                    let opened = async {
                        // Per node: this node's device. Pool (T454): this node's
                        // client for each member, plus the 10 s health probe.
                        let provider = crate::seal::hsm::HsmSealProvider::open(&hsm_cfg, physical).await?;
                        log::info!(target: "security", "HSM seal online: {}", provider.describe());
                        // Pool events to the audit broker once it is up, and the
                        // 5-minute / member-up repair tick (T454 phase 4).
                        provider.attach(&hsm_core);
                        hsm_core.set_seal_provider(provider);
                        Ok::<(), RvError>(())
                    }
                    .await;
                    match opened {
                        // The init check, the unwrap and `post_unseal` in one
                        // call, so their reads all ride out a transient cluster
                        // error (T475); it logs its own outcome.
                        Ok(()) => {
                            hsm_core.auto_unseal_at_startup().await;
                            hsm_core.end_seal_bootstrap();
                        }
                        Err(e) => log::error!(
                            target: "security",
                            "HSM auto-unseal failed; vault remains sealed and init stays refused: {e}"
                        ),
                    }
                });
            }

            tokio::spawn(async {
                system_metrics.start_collecting().await;
            });
            // Periodic DoS-guard maintenance: reload persisted manual bans (so
            // a ban applied on one HA node converges on the others) and sweep
            // expired in-memory bans/windows. Cadence comes from the guard's
            // `refresh_secs` (already clamped to a sane floor).
            tokio::spawn(async move {
                loop {
                    let secs = dos_sweep_core.dos_guard.config().refresh_secs.max(1);
                    tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
                    if let Err(e) = dos_sweep_core.refresh_dos_bans().await {
                        log::debug!("DoS-guard refresh skipped: {e}");
                    }
                }
            });
            http_server.run().await
        })?;
        let _ = server.run();

        Ok(())
    }
}

/// The public HTTPS listener is TLS 1.3 only with `X25519MLKEM768` as its only
/// key-exchange group. Both are mandatory: `tls_min_version` / `tls_max_version`
/// cannot widen them, and a client without ML-KEM fails the handshake rather
/// than negotiating classical ECDHE.
fn build_rustls_server_config(listener: &config::Listener) -> Result<ServerConfig, RvError> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let cert_chain = load_rustls_cert_chain(Path::new(&listener.tls_cert_file))?;
    let private_key = load_rustls_private_key(Path::new(&listener.tls_key_file))?;
    warn_on_ignored_tls_versions(listener);

    let builder = pq_only_server_builder()?;
    let mut config = if listener.tls_require_and_verify_client_cert {
        let ca_file = Path::new(&listener.tls_client_ca_file);
        if listener.tls_client_ca_file.is_empty() {
            log::error!("tls_client_ca_file is required when tls_require_and_verify_client_cert is enabled");
            return Err(RvError::ErrConfigLoadFailed);
        }

        let client_roots = load_rustls_root_store(ca_file)?;
        let verifier =
            WebPkiClientVerifier::builder(Arc::new(client_roots)).build().map_err(|_| RvError::ErrConfigLoadFailed)?;
        builder.with_client_cert_verifier(verifier).with_single_cert(cert_chain, private_key)?
    } else if listener.tls_disable_client_certs {
        builder.with_no_client_auth().with_single_cert(cert_chain, private_key)?
    } else {
        builder
            .with_client_cert_verifier(Arc::new(OptionalClientAuthVerifier::new()))
            .with_single_cert(cert_chain, private_key)?
    };

    log::info!("tls (rustls): TLS 1.3 only, key exchange X25519MLKEM768 only (post-quantum mandatory)");
    log::info!("tls_cipher_suites (rustls): {}", listener.tls_cipher_suites);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

fn pq_only_server_builder() -> Result<rustls::ConfigBuilder<ServerConfig, rustls::WantsVerifier>, RvError> {
    ServerConfig::builder_with_provider(bv_client::tls::pq_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| {
            log::error!("cannot build the TLS 1.3 post-quantum listener config: {e}");
            RvError::ErrConfigLoadFailed
        })
}

/// `tls_min_version` / `tls_max_version` can no longer select TLS 1.2. A value
/// that asked for it is reported at startup instead of being obeyed or hidden.
fn warn_on_ignored_tls_versions(listener: &config::Listener) {
    if listener.tls_min_version == TlsVersion::Tls12 && listener.tls_max_version == TlsVersion::Tls12 {
        log::error!(
            "listener {}: tls_min_version/tls_max_version = tls12, but TLS 1.2 is no longer served; the listener \
             is TLS 1.3 only and clients without X25519MLKEM768 are refused",
            listener.address
        );
    } else if listener.tls_min_version == TlsVersion::Tls12 {
        log::debug!("listener {}: tls_min_version = tls12 is ignored; TLS 1.3 is the only version", listener.address);
    }
}

/// Publish the serving certificate to `tls_publish_ca_path` (if configured)
/// so local CLI invocations can find it as a trust anchor — see
/// `HttpOptions::client_at` in the CLI for the discovery side. Failures here
/// are logged but never block server start: the path is a convenience, not a
/// dependency.
fn publish_ca_for_local_clients(listener: &config::Listener) {
    let dest = listener.tls_publish_ca_path.trim();
    if dest.is_empty() {
        return;
    }
    let dest = Path::new(dest);
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = fs::create_dir_all(parent) {
                log::warn!("tls_publish_ca_path: cannot create {}: {}", parent.display(), e);
                return;
            }
        }
    }
    match fs::copy(&listener.tls_cert_file, dest) {
        Ok(_) => log::info!("published serving cert to {} for local CLI trust", dest.display()),
        Err(e) => {
            log::warn!("tls_publish_ca_path: failed to copy {} -> {}: {}", listener.tls_cert_file, dest.display(), e)
        }
    }
}

fn load_rustls_cert_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>, RvError> {
    let cert_pem =
        fs::read(path).map_err(|err| format_err!("unable to read proxy cert {} - {}", path.display(), err))?;
    Ok(CertificateDer::pem_slice_iter(&cert_pem).collect::<Result<Vec<_>, _>>()?)
}

fn load_rustls_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, RvError> {
    let key_pem = fs::read(path).map_err(|err| format_err!("unable to read proxy key {} - {}", path.display(), err))?;
    PrivateKeyDer::from_pem_slice(&key_pem).map_err(|err| {
        log::error!("no usable private key in {}: {err}", path.display());
        RvError::ErrConfigLoadFailed
    })
}

fn load_rustls_root_store(path: &Path) -> Result<RootCertStore, RvError> {
    let ca_pem = fs::read(path).map_err(|err| format_err!("unable to read client CA {} - {}", path.display(), err))?;
    let cert_chain = CertificateDer::pem_slice_iter(&ca_pem).collect::<Result<Vec<_>, _>>()?;

    let mut roots = RootCertStore::empty();
    for cert in cert_chain {
        roots.add(cert)?;
    }
    Ok(roots)
}

#[cfg(test)]
mod pq_listener_tests {
    use std::sync::Arc;

    use rustls::{
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
        ClientConfig, ClientConnection, DigitallySignedStruct, NamedGroup, ProtocolVersion, ServerConfig,
        ServerConnection, SignatureScheme,
    };

    use super::pq_only_server_builder;

    /// The test talks to a throwaway self-signed server; what is under test is
    /// the negotiated version and key-exchange group, not certificate trust.
    #[derive(Debug)]
    struct AcceptAnyCert;

    impl ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes()
        }
    }

    fn server_config() -> Arc<ServerConfig> {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key = PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
        let config = pq_only_server_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![ck.cert.der().clone()], key)
            .unwrap();
        Arc::new(config)
    }

    fn client(
        provider: rustls::crypto::CryptoProvider,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> ClientConnection {
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap()).unwrap()
    }

    /// Drive both ends in memory until the handshake finishes or one side errors.
    fn handshake(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), rustls::Error> {
        while client.is_handshaking() || server.is_handshaking() {
            let mut moved = false;
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
                moved = true;
            }
            if !buf.is_empty() {
                server.read_tls(&mut buf.as_slice()).unwrap();
                server.process_new_packets()?;
            }
            let mut buf = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
                moved = true;
            }
            if !buf.is_empty() {
                client.read_tls(&mut buf.as_slice()).unwrap();
                client.process_new_packets()?;
            }
            assert!(moved, "handshake stalled");
        }
        Ok(())
    }

    #[test]
    fn pq_client_negotiates_tls13_with_x25519mlkem768() {
        let mut c = client(
            (*bv_client::tls::pq_crypto_provider()).clone(),
            &[&rustls::version::TLS13, &rustls::version::TLS12],
        );
        let mut s = ServerConnection::new(server_config()).unwrap();
        handshake(&mut c, &mut s).expect("PQ handshake must succeed");
        assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(c.negotiated_key_exchange_group().map(|g| g.name()), Some(NamedGroup::X25519MLKEM768));
    }

    #[test]
    fn classical_only_client_is_refused() {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let mut c = client(provider, &[&rustls::version::TLS13]);
        let mut s = ServerConnection::new(server_config()).unwrap();
        assert!(handshake(&mut c, &mut s).is_err(), "a client without ML-KEM must not complete a handshake");
    }

    #[test]
    fn tls12_client_is_refused() {
        // Default group list, TLS 1.2 only: the classical group is on offer but
        // the listener serves TLS 1.3 only.
        let mut c = client(aws_lc_rs::default_provider(), &[&rustls::version::TLS12]);
        let mut s = ServerConnection::new(server_config()).unwrap();
        assert!(handshake(&mut c, &mut s).is_err(), "a TLS 1.2 client must not complete a handshake");
    }
}

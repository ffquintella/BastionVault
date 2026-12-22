//! `bv-share-viewer`: `init` creates the viewer's keys and prints what the
//! vault operator registers; `serve` runs the recipient-facing page.

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use bv_share_viewer::{
    app::{system_clock, App, AppConfig},
    config::{self, OPERATOR_KEY_ENV},
    http::{self, Server},
    keystore::{self, OperatorKey, ViewerKeys, PUBLIC_FILE},
    logging,
    store::{Store, StoreError, STORE_FILE},
    tls,
    vault::{HttpsVaultLink, VaultAddr},
};
use clap::{Args, Parser, Subcommand};
use zeroize::Zeroizing;

/// Written when the local store is first created. A missing store next to
/// it means the store was deleted, and the viewer refuses to start.
const STORE_MARKER: &str = "store.created";

#[derive(Parser)]
#[command(name = "bv-share-viewer", version, about = "BastionVault Share Viewer")]
struct Cli {
    #[command(subcommand)]
    command: Command,
    /// error, warn, info or debug. Lines are redacted before they are written.
    #[arg(long, env = "BV_SHARE_VIEWER_LOG", default_value = "info", global = true)]
    log_level: String,
}

#[derive(Subcommand)]
enum Command {
    /// Create the viewer's keys if there are none, and print the fingerprint
    /// and public keys to register in the vault.
    Init(KeyArgs),
    /// Serve the share page over TLS.
    Serve(Box<ServeArgs>),
}

#[derive(Args)]
struct KeyArgs {
    /// Directory for the encrypted keystore and the local store.
    #[arg(long, env = "BV_SHARE_VIEWER_DATA_DIR", default_value = "/var/lib/bv-share-viewer")]
    data_dir: PathBuf,
    /// File holding the operator key. The alternative is the
    /// BV_SHARE_VIEWER_KEY environment variable; exactly one is required.
    #[arg(long, env = "BV_SHARE_VIEWER_KEY_FILE")]
    key_file: Option<PathBuf>,
}

#[derive(Args)]
struct ServeArgs {
    #[command(flatten)]
    keys: KeyArgs,
    #[arg(long, env = "BV_SHARE_VIEWER_LISTEN", default_value = "0.0.0.0:8443")]
    listen: SocketAddr,
    /// PEM certificate chain of the recipient-facing listener. Required:
    /// the viewer does not serve without TLS.
    #[arg(long, env = "BV_SHARE_VIEWER_TLS_CERT")]
    tls_cert: PathBuf,
    #[arg(long, env = "BV_SHARE_VIEWER_TLS_KEY")]
    tls_key: PathBuf,
    /// Also offer X25519 and P-256 key exchange to recipients' browsers.
    /// Off by default: the listener is post-quantum only.
    #[arg(long, env = "BV_SHARE_VIEWER_ALLOW_CLASSICAL_TLS")]
    allow_classical_tls: bool,
    /// The name this viewer is registered under in the vault.
    #[arg(long, env = "BV_SHARE_VIEWER_ID")]
    viewer_id: String,
    /// The key epoch the vault reports for this viewer (1 at registration).
    #[arg(long, env = "BV_SHARE_VIEWER_EPOCH", default_value_t = 1)]
    viewer_epoch: u32,
    /// https://host[:port] of the vault.
    #[arg(long, env = "BV_SHARE_VIEWER_VAULT_ADDR")]
    vault_addr: String,
    #[arg(long, env = "BV_SHARE_VIEWER_VAULT_MOUNT", default_value = "third-party")]
    vault_mount: String,
    /// PEM CA certificate(s) the vault's server certificate must chain to.
    #[arg(long, env = "BV_SHARE_VIEWER_VAULT_CA")]
    vault_ca: PathBuf,
    /// PEM client certificate and key the viewer presents to the vault.
    #[arg(long, env = "BV_SHARE_VIEWER_VAULT_CLIENT_CERT")]
    vault_client_cert: PathBuf,
    #[arg(long, env = "BV_SHARE_VIEWER_VAULT_CLIENT_KEY")]
    vault_client_key: PathBuf,
    /// File with the vault's grant-signing public key (`public_key` of
    /// `GET v2/third-party/signing-key`, standard base64).
    #[arg(long, env = "BV_SHARE_VIEWER_VAULT_SIGNING_KEY")]
    vault_signing_key: PathBuf,
    /// That key's fingerprint, confirmed with the vault operator.
    #[arg(long, env = "BV_SHARE_VIEWER_VAULT_SIGNING_FINGERPRINT")]
    vault_signing_fingerprint: String,
    #[arg(long, env = "BV_SHARE_VIEWER_REVOCATION_POLL_SECS", default_value_t = 60,
          value_parser = clap::value_parser!(u64).range(10..=3600))]
    revocation_poll_secs: u64,
    /// Seconds a revealed secret stays on screen.
    #[arg(long, env = "BV_SHARE_VIEWER_REVEAL_HIDE_SECS", default_value_t = 60,
          value_parser = clap::value_parser!(u64).range(10..=600))]
    reveal_hide_secs: u64,
    /// Start with an empty local store although one existed before. Every
    /// share already enrolled here then answers 410 for good (the vault
    /// activates a grant only once, and its PIN was in the lost store);
    /// shares not yet opened are unaffected.
    #[arg(long, env = "BV_SHARE_VIEWER_ACCEPT_EMPTY_STORE")]
    accept_empty_store: bool,
    /// Open offline shares: the token carries the secret and this viewer
    /// alone enforces the PIN, the use count, the expiry and the revocation
    /// list. Off by default; the vault must also allow it for this viewer.
    #[arg(long, env = "BV_SHARE_VIEWER_ALLOW_OFFLINE")]
    allow_offline: bool,
}

fn now() -> i64 {
    (system_clock())()
}

fn data_dir(path: &Path) -> Result<(), String> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(|e| format!("data directory {}: {e}", path.display()))
}

fn keys(args: &KeyArgs, env_key: Option<Zeroizing<Vec<u8>>>) -> Result<ViewerKeys, String> {
    let op: OperatorKey = config::operator_key(env_key, args.key_file.as_deref())?;
    data_dir(&args.data_dir)?;
    let (keys, created) = keystore::load_or_create(&args.data_dir, &op, now()).map_err(|e| e.to_string())?;
    // Printed, not logged: the fingerprint is long enough for the redacting
    // logger to hide it, and the operator has to read it.
    println!("viewer fingerprint: {}", keys.fingerprint());
    if created {
        println!(
            "new keys created; register them in the vault with the public keys in {} and confirm the \
             fingerprint out of band",
            args.data_dir.join(PUBLIC_FILE).display()
        );
    }
    Ok(keys)
}

fn open_store(dir: &Path, keys: &ViewerKeys, id: &str, epoch: u32, accept_empty: bool) -> Result<Store, String> {
    let mac_key = keys.store_mac_key();
    match Store::open(dir, mac_key, id, epoch) {
        Ok(store) => Ok(store),
        Err(StoreError::Missing) => {
            let marker = dir.join(STORE_MARKER);
            if marker.exists() && !accept_empty {
                return Err(format!(
                    "{} is missing but this viewer had one: refusing to start. Restore it, or start with \
                     --accept-empty-store: every share already enrolled here then answers 410 for good",
                    dir.join(STORE_FILE).display()
                ));
            }
            if marker.exists() {
                log::warn!(
                    "starting with an empty local store on request; shares enrolled before can no longer be opened"
                );
            }
            let store = Store::create(dir, mac_key, id, epoch, now()).map_err(|e| e.to_string())?;
            fs::write(&marker, format!("{}\n", now())).map_err(|e| format!("{}: {e}", marker.display()))?;
            Ok(store)
        }
        Err(e) => Err(format!("{e}; refusing to start")),
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn serve(args: ServeArgs, env_key: Option<Zeroizing<Vec<u8>>>) -> Result<(), String> {
    config::check_viewer_id(&args.viewer_id, args.viewer_epoch)?;
    let vault_addr = VaultAddr::parse(&args.vault_addr)?;
    let listener_tls = tls::server_config(&args.tls_cert, &args.tls_key, args.allow_classical_tls)?;
    if args.allow_classical_tls {
        log::warn!("the listener also offers classical key exchange (--allow-classical-tls)");
    }
    let vault_tls = tls::client_config(&args.vault_ca, &args.vault_client_cert, &args.vault_client_key)?;
    let key_text = fs::read_to_string(&args.vault_signing_key)
        .map_err(|e| format!("vault signing key {}: {e}", args.vault_signing_key.display()))?;
    let pinned = config::pin_vault_key(&key_text, &args.vault_signing_fingerprint)?;
    let link = HttpsVaultLink::new(vault_addr, vault_tls, &args.vault_mount)?;

    let keys = keys(&args.keys, env_key)?;
    let store = open_store(&args.keys.data_dir, &keys, &args.viewer_id, args.viewer_epoch, args.accept_empty_store)?;
    let cfg = AppConfig {
        viewer_id: args.viewer_id.clone(),
        viewer_epoch: args.viewer_epoch,
        vault_dsa_public_key: pinned.public_key,
        audience: pinned.fingerprint,
        reveal_hide_secs: args.reveal_hide_secs,
        allow_offline: args.allow_offline,
    };
    if args.allow_offline {
        log::warn!(
            "offline shares are accepted (--allow-offline): this viewer alone counts their uses and applies their \
             revocations, so protect its data directory and keys as the secrets themselves"
        );
    }
    let app = Arc::new(App::new(cfg, keys, store, link, system_clock()));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the runtime: {e}"))?;
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind(args.listen)
            .await
            .map_err(|e| format!("cannot listen on {}: {e}", args.listen))?;
        log::info!("serving https://{}/s for viewer {} (epoch {})", args.listen, args.viewer_id, args.viewer_epoch);
        let poll_app = app.clone();
        let every = Duration::from_secs(args.revocation_poll_secs);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            loop {
                tick.tick().await;
                match poll_app.sync_revocations().await {
                    Ok(0) => {}
                    Ok(n) => log::info!("revocation list: {n} new entries"),
                    Err(e) => {
                        log::warn!("revocation sync failed: {e}");
                        if let Err(e) = poll_app.note_clock() {
                            log::error!("could not record the clock for offline shares: {e}");
                        }
                    }
                }
            }
        });
        http::serve(Arc::new(Server::new(app)), listener, listener_tls, shutdown_signal()).await;
        Ok(())
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    // Take the operator key out of the environment before any thread exists,
    // so nothing started later can read it there.
    let env_key = std::env::var_os(OPERATOR_KEY_ENV).map(|v| Zeroizing::new(v.into_encoded_bytes()));
    if env_key.is_some() {
        std::env::remove_var(OPERATOR_KEY_ENV);
    }
    if let Err(e) = logging::init(&cli.log_level) {
        eprintln!("bv-share-viewer: {e}");
        return ExitCode::from(2);
    }
    let result = match cli.command {
        Command::Init(args) => keys(&args, env_key).map(|_| ()),
        Command::Serve(args) => serve(*args, env_key),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // Startup errors are this program's own text (paths, settings,
            // fingerprints), written whole so the operator can act on them.
            eprintln!("bv-share-viewer: {e}");
            ExitCode::FAILURE
        }
    }
}

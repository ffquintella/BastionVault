//! SSH session driver — `russh` + a tokio task per session.
//!
//! Lifecycle:
//!   1. The frontend calls `session_open_ssh` with a credential
//!      bundle pre-resolved on the Rust side (the credential bytes
//!      never travel through the JS layer — the Tauri command
//!      reads them out of barrier-encrypted storage, then hands
//!      this resolver the plaintext for the duration of the
//!      session).
//!   2. We open a russh connection, request a PTY, and spawn a
//!      background task that pumps bytes both directions: data
//!      from the remote PTY → emitted on a per-session Tauri
//!      event the WebviewWindow subscribes to; keystrokes from
//!      the WebviewWindow → pushed through an mpsc channel into
//!      the russh data writer.
//!   3. The session lives until any of: the operator closes the
//!      window (frontend calls `session_close`), the remote PTY
//!      sends EOF, the russh connection drops, or the host
//!      receives a panic in the worker task.

use std::sync::Arc;
use std::time::Duration;

use russh::client::{self, Config, Handler};
use russh::keys::{decode_secret_key, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::ChannelMsg;
use serde::Serialize;
use tauri::AppHandle;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::{SessionCleanup, SessionState, SshControl, SshSessionState};

/// What the caller needs to give us to drive a Phase-3 SSH
/// session. The credential bytes are wrapped in `Zeroizing` so
/// they're cleared on drop; they only survive long enough for
/// `russh::authenticate_*` to consume them.
pub struct SshOpenArgs {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub credential: SshCredential,
    /// Pinned host-key fingerprint (`SHA256:<base64>`); empty
    /// accepts any key on first connect (TOFU-without-pinning).
    pub host_key_fingerprint: String,
    /// The label rendered in the Tauri WebviewWindow title bar +
    /// emitted on the audit event. Format: `ssh user@host:port`.
    pub label: String,
    /// Optional cleanup task to run when the session closes
    /// (LDAP library check-in is the only kind today). Stored on
    /// the session record so `session_close` + the window's
    /// `WindowEvent::Destroyed` hook can both fire it.
    pub on_close: Option<SessionCleanup>,
    /// Keep recent output after it is delivered, so a window that takes
    /// the session over can redraw it (T38 Phase 6, the opt-in
    /// `session_workspace.replay_buffer`). See `session::output`.
    pub retain_output: bool,
}

// The `SecurityKey` variant is materially larger than the others (an OpenSSH
// public-key line plus a Tauri handle and the CTAP identity). Boxing it would
// buy a few bytes on a value that exists once per session open and is moved
// straight into the auth call — not worth the indirection.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum SshCredential {
    Password(Zeroizing<String>),
    PrivateKey {
        pem: Zeroizing<String>,
        passphrase: Option<Zeroizing<String>>,
    },
    /// OpenSSH-certificate auth: the caller minted a fresh keypair
    /// and got the public half signed by the BastionVault SSH engine
    /// (CA mode). russh authenticates by presenting the certificate
    /// to the server, which trusts the BV CA via
    /// `TrustedUserCAKeys`. Both halves are short-lived — the
    /// keypair is ephemeral to this session and the cert's TTL is
    /// bounded by the SSH role.
    Cert {
        pem: Zeroizing<String>,
        cert_openssh: String,
    },
    /// FIDO2 security-key auth (`sk-ssh-ed25519@openssh.com` /
    /// `sk-ecdsa-sha2-nistp256@openssh.com`). There is no private key to
    /// carry: the operator's authenticator holds it and signs the
    /// authentication request in place, one touch per connect. We present
    /// only the enrolled public key and delegate signing to
    /// [`super::sk_signer::SecurityKeySigner`].
    ///
    /// Unlike every other variant this one is not `Zeroizing`-wrapped —
    /// there is nothing secret in it.
    SecurityKey {
        /// Enrolled `authorized_keys` line.
        public_key_openssh: String,
        identity: super::sk_signer::SecurityKeyIdentity,
        app: AppHandle,
        pin_slot: Arc<std::sync::Mutex<Option<std::sync::mpsc::Sender<String>>>>,
    },
}

#[derive(Debug, Serialize, Clone)]
pub struct SshOpenOutcome {
    /// Per-session token the spawned WebviewWindow uses to claim
    /// its session via `session_input` / `session_resize` /
    /// `session_close`.
    pub token: String,
    /// Tauri event channel name the spawned WebviewWindow
    /// subscribes to for stdout bytes. One event per chunk; the
    /// payload is the raw bytes (base64 to keep JSON honest).
    pub stdout_event: String,
    /// Tauri event the host emits when the remote PTY closes or
    /// the connection drops, so the WebviewWindow can show
    /// "disconnected" rather than wait forever.
    pub closed_event: String,
}

/// Mint a fresh per-session token. Also drives the event channel
/// names so they're scoped to the session and don't bleed across
/// concurrent windows.
pub fn new_token() -> String {
    use rand::RngExt;
    let mut bytes = [0u8; 16];
    rand::rng().fill(&mut bytes[..]);
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("sess_{hex}")
}

pub fn stdout_event_name(token: &str) -> String {
    format!("session-stdout-{token}")
}

pub fn closed_event_name(token: &str) -> String {
    format!("session-closed-{token}")
}

/// Render an SSH auth rejection into something an operator can act on.
///
/// `attempted` is the method we offered; `offered` is the server's
/// `remaining_methods` hint. Naming both separates a *wrong*
/// credential (server still offers that method) from one of the
/// *wrong kind* — a stored password against a `PasswordAuthentication
/// no` target, where the server replies offering only `publickey`.
fn auth_failure_message(attempted: &str, offered: &[&str], partial_success: bool) -> String {
    let server_accepts = if offered.is_empty() {
        "server offered no further methods".to_string()
    } else {
        format!("server accepts: {}", offered.join(", "))
    };
    if partial_success {
        // The credential *was* accepted and the server wants a second
        // factor we can't present — not a bad credential, so don't
        // blame one.
        format!(
            "ssh: `{attempted}` accepted but the server requires further \
             authentication ({server_accepts}) — BastionVault can't chain \
             a second SSH auth method"
        )
    } else {
        format!("ssh: authentication rejected (offered `{attempted}`; {server_accepts})")
    }
}

/// Open the russh connection, request a PTY + interactive shell,
/// spawn the per-session pump task, and register the session on
/// `AppState`. Returns the metadata the spawned WebviewWindow
/// needs to claim the session.
pub async fn open_ssh_session(
    app: AppHandle,
    state: &crate::state::AppState,
    args: SshOpenArgs,
) -> Result<SshOpenOutcome, String> {
    let token = new_token();
    let stdout_event = stdout_event_name(&token);
    let closed_event = closed_event_name(&token);

    let (session, disconnect_slot) = connect_authenticated(
        &args.host,
        args.port,
        &args.username,
        args.credential,
        &args.host_key_fingerprint,
        "resource-connect/ssh",
    )
    .await?;

    // Open a channel + request a PTY + start an interactive shell.
    let mut channel = session.channel_open_session().await.map_err(|e| format!("channel_open_session: {e}"))?;

    // OpenSSH's client sends `no-more-sessions@openssh.com` AFTER
    // the session channel is open as a hardening hint ("I won't
    // open any more sessions on this connection — if you see one,
    // it's a hijack"). Sending it before the channel-open is
    // explicitly treated as an attack by sshd (it disconnects with
    // "Possible attack: attempt to open a session after additional
    // sessions disabled"). want_reply=false so servers that don't
    // recognise the extension just ignore it.
    if let Err(e) = session.no_more_sessions(false).await {
        log::warn!("resource-connect/ssh: no-more-sessions hint failed (continuing): {e:?}");
    }
    // Populated terminal modes blob, mirroring what OpenSSH's
    // client sends. IMPORTANT: do NOT include Pty::TTY_OP_END in
    // this slice — russh's pty-req encoder (client/session.rs)
    // computes the modes-string length prefix as `1 + 5 * len`
    // *before* iterating, but then skips any TTY_OP_END entries
    // and auto-appends a single TTY_OP_END byte. Including
    // TTY_OP_END here therefore makes the declared length 5 bytes
    // longer than the actual modes payload, so sshd reads past
    // the end of the modes string into padding/garbage, sees an
    // invalid mode opcode, and the session child dies — no
    // SSH_MSG_DISCONNECT, just a silent TCP teardown. This is the
    // root cause of the "early eof" we were chasing.
    let modes: &[(russh::Pty, u32)] = &[
        (russh::Pty::VINTR, 3),    // ^C
        (russh::Pty::VQUIT, 28),   // ^\
        (russh::Pty::VERASE, 127), // DEL
        (russh::Pty::VKILL, 21),   // ^U
        (russh::Pty::VEOF, 4),     // ^D
        (russh::Pty::VEOL, 0),
        (russh::Pty::VSTART, 17),   // ^Q
        (russh::Pty::VSTOP, 19),    // ^S
        (russh::Pty::VSUSP, 26),    // ^Z
        (russh::Pty::VREPRINT, 18), // ^R
        (russh::Pty::VWERASE, 23),  // ^W
        (russh::Pty::VLNEXT, 22),   // ^V
        (russh::Pty::ICRNL, 1),
        (russh::Pty::IXON, 1),
        (russh::Pty::IXANY, 0),
        (russh::Pty::IXOFF, 0),
        (russh::Pty::IMAXBEL, 1),
        (russh::Pty::ISIG, 1),
        (russh::Pty::ICANON, 1),
        (russh::Pty::ECHO, 1),
        (russh::Pty::ECHOE, 1),
        (russh::Pty::ECHOK, 1),
        (russh::Pty::ECHONL, 0),
        (russh::Pty::NOFLSH, 0),
        (russh::Pty::TOSTOP, 0),
        (russh::Pty::IEXTEN, 1),
        (russh::Pty::ECHOCTL, 1),
        (russh::Pty::ECHOKE, 1),
        (russh::Pty::PENDIN, 0),
        (russh::Pty::OPOST, 1),
        (russh::Pty::ONLCR, 1),
        (russh::Pty::TTY_OP_ISPEED, 38400),
        (russh::Pty::TTY_OP_OSPEED, 38400),
        // NOTE: no TTY_OP_END here — russh appends it for us.
    ];
    channel.request_pty(true, "xterm-256color", 80, 24, 0, 0, modes).await.map_err(|e| format!("request_pty: {e}"))?;
    // russh's request_pty / request_shell are fire-and-forget — they
    // call send_msg and return without awaiting the server's
    // CHANNEL_SUCCESS reply, even when want_reply=true. Most sshd
    // builds tolerate back-to-back channel requests, but some
    // (observed on RHEL/CentOS 8.x sshd 8.7) tear down the TCP
    // connection if shell-req arrives before they've finished
    // replying to pty-req. OpenSSH's client waits for the reply
    // between requests; mirror that here by draining the next
    // ChannelMsg before issuing the shell request. Anything other
    // than Success/Failure is forwarded into a small buffer so the
    // worker loop below picks it up on its first poll.
    let mut pre_shell_buf: Vec<u8> = Vec::new();
    match channel.wait().await {
        Some(ChannelMsg::Success) => {}
        Some(ChannelMsg::Failure) => {
            return Err("ssh: server refused pty-req".into());
        }
        Some(ChannelMsg::Data { data }) => pre_shell_buf.extend_from_slice(&data),
        Some(ChannelMsg::ExtendedData { data, .. }) => pre_shell_buf.extend_from_slice(&data),
        Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
            return Err("ssh: server closed the channel before pty-req completed".into());
        }
        _ => {}
    }
    channel.request_shell(true).await.map_err(|e| format!("request_shell: {e}"))?;
    // Drain the shell-req reply the same way so the worker loop
    // starts on the first real PTY byte.
    match channel.wait().await {
        Some(ChannelMsg::Success) => {}
        Some(ChannelMsg::Failure) => {
            return Err("ssh: server refused shell request".into());
        }
        Some(ChannelMsg::Data { data }) => pre_shell_buf.extend_from_slice(&data),
        Some(ChannelMsg::ExtendedData { data, .. }) => pre_shell_buf.extend_from_slice(&data),
        Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
            return Err("ssh: server closed the channel before shell request completed".into());
        }
        _ => {}
    }

    // Control channel — the per-session task pumps from here.
    let (tx, mut rx) = mpsc::channel::<SshControl>(64);
    // Output goes to the one webview that installed its IPC channel on
    // the sink (T111). `events` is still used for the closed notice,
    // which carries only a host-composed reason string and is still
    // routed to the holder's window label with `emit_to`.
    let events = super::routing::SessionEvents::new(app.clone(), token.clone());
    let output_sink = std::sync::Arc::new(std::sync::Mutex::new(super::output::SshOutputSink::new()));
    let output_sink_for_task = std::sync::Arc::clone(&output_sink);
    let closed_event_for_task = closed_event.clone();
    let retain_output = args.retain_output;

    tokio::spawn(async move {
        // The WebviewWindow takes a non-trivial amount of wall-time
        // to load + register its `listen()` handler for stdout
        // events — by the time the React effect runs, the remote
        // shell may have already printed its prompt + MOTD into a
        // void. Output is delivered only to a holder that has
        // completed the listener handshake (the first Resize it sends,
        // which every pane sends right after registering its
        // listeners), and only at the holder epoch it handshook at;
        // anything else is buffered for the next handshake. The same
        // rule carries a session across a move between windows
        // (T38 Phase 6): a transfer moves the epoch, so output waits
        // for the new window instead of reaching one that is not
        // listening yet. See `session::output`.
        let mut output = super::output::SessionOutput::new(super::output::OUTPUT_BUFFER_CAPACITY, retain_output);
        let mut received_output = !pre_shell_buf.is_empty();
        let mut stats = SessionStats::new();
        stats.record_rx(pre_shell_buf.len());
        output.record(&pre_shell_buf, false);
        {
            use zeroize::Zeroize;
            pre_shell_buf.zeroize();
        }
        #[allow(unused_assignments)]
        let mut close_reason: String = "remote host closed the connection".into();

        // Pump loop: select between (1) bytes from russh (forward
        // to the WebviewWindow as a Tauri event) and (2) control
        // messages from the frontend (write to russh / resize / close).
        loop {
            tokio::select! {
                msg = channel.wait() => {
                    match msg {
                        // stdout and stderr surface on the same event.
                        Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                            received_output = true;
                            stats.record_rx(data.len());
                            let delivered = match output.live_epoch() {
                                Some(epoch) => {
                                    // Gate the registry's current epoch under
                                    // the attachment lock first (the same
                                    // check `emit_if_epoch` did), then push
                                    // onto the sink's channel. The sink's own
                                    // attached_epoch is checked under its own
                                    // mutex, so a stale channel (missed detach
                                    // on a move) still refuses.
                                    if events.holder_epoch_is(epoch).await {
                                        let payload = super::output::ChunkPayload {
                                            bytes_b64: encode_b64(&data),
                                            notice: None,
                                        };
                                        let sink = output_sink_for_task.lock().unwrap_or_else(|p| p.into_inner());
                                        sink.send_if_epoch(payload, epoch)
                                    } else {
                                        false
                                    }
                                }
                                None => false,
                            };
                            output.record(&data, delivered);
                        }
                        Some(ChannelMsg::Eof) => {
                            close_reason = "remote sent EOF".into();
                            break;
                        }
                        Some(ChannelMsg::Close) => {
                            close_reason = "remote closed the channel".into();
                            break;
                        }
                        None => {
                            // The transport task records why it stopped
                            // (`HostKeyHandler::disconnected`); a generic
                            // guess is only the fallback.
                            let recorded = disconnect_slot.lock().ok().and_then(|g| g.clone());
                            close_reason = match recorded {
                                Some(why) => format!("ssh connection lost: {why}"),
                                None if received_output => {
                                    "ssh connection lost (transport ended without a recorded reason)".to_string()
                                }
                                None => "ssh transport closed before the shell produced any output".to_string(),
                            };
                            // How the link behaved right up to the drop, so
                            // a reset can be told from a quiet path.
                            close_reason = format!("{close_reason} [{}]", stats.summary());
                            break;
                        }
                        Some(ChannelMsg::ExitStatus { exit_status }) => {
                            // Status arrives before Eof/Close; the
                            // following message in the stream will
                            // break the loop with the right reason.
                            log::info!(
                                "resource-connect/ssh: remote exit status {exit_status}"
                            );
                        }
                        Some(ChannelMsg::ExitSignal { signal_name, error_message, .. }) => {
                            log::info!(
                                "resource-connect/ssh: remote exit signal {signal_name:?} ({error_message})"
                            );
                        }
                        _ => {}
                    }
                }
                ctl = rx.recv() => {
                    match ctl {
                        Some(SshControl::Data(bytes)) => {
                            if let Err(e) = channel.data(&bytes[..]).await {
                                log::warn!(
                                    "resource-connect/ssh: write to channel failed: {e:?}"
                                );
                                close_reason = format!("write to ssh channel failed: {e} [{}]", stats.summary());
                                break;
                            }
                            stats.record_tx(bytes.len());
                        }
                        Some(SshControl::Resize { cols, rows, epoch }) => {
                            if let Err(e) = channel
                                .window_change(cols as u32, rows as u32, 0, 0)
                                .await
                            {
                                log::warn!(
                                    "resource-connect/ssh: window_change failed: {e:?}"
                                );
                            }
                            // The first Resize a holder sends at an epoch
                            // is its "listener is live" signal: deliver
                            // what was buffered in one send and go live.
                            // T111: the signal is really `session_attach_
                            // ssh_output` installing the channel; the attach
                            // command issues this Resize so the handshake
                            // replay lands on the fresh channel.
                            if let Some(replay) = output.handshake(epoch) {
                                let delivered = if !events.holder_epoch_is(epoch).await {
                                    false
                                } else if replay.is_empty() {
                                    // Still mark the epoch live: the window
                                    // is listening even though there was
                                    // nothing buffered to send.
                                    true
                                } else {
                                    let payload = super::output::ChunkPayload {
                                        bytes_b64: encode_b64(&replay.bytes),
                                        notice: replay.notice.clone(),
                                    };
                                    let sink = output_sink_for_task.lock().unwrap_or_else(|p| p.into_inner());
                                    sink.send_if_epoch(payload, epoch)
                                };
                                if delivered {
                                    output.handshake_done(epoch);
                                }
                            }
                        }
                        Some(SshControl::Close) => {
                            close_reason = "operator closed the session".into();
                            let _ = channel.eof().await;
                            break;
                        }
                        None => {
                            close_reason = "session control channel dropped".into();
                            let _ = channel.eof().await;
                            break;
                        }
                    }
                }
            }
        }
        log::info!("resource-connect/ssh: worker exiting — reason: {close_reason} (session: {})", stats.summary());
        // Fire the closed event so the WebviewWindow shows
        // "disconnected" instead of waiting forever. The worker can
        // exit before the React listener has subscribed (a server
        // that drops the connection right after the shell request
        // is the worst case: pty-req + shell-req succeed, the
        // window spawns, but by the time React mounts the worker is
        // already gone). Re-emit a couple of times on a short delay
        // so the frontend picks it up no matter when its listener
        // came online.
        let payload = ClosedPayload { reason: close_reason };
        events.emit(&closed_event_for_task, payload.clone()).await;
        let events_for_replay = events.clone();
        let evt_for_replay = closed_event_for_task.clone();
        let payload_for_replay = payload.clone();
        tokio::spawn(async move {
            for delay in [200u64, 800, 2500] {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                events_for_replay.emit(&evt_for_replay, payload_for_replay.clone()).await;
            }
        });
        let _ = session.disconnect(russh::Disconnect::ByApplication, "", "").await;
    });

    // Register the session on AppState so subsequent commands
    // (input/resize/close) can find the control tx.
    {
        let mut sessions = state.connect_sessions.lock().await;
        sessions.insert(
            token.clone(),
            SessionState::Ssh(SshSessionState {
                input_tx: tx,
                output_sink: std::sync::Arc::clone(&output_sink),
                label: args.label.clone(),
                on_close: args.on_close.clone(),
            }),
        );
    }

    log::info!("resource-connect/ssh: opened session token={token} label={} ({}:{})", args.label, args.host, args.port);

    Ok(SshOpenOutcome { token, stdout_event, closed_event })
}

/// Dial `host:port`, check the host key against `host_key_fingerprint`
/// (empty = trust on first use, logged under `log_tag`) and authenticate
/// with `credential`. Shared by the shell session above and the SFTP
/// session (`session::sftp`), so both present credentials and verify the
/// host identically; only the channel opened afterwards differs.
pub(super) async fn connect_authenticated(
    host: &str,
    port: u16,
    username: &str,
    credential: SshCredential,
    host_key_fingerprint: &str,
    log_tag: &str,
) -> Result<(client::Handle<HostKeyHandler>, DisconnectSlot), String> {
    // Without keepalives a silent drop on the path (firewall/NAT idle
    // timeout) is only noticed on the next write, and an idle server-side
    // session is never reaped. Probe every 30 s; give up after 3 misses.
    let cfg = Arc::new(Config {
        keepalive_interval: Some(std::time::Duration::from_secs(30)),
        keepalive_max: 3,
        ..Config::default()
    });
    let observed = Arc::new(std::sync::Mutex::new(String::new()));
    let disconnect: DisconnectSlot = Arc::new(std::sync::Mutex::new(None));
    let handler = HostKeyHandler {
        expected_fp: host_key_fingerprint.to_string(),
        observed: observed.clone(),
        disconnect: disconnect.clone(),
        log_tag: log_tag.to_string(),
    };
    let mut session =
        client::connect(cfg, (host, port), handler).await.map_err(|e| format!("connect {host}:{port}: {e}"))?;

    // Auth — caller already picked one; we just dispatch.
    // russh ≥ 0.51 returns `AuthResult` (carrying success +
    // remaining-method hints) instead of a plain bool, and
    // `authenticate_publickey` takes a `PrivateKeyWithHashAlg`.
    //
    // Recorded before the match consumes `credential`, so a
    // rejection can name the method we actually offered.
    let attempted = match &credential {
        SshCredential::Password(_) => "password",
        SshCredential::PrivateKey { .. } => "publickey",
        SshCredential::Cert { .. } => "publickey (openssh certificate)",
        SshCredential::SecurityKey { .. } => "publickey (security key)",
    };
    let auth_result = match credential {
        SshCredential::Password(pw) => {
            session.authenticate_password(username, pw.as_str()).await.map_err(|e| format!("password auth: {e}"))?
        }
        SshCredential::PrivateKey { pem, passphrase } => {
            let key = decode_secret_key(pem.as_str(), passphrase.as_deref().map(|p| p.as_str()))
                .map_err(|e| format!("parse private key: {e}"))?;
            // An RSA key must sign with the hash the server advertises
            // (rsa-sha2-256/512). `None` means legacy `ssh-rsa` (SHA-1),
            // which OpenSSH ≥ 8.8 refuses while still listing `publickey`
            // as an accepted method — indistinguishable from a bad key.
            let hash = if key.algorithm().is_rsa() {
                session.best_supported_rsa_hash().await.map_err(|e| format!("publickey auth: {e}"))?.flatten()
            } else {
                None
            };
            let key_arg = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
            session.authenticate_publickey(username, key_arg).await.map_err(|e| format!("publickey auth: {e}"))?
        }
        SshCredential::Cert { pem, cert_openssh } => {
            let key = decode_secret_key(pem.as_str(), None).map_err(|e| format!("parse ephemeral private key: {e}"))?;
            let cert = russh::keys::ssh_key::Certificate::from_openssh(cert_openssh.trim())
                .map_err(|e| format!("parse signed certificate: {e}"))?;
            // Same rule as a bare RSA key: russh signs with this hash and
            // names the matching `rsa-sha2-*-cert` type (RFC 8332 §3).
            let hash = if key.algorithm().is_rsa() {
                session.best_supported_rsa_hash().await.map_err(|e| format!("openssh-cert auth: {e}"))?.flatten()
            } else {
                None
            };
            session
                .authenticate_openssh_cert(username, PrivateKeyWithHashAlg::new(Arc::new(key), hash), cert)
                .await
                .map_err(|e| format!("openssh-cert auth: {e}"))?
        }
        SshCredential::SecurityKey { public_key_openssh, identity, app, pin_slot } => {
            let public_key = russh::keys::ssh_key::PublicKey::from_openssh(public_key_openssh.trim())
                .map_err(|e| format!("parse enrolled security-key public key: {e}"))?;
            let mut signer = super::sk_signer::SecurityKeySigner::new(identity, app, pin_slot);
            // russh drives the ceremony and calls back into the signer with
            // the buffer to sign; the operator touches the key at that point.
            session
                .authenticate_publickey_with(username, public_key, None, &mut signer)
                .await
                .map_err(|e| format!("security-key auth: {e}"))?
        }
    };
    // Name the method we offered and the ones the server is still
    // willing to take. Without the `remaining_methods` hint a
    // credential of the wrong *kind* (a stored password against a
    // `PasswordAuthentication no` target) is indistinguishable from a
    // wrong password, and the operator has no way to tell from the
    // GUI which one they are looking at.
    if let client::AuthResult::Failure { remaining_methods, partial_success } = &auth_result {
        let offered: Vec<&'static str> = remaining_methods.iter().map(<&'static str>::from).collect();
        return Err(auth_failure_message(attempted, &offered, *partial_success));
    }

    // TOFU log if no pin was supplied.
    {
        let fp = observed.lock().map(|g| g.clone()).unwrap_or_default();
        if host_key_fingerprint.is_empty() && !fp.is_empty() {
            log::warn!("{log_tag}: accepted unpinned host key for {host}:{port} — pin {fp} on the profile to lock");
        }
    }

    Ok((session, disconnect))
}

#[derive(Serialize, Clone)]
pub(super) struct ClosedPayload {
    /// Human-readable reason the session ended. Surfaced in the
    /// session window's status bar so the operator can tell apart
    /// "I clicked Disconnect" from "the server killed it during
    /// PAM" without having to dig into logs.
    pub(super) reason: String,
}

// `ChunkPayload` moved to `session::output` (T111): it is now the
// item type of the per-webview `tauri::ipc::Channel<ChunkPayload>`
// that `session_attach_ssh_output` installs on the sink.

fn encode_b64(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    STANDARD.encode(bytes)
}

/// Decode the base64 the frontend sent on `session_input`. Mirrors
/// the encoding direction we use for stdout.
pub fn decode_b64(b64: &str) -> Result<Vec<u8>, String> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    STANDARD.decode(b64.as_bytes()).map_err(|e| format!("base64 decode: {e}"))
}

/// Why the russh transport task ended, written by
/// [`HostKeyHandler::disconnected`] and read by the session pump when
/// its channel closes without an EOF.
pub(super) type DisconnectSlot = Arc<std::sync::Mutex<Option<String>>>;

pub(super) struct HostKeyHandler {
    expected_fp: String,
    observed: Arc<std::sync::Mutex<String>>,
    disconnect: DisconnectSlot,
    log_tag: String,
}

// russh ≥ 0.59 dropped `#[async_trait]` on `Handler` in favour of
// return-position `impl Future`. The async-fn-in-trait sugar makes the
// implementation read identically to the previous version.
impl Handler for HostKeyHandler {
    type Error = russh::Error;
    async fn check_server_key(&mut self, server_key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        // russh >= 0.63 passes a host certificate here only when the client
        // advertises a certificate host-key algorithm
        // (`Preferred::host_key_certificates`), which this client never does
        // (`Config::default()`, empty list). The pin is a bare key's
        // fingerprint and no CA is trusted, so a certificate is refused
        // rather than judged by the key inside it.
        let PublicKeyOrCertificate::PublicKey { key: server_public_key, .. } = server_key else {
            return Ok(false);
        };
        let fp = openssh_sha256_fingerprint(server_public_key);
        if let Ok(mut g) = self.observed.lock() {
            *g = fp.clone();
        }
        if self.expected_fp.is_empty() {
            return Ok(true);
        }
        Ok(fp == self.expected_fp)
    }

    async fn disconnected(&mut self, reason: client::DisconnectReason<Self::Error>) -> Result<(), Self::Error> {
        let why = match &reason {
            client::DisconnectReason::ReceivedDisconnect(info) => format!("server sent disconnect: {info:?}"),
            client::DisconnectReason::Error(russh::Error::KeepaliveTimeout) => {
                "server did not answer keepalives".to_string()
            }
            client::DisconnectReason::Error(russh::Error::InactivityTimeout) => "inactivity timeout".to_string(),
            // An IO error is the socket itself failing; the kind and errno
            // tell a peer/middlebox reset (ECONNRESET, EPIPE) from a local
            // network change (ENETDOWN, ENETUNREACH, EHOSTUNREACH) or a
            // timeout (ETIMEDOUT).
            client::DisconnectReason::Error(russh::Error::IO(e)) => {
                format!("transport error: {e} (io kind={:?}, os_error={:?})", e.kind(), e.raw_os_error())
            }
            client::DisconnectReason::Error(e) => format!("transport error: {e}"),
        };
        log::warn!("{}: ssh transport ended: {why}", self.log_tag);
        if let Ok(mut g) = self.disconnect.lock() {
            *g = Some(why);
        }
        match reason {
            client::DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            client::DisconnectReason::Error(e) => Err(e),
        }
    }
}

/// Handler for [`probe_host_key`]: records the offered key's fingerprint
/// and then refuses it, so the handshake ends before any authentication
/// is attempted and no credential is ever presented to an unpinned host.
struct ProbeHandler {
    observed: Arc<std::sync::Mutex<String>>,
}

impl Handler for ProbeHandler {
    type Error = russh::Error;
    async fn check_server_key(&mut self, server_key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        // Only a bare key is recorded: a certificate is never negotiated
        // (see `HostKeyHandler::check_server_key`), and its embedded key is
        // not what a pin names.
        if let PublicKeyOrCertificate::PublicKey { key, .. } = server_key {
            if let Ok(mut g) = self.observed.lock() {
                *g = openssh_sha256_fingerprint(key);
            }
        }
        Ok(false)
    }
}

/// Fetch the host-key fingerprint (`SHA256:<base64>`) an SSH server offers,
/// for the profile editor's trust-on-first-use pin helper. Nothing is
/// authenticated or sent beyond the key exchange.
pub async fn probe_host_key(host: &str, port: u16) -> Result<String, String> {
    let observed = Arc::new(std::sync::Mutex::new(String::new()));
    let handler = ProbeHandler { observed: observed.clone() };
    let cfg = Arc::new(Config::default());
    let attempt = tokio::time::timeout(CONNECT_TIMEOUT, client::connect(cfg, (host, port), handler)).await;
    let fp = observed.lock().map(|g| g.clone()).unwrap_or_default();
    if !fp.is_empty() {
        return Ok(fp);
    }
    match attempt {
        Err(_) => Err(format!("{host}:{port} did not complete the SSH key exchange in time")),
        Ok(Err(e)) => Err(format!("connect {host}:{port}: {e}")),
        Ok(Ok(_)) => Err(format!("{host}:{port} completed the handshake without offering a host key")),
    }
}

fn openssh_sha256_fingerprint(key: &PublicKey) -> String {
    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
    use russh::keys::PublicKeyBase64;
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(key.public_key_bytes());
    format!("SHA256:{}", STANDARD_NO_PAD.encode(h.finalize()))
}

/// Detach the IPC output channel of SSH session `token`, if it is
/// one — the move path's counterpart to [`rdp::detach_frames`]. The
/// pump keeps the chunks it holds and the next
/// `session_attach_ssh_output` — the new window's — replays them at
/// the new holder epoch.
pub async fn detach_output(state: &crate::state::AppState, token: &str) {
    let sink = match state.connect_sessions.lock().await.get(token) {
        Some(SessionState::Ssh(s)) => std::sync::Arc::clone(&s.output_sink),
        _ => return,
    };
    match sink.lock() {
        Ok(mut sink) => sink.detach(),
        Err(poisoned) => poisoned.into_inner().detach(),
    };
}

/// Push a control message into a session's control channel. Used by
/// the `session_input` / `session_resize` / `session_close` Tauri
/// commands.
pub async fn send_control(state: &crate::state::AppState, token: &str, ctl: SshControl) -> Result<(), String> {
    let sessions = state.connect_sessions.lock().await;
    match sessions.get(token) {
        Some(SessionState::Ssh(s)) => {
            s.input_tx.send(ctl).await.map_err(|_| "session control channel closed".to_string())
        }
        Some(_) => Err(format!("session `{token}` is not an SSH session (cannot route SSH control message)")),
        None => Err(format!("session token `{token}` not found")),
    }
}

/// Drop a session from AppState. Called on `session_close` and on
/// the `session-closed` event the worker emits when the remote
/// PTY hangs up.
/// Drop a session from `connect_sessions` and fire any cleanup
/// hook captured at open time. Returns the captured hook (if any)
/// so the caller can run it through the appropriate context (the
/// LDAP library check-in needs the AppHandle + token).
pub async fn drop_session(state: &crate::state::AppState, token: &str) -> Option<SessionCleanup> {
    let mut sessions = state.connect_sessions.lock().await;
    let removed = sessions.remove(token);
    drop(sessions);
    // Phase 7.4 — also drop any stashed Rustion lifecycle bundle keyed
    // by the same token. The window's close hook already calls
    // rustion/session/kill so the bastion releases the slot; this just
    // clears the GUI-side mirror.
    state.rustion_session_bundles.lock().await.remove(token);
    // T38: and its window attachment, so no later window close or
    // watchdog tick finds the token and stops it a second time.
    state.session_attachments.lock().await.remove(token);
    match removed {
        Some(SessionState::Ssh(s)) => {
            log::info!("resource-connect/ssh: closed session token={token}");
            s.on_close
        }
        Some(SessionState::Rdp(s)) => {
            log::info!("resource-connect/ssh: dropped (was RDP) token={token}");
            s.on_close
        }
        // A web entry carries its own teardown (close audit + data-dir
        // removal) rather than a `SessionCleanup`; run it here so this
        // path can't skip it.
        Some(SessionState::Web(w)) => {
            crate::session::web::finish_session(token, w, crate::session::web::WebCloseReason::Dropped).await;
            None
        }
        // Cancels any transfer in flight and closes the SSH connection.
        Some(SessionState::Sftp(s)) => {
            log::info!("resource-connect/sftp: closed SFTP session token={token}");
            let on_close = s.on_close.clone();
            s.shut_down();
            on_close
        }
        // Cancels any transfer in flight, disconnects the share, logs off.
        Some(SessionState::Smb(s)) => {
            log::info!("resource-connect/smb: closed SMB session token={token}");
            let on_close = s.on_close.clone();
            s.shut_down();
            on_close
        }
        // The plugin holds the session; its close hook `DELETE`s it there.
        Some(SessionState::Sql(s)) => {
            log::info!("resource-connect/ssh: dropped SQL session token={token}");
            Some(s.cleanup())
        }
        None => None,
    }
}

/// Traffic counters for one shell session, kept by the pump loop so a
/// lost connection can say how it died: a host that was streaming output
/// until the instant of the drop (small `since_last_rx`) was reset or
/// killed, a quiet link points at the path or the local network.
pub(super) struct SessionStats {
    started: std::time::Instant,
    last_rx: Option<std::time::Instant>,
    last_tx: Option<std::time::Instant>,
    rx_bytes: u64,
    tx_bytes: u64,
}

impl SessionStats {
    pub(super) fn new() -> Self {
        Self { started: std::time::Instant::now(), last_rx: None, last_tx: None, rx_bytes: 0, tx_bytes: 0 }
    }

    pub(super) fn record_rx(&mut self, n: usize) {
        self.last_rx = Some(std::time::Instant::now());
        self.rx_bytes += n as u64;
    }

    pub(super) fn record_tx(&mut self, n: usize) {
        self.last_tx = Some(std::time::Instant::now());
        self.tx_bytes += n as u64;
    }

    /// One-line summary, e.g.
    /// `up 12m03s, last data from host 0.4s ago (1.2 MiB rx), last keystroke 31.0s ago (88 B tx)`.
    pub(super) fn summary(&self) -> String {
        let ago = |t: Option<std::time::Instant>| match t {
            Some(t) => format!("{:.1}s ago", t.elapsed().as_secs_f64()),
            None => "never".to_string(),
        };
        let up = self.started.elapsed().as_secs();
        format!(
            "up {}m{:02}s, last data from host {} ({} rx), last keystroke {} ({} tx)",
            up / 60,
            up % 60,
            ago(self.last_rx),
            human_bytes(self.rx_bytes),
            ago(self.last_tx),
            human_bytes(self.tx_bytes),
        )
    }
}

fn human_bytes(n: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    if n >= MIB {
        format!("{:.1} MiB", n as f64 / MIB as f64)
    } else if n >= KIB {
        format!("{:.1} KiB", n as f64 / KIB as f64)
    } else {
        format!("{n} B")
    }
}

/// Time budget for the whole connect+auth phase. Beyond this we
/// give up and report a clear timeout to the operator. 30s lines
/// up with the SMB transport's posture.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(test)]
mod session_stats_tests {
    use super::{human_bytes, SessionStats};

    #[test]
    fn fresh_session_reports_no_traffic() {
        let s = SessionStats::new().summary();
        assert!(s.contains("last data from host never (0 B rx)"), "{s}");
        assert!(s.contains("last keystroke never (0 B tx)"), "{s}");
    }

    #[test]
    fn counts_both_directions_separately() {
        let mut st = SessionStats::new();
        st.record_rx(2048);
        st.record_rx(1024);
        st.record_tx(5);
        let s = st.summary();
        assert!(s.contains("(3.0 KiB rx)"), "{s}");
        assert!(s.contains("(5 B tx)"), "{s}");
        assert!(!s.contains("from host never"), "{s}");
    }

    #[test]
    fn human_bytes_scales() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(3 * 1024 * 1024), "3.0 MiB");
    }
}

#[cfg(test)]
mod auth_failure_message_tests {
    use super::auth_failure_message;

    /// The apldc1vds0045 case: a password-shaped resource secret
    /// dialled at a target with `PasswordAuthentication no`. The
    /// server replies offering only `publickey`, and the message has
    /// to make the kind mismatch readable.
    #[test]
    fn names_the_mismatch_between_offered_and_accepted_methods() {
        let msg = auth_failure_message("password", &["publickey"], false);
        assert_eq!(msg, "ssh: authentication rejected (offered `password`; server accepts: publickey)");
    }

    /// Same method back from the server means the credential itself
    /// was wrong, not its kind — the operator should not be sent
    /// hunting for a key.
    #[test]
    fn same_method_back_reads_as_a_bad_credential() {
        let msg = auth_failure_message("password", &["publickey", "password"], false);
        assert!(msg.contains("offered `password`"), "{msg}");
        assert!(msg.contains("server accepts: publickey, password"), "{msg}");
    }

    /// A server that closes the door entirely still gets a message
    /// that says so rather than an empty method list.
    #[test]
    fn empty_method_list_does_not_render_a_dangling_accepts_clause() {
        let msg = auth_failure_message("publickey", &[], false);
        assert_eq!(msg, "ssh: authentication rejected (offered `publickey`; server offered no further methods)");
        assert!(!msg.contains("server accepts"), "{msg}");
    }

    /// Partial success is not a rejected credential — the wording
    /// must not blame it, or the operator rotates a working secret.
    #[test]
    fn partial_success_reports_a_second_factor_not_a_bad_credential() {
        let msg = auth_failure_message("publickey", &["keyboard-interactive"], true);
        assert!(msg.contains("accepted but the server requires further authentication"), "{msg}");
        assert!(msg.contains("server accepts: keyboard-interactive"), "{msg}");
        assert!(!msg.contains("authentication rejected"), "{msg}");
    }
}

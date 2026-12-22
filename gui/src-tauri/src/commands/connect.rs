//! Tauri commands for the Resource Connect SSH/RDP session windows.
//!
//! Phase 3 ships SSH with the **Secret** credential source.
//! The credential resolver runs entirely on the Rust side: the
//! frontend supplies (resource_name, secret_id, profile_id); the
//! command pulls the secret out of barrier-encrypted storage,
//! resolves the credential into [`session::ssh::SshCredential`],
//! and feeds it straight to russh. The credential bytes never
//! cross the IPC boundary back to the JS layer.

use std::collections::HashMap;

use bv_client::Operation;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tauri::{AppHandle, Emitter, Manager, State, Webview, WebviewUrl, WebviewWindowBuilder};
use zeroize::Zeroizing;

use crate::commands::connect_provider;
use crate::error::{CmdResult, CommandError};
use crate::preferences::SessionWorkspacePrefs;
use crate::session::{
    self,
    attachments::{own_window_label, SessionDescriptor},
    ssh::{open_ssh_session, SshCredential, SshOpenArgs, SshOpenOutcome, CONNECT_TIMEOUT},
    workspace::{self, Placement},
    SshControl,
};
use crate::state::AppState;

// Resource module is mounted at `resources/`; the engine itself
// nests records under `resources/resources/<name>` and secrets
// under `resources/secrets/<name>/<key>`. We carry only the mount
// prefix here so each call site can pick the right sub-path —
// matches the convention in `commands/resources.rs` (which uses
// the same `RESOURCE_MOUNT = "resources/"`).
const RESOURCE_MOUNT: &str = "resources/";

#[derive(Deserialize)]
pub struct SshOpenRequest {
    /// Resource name the profile lives on. Used to load the
    /// metadata + the secret.
    pub resource_name: String,
    /// Profile id — resolves protocol/target/user/credential
    /// source. The host re-reads the profile from the resource
    /// rather than trusting any client-side copy of it.
    pub profile_id: String,
    /// Optional operator-supplied credential payload. Required
    /// only for `LdapBindMode::Operator` profiles, where the
    /// frontend pops a prompt before calling open and forwards
    /// the typed username/password through this field.
    #[serde(default)]
    pub operator_credential: Option<OperatorCredential>,
    /// Single-use ticket from the connect-time MFA ceremony. Required when
    /// the profile carries `require_mfa`; the *server* decides that, so
    /// omitting it on a gated profile is refused rather than ignored. See
    /// `features/connect-mfa-and-fido2-ssh.md`.
    #[serde(default)]
    pub connect_ticket: Option<String>,
    /// The account the operator picked in the provider account picker
    /// (`connect_provider_candidates`). Required for a profile whose
    /// credential source is `provider`, refused for any other. An opaque id:
    /// the credential itself is released to this host (direct) or sealed by
    /// the server (rustion), never sent by the webview.
    #[serde(default)]
    pub provider_account_id: Option<String>,
    /// Where the session should be rendered (T38). Absent = the GUI
    /// preference default (`workspace-tab` unless the operator chose
    /// otherwise). Parsed strictly: an unknown value fails the call.
    #[serde(default)]
    pub placement: Option<Placement>,
    /// Set when this open re-creates a pane of a saved Session Workspace
    /// layout (T38 Phase 5). See [`SessionRestoreRef`].
    #[serde(default)]
    pub restore: Option<SessionRestoreRef>,
}

/// A layout restore's per-pane context (T38 Phase 5). Restoring re-runs
/// this normal open path for every pane — connect gate, transport tier and
/// connect-time MFA included — and this only adds two things: the open is
/// refused before anything is read if the active namespace is not the one
/// the pane was saved in, and the session is tagged with the placeholder
/// it fills in the workspace.
#[derive(Deserialize, Debug, Clone)]
pub struct SessionRestoreRef {
    /// Namespace the pane was saved in (`""` = root).
    pub namespace: String,
    /// The workspace's placeholder id (`[A-Za-z0-9_-]{1,32}`), echoed in
    /// the session listing so the workspace fills that placeholder.
    pub pane_ref: String,
}

#[derive(Deserialize, Default)]
pub struct OperatorCredential {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct SshOpenResponse {
    pub token: String,
    pub stdout_event: String,
    pub closed_event: String,
    pub window_label: String,
}

#[tauri::command]
pub async fn session_open_ssh(
    state: State<'_, AppState>,
    app: AppHandle,
    request: SshOpenRequest,
) -> CmdResult<SshOpenResponse> {
    // Where this open happens (namespace, vault) — and, for a layout
    // restore, the namespace check — before anything is read.
    let opened_in = open_context(&state, request.restore.as_ref()).await?;
    // Load the resource metadata.
    let meta = read_resource_meta(&state, &request.resource_name).await?;

    // Resolve the profile.
    let profile = find_profile(&meta, &request.profile_id).ok_or_else(|| {
        CommandError::from(format!(
            "profile `{}` not found on resource `{}`",
            request.profile_id, request.resource_name
        ))
    })?;
    // Strict protocol check before anything is resolved or dialled: a
    // `web` (or unknown) profile handed to this command must not be
    // opened as SSH.
    session::ProfileProtocol::require(&profile, session::ProfileProtocol::Ssh).map_err(CommandError::from)?;
    // Where it renders is decided before anything is resolved or dialled,
    // so a placement this build cannot honour costs no dial and no ticket.
    let (placement, layout_prefs) = resolve_session_layout(request.placement)?;
    require_restore_in_workspace(&opened_in, placement)?;

    // Web / SSH mutual exclusion (T111: SSH joined `session::web_channel_
    // conflict` once its output moved onto a per-webview Channel). Refused
    // early so nothing is resolved or dialled and no MFA ticket is burnt;
    // `session_attach_ssh_output` re-checks under the registry lock when
    // it installs the channel, which is the check that closes the race.
    if let Some(conflict) =
        session::registry_web_channel_conflict(session::ProfileProtocol::Ssh, &*state.connect_sessions.lock().await)
    {
        log::warn!(
            target: "audit",
            "connect.ssh.refused: reason={} action=open resource={}",
            conflict.audit_reason,
            request.resource_name,
        );
        return Err(CommandError::from(conflict.message));
    }

    // Compute the effective target, user, port from the profile +
    // resource metadata defaults.
    let host_candidates = profile_host_candidates(&profile, &meta);
    if host_candidates.is_empty() {
        return Err(CommandError::from(
            "resource has no hostname or ip_address; set one or override target_host on the profile".to_string(),
        ));
    }
    let port = profile_port(&profile);
    let username = profile_username(&profile);
    // Allow empty here; LDAP sources can supply the username via
    // `effective_username`. We re-validate after resolution.
    let host_key_fingerprint = profile.get("host_key_pin").and_then(|v| v.as_str()).unwrap_or("").to_string();

    // Pick the resource's first host candidate as the policy's
    // `target_host` — what the bastion dials after consuming the ticket.
    // The resource's full candidate list still applies on the direct path.
    let primary_target_host = host_candidates.first().cloned().unwrap_or_default();

    // For secret-backed credentials, prefer server-side resolution through
    // `rustion/v2/session/open`: BastionVault resolves and injects the
    // secret, so a connect-only operator (capability `connect` but not
    // `read`) can still open a brokered session — the GUI never reads the
    // credential on this path. Returns `Direct` when the policy doesn't
    // route through a bastion, in which case we fall back to the
    // client-side resolution path below (Secret + LDAP / SSH-engine / PKI).
    let credential_source = profile.get("credential_source").cloned().unwrap_or(Value::Null);
    let credential_source_kind = credential_source.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    // A `provider` profile carries the account the operator picked; checked
    // here, before any credential is resolved or any ticket redeemed.
    let provider_pick = connect_provider::provider_pick_for_open(&profile, request.provider_account_id.as_deref())?;
    // ...and its account is a static credential, so the SSH login-class rule
    // is settled before *either* route: on a brokered resource neither the
    // bastion route below nor the direct path may have it released. (The
    // server refuses it on both routes too, `brokered_requires_ssh_engine`.)
    let mut provider_login_class = match provider_pick {
        Some(_) => Some(enforce_ssh_login_class(&state, &request.resource_name, &meta, credential_source_kind).await?),
        None => None,
    };

    // `secret`, `ssh-engine`, `default-account` and `provider` sources
    // resolve server-side on the v2 path: BastionVault either injects the
    // stored secret (`secret`), releases the operator's picked account
    // (`provider`), or mints + signs an ephemeral cert (`ssh-engine` /
    // `default-account`, brokered) and seals it into the envelope — the GUI
    // never holds the credential. `default-account` is an `ssh-engine` mint
    // whose principal is the connecting operator's own account, so
    // `open_rustion_session_v2_ssh` resolves that account and rewrites the
    // kind before it calls the server. When the policy doesn't route through
    // a bastion, `open_rustion_session_v2_ssh` returns `Direct` and we fall
    // back to the client-side path below (which mints locally for a direct
    // dial, or, for `provider`, has `connect/authorize` release the account).
    let v2_resolvable = matches!(credential_source_kind, "secret" | "ssh-engine" | "default-account" | "provider");
    let v2_route: Option<ConnectRoute> = if v2_resolvable {
        let r = open_rustion_session_v2_ssh(
            &state,
            &request.resource_name,
            &request.profile_id,
            request.connect_ticket.as_deref(),
            &meta,
            &profile,
            &primary_target_host,
            port,
            &username,
            &credential_source,
            provider_pick.as_ref().map(|p| p.account_id.as_str()),
        )
        .await?;
        match r {
            ConnectRoute::Rustion { .. } => Some(r),
            ConnectRoute::Direct => None,
        }
    } else {
        None
    };

    // `credential` is `Some` only on the client-side path (direct dials and
    // non-secret kinds). The v2 server-side path dials the bastion with the
    // ticket and never resolves a target credential locally.
    // Carries the resolved login-class + minted-artifact details so the
    // direct-path `session.open` audit line (below) can stamp
    // `login_class` / `ssh_engine_mode` / `cert_serial` / the resolved
    // tier chain. Left `None` on the v2 server-side path (the rustion
    // module stamps those fields server-side).
    let mut session_audit: Option<(EffectiveLoginClassView, Option<EngineMint>)> = None;
    // Set on a direct provider launch: the account's login and the one target
    // its credential was released for (the secret itself has moved into the
    // dial credential below).
    let mut provider_release: Option<connect_provider::ProviderRelease> = None;
    let (route, credential, username, on_close): (
        ConnectRoute,
        Option<SshCredential>,
        String,
        Option<crate::session::SessionCleanup>,
    ) = if let Some(r) = v2_route {
        // Brokered: `rustion/v2/session/open` already evaluated the profile's
        // MFA gate and burnt the ticket. Redeeming it again here would fail —
        // exactly one server-side consumer runs per connect.
        (r, None, username, None)
    } else if let Some(pick) = &provider_pick {
        // Direct, `provider`: the login-class rule was settled above, before
        // any route, so a brokered resource has already refused.
        let lc = provider_login_class
            .take()
            .ok_or_else(|| CommandError::from("the login class was not resolved for this launch".to_string()))?;
        // One server call redeems the MFA ticket (gated profiles) and
        // releases the picked account, for the target it names.
        let mut release = connect_provider::authorize_provider_direct(
            &state,
            &request.resource_name,
            &request.profile_id,
            request.connect_ticket.as_deref(),
            pick,
            "ssh",
        )
        .await?;
        let cred = release.take_ssh_credential()?;
        // The released login name is authoritative; the profile's
        // `username` is not used for a provider profile.
        let username = release.username.clone();
        session_audit = Some((lc, None));
        provider_release = Some(release);
        // No route resolution: `authorize` released this credential for a
        // direct session only (it refuses under `rustion-required` or a lock
        // violation, and the v2 path above already took any bastion route),
        // so it is never handed to a bastion from here.
        (ConnectRoute::Direct, Some(cred), username, None)
    } else {
        // Direct dial: this is the one place the ticket gets redeemed. Runs
        // before any credential is resolved or minted, so on a gated profile
        // nothing happens until the server has verified the factor. On an
        // ungated profile the server answers `authorized` straight away.
        crate::commands::connect_mfa::authorize_direct(
            &state,
            &request.resource_name,
            &request.profile_id,
            request.connect_ticket.as_deref(),
        )
        .await?;

        let (resolved, lc) = resolve_ssh_credential(
            &state,
            &app,
            &request.resource_name,
            &profile,
            &meta,
            request.operator_credential.as_ref(),
        )
        .await?;
        let cred = resolved.credential;
        session_audit = Some((lc, resolved.engine_mint));
        // LDAP profiles can override the profile's username with the one the
        // cred resolver returned (static_role / library set returns the
        // canonical service-account username).
        let username = resolved.effective_username.unwrap_or(username);
        if username.is_empty() {
            return Err(CommandError::from(
                "SSH profile has no username (set profile.username, use a `default-account` or LDAP \
                 credential source, or give the ssh-engine role a `default_user`)"
                    .to_string(),
            ));
        }
        let route = resolve_ssh_connect_route(
            &state,
            &request.resource_name,
            &meta,
            &profile,
            &primary_target_host,
            port,
            &username,
            &cred,
        )
        .await?;
        (route, Some(cred), username, resolved.on_close)
    };

    // When the policy routes through a bastion, replace the dial inputs:
    // the operator connects to bastion_host:bastion_port as user
    // `operator` with the ticket as the SSH password. The bastion has
    // its own host key, so the resource's `host_key_pin` no longer
    // applies — we pin the *bastion's* host key instead, using the
    // fingerprint discovered from `GET /v1/listeners` and stored on the
    // target record (`bastion_pin`). Empty means the bastion advertised
    // no fingerprint (pre-v2 listener schema); the SSH dialler then logs
    // an unpinned-TOFU warning rather than failing, matching the direct
    // path's posture for an unset pin.
    //
    // A direct provider launch dials exactly the target `authorize`
    // released the credential for — never the resource's other candidates.
    let dial_plan = match &provider_release {
        Some(r) => connect_provider::DialPlan::Pinned(r.target.clone()),
        None => connect_provider::DialPlan::Candidates(host_candidates),
    };
    let (host_candidates, port, username_for_dial, credential_for_dial, host_key_fingerprint, rustion_label) =
        match &route {
            ConnectRoute::Direct => {
                let cred = credential
                    .clone()
                    .ok_or_else(|| CommandError::from("direct dial requires a resolved credential".to_string()))?;
                (dial_plan.hosts(), dial_plan.port(port), username.clone(), cred, host_key_fingerprint, None)
            }
            ConnectRoute::Rustion { bastion_host, bastion_port, ticket, bastion_name, bastion_pin, .. } => {
                if bastion_pin.is_empty() {
                    log::warn!(
                        "resource-connect/ssh: bastion `{}` advertised no host-key fingerprint \
                     — dialling unpinned (TOFU). Run `rustion_target_refresh_listeners` against \
                     a Rustion ≥ listener-schema-v2 to enable pinning.",
                        bastion_name
                    );
                }
                log::info!(
                    "resource-connect/ssh: routing through Rustion bastion `{}` ({}:{}) host-key-pin={}",
                    bastion_name,
                    bastion_host,
                    bastion_port,
                    if bastion_pin.is_empty() { "none" } else { bastion_pin.as_str() }
                );
                (
                    vec![bastion_host.clone()],
                    *bastion_port,
                    "operator".to_string(),
                    SshCredential::Password(Zeroizing::new(ticket.clone())),
                    bastion_pin.clone(),
                    Some(bastion_name.clone()),
                )
            }
        };

    // Walk the host candidates in order (IP before hostname when
    // both are set on the resource). Fall back to the next candidate
    // only on network-layer failures — auth rejections short-circuit
    // so we don't burn auth attempts on every candidate. A pinned plan
    // (provider launch) and a bastion route have exactly one host.
    let username = username_for_dial;
    let credential = credential_for_dial;
    let ssh_target = host_candidates.first().cloned().unwrap_or_default();
    record_session_open(
        &state,
        &request.resource_name,
        &request.profile_id,
        "ssh",
        route_transport(&route),
        &ssh_target,
        port,
    )
    .await?;
    let (chosen_host, outcome): (String, SshOpenOutcome) =
        connect_provider::dial_in_order("ssh", &host_candidates, port, |host| {
            let app = app.clone();
            let state = &state;
            let args = SshOpenArgs {
                host: host.clone(),
                port,
                username: username.clone(),
                credential: credential.clone(),
                host_key_fingerprint: host_key_fingerprint.clone(),
                label: format!("ssh {username}@{host}:{port}"),
                on_close: on_close.clone(),
                retain_output: layout_prefs.replay_buffer,
            };
            async move {
                match tokio::time::timeout(CONNECT_TIMEOUT, open_ssh_session(app, state, args)).await {
                    Ok(Ok(o)) => Ok(o),
                    Ok(Err(e)) => {
                        Err(connect_provider::DialFailure { network_layer: is_connect_layer_error(&e), message: e })
                    }
                    Err(_) => Err(connect_provider::DialFailure {
                        message: format!(
                            "ssh: connect+auth to {host}:{port} timed out after {}s",
                            CONNECT_TIMEOUT.as_secs()
                        ),
                        network_layer: true,
                    }),
                }
            }
        })
        .await?;
    let host = chosen_host;
    let label = match &rustion_label {
        Some(name) => format!(
            "ssh {target_user}@{target_host}:{target_port} via rustion[{name}]",
            target_user = profile_username(&profile),
            target_host = primary_target_host,
            target_port = profile_port(&profile),
        ),
        None => format!("ssh {username}@{host}:{port}"),
    };

    // Direct-path `session.open` audit line. Stamps the resolved login
    // class, the SSH-engine mode, and the minted cert serial so a brokered
    // session and the `ssh/sign` issuance row that authorized it are
    // joinable (the Rustion path stamps the equivalent fields server-side).
    // A provider launch adds the provider, the account id and the released
    // login name (names and ids only), so it joins the server's
    // `connect.provider.release` line.
    if let Some((lc, mint)) = &session_audit {
        let (mode, serial) = match mint {
            Some(m) => (m.mode.as_str(), m.cert_serial.as_deref().unwrap_or("")),
            None => ("", ""),
        };
        log::info!(
            target: "audit",
            "session.open: resource={} login_class={} login_class_source={} \
             ssh_engine_mode={} cert_serial={} login_class_chain=[{}] token={} host={}:{}{}",
            request.resource_name,
            lc.login_class,
            lc.login_class_source,
            mode,
            serial,
            lc.login_class_chain.join(","),
            outcome.token,
            host,
            port,
            provider_release.as_ref().map(connect_provider::ProviderRelease::audit_fields).unwrap_or_default(),
        );
    }

    // Phase 7.4: stash the Rustion lifecycle bundle keyed by the
    // local SSH token so the spawned window can drive renew + kill.
    if let ConnectRoute::Rustion {
        bastion_id,
        bastion_name,
        session_id,
        correlation_id,
        expires_at,
        max_renewals,
        ..
    } = &route
    {
        state.rustion_session_bundles.lock().await.insert(
            outcome.token.clone(),
            crate::state::RustionSessionBundle {
                session_id: session_id.clone(),
                bastion_id: bastion_id.clone(),
                bastion_name: bastion_name.clone(),
                correlation_id: correlation_id.clone(),
                expires_at: expires_at.clone(),
                max_renewals: *max_renewals,
                protocol: "ssh".to_string(),
            },
        );
    }

    // Render it: in the Session Workspace window (registered as attached
    // to it, then `session://placed`), or — `own-window` — in a new
    // WebviewWindow whose React route claims the session via the token +
    // the event channel names returned in `outcome`.
    //
    // We use HashRouter on the frontend, so the route fragment
    // sits inside the URL hash. Tauri's WebviewUrl::App takes a
    // path relative to the app's root — `session.html#/path` gets
    // the React router to match `/path` (`own_window_url`).
    let descriptor = SessionDescriptor {
        token: outcome.token.clone(),
        protocol: session::ProfileProtocol::Ssh,
        label: label.clone(),
        resource_name: request.resource_name.clone(),
        profile_id: request.profile_id.clone(),
        stdout_event: Some(outcome.stdout_event.clone()),
        closed_event: outcome.closed_event.clone(),
        resize_event: None,
        cursor_event: None,
        width: None,
        height: None,
        opened_at: now_rfc3339(),
        placement,
        pane_ref: opened_in.pane_ref.clone(),
        namespace: opened_in.namespace.clone(),
        vault_id: opened_in.vault_id.clone(),
    };
    let window_label = if placement.is_workspace() {
        place_in_workspace(&app, &state, descriptor).await?
    } else {
        spawn_own_session_window(&app, &state, descriptor, &layout_prefs).await?
    };

    log::info!(
        "resource-connect/ssh: session for {label} rendered in window {window_label} (placement {})",
        placement.as_str()
    );

    let _ = record_recent_session(&state, &request.resource_name, &profile, SessionProtocolTag::Ssh).await;

    Ok(SshOpenResponse {
        token: outcome.token,
        stdout_event: outcome.stdout_event,
        closed_event: outcome.closed_event,
        window_label,
    })
}

#[derive(Deserialize)]
pub struct SshInputRequest {
    pub token: String,
    /// Base64-encoded keystroke bytes.
    pub bytes_b64: String,
}

#[derive(Deserialize)]
pub struct SshHostKeyProbeRequest {
    pub host: String,
    pub port: u16,
}

/// Trust-on-first-use helper for the profile editor's host-key pin: the
/// fingerprint the target offers from *this* machine. Nothing is
/// authenticated, and the operator confirms it before pinning.
#[tauri::command]
pub async fn ssh_probe_host_key(request: SshHostKeyProbeRequest) -> CmdResult<String> {
    let host = request.host.trim().trim_start_matches('[').trim_end_matches(']').to_string();
    if host.is_empty() {
        return Err(CommandError::from("host-key probe: no target host".to_string()));
    }
    let fp = session::ssh::probe_host_key(&host, request.port).await.map_err(CommandError::from)?;
    log::info!(target: "audit", "connect.ssh.host_key_probe: host={host} port={} fingerprint={fp}", request.port);
    Ok(fp)
}

#[tauri::command]
pub async fn session_input(state: State<'_, AppState>, webview: Webview, request: SshInputRequest) -> CmdResult<()> {
    require_session_window(&state, &webview, &request.token).await?;
    let bytes = session::ssh::decode_b64(&request.bytes_b64).map_err(CommandError::from)?;
    session::ssh::send_control(&state, &request.token, SshControl::Data(bytes)).await.map_err(CommandError::from)
}

#[derive(Deserialize)]
pub struct SshResizeRequest {
    pub token: String,
    pub cols: u16,
    pub rows: u16,
}

#[derive(Deserialize)]
pub struct SshAttachOutputRequest {
    pub token: String,
    /// Pane dimensions at attach time. The PTY resizes to these and the
    /// pump treats the attach as the holder's listener handshake, so the
    /// first chunk the fresh channel carries is whatever
    /// `session::output` buffered for this epoch.
    pub cols: u16,
    pub rows: u16,
}

/// Install the holding window's output channel on the SSH pump (T111).
///
/// The pane calls this once its xterm is mounted, passing a
/// `tauri::ipc::Channel` it created. From then on PTY output goes
/// only to that channel — not through `emit_to`, which Tauri 2.11
/// also delivers to any default-target `listen()` in any webview.
///
/// Idempotent by design: a reloaded window calls it again with a
/// fresh channel, which replaces the stale one and triggers a
/// handshake replay (the ring the pump kept while nothing was
/// listening) at the current holder epoch.
#[tauri::command]
pub async fn session_attach_ssh_output(
    state: State<'_, AppState>,
    webview: Webview,
    request: SshAttachOutputRequest,
    channel: tauri::ipc::Channel<session::output::ChunkPayload>,
) -> CmdResult<()> {
    // Only the window that holds the session may install an output
    // channel on it — same rule as RDP's `session_attach_rdp_frames`.
    require_session_window(&state, &webview, &request.token).await?;
    // Defence in depth for the web/SSH exclusion: `session_open_*` keep
    // the two kinds apart, and this keeps an SSH output channel from
    // being armed while a web window could poll for channel ids.
    let sessions = state.connect_sessions.lock().await;
    if let Some(conflict) = session::registry_web_channel_conflict(session::ProfileProtocol::Ssh, &sessions) {
        log::warn!(
            target: "audit",
            "connect.ssh.refused: reason={} action=attach_output token={}",
            conflict.audit_reason,
            request.token,
        );
        return Err(CommandError::from(conflict.message));
    }
    let sink = match sessions.get(&request.token) {
        Some(session::SessionState::Ssh(s)) => std::sync::Arc::clone(&s.output_sink),
        Some(_) => {
            return Err(CommandError::from(format!(
                "session `{}` is not an SSH session (cannot attach an output channel)",
                request.token
            )))
        }
        None => return Err(CommandError::from(format!("session token `{}` not found", request.token))),
    };
    drop(sessions);
    // Read the current holder epoch and install the channel under it.
    // The pump's `send_if_epoch` compares the attached epoch with the
    // one it read from the registry, so a stale channel (missed detach
    // on a move) refuses to deliver even if this ever gets ahead of a
    // transfer.
    let (route, epoch) = state.session_attachments.lock().await.route_epoch(&request.token);
    session::attachments::authorize_input(&route, webview.label(), &request.token).map_err(CommandError::from)?;
    match sink.lock() {
        Ok(mut sink) => sink.attach(channel, epoch),
        Err(poisoned) => poisoned.into_inner().attach(channel, epoch),
    };
    // Drive the handshake replay the same way the pre-T111 flow did —
    // a Resize at the current epoch — so the pump calls
    // `output.handshake(epoch)` and lands whatever is buffered on the
    // just-installed channel. Also sets the remote PTY to the pane's
    // size on first paint.
    session::ssh::send_control(
        &state,
        &request.token,
        SshControl::Resize { cols: request.cols, rows: request.rows, epoch },
    )
    .await
    .map_err(CommandError::from)
}

#[tauri::command]
pub async fn session_resize(state: State<'_, AppState>, webview: Webview, request: SshResizeRequest) -> CmdResult<()> {
    // The holder epoch travels with the resize: the first one a holder
    // sends at an epoch is its listener handshake (`session::output`).
    let (route, epoch) = state.session_attachments.lock().await.route_epoch(&request.token);
    session::attachments::authorize_input(&route, webview.label(), &request.token).map_err(CommandError::from)?;
    session::ssh::send_control(
        &state,
        &request.token,
        SshControl::Resize { cols: request.cols, rows: request.rows, epoch },
    )
    .await
    .map_err(CommandError::from)
}

#[derive(Deserialize)]
pub struct RdpOpenRequest {
    pub resource_name: String,
    pub profile_id: String,
    /// Same operator-bind credential channel as
    /// `SshOpenRequest::operator_credential`. Required for
    /// `LdapBindMode::Operator` profiles only.
    #[serde(default)]
    pub operator_credential: Option<OperatorCredential>,
    /// Same connect-time MFA ticket as `SshOpenRequest::connect_ticket`.
    #[serde(default)]
    pub connect_ticket: Option<String>,
    /// See `SshOpenRequest::provider_account_id`.
    #[serde(default)]
    pub provider_account_id: Option<String>,
    /// See `SshOpenRequest::placement`.
    #[serde(default)]
    pub placement: Option<Placement>,
    /// See `SshOpenRequest::restore`.
    #[serde(default)]
    pub restore: Option<SessionRestoreRef>,
}

#[derive(Serialize)]
pub struct RdpOpenResponse {
    pub token: String,
    pub closed_event: String,
    pub resize_event: String,
    pub window_label: String,
    pub width: u16,
    pub height: u16,
}

/// Open an RDP session window. Phase 4 ships the surface; the
/// transport itself is stubbed pending an `ironrdp` upstream that
/// stops pinning `=crypto-common 0.2.0-rc.4` against our existing
/// `digest 0.11` stack. The window opens regardless so an operator
/// can see exactly what's in flight; the body shows the dep-blocker
/// banner with a link to the spec.
#[tauri::command]
pub async fn session_open_rdp(
    state: State<'_, AppState>,
    app: AppHandle,
    request: RdpOpenRequest,
) -> CmdResult<RdpOpenResponse> {
    // See `session_open_ssh`.
    let opened_in = open_context(&state, request.restore.as_ref()).await?;
    let meta = read_resource_meta(&state, &request.resource_name).await?;
    let profile = find_profile(&meta, &request.profile_id).ok_or_else(|| {
        CommandError::from(format!(
            "profile `{}` not found on resource `{}`",
            request.profile_id, request.resource_name
        ))
    })?;
    // See `session_open_ssh`: refuse a profile of any other protocol.
    session::ProfileProtocol::require(&profile, session::ProfileProtocol::Rdp).map_err(CommandError::from)?;
    // See `session_open_ssh`: placement is settled before anything is dialled.
    let (placement, layout_prefs) = resolve_session_layout(request.placement)?;
    require_restore_in_workspace(&opened_in, placement)?;

    // Web / RDP mutual exclusion (see `session::web_rdp_conflict`). Refused
    // early so nothing is resolved or dialled and no MFA ticket is burnt;
    // `open_rdp_session` re-checks under the registry lock when it
    // registers, which is the check that closes the race.
    if let Some(conflict) =
        session::registry_web_rdp_conflict(session::ProfileProtocol::Rdp, &*state.connect_sessions.lock().await)
    {
        return Err(session::rdp::refuse_rdp_open(&request.resource_name, conflict));
    }

    let host_candidates = profile_host_candidates(&profile, &meta);
    if host_candidates.is_empty() {
        return Err(CommandError::from(
            "resource has no hostname or ip_address; set one or override target_host on the profile".to_string(),
        ));
    }
    let port = profile.get("target_port").and_then(|v| v.as_u64()).and_then(|n| u16::try_from(n).ok()).unwrap_or(3389);
    let username = profile_username(&profile);
    let primary_target_host = host_candidates.first().cloned().unwrap_or_default();

    // Clipboard redirection (MS-RDPECLIP), resolved before anything is
    // dialled or any MFA ticket is burnt, so a misconfigured profile or an
    // unreadable policy refuses the connect cleanly. The profile's two
    // keys are parsed strictly — a present-but-unrecognised value is an
    // error, never a silent fallback — and then intersected with the
    // vault's four-tier policy ceiling, which no profile value can widen.
    // See features/rdp-clipboard-redirection.md.
    let profile_clipboard =
        session::rdp_clipboard::direction_from_profile(profile.get("rdp_clipboard").and_then(|v| v.as_str()))
            .map_err(CommandError::from)?;
    let profile_clipboard_files = session::rdp_clipboard::files_direction_from_profile(
        profile.get("rdp_clipboard_files").and_then(|v| v.as_str()),
    )
    .map_err(CommandError::from)?;
    let clipboard_ceiling = if profile_clipboard.enabled() {
        read_rdp_clipboard_ceiling(&state, &request.resource_name, &meta).await?
    } else {
        // `off` attaches no channel; there is nothing for a policy to cap.
        session::rdp_clipboard::PolicyCeiling::from_effective(&Map::new())
    };
    let clipboard_resolution =
        session::rdp_clipboard::resolve_settings(profile_clipboard, profile_clipboard_files, &clipboard_ceiling);
    if let Some(reason) = &clipboard_ceiling.unreadable {
        log::warn!(
            "resource-connect/rdp: clipboard policy for `{}` could not be read ({reason}); \
             clipboard redirection is withheld for this session",
            request.resource_name
        );
    } else if profile_clipboard.enabled() && !clipboard_ceiling.server_supports {
        log::info!(
            "resource-connect/rdp: the vault predates clipboard policy (T35); `{}`'s profile values apply \
             unconstrained and clipboard transfers are audited on this host only",
            request.resource_name
        );
    }
    for line in &clipboard_resolution.narrowed {
        log::info!("resource-connect/rdp: `{}`: {line}", request.resource_name);
    }
    let clipboard = clipboard_resolution.settings;
    let clipboard_audit = session::rdp_clipboard::audit::AuditContext {
        resource: request.resource_name.clone(),
        profile_id: request.profile_id.clone(),
        vault_audit: clipboard_ceiling.server_supports,
    };

    // For a `secret`-backed credential, prefer server-side resolution
    // through `rustion/v2/session/open` — see the note on the SSH path
    // above. Returns `Direct` when the policy doesn't route through a
    // bastion, in which case we fall back to the client-side resolution
    // path below (Secret + LDAP / smart-card).
    let credential_source = profile.get("credential_source").cloned().unwrap_or(Value::Null);
    let credential_source_kind = credential_source.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    // See `session_open_ssh`: a `provider` profile carries the picked account.
    let provider_pick = connect_provider::provider_pick_for_open(&profile, request.provider_account_id.as_deref())?;
    // `secret` and `provider` resolve server-side on the v2 path (the server
    // reads the secret / releases the picked account and seals it).
    let v2_route: Option<ConnectRoute> = if matches!(credential_source_kind, "secret" | "provider") {
        let r = open_rustion_session_v2_rdp(
            &state,
            &request.resource_name,
            &request.profile_id,
            request.connect_ticket.as_deref(),
            &meta,
            &profile,
            &primary_target_host,
            port,
            &username,
            &credential_source,
            provider_pick.as_ref().map(|p| p.account_id.as_str()),
        )
        .await?;
        match r {
            ConnectRoute::Rustion { .. } => Some(r),
            ConnectRoute::Direct => None,
        }
    } else {
        None
    };

    // `credential` is `Some` only on the client-side path (direct dials and
    // non-secret kinds). The v2 server-side path dials the bastion with the
    // ticket and never resolves a target credential locally.
    let mut provider_release: Option<connect_provider::ProviderRelease> = None;
    let (route, credential, username, domain, on_close): (
        ConnectRoute,
        Option<session::rdp::RdpCredential>,
        String,
        Option<String>,
        Option<crate::session::SessionCleanup>,
    ) = if let Some(r) = v2_route {
        // Brokered: `rustion/v2/session/open` already evaluated the
        // profile's MFA gate and burnt the ticket. Redeeming it again here
        // would fail — exactly one server-side consumer runs per connect.
        (r, None, username, None, None)
    } else if let Some(pick) = &provider_pick {
        // Direct, `provider`: one server call redeems the MFA ticket (gated
        // profiles) and releases the picked account for the target it names.
        let mut release = connect_provider::authorize_provider_direct(
            &state,
            &request.resource_name,
            &request.profile_id,
            request.connect_ticket.as_deref(),
            pick,
            "rdp",
        )
        .await?;
        let password = release.take_rdp_password()?;
        // The released login is authoritative; its domain goes in the
        // CredSSP domain slot. A login that carries its own `DOMAIN\user` /
        // `user@realm` with no separate domain is split like every other
        // source's.
        let (username, domain) = match release.domain.clone() {
            Some(d) => (release.username.clone(), Some(d)),
            None => split_domain_user(&release.username),
        };
        provider_release = Some(release);
        // No route resolution, as on the SSH path: released for a direct
        // session only, never handed to a bastion from here.
        (ConnectRoute::Direct, Some(session::rdp::RdpCredential::Password(password)), username, domain, None)
    } else {
        // Connect-time MFA gate — see the note on the SSH path above. RDP
        // has no FIDO2 authentication method of its own, so for RDP
        // profiles this gate is the entire FIDO2 story. Runs before any
        // credential is resolved, so on a gated profile nothing is read
        // until the ticket has been redeemed.
        crate::commands::connect_mfa::authorize_direct(
            &state,
            &request.resource_name,
            &request.profile_id,
            request.connect_ticket.as_deref(),
        )
        .await?;

        let resolved = resolve_rdp_credential(
            &state,
            &request.resource_name,
            &profile,
            request.operator_credential.as_ref(),
            "RDP",
        )
        .await?;
        let username = resolved.effective_username.unwrap_or(username);
        if username.is_empty() {
            return Err(CommandError::from(
                "RDP profile has no username (set profile.username, supply via the LDAP credential source, or use a Secret with a `username` field)"
                    .to_string(),
            ));
        }
        let route = resolve_rdp_connect_route(
            &state,
            &request.resource_name,
            &meta,
            &profile,
            &primary_target_host,
            port,
            &username,
            &resolved.credential,
        )
        .await?;
        (route, Some(resolved.credential), username, resolved.domain, resolved.on_close)
    };
    let aggressive_performance = profile.get("rdp_aggressive_performance").and_then(|v| v.as_bool()).unwrap_or(false);
    // Graphics Pipeline opt-in. Off unless the profile asks for it:
    // it needs a separately-installed OpenH264 and is the newest,
    // least-exercised graphics path.
    let enable_egfx = profile.get("rdp_egfx").and_then(|v| v.as_bool()).unwrap_or(false);
    let bulk_compression = match profile.get("rdp_bulk_compression").and_then(|v| v.as_str()) {
        None => session::rdp::DEFAULT_BULK_COMPRESSION,
        Some(other) => match session::rdp::parse_bulk_compression(other) {
            Ok(ct) => ct,
            Err(e) => return Err(CommandError::from(e)),
        },
    };
    // A direct provider launch dials exactly the target `authorize` released
    // the credential for (see `session_open_ssh`).
    let dial_plan = match &provider_release {
        Some(r) => connect_provider::DialPlan::Pinned(r.target.clone()),
        None => connect_provider::DialPlan::Candidates(host_candidates),
    };
    let (
        host_candidates,
        port,
        username_for_dial,
        credential_for_dial,
        domain_for_dial,
        ticket_cookie,
        rustion_label,
        tls_pin_for_dial,
    ) = match &route {
        ConnectRoute::Direct => {
            let cred = credential
                .clone()
                .ok_or_else(|| CommandError::from("direct dial requires a resolved credential".to_string()))?;
            (
                dial_plan.hosts(),
                dial_plan.port(port),
                username.clone(),
                cred,
                domain.clone(),
                None,
                None,
                // Direct RDP keeps its existing behaviour (no bastion pin);
                // resource-level RDP TLS pinning is out of scope here.
                None,
            )
        }
        ConnectRoute::Rustion { bastion_host, bastion_port, ticket, bastion_name, bastion_pin, .. } => {
            if bastion_pin.is_empty() {
                log::warn!(
                    "resource-connect/rdp: bastion `{}` advertised no TLS fingerprint — \
                     dialling without pin verification. Run `rustion_target_refresh_listeners` \
                     against a Rustion ≥ listener-schema-v2 to enable pinning.",
                    bastion_name
                );
            }
            log::info!(
                "resource-connect/rdp: routing through Rustion bastion `{}` ({}:{}) tls-pin={}",
                bastion_name,
                bastion_host,
                bastion_port,
                if bastion_pin.is_empty() { "none" } else { bastion_pin.as_str() }
            );
            (
                vec![bastion_host.clone()],
                *bastion_port,
                // Bastion ignores the X.224 user; supply a label that
                // makes the recording metadata legible.
                "rustion-operator".to_string(),
                // The credential field is unused on the wire for
                // ticketed sessions (TLS-only path, no client-side
                // CredSSP, bastion drives upstream auth from the
                // envelope). Pass an empty password so the connector
                // can fill its Credentials slot.
                session::rdp::RdpCredential::Password(Zeroizing::new(String::new())),
                None,
                // Bare ticket: ironrdp writes the `Cookie: mstshash=`
                // prefix itself. Prefixing it here produced
                // `mstshash=mstshash=tkt_…` on the wire.
                Some(ticket.clone()),
                Some(bastion_name.clone()),
                (!bastion_pin.is_empty()).then(|| bastion_pin.clone()),
            )
        }
    };
    let username = username_for_dial;
    let credential = credential_for_dial;
    let domain = domain_for_dial;

    // Walk the host candidates in order — IP first when present,
    // hostname as fallback. Only network-layer failures fall through
    // to the next candidate; a pinned plan has exactly one.
    let rdp_target = host_candidates.first().cloned().unwrap_or_default();
    record_session_open(
        &state,
        &request.resource_name,
        &request.profile_id,
        "rdp",
        route_transport(&route),
        &rdp_target,
        port,
    )
    .await?;
    let (host, outcome): (String, session::rdp::RdpOpenOutcome) =
        connect_provider::dial_in_order("rdp", &host_candidates, port, |host| {
            let app = app.clone();
            let state = &state;
            let args = session::rdp::RdpOpenArgs {
                host: host.clone(),
                port,
                username: username.clone(),
                credential: credential.clone(),
                domain: domain.clone(),
                label: format!("rdp {username}@{host}:{port}"),
                on_close: on_close.clone(),
                aggressive_performance,
                enable_egfx,
                bulk_compression,
                clipboard,
                clipboard_audit: clipboard_audit.clone(),
                ticket_cookie: ticket_cookie.clone(),
                tls_pin_sha256: tls_pin_for_dial.clone(),
            };
            async move {
                session::rdp::open_rdp_session(app, state, args).await.map_err(|e| connect_provider::DialFailure {
                    network_layer: is_connect_layer_error(&e),
                    message: e,
                })
            }
        })
        .await?;
    // The direct-path `session.open` line for a provider launch (names and
    // ids only), so it joins the server's `connect.provider.release` line.
    if let Some(r) = &provider_release {
        log::info!(
            target: "audit",
            "session.open: protocol=rdp transport=direct resource={:?} profile={:?}{} token={} host={}:{}",
            request.resource_name,
            request.profile_id,
            r.audit_fields(),
            outcome.token,
            host,
            port,
        );
    }
    let label = match &rustion_label {
        Some(name) => format!(
            "rdp {target_user}@{target_host}:{target_port} via rustion[{name}]",
            target_user = profile_username(&profile),
            target_host = primary_target_host,
            target_port =
                profile.get("target_port").and_then(|v| v.as_u64()).and_then(|n| u16::try_from(n).ok()).unwrap_or(3389),
        ),
        None => format!("rdp {username}@{host}:{port}"),
    };

    // Phase 7.4: stash the Rustion lifecycle bundle keyed by the
    // local RDP token so the spawned window can drive renew + kill.
    if let ConnectRoute::Rustion {
        bastion_id,
        bastion_name,
        session_id,
        correlation_id,
        expires_at,
        max_renewals,
        ..
    } = &route
    {
        state.rustion_session_bundles.lock().await.insert(
            outcome.token.clone(),
            crate::state::RustionSessionBundle {
                session_id: session_id.clone(),
                bastion_id: bastion_id.clone(),
                bastion_name: bastion_name.clone(),
                correlation_id: correlation_id.clone(),
                expires_at: expires_at.clone(),
                max_renewals: *max_renewals,
                protocol: "rdp".to_string(),
            },
        );
    }

    // Workspace or own window; see the matching comment in `session_open_ssh`.
    let cursor_event = session::rdp::cursor_event_name(&outcome.token);
    let descriptor = SessionDescriptor {
        token: outcome.token.clone(),
        protocol: session::ProfileProtocol::Rdp,
        label: label.clone(),
        resource_name: request.resource_name.clone(),
        profile_id: request.profile_id.clone(),
        stdout_event: None,
        closed_event: outcome.closed_event.clone(),
        resize_event: Some(outcome.resize_event.clone()),
        cursor_event: Some(cursor_event),
        width: Some(outcome.width),
        height: Some(outcome.height),
        opened_at: now_rfc3339(),
        placement,
        pane_ref: opened_in.pane_ref.clone(),
        namespace: opened_in.namespace.clone(),
        vault_id: opened_in.vault_id.clone(),
    };
    let window_label = if placement.is_workspace() {
        place_in_workspace(&app, &state, descriptor).await?
    } else {
        spawn_own_session_window(&app, &state, descriptor, &layout_prefs).await?
    };

    let _ = record_recent_session(&state, &request.resource_name, &profile, SessionProtocolTag::Rdp).await;

    Ok(RdpOpenResponse {
        token: outcome.token,
        closed_event: outcome.closed_event,
        resize_event: outcome.resize_event,
        window_label,
        width: outcome.width,
        height: outcome.height,
    })
}

#[derive(Deserialize)]
pub struct RdpInputMouseRequest {
    pub token: String,
    pub x: u16,
    pub y: u16,
    /// Empty for moves; "down" / "up" for clicks.
    pub button: Option<String>,
    pub button_index: Option<u8>,
}

#[tauri::command]
pub async fn session_input_rdp_mouse(
    state: State<'_, AppState>,
    webview: Webview,
    request: RdpInputMouseRequest,
) -> CmdResult<()> {
    require_session_window(&state, &webview, &request.token).await?;
    let ctl = match (request.button.as_deref(), request.button_index) {
        (Some("down"), Some(idx)) => {
            session::rdp::RdpControl::PointerButton { button_index: idx, pressed: true, x: request.x, y: request.y }
        }
        (Some("up"), Some(idx)) => {
            session::rdp::RdpControl::PointerButton { button_index: idx, pressed: false, x: request.x, y: request.y }
        }
        _ => session::rdp::RdpControl::PointerMove { x: request.x, y: request.y },
    };
    session::rdp::send_control(&state, &request.token, ctl).await.map_err(CommandError::from)
}

#[derive(Deserialize)]
pub struct RdpInputWheelRequest {
    pub token: String,
    pub x: u16,
    pub y: u16,
    /// Rotation in RDP wheel units (120 per physical notch), already
    /// accumulated from DOM pixel deltas by the session window.
    /// Positive is up (vertical) / right (horizontal).
    pub units: i32,
    pub horizontal: bool,
}

#[tauri::command]
pub async fn session_input_rdp_wheel(
    state: State<'_, AppState>,
    webview: Webview,
    request: RdpInputWheelRequest,
) -> CmdResult<()> {
    require_session_window(&state, &webview, &request.token).await?;
    session::rdp::send_control(
        &state,
        &request.token,
        session::rdp::RdpControl::PointerWheel {
            units: request.units,
            horizontal: request.horizontal,
            x: request.x,
            y: request.y,
        },
    )
    .await
    .map_err(CommandError::from)
}

#[derive(Deserialize)]
pub struct RdpInputKeyRequest {
    pub token: String,
    pub js_code: String,
    pub pressed: bool,
}

#[tauri::command]
pub async fn session_input_rdp_key(
    state: State<'_, AppState>,
    webview: Webview,
    request: RdpInputKeyRequest,
) -> CmdResult<()> {
    require_session_window(&state, &webview, &request.token).await?;
    session::rdp::send_control(
        &state,
        &request.token,
        session::rdp::RdpControl::Key { js_code: request.js_code, pressed: request.pressed },
    )
    .await
    .map_err(CommandError::from)
}

#[derive(Deserialize)]
pub struct RdpInputResizeRequest {
    pub token: String,
    pub width: u16,
    pub height: u16,
}

#[tauri::command]
pub async fn session_input_rdp_resize(
    state: State<'_, AppState>,
    webview: Webview,
    request: RdpInputResizeRequest,
) -> CmdResult<()> {
    require_session_window(&state, &webview, &request.token).await?;
    session::rdp::send_control(
        &state,
        &request.token,
        session::rdp::RdpControl::Resize { width: request.width, height: request.height },
    )
    .await
    .map_err(CommandError::from)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpAttachFramesRequest {
    pub token: String,
}

/// Install the session window's frame channel on the pump.
///
/// Called once by `SessionRdpWindow` after its canvas is mounted,
/// passing a `Channel` it created. Everything about the frame path
/// after this point is binary over the `ipc://` custom protocol —
/// no JSON, no base64, no `eval` of a multi-megabyte string
/// literal, which is what the previous `app.emit` route cost per
/// repaint.
///
/// Idempotent by design: a reloaded window calls it again with a
/// fresh channel, which replaces the stale one and re-arms a
/// full-desktop repaint.
#[tauri::command]
pub async fn session_attach_rdp_frames(
    state: State<'_, AppState>,
    webview: Webview,
    request: RdpAttachFramesRequest,
    channel: tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>,
) -> CmdResult<()> {
    // The frame channel is the desktop itself: only the window that holds
    // the session may install one.
    require_session_window(&state, &webview, &request.token).await?;
    {
        let sessions = state.connect_sessions.lock().await;
        // Defence in depth for the web/RDP exclusion: `session_open_*` keep
        // the two kinds apart, and this keeps a frame channel from being
        // armed while a web window could read it.
        if let Some(conflict) = session::registry_web_rdp_conflict(session::ProfileProtocol::Rdp, &sessions) {
            log::warn!(
                target: "audit",
                "connect.rdp.refused: reason={} action=attach_frames token={}",
                conflict.audit_reason,
                request.token,
            );
            return Err(CommandError::from(conflict.message));
        }
        let frames = match sessions.get(&request.token) {
            Some(session::SessionState::Rdp(s)) => std::sync::Arc::clone(&s.frames),
            Some(_) => {
                return Err(CommandError::from(format!(
                    "session `{}` is not an RDP session (cannot attach a frame channel)",
                    request.token
                )))
            }
            None => return Err(CommandError::from(format!("session token `{}` not found", request.token))),
        };
        drop(sessions);
        match frames.lock() {
            Ok(mut sink) => sink.attach(channel),
            Err(poisoned) => poisoned.into_inner().attach(channel),
        };
    }
    // Wake the pump so an idle desktop paints immediately instead of
    // waiting for the server's next update.
    session::rdp::send_control(&state, &request.token, session::rdp::RdpControl::Repaint)
        .await
        .map_err(CommandError::from)
}

pub(super) struct ResolvedRdpCredential {
    pub(super) credential: session::rdp::RdpCredential,
    /// LDAP bind modes return the canonical username; the caller
    /// swaps it in over the profile's username field.
    pub(super) effective_username: Option<String>,
    /// LDAP operator-bind can encode `DOMAIN\username` or
    /// `user@realm` — we surface the parsed domain part here so
    /// the RDP connector can put it in the right slot.
    pub(super) domain: Option<String>,
    pub(super) on_close: Option<crate::session::SessionCleanup>,
}

/// The username + password (or smartcard) login of an RDP profile; SMB
/// profiles (features/smb-connect.md) reuse it for their password sources,
/// `protocol` (`RDP` | `SMB`) naming the session in its refusals.
pub(super) async fn resolve_rdp_credential(
    state: &State<'_, AppState>,
    resource_name: &str,
    profile: &Value,
    operator_credential: Option<&OperatorCredential>,
    protocol: &'static str,
) -> Result<ResolvedRdpCredential, CommandError> {
    let cs = profile
        .get("credential_source")
        .ok_or_else(|| CommandError::from("profile is missing credential_source".to_string()))?;
    let kind = cs.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    match kind {
        "secret" => {
            let secret_id = cs
                .get("secret_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CommandError::from("credential_source.secret_id is required"))?;
            let path = format!("{RESOURCE_MOUNT}secrets/{resource_name}/{secret_id}");
            let resp = make_request(state, Operation::Read, path, None).await?;
            let data: HashMap<String, Value> =
                resp.and_then(|r| r.data).map(|m| m.into_iter().collect()).unwrap_or_default();
            let password = data.get("password").and_then(|v| v.as_str()).map(String::from).unwrap_or_default();
            if password.is_empty() {
                let login = if protocol == "RDP" { "RDP CredSSP" } else { protocol };
                return Err(CommandError::from(format!(
                    "secret `{secret_id}` carries no `password` field — {login} requires a password"
                )));
            }
            Ok(ResolvedRdpCredential {
                credential: session::rdp::RdpCredential::Password(Zeroizing::new(password)),
                effective_username: data
                    .get("username")
                    .and_then(|v| v.as_str())
                    .map(String::from)
                    .filter(|s| !s.is_empty()),
                domain: None,
                on_close: None,
            })
        }
        "ldap" => {
            let ldap_mount = ldap_mount_prefix(cs)?;
            let bind_mode = cs.get("bind_mode").and_then(|v| v.as_str()).unwrap_or("operator");
            match bind_mode {
                "operator" => {
                    let oc = operator_credential.ok_or_else(|| {
                        CommandError::from(
                            "ldap bind_mode = operator requires operator_credential on the open request".to_string(),
                        )
                    })?;
                    if oc.username.is_empty() || oc.password.is_empty() {
                        return Err(CommandError::from(
                            "operator-supplied LDAP credential must carry both username and password".to_string(),
                        ));
                    }
                    let (effective_user, domain) = split_domain_user(&oc.username);
                    let _ = ldap_mount;
                    Ok(ResolvedRdpCredential {
                        credential: session::rdp::RdpCredential::Password(Zeroizing::new(oc.password.clone())),
                        effective_username: Some(effective_user),
                        domain,
                        on_close: None,
                    })
                }
                "static_role" => {
                    let role = cs.get("static_role").and_then(|v| v.as_str()).ok_or_else(|| {
                        CommandError::from(
                            "ldap bind_mode = static_role requires credential_source.static_role".to_string(),
                        )
                    })?;
                    let path = format!("{ldap_mount}static-cred/{role}");
                    let resp = make_request(state, Operation::Read, path, None).await?;
                    let data: HashMap<String, Value> =
                        resp.and_then(|r| r.data).map(|m| m.into_iter().collect()).unwrap_or_default();
                    let username = data
                        .get("username")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| CommandError::from(format!("ldap static-cred/{role} missing `username`")))?
                        .to_string();
                    let password = data
                        .get("password")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| CommandError::from(format!("ldap static-cred/{role} missing `password`")))?
                        .to_string();
                    let (effective_user, domain) = split_domain_user(&username);
                    Ok(ResolvedRdpCredential {
                        credential: session::rdp::RdpCredential::Password(Zeroizing::new(password)),
                        effective_username: Some(effective_user),
                        domain,
                        on_close: None,
                    })
                }
                "library_set" => {
                    let set = cs.get("library_set").and_then(|v| v.as_str()).ok_or_else(|| {
                        CommandError::from(
                            "ldap bind_mode = library_set requires credential_source.library_set".to_string(),
                        )
                    })?;
                    let path = format!("{ldap_mount}library/{set}/check-out");
                    let resp = make_request(state, Operation::Write, path, None).await?;
                    let checkout = parse_ldap_library_checkout(set, resp.and_then(|r| r.data))?;
                    let (effective_user, domain) = split_domain_user(&checkout.account);
                    Ok(ResolvedRdpCredential {
                        credential: session::rdp::RdpCredential::Password(checkout.password),
                        effective_username: Some(effective_user),
                        domain,
                        on_close: Some(crate::session::SessionCleanup {
                            kind: crate::session::SessionCleanupKind::LdapLibraryCheckIn {
                                ldap_mount: ldap_mount.trim_end_matches('/').to_string(),
                                library_set: set.to_string(),
                                account: checkout.account,
                                lease_id: checkout.lease_id,
                            },
                        }),
                    })
                }
                other => Err(CommandError::from(format!("unknown ldap bind_mode `{other}`"))),
            }
        }
        "pki" => {
            let issued = issue_pki_credential(state, resource_name, cs).await?;
            let certificate_der = pem_body_to_der(&issued.certificate, "CERTIFICATE")?;
            let private_key_der = pem_body_to_der(&issued.private_key, "PRIVATE KEY")
                // RSA private keys often come in PEM-wrapped
                // PKCS#1 form (`-----BEGIN RSA PRIVATE KEY-----`)
                // — accept both forms and let the IronRDP
                // connector's PKCS#8/PKCS#1 fallback sort it out.
                .or_else(|_| pem_body_to_der(&issued.private_key, "RSA PRIVATE KEY"))?;
            log::info!(
                "resource-connect/rdp: pki/issue produced cert (serial {}) — wiring as CredSSP smartcard",
                issued.serial_number
            );
            Ok(ResolvedRdpCredential {
                credential: session::rdp::RdpCredential::SmartCard(session::rdp::SmartCardCredential {
                    certificate_der,
                    private_key_der,
                    // Synthetic PIN — the PIV emulator inside
                    // sspi-rs accepts any non-empty value
                    // since there's no hardware to enforce it.
                    pin: "0000".to_string(),
                }),
                effective_username: None, // smart-card cred carries the UPN itself
                domain: None,
                on_close: None,
            })
        }
        "default-account" => {
            // The login user is the connecting operator's default Windows
            // account, resolved server-side (the typed username, if any, is
            // ignored — the account is authoritative). The password comes from
            // the operator's stored Windows password when set; otherwise it is
            // prompted at connect (same operator-credential channel LDAP
            // operator-bind uses).
            let accounts = fetch_self_default_accounts(state).await?;
            let username = accounts.windows.trim().to_string();
            if username.is_empty() {
                return Err(CommandError::from(
                    "default-account credential source: the connecting user has no default \
                     Windows account configured. Set it under Users → Edit User → Default \
                     Resource Account."
                        .to_string(),
                ));
            }
            let password = if !accounts.windows_password.is_empty() {
                accounts.windows_password.clone()
            } else if let Some(oc) = operator_credential.filter(|o| !o.password.is_empty()) {
                oc.password.clone()
            } else {
                return Err(CommandError::from(format!(
                    "default-account {protocol} needs a password: set a stored Windows password under \
                     Users → Edit User → Default Resource Account, or supply one at connect."
                )));
            };
            let (effective_user, domain) = split_domain_user(&username);
            Ok(ResolvedRdpCredential {
                credential: session::rdp::RdpCredential::Password(Zeroizing::new(password)),
                effective_username: Some(effective_user),
                domain,
                on_close: None,
            })
        }
        // Released by `connect/authorize` in `session_open_rdp`; see the SSH arm.
        "provider" => Err(provider_not_resolved_locally()),
        other => Err(CommandError::from(format!("credential source `{other}` lands in a later phase"))),
    }
}

/// The local resolvers' refusal for a `provider` source: its credential is
/// released by the server for one target and handed to the dial directly,
/// so reaching a resolver means a code path skipped the release.
fn provider_not_resolved_locally() -> CommandError {
    CommandError::from(
        "a credential-provider account is released by the server for the picked account only \
         (`connect/authorize`); it is never resolved locally"
            .to_string(),
    )
}

/// Split `DOMAIN\\user` or `user@realm` into `(user, Some(domain))`,
/// otherwise return `(input, None)`. RDP CredSSP wants domain in
/// its own field, even though most servers tolerate the combined
/// form.
fn split_domain_user(input: &str) -> (String, Option<String>) {
    if let Some((domain, user)) = input.split_once('\\') {
        if !domain.is_empty() && !user.is_empty() {
            return (user.to_string(), Some(domain.to_string()));
        }
    }
    if let Some((user, realm)) = input.rsplit_once('@') {
        if !user.is_empty() && !realm.is_empty() {
            return (user.to_string(), Some(realm.to_string()));
        }
    }
    (input.to_string(), None)
}

#[derive(Deserialize)]
pub struct SshCloseRequest {
    pub token: String,
}

/// Phase 7.4: surface the Rustion lifecycle bundle the host stashed at
/// open time. The spawned session window calls this on mount; a
/// non-null return drives the renew + kill UI. Direct sessions return
/// `None`.
#[derive(Serialize)]
pub struct SessionRustionInfo {
    pub session_id: String,
    pub bastion_id: String,
    pub bastion_name: String,
    pub correlation_id: String,
    pub expires_at: String,
    pub max_renewals: u32,
    pub protocol: String,
}

#[derive(Deserialize)]
pub struct SessionRustionInfoRequest {
    pub token: String,
}

#[tauri::command]
pub async fn session_rustion_info(
    state: State<'_, AppState>,
    webview: Webview,
    request: SessionRustionInfoRequest,
) -> CmdResult<Option<SessionRustionInfo>> {
    // Only the window holding the session reads its bundle (T145).
    let bundle = super::rustion::caller_bundle(&state, &webview, &request.token).await?;
    Ok(bundle.as_ref().map(|b| SessionRustionInfo {
        session_id: b.session_id.clone(),
        bastion_id: b.bastion_id.clone(),
        bastion_name: b.bastion_name.clone(),
        correlation_id: b.correlation_id.clone(),
        expires_at: b.expires_at.clone(),
        max_renewals: b.max_renewals,
        protocol: b.protocol.clone(),
    }))
}

/// The resolved effective SSH login class for a resource — drives the
/// Connection-tab brokered badge / resolution chip and gates the profile
/// editor's credential-source choices.
#[derive(serde::Serialize, Clone)]
pub struct ResourceLoginClassInfo {
    pub login_class: String,
    pub login_class_source: String,
    pub login_class_chain: Vec<String>,
    pub locked_at_tier: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct ResourceLoginClassRequest {
    pub resource_name: String,
}

#[tauri::command]
pub async fn resource_login_class(
    state: State<'_, AppState>,
    request: ResourceLoginClassRequest,
) -> CmdResult<ResourceLoginClassInfo> {
    let meta = read_resource_meta(&state, &request.resource_name).await?;
    let (rid, rtype, ags) = collect_policy_hints(&state, &request.resource_name, &meta).await;
    let lc = read_effective_login_class(&state, &rid, &rtype, &ags).await?;
    Ok(ResourceLoginClassInfo {
        login_class: lc.login_class,
        login_class_source: lc.login_class_source,
        login_class_chain: lc.login_class_chain,
        locked_at_tier: lc.lock_violation,
    })
}

#[tauri::command]
pub async fn session_close(
    state: State<'_, AppState>,
    app: AppHandle,
    webview: Webview,
    request: SshCloseRequest,
) -> CmdResult<()> {
    // A web session has no control channel to signal: closing it means
    // destroying its window and running its own teardown. Handled first so
    // the SSH/RDP fan-out below never sees a web token.
    if crate::commands::connect_web::close_web_session(
        &state,
        &app,
        &request.token,
        crate::session::web::WebCloseReason::SessionClose,
    )
    .await
    {
        return Ok(());
    }
    // SSH or RDP. Refused only when another window holds the session
    // (`attachments::authorize_close`), so no window tears down a session
    // rendered elsewhere.
    let caller = webview.label().to_string();
    let route = state.session_attachments.lock().await.route(&request.token);
    if let Err(e) = session::attachments::authorize_close(&route, &caller, &request.token) {
        log::warn!("resource-connect: session_close refused: {e}");
        return Err(CommandError::from(e));
    }
    // The shared stop path (control-channel `Close`, drop from every
    // registry including the window attachment, hand back the cleanup
    // hook). A window close and the watchdog use the same one, so
    // whichever runs first owns the cleanup.
    if let Some(c) = session::attachments::stop_session(&state, &request.token).await {
        run_cleanup(&state, c).await;
    }
    Ok(())
}

/// Read the session layout preference and resolve an open request's
/// placement against it (T38). Returns the placement and the preferences
/// the own-window builder reads.
///
/// An unreadable preferences file is logged and read as the *most
/// isolated* layout — `windows` mode, every session in its own window —
/// not as the defaults, which since Phase 3 pool sessions into the shared
/// workspace realm: the operator may have chosen `windows` in the file
/// that cannot be read. An explicit `workspace-*` request is then refused
/// naming the unreadable file, never silently re-homed.
pub(crate) fn resolve_session_layout(
    requested: Option<Placement>,
) -> Result<(Placement, SessionWorkspacePrefs), CommandError> {
    let prefs = match crate::preferences::load() {
        Ok(p) => p.session_workspace,
        Err(e) => {
            if let Some(p) = requested.filter(|p| p.is_workspace()) {
                return Err(CommandError::from(format!(
                    "session placement `{}` refused: the preferences file is unreadable ({e}), so the session layout \
                     the operator chose is unknown; use `own-window` or fix the file",
                    p.as_str()
                )));
            }
            log::warn!(
                "resource-connect: preferences unreadable ({e}); opening sessions in their own windows until it is fixed"
            );
            SessionWorkspacePrefs { layout_mode: "windows".into(), ..SessionWorkspacePrefs::default() }
        }
    };
    let placement = workspace::resolve_placement(requested, &prefs).map_err(CommandError::from)?;
    Ok((placement, prefs))
}

/// Where a session is being opened: the active namespace and vault
/// profile, recorded on its descriptor so a saved layout knows both
/// (T38 Phase 5), and the restore placeholder it fills, if any.
pub(crate) struct OpenContext {
    pub namespace: String,
    pub vault_id: String,
    pub pane_ref: Option<String>,
}

/// Capture the [`OpenContext`] at the very start of an open. For a layout
/// restore this is also where the cross-namespace rule is enforced: a pane
/// saved in another namespace is refused before its resource is read, so a
/// same-named resource in the active namespace is never resolved in its
/// place.
pub(super) async fn open_context(
    state: &State<'_, AppState>,
    restore: Option<&SessionRestoreRef>,
) -> CmdResult<OpenContext> {
    let namespace =
        session::layouts::normalize_namespace(&state.active_namespace.lock().await.clone().unwrap_or_default());
    let pane_ref = match restore {
        None => None,
        Some(r) => {
            if !session::layouts::pane_ref_ok(&r.pane_ref) {
                return Err(CommandError::from(format!(
                    "restore refused: `{}` is not a layout placeholder id",
                    r.pane_ref.escape_debug()
                )));
            }
            if let Err(e) = session::layouts::check_restore_namespace(&r.namespace, &namespace) {
                log::warn!("resource-connect: {e}");
                return Err(CommandError::from(e));
            }
            Some(r.pane_ref.clone())
        }
    };
    Ok(OpenContext { namespace, vault_id: crate::embedded::current_vault_id(), pane_ref })
}

/// A restore re-creates a workspace pane; it never opens a window of its own.
fn require_restore_in_workspace(ctx: &OpenContext, placement: Placement) -> CmdResult<()> {
    if ctx.pane_ref.is_some() && !placement.is_workspace() {
        return Err(CommandError::from(format!(
            "restore refused: a saved layout re-opens its panes in the Session Workspace, not with placement `{}`",
            placement.as_str()
        )));
    }
    Ok(())
}

/// The calling webview must hold `token` (`attachments::authorize_input`).
/// Every command that drives a session — keystrokes, paste, resize,
/// pointer, the RDP frame channel — goes through here.
pub(super) async fn require_session_window(
    state: &State<'_, AppState>,
    webview: &Webview,
    token: &str,
) -> CmdResult<()> {
    let route = state.session_attachments.lock().await.route(token);
    session::attachments::authorize_input(&route, webview.label(), token).map_err(CommandError::from)
}

/// Render a session in the Session Workspace window (T38 Phase 3).
///
/// The session is registered attached to the workspace *before* the window
/// is ensured or told, so the window's close hook and the watchdog always
/// find it, and the workspace's handshake (`session_resize` /
/// `session_attach_rdp_frames`) passes the holder check the moment its
/// pane mounts. `session://placed` then carries no payload — the workspace
/// reads the session from `session_list_open` — and doubles as nothing
/// more than a wake-up: a workspace that is still loading reads the same
/// list once its listener is live, so a session placed during that window
/// is not lost.
///
/// Any failure stops the session: nothing would render or close it.
pub(super) async fn place_in_workspace(
    app: &AppHandle,
    state: &State<'_, AppState>,
    descriptor: SessionDescriptor,
) -> Result<String, CommandError> {
    let token = descriptor.token.clone();
    let registered = state.session_attachments.lock().await.register(
        descriptor,
        Some(workspace::WORKSPACE_WINDOW_LABEL),
        std::time::Instant::now(),
    );
    if let Err(e) = registered {
        log::warn!("resource-connect: {e}; stopping session {token}");
        if let Some(c) = session::attachments::stop_session(state, &token).await {
            run_cleanup(state, c).await;
        }
        return Err(CommandError::from(e));
    }
    if let Err(e) = ensure_workspace_window(app) {
        log::warn!("resource-connect: session workspace window unavailable ({e}); stopping session {token}");
        if let Some(c) = session::attachments::stop_session(state, &token).await {
            run_cleanup(state, c).await;
        }
        return Err(CommandError::from(format!("session workspace window: {e}")));
    }
    if let Err(e) = app.emit_to(workspace::WORKSPACE_WINDOW_LABEL, workspace::PLACED_EVENT, ()) {
        // Not fatal: the workspace reads the list when it loads and on
        // every later event. Worth a line for whoever is debugging it.
        log::warn!("resource-connect: could not notify the session workspace: {e}");
    }
    Ok(workspace::WORKSPACE_WINDOW_LABEL.to_string())
}

/// Focus the singleton Session Workspace window, building it if it does
/// not exist. When it is destroyed, every session attached to it stops
/// (`session_workspace::hook_session_window_close`).
pub(crate) fn ensure_workspace_window(app: &AppHandle) -> Result<(), String> {
    let label = workspace::WORKSPACE_WINDOW_LABEL;
    if let Some(win) = app.get_webview_window(label) {
        // Best effort: a window that will not unminimise or take focus
        // still renders the new session.
        if let Err(e) = win.unminimize().and_then(|_| win.show()).and_then(|_| win.set_focus()) {
            log::debug!("resource-connect: could not raise the session workspace: {e}");
        }
        return Ok(());
    }
    let built = WebviewWindowBuilder::new(app, label, WebviewUrl::App(workspace::WORKSPACE_WINDOW_URL.into()))
        .title("BastionVault — Sessions")
        .inner_size(1200.0, 760.0)
        .min_inner_size(480.0, 320.0)
        .resizable(true)
        .build();
    let win = match built {
        Ok(w) => w,
        // Two opens racing to build the window: the loser's build fails on
        // the duplicate label, and the window it wanted exists.
        Err(e) => {
            return if app.get_webview_window(label).is_some() { Ok(()) } else { Err(e.to_string()) };
        }
    };
    // Destroying the window stops every session attached to it; a close
    // request goes to its page first, which asks when a session is live
    // (T108).
    super::session_workspace::hook_session_window_close(app, &win, None);
    log::info!("resource-connect: opened the session workspace window");
    Ok(())
}

/// The `HashRouter` URL of a session's own window: the session's identity
/// and event names as query parameters, as the one-pane routes read them.
/// One builder for the open path and a move (T38 Phase 6), so a moved
/// session's window is indistinguishable from one it was born in. The page
/// is the session-only bundle, never the vault UI (T110).
pub(crate) fn own_window_url(d: &SessionDescriptor) -> String {
    use workspace::SESSION_PAGE;
    match d.protocol {
        session::ProfileProtocol::Rdp => format!(
            "{SESSION_PAGE}#/session/rdp?token={}&closed={}&resize={}&cursor={}&label={}&w={}&h={}",
            urlencoding::encode(&d.token),
            urlencoding::encode(&d.closed_event),
            urlencoding::encode(d.resize_event.as_deref().unwrap_or_default()),
            urlencoding::encode(d.cursor_event.as_deref().unwrap_or_default()),
            urlencoding::encode(&d.label),
            d.width.unwrap_or(1024),
            d.height.unwrap_or(768),
        ),
        // The dual-pane file window (features/sftp-connect.md): no output
        // stream, the transfer progress event is derived from the token.
        session::ProfileProtocol::Sftp => format!(
            "{SESSION_PAGE}#/session/sftp?token={}&closed={}&label={}",
            urlencoding::encode(&d.token),
            urlencoding::encode(&d.closed_event),
            urlencoding::encode(&d.label),
        ),
        // The same dual-pane window over an SMB share (features/smb-connect.md).
        session::ProfileProtocol::Smb => format!(
            "{SESSION_PAGE}#/session/smb?token={}&closed={}&label={}",
            urlencoding::encode(&d.token),
            urlencoding::encode(&d.closed_event),
            urlencoding::encode(&d.label),
        ),
        // The SQL workspace (features/sql-browser.md §10): every call names
        // the token; there is no output stream or closed event.
        session::ProfileProtocol::Sql => format!(
            "{SESSION_PAGE}#/session/sql?token={}&label={}",
            urlencoding::encode(&d.token),
            urlencoding::encode(&d.label),
        ),
        // We use HashRouter on the frontend, so the route fragment sits
        // inside the URL hash. Tauri's WebviewUrl::App takes a path
        // relative to the app's root — `session.html#/path` gets the React
        // router to match `/path`.
        _ => format!(
            "{SESSION_PAGE}#/session/ssh?token={}&stdout={}&closed={}&label={}",
            urlencoding::encode(&d.token),
            urlencoding::encode(d.stdout_event.as_deref().unwrap_or_default()),
            urlencoding::encode(&d.closed_event),
            urlencoding::encode(&d.label),
        ),
    }
}

fn own_window_size(d: &SessionDescriptor) -> (f64, f64) {
    match d.protocol {
        session::ProfileProtocol::Rdp => {
            (f64::from(d.width.unwrap_or(1024)) + 8.0, f64::from(d.height.unwrap_or(768)) + 50.0)
        }
        session::ProfileProtocol::Sftp | session::ProfileProtocol::Smb => (1200.0, 760.0),
        session::ProfileProtocol::Sql => (1280.0, 800.0),
        _ => (900.0, 540.0),
    }
}

/// Build a session's own `WebviewWindow` and hand its teardown to the
/// attachment registry (T38 Phase 2).
///
/// The session is registered — attached to the window's label — before
/// the window exists, so the close hook always finds it; the watchdog's
/// `WINDOW_GONE_GRACE` keeps it from judging a window still being built.
/// A window that cannot be built stops the session at once: nothing would
/// ever render or close it otherwise.
pub(super) async fn spawn_own_session_window(
    app: &AppHandle,
    state: &State<'_, AppState>,
    descriptor: SessionDescriptor,
    layout_prefs: &SessionWorkspacePrefs,
) -> Result<String, CommandError> {
    let token = descriptor.token.clone();
    let window_label = own_window_label(descriptor.protocol, &token);
    let to_build = descriptor.clone();
    let registered =
        state.session_attachments.lock().await.register(descriptor, Some(&window_label), std::time::Instant::now());
    if let Err(e) = registered {
        // Unreachable with random tokens, but a session no registry
        // entry points at would have no exact teardown: stop it.
        log::warn!("resource-connect: {e}; stopping session {token}");
        if let Some(c) = session::attachments::stop_session(state, &token).await {
            run_cleanup(state, c).await;
        }
        return Err(CommandError::from(e));
    }
    if let Err(e) = build_own_session_window(app, &to_build, layout_prefs) {
        log::warn!("resource-connect: window {window_label} could not be built ({e}); stopping session {token}");
        if let Some(c) = session::attachments::stop_session(state, &token).await {
            run_cleanup(state, c).await;
        }
        return Err(CommandError::from(format!("spawn window: {e}")));
    }
    Ok(window_label)
}

/// Build the own window for `d` (label `ssh-<token>` / `rdp-<token>`) with
/// its close hook. The caller has already attached the session to that
/// label — at open, or by a move — and decides what a failure means.
///
/// In `windows` layout mode on macOS the window joins the `bv-session`
/// native tab group (Phase 0); the main window carries no identifier, so a
/// session is never merged into the admin window.
pub(crate) fn build_own_session_window(
    app: &AppHandle,
    d: &SessionDescriptor,
    layout_prefs: &SessionWorkspacePrefs,
) -> Result<(), String> {
    let window_label = own_window_label(d.protocol, &d.token);
    let (width, height) = own_window_size(d);
    let builder = WebviewWindowBuilder::new(app, &window_label, WebviewUrl::App(own_window_url(d).into()))
        .title(format!("BastionVault — {}", d.label))
        .inner_size(width, height)
        .resizable(true);
    #[cfg(target_os = "macos")]
    let builder = if workspace::wants_native_tabs(layout_prefs) {
        builder.tabbing_identifier(workspace::SESSION_TABBING_IDENTIFIER)
    } else {
        builder
    };
    #[cfg(not(target_os = "macos"))]
    let _ = layout_prefs;

    let win = builder.build().map_err(|e| e.to_string())?;

    // The window going away stops every session attached to it — for an
    // own window, its one session. The operator's close goes to the page
    // first, which asks while the session is live (T108). The token is
    // passed as the fail-safe: stopped too if the registry has lost track
    // of it.
    super::session_workspace::hook_session_window_close(app, &win, Some(d.token.clone()));
    Ok(())
}

/// Execute a session-close cleanup hook. LDAP library check-in is
/// the only kind today; failures log a warning and swallow the
/// error — the alternative would be to fail the close and leave
/// the session record dangling, which is worse.
pub(crate) async fn run_cleanup(state: &State<'_, AppState>, cleanup: crate::session::SessionCleanup) {
    match cleanup.kind {
        crate::session::SessionCleanupKind::LdapLibraryCheckIn { ldap_mount, library_set, account, lease_id } => {
            let path = format!("{ldap_mount}/library/{library_set}/check-in");
            let body = ldap_library_check_in_body(&account);
            match make_request(state, Operation::Write, path, Some(body)).await {
                Ok(_) => log::info!(
                    "resource-connect: ldap library check-in ok (mount={ldap_mount} set={library_set} account={account} lease={lease_id})"
                ),
                Err(e) => log::warn!(
                    "resource-connect: ldap library check-in failed (mount={ldap_mount} set={library_set} account={account} lease={lease_id}): {e:?}"
                ),
            }
        }
        crate::session::SessionCleanupKind::SqlSessionClose { mount, session_id, namespace } => {
            match super::sql_workspace::close_plugin_session(state, &mount, &session_id, namespace.as_deref()).await {
                Ok(_) => log::info!("resource-connect/sql: plugin session closed (mount={mount})"),
                // The plugin also closes it on idle, lifetime and seal.
                Err(e) => log::warn!("resource-connect/sql: closing the plugin session failed (mount={mount}): {e:?}"),
            }
        }
    }
}

/// The fields the host keeps from an LDAP `library/<set>/check-out`.
struct LdapLibraryCheckout {
    account: String,
    password: Zeroizing<String>,
    lease_id: String,
}

/// Parse a `library/<set>/check-out` response. The LDAP engine names
/// the account `service_account_name`; every field is required, and a
/// missing one is an error naming it rather than a session opened with
/// a guessed username or no way to check the account back in.
fn parse_ldap_library_checkout(
    set: &str,
    data: Option<Map<String, Value>>,
) -> Result<LdapLibraryCheckout, CommandError> {
    let mut data = data.unwrap_or_default();
    let mut take = |key: &str| -> Result<String, CommandError> {
        match data.remove(key) {
            Some(Value::String(s)) if !s.is_empty() => Ok(s),
            _ => Err(CommandError::from(format!("ldap library/{set}/check-out missing `{key}`"))),
        }
    };
    let password = Zeroizing::new(take("password")?);
    let account = take("service_account_name")?;
    let lease_id = take("lease_id")?;
    Ok(LdapLibraryCheckout { account, password, lease_id })
}

/// Body for `library/<set>/check-in`. The engine keys check-in on
/// `account`; naming it explicitly releases the right account even when
/// the caller holds more than one check-out in the set.
fn ldap_library_check_in_body(account: &str) -> Map<String, Value> {
    let mut body = Map::new();
    body.insert("account".into(), Value::String(account.to_string()));
    body
}

// ── Helpers ────────────────────────────────────────────────────────

use base64::Engine;

use super::make_request;

const RUSTION_MOUNT: &str = "rustion/";

/// Phase 9.3: resolved dial coordinates for a Rustion-mediated session.
/// Returned by [`resolve_bastion_dial_coords`]. The session/open call
/// echoes the listener's `{host, port}` but is unreliable when the
/// bastion is bound to an unspecified address; this function applies
/// a deterministic three-tier preference:
///
///   1. **Stored listener info on the target record** (preferred). BV
///      pulls this at enrolment time via `rustion_target_refresh_listeners`
///      → `GET /v1/listeners` on the bastion. When present, both host
///      and port come from this source; we never trust the per-session
///      echo over a value the operator's enrolment validated.
///   2. **Per-session `host` returned by `session/open`**, when it's a
///      specified (non-`0.0.0.0` / non-`::`) value. Backward-compat
///      path for deployments running an older Rustion that doesn't
///      ship `/v1/listeners`.
///   3. **Host portion of the target's `endpoint`** (last-ditch).
///      Combined with the per-session port. Used when neither (1) nor
///      (2) yields a usable host but the session/open response carried
///      a port.
///
/// Returns `(host, port, pin)` so the dial uses a coherent set from a
/// single source rather than mixing host from (3) with port from (2)
/// which could resolve to a stale listener after a config change. `pin`
/// is the protocol's discovered transport-identity pin off the target
/// record (`ssh_host_key_fingerprint` for SSH, `rdp_tls_pin_sha256` for
/// RDP), empty when the bastion advertised none.
async fn resolve_bastion_dial_coords(
    state: &State<'_, AppState>,
    bastion_id: &str,
    protocol: BastionProtocol,
    returned_host: &str,
    returned_port: u16,
) -> (String, u16, String) {
    fn is_unspecified(h: &str) -> bool {
        let t = h.trim();
        t.is_empty() || t == "0.0.0.0" || t == "::" || t == "[::]" || t == "*"
    }
    let target = if bastion_id.is_empty() {
        None
    } else {
        match make_request(state, Operation::Read, format!("{RUSTION_MOUNT}targets/{bastion_id}"), None).await {
            Ok(r) => r.and_then(|x| x.data),
            Err(e) => {
                log::warn!(
                    "resource-connect: bastion `{bastion_id}` target lookup failed \
                     ({e:?}); will fall back to session/open echo"
                );
                None
            }
        }
    };

    // Protocol's discovered transport pin off the target record. Read
    // once here so every return path carries it alongside host/port.
    let pin = target
        .as_ref()
        .map(|data| {
            let key = match protocol {
                BastionProtocol::Ssh => "ssh_host_key_fingerprint",
                BastionProtocol::Rdp => "rdp_tls_pin_sha256",
            };
            data.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string()
        })
        .unwrap_or_default();

    // Tier 1: discovered listener-info on the target record.
    if let Some(ref data) = target {
        let (host_key, port_key) = match protocol {
            BastionProtocol::Ssh => ("ssh_listener_host", "ssh_listener_port"),
            BastionProtocol::Rdp => ("rdp_listener_host", "rdp_listener_port"),
        };
        let stored_host = data.get(host_key).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let stored_port = data.get(port_key).and_then(|v| v.as_u64()).and_then(|n| u16::try_from(n).ok()).unwrap_or(0);
        if !is_unspecified(&stored_host) && stored_port != 0 {
            log::info!(
                "resource-connect: bastion `{bastion_id}` using stored listener coords \
                 {protocol:?} {stored_host}:{stored_port} (synced_at={})",
                data.get("listeners_synced_at").and_then(|v| v.as_str()).unwrap_or("never")
            );
            return (stored_host, stored_port, pin);
        }
    }

    // Tier 2: the session/open echo, when its host is specified.
    if !is_unspecified(returned_host) {
        return (returned_host.to_string(), returned_port, pin);
    }

    // Tier 3: endpoint-host fallback. The session/open port still wins
    // — it's the SSH/RDP proxy port, distinct from the control-plane
    // port we'd strip off the endpoint.
    if let Some(data) = target {
        let endpoint = data.get("endpoint").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let host_only = if endpoint.starts_with('[') {
            endpoint
                .strip_prefix('[')
                .and_then(|s| s.split_once(']'))
                .map(|(h, _)| h.to_string())
                .unwrap_or(endpoint.clone())
        } else if let Some((h, _)) = endpoint.rsplit_once(':') {
            h.to_string()
        } else {
            endpoint.clone()
        };
        if !host_only.is_empty() && !is_unspecified(&host_only) {
            log::info!(
                "resource-connect: bastion `{bastion_id}` advertised dial host \
                 `{returned_host}`; substituting `{host_only}` from target endpoint \
                 (run `rustion_target_refresh_listeners` to discover the canonical host)"
            );
            return (host_only, returned_port, pin);
        }
        log::warn!(
            "resource-connect: bastion `{bastion_id}` endpoint `{endpoint}` yields no \
             usable dial host; keeping `{returned_host}` and the dial will likely fail"
        );
    }
    (returned_host.to_string(), returned_port, pin)
}

#[derive(Debug, Clone, Copy)]
enum BastionProtocol {
    Ssh,
    Rdp,
}

/// Outcome of consulting the Rustion policy resolver before a Connect.
/// Returned by [`resolve_connect_route`].
pub(super) enum ConnectRoute {
    /// Effective policy is `transport=direct` (or empty) — keep the
    /// existing in-app dial against the resource's host candidates.
    Direct,
    /// Effective policy requires (or prefers, with bastions available)
    /// routing through a Rustion bastion. The session/open call has
    /// already happened; the caller dials `bastion_host:bastion_port`
    /// as user `operator` with `ticket` as the SSH password (or for
    /// RDP, with the ticket in the mstshash routing-token cookie).
    Rustion {
        bastion_host: String,
        bastion_port: u16,
        ticket: String,
        /// Surface in the session window label so the operator sees
        /// which bastion is in the path.
        bastion_name: String,
        /// Lifecycle handle Rustion bound to this session: identifies
        /// the bastion-side slot for renew + kill. Plumbed into
        /// `AppState::rustion_session_bundles` keyed by the local
        /// session token so the spawned window can drive auto-renew.
        bastion_id: String,
        session_id: String,
        correlation_id: String,
        expires_at: String,
        max_renewals: u32,
        /// Protocol transport-identity pin discovered off the target
        /// record: SSH host-key fingerprint (`SHA256:…`) for the SSH
        /// path, TLS leaf digest (`sha256:…`) for RDP. Empty when the
        /// bastion advertised none — the dialler then stays unpinned.
        bastion_pin: String,
    },
}

/// Build the policy resolver hints from a resource record.
///
/// `resource_id` is the resource's name (the policy store keys
/// per-resource overrides by hostname / id). `resource_type` comes
/// from the meta record. Asset-group ids come from the
/// `resource-group/by-resource/<name>` index — that's the same
/// lookup the Resources page uses for its Groups chip, so the
/// resolver sees exactly what the operator sees.
pub(super) async fn collect_policy_hints(
    state: &State<'_, AppState>,
    resource_name: &str,
    meta: &Map<String, Value>,
) -> (String, String, Vec<String>) {
    let resource_id = resource_name.to_string();
    let resource_type = meta.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut asset_group_ids: Vec<String> = Vec::new();
    let path = format!("resource-group/by-resource/{resource_name}");
    if let Ok(resp) = make_request(state, Operation::Read, path, None).await {
        if let Some(arr) = resp.and_then(|r| r.data).and_then(|d| d.get("groups").cloned()).and_then(|v| match v {
            Value::Array(a) => Some(a),
            _ => None,
        }) {
            for g in arr {
                if let Some(s) = g.as_str() {
                    asset_group_ids.push(s.to_string());
                }
            }
        }
    }
    (resource_id, resource_type, asset_group_ids)
}

/// Resolved policy verdict for the connect path. Mirrors the relevant
/// subset of the server's `EffectivePolicy`. The `Default` (empty
/// transport, no bastions) reads as "no Rustion policy applies" — every
/// route resolver treats that as a plain direct dial.
#[derive(Default)]
pub(super) struct EffectivePolicyView {
    pub(super) transport: String,
    pub(super) bastions: Vec<String>,
    recording: String,
    pub(super) lock_violation: Option<String>,
}

/// True when a backend error is an HTTP 403 / permission-denied. The
/// remote backend surfaces `"HTTP 403: Permission denied"`; the embedded
/// backend surfaces `RvError::ErrPermissionDenied`'s display. Matches the
/// frontend `isPermissionDenied` classifier so both layers agree.
fn is_permission_denied(e: &CommandError) -> bool {
    let msg = e.message.to_ascii_lowercase();
    msg.contains("403") || msg.contains("permission denied")
}

pub(super) async fn read_effective_policy(
    state: &State<'_, AppState>,
    resource_id: &str,
    resource_type: &str,
    asset_group_ids: &[String],
) -> Result<EffectivePolicyView, CommandError> {
    let mut body = Map::new();
    if !resource_id.is_empty() {
        body.insert("resource_id".into(), Value::String(resource_id.to_string()));
    }
    if !resource_type.is_empty() {
        body.insert("resource_type".into(), Value::String(resource_type.to_string()));
    }
    if !asset_group_ids.is_empty() {
        body.insert(
            "asset_group_ids".into(),
            Value::Array(asset_group_ids.iter().cloned().map(Value::String).collect()),
        );
    }
    let resp = match make_request(state, Operation::Write, format!("{RUSTION_MOUNT}policy/effective"), Some(body)).await
    {
        Ok(resp) => resp,
        // Fail CLOSED on permission-denied. This used to return the empty
        // view — "no Rustion policy is visible to me" — and fall through to
        // a direct dial, on the reasoning that the real boundary is enforced
        // server-side at `rustion/v2/session/open`. It isn't: that endpoint
        // is never reached on the direct route, so a caller who held `read`
        // on the resource's secret but no grant on `rustion/` dialled a
        // `rustion-required` resource direct and resolved its credential
        // onto their own machine. Every namespace-bound operator was in that
        // position (`rustion/` is root-owned; a tenant policy cannot name
        // it), which made the transport lock invisible and unenforced for a
        // whole tenant.
        //
        // The implicit `default` / `namespace-self` policies now grant
        // `rustion/policy/effective` to every authenticated principal, so a
        // 403 here means an operator has narrowed the baseline — not a
        // routine share. Refuse rather than guess at the transport.
        Err(e) if is_permission_denied(&e) => {
            return Err(CommandError::from(format!(
                "cannot resolve the Rustion transport policy for this resource: {}. \
                 Refusing to dial: a `rustion-required` policy would be bypassed by \
                 guessing. Grant `update` on `rustion/policy/effective` to this \
                 caller's policy.",
                e.message
            )))
        }
        Err(e) => return Err(e),
    };
    let data = resp.and_then(|r| r.data).unwrap_or_default();
    let transport = data.get("transport").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let bastions = data
        .get("bastions")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let recording = data.get("recording").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let lock_violation = data.get("lock_violation").and_then(|v| match v {
        Value::Object(m) => {
            Some(m.get("detail").and_then(|d| d.as_str()).unwrap_or("rustion policy lock violation").to_string())
        }
        _ => None,
    });
    Ok(EffectivePolicyView { transport, bastions, recording, lock_violation })
}

/// The RDP clipboard ceiling the vault's policy tiers put on a resource —
/// the clipboard half of `rustion/policy/effective` (T35).
///
/// Fails closed like [`read_effective_policy`]: a denied or failed resolve
/// refuses the connect rather than guessing, because the same call decides
/// the transport a moment later and a guess here would be a guess there.
/// A response that is readable but carries no clipboard keys is a vault
/// that predates them, which [`PolicyCeiling::from_effective`] reads as
/// "nothing constrained" (accurately — no tier can have set one).
///
/// [`PolicyCeiling::from_effective`]: session::rdp_clipboard::PolicyCeiling::from_effective
async fn read_rdp_clipboard_ceiling(
    state: &State<'_, AppState>,
    resource_name: &str,
    meta: &Map<String, Value>,
) -> Result<session::rdp_clipboard::PolicyCeiling, CommandError> {
    let (resource_id, resource_type, asset_group_ids) = collect_policy_hints(state, resource_name, meta).await;
    let mut body = Map::new();
    if !resource_id.is_empty() {
        body.insert("resource_id".into(), Value::String(resource_id));
    }
    if !resource_type.is_empty() {
        body.insert("resource_type".into(), Value::String(resource_type));
    }
    if !asset_group_ids.is_empty() {
        body.insert("asset_group_ids".into(), Value::Array(asset_group_ids.into_iter().map(Value::String).collect()));
    }
    let resp = make_request(state, Operation::Write, format!("{RUSTION_MOUNT}policy/effective"), Some(body))
        .await
        .map_err(|e| {
            CommandError::from(format!(
                "cannot resolve the clipboard policy for this resource: {}. Refusing to connect: \
                 a pinned-off clipboard would be bypassed by guessing.",
                e.message
            ))
        })?;
    let data = resp.and_then(|r| r.data).unwrap_or_default();
    Ok(session::rdp_clipboard::PolicyCeiling::from_effective(&data))
}

/// Resolved SSH login-class verdict for the connect path. Mirrors the
/// `ssh-broker/policy/effective` response.
pub(super) struct EffectiveLoginClassView {
    pub(super) login_class: String,
    pub(super) login_class_source: String,
    /// Per-tier class contributions, in resolution order (for the
    /// `login_class_chain` audit field).
    pub(super) login_class_chain: Vec<String>,
    pub(super) lock_violation: Option<String>,
}

/// Resolve the effective SSH login class (`shared-credential` |
/// `brokered`) for a resource by calling `ssh-broker/policy/effective`.
/// Defaults to `shared-credential` when the broker policy is unset, so a
/// deployment that never configures brokering is unaffected.
pub(super) async fn read_effective_login_class(
    state: &State<'_, AppState>,
    resource_id: &str,
    resource_type: &str,
    asset_group_ids: &[String],
) -> Result<EffectiveLoginClassView, CommandError> {
    let mut body = Map::new();
    if !resource_id.is_empty() {
        body.insert("resource_id".into(), Value::String(resource_id.to_string()));
    }
    if !resource_type.is_empty() {
        body.insert("resource_type".into(), Value::String(resource_type.to_string()));
    }
    if !asset_group_ids.is_empty() {
        body.insert(
            "asset_group_ids".into(),
            Value::Array(asset_group_ids.iter().cloned().map(Value::String).collect()),
        );
    }
    // Tolerate a policy-service error (e.g. an upgraded vault that never
    // mounted `ssh-broker/`): default to `shared-credential`. The
    // authoritative brokered control is the server-side *attach-time*
    // guard (resource module, PolicyStore-direct), which a missing mount
    // does not affect — a brokered resource simply can't hold a static
    // SSH credential in the first place, so the direct-path dial has
    // nothing to fall back to.
    let resp = match make_request(state, Operation::Write, "ssh-broker/policy/effective".to_string(), Some(body)).await
    {
        Ok(r) => r,
        Err(e) => {
            log::warn!("ssh-broker/policy/effective unavailable ({e:?}); defaulting login_class to shared-credential");
            return Ok(EffectiveLoginClassView {
                login_class: "shared-credential".to_string(),
                login_class_source: "default".to_string(),
                login_class_chain: Vec::new(),
                lock_violation: None,
            });
        }
    };
    let data = resp.and_then(|r| r.data).unwrap_or_default();
    let login_class = data.get("login_class").and_then(|v| v.as_str()).unwrap_or("shared-credential").to_string();
    let login_class_source = data.get("login_class_source").and_then(|v| v.as_str()).unwrap_or("default").to_string();
    let login_class_chain = data
        .get("login_class_chain")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let lock_violation = data.get("lock_violation").and_then(|v| match v {
        Value::Object(m) => {
            Some(m.get("detail").and_then(|d| d.as_str()).unwrap_or("ssh login_class lock violation").to_string())
        }
        _ => None,
    });
    Ok(EffectiveLoginClassView { login_class, login_class_source, login_class_chain, lock_violation })
}

/// Decide whether to dial direct or route through Rustion. When the
/// effective policy is `rustion-required` or `rustion-preferred` with
/// a non-empty bastion set, this calls `rustion/session/open` and
/// returns the ticket bundle. The caller substitutes those values
/// into the SSH dial.
///
/// Fail-closed rules:
///   - `transport=rustion-required` with a credential kind the bastion
///     proxy doesn't yet support (anything other than ssh-password)
///     returns an error rather than dialing direct.
///   - A `lock_violation` from the resolver short-circuits before
///     anything is dialed (matches the server's own 403 behaviour on
///     session/open).
#[allow(clippy::too_many_arguments)]
pub(super) async fn resolve_ssh_connect_route(
    state: &State<'_, AppState>,
    resource_name: &str,
    meta: &Map<String, Value>,
    profile: &Value,
    target_host: &str,
    target_port: u16,
    target_user: &str,
    credential: &SshCredential,
) -> Result<ConnectRoute, CommandError> {
    const BASTION_PROTOCOL: BastionProtocol = BastionProtocol::Ssh;
    let (resource_id, resource_type, asset_group_ids) = collect_policy_hints(state, resource_name, meta).await;
    let effective = read_effective_policy(state, &resource_id, &resource_type, &asset_group_ids).await?;

    if let Some(detail) = effective.lock_violation {
        return Err(CommandError::from(format!("rustion policy lock violation: {detail}")));
    }

    let prefer_rustion = match effective.transport.as_str() {
        "rustion-required" => true,
        "rustion-preferred" => !effective.bastions.is_empty(),
        _ => false,
    };
    if !prefer_rustion {
        return Ok(ConnectRoute::Direct);
    }

    // SSH credentials brokered through the bastion, matching the
    // server-side `session/open` contract (and the rustion-ssh e2e
    // harness):
    //   - ssh-password: material = password bytes
    //   - ssh-key:      material = private-key PEM
    //   - ssh-cert:     material = ephemeral private-key PEM, plus the
    //                   signed OpenSSH certificate text in `credential_cert`
    // The operator's own SSH client only ever presents the one-shot
    // ticket — it never sees the target credential for any kind.
    //
    // An encrypted private key still can't be brokered: there's no
    // passphrase field on the wire, so the bastion couldn't decrypt it.
    // It fails closed under rustion-required to avoid a silent bypass;
    // under rustion-preferred we log + fall back to direct, where the
    // local dialler can prompt/decrypt.
    struct BrokeredCred {
        kind: &'static str,
        /// Base64: password bytes (ssh-password) or private-key PEM
        /// (ssh-key / ssh-cert).
        material_b64: String,
        /// Signed OpenSSH certificate text — ssh-cert only.
        cert: Option<String>,
    }
    let encode = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let cred = match credential {
        SshCredential::Password(p) => {
            BrokeredCred { kind: "ssh-password", material_b64: encode(p.as_bytes()), cert: None }
        }
        SshCredential::PrivateKey { pem, passphrase } => {
            if passphrase.is_some() {
                if effective.transport == "rustion-required" {
                    return Err(CommandError::from(
                        "rustion-required policy: passphrase-protected SSH private keys can't be \
                         brokered through the bastion (no passphrase channel on the wire). Use an \
                         unencrypted key, an SSH certificate, or a password credential. Refusing \
                         to dial direct."
                            .to_string(),
                    ));
                }
                log::warn!(
                    "resource-connect/ssh: rustion-preferred but SSH key is passphrase-protected; \
                     falling back to direct dial"
                );
                return Ok(ConnectRoute::Direct);
            }
            BrokeredCred { kind: "ssh-key", material_b64: encode(pem.as_bytes()), cert: None }
        }
        SshCredential::Cert { pem, cert_openssh } => {
            BrokeredCred { kind: "ssh-cert", material_b64: encode(pem.as_bytes()), cert: Some(cert_openssh.clone()) }
        }
        SshCredential::SecurityKey { .. } => {
            // A `sk-` key cannot be brokered: the private half lives in the
            // operator's authenticator, which is on their desk, not on the
            // bastion. There is no material to seal into an envelope, and the
            // bastion's russh client has no way to reach the token. Same
            // shape as the passphrase-protected-key case above — fail closed
            // under rustion-required rather than silently dialling direct.
            if effective.transport == "rustion-required" {
                return Err(CommandError::from(
                    "rustion-required policy: a FIDO2 security-key credential can't be brokered \
                     through the bastion — the private key is in the operator's authenticator, \
                     which the bastion cannot reach. Use the SSH-engine (brokered cert) source \
                     on this resource, or move this profile to the direct transport. Refusing \
                     to dial direct."
                        .to_string(),
                ));
            }
            log::warn!(
                "resource-connect/ssh: rustion-preferred but the profile uses a FIDO2 \
                 security-key credential, which cannot be brokered; falling back to direct dial"
            );
            return Ok(ConnectRoute::Direct);
        }
    };

    let ttl_secs = profile.get("ttl_secs").and_then(|v| v.as_u64()).and_then(|n| u32::try_from(n).ok()).unwrap_or(3600);
    let max_renewals =
        profile.get("max_renewals").and_then(|v| v.as_u64()).and_then(|n| u8::try_from(n).ok()).unwrap_or(3);
    let recording = if effective.recording.is_empty() { "always".to_string() } else { effective.recording.clone() };

    let mut body = Map::new();
    body.insert("target_host".into(), Value::String(target_host.to_string()));
    body.insert("target_port".into(), Value::Number(target_port.into()));
    body.insert("target_protocol".into(), Value::String("ssh".to_string()));
    body.insert("credential_kind".into(), Value::String(cred.kind.to_string()));
    body.insert("credential_username".into(), Value::String(target_user.to_string()));
    body.insert("credential_material".into(), Value::String(cred.material_b64));
    if let Some(cert) = cred.cert {
        body.insert("credential_cert".into(), Value::String(cert));
    }
    body.insert("ttl_secs".into(), Value::Number(ttl_secs.into()));
    body.insert("max_renewals".into(), Value::Number(max_renewals.into()));
    body.insert("recording".into(), Value::String(recording));
    if !effective.bastions.is_empty() {
        body.insert("bastions".into(), Value::Array(effective.bastions.iter().cloned().map(Value::String).collect()));
    }
    if !resource_id.is_empty() {
        body.insert("resource_id".into(), Value::String(resource_id));
    }
    if !resource_type.is_empty() {
        body.insert("resource_type".into(), Value::String(resource_type));
    }
    if !asset_group_ids.is_empty() {
        body.insert("asset_group_ids".into(), Value::Array(asset_group_ids.into_iter().map(Value::String).collect()));
    }
    let resp = make_request(state, Operation::Write, format!("{RUSTION_MOUNT}session/open"), Some(body))
        .await
        .map_err(|e| CommandError::from(format!("rustion session/open failed: {e:?}")))?;
    let data = resp.and_then(|r| r.data).unwrap_or_default();
    parse_rustion_ticket_bundle(state, data, BASTION_PROTOCOL, max_renewals as u32).await
}

/// Parse the `{session_id, host, port, ticket, …}` bundle returned by
/// `rustion/session/open` (v1) or `rustion/v2/session/open` into a
/// [`ConnectRoute::Rustion`]. Shared by both routes so the dial-coord
/// resolution, validation, and field extraction stay identical.
async fn parse_rustion_ticket_bundle(
    state: &State<'_, AppState>,
    data: Map<String, Value>,
    protocol: BastionProtocol,
    max_renewals: u32,
) -> Result<ConnectRoute, CommandError> {
    let returned_host = data.get("host").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let bastion_port = data.get("port").and_then(|v| v.as_u64()).and_then(|n| u16::try_from(n).ok()).unwrap_or(0);
    let ticket = data.get("ticket").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let bastion_name = data.get("bastion_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let bastion_id = data.get("bastion_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    // Phase 9.3: prefer the stored listener coords (set at enrolment by
    // `rustion_target_refresh_listeners`) over the session/open echo, and
    // fall back to the target endpoint host when neither is usable.
    let bastion_port_in = bastion_port;
    let (bastion_host, bastion_port, bastion_pin) =
        resolve_bastion_dial_coords(state, &bastion_id, protocol, &returned_host, bastion_port_in).await;
    if bastion_host.is_empty() || bastion_port == 0 || ticket.is_empty() {
        return Err(CommandError::from("rustion session/open returned an incomplete ticket bundle".to_string()));
    }
    let session_id = data.get("session_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let correlation_id = data.get("correlation_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let expires_at = data.get("expires_at").and_then(|v| v.as_str()).unwrap_or("").to_string();
    Ok(ConnectRoute::Rustion {
        bastion_host,
        bastion_port,
        ticket,
        bastion_name,
        bastion_id,
        session_id,
        correlation_id,
        expires_at,
        max_renewals,
        bastion_pin,
    })
}

/// Connect-only SSH path: open a Rustion session by sending a credential
/// **reference** (`credential_source`) to `rustion/v2/session/open` so
/// BastionVault resolves and injects the secret server-side. The GUI never
/// reads the secret, so an operator with `connect` (but not `read`) on the
/// resource can still launch a session. Returns [`ConnectRoute::Direct`]
/// when the policy does not route through a bastion — the caller then falls
/// back to the client-side resolution path.
#[allow(clippy::too_many_arguments)]
pub(super) async fn open_rustion_session_v2_ssh(
    state: &State<'_, AppState>,
    resource_name: &str,
    profile_id: &str,
    connect_ticket: Option<&str>,
    meta: &Map<String, Value>,
    profile: &Value,
    target_host: &str,
    target_port: u16,
    target_user: &str,
    credential_source: &Value,
    provider_account_id: Option<&str>,
) -> Result<ConnectRoute, CommandError> {
    const BASTION_PROTOCOL: BastionProtocol = BastionProtocol::Ssh;
    let (resource_id, resource_type, asset_group_ids) = collect_policy_hints(state, resource_name, meta).await;
    let effective = read_effective_policy(state, &resource_id, &resource_type, &asset_group_ids).await?;

    if let Some(detail) = effective.lock_violation {
        return Err(CommandError::from(format!("rustion policy lock violation: {detail}")));
    }

    let prefer_rustion = match effective.transport.as_str() {
        "rustion-required" => true,
        "rustion-preferred" => !effective.bastions.is_empty(),
        _ => false,
    };
    if !prefer_rustion {
        // Policy didn't select a bastion; the caller resolves the
        // credential client-side and dials direct.
        return Ok(ConnectRoute::Direct);
    }

    // A `default-account` SSH source is an `ssh-engine` mint whose login
    // principal is the connecting operator's own account instead of a profile
    // username (`resolve_default_account_ssh` does the same substitution on the
    // client-side path). Resolve the account through the self-service
    // `sys/identity/default-account/self` — readable by every principal,
    // including a namespace-bound one — and hand the server a plain
    // `ssh-engine` source with that principal as `credential_username`.
    //
    // Done here rather than at the call site so a direct-dialling resource
    // doesn't pay for the lookup: the early return above has already fired.
    // Without this the profile fell off the v2 path entirely and resolved
    // client-side, which needs the caller to reach the SSH engine's sign role
    // itself — so a connect-only operator could never open it, even though a
    // brokered open never lands a credential on their machine.
    let (resolved_source, resolved_user) =
        if credential_source.get("kind").and_then(|v| v.as_str()) == Some("default-account") {
            let account = resolve_default_account(state, &resource_os_type(meta)).await?;
            let mut cs = credential_source.clone();
            // A non-object credential_source can't carry ssh_mount / ssh_role
            // either; leave it alone and let the server's field validation say so.
            if let Some(obj) = cs.as_object_mut() {
                obj.insert("kind".to_string(), Value::String("ssh-engine".to_string()));
            }
            (cs, account)
        } else {
            (credential_source.clone(), target_user.to_string())
        };
    let credential_source = &resolved_source;
    let target_user = resolved_user.as_str();

    let ttl_secs = profile.get("ttl_secs").and_then(|v| v.as_u64()).and_then(|n| u32::try_from(n).ok()).unwrap_or(3600);
    let max_renewals =
        profile.get("max_renewals").and_then(|v| v.as_u64()).and_then(|n| u8::try_from(n).ok()).unwrap_or(3);
    let recording = if effective.recording.is_empty() { "always".to_string() } else { effective.recording.clone() };

    let mut body = Map::new();
    // The reference, not the material — BastionVault resolves it.
    body.insert("resource_name".into(), Value::String(resource_name.to_string()));
    // The server reads `require_mfa` off this profile and, when it is set,
    // demands and burns the ticket before it builds an envelope. Always send
    // the profile id: omitting it on a resource that has any gated profile is
    // refused server-side rather than waved through.
    body.insert("profile_id".into(), Value::String(profile_id.to_string()));
    if let Some(t) = connect_ticket.map(str::trim).filter(|t| !t.is_empty()) {
        body.insert("connect_ticket".into(), Value::String(t.to_string()));
    }
    body.insert("credential_source".into(), credential_source.clone());
    // `provider`: the account the operator picked. The server releases it,
    // pins the envelope's target to the stored one and overwrites the
    // credential kind and username with the released account's.
    if let Some(id) = provider_account_id {
        body.insert("provider_account_id".into(), Value::String(id.to_string()));
    }
    body.insert("target_host".into(), Value::String(target_host.to_string()));
    body.insert("target_port".into(), Value::Number(target_port.into()));
    body.insert("target_protocol".into(), Value::String("ssh".to_string()));
    body.insert("credential_kind".into(), Value::String("ssh-password".to_string()));
    // May be empty; the server fills it from the secret's `username` field.
    body.insert("credential_username".into(), Value::String(target_user.to_string()));
    body.insert("ttl_secs".into(), Value::Number(ttl_secs.into()));
    body.insert("max_renewals".into(), Value::Number(max_renewals.into()));
    body.insert("recording".into(), Value::String(recording));
    if !effective.bastions.is_empty() {
        body.insert("bastions".into(), Value::Array(effective.bastions.iter().cloned().map(Value::String).collect()));
    }
    if !resource_id.is_empty() {
        body.insert("resource_id".into(), Value::String(resource_id));
    }
    if !resource_type.is_empty() {
        body.insert("resource_type".into(), Value::String(resource_type));
    }
    if !asset_group_ids.is_empty() {
        body.insert("asset_group_ids".into(), Value::Array(asset_group_ids.into_iter().map(Value::String).collect()));
    }

    let resp = make_request(state, Operation::Write, format!("{RUSTION_MOUNT}v2/session/open"), Some(body))
        .await
        .map_err(|e| CommandError::from(format!("rustion v2 session/open failed: {e:?}")))?;
    let data = resp.and_then(|r| r.data).unwrap_or_default();
    parse_rustion_ticket_bundle(state, data, BASTION_PROTOCOL, max_renewals as u32).await
}

/// RDP analogue of [`resolve_ssh_connect_route`]. Same shape; differs in:
///   - `target_protocol` is `rdp` on the rustion envelope;
///   - `rdp-password` sends the password as `credential_material`;
///   - `rdp-cert` (smart-card) sends the certificate DER as
///     `credential_material` plus the DER private key + PIN as
///     `credential_key` / `credential_pin`. The bastion drives the
///     upstream Kerberos PKINIT / SPNEGO CredSSP exchange with the
///     smart-card identity (Rustion `bv_credssp_kerberos`, sspi-backed).
#[allow(clippy::too_many_arguments)]
async fn resolve_rdp_connect_route(
    state: &State<'_, AppState>,
    resource_name: &str,
    meta: &Map<String, Value>,
    profile: &Value,
    target_host: &str,
    target_port: u16,
    target_user: &str,
    credential: &session::rdp::RdpCredential,
) -> Result<ConnectRoute, CommandError> {
    const BASTION_PROTOCOL: BastionProtocol = BastionProtocol::Rdp;
    let (resource_id, resource_type, asset_group_ids) = collect_policy_hints(state, resource_name, meta).await;
    let effective = read_effective_policy(state, &resource_id, &resource_type, &asset_group_ids).await?;

    if let Some(detail) = effective.lock_violation {
        return Err(CommandError::from(format!("rustion policy lock violation: {detail}")));
    }

    let prefer_rustion = match effective.transport.as_str() {
        "rustion-required" => true,
        "rustion-preferred" => !effective.bastions.is_empty(),
        _ => false,
    };
    if !prefer_rustion {
        return Ok(ConnectRoute::Direct);
    }

    // Both rdp-password and rdp-cert (smart-card) route through the
    // bastion. For rdp-password the bastion drives upstream NLA via
    // NTLMv2 (`bv_credssp`); for rdp-cert it drives Kerberos PKINIT /
    // SPNEGO CredSSP with the operator's smart-card identity
    // (`bv_credssp_kerberos`, sspi-backed). The operator's own RDP
    // client only ever presents the one-shot ticket — it never sees the
    // target credential either way.
    struct BrokeredCred {
        kind: &'static str,
        /// Base64: password bytes (rdp-password) or certificate DER
        /// (rdp-cert).
        material_b64: String,
        /// Base64 DER private key — rdp-cert only.
        key_b64: Option<String>,
        /// Smart-card PIN — rdp-cert only.
        pin: Option<String>,
    }
    let cred = match credential {
        session::rdp::RdpCredential::Password(p) => BrokeredCred {
            kind: "rdp-password",
            material_b64: base64::engine::general_purpose::STANDARD.encode(p.as_bytes()),
            key_b64: None,
            pin: None,
        },
        session::rdp::RdpCredential::SmartCard(sc) => BrokeredCred {
            kind: "rdp-cert",
            material_b64: base64::engine::general_purpose::STANDARD.encode(&sc.certificate_der),
            key_b64: Some(base64::engine::general_purpose::STANDARD.encode(&sc.private_key_der)),
            pin: Some(sc.pin.clone()),
        },
    };

    let ttl_secs = profile.get("ttl_secs").and_then(|v| v.as_u64()).and_then(|n| u32::try_from(n).ok()).unwrap_or(3600);
    let max_renewals =
        profile.get("max_renewals").and_then(|v| v.as_u64()).and_then(|n| u8::try_from(n).ok()).unwrap_or(3);
    let recording = if effective.recording.is_empty() { "always".to_string() } else { effective.recording.clone() };

    let mut body = Map::new();
    body.insert("target_host".into(), Value::String(target_host.to_string()));
    body.insert("target_port".into(), Value::Number(target_port.into()));
    body.insert("target_protocol".into(), Value::String("rdp".to_string()));
    body.insert("credential_kind".into(), Value::String(cred.kind.to_string()));
    body.insert("credential_username".into(), Value::String(target_user.to_string()));
    body.insert("credential_material".into(), Value::String(cred.material_b64));
    if let Some(key_b64) = cred.key_b64 {
        body.insert("credential_key".into(), Value::String(key_b64));
    }
    if let Some(pin) = cred.pin {
        body.insert("credential_pin".into(), Value::String(pin));
    }
    body.insert("ttl_secs".into(), Value::Number(ttl_secs.into()));
    body.insert("max_renewals".into(), Value::Number(max_renewals.into()));
    body.insert("recording".into(), Value::String(recording));
    if !effective.bastions.is_empty() {
        body.insert("bastions".into(), Value::Array(effective.bastions.iter().cloned().map(Value::String).collect()));
    }
    if !resource_id.is_empty() {
        body.insert("resource_id".into(), Value::String(resource_id));
    }
    if !resource_type.is_empty() {
        body.insert("resource_type".into(), Value::String(resource_type));
    }
    if !asset_group_ids.is_empty() {
        body.insert("asset_group_ids".into(), Value::Array(asset_group_ids.into_iter().map(Value::String).collect()));
    }
    let resp = make_request(state, Operation::Write, format!("{RUSTION_MOUNT}session/open"), Some(body))
        .await
        .map_err(|e| CommandError::from(format!("rustion session/open failed: {e:?}")))?;
    let data = resp.and_then(|r| r.data).unwrap_or_default();
    parse_rustion_ticket_bundle(state, data, BASTION_PROTOCOL, max_renewals as u32).await
}

/// RDP analogue of [`open_rustion_session_v2_ssh`], for the `secret` and
/// `provider` credential kinds only — `ldap` / `rdp-cert` are the operator's
/// own, not the stored secret this feature protects, and keep resolving
/// client-side.
/// Returns [`ConnectRoute::Direct`] when the policy does not route through
/// a bastion.
#[allow(clippy::too_many_arguments)]
async fn open_rustion_session_v2_rdp(
    state: &State<'_, AppState>,
    resource_name: &str,
    profile_id: &str,
    connect_ticket: Option<&str>,
    meta: &Map<String, Value>,
    profile: &Value,
    target_host: &str,
    target_port: u16,
    target_user: &str,
    credential_source: &Value,
    provider_account_id: Option<&str>,
) -> Result<ConnectRoute, CommandError> {
    const BASTION_PROTOCOL: BastionProtocol = BastionProtocol::Rdp;
    let (resource_id, resource_type, asset_group_ids) = collect_policy_hints(state, resource_name, meta).await;
    let effective = read_effective_policy(state, &resource_id, &resource_type, &asset_group_ids).await?;

    if let Some(detail) = effective.lock_violation {
        return Err(CommandError::from(format!("rustion policy lock violation: {detail}")));
    }

    let prefer_rustion = match effective.transport.as_str() {
        "rustion-required" => true,
        "rustion-preferred" => !effective.bastions.is_empty(),
        _ => false,
    };
    if !prefer_rustion {
        return Ok(ConnectRoute::Direct);
    }

    let ttl_secs = profile.get("ttl_secs").and_then(|v| v.as_u64()).and_then(|n| u32::try_from(n).ok()).unwrap_or(3600);
    let max_renewals =
        profile.get("max_renewals").and_then(|v| v.as_u64()).and_then(|n| u8::try_from(n).ok()).unwrap_or(3);
    let recording = if effective.recording.is_empty() { "always".to_string() } else { effective.recording.clone() };

    let mut body = Map::new();
    // The reference, not the material — BastionVault resolves it.
    body.insert("resource_name".into(), Value::String(resource_name.to_string()));
    body.insert("profile_id".into(), Value::String(profile_id.to_string()));
    if let Some(t) = connect_ticket.map(str::trim).filter(|t| !t.is_empty()) {
        body.insert("connect_ticket".into(), Value::String(t.to_string()));
    }
    body.insert("credential_source".into(), credential_source.clone());
    // `provider`: see `open_rustion_session_v2_ssh`.
    if let Some(id) = provider_account_id {
        body.insert("provider_account_id".into(), Value::String(id.to_string()));
    }
    body.insert("target_host".into(), Value::String(target_host.to_string()));
    body.insert("target_port".into(), Value::Number(target_port.into()));
    body.insert("target_protocol".into(), Value::String("rdp".to_string()));
    body.insert("credential_kind".into(), Value::String("rdp-password".to_string()));
    // May be empty; the server fills it from the secret's `username` field.
    body.insert("credential_username".into(), Value::String(target_user.to_string()));
    body.insert("ttl_secs".into(), Value::Number(ttl_secs.into()));
    body.insert("max_renewals".into(), Value::Number(max_renewals.into()));
    body.insert("recording".into(), Value::String(recording));
    if !effective.bastions.is_empty() {
        body.insert("bastions".into(), Value::Array(effective.bastions.iter().cloned().map(Value::String).collect()));
    }
    if !resource_id.is_empty() {
        body.insert("resource_id".into(), Value::String(resource_id));
    }
    if !resource_type.is_empty() {
        body.insert("resource_type".into(), Value::String(resource_type));
    }
    if !asset_group_ids.is_empty() {
        body.insert("asset_group_ids".into(), Value::Array(asset_group_ids.into_iter().map(Value::String).collect()));
    }

    let resp = make_request(state, Operation::Write, format!("{RUSTION_MOUNT}v2/session/open"), Some(body))
        .await
        .map_err(|e| CommandError::from(format!("rustion v2 session/open failed: {e:?}")))?;
    let data = resp.and_then(|r| r.data).unwrap_or_default();
    parse_rustion_ticket_bundle(state, data, BASTION_PROTOCOL, max_renewals as u32).await
}

pub(super) async fn read_resource_meta(
    state: &State<'_, AppState>,
    name: &str,
) -> Result<Map<String, Value>, CommandError> {
    let path = format!("{RESOURCE_MOUNT}resources/{name}");
    let resp = make_request(state, Operation::Read, path, None).await?;
    Ok(resp.and_then(|r| r.data).unwrap_or_default())
}

pub(super) fn find_profile(meta: &Map<String, Value>, profile_id: &str) -> Option<Value> {
    meta.get("connection_profiles")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.iter().find(|p| p.get("id").and_then(|i| i.as_str()) == Some(profile_id)).cloned())
}

/// Ordered list of host candidates to try when opening a session.
///
/// Preference order:
///   1. Profile `target_host` override (operator-set; trumps everything).
///   2. Resource `ip_address` (avoids DNS, fastest path).
///   3. Resource `hostname` (DNS fallback).
///
/// Duplicates are dropped so a profile that pins `target_host` to
/// the same value as the resource's IP doesn't double-try.
pub(super) fn profile_host_candidates(profile: &Value, meta: &Map<String, Value>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |s: &str| {
        if !s.is_empty() && !out.iter().any(|h| h == s) {
            out.push(s.to_string());
        }
    };
    if let Some(s) = profile.get("target_host").and_then(|v| v.as_str()) {
        push(s);
    }
    if let Some(s) = meta.get("ip_address").and_then(|v| v.as_str()) {
        push(s);
    }
    if let Some(s) = meta.get("hostname").and_then(|v| v.as_str()) {
        push(s);
    }
    out
}

/// Heuristic: did the open fail at the network layer (DNS / TCP / TLS)
/// rather than at auth / protocol layer? Only network failures justify
/// falling back to the next host candidate — re-trying after an auth
/// rejection would just lock the account on the next host.
pub(super) fn is_connect_layer_error(err: &str) -> bool {
    let e = err.to_ascii_lowercase();
    e.starts_with("connect ")
        || e.contains("tcp connect")
        || e.contains("parse/resolve")
        || e.contains("dns lookup")
        || e.contains("tls upgrade")
        || e.contains("connect_begin")
}

pub(super) fn route_transport(route: &ConnectRoute) -> &'static str {
    match route {
        ConnectRoute::Direct => "direct",
        ConnectRoute::Rustion { .. } => "rustion",
    }
}

/// Records a session open with the vault before the host dials the target.
/// Failing here fails the connect, so no session is dialled without a row.
pub(super) async fn record_session_open(
    state: &State<'_, AppState>,
    resource: &str,
    profile_id: &str,
    protocol: &str,
    transport: &str,
    host: &str,
    port: u16,
) -> CmdResult<()> {
    let mut body = Map::new();
    body.insert("resource".into(), Value::from(resource));
    body.insert("profile_id".into(), Value::from(profile_id));
    body.insert("protocol".into(), Value::from(protocol));
    body.insert("transport".into(), Value::from(transport));
    body.insert("host".into(), Value::from(host));
    body.insert("port".into(), Value::from(port));
    make_request(state, Operation::Write, format!("{RESOURCE_MOUNT}v2/connect/session/open"), Some(body)).await?;
    Ok(())
}

pub(super) fn profile_port(profile: &Value) -> u16 {
    profile.get("target_port").and_then(|v| v.as_u64()).and_then(|n| u16::try_from(n).ok()).unwrap_or(22)
}

pub(super) fn profile_username(profile: &Value) -> String {
    profile.get("username").and_then(|v| v.as_str()).unwrap_or("").to_string()
}

/// What the SSH engine minted for a brokered session. Populated only by
/// the `ssh-engine` resolvers; used to stamp `ssh_engine_mode` +
/// `cert_serial` on the direct-path `session.open` audit line so a
/// session and the `ssh/sign` issuance row that authorized it are
/// joinable.
#[derive(Default, Clone)]
pub(super) struct EngineMint {
    /// `ca` | `otp` (the brokered mode used).
    pub(super) mode: String,
    /// Hex serial of the minted cert (`ca` mode only).
    pub(super) cert_serial: Option<String>,
}

pub(super) struct ResolvedSshCredential {
    pub(super) credential: SshCredential,
    /// When the resolver knows the canonical username (e.g.
    /// LDAP static-role / library check-out returns one), the
    /// caller swaps it in over the profile's username.
    pub(super) effective_username: Option<String>,
    /// LDAP library check-out registers a cleanup hook here so
    /// `session_close` can return the account to the pool.
    pub(super) on_close: Option<crate::session::SessionCleanup>,
    /// Set by the `ssh-engine` resolvers (brokered minting); `None` for
    /// static / ldap / pki sources.
    pub(super) engine_mint: Option<EngineMint>,
}

/// Brokered login-class enforcement (direct path). If the resource resolves
/// to `brokered`, every SSH login must be minted per-connect from the SSH
/// engine; a `secret` (or any non-ssh-engine) source — `provider` included —
/// is rejected fail-closed, never silently downgraded. Returns the resolved
/// class for the `session.open` audit line.
async fn enforce_ssh_login_class(
    state: &State<'_, AppState>,
    resource_name: &str,
    meta: &Map<String, Value>,
    kind: &str,
) -> Result<EffectiveLoginClassView, CommandError> {
    let (rid, rtype, ags) = collect_policy_hints(state, resource_name, meta).await;
    let lc = read_effective_login_class(state, &rid, &rtype, &ags).await?;
    match login_class_refusal(resource_name, &lc, kind) {
        Some(refusal) => Err(refusal),
        None => Ok(lc),
    }
}

/// The decision [`enforce_ssh_login_class`] makes once the class is read:
/// `None` when a `kind` source may log in, else the refusal.
fn login_class_refusal(resource_name: &str, lc: &EffectiveLoginClassView, kind: &str) -> Option<CommandError> {
    if lc.login_class != "brokered" {
        return None;
    }
    if let Some(detail) = lc.lock_violation.as_ref() {
        return Some(CommandError::from(format!("login_class_locked: {detail}")));
    }
    // `default-account` is itself a brokered SSH-engine mint (it only swaps
    // the role's principal for the connecting operator's default account),
    // so it satisfies the brokered requirement alongside `ssh-engine`.
    if kind == "ssh-engine" || kind == "default-account" {
        return None;
    }
    Some(CommandError::from(format!(
        "brokered_requires_ssh_engine: resource `{resource_name}` is brokered \
         (login_class via tier `{}`); its connection profile must use an \
         `ssh-engine` (or `default-account`) credential source, not `{}`. Every \
         SSH login to a brokered resource is minted per-connect from the SSH engine.",
        lc.login_class_source,
        if kind.is_empty() { "(unset)" } else { kind }
    )))
}

pub(super) async fn resolve_ssh_credential(
    state: &State<'_, AppState>,
    app: &AppHandle,
    resource_name: &str,
    profile: &Value,
    meta: &Map<String, Value>,
    operator_credential: Option<&OperatorCredential>,
) -> Result<(ResolvedSshCredential, EffectiveLoginClassView), CommandError> {
    let cs = profile
        .get("credential_source")
        .ok_or_else(|| CommandError::from("profile is missing credential_source".to_string()))?;
    let kind = cs.get("kind").and_then(|v| v.as_str()).unwrap_or("");

    let lc = enforce_ssh_login_class(state, resource_name, meta, kind).await?;

    let resolved = match kind {
        "secret" => resolve_secret_ssh(state, resource_name, cs).await,
        "ldap" => resolve_ldap_ssh(state, cs, operator_credential).await,
        "pki" => resolve_pki_ssh(state, resource_name, cs).await,
        "ssh-engine" => resolve_ssh_engine_ssh(state, profile, meta, cs).await,
        "default-account" => resolve_default_account_ssh(state, profile, meta, cs).await,
        "fido2" => resolve_security_key_ssh(state, app).await,
        // Released by `connect/authorize` in `session_open_ssh`, for the one
        // target the server names; never resolved here.
        "provider" => Err(provider_not_resolved_locally()),
        other => Err(CommandError::from(format!("unknown credential source `{other}`"))),
    }?;
    Ok((resolved, lc))
}

/// `fido2` credential source — authenticate with the connecting operator's
/// own FIDO2 security key (`features/connect-mfa-and-fido2-ssh.md`).
///
/// There is no credential to resolve in the usual sense: the private key is
/// in the operator's authenticator and never leaves it. What we fetch is the
/// *enrolment* — the public key to present, the credential handle to put in
/// the CTAP allow-list, and the application string the signature is bound to.
///
/// Fails closed when the operator has no key enrolled. Falling back to any
/// other source would be exactly the silent downgrade this credential source
/// exists to prevent.
async fn resolve_security_key_ssh(
    state: &State<'_, AppState>,
    app: &AppHandle,
) -> Result<ResolvedSshCredential, CommandError> {
    let resp = make_request(state, Operation::Read, "sys/identity/ssh-security-key/self".to_string(), None).await?;
    let data = resp.and_then(|r| r.data).unwrap_or_default();

    let enrolled = data.get("enrolled").and_then(|v| v.as_bool()).unwrap_or(false);
    if !enrolled {
        return Err(CommandError::from(
            "This profile authenticates with your FIDO2 security key, but you have not \
             enrolled one. Go to Settings → Security key → Enrol SSH security key, then \
             add the generated public key to the target's authorized_keys."
                .to_string(),
        ));
    }

    let field = |k: &str| data.get(k).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let public_key_openssh = field("public_key");
    let algorithm = field("algorithm");
    let application = field("application");
    let credential_id_b64 = field("credential_id");

    if public_key_openssh.is_empty() || algorithm.is_empty() || credential_id_b64.is_empty() {
        return Err(CommandError::from(
            "your SSH security-key enrolment is incomplete; re-enrol the key from \
             Settings → Security key"
                .to_string(),
        ));
    }

    let credential_id = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(credential_id_b64.as_str())
        .map_err(|e| CommandError::from(format!("stored security-key credential id is not valid base64url: {e}")))?;

    Ok(ResolvedSshCredential {
        credential: SshCredential::SecurityKey {
            public_key_openssh,
            identity: crate::session::sk_signer::SecurityKeyIdentity { algorithm, application, credential_id },
            app: app.clone(),
            pin_slot: state.pin_sender.clone(),
        },
        // The security key carries no username — the profile's own
        // `username` (or the default-account resolution above it) supplies it.
        effective_username: None,
        on_close: None,
        engine_mint: None,
    })
}

/// The connecting operator's default resource accounts, fetched from
/// `sys/identity/default-account/self`. The endpoint resolves the principal
/// from the request token server-side, so the GUI can never claim another
/// operator's account. Empty fields mean "unconfigured".
struct SelfDefaultAccounts {
    linux: String,
    macos: String,
    windows: String,
    /// Optional stored Windows RDP password (the caller's own — revealed only on
    /// the caller-scoped `self` path). Empty ⇒ prompt for it at connect.
    windows_password: String,
}

async fn fetch_self_default_accounts(state: &State<'_, AppState>) -> Result<SelfDefaultAccounts, CommandError> {
    let resp = make_request(state, Operation::Read, "sys/identity/default-account/self".to_string(), None).await?;
    let data: HashMap<String, Value> = resp.and_then(|r| r.data).map(|m| m.into_iter().collect()).unwrap_or_default();
    let field = |k: &str| data.get(k).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    Ok(SelfDefaultAccounts {
        linux: field("linux"),
        macos: field("macos"),
        windows: field("windows"),
        // Passwords are not trimmed — they may legitimately contain whitespace.
        windows_password: data.get("windows_password").and_then(|v| v.as_str()).unwrap_or("").to_string(),
    })
}

/// Resolve the connecting operator's default login name for a target OS family.
/// `os_type` is the resource's structured OS (`linux` / `macos` / `windows` /
/// `bsd` / `unix` / unset); BSD/Unix/unknown fall back to the Linux account.
/// Fails closed with an operator-facing message when no account is set for that
/// family — never silently substitutes a profile username.
async fn resolve_default_account(state: &State<'_, AppState>, os_type: &str) -> Result<String, CommandError> {
    let accounts = fetch_self_default_accounts(state).await?;
    let account = match os_type {
        "windows" => accounts.windows,
        "macos" => accounts.macos,
        _ => accounts.linux,
    };
    if account.is_empty() {
        let family = match os_type {
            "windows" => "Windows",
            "macos" => "macOS",
            _ => "Linux",
        };
        return Err(CommandError::from(format!(
            "default-account credential source: the connecting user has no default {family} \
             account configured. Set it under Users → Edit User → Default Resource Account."
        )));
    }
    Ok(account)
}

/// Read the resource's structured OS family for default-account resolution.
fn resource_os_type(meta: &Map<String, Value>) -> String {
    meta.get("os_type").and_then(|v| v.as_str()).unwrap_or("").trim().to_string()
}

/// Resolve a `default-account` SSH source: brokers a credential from the SSH
/// engine exactly like `ssh-engine`, but the login principal is the connecting
/// operator's default account for the resource's OS rather than a profile
/// username. The `credential_source` carries the same `ssh_mount` / `ssh_role`
/// / `mode` fields as `ssh-engine`.
async fn resolve_default_account_ssh(
    state: &State<'_, AppState>,
    profile: &Value,
    meta: &Map<String, Value>,
    cs: &Value,
) -> Result<ResolvedSshCredential, CommandError> {
    let account = resolve_default_account(state, &resource_os_type(meta)).await?;

    // Inject the resolved account as the profile username so the ssh-engine
    // resolver mints the cert (`valid_principals`) / OTP for the right login.
    let mut patched = profile.clone();
    if let Some(obj) = patched.as_object_mut() {
        obj.insert("username".to_string(), Value::String(account.clone()));
    }
    let mut resolved = resolve_ssh_engine_ssh(state, &patched, meta, cs).await?;
    // Force the dial username to the resolved account: CA mode returns
    // `effective_username = None` (the role enforces principals), but for the
    // default-account source the operator's account *is* the login user.
    resolved.effective_username = Some(account);
    Ok(resolved)
}

/// Resolve an `ssh-engine` source. Two working modes today:
///
/// - `ca`: generate a fresh Ed25519 keypair in-process, ask the bound
///   SSH engine to sign the public half via `<mount>sign/<role>`, and
///   present `(key, cert)` to russh via `authenticate_openssh_cert`.
///   The target's `sshd` must trust the BV CA pubkey via
///   `TrustedUserCAKeys`. Both halves of the credential are ephemeral
///   to this session and zeroized on drop.
/// - `otp`: mint a one-time password via `<mount>creds/<role>` with
///   the resolved target IP + username, present it to russh as a
///   password. The target host must run `bv-ssh-helper` for the OTP
///   to validate at PAM time. Caller-supplied `username` overrides
///   the role's `default_user`.
///
/// `pqc` mode is rejected at this layer — russh's `ssh-key` dep does
/// not yet support `ssh-mldsa65@openssh.com` cert auth, so we can't
/// hand the protocol library a credential it knows how to use. The
/// SSH engine still mints PQC certs for out-of-app consumers.
async fn resolve_ssh_engine_ssh(
    state: &State<'_, AppState>,
    profile: &Value,
    meta: &Map<String, Value>,
    cs: &Value,
) -> Result<ResolvedSshCredential, CommandError> {
    let ssh_mount = ssh_engine_mount_prefix(cs)?;
    let ssh_role = cs
        .get("ssh_role")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CommandError::from("credential_source.ssh_role is required"))?
        .to_string();
    let mode = cs.get("mode").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("ca");

    match mode {
        "ca" => sign_ssh_engine_ca(state, &ssh_mount, &ssh_role, profile, meta).await,
        "otp" => mint_ssh_engine_otp(state, &ssh_mount, &ssh_role, profile, meta).await,
        "pqc" => Err(CommandError::from(
            "ssh-engine pqc mode is not supported by the in-app SSH client today \
             (russh's ssh-key dep does not yet implement ssh-mldsa65@openssh.com \
             cert auth); use a PQC-aware standalone client against ssh/sign/<role>"
                .to_string(),
        )),
        other => Err(CommandError::from(format!("credential_source.mode `{other}` is not one of ca | otp | pqc"))),
    }
}

fn ssh_engine_mount_prefix(cs: &Value) -> Result<String, CommandError> {
    let raw = cs
        .get("ssh_mount")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .ok_or_else(|| CommandError::from("credential_source.ssh_mount is required"))?;
    if raw.is_empty() {
        return Err(CommandError::from("credential_source.ssh_mount must not be empty".to_string()));
    }
    Ok(format!("{}/", raw.trim_end_matches('/')))
}

/// The sole principal on an OpenSSH user cert, or `None` when the cert lists
/// zero or several. Used to recover the role's `default_user` as the login
/// name when a CA-mode profile sets no username.
fn single_cert_principal(cert_openssh: &str) -> Result<Option<String>, CommandError> {
    let cert = russh::keys::ssh_key::Certificate::from_openssh(cert_openssh.trim())
        .map_err(|e| CommandError::from(format!("parse signed ssh cert: {e}")))?;
    Ok(match cert.valid_principals() {
        [only] if !only.is_empty() => Some(only.clone()),
        _ => None,
    })
}

async fn sign_ssh_engine_ca(
    state: &State<'_, AppState>,
    ssh_mount: &str,
    ssh_role: &str,
    profile: &Value,
    meta: &Map<String, Value>,
) -> Result<ResolvedSshCredential, CommandError> {
    use russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};

    // Ephemeral Ed25519 keypair — never persisted; lives in
    // memory for the duration of the session and zeroizes on drop
    // via Zeroizing<String> wrappers below. ssh-key's `PrivateKey::random`
    // wants a `rand_core::CryptoRng` 0.10, which is the gui's `rand`.
    let private_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .map_err(|e| CommandError::from(format!("generate ephemeral ssh keypair: {e}")))?;
    let public_openssh = private_key
        .public_key()
        .to_openssh()
        .map_err(|e| CommandError::from(format!("serialize ephemeral pubkey: {e}")))?;
    let private_openssh = private_key
        .to_openssh(LineEnding::LF)
        .map_err(|e| CommandError::from(format!("serialize ephemeral private key: {e}")))?;

    // Ask the SSH engine to sign it. We don't override the role's
    // ttl / extensions — operators tune those on the role itself.
    // With no profile username, `valid_principals` falls back to the
    // role's `default_user` server-side.
    let mut body = Map::new();
    body.insert("public_key".into(), Value::String(public_openssh));
    if let Some(user) = profile.get("username").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        body.insert("valid_principals".into(), Value::String(user.to_string()));
    }
    // The machine being dialled, in the order the session dials it
    // (profile override, ip_address, hostname). A role with
    // `require_target_host` binds the certificate's principals to it; any
    // other role ignores the field.
    let target_host = profile
        .get("target_host")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| meta.get("ip_address").and_then(|v| v.as_str()).filter(|s| !s.is_empty()))
        .or_else(|| meta.get("hostname").and_then(|v| v.as_str()).filter(|s| !s.is_empty()));
    if let Some(host) = target_host {
        body.insert("target_host".into(), Value::String(host.to_string()));
    }

    let path = format!("{ssh_mount}sign/{ssh_role}");
    let resp = make_request(state, Operation::Write, path, Some(body)).await?;
    let data: HashMap<String, Value> = resp.and_then(|r| r.data).map(|m| m.into_iter().collect()).unwrap_or_default();
    let signed_key = data
        .get("signed_key")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CommandError::from(format!("ssh/{ssh_role} sign response missing `signed_key`")))?
        .to_string();
    // Capture the cert serial so the session can be joined to the
    // `ssh/sign` issuance audit row.
    let cert_serial = data.get("serial_number").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(String::from);

    // CA-mode roles enforce `valid_principals` themselves, so a profile
    // username is never overridden. When the profile has none, the engine
    // filled the principal from the role's `default_user`; dial as that
    // principal, read from the signed cert so it is exactly what the server
    // issued. A cert carrying several principals (or none) is ambiguous and
    // stays `None`, so the caller's "no username" error still fires.
    let profile_has_username = profile.get("username").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty());
    let effective_username = if profile_has_username { None } else { single_cert_principal(&signed_key)? };

    Ok(ResolvedSshCredential {
        credential: SshCredential::Cert { pem: Zeroizing::new(private_openssh.to_string()), cert_openssh: signed_key },
        effective_username,
        on_close: None,
        engine_mint: Some(EngineMint { mode: "ca".into(), cert_serial }),
    })
}

async fn mint_ssh_engine_otp(
    state: &State<'_, AppState>,
    ssh_mount: &str,
    ssh_role: &str,
    profile: &Value,
    meta: &Map<String, Value>,
) -> Result<ResolvedSshCredential, CommandError> {
    // The OTP record is keyed on the target IP — the helper on the
    // target host validates `(otp, ip)` against the vault, so the IP
    // we mint with must match the IP the operator will actually
    // connect to. Prefer the profile override, then the resource's
    // ip_address. Hostnames are not accepted: the SSH engine
    // requires a parseable IpAddr at mint time.
    let target_ip = profile
        .get("target_host")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| meta.get("ip_address").and_then(|v| v.as_str()).filter(|s| !s.is_empty()))
        .ok_or_else(|| {
            CommandError::from(
                "ssh-engine OTP mode needs an IP — set the resource's ip_address \
                 (or override target_host on the profile with an IP literal)"
                    .to_string(),
            )
        })?
        .to_string();
    // Reject hostnames up front with a clear message rather than
    // letting the engine bounce a vague parse error back.
    if target_ip.parse::<std::net::IpAddr>().is_err() {
        return Err(CommandError::from(format!(
            "ssh-engine OTP target `{target_ip}` is not an IP literal; OTP mode \
             matches against the role's cidr_list and requires a numeric address"
        )));
    }

    let mut body = Map::new();
    body.insert("ip".into(), Value::String(target_ip));
    if let Some(user) = profile.get("username").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        body.insert("username".into(), Value::String(user.to_string()));
    }

    let path = format!("{ssh_mount}creds/{ssh_role}");
    let resp = make_request(state, Operation::Write, path, Some(body)).await?;
    let data: HashMap<String, Value> = resp.and_then(|r| r.data).map(|m| m.into_iter().collect()).unwrap_or_default();
    let otp = data
        .get("key")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CommandError::from(format!("ssh/{ssh_role} creds response missing `key`")))?
        .to_string();
    let effective_username = data.get("username").and_then(|v| v.as_str()).map(String::from).filter(|s| !s.is_empty());

    Ok(ResolvedSshCredential {
        credential: SshCredential::Password(Zeroizing::new(otp)),
        effective_username,
        on_close: None,
        engine_mint: Some(EngineMint { mode: "otp".into(), cert_serial: None }),
    })
}

/// Resolve a PKI-source profile for SSH: call `pki/issue/<role>`
/// against the bound PKI mount with the resource hostname as the
/// requested CN, then feed the returned `private_key` PEM to
/// russh as a publickey credential. The cert itself is delivered
/// alongside (operators using x509-cert-auth servers like Tectia
/// drop it on the host; everyone else relies on the public key
/// being in `authorized_keys`).
///
/// The cert is **short-lived** by virtue of the PKI role's
/// `max_ttl` — operators get the lifecycle benefit (auto-rotation
/// per session) even when the SSH server treats the credential
/// as a plain key.
async fn resolve_pki_ssh(
    state: &State<'_, AppState>,
    resource_name: &str,
    cs: &Value,
) -> Result<ResolvedSshCredential, CommandError> {
    let issued = issue_pki_credential(state, resource_name, cs).await?;
    Ok(ResolvedSshCredential {
        credential: SshCredential::PrivateKey { pem: Zeroizing::new(issued.private_key), passphrase: None },
        // Don't override the profile.username — the PKI cert's CN
        // is the hostname, not the OS user the operator wants to
        // log in as. Profile.username stays authoritative.
        effective_username: None,
        on_close: None,
        engine_mint: None,
    })
}

/// Pulled out so the SSH and RDP paths share the issue-call
/// shape. `certificate` / `issuing_ca` / `serial_number` are kept
/// alongside `private_key` so the future RDP CredSSP smartcard
/// path can wrap them as a synthetic PIV credential without
/// re-issuing.
#[allow(dead_code)]
struct PkiIssued {
    certificate: String,
    private_key: String,
    issuing_ca: String,
    serial_number: String,
}

async fn issue_pki_credential(
    state: &State<'_, AppState>,
    resource_name: &str,
    cs: &Value,
) -> Result<PkiIssued, CommandError> {
    let pki_mount = pki_mount_prefix(cs)?;
    let pki_role = cs
        .get("pki_role")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CommandError::from("credential_source.pki_role is required"))?;
    // Default CN: the resource's hostname (or ip_address fallback).
    // Operators with non-DNS subjects can override via the role's
    // CSR / template.
    let meta = read_resource_meta(state, resource_name).await?;
    let cn = meta
        .get("hostname")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| meta.get("ip_address").and_then(|v| v.as_str()).filter(|s| !s.is_empty()))
        .map(String::from)
        .unwrap_or_else(|| resource_name.to_string());

    let mut body = Map::new();
    body.insert("common_name".into(), Value::String(cn));
    if let Some(alt) = cs.get("alt_names").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        body.insert("alt_names".into(), Value::String(alt.to_string()));
    }
    if let Some(ttl) = cs.get("cert_ttl_secs").and_then(|v| v.as_u64()).filter(|n| *n > 0) {
        body.insert("ttl".into(), Value::String(format!("{ttl}s")));
    }

    let path = format!("{pki_mount}issue/{pki_role}");
    let resp = make_request(state, Operation::Write, path, Some(body)).await?;
    let data: HashMap<String, Value> = resp.and_then(|r| r.data).map(|m| m.into_iter().collect()).unwrap_or_default();
    let private_key = data
        .get("private_key")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CommandError::from(format!("pki/{pki_role} issue response missing `private_key`")))?
        .to_string();
    let certificate = data
        .get("certificate")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CommandError::from(format!("pki/{pki_role} issue response missing `certificate`")))?
        .to_string();
    let issuing_ca = data.get("issuing_ca").and_then(|v| v.as_str()).map(String::from).unwrap_or_default();
    let serial_number = data.get("serial_number").and_then(|v| v.as_str()).map(String::from).unwrap_or_default();
    Ok(PkiIssued { certificate, private_key, issuing_ca, serial_number })
}

/// Decode a PEM block into the underlying DER bytes. We don't
/// pull in a full PEM crate for this; the format is trivial and
/// we already control both producers (the in-tree PKI engine).
/// Returns `Err` if the expected `BEGIN <label>` marker isn't
/// found or the base64 body fails to decode.
fn pem_body_to_der(pem: &str, label: &str) -> Result<Vec<u8>, CommandError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem.find(&begin).ok_or_else(|| CommandError::from(format!("pem: missing `{begin}`")))? + begin.len();
    let stop = pem.find(&end).ok_or_else(|| CommandError::from(format!("pem: missing `{end}`")))?;
    if stop <= start {
        return Err(CommandError::from(format!("pem: malformed `{label}`")));
    }
    let body: String = pem[start..stop].chars().filter(|c| !c.is_ascii_whitespace()).collect();
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    STANDARD.decode(body.as_bytes()).map_err(|e| CommandError::from(format!("pem: base64 decode `{label}`: {e}")))
}

fn pki_mount_prefix(cs: &Value) -> Result<String, CommandError> {
    let raw = cs
        .get("pki_mount")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .ok_or_else(|| CommandError::from("credential_source.pki_mount is required"))?;
    if raw.is_empty() {
        return Err(CommandError::from("credential_source.pki_mount must not be empty".to_string()));
    }
    let trimmed = raw.trim_end_matches('/');
    Ok(format!("{trimmed}/"))
}

async fn resolve_secret_ssh(
    state: &State<'_, AppState>,
    resource_name: &str,
    cs: &Value,
) -> Result<ResolvedSshCredential, CommandError> {
    let secret_id = cs
        .get("secret_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CommandError::from("credential_source.secret_id is required"))?;
    let path = format!("{RESOURCE_MOUNT}secrets/{resource_name}/{secret_id}");
    let resp = make_request(state, Operation::Read, path, None).await?;
    let data: HashMap<String, Value> = resp.and_then(|r| r.data).map(|m| m.into_iter().collect()).unwrap_or_default();

    let private_key = data.get("private_key").and_then(|v| v.as_str()).map(String::from).unwrap_or_default();
    let passphrase = data.get("passphrase").and_then(|v| v.as_str()).map(String::from).unwrap_or_default();
    let password = data.get("password").and_then(|v| v.as_str()).map(String::from).unwrap_or_default();

    let credential = if !private_key.is_empty() {
        SshCredential::PrivateKey {
            pem: Zeroizing::new(private_key),
            passphrase: if passphrase.is_empty() { None } else { Some(Zeroizing::new(passphrase)) },
        }
    } else if !password.is_empty() {
        SshCredential::Password(Zeroizing::new(password))
    } else {
        return Err(CommandError::from(format!(
            "secret `{secret_id}` carries no `password` or `private_key` field — Connect can't authenticate"
        )));
    };
    Ok(ResolvedSshCredential {
        credential,
        effective_username: data.get("username").and_then(|v| v.as_str()).map(String::from).filter(|s| !s.is_empty()),
        on_close: None,
        engine_mint: None,
    })
}

/// Resolve an LDAP-source profile to an SSH-shaped credential.
///
/// Three sub-modes:
///   - `operator` — operator types user+password into a frontend
///     prompt; we forward verbatim. (We don't run an extra
///     simple-bind validation here; the SSH server itself will
///     bounce bad creds back to the operator.)
///   - `static_role` — internal request to the bound LDAP mount's
///     `/static-cred/<role>` endpoint pulls the vault-managed
///     username + password.
///   - `library_set` — internal request to
///     `/library/<set>/check-out`; we register a session-close
///     hook that calls `/library/<set>/check-in` with the
///     captured `lease_id`.
async fn resolve_ldap_ssh(
    state: &State<'_, AppState>,
    cs: &Value,
    operator_credential: Option<&OperatorCredential>,
) -> Result<ResolvedSshCredential, CommandError> {
    let ldap_mount = ldap_mount_prefix(cs)?;
    let bind_mode = cs.get("bind_mode").and_then(|v| v.as_str()).unwrap_or("operator");
    match bind_mode {
        "operator" => {
            let oc = operator_credential.ok_or_else(|| {
                CommandError::from(
                    "ldap bind_mode = operator requires operator_credential on the open request".to_string(),
                )
            })?;
            if oc.username.is_empty() || oc.password.is_empty() {
                return Err(CommandError::from(
                    "operator-supplied LDAP credential must carry both username and password".to_string(),
                ));
            }
            // We don't run an extra LDAP simple-bind validation
            // here — adding one would double the round-trip on
            // every connect and the SSH server validates these
            // against AD anyway. If operator demand calls for an
            // explicit pre-flight, it's a one-line addition that
            // hits the existing `ldap/check-connection` style
            // path on the bound mount.
            let _ = ldap_mount;
            Ok(ResolvedSshCredential {
                credential: SshCredential::Password(Zeroizing::new(oc.password.clone())),
                effective_username: Some(oc.username.clone()),
                on_close: None,
                engine_mint: None,
            })
        }
        "static_role" => {
            let role = cs.get("static_role").and_then(|v| v.as_str()).ok_or_else(|| {
                CommandError::from("ldap bind_mode = static_role requires credential_source.static_role".to_string())
            })?;
            let path = format!("{ldap_mount}static-cred/{role}");
            let resp = make_request(state, Operation::Read, path, None).await?;
            let data: HashMap<String, Value> =
                resp.and_then(|r| r.data).map(|m| m.into_iter().collect()).unwrap_or_default();
            let username = data
                .get("username")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CommandError::from(format!("ldap static-cred/{role} missing `username`")))?
                .to_string();
            let password = data
                .get("password")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CommandError::from(format!("ldap static-cred/{role} missing `password`")))?
                .to_string();
            Ok(ResolvedSshCredential {
                credential: SshCredential::Password(Zeroizing::new(password)),
                effective_username: Some(username),
                on_close: None,
                engine_mint: None,
            })
        }
        "library_set" => {
            let set = cs.get("library_set").and_then(|v| v.as_str()).ok_or_else(|| {
                CommandError::from("ldap bind_mode = library_set requires credential_source.library_set".to_string())
            })?;
            let path = format!("{ldap_mount}library/{set}/check-out");
            let resp = make_request(state, Operation::Write, path, None).await?;
            let checkout = parse_ldap_library_checkout(set, resp.and_then(|r| r.data))?;
            Ok(ResolvedSshCredential {
                credential: SshCredential::Password(checkout.password),
                effective_username: Some(checkout.account.clone()),
                on_close: Some(crate::session::SessionCleanup {
                    kind: crate::session::SessionCleanupKind::LdapLibraryCheckIn {
                        ldap_mount: ldap_mount.trim_end_matches('/').to_string(),
                        library_set: set.to_string(),
                        account: checkout.account,
                        lease_id: checkout.lease_id,
                    },
                }),
                engine_mint: None,
            })
        }
        other => Err(CommandError::from(format!(
            "unknown ldap bind_mode `{other}` (expected operator / static_role / library_set)"
        ))),
    }
}

/// Mount-path prefix for an LDAP credential source. Always ends
/// with `/`. The profile field is operator-typed, so we trim
/// stray whitespace and ensure exactly one trailing slash.
fn ldap_mount_prefix(cs: &Value) -> Result<String, CommandError> {
    let raw = cs
        .get("ldap_mount")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .ok_or_else(|| CommandError::from("credential_source.ldap_mount is required"))?;
    if raw.is_empty() {
        return Err(CommandError::from("credential_source.ldap_mount must not be empty".to_string()));
    }
    let trimmed = raw.trim_end_matches('/');
    Ok(format!("{trimmed}/"))
}

// ── Recently-connected list (Phase 7) ──────────────────────────────

/// Cap on the persisted recently-connected list. Keeps the
/// resource record bounded — every operator who clicks Connect
/// appends one entry, so without a cap a long-lived production
/// host's metadata would grow without bound.
const RECENT_SESSIONS_CAP: usize = 10;

#[derive(Copy, Clone)]
pub(super) enum SessionProtocolTag {
    Ssh,
    Rdp,
    Web,
    Sftp,
    Smb,
}

impl SessionProtocolTag {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Rdp => "rdp",
            Self::Web => "web",
            Self::Sftp => "sftp",
            Self::Smb => "smb",
        }
    }
}

/// Append a recently-connected entry on the resource's metadata
/// record. Best-effort: a failed write logs at WARN and is
/// otherwise swallowed — losing a recently-connected entry is
/// far less bad than failing the actual session-open after the
/// transport is already up.
pub(super) async fn record_recent_session(
    state: &State<'_, AppState>,
    resource_name: &str,
    profile: &Value,
    protocol: SessionProtocolTag,
) -> Result<(), CommandError> {
    let mut meta = read_resource_meta(state, resource_name).await?;
    let mut recent: Vec<Value> = meta.get("recent_sessions").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let actor = caller_display(state).await;
    let user = caller_user(state).await;
    let entry = serde_json::json!({
        "ts": now_rfc3339(),
        "profile_id": profile.get("id").and_then(|v| v.as_str()).unwrap_or(""),
        "profile_name": profile.get("name").and_then(|v| v.as_str()).unwrap_or(""),
        "actor": actor,
        "user": user,
        "protocol": protocol.as_str(),
    });
    recent.insert(0, entry); // newest first
    if recent.len() > RECENT_SESSIONS_CAP {
        recent.truncate(RECENT_SESSIONS_CAP);
    }
    meta.insert("recent_sessions".into(), Value::Array(recent));
    record_connection(
        state,
        resource_name,
        profile.get("id").and_then(|v| v.as_str()).unwrap_or(""),
        protocol.as_str(),
    )
    .await;
    let path = format!("{RESOURCE_MOUNT}resources/{resource_name}");
    let _ = make_request(state, Operation::Write, path, Some(meta)).await.map_err(|e| {
        log::warn!("resource-connect: record_recent_session for `{resource_name}` failed: {e:?}");
        e
    });
    Ok(())
}

/// Record a connection in the resource's history (who + when, from the
/// caller's token). Best-effort like `record_recent_session`: the session is
/// already up, so a failed write is logged and not surfaced.
pub(crate) async fn record_connection(
    state: &State<'_, AppState>,
    resource_name: &str,
    profile_id: &str,
    protocol: &str,
) {
    let body = serde_json::json!({ "profile_id": profile_id, "protocol": protocol });
    let path = format!("{RESOURCE_MOUNT}resources/{resource_name}/connections");
    if let Err(e) = make_request(state, Operation::Write, path, body.as_object().cloned()).await {
        log::warn!("resource-connect: connection log for `{resource_name}` failed: {e:?}");
    }
}

pub(crate) fn now_rfc3339() -> String {
    use std::time::SystemTime;
    let secs = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let tm = libc_time_breakdown(secs);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", tm.year, tm.mon, tm.mday, tm.hour, tm.minute, tm.second)
}

struct BrokenDownTime {
    year: i32,
    mon: u32,
    mday: u32,
    hour: u32,
    minute: u32,
    second: u32,
}

/// Tiny gmtime breakdown so we don't pull `time` / `chrono` for
/// one timestamp formatter. Good enough for the year range we
/// care about (1970..2099). Mirrors the same approach the
/// resource module uses in its history-log path.
fn libc_time_breakdown(unix: i64) -> BrokenDownTime {
    let mut secs = unix.max(0) as u64;
    let second = (secs % 60) as u32;
    secs /= 60;
    let minute = (secs % 60) as u32;
    secs /= 60;
    let hour = (secs % 24) as u32;
    let mut days = secs / 24;
    let mut year = 1970i32;
    loop {
        let dy = if is_leap(year) { 366 } else { 365 };
        if days < dy {
            break;
        }
        days -= dy;
        year += 1;
    }
    let months = [31u64, if is_leap(year) { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut mon = 1u32;
    for &dm in &months {
        if days < dm {
            break;
        }
        days -= dm;
        mon += 1;
    }
    BrokenDownTime { year, mon, mday: days as u32 + 1, hour, minute, second }
}

fn is_leap(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Human operator behind the caller's token: the entity's login name (or
/// role name for AppRole), i.e. what the GUI sidebar shows as the signed-in
/// principal. `actor` alone is the token display name, which for machine
/// auth (FerroGate) is the host's SPIFFE id. Empty when it cannot be resolved.
async fn caller_user(state: &State<'_, AppState>) -> String {
    match make_request(state, Operation::Read, "identity/entity/self".to_string(), None).await {
        Ok(Some(resp)) => {
            let data = resp.data.unwrap_or_default();
            ["username", "role_name"]
                .iter()
                .filter_map(|k| data.get(*k).and_then(|v| v.as_str()))
                .find(|s| !s.is_empty())
                .unwrap_or("")
                .to_string()
        }
        _ => String::new(),
    }
}

async fn caller_display(state: &State<'_, AppState>) -> String {
    match make_request(state, Operation::Read, "auth/token/lookup-self".to_string(), None).await {
        Ok(Some(resp)) => {
            let data = resp.data.unwrap_or_default();
            data.get("display_name")
                .and_then(|v| v.as_str())
                .or_else(|| data.get("entity_id").and_then(|v| v.as_str()))
                .or_else(|| data.get("id").and_then(|v| v.as_str()))
                .unwrap_or("unknown")
                .to_string()
        }
        _ => "unknown".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed_user_cert(principals: &[&str]) -> String {
        use russh::keys::ssh_key::{certificate, Algorithm, PrivateKey};
        let ca = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let subject = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let mut builder =
            certificate::Builder::new_with_random_nonce(&mut rand::rng(), subject.public_key(), 0, u64::MAX >> 1)
                .unwrap();
        builder.cert_type(certificate::CertType::User).unwrap();
        builder.key_id("test").unwrap();
        if principals.is_empty() {
            builder.all_principals_valid().unwrap();
        }
        for p in principals {
            builder.valid_principal(*p).unwrap();
        }
        builder.sign(&ca).unwrap().to_openssh().unwrap()
    }

    #[test]
    fn single_cert_principal_returns_the_one_principal() {
        let cert = signed_user_cert(&["root"]);
        assert_eq!(single_cert_principal(&cert).unwrap().as_deref(), Some("root"));
    }

    #[test]
    fn single_cert_principal_refuses_to_guess_between_several() {
        let cert = signed_user_cert(&["root", "admin"]);
        assert_eq!(single_cert_principal(&cert).unwrap(), None);
    }

    #[test]
    fn single_cert_principal_returns_none_for_no_principals() {
        let cert = signed_user_cert(&[]);
        assert_eq!(single_cert_principal(&cert).unwrap(), None);
    }

    #[test]
    fn single_cert_principal_rejects_malformed_cert() {
        assert!(single_cert_principal("ssh-ed25519-cert-v01@openssh.com AAAA garbage").is_err());
    }

    fn login_class(class: &str, lock_violation: Option<&str>) -> EffectiveLoginClassView {
        EffectiveLoginClassView {
            login_class: class.to_string(),
            login_class_source: "type".to_string(),
            login_class_chain: Vec::new(),
            lock_violation: lock_violation.map(str::to_string),
        }
    }

    /// A provider account is a static credential: a brokered resource refuses
    /// it for SSH (the decision `session_open_ssh` now takes before either
    /// route), while the engine-minted sources pass.
    #[test]
    fn a_brokered_resource_refuses_a_provider_source() {
        let brokered = login_class("brokered", None);
        let e = login_class_refusal("db01", &brokered, "provider").expect("refused");
        assert!(e.message.starts_with("brokered_requires_ssh_engine:"), "{}", e.message);
        assert!(e.message.contains("not `provider`"), "{}", e.message);
        for kind in ["ssh-engine", "default-account"] {
            assert!(login_class_refusal("db01", &brokered, kind).is_none(), "{kind}");
        }
        for kind in ["secret", "ldap", "pki", "fido2", ""] {
            assert!(login_class_refusal("db01", &brokered, kind).is_some(), "{kind}");
        }
        // A shared-credential resource takes every source.
        assert!(login_class_refusal("db01", &login_class("shared-credential", None), "provider").is_none());
        // A lock violation refuses whatever the source.
        let locked = login_class("brokered", Some("tier conflict"));
        assert!(login_class_refusal("db01", &locked, "ssh-engine").unwrap().message.starts_with("login_class_locked:"));
    }

    #[test]
    fn permission_denied_matches_remote_and_embedded_shapes() {
        // Remote backend (RemoteBackend → HTTP).
        assert!(is_permission_denied(&CommandError::from("HTTP 403: Permission denied")));
        // Embedded backend (RvError::ErrPermissionDenied display).
        assert!(is_permission_denied(&CommandError::from("permission denied")));
        // Case-insensitive.
        assert!(is_permission_denied(&CommandError::from("Permission Denied")));
    }

    #[test]
    fn permission_denied_ignores_unrelated_errors() {
        assert!(!is_permission_denied(&CommandError::from("HTTP 500: internal error")));
        assert!(!is_permission_denied(&CommandError::from("node `h` is unavailable: reset")));
        assert!(!is_permission_denied(&CommandError::from("404 not found")));
    }

    #[test]
    fn effective_policy_default_reads_as_direct() {
        // The fall-through value returned when the caller can't read the
        // rustion policy surface must route as a plain direct dial: empty
        // transport (→ `prefer_rustion` is false at every resolver), no
        // bastions, and no spurious lock violation.
        let v = EffectivePolicyView::default();
        assert!(v.transport.is_empty());
        assert!(v.bastions.is_empty());
        assert!(v.recording.is_empty());
        assert!(v.lock_violation.is_none());
    }

    /// The fields `bv-engine-ldap`'s `handle_check_out` returns.
    fn ldap_checkout_response() -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("service_account_name".into(), Value::String("svc-app1".into()));
        m.insert("password".into(), Value::String("s3cret".into()));
        m.insert("lease_id".into(), Value::String("ldap-library-1234".into()));
        m
    }

    #[test]
    fn ldap_checkout_reads_service_account_name() {
        let c = parse_ldap_library_checkout("pool", Some(ldap_checkout_response())).unwrap();
        assert_eq!(c.account, "svc-app1");
        assert_eq!(c.password.as_str(), "s3cret");
        assert_eq!(c.lease_id, "ldap-library-1234");
    }

    #[test]
    fn ldap_checkout_does_not_fall_back_to_username() {
        // The old host read `username`, which the engine never returns.
        // A response carrying only that must fail, not open a session.
        let mut m = ldap_checkout_response();
        let account = m.remove("service_account_name").unwrap();
        m.insert("username".into(), account);
        let err = parse_ldap_library_checkout("pool", Some(m)).err().unwrap();
        assert_eq!(err.message, "ldap library/pool/check-out missing `service_account_name`");
    }

    #[test]
    fn ldap_checkout_missing_fields_are_named() {
        for key in ["service_account_name", "password", "lease_id"] {
            let mut m = ldap_checkout_response();
            m.remove(key);
            let err = parse_ldap_library_checkout("pool", Some(m)).err().unwrap();
            assert_eq!(err.message, format!("ldap library/pool/check-out missing `{key}`"));

            // Empty and non-string values are as unusable as absent ones.
            let mut m = ldap_checkout_response();
            m.insert(key.into(), Value::String(String::new()));
            assert!(parse_ldap_library_checkout("pool", Some(m)).is_err(), "empty `{key}`");
            let mut m = ldap_checkout_response();
            m.insert(key.into(), Value::Null);
            assert!(parse_ldap_library_checkout("pool", Some(m)).is_err(), "null `{key}`");
        }
    }

    #[test]
    fn ldap_checkout_without_response_data_fails() {
        let err = parse_ldap_library_checkout("pool", None).err().unwrap();
        assert!(err.message.starts_with("ldap library/pool/check-out missing"));
    }

    #[test]
    fn ldap_check_in_body_names_the_account() {
        let body = ldap_library_check_in_body("svc-app1");
        assert_eq!(body.len(), 1, "only `account`: the engine ignores `lease_id`");
        assert_eq!(body.get("account"), Some(&Value::String("svc-app1".into())));
    }
}

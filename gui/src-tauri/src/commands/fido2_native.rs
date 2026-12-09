//! Native FIDO2/CTAP2 support for Tauri.
//!
//! Bypasses the browser `navigator.credentials` API — unavailable inside the
//! Tauri webview — and runs the ceremony against the operator's security key
//! directly, then submits the result to the vault backend in the same JSON
//! format that webauthn-rs expects.
//!
//! The transport is platform-dependent, and deliberately so:
//!
//! - **Windows** calls the OS WebAuthn platform API (`webauthn.dll`) via
//!   [`super::fido2_windows`]. Since Windows 10 1903 the OS claims FIDO USB
//!   HID interfaces exclusively: a process that talks raw HID can still
//!   *find* a security key but is refused a handle to it, which the
//!   `authenticator` crate reports internally as "not a security key" and
//!   never surfaces. See that module's docs — the failure is not retryable.
//! - **Everywhere else** talks CTAP2 over raw USB HID via the Mozilla
//!   `authenticator` crate.
//!
//! Everything either side of the ceremony — challenge parsing, the
//! `clientDataJSON` the relying party hashes, and the credential JSON sent
//! back to the vault — is shared, so the two transports cannot drift in any
//! way the RP would notice.

#[cfg(not(windows))]
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::time::Duration;

#[cfg(not(windows))]
use authenticator::authenticatorservice::AuthenticatorService;
#[cfg(not(windows))]
use authenticator::authenticatorservice::{RegisterArgs, SignArgs};
#[cfg(not(windows))]
use authenticator::ctap2::server::{
    AuthenticationExtensionsClientInputs, PublicKeyCredentialDescriptor, PublicKeyCredentialParameters,
    PublicKeyCredentialUserEntity, RelyingParty, ResidentKeyRequirement, Transport, UserVerificationRequirement,
};
#[cfg(not(windows))]
use authenticator::statecallback::StateCallback;
use authenticator::{Pin, StatusPinUv, StatusUpdate};
use base64urlsafedata::Base64UrlSafeData;
use serde::Serialize;
use serde_json::{Map, Value};
#[cfg(not(windows))]
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter, State};

use bv_client::Operation;

use crate::commands::fido2::Fido2LoginResponse;
use crate::commands::make_request;
use crate::error::{CmdResult, CommandError};
use crate::state::AppState;

// ── Helpers ──────────────────────────────────────────────────────────

/// The `clientDataJSON` structure as defined by the WebAuthn spec.
/// webauthn-rs validates the SHA-256 hash of these raw bytes.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CollectedClientData {
    #[serde(rename = "type")]
    type_: String,
    challenge: String,
    origin: String,
    cross_origin: bool,
}

fn build_client_data_json(ceremony: &str, challenge_b64url: &str, origin: &str) -> Vec<u8> {
    let cd = CollectedClientData {
        type_: ceremony.to_string(),
        challenge: challenge_b64url.to_string(),
        origin: origin.to_string(),
        cross_origin: false,
    };
    serde_json::to_vec(&cd).expect("CollectedClientData serialization cannot fail")
}

fn base64url_encode(data: &[u8]) -> String {
    use base64urlsafedata::Base64UrlSafeData;
    // Base64UrlSafeData serializes with serde, but we just need the string
    let b = Base64UrlSafeData::from(data.to_vec());
    // Use the Display impl which gives base64url without padding
    let json = serde_json::to_string(&b).unwrap();
    // serde serializes it as a quoted string, strip the quotes
    json.trim_matches('"').to_string()
}

fn base64url_decode(s: &str) -> Result<Vec<u8>, CommandError> {
    // Handle both padded and unpadded base64url
    let b: Base64UrlSafeData = serde_json::from_value(Value::String(s.to_string()))
        .map_err(|e| CommandError::from(format!("base64url decode error: {e}")))?;
    Ok(b.into())
}

/// `True` when an error from `make_request` looks like the userpass
/// FIDO2 endpoints' "no config / no credential / no entry" 404 path.
/// `LoginPage.handleContinue` substring-matches "not configured" /
/// "credential not found" / "no credentials" to decide whether to
/// fall through to the password screen — translating bare HTTP 404s
/// into one of those shapes lets the GUI recover transparently
/// without surfacing a "HTTP 404 (no body)" toast in the operator's
/// face.
fn is_not_configured_err(e: &CommandError) -> bool {
    let s = e.message.as_str();
    s.contains("HTTP 404") || s.contains("404 (no body)")
}

/// Parse `(rp_id, rp_origin)` from a remote profile address like
/// `https://vault.example.com:8200`. Returns `None` if the address is
/// malformed or missing a scheme/host.
fn parse_rp_from_address(address: &str) -> Option<(String, String)> {
    let (scheme, rest) = address.split_once("://")?;
    if scheme.is_empty() || rest.is_empty() {
        return None;
    }
    // Strip path/query/fragment so the origin stays a bare scheme://host[:port].
    let host_with_port = rest.split(['/', '?', '#']).next().unwrap_or(rest).trim_end_matches('/');
    if host_with_port.is_empty() {
        return None;
    }
    // rp_id is the host without the port. Handle IPv6 literals in brackets.
    let host = if let Some(stripped) = host_with_port.strip_prefix('[') {
        let end = stripped.find(']')?;
        &stripped[..end]
    } else {
        host_with_port.split(':').next().unwrap_or(host_with_port)
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), format!("{scheme}://{host_with_port}")))
}

/// Derive sensible FIDO2 RP defaults for the current connection.
///
/// - Embedded vault: `rp_id=localhost`, `rp_origin=https://localhost`.
/// - Remote vault: `rp_id` is the server hostname, `rp_origin` is
///   `scheme://host[:port]` parsed from the remote profile's address.
///   This matches the derivation `SettingsPage.tsx::deriveDefaults`
///   uses, so the two backfill paths stay consistent.
async fn derive_fido2_defaults(state: &State<'_, AppState>) -> (String, String, String) {
    let is_remote = matches!(*state.mode.lock().await, crate::state::VaultMode::Remote);
    if is_remote {
        if let Some(profile) = state.remote_profile.lock().await.clone() {
            if let Some((rp_id, rp_origin)) = parse_rp_from_address(&profile.address) {
                return (rp_id, rp_origin, "BastionVault".to_string());
            }
        }
    }
    ("localhost".to_string(), "https://localhost".to_string(), "BastionVault".to_string())
}

/// Write FIDO2 defaults to the userpass mount. Used to backfill vaults
/// initialized before `enable_default_auth_methods` started
/// auto-configuring FIDO2, and remote deployments where no admin has
/// configured FIDO2 yet.
async fn write_default_fido2_config(state: &State<'_, AppState>) -> Result<(), CommandError> {
    let (rp_id, rp_origin, rp_name) = derive_fido2_defaults(state).await;
    let mut body = Map::new();
    body.insert("rp_id".to_string(), Value::String(rp_id));
    body.insert("rp_origin".to_string(), Value::String(rp_origin));
    body.insert("rp_name".to_string(), Value::String(rp_name));
    make_request(state, Operation::Write, "auth/userpass/fido2/config".to_string(), Some(body)).await.map(|_| ())
}

/// Read the FIDO2 relying party config from the vault.
///
/// If the config is missing (vault was initialized before FIDO2
/// auto-config existed), transparently backfill the embedded-mode
/// defaults and retry the read. The backfill needs an admin-equivalent
/// token; if the caller lacks permission, the original "not configured"
/// error is surfaced so login flows can fall through to password entry.
async fn read_fido2_config(state: &State<'_, AppState>) -> Result<(String, String, String), CommandError> {
    // The server returns 404 (with an empty body) when no FIDO2 config
    // entry has ever been written for this userpass mount. Treat that
    // as "not configured" so `LoginPage.handleContinue` recognises the
    // marker substring and falls through to password entry rather than
    // surfacing a confusing "HTTP 404 (no body)" toast.
    let resp = match make_request(state, Operation::Read, "auth/userpass/fido2/config".to_string(), None).await {
        Ok(r) => r,
        Err(e) if is_not_configured_err(&e) => None,
        Err(e) => return Err(e),
    };

    let data = match resp.and_then(|r| r.data) {
        Some(d) => d,
        None => {
            // Backfill mode-appropriate defaults (localhost for embedded,
            // derived from the remote profile's URL for remote). Silently
            // swallow write errors (e.g. permission denied on a non-admin
            // token) so the caller still sees the "not configured" marker
            // and login flows fall through to password entry.
            if write_default_fido2_config(state).await.is_err() {
                return Err("FIDO2 not configured".into());
            }
            make_request(state, Operation::Read, "auth/userpass/fido2/config".to_string(), None)
                .await?
                .and_then(|r| r.data)
                .ok_or("FIDO2 not configured")?
        }
    };

    let rp_id = data.get("rp_id").and_then(|v| v.as_str()).unwrap_or("localhost").to_string();
    let rp_origin = data.get("rp_origin").and_then(|v| v.as_str()).unwrap_or("https://localhost").to_string();
    let rp_name = data.get("rp_name").and_then(|v| v.as_str()).unwrap_or("BastionVault").to_string();
    Ok((rp_id, rp_origin, rp_name))
}

#[cfg(not(windows))]
fn parse_cose_alg(alg: i64) -> authenticator::crypto::COSEAlgorithm {
    match alg {
        -7 => authenticator::crypto::COSEAlgorithm::ES256,
        -257 => authenticator::crypto::COSEAlgorithm::RS256,
        -37 => authenticator::crypto::COSEAlgorithm::PS256,
        -8 => authenticator::crypto::COSEAlgorithm::EDDSA,
        // Default to ES256 for unknown algorithms
        _ => authenticator::crypto::COSEAlgorithm::ES256,
    }
}

#[cfg(not(windows))]
fn parse_uv_requirement(s: &str) -> UserVerificationRequirement {
    match s {
        "required" => UserVerificationRequirement::Required,
        "discouraged" => UserVerificationRequirement::Discouraged,
        _ => UserVerificationRequirement::Preferred,
    }
}

#[cfg(not(windows))]
fn parse_resident_key_requirement(s: &str) -> ResidentKeyRequirement {
    match s {
        "required" => ResidentKeyRequirement::Required,
        "preferred" => ResidentKeyRequirement::Preferred,
        _ => ResidentKeyRequirement::Discouraged,
    }
}

// ── Platform-neutral ceremony contract ───────────────────────────────

/// Everything one registration ceremony needs, parsed out of the server's
/// `CreationChallengeResponse` and independent of how the authenticator is
/// reached. Plain owned data so it can cross onto a blocking thread.
pub(crate) struct RegisterCeremonyArgs {
    pub(crate) rp_id: String,
    pub(crate) rp_name: String,
    /// Only the raw-HID path passes this to the authenticator; the Windows
    /// API takes the origin implicitly through `client_data_json`.
    #[cfg_attr(windows, allow(dead_code))]
    pub(crate) rp_origin: String,
    pub(crate) user_id: Vec<u8>,
    pub(crate) user_name: String,
    pub(crate) user_display_name: String,
    pub(crate) cose_algorithms: Vec<i64>,
    pub(crate) exclude_credential_ids: Vec<Vec<u8>>,
    pub(crate) user_verification: String,
    pub(crate) resident_key: String,
    /// WebAuthn `attestation` conveyance preference. Only the Windows path
    /// forwards it; the raw-HID path never requests attestation.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) attestation: String,
    /// The exact bytes the relying party will hash. Never rebuilt per
    /// platform — a divergence here is an authentication failure.
    pub(crate) client_data_json: Vec<u8>,
    pub(crate) timeout_ms: u64,
}

pub(crate) struct RegisterCeremonyOutput {
    pub(crate) credential_id: Vec<u8>,
    /// CBOR `attestationObject`, ready for `response.attestationObject`.
    pub(crate) attestation_object: Vec<u8>,
}

/// Assertion counterpart of [`RegisterCeremonyArgs`].
pub(crate) struct AssertCeremonyArgs {
    pub(crate) rp_id: String,
    #[cfg_attr(windows, allow(dead_code))]
    pub(crate) rp_origin: String,
    pub(crate) allow_credential_ids: Vec<Vec<u8>>,
    pub(crate) user_verification: String,
    pub(crate) client_data_json: Vec<u8>,
    pub(crate) timeout_ms: u64,
}

pub(crate) struct AssertCeremonyOutput {
    pub(crate) credential_id: Vec<u8>,
    pub(crate) authenticator_data: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    pub(crate) user_handle: Option<Vec<u8>>,
}

/// The window the OS security dialog is parented to.
///
/// Returned as a raw `isize` rather than an `HWND` because the ceremony runs
/// on a blocking thread and `HWND` is not `Send`.
#[cfg(windows)]
fn os_dialog_parent(app_handle: &AppHandle) -> Result<isize, CommandError> {
    use tauri::Manager;
    let window = app_handle
        .get_webview_window("main")
        .or_else(|| app_handle.webview_windows().into_values().next())
        .ok_or("No application window to parent the Windows security prompt to")?;
    let hwnd = window.hwnd().map_err(|e| CommandError::from(format!("Window handle unavailable: {e}")))?;
    Ok(hwnd.0 as isize)
}

// ── Registration ceremony, per platform ──────────────────────────────

/// Windows: hand the ceremony to the OS WebAuthn API, which owns the device
/// and renders its own insert/tap/PIN dialog. No `fido2-pin-request` is
/// emitted on this path — Windows collects the PIN itself.
#[cfg(windows)]
async fn run_register_ceremony(
    _state: &State<'_, AppState>,
    app_handle: &AppHandle,
    args: RegisterCeremonyArgs,
) -> CmdResult<RegisterCeremonyOutput> {
    let hwnd = os_dialog_parent(app_handle)?;
    let _ = app_handle.emit("fido2-status", "os-prompt");
    tokio::task::spawn_blocking(move || super::fido2_windows::make_credential(hwnd, &args))
        .await
        .map_err(|e| CommandError::from(format!("Task join error: {e}")))?
}

/// Everywhere else: CTAP2 over raw USB HID.
#[cfg(not(windows))]
async fn run_register_ceremony(
    state: &State<'_, AppState>,
    app_handle: &AppHandle,
    args: RegisterCeremonyArgs,
) -> CmdResult<RegisterCeremonyOutput> {
    let client_data_hash: [u8; 32] = Sha256::digest(&args.client_data_json).into();

    let pub_cred_params: Vec<PublicKeyCredentialParameters> =
        args.cose_algorithms.iter().map(|alg| PublicKeyCredentialParameters { alg: parse_cose_alg(*alg) }).collect();

    let exclude_list: Vec<PublicKeyCredentialDescriptor> = args
        .exclude_credential_ids
        .iter()
        .map(|id| PublicKeyCredentialDescriptor { id: id.clone(), transports: vec![Transport::USB] })
        .collect();

    let register_args = RegisterArgs {
        client_data_hash,
        relying_party: RelyingParty { id: args.rp_id.clone(), name: Some(args.rp_name.clone()) },
        origin: args.rp_origin.clone(),
        user: PublicKeyCredentialUserEntity {
            id: args.user_id.clone(),
            name: Some(args.user_name.clone()),
            display_name: Some(args.user_display_name.clone()),
        },
        pub_cred_params,
        exclude_list,
        user_verification_req: parse_uv_requirement(&args.user_verification),
        resident_key_req: parse_resident_key_requirement(&args.resident_key),
        extensions: AuthenticationExtensionsClientInputs::default(),
        pin: None,
        use_ctap1_fallback: false,
    };

    let timeout_ms = args.timeout_ms;

    // Set up the PIN communication channel
    let (pin_tx, pin_rx) = channel::<String>();
    {
        let mut guard = state.pin_sender.lock().unwrap();
        *guard = Some(pin_tx);
    }

    let handle = app_handle.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut service = AuthenticatorService::new()
            .map_err(|e| CommandError::from(format!("Failed to init authenticator: {e:?}")))?;
        service.add_detected_transports();

        let (status_tx, status_rx) = channel::<StatusUpdate>();
        let (result_tx, result_rx) = channel();

        // Status update thread with full PIN handling
        let handle_clone = handle.clone();
        std::thread::spawn(move || {
            handle_status_updates(status_rx, handle_clone, pin_rx);
        });

        let callback = StateCallback::new(Box::new(move |rv| {
            let _ = result_tx.send(rv);
        }));

        let _ = handle.emit("fido2-status", "insert-key");

        service.register(timeout_ms, register_args, status_tx, callback).map_err(CommandError::from)?;

        match result_rx.recv_timeout(Duration::from_millis(timeout_ms + 5000)) {
            Ok(Ok(register_result)) => Ok(register_result),
            Ok(Err(e)) => Err(CommandError::from(e)),
            Err(RecvTimeoutError::Timeout) => Err(CommandError::from("Registration timed out")),
            Err(e) => Err(CommandError::from(format!("Registration channel error: {e}"))),
        }
    })
    .await
    .map_err(|e| CommandError::from(format!("Task join error: {e}")))??;

    // Clean up PIN channel
    let _ = state.pin_sender.lock().unwrap().take();

    let mut attestation_object = Vec::new();
    ciborium::into_writer(&result.att_obj, &mut attestation_object)
        .map_err(|e| CommandError::from(format!("CBOR serialize error: {e}")))?;

    let credential_id =
        result.att_obj.auth_data.credential_data.as_ref().map(|cd| cd.credential_id.clone()).unwrap_or_default();

    Ok(RegisterCeremonyOutput { credential_id, attestation_object })
}

// ── Assertion ceremony, per platform ─────────────────────────────────

/// Windows: see [`run_register_ceremony`].
#[cfg(windows)]
async fn run_assert_ceremony(
    _state: &State<'_, AppState>,
    app_handle: &AppHandle,
    args: AssertCeremonyArgs,
) -> CmdResult<AssertCeremonyOutput> {
    let hwnd = os_dialog_parent(app_handle)?;
    let _ = app_handle.emit("fido2-status", "os-prompt");
    tokio::task::spawn_blocking(move || super::fido2_windows::get_assertion(hwnd, &args))
        .await
        .map_err(|e| CommandError::from(format!("Task join error: {e}")))?
}

/// Everywhere else: CTAP2 over raw USB HID.
#[cfg(not(windows))]
async fn run_assert_ceremony(
    state: &State<'_, AppState>,
    app_handle: &AppHandle,
    args: AssertCeremonyArgs,
) -> CmdResult<AssertCeremonyOutput> {
    let client_data_hash: [u8; 32] = Sha256::digest(&args.client_data_json).into();

    let allow_list: Vec<PublicKeyCredentialDescriptor> = args
        .allow_credential_ids
        .iter()
        .map(|id| PublicKeyCredentialDescriptor { id: id.clone(), transports: vec![Transport::USB] })
        .collect();

    let sign_args = SignArgs {
        client_data_hash,
        origin: args.rp_origin.clone(),
        relying_party_id: args.rp_id.clone(),
        allow_list,
        user_verification_req: parse_uv_requirement(&args.user_verification),
        user_presence_req: true,
        extensions: AuthenticationExtensionsClientInputs::default(),
        pin: None,
        use_ctap1_fallback: false,
    };

    let timeout_ms = args.timeout_ms;

    // Set up PIN communication channel
    let (pin_tx, pin_rx) = channel::<String>();
    {
        let mut guard = state.pin_sender.lock().unwrap();
        *guard = Some(pin_tx);
    }

    let handle = app_handle.clone();
    let sign_result = tokio::task::spawn_blocking(move || {
        let mut service = AuthenticatorService::new()
            .map_err(|e| CommandError::from(format!("Failed to init authenticator: {e:?}")))?;
        service.add_detected_transports();

        let (status_tx, status_rx) = channel::<StatusUpdate>();
        let (result_tx, result_rx) = channel();

        // Status update thread with full PIN handling
        let handle_clone = handle.clone();
        std::thread::spawn(move || {
            handle_status_updates(status_rx, handle_clone, pin_rx);
        });

        let callback = StateCallback::new(Box::new(move |rv| {
            let _ = result_tx.send(rv);
        }));

        let _ = handle.emit("fido2-status", "insert-key");

        service.sign(timeout_ms, sign_args, status_tx, callback).map_err(CommandError::from)?;

        match result_rx.recv_timeout(Duration::from_millis(timeout_ms + 5000)) {
            Ok(Ok(result)) => Ok(result),
            Ok(Err(e)) => Err(CommandError::from(e)),
            Err(RecvTimeoutError::Timeout) => Err(CommandError::from("Authentication timed out")),
            Err(e) => Err(CommandError::from(format!("Authentication channel error: {e}"))),
        }
    })
    .await
    .map_err(|e| CommandError::from(format!("Task join error: {e}")))??;

    // Clean up PIN channel
    let _ = state.pin_sender.lock().unwrap().take();

    let assertion = &sign_result.assertion;
    Ok(AssertCeremonyOutput {
        credential_id: assertion.credentials.as_ref().map(|c| c.id.clone()).unwrap_or_default(),
        authenticator_data: assertion.auth_data.to_vec(),
        signature: assertion.signature.clone(),
        user_handle: assertion.user.as_ref().map(|u| u.id.clone()),
    })
}

/// Collect a PIN from the frontend by emitting a request event, then waiting
/// for the `fido2_submit_pin` Tauri command to relay the user's input.
///
/// Returns `Some(pin_string)` or `None` if the user cancelled / timed out.
fn request_pin_from_frontend(
    handle: &AppHandle,
    pin_rx: &std::sync::mpsc::Receiver<String>,
    event_payload: &str,
) -> Option<String> {
    let _ = handle.emit("fido2-pin-request", event_payload);
    // Wait up to 2 minutes for the user to enter their PIN
    match pin_rx.recv_timeout(Duration::from_secs(120)) {
        Ok(pin) if pin.is_empty() => None, // user cancelled
        Ok(pin) => Some(pin),
        Err(_) => None,
    }
}

/// Handle all `StatusUpdate` variants, including interactive PIN collection.
/// `pin_rx` is the receiving end of a channel whose sender is held in `AppState.pin_sender`.
pub(crate) fn handle_status_updates(
    status_rx: std::sync::mpsc::Receiver<StatusUpdate>,
    handle: AppHandle,
    pin_rx: std::sync::mpsc::Receiver<String>,
) {
    while let Ok(status) = status_rx.recv() {
        match status {
            StatusUpdate::PresenceRequired => {
                let _ = handle.emit("fido2-status", "tap-key");
            }
            StatusUpdate::SelectDeviceNotice => {
                let _ = handle.emit("fido2-status", "select-device");
            }
            StatusUpdate::PinUvError(StatusPinUv::PinRequired(sender)) => {
                let _ = handle.emit("fido2-status", "pin-required");
                if let Some(pin) = request_pin_from_frontend(&handle, &pin_rx, "pin-required") {
                    let _ = sender.send(Pin::new(&pin));
                } else {
                    // User cancelled — drop the sender which will abort the ceremony
                    drop(sender);
                }
            }
            StatusUpdate::PinUvError(StatusPinUv::InvalidPin(sender, attempts)) => {
                let msg = attempts.map(|a| format!("invalid-pin:{a}")).unwrap_or_else(|| "invalid-pin".to_string());
                let _ = handle.emit("fido2-status", &msg);
                if let Some(pin) = request_pin_from_frontend(&handle, &pin_rx, &msg) {
                    let _ = sender.send(Pin::new(&pin));
                } else {
                    drop(sender);
                }
            }
            StatusUpdate::PinUvError(StatusPinUv::PinAuthBlocked) => {
                let _ = handle.emit("fido2-status", "pin-auth-blocked");
            }
            StatusUpdate::PinUvError(StatusPinUv::PinBlocked) => {
                let _ = handle.emit("fido2-status", "pin-blocked");
            }
            StatusUpdate::PinUvError(StatusPinUv::InvalidUv(attempts)) => {
                let msg = attempts.map(|a| format!("invalid-uv:{a}")).unwrap_or_else(|| "invalid-uv".to_string());
                let _ = handle.emit("fido2-status", &msg);
            }
            StatusUpdate::PinUvError(StatusPinUv::UvBlocked) => {
                let _ = handle.emit("fido2-status", "uv-blocked");
            }
            StatusUpdate::PinUvError(StatusPinUv::PinNotSet) => {
                let _ = handle.emit("fido2-status", "pin-not-set");
            }
            StatusUpdate::PinUvError(e) => {
                let _ = handle.emit("fido2-status", format!("pin-error: {e:?}"));
            }
            _ => {}
        }
    }
}

// ── PIN submission command ───────────────────────────────────────────

#[tauri::command]
pub async fn fido2_submit_pin(pin: String, state: State<'_, AppState>) -> CmdResult<()> {
    // Clone — do NOT take — the sender. The authenticator crate may
    // raise multiple PIN prompts in a single ceremony (e.g. InvalidPin
    // after a wrong attempt), and each prompt goes through this command.
    // `.take()` would null out the sender after the first submission so
    // the second user-entered PIN would be silently dropped, causing
    // `request_pin_from_frontend` to time out and cancel the ceremony.
    // The ceremony cleanup at the end of register/sign clears the slot.
    let sender = state.pin_sender.lock().unwrap().clone();
    if let Some(tx) = sender {
        tx.send(pin).map_err(|_| CommandError::from("PIN channel closed"))?;
    }
    Ok(())
}

// ── Registration ─────────────────────────────────────────────────────

#[tauri::command]
pub async fn fido2_native_register(
    username: String,
    state: State<'_, AppState>,
    app_handle: AppHandle,
) -> CmdResult<()> {
    // 1. Read FIDO2 config
    let (rp_id, rp_origin, rp_name) = read_fido2_config(&state).await?;

    // 2. Call register/begin to get challenge
    let mut body = Map::new();
    body.insert("username".to_string(), Value::String(username.clone()));

    let resp =
        make_request(&state, Operation::Write, "auth/userpass/fido2/register/begin".to_string(), Some(body)).await?;

    let data = resp.and_then(|r| r.data).ok_or("No challenge data returned")?;

    // 3-7. Run the registration ceremony against the authenticator.
    let credential_json =
        register_webauthn(&state, &app_handle, &Value::Object(data), &username, rp_id, rp_name, rp_origin).await?;

    // 8. Send to register/complete
    let mut body = Map::new();
    body.insert("username".to_string(), Value::String(username));
    body.insert("credential".to_string(), Value::String(credential_json));

    make_request(&state, Operation::Write, "auth/userpass/fido2/register/complete".to_string(), Some(body)).await?;

    let _ = app_handle.emit("fido2-status", "complete");
    Ok(())
}

/// Run one WebAuthn registration ceremony for the relying party
/// `(rp_id, rp_name, rp_origin)` and return the `PublicKeyCredential` JSON
/// the vault's relying party expects. `challenge` is the server's
/// `RegistrationChallengeResponse`, whole or its inner `publicKey`.
///
/// Shared by the userpass enrollment and the SSO second-factor enrollment
/// (T590), so the two build `clientDataJSON` identically.
pub(crate) async fn register_webauthn(
    state: &State<'_, AppState>,
    app_handle: &AppHandle,
    challenge: &Value,
    username: &str,
    rp_id: String,
    rp_name: String,
    rp_origin: String,
) -> CmdResult<String> {
    // 3. Parse the CreationChallengeResponse
    let public_key = challenge.get("publicKey").unwrap_or(challenge);

    let challenge_b64 = public_key.get("challenge").and_then(|v| v.as_str()).ok_or("Missing challenge in response")?;
    let _challenge_bytes = base64url_decode(challenge_b64)?;

    // Parse user
    let user_obj = public_key.get("user").ok_or("Missing user in response")?;
    let user_id_b64 = user_obj.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let user_id = base64url_decode(user_id_b64)?;
    let user_name = user_obj.get("name").and_then(|v| v.as_str()).unwrap_or(username);
    let user_display = user_obj.get("displayName").and_then(|v| v.as_str()).unwrap_or(user_name);

    // Parse pubKeyCredParams
    let cose_algorithms: Vec<i64> = public_key
        .get("pubKeyCredParams")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|p| p.get("alg").and_then(|a| a.as_i64())).collect())
        .filter(|algs: &Vec<i64>| !algs.is_empty())
        .unwrap_or_else(|| vec![-7]); // ES256

    // Parse excludeCredentials
    let exclude_credential_ids: Vec<Vec<u8>> = public_key
        .get("excludeCredentials")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|c| {
                    let id = c.get("id").and_then(|v| v.as_str())?;
                    base64url_decode(id).ok()
                })
                .collect()
        })
        .unwrap_or_default();

    // Parse authenticatorSelection
    let auth_sel = public_key.get("authenticatorSelection");
    let uv_req = auth_sel.and_then(|s| s.get("userVerification")).and_then(|v| v.as_str()).unwrap_or("preferred");
    let rk_req = auth_sel.and_then(|s| s.get("residentKey")).and_then(|v| v.as_str()).unwrap_or("discouraged");
    let attestation = public_key.get("attestation").and_then(|v| v.as_str()).unwrap_or("none");

    // 4. Build clientDataJSON — the RP hashes these exact bytes.
    let client_data_json = build_client_data_json("webauthn.create", challenge_b64, &rp_origin);

    let timeout_ms = public_key.get("timeout").and_then(|v| v.as_u64()).unwrap_or(60000);

    // 5-6. Run the registration ceremony against the authenticator.
    let ceremony = run_register_ceremony(
        state,
        app_handle,
        RegisterCeremonyArgs {
            rp_id,
            rp_name,
            rp_origin,
            user_id,
            user_name: user_name.to_string(),
            user_display_name: user_display.to_string(),
            cose_algorithms,
            exclude_credential_ids,
            user_verification: uv_req.to_string(),
            resident_key: rk_req.to_string(),
            attestation: attestation.to_string(),
            client_data_json: client_data_json.clone(),
            timeout_ms,
        },
    )
    .await?;

    let _ = app_handle.emit("fido2-status", "processing");

    // 7. Construct RegisterPublicKeyCredential for webauthn-rs
    let cred_id_b64 = base64url_encode(&ceremony.credential_id);

    let credential_json = serde_json::json!({
        "id": cred_id_b64,
        "rawId": cred_id_b64,
        "type": "public-key",
        "response": {
            "attestationObject": base64url_encode(&ceremony.attestation_object),
            "clientDataJSON": base64url_encode(&client_data_json),
        },
        "extensions": {}
    });
    Ok(credential_json.to_string())
}

// ── Authentication ───────────────────────────────────────────────────

/// Run one WebAuthn assertion ceremony against the operator's authenticator
/// and return the `PublicKeyCredential` JSON the vault's relying party
/// expects.
///
/// Shared by FIDO2 login and the connect-time MFA step-up: both need exactly
/// this ceremony, and duplicating it would let the two drift apart in how
/// they build `clientDataJSON` — which the RP hashes, so a divergence is an
/// authentication failure, not a cosmetic one.
///
/// `challenge` is the server's `RequestChallengeResponse`, either the whole
/// object or its inner `publicKey`.
pub(crate) async fn assert_webauthn(
    state: &State<'_, AppState>,
    app_handle: &AppHandle,
    challenge: &Value,
) -> CmdResult<String> {
    let (cfg_rp_id, rp_origin, _rp_name) = read_fido2_config(state).await?;
    assert_webauthn_for_rp(state, app_handle, challenge, &cfg_rp_id, rp_origin).await
}

/// [`assert_webauthn`] for an explicit relying party: `rp_origin` is hashed
/// into `clientDataJSON`, `rp_id` is used when the challenge names none. The
/// SSO second factor (T590) takes both from its own mount's challenge reply
/// rather than from the userpass FIDO2 config.
pub(crate) async fn assert_webauthn_for_rp(
    state: &State<'_, AppState>,
    app_handle: &AppHandle,
    challenge: &Value,
    cfg_rp_id: &str,
    rp_origin: String,
) -> CmdResult<String> {
    // WebAuthn wraps the request options in `publicKey`; some callers hand
    // us the inner object directly. Accept either.
    let public_key = challenge.get("publicKey").unwrap_or(challenge);

    let challenge_b64 = public_key.get("challenge").and_then(|v| v.as_str()).ok_or("Missing challenge in response")?;

    let rp_id = public_key.get("rpId").and_then(|v| v.as_str()).unwrap_or(cfg_rp_id);

    // Parse allowCredentials
    let allow_credential_ids: Vec<Vec<u8>> = public_key
        .get("allowCredentials")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|c| {
                    let id = c.get("id").and_then(|v| v.as_str())?;
                    base64url_decode(id).ok()
                })
                .collect()
        })
        .unwrap_or_default();

    let uv_req = public_key.get("userVerification").and_then(|v| v.as_str()).unwrap_or("preferred");

    // 4. Build clientDataJSON — the RP hashes these exact bytes.
    let client_data_json = build_client_data_json("webauthn.get", challenge_b64, &rp_origin);

    let timeout_ms = public_key.get("timeout").and_then(|v| v.as_u64()).unwrap_or(60000);

    // 5-6. Run the assertion ceremony against the authenticator.
    let ceremony = run_assert_ceremony(
        state,
        app_handle,
        AssertCeremonyArgs {
            rp_id: rp_id.to_string(),
            rp_origin,
            allow_credential_ids,
            user_verification: uv_req.to_string(),
            client_data_json: client_data_json.clone(),
            timeout_ms,
        },
    )
    .await?;

    let _ = app_handle.emit("fido2-status", "processing");

    // 7. Construct PublicKeyCredential for webauthn-rs
    let cred_id_b64 = base64url_encode(&ceremony.credential_id);

    let mut response_obj = serde_json::json!({
        "authenticatorData": base64url_encode(&ceremony.authenticator_data),
        "clientDataJSON": base64url_encode(&client_data_json),
        "signature": base64url_encode(&ceremony.signature),
    });

    if let Some(uh) = ceremony.user_handle {
        response_obj.as_object_mut().unwrap().insert("userHandle".to_string(), Value::String(base64url_encode(&uh)));
    }

    let credential_json = serde_json::json!({
        "id": cred_id_b64,
        "rawId": cred_id_b64,
        "type": "public-key",
        "response": response_obj,
        "extensions": {}
    });

    Ok(credential_json.to_string())
}

#[tauri::command]
pub async fn fido2_native_login(
    username: String,
    state: State<'_, AppState>,
    app_handle: AppHandle,
) -> CmdResult<Fido2LoginResponse> {
    // 1. Confirm FIDO2 is configured before prompting for a key. The
    //    assertion ceremony re-reads the config for the rp id / origin it
    //    hashes into clientDataJSON; this early read exists so an
    //    unconfigured deployment falls through to password entry instead of
    //    asking the operator to tap a key that can never be accepted.
    let _ = read_fido2_config(&state).await?;

    // 2. Call login/begin to get challenge
    let mut body = Map::new();
    body.insert("username".to_string(), Value::String(username.clone()));

    let resp =
        match make_request(&state, Operation::Write, "auth/userpass/fido2/login/begin".to_string(), Some(body)).await {
            Ok(r) => r,
            // 404 here means the user has no registered FIDO2 credentials
            // (or FIDO2 isn't configured). Either way, the GUI should drop
            // to password entry — translate to a substring the LoginPage
            // fall-through detector recognises.
            Err(e) if is_not_configured_err(&e) => {
                return Err("FIDO2 credential not found for this user".into());
            }
            Err(e) => return Err(e),
        };

    let data = resp.and_then(|r| r.data).ok_or("FIDO2 credential not found for this user")?;

    // 3-7. Run the assertion ceremony against the authenticator.
    let credential_json = assert_webauthn(&state, &app_handle, &Value::Object(data)).await?;

    // 8. Send to login/complete
    let mut body = Map::new();
    body.insert("username".to_string(), Value::String(username));
    body.insert("credential".to_string(), Value::String(credential_json.to_string()));

    let resp =
        make_request(&state, Operation::Write, "auth/userpass/fido2/login/complete".to_string(), Some(body)).await?;

    // 9. Extract token and policies from auth response
    match resp {
        Some(r) => {
            if let Some(auth) = r.auth {
                let token = auth.get("client_token").and_then(|v| v.as_str()).unwrap_or_default().to_string();
                let policies = auth
                    .get("policies")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                    .unwrap_or_default();
                if token.is_empty() {
                    return Err("Login failed: no token in auth response".into());
                }
                *state.token.lock().await = Some(token.clone());
                let _ = app_handle.emit("fido2-status", "complete");
                Ok(Fido2LoginResponse { token, policies })
            } else {
                Err("Login failed: no auth in response".into())
            }
        }
        None => Err("Login failed: empty response".into()),
    }
}

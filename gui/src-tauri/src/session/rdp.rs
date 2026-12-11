//! RDP session driver — Phase 4 implementation.
//!
//! Drives `ironrdp` over a tokio TCP+TLS framed stream. The
//! `IronRDP/` git submodule on its `fix-deps` branch carries the
//! picky-rc.23 + sspi-main patches needed for `crypto-common 0.2.1`
//! to resolve cleanly alongside the host crate's `digest 0.11`
//! stack. See `IronRDP/Cargo.toml` for the patched workspace
//! deps and `gui/src-tauri/Cargo.toml` for the git pin.
//!
//! Pump shape (mirrors `session::ssh`):
//!   - tokio task drives the active-stage loop: read PDU →
//!     `ActiveStage::process(...)` → accumulate damage → flush a
//!     packed binary frame down the session's IPC channel at most
//!     once per [`FRAME_INTERVAL`], send response frames back to
//!     the server.
//!   - input control flows from the SessionRdpWindow via
//!     `session_input_rdp_*` Tauri commands → mpsc → fast-path
//!     input PDUs sent through the same framed stream.
//!
//! Frame transport: a [`tauri::ipc::Channel`] carrying
//! [`InvokeResponseBody::Raw`], installed by the window itself via
//! `session_attach_rdp_frames` once its canvas is mounted. Tauri
//! routes a raw body over the `ipc://` custom protocol as a real
//! binary response, so the pixels never become a JavaScript string.
//! This replaced a per-PDU `app.emit` of base64-in-JSON, which had
//! the webview parsing (and the Rust side formatting) a ~3 MB
//! string literal for every full-desktop repaint.
//!
//! Phase 4 limitations (each deferred to a follow-up phase):
//!   - **CredSSP / NLA** is offered for password sessions with a
//!     non-empty password (and always for smart-card); the
//!     bastion-ticket and cookie-redial paths stay TLS-only. A redial
//!     to an NLA-only host therefore ends rather than reattaching.
//!   - **No EGFX / Graphics Pipeline**: server-side H.264 and
//!     RFX Progressive are not negotiated, so the server falls back
//!     to RemoteFX (advertised by default) or interleaved bitmap
//!     updates. See `roadmaps/rdp-performance.md`.
//!   - **Fast-path keyboard scancode mapping is conservative**:
//!     the JS-side `KeyboardEvent.code` → PS/2 set 1 scancode
//!     table covers the printable ASCII set + the common
//!     modifiers; full international + media-key support is a
//!     follow-up.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::rdp_clipboard::{self, ClipboardSettings, ClipboardStats, SharedClipboardStats};
use ironrdp::cliprdr::backend::ClipboardMessage;
use ironrdp::cliprdr::{Cliprdr, CliprdrClient};
use ironrdp::connector::connection_activation::ConnectionActivationState;
use ironrdp::connector::{
    AudioPlaybackMode, ClientConnector, Config as ConnectorConfig, ConnectionResult, Credentials, DesktopSize,
    SmartCardIdentity, SmartCardKey,
};
use ironrdp::displaycontrol::client::DisplayControlClient;
use ironrdp::displaycontrol::pdu::MonitorLayoutEntry;
use ironrdp::dvc::DrdynvcClient;
use ironrdp::pdu::gcc::{ConnectionType, KeyboardType, RdpVersion};
use ironrdp::pdu::geometry::InclusiveRectangle;
use ironrdp::pdu::input::fast_path::{FastPathInput, FastPathInputEvent, KeyboardFlags};
use ironrdp::pdu::input::mouse::{MousePdu, PointerFlags};
use ironrdp::pdu::nego::NegoRequestData;
use ironrdp::pdu::rdp::capability_sets::{MajorPlatformType, RailSupportLevel};
use ironrdp::pdu::rdp::client_info::{CompressionType, PerformanceFlags, TimezoneInfo};
use ironrdp::pdu::rdp::session_info::ServerAutoReconnect;
use ironrdp::session::image::DecodedImage;
use ironrdp::session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_async::{single_sequence_step_read, FramedWrite, NetworkClient};
use ironrdp_core::{encode_buf, WriteBuf};
use ironrdp_tokio::TokioFramed;
use serde::Serialize;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Manager};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use zeroize::{Zeroize, Zeroizing};

use super::{RdpSessionState, SessionCleanup, SessionState};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Floor on the spacing between frame flushes. A server repainting
/// a busy screen emits a burst of small fast-path update PDUs; the
/// pump used to turn each one into its own IPC round trip. We now
/// accumulate damage and flush at most this often, which collapses
/// a burst into a single message without adding perceptible latency
/// (16 ms ≈ 60 Hz, below the point where a human notices).
const FRAME_INTERVAL: Duration = Duration::from_millis(16);

/// How many disjoint damage rectangles we carry before collapsing
/// them. A single bounding box over scattered updates degenerates
/// to the whole desktop (cursor top-left, clock bottom-right), so a
/// short list beats one union; but the per-rect header and the
/// row-by-row pack both cost, so the list has to stay short.
const MAX_DIRTY_RECTS: usize = 8;

/// Cadence of the per-session throughput log line. Only emitted
/// when something actually moved in the window.
const STATS_INTERVAL: Duration = Duration::from_secs(10);

/// Frame wire-format version, byte 0 of every frame message. Bump
/// on any layout change so a stale webview fails loudly instead of
/// painting garbage.
const FRAME_WIRE_VERSION: u8 = 1;

/// Frame header flag: this message repaints the whole desktop and
/// the frontend may discard anything it had.
const FRAME_FLAG_FULL: u8 = 0x01;

/// Bytes of frame header before the rect table.
const FRAME_HEADER_LEN: usize = 8;

/// Bytes per entry in the frame rect table.
const FRAME_RECT_LEN: usize = 8;

/// Bulk compression (MS-RDPBCGR 3.1.8) advertised in the Client Info
/// PDU by default.
///
/// MPPC with a 64K history buffer: universally supported by Windows
/// (it is the RDP 5.0 baseline), eight times the history of the
/// 8K variant, and the decompressor `ironrdp-bulk` has the most
/// coverage for. `Rdp6`/`Rdp61` (NCRUSH / XCRUSH) compress harder
/// but are far more intricate on the decode side; they can be
/// selected per profile if a link ever justifies the risk.
///
/// This is a negotiated capability, not a unilateral one — the
/// server echoes what it will actually use, and `ActiveStage`
/// builds a decompressor only for what came back. Set the profile
/// key `rdp_bulk_compression` to `off` to advertise none.
pub const DEFAULT_BULK_COMPRESSION: Option<CompressionType> = Some(CompressionType::K64);

/// Whether the pinned `ironrdp-connector` can advertise the Graphics
/// Pipeline in the Client Core Data.
///
/// A Windows server only opens the
/// `Microsoft::Windows::RDS::Graphics` DVC when the client sets
/// `RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL` (0x0100) in the early
/// capability flags. Registering the EGFX channel is necessary but
/// not sufficient without it.
///
/// As of the IronRDP 0.17 pin the connector exposes this as
/// `Config::support_dyn_vc_gfx_protocol`, so the path is live and
/// this constant is `true`.
///
/// The flag is *not* set from the profile's `enable_egfx` directly.
/// [`build_connector_config`] leaves it `false` and the single branch
/// that registers the graphics DVC turns it on, so advertising the
/// capability and having an H.264 decoder are the same decision.
/// Advertising without a decoder is worse than not advertising: the
/// server may drop Bitmap Updates for a pipeline we cannot decode.
///
/// Kept as a constant rather than deleted so the warning below it
/// stays a single source of truth: if a future pin ever loses the
/// connector option again, flip this to `false` and the `rdp_egfx`
/// path says out loud that it cannot work instead of silently doing
/// nothing. See `roadmaps/rdp-performance.md`.
///
/// Only read on the `rdp_egfx` path, so a default build sees it as
/// dead.
#[cfg_attr(not(feature = "rdp_egfx"), allow(dead_code))]
const EGFX_EARLY_CAPABILITY_AVAILABLE: bool = true;

/// Parse the `rdp_bulk_compression` profile value.
///
/// Rejects anything unrecognised rather than falling back to the
/// default: a typo in a profile must not silently change the wire
/// behaviour of a session (AGENTS.md §7 — no implicit fallbacks on
/// paths an operator configured deliberately).
pub fn parse_bulk_compression(value: &str) -> Result<Option<CompressionType>, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "off" | "none" | "" => Ok(None),
        "default" => Ok(DEFAULT_BULK_COMPRESSION),
        "mppc8k" | "k8" => Ok(Some(CompressionType::K8)),
        "mppc64k" | "k64" => Ok(Some(CompressionType::K64)),
        "rdp6" => Ok(Some(CompressionType::Rdp6)),
        "rdp61" | "rdp6.1" => Ok(Some(CompressionType::Rdp61)),
        other => Err(format!(
            "rdp: unknown rdp_bulk_compression `{other}` \
             (expected one of: off, default, mppc8k, mppc64k, rdp6, rdp61)"
        )),
    }
}

pub struct RdpOpenArgs {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub credential: RdpCredential,
    pub domain: Option<String>,
    pub label: String,
    /// Mirror of `SshOpenArgs::on_close` — runs when the session
    /// closes. Only LDAP library check-in uses it today.
    pub on_close: Option<SessionCleanup>,
    /// Opt-in aggressive perf-flag set (disable wallpaper / theming /
    /// cursor shadow / cursor settings on top of the ironrdp default).
    /// `false` keeps the visual fidelity defaults; `true` trades a
    /// blander desktop for less repaint bandwidth.
    pub aggressive_performance: bool,
    /// Optional X.224 ticket cookie — the bare `tkt_<32 hex>` value,
    /// with no `mstshash=` prefix. Set when the session is being routed
    /// through a Rustion bastion: the bastion looks the ticket up at
    /// the X.224 stage and skips local auth + client-side CredSSP.
    /// When `None`, ironrdp's default (a cookie with the username) is
    /// used. Phase 7.4 of the Rustion integration.
    ///
    /// This goes in the **cookie** slot (`Cookie: mstshash=`), not the
    /// routing-token slot (`Cookie: msts=`). MS-RDPBCGR allows either
    /// in the Connection Request and Rustion's
    /// `extract_username_from_cookie` parses only the former, so a
    /// `msts=` token is silently invisible to it — see
    /// [`super::rdp::describe_connect_error`].
    pub ticket_cookie: Option<String>,
    /// Opt in to the Graphics Pipeline (MS-RDPEGFX) for this
    /// session. Only has an effect in a build with the `rdp_egfx`
    /// feature and a loadable OpenH264 library; see
    /// [`build_h264_decoder`].
    ///
    /// Kept in the struct unconditionally rather than behind the
    /// feature so the callers in `commands::connect` do not need
    /// their own `#[cfg]`; a build without `rdp_egfx` therefore
    /// carries a field nothing reads.
    #[cfg_attr(not(feature = "rdp_egfx"), allow(dead_code))]
    pub enable_egfx: bool,
    /// Bulk compression to advertise in the Client Info PDU, or
    /// `None` to advertise none. Defaults to
    /// [`DEFAULT_BULK_COMPRESSION`]; the profile key
    /// `rdp_bulk_compression` overrides it.
    pub bulk_compression: Option<CompressionType>,
    /// Optional pinned SHA-256 of the server's TLS leaf certificate
    /// (`sha256:<hex>`). Set when dialling a Rustion bastion whose TLS
    /// fingerprint was discovered via `GET /v1/listeners`. The RDP TLS
    /// layer does **not** verify the cert against any CA (it's a
    /// self-signed leaf with no chain), so when this is `Some` the pin
    /// is the *only* authentication of the peer's TLS identity: a
    /// mismatch aborts the connect (fail-closed). `None` keeps the
    /// prior unpinned behaviour (direct dials, or a bastion that
    /// advertised no fingerprint).
    pub tls_pin_sha256: Option<String>,
    /// Clipboard redirection (MS-RDPECLIP) for this session: the profile
    /// keys `rdp_clipboard` / `rdp_clipboard_files` intersected with the
    /// vault's policy ceiling ([`rdp_clipboard::resolve_settings`]).
    /// A `direction` of `Off` does not attach the `CLIPRDR` channel at
    /// all, so the server sees a client with no clipboard redirection
    /// rather than one that advertises the capability and refuses every
    /// transfer. See [`super::rdp_clipboard`] and
    /// `features/rdp-clipboard-redirection.md`.
    pub clipboard: ClipboardSettings,
    /// Who this session's clipboard transfers are audited against, and
    /// whether the vault has an endpoint to audit them to.
    pub clipboard_audit: rdp_clipboard::audit::AuditContext,
}

/// Delivers a session's clipboard audit batches to the vault through the
/// same backend every other logical request uses, so the batch lands in
/// the vault's audit devices like any request.
struct VaultAuditDelivery {
    app: AppHandle,
}

impl rdp_clipboard::audit::AuditDelivery for VaultAuditDelivery {
    fn deliver(
        &self,
        body: serde_json::Map<String, serde_json::Value>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + '_>> {
        Box::pin(async move {
            let state = self.app.state::<crate::state::AppState>();
            crate::commands::make_request(
                &state,
                bv_client::Operation::Write,
                rdp_clipboard::audit::AUDIT_PATH.to_string(),
                Some(body),
            )
            .await
            .map(|_| ())
            .map_err(|e| e.message)
        })
    }
}

/// What kind of credential the operator picked for this session.
/// Phase 4 ships `Password` (RDP Standard Security or NLA with
/// password). The CredSSP smartcard wiring (Phase 6) adds
/// `SmartCard`, which feeds a synthetic PIV credential built from
/// a vault-issued PKI cert + PKCS#8 private key.
#[derive(Clone)]
pub enum RdpCredential {
    Password(Zeroizing<String>),
    SmartCard(SmartCardCredential),
}

#[derive(Clone)]
pub struct SmartCardCredential {
    /// DER-encoded X509 cert (PEM-decoded body).
    pub certificate_der: Vec<u8>,
    /// DER-encoded PKCS#8 private key (PEM-decoded body).
    pub private_key_der: Vec<u8>,
    /// Synthetic PIN. The PIV emulator inside sspi-rs accepts any
    /// non-empty PIN since there's no hardware to enforce it; we
    /// pass a fixed value for log clarity.
    pub pin: String,
}

#[derive(Debug, Serialize, Clone)]
pub struct RdpOpenOutcome {
    pub token: String,
    pub closed_event: String,
    /// Per-session event name the frontend listens on to learn the
    /// new desktop dimensions after a DisplayControl-driven resize
    /// completes its deactivation-reactivation sequence.
    pub resize_event: String,
    /// Initial desktop size advertised to the server. The frontend
    /// sizes its canvas to match.
    pub width: u16,
    pub height: u16,
}

pub fn new_token() -> String {
    use rand::RngExt;
    let mut bytes = [0u8; 16];
    rand::rng().fill(&mut bytes[..]);
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("rdp_{hex}")
}

pub fn closed_event_name(token: &str) -> String {
    format!("session-closed-{token}")
}

pub fn resize_event_name(token: &str) -> String {
    format!("session-resize-{token}")
}

/// Per-session event carrying the *remote* pointer shape.
///
/// Deliberately not part of the frame channel: MS-RDPBCGR delivers
/// the cursor out of band as Pointer Update PDUs and never paints it
/// into the framebuffer, so there is nothing in a frame to carry.
/// Compositing it into one ourselves (ironrdp's
/// `pointer_software_rendering`) would also tie every pointer move to
/// a server round trip; applying the sprite as a CSS `cursor:` on the
/// canvas instead keeps the operator's pointer moving at local speed
/// and still shows the shape the remote desktop chose — the resize
/// arrows on a window edge, the I-beam over a text field, the busy
/// spinner.
pub fn cursor_event_name(token: &str) -> String {
    format!("session-cursor-{token}")
}

/// Largest pointer sprite we forward to the session window.
///
/// We advertise `UP_TO_384X384_PIXELS` because declining large
/// pointers makes a high-DPI server fall back to a blocky 32×32
/// sprite, but a CSS `cursor: url(...)` is capped far below that —
/// Chromium ignores images past 128×128 outright, which would leave
/// the operator with *no* cursor at all. Anything larger degrades to
/// the local default: wrong-looking, but always visible.
const MAX_CURSOR_EDGE: u16 = 128;

/// Remote pointer state pushed to the session window on
/// [`cursor_event_name`].
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CursorUpdate {
    /// The server hid the pointer entirely (full-screen video, some
    /// games). The canvas shows no cursor at all.
    Hidden,
    /// Fall back to the local default pointer. Also what we send for
    /// a sprite we could not forward, so a decode or size failure is
    /// never silent on screen.
    Default,
    /// A decoded sprite to install as the canvas cursor.
    Bitmap {
        width: u16,
        height: u16,
        hotspot_x: u16,
        hotspot_y: u16,
        /// Row-packed, top-down, **non-premultiplied** RGBA, base64
        /// (standard alphabet). Non-premultiplied is what the
        /// `Accelerated` decode target produces and what a canvas
        /// `ImageData` expects; the software target's premultiplied
        /// form would darken every antialiased edge pixel.
        rgba_b64: String,
    },
}

/// Convert one decoded sprite into a [`CursorUpdate`], or `None` when
/// it cannot be represented as a CSS cursor — the caller sends
/// [`CursorUpdate::Default`] in that case rather than leaving the
/// previous shape installed.
fn cursor_update_from(pointer: &ironrdp::graphics::pointer::DecodedPointer) -> Option<CursorUpdate> {
    use base64::Engine as _;

    if pointer.width == 0 || pointer.height == 0 {
        return None;
    }
    if pointer.width > MAX_CURSOR_EDGE || pointer.height > MAX_CURSOR_EDGE {
        log::debug!(
            "rdp: pointer sprite {}x{} exceeds the {MAX_CURSOR_EDGE}px CSS cursor limit; \
             falling back to the local default",
            pointer.width,
            pointer.height
        );
        return None;
    }
    // Belt and braces: the frontend builds an `ImageData` of exactly
    // this size, and a short buffer would throw there instead of
    // here, where the mismatch is diagnosable.
    let expected = usize::from(pointer.width) * usize::from(pointer.height) * 4;
    if pointer.bitmap_data.len() != expected {
        log::warn!(
            "rdp: pointer sprite {}x{} carries {} bytes, expected {expected}; ignoring",
            pointer.width,
            pointer.height,
            pointer.bitmap_data.len()
        );
        return None;
    }
    Some(CursorUpdate::Bitmap {
        width: pointer.width,
        height: pointer.height,
        // Clamp into the sprite: a CSS `cursor: url(u) x y` whose
        // hotspot falls outside the image is an invalid declaration
        // and the whole rule — sprite included — is dropped.
        hotspot_x: pointer.hotspot_x.min(pointer.width - 1),
        hotspot_y: pointer.hotspot_y.min(pointer.height - 1),
        rgba_b64: base64::engine::general_purpose::STANDARD.encode(&pointer.bitmap_data),
    })
}

#[derive(Debug, Clone)]
pub enum RdpControl {
    /// Pointer movement in canvas-relative coords.
    PointerMove { x: u16, y: u16 },
    /// Mouse-button press/release. `button_index` is the JS
    /// `MouseEvent.button` value: 0=left, 1=middle, 2=right.
    PointerButton { button_index: u8, pressed: bool, x: u16, y: u16 },
    /// Mouse-wheel rotation at the current pointer position.
    /// `units` is in RDP wheel-rotation units, where one physical
    /// notch is [`WHEEL_UNITS_PER_NOTCH`]; positive is up (vertical)
    /// or right (horizontal). The frontend converts DOM pixel deltas
    /// and carries the fractional remainder, so a trackpad scrolls
    /// smoothly instead of in whole notches.
    PointerWheel { units: i32, horizontal: bool, x: u16, y: u16 },
    /// Keyboard key down/up. `js_code` is the JS
    /// `KeyboardEvent.code` string (e.g. `"KeyA"`, `"Enter"`).
    Key { js_code: String, pressed: bool },
    /// Window resize from the local canvas. Forwarded to the server
    /// over the DisplayControl DVC; the server replies with a
    /// DeactivateAll → reactivation sequence that completes with the
    /// new desktop size, which is then emitted on
    /// [`resize_event_name`].
    Resize { width: u16, height: u16 },
    /// The session window attached (or re-attached) its frame
    /// channel and needs a full-desktop paint. Sent by
    /// `session_attach_rdp_frames`, not by any input event.
    Repaint,
    /// Operator clicked Disconnect or x'd the window.
    Close,
}

/// Where packed canvas frames go once the session window has
/// mounted and handed us its IPC channel.
///
/// The pump starts inside `open_rdp_session`, before the
/// `WebviewWindow` exists, so for the first few hundred ms there is
/// nowhere to send frames. Rather than buffer them we keep painting
/// into the `DecodedImage` and leave [`Self::needs_full`] set, so
/// the first flush after the window attaches carries the whole
/// desktop. The same mechanism covers a window reload and the
/// repaint after a DisplayControl resize.
pub struct FrameSink {
    channel: Option<Channel<InvokeResponseBody>>,
    needs_full: bool,
}

impl FrameSink {
    fn new() -> Self {
        Self { channel: None, needs_full: true }
    }

    /// Install the window's channel, replacing any predecessor (a
    /// reloaded window creates a fresh one) and arming a full
    /// repaint so the new canvas starts from a complete frame.
    pub fn attach(&mut self, channel: Channel<InvokeResponseBody>) {
        self.channel = Some(channel);
        self.needs_full = true;
    }

    /// Drop the current window's channel when the session moves to another
    /// window (T38 Phase 6), so no further frame reaches a webview that
    /// gave the desktop up. The pump keeps painting into its framebuffer
    /// and the next `attach` — the new window's — starts from a full frame.
    pub fn detach(&mut self) {
        self.channel = None;
        self.needs_full = true;
    }
}

/// Detach the frame channel of RDP session `token`, if it is one.
pub async fn detach_frames(state: &crate::state::AppState, token: &str) {
    let frames = match state.connect_sessions.lock().await.get(token) {
        Some(SessionState::Rdp(s)) => Arc::clone(&s.frames),
        _ => return,
    };
    match frames.lock() {
        Ok(mut sink) => sink.detach(),
        Err(poisoned) => poisoned.into_inner().detach(),
    };
}

/// Accumulated damage between two flushes.
///
/// Rects are stored clamped to the desktop and deduplicated by
/// containment, which is what actually happens on a real session:
/// a caret, a spinner or a hovered button repaints the same few
/// pixels over and over between flushes.
#[derive(Default)]
struct Dirty {
    rects: Vec<InclusiveRectangle>,
    /// The whole desktop is dirty. Set on (re)activation, on
    /// attach, and when the rect list collapses to something that
    /// covers most of the screen anyway.
    full: bool,
}

impl Dirty {
    fn is_empty(&self) -> bool {
        !self.full && self.rects.is_empty()
    }

    fn clear(&mut self) {
        self.rects.clear();
        self.full = false;
    }

    fn mark_full(&mut self) {
        self.rects.clear();
        self.full = true;
    }

    /// Record one damaged region, keeping the list short.
    ///
    /// Clamps to the desktop first — some servers report rects
    /// outside the negotiated `DesktopSize` for cursor sprites, and
    /// an unclamped rect would read past the framebuffer in
    /// [`pack_subrect`].
    fn add(&mut self, rect: InclusiveRectangle, width: u16, height: u16) {
        if self.full || width == 0 || height == 0 {
            return;
        }
        let (max_x, max_y) = (width - 1, height - 1);
        if rect.left > max_x || rect.top > max_y {
            return;
        }
        let rect = InclusiveRectangle {
            left: rect.left,
            top: rect.top,
            right: rect.right.min(max_x),
            bottom: rect.bottom.min(max_y),
        };
        if rect.right < rect.left || rect.bottom < rect.top {
            return;
        }
        if self.rects.iter().any(|held| contains(held, &rect)) {
            return;
        }
        self.rects.retain(|held| !contains(&rect, held));
        self.rects.push(rect);
        if self.rects.len() <= MAX_DIRTY_RECTS {
            return;
        }
        // Over budget: collapse to the bounding union. If that union
        // covers most of the desktop there is nothing left to save by
        // tracking it as a rect, so promote to a full repaint and
        // stop doing the bookkeeping.
        let union = self.rects.iter().skip(1).fold(self.rects[0].clone(), |acc, r| InclusiveRectangle {
            left: acc.left.min(r.left),
            top: acc.top.min(r.top),
            right: acc.right.max(r.right),
            bottom: acc.bottom.max(r.bottom),
        });
        let union_area = u64::from(union.right - union.left + 1) * u64::from(union.bottom - union.top + 1);
        let desktop_area = u64::from(width) * u64::from(height);
        if union_area * 10 >= desktop_area * 9 {
            self.mark_full();
        } else {
            self.rects.clear();
            self.rects.push(union);
        }
    }
}

/// Inclusive-rectangle containment: does `outer` cover all of `inner`?
fn contains(outer: &InclusiveRectangle, inner: &InclusiveRectangle) -> bool {
    outer.left <= inner.left && outer.top <= inner.top && outer.right >= inner.right && outer.bottom >= inner.bottom
}

/// Per-session throughput counters.
///
/// These exist to answer one question that is otherwise invisible:
/// *is the server actually using a bitmap codec?* We advertise
/// RemoteFX (ironrdp's `client_codecs_capabilities` default), but
/// whether the server picks it depends on its own configuration,
/// and nothing on the wire tells the operator either way.
/// [`Self::log_delta`] prints the ratio that does.
#[derive(Default, Clone)]
struct PumpStats {
    /// Server PDUs read.
    pdus: u64,
    /// Bytes of PDU payload read from the server.
    wire_bytes_in: u64,
    /// `GraphicsUpdate` outputs seen, before coalescing.
    graphics_updates: u64,
    /// RGBA bytes those updates covered, before coalescing. The
    /// honest denominator for the compression ratio.
    graphics_pixel_bytes: u64,
    /// Frame messages actually pushed down the IPC channel.
    frames_sent: u64,
    /// Rects across those messages.
    rects_sent: u64,
    /// RGBA bytes across those messages.
    pixel_bytes_sent: u64,
    /// Flushes discarded because no window was attached.
    frames_dropped_no_sink: u64,
    /// `Channel::send` failures (webview gone, usually).
    send_errors: u64,
}

impl PumpStats {
    /// Log the delta since `prev` and re-baseline it.
    ///
    /// `codec` is the interesting field. It is server wire bytes
    /// divided by the RGBA bytes those updates painted, so it
    /// measures how well whatever the server chose is compressing:
    ///
    ///   - **~1.0 or higher** — essentially raw bitmaps. No bitmap
    ///     codec is in use. Confirm with
    ///     `RUST_LOG=ironrdp_connector=debug`, which logs the
    ///     server's `ServerDemandActive` PDU including its
    ///     `BitmapCodecs` capability set: that is the authoritative
    ///     record of what was negotiated.
    ///   - **~0.05–0.20** — RemoteFX or bulk compression is working.
    ///
    /// `saved` is what the coalescing in [`Dirty`] bought: the share
    /// of painted pixels we did *not* forward to the webview because
    /// a later update superseded them inside the same flush window.
    fn log_delta(&self, prev: &mut Self, label: &str, secs: f64) {
        let pdus = self.pdus - prev.pdus;
        if pdus == 0 {
            return;
        }
        let wire_in = self.wire_bytes_in - prev.wire_bytes_in;
        let updates = self.graphics_updates - prev.graphics_updates;
        let painted = self.graphics_pixel_bytes - prev.graphics_pixel_bytes;
        let frames = self.frames_sent - prev.frames_sent;
        let rects = self.rects_sent - prev.rects_sent;
        let sent = self.pixel_bytes_sent - prev.pixel_bytes_sent;
        let codec = if painted > 0 { wire_in as f64 / painted as f64 } else { f64::NAN };
        let saved = if painted > 0 { 1.0 - (sent as f64 / painted as f64) } else { 0.0 };
        log::info!(
            "resource-connect/rdp: {label} {secs:.0}s — in {in_kib:.0} KiB ({pdus} pdus), \
             painted {painted_kib:.0} KiB in {updates} updates (codec {codec:.3}), \
             sent {frames} frames / {rects} rects / {sent_kib:.0} KiB (coalesced away {saved:.0}%), \
             {fps:.1} fps",
            in_kib = wire_in as f64 / 1024.0,
            painted_kib = painted as f64 / 1024.0,
            sent_kib = sent as f64 / 1024.0,
            saved = saved * 100.0,
            fps = frames as f64 / secs.max(0.001),
        );
        if self.frames_dropped_no_sink != prev.frames_dropped_no_sink || self.send_errors != prev.send_errors {
            log::debug!(
                "resource-connect/rdp: {label} dropped {} flush(es) with no window attached, {} send error(s)",
                self.frames_dropped_no_sink - prev.frames_dropped_no_sink,
                self.send_errors - prev.send_errors,
            );
        }
        *prev = self.clone();
    }

    /// One closing line covering the whole session.
    ///
    /// Deliberately not a `log_delta` against a zeroed baseline: that
    /// would divide the session's totals by whatever interval was
    /// passed, and reporting a session's frame rate over a made-up
    /// window is worse than not reporting one.
    fn log_session_total(&self, label: &str, started: tokio::time::Instant) {
        let secs = (tokio::time::Instant::now() - started).as_secs_f64();
        let codec = if self.graphics_pixel_bytes > 0 {
            self.wire_bytes_in as f64 / self.graphics_pixel_bytes as f64
        } else {
            f64::NAN
        };
        log::info!(
            "resource-connect/rdp: {label} closed after {secs:.0}s — {pdus} pdus, in {in_kib:.0} KiB, \
             painted {painted_kib:.0} KiB (codec {codec:.3}), sent {frames} frames / {sent_kib:.0} KiB, \
             {dropped} flush(es) with no window, {errs} send error(s)",
            pdus = self.pdus,
            in_kib = self.wire_bytes_in as f64 / 1024.0,
            painted_kib = self.graphics_pixel_bytes as f64 / 1024.0,
            frames = self.frames_sent,
            sent_kib = self.pixel_bytes_sent as f64 / 1024.0,
            dropped = self.frames_dropped_no_sink,
            errs = self.send_errors,
        );
    }
}

/// Resolve the Phase 4 transport. Connects via TCP, runs the
/// ironrdp connector handshake (no CredSSP — standard RDP
/// security; NLA support is a follow-up), starts the session task
/// (which resumes the session after a transport drop, see
/// [`run_session`]), and registers the session on `AppState`.
pub async fn open_rdp_session(
    app: AppHandle,
    state: &crate::state::AppState,
    args: RdpOpenArgs,
) -> Result<RdpOpenOutcome, String> {
    let token = new_token();
    let closed_event = closed_event_name(&token);
    let resize_event = resize_event_name(&token);

    let clipboard_stats: SharedClipboardStats = Arc::new(Mutex::new(ClipboardStats::default()));
    let dialed = dial(&app, &args, &token, None, &clipboard_stats, None).await.map_err(|e| e.message)?;
    let (width, height) = (dialed.width, dialed.height);

    // Stage 5: spawn the session task. Events go to the window that
    // holds the session (T38; see `session::routing`); frames travel
    // over a `Channel` bound to the webview that attached it.
    let (tx, rx) = mpsc::channel::<RdpControl>(64);
    let frames = Arc::new(Mutex::new(FrameSink::new()));
    let task = SessionTask {
        app: app.clone(),
        token: token.clone(),
        events: super::routing::SessionEvents::new(app.clone(), token.clone()),
        rx,
        frames: Arc::clone(&frames),
        closed_event: closed_event.clone(),
        resize_event: resize_event.clone(),
        cursor_event: cursor_event_name(&token),
        reconnect_event: reconnect_event_name(&token),
        label: args.label.clone(),
        clipboard_stats,
        clipboard_settings: args.clipboard,
        redial: redial_args(&args),
    };
    tokio::spawn(run_session(task, dialed));

    {
        // The web/RDP exclusion is decided under the lock that inserts the
        // entry, so a web session registering concurrently either sees this
        // RDP session or is seen here. On a conflict the already-spawned
        // pump is told to stop and the dialled session is abandoned.
        let mut sessions = state.connect_sessions.lock().await;
        if let Some(conflict) = super::registry_web_rdp_conflict(super::ProfileProtocol::Rdp, &sessions) {
            drop(sessions);
            let _ = tx.try_send(RdpControl::Close);
            return Err(refuse_rdp_open(&format!("{}:{}", args.host, args.port), conflict));
        }
        sessions.insert(
            token.clone(),
            SessionState::Rdp(RdpSessionState {
                input_tx: tx,
                frames,
                label: args.label.clone(),
                on_close: args.on_close.clone(),
            }),
        );
    }
    log::info!("resource-connect/rdp: opened session token={token} label={} ({}:{})", args.label, args.host, args.port);

    Ok(RdpOpenOutcome { token, closed_event, resize_event, width, height })
}

/// A connected, activated RDP transport, ready for the pump.
struct Dialed {
    framed: TokioFramed<ironrdp_tls::TlsStream<TcpStream>>,
    connection_result: ConnectionResult,
    width: u16,
    height: u16,
    egfx_rx: Option<mpsc::UnboundedReceiver<EgfxEvent>>,
    clipboard_rx: mpsc::UnboundedReceiver<ClipboardMessage>,
}

/// Why [`dial`] failed. `message` is the text the open path has always
/// returned (`commands::connect` reads it to pick the next host
/// candidate); `transient` says whether a reconnect may try again.
struct DialError {
    message: String,
    transient: bool,
}

impl DialError {
    /// The network did not carry the connection: DNS, TCP, a TLS
    /// handshake cut short, the peer hanging up mid-handshake.
    fn transient(message: String) -> Self {
        Self { message, transient: true }
    }

    /// A check or the server refused: retrying cannot change the answer.
    fn fatal(message: String) -> Self {
        Self { message, transient: false }
    }
}

/// Stages 1–4 of a connect, shared by the first open and every
/// reconnect, so a reconnect runs exactly the checks the open did.
///
/// `desktop` overrides the initial desktop size (a reconnect asks for
/// the size the session last had). `cookie` makes the connector send
/// the Client Auto-Reconnect Packet so the server reattaches the
/// existing Windows session instead of starting a new logon.
async fn dial(
    app: &AppHandle,
    args: &RdpOpenArgs,
    token: &str,
    desktop: Option<DesktopSize>,
    clipboard_stats: &SharedClipboardStats,
    cookie: Option<&ReconnectCookie>,
) -> Result<Dialed, DialError> {
    // Stage 1: resolve + TCP connect. We need a concrete `SocketAddr`
    // for the ironrdp connector (it stamps the local addr into the
    // PDU stream), so resolve here rather than letting `TcpStream`
    // do it implicitly.
    let host_port = format!("{}:{}", args.host, args.port);
    let target: SocketAddr = if let Ok(sa) = host_port.parse::<SocketAddr>() {
        sa
    } else {
        // Real async DNS — earlier code used `now_or_never()` which
        // returned `None` for every non-trivial lookup and surfaced
        // as a spurious "dns lookup returned no addresses".
        let resolved = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host(host_port.clone()))
            .await
            .map_err(|_| DialError::transient(format!("rdp: DNS lookup for {} timed out", args.host)))?
            .map_err(|e| DialError::transient(format!("rdp: parse/resolve {}: {e}", host_port)))?;
        resolved
            .into_iter()
            .next()
            .ok_or_else(|| DialError::transient(format!("rdp: DNS lookup for {} returned no addresses", args.host)))?
    };
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(target))
        .await
        .map_err(|_| DialError::transient(format!("rdp: TCP connect to {target} timed out")))?
        .map_err(|e| DialError::transient(format!("rdp: TCP connect {target}: {e}")))?;
    let local = tcp.local_addr().map_err(|e| DialError::transient(format!("rdp: local_addr: {e}")))?;

    // Stage 2: ironrdp connector — phase one (pre-TLS).
    //
    // `mut` so a reconnect can ask for the session's last size, and so
    // the EGFX branch below can turn `support_dyn_vc_gfx_protocol` on
    // once it knows the graphics channel was really registered.
    let mut cfg = build_connector_config(args);
    if let Some(size) = desktop {
        cfg.desktop_size = size;
    }
    let (width, height) = (cfg.desktop_size.width, cfg.desktop_size.height);
    let mut framed = TokioFramed::new(tcp);
    // Register the DisplayControl dynamic virtual channel so the
    // server advertises support during capability exchange. The
    // capability-set callback is invoked when the server announces
    // its supported monitor count / scaling. Nothing is sent back, but
    // the limits are logged: ironrdp does not yet check a monitor
    // layout against them, and a layout the server refuses can end
    // the session.
    let drdynvc = DrdynvcClient::new().with_dynamic_channel(DisplayControlClient::new(|caps| {
        log::info!("resource-connect/rdp: DisplayControl open, server limits {caps:?}");
        Ok(Vec::new())
    }));

    // Graphics Pipeline (MS-RDPEGFX). Registered only when the
    // `rdp_egfx` feature is compiled in AND an OpenH264 library was
    // loaded — see `build_h264_decoder` for why a decoder is a hard
    // requirement rather than an enhancement.
    //
    // NOTE: registering the DVC is necessary but not sufficient. A
    // Windows server only opens the graphics channel when the client
    // sets `RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL` (0x0100) in the
    // Client Core Data early-capability flags. As of the IronRDP 0.17
    // pin the connector can set it, and this is the only place that
    // asks it to — the flag and the channel are turned on by the same
    // branch, so the client can never advertise a pipeline it has no
    // decoder for. Tracked in `roadmaps/rdp-performance.md`.
    #[cfg(feature = "rdp_egfx")]
    let (drdynvc, egfx_rx) = match (args.enable_egfx, build_h264_decoder()) {
        (true, Some(decoder)) => {
            if EGFX_EARLY_CAPABILITY_AVAILABLE {
                cfg.support_dyn_vc_gfx_protocol = true;
            } else {
                log::warn!(
                    "rdp/egfx: the graphics channel is being advertised, but this build's ironrdp pin \
                     does not set RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL in the Client Core Data, so the \
                     server will never open it and the session will use the RemoteFX / bitmap path. \
                     See roadmaps/rdp-performance.md § Graphics Pipeline for the one-line connector \
                     change and how to switch this constant on."
                );
            }
            let (tx, rx) = mpsc::unbounded_channel();
            let client =
                ironrdp_egfx::client::GraphicsPipelineClient::new(Box::new(EgfxHandler::new(tx)), Some(decoder));
            (drdynvc.with_dynamic_channel(client), Some(rx))
        }
        _ => (drdynvc, None),
    };

    // Clipboard redirection (MS-RDPECLIP). The channel is attached
    // only when the profile asked for it: `Off` must advertise
    // nothing, so that a server sees a client without clipboard
    // redirection rather than one that offers the capability and then
    // refuses every transfer.
    // A reconnect builds a fresh bridge and audit task with the same
    // settings: the old backend went down with the old active stage.
    let (clipboard_proxy, clipboard_rx) = rdp_clipboard::channel();
    let clipboard_backend = if args.clipboard.direction.enabled() {
        if args.ticket_cookie.is_some() {
            // A brokered session dials the bastion's RDP listener, and
            // whether CLIPRDR survives that hop depends on the bastion
            // forwarding the channel — which is unverified. Say so now
            // rather than letting the operator read an inert channel as
            // a broken clipboard. The `ready` counter is the check:
            // it stays false if the channel never negotiates.
            log::warn!(
                "rdp clipboard [{}]: redirection is enabled ({}) on a bastion-brokered session. \
                 The channel only works if the bastion forwards CLIPRDR; watch the session's \
                 clipboard counters for `ready`. See features/rdp-clipboard-redirection.md § Phase 5.",
                args.label,
                args.clipboard.direction.label()
            );
        }
        log::info!(
            "rdp clipboard [{}]: attaching CLIPRDR, direction {}, files {}",
            args.label,
            args.clipboard.direction.label(),
            args.clipboard.files.label()
        );
        // Fail closed on audit: the audit task sets this when the vault
        // cannot record a batch, and the backend then refuses every
        // further transfer. See `rdp_clipboard::audit`.
        let withdraw = rdp_clipboard::audit::Withdraw::new(Arc::clone(clipboard_stats));
        let withdrawn = withdraw.flag();
        let audit = rdp_clipboard::audit::spawn(
            args.clipboard_audit.clone(),
            token.to_string(),
            args.label.clone(),
            withdraw,
            Arc::new(VaultAuditDelivery { app: app.clone() }),
        );
        let staging_base = if args.clipboard.files.allows_session_to_host() {
            match app.path().app_cache_dir() {
                Ok(dir) => Some(dir.join("rdp-clipboard")),
                Err(e) => {
                    log::warn!(
                        "rdp clipboard [{}]: no application cache directory ({e}); files copied out of the \
                         session will be refused",
                        args.label
                    );
                    None
                }
            }
        } else {
            None
        };
        Some(rdp_clipboard::spawn(rdp_clipboard::SpawnConfig {
            settings: args.clipboard,
            proxy: clipboard_proxy,
            stats: Arc::clone(clipboard_stats),
            label: args.label.clone(),
            audit,
            withdrawn,
            staging_base,
            token: token.to_string(),
        }))
    } else {
        None
    };

    let mut connector = ClientConnector::new(cfg, local).with_static_channel(drdynvc);
    if let Some(backend) = clipboard_backend {
        connector = connector.with_static_channel(Cliprdr::new(Box::new(backend)));
    }
    if let Some(cookie) = cookie {
        // `ServerAutoReconnect` has no `Zeroize`: this copy is freed
        // unwiped when `connect_finalize` drops the connector.
        connector = connector.with_auto_reconnect_cookie(cookie.for_connector());
    }
    let should_upgrade = ironrdp_async::connect_begin(&mut framed, &mut connector)
        .await
        .map_err(|e| DialError::fatal(describe_connect_error(args, "connect_begin", &e)))?;

    // Stage 3: TLS upgrade. ironrdp-tls returns the server cert
    // as `x509_cert::Certificate`; extract the SubjectPublicKeyInfo
    // bytes for the connector's CredSSP / TLS-binding requirements.
    let initial = framed.into_inner_no_leftover();
    let (upgraded, server_cert) = ironrdp_tls::upgrade(initial, args.host.as_str())
        .await
        .map_err(|e| DialError::transient(format!("rdp: TLS upgrade: {e}")))?;

    // Bastion TLS pinning. The RDP TLS handshake above trusts any cert
    // (self-signed leaf, no chain to a CA), so when a pin is supplied it
    // is the sole authentication of the peer's TLS identity. Verify the
    // leaf's DER SHA-256 against the pin discovered from the bastion's
    // `/v1/listeners`; a mismatch is fail-closed — abort before any
    // session bytes flow. Non-bastion (direct) dials pass `None` and
    // keep the prior behaviour.
    if let Some(pin) = args.tls_pin_sha256.as_deref() {
        verify_tls_pin(&server_cert, pin).map_err(DialError::fatal)?;
        log::info!("resource-connect/rdp: bastion TLS leaf cert matched pin {pin}");
    }

    let server_pubkey = ironrdp_tls::extract_tls_server_public_key(&server_cert)
        .ok_or_else(|| DialError::fatal("rdp: server cert missing SubjectPublicKeyInfo".to_string()))?
        .to_vec();
    let upgraded_marker = ironrdp_async::mark_as_upgraded(should_upgrade, &mut connector);
    let mut framed = TokioFramed::new(upgraded);

    // Stage 4: ironrdp connector — phase two. CredSSP runs here when
    // build_connector_config enabled it (password or smart-card); the
    // network client serves Kerberos KDC lookups, NTLM needs none.
    let mut net = CredSspNetworkClient::new();
    let connection_result = ironrdp_async::connect_finalize(
        upgraded_marker,
        connector,
        &mut framed,
        &mut net,
        args.host.as_str().into(),
        server_pubkey,
        None,
    )
    .await
    .map_err(|e| {
        let message = describe_connect_error(args, "connect_finalize", &e);
        if peer_hung_up(&e) {
            DialError::transient(message)
        } else {
            DialError::fatal(message)
        }
    })?
    // A Server Redirection PDU (MS-RDPBCGR 3.2.5.13.1) names another
    // host to dial. This client does not follow one — the target came
    // from the operator's connection profile and the bastion policy, not
    // from the server — so a redirect fails the dial explicitly.
    .into_connected()
    .map_err(|e| DialError::fatal(describe_connect_error(args, "connect_finalize", &e)))?;

    // What the server actually agreed to. The bitmap codec is not
    // in `ConnectionResult` — ironrdp keeps the server's capability
    // sets internal — so the runtime counters in [`PumpStats`] and
    // `RUST_LOG=ironrdp_connector=debug` are how you find that out.
    log::info!(
        "resource-connect/rdp: negotiated desktop {}x{}, bulk compression {}, server pointer {}, \
         advertised bitmap codecs [remotefx] — set RUST_LOG=ironrdp_connector=debug to see the \
         server's own BitmapCodecs capability set",
        connection_result.desktop_size.width,
        connection_result.desktop_size.height,
        match connection_result.compression_type {
            Some(ct) => format!("{ct:?}"),
            None => "none".to_owned(),
        },
        connection_result.enable_server_pointer,
    );
    if args.bulk_compression.is_some() && connection_result.compression_type.is_none() {
        log::warn!(
            "resource-connect/rdp: advertised bulk compression {:?} but the server declined it; \
             graphics will be uncompressed at the bulk layer",
            args.bulk_compression
        );
    }

    #[cfg(not(feature = "rdp_egfx"))]
    let egfx_rx: Option<mpsc::UnboundedReceiver<EgfxEvent>> = None;
    Ok(Dialed { framed, connection_result, width, height, egfx_rx, clipboard_rx })
}

// ============================================================================
// Auto-reconnect (MS-RDPBCGR 1.3.1.5)
// ============================================================================

/// Reconnect attempts per transport drop, and the wait before each.
/// Enough for a filter or VPN that cuts one flow and passes the next;
/// a link that stays down is reported rather than retried for minutes.
const RECONNECT_BACKOFF: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(4)];

/// Upper bound on one reconnect dial, end to end: the per-stage
/// timeouts only cover DNS and TCP.
const RECONNECT_DIAL_TIMEOUT: Duration = Duration::from_secs(20);

/// A resumed connection that stays up this long gets a fresh attempt
/// budget for its next drop. Below it, drops share one budget, so a
/// link that dies right after every resume ends instead of flapping.
const RECONNECT_STABLE_AFTER: Duration = Duration::from_secs(60);

/// Per-session event the pane listens on for reconnect progress.
pub fn reconnect_event_name(token: &str) -> String {
    format!("session-reconnect-{token}")
}

/// The live session's Server Auto-Reconnect Cookie (MS-RDPBCGR
/// 2.2.4.2): a credential that reattaches the Windows session without
/// a logon. Kept only in the session task's memory — never logged
/// (`Debug` prints nothing of it), never in an event, never persisted
/// — and wiped when replaced, rejected, or dropped with the session.
struct ReconnectCookie(ServerAutoReconnect);

impl ReconnectCookie {
    fn new(cookie: ServerAutoReconnect) -> Self {
        Self(cookie)
    }

    /// The copy handed to [`ClientConnector::with_auto_reconnect_cookie`].
    fn for_connector(&self) -> ServerAutoReconnect {
        self.0.clone()
    }
}

impl ReconnectCookie {
    fn wipe(&mut self) {
        self.0.random_bits.zeroize();
        self.0.logon_id.zeroize();
    }
}

impl Drop for ReconnectCookie {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl std::fmt::Debug for ReconnectCookie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReconnectCookie(<redacted>)")
    }
}

/// The arguments a reconnect dials with, or why the session cannot
/// resume. The redial carries no credential: an empty password with
/// autologon off, so only the cookie can reattach the session, and a
/// rejected cookie ends it rather than logging on again.
fn redial_args(args: &RdpOpenArgs) -> Result<RdpOpenArgs, &'static str> {
    if args.ticket_cookie.is_some() {
        return Err("bastion-brokered sessions cannot resume (the bastion ticket is single-use)");
    }
    if let RdpCredential::SmartCard(_) = args.credential {
        return Err("smart-card sessions cannot resume without re-running CredSSP");
    }
    Ok(RdpOpenArgs {
        host: args.host.clone(),
        port: args.port,
        username: args.username.clone(),
        credential: RdpCredential::Password(Zeroizing::new(String::new())),
        domain: args.domain.clone(),
        label: args.label.clone(),
        // The registry entry keeps the session's cleanup.
        on_close: None,
        aggressive_performance: args.aggressive_performance,
        enable_egfx: args.enable_egfx,
        bulk_compression: args.bulk_compression,
        clipboard: args.clipboard,
        clipboard_audit: args.clipboard_audit.clone(),
        ticket_cookie: None,
        tls_pin_sha256: args.tls_pin_sha256.clone(),
    })
}

/// Why a connection ended, as far as reconnecting is concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EndCause {
    /// The transport broke under a session nobody ended.
    TransportLost,
    /// The operator, the server, or a protocol error ended it; a new
    /// connection would not change that.
    Final,
}

/// Which failed reads are a lost transport. Anything else (a framing
/// error, a malformed PDU) is the protocol, not the network.
fn read_error_cause(kind: std::io::ErrorKind) -> EndCause {
    use std::io::ErrorKind;
    match kind {
        ErrorKind::UnexpectedEof
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe => EndCause::TransportLost,
        _ => EndCause::Final,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ReconnectDecision {
    /// Dial again after `delay`; this is attempt number `attempt`.
    Retry { attempt: u32, delay: Duration },
    /// Close. `Some` says why a lost transport was not retried.
    Stop(Option<String>),
}

/// The retry policy, free of I/O. `eligible` is [`redial_args`]'s
/// verdict; `attempts_made` counts attempts already spent on this drop.
fn decide_reconnect(
    cause: EndCause,
    eligible: Result<(), &'static str>,
    have_cookie: bool,
    attempts_made: u32,
) -> ReconnectDecision {
    if cause == EndCause::Final {
        return ReconnectDecision::Stop(None);
    }
    if let Err(why) = eligible {
        return ReconnectDecision::Stop(Some(why.to_string()));
    }
    if !have_cookie {
        return ReconnectDecision::Stop(Some("the server issued no auto-reconnect cookie".to_string()));
    }
    match RECONNECT_BACKOFF.get(attempts_made as usize) {
        Some(&delay) => ReconnectDecision::Retry { attempt: attempts_made + 1, delay },
        None => {
            ReconnectDecision::Stop(Some(format!("gave up after {} reconnect attempt(s)", RECONNECT_BACKOFF.len())))
        }
    }
}

/// Keep the session's cookie current from a pump output. A new cookie
/// replaces (and so wipes) the old one — the server regenerates it
/// hourly. A rejected reconnect drops it and returns the close reason.
/// Other outputs are left alone. Never logs the cookie.
fn track_reconnect_cookie(out: ActiveStageOutput, slot: &mut Option<ReconnectCookie>, label: &str) -> Option<String> {
    match out {
        ActiveStageOutput::AutoReconnectCookie(fresh) => {
            *slot = Some(ReconnectCookie::new(fresh));
            log::debug!("rdp: {label}: server issued an auto-reconnect cookie");
            None
        }
        ActiveStageOutput::AutoReconnectFailed => {
            *slot = None;
            log::warn!("rdp: {label}: the server rejected the auto-reconnect cookie");
            Some(
                "the server refused to resume the session (auto-reconnect rejected); \
                 connect again to start a new logon"
                    .to_string(),
            )
        }
        _ => None,
    }
}

/// Payload of [`reconnect_event_name`]: progress and reasons only, with
/// no field a cookie could reach.
#[derive(Debug, Serialize, Clone)]
#[serde(tag = "phase", rename_all = "snake_case")]
enum ReconnectEvent {
    Reconnecting { attempt: u32, max_attempts: u32, reason: String },
    Resumed { width: u16, height: u16 },
}

/// What the session task owns across reconnects. The control channel,
/// frame sink and event names outlive any one connection, so the pane
/// keeps its token and frame channel through a resume.
struct SessionTask {
    app: AppHandle,
    token: String,
    events: super::routing::SessionEvents,
    rx: mpsc::Receiver<RdpControl>,
    frames: Arc<Mutex<FrameSink>>,
    closed_event: String,
    resize_event: String,
    cursor_event: String,
    reconnect_event: String,
    label: String,
    clipboard_stats: SharedClipboardStats,
    clipboard_settings: ClipboardSettings,
    redial: Result<RdpOpenArgs, &'static str>,
}

/// How a reconnect wait ended.
enum RedialOutcome {
    Dialed(Result<Box<Dialed>, DialError>),
    /// The operator closed the session, or its control channel went away.
    Closed(String),
}

/// One session, start to finish: run the pump; when it ends on a lost
/// transport, resume the same Windows session with the auto-reconnect
/// cookie ([`decide_reconnect`]); otherwise tell the pane why it closed.
async fn run_session(task: SessionTask, first: Dialed) {
    let SessionTask {
        app,
        token,
        events,
        mut rx,
        frames,
        closed_event,
        resize_event,
        cursor_event,
        reconnect_event,
        label,
        clipboard_stats,
        clipboard_settings,
        redial,
    } = task;
    let eligible = redial.as_ref().map(|_| ()).map_err(|why| *why);
    let max_attempts = RECONNECT_BACKOFF.len() as u32;
    let mut cookie: Option<ReconnectCookie> = None;
    let mut attempts: u32 = 0;
    let mut dialed = first;
    let mut resumed = false;

    let close_reason: String = 'session: loop {
        let started = tokio::time::Instant::now();
        let PumpEnd { reason, cause, width, height } = active_stage_loop(
            &events,
            dialed,
            &mut rx,
            &frames,
            &resize_event,
            &cursor_event,
            &label,
            &clipboard_stats,
            clipboard_settings,
            &mut cookie,
            resumed,
        )
        .await;
        if started.elapsed() >= RECONNECT_STABLE_AFTER {
            attempts = 0;
        }
        let mut reason = reason;
        loop {
            let (attempt, delay) = match decide_reconnect(cause, eligible, cookie.is_some(), attempts) {
                ReconnectDecision::Stop(None) => break 'session reason,
                ReconnectDecision::Stop(Some(why)) => break 'session format!("{reason}; not reconnecting: {why}"),
                ReconnectDecision::Retry { attempt, delay } => (attempt, delay),
            };
            // `decide_reconnect` retries only an eligible session holding a cookie.
            let (Ok(redial_args), Some(current)) = (redial.as_ref(), cookie.as_ref()) else {
                break 'session reason;
            };
            attempts = attempt;
            log::warn!(
                target: "audit",
                "session.reconnect: protocol=rdp token={token} attempt={attempt}/{max_attempts} \
                 outcome=attempting reason={reason:?}"
            );
            events
                .emit(&reconnect_event, ReconnectEvent::Reconnecting { attempt, max_attempts, reason: reason.clone() })
                .await;

            let desktop = desktop_for_redial(width, height);
            let redial_fut = async {
                tokio::time::sleep(delay).await;
                let dial_fut = dial(&app, redial_args, &token, Some(desktop), &clipboard_stats, Some(current));
                match tokio::time::timeout(RECONNECT_DIAL_TIMEOUT, dial_fut).await {
                    Ok(result) => result,
                    Err(_) => Err(DialError::transient(format!(
                        "rdp: reconnect did not complete within {}s",
                        RECONNECT_DIAL_TIMEOUT.as_secs()
                    ))),
                }
            };
            tokio::pin!(redial_fut);
            let outcome = loop {
                tokio::select! {
                    biased;
                    ctl = rx.recv() => match ctl {
                        Some(RdpControl::Close) => break RedialOutcome::Closed(
                            "operator closed the session while it was reconnecting".to_string(),
                        ),
                        None => break RedialOutcome::Closed("session control channel dropped".to_string()),
                        // No connection to send input to. A pane resized
                        // meanwhile re-sends its size on resume.
                        Some(_) => {}
                    },
                    result = &mut redial_fut => break RedialOutcome::Dialed(result.map(Box::new)),
                }
            };
            match outcome {
                RedialOutcome::Closed(why) => break 'session why,
                RedialOutcome::Dialed(Ok(next)) => {
                    log::info!(
                        target: "audit",
                        "session.reconnect: protocol=rdp token={token} attempt={attempt}/{max_attempts} outcome=resumed"
                    );
                    events
                        .emit(&reconnect_event, ReconnectEvent::Resumed { width: next.width, height: next.height })
                        .await;
                    dialed = *next;
                    resumed = true;
                    continue 'session;
                }
                RedialOutcome::Dialed(Err(e)) => {
                    log::warn!(
                        target: "audit",
                        "session.reconnect: protocol=rdp token={token} attempt={attempt}/{max_attempts} \
                         outcome=failed reason={:?}",
                        e.message
                    );
                    reason = format!("reconnect attempt {attempt} failed: {}", e.message);
                    if !e.transient {
                        break 'session reason;
                    }
                }
            }
        }
    };
    // Wiped here at the latest; an operator Disconnect lands here too.
    drop(cookie.take());

    log::info!("resource-connect/rdp: {label} closed — {close_reason}");
    // Replayed like the SSH worker's: the pump can end before a
    // freshly (re)attached pane has subscribed.
    let payload = super::ssh::ClosedPayload { reason: close_reason };
    events.emit(&closed_event, payload.clone()).await;
    tokio::spawn(async move {
        for delay in [200u64, 800, 2500] {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            events.emit(&closed_event, payload.clone()).await;
        }
    });
}

/// The desktop size a reconnect asks for: the session's last one,
/// clamped as a DisplayControl resize would be.
fn desktop_for_redial(width: u16, height: u16) -> DesktopSize {
    let (w, h) = MonitorLayoutEntry::adjust_display_size(u32::from(width), u32::from(height));
    DesktopSize { width: u16::try_from(w).unwrap_or(u16::MAX), height: u16::try_from(h).unwrap_or(u16::MAX) }
}

/// Reconcile a qualified username with the separate domain field.
///
/// With CredSSP on, sspi builds the identity from `(username, domain)` and
/// rejects a username that already carries a domain (`DOM\\user`, `user@dom`)
/// next to a non-empty domain with "mixed username format". `DOM\\user` wins
/// over the field (the qualifier is what the operator typed); a UPN is kept
/// as-is and the field dropped, since the UPN suffix is the domain.
fn normalize_logon(username: &str, domain: Option<&str>) -> (String, Option<String>) {
    if let Some((dom, user)) = username.split_once('\\') {
        return (user.to_owned(), Some(dom.to_owned()).filter(|d| !d.is_empty()));
    }
    if username.contains('@') {
        return (username.to_owned(), None);
    }
    (username.to_owned(), domain.filter(|d| !d.is_empty()).map(str::to_owned))
}

fn build_connector_config(args: &RdpOpenArgs) -> ConnectorConfig {
    let (norm_user, norm_domain) = normalize_logon(&args.username, args.domain.as_deref());
    // Smartcard auth requires CredSSP. A password session offers it next to
    // plain TLS so NLA-enforcing hosts connect; an empty password (Rustion
    // ticket, cookie redial) keeps it off — the bastion drives upstream auth.
    let (credentials, enable_credssp) = match &args.credential {
        RdpCredential::Password(pw) => {
            (Credentials::UsernamePassword { username: norm_user, password: pw.as_str().to_owned() }, !pw.is_empty())
        }
        RdpCredential::SmartCard(sc) => (
            Credentials::SmartCard {
                pin: sc.pin.clone(),
                config: Some(SmartCardIdentity {
                    certificate: sc.certificate_der.clone(),
                    // Synthetic reader / container / CSP names —
                    // the AD-side checks the cert itself, not the
                    // reader, so any plausible label works. We
                    // surface "BastionVault" so server-side audit
                    // logs name what minted the credential.
                    reader_name: "BastionVault Virtual SmartCard".to_owned(),
                    container_name: "bv-rdp".to_owned(),
                    csp_name: "Microsoft Base Smart Card Crypto Provider".to_owned(),
                    // Emulated card: the connector parses the DER (PKCS#8,
                    // then PKCS#1) and wipes its copy on drop.
                    key: SmartCardKey::Emulated(sc.private_key_der.clone()),
                }),
            },
            true,
        ),
    };
    ConnectorConfig {
        credentials,
        domain: norm_domain,
        enable_tls: true,
        enable_credssp,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_layout: 0,
        keyboard_functional_keys_count: 12,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize { width: 1024, height: 600 },
        // Single logical monitor: `desktop_size` above already
        // describes it, and the DisplayControl resize path sends its
        // own monitor layout per activation.
        monitor_layout: None,
        // Client Core Data fields the previous connector (0.10) filled
        // in itself; these keep its values: physical size 0x0, orientation
        // derived from `desktop_size`, device scale 100, no per-monitor
        // extended data, absolute mouse input, RDP 5+ announced.
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        rdp_version: RdpVersion::V5_PLUS,
        // Standard RDP Security (`PROTOCOL_RDP`, no enhanced flags)
        // stays off. It only takes effect when both `enable_tls` and
        // `enable_credssp` are false; `enable_tls` is unconditionally
        // true above, so this is belt-and-braces. ironrdp only
        // implements the ENCRYPTION_LEVEL_NONE variant, which has no
        // business on a TCP session to a bastion-reached host.
        enable_standard_rdp_security: false,
        // LAN profile. The GUI's own transport is either a local
        // socket or a Rustion-brokered tunnel, and this only tunes
        // the server's bandwidth heuristics; `Autodetect` would let
        // the server run its own probe and pick worse defaults on a
        // brokered link that looks lossy.
        connection_type: ConnectionType::Lan,
        // No microphone redirection. `enable_audio_playback` is
        // already false below; capture is the one that would push
        // client-side audio *to* the server, so it stays off
        // explicitly rather than by omission.
        enable_audio_capture: false,
        // No RemoteApp/RAIL: this is a full-desktop session. The
        // support level must stay empty while the mode is off — the
        // connector requires SUPPORTED only when it is on.
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
        bitmap: None,
        client_build: 0,
        client_name: "BastionVault".to_owned(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        // Bulk compression (MS-RDPBCGR 3.1.8). Advertised, not
        // imposed: the server echoes what it will use in the
        // Demand Active exchange and `ActiveStage` builds a
        // decompressor only for that. See
        // [`DEFAULT_BULK_COMPRESSION`].
        compression_type: args.bulk_compression,
        multitransport_flags: None,
        #[cfg(target_os = "macos")]
        platform: MajorPlatformType::MACINTOSH,
        #[cfg(target_os = "linux")]
        platform: MajorPlatformType::UNIX,
        #[cfg(target_os = "windows")]
        platform: MajorPlatformType::WINDOWS,
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        platform: MajorPlatformType::UNIX,
        // Process the server's Pointer Update PDUs. The Pointer
        // capability set is advertised either way — ironrdp sends a
        // non-zero pointer cache size unconditionally — so the
        // updates were already on the wire and being dropped in
        // `process_pointer_update`, which is why the canvas cursor
        // never changed shape on a window edge. Turning this on costs
        // no extra bandwidth; it only stops us discarding what the
        // server already sends.
        enable_server_pointer: true,
        // Phase 7.4: Rustion-routed sessions carry the ticket in the
        // X.224 cookie slot; the bastion consumes it at the Connection
        // Request stage and skips local auth. None on the direct path
        // keeps ironrdp's default behaviour (username cookie).
        //
        // `cookie`, not `routing_token`: the two write different
        // prefixes — `Cookie: mstshash=` vs `Cookie: msts=` — and
        // Rustion's gateway only scans for `mstshash=`. Sending the
        // ticket as a routing token made every bastion-routed RDP
        // session fail with `user=unknown, method=rdp-cookie,
        // reason=invalid username or password`, observable only in the
        // bastion's log because it drops the socket without an RDP
        // error PDU.
        request_data: args.ticket_cookie.as_ref().map(|t| NegoRequestData::cookie(t.clone())),
        // INFO_AUTOLOGON (MS-RDPBCGR 2.2.1.11.1.1). Password sessions
        // run TLS-only (no CredSSP), so the Client Info PDU is the only
        // place the password reaches the server — and without this flag
        // Windows ignores it and shows its own logon screen with just the
        // username filled in. An empty password (the Rustion-ticketed
        // path, where the bastion drives upstream auth) would make the
        // server attempt a blank-password logon, so it stays off there.
        // Smart-card sessions authenticate inside CredSSP and are not
        // affected.
        autologon: matches!(&args.credential, RdpCredential::Password(pw) if !pw.is_empty()),
        // No audio anywhere (INFO_NOAUDIOPLAYBACK), as before.
        audio_playback_mode: Some(AudioPlaybackMode::Disabled),
        #[expect(
            deprecated,
            reason = "a Config literal must still name the legacy field; `audio_playback_mode` above takes precedence"
        )]
        enable_audio_playback: false,
        // Accelerated, not software. Software rendering composites the
        // sprite into the `DecodedImage`, which would make the cursor
        // travel in the frame stream — one round trip of lag per move,
        // and it only redraws when the *server* sends a pointer
        // position, which it does not do for ordinary mouse motion.
        // Accelerated hands us the sprite as an `UpdateKind::
        // PointerBitmap` with non-premultiplied alpha, which is what
        // [`cursor_update_from`] forwards to the canvas.
        pointer_software_rendering: false,
        // Default off: ironrdp's default already disables full-
        // window-drag + menu animations and enables font smoothing.
        // Operators can opt in per-profile to *also* disable
        // wallpaper / theming / cursor shadow / cursor settings,
        // trading a blander desktop for less repaint bandwidth.
        performance_flags: if args.aggressive_performance {
            PerformanceFlags::DISABLE_WALLPAPER
                | PerformanceFlags::DISABLE_FULLWINDOWDRAG
                | PerformanceFlags::DISABLE_MENUANIMATIONS
                | PerformanceFlags::DISABLE_THEMING
                | PerformanceFlags::DISABLE_CURSOR_SHADOW
                | PerformanceFlags::DISABLE_CURSORSETTINGS
                | PerformanceFlags::ENABLE_FONT_SMOOTHING
        } else {
            PerformanceFlags::default()
        },
        // EGFX ACTIVATION SITE — the connector carries the flag as of
        // IronRDP 0.17. Deliberately `false` here and turned on by the
        // caller *only* in the branch that actually registers the
        // graphics channel, which additionally requires the
        // `rdp_egfx` feature and a loaded OpenH264 decoder.
        //
        // Advertising `RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL` from
        // `args.enable_egfx` alone would be a trap: a Windows server
        // that sees it may abandon Bitmap Updates and send H.264 we
        // cannot decode, which is a frozen desktop rather than a
        // degraded one. See `build_h264_decoder` and
        // [`EGFX_EARLY_CAPABILITY_AVAILABLE`].
        support_dyn_vc_gfx_protocol: false,
        desktop_scale_factor: 0,
        hardware_id: None,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
    }
}

/// Async `NetworkClient` wrapper over sspi's blocking
/// `ReqwestNetworkClient`. CredSSP smartcard auth (Kerberos
/// PKINIT) suspends the connector to discover the realm's KDC
/// over the network; that's when this trait gets invoked. Each
/// call delegates to sspi's blocking client via
/// `tokio::task::spawn_blocking` so we don't park the runtime —
/// the network round-trip is short, but blocking on it from the
/// pump task would still freeze the spawned WebviewWindow.
struct CredSspNetworkClient {
    inner: sspi::network_client::reqwest_network_client::ReqwestNetworkClient,
}

impl CredSspNetworkClient {
    fn new() -> Self {
        Self { inner: sspi::network_client::reqwest_network_client::ReqwestNetworkClient }
    }
}

impl NetworkClient for CredSspNetworkClient {
    fn send(
        &mut self,
        request: &ironrdp::connector::sspi::generator::NetworkRequest,
    ) -> impl std::future::Future<Output = ironrdp::connector::ConnectorResult<Vec<u8>>> {
        // Clone the request so the task closure owns it; the
        // borrow lives only as long as `send`.
        let req = request.clone();
        let client = self.inner.clone();
        async move {
            let result = tokio::task::spawn_blocking(move || sspi::network_client::NetworkClient::send(&client, &req))
                .await
                .map_err(|e| {
                    let msg = format!("rdp: network task: {e}");
                    log::error!("{msg}");
                    ironrdp::connector::general_err!("rdp: network task")
                })?;
            result.map_err(|e| {
                let msg = format!("rdp: network: {e}");
                log::error!("{msg}");
                ironrdp::connector::general_err!("rdp: network")
            })
        }
    }
}

/// The pump's clipboard inbox: an `UnboundedReceiver` that knows
/// when it has stopped being a valid `select!` branch.
///
/// `UnboundedReceiver::recv()` resolves to `None` *immediately, and
/// on every subsequent poll*, once the last sender is dropped — it
/// does not park. The pump's `select!` is `biased`, and this branch
/// sits ahead of `framed.read_pdu()`, so an ungated branch is not a
/// harmless no-op: it is ready on every iteration, and `read_pdu` is
/// never polled at all. That starves the session outright. The
/// desktop stays black because no graphics PDU is ever read, the
/// DisplayControl reply to a resize is never consumed, the operator's
/// keystrokes still reach the wire (input is the branch *above* this
/// one) but nothing comes back, and the task spins a core at 100 %
/// until the server gives up and the socket sits in `CLOSE_WAIT`.
/// The session log line for such a session reads `0 pdus`.
///
/// Every session hits this, not just an unlucky one: with redirection
/// off — the default — nothing ever holds a sender, so the inbox is
/// closed before the pump's first iteration.
///
/// So: close the inbox the first time it yields `None`, and gate the
/// branch on [`Self::is_open`] from then on. A clipboard bridge that
/// goes away mid-session is not a reason to end the session, which is
/// why this is a gate rather than a `break`.
struct ClipboardInbox {
    rx: mpsc::UnboundedReceiver<ClipboardMessage>,
    open: bool,
}

impl ClipboardInbox {
    fn new(rx: mpsc::UnboundedReceiver<ClipboardMessage>) -> Self {
        Self { rx, open: true }
    }

    /// False once the channel has no senders left. The pump copies
    /// this out before the `select!` and uses it as the branch's
    /// precondition, the same way it copies `flush_at` into
    /// `deadline`.
    fn is_open(&self) -> bool {
        self.open
    }

    /// Cancel safe: delegates to `UnboundedReceiver::recv`, which is,
    /// and only touches `open` after the inner future has resolved.
    async fn recv(&mut self) -> Option<ClipboardMessage> {
        let msg = self.rx.recv().await;
        if msg.is_none() {
            self.open = false;
        }
        msg
    }
}

/// The active-stage pump.
///
/// One tokio task per session. Three things race in the `select!`:
/// operator input (highest priority — a keystroke must not wait
/// behind a screen repaint), the frame-flush deadline, and the next
/// server PDU. `Framed::read_pdu` documents itself as cancel safe,
/// which is what makes the flush timer legal here: dropping the
/// read future leaves any partial data in the `Framed` buffer.
#[allow(clippy::too_many_arguments)]
async fn active_stage_loop(
    events: &super::routing::SessionEvents,
    dialed: Dialed,
    rx: &mut mpsc::Receiver<RdpControl>,
    frames: &Mutex<FrameSink>,
    resize_event: &str,
    cursor_event: &str,
    label: &str,
    clipboard_stats: &SharedClipboardStats,
    clipboard_settings: ClipboardSettings,
    // The session's auto-reconnect cookie, kept current here and read
    // by [`run_session`] once the connection ends.
    cookie: &mut Option<ReconnectCookie>,
    // This connection resumed a dropped one: repaint the pane in full.
    resumed: bool,
) -> PumpEnd {
    let Dialed { mut framed, connection_result, mut width, mut height, mut egfx_rx, clipboard_rx } = dialed;
    // `clipboard_rx` is always present, even with clipboard redirection
    // off, so the `select!` branch below stays free of an `Option`
    // borrow. With redirection off nothing holds a sender, so the
    // branch is *permanently ready* with `None` from the first poll —
    // which is why it is gated on `clipboard_open`. See [`ClipboardInbox`].
    let mut clipboard_rx = ClipboardInbox::new(clipboard_rx);
    let mut image = DecodedImage::new(ironrdp::graphics::image_processing::PixelFormat::RgbA32, width, height);
    // Captured before the builder consumes the rest of the result:
    // the reactivation sequence is now minted from a factory the
    // connection result carries, rather than being handed to us
    // inside the `DeactivateAll` output.
    let activation_factory = connection_result.activation_factory;
    let mut active_stage = ActiveStageBuilder {
        static_channels: connection_result.static_channels,
        user_channel_id: connection_result.user_channel_id,
        io_channel_id: connection_result.io_channel_id,
        message_channel_id: connection_result.message_channel_id,
        share_id: connection_result.share_id,
        // ironrdp now owns the bulk decompressor and builds it from
        // this, keeping its history across a reactivation. That is
        // why this crate no longer depends on `ironrdp-bulk`: there
        // is nothing left for us to construct by hand.
        compression_type: connection_result.compression_type,
        enable_server_pointer: connection_result.enable_server_pointer,
        pointer_software_rendering: connection_result.pointer_software_rendering,
    }
    .build();

    // EGFX compositing target. Allocated regardless so
    // `current_surface` always has something to point at; it stays
    // inert — and the packer keeps reading the `DecodedImage` —
    // until the first Graphics Pipeline update actually composites
    // into it. See `apply_egfx_event`.
    let mut egfx_fb = EgfxFramebuffer::new(width, height);

    let mut dirty = Dirty::default();
    // Deadline for the next flush, armed the moment damage first
    // arrives and disarmed by the flush itself. `None` means "no
    // pending damage", so an idle session parks on `read_pdu` with
    // no timer churn at all.
    let mut flush_at: Option<tokio::time::Instant> = None;

    let mut stats = PumpStats::default();
    let mut stats_baseline = PumpStats::default();
    let session_start = tokio::time::Instant::now();
    // When the server last sent anything. Logged on close: a server
    // that went quiet seconds before the drop reads differently from
    // one cut off mid-stream.
    let mut last_pdu_at = session_start;
    // Actual wall time covered by the pending window, not the
    // nominal interval: the timer branch can be late when the pump
    // is busy, and a late tick would otherwise inflate the reported
    // frame rate.
    let mut stats_since = session_start;
    let mut stats_at = session_start + STATS_INTERVAL;
    // The canvas asks for the window's size as soon as it mounts, which
    // is before the server has opened the DisplayControl channel. Keep
    // the latest such request (already clamped) and send it once the
    // channel is up, so the session takes the window's size from the
    // start instead of on the operator's first manual resize.
    let mut pending_resize: Option<(u32, u32)> = None;
    if resumed {
        dirty.mark_full();
        flush_at = Some(tokio::time::Instant::now());
        events.emit(resize_event, ResizePayload { width, height }).await;
    }

    // Every way out of the pump names why. The pane shows this in its
    // header, so an operator can tell "the server logged me off" from
    // "the socket died" without the GUI's stderr — which a Finder- or
    // Start-menu-launched app does not have.
    let exit: PumpExit = 'pump: loop {
        // Copied out so the `select!` branches below can reassign
        // `flush_at` without holding a borrow across the await.
        let deadline = flush_at;
        // Same reason, and the branch *must* be gated: see
        // [`ClipboardInbox`]. Without this the clipboard branch is
        // ready on every iteration and `read_pdu` below it never runs.
        let clipboard_live = clipboard_rx.is_open();
        tokio::select! {
            biased;
            ctl = rx.recv() => {
                match ctl {
                    Some(RdpControl::Close) => break 'pump PumpExit::Ended("operator closed the session".to_string()),
                    None => break 'pump PumpExit::Ended("session control channel dropped".to_string()),
                    Some(RdpControl::Repaint) => {
                        // Window attached or reloaded. Paint everything,
                        // now rather than on the next server update —
                        // an idle desktop produces no PDUs and the
                        // canvas would stay blank.
                        dirty.mark_full();
                        flush_at = Some(tokio::time::Instant::now());
                    }
                    Some(RdpControl::Resize { width: rw, height: rh }) => {
                        // Clamp to the DisplayControl-permitted range
                        // before asking ironrdp to encode the monitor
                        // layout PDU. The server replies with a
                        // DeactivateAll, which the pdu-read branch
                        // below converts into a reactivation sequence
                        // + framebuffer resize.
                        let (cw, ch) = MonitorLayoutEntry::adjust_display_size(
                            u32::from(rw),
                            u32::from(rh),
                        );
                        match active_stage.encode_resize(cw, ch, None, None) {
                            Some(Ok(frame)) => {
                                pending_resize = None;
                                if let Err(e) = framed.write_all(&frame).await {
                                    break 'pump PumpExit::WriteFailed(format!("connection lost (write resize: {e})"));
                                }
                                log::info!("rdp: sent resize {cw}x{ch}");
                            }
                            Some(Err(e)) => {
                                pending_resize = None;
                                log::warn!("rdp: encode_resize: {e:?}");
                            }
                            None => {
                                // The DVC isn't open yet, or the server
                                // never advertises DisplayControl. Keep
                                // the request: it is sent after the next
                                // PDU that opens the channel. If the
                                // channel never opens the canvas stays
                                // at the negotiated resolution and the
                                // frontend letterboxes it.
                                log::debug!(
                                    "rdp: resize {rw}x{rh} deferred (DisplayControl not open yet)"
                                );
                                pending_resize = Some((cw, ch));
                            }
                        }
                    }
                    Some(other) => {
                        if let Some(pdu) = control_to_fastpath(other) {
                            let mut buf = WriteBuf::new();
                            if let Err(e) = encode_buf(&pdu, &mut buf) {
                                log::warn!("rdp: encode fast-path input: {e:?}");
                                continue;
                            }
                            if let Err(e) = framed.write_all(buf.filled()).await {
                                break 'pump PumpExit::WriteFailed(format!("connection lost (write input: {e})"));
                            }
                        }
                    }
                }
            }
            () = async move {
                match deadline {
                    Some(at) => tokio::time::sleep_until(at).await,
                    // Unreachable — the branch is disabled when
                    // `deadline` is None — but `select!` still needs a
                    // future of the same type here.
                    None => std::future::pending().await,
                }
            }, if deadline.is_some() => {
                flush_frame(frames, current_surface(&image, &egfx_fb), &mut dirty, width, height, &mut stats);
                flush_at = None;
            }
            _ = tokio::time::sleep_until(stats_at) => {
                let now = tokio::time::Instant::now();
                stats.log_delta(&mut stats_baseline, label, (now - stats_since).as_secs_f64());
                if clipboard_settings.direction.enabled() {
                    log_clipboard_stats(clipboard_stats, label, clipboard_settings);
                    // Piggybacks on this tick rather than arming a
                    // timer of its own: `drive_timeouts` expires the
                    // clipboard locks and stale file-contents requests
                    // the processor tracks for file copy. Our own
                    // per-request timeout lives on the bridge thread.
                    if let Some(cliprdr) = active_stage.get_svc_processor_mut::<CliprdrClient>() {
                        match cliprdr.drive_timeouts() {
                            Ok(messages) => {
                                match active_stage.process_svc_processor_messages(messages) {
                                    Ok(frame) if !frame.is_empty() => {
                                        if let Err(e) = framed.write_all(&frame).await {
                                            break 'pump PumpExit::WriteFailed(format!("connection lost (write clipboard: {e})"));
                                        }
                                    }
                                    Ok(_) => {}
                                    Err(e) => log::warn!("rdp clipboard: encode timeout cleanup: {e:?}"),
                                }
                            }
                            Err(e) => log::warn!("rdp clipboard: timeout cleanup failed: {e:?}"),
                        }
                    }
                }
                stats_since = now;
                stats_at = now + STATS_INTERVAL;
            }
            msg = clipboard_rx.recv(), if clipboard_live => {
                // The bridge thread and the backend both post here.
                // `None` means the session's clipboard bridge is gone,
                // which is not a reason to end the session — the
                // desktop keeps working without a clipboard. The
                // `recv` above has already latched the inbox closed,
                // so `clipboard_live` disables this branch from the
                // next iteration on and `read_pdu` gets polled again.
                let Some(msg) = msg else {
                    continue;
                };
                match encode_clipboard_message(&mut active_stage, msg) {
                    Ok(Some(frame)) => {
                        if let Err(e) = framed.write_all(&frame).await {
                            break 'pump PumpExit::WriteFailed(format!("connection lost (write clipboard: {e})"));
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        // A clipboard protocol error must not take the
                        // session down with it.
                        log::warn!("rdp clipboard: {e}");
                        if let Ok(mut s) = clipboard_stats.lock() {
                            s.errors += 1;
                        }
                    }
                }
            }
            pdu = framed.read_pdu() => {
                let (action, payload) = match pdu {
                    Ok(v) => v,
                    Err(e) => break 'pump PumpExit::ReadFailed(e),
                };
                stats.pdus += 1;
                last_pdu_at = tokio::time::Instant::now();
                stats.wire_bytes_in += payload.len() as u64;
                let outputs = match active_stage.process(&mut image, action, &payload, framed.last_read_at()) {
                    Ok(v) => v,
                    Err(e) => break 'pump PumpExit::Ended(format!("RDP protocol error: {}", e.report())),
                };
                let mut response_frames: Vec<Vec<u8>> = Vec::new();
                let mut reactivation: Option<
                    Box<ironrdp::connector::connection_activation::ConnectionActivationSequence>,
                > = None;
                for out in outputs {
                    match out {
                        ActiveStageOutput::GraphicsUpdate(rect) => {
                            stats.graphics_updates += 1;
                            stats.graphics_pixel_bytes += rect_pixel_bytes(&rect, width, height);
                            dirty.add(rect, width, height);
                        }
                        ActiveStageOutput::ResponseFrame(frame) => response_frames.push(frame),
                        // Pointer shape, out of band from the frame
                        // stream. ironrdp emits these in order —
                        // `Hidden` immediately followed by the sprite
                        // for a cache hit — and Tauri preserves event
                        // order per window, so the canvas ends on the
                        // right shape either way.
                        ActiveStageOutput::PointerBitmap(pointer) => {
                            let update = cursor_update_from(&pointer).unwrap_or(CursorUpdate::Default);
                            events.emit(cursor_event, update).await;
                        }
                        ActiveStageOutput::PointerHidden => {
                            events.emit(cursor_event, CursorUpdate::Hidden).await;
                        }
                        ActiveStageOutput::PointerDefault => {
                            events.emit(cursor_event, CursorUpdate::Default).await;
                        }
                        // Server-initiated pointer warp (snap-to-
                        // default-button and friends). A webview
                        // cannot move the host cursor, so there is
                        // nothing honest to do with it; the shape
                        // updates above are what the operator sees.
                        ActiveStageOutput::PointerPosition { .. } => {}
                        ActiveStageOutput::DeactivateAll => {
                            // The server replies with DeactivateAll
                            // after every successful resize request.
                            // The variant no longer carries the
                            // sequence, so mint one from the factory;
                            // after we've flushed any pending response
                            // frames we drive it to Finalized, swap in
                            // the new framebuffer and tell the frontend
                            // the new size.
                            reactivation = Some(Box::new(activation_factory.create()));
                        }
                        ActiveStageOutput::Terminate(reason) => {
                            for frame in response_frames {
                                let _ = framed.write_all(&frame).await;
                            }
                            break 'pump PumpExit::Ended(format!("server ended the session: {}", reason.description()));
                        }
                        out @ (ActiveStageOutput::AutoReconnectCookie(_) | ActiveStageOutput::AutoReconnectFailed) => {
                            if let Some(reason) = track_reconnect_cookie(out, cookie, label) {
                                break 'pump PumpExit::Ended(reason);
                            }
                        }
                        // Logged by name only: an auto-reconnect cookie is a
                        // credential and must never reach the log.
                        other => log::info!("rdp: ignored server output {}", active_output_name(&other)),
                    }
                }
                for frame in response_frames {
                    // Labelled: a bare `break` here would leave only this
                    // `for`, and the pump would carry on over a dead socket.
                    if let Err(e) = framed.write_all(&frame).await {
                        break 'pump PumpExit::WriteFailed(format!("connection lost (write response: {e})"));
                    }
                }
                // Drive the deactivation-reactivation sequence to
                // completion *before* the next read_pdu() — the next
                // server PDU is the first capabilities-exchange step,
                // which `single_sequence_step_read` consumes on our
                // behalf. On completion we swap in the new
                // framebuffer + fastpath processor and tell the
                // frontend the new size; any damage accumulated in
                // this round targets the old framebuffer and is
                // replaced by a full repaint.
                if let Some(mut seq) = reactivation {
                    match run_reactivation(&mut framed, &mut active_stage, &mut seq).await {
                        Ok(new_size) => {
                            width = new_size.width;
                            height = new_size.height;
                            image = DecodedImage::new(
                                ironrdp::graphics::image_processing::PixelFormat::RgbA32,
                                width,
                                height,
                            );
                            egfx_fb.resize(width, height);
                            events.emit(resize_event, ResizePayload { width, height }).await;
                            // The frame header carries the desktop size
                            // too, so the canvas can resize itself off
                            // the next frame even if this event loses
                            // the race. Repaint in full: the new
                            // framebuffer is blank.
                            dirty.mark_full();
                            flush_at = Some(tokio::time::Instant::now());
                            log::info!(
                                "rdp: reactivated at {width}x{height} after DisplayControl resize"
                            );
                        }
                        Err(e) => break 'pump PumpExit::Ended(format!("display reactivation failed: {e}")),
                    }
                    continue;
                }
                // A resize asked for before DisplayControl opened. Each
                // server PDU may be the one that opens it; once
                // `encode_resize` returns a frame, send it and stop.
                if let Some((cw, ch)) = pending_resize {
                    match active_stage.encode_resize(cw, ch, None, None) {
                        Some(Ok(frame)) => {
                            pending_resize = None;
                            if let Err(e) = framed.write_all(&frame).await {
                                break 'pump PumpExit::WriteFailed(format!("connection lost (write resize: {e})"));
                            }
                            log::info!("rdp: sent deferred resize {cw}x{ch}");
                        }
                        Some(Err(e)) => {
                            pending_resize = None;
                            log::warn!("rdp: encode deferred resize: {e:?}");
                        }
                        None => {}
                    }
                }
                // Drain whatever the EGFX handler produced while
                // `process` was routing this PDU through the DVC.
                if let Some(rx) = egfx_rx.as_mut() {
                    while let Ok(event) = rx.try_recv() {
                        if let Some(size) = apply_egfx_event(event, &mut egfx_fb, &mut dirty, &mut width, &mut height) {
                            events.emit(resize_event, size).await;
                        }
                    }
                }
                if !dirty.is_empty() && flush_at.is_none() {
                    flush_at = Some(tokio::time::Instant::now() + FRAME_INTERVAL);
                }
            }
        }
    };
    let (reason, cause) = match exit {
        PumpExit::Ended(reason) => (reason, EndCause::Final),
        PumpExit::ReadFailed(e) => (describe_read_error(&e), read_error_cause(e.kind())),
        // A write is often what notices first that the server hung up,
        // and Windows usually says why just before it does (Set Error
        // Info, MCS disconnect). Read what is left on the socket before
        // settling for "broken pipe".
        PumpExit::WriteFailed(write_error) => {
            match trailing_disconnect_reason(&mut framed, &mut active_stage, &mut image).await {
                Ok(server) => (format!("server ended the session: {server} (then {write_error})"), EndCause::Final),
                Err(socket) => (format!("{write_error}; socket then: {socket}"), EndCause::TransportLost),
            }
        }
    };
    log::info!(
        "resource-connect/rdp: {label} connection ended — {reason} (last server PDU {:.1}s before)",
        last_pdu_at.elapsed().as_secs_f64()
    );
    stats.log_session_total(label, session_start);
    PumpEnd { reason, cause, width, height }
}

/// How one connection's pump ended, for [`run_session`].
struct PumpEnd {
    reason: String,
    cause: EndCause,
    /// The desktop size at the end, which a reconnect asks for again.
    width: u16,
    height: u16,
}

/// How the active-stage pump ended. A failed write is kept apart
/// because the server's own reason may still be readable; a failed
/// read keeps its error so [`read_error_cause`] can classify it.
enum PumpExit {
    Ended(String),
    ReadFailed(std::io::Error),
    WriteFailed(String),
}

/// How long to keep reading for a disconnect reason after a write
/// failed. Long enough for PDUs already in flight, short enough that a
/// silent drop still closes the pane promptly.
const TRAILING_REASON_WINDOW: Duration = Duration::from_secs(1);

/// Reads whatever the server sent before the connection broke and
/// returns its disconnect reason. Without one, `Err` says how the
/// socket ended: a clean EOF means the server's TCP stack closed it, a
/// reset points at an abortive close — the server killing the
/// connection, or a firewall/VPN in between.
async fn trailing_disconnect_reason<S>(
    framed: &mut TokioFramed<S>,
    active_stage: &mut ActiveStage,
    image: &mut DecodedImage,
) -> Result<String, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
{
    let deadline = tokio::time::Instant::now() + TRAILING_REASON_WINDOW;
    let mut drained = 0u32;
    loop {
        let (action, payload) = match tokio::time::timeout_at(deadline, framed.read_pdu()).await {
            Err(_) => return Err(format!("nothing more within 1s after {drained} pdu(s)")),
            Ok(Err(e)) => return Err(format!("{} after {drained} pdu(s)", describe_socket_end(&e))),
            Ok(Ok(v)) => v,
        };
        drained += 1;
        let outputs = active_stage
            .process(image, action, &payload, framed.last_read_at())
            .map_err(|e| format!("undecodable pdu: {}", e.report()))?;
        for out in outputs {
            if let ActiveStageOutput::Terminate(reason) = out {
                return Ok(reason.description());
            }
        }
    }
}

/// Short form of how a read ended, for the trailing-reason report.
fn describe_socket_end(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::UnexpectedEof => "clean EOF (server closed TCP)".to_string(),
        std::io::ErrorKind::ConnectionReset => "reset (RST)".to_string(),
        _ => format!("read error ({e})"),
    }
}

/// Variant name of a server output the pump does not act on. Never
/// formats the payload: some variants carry credentials.
fn active_output_name(out: &ActiveStageOutput) -> &'static str {
    match out {
        ActiveStageOutput::MonitorLayout(_) => "MonitorLayout",
        ActiveStageOutput::WindowingOrders(_) => "WindowingOrders",
        ActiveStageOutput::SaveSessionInfo { .. } => "SaveSessionInfo",
        ActiveStageOutput::MultitransportRequest(_) => "MultitransportRequest",
        ActiveStageOutput::AutoDetect(_) => "AutoDetect",
        ActiveStageOutput::AutoReconnectCookie(_) => "AutoReconnectCookie",
        ActiveStageOutput::AutoReconnectFailed => "AutoReconnectFailed",
        _ => "other",
    }
}

/// Operator-facing text for a failed server read. A clean EOF is the
/// common case and the least informative one, so say what it usually
/// means instead of printing `UnexpectedEof`.
fn describe_read_error(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::UnexpectedEof => "server closed the connection without an RDP disconnect reason \
             (idle/session timeout, network drop, or a bastion/firewall in between)"
            .to_string(),
        std::io::ErrorKind::ConnectionReset => format!("connection reset by peer ({e})"),
        std::io::ErrorKind::TimedOut => format!("connection timed out ({e})"),
        _ => format!("connection lost ({e})"),
    }
}

/// RGBA byte count a damage rect covers, clamped to the desktop.
/// Used only for the compression-ratio denominator in [`PumpStats`].
fn rect_pixel_bytes(rect: &InclusiveRectangle, width: u16, height: u16) -> u64 {
    if width == 0 || height == 0 || rect.left >= width || rect.top >= height {
        return 0;
    }
    let right = rect.right.min(width - 1);
    let bottom = rect.bottom.min(height - 1);
    if right < rect.left || bottom < rect.top {
        return 0;
    }
    u64::from(right - rect.left + 1) * u64::from(bottom - rect.top + 1) * 4
}

/// Pack the accumulated damage into one binary message and push it
/// down the session's IPC channel.
///
/// Wire format, little-endian, one message per flush:
///
/// ```text
///   0      u8    version (FRAME_WIRE_VERSION)
///   1      u8    flags   (bit 0: full-desktop repaint)
///   2..4   u16   rect count
///   4..6   u16   desktop width
///   6..8   u16   desktop height
///   8..    rect count × { u16 x, u16 y, u16 w, u16 h }
///   ...          row-packed RGBA for each rect, in rect order
/// ```
///
/// The desktop size travels in every frame on purpose. The `resize`
/// Tauri event and this channel are separate transports, so the
/// event can lose the race against the first post-reactivation
/// frame; a header the frontend can size its canvas from cannot.
///
/// All rects are packed from the same `DecodedImage` at the same
/// instant, so overlapping rects carry identical pixels and the
/// order they are applied in does not matter.
fn flush_frame(
    frames: &Mutex<FrameSink>,
    surface: SurfaceView<'_>,
    dirty: &mut Dirty,
    width: u16,
    height: u16,
    stats: &mut PumpStats,
) {
    // Poison here would mean a previous holder panicked while doing
    // nothing but a channel send; the guarded state is two plain
    // fields with no invariant to violate, so recovering beats
    // killing the session.
    let mut sink = match frames.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let Some(channel) = sink.channel.as_ref() else {
        // No window attached yet. Drop the damage rather than grow a
        // backlog — `needs_full` is still set, so whatever the
        // desktop looks like when the window does attach is painted
        // whole.
        stats.frames_dropped_no_sink += 1;
        dirty.clear();
        return;
    };

    let full = sink.needs_full || dirty.full;
    let full_rect =
        InclusiveRectangle { left: 0, top: 0, right: width.saturating_sub(1), bottom: height.saturating_sub(1) };
    let rects: &[InclusiveRectangle] = if full { std::slice::from_ref(&full_rect) } else { &dirty.rects };
    if rects.is_empty() || width == 0 || height == 0 {
        dirty.clear();
        return;
    }

    let pixel_bytes: usize = rects.iter().map(rect_dims).map(|(w, h)| usize::from(w) * usize::from(h) * 4).sum();
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + rects.len() * FRAME_RECT_LEN + pixel_bytes);
    out.push(FRAME_WIRE_VERSION);
    out.push(if full { FRAME_FLAG_FULL } else { 0 });
    // `rects` is at most MAX_DIRTY_RECTS + 1, so the u16 cast cannot
    // truncate.
    out.extend_from_slice(&(rects.len() as u16).to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    for rect in rects {
        let (w, h) = rect_dims(rect);
        out.extend_from_slice(&rect.left.to_le_bytes());
        out.extend_from_slice(&rect.top.to_le_bytes());
        out.extend_from_slice(&w.to_le_bytes());
        out.extend_from_slice(&h.to_le_bytes());
    }
    for rect in rects {
        let (w, h) = rect_dims(rect);
        pack_subrect(surface, rect.left, rect.top, w, h, &mut out);
    }

    stats.frames_sent += 1;
    stats.rects_sent += rects.len() as u64;
    stats.pixel_bytes_sent += pixel_bytes as u64;

    if let Err(e) = channel.send(InvokeResponseBody::Raw(out)) {
        // The window went away between attach and now. Drop the
        // channel so subsequent flushes take the no-sink path
        // instead of erroring once per frame.
        stats.send_errors += 1;
        log::debug!("rdp: frame channel send failed ({e}); detaching sink");
        sink.channel = None;
        sink.needs_full = true;
        dirty.clear();
        return;
    }
    sink.needs_full = false;
    dirty.clear();
}

/// Inclusive rect → (width, height).
fn rect_dims(rect: &InclusiveRectangle) -> (u16, u16) {
    (rect.right - rect.left + 1, rect.bottom - rect.top + 1)
}

/// Drive the connection-activation state machine to `Finalized`
/// after a DeactivateAll, then return the new desktop size and
/// hand the renegotiated channel/pointer settings to
/// `ActiveStage::reactivate`. Mirrors the reference client's
/// reactivation handler in `ironrdp-client/src/rdp.rs`.
///
/// The bulk decompressor is no longer our problem. `reactivate`
/// rebuilds the fast-path processor internally from the
/// compression type the original connect negotiated, and *retains*
/// the decompression history rather than starting a fresh one —
/// the server signals any reset per update with `PACKET_FLUSHED` /
/// `PACKET_AT_FRONT`. Before IronRDP 0.17 this function had to
/// build a `BulkCompressor` by hand and pass it to
/// `set_fastpath_processor`, which is what the `ironrdp-bulk`
/// dependency existed for; both are gone.
///
/// `reactivate` also re-validates the server's negotiated static
/// virtual channel chunk size and returns `false` rather than
/// installing a processor built on a bad one.
async fn run_reactivation<S>(
    framed: &mut TokioFramed<S>,
    active_stage: &mut ActiveStage,
    seq: &mut ironrdp::connector::connection_activation::ConnectionActivationSequence,
) -> Result<DesktopSize, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
{
    let mut buf = WriteBuf::new();
    loop {
        buf.clear();
        let written =
            single_sequence_step_read(framed, seq, &mut buf).await.map_err(|e| format!("reactivation step: {e:?}"))?;
        if written.size().is_some() {
            framed.write_all(buf.filled()).await.map_err(|e| format!("reactivation write: {e:?}"))?;
        }
        if let ConnectionActivationState::Finalized {
            desktop_size,
            share_id,
            enable_server_pointer,
            pointer_software_rendering,
            static_channel_chunk_size,
            window_support_level,
            ..
        } = seq.connection_activation_state()
        {
            // The channel ids come off the sequence now rather than
            // out of the `Finalized` payload, which no longer carries
            // them. `reactivate` rebuilds the fast-path processor,
            // re-applies the share id and the pointer setting, and
            // keeps the bulk decompression history.
            if !active_stage.reactivate(
                seq.io_channel_id(),
                seq.user_channel_id(),
                share_id,
                enable_server_pointer,
                pointer_software_rendering,
                static_channel_chunk_size,
            ) {
                // Refuse the resize rather than run on a processor
                // built from a chunk size the server mis-declared:
                // every subsequent static-channel PDU would be framed
                // wrongly. AGENTS.md §7 — fail explicitly.
                return Err(format!(
                    "reactivation: server negotiated an invalid static channel chunk size \
                     ({static_channel_chunk_size})"
                ));
            }
            // Renegotiated per activation, and not covered by
            // `reactivate`: a server may change Window List support
            // across a Deactivation-Reactivation.
            active_stage.set_window_support_level(window_support_level);
            return Ok(desktop_size);
        }
    }
}

// ============================================================================
// Graphics Pipeline (MS-RDPEGFX)
// ============================================================================

/// Compositing framebuffer for the Graphics Pipeline.
///
/// EGFX does not paint into ironrdp's `DecodedImage` — that type is
/// read-only from outside `ironrdp-session` — so surfaces decoded
/// from the graphics DVC are composited here instead, and
/// [`current_surface`] decides which of the two the frame packer
/// reads from.
struct EgfxFramebuffer {
    data: Vec<u8>,
    width: u16,
    height: u16,
    /// Set once the server has confirmed EGFX capabilities and this
    /// buffer, not the `DecodedImage`, is what the operator should
    /// be looking at.
    active: bool,
}

impl EgfxFramebuffer {
    fn new(width: u16, height: u16) -> Self {
        Self { data: vec![0; usize::from(width) * usize::from(height) * 4], width, height, active: false }
    }

    fn resize(&mut self, width: u16, height: u16) {
        self.width = width;
        self.height = height;
        self.data.clear();
        self.data.resize(usize::from(width) * usize::from(height) * 4, 0);
    }

    fn stride(&self) -> usize {
        usize::from(self.width) * 4
    }

    /// Composite one decoded RGBA rectangle at output coordinates,
    /// returning the region actually written so the caller can mark
    /// it dirty. `None` when the rectangle lies entirely outside the
    /// framebuffer or the payload is the wrong length.
    ///
    /// Clipping rather than rejecting: a surface mapped near the
    /// right or bottom edge legitimately produces updates that hang
    /// over, and dropping the whole rect would leave stale pixels on
    /// screen.
    fn blit(&mut self, x: u32, y: u32, w: u16, h: u16, rgba: &[u8]) -> Option<InclusiveRectangle> {
        let expected = usize::from(w) * usize::from(h) * 4;
        if rgba.len() != expected {
            log::warn!("rdp/egfx: bitmap update is {} bytes, expected {expected} for {w}x{h}; dropping", rgba.len());
            return None;
        }
        if w == 0 || h == 0 || x >= u32::from(self.width) || y >= u32::from(self.height) {
            return None;
        }
        let dst_x = x as usize;
        let dst_y = y as usize;
        let copy_w = usize::from(w).min(usize::from(self.width) - dst_x);
        let copy_h = usize::from(h).min(usize::from(self.height) - dst_y);
        let src_stride = usize::from(w) * 4;
        let dst_stride = self.stride();
        for row in 0..copy_h {
            let src = (row * src_stride)..(row * src_stride + copy_w * 4);
            let dst_off = (dst_y + row) * dst_stride + dst_x * 4;
            self.data[dst_off..dst_off + copy_w * 4].copy_from_slice(&rgba[src]);
        }
        Some(InclusiveRectangle {
            left: dst_x as u16,
            top: dst_y as u16,
            right: (dst_x + copy_w - 1) as u16,
            bottom: (dst_y + copy_h - 1) as u16,
        })
    }
}

/// Fold one EGFX event into the compositing framebuffer and the
/// damage set.
///
/// Turn one [`ClipboardMessage`] into a frame for the wire.
///
/// `Ok(None)` means there was nothing to send — including the case
/// where `CLIPRDR` was never attached, which is what a clipboard
/// message arriving on a session with redirection off would be.
fn encode_clipboard_message(
    active_stage: &mut ActiveStage,
    message: ClipboardMessage,
) -> Result<Option<Vec<u8>>, String> {
    let Some(cliprdr) = active_stage.get_svc_processor_mut::<CliprdrClient>() else {
        // Not an error worth a counter: the channel is simply not
        // attached on this session.
        log::debug!("rdp clipboard: message received but CLIPRDR is not attached");
        return Ok(None);
    };
    let messages = match message {
        ClipboardMessage::SendInitiateCopy(formats) => {
            cliprdr.initiate_copy(&formats).map_err(|e| format!("initiate_copy: {e}"))?
        }
        ClipboardMessage::SendInitiatePaste(format) => {
            cliprdr.initiate_paste(format).map_err(|e| format!("initiate_paste: {e}"))?
        }
        ClipboardMessage::SendFormatData(response) => {
            cliprdr.submit_format_data(response).map_err(|e| format!("submit_format_data: {e}"))?
        }
        // File copy (T35 Phase 3). The backend only sends these when the
        // session's file switch allows the direction; `ironrdp` validates
        // each against the negotiated capabilities and its own file-list
        // state and refuses with an error, never a partial send.
        ClipboardMessage::SendInitiateFileCopy(files) => {
            cliprdr.initiate_file_copy(files).map_err(|e| format!("initiate_file_copy: {e}"))?
        }
        ClipboardMessage::SendFileContentsRequest(request) => {
            cliprdr.request_file_contents(request).map_err(|e| format!("request_file_contents: {e}"))?
        }
        ClipboardMessage::SendFileContentsResponse(response) => {
            cliprdr.submit_file_contents(response).map_err(|e| format!("submit_file_contents: {e}"))?
        }
        ClipboardMessage::Error(e) => {
            return Err(format!("backend error: {e}"));
        }
    };
    let frame =
        active_stage.process_svc_processor_messages(messages).map_err(|e| format!("encode CLIPRDR messages: {e}"))?;
    Ok(Some(frame))
}

/// One line per stats interval, only while something moved. Byte
/// counts and outcomes — never clipboard content.
fn log_clipboard_stats(stats: &SharedClipboardStats, label: &str, settings: ClipboardSettings) {
    let Ok(s) = stats.lock() else {
        return;
    };
    let moved = s.in_transfers + s.out_transfers;
    let refused = s.dropped_oversize + s.refused_direction + s.errors + s.malformed + s.refused_files;
    if moved == 0 && refused == 0 && !s.withdrawn {
        return;
    }
    log::info!(
        "rdp clipboard [{label}]: direction={} files={} ready={} in={}x/{}B out={}x/{}B \
         images={}/{} files-moved={}/{} oversize={} wrong-direction={} malformed={} files-refused={} \
         loops-suppressed={} errors={} withdrawn={}",
        settings.direction.label(),
        settings.files.label(),
        s.ready,
        s.in_transfers,
        s.in_bytes,
        s.out_transfers,
        s.out_bytes,
        s.images_in,
        s.images_out,
        s.files_in,
        s.files_out,
        s.dropped_oversize,
        s.refused_direction,
        s.malformed,
        s.refused_files,
        s.suppressed_loop,
        s.errors,
        s.withdrawn,
    );
}

/// Kept out of the `select!` arm so the pump body stays readable,
/// and free of `AppHandle` so it is unit-testable without a Tauri
/// runtime: a size change is *returned* for the caller to emit
/// rather than emitted here.
fn apply_egfx_event(
    event: EgfxEvent,
    fb: &mut EgfxFramebuffer,
    dirty: &mut Dirty,
    width: &mut u16,
    height: &mut u16,
) -> Option<ResizePayload> {
    match event {
        EgfxEvent::Reset { width: rw, height: rh } => {
            // ResetGraphics carries the new output size. Clamp into
            // u16 — the DisplayControl ceiling is 8192, so anything
            // beyond that is a malformed PDU, not a real desktop.
            let (nw, nh) = (rw.min(8192) as u16, rh.min(8192) as u16);
            if nw == 0 || nh == 0 {
                log::warn!("rdp/egfx: ResetGraphics to {rw}x{rh} ignored");
                return None;
            }
            let resized = (nw, nh) != (*width, *height);
            if resized {
                *width = nw;
                *height = nh;
                log::info!("rdp/egfx: output reset to {nw}x{nh}");
            }
            fb.resize(nw, nh);
            dirty.mark_full();
            return resized.then_some(ResizePayload { width: nw, height: nh });
        }
        EgfxEvent::Blit { x, y, width: w, height: h, rgba } => {
            let rect = fb.blit(x, y, w, h, &rgba)?;
            if !fb.active {
                // Switch the frame source on the first blit that
                // actually landed, not on CapabilitiesConfirm.
                // Confirming capabilities only means the server *may*
                // use the pipeline; if it then sends nothing but a
                // codec we cannot decode, flipping early would blank
                // the desktop. Waiting for real pixels means we only
                // ever switch to a buffer that has some.
                fb.active = true;
                // The desktop painted so far lives in the
                // `DecodedImage` we are about to stop reading, so
                // repaint whole rather than leaving a torn frame.
                dirty.mark_full();
                log::info!("rdp/egfx: first surface update composited; the graphics pipeline is now the frame source");
            }
            dirty.add(rect, *width, *height);
        }
        EgfxEvent::Undecodable(what) => {
            log::error!(
                "rdp/egfx: the server is sending {what}. The desktop will not update. Set the \
                 profile key `rdp_egfx` to false for this target, or configure the server to \
                 prefer H.264 (AVC420) in the Graphics Pipeline."
            );
        }
    }
    None
}

/// Which framebuffer the frame packer should read.
///
/// Flips to the EGFX buffer exactly once, when the server confirms
/// Graphics Pipeline capabilities — from that point on a Windows
/// server sends graphics over the DVC and stops sending bitmap
/// updates, so the `DecodedImage` stops being updated and would
/// freeze the desktop if we kept reading it.
fn current_surface<'a>(image: &'a DecodedImage, egfx: &'a EgfxFramebuffer) -> SurfaceView<'a> {
    if egfx.active {
        SurfaceView { data: &egfx.data, stride: egfx.stride(), bpp: 4 }
    } else {
        SurfaceView::from_decoded(image)
    }
}

/// What the EGFX handler reports back to the pump.
///
/// The handler is owned by `GraphicsPipelineClient`, which is owned
/// by `DrdynvcClient` inside the connector's static-channel set, so
/// it has no path to the pump's framebuffer. It sends these instead
/// and the pump drains them after each `ActiveStage::process`.
#[cfg_attr(not(feature = "rdp_egfx"), allow(dead_code))]
enum EgfxEvent {
    /// Server reset the graphics output buffer.
    Reset { width: u32, height: u32 },
    /// Decoded RGBA for a rectangle in output coordinates.
    Blit { x: u32, y: u32, width: u16, height: u16, rgba: Vec<u8> },
    /// A codec arrived that we cannot decode. Reported so the
    /// operator gets an explanation instead of a frozen desktop.
    Undecodable(&'static str),
}

/// EGFX handler: tracks surface→output mapping and forwards decoded
/// bitmaps to the pump.
///
/// Surface origins matter: `BitmapUpdate::destination_rectangle` is
/// in *surface* coordinates, and a surface is placed on the output
/// by `MapSurfaceToOutput`. Compositing without applying the origin
/// draws every surface at the top-left corner.
#[cfg(feature = "rdp_egfx")]
struct EgfxHandler {
    tx: mpsc::UnboundedSender<EgfxEvent>,
    origins: std::collections::HashMap<u16, (u32, u32)>,
    /// Whether an undecodable-codec warning has already been sent;
    /// the server would otherwise generate one per frame.
    warned_undecodable: bool,
}

#[cfg(feature = "rdp_egfx")]
impl EgfxHandler {
    fn new(tx: mpsc::UnboundedSender<EgfxEvent>) -> Self {
        Self { tx, origins: std::collections::HashMap::new(), warned_undecodable: false }
    }

    fn warn_once(&mut self, what: &'static str) {
        if !self.warned_undecodable {
            self.warned_undecodable = true;
            let _ = self.tx.send(EgfxEvent::Undecodable(what));
        }
    }
}

#[cfg(feature = "rdp_egfx")]
impl ironrdp_egfx::client::GraphicsPipelineHandler for EgfxHandler {
    fn on_capabilities_confirmed(&mut self, caps: &ironrdp_egfx::pdu::CapabilitySet) {
        log::info!("rdp/egfx: server confirmed {caps:?}");
    }

    fn on_reset_graphics(&mut self, width: u32, height: u32) {
        self.origins.clear();
        let _ = self.tx.send(EgfxEvent::Reset { width, height });
    }

    fn on_surface_created(&mut self, surface: &ironrdp_egfx::client::Surface) {
        // Origin defaults to (0,0) until MapSurfaceToOutput arrives.
        self.origins.insert(surface.id, (surface.output_origin_x, surface.output_origin_y));
    }

    fn on_surface_deleted(&mut self, surface_id: u16) {
        self.origins.remove(&surface_id);
    }

    fn on_surface_mapped(&mut self, surface_id: u16, origin_x: u32, origin_y: u32) {
        self.origins.insert(surface_id, (origin_x, origin_y));
    }

    fn on_bitmap_updated(&mut self, update: &ironrdp_egfx::client::BitmapUpdate) {
        if update.data.is_empty() {
            // The client skipped decode (no decoder for this codec).
            self.warn_once("a codec with no decoder configured");
            return;
        }
        let Some(&(ox, oy)) = self.origins.get(&update.surface_id) else {
            log::warn!("rdp/egfx: bitmap update for unmapped surface {}; dropping", update.surface_id);
            return;
        };
        let _ = self.tx.send(EgfxEvent::Blit {
            x: ox.saturating_add(u32::from(update.destination_rectangle.left)),
            y: oy.saturating_add(u32::from(update.destination_rectangle.top)),
            width: update.width,
            height: update.height,
            rgba: update.data.clone(),
        });
    }

    fn on_wire_to_surface2(&mut self, _pdu: &ironrdp_egfx::pdu::WireToSurface2Pdu) {
        // RFX Progressive. `ironrdp-graphics` has the transform
        // primitives but no tile-level decoder, so there is nothing
        // to decode this with. Report it rather than silently
        // freezing: the fix is to make the server prefer H.264, or
        // to turn EGFX off for this target.
        self.warn_once("RFX Progressive (WireToSurface2), which this client cannot decode");
    }

    fn on_unhandled_pdu(&mut self, pdu: &ironrdp_egfx::pdu::GfxPdu) {
        log::debug!("rdp/egfx: unhandled pdu {pdu:?}");
    }

    fn on_close(&mut self) {
        log::info!("rdp/egfx: graphics channel closed");
    }
}

/// Build the H.264 decoder for the Graphics Pipeline, or explain why
/// there isn't one.
///
/// The decoder is Cisco's OpenH264, loaded at run time from a path
/// the operator supplies in `BASTION_RDP_OPENH264`. Deliberately
/// *not* compiled into the binary:
///
///   - An H.264 decoder parses server-controlled bitstreams. Keeping
///     it out of the default build keeps that attack surface out of
///     every BastionVault install (AGENTS.md §7 — minimize the
///     trusted computing base).
///   - `openh264-libloading` verifies the library against known
///     Cisco release hashes before loading it, so the thing being
///     loaded is a Cisco build and not an arbitrary shared object.
///   - Cisco's patent grant covers their prebuilt binaries, not a
///     source build.
///
/// Returning `None` disables EGFX entirely rather than negotiating
/// it without a decoder: a V8-only EGFX session gets RFX Progressive
/// from Windows, which we cannot decode, and the operator would see
/// a frozen desktop instead of falling back to the RemoteFX path
/// that works.
#[cfg(feature = "rdp_egfx")]
fn build_h264_decoder() -> Option<Box<dyn ironrdp_egfx::decode::H264Decoder>> {
    let path = match std::env::var_os("BASTION_RDP_OPENH264") {
        Some(p) if !p.is_empty() => std::path::PathBuf::from(p),
        _ => {
            log::info!(
                "rdp/egfx: BASTION_RDP_OPENH264 is not set, so no H.264 decoder is available and the \
                 Graphics Pipeline stays off; the session uses the RemoteFX / bitmap path. Point that \
                 variable at a Cisco OpenH264 release binary to enable it."
            );
            return None;
        }
    };
    match ironrdp_egfx::decode::OpenH264Decoder::from_library_path(&path) {
        Ok(d) => {
            log::info!("rdp/egfx: loaded OpenH264 from {}", path.display());
            Some(Box::new(d))
        }
        Err(e) => {
            // Fail closed onto the working path, loudly. A hash
            // mismatch here means the library is not a recognised
            // Cisco release.
            log::error!(
                "rdp/egfx: could not load OpenH264 from {} ({e}); the Graphics Pipeline stays off and \
                 the session falls back to the RemoteFX / bitmap path",
                path.display()
            );
            None
        }
    }
}

/// A read-only view of whatever framebuffer is currently
/// authoritative for the session.
///
/// Two exist. Fast-path and slow-path bitmap updates are decoded by
/// ironrdp into a [`DecodedImage`], which exposes no mutation API —
/// so the Graphics Pipeline, whose decoded surfaces we composite
/// ourselves, has to keep its own buffer. Packing reads through
/// this so it does not care which.
#[derive(Copy, Clone)]
struct SurfaceView<'a> {
    data: &'a [u8],
    stride: usize,
    bpp: usize,
}

impl<'a> SurfaceView<'a> {
    fn from_decoded(image: &'a DecodedImage) -> Self {
        Self { data: image.data(), stride: image.stride(), bpp: image.bytes_per_pixel() }
    }
}

/// Append a sub-rectangle of `surface` to `out` as row-packed RGBA,
/// ready for `new ImageData(bytes, w, h)` on the JS side.
///
/// Appends — it does not clear. A frame message carries a header,
/// a rect table and then several rects back to back, all in one
/// buffer.
///
/// The rect is assumed already clamped to the surface by
/// [`Dirty::add`]; rows that would still read out of bounds are
/// skipped and zero-filled rather than panicking, because a panic
/// here kills the session pump and takes the operator's desktop
/// with it.
fn pack_subrect(surface: SurfaceView<'_>, x: u16, y: u16, w: u16, h: u16, out: &mut Vec<u8>) {
    let row_bytes = usize::from(w) * surface.bpp;
    out.reserve(row_bytes * usize::from(h));
    let col_start = usize::from(x) * surface.bpp;
    let col_end = col_start + row_bytes;
    for row in usize::from(y)..usize::from(y) + usize::from(h) {
        let row_off = row * surface.stride;
        match surface.data.get(row_off + col_start..row_off + col_end) {
            Some(slice) => out.extend_from_slice(slice),
            None => {
                log::warn!(
                    "rdp: frame rect {w}x{h} at ({x},{y}) reaches past the framebuffer at row {row}; \
                     packing black"
                );
                out.resize(out.len() + row_bytes, 0);
            }
        }
    }
}

#[derive(Serialize, Clone)]
struct ResizePayload {
    width: u16,
    height: u16,
}

/// RDP wheel-rotation units in one physical notch (MS-RDPBCGR's
/// equivalent of Windows' `WHEEL_DELTA`).
pub const WHEEL_UNITS_PER_NOTCH: i32 = 120;

/// Largest rotation magnitude a single `MousePdu` can carry: the
/// wire field is 9-bit two's complement, so [-256, 255]. We split a
/// larger scroll across several events rather than clamping it,
/// which would silently swallow a fast flick.
const MAX_WHEEL_UNITS_PER_PDU: i32 = 255;

/// Ceiling on one DOM wheel event's rotation, in notches. Bounds the
/// split at 16 `MousePdu`s, well under `FastPathInput::MAX_EVENTS`
/// (255) — that limit is a hard reject, so an unbounded split would
/// turn a wild flick into no scroll at all. 32 notches in a single
/// event is already past any real gesture.
const MAX_WHEEL_NOTCHES_PER_EVENT: i32 = 32;

/// Split a wheel rotation into as many `MousePdu`s as the 9-bit
/// wire field needs, all at the same pointer position.
///
/// `units` is signed: positive is up / right. The sign bit is set by
/// `MousePdu::encode` from the value itself, so we only pick the
/// axis flag here.
fn wheel_events(units: i32, horizontal: bool, x: u16, y: u16) -> Vec<FastPathInputEvent> {
    let axis = if horizontal { PointerFlags::HORIZONTAL_WHEEL } else { PointerFlags::VERTICAL_WHEEL };
    let ceiling = WHEEL_UNITS_PER_NOTCH * MAX_WHEEL_NOTCHES_PER_EVENT;
    let mut remaining = units.clamp(-ceiling, ceiling);
    let mut events = Vec::new();
    while remaining != 0 {
        let chunk = remaining.clamp(-MAX_WHEEL_UNITS_PER_PDU, MAX_WHEEL_UNITS_PER_PDU);
        remaining -= chunk;
        events.push(FastPathInputEvent::MouseEvent(MousePdu {
            flags: axis,
            // `chunk` is clamped to +/-255, so the cast cannot truncate.
            number_of_wheel_rotation_units: chunk as i16,
            x_position: x,
            y_position: y,
        }));
    }
    events
}

fn control_to_fastpath(ctl: RdpControl) -> Option<FastPathInput> {
    if let RdpControl::PointerWheel { units, horizontal, x, y } = ctl {
        let events = wheel_events(units, horizontal, x, y);
        if events.is_empty() {
            return None;
        }
        // `wheel_events` clamps the rotation to 16 PDUs' worth, well
        // under `FastPathInput::MAX_EVENTS`, so `new` cannot reject.
        return FastPathInput::new(events).ok();
    }
    let event = match ctl {
        RdpControl::PointerMove { x, y } => FastPathInputEvent::MouseEvent(MousePdu {
            flags: PointerFlags::MOVE,
            number_of_wheel_rotation_units: 0,
            x_position: x,
            y_position: y,
        }),
        RdpControl::PointerButton { button_index, pressed, x, y } => {
            // JS MouseEvent.button: 0=left, 1=middle, 2=right.
            let button = match button_index {
                0 => PointerFlags::LEFT_BUTTON,
                1 => PointerFlags::MIDDLE_BUTTON_OR_WHEEL,
                _ => PointerFlags::RIGHT_BUTTON,
            };
            let mut flags = button;
            if pressed {
                flags |= PointerFlags::DOWN;
            }
            FastPathInputEvent::MouseEvent(MousePdu {
                flags,
                number_of_wheel_rotation_units: 0,
                x_position: x,
                y_position: y,
            })
        }
        RdpControl::Key { js_code, pressed } => {
            let scancode = js_code_to_ps2_scancode(&js_code)?;
            let mut flags = KeyboardFlags::empty();
            if !pressed {
                flags |= KeyboardFlags::RELEASE;
            }
            FastPathInputEvent::KeyboardEvent(flags, scancode)
        }
        RdpControl::PointerWheel { .. } | RdpControl::Resize { .. } | RdpControl::Repaint | RdpControl::Close => {
            return None
        }
    };
    FastPathInput::new(vec![event]).ok()
}

/// Conservative JS `KeyboardEvent.code` → PS/2 scancode set 1 map.
/// Covers the printable ASCII set + common modifiers / arrows /
/// function keys / Enter / Escape / Backspace / Tab. Anything else
/// drops on the floor — operator sees the keystroke land in xterm
/// for SSH but get ignored in RDP. International keys + media keys
/// are tracked as follow-up work alongside the broader Phase 7
/// polish slice.
fn js_code_to_ps2_scancode(code: &str) -> Option<u8> {
    Some(match code {
        "Escape" => 0x01,
        "Digit1" => 0x02,
        "Digit2" => 0x03,
        "Digit3" => 0x04,
        "Digit4" => 0x05,
        "Digit5" => 0x06,
        "Digit6" => 0x07,
        "Digit7" => 0x08,
        "Digit8" => 0x09,
        "Digit9" => 0x0a,
        "Digit0" => 0x0b,
        "Minus" => 0x0c,
        "Equal" => 0x0d,
        "Backspace" => 0x0e,
        "Tab" => 0x0f,
        "KeyQ" => 0x10,
        "KeyW" => 0x11,
        "KeyE" => 0x12,
        "KeyR" => 0x13,
        "KeyT" => 0x14,
        "KeyY" => 0x15,
        "KeyU" => 0x16,
        "KeyI" => 0x17,
        "KeyO" => 0x18,
        "KeyP" => 0x19,
        "BracketLeft" => 0x1a,
        "BracketRight" => 0x1b,
        "Enter" => 0x1c,
        "ControlLeft" | "ControlRight" => 0x1d,
        "KeyA" => 0x1e,
        "KeyS" => 0x1f,
        "KeyD" => 0x20,
        "KeyF" => 0x21,
        "KeyG" => 0x22,
        "KeyH" => 0x23,
        "KeyJ" => 0x24,
        "KeyK" => 0x25,
        "KeyL" => 0x26,
        "Semicolon" => 0x27,
        "Quote" => 0x28,
        "Backquote" => 0x29,
        "ShiftLeft" => 0x2a,
        "Backslash" => 0x2b,
        "KeyZ" => 0x2c,
        "KeyX" => 0x2d,
        "KeyC" => 0x2e,
        "KeyV" => 0x2f,
        "KeyB" => 0x30,
        "KeyN" => 0x31,
        "KeyM" => 0x32,
        "Comma" => 0x33,
        "Period" => 0x34,
        "Slash" => 0x35,
        "ShiftRight" => 0x36,
        "AltLeft" | "AltRight" => 0x38,
        "Space" => 0x39,
        "CapsLock" => 0x3a,
        "F1" => 0x3b,
        "F2" => 0x3c,
        "F3" => 0x3d,
        "F4" => 0x3e,
        "F5" => 0x3f,
        "F6" => 0x40,
        "F7" => 0x41,
        "F8" => 0x42,
        "F9" => 0x43,
        "F10" => 0x44,
        "F11" => 0x57,
        "F12" => 0x58,
        "ArrowUp" => 0x48,
        "ArrowDown" => 0x50,
        "ArrowLeft" => 0x4b,
        "ArrowRight" => 0x4d,
        "Home" => 0x47,
        "End" => 0x4f,
        "PageUp" => 0x49,
        "PageDown" => 0x51,
        "Delete" => 0x53,
        "Insert" => 0x52,
        _ => return None,
    })
}

/// Audit a refused RDP open and return the operator-facing message.
/// `subject` is the resource name or the dialled `host:port`; no credential,
/// username or profile detail is logged.
pub(crate) fn refuse_rdp_open<E: From<String>>(subject: &str, conflict: super::WebRdpConflict) -> E {
    log::warn!(
        target: "audit",
        "connect.rdp.refused: reason={} subject={subject}",
        conflict.audit_reason,
    );
    E::from(conflict.message)
}

pub async fn send_control(state: &crate::state::AppState, token: &str, ctl: RdpControl) -> Result<(), String> {
    let sessions = state.connect_sessions.lock().await;
    match sessions.get(token) {
        Some(SessionState::Rdp(s)) => s.input_tx.send(ctl).await.map_err(|_| "rdp control channel closed".to_string()),
        Some(_) => Err(format!("session `{token}` is not an RDP session (cannot route RDP control)")),
        None => Err(format!("session token `{token}` not found")),
    }
}

pub async fn drop_session(state: &crate::state::AppState, token: &str) -> Option<SessionCleanup> {
    let mut sessions = state.connect_sessions.lock().await;
    let removed = sessions.remove(token);
    drop(sessions);
    state.rustion_session_bundles.lock().await.remove(token);
    // See the matching line in `ssh::drop_session`.
    state.session_attachments.lock().await.remove(token);
    match removed {
        Some(SessionState::Rdp(s)) => {
            log::info!("resource-connect/rdp: closed session token={token}");
            s.on_close
        }
        Some(SessionState::Ssh(s)) => {
            log::info!("resource-connect/rdp: dropped (was SSH) token={token}");
            s.on_close
        }
        // See the matching arm in `ssh::drop_session`.
        Some(SessionState::Web(w)) => {
            crate::session::web::finish_session(token, w, crate::session::web::WebCloseReason::Dropped).await;
            None
        }
        // Cancels any transfer in flight and closes the SSH connection.
        Some(SessionState::Sftp(s)) => {
            log::info!("resource-connect/rdp: closed SFTP session token={token}");
            let on_close = s.on_close.clone();
            s.shut_down();
            on_close
        }
        Some(SessionState::Smb(s)) => {
            log::info!("resource-connect/rdp: closed SMB session token={token}");
            let on_close = s.on_close.clone();
            s.shut_down();
            on_close
        }
        // The plugin holds the session; its close hook `DELETE`s it there.
        Some(SessionState::Sql(s)) => {
            log::info!("resource-connect/rdp: dropped SQL session token={token}");
            Some(s.cleanup())
        }
        None => None,
    }
}

/// `sha256:<hex>` of a DER blob, lowercase hex — the canonical pin
/// shape Rustion advertises and BV stores.
fn cert_der_sha256(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(der);
    let mut out = String::with_capacity(7 + digest.len() * 2);
    out.push_str("sha256:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Render a `connect_begin` / `connect_finalize` failure (`phase`) with its full cause chain, plus
/// a bastion-specific hint when the peer hung up.
///
/// ironrdp's `Display` prints only `[context @ file:line] kind` — the
/// real cause (an `io::Error`, a decode failure) hangs off the `source`
/// chain and is dropped by a plain `{e}`. That's why a bastion that
/// closed the socket surfaced as the uninformative
/// `[read frame by hint @ ironrdp-connector/src/lib.rs:416] custom
/// error`. `report()` walks the chain.
///
/// The extra hint matters because of how the Rustion RDP gateway
/// fails: every error path in `handle_rdp_connection` after the TLS
/// accept returns `Err` and drops the socket without writing an
/// RDP-level error PDU, so the operator's client can only ever observe
/// EOF. When we're on a ticketed dial and the chain bottoms out in a
/// closed connection, say so and point at the hop that actually broke.
fn describe_connect_error(args: &RdpOpenArgs, phase: &str, e: &ironrdp::connector::ConnectorError) -> String {
    // `phase` stays in the text: `commands::connect::is_connect_layer_error`
    // matches on "connect_begin" to pick the next host candidate.
    let report = format!("rdp: {phase}: {}", e.report());
    if let Some(message) = logon_failure_message(&report, &args.host, args.username.as_str()) {
        message
    } else if args.ticket_cookie.is_some() && peer_hung_up(e) {
        format!(
            "{report} — the Rustion bastion at {}:{} closed the connection without \
             answering the RDP exchange. The bastion never reports why on the wire, so \
             the reason is only in its log: look for the `AUTH_FAILURE`, `BV target logon \
             refused` or `RDP session error` entries for this peer address (for example a \
             password credential on a proxy built without the `nla` feature). A rejected ticket (`user=unknown`, \
             `reason=invalid username or password`) and a failed bastion→target dial \
             both surface here as a bare EOF.",
            args.host, args.port
        )
    } else {
        report
    }
}

/// Turn the NTSTATUS the server returned during CredSSP into an operator
/// message. `STATUS_LOGON_FAILURE` (`0xc000006d`) means the target rejected
/// the username/password pair; the raw report is kept at the end so the
/// NTSTATUS stays visible in support logs.
fn logon_failure_message(report: &str, host: &str, username: &str) -> Option<String> {
    const LOGON_FAILURE: &str = "STATUS_LOGON_FAILURE";
    if !report.contains(LOGON_FAILURE) {
        return None;
    }
    Some(format!(
        "Logon refused by {host}: the username or password for `{username}` is wrong. \
         Update the saved password for this account and try again. (raw: {report})"
    ))
}

/// Walk an error's source chain looking for an `io::Error` that means
/// the remote end went away.
fn peer_hung_up(e: &ironrdp::connector::ConnectorError) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = cur {
        if let Some(io) = err.downcast_ref::<std::io::Error>() {
            if matches!(
                io.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            ) {
                return true;
            }
        }
        cur = err.source();
    }
    false
}

/// Compare the observed TLS leaf certificate against a pinned
/// `sha256:<hex>` digest. Returns `Ok(())` on match, an error string on
/// mismatch or if the cert can't be re-encoded. The comparison tolerates
/// an optional `sha256:` prefix and is case-insensitive on the hex so an
/// operator-pasted pin in either form still matches.
// `x509_cert_v03`, not the crate's default `x509_cert` (0.2): this is
// the certificate `ironrdp_tls::upgrade` handed back, and ironrdp-tls
// is built on x509-cert 0.3. See the dependency comment in Cargo.toml.
fn verify_tls_pin(server_cert: &x509_cert_v03::Certificate, pin: &str) -> Result<(), String> {
    use x509_cert_v03::der::Encode as _;
    let der = server_cert.to_der().map_err(|e| format!("rdp: re-encode server cert for pin check: {e}"))?;
    let observed = cert_der_sha256(&der);
    if tls_pin_matches(&observed, pin) {
        Ok(())
    } else {
        Err(format!(
            "rdp: bastion TLS certificate does not match the pinned fingerprint \
             (expected {pin}, observed {observed}). Refusing to connect. If the \
             bastion's TLS certificate was rotated, re-run listener discovery on \
             the Rustion target to update the pin."
        ))
    }
}

/// Normalise + compare two fingerprints. Both sides are lowercased and
/// any leading `sha256:` is stripped so `sha256:AB…` and `ab…` match.
fn tls_pin_matches(observed: &str, expected: &str) -> bool {
    fn norm(s: &str) -> String {
        let lower = s.trim().to_ascii_lowercase();
        lower.strip_prefix("sha256:").unwrap_or(&lower).to_string()
    }
    let e = norm(expected);
    !e.is_empty() && norm(observed) == e
}

#[cfg(test)]
mod pin_tests {
    use super::{cert_der_sha256, tls_pin_matches};

    #[test]
    fn sha256_shape_is_lowercase_hex_with_prefix() {
        assert_eq!(
            cert_der_sha256(&[0xde, 0xad, 0xbe, 0xef]),
            "sha256:5f78c33274e43fa9de5659265c1d917e25c03722dcb0b8d27db8d5feaa813953"
        );
    }

    #[test]
    fn pin_match_tolerates_prefix_and_case() {
        let obs = "sha256:5f78c33274e43fa9de5659265c1d917e25c03722dcb0b8d27db8d5feaa813953";
        // exact
        assert!(tls_pin_matches(obs, obs));
        // no prefix on expected
        assert!(tls_pin_matches(obs, "5f78c33274e43fa9de5659265c1d917e25c03722dcb0b8d27db8d5feaa813953"));
        // uppercase expected
        assert!(tls_pin_matches(obs, "SHA256:5F78C33274E43FA9DE5659265C1D917E25C03722DCB0B8D27DB8D5FEAA813953"));
    }

    #[test]
    fn pin_mismatch_and_empty_are_rejected() {
        let obs = "sha256:5f78c33274e43fa9de5659265c1d917e25c03722dcb0b8d27db8d5feaa813953";
        assert!(!tls_pin_matches(obs, "sha256:0000"));
        // An empty expected pin must never be treated as a match — that
        // would silently disable pinning.
        assert!(!tls_pin_matches(obs, ""));
        assert!(!tls_pin_matches(obs, "sha256:"));
    }
}

/// The X.224 Connection Request is the only place a Rustion-routed
/// session identifies itself, and getting the slot wrong is invisible
/// from this side: the bastion drops the socket without an RDP error
/// PDU, so the client sees nothing but EOF. These tests assert the
/// bytes on the wire.
#[cfg(test)]
mod nego_cookie_tests {
    use super::{build_connector_config, ClipboardSettings, RdpCredential, RdpOpenArgs, DEFAULT_BULK_COMPRESSION};
    use ironrdp::pdu::nego::{ConnectionRequest, RequestFlags, SecurityProtocol};
    use ironrdp::pdu::x224::X224;
    use ironrdp_core::{encode_buf, WriteBuf};
    use zeroize::Zeroizing;

    const TICKET: &str = "tkt_0123456789abcdef0123456789abcdef";

    fn args(ticket_cookie: Option<String>) -> RdpOpenArgs {
        RdpOpenArgs {
            host: "apldc1vhm0069.fgv.br".to_owned(),
            port: 3389,
            username: "rustion-operator".to_owned(),
            credential: RdpCredential::Password(Zeroizing::new(String::new())),
            domain: None,
            label: "test".to_owned(),
            on_close: None,
            aggressive_performance: false,
            enable_egfx: false,
            bulk_compression: DEFAULT_BULK_COMPRESSION,
            clipboard: ClipboardSettings::off(),
            clipboard_audit: crate::session::rdp_clipboard::audit::AuditContext {
                resource: "r".into(),
                profile_id: "p".into(),
                vault_audit: false,
            },
            ticket_cookie,
            tls_pin_sha256: None,
        }
    }

    /// Encode the Connection Request the connector would send for
    /// these args and return it as a lossy string.
    fn connection_request(args: &RdpOpenArgs) -> String {
        let config = build_connector_config(args);
        let request = ConnectionRequest {
            nego_data: config.request_data.clone(),
            flags: RequestFlags::empty(),
            protocol: SecurityProtocol::SSL,
            // None keeps the encoding byte-identical to what this
            // test asserted before IronRDP 0.17 added the field:
            // `Some(..)` would set CORRELATION_INFO_PRESENT and append
            // a payload, changing the bytes the cookie assertions read.
            correlation_info: None,
        };
        let mut buf = WriteBuf::new();
        encode_buf(&X224(request), &mut buf).expect("encode connection request");
        String::from_utf8_lossy(buf.filled()).into_owned()
    }

    #[test]
    fn ticket_goes_in_the_mstshash_cookie() {
        let pdu = connection_request(&args(Some(TICKET.to_owned())));
        assert!(
            pdu.contains(&format!("Cookie: mstshash={TICKET}\r\n")),
            "ticket must ride in the cookie slot Rustion parses; got {pdu:?}"
        );
    }

    #[test]
    fn ticket_is_not_sent_as_a_routing_token() {
        let pdu = connection_request(&args(Some(TICKET.to_owned())));
        // `Cookie: msts=` is the routing-token slot. It is equally
        // legal per MS-RDPBCGR and equally invisible to Rustion's
        // `extract_username_from_cookie`, which scans only for
        // `Cookie: mstshash=`.
        assert!(!pdu.contains("Cookie: msts="), "routing-token slot is not read by the bastion; got {pdu:?}");
        // The bare ticket must not be double-prefixed either.
        assert!(!pdu.contains("mstshash=mstshash="), "double prefix; got {pdu:?}");
    }

    #[test]
    fn direct_sessions_leave_the_slot_to_ironrdp() {
        let mut a = args(None);
        a.username = "alice".to_owned();
        // `request_data: None` is what hands the slot back to the
        // connector, which fills it with `Cookie: mstshash=<username>`.
        // Setting it here would override that default.
        assert!(build_connector_config(&a).request_data.is_none());
    }

    /// Regression: a direct password session (secret or self-account)
    /// opened Windows' logon screen with only the username filled in,
    /// because the password went out without INFO_AUTOLOGON.
    #[test]
    fn password_sessions_request_autologon() {
        let mut a = args(None);
        a.username = "alice".to_owned();
        a.credential = RdpCredential::Password(Zeroizing::new("s3cret".to_owned()));
        assert!(build_connector_config(&a).autologon);
    }

    /// Regression: a server that enforces NLA answered the TLS-only
    /// request with "requires Enhanced RDP Security with CredSSP".
    #[test]
    fn password_sessions_offer_credssp_and_empty_password_sessions_do_not() {
        let mut a = args(None);
        a.username = "alice".to_owned();
        a.credential = RdpCredential::Password(Zeroizing::new("s3cret".to_owned()));
        assert!(build_connector_config(&a).enable_credssp);
        assert!(!build_connector_config(&args(Some(TICKET.to_owned()))).enable_credssp);
        assert!(!build_connector_config(&super::redial_args(&a).unwrap()).enable_credssp);
    }

    /// Regression: `DOM\\user` or `user@dom` plus a domain field made sspi
    /// fail CredSSP with "mixed username format".
    #[test]
    fn qualified_usernames_do_not_mix_with_the_domain_field() {
        use super::normalize_logon;
        assert_eq!(normalize_logon("CORP\\alice", Some("CORP")), ("alice".into(), Some("CORP".into())));
        assert_eq!(normalize_logon("CORP\\alice", None), ("alice".into(), Some("CORP".into())));
        assert_eq!(normalize_logon("alice@corp.example", Some("CORP")), ("alice@corp.example".into(), None));
        assert_eq!(normalize_logon("alice", Some("CORP")), ("alice".into(), Some("CORP".into())));
        assert_eq!(normalize_logon("alice", Some("")), ("alice".into(), None));
    }

    /// Regression: a wrong saved password surfaced as a raw CredSSP
    /// `InvalidToken` report. The NTSTATUS must map to an operator message
    /// that names the account, and other failures must pass through unchanged.
    #[test]
    fn logon_failure_maps_to_wrong_password_message() {
        use super::logon_failure_message;
        let raw = "rdp: connect_finalize: [CredSSP] CredSSP, caused by: InvalidToken: \
                   CredSSP server returned an error status; status is STATUS_LOGON_FAILURE [0xc000006d]";
        let msg = logon_failure_message(raw, "evdc400.fgv.br", "CORP\\felipe").expect("logon failure is mapped");
        assert!(msg.contains("username or password for `CORP\\felipe` is wrong"), "{msg}");
        assert!(msg.contains("evdc400.fgv.br"), "{msg}");
        assert!(msg.contains("0xc000006d"), "raw NTSTATUS kept for support: {msg}");

        assert_eq!(logon_failure_message("rdp: connect_finalize: TLS handshake", "h", "u"), None);
    }

    #[test]
    fn ticketed_sessions_with_no_password_do_not_request_autologon() {
        assert!(!build_connector_config(&args(Some(TICKET.to_owned()))).autologon);
    }
}

/// Coalescing is what keeps a burst of small server updates from
/// becoming a burst of IPC round trips, and the wire format is the
/// contract `gui/src/lib/rdpFrames.ts` parses. Both are pure
/// functions of their inputs, so both are tested directly.
#[cfg(test)]
mod frame_tests {
    use super::{
        contains, parse_bulk_compression, rect_dims, rect_pixel_bytes, CompressionType, Dirty,
        DEFAULT_BULK_COMPRESSION, MAX_DIRTY_RECTS,
    };
    use ironrdp::pdu::geometry::InclusiveRectangle;

    fn rect(left: u16, top: u16, right: u16, bottom: u16) -> InclusiveRectangle {
        InclusiveRectangle { left, top, right, bottom }
    }

    #[test]
    fn dirty_starts_empty_and_clears() {
        let mut d = Dirty::default();
        assert!(d.is_empty());
        d.add(rect(0, 0, 9, 9), 100, 100);
        assert!(!d.is_empty());
        d.clear();
        assert!(d.is_empty());
    }

    #[test]
    fn repeated_damage_to_the_same_region_collapses() {
        // A blinking caret: the same rect over and over. This is the
        // case that used to cost one IPC message per repaint.
        let mut d = Dirty::default();
        for _ in 0..50 {
            d.add(rect(10, 10, 19, 29), 800, 600);
        }
        assert_eq!(d.rects.len(), 1);
        assert!(!d.full);
    }

    #[test]
    fn a_containing_rect_replaces_the_ones_it_covers() {
        let mut d = Dirty::default();
        d.add(rect(10, 10, 19, 19), 800, 600);
        d.add(rect(30, 30, 39, 39), 800, 600);
        assert_eq!(d.rects.len(), 2);
        // One rect covering both must leave exactly itself behind, or
        // the same pixels get packed and shipped more than once.
        d.add(rect(0, 0, 99, 99), 800, 600);
        assert_eq!(d.rects.len(), 1);
        assert_eq!(d.rects[0], rect(0, 0, 99, 99));
    }

    #[test]
    fn a_contained_rect_is_dropped() {
        let mut d = Dirty::default();
        d.add(rect(0, 0, 99, 99), 800, 600);
        d.add(rect(10, 10, 19, 19), 800, 600);
        assert_eq!(d.rects.len(), 1);
        assert_eq!(d.rects[0], rect(0, 0, 99, 99));
    }

    #[test]
    fn scattered_damage_collapses_to_a_union_not_a_full_repaint() {
        // One rect past the budget, all clustered in a corner of a
        // large desktop. The union is still far cheaper than a full
        // repaint, so it must be kept as a rect.
        let mut d = Dirty::default();
        for i in 0..=(MAX_DIRTY_RECTS as u16) {
            let x = i * 4;
            d.add(rect(x, 0, x + 1, 1), 4000, 4000);
        }
        assert!(!d.full, "a corner cluster must not trigger a full-desktop repaint");
        assert_eq!(d.rects.len(), 1, "over budget collapses to exactly one union");
        assert_eq!(d.rects[0], rect(0, 0, MAX_DIRTY_RECTS as u16 * 4 + 1, 1));
    }

    #[test]
    fn damage_spread_across_the_desktop_becomes_a_full_repaint() {
        // Same over-budget trigger, but the damage touches opposite
        // corners so the union *is* the desktop. Tracking that as a
        // rect buys nothing over saying "repaint everything".
        let mut d = Dirty::default();
        let spread = [
            rect(0, 0, 1, 1),
            rect(98, 98, 99, 99),
            rect(10, 10, 11, 11),
            rect(20, 20, 21, 21),
            rect(30, 30, 31, 31),
            rect(40, 40, 41, 41),
            rect(50, 50, 51, 51),
            rect(60, 60, 61, 61),
            rect(70, 70, 71, 71),
        ];
        assert!(spread.len() > MAX_DIRTY_RECTS, "the fixture must exceed the rect budget");
        for r in spread {
            d.add(r, 100, 100);
        }
        assert!(d.full);
        assert!(d.rects.is_empty(), "a full repaint carries no rect list");
    }

    #[test]
    fn full_absorbs_further_damage() {
        let mut d = Dirty::default();
        d.mark_full();
        d.add(rect(1, 1, 2, 2), 100, 100);
        assert!(d.full);
        assert!(d.rects.is_empty());
    }

    #[test]
    fn rects_are_clamped_to_the_desktop() {
        // Some servers report rects past the negotiated DesktopSize
        // for cursor sprites. An unclamped rect would read past the
        // framebuffer in pack_subrect.
        let mut d = Dirty::default();
        d.add(rect(90, 90, 200, 200), 100, 100);
        assert_eq!(d.rects.len(), 1);
        assert_eq!(d.rects[0], rect(90, 90, 99, 99));
    }

    #[test]
    fn rects_entirely_outside_the_desktop_are_dropped() {
        let mut d = Dirty::default();
        d.add(rect(200, 200, 300, 300), 100, 100);
        assert!(d.is_empty());
    }

    #[test]
    fn zero_sized_desktop_is_not_a_panic() {
        let mut d = Dirty::default();
        d.add(rect(0, 0, 0, 0), 0, 0);
        assert!(d.is_empty());
    }

    #[test]
    fn containment_is_inclusive() {
        assert!(contains(&rect(0, 0, 9, 9), &rect(0, 0, 9, 9)));
        assert!(contains(&rect(0, 0, 9, 9), &rect(1, 1, 8, 8)));
        assert!(!contains(&rect(1, 1, 8, 8), &rect(0, 0, 9, 9)));
        assert!(!contains(&rect(0, 0, 9, 9), &rect(0, 0, 10, 9)));
    }

    #[test]
    fn rect_dims_are_inclusive() {
        assert_eq!(rect_dims(&rect(0, 0, 0, 0)), (1, 1));
        assert_eq!(rect_dims(&rect(10, 20, 19, 29)), (10, 10));
    }

    #[test]
    fn pixel_bytes_clamp_and_never_underflow() {
        assert_eq!(rect_pixel_bytes(&rect(0, 0, 1, 1), 100, 100), 2 * 2 * 4);
        // Clamped: 90..=99 is 10 wide, not 111.
        assert_eq!(rect_pixel_bytes(&rect(90, 90, 200, 200), 100, 100), 10 * 10 * 4);
        assert_eq!(rect_pixel_bytes(&rect(200, 0, 300, 1), 100, 100), 0);
        assert_eq!(rect_pixel_bytes(&rect(0, 0, 1, 1), 0, 0), 0);
    }

    #[test]
    fn bulk_compression_default_is_mppc_64k() {
        assert_eq!(DEFAULT_BULK_COMPRESSION, Some(CompressionType::K64));
        assert_eq!(parse_bulk_compression("default"), Ok(DEFAULT_BULK_COMPRESSION));
    }

    #[test]
    fn bulk_compression_accepts_the_documented_spellings() {
        assert_eq!(parse_bulk_compression("off"), Ok(None));
        assert_eq!(parse_bulk_compression("none"), Ok(None));
        assert_eq!(parse_bulk_compression("mppc8k"), Ok(Some(CompressionType::K8)));
        assert_eq!(parse_bulk_compression("k8"), Ok(Some(CompressionType::K8)));
        assert_eq!(parse_bulk_compression("mppc64k"), Ok(Some(CompressionType::K64)));
        assert_eq!(parse_bulk_compression("rdp6"), Ok(Some(CompressionType::Rdp6)));
        assert_eq!(parse_bulk_compression("rdp61"), Ok(Some(CompressionType::Rdp61)));
        assert_eq!(parse_bulk_compression("rdp6.1"), Ok(Some(CompressionType::Rdp61)));
        // Case and surrounding whitespace are tolerated.
        assert_eq!(parse_bulk_compression("  MPPC64K "), Ok(Some(CompressionType::K64)));
    }

    #[test]
    fn an_unknown_bulk_compression_is_an_error_not_a_fallback() {
        // Silently defaulting a typo would change a session's wire
        // behaviour without telling anyone (AGENTS.md §7).
        let err = parse_bulk_compression("mppc32k").expect_err("must reject");
        assert!(err.contains("mppc32k"), "{err}");
        assert!(err.contains("mppc64k"), "the error must list the valid values: {err}");
    }
}

/// The Graphics Pipeline composites into a framebuffer we own,
/// applies surface origins itself, and decides when to become the
/// authoritative frame source. All three are places where a quiet
/// mistake shows up as a black or misplaced desktop, so they are
/// tested directly.
#[cfg(test)]
mod egfx_tests {
    use super::{apply_egfx_event, current_surface, Dirty, EgfxEvent, EgfxFramebuffer};
    use ironrdp::graphics::image_processing::PixelFormat;
    use ironrdp::session::image::DecodedImage;

    fn rgba(w: u16, h: u16, fill: u8) -> Vec<u8> {
        vec![fill; usize::from(w) * usize::from(h) * 4]
    }

    #[test]
    fn a_new_framebuffer_is_inert_and_the_decoded_image_is_authoritative() {
        let image = DecodedImage::new(PixelFormat::RgbA32, 16, 8);
        let fb = EgfxFramebuffer::new(16, 8);
        assert!(!fb.active);
        let view = current_surface(&image, &fb);
        assert_eq!(view.stride, image.stride());
        assert!(std::ptr::eq(view.data.as_ptr(), image.data().as_ptr()));
    }

    #[test]
    fn blit_writes_at_the_output_origin_and_reports_the_region() {
        let mut fb = EgfxFramebuffer::new(8, 4);
        let rect = fb.blit(2, 1, 2, 2, &rgba(2, 2, 0xab)).expect("blit lands");
        assert_eq!((rect.left, rect.top, rect.right, rect.bottom), (2, 1, 3, 2));
        // Row 1, column 2 is the first written pixel.
        let off = (1 * 8 + 2) * 4;
        assert_eq!(&fb.data[off..off + 8], &[0xab; 8]);
        // Column 1 of the same row is untouched.
        assert_eq!(&fb.data[off - 4..off], &[0; 4]);
    }

    #[test]
    fn blit_clips_at_the_right_and_bottom_edges() {
        // A surface mapped near the edge legitimately overhangs.
        // Clipping keeps the visible part; rejecting would leave
        // stale pixels on screen.
        let mut fb = EgfxFramebuffer::new(4, 4);
        let rect = fb.blit(3, 3, 4, 4, &rgba(4, 4, 0x11)).expect("clipped blit still lands");
        assert_eq!((rect.left, rect.top, rect.right, rect.bottom), (3, 3, 3, 3));
        let off = (3 * 4 + 3) * 4;
        assert_eq!(&fb.data[off..off + 4], &[0x11; 4]);
    }

    #[test]
    fn blit_outside_the_framebuffer_is_dropped() {
        let mut fb = EgfxFramebuffer::new(4, 4);
        assert!(fb.blit(4, 0, 1, 1, &rgba(1, 1, 1)).is_none());
        assert!(fb.blit(0, 4, 1, 1, &rgba(1, 1, 1)).is_none());
        assert!(fb.blit(0, 0, 0, 0, &[]).is_none());
    }

    #[test]
    fn a_payload_of_the_wrong_length_is_rejected_not_truncated() {
        // A short payload from a malformed PDU must not be padded
        // into the framebuffer, and must not panic the pump.
        let mut fb = EgfxFramebuffer::new(4, 4);
        assert!(fb.blit(0, 0, 2, 2, &rgba(2, 2, 7)[..8]).is_none());
        assert!(fb.blit(0, 0, 2, 2, &rgba(4, 4, 7)).is_none());
        assert!(fb.data.iter().all(|&b| b == 0), "nothing may have been written");
    }

    #[test]
    fn the_first_landed_blit_takes_over_as_the_frame_source() {
        let image = DecodedImage::new(PixelFormat::RgbA32, 8, 4);
        let mut fb = EgfxFramebuffer::new(8, 4);
        let mut dirty = Dirty::default();
        let (mut w, mut h) = (8u16, 4u16);

        assert!(!fb.active);
        let resize = apply_egfx_event(
            EgfxEvent::Blit { x: 0, y: 0, width: 2, height: 2, rgba: rgba(2, 2, 5) },
            &mut fb,
            &mut dirty,
            &mut w,
            &mut h,
        );
        assert!(resize.is_none());
        assert!(fb.active);
        // Taking over must repaint whole — the old desktop lives in
        // the DecodedImage we just stopped reading.
        assert!(dirty.full);
        assert!(std::ptr::eq(current_surface(&image, &fb).data.as_ptr(), fb.data.as_ptr()));
    }

    #[test]
    fn a_dropped_blit_does_not_take_over_the_frame_source() {
        // The regression that matters: if we switched on *any* blit
        // event rather than one that landed, a stream of malformed
        // updates would blank the operator's desktop.
        let mut fb = EgfxFramebuffer::new(8, 4);
        let mut dirty = Dirty::default();
        let (mut w, mut h) = (8u16, 4u16);
        apply_egfx_event(
            EgfxEvent::Blit { x: 99, y: 99, width: 2, height: 2, rgba: rgba(2, 2, 5) },
            &mut fb,
            &mut dirty,
            &mut w,
            &mut h,
        );
        assert!(!fb.active);
        assert!(dirty.is_empty());
    }

    #[test]
    fn reset_graphics_resizes_and_reports_the_new_size() {
        let mut fb = EgfxFramebuffer::new(8, 4);
        let mut dirty = Dirty::default();
        let (mut w, mut h) = (8u16, 4u16);
        let resize = apply_egfx_event(EgfxEvent::Reset { width: 16, height: 9 }, &mut fb, &mut dirty, &mut w, &mut h)
            .expect("a size change is reported so the caller can emit it");
        assert_eq!((resize.width, resize.height), (16, 9));
        assert_eq!((w, h), (16, 9));
        assert_eq!(fb.data.len(), 16 * 9 * 4);
        assert!(dirty.full, "a reset framebuffer is blank and must be repainted whole");
    }

    #[test]
    fn reset_graphics_to_the_same_size_reports_nothing() {
        let mut fb = EgfxFramebuffer::new(8, 4);
        let mut dirty = Dirty::default();
        let (mut w, mut h) = (8u16, 4u16);
        assert!(
            apply_egfx_event(EgfxEvent::Reset { width: 8, height: 4 }, &mut fb, &mut dirty, &mut w, &mut h,).is_none()
        );
        assert_eq!((w, h), (8, 4));
    }

    #[test]
    fn a_degenerate_reset_is_ignored_rather_than_resizing_to_nothing() {
        let mut fb = EgfxFramebuffer::new(8, 4);
        let mut dirty = Dirty::default();
        let (mut w, mut h) = (8u16, 4u16);
        assert!(
            apply_egfx_event(EgfxEvent::Reset { width: 0, height: 0 }, &mut fb, &mut dirty, &mut w, &mut h,).is_none()
        );
        assert_eq!((w, h), (8, 4), "the desktop size must survive a malformed ResetGraphics");
        assert!(dirty.is_empty());
    }
}

/// Regression coverage for the frozen-desktop bug: a clipboard inbox
/// with no senders left is *permanently ready*, and the pump's
/// `select!` is `biased` with `read_pdu` below the clipboard branch.
/// Before [`ClipboardInbox`] gated that branch, every session with
/// clipboard redirection off — the default — read exactly `0 pdus`,
/// painted a black desktop forever and spun a core at 100 %.
#[cfg(test)]
mod clipboard_inbox_tests {
    use super::{ClipboardInbox, ClipboardMessage};
    use std::time::Duration;
    use tokio::sync::mpsc;

    /// The tokio semantic the original code got wrong: `recv()` on a
    /// receiver whose senders are gone does not park, it resolves —
    /// and keeps resolving.
    #[tokio::test]
    async fn an_inbox_parks_while_a_sender_lives_and_latches_closed_when_none_do() {
        let (tx, rx) = mpsc::unbounded_channel::<ClipboardMessage>();
        let mut inbox = ClipboardInbox::new(rx);
        assert!(inbox.is_open());

        let idle = tokio::time::timeout(Duration::from_millis(50), inbox.recv()).await;
        assert!(idle.is_err(), "a channel with a live sender must park, not resolve");
        assert!(inbox.is_open(), "parking is not closing");

        drop(tx);
        assert!(inbox.recv().await.is_none());
        assert!(!inbox.is_open(), "the inbox must latch closed so the pump can gate its branch");
        // Still `None`, immediately, on every subsequent poll — which
        // is exactly why the branch has to be gated rather than
        // merely `continue`d.
        assert!(inbox.recv().await.is_none());
        assert!(!inbox.is_open());
    }

    /// The pump's `select!` shape, gated. The PDU branch must be
    /// reached, and within one wasted iteration.
    #[tokio::test]
    async fn a_gated_clipboard_branch_lets_the_pdu_branch_run() {
        let (clip_tx, clip_rx) = mpsc::unbounded_channel::<ClipboardMessage>();
        // Redirection off: `open_rdp_session` never hands the proxy to
        // the bridge, so the sender dies with its stack frame.
        drop(clip_tx);
        let mut clipboard_rx = ClipboardInbox::new(clip_rx);

        let (pdu_tx, mut pdu_rx) = mpsc::unbounded_channel::<u8>();
        pdu_tx.send(7).expect("the server has a PDU waiting");

        let mut iterations = 0usize;
        let pdu = loop {
            iterations += 1;
            assert!(iterations <= 8, "the pump spun {iterations} times without polling read_pdu");
            let clipboard_live = clipboard_rx.is_open();
            tokio::select! {
                biased;
                msg = clipboard_rx.recv(), if clipboard_live => {
                    if msg.is_none() {
                        continue;
                    }
                }
                pdu = pdu_rx.recv() => break pdu,
            }
        };

        assert_eq!(pdu, Some(7));
        assert_eq!(iterations, 2, "one iteration to latch the inbox closed, one to read the PDU");
        assert!(!clipboard_rx.is_open());
    }

    /// The same shape *without* the gate — the bug as shipped. Kept
    /// as an executable statement of why the gate exists: the PDU
    /// branch is never polled, so a `continue` on `None` is a hot
    /// loop, not a no-op.
    #[tokio::test]
    async fn an_ungated_clipboard_branch_starves_the_pdu_branch() {
        let (clip_tx, mut clip_rx) = mpsc::unbounded_channel::<ClipboardMessage>();
        drop(clip_tx);
        let (pdu_tx, mut pdu_rx) = mpsc::unbounded_channel::<u8>();
        pdu_tx.send(7).expect("the server has a PDU waiting");

        for _ in 0..64 {
            tokio::select! {
                biased;
                msg = clip_rx.recv() => {
                    assert!(msg.is_none(), "a senderless channel yields None, forever");
                }
                _ = pdu_rx.recv() => panic!("unreachable: the clipboard branch is always ready first"),
            }
        }

        assert_eq!(pdu_rx.recv().await, Some(7), "the PDU sat unread the whole time");
    }
}

/// Wheel rotation is the one input event with a wire field narrower
/// than its Rust type: 9-bit two's complement, so [-256, 255]. A
/// value outside that range panics `MousePdu::encode`'s debug assert
/// and silently wraps in release — a fast flick would scroll the
/// wrong way. These tests pin the split.
#[cfg(test)]
mod wheel_tests {
    use super::{control_to_fastpath, wheel_events, RdpControl, WHEEL_UNITS_PER_NOTCH};
    use ironrdp::pdu::input::fast_path::FastPathInputEvent;
    use ironrdp::pdu::input::mouse::{MousePdu, PointerFlags};

    fn mouse(ev: &FastPathInputEvent) -> MousePdu {
        match ev {
            FastPathInputEvent::MouseEvent(m) => *m,
            other => panic!("expected a mouse event, got {other:?}"),
        }
    }

    #[test]
    fn one_notch_up_is_a_single_positive_vertical_event() {
        let events = wheel_events(WHEEL_UNITS_PER_NOTCH, false, 10, 20);
        assert_eq!(events.len(), 1);
        let m = mouse(&events[0]);
        assert_eq!(m.number_of_wheel_rotation_units, 120);
        assert!(m.flags.contains(PointerFlags::VERTICAL_WHEEL));
        assert!(!m.flags.contains(PointerFlags::HORIZONTAL_WHEEL));
        assert_eq!((m.x_position, m.y_position), (10, 20));
    }

    #[test]
    fn a_negative_rotation_keeps_its_sign_for_the_encoder() {
        // The WHEEL_NEGATIVE bit is set by `MousePdu::encode` from the
        // value, so the flag must NOT be pre-set here — doing both
        // would encode the sign twice.
        let events = wheel_events(-WHEEL_UNITS_PER_NOTCH, true, 1, 2);
        let m = mouse(&events[0]);
        assert_eq!(m.number_of_wheel_rotation_units, -120);
        assert!(m.flags.contains(PointerFlags::HORIZONTAL_WHEEL));
        assert!(!m.flags.contains(PointerFlags::WHEEL_NEGATIVE));
    }

    #[test]
    fn a_rotation_wider_than_the_wire_field_splits_instead_of_clamping() {
        let events = wheel_events(600, false, 5, 5);
        assert_eq!(events.len(), 3, "255 + 255 + 90");
        let units: Vec<i16> = events.iter().map(|e| mouse(e).number_of_wheel_rotation_units).collect();
        assert_eq!(units, vec![255, 255, 90]);
        assert_eq!(units.iter().map(|u| i32::from(*u)).sum::<i32>(), 600, "no rotation is lost");
        assert!(units.iter().all(|u| MousePdu::WHEEL_ROTATION_RANGE.contains(u)));
    }

    #[test]
    fn a_large_negative_rotation_splits_the_same_way() {
        let events = wheel_events(-600, false, 5, 5);
        let units: Vec<i16> = events.iter().map(|e| mouse(e).number_of_wheel_rotation_units).collect();
        assert_eq!(units, vec![-255, -255, -90]);
        assert!(units.iter().all(|u| MousePdu::WHEEL_ROTATION_RANGE.contains(u)));
    }

    #[test]
    fn a_zero_rotation_emits_no_pdu() {
        assert!(wheel_events(0, false, 1, 1).is_empty());
        assert!(
            control_to_fastpath(RdpControl::PointerWheel { units: 0, horizontal: false, x: 1, y: 1 }).is_none(),
            "an event that carried only a fractional carry must not reach the wire"
        );
    }

    #[test]
    fn control_to_fastpath_routes_a_wheel_control() {
        for units in [WHEEL_UNITS_PER_NOTCH, -WHEEL_UNITS_PER_NOTCH, 4000, -4000] {
            assert!(
                control_to_fastpath(RdpControl::PointerWheel { units, horizontal: false, x: 3, y: 4 }).is_some(),
                "a {units}-unit rotation must encode, not silently vanish"
            );
        }
    }

    #[test]
    fn an_absurd_rotation_is_clamped_rather_than_dropped() {
        // FastPathInput::new rejects a vector longer than 255 events,
        // which would turn a wild flick into no scroll at all.
        let events = wheel_events(i32::MAX, false, 0, 0);
        assert!(events.len() <= 16, "{} events", events.len());
        assert!(events
            .iter()
            .all(|e| MousePdu::WHEEL_ROTATION_RANGE.contains(&mouse(e).number_of_wheel_rotation_units)));
        assert!(
            control_to_fastpath(RdpControl::PointerWheel { units: i32::MIN, horizontal: true, x: 0, y: 0 }).is_some()
        );
    }
}

#[cfg(test)]
mod close_reason_tests {
    use super::{describe_read_error, describe_socket_end};

    #[test]
    fn a_socket_end_tells_a_clean_close_from_a_reset() {
        use std::io::{Error, ErrorKind};
        assert!(describe_socket_end(&Error::new(ErrorKind::UnexpectedEof, "x")).starts_with("clean EOF"));
        assert_eq!(describe_socket_end(&Error::new(ErrorKind::ConnectionReset, "x")), "reset (RST)");
        assert_eq!(describe_socket_end(&Error::other("boom")), "read error (boom)");
    }

    #[test]
    fn a_read_failure_is_described_for_the_operator() {
        use std::io::{Error, ErrorKind};
        let eof = describe_read_error(&Error::new(ErrorKind::UnexpectedEof, "eof"));
        assert!(eof.contains("without an RDP disconnect reason"), "{eof}");
        let reset = describe_read_error(&Error::new(ErrorKind::ConnectionReset, "reset"));
        assert!(reset.starts_with("connection reset by peer"), "{reset}");
        let other = describe_read_error(&Error::other("boom"));
        assert_eq!(other, "connection lost (boom)");
    }
}

#[cfg(test)]
mod reconnect_tests {
    use super::{
        active_output_name, build_connector_config, decide_reconnect, read_error_cause, redial_args,
        track_reconnect_cookie, ClipboardSettings, EndCause, RdpCredential, RdpOpenArgs, ReconnectCookie,
        ReconnectDecision, ReconnectEvent, SmartCardCredential, DEFAULT_BULK_COMPRESSION, RECONNECT_BACKOFF,
    };
    use ironrdp::pdu::rdp::session_info::ServerAutoReconnect;
    use ironrdp::session::ActiveStageOutput;
    use std::io::ErrorKind;
    use std::sync::{Mutex, OnceLock};
    use std::time::Duration;
    use zeroize::Zeroizing;

    const LOGON_ID: u32 = 6_210_279;
    const RANDOM: [u8; 16] =
        [0xC0, 0xFF, 0xEE, 0x5A, 0x11, 0xD0, 0x0D, 0xF0, 0x0B, 0xA4, 0xBE, 0xEF, 0x77, 0x31, 0x9C, 0xE2];

    fn server_cookie() -> ServerAutoReconnect {
        ServerAutoReconnect { logon_id: LOGON_ID, random_bits: RANDOM }
    }

    /// Every way the cookie could be rendered into text.
    fn leaks_cookie(text: &str) -> bool {
        let hex: String = RANDOM.iter().map(|b| format!("{b:02x}")).collect();
        let decimal = format!("{:?}", RANDOM);
        let decimal_inner = decimal.trim_start_matches('[').trim_end_matches(']');
        let lower = text.to_lowercase();
        lower.contains(&hex)
            || lower.contains(&hex[..8])
            || text.contains(decimal_inner)
            || text.contains("192, 255, 238")
            || text.contains(&LOGON_ID.to_string())
            || lower.contains(&format!("{LOGON_ID:x}"))
    }

    fn args(credential: RdpCredential, ticket_cookie: Option<String>) -> RdpOpenArgs {
        RdpOpenArgs {
            host: "rdp.example.test".to_owned(),
            port: 3389,
            username: "alice".to_owned(),
            credential,
            domain: Some("CORP".to_owned()),
            label: "rdp alice@rdp.example.test:3389".to_owned(),
            on_close: None,
            aggressive_performance: false,
            enable_egfx: false,
            bulk_compression: DEFAULT_BULK_COMPRESSION,
            clipboard: ClipboardSettings::off(),
            clipboard_audit: crate::session::rdp_clipboard::audit::AuditContext {
                resource: "r".into(),
                profile_id: "p".into(),
                vault_audit: false,
            },
            ticket_cookie,
            tls_pin_sha256: Some("sha256:00".to_owned()),
        }
    }

    fn password(pw: &str) -> RdpCredential {
        RdpCredential::Password(Zeroizing::new(pw.to_owned()))
    }

    // --- which exits are retried -------------------------------------------

    #[test]
    fn a_deliberate_end_is_never_retried() {
        // Operator close, server Terminate, a rejected cookie, a protocol
        // error: all `Final`, whatever else holds.
        assert_eq!(decide_reconnect(EndCause::Final, Ok(()), true, 0), ReconnectDecision::Stop(None));
        assert_eq!(decide_reconnect(EndCause::Final, Err("x"), false, 5), ReconnectDecision::Stop(None));
    }

    #[test]
    fn a_lost_transport_is_retried_with_bounded_backoff() {
        assert_eq!(
            decide_reconnect(EndCause::TransportLost, Ok(()), true, 0),
            ReconnectDecision::Retry { attempt: 1, delay: RECONNECT_BACKOFF[0] }
        );
        assert_eq!(
            decide_reconnect(EndCause::TransportLost, Ok(()), true, 1),
            ReconnectDecision::Retry { attempt: 2, delay: RECONNECT_BACKOFF[1] }
        );
        let ReconnectDecision::Stop(Some(why)) =
            decide_reconnect(EndCause::TransportLost, Ok(()), true, RECONNECT_BACKOFF.len() as u32)
        else {
            panic!("the budget must run out");
        };
        assert!(why.contains("gave up"), "{why}");
        assert!(RECONNECT_BACKOFF.len() <= 2, "at most two attempts per drop");
        assert!(RECONNECT_BACKOFF.iter().all(|d| *d <= Duration::from_secs(10)));
    }

    #[test]
    fn a_lost_transport_without_a_cookie_or_eligibility_is_not_retried() {
        let ReconnectDecision::Stop(Some(why)) = decide_reconnect(EndCause::TransportLost, Ok(()), false, 0) else {
            panic!("no cookie, no reconnect");
        };
        assert!(why.contains("no auto-reconnect cookie"), "{why}");
        assert_eq!(
            decide_reconnect(EndCause::TransportLost, Err("brokered"), true, 0),
            ReconnectDecision::Stop(Some("brokered".to_string()))
        );
    }

    #[test]
    fn only_eof_and_reset_style_reads_count_as_a_lost_transport() {
        for kind in
            [ErrorKind::UnexpectedEof, ErrorKind::ConnectionReset, ErrorKind::ConnectionAborted, ErrorKind::BrokenPipe]
        {
            assert_eq!(read_error_cause(kind), EndCause::TransportLost, "{kind:?}");
        }
        for kind in [ErrorKind::InvalidData, ErrorKind::Other, ErrorKind::PermissionDenied] {
            assert_eq!(read_error_cause(kind), EndCause::Final, "{kind:?}");
        }
    }

    // --- what a reconnect dials with ---------------------------------------

    #[test]
    fn a_redial_carries_no_credential_and_keeps_the_pin() {
        let redial = redial_args(&args(password("hunter2"), None)).expect("a direct password session can resume");
        match &redial.credential {
            RdpCredential::Password(pw) => assert!(pw.is_empty(), "the password must not be kept for a redial"),
            RdpCredential::SmartCard(_) => panic!("credential kind changed"),
        }
        assert!(redial.ticket_cookie.is_none());
        assert!(redial.on_close.is_none());
        assert_eq!(redial.tls_pin_sha256.as_deref(), Some("sha256:00"));
        assert_eq!((redial.host.as_str(), redial.port, redial.username.as_str()), ("rdp.example.test", 3389, "alice"));
        // Without a password the server is never asked to log on again.
        assert!(!build_connector_config(&redial).autologon);
    }

    #[test]
    fn brokered_and_smart_card_sessions_do_not_resume() {
        let brokered = redial_args(&args(password(""), Some("tkt_0123".into()))).err().expect("ticket is single-use");
        assert!(brokered.contains("single-use"), "{brokered}");
        let sc = RdpCredential::SmartCard(SmartCardCredential {
            certificate_der: vec![1],
            private_key_der: vec![2],
            pin: "0000".into(),
        });
        assert!(redial_args(&args(sc, None)).is_err());
    }

    // --- the cookie never leaves host memory -------------------------------

    struct Capture;
    static CAPTURED: Mutex<Vec<String>> = Mutex::new(Vec::new());

    impl log::Log for Capture {
        fn enabled(&self, _: &log::Metadata<'_>) -> bool {
            true
        }
        fn log(&self, record: &log::Record<'_>) {
            CAPTURED.lock().unwrap().push(format!("{} {}", record.target(), record.args()));
        }
        fn flush(&self) {}
    }

    fn capture_logs() {
        static INIT: OnceLock<()> = OnceLock::new();
        INIT.get_or_init(|| {
            log::set_logger(&Capture).expect("no other logger in this test binary");
            log::set_max_level(log::LevelFilter::Trace);
        });
    }

    #[test]
    fn the_cookie_never_reaches_a_log_line_or_an_event() {
        capture_logs();
        let label = "rdp reconnect-leak-test";
        let mut slot = None;

        assert!(
            track_reconnect_cookie(ActiveStageOutput::AutoReconnectCookie(server_cookie()), &mut slot, label).is_none()
        );
        assert!(slot.is_some(), "the cookie is kept");
        // A regenerated cookie replaces the old one.
        let newer = ServerAutoReconnect { logon_id: LOGON_ID, random_bits: [7; 16] };
        track_reconnect_cookie(ActiveStageOutput::AutoReconnectCookie(newer), &mut slot, label);
        assert_eq!(slot.as_ref().map(|c| c.for_connector().random_bits), Some([7; 16]));
        track_reconnect_cookie(ActiveStageOutput::AutoReconnectCookie(server_cookie()), &mut slot, label);

        let reason = track_reconnect_cookie(ActiveStageOutput::AutoReconnectFailed, &mut slot, label)
            .expect("a rejected cookie ends the session");
        assert!(slot.is_none(), "a rejected cookie is dropped");
        assert!(reason.contains("refused to resume"), "{reason}");

        let mine: Vec<String> = CAPTURED.lock().unwrap().iter().filter(|l| l.contains(label)).cloned().collect();
        assert!(mine.iter().any(|l| l.contains("issued an auto-reconnect cookie")), "logger saw nothing: {mine:?}");
        for line in &mine {
            assert!(!leaks_cookie(line), "cookie in log line: {line}");
        }
        assert!(!leaks_cookie(&reason));

        let cookie = ReconnectCookie::new(server_cookie());
        assert!(!leaks_cookie(&format!("{cookie:?}")));
        assert!(!leaks_cookie(active_output_name(&ActiveStageOutput::AutoReconnectCookie(server_cookie()))));

        for event in [
            ReconnectEvent::Reconnecting { attempt: 1, max_attempts: 2, reason: reason.clone() },
            ReconnectEvent::Resumed { width: 1280, height: 800 },
        ] {
            let json = serde_json::to_string(&event).unwrap();
            assert!(!leaks_cookie(&json), "cookie in event: {json}");
        }
    }

    #[test]
    fn the_cookie_wipe_used_by_drop_clears_it() {
        let mut cookie = ReconnectCookie::new(server_cookie());
        cookie.wipe();
        assert_eq!(cookie.0.random_bits, [0; 16]);
        assert_eq!(cookie.0.logon_id, 0);
    }

    #[test]
    fn the_reconnect_event_shape_is_what_the_pane_reads() {
        let json = serde_json::to_value(ReconnectEvent::Reconnecting {
            attempt: 1,
            max_attempts: 2,
            reason: "connection lost".into(),
        })
        .unwrap();
        assert_eq!(json["phase"], "reconnecting");
        assert_eq!(json["attempt"], 1);
        assert_eq!(json["max_attempts"], 2);
        let json = serde_json::to_value(ReconnectEvent::Resumed { width: 10, height: 20 }).unwrap();
        assert_eq!(json["phase"], "resumed");
    }
}

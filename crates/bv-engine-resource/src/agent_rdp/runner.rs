//! The seam to the RDP worker (`features/mcp-brokered-sessions.md` §7.1). The
//! worker is a long-lived plugin process (T124's substrate) whose host lives
//! in the facade, above this crate, so the facade installs the runner at
//! assembly, as it installs the SQL runner. A test stands in a mock.

use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, OnceLock, RwLock},
    time::Duration,
};

use bv_mcp::dispatcher::RdpAction;
use tokio::sync::watch;
use zeroize::Zeroizing;

use super::credential::RdpCredentialGrant;
use crate::{
    kernel_api::{mcp_events::AbortCause, VaultCtx},
    logical::Request,
};

/// Where the worker dials. Always an address the vault resolved (and, for
/// the target, the destination policy checked): the worker never resolves a
/// name itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdpDialTarget {
    /// The `ip:port` dialed: the checked target, or the bastion's RDP
    /// listener. On the direct leg the credential is released for this
    /// endpoint only.
    pub endpoint: SocketAddr,
    /// The host name (or address) for TLS SNI and, on the direct leg, the
    /// CredSSP service principal `TERMSRV/<server_name>`: the target's
    /// configured host, or the bastion listener's. Never dialed.
    pub server_name: String,
    /// SHA-256 (lower-case hex) of the DER leaf certificate the peer must
    /// present: the profile's `host_key_pin` on the direct leg (optional),
    /// the bastion listener's pin from its Rustion target record on the
    /// bastion leg (always set). The worker compares it inside the TLS
    /// handshake and refuses on mismatch (`tls_pin_mismatch`).
    pub tls_pin_sha256: Option<String>,
}

/// How the worker gets the call logged on.
pub enum RdpLeg {
    /// It logs on to the target itself over NLA, with the credential the
    /// vault releases through the `resource_rdp_credential` host call only.
    Direct { credential: Box<RdpCredentialGrant> },
    /// It presents a Rustion agent RDP ticket at the bastion's RDP listener
    /// (`features/mcp-brokered-sessions.md` §7.7); the bastion logs on to
    /// the target with the credential sealed to it. No credential is
    /// released to the worker: its invocation carries no grant.
    Bastion {
        /// The single-use `tkt_…` ticket, wiped on drop.
        ticket: Zeroizing<String>,
    },
}

impl RdpLeg {
    /// `direct` or `bastion`, as transcripts and events name the route.
    pub fn route(&self) -> &'static str {
        match self {
            Self::Direct { .. } => "direct",
            Self::Bastion { .. } => "bastion",
        }
    }
}

impl std::fmt::Debug for RdpLeg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct { credential } => f.debug_struct("Direct").field("credential", credential).finish(),
            Self::Bastion { .. } => f.debug_struct("Bastion").field("ticket", &"<redacted>").finish(),
        }
    }
}

/// One confirmed RDP call, as the handler hands it to the runner.
#[derive(Debug)]
pub struct AgentRdpRun {
    /// Canonical namespace the call runs in (`""` = root).
    pub namespace: String,
    pub resource: String,
    pub profile_id: String,
    /// The `ar_…` id the events and the transcript carry.
    pub session_id: String,
    pub target: RdpDialTarget,
    /// How the call is logged on: the credential grant (direct) or the
    /// bastion's ticket.
    pub leg: RdpLeg,
    /// The validated actions, in order.
    pub actions: Vec<RdpAction>,
    /// The desktop size the worker requests; coordinates are in it.
    pub desktop_width: u32,
    pub desktop_height: u32,
    /// Connect, logon, actions and capture must finish within this.
    pub timeout: Duration,
}

/// The desktop after the actions: raw pixels, which the vault encodes.
pub struct AgentRdpFrame {
    pub width: u32,
    pub height: u32,
    /// RGB, 8 bits per channel, row-major, no padding: `width * height * 3`
    /// bytes. Wiped on drop: a screen can show a secret.
    pub rgb: Zeroizing<Vec<u8>>,
    /// Actions the worker applied before the capture.
    pub actions_applied: u32,
    /// What the worker negotiated: `nla` for a password logon (direct),
    /// `rustion-tls` for a ticket presented at a bastion.
    pub security: String,
}

impl std::fmt::Debug for AgentRdpFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentRdpFrame")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("rgb_bytes", &self.rgb.len())
            .field("actions_applied", &self.actions_applied)
            .field("security", &self.security)
            .finish()
    }
}

/// How a run ended without a frame.
#[derive(Debug, Clone, PartialEq)]
pub enum AgentRdpFailure {
    /// No RDP worker is registered, it is quarantined, or its grant is not
    /// live.
    Unavailable(String),
    /// The worker refused: `reason` is its stable code (`nla_required`,
    /// `tls_pin_mismatch`, `logon_failed`, `desktop_size_refused`, ...).
    Refused { reason: String, message: String },
    /// The deadline passed; the worker disconnected.
    TimedOut,
    /// Revocation or the kill switch ended it; the worker disconnected.
    Aborted(AbortCause),
    /// The worker or its process failed.
    Failed(String),
}

/// What a run's future resolves to.
pub type AgentRdpFuture<'a> = Pin<Box<dyn Future<Output = Result<AgentRdpFrame, AgentRdpFailure>> + Send + 'a>>;

/// What a preflight resolves to.
pub type AgentRdpCheck<'a> = Pin<Box<dyn Future<Output = Result<(), AgentRdpFailure>> + Send + 'a>>;

/// Runs one confirmed RDP call through the worker. `caller` is the MCP
/// request without its body: the invocation's caller, which holds the
/// grant for the `resource_rdp_credential` host call on the direct leg and
/// no grant at all on the bastion leg. The runner must end the worker's
/// session on every path and stop when `abort` fires.
pub trait AgentRdpRunner: Send + Sync {
    /// Whether a worker can take a call now (registered, not quarantined,
    /// granted). Asked before the operator's MFA ticket is redeemed and the
    /// credential is read, so a missing worker spends neither.
    fn preflight<'a>(&'a self, _ctx: Arc<dyn VaultCtx>) -> AgentRdpCheck<'a> {
        Box::pin(async { Ok(()) })
    }

    fn run<'a>(
        &'a self,
        ctx: Arc<dyn VaultCtx>,
        caller: Request,
        call: AgentRdpRun,
        abort: watch::Receiver<Option<AbortCause>>,
    ) -> AgentRdpFuture<'a>;
}

static RUNNER: OnceLock<RwLock<Option<Arc<dyn AgentRdpRunner>>>> = OnceLock::new();

fn slot() -> &'static RwLock<Option<Arc<dyn AgentRdpRunner>>> {
    RUNNER.get_or_init(|| RwLock::new(None))
}

/// Install the facade's runner. First call wins.
pub fn set_agent_rdp_runner(runner: Arc<dyn AgentRdpRunner>) {
    let mut slot = slot().write().unwrap_or_else(|p| p.into_inner());
    if slot.is_none() {
        *slot = Some(runner);
    }
}

/// Replace the runner whatever was installed: end-to-end tests stand a mock
/// worker in. Not compiled into a release build.
#[cfg(any(test, feature = "test-support"))]
pub fn replace_agent_rdp_runner_for_tests(runner: Arc<dyn AgentRdpRunner>) {
    *slot().write().unwrap_or_else(|p| p.into_inner()) = Some(runner);
}

/// The installed runner, `None` on a host without one.
pub fn agent_rdp_runner() -> Option<Arc<dyn AgentRdpRunner>> {
    slot().read().unwrap_or_else(|p| p.into_inner()).clone()
}

//! Second factor for SSO logins (T590). An OIDC or SAML callback hands its
//! prepared `Auth` to [`hold_or_issue`]: without an MFA requirement it comes
//! straight back; otherwise it is parked under an opaque, single-use,
//! short-lived `mfa_token` that only a verified TOTP code or FIDO2 assertion
//! on the `v2/mfa/*` paths [`register`] mounts can release. Every error
//! refuses the login. Paths and storage: features/sso-mfa.md.

use bv_errors as errors;
use bv_kernel_api as kernel_api;
use bv_logical as logical;
use bv_storage as storage;

pub use bv_errors::{bv_error_response, bv_error_response_status, bv_error_string};
pub use bv_logical::{new_fields, new_fields_internal, new_path, new_path_internal};

mod config;
mod flow;
mod paths;
mod pending;

#[cfg(all(test, not(feature = "sync_handler")))]
mod tests;

pub use config::{MfaRpConfig, MFA_CONFIG_KEY};
pub use flow::{hold_or_issue, is_mfa_pending};
pub use paths::{register, MFA_UNAUTH_PATHS};
pub use pending::{MAX_FAILED_ATTEMPTS, PENDING_TTL_SECS};

/// Factor names as they appear in `factors`, in the order a client should
/// prefer them: FIDO2 first, it is phishing-resistant.
pub const FACTOR_FIDO2: &str = "fido2";
pub const FACTOR_TOTP: &str = "totp";

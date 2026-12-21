//! The Share Viewer (features/third-party-sharing.md, Phase 2, T612): the
//! only thing a person outside the vault talks to. It opens a share token
//! sealed to this viewer, lets the recipient set an 8-digit PIN, and reveals
//! the secret once per access by redeeming the grant at the vault over mTLS.

pub mod app;
pub mod config;
pub mod html;
pub mod http;
pub mod keystore;
pub mod lockout;
pub mod logging;
pub mod pin;
pub mod store;
pub mod tls;
pub mod vault;

#[cfg(test)]
mod engine_tests;
#[cfg(test)]
mod tests;

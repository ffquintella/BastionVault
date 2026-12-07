//! TLS configuration builder for [`RemoteBackend`](crate::RemoteBackend).
//!
//! Ported from `bastion_vault::api::client::TLSConfigBuilder` so the
//! client crate doesn't depend on the server. Same behaviour: PEM
//! material on disk or in memory, optional client mTLS, optional
//! `insecure` toggle that disables verification (for self-signed
//! dev/test setups — never production).

use std::{fs, path::PathBuf, sync::Arc};

use rustls::crypto::{aws_lc_rs, CryptoProvider};
use ureq::tls::{Certificate, ClientCert, PemItem, PrivateKey, RootCerts, TlsConfig};

use crate::error::ClientError;

/// The rustls provider every BastionVault client link uses: aws-lc-rs with
/// `X25519MLKEM768` as its only key-exchange group.
///
/// Post-quantum key exchange is mandatory, so there is no classical group to
/// fall back to: a server without ML-KEM fails the handshake instead of
/// negotiating ECDHE. The hybrid group exists only in TLS 1.3, so a TLS 1.2
/// handshake cannot complete either (ureq offers both versions and rustls
/// cannot drop the TLS 1.2 suites without panicking, so the group is what
/// enforces 1.3). The server side lives in `bvault server` and applies the
/// same provider plus a TLS 1.3-only version list.
pub fn pq_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

/// TLS configuration with the mandatory post-quantum provider and nothing
/// else customised: system/WebPKI roots, no client certificate.
pub fn default_tls_config() -> TlsConfig {
    TlsConfig::builder().unversioned_rustls_crypto_provider(pq_crypto_provider()).build()
}

#[derive(Default, Clone)]
pub struct TLSConfigBuilder {
    pub server_ca_pem: Option<Vec<u8>>,
    pub client_cert_pem: Option<Vec<u8>>,
    pub client_key_pem: Option<Vec<u8>>,
    pub tls_server_name: Option<String>,
    pub insecure: bool,
}

#[derive(Clone)]
pub struct ClientTlsConfig {
    pub(crate) tls_config: TlsConfig,
}

impl TLSConfigBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_server_ca_path(mut self, path: &PathBuf) -> Result<Self, ClientError> {
        self.server_ca_pem = Some(fs::read(path)?);
        Ok(self)
    }

    pub fn with_server_ca_pem(mut self, pem: &str) -> Self {
        self.server_ca_pem = Some(pem.as_bytes().to_vec());
        self
    }

    pub fn with_client_cert_path(mut self, cert_path: &PathBuf, key_path: &PathBuf) -> Result<Self, ClientError> {
        self.client_cert_pem = Some(fs::read(cert_path)?);
        self.client_key_pem = Some(fs::read(key_path)?);
        Ok(self)
    }

    pub fn with_client_cert_pem(mut self, cert_pem: &str, key_pem: &str) -> Self {
        self.client_cert_pem = Some(cert_pem.as_bytes().to_vec());
        self.client_key_pem = Some(key_pem.as_bytes().to_vec());
        self
    }

    pub fn with_insecure(mut self, insecure: bool) -> Self {
        self.insecure = insecure;
        self
    }

    pub fn build(self) -> Result<ClientTlsConfig, ClientError> {
        let mut tls_builder = TlsConfig::builder().unversioned_rustls_crypto_provider(pq_crypto_provider());

        if self.insecure {
            log::debug!("bv-client: TLS verification disabled");
            tls_builder = tls_builder.disable_verification(true);
        } else if let Some(server_ca) = &self.server_ca_pem {
            let root_certs: Vec<Certificate<'static>> = ureq::tls::parse_pem(server_ca)
                .filter_map(|item| match item {
                    Ok(PemItem::Certificate(cert)) => Some(cert),
                    _ => None,
                })
                .collect();
            tls_builder = tls_builder.root_certs(RootCerts::Specific(Arc::new(root_certs)));
        }

        if let (Some(cert_pem), Some(key_pem)) = (&self.client_cert_pem, &self.client_key_pem) {
            let client_certs: Vec<Certificate<'static>> = ureq::tls::parse_pem(cert_pem)
                .filter_map(|item| match item {
                    Ok(PemItem::Certificate(cert)) => Some(cert),
                    _ => None,
                })
                .collect();
            let client_key = PrivateKey::from_pem(key_pem).map_err(|e| ClientError::tls(e.to_string()))?;
            tls_builder = tls_builder.client_cert(Some(ClientCert::new_with_certs(&client_certs, client_key)));
        }

        Ok(ClientTlsConfig { tls_config: tls_builder.build() })
    }
}

#[cfg(test)]
mod tests {
    use super::pq_crypto_provider;

    /// The mandatory-PQ rule: ML-KEM hybrid is the only group on offer, so a
    /// peer without it fails instead of negotiating classical ECDHE.
    #[test]
    fn provider_offers_only_x25519mlkem768() {
        let groups: Vec<_> = pq_crypto_provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, vec![rustls::NamedGroup::X25519MLKEM768]);
    }
}

//! TLS for both sides, TLS 1.3 only with the aws-lc-rs provider. The link to
//! the vault offers `X25519MLKEM768` and nothing else, as the vault listener
//! demands, trusts only the configured vault CA, and presents the viewer's
//! client certificate. The recipient-facing listener is post-quantum only
//! too unless the operator explicitly allows classical key exchange.

use std::{path::Path, sync::Arc};

use rustls::{
    crypto::{aws_lc_rs, CryptoProvider},
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    ClientConfig, RootCertStore, ServerConfig,
};

fn provider(allow_classical: bool) -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = if allow_classical {
        vec![aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1]
    } else {
        vec![aws_lc_rs::kx_group::X25519MLKEM768]
    };
    Arc::new(provider)
}

fn read(path: &Path, what: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{what} {}: {e}", path.display()))
}

pub fn certificates(pem: &[u8], what: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{what}: malformed PEM: {e:?}"))?;
    if certs.is_empty() {
        return Err(format!("{what}: no PEM certificate found"));
    }
    Ok(certs)
}

/// The key's PEM error is not echoed: it could quote part of the file.
pub fn private_key(pem: &[u8], what: &str) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_slice(pem).map_err(|_| format!("{what}: no PEM private key found, or the PEM is malformed"))
}

/// The recipient-facing listener. No client certificate: recipients have none.
pub fn server_config_from_pem(cert: &[u8], key: &[u8], allow_classical: bool) -> Result<Arc<ServerConfig>, String> {
    let mut config = ServerConfig::builder_with_provider(provider(allow_classical))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS 1.3 unavailable: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certificates(cert, "listener certificate")?, private_key(key, "listener key")?)
        .map_err(|e| format!("listener certificate and key do not form a usable identity: {e}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

pub fn server_config(cert: &Path, key: &Path, allow_classical: bool) -> Result<Arc<ServerConfig>, String> {
    let key_pem = zeroize::Zeroizing::new(read(key, "listener key")?);
    server_config_from_pem(&read(cert, "listener certificate")?, &key_pem, allow_classical)
}

/// The vault link: trust only `ca`, present the viewer's certificate.
pub fn client_config_from_pem(ca: &[u8], cert: &[u8], key: &[u8]) -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    for c in certificates(ca, "vault CA")? {
        roots.add(c).map_err(|e| format!("vault CA: unusable certificate: {e}"))?;
    }
    let mut config = ClientConfig::builder_with_provider(provider(false))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS 1.3 unavailable: {e}"))?
        .with_root_certificates(roots)
        .with_client_auth_cert(certificates(cert, "viewer client certificate")?, private_key(key, "viewer client key")?)
        .map_err(|e| format!("viewer client certificate and key do not form a usable identity: {e}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

pub fn client_config(ca: &Path, cert: &Path, key: &Path) -> Result<Arc<ClientConfig>, String> {
    let key_pem = zeroize::Zeroizing::new(read(key, "viewer client key")?);
    client_config_from_pem(&read(ca, "vault CA")?, &read(cert, "viewer client certificate")?, &key_pem)
}

#[cfg(test)]
pub(crate) mod tests {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

    use super::*;

    /// A throwaway CA and one leaf it issued, as PEM.
    pub(crate) struct Pki {
        pub ca_pem: String,
        pub leaf_pem: String,
        pub leaf_key_pem: String,
    }

    pub(crate) fn pki(leaf_name: &str) -> Pki {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, "test CA");
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec![leaf_name.to_string()]).unwrap().signed_by(&leaf_key, &issuer).unwrap();
        Pki { ca_pem: ca.pem(), leaf_pem: leaf.pem(), leaf_key_pem: leaf_key.serialize_pem() }
    }

    pub(crate) fn test_client_config() -> Arc<ClientConfig> {
        let p = pki("viewer.test");
        client_config_from_pem(p.ca_pem.as_bytes(), p.leaf_pem.as_bytes(), p.leaf_key_pem.as_bytes()).unwrap()
    }

    #[test]
    fn the_vault_link_offers_only_post_quantum_key_exchange() {
        let groups: Vec<_> = provider(false).kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, vec![rustls::NamedGroup::X25519MLKEM768]);
        let config = test_client_config();
        assert!(config.client_auth_cert_resolver.has_certs(), "the viewer always presents its certificate");
    }

    #[test]
    fn classical_key_exchange_is_only_there_when_asked_for() {
        let p = pki("viewer.test");
        let pq = server_config_from_pem(p.leaf_pem.as_bytes(), p.leaf_key_pem.as_bytes(), false).unwrap();
        let groups: Vec<_> = pq.crypto_provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, vec![rustls::NamedGroup::X25519MLKEM768]);
        let mixed = server_config_from_pem(p.leaf_pem.as_bytes(), p.leaf_key_pem.as_bytes(), true).unwrap();
        assert_eq!(mixed.crypto_provider().kx_groups.len(), 3);
    }

    #[test]
    fn missing_or_garbage_material_is_refused_without_quoting_keys() {
        let p = pki("viewer.test");
        assert!(server_config_from_pem(b"", p.leaf_key_pem.as_bytes(), false).is_err());
        let err =
            server_config_from_pem(p.leaf_pem.as_bytes(), b"-----BEGIN PRIVATE KEY-----\nAAAA\n", false).err().unwrap();
        assert!(!err.contains("AAAA"), "{err}");
        assert!(client_config_from_pem(b"not pem", p.leaf_pem.as_bytes(), p.leaf_key_pem.as_bytes()).is_err());
        assert!(server_config(Path::new("/nonexistent/cert.pem"), Path::new("/nonexistent/key.pem"), false).is_err());
    }
}

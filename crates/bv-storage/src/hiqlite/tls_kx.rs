//! Key-exchange policy for hiqlite's Raft and API TLS channels (T576, S16),
//! described for operators in `docs/configuration.md`.
//!
//! hiqlite's listeners and clients (verified ones too since T577) and our `ureq`
//! agent use the rustls process-default provider, so this module picks that
//! provider, then checks what each channel's client really offers.

use std::collections::HashMap;

use bv_errors::RvError;
use hiqlite::tls::ServerTlsConfig;
use rustls::{crypto::CryptoProvider, NamedGroup};
use serde_json::Value;

const KEY_POLICY: &str = "tls_kx_policy";
const HYBRID_PREFERRED: &str = "hybrid_preferred";
const PQ_ONLY: &str = "pq_only";

/// Which key-exchange groups hiqlite's TLS channels may negotiate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum TlsKxPolicy {
    /// aws-lc-rs defaults: X25519MLKEM768 first, X25519/secp256r1/secp384r1
    /// still offered, so a peer without ML-KEM gets classical ECDHE.
    #[default]
    HybridPreferred,
    /// X25519MLKEM768 only; a peer without it fails the handshake.
    PqOnly,
}

impl TlsKxPolicy {
    /// Read `tls_kx_policy`. Absent means `hybrid_preferred`; any other value
    /// than the two names is a startup error, never a default.
    pub(super) fn from_conf(conf: &HashMap<String, Value>) -> Result<Self, RvError> {
        match conf.get(KEY_POLICY) {
            None => Ok(Self::HybridPreferred),
            Some(Value::String(s)) if s == HYBRID_PREFERRED => Ok(Self::HybridPreferred),
            Some(Value::String(s)) if s == PQ_ONLY => Ok(Self::PqOnly),
            Some(other) => Err(config_error(format!(
                "`{KEY_POLICY}` = {other} is not valid; use \"{HYBRID_PREFERRED}\" (default) or \"{PQ_ONLY}\""
            ))),
        }
    }

    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::HybridPreferred => HYBRID_PREFERRED,
            Self::PqOnly => PQ_ONLY,
        }
    }

    /// The provider this policy installs as the process default.
    pub(super) fn provider(self) -> CryptoProvider {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        if self == Self::PqOnly {
            // Not SECP256R1MLKEM768 or pure ML-KEM: cluster nodes all agree on
            // X25519MLKEM768, and pure ML-KEM drops the classical hedge.
            // Cipher suites stay: a TLS 1.2 handshake then fails for want of a
            // group, where removing them would make a TLS 1.2-only listener
            // panic in `builder_with_protocol_versions` (it unwraps).
            provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        }
        provider
    }
}

impl std::fmt::Display for TlsKxPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `pq_only` with TLS switched off on a channel would leave it in plaintext,
/// which is weaker than the classical TLS the policy exists to refuse.
pub(super) fn require_tls_enabled(policy: TlsKxPolicy, raft_disabled: bool, api_disabled: bool) -> Result<(), RvError> {
    if policy != TlsKxPolicy::PqOnly {
        return Ok(());
    }
    for (channel, disabled) in [("raft", raft_disabled), ("api", api_disabled)] {
        if disabled {
            return Err(config_error(format!(
                "`{KEY_POLICY} = \"{PQ_ONLY}\"` requires TLS on both channels, but `tls_{channel}_disable = true` \
                 leaves the {channel} channel in plaintext"
            )));
        }
    }
    Ok(())
}

/// Make `policy`'s provider the process default before hiqlite starts.
///
/// `hybrid_preferred` keeps the pre-T576 rule, first install wins, and
/// [`verify_channels`] reports what the winner offers. rustls cannot replace
/// an installed provider, so `pq_only` keeps one only if it is
/// post-quantum-only as well, and fails startup otherwise.
pub(super) fn install_process_provider(policy: TlsKxPolicy) -> Result<(), RvError> {
    match policy {
        TlsKxPolicy::HybridPreferred => {
            let _ = policy.provider().install_default();
            Ok(())
        }
        TlsKxPolicy::PqOnly => {
            if policy.provider().install_default().is_ok() {
                log::info!(
                    "hiqlite: installed the process-wide rustls provider with X25519MLKEM768 as its only \
                     key-exchange group ({KEY_POLICY} = {policy})"
                );
                return Ok(());
            }
            ensure_installed_is_pq_only(CryptoProvider::get_default().map(|p| p.as_ref()))
        }
    }
}

/// The `pq_only` decision when another component installed the process
/// provider first.
fn ensure_installed_is_pq_only(installed: Option<&CryptoProvider>) -> Result<(), RvError> {
    let Some(installed) = installed else {
        // `install_default` only fails when a provider is set, so this is a
        // rustls contract break; refuse rather than guess.
        return Err(config_error(format!(
            "`{KEY_POLICY} = \"{PQ_ONLY}\"`: rustls refused the provider but reports none installed"
        )));
    };
    let offered = offered_groups(installed);
    match check(TlsKxPolicy::PqOnly, &offered) {
        KxCheck::Ok => {
            log::info!(
                "hiqlite: {KEY_POLICY} = {PQ_ONLY}: keeping the already-installed process-wide rustls provider, \
                 which offers only {offered:?}"
            );
            Ok(())
        }
        KxCheck::ClassicalOnly | KxCheck::Forbidden => Err(config_error(format!(
            "`{KEY_POLICY} = \"{PQ_ONLY}\"`, but another component installed the process-wide rustls provider first \
             and it offers {offered:?}; rustls cannot replace it, and running on it would allow classical key \
             exchange. Start the storage backend before anything else that uses TLS, or use \"{HYBRID_PREFERRED}\""
        ))),
    }
}

/// Report what each enabled channel will negotiate, and under `pq_only` fail
/// if any endpoint would offer a classical group. Call after
/// [`install_process_provider`] and before `hiqlite::start_node`.
pub(super) fn verify_channels(
    policy: TlsKxPolicy,
    raft: Option<&ServerTlsConfig>,
    api: Option<&ServerTlsConfig>,
) -> Result<(), RvError> {
    // hiqlite's listeners build from the process default.
    let listener_groups = CryptoProvider::get_default().map(|p| offered_groups(p)).unwrap_or_default();
    report("listeners (raft and api)", policy, &listener_groups)?;

    for (channel, tls) in [("raft", raft), ("api", api)] {
        let Some(tls) = tls else { continue };
        // The exact `ClientConfig` hiqlite builds for this channel, so a build
        // that pins its own provider is caught here and not on the wire.
        let client = tls.client_config();
        let client_groups = offered_groups(client.crypto_provider());
        report(&format!("{channel} client"), policy, &client_groups)?;
    }
    Ok(())
}

/// Log one endpoint's groups and apply the policy to them.
fn report(endpoint: &str, policy: TlsKxPolicy, offered: &[NamedGroup]) -> Result<(), RvError> {
    match check(policy, offered) {
        KxCheck::Ok => {
            log::info!("hiqlite: TLS {endpoint} key exchange offers {offered:?} ({KEY_POLICY} = {policy})");
            Ok(())
        }
        KxCheck::ClassicalOnly => {
            log::warn!(
                "hiqlite: TLS {endpoint} offers no post-quantum key exchange ({offered:?}); its connections use \
                 classical ECDHE. Set `{KEY_POLICY} = \"{PQ_ONLY}\"` to refuse to start in this state"
            );
            Ok(())
        }
        KxCheck::Forbidden => Err(config_error(format!(
            "`{KEY_POLICY} = \"{PQ_ONLY}\"`, but the TLS {endpoint} would offer {offered:?}: this hiqlite build's \
             client does not honour the process-wide provider (the fork fix T577 is missing from the hiqlite commit \
             in Cargo.lock). Use a hiqlite build that has it, or \"{HYBRID_PREFERRED}\""
        ))),
    }
}

/// How an endpoint's offered groups compare with a policy.
#[derive(Debug, PartialEq, Eq)]
enum KxCheck {
    /// Within the policy.
    Ok,
    /// `hybrid_preferred`: offers no post-quantum group at all. Warned about.
    ClassicalOnly,
    /// `pq_only`: offers a classical group, or nothing post-quantum. Refused.
    Forbidden,
}

fn check(policy: TlsKxPolicy, offered: &[NamedGroup]) -> KxCheck {
    let has_pq = offered.iter().any(|g| is_post_quantum(*g));
    let has_classical = offered.iter().any(|g| !is_post_quantum(*g));
    match policy {
        TlsKxPolicy::HybridPreferred if has_pq => KxCheck::Ok,
        TlsKxPolicy::HybridPreferred => KxCheck::ClassicalOnly,
        TlsKxPolicy::PqOnly if has_pq && !has_classical => KxCheck::Ok,
        TlsKxPolicy::PqOnly => KxCheck::Forbidden,
    }
}

/// Groups with an ML-KEM component, hybrid or pure, at NIST level 3 or above.
fn is_post_quantum(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768 | NamedGroup::secp256r1MLKEM768 | NamedGroup::MLKEM768 | NamedGroup::MLKEM1024
    )
}

fn offered_groups(provider: &CryptoProvider) -> Vec<NamedGroup> {
    provider.kx_groups.iter().map(|g| g.name()).collect()
}

fn config_error(msg: String) -> RvError {
    RvError::ErrString(format!("hiqlite storage: {msg}"))
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Arc};

    use hiqlite::tls::{ServerTlsConfig, ServerTlsConfigCerts};
    use rustls::{
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider, WebPkiSupportedAlgorithms},
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
        ClientConfig, ClientConnection, Connection, DigitallySignedStruct, NamedGroup, ProtocolVersion, ServerConfig,
        ServerConnection, SignatureScheme,
    };
    use serde_json::{json, Value};

    use super::{check, ensure_installed_is_pq_only, is_post_quantum, require_tls_enabled, KxCheck, TlsKxPolicy};

    fn conf(value: Option<Value>) -> HashMap<String, Value> {
        let mut conf = HashMap::new();
        if let Some(value) = value {
            conf.insert("tls_kx_policy".to_string(), value);
        }
        conf
    }

    fn groups(provider: &CryptoProvider) -> Vec<NamedGroup> {
        provider.kx_groups.iter().map(|g| g.name()).collect()
    }

    /// aws-lc-rs without its ML-KEM groups: a peer that has no post-quantum key
    /// exchange (ring, OpenSSL before 3.5, a hiqlite client without T577).
    fn classical_only_provider() -> CryptoProvider {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups.retain(|g| !is_post_quantum(g.name()));
        provider
    }

    #[test]
    fn absent_key_keeps_the_pre_t576_default() {
        assert_eq!(TlsKxPolicy::from_conf(&conf(None)).unwrap(), TlsKxPolicy::HybridPreferred);
    }

    #[test]
    fn both_names_parse_and_round_trip() {
        for policy in [TlsKxPolicy::HybridPreferred, TlsKxPolicy::PqOnly] {
            assert_eq!(TlsKxPolicy::from_conf(&conf(Some(json!(policy.as_str())))).unwrap(), policy);
        }
    }

    #[test]
    fn any_other_value_is_a_startup_error_naming_the_valid_ones() {
        for bad in [json!("PQ_ONLY"), json!("pq-only"), json!(""), json!("classical"), json!(true), json!(1)] {
            let err = TlsKxPolicy::from_conf(&conf(Some(bad.clone()))).expect_err(&format!("{bad} accepted"));
            let msg = err.to_string();
            assert!(msg.contains("tls_kx_policy"), "{msg}");
            assert!(msg.contains("\"hybrid_preferred\"") && msg.contains("\"pq_only\""), "{msg}");
        }
    }

    #[test]
    fn hybrid_preferred_offers_the_hybrid_first_and_keeps_classical_fallback() {
        let offered = groups(&TlsKxPolicy::HybridPreferred.provider());
        assert_eq!(offered.first(), Some(&NamedGroup::X25519MLKEM768), "{offered:?}");
        assert!(offered.contains(&NamedGroup::X25519), "{offered:?}");
    }

    #[test]
    fn pq_only_offers_x25519mlkem768_and_nothing_else() {
        let provider = TlsKxPolicy::PqOnly.provider();
        assert_eq!(groups(&provider), vec![NamedGroup::X25519MLKEM768]);
        // Only key exchange is narrowed.
        assert_eq!(provider.cipher_suites.len(), rustls::crypto::aws_lc_rs::default_provider().cipher_suites.len());
    }

    #[test]
    fn check_applies_each_policy() {
        let hybrid = groups(&TlsKxPolicy::HybridPreferred.provider());
        let pq = groups(&TlsKxPolicy::PqOnly.provider());
        let classical = groups(&classical_only_provider());

        assert_eq!(check(TlsKxPolicy::HybridPreferred, &hybrid), KxCheck::Ok);
        assert_eq!(check(TlsKxPolicy::HybridPreferred, &pq), KxCheck::Ok);
        assert_eq!(check(TlsKxPolicy::HybridPreferred, &classical), KxCheck::ClassicalOnly);

        assert_eq!(check(TlsKxPolicy::PqOnly, &pq), KxCheck::Ok);
        assert_eq!(check(TlsKxPolicy::PqOnly, &[NamedGroup::MLKEM1024]), KxCheck::Ok);
        assert_eq!(check(TlsKxPolicy::PqOnly, &hybrid), KxCheck::Forbidden);
        assert_eq!(check(TlsKxPolicy::PqOnly, &classical), KxCheck::Forbidden);
        assert_eq!(check(TlsKxPolicy::PqOnly, &[]), KxCheck::Forbidden);
    }

    #[test]
    fn pq_only_refuses_a_classical_provider_installed_by_someone_else() {
        let err = ensure_installed_is_pq_only(Some(&TlsKxPolicy::HybridPreferred.provider()))
            .expect_err("pq_only accepted a provider that offers X25519");
        assert!(err.to_string().contains("X25519"), "{err}");
        assert!(ensure_installed_is_pq_only(Some(&classical_only_provider())).is_err());
        assert!(ensure_installed_is_pq_only(None).is_err());
        ensure_installed_is_pq_only(Some(&TlsKxPolicy::PqOnly.provider())).expect("an equal provider is accepted");
    }

    /// T577 regression: hiqlite's certificate-verified client (custom certs,
    /// `danger_tls_no_verify = false`) is built from the process-wide provider,
    /// like its no-verify clients, so `pq_only` reaches every channel. Under
    /// nextest this test owns its process and installs the `pq_only` provider.
    #[test]
    fn every_hiqlite_channel_client_offers_the_process_providers_groups() {
        let installed_here = TlsKxPolicy::PqOnly.provider().install_default().is_ok();
        let expected = groups(CryptoProvider::get_default().expect("a process provider is installed"));
        if installed_here {
            assert_eq!(expected, vec![NamedGroup::X25519MLKEM768]);
        }
        for no_verify in [false, true] {
            let tls = ServerTlsConfig::Specific(ServerTlsConfigCerts {
                key: "unused.key".into(),
                cert: "unused.crt".into(),
                danger_tls_no_verify: no_verify,
            });
            let offered = groups(tls.client_config().crypto_provider());
            assert_eq!(offered, expected, "custom certificates, danger_tls_no_verify = {no_verify}");
        }
        let offered = groups(ServerTlsConfig::TlsAutoCertificates.client_config().crypto_provider());
        assert_eq!(offered, expected, "auto certificates");
    }

    #[test]
    fn pq_only_refuses_a_plaintext_channel() {
        for (raft, api, key) in [(true, false, "tls_raft_disable"), (false, true, "tls_api_disable")] {
            let err = require_tls_enabled(TlsKxPolicy::PqOnly, raft, api).expect_err("plaintext accepted");
            assert!(err.to_string().contains(key), "{err}");
        }
        require_tls_enabled(TlsKxPolicy::PqOnly, false, false).unwrap();
        require_tls_enabled(TlsKxPolicy::HybridPreferred, true, true).unwrap();
    }

    // In-memory handshakes between two rustls endpoints (no socket). The client
    // skips chain checks as hiqlite's auto-certificate channels do, but still
    // verifies the handshake signature.

    #[derive(Debug)]
    struct AnyServerCert(WebPkiSupportedAlgorithms);

    impl ServerCertVerifier for AnyServerCert {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(message, cert, dss, &self.0)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(message, cert, dss, &self.0)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.supported_schemes()
        }
    }

    fn server_config(provider: CryptoProvider) -> Arc<ServerConfig> {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
        // TLS 1.2 stays enabled, as in hiqlite's `ServerConfig::builder()`.
        let config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
        Arc::new(config)
    }

    fn client_config(provider: CryptoProvider) -> Arc<ClientConfig> {
        let verifier = AnyServerCert(provider.signature_verification_algorithms);
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        Arc::new(config)
    }

    /// Move every pending TLS record from `from` to `to`.
    fn pump(from: &mut Connection, to: &mut Connection) -> Result<(), rustls::Error> {
        let mut wire = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut wire).unwrap();
        }
        let mut rest = wire.as_slice();
        while !rest.is_empty() {
            to.read_tls(&mut rest).unwrap();
            to.process_new_packets()?;
        }
        Ok(())
    }

    /// Run a full handshake and return the group both sides agreed on.
    fn negotiate(client: CryptoProvider, server: CryptoProvider) -> Result<NamedGroup, rustls::Error> {
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = Connection::Client(ClientConnection::new(client_config(client), name).unwrap());
        let mut server = Connection::Server(ServerConnection::new(server_config(server)).unwrap());
        for _ in 0..8 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            pump(&mut client, &mut server)?;
            pump(&mut server, &mut client)?;
        }
        assert!(!client.is_handshaking() && !server.is_handshaking(), "handshake did not finish");
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        let client_group = client.negotiated_key_exchange_group().expect("client kx group").name();
        let server_group = server.negotiated_key_exchange_group().expect("server kx group").name();
        assert_eq!(client_group, server_group);
        Ok(client_group)
    }

    #[test]
    fn every_policy_pair_negotiates_x25519mlkem768() {
        // Includes the mixed pairs a node-by-node move to pq_only goes through.
        for client in [TlsKxPolicy::HybridPreferred, TlsKxPolicy::PqOnly] {
            for server in [TlsKxPolicy::HybridPreferred, TlsKxPolicy::PqOnly] {
                let group = negotiate(client.provider(), server.provider())
                    .unwrap_or_else(|e| panic!("{client} client -> {server} server failed: {e}"));
                assert_eq!(group, NamedGroup::X25519MLKEM768, "{client} client -> {server} server");
            }
        }
    }

    /// The downgrade `pq_only` exists to refuse.
    #[test]
    fn hybrid_preferred_falls_back_to_classical_with_a_classical_peer() {
        let group = negotiate(classical_only_provider(), TlsKxPolicy::HybridPreferred.provider()).unwrap();
        assert!(!is_post_quantum(group), "{group:?}");
        let group = negotiate(TlsKxPolicy::HybridPreferred.provider(), classical_only_provider()).unwrap();
        assert!(!is_post_quantum(group), "{group:?}");
    }

    #[test]
    fn pq_only_server_refuses_a_classical_only_client() {
        negotiate(classical_only_provider(), TlsKxPolicy::PqOnly.provider())
            .expect_err("pq_only server completed a classical handshake");
    }

    #[test]
    fn pq_only_client_refuses_a_classical_only_server() {
        negotiate(TlsKxPolicy::PqOnly.provider(), classical_only_provider())
            .expect_err("pq_only client completed a classical handshake");
    }
}

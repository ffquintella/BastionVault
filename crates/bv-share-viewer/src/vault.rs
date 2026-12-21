//! The viewer's only outbound connection: signed requests to the vault's
//! `v2/<mount>/redeem` and `v2/<mount>/revocations`, over TLS 1.3 with
//! `X25519MLKEM768` and the viewer's client certificate (mTLS).
//!
//! Every request is the CBOR `ViewerRequest` the engine defines, signed with
//! the viewer's ML-DSA-65 key; the signature is what the vault authenticates.

use std::{future::Future, sync::Arc, time::Duration};

use bv_engine_third_party::viewer_request::{self, ViewerAction, ViewerRequest, VIEWER_REQUEST_V1};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    header::{ACCEPT, CONTENT_TYPE, HOST},
    Request, Uri,
};
use hyper_util::rt::TokioIo;
use rand::Rng;
use rustls::{pki_types::ServerName, ClientConfig};
use serde::Deserialize;
use serde_json::{Map, Value};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::keystore::ViewerKeys;

/// A vault response is read up to this size; a payload is one KV secret.
const MAX_REPLY_BYTES: usize = 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The longest error text kept from a refusal.
const MAX_ERROR_TEXT: usize = 256;

/// What the vault answered: the status, for a 200 its `data`, otherwise the
/// first 256 characters of its `error` text. The viewer matches on that text
/// and never logs or shows it.
pub struct VaultReply {
    pub status: u16,
    pub data: Option<Map<String, Value>>,
    pub error: Option<String>,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: Option<String>,
}

impl VaultReply {
    pub fn ok(data: Map<String, Value>) -> Self {
        Self { status: 200, data: Some(data), error: None }
    }

    pub fn refused(status: u16, error: Option<String>) -> Self {
        Self { status, data: None, error: error.map(|e| e.chars().take(MAX_ERROR_TEXT).collect()) }
    }

    /// A number field of `data`, when present and in range.
    pub fn u32_field(&self, name: &str) -> Option<u32> {
        self.data.as_ref()?.get(name)?.as_u64().and_then(|v| u32::try_from(v).ok())
    }

    pub fn str_field(&self, name: &str) -> Option<&str> {
        self.data.as_ref()?.get(name)?.as_str()
    }
}

/// The vault could not be asked: connection, TLS or protocol failure. The
/// text is for the operator's log and never includes a body.
#[derive(Debug)]
pub struct LinkError(pub String);

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The two vault endpoints the viewer calls. `body` is the JSON
/// `{"request", "signature"}` the engine reads.
pub trait VaultLink: Send + Sync + 'static {
    fn redeem(&self, body: Zeroizing<Vec<u8>>) -> impl Future<Output = Result<VaultReply, LinkError>> + Send;
    fn revocations(&self, body: Zeroizing<Vec<u8>>) -> impl Future<Output = Result<VaultReply, LinkError>> + Send;
}

/// Builds and signs the viewer's requests.
pub struct RequestSigner {
    pub viewer_id: String,
    pub viewer_epoch: u32,
    /// The pinned grant-signing key's fingerprint: the mount's audience.
    pub audience: String,
}

/// What one request is about.
pub struct RequestFor<'a> {
    pub action: ViewerAction,
    pub grant_id: Option<&'a str>,
    pub token_nonce: Option<&'a str>,
    pub claim_code: Option<&'a str>,
    pub since: Option<u64>,
    pub client_addr: Option<&'a str>,
}

impl RequestSigner {
    /// The JSON body for one signed request, issued at `now`, with a fresh
    /// random request nonce.
    pub fn body(&self, keys: &ViewerKeys, what: RequestFor<'_>, now: i64) -> Result<Zeroizing<Vec<u8>>, LinkError> {
        let mut nonce = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(nonce.as_mut());
        let req = ViewerRequest {
            v: VIEWER_REQUEST_V1,
            audience: self.audience.clone(),
            viewer_id: self.viewer_id.clone(),
            viewer_epoch: self.viewer_epoch,
            action: what.action,
            grant_id: what.grant_id.map(str::to_string),
            token_nonce: what.token_nonce.map(str::to_string),
            claim_code: what.claim_code.map(str::to_string),
            since: what.since,
            client_addr: what.client_addr.map(|a| a.chars().take(viewer_request::MAX_CLIENT_ADDR_LEN).collect()),
            request_nonce: hex::encode(nonce.as_ref()),
            issued_at: now,
        };
        let (bytes, signature) = viewer_request::sign(&req, keys.dsa_seed())
            .map_err(|_| LinkError("could not sign the viewer request".into()))?;
        let bytes = Zeroizing::new(bytes);
        let json = serde_json::json!({
            "request": viewer_request::encode_b64(&bytes),
            "signature": viewer_request::encode_b64(&signature),
        });
        Ok(Zeroizing::new(serde_json::to_vec(&json).map_err(|_| LinkError("could not encode the request".into()))?))
    }
}

/// `https://host[:port]`, nothing else: the vault's address as the viewer
/// dials it.
#[derive(Debug, Clone)]
pub struct VaultAddr {
    pub host: String,
    pub port: u16,
    pub authority: String,
}

impl VaultAddr {
    pub fn parse(text: &str) -> Result<Self, String> {
        let uri: Uri = text.trim().parse().map_err(|_| format!("vault address {text:?} is not a URL"))?;
        if uri.scheme_str() != Some("https") {
            return Err("the vault address must be https://; the viewer never talks to the vault in clear".into());
        }
        if !matches!(uri.path(), "" | "/") || uri.query().is_some() {
            return Err("the vault address takes no path or query: https://host[:port]".into());
        }
        let authority = uri.authority().ok_or("the vault address has no host")?;
        if authority.as_str().contains('@') {
            return Err("the vault address takes no user information".into());
        }
        let host = authority.host().trim_start_matches('[').trim_end_matches(']').to_string();
        if host.is_empty() {
            return Err("the vault address has no host".into());
        }
        Ok(Self { port: authority.port_u16().unwrap_or(443), host, authority: authority.as_str().to_string() })
    }
}

/// The real link: one TLS connection per request, no proxy, no redirects.
pub struct HttpsVaultLink {
    addr: VaultAddr,
    server_name: ServerName<'static>,
    tls: Arc<ClientConfig>,
    mount: String,
}

#[derive(Deserialize)]
struct Envelope {
    data: Option<Map<String, Value>>,
}

impl HttpsVaultLink {
    pub fn new(addr: VaultAddr, tls: Arc<ClientConfig>, mount: &str) -> Result<Self, String> {
        let server_name = ServerName::try_from(addr.host.clone())
            .map_err(|_| format!("{:?} is not a valid TLS server name", addr.host))?;
        let mount = mount.trim_matches('/').to_string();
        if mount.is_empty() || !mount.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/')) {
            return Err("the vault mount must be a plain path such as third-party".into());
        }
        Ok(Self { addr, server_name, tls, mount })
    }

    async fn post(&self, endpoint: &str, body: Zeroizing<Vec<u8>>) -> Result<VaultReply, LinkError> {
        let fail = |what: &str, e: &dyn std::fmt::Display| LinkError(format!("vault {endpoint}: {what}: {e}"));
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((self.addr.host.as_str(), self.addr.port)))
            .await
            .map_err(|e| fail("connect", &e))?
            .map_err(|e| fail("connect", &e))?;
        let _ = tcp.set_nodelay(true);
        let tls = tokio::time::timeout(
            CONNECT_TIMEOUT,
            TlsConnector::from(self.tls.clone()).connect(self.server_name.clone(), tcp),
        )
        .await
        .map_err(|e| fail("TLS handshake", &e))?
        .map_err(|e| fail("TLS handshake", &e))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, Full<Bytes>>(TokioIo::new(tls))
            .await
            .map_err(|e| fail("HTTP handshake", &e))?;
        let conn = tokio::spawn(conn);
        let request = Request::post(format!("/v2/{}/{endpoint}", self.mount))
            .header(HOST, &self.addr.authority)
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json")
            .body(Full::new(Bytes::from(body.to_vec())))
            .map_err(|e| fail("request", &e))?;
        drop(body);
        let result = async {
            let resp = sender.send_request(request).await.map_err(|e| fail("request", &e))?;
            let status = resp.status().as_u16();
            let bytes = Limited::new(resp.into_body(), MAX_REPLY_BYTES)
                .collect()
                .await
                .map_err(|e| fail("reading the reply", &e))?
                .to_bytes();
            let bytes = Zeroizing::new(bytes.to_vec());
            if status != 200 {
                let error = serde_json::from_slice::<ErrorBody>(&bytes).ok().and_then(|b| b.error);
                return Ok(VaultReply::refused(status, error));
            }
            let envelope: Envelope = serde_json::from_slice(&bytes)
                .map_err(|_| LinkError(format!("vault {endpoint}: reply is not JSON")))?;
            Ok(VaultReply { status, data: envelope.data, error: None })
        };
        let out = tokio::time::timeout(REQUEST_TIMEOUT, result).await.map_err(|e| fail("reply", &e))?;
        conn.abort();
        out
    }
}

impl VaultLink for HttpsVaultLink {
    fn redeem(&self, body: Zeroizing<Vec<u8>>) -> impl Future<Output = Result<VaultReply, LinkError>> + Send {
        self.post("redeem", body)
    }

    fn revocations(&self, body: Zeroizing<Vec<u8>>) -> impl Future<Output = Result<VaultReply, LinkError>> + Send {
        self.post("revocations", body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_plain_https_origin_is_accepted() {
        let a = VaultAddr::parse("https://vault.example:8200").unwrap();
        assert_eq!((a.host.as_str(), a.port, a.authority.as_str()), ("vault.example", 8200, "vault.example:8200"));
        assert_eq!(VaultAddr::parse("https://vault.example/").unwrap().port, 443);
        assert_eq!(VaultAddr::parse("https://[::1]:8200").unwrap().host, "::1");
        for bad in [
            "http://vault.example",
            "vault.example:8200",
            "https://vault.example/v1",
            "https://vault.example?x=1",
            "https://user@vault.example",
            "ftp://vault.example",
            "",
        ] {
            assert!(VaultAddr::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_signed_body_verifies_under_the_viewer_key_and_names_the_audience() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let keys = ViewerKeys::ephemeral();
        let signer = RequestSigner { viewer_id: "dmz".into(), viewer_epoch: 3, audience: "ab".repeat(32) };
        let what = RequestFor {
            action: ViewerAction::Activate,
            grant_id: Some("g"),
            token_nonce: Some("n"),
            claim_code: Some("482916"),
            since: None,
            client_addr: Some("203.0.113.9"),
        };
        let body = signer.body(&keys, what, 1_900_000_000).unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        let req = viewer_request::decode_b64(json["request"].as_str().unwrap()).unwrap();
        let sig = viewer_request::decode_b64(json["signature"].as_str().unwrap()).unwrap();
        let pk = STANDARD.decode(keys.dsa_public_b64()).unwrap();
        assert!(viewer_request::verify(&req, &sig, &pk).is_ok());
        let parsed = viewer_request::parse_unverified(&req).unwrap();
        assert_eq!(parsed.audience, "ab".repeat(32));
        assert_eq!((parsed.viewer_id.as_str(), parsed.viewer_epoch), ("dmz", 3));
        assert_eq!(parsed.issued_at, 1_900_000_000);
        let again = signer
            .body(
                &keys,
                RequestFor {
                    action: ViewerAction::Activate,
                    grant_id: None,
                    token_nonce: None,
                    claim_code: None,
                    since: None,
                    client_addr: None,
                },
                1_900_000_000,
            )
            .unwrap();
        let json2: Value = serde_json::from_slice(&again).unwrap();
        let req2 =
            viewer_request::parse_unverified(&viewer_request::decode_b64(json2["request"].as_str().unwrap()).unwrap())
                .unwrap();
        assert_ne!(parsed.request_nonce, req2.request_nonce, "a fresh nonce per request");
    }

    #[test]
    fn the_mount_must_be_a_plain_path() {
        let tls = crate::tls::tests::test_client_config();
        let addr = VaultAddr::parse("https://vault.example").unwrap();
        assert!(HttpsVaultLink::new(addr.clone(), tls.clone(), "third-party").is_ok());
        for bad in ["", "/", "../x", "a b", "x?y"] {
            assert!(HttpsVaultLink::new(addr.clone(), tls.clone(), bad).is_err(), "{bad}");
        }
    }
}

//! The viewer's signed requests to `redeem` and `revocations`.
//!
//! A request is CBOR, signed by the viewer's ML-DSA-65 key that the vault
//! pinned at registration, and carries a fresh nonce and its issue time so a
//! captured request cannot be replayed. Transport authentication (mTLS) is
//! T612; this signature is what the vault relies on, with or without it.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use bv_crypto::{MlDsa65Provider, ML_DSA_65_SIGNATURE_LEN};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::{keys::verify_ml_dsa_65, token::cbor_exact};

pub const VIEWER_REQUEST_V1: u8 = 1;
pub const MAX_REQUEST_BYTES: usize = 8 * 1024;
const SIGNATURE_CONTEXT: &[u8] = b"bv-third-party/viewer-request/v1";
pub const MAX_CLIENT_ADDR_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewerAction {
    /// The recipient set a PIN (and gave the claim code, when one is set).
    Activate,
    /// The recipient pressed Reveal: consumes one use.
    Reveal,
    /// A wrong PIN: counts against the vault-side budget, consumes nothing.
    ReportFailure,
    /// The viewer asks for its revocation list since `since`.
    Revocations,
}

impl ViewerAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Activate => "activate",
            Self::Reveal => "reveal",
            Self::ReportFailure => "report_failure",
            Self::Revocations => "revocations",
        }
    }
}

/// One signed viewer request. The claim code is wiped on drop and left out
/// of `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewerRequest {
    pub v: u8,
    /// The mount the request is for: its grant-signing key fingerprint (64
    /// lowercase hex, `signing-key`), which the viewer pins. A request
    /// replayed to another mount or vault does not verify there.
    pub audience: String,
    pub viewer_id: String,
    pub viewer_epoch: u32,
    pub action: ViewerAction,
    pub grant_id: Option<String>,
    /// The token's nonce (hex): only a viewer that opened the token knows it.
    pub token_nonce: Option<String>,
    pub claim_code: Option<String>,
    /// `revocations` only: the last sequence number the viewer has seen.
    pub since: Option<u64>,
    /// The recipient's address as the viewer saw it, for the audit record.
    pub client_addr: Option<String>,
    /// Hex of 32 random bytes, never reused.
    pub request_nonce: String,
    /// Unix seconds on the viewer's clock.
    pub issued_at: i64,
}

impl Drop for ViewerRequest {
    fn drop(&mut self) {
        if let Some(code) = self.claim_code.as_mut() {
            code.zeroize();
        }
    }
}

impl std::fmt::Debug for ViewerRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ViewerRequest")
            .field("audience", &self.audience)
            .field("viewer_id", &self.viewer_id)
            .field("viewer_epoch", &self.viewer_epoch)
            .field("action", &self.action)
            .field("grant_id", &self.grant_id)
            .field("claim_code", &self.claim_code.as_ref().map(|_| "<redacted>"))
            .field("issued_at", &self.issued_at)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestError {
    Malformed,
    UnknownVersion,
    BadSignature,
}

/// Parse without trusting: the vault needs the viewer id to find the key the
/// signature must verify under. Nothing here is acted on before [`verify`].
pub fn parse_unverified(bytes: &[u8]) -> Result<ViewerRequest, RequestError> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(RequestError::Malformed);
    }
    let req: ViewerRequest = cbor_exact(bytes).map_err(|_| RequestError::Malformed)?;
    if req.v != VIEWER_REQUEST_V1 {
        return Err(RequestError::UnknownVersion);
    }
    let nonce_ok = req.request_nonce.len() == 64 && req.request_nonce.bytes().all(|b| b.is_ascii_hexdigit());
    let audience_ok = req.audience.len() == 64 && req.audience.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let addr_ok =
        req.client_addr.as_ref().is_none_or(|a| a.len() <= MAX_CLIENT_ADDR_LEN && !a.contains(char::is_control));
    if !nonce_ok || !audience_ok || !addr_ok {
        return Err(RequestError::Malformed);
    }
    Ok(req)
}

/// Verify `signature` over the exact request bytes with the viewer's pinned
/// ML-DSA-65 key.
pub fn verify(bytes: &[u8], signature: &[u8], viewer_dsa_public_key: &[u8]) -> Result<(), RequestError> {
    if signature.len() != ML_DSA_65_SIGNATURE_LEN {
        return Err(RequestError::BadSignature);
    }
    if verify_ml_dsa_65(viewer_dsa_public_key, bytes, signature, SIGNATURE_CONTEXT) {
        Ok(())
    } else {
        Err(RequestError::BadSignature)
    }
}

/// Encode and sign a request: the viewer side of the exchange, used by the
/// tests here and by the Share Viewer (T612).
pub fn sign(req: &ViewerRequest, viewer_dsa_seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), RequestError> {
    let mut bytes = Vec::new();
    ciborium::into_writer(req, &mut bytes).map_err(|_| RequestError::Malformed)?;
    let signature =
        MlDsa65Provider.sign(viewer_dsa_seed, &bytes, SIGNATURE_CONTEXT).map_err(|_| RequestError::BadSignature)?;
    Ok((bytes, signature))
}

pub fn encode_b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_b64(text: &str) -> Result<Vec<u8>, RequestError> {
    if text.len() > MAX_REQUEST_BYTES * 2 {
        return Err(RequestError::Malformed);
    }
    URL_SAFE_NO_PAD.decode(text.trim()).map_err(|_| RequestError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> ViewerRequest {
        ViewerRequest {
            v: VIEWER_REQUEST_V1,
            audience: "ef".repeat(32),
            viewer_id: "dmz".into(),
            viewer_epoch: 1,
            action: ViewerAction::Activate,
            grant_id: Some("g".into()),
            token_nonce: Some("ab".repeat(32)),
            claim_code: Some("482916".into()),
            since: None,
            client_addr: Some("203.0.113.7".into()),
            request_nonce: "cd".repeat(32),
            issued_at: 1_900_000_000,
        }
    }

    #[test]
    fn a_signed_request_verifies_under_its_key_only() {
        let key = MlDsa65Provider.generate_keypair().unwrap();
        let other = MlDsa65Provider.generate_keypair().unwrap();
        let (bytes, sig) = sign(&request(), key.secret_seed()).unwrap();
        assert_eq!(parse_unverified(&bytes).unwrap(), request());
        assert!(verify(&bytes, &sig, key.public_key()).is_ok());
        assert_eq!(verify(&bytes, &sig, other.public_key()), Err(RequestError::BadSignature));
        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(verify(&tampered, &sig, key.public_key()), Err(RequestError::BadSignature));
        assert_eq!(verify(&bytes, &sig[1..], key.public_key()), Err(RequestError::BadSignature));
    }

    #[test]
    fn malformed_and_unknown_requests_are_refused() {
        let key = MlDsa65Provider.generate_keypair().unwrap();
        let (bytes, _) = sign(&request(), key.secret_seed()).unwrap();
        assert_eq!(parse_unverified(&bytes[..bytes.len() - 3]), Err(RequestError::Malformed));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(parse_unverified(&trailing), Err(RequestError::Malformed));
        let mut v2 = request();
        v2.v = 2;
        assert_eq!(parse_unverified(&sign(&v2, key.secret_seed()).unwrap().0), Err(RequestError::UnknownVersion));
        let mut short_nonce = request();
        short_nonce.request_nonce = "00".into();
        assert_eq!(parse_unverified(&sign(&short_nonce, key.secret_seed()).unwrap().0), Err(RequestError::Malformed));
        for audience in ["", "ef", &"EF".repeat(32), &"zz".repeat(32)] {
            let mut bad = request();
            bad.audience = audience.to_string();
            assert_eq!(parse_unverified(&sign(&bad, key.secret_seed()).unwrap().0), Err(RequestError::Malformed));
        }
        assert_eq!(parse_unverified(&vec![0u8; MAX_REQUEST_BYTES + 1]), Err(RequestError::Malformed));
    }

    #[test]
    fn the_claim_code_never_reaches_debug_output() {
        let rendered = format!("{:?}", request());
        assert!(!rendered.contains("482916"), "{rendered}");
        assert!(rendered.contains("<redacted>"));
    }
}

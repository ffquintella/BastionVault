//! The share token: sign-then-encrypt, versioned from day one.
//!
//! The body is CBOR and signed by the vault's ML-DSA-65 key with the viewer id
//! inside the signed bytes, so a token cannot be re-wrapped for another viewer.
//! The signed body is then encrypted to the viewer's ML-KEM-768 key with
//! `bv_crypto`'s `KemDemEnvelopeV1`; the clear header (version, grant id,
//! viewer id and epoch) is the AEAD's associated data.

use std::{collections::BTreeMap, io::Cursor};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use bv_crypto::{AeadAlgorithm, KemAlgorithm, KemDemEnvelopeV1, MlDsa65Provider, MlKem768Provider};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    keys::verify_ml_dsa_65,
    model::{GrantKind, ItemRef},
};

pub const TOKEN_MAGIC: &[u8; 4] = b"BVSH";
/// Online tokens: a reference to the item, never its value.
pub const TOKEN_FORMAT_V1: u8 = 1;
/// Offline tokens (T615): the static value inside the same signed and
/// encrypted body. Never emitted for an online grant; a build before T615
/// refuses it as an unknown version.
pub const TOKEN_FORMAT_V2: u8 = 2;
/// Upper bound on a token, before any parsing.
pub const MAX_TOKEN_BYTES: usize = 64 * 1024;
const SIGNATURE_CONTEXT_V1: &[u8] = b"bv-third-party/token/v1";
/// Its own context, so no signature over one format verifies as the other.
const SIGNATURE_CONTEXT_V2: &[u8] = b"bv-third-party/token/v2";
const NONCE_LEN: usize = 12;

fn signature_context(format: u8) -> Result<&'static [u8], TokenError> {
    match format {
        TOKEN_FORMAT_V1 => Ok(SIGNATURE_CONTEXT_V1),
        TOKEN_FORMAT_V2 => Ok(SIGNATURE_CONTEXT_V2),
        _ => Err(TokenError::UnknownVersion),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    /// Truncated, oversized, trailing bytes or not the expected encoding.
    Malformed,
    /// A format or body version this build does not know.
    UnknownVersion,
    /// Sealed to (or signed for) another viewer or another key epoch.
    WrongViewer,
    /// The AEAD refused: tampered header or ciphertext, or the wrong key.
    Decrypt,
    /// The vault's signature does not verify.
    BadSignature,
    /// The signed body disagrees with the clear header.
    HeaderMismatch,
    /// The body's mode disagrees with its format: a payload in an online
    /// token, none in an offline one, or an offline dynamic grant.
    ModeMismatch,
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Malformed => "malformed share token",
            Self::UnknownVersion => "unknown share token version",
            Self::WrongViewer => "share token is for another viewer",
            Self::Decrypt => "share token does not decrypt",
            Self::BadSignature => "share token signature does not verify",
            Self::HeaderMismatch => "share token header does not match its signed body",
            Self::ModeMismatch => "share token body does not match its format",
        };
        f.write_str(s)
    }
}

/// The static value an offline token carries (T615): field name to value,
/// as the vault read it at creation; a value that is not a JSON string is
/// its JSON text. Wiped on drop and never printed by `Debug`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflinePayload {
    pub fields: BTreeMap<String, String>,
}

impl Drop for OfflinePayload {
    fn drop(&mut self) {
        self.fields.values_mut().for_each(Zeroize::zeroize);
    }
}

impl std::fmt::Debug for OfflinePayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflinePayload").field("fields", &self.fields.len()).finish_non_exhaustive()
    }
}

/// The signed body. `deny_unknown_fields`: a field this build does not know
/// is a different format, not something to skip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenBody {
    pub v: u8,
    pub grant_id: String,
    pub viewer_id: String,
    pub viewer_epoch: u32,
    pub kind: GrantKind,
    pub max_uses: u32,
    pub not_after: i64,
    pub created_at: i64,
    /// Hex of 32 random bytes; the grant record keeps the same value.
    pub nonce: String,
    /// A reference to the item. Online, the only thing the token says
    /// about it.
    pub item: ItemRef,
    pub label: String,
    /// Format 2 (offline) only: the value itself. Absent from a format-1
    /// body, which therefore encodes exactly as before T615.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline: Option<OfflinePayload>,
}

impl TokenBody {
    /// The body's mode agrees with its format: format 1 carries no payload;
    /// format 2 carries a non-empty one, for a static grant only.
    fn check_mode(&self) -> Result<(), TokenError> {
        match (self.v, &self.offline) {
            (TOKEN_FORMAT_V1, None) => Ok(()),
            (TOKEN_FORMAT_V2, Some(p)) if self.kind == GrantKind::Static && !p.fields.is_empty() => Ok(()),
            (TOKEN_FORMAT_V1 | TOKEN_FORMAT_V2, _) => Err(TokenError::ModeMismatch),
            _ => Err(TokenError::UnknownVersion),
        }
    }
}

/// The clear header, bound as associated data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenHeader {
    v: u8,
    grant_id: String,
    viewer_id: String,
    viewer_epoch: u32,
}

/// Who opens a token: the viewer's id, key epoch and ML-KEM-768 secret key.
pub struct ViewerIdentity<'a> {
    pub id: &'a str,
    pub epoch: u32,
    pub kem_secret_key: &'a [u8],
}

/// CBOR of `value`, wiped on drop: an offline body holds the secret.
pub(crate) fn cbor<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, TokenError> {
    let mut out = Zeroizing::new(Vec::new());
    ciborium::into_writer(value, &mut *out).map_err(|_| TokenError::Malformed)?;
    Ok(out)
}

/// Decode exactly one CBOR item that fills `bytes`.
pub(crate) fn cbor_exact<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, TokenError> {
    let mut cursor = Cursor::new(bytes);
    let value: T = ciborium::from_reader(&mut cursor).map_err(|_| TokenError::Malformed)?;
    if cursor.position() as usize != bytes.len() {
        return Err(TokenError::Malformed);
    }
    Ok(value)
}

fn put_u16(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), TokenError> {
    let len = u16::try_from(bytes.len()).map_err(|_| TokenError::Malformed)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_u32(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), TokenError> {
    let len = u32::try_from(bytes.len()).map_err(|_| TokenError::Malformed)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// A bounds-checked reader over the framing. Every read past the end is
/// `Malformed`; nothing indexes the buffer directly.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TokenError> {
        let end = self.pos.checked_add(n).ok_or(TokenError::Malformed)?;
        let out = self.buf.get(self.pos..end).ok_or(TokenError::Malformed)?;
        self.pos = end;
        Ok(out)
    }

    fn u16_prefixed(&mut self) -> Result<&'a [u8], TokenError> {
        let len = u16::from_be_bytes(self.take(2)?.try_into().map_err(|_| TokenError::Malformed)?);
        self.take(len as usize)
    }

    fn u32_prefixed(&mut self) -> Result<&'a [u8], TokenError> {
        let len = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| TokenError::Malformed)?);
        self.take(len as usize)
    }

    fn finish(&self) -> Result<(), TokenError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(TokenError::Malformed)
        }
    }
}

/// The associated data: everything before the envelope.
fn header_prefix(format: u8, header_cbor: &[u8]) -> Result<Vec<u8>, TokenError> {
    let mut out = Vec::with_capacity(7 + header_cbor.len());
    out.extend_from_slice(TOKEN_MAGIC);
    out.push(format);
    put_u16(&mut out, header_cbor)?;
    Ok(out)
}

/// Sign `body` with the vault's ML-DSA-65 seed and encrypt it to the viewer's
/// ML-KEM-768 key. Returns the binary token, in the format `body.v` names.
pub fn seal(body: &TokenBody, signing_seed: &[u8], viewer_kem_public_key: &[u8]) -> Result<Vec<u8>, TokenError> {
    let context = signature_context(body.v)?;
    body.check_mode()?;
    let body_cbor = cbor(body)?;
    let signature = MlDsa65Provider.sign(signing_seed, &body_cbor, context).map_err(|_| TokenError::BadSignature)?;
    let mut signed = Zeroizing::new(Vec::with_capacity(body_cbor.len() + signature.len() + 6));
    put_u32(&mut signed, &body_cbor)?;
    put_u16(&mut signed, &signature)?;

    let header = TokenHeader {
        v: body.v,
        grant_id: body.grant_id.clone(),
        viewer_id: body.viewer_id.clone(),
        viewer_epoch: body.viewer_epoch,
    };
    let mut out = header_prefix(body.v, &cbor(&header)?)?;
    let envelope = KemDemEnvelopeV1::seal(&MlKem768Provider, viewer_kem_public_key, &out, &signed)
        .map_err(|_| TokenError::Decrypt)?;
    put_u16(&mut out, &envelope.kem_ciphertext)?;
    out.extend_from_slice(&envelope.wrapped_key_nonce);
    put_u16(&mut out, &envelope.wrapped_key_ciphertext)?;
    out.extend_from_slice(&envelope.payload_nonce);
    put_u32(&mut out, &envelope.payload_ciphertext)?;
    if out.len() > MAX_TOKEN_BYTES {
        return Err(TokenError::Malformed);
    }
    Ok(out)
}

/// Open a token as `viewer`, verifying the vault's signature with the pinned
/// `vault_dsa_public_key`. Refuses an unknown version, another viewer or
/// epoch, a tampered header or ciphertext, a bad signature, and any
/// truncated, oversized or trailing input.
pub fn open(token: &[u8], viewer: &ViewerIdentity<'_>, vault_dsa_public_key: &[u8]) -> Result<TokenBody, TokenError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(TokenError::Malformed);
    }
    let mut r = Reader { buf: token, pos: 0 };
    if r.take(4)? != TOKEN_MAGIC {
        return Err(TokenError::Malformed);
    }
    let format = r.take(1)?[0];
    let context = signature_context(format)?;
    let header_cbor = r.u16_prefixed()?;
    let aad = &token[..r.pos];
    let header: TokenHeader = cbor_exact(header_cbor)?;
    if header.v != format {
        return Err(TokenError::HeaderMismatch);
    }
    if header.viewer_id != viewer.id || header.viewer_epoch != viewer.epoch {
        return Err(TokenError::WrongViewer);
    }
    let envelope = KemDemEnvelopeV1 {
        version: bv_crypto::envelope::KEM_DEM_ENVELOPE_V1,
        kem_algorithm: KemAlgorithm::MlKem768,
        aead_algorithm: AeadAlgorithm::Chacha20Poly1305,
        kem_ciphertext: r.u16_prefixed()?.to_vec(),
        wrapped_key_nonce: r.take(NONCE_LEN)?.to_vec(),
        wrapped_key_ciphertext: r.u16_prefixed()?.to_vec(),
        payload_nonce: r.take(NONCE_LEN)?.to_vec(),
        payload_ciphertext: r.u32_prefixed()?.to_vec(),
    };
    r.finish()?;
    let signed =
        Zeroizing::new(envelope.open(&MlKem768Provider, viewer.kem_secret_key, aad).map_err(|_| TokenError::Decrypt)?);

    let mut inner = Reader { buf: &signed, pos: 0 };
    let body_cbor = inner.u32_prefixed()?;
    let signature = inner.u16_prefixed()?;
    inner.finish()?;
    if !verify_ml_dsa_65(vault_dsa_public_key, body_cbor, signature, context) {
        return Err(TokenError::BadSignature);
    }
    let body: TokenBody = cbor_exact(body_cbor)?;
    if body.v != format {
        return Err(TokenError::HeaderMismatch);
    }
    // A payload in an online token, none in an offline one, or an offline
    // dynamic grant: the vault never signs these, so refuse rather than guess.
    body.check_mode()?;
    // The signed body names the viewer: a body re-encrypted to another
    // viewer under a forged header stops here.
    if body.viewer_id != viewer.id || body.viewer_epoch != viewer.epoch {
        return Err(TokenError::WrongViewer);
    }
    if body.grant_id != header.grant_id {
        return Err(TokenError::HeaderMismatch);
    }
    Ok(body)
}

/// The text form: base64url without padding, for a URL fragment or a file.
pub fn encode_text(token: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(token)
}

pub fn decode_text(text: &str) -> Result<Vec<u8>, TokenError> {
    if text.len() > MAX_TOKEN_BYTES * 4 / 3 + 4 {
        return Err(TokenError::Malformed);
    }
    URL_SAFE_NO_PAD.decode(text.trim()).map_err(|_| TokenError::Malformed)
}

#[cfg(test)]
pub(crate) mod tests {
    use bv_crypto::{KemKeypair, KemProvider, MlDsa65Keypair};

    use super::*;
    use crate::model::ItemType;

    pub(crate) struct Fixture {
        pub vault: MlDsa65Keypair,
        pub viewer_kem: KemKeypair,
        pub other_kem: KemKeypair,
    }

    pub(crate) fn fixture() -> Fixture {
        Fixture {
            vault: MlDsa65Provider.generate_keypair().unwrap(),
            viewer_kem: MlKem768Provider.generate_keypair().unwrap(),
            other_kem: MlKem768Provider.generate_keypair().unwrap(),
        }
    }

    pub(crate) fn body(viewer: &str, epoch: u32) -> TokenBody {
        TokenBody {
            v: TOKEN_FORMAT_V1,
            grant_id: "3f2b8c1e-0d4a-4c1b-9e7f-2a6b5c4d3e21".into(),
            viewer_id: viewer.into(),
            viewer_epoch: epoch,
            kind: GrantKind::Static,
            max_uses: 3,
            not_after: 2_000_000_000,
            created_at: 1_900_000_000,
            nonce: "ab".repeat(32),
            item: ItemRef {
                item_type: ItemType::Kv,
                path: "secret/team/db".into(),
                field: Some("password".into()),
                version: None,
            },
            label: "for ACME".into(),
            offline: None,
        }
    }

    pub(crate) const OFFLINE_SECRET: &str = "offline-s3cr3t-never-logged";

    /// An offline (format 2) body carrying [`OFFLINE_SECRET`].
    pub(crate) fn offline_body(viewer: &str, epoch: u32) -> TokenBody {
        let fields = BTreeMap::from([("password".to_string(), OFFLINE_SECRET.to_string())]);
        TokenBody { v: TOKEN_FORMAT_V2, offline: Some(OfflinePayload { fields }), ..body(viewer, epoch) }
    }

    fn viewer<'a>(f: &'a Fixture, id: &'a str, epoch: u32) -> ViewerIdentity<'a> {
        ViewerIdentity { id, epoch, kem_secret_key: f.viewer_kem.secret_key() }
    }

    #[test]
    fn seal_then_open_round_trips() {
        let f = fixture();
        let b = body("dmz", 1);
        let token = seal(&b, f.vault.secret_seed(), f.viewer_kem.public_key()).unwrap();
        assert_eq!(open(&token, &viewer(&f, "dmz", 1), f.vault.public_key()).unwrap(), b);
        let text = encode_text(&token);
        assert_eq!(decode_text(&text).unwrap(), token);
    }

    #[test]
    fn a_wrong_viewer_or_epoch_is_refused() {
        let f = fixture();
        let token = seal(&body("dmz", 1), f.vault.secret_seed(), f.viewer_kem.public_key()).unwrap();
        assert_eq!(open(&token, &viewer(&f, "other", 1), f.vault.public_key()), Err(TokenError::WrongViewer));
        assert_eq!(open(&token, &viewer(&f, "dmz", 2), f.vault.public_key()), Err(TokenError::WrongViewer));
        // The right name with the wrong private key cannot decrypt.
        let wrong_key = ViewerIdentity { id: "dmz", epoch: 1, kem_secret_key: f.other_kem.secret_key() };
        assert_eq!(open(&token, &wrong_key, f.vault.public_key()), Err(TokenError::Decrypt));
    }

    /// A body signed for viewer A, re-encrypted to viewer B under a header
    /// naming B, is refused by B: the viewer id is inside the signature.
    #[test]
    fn a_re_wrapped_token_is_refused() {
        let f = fixture();
        for original in [body("viewer-a", 1), offline_body("viewer-a", 1)] {
            let forged =
                forge(&f, &original, original.v, original.v, "viewer-b", signature_context(original.v).unwrap());
            assert_eq!(open(&forged, &viewer(&f, "viewer-b", 1), f.vault.public_key()), Err(TokenError::WrongViewer));
        }
    }

    /// A token built by hand: `body` signed by the vault under `context`,
    /// framed as `format` with a header naming `header_v` and `viewer`.
    fn forge(f: &Fixture, body: &TokenBody, format: u8, header_v: u8, viewer: &str, context: &[u8]) -> Vec<u8> {
        let body_cbor = cbor(body).unwrap();
        let signature = MlDsa65Provider.sign(f.vault.secret_seed(), &body_cbor, context).unwrap();
        let mut signed = Vec::new();
        put_u32(&mut signed, &body_cbor).unwrap();
        put_u16(&mut signed, &signature).unwrap();
        let header =
            TokenHeader { v: header_v, grant_id: body.grant_id.clone(), viewer_id: viewer.into(), viewer_epoch: 1 };
        let mut forged = header_prefix(format, &cbor(&header).unwrap()).unwrap();
        let env = KemDemEnvelopeV1::seal(&MlKem768Provider, f.viewer_kem.public_key(), &forged, &signed).unwrap();
        put_u16(&mut forged, &env.kem_ciphertext).unwrap();
        forged.extend_from_slice(&env.wrapped_key_nonce);
        put_u16(&mut forged, &env.wrapped_key_ciphertext).unwrap();
        forged.extend_from_slice(&env.payload_nonce);
        put_u32(&mut forged, &env.payload_ciphertext).unwrap();
        forged
    }

    #[test]
    fn a_token_signed_by_another_key_is_refused() {
        let f = fixture();
        let rogue = MlDsa65Provider.generate_keypair().unwrap();
        let token = seal(&body("dmz", 1), rogue.secret_seed(), f.viewer_kem.public_key()).unwrap();
        assert_eq!(open(&token, &viewer(&f, "dmz", 1), f.vault.public_key()), Err(TokenError::BadSignature));
    }

    #[test]
    fn tampering_with_any_byte_is_refused() {
        let f = fixture();
        let token = seal(&body("dmz", 1), f.vault.secret_seed(), f.viewer_kem.public_key()).unwrap();
        let header_len = u16::from_be_bytes([token[5], token[6]]) as usize;
        // A byte in the AAD header, in the KEM ciphertext and at the very end.
        for at in [8, 7 + header_len + 10, token.len() - 1] {
            let mut t = token.clone();
            t[at] ^= 0x01;
            assert!(open(&t, &viewer(&f, "dmz", 1), f.vault.public_key()).is_err(), "byte {at}");
        }
    }

    #[test]
    fn truncated_oversized_trailing_and_garbage_input_is_malformed() {
        let f = fixture();
        let token = seal(&body("dmz", 1), f.vault.secret_seed(), f.viewer_kem.public_key()).unwrap();
        let v = viewer(&f, "dmz", 1);
        for cut in [0, 3, 5, 7, 20, token.len() / 2, token.len() - 1] {
            assert_eq!(open(&token[..cut], &v, f.vault.public_key()), Err(TokenError::Malformed), "cut {cut}");
        }
        let mut trailing = token.clone();
        trailing.push(0);
        assert_eq!(open(&trailing, &v, f.vault.public_key()), Err(TokenError::Malformed));
        assert_eq!(open(&vec![0u8; MAX_TOKEN_BYTES + 1], &v, f.vault.public_key()), Err(TokenError::Malformed));
        assert_eq!(open(b"not a token at all", &v, f.vault.public_key()), Err(TokenError::Malformed));
        assert!(decode_text("***").is_err());
    }

    #[test]
    fn an_unknown_format_or_body_version_is_refused() {
        let f = fixture();
        let token = seal(&body("dmz", 1), f.vault.secret_seed(), f.viewer_kem.public_key()).unwrap();
        for unknown in [0, 3, 0xff] {
            let mut t = token.clone();
            t[4] = unknown;
            assert_eq!(open(&t, &viewer(&f, "dmz", 1), f.vault.public_key()), Err(TokenError::UnknownVersion));
        }
        // An online token relabelled as offline: the header still says 1.
        let mut relabelled = token.clone();
        relabelled[4] = TOKEN_FORMAT_V2;
        assert_eq!(open(&relabelled, &viewer(&f, "dmz", 1), f.vault.public_key()), Err(TokenError::HeaderMismatch));
        for v in [0, 3] {
            let mut b = body("dmz", 1);
            b.v = v;
            assert_eq!(seal(&b, f.vault.secret_seed(), f.viewer_kem.public_key()), Err(TokenError::UnknownVersion));
        }
    }

    // ── Offline (format 2, T615) ─────────────────────────────────────

    #[test]
    fn an_offline_token_round_trips_with_its_payload() {
        let f = fixture();
        let b = offline_body("dmz", 1);
        let token = seal(&b, f.vault.secret_seed(), f.viewer_kem.public_key()).unwrap();
        assert_eq!(token[4], TOKEN_FORMAT_V2);
        let opened = open(&token, &viewer(&f, "dmz", 1), f.vault.public_key()).unwrap();
        assert_eq!(opened, b);
        assert_eq!(opened.offline.as_ref().unwrap().fields["password"], OFFLINE_SECRET);
        assert!(!token.windows(OFFLINE_SECRET.len()).any(|w| w == OFFLINE_SECRET.as_bytes()), "encrypted");
        assert_eq!(open(&token, &viewer(&f, "other", 1), f.vault.public_key()), Err(TokenError::WrongViewer));
        let wrong_key = ViewerIdentity { id: "dmz", epoch: 1, kem_secret_key: f.other_kem.secret_key() };
        assert_eq!(open(&token, &wrong_key, f.vault.public_key()), Err(TokenError::Decrypt));
        let header_len = u16::from_be_bytes([token[5], token[6]]) as usize;
        for at in [8, 7 + header_len + 10, token.len() - 1] {
            let mut t = token.clone();
            t[at] ^= 0x01;
            assert!(open(&t, &viewer(&f, "dmz", 1), f.vault.public_key()).is_err(), "byte {at}");
        }
    }

    /// The vault never puts a payload in an online token, and nothing that
    /// mixes the two is sealed or opened.
    #[test]
    fn a_payload_never_rides_in_an_online_token() {
        let f = fixture();
        let seal_err = |b: &TokenBody| seal(b, f.vault.secret_seed(), f.viewer_kem.public_key()).unwrap_err();
        let v1_with_payload = TokenBody { v: TOKEN_FORMAT_V1, ..offline_body("dmz", 1) };
        assert_eq!(seal_err(&v1_with_payload), TokenError::ModeMismatch);
        assert_eq!(seal_err(&TokenBody { offline: None, ..offline_body("dmz", 1) }), TokenError::ModeMismatch);
        let empty = TokenBody { offline: Some(OfflinePayload::default()), ..offline_body("dmz", 1) };
        assert_eq!(seal_err(&empty), TokenError::ModeMismatch);
        let dynamic = TokenBody { kind: GrantKind::Dynamic, ..offline_body("dmz", 1) };
        assert_eq!(seal_err(&dynamic), TokenError::ModeMismatch);

        // Signed by the vault's key but framed by hand: still refused.
        let v = viewer(&f, "dmz", 1);
        let pk = f.vault.public_key();
        let forged = forge(&f, &v1_with_payload, 1, 1, "dmz", SIGNATURE_CONTEXT_V1);
        assert_eq!(open(&forged, &v, pk), Err(TokenError::ModeMismatch), "a payload in a format-1 body");
        let no_payload = TokenBody { v: TOKEN_FORMAT_V2, ..body("dmz", 1) };
        let forged = forge(&f, &no_payload, 2, 2, "dmz", SIGNATURE_CONTEXT_V2);
        assert_eq!(open(&forged, &v, pk), Err(TokenError::ModeMismatch), "a format-2 body without one");
        let offline = offline_body("dmz", 1);
        let cross = forge(&f, &offline, 2, 2, "dmz", SIGNATURE_CONTEXT_V1);
        assert_eq!(open(&cross, &v, pk), Err(TokenError::BadSignature), "signed under the other format's context");
        let downgraded = forge(&f, &offline, 1, 1, "dmz", SIGNATURE_CONTEXT_V1);
        assert_eq!(open(&downgraded, &v, pk), Err(TokenError::HeaderMismatch), "format-2 body in a format-1 frame");
    }

    #[test]
    fn an_offline_payload_never_reaches_debug_output() {
        let rendered = format!("{:?}", offline_body("dmz", 1));
        assert!(!rendered.contains(OFFLINE_SECRET), "{rendered}");
        assert!(rendered.contains("OfflinePayload"));
    }

    /// Online mode: the token names the item; no secret value is in it.
    #[test]
    fn the_token_body_carries_a_reference_not_a_secret() {
        let b = body("dmz", 1);
        let bytes = cbor(&b).unwrap();
        let decoded: ciborium::Value = ciborium::from_reader(bytes.as_slice()).unwrap();
        let keys: Vec<String> =
            decoded.as_map().unwrap().iter().map(|(k, _)| k.as_text().unwrap().to_string()).collect();
        assert_eq!(
            keys,
            [
                "v",
                "grant_id",
                "viewer_id",
                "viewer_epoch",
                "kind",
                "max_uses",
                "not_after",
                "created_at",
                "nonce",
                "item",
                "label"
            ]
        );
        let item: Vec<String> = decoded.as_map().unwrap()[9]
            .1
            .as_map()
            .unwrap()
            .iter()
            .map(|(k, _)| k.as_text().unwrap().to_string())
            .collect();
        assert_eq!(item, ["type", "path", "field", "version"]);
    }
}

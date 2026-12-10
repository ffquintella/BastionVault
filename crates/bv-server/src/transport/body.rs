//! Request bodies: the payload a handler's extractors read, the size limits
//! they enforce and the `Content-Encoding` decoding in front of them. Limits,
//! decoders, error texts and statuses are the ones actix-web 4 applied, so a
//! client sees the same 413 / 400 for the same body.

use std::{fmt, io, io::Write as _};

use axum::body::Body;
use bytes::{Bytes, BytesMut};
use http::{header, HeaderMap, StatusCode};
use http_body_util::BodyExt as _;

use super::response::ResponseError;

/// `web::Bytes` / `String` limit when the resource sets none (256 KiB).
pub(crate) const DEFAULT_PAYLOAD_LIMIT: usize = 262_144;
/// `web::Json` limit when the resource sets none (2 MiB).
pub(crate) const DEFAULT_JSON_LIMIT: usize = 2_097_152;

/// Chunks at least this large are decoded on the blocking pool, not inline.
const MAX_CHUNK_SIZE_DECODE_IN_PLACE: usize = 2049;

/// The request body, taken at most once: the first extractor that reads it
/// leaves `Payload::None` behind for every later one.
#[derive(Default)]
pub enum Payload {
    #[default]
    None,
    Stream(Body),
}

impl Payload {
    /// The body, leaving `Payload::None` in its place.
    pub fn take(&mut self) -> Payload {
        std::mem::take(self)
    }

    async fn next_raw(&mut self) -> Option<Result<Bytes, PayloadError>> {
        let Payload::Stream(body) = self else { return None };
        loop {
            match body.frame().await? {
                Ok(frame) => {
                    if let Ok(data) = frame.into_data() {
                        return Some(Ok(data));
                    }
                }
                Err(err) => return Some(Err(PayloadError::Incomplete(Some(io::Error::other(err))))),
            }
        }
    }
}

/// Why a body could not be read.
#[derive(Debug)]
pub enum PayloadError {
    Incomplete(Option<io::Error>),
    EncodingCorrupted,
    Overflow,
    UnknownLength,
    Io(io::Error),
}

impl fmt::Display for PayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PayloadError::Incomplete(err) => write!(f, "Payload reached EOF before completing: {err:?}"),
            PayloadError::EncodingCorrupted => f.write_str("Can not decode content-encoding"),
            PayloadError::Overflow => f.write_str("Payload reached size limit"),
            PayloadError::UnknownLength => f.write_str("Payload length is unknown"),
            PayloadError::Io(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for PayloadError {}

impl ResponseError for PayloadError {
    fn status_code(&self) -> StatusCode {
        match self {
            PayloadError::Overflow => StatusCode::PAYLOAD_TOO_LARGE,
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

/// Why a `web::Json` body could not be read.
#[derive(Debug)]
pub enum JsonPayloadError {
    OverflowKnownLength { length: usize, limit: usize },
    Overflow { limit: usize },
    ContentType,
    Deserialize(serde_json::Error),
    Payload(PayloadError),
}

impl fmt::Display for JsonPayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JsonPayloadError::OverflowKnownLength { length, limit } => {
                write!(f, "JSON payload ({length} bytes) is larger than allowed (limit: {limit} bytes)")
            }
            JsonPayloadError::Overflow { limit } => write!(f, "JSON payload has exceeded limit ({limit} bytes)"),
            JsonPayloadError::ContentType => f.write_str("Content type error"),
            JsonPayloadError::Deserialize(err) => write!(f, "Json deserialize error: {err}"),
            JsonPayloadError::Payload(err) => write!(f, "Error that occur during reading payload: {err}"),
        }
    }
}

impl std::error::Error for JsonPayloadError {}

impl ResponseError for JsonPayloadError {
    fn status_code(&self) -> StatusCode {
        match self {
            JsonPayloadError::OverflowKnownLength { .. } | JsonPayloadError::Overflow { .. } => {
                StatusCode::PAYLOAD_TOO_LARGE
            }
            JsonPayloadError::Payload(err) => err.status_code(),
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

/// A response body's bytes (response bodies are buffered, so this cannot
/// fail; the signature matches the one the tests were written against).
pub async fn to_bytes(body: Bytes) -> Result<Bytes, std::convert::Infallible> {
    Ok(body)
}

/// `web::Payload::to_bytes_limited`'s refusal: the body is larger than asked.
#[derive(Debug)]
pub struct BodyLimitExceeded;

/// The decoded output buffer; refuses to grow past `remaining`, so a
/// decompression bomb stops at the limit instead of at memory exhaustion.
struct Writer {
    buf: BytesMut,
    remaining: Option<usize>,
}

impl Writer {
    fn new() -> Self {
        Writer { buf: BytesMut::with_capacity(8192), remaining: None }
    }

    fn take(&mut self) -> Bytes {
        self.buf.split().freeze()
    }
}

impl io::Write for Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(remaining) = &mut self.remaining {
            if buf.len() > *remaining {
                *remaining = 0;
                return Err(io::ErrorKind::FileTooLarge.into());
            }
            *remaining -= buf.len();
        }
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum ContentDecoder {
    Deflate(Box<flate2::write::ZlibDecoder<Writer>>),
    Gzip(Box<flate2::write::GzDecoder<Writer>>),
    Brotli(Box<brotli_decompressor::DecompressorWriter<Writer>>),
    Zstd(Box<zstd::stream::write::Decoder<'static, Writer>>),
}

impl ContentDecoder {
    /// The decoder `Content-Encoding` names, if it names one this listener
    /// decodes (`br`, `gzip`, `deflate`, `zstd`); anything else passes the
    /// body through unchanged.
    fn from_headers(headers: &HeaderMap, limit: usize) -> io::Result<Option<Self>> {
        let Some(encoding) = headers.get(header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()) else {
            return Ok(None);
        };
        let encoding = encoding.trim();
        let mut writer = Writer::new();
        writer.remaining = Some(limit);
        let decoder = if encoding.eq_ignore_ascii_case("br") {
            let mut br = brotli_decompressor::DecompressorWriter::new(writer, 8 * 1024);
            br.set_parameter(brotli_decompressor::BrotliDecoderParameter::BROTLI_DECODER_PARAM_LARGE_WINDOW, 0);
            ContentDecoder::Brotli(Box::new(br))
        } else if encoding.eq_ignore_ascii_case("gzip") {
            ContentDecoder::Gzip(Box::new(flate2::write::GzDecoder::new(writer)))
        } else if encoding.eq_ignore_ascii_case("deflate") {
            ContentDecoder::Deflate(Box::new(flate2::write::ZlibDecoder::new(writer)))
        } else if encoding.eq_ignore_ascii_case("zstd") {
            ContentDecoder::Zstd(Box::new(zstd::stream::write::Decoder::new(writer)?))
        } else {
            return Ok(None);
        };
        Ok(Some(decoder))
    }

    fn feed_data(&mut self, data: &[u8]) -> io::Result<Option<Bytes>> {
        let out = match self {
            ContentDecoder::Brotli(d) => {
                d.write_all(data)?;
                d.flush()?;
                d.get_mut().take()
            }
            ContentDecoder::Gzip(d) => {
                d.write_all(data)?;
                d.flush()?;
                d.get_mut().take()
            }
            ContentDecoder::Deflate(d) => {
                d.write_all(data)?;
                d.flush()?;
                d.get_mut().take()
            }
            ContentDecoder::Zstd(d) => {
                d.write_all(data)?;
                d.flush()?;
                d.get_mut().take()
            }
        };
        Ok((!out.is_empty()).then_some(out))
    }

    fn feed_eof(&mut self) -> io::Result<Option<Bytes>> {
        let out = match self {
            ContentDecoder::Brotli(d) => {
                d.flush()?;
                d.get_mut().take()
            }
            ContentDecoder::Gzip(d) => {
                d.try_finish()?;
                d.get_mut().take()
            }
            ContentDecoder::Deflate(d) => {
                d.try_finish()?;
                d.get_mut().take()
            }
            ContentDecoder::Zstd(d) => {
                d.flush()?;
                d.get_mut().take()
            }
        };
        Ok((!out.is_empty()).then_some(out))
    }
}

fn from_decoder_error(err: io::Error) -> PayloadError {
    match err.kind() {
        io::ErrorKind::FileTooLarge => PayloadError::Overflow,
        _ => PayloadError::Incomplete(Some(err)),
    }
}

/// The payload with its `Content-Encoding` removed, chunk by chunk.
struct Decoded {
    payload: Payload,
    decoder: Option<ContentDecoder>,
    eof: bool,
    pending: Option<PayloadError>,
}

impl Decoded {
    fn new(payload: Payload, headers: &HeaderMap, limit: usize) -> Self {
        match ContentDecoder::from_headers(headers, limit) {
            Ok(decoder) => Decoded { payload, decoder, eof: false, pending: None },
            Err(err) => Decoded { payload, decoder: None, eof: false, pending: Some(from_decoder_error(err)) },
        }
    }

    async fn next(&mut self) -> Option<Result<Bytes, PayloadError>> {
        if let Some(err) = self.pending.take() {
            self.eof = true;
            return Some(Err(err));
        }
        loop {
            if self.eof {
                return None;
            }
            match self.payload.next_raw().await {
                Some(Err(err)) => return Some(Err(err)),
                Some(Ok(chunk)) => {
                    let Some(mut decoder) = self.decoder.take() else { return Some(Ok(chunk)) };
                    let decoded = if chunk.len() < MAX_CHUNK_SIZE_DECODE_IN_PLACE {
                        decoder.feed_data(&chunk).map(|out| (out, decoder))
                    } else {
                        match tokio::task::spawn_blocking(move || decoder.feed_data(&chunk).map(|out| (out, decoder)))
                            .await
                        {
                            Ok(result) => result,
                            Err(_) => Err(io::Error::other("Blocking task was cancelled unexpectedly")),
                        }
                    };
                    match decoded {
                        Ok((out, decoder)) => {
                            self.decoder = Some(decoder);
                            if let Some(out) = out {
                                return Some(Ok(out));
                            }
                        }
                        Err(err) => {
                            self.eof = true;
                            return Some(Err(from_decoder_error(err)));
                        }
                    }
                }
                None => {
                    self.eof = true;
                    let decoder = self.decoder.as_mut()?;
                    return match decoder.feed_eof() {
                        Ok(Some(out)) => Some(Ok(out)),
                        Ok(None) => None,
                        Err(err) => Some(Err(from_decoder_error(err))),
                    };
                }
            }
        }
    }
}

/// Read the whole body as `web::Bytes` does: the declared length is checked
/// against `limit` before anything is read, then the decoded body is.
pub(crate) async fn read_bytes(headers: &HeaderMap, payload: Payload, limit: usize) -> Result<Bytes, PayloadError> {
    if let Some(declared) = headers.get(header::CONTENT_LENGTH) {
        match declared.to_str().ok().and_then(|s| s.parse::<usize>().ok()) {
            Some(length) if length > limit => return Err(PayloadError::Overflow),
            Some(_) => {}
            None => return Err(PayloadError::UnknownLength),
        }
    }
    let mut stream = Decoded::new(payload, headers, limit);
    let mut buf = BytesMut::with_capacity(8192);
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if buf.len() + chunk.len() > limit {
            return Err(PayloadError::Overflow);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf.freeze())
}

/// Whether the request declares a JSON body: `application/json` or any
/// `+json` suffix, with any parameters. A missing or unparsable type is not.
fn declares_json(headers: &HeaderMap) -> bool {
    let Some(value) = headers.get(header::CONTENT_TYPE) else { return false };
    let Ok(value) = value.to_str() else { return false };
    match value.parse::<mime::Mime>() {
        Ok(mime) => mime.subtype() == mime::JSON || mime.suffix() == Some(mime::JSON),
        Err(_) => false,
    }
}

/// Read and deserialize the body as `web::Json` does.
pub(crate) async fn read_json<T: serde::de::DeserializeOwned>(
    headers: &HeaderMap,
    path: &str,
    payload: Payload,
    limit: usize,
) -> Result<T, JsonPayloadError> {
    let result = read_json_inner(headers, payload, limit).await;
    if result.is_err() {
        log::debug!("Failed to deserialize Json from payload. Request path: {path}");
    }
    result
}

async fn read_json_inner<T: serde::de::DeserializeOwned>(
    headers: &HeaderMap,
    payload: Payload,
    limit: usize,
) -> Result<T, JsonPayloadError> {
    if !declares_json(headers) {
        return Err(JsonPayloadError::ContentType);
    }
    let declared = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.parse().ok());
    if let Some(length) = declared {
        if length > limit {
            return Err(JsonPayloadError::OverflowKnownLength { length, limit });
        }
    }
    let mut stream = Decoded::new(payload, headers, limit);
    let mut buf = BytesMut::with_capacity(8192);
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| match err {
            PayloadError::Overflow => JsonPayloadError::Overflow { limit },
            err => JsonPayloadError::Payload(err),
        })?;
        if buf.len() + chunk.len() > limit {
            return Err(JsonPayloadError::Overflow { limit });
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice::<T>(&buf).map_err(JsonPayloadError::Deserialize)
}

/// The raw (still encoded) body up to `limit` bytes.
pub(crate) async fn to_bytes_limited(
    mut payload: Payload,
    limit: usize,
) -> Result<Result<Bytes, PayloadError>, BodyLimitExceeded> {
    let mut buf = BytesMut::new();
    while let Some(chunk) = payload.next_raw().await {
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(err) => return Ok(Err(err)),
        };
        if buf.len() + chunk.len() > limit {
            return Err(BodyLimitExceeded);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(Ok(buf.freeze()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    fn payload(bytes: Vec<u8>) -> Payload {
        Payload::Stream(Body::from(bytes))
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[tokio::test]
    async fn a_declared_length_over_the_limit_is_refused_before_reading() {
        let h = headers(&[("content-length", "11")]);
        let err = read_bytes(&h, payload(b"0123456789a".to_vec()), 10).await.unwrap_err();
        assert!(matches!(err, PayloadError::Overflow));
        assert_eq!(err.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(err.to_string(), "Payload reached size limit");
    }

    #[tokio::test]
    async fn an_undeclared_body_over_the_limit_is_refused() {
        let err = read_bytes(&HeaderMap::new(), payload(vec![b'a'; 11]), 10).await.unwrap_err();
        assert!(matches!(err, PayloadError::Overflow));
        let ok = read_bytes(&HeaderMap::new(), payload(vec![b'a'; 10]), 10).await.unwrap();
        assert_eq!(ok.len(), 10);
    }

    /// A small compressed body that expands past the limit stops at the
    /// limit: the decoder's output buffer refuses to grow, it is not read
    /// to the end first.
    #[tokio::test]
    async fn a_decompression_bomb_stops_at_the_limit() {
        let bomb = gzip(&vec![0u8; 8 * 1024 * 1024]);
        assert!(bomb.len() < 64 * 1024);
        let h = headers(&[("content-encoding", "gzip")]);
        let err = read_bytes(&h, payload(bomb), 1024).await.unwrap_err();
        assert!(matches!(err, PayloadError::Overflow));
    }

    #[tokio::test]
    async fn json_needs_a_json_content_type() {
        for ct in ["text/plain", "application/", "application/jsonx"] {
            let h = headers(&[("content-type", ct)]);
            let err = read_json::<serde_json::Value>(&h, "/x", payload(b"{}".to_vec()), 100).await.unwrap_err();
            assert_eq!(err.to_string(), "Content type error", "{ct}");
            assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        }
        for ct in ["application/json", "Application/JSON; charset=utf-8", "application/vnd.api+json"] {
            let h = headers(&[("content-type", ct)]);
            read_json::<serde_json::Value>(&h, "/x", payload(b"{}".to_vec()), 100).await.unwrap();
        }
        let err =
            read_json::<serde_json::Value>(&HeaderMap::new(), "/x", payload(b"{}".to_vec()), 100).await.unwrap_err();
        assert!(matches!(err, JsonPayloadError::ContentType));
    }

    #[tokio::test]
    async fn json_limits_report_both_overflow_shapes() {
        let h = headers(&[("content-type", "application/json"), ("content-length", "20")]);
        let err = read_json::<serde_json::Value>(&h, "/x", payload(vec![b' '; 20]), 10).await.unwrap_err();
        assert_eq!(err.to_string(), "JSON payload (20 bytes) is larger than allowed (limit: 10 bytes)");
        assert_eq!(err.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
        let h = headers(&[("content-type", "application/json")]);
        let err = read_json::<serde_json::Value>(&h, "/x", payload(vec![b' '; 20]), 10).await.unwrap_err();
        assert_eq!(err.to_string(), "JSON payload has exceeded limit (10 bytes)");
    }

    #[tokio::test]
    async fn the_raw_reader_never_decodes_and_stops_at_its_limit() {
        let h = headers(&[("content-encoding", "gzip")]);
        let _ = h;
        let raw = gzip(b"hello");
        let got = to_bytes_limited(payload(raw.clone()), 1024).await.unwrap().unwrap();
        assert_eq!(got.as_ref(), raw.as_slice());
        assert!(to_bytes_limited(payload(vec![0; 11]), 10).await.is_err());
    }
}

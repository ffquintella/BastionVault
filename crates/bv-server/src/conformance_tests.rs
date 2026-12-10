//! Wire-level conformance of the listener: every inventory route under every
//! method, plus the transport edges (404 / 405 + `Allow`, body limits,
//! extractor errors, request decompression, token sources, the auth cookie),
//! sent as raw HTTP/1.1 over a real socket. The golden file was blessed
//! against actix-web before the move to axum/hyper; a changed line is a
//! changed HTTP API. Not recorded: `date`, and bodies a probe marks
//! `status_only` because they carry generated ids.

use std::{
    io::{Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    time::Duration,
};

use serde_json::json;

use crate::{routes::inventory, test_utils::TestHttpServer};

/// Response headers a client can act on; the rest is framing or clock noise.
const RECORDED_HEADERS: &[&str] = &[
    "allow",
    "cache-control",
    "content-disposition",
    "content-length",
    "content-security-policy",
    "content-type",
    "etag",
    "location",
    "pragma",
    "referrer-policy",
    "retry-after",
    "set-cookie",
    "www-authenticate",
    "x-content-type-options",
];

const METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "LIST", "PATCH", "HEAD", "OPTIONS"];

struct Probe {
    label: String,
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// Record only the status line: the body carries generated values.
    status_only: bool,
    /// Mask the auth token's value inside `Set-Cookie`.
    normalise_cookie: bool,
}

impl Probe {
    fn new(method: &str, target: &str) -> Self {
        Self {
            label: String::new(),
            method: method.to_string(),
            target: target.to_string(),
            headers: Vec::new(),
            body: Vec::new(),
            status_only: false,
            normalise_cookie: false,
        }
    }

    fn label(mut self, label: &str) -> Self {
        self.label = label.to_string();
        self
    }

    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    fn status_only(mut self) -> Self {
        self.status_only = true;
        self
    }

    fn normalise_cookie(mut self) -> Self {
        self.normalise_cookie = true;
        self
    }
}

/// A concrete path for a route pattern: every `{...}` segment becomes `x`.
fn sample_path(pattern: &str) -> String {
    let mut out = String::new();
    let mut rest = pattern;
    while let Some(open) = rest.find('{') {
        let close = rest[open..].find('}').expect("balanced pattern") + open;
        out.push_str(&rest[..open]);
        out.push('x');
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    out
}

/// Send `probe` as raw HTTP/1.1 and render the answer as one line.
fn send(addr: &str, probe: &Probe) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect to the test listener");
    stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut head = format!("{} {} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n", probe.method, probe.target);
    let chunked = probe.headers.iter().any(|(n, v)| n.eq_ignore_ascii_case("transfer-encoding") && v == "chunked");
    for (name, value) in &probe.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if !chunked {
        head.push_str(&format!("Content-Length: {}\r\n", probe.body.len()));
    }
    head.push_str("\r\n");
    let mut wire = head.into_bytes();
    if chunked {
        for chunk in probe.body.chunks(16 * 1024) {
            wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            wire.extend_from_slice(chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
    } else {
        wire.extend_from_slice(&probe.body);
    }
    // A server may answer (413) and close before reading the whole body; the
    // write error that follows is expected and the answer is still readable.
    let _ = stream.write_all(&wire);
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    render(probe, &raw)
}

fn render(probe: &Probe, raw: &[u8]) -> String {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4).unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line.split(' ').nth(1).unwrap_or("<no status>").to_string();
    let all: Vec<(String, String)> = lines
        .filter(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let chunked = all.iter().any(|(n, v)| n == "transfer-encoding" && v.contains("chunked"));
    let mut headers: Vec<(String, String)> =
        all.into_iter().filter(|(n, _)| RECORDED_HEADERS.contains(&n.as_str())).collect();
    headers.sort();
    let body = if chunked { dechunk(&raw[split..]) } else { raw[split..].to_vec() };

    let mut out = format!("{} {}", probe.method, probe.target);
    if !probe.label.is_empty() {
        out.push_str(&format!(" [{}]", probe.label));
    }
    out.push_str(&format!(" -> {status}"));
    if probe.status_only {
        return out;
    }
    for (name, value) in headers {
        let value = if name == "set-cookie" { normalise_cookie(&value, probe.normalise_cookie) } else { value };
        out.push_str(&format!(" | {name}: {value}"));
    }
    let body = String::from_utf8_lossy(&body).replace('\\', "\\\\").replace('\n', "\\n").replace('\r', "\\r");
    out.push_str(&format!(" || {body}"));
    out
}

fn dechunk(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(eol) = raw.windows(2).position(|w| w == b"\r\n") else { break };
        let size_line = String::from_utf8_lossy(&raw[..eol]).to_string();
        let size = usize::from_str_radix(size_line.split(';').next().unwrap_or("0").trim(), 16).unwrap_or(0);
        raw = &raw[eol + 2..];
        if size == 0 || raw.len() < size {
            break;
        }
        out.extend_from_slice(&raw[..size]);
        raw = &raw[(size + 2).min(raw.len())..];
    }
    out
}

/// A `Set-Cookie` with its wall-clock expiry masked, and the auth token's
/// value too when `mask_token`.
fn normalise_cookie(value: &str, mask_token: bool) -> String {
    value
        .split("; ")
        .map(|part| match part.split_once('=') {
            Some((k, _)) if k == "token" && mask_token => "token=<token>".to_string(),
            Some((k, _)) if k == "Expires" => "Expires=<date>".to_string(),
            _ => part.to_string(),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn zstd(data: &[u8]) -> Vec<u8> {
    zstd::stream::encode_all(data, 3).unwrap()
}

fn brotli(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
        enc.write_all(data).unwrap();
    }
    out
}

fn golden_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("golden").join("http-conformance.txt")
}

/// Every inventory pattern under every method, and the edges around them.
fn anonymous_probes() -> Vec<Probe> {
    let mut probes = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for entry in inventory() {
        let path = sample_path(&entry.pattern);
        if !seen.insert(path.clone()) {
            continue;
        }
        for method in METHODS {
            probes.push(Probe::new(method, &path));
        }
    }

    // Routing edges: unclaimed paths, prefix boundaries, trailing and doubled
    // slashes, percent-encoding, method tokens nothing registers.
    for target in [
        "/",
        "/v1",
        "/v1/",
        "/v2",
        "/v2/",
        "/v3/x",
        "/v1/sys",
        "/v1/sys/",
        "/v2/sys/",
        "/v1/sys/no-such-route",
        "/v2/sys/no-such-route/deeper",
        "/v1/sys/health/",
        "//v1/sys/health",
        "/v1/sys/heal%74h",
        "/v1/sys/health?standbyok=true",
        "/v1/sys/mounts/",
        "/v1/sys/policy/a%2Fb",
        "/v1/sys/plugins/a%2Fb",
        "/v1/sys/plugins/a%20b/config",
        "/v1/secret%2Ffoo/bar",
        "/v1/secret/a%20b",
        "/v1/sys%2Fhealth",
        "/v1system",
        "/metrics/",
        "/metricsx",
        "/v2/mcpx",
        "/v2/mcp/",
        "/.well-known/oauth-protected-resource/v2/mcpx",
    ] {
        for method in ["GET", "POST", "LIST"] {
            probes.push(Probe::new(method, target).label("edge"));
        }
    }
    for method in ["FOO", "TRACE"] {
        probes.push(Probe::new(method, "/v1/sys/health").label("method"));
        probes.push(Probe::new(method, "/v1/secret/x").label("method"));
        probes.push(Probe::new(method, "/v1/sys/init").label("method"));
    }

    // Body limits and extractor errors, all reachable without a token.
    let big = vec![b'a'; 300 * 1024];
    probes.push(Probe::new("POST", "/v1/sys/unseal").label("bytes over 256 KiB").body(big.clone()));
    probes.push(
        Probe::new("POST", "/v1/sys/unseal")
            .label("chunked bytes over 256 KiB")
            .header("Transfer-Encoding", "chunked")
            .body(big.clone()),
    );
    probes.push(Probe::new("POST", "/v1/sys/unseal").label("not json").body("not json"));
    probes.push(
        Probe::new("POST", "/v1/sys/unseal")
            .label("bad key")
            .header("Content-Type", "application/json")
            .body(r#"{"key":"zz"}"#),
    );
    probes.push(
        Probe::new("POST", "/v1/sys/init").label("empty json").header("Content-Type", "application/json").body("{}"),
    );
    let batch = br#"{"operations":[{"operation":"read","path":"sys/mounts"}]}"#.to_vec();
    probes.push(Probe::new("POST", "/v2/sys/batch").label("json no content-type").body(batch.clone()));
    for (label, ct) in [
        ("json text/plain", "text/plain"),
        ("json bad mime", "application/"),
        ("json +json suffix", "application/vnd.api+json"),
        ("json charset", "application/json; charset=utf-8"),
    ] {
        probes.push(Probe::new("POST", "/v2/sys/batch").label(label).header("Content-Type", ct).body(batch.clone()));
    }
    probes.push(
        Probe::new("POST", "/v2/sys/batch")
            .label("json invalid")
            .header("Content-Type", "application/json")
            .body("{\"operations\": [}"),
    );
    probes.push(
        Probe::new("POST", "/v2/sys/batch")
            .label("json empty ops")
            .header("Content-Type", "application/json")
            .body(r#"{"operations":[]}"#),
    );
    let mut huge_batch = br#"{"operations":[{"operation":"read","path":""#.to_vec();
    huge_batch.extend(std::iter::repeat_n(b'a', 2 * 1024 * 1024 + 10));
    huge_batch.extend_from_slice(br#""}]}"#);
    probes.push(
        Probe::new("POST", "/v2/sys/batch")
            .label("json over the limit")
            .header("Content-Type", "application/json")
            .body(huge_batch.clone()),
    );
    probes.push(
        Probe::new("POST", "/v2/sys/batch")
            .label("chunked json over the limit")
            .header("Content-Type", "application/json")
            .header("Transfer-Encoding", "chunked")
            .body(huge_batch),
    );

    // Request decompression, as actix-web's default features did it.
    for (enc, body) in
        [("gzip", gzip(&batch)), ("deflate", zlib(&batch)), ("zstd", zstd(&batch)), ("br", brotli(&batch))]
    {
        probes.push(
            Probe::new("POST", "/v2/sys/batch")
                .label(&format!("content-encoding {enc}"))
                .header("Content-Type", "application/json")
                .header("Content-Encoding", enc)
                .body(body),
        );
    }
    probes.push(
        Probe::new("POST", "/v2/sys/batch")
            .label("content-encoding gzip corrupt")
            .header("Content-Type", "application/json")
            .header("Content-Encoding", "gzip")
            .body(b"\x1f\x8b\x08\x00garbage".to_vec()),
    );
    probes.push(
        Probe::new("POST", "/v2/sys/batch")
            .label("content-encoding unknown")
            .header("Content-Type", "application/json")
            .header("Content-Encoding", "compress")
            .body(batch.clone()),
    );
    let bomb = gzip(&vec![b' '; 4 * 1024 * 1024]);
    probes.push(
        Probe::new("POST", "/v1/sys/unseal")
            .label("gzip expands past 256 KiB")
            .header("Content-Encoding", "gzip")
            .body(bomb),
    );

    // Token sources on a routed path.
    probes.push(Probe::new("GET", "/v1/sys/mounts").label("bogus x-vault-token").header("X-Vault-Token", "nope"));
    probes.push(Probe::new("GET", "/v1/sys/mounts").label("bogus bearer").header("Authorization", "Bearer nope"));
    probes.push(Probe::new("GET", "/v1/sys/mounts").label("bogus cookie").header("Cookie", "token=nope"));
    probes.push(Probe::new("GET", "/v1/sys/mounts").label("basic auth").header("Authorization", "Basic Zm9vOmJhcg=="));

    // The MCP transport gates.
    probes.push(
        Probe::new("POST", "/v2/mcp").label("mcp no bearer").header("Content-Type", "application/json").body("{}"),
    );
    probes.push(
        Probe::new("POST", "/v2/mcp")
            .label("mcp foreign origin")
            .header("Origin", "https://evil.example")
            .header("Content-Type", "application/json")
            .body("{}"),
    );
    probes.push(Probe::new("POST", "/v2/mcp").label("mcp over 256 KiB").body(big));

    // The IdP pass-through resources.
    probes.push(
        Probe::new("POST", "/v2/idp/oidc/token")
            .label("form")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body("grant_type=authorization_code"),
    );
    probes.push(
        Probe::new("POST", "/v2/idp/oidc/token")
            .label("json falls through")
            .header("Content-Type", "application/json")
            .body("{}"),
    );
    probes.push(Probe::new("GET", "/v2/idp/oidc/authorize?client_id=a&client_id=b").label("repeated parameter"));
    probes.push(
        Probe::new("GET", "/v2/idp/oidc/authorize?client_id=a")
            .label("two launch cookies")
            .header("Cookie", "__Host-bv-idp-launch=a; __Host-bv-idp-launch=b"),
    );

    probes
}

/// Probes that need the root token or a login.
fn authenticated_probes(root: &str) -> Vec<Probe> {
    let encoded: String =
        root.bytes().map(|b| if b == b'.' { "%2E".to_string() } else { (b as char).to_string() }).collect();
    let bearer = format!("Bearer {root}");
    vec![
        Probe::new("GET", "/v1/sys/mounts")
            .label("x-bastionvault-token")
            .header("X-BastionVault-Token", root)
            .status_only(),
        Probe::new("GET", "/v1/sys/mounts").label("x-vault-token").header("X-Vault-Token", root).status_only(),
        Probe::new("GET", "/v1/sys/mounts").label("bearer").header("Authorization", &bearer).status_only(),
        Probe::new("GET", "/v1/sys/mounts")
            .label("cookie")
            .header("Cookie", &format!("a=b; token={root}"))
            .status_only(),
        Probe::new("GET", "/v1/sys/mounts")
            .label("percent-encoded cookie")
            .header("Cookie", &format!("token={encoded}"))
            .status_only(),
        Probe::new("GET", "/v1/sys/mounts")
            .label("basic auth shadows the cookie")
            .header("Authorization", "Basic Zm9vOmJhcg==")
            .header("Cookie", &format!("token={root}")),
        Probe::new("GET", "/v1/sys/seal-status").label("root"),
        Probe::new("GET", "/v1/secret/missing").label("root read missing").header("X-Vault-Token", root),
        Probe::new("LIST", "/v1/secret/").label("root list missing").header("X-Vault-Token", root),
        Probe::new("POST", "/v1/sys/policy/conformance")
            .label("root write")
            .header("X-Vault-Token", root)
            .header("Content-Type", "application/json")
            .body(r#"{"policy":"path \"secret/*\" { capabilities = [\"read\"] }"}"#),
        Probe::new("GET", "/v1/sys/policy/conformance").label("root read").header("X-Vault-Token", root),
        Probe::new("DELETE", "/v1/sys/policy/conformance").label("root delete").header("X-Vault-Token", root),
        Probe::new("POST", "/v1/auth/userpass/login/conformance")
            .label("login sets the cookie")
            .header("Content-Type", "application/json")
            .body(r#"{"password":"conformance-pw"}"#)
            .normalise_cookie(),
        Probe::new("POST", "/v1/auth/token/create")
            .label("auth/token/ sets no cookie")
            .header("X-Vault-Token", root)
            .header("Content-Type", "application/json")
            .body(r#"{"policies":["default"]}"#)
            .normalise_cookie(),
    ]
}

/// Masks the generated values inside an authenticated answer's JSON body.
fn mask_generated(line: String) -> String {
    let Some((head, body)) = line.split_once(" || ") else { return line };
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(body) else { return line };
    fn walk(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    let generated = matches!(
                        k.as_str(),
                        "client_token" | "accessor" | "entity_id" | "lease_id" | "request_id" | "lease_duration"
                    );
                    if generated && !v.is_object() {
                        *v = json!("<generated>");
                    } else {
                        walk(v);
                    }
                }
            }
            serde_json::Value::Array(items) => items.iter_mut().for_each(walk),
            _ => {}
        }
    }
    walk(&mut value);
    format!("{head} || {value}")
}

#[tokio::test]
async fn the_listener_answers_every_probe_as_the_golden_file_records() {
    let mut server = TestHttpServer::new("test_http_conformance", false).await;
    server.token = server.root_token.clone();
    let root = server.root_token.clone();

    // A userpass user, so the login probe gets an `auth` block and a cookie.
    server.mount_auth("userpass", "userpass").unwrap();
    let user = json!({"password": "conformance-pw"}).as_object().cloned();
    let (status, resp) = server.write("auth/userpass/users/conformance", user, None).unwrap();
    assert!(status == 200 || status == 204, "{status} {resp:?}");

    let mut lines = vec![
        "# Wire-level answers of the listener, blessed against actix-web before the move to axum/hyper.".to_string(),
        "# Generated by crates/bv-server/src/conformance_tests.rs; regenerate with BV_BLESS_GOLDEN=1 and".to_string(),
        "# review the diff: a changed line is a changed HTTP API.".to_string(),
    ];
    for probe in anonymous_probes() {
        lines.push(send(&server.listen_addr, &probe));
    }
    for probe in authenticated_probes(&root) {
        lines.push(mask_generated(send(&server.listen_addr, &probe)));
    }
    let actual = lines.join("\n") + "\n";

    let path = golden_path();
    if std::env::var("BV_BLESS_GOLDEN").as_deref() == Ok("1") {
        std::fs::write(&path, &actual).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}; run with BV_BLESS_GOLDEN=1 to create it", path.display()));
    let diff: Vec<String> =
        expected.lines().zip(actual.lines()).filter(|(e, a)| e != a).map(|(e, a)| format!("- {e}\n+ {a}")).collect();
    assert!(
        diff.is_empty() && expected.lines().count() == actual.lines().count(),
        "{} no longer matches the listener ({} differing lines, {} vs {} lines):\n{}",
        path.display(),
        diff.len(),
        expected.lines().count(),
        actual.lines().count(),
        diff.join("\n")
    );
}

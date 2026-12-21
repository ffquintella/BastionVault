//! The recipient's pages. Self-contained: one inline style and one inline
//! script, both allowed by hash in the CSP, no third-party asset, no image.
//! Everything dynamic goes through [`esc`]. The page works without
//! JavaScript; the script only moves a token from the URL fragment into the
//! form and hides a revealed secret after a timeout.

use std::sync::OnceLock;

use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const STYLE: &str = "body{font-family:system-ui,sans-serif;margin:0;background:#f4f5f7;color:#1d2330}\
main{max-width:40rem;margin:3rem auto;padding:2rem;background:#fff;border-radius:8px;box-shadow:0 1px 4px #0002}\
h1{font-size:1.3rem;margin-top:0}label{display:block;margin:1rem 0 .3rem;font-weight:600}\
input,textarea{width:100%;box-sizing:border-box;padding:.6rem;font:inherit;border:1px solid #b8bfcc;border-radius:4px}\
textarea{min-height:8rem;font-family:ui-monospace,monospace;font-size:.8rem}\
button{margin-top:1.2rem;padding:.6rem 1.4rem;font:inherit;border:0;border-radius:4px;background:#1f5fbf;color:#fff}\
.err{color:#a11;font-weight:600}.muted{color:#5b6475;font-size:.9rem}\
dl{display:grid;grid-template-columns:auto 1fr;gap:.4rem 1rem}dt{font-weight:600}\
dd{margin:0;font-family:ui-monospace,monospace;word-break:break-all;white-space:pre-wrap}";

/// Fragment handoff on the start page; hide-after-timeout on the secret page.
const SCRIPT: &str = "(function(){var t=document.getElementById('token');\
if(t&&location.hash.length>1){t.value=location.hash.slice(1);history.replaceState(null,'',location.pathname);}\
var s=document.getElementById('secret');if(s){var n=parseInt(s.getAttribute('data-hide-after'),10)||60;\
setTimeout(function(){s.textContent='';s.setAttribute('hidden','');\
var h=document.getElementById('hidden-note');if(h){h.removeAttribute('hidden');}},n*1000);}})();";

fn sha256_b64(text: &str) -> String {
    STANDARD.encode(Sha256::digest(text.as_bytes()))
}

/// The Content-Security-Policy every response carries.
pub fn csp() -> &'static str {
    static CSP: OnceLock<String> = OnceLock::new();
    CSP.get_or_init(|| {
        format!(
            "default-src 'none'; script-src 'sha256-{}'; style-src 'sha256-{}'; img-src 'none'; \
             connect-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            sha256_b64(SCRIPT),
            sha256_b64(STYLE)
        )
    })
}

/// HTML-escape text for an element body or a double-quoted attribute.
pub fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() && c != '\n' => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}

fn page(title: &str, head_extra: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta name=\"robots\" content=\"noindex,nofollow,noarchive\">\
         <meta name=\"referrer\" content=\"no-referrer\">{head_extra}<title>{}</title><style>{STYLE}</style></head>\
         <body><main>{body}</main><script>{SCRIPT}</script></body></html>",
        esc(title)
    )
}

/// What the recipient is told about a grant. All of it comes from the signed
/// token; none of it is secret.
pub struct GrantView {
    pub label: String,
    pub not_after: i64,
    pub max_uses: u32,
}

fn when(unix: i64) -> String {
    let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(unix.max(0).unsigned_abs());
    humantime::format_rfc3339_seconds(t).to_string()
}

fn about(view: &GrantView) -> String {
    let label = if view.label.is_empty() {
        String::new()
    } else {
        format!("<p>From the sender: <strong>{}</strong></p>", esc(&view.label))
    };
    format!(
        "{label}<p class=\"muted\">Available until {} (UTC), at most {} time(s).</p>",
        when(view.not_after),
        view.max_uses
    )
}

fn error_line(error: Option<&str>) -> String {
    error.map(|e| format!("<p class=\"err\" role=\"alert\">{}</p>", esc(e))).unwrap_or_default()
}

fn hidden_token(token: &str) -> String {
    format!("<input type=\"hidden\" name=\"token\" value=\"{}\">", esc(token))
}

const PIN_INPUT: &str = "type=\"password\" inputmode=\"numeric\" pattern=\"[0-9]{8}\" minlength=\"8\" \
                         maxlength=\"8\" autocomplete=\"off\" required";

/// `GET /s`: paste or receive the token. Consumes nothing.
pub fn start() -> String {
    page(
        "Open a share",
        "",
        "<h1>Open a share</h1><p>Someone shared a secret with you. If you followed a link, the share is already \
         filled in below; otherwise paste the text of the share (or of the <code>.bvshare</code> file).</p>\
         <form method=\"post\" action=\"/s/open\"><label for=\"token\">Share</label>\
         <textarea id=\"token\" name=\"token\" required autocomplete=\"off\" spellcheck=\"false\"></textarea>\
         <button type=\"submit\">Open</button></form>\
         <p class=\"muted\">Opening does not use up the share.</p>",
    )
}

/// First open: choose the PIN (twice) and, when the sender gave one, the
/// claim code.
pub fn enroll(view: &GrantView, token: &str, error: Option<&str>) -> String {
    let body = format!(
        "<h1>Choose a PIN</h1>{}{}<p>Choose an 8-digit PIN. You will need it every time you open this share. \
         Nobody else knows it, and it cannot be recovered.</p>\
         <form method=\"post\" action=\"/s/pin\">{}\
         <label for=\"pin\">New PIN (8 digits)</label><input id=\"pin\" name=\"pin\" {PIN_INPUT}>\
         <label for=\"pin_confirm\">Repeat the PIN</label><input id=\"pin_confirm\" name=\"pin_confirm\" {PIN_INPUT}>\
         <label for=\"claim_code\">Claim code (only if the sender gave you one)</label>\
         <input id=\"claim_code\" name=\"claim_code\" type=\"password\" autocomplete=\"off\" maxlength=\"128\">\
         <button type=\"submit\">Set PIN</button></form>",
        about(view),
        error_line(error),
        hidden_token(token)
    );
    page("Choose a PIN", "", &body)
}

/// Later opens: the PIN.
pub fn unlock(view: &GrantView, token: &str, error: Option<&str>) -> String {
    let body = format!(
        "<h1>Enter your PIN</h1>{}{}<form method=\"post\" action=\"/s/pin\">{}\
         <label for=\"pin\">PIN</label><input id=\"pin\" name=\"pin\" {PIN_INPUT}>\
         <button type=\"submit\">Continue</button></form>\
         <p class=\"muted\">Too many wrong PINs end this share for good.</p>",
        about(view),
        error_line(error),
        hidden_token(token)
    );
    page("Enter your PIN", "", &body)
}

/// PIN accepted: one button, POST only, with this page's nonce.
pub fn reveal_ready(view: &GrantView, token: &str, nonce: &str) -> String {
    let body = format!(
        "<h1>Ready</h1>{}<p>Pressing <strong>Reveal</strong> uses one of the times this share can be opened. \
         The secret is shown once on the next page and is not kept anywhere.</p>\
         <form method=\"post\" action=\"/s/reveal\">{}<input type=\"hidden\" name=\"nonce\" value=\"{}\">\
         <button type=\"submit\">Reveal</button></form>",
        about(view),
        hidden_token(token),
        esc(nonce)
    );
    page("Ready to reveal", "", &body)
}

/// The secret, once. Hidden by the script after `hide_after` seconds; without
/// JavaScript the page leaves itself for `/s` at the same moment.
pub fn revealed(fields: &[(String, Zeroizing<String>)], uses_left: u32, hide_after: u64) -> Zeroizing<String> {
    let mut rows = Zeroizing::new(String::new());
    for (name, value) in fields {
        let value = Zeroizing::new(esc(value));
        rows.push_str("<dt>");
        rows.push_str(&esc(name));
        rows.push_str("</dt><dd>");
        rows.push_str(&value);
        rows.push_str("</dd>");
    }
    let left = if uses_left == 0 {
        "This was the last time this share can be opened.".to_string()
    } else {
        format!("This share can be opened {uses_left} more time(s).")
    };
    let body = Zeroizing::new(format!(
        "<h1>Your secret</h1><dl id=\"secret\" data-hide-after=\"{hide_after}\">{}</dl>\
         <p id=\"hidden-note\" hidden>The secret was hidden. Open the share again if you need it.</p>\
         <p class=\"muted\">Copy it now. It is hidden after {hide_after} seconds and is not stored. {left}</p>",
        rows.as_str()
    ));
    let refresh = format!("<meta http-equiv=\"refresh\" content=\"{hide_after};url=/s\">");
    Zeroizing::new(page("Your secret", &refresh, &body))
}

/// The one answer for every share that cannot be opened: unknown,
/// malformed, for another viewer, expired, used up, revoked or locked.
pub fn gone() -> &'static str {
    static GONE: OnceLock<String> = OnceLock::new();
    GONE.get_or_init(|| {
        page(
            "Share not available",
            "",
            "<h1>This share is not available</h1><p>It may have expired, been used up or withdrawn. \
             Ask the sender for a new one.</p>",
        )
    })
}

pub fn wait(seconds: u64) -> String {
    page(
        "Please wait",
        "",
        &format!(
            "<h1>Too many wrong PINs</h1><p>Wait {seconds} seconds before trying again.</p>\
             <p class=\"muted\">Further wrong PINs make the wait longer; too many end this share.</p>"
        ),
    )
}

pub fn unavailable() -> String {
    page(
        "Try again later",
        "",
        "<h1>Not available right now</h1><p>The share could not be checked. Nothing was used up. \
         Try again in a few minutes.</p>",
    )
}

pub fn bad_request() -> String {
    page("Bad request", "", "<h1>Bad request</h1><p><a href=\"/s\">Start again</a>.</p>")
}

pub fn not_found() -> String {
    page("Not found", "", "<h1>Not found</h1>")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_dynamic_is_escaped() {
        assert_eq!(esc("<script>\"'&"), "&lt;script&gt;&quot;&#39;&amp;");
        let view = GrantView { label: "<img src=x onerror=alert(1)>".into(), not_after: 1_900_000_000, max_uses: 1 };
        let html = enroll(&view, "\"><script>", Some("<b>"));
        assert!(!html.contains("<img"));
        assert!(!html.contains("\"><script>"));
        assert!(!html.contains("<b>"));
    }

    #[test]
    fn the_csp_allows_exactly_the_inline_script_and_style() {
        let csp = csp();
        assert!(csp.starts_with("default-src 'none'"));
        assert!(csp.contains(&format!("'sha256-{}'", sha256_b64(SCRIPT))));
        assert!(csp.contains(&format!("'sha256-{}'", sha256_b64(STYLE))));
        assert!(csp.contains("frame-ancestors 'none'") && csp.contains("form-action 'self'"));
        assert!(!csp.contains("unsafe-inline") && !csp.contains("http"));
        // No external asset anywhere.
        for html in [start(), gone().to_string(), unavailable(), wait(30)] {
            assert!(!html.contains("src=\"http") && !html.contains("href=\"http"), "{html}");
            assert!(html.contains(&format!("<script>{SCRIPT}</script>")));
        }
    }

    #[test]
    fn the_secret_page_hides_itself_with_or_without_javascript() {
        let fields = vec![("password".to_string(), Zeroizing::new("s3cr3t".to_string()))];
        let html = revealed(&fields, 0, 45);
        assert!(html.contains("data-hide-after=\"45\""));
        assert!(html.contains("http-equiv=\"refresh\" content=\"45;url=/s\""));
        assert!(html.contains("s3cr3t"));
        assert!(html.contains("last time"));
    }

    #[test]
    fn the_reveal_button_is_a_post_with_a_nonce() {
        let view = GrantView { label: String::new(), not_after: 1_900_000_000, max_uses: 2 };
        let html = reveal_ready(&view, "tok", "abc123");
        assert!(html.contains("<form method=\"post\" action=\"/s/reveal\">"));
        assert!(html.contains("name=\"nonce\" value=\"abc123\""));
        assert!(!html.contains("href=\"/s/reveal"));
    }
}

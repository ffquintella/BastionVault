//! A stderr logger that redacts before it writes. The code never logs a
//! token, PIN, claim code or secret on purpose; this is the net under that
//! rule: any run of 40 or more base64url characters (a token, a key, a
//! nonce) and any standalone run of 6 to 8 digits (a PIN or a claim code)
//! is replaced before the line leaves the process.

use std::io::Write;

use log::{Level, LevelFilter, Log, Metadata, Record};

const LONG_RUN: usize = 40;
pub const REDACTED: &str = "<redacted>";

fn is_b64url(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

/// Redact long base64url runs and standalone 6-to-8-digit numbers.
pub fn redact(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < chars.len() {
        if !is_b64url(chars[i]) {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && is_b64url(chars[i]) {
            i += 1;
        }
        let run = &chars[start..i];
        let all_digits = run.iter().all(char::is_ascii_digit);
        if run.len() >= LONG_RUN || (all_digits && (6..=8).contains(&run.len())) {
            out.push_str(REDACTED);
        } else {
            out.extend(run);
        }
    }
    out
}

struct RedactingLogger {
    level: LevelFilter,
}

impl Log for RedactingLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= self.level
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = redact(&format!("{}", record.args()));
        let level = match record.level() {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        };
        let now = humantime::format_rfc3339_seconds(std::time::SystemTime::now());
        let _ = writeln!(std::io::stderr().lock(), "{now} {level} {}: {line}", record.target());
    }

    fn flush(&self) {}
}

/// Install the logger once. `level` is `error`, `warn`, `info` or `debug`.
pub fn init(level: &str) -> Result<(), String> {
    let level = match level.to_ascii_lowercase().as_str() {
        "error" => LevelFilter::Error,
        "warn" => LevelFilter::Warn,
        "info" => LevelFilter::Info,
        "debug" => LevelFilter::Debug,
        other => return Err(format!("unknown log level {other:?}; use error, warn, info or debug")),
    };
    log::set_boxed_logger(Box::new(RedactingLogger { level })).map_err(|e| e.to_string())?;
    log::set_max_level(level);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_pins_and_claim_codes_never_survive_a_log_line() {
        let token = "QlZTSAGkYXYBaGdyYW50X2lkeCQzZjJiOGMxZS0wZDRhLTRjMWItOWU3Zi0yYTZiNWM0ZDNlMjE";
        let line = redact(&format!("opened {token} with pin 48291736 and claim 482916"));
        assert!(!line.contains(token) && !line.contains("48291736") && !line.contains("482916"), "{line}");
        assert_eq!(line.matches(REDACTED).count(), 3);
    }

    #[test]
    fn ordinary_operational_text_is_left_alone() {
        let line =
            "grant 3f2b8c1e-0d4a-4c1b-9e7f-2a6b5c4d3e21: wrong PIN from 203.0.113.7:51234, wait 30 s (status 410)";
        assert_eq!(redact(line), line);
        assert_eq!(redact("at 1900000000"), "at 1900000000");
    }
}

//! An RDP connection profile as an agent session reads it
//! (`features/mcp-brokered-sessions.md` §7.2 "Credential", §12): where the
//! worker dials, which stored secret logs on, and the optional pin on the
//! target's TLS certificate. Strict: what does not parse is refused.

use serde_json::{Map, Value};

use crate::agent_session::{str_field, SessionRefusal};

/// The RDP port when the profile names none.
pub const RDP_DEFAULT_PORT: u16 = 3389;

/// What a call needs from its RDP profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentRdpProfile {
    /// The configured host (name or address): resolved and checked by the
    /// vault, never by the worker.
    pub host: String,
    pub port: u16,
    /// The `secret` credential source's stored secret.
    pub secret_id: String,
    /// The profile's `username`, used when the secret names none.
    pub username: Option<String>,
    /// The profile's `host_key_pin` (for RDP: the target's TLS certificate),
    /// normalized to 64 lower-case hex digits.
    pub tls_pin_sha256: Option<String>,
}

/// A SHA-256 thumbprint: 64 hex digits, optionally `:`-separated or with a
/// `sha256:` prefix. `None` when it is none of these.
fn normalize_thumbprint(pin: &str) -> Option<String> {
    let pin = pin.trim();
    let pin = pin.strip_prefix("sha256:").or_else(|| pin.strip_prefix("SHA256:")).unwrap_or(pin);
    let hex: String = pin.chars().filter(|c| *c != ':').collect();
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then(|| hex.to_ascii_lowercase())
}

impl AgentRdpProfile {
    pub fn parse(profile: &Value, meta: &Map<String, Value>) -> Result<Self, SessionRefusal> {
        let unsupported = |m: String| SessionRefusal::new("mcp_session_login_class_unsupported", 403, m);
        let unusable = |m: String| SessionRefusal::new("mcp_session_profile_not_agent_enabled", 422, m);
        let source = profile.get("credential_source").and_then(Value::as_object);
        let kind = source.and_then(|s| s.get("kind")).and_then(Value::as_str).unwrap_or_default();
        if kind != "secret" {
            return Err(unsupported(format!(
                "an agent's RDP session logs on only with a stored `secret`; this profile's credential source is \
                 `{}`",
                crate::kernel_api::mcp_events::bounded_arg(kind)
            )));
        }
        let secret_id = source
            .and_then(|s| s.get("secret_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains('/') && *s != "." && *s != "..")
            .ok_or_else(|| unusable("the profile's `secret` credential source names no secret_id".into()))?
            .to_string();

        let refuse_target = |m: String| SessionRefusal::new("mcp_session_destination_refused", 403, m);
        let meta_value = Value::Object(meta.clone());
        let host = str_field(profile, "target_host")
            .or_else(|| str_field(&meta_value, "ip_address"))
            .or_else(|| str_field(&meta_value, "hostname"))
            .ok_or_else(|| {
                refuse_target("the resource has no hostname or ip_address and the profile no target_host".into())
            })?
            .to_string();
        let well_formed = host.len() <= 253
            && !host.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '@' | '?' | '#' | '\\'));
        if !well_formed {
            return Err(refuse_target("the resource's target host is not a host name or address".into()));
        }
        let port = match profile.get("target_port") {
            None | Some(Value::Null) => RDP_DEFAULT_PORT,
            Some(v) => v
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .filter(|n| *n != 0)
                .ok_or_else(|| refuse_target("the profile's target_port is not 1-65535".into()))?,
        };
        let tls_pin_sha256 = match str_field(profile, "host_key_pin") {
            None => None,
            Some(pin) => Some(normalize_thumbprint(pin).ok_or_else(|| {
                unusable(
                    "the profile's host_key_pin is not a SHA-256 certificate thumbprint (64 hex digits); an agent's \
                     RDP session does not guess what it pins"
                        .into(),
                )
            })?),
        };
        Ok(Self { host, port, secret_id, username: str_field(profile, "username").map(str::to_string), tls_pin_sha256 })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn meta() -> Map<String, Value> {
        json!({ "type": "server", "hostname": "win-01.corp" }).as_object().cloned().unwrap()
    }

    fn profile(extra: Value) -> Value {
        let mut p = json!({
            "id": "agent-ops", "protocol": "rdp", "agent_access": "allow",
            "credential_source": { "kind": "secret", "secret_id": "login" },
        });
        for (k, v) in extra.as_object().unwrap() {
            p[k] = v.clone();
        }
        p
    }

    #[test]
    fn a_secret_profile_parses_with_its_defaults() {
        let p = AgentRdpProfile::parse(&profile(json!({})), &meta()).unwrap();
        assert_eq!((p.host.as_str(), p.port, p.secret_id.as_str()), ("win-01.corp", 3389, "login"));
        assert_eq!((p.username, p.tls_pin_sha256), (None, None));
        let pin = "AB:".repeat(31) + "AB";
        let p = AgentRdpProfile::parse(
            &profile(
                json!({ "target_host": "10.0.0.20", "target_port": 3390, "username": "svc", "host_key_pin": pin }),
            ),
            &meta(),
        )
        .unwrap();
        assert_eq!((p.host.as_str(), p.port, p.username.as_deref()), ("10.0.0.20", 3390, Some("svc")));
        assert_eq!(p.tls_pin_sha256.unwrap(), "ab".repeat(32));
    }

    #[test]
    fn what_does_not_parse_is_refused() {
        for (extra, code) in [
            (json!({ "credential_source": { "kind": "ldap" } }), "mcp_session_login_class_unsupported"),
            (json!({ "credential_source": { "kind": "provider" } }), "mcp_session_login_class_unsupported"),
            (json!({ "credential_source": { "kind": "secret" } }), "mcp_session_profile_not_agent_enabled"),
            (
                json!({ "credential_source": { "kind": "secret", "secret_id": "../x" } }),
                "mcp_session_profile_not_agent_enabled",
            ),
            (json!({ "target_port": 0 }), "mcp_session_destination_refused"),
            (json!({ "target_port": 70000 }), "mcp_session_destination_refused"),
            (json!({ "target_host": "evil.example/x" }), "mcp_session_destination_refused"),
            (
                json!({ "host_key_pin": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU" }),
                "mcp_session_profile_not_agent_enabled",
            ),
        ] {
            let err = AgentRdpProfile::parse(&profile(extra.clone()), &meta()).unwrap_err();
            assert_eq!(err.code, code, "{extra}");
        }
        let no_host = json!({ "type": "server" }).as_object().cloned().unwrap();
        assert_eq!(
            AgentRdpProfile::parse(&profile(json!({})), &no_host).unwrap_err().code,
            "mcp_session_destination_refused"
        );
    }
}

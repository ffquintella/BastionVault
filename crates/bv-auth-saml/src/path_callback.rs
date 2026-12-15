//! `auth/<mount>/callback` — the Assertion Consumer Service (ACS)
//! endpoint the IdP POSTs a signed SAML Response to.
//!
//! Flow:
//!   1. Client POSTs `{saml_response, relay_state}`. The
//!      `saml_response` value is the base64-encoded Response as
//!      handed to the user-agent by the IdP's HTTP-POST binding.
//!   2. Load-and-delete the state record keyed by `relay_state`.
//!   3. base64-decode the Response.
//!   4. Parse into `ParsedResponse`.
//!   5. Run structural validation (timestamps, issuer, audience,
//!      InResponseTo, Destination) against the configured SP entity
//!      id and the stored request id.
//!   6. Verify the XML signature against the configured IdP cert.
//!   7. Project SAML attributes into the role's metadata mappings
//!      and produce an `Auth` with the role's policies attached.
//!
//! The TokenStore picks up the `Auth` and mints the vault token;
//! this handler does not touch token state directly.

use std::{collections::HashMap, sync::Arc};

use base64::{engine::general_purpose, Engine as _};
use serde_json::{Map, Value};

use super::path_config::SamlConfig;
use super::path_login::{load_and_delete_state, STATE_TTL_SECS};
use super::path_roles::SamlRoleEntry;
use super::response::parse_response;
use super::validate::{now_unix, validate, ValidationInput, DEFAULT_CLOCK_SKEW_SECS};
use super::verify::{parse_rsa_public_key_from_pem, verify_signed_assertion};
use super::{SamlBackend, SamlBackendInner};

use crate::{
    context::Context,
    errors::RvError,
    logical::{Auth, Backend, Field, FieldType, Operation, Path, PathOperation, Request, Response},
    new_fields, new_fields_internal, new_path, new_path_internal,
};

impl SamlBackend {
    pub fn callback_path(&self) -> Path {
        let this = self.inner.clone();
        new_path!({
            pattern: r"callback",
            fields: {
                "saml_response": {
                    field_type: FieldType::Str,
                    required: true,
                    description: "Base64-encoded SAML Response as POSTed by the IdP."
                },
                "relay_state": {
                    field_type: FieldType::Str,
                    required: true,
                    description: "RelayState returned by the IdP, matching the value set by `login`."
                }
            },
            operations: [
                {op: Operation::Write, handler: this.handle_callback}
            ],
            help: "Process a SAML Response and issue a vault token."
        })
    }

    pub fn login_renew_handler(&self) -> super::SamlBackendInner {
        // Exists so `new_backend`'s renew-handler macro can bind a
        // named handle the way the OIDC backend does. Not a clone
        // of the trait object — callers use `self.inner.clone()`.
        SamlBackendInner { core: self.inner.core.clone() }
    }
}

#[maybe_async::maybe_async]
impl SamlBackendInner {
    /// Public entry point: runs the assertion-consuming exchange via
    /// `handle_callback_inner` and records the outcome to the login-audit
    /// trail under the `saml/` mount, so SSO sign-ins surface on the
    /// admin Audit page alongside password / FIDO2 / token logins. The
    /// principal is the assertion's `NameID` (the `Auth` display name) on
    /// success and `(unknown)` on a rejected attempt. The audit write is
    /// best-effort and never alters the login result.
    pub async fn handle_callback(&self, backend: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let remote_addr = req.connection.as_ref().map(|c| c.peer_addr.clone()).unwrap_or_default();
        let result = self.handle_callback_inner(backend, req).await;
        // Held for its second factor (T590): no token yet and no failure
        // either; the `v2/mfa/*` step that ends it records the outcome.
        if matches!(&result, Ok(Some(resp)) if bv_auth_sso_mfa::is_mfa_pending(resp)) {
            return result;
        }
        let (success, details) = bv_auth_audit::login_outcome(&result);
        let username = match &result {
            Ok(Some(resp)) => resp
                .auth
                .as_ref()
                .map(|a| a.display_name.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "(unknown)".to_string()),
            _ => "(unknown)".to_string(),
        };
        bv_auth_audit::record_login(&self.core, "saml/", &username, success, &remote_addr, &details).await;
        result
    }

    async fn handle_callback_inner(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let cfg =
            SamlConfig::load(req).await?.ok_or_else(|| RvError::ErrString("saml: mount is not configured".into()))?;

        let saml_response_b64 = req.get_data_as_str("saml_response").unwrap_or_default();
        let relay_state = req.get_data_as_str("relay_state").unwrap_or_default();
        if saml_response_b64.trim().is_empty() || relay_state.trim().is_empty() {
            return Err(RvError::ErrString("saml: both `saml_response` and `relay_state` are required".into()));
        }

        // Load-and-delete the state record (single-use).
        let state = load_and_delete_state(req, &relay_state)
            .await?
            .ok_or_else(|| RvError::ErrString("saml: relay_state is unknown, expired, or already redeemed".into()))?;
        if now_unix().saturating_sub(state.created_at) > STATE_TTL_SECS {
            return Err(RvError::ErrString("saml: relay_state expired — start a new login".into()));
        }

        // Decode the Response XML. Accept with and without whitespace
        // padding since operators sometimes paste the value manually.
        let xml = general_purpose::STANDARD
            .decode(saml_response_b64.replace(char::is_whitespace, ""))
            .map_err(|e| RvError::ErrString(format!("saml: saml_response is not valid base64: {e}")))?;

        let parsed = parse_response(&xml)?;

        // Structural validation against the stored request id +
        // configured SP entity id.
        let input = ValidationInput {
            expected_destination: &cfg.acs_url,
            expected_issuer: idp_entity_id(&cfg),
            expected_audience: &cfg.entity_id,
            expected_in_response_to: &state.request_id,
            now_unix: now_unix(),
            clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
        };
        validate(&parsed, &input)?;

        // Cryptographic verification.
        if cfg.idp_cert.trim().is_empty() {
            return Err(RvError::ErrString(
                "saml: no idp_cert configured — cannot verify the assertion signature".into(),
            ));
        }
        let pubkey = parse_rsa_public_key_from_pem(&cfg.idp_cert)?;
        verify_signed_assertion(&parsed, &pubkey)?;

        // Load the role so we know which policies to attach.
        let role = SamlRoleEntry::load(req, &state.role_name).await?.ok_or_else(|| {
            RvError::ErrString(format!("saml: role `{}` was deleted between login and callback", state.role_name))
        })?;

        let assertion = parsed.assertion.as_ref().unwrap(); // validate() already ensured Some

        // Attribute-map projection: only surface the attributes the
        // role explicitly maps, plus the groups attribute when
        // configured. Everything else stays in the IdP's response
        // and is not exposed to vault policies.
        let mut metadata: HashMap<String, String> = HashMap::new();
        project_attribute_mappings(&state.role_name, &role.attribute_mappings, &assertion.attributes, &mut metadata);
        if !role.groups_attribute.is_empty() {
            if let Some(groups) = assertion.attributes.get(&role.groups_attribute) {
                metadata.insert("groups".into(), groups.join(","));
            }
        }
        metadata.insert("name_id".into(), assertion.name_id.clone());
        if !assertion.name_id_format.is_empty() {
            metadata.insert("name_id_format".into(), assertion.name_id_format.clone());
        }
        metadata.insert("role".into(), state.role_name.clone());
        // The `(mount, name)` pair `NsAssignmentStore` is keyed by, so an
        // operator can grant a SAML principal more than one namespace and have
        // `token_operable_resolved` honor it. The principal name is the NameID
        // unless the role's own attribute map already claimed `username` — an
        // operator-authored mapping wins, since that is the name they will have
        // written the assignment against.
        metadata.insert("mount_path".into(), "saml/".into());
        let principal = metadata.entry("username".into()).or_insert_with(|| assertion.name_id.clone()).clone();

        // Role-level bound attributes + bound subjects were populated
        // by the admin; enforce them.
        let mut attributes_as_values: Map<String, Value> = Map::new();
        for (k, vs) in &assertion.attributes {
            attributes_as_values.insert(k.clone(), Value::Array(vs.iter().cloned().map(Value::String).collect()));
        }
        role.validate_assertion(&assertion.name_id, &assertion.name_id_format, &attributes_as_values)?;

        // Multi-tenancy: bind the session to a namespace, exactly as `userpass/`
        // does. The IdP's POST to the ACS URL carries no
        // `X-BastionVault-Namespace` header, so this resolves to the principal's
        // *first assigned* namespace when one is recorded and to root otherwise.
        // Without a binding the issued token read back as root-bound and
        // non-child-visible, so an SSO principal granted several namespaces could
        // reach none of them.
        let (ns_path, ns_uuid) =
            crate::kernel_api::namespace::login_namespace_for_principal(&self.core, req, "saml/", &principal).await?;

        // Refuse the login if the principal's assignment excludes that namespace.
        // No record ⇒ unrestricted; fails closed otherwise.
        crate::kernel_api::namespace::enforce_login_assignment(&self.core, "saml/", &principal, &ns_path).await?;

        // The role's policies plus any an admin assigned to this principal in
        // the SSO user directory (T571). Read before any side effect: an
        // assignment that cannot be read refuses the login rather than issue
        // a token without it.
        let policies =
            bv_auth_audit::sso_users::sso_token_policies(&self.core, "saml/", &principal, &role.policies, &ns_path)
                .await?;

        // The login is decided. Give the principal an identity entity so shares
        // and owner-scoped rules apply to it (T555); never refuses the login.
        if let Some(entity_id) =
            bv_auth_audit::sso_users::ensure_sso_entity(&self.core, "saml/", &principal, &ns_path).await
        {
            metadata.insert("entity_id".into(), entity_id);
        }
        let sso_login = sso_login_event(
            &principal,
            &state.role_name,
            &assertion.name_id,
            &assertion.name_id_format,
            &assertion.attributes,
            &metadata,
        );

        // Build the Auth response. TTL handling mirrors OIDC: 0
        // means "use the token store's default."
        let mut auth = Auth::default();
        auth.policies = policies;
        auth.metadata = metadata;
        auth.display_name = assertion.name_id.clone();
        // `child_visible` follows the namespace's `child_visible_default` and
        // fails safe to false.
        let child_visible = crate::kernel_api::namespace::login_child_visible(&self.core, &ns_path).await;
        crate::kernel_api::namespace::stamp_binding(&mut auth.metadata, &ns_path, &ns_uuid, child_visible);
        auth.ttl = std::time::Duration::from_secs(role.token_ttl_secs);
        auth.period = std::time::Duration::from_secs(role.token_max_ttl_secs);

        // The token now, or (T590) a pending login that only a verified second
        // factor releases. Records the Users page directory entry (T555) when
        // the token is issued, here or by the `v2/mfa/*` step.
        let resp =
            bv_auth_sso_mfa::hold_or_issue(self.core.as_ref(), req, "saml/", &principal, sso_login, auth).await?;
        Ok(Some(resp))
    }

    pub async fn login_renew(&self, _backend: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        // Re-load the role that minted the original token and reject
        // renewal if it disappeared or the token's policies no longer equal
        // what a login would issue now (the role's plus the principal's
        // assigned ones, T571) — same semantics as the OIDC `login_renew`.
        let role_name = req
            .auth
            .as_ref()
            .and_then(|a| a.metadata.get("role").cloned())
            .ok_or_else(|| RvError::ErrString("saml: renew has no role on the auth metadata".into()))?;
        let role = SamlRoleEntry::load(req, &role_name).await?.ok_or_else(|| {
            RvError::ErrString(format!("saml: role `{role_name}` no longer exists, rejecting renewal"))
        })?;
        // The directory key the callback used; a token without it (minted
        // before the mount_path/username stamping) expects the role's alone.
        let username = req.auth.as_ref().and_then(|a| a.metadata.get("username").cloned()).unwrap_or_default();
        let ns_path = match req.auth.as_ref() {
            Some(a) => crate::kernel_api::namespace::bound_namespace(&a.metadata)?,
            None => String::new(),
        };
        let expected =
            bv_auth_audit::sso_users::sso_token_policies(&self.core, "saml/", &username, &role.policies, &ns_path)
                .await?;

        let want_policies: std::collections::BTreeSet<&str> = expected.iter().map(|s| s.as_str()).collect();
        let have_policies: std::collections::BTreeSet<&str> =
            req.auth.as_ref().map(|a| a.policies.iter().map(|s| s.as_str()).collect()).unwrap_or_default();
        if want_policies != have_policies {
            return Err(RvError::ErrString(
                "saml: the role's or the SSO user's assigned policies changed since token mint, refusing renewal"
                    .into(),
            ));
        }

        let mut resp = Response::default();
        if let Some(mut a) = req.auth.clone() {
            a.ttl = std::time::Duration::from_secs(role.token_ttl_secs);
            a.period = std::time::Duration::from_secs(role.token_max_ttl_secs);
            resp.auth = Some(a);
        }
        Ok(Some(resp))
    }
}

/// Project a role's `attribute_mappings` onto the token's metadata, dropping
/// any mapping whose target is a reserved (backend-owned) key.
///
/// Read-old/write-new: `path_roles::write_role` refuses a reserved target, so
/// no role written after that check carries one — but a role persisted *before*
/// it can, and its stored JSON still deserializes. Dropping the mapping is the
/// fail-closed half: the IdP's value never reaches a backend-owned key, the
/// login still succeeds with the rest of the role intact, and the operator gets
/// a `security` record naming the role and the key so the role can be
/// rewritten. Refusing the login instead would lock out an SSO tenant on
/// upgrade for a role that is, in the common case, misconfigured by accident.
///
/// `username` is the one reserved key this does *not* drop — see
/// `path_roles::MAPPABLE_RESERVED_META_KEYS` for why SAML has that exception
/// and OIDC does not.
///
/// Only key names are logged. The attribute's *value* is not: it is IdP-
/// supplied and these keys name principals.
fn project_attribute_mappings(
    role_name: &str,
    mappings: &HashMap<String, String>,
    attributes: &HashMap<String, Vec<String>>,
    metadata: &mut HashMap<String, String>,
) {
    for (saml_attr, vault_key) in mappings {
        if crate::path_roles::reserved_mapping_target(vault_key) {
            log::warn!(
                target: "security",
                "saml: role `{role_name}` maps attribute `{saml_attr}` onto reserved token \
                 metadata key `{vault_key}`; dropping the mapping. That key is set by the auth \
                 backend and read back as authorization input — rewrite the role's \
                 attribute_mappings"
            );
            continue;
        }
        if let Some(vals) = attributes.get(saml_attr) {
            if let Some(first) = vals.first() {
                metadata.insert(vault_key.clone(), first.clone());
            }
        }
    }
}

/// Attribute names IdPs commonly carry an e-mail address under.
const EMAIL_ATTRIBUTES: &[&str] = &[
    "email",
    "mail",
    "emailaddress",
    "urn:oid:0.9.2342.19200300.100.1.3",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
];

const NAMEID_FORMAT_EMAIL: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";

/// The SSO user directory entry of a successful login (T555), or `None` when
/// the principal name is unusable. E-mail: the role's `email` mapping, then a
/// well-known attribute, then an e-mail-format NameID.
fn sso_login_event(
    principal: &str,
    role_name: &str,
    name_id: &str,
    name_id_format: &str,
    attributes: &HashMap<String, Vec<String>>,
    metadata: &HashMap<String, String>,
) -> Option<bv_auth_audit::sso_users::SsoLogin> {
    let email = metadata
        .get("email")
        .map(String::as_str)
        .or_else(|| {
            EMAIL_ATTRIBUTES.iter().find_map(|a| attributes.get(*a).and_then(|v| v.first())).map(String::as_str)
        })
        .or_else(|| (name_id_format == NAMEID_FORMAT_EMAIL).then_some(name_id));
    bv_auth_audit::sso_users::SsoLogin::new("saml/", "saml", principal, role_name, name_id, email)
}

/// Expected IdP entity id for validation. IdPs vary:
///   * Some set `Issuer` to the same URL as `idp_sso_url`'s origin
///   * Some use a dedicated entity id configured separately
///
/// We trust `idp_sso_url` as the stable identifier today — extending
/// the config with an explicit `idp_entity_id` is a small follow-up
/// if operators hit mismatches.
fn idp_entity_id(cfg: &SamlConfig) -> &str {
    if !cfg.idp_sso_url.is_empty() {
        &cfg.idp_sso_url
    } else {
        &cfg.entity_id
    }
}

#[cfg(test)]
mod projection_tests {
    use super::*;

    fn mappings(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn attributes(pairs: &[(&str, &str)]) -> HashMap<String, Vec<String>> {
        pairs.iter().map(|(k, v)| (k.to_string(), vec![v.to_string()])).collect()
    }

    #[test]
    fn unreserved_mappings_are_projected() {
        let mut metadata = HashMap::new();
        project_attribute_mappings(
            "user",
            &mappings(&[("email", "email"), ("displayName", "name")]),
            &attributes(&[("email", "a@example.com"), ("displayName", "Alice")]),
            &mut metadata,
        );
        assert_eq!(metadata.get("email").map(String::as_str), Some("a@example.com"));
        assert_eq!(metadata.get("name").map(String::as_str), Some("Alice"));
    }

    #[test]
    fn an_old_role_record_with_a_reserved_target_has_that_mapping_dropped() {
        // A role persisted before `write_role` learned to refuse a reserved
        // target: the stored JSON still deserializes, so the login path is
        // what has to fail closed.
        let role: crate::path_roles::SamlRoleEntry = serde_json::from_str(
            r#"{"attribute_mappings":{"dept":"spiffe_id","email":"email"},
                "policies":["default"]}"#,
        )
        .unwrap();
        assert_eq!(role.attribute_mappings.len(), 2, "the old record still carries the reserved target");

        let mut metadata = HashMap::new();
        project_attribute_mappings(
            "legacy",
            &role.attribute_mappings,
            &attributes(&[("dept", "engineering"), ("email", "a@example.com")]),
            &mut metadata,
        );

        // The whole point: an IdP attribute must not be able to satisfy the
        // server-wide `require_machine_identity` gate.
        assert!(!metadata.contains_key("spiffe_id"), "{metadata:?}");
        // The rest of the role still works — dropping is per-mapping.
        assert_eq!(metadata.get("email").map(String::as_str), Some("a@example.com"));
    }

    #[test]
    fn username_is_still_projected() {
        // SAML's one exception: the attribute map is how an operator names the
        // principal, and `login_callback` enforces the namespace assignment
        // against that same value.
        let mut metadata = HashMap::new();
        project_attribute_mappings(
            "user",
            &mappings(&[("uid", "username")]),
            &attributes(&[("uid", "alice")]),
            &mut metadata,
        );
        assert_eq!(metadata.get("username").map(String::as_str), Some("alice"));
    }

    #[test]
    fn a_reserved_target_cannot_pre_empt_what_the_backend_writes() {
        // `mount_path`, `name_id` and `role` were protected only by being
        // written after the loop; now the mapping never lands at all.
        let mut metadata = HashMap::new();
        project_attribute_mappings(
            "legacy",
            &mappings(&[("iss", "mount_path"), ("uid", "name_id"), ("grp", "role")]),
            &attributes(&[("iss", "ferrogate/"), ("uid", "root"), ("grp", "admin")]),
            &mut metadata,
        );
        assert!(metadata.is_empty(), "{metadata:?}");
    }

    #[test]
    fn a_missing_attribute_projects_nothing() {
        let mut metadata = HashMap::new();
        project_attribute_mappings("user", &mappings(&[("email", "email")]), &attributes(&[]), &mut metadata);
        assert!(metadata.is_empty());
    }

    #[test]
    fn a_successful_login_becomes_a_directory_entry_under_saml() {
        let login = sso_login_event(
            "alice",
            "staff",
            "nid-1",
            "",
            &attributes(&[("mail", "alice@example.com")]),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(login.mount(), "saml/");
        assert_eq!(login.username(), "alice");
        assert_eq!(login.email(), Some("alice@example.com"));
    }

    #[test]
    fn the_role_mapping_wins_and_an_email_nameid_is_the_fallback() {
        let mapped: HashMap<String, String> = [("email".to_string(), "mapped@example.com".to_string())].into();
        let l = sso_login_event("a", "r", "nid", "", &attributes(&[("mail", "attr@example.com")]), &mapped).unwrap();
        assert_eq!(l.email(), Some("mapped@example.com"));
        let l = sso_login_event(
            "b@example.com",
            "r",
            "b@example.com",
            NAMEID_FORMAT_EMAIL,
            &attributes(&[]),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(l.email(), Some("b@example.com"));
        let l = sso_login_event("c", "r", "opaque-id", "", &attributes(&[]), &HashMap::new()).unwrap();
        assert_eq!(l.email(), None);
    }

    #[test]
    fn an_empty_principal_name_is_not_recorded() {
        assert!(sso_login_event("", "r", "", "", &attributes(&[]), &HashMap::new()).is_none());
    }
}

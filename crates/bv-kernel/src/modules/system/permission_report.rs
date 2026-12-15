//! `sys/permission-report` (T573, `features/permission-validator.md`): what a
//! userpass user's session may do on every mount of every namespace in scope,
//! and with a FerroGate machine what the machine alone and the combined
//! machine+user session may do. Read-only. Sessions are modelled with the
//! logins' own composition; verdicts come from the pipeline's own functions
//! (`token_operable_checked`, `new_acl_in_namespace`, `ACL::capabilities`).

use std::collections::HashMap;

use serde_json::{json, Map, Value};

use super::SystemBackend;
use crate::kernel_api::VaultCtx;
use crate::{
    bv_error_response_status,
    errors::RvError,
    logical::{Auth, Backend, Operation, Request, Response},
    modules::{
        auth::AuthModule,
        credential::userpass::{path_login::login_token_policies, path_users::UserEntry},
        identity::IdentityModule,
        identity::{share_store::ShareTargetKind, ShareStore},
        namespace::{
            ns_assignment::{default_login_namespace, namespace_allowed, NsAssignmentStore},
            router::is_header_scoped_path,
            token_binding,
        },
        policy::{
            acl::ACL,
            policy::{Capability, PolicyType},
            policy_store,
            share_authority::{share_paths, target_of_policy_path},
            sharing_rules::{self, grantee_key, ShareEffect, SharingRule},
            PolicyModule, PolicyStore,
        },
    },
    storage::Storage,
    utils::policy::sanitize_policies,
};

const USERPASS_TYPE: &str = "userpass";
const FERROGATE_TYPE: &str = "ferrogate";
const APPROLE_TYPE: &str = "approle";
const OIDC_TYPE: &str = "oidc";
const SAML_TYPE: &str = "saml";
/// The mount every userpass login stamps (`mount_path`) and keys namespace
/// assignments and entity aliases by, whatever path the mount is enabled at.
const USERPASS_LOGIN_MOUNT: &str = "userpass/";

/// One modelled session.
struct Profile {
    /// `user`, `machine` or `effective`.
    name: &'static str,
    auth: Auth,
    binding_ns: String,
    child_visible: bool,
    /// Why no login would mint this session; then it reaches nothing.
    refused: Option<String>,
}

/// A profile's standing in one namespace.
struct NsEval {
    operable: bool,
    /// `binding`, `child_visible`, `assignment`, `root_policy`,
    /// `not_operable` or `login_refused`.
    via: &'static str,
    acl: Option<ACL>,
    evaluated: Vec<String>,
    missing: Vec<String>,
}

/// One mount the report covers.
struct MountRow {
    path: String,
    qualified: String,
    kind: &'static str,
    logical_type: String,
    /// Header-scoped (`sys/`, `auth/`, `identity/`, ...): reachable from a
    /// session bound anywhere, authorized with its binding-namespace ACL.
    global: bool,
}

/// The mount every AppRole login stamps (`mount_path`) and keys namespace
/// assignments, entity aliases and app-groups by, wherever it is enabled.
const APPROLE_LOGIN_MOUNT: &str = "approle/";

/// `""` → `"(root)"`, for messages.
fn ns_label(ns: &str) -> String {
    if ns.is_empty() {
        "(root)".to_string()
    } else {
        format!("{ns:?}")
    }
}

/// `"pass"`, `"pass/"`, `"/pass/"` → `"pass/"`.
fn normalize_mount(raw: &str) -> String {
    format!("{}/", raw.trim().trim_matches('/'))
}

fn string_array(items: &[String]) -> Value {
    Value::Array(items.iter().cloned().map(Value::String).collect())
}

/// Usernames go into a storage key and a request path: refuse anything a
/// userpass username cannot be rather than let it name another key.
fn valid_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
        && !name.contains("..")
}

/// Role names go into a storage key and a request path; AppRole's own route
/// pattern is `\w[\w-]+\w`, so anything else cannot name a role.
fn valid_role_name(name: &str) -> bool {
    let ok = |c: char| c.is_ascii_alphanumeric() || c == '_';
    name.len() >= 3
        && name.len() <= 256
        && name.chars().all(|c| ok(c) || c == '-')
        && name.starts_with(ok)
        && name.ends_with(ok)
}

/// An SSO role name is stored under `role/<name>`; the OIDC and SAML route
/// pattern is `[\w-]+`, so anything else cannot name a role.
fn valid_sso_role_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 256 && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// An SSO principal is the IdP's own string (an e-mail address, an `sub`), kept
/// exactly: not lowercased, since the login keyed its entity and assignment on
/// the exact name. Besides the directory's own rules it may not hold `/`, which
/// would let the name address a different `sys/sso/users/<mount>/<name>` path
/// than the one the caller's `read` gate is checked on.
fn valid_sso_username(name: &str) -> bool {
    crate::modules::credential::login_audit_store::sso_users::validate_username(name).is_some() && !name.contains('/')
}

fn valid_machine_id(id: &str) -> bool {
    id.len() == 64 && id.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

/// A string field, `None` when absent or not a string.
fn text_field(req: &Request, key: &str) -> Option<String> {
    req.get_data(key).ok().and_then(|v| v.as_str().map(str::to_string))
}

/// The token store's last step on a login's policies: `default` added unless
/// withheld. A set holding `root` is refused there ("auth methods cannot
/// create root tokens"), so it is reported as a refusal, never as root access.
fn issued_policies(mut policies: Vec<String>, no_default: bool) -> (Vec<String>, Option<String>) {
    sanitize_policies(&mut policies, !no_default);
    if policies.iter().any(|p| p == "root") {
        return (policies, Some("the policy set holds \"root\"; auth methods cannot create root tokens".into()));
    }
    (policies, None)
}

/// Capabilities in their canonical order, deduplicated.
fn canonical_caps(caps: impl IntoIterator<Item = String>) -> Vec<String> {
    use strum::IntoEnumIterator;
    let set: std::collections::HashSet<String> = caps.into_iter().collect();
    Capability::iter().map(|c| c.to_string()).filter(|c| set.contains(c)).collect()
}

/// A JSON array of strings, as strings.
fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

#[maybe_async::maybe_async]
impl SystemBackend {
    /// `GET sys/permission-report`: the pickers' inputs (userpass and
    /// FerroGate mounts) and whether machine authentication is available.
    pub async fn handle_permission_report_options(
        &self,
        _backend: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let mut user_mounts = Vec::new();
        let mut machine_mounts = Vec::new();
        let mut approle_mounts = Vec::new();
        let mut sso_mounts = Vec::new();
        for (path, logical_type) in self.auth_mount_types()? {
            if matches!(logical_type.as_str(), OIDC_TYPE | SAML_TYPE) {
                sso_mounts.push(json!({ "path": path, "type": logical_type }));
            }
            match logical_type.as_str() {
                USERPASS_TYPE => user_mounts.push(Value::String(path)),
                APPROLE_TYPE => approle_mounts.push(Value::String(path)),
                FERROGATE_TYPE => machine_mounts.push(Value::String(path)),
                _ => {}
            }
        }
        let data = json!({
            "user_mounts": user_mounts,
            "approle_mounts": approle_mounts,
            "sso_mounts": sso_mounts,
            "machine_auth_available": !machine_mounts.is_empty(),
            "machine_mounts": machine_mounts,
        });
        Ok(Some(Response::data_response(data.as_object().cloned())))
    }

    /// `POST sys/permission-report`: the report. See the module docs and
    /// `features/permission-validator.md` for the model and its limits.
    pub async fn handle_permission_report(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let caller = req.auth.clone().ok_or(RvError::ErrPermissionDenied)?;
        let policy_store = self.get_module::<PolicyModule>("policy")?.policy_store.load_full();

        // Scope: the caller's active namespace and its descendants, and only
        // when the caller may operate there.
        let scope = self.resolve_request_namespace(req).await?;
        let scope_ns = scope.as_ref().map(|(_, p)| p.clone()).unwrap_or_default();
        if !token_binding::token_operable_checked(&self.core, &caller, &scope_ns).await? {
            return Err(bv_error_response_status!(
                403,
                &format!("permission denied: the caller may not operate in namespace {}", ns_label(&scope_ns))
            ));
        }
        let scope_req_ns = if scope_ns.is_empty() { None } else { Some(scope_ns.as_str()) };
        let caller_acl = policy_store.new_acl_for_request(&caller.policies, None, &caller, scope_req_ns).await?;

        let auth_types = self.auth_mount_types()?;
        let machine_auth_available = auth_types.iter().any(|(_, t)| t == FERROGATE_TYPE);
        let mut warnings: Vec<String> = Vec::new();

        match text_field(req, "subject_type").as_deref().unwrap_or(USERPASS_TYPE) {
            USERPASS_TYPE => {}
            APPROLE_TYPE => {
                return self
                    .approle_report(req, &policy_store, &caller_acl, &scope_ns, &auth_types, machine_auth_available)
                    .await;
            }
            "sso" => {
                return self
                    .sso_report(req, &policy_store, &caller_acl, &scope_ns, &auth_types, machine_auth_available)
                    .await;
            }
            other => {
                return Err(bv_error_response_status!(
                    400,
                    &format!("`subject_type` must be \"userpass\", \"approle\" or \"sso\", not {other:?}")
                ))
            }
        }

        // ── user ──────────────────────────────────────────────────────────
        let user_mount = normalize_mount(&text_field(req, "user_mount").unwrap_or_else(|| USERPASS_LOGIN_MOUNT.into()));
        match auth_types.iter().find(|(p, _)| *p == user_mount) {
            Some((_, t)) if t == USERPASS_TYPE => {}
            Some((_, t)) => {
                return Err(bv_error_response_status!(
                    400,
                    &format!("auth/{user_mount} is a {t:?} mount; the report models userpass users only")
                ))
            }
            None => {
                return Err(bv_error_response_status!(400, &format!("no auth method is enabled at auth/{user_mount}")))
            }
        }
        let username = text_field(req, "username").map(|u| u.trim().to_lowercase()).unwrap_or_default();
        if !valid_username(&username) {
            return Err(bv_error_response_status!(400, "`username` is required and must be a valid userpass username"));
        }
        let user_record_path = format!("auth/{user_mount}users/{username}");
        if !caller_acl.explain_capability(&user_record_path, Capability::Read).allowed {
            return Err(bv_error_response_status!(
                403,
                &format!("permission denied: the caller has no `read` capability on {user_record_path}")
            ));
        }
        let view = self
            .core
            .router()
            .matching_view(&format!("auth/{user_mount}"))?
            .ok_or_else(|| bv_error_response_status!(500, &format!("auth/{user_mount} has no storage view")))?;
        let user: UserEntry = match view.get(&format!("user/{username}")).await? {
            Some(raw) => serde_json::from_slice(&raw.value)?,
            None => {
                return Err(bv_error_response_status!(404, &format!("unknown user {username:?} on auth/{user_mount}")))
            }
        };

        let (login_ns, login_ns_record) =
            self.report_login_namespace(req, USERPASS_LOGIN_MOUNT, &username, &format!("user {username:?}")).await?;

        // Group expansion as the login runs it, but a failure is an error
        // here: a report silently missing group policies would mislead.
        let direct = user.policies.clone();
        let expanded = match VaultCtx::identity(self.core.as_ref()) {
            Some(identity) => identity
                .expand_group_policies(crate::kernel_api::identity::GroupKind::User, &username, &direct, &login_ns)
                .await
                .map_err(|e| {
                    bv_error_response_status!(
                        500,
                        &format!("identity group expansion failed for {username:?}: {e}; no report was produced")
                    )
                })?,
            None => direct.clone(),
        };
        let group_policies: Vec<String> = expanded.iter().filter(|p| !direct.contains(p)).cloned().collect();
        let (user_policies, user_root_refusal) =
            issued_policies(login_token_policies(&user.token_policies, &expanded), user.token_no_default_policy);

        // Read-only: a login would create the entity, the report does not.
        let entity_id = match self.get_module::<IdentityModule>("identity").ok().and_then(|m| m.entity_store()) {
            Some(store) => store.get_by_alias_ns(USERPASS_LOGIN_MOUNT, &username, &login_ns).await?.map(|e| e.id),
            None => None,
        };
        if entity_id.is_none() {
            warnings.push(format!(
                "user {username:?} has no identity entity in namespace {} yet (a login creates one); owner-scoped \
                 rules and entity templates are evaluated without it",
                ns_label(&login_ns)
            ));
        }
        let locked = user.locked_until > chrono::Utc::now().timestamp();
        if locked {
            warnings.push(format!("user {username:?} is locked out after failed logins; the lock expires on its own"));
        }

        let child_visible = token_binding::login_child_visible(&self.core, &login_ns).await;
        let mut user_auth = Auth {
            display_name: username.clone(),
            policies: user_policies.clone(),
            token_policies: user_policies.clone(),
            ..Default::default()
        };
        user_auth.metadata.insert("username".into(), username.clone());
        user_auth.metadata.insert("mount_path".into(), USERPASS_LOGIN_MOUNT.into());
        if let Some(id) = entity_id.as_ref() {
            user_auth.metadata.insert("entity_id".into(), id.clone());
        }
        token_binding::stamp_binding(&mut user_auth.metadata, &login_ns, &login_ns_record.uuid, child_visible);
        let user_refused =
            if user.disabled { Some(format!("user {username:?} is disabled")) } else { user_root_refusal };

        let mut profiles = vec![Profile {
            name: "user",
            auth: user_auth,
            binding_ns: login_ns.clone(),
            child_visible,
            refused: user_refused.clone(),
        }];

        // ── machine ───────────────────────────────────────────────────────
        let machine_id = text_field(req, "machine_id").map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
        let mut machine_subject = Value::Null;
        if let Some(machine_id) = machine_id {
            if !valid_machine_id(&machine_id) {
                return Err(bv_error_response_status!(400, "`machine_id` must be the machine's 64-character hex id"));
            }
            let machine_mount =
                normalize_mount(&text_field(req, "machine_mount").unwrap_or_else(|| "ferrogate/".to_string()));
            if !auth_types.iter().any(|(p, t)| *p == machine_mount && t == FERROGATE_TYPE) {
                return Err(bv_error_response_status!(
                    400,
                    &format!(
                        "machine authentication (FerroGate) is not enabled at auth/{machine_mount}; omit `machine_id` \
                         to report the user alone"
                    )
                ));
            }
            let preview = self
                .machine_login_preview(
                    req,
                    &machine_mount,
                    &machine_id,
                    &username,
                    &user_policies,
                    (&login_ns, child_visible),
                    &entity_id,
                    USERPASS_LOGIN_MOUNT,
                )
                .await?;
            let field = |k: &str| preview.get(k).cloned().unwrap_or(Value::Null);
            let status = field("status").as_str().unwrap_or_default().to_string();
            let approved = field("approved").as_bool().unwrap_or(false);
            let require_user_token = field("require_user_token").as_bool().unwrap_or(false);
            let spiffe_id = field("spiffe_id").as_str().unwrap_or_default().to_string();
            machine_subject = json!({
                "mount": machine_mount,
                "id": machine_id,
                "spiffe_id": spiffe_id,
                "status": status,
                "require_user_token": require_user_token,
                "approved_policies": field("machine_policies"),
            });
            let not_approved = (!approved)
                .then(|| format!("machine status is {status:?}; FerroGate refuses its logins until it is approved"));
            let machine_only_refusal = require_user_token
                .then(|| "the FerroGate mount requires a user token (require_user_token)".to_string());

            for (name, key, extra_refusal) in [
                ("machine", "machine_session", machine_only_refusal),
                ("effective", "combined_session", user_refused.clone()),
            ] {
                profiles.push(machine_session_profile(
                    name,
                    &field(key),
                    &spiffe_id,
                    not_approved.clone().or(extra_refusal),
                ));
            }
        }

        self.finish_report(
            req,
            &policy_store,
            &scope_ns,
            machine_auth_available,
            profiles,
            json!({
                "user": {
                    "mount": user_mount,
                    "username": username,
                    "login_namespace": login_ns,
                    "entity_id": entity_id,
                    "disabled": user.disabled,
                    "locked": locked,
                    "direct_policies": direct,
                    "group_policies": group_policies,
                    "token_policies": user_policies,
                },
                "machine": machine_subject,
            }),
            warnings,
        )
        .await
    }

    /// The part of the report every subject shares: each namespace in scope,
    /// each mount in it, and what each modelled session may do there.
    #[allow(clippy::too_many_arguments)] // one per report part; a struct would only rename them
    async fn finish_report(
        &self,
        req: &Request,
        policy_store: &PolicyStore,
        scope_ns: &str,
        machine_auth_available: bool,
        profiles: Vec<Profile>,
        subject: Value,
        mut warnings: Vec<String>,
    ) -> Result<Option<Response>, RvError> {
        let requested_share_paths = share_paths_field(req)?;
        let rule_store = policy_store.sharing_rule_store()?;
        let ns_store = self.resolve_namespace_store()?;
        // ── evaluation ────────────────────────────────────────────────────
        let mut namespaces = ns_store.list_all().await?;
        namespaces.retain(|ns| {
            scope_ns.is_empty() || ns.path == scope_ns || token_binding::is_descendant(&ns.path, scope_ns)
        });
        namespaces.sort_by(|a, b| a.path.cmp(&b.path));

        // The ACL each profile is authorized with on header-scoped paths: the
        // pipeline builds it with no request namespace, and skips the binding
        // check for those paths.
        let mut global: Vec<Option<ACL>> = Vec::with_capacity(profiles.len());
        for p in &profiles {
            global.push(match p.refused {
                Some(_) => None,
                None => self.evaluate_profile(policy_store, p, "", true).await?.acl,
            });
        }

        // Each requested share path goes to the deepest namespace in scope
        // that holds it (T591).
        let mut checks_for: HashMap<String, Vec<String>> = HashMap::new();
        for path in &requested_share_paths {
            let home = namespaces
                .iter()
                .filter(|ns| ns.path.is_empty() || path.starts_with(&format!("{}/", ns.path)))
                .max_by_key(|ns| ns.path.len())
                .ok_or_else(|| {
                    bv_error_response_status!(400, format!("share path {path:?} is outside the report's namespaces"))
                })?;
            checks_for.entry(home.path.clone()).or_default().push(path.clone());
        }
        let mut share_checks: Vec<Value> = Vec::new();
        let mut retired_seen: Vec<(String, String)> = Vec::new();

        let mut ns_rows = Vec::with_capacity(namespaces.len());
        for ns in &namespaces {
            let mounts = self.report_mounts(&ns.uuid, &ns.path).await?;
            let mut evals: Vec<NsEval> = Vec::with_capacity(profiles.len());
            for p in &profiles {
                evals.push(self.evaluate_profile(policy_store, p, &ns.path, false).await?);
            }
            // The sharing rules that bind this namespace's items: its own and
            // every ancestor's (T591).
            let ns_rules = rule_store.chain(&ns.path).await?;
            let ns_opt = if ns.path.is_empty() { None } else { Some(ns.path.as_str()) };
            for path in checks_for.get(&ns.path).map(Vec::as_slice).unwrap_or_default() {
                let check = share_check(policy_store, &ns_rules, path, ns_opt, &profiles, &evals).await?;
                share_checks.push(check);
            }
            // A policy that still names a retired capability (T591) is
            // reported once per namespace and name.
            for e in &evals {
                for name in &e.evaluated {
                    let seen = (ns.path.clone(), name.clone());
                    if retired_seen.contains(&seen) {
                        continue;
                    }
                    retired_seen.push(seen);
                    if let Ok(Some(policy)) = policy_store.get_policy_ns(name, PolicyType::Acl, &ns.path).await {
                        if let Some(note) = policy.retired_capabilities_note() {
                            warnings.push(format!("{} (namespace {}): it has no effect", note, ns_label(&ns.path)));
                        }
                    }
                }
            }

            let mut status = Map::new();
            for (p, e) in profiles.iter().zip(&evals) {
                status.insert(
                    p.name.into(),
                    json!({
                        "operable": e.operable,
                        "via": e.via,
                        "evaluated_policies": e.evaluated,
                        "missing_policies": e.missing,
                    }),
                );
            }

            let mut mount_rows = Vec::with_capacity(mounts.len());
            for m in &mounts {
                let mut results = Map::new();
                for (i, p) in profiles.iter().enumerate() {
                    let acl = if m.global { global[i].as_ref() } else { evals[i].acl.as_ref() };
                    let admin = p.auth.policies.iter().any(|name| name == "admin");
                    results.insert(p.name.into(), mount_result(acl, &m.qualified, admin, &ns_rules));
                }
                mount_rows.push(json!({
                    "path": m.path,
                    "qualified_path": m.qualified,
                    "kind": m.kind,
                    "type": m.logical_type,
                    "global": m.global,
                    "results": results,
                }));
            }

            ns_rows.push(json!({ "path": ns.path, "profiles": status, "mounts": mount_rows }));
        }

        let profile_rows: Vec<Value> = profiles
            .iter()
            .map(|p| {
                json!({
                    "name": p.name,
                    "policies": p.auth.policies,
                    "binding_namespace": p.binding_ns,
                    "child_visible": p.child_visible,
                    "refused": p.refused,
                })
            })
            .collect();

        let in_scope: Vec<String> = namespaces.iter().map(|ns| ns.path.clone()).collect();
        let (share_violations, truncated) = share_violations(policy_store, &in_scope).await?;

        let data = json!({
            "scope_namespace": scope_ns,
            "machine_auth_available": machine_auth_available,
            "subject": subject,
            "profiles": profile_rows,
            "warnings": warnings,
            "namespaces": ns_rows,
            "share_checks": share_checks,
            "share_violations": share_violations,
            "share_violations_truncated": truncated,
        });
        Ok(Some(Response::data_response(data.as_object().cloned())))
    }

    /// The namespace a login by `name` on `mount` lands in: as requested
    /// (`login_namespace`), else where a login naming none lands (the first
    /// assigned namespace, or root). A namespace the principal's assignment
    /// excludes is a 400, an unknown one a 404.
    async fn report_login_namespace(
        &self,
        req: &Request,
        mount: &str,
        name: &str,
        principal: &str,
    ) -> Result<(String, crate::modules::namespace::Namespace), RvError> {
        let ns_store = self.resolve_namespace_store()?;
        let assignment = NsAssignmentStore::new(self.core.as_ref())?.get(mount, name).await?;
        let login_ns = match text_field(req, "login_namespace") {
            Some(raw) => crate::kernel_api::namespace::normalize_path(&raw)?,
            None => assignment
                .as_ref()
                .and_then(|a| default_login_namespace(&a.namespaces))
                .map(str::to_string)
                .unwrap_or_default(),
        };
        let record = ns_store
            .get_by_path(&login_ns)
            .await?
            .ok_or_else(|| bv_error_response_status!(404, &format!("no such namespace: {login_ns:?}")))?;
        if let Some(a) = assignment.as_ref().filter(|a| !namespace_allowed(&a.namespaces, &login_ns)) {
            return Err(bv_error_response_status!(
                400,
                &format!(
                    "{principal} may not log in to namespace {} (namespace assignment: {})",
                    ns_label(&login_ns),
                    a.namespaces.iter().map(|n| ns_label(n)).collect::<Vec<_>>().join(", ")
                )
            ));
        }
        Ok((login_ns, record))
    }

    /// The `sso` subject (T584): what the token an OIDC or SAML login of
    /// `username` would get may do. The policies are composed as the two
    /// callbacks do: the login role's `policies` plus those an administrator
    /// assigned to the principal in the SSO user directory (T571), `default`
    /// added by the token store. Unlike userpass and AppRole, an SSO login does
    /// not expand identity groups, so neither does this. The IdP's claims
    /// (`bound_claims`, audience) decide whether a login succeeds, not what its
    /// token holds, so they are not modelled.
    async fn sso_report(
        &self,
        req: &Request,
        policy_store: &PolicyStore,
        caller_acl: &ACL,
        scope_ns: &str,
        auth_types: &[(String, String)],
        machine_auth_available: bool,
    ) -> Result<Option<Response>, RvError> {
        use crate::modules::credential::login_audit_store::sso_users::SsoUserStore;

        let mount = normalize_mount(&text_field(req, "sso_mount").unwrap_or_default());
        let auth_method = match auth_types.iter().find(|(p, _)| *p == mount) {
            Some((_, t)) if t == OIDC_TYPE || t == SAML_TYPE => t.clone(),
            Some((_, t)) => {
                return Err(bv_error_response_status!(
                    400,
                    &format!("auth/{mount} is a {t:?} mount; `subject_type` \"sso\" needs an oidc or saml mount")
                ))
            }
            None => return Err(bv_error_response_status!(400, &format!("no auth method is enabled at auth/{mount}"))),
        };
        // Both callbacks stamp, and key the namespace assignment, the entity
        // alias and the directory record on the method's own name, wherever the
        // mount is enabled.
        let login_mount = format!("{auth_method}/");

        let username = text_field(req, "username").unwrap_or_default();
        if !valid_sso_username(&username) {
            return Err(bv_error_response_status!(
                400,
                "`username` is required and must be the principal's exact SSO name (no padding, control characters or '/')"
            ));
        }
        let record_path = format!("sys/sso/users/{login_mount}{username}");
        if !caller_acl.explain_capability(&record_path, Capability::Read).allowed {
            return Err(bv_error_response_status!(
                403,
                &format!("permission denied: the caller has no `read` capability on {record_path}")
            ));
        }
        let directory = SsoUserStore::from_core(self.core.as_ref())?;
        let directory_record = directory.get(&login_mount, &username).await?;
        let assigned = directory.assigned_policies(&login_mount, &username).await.map_err(|e| {
            bv_error_response_status!(500, &format!("the SSO user's assigned policies are unreadable: {e}"))
        })?;

        // The role a login goes through is the caller's choice; the directory
        // remembers the one of the most recent login.
        let role_name = text_field(req, "role_name")
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .or_else(|| directory_record.as_ref().map(|r| r.role.clone()).filter(|r| !r.is_empty()))
            .ok_or_else(|| {
                bv_error_response_status!(
                    400,
                    "`role_name` is required: this principal has not logged in, so no role is on record"
                )
            })?;
        if !valid_sso_role_name(&role_name) {
            return Err(bv_error_response_status!(400, "`role_name` must be a valid OIDC/SAML role name"));
        }
        let role_path = format!("auth/{mount}role/{role_name}");
        if !caller_acl.explain_capability(&role_path, Capability::Read).allowed {
            return Err(bv_error_response_status!(
                403,
                &format!("permission denied: the caller has no `read` capability on {role_path}")
            ));
        }
        let view = self
            .core
            .router()
            .matching_view(&format!("auth/{mount}"))?
            .ok_or_else(|| bv_error_response_status!(500, &format!("auth/{mount} has no storage view")))?;
        let role: Value = match view.get(&format!("role/{role_name}")).await? {
            Some(raw) => serde_json::from_slice(&raw.value)?,
            None => return Err(bv_error_response_status!(404, &format!("unknown role {role_name:?} on auth/{mount}"))),
        };

        let (login_ns, login_ns_record) =
            self.report_login_namespace(req, &login_mount, &username, &format!("principal {username:?}")).await?;

        let role_policies = strings(role.get("policies"));
        let direct =
            crate::modules::credential::login_audit_store::sso_users::merge_sso_policies(&role_policies, &assigned);
        let (token_policies, root_refusal) = issued_policies(direct.clone(), false);

        let mut warnings: Vec<String> = Vec::new();
        let entity_id = match self.get_module::<IdentityModule>("identity").ok().and_then(|m| m.entity_store()) {
            Some(store) => store.get_by_alias_ns(&login_mount, &username, &login_ns).await?.map(|e| e.id),
            None => None,
        };
        if entity_id.is_none() {
            warnings.push(format!(
                "principal {username:?} has no identity entity in namespace {} yet (a login creates one); \
                 owner-scoped rules and entity templates are evaluated without it",
                ns_label(&login_ns)
            ));
        }
        if directory_record.is_none() {
            warnings.push(format!(
                "principal {username:?} has not logged in through {login_mount}, so the SSO user directory holds no \
                 record: no administrator-assigned policies apply and the report shows the role's alone"
            ));
        }
        warnings.push(
            "an SSO login does not expand identity groups, so a policy reached only through a group is not part of \
             this session; the IdP's claims (bound_claims, audience) decide whether the login succeeds and are not \
             modelled"
                .into(),
        );
        let child_visible = token_binding::login_child_visible(&self.core, &login_ns).await;
        let mut auth = Auth {
            display_name: username.clone(),
            policies: token_policies.clone(),
            token_policies: token_policies.clone(),
            ..Default::default()
        };
        auth.metadata.insert("role".into(), role_name.clone());
        auth.metadata.insert("username".into(), username.clone());
        auth.metadata.insert("auth_method".into(), auth_method.clone());
        auth.metadata.insert("mount_path".into(), login_mount.clone());
        if let Some(id) = entity_id.as_ref() {
            auth.metadata.insert("entity_id".into(), id.clone());
        }
        token_binding::stamp_binding(&mut auth.metadata, &login_ns, &login_ns_record.uuid, child_visible);

        let mut profiles = vec![Profile {
            name: "sso",
            auth,
            binding_ns: login_ns.clone(),
            child_visible,
            refused: root_refusal.clone(),
        }];

        // ── machine (optional) ────────────────────────────────────────────
        // Like a userpass login, an SSO token can be bound to a FerroGate
        // machine (`user_token`): the combined session is the intersection of
        // the machine's approved policies and the token's, keyed by the
        // `oidc/` or `saml/` assignment. The report adds the machine-only and
        // the combined (`effective`) sessions.
        let mut machine_subject = Value::Null;
        let machine_id = text_field(req, "machine_id").map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
        if let Some(machine_id) = machine_id {
            if !valid_machine_id(&machine_id) {
                return Err(bv_error_response_status!(400, "`machine_id` must be the machine's 64-character hex id"));
            }
            let machine_mount =
                normalize_mount(&text_field(req, "machine_mount").unwrap_or_else(|| "ferrogate/".to_string()));
            if !auth_types.iter().any(|(p, t)| *p == machine_mount && t == FERROGATE_TYPE) {
                return Err(bv_error_response_status!(
                    400,
                    &format!(
                        "machine authentication (FerroGate) is not enabled at auth/{machine_mount}; omit `machine_id` \
                         to report the SSO user alone"
                    )
                ));
            }
            let preview = self
                .machine_login_preview(
                    req,
                    &machine_mount,
                    &machine_id,
                    &username,
                    &token_policies,
                    (&login_ns, child_visible),
                    &entity_id,
                    &login_mount,
                )
                .await?;
            let field = |k: &str| preview.get(k).cloned().unwrap_or(Value::Null);
            let status = field("status").as_str().unwrap_or_default().to_string();
            let approved = field("approved").as_bool().unwrap_or(false);
            let require_user_token = field("require_user_token").as_bool().unwrap_or(false);
            let spiffe_id = field("spiffe_id").as_str().unwrap_or_default().to_string();
            machine_subject = json!({
                "mount": machine_mount,
                "id": machine_id,
                "spiffe_id": spiffe_id,
                "status": status,
                "require_user_token": require_user_token,
                "approved_policies": field("machine_policies"),
            });
            let not_approved = (!approved)
                .then(|| format!("machine status is {status:?}; FerroGate refuses its logins until it is approved"));
            let machine_only_refusal = require_user_token
                .then(|| "the FerroGate mount requires a user token (require_user_token)".to_string());
            for (name, key, extra_refusal) in [
                ("machine", "machine_session", machine_only_refusal),
                ("effective", "combined_session", root_refusal.clone()),
            ] {
                profiles.push(machine_session_profile(
                    name,
                    &field(key),
                    &spiffe_id,
                    not_approved.clone().or(extra_refusal),
                ));
            }
        }
        self.finish_report(
            req,
            policy_store,
            scope_ns,
            machine_auth_available,
            profiles,
            json!({
                "sso": {
                    "mount": mount,
                    "auth_method": auth_method,
                    "username": username,
                    "role_name": role_name,
                    "login_namespace": login_ns,
                    "entity_id": entity_id,
                    "has_directory_record": directory_record.is_some(),
                    "role_policies": role_policies,
                    "assigned_policies": assigned,
                    "token_policies": token_policies,
                },
                "machine": machine_subject,
            }),
            warnings,
        )
        .await
    }

    /// The `approle` subject: what the token an AppRole login of `role_name`
    /// would get may do. The role is read from the mount's storage and the
    /// session composed as `bv-auth-approle`'s login does (the role's
    /// `token_policies` unioned with identity app-groups of the login
    /// namespace, `default` added unless withheld). A login's credentials
    /// (role id, secret id, FerroGate machine token, source address) decide
    /// whether it succeeds, not what the token holds, so they are not modelled;
    /// a role that cannot satisfy the machine gate is reported as a warning.
    /// Given a `machine_id`, the machine-only and the role-on-that-machine
    /// (`effective`) sessions are reported too.
    async fn approle_report(
        &self,
        req: &Request,
        policy_store: &PolicyStore,
        caller_acl: &ACL,
        scope_ns: &str,
        auth_types: &[(String, String)],
        machine_auth_available: bool,
    ) -> Result<Option<Response>, RvError> {
        let mount = normalize_mount(&text_field(req, "approle_mount").unwrap_or_else(|| APPROLE_LOGIN_MOUNT.into()));
        match auth_types.iter().find(|(p, _)| *p == mount) {
            Some((_, t)) if t == APPROLE_TYPE => {}
            Some((_, t)) => {
                return Err(bv_error_response_status!(
                    400,
                    &format!("auth/{mount} is a {t:?} mount; `subject_type` \"approle\" needs an approle mount")
                ))
            }
            None => return Err(bv_error_response_status!(400, &format!("no auth method is enabled at auth/{mount}"))),
        }
        let role_name = text_field(req, "role_name").map(|r| r.trim().to_lowercase()).unwrap_or_default();
        if !valid_role_name(&role_name) {
            return Err(bv_error_response_status!(
                400,
                "`role_name` is required and must be a valid AppRole role name"
            ));
        }
        let role_path = format!("auth/{mount}role/{role_name}");
        if !caller_acl.explain_capability(&role_path, Capability::Read).allowed {
            return Err(bv_error_response_status!(
                403,
                &format!("permission denied: the caller has no `read` capability on {role_path}")
            ));
        }
        let view = self
            .core
            .router()
            .matching_view(&format!("auth/{mount}"))?
            .ok_or_else(|| bv_error_response_status!(500, &format!("auth/{mount} has no storage view")))?;
        let record: Value = match view.get(&format!("role/{role_name}")).await? {
            Some(raw) => serde_json::from_slice(&raw.value)?,
            None => return Err(bv_error_response_status!(404, &format!("unknown role {role_name:?} on auth/{mount}"))),
        };

        let (login_ns, login_ns_record) =
            self.report_login_namespace(req, APPROLE_LOGIN_MOUNT, &role_name, &format!("role {role_name:?}")).await?;

        let direct = strings(record.get("token_policies"));
        let no_default = record.get("token_no_default_policy").and_then(Value::as_bool).unwrap_or(false);
        let expanded = match VaultCtx::identity(self.core.as_ref()) {
            Some(identity) => identity
                .expand_group_policies(crate::kernel_api::identity::GroupKind::App, &role_name, &direct, &login_ns)
                .await
                .map_err(|e| {
                    bv_error_response_status!(
                        500,
                        &format!("identity group expansion failed for role {role_name:?}: {e}; no report was produced")
                    )
                })?,
            None => direct.clone(),
        };
        let group_policies: Vec<String> = expanded.iter().filter(|p| !direct.contains(p)).cloned().collect();
        let (token_policies, root_refusal) = issued_policies(expanded, no_default);

        let mut warnings: Vec<String> = Vec::new();
        let entity_id = match self.get_module::<IdentityModule>("identity").ok().and_then(|m| m.entity_store()) {
            Some(store) => store.get_by_alias_ns(APPROLE_LOGIN_MOUNT, &role_name, &login_ns).await?.map(|e| e.id),
            None => None,
        };
        if entity_id.is_none() {
            warnings.push(format!(
                "role {role_name:?} has no identity entity in namespace {} yet (a login creates one); owner-scoped \
                 rules and entity templates are evaluated without it",
                ns_label(&login_ns)
            ));
        }
        let bypass = record.get("bypass_machine_binding").and_then(Value::as_bool).unwrap_or(false);
        let bound_machines = record.get("bound_machines").and_then(Value::as_array).map_or(0, Vec::len);
        let machine_gate =
            VaultCtx::approle_require_machine(self.core.as_ref()).load(std::sync::atomic::Ordering::Relaxed);
        if machine_gate && !bypass && bound_machines == 0 {
            warnings.push(format!(
                "role {role_name:?} binds no FerroGate machine and the server requires one, so no login against it \
                 succeeds until a machine is bound (or the role bypasses machine binding)"
            ));
        }
        warnings.push(
            "secret-id environment scopes and source-address bindings restrict a login further, not the policies; \
             they are not modelled"
                .into(),
        );

        let child_visible = token_binding::login_child_visible(&self.core, &login_ns).await;
        let mut auth = Auth {
            display_name: role_name.clone(),
            policies: token_policies.clone(),
            token_policies: token_policies.clone(),
            ..Default::default()
        };
        auth.metadata.insert("role_name".into(), role_name.clone());
        auth.metadata.insert("mount_path".into(), APPROLE_LOGIN_MOUNT.into());
        if let Some(id) = entity_id.as_ref() {
            auth.metadata.insert("entity_id".into(), id.clone());
        }
        token_binding::stamp_binding(&mut auth.metadata, &login_ns, &login_ns_record.uuid, child_visible);

        let mut profiles = vec![Profile {
            name: "approle",
            auth: auth.clone(),
            binding_ns: login_ns.clone(),
            child_visible,
            refused: root_refusal.clone(),
        }];

        // ── machine ───────────────────────────────────────────────────────
        // An AppRole login does not intersect policies with the machine: the
        // token keeps the role's policies and gains the machine's identity,
        // provided the machine is approved and bound to the role. So the
        // machine adds the machine-only session and an `effective` one (the
        // role's session on that machine).
        let mut machine_subject = Value::Null;
        let machine_id = text_field(req, "machine_id").map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
        if let Some(machine_id) = machine_id {
            if !valid_machine_id(&machine_id) {
                return Err(bv_error_response_status!(400, "`machine_id` must be the machine's 64-character hex id"));
            }
            let machine_mount =
                normalize_mount(&text_field(req, "machine_mount").unwrap_or_else(|| "ferrogate/".to_string()));
            if !auth_types.iter().any(|(p, t)| *p == machine_mount && t == FERROGATE_TYPE) {
                return Err(bv_error_response_status!(
                    400,
                    &format!(
                        "machine authentication (FerroGate) is not enabled at auth/{machine_mount}; omit `machine_id` \
                         to report the role alone"
                    )
                ));
            }
            let preview =
                self.machine_login_preview(req, &machine_mount, &machine_id, "", &[], ("", false), &None, "").await?;
            let field = |k: &str| preview.get(k).cloned().unwrap_or(Value::Null);
            let status = field("status").as_str().unwrap_or_default().to_string();
            let approved = field("approved").as_bool().unwrap_or(false);
            let require_user_token = field("require_user_token").as_bool().unwrap_or(false);
            let spiffe_id = field("spiffe_id").as_str().unwrap_or_default().to_string();
            let binding = record
                .get("bound_machines")
                .and_then(Value::as_array)
                .and_then(|a| a.iter().find(|m| m.get("machine_id").and_then(Value::as_str) == Some(&machine_id)));
            let environments = strings(binding.and_then(|b| b.get("environments")));
            machine_subject = json!({
                "mount": machine_mount,
                "id": machine_id,
                "spiffe_id": spiffe_id,
                "status": status,
                "require_user_token": require_user_token,
                "approved_policies": field("machine_policies"),
                "bound_to_role": binding.is_some(),
                "environments": environments,
            });
            let not_approved = (!approved)
                .then(|| format!("machine status is {status:?}; FerroGate refuses its logins until it is approved"));
            let machine_only_refusal = require_user_token
                .then(|| "the FerroGate mount requires a user token (require_user_token)".to_string());
            profiles.push(machine_session_profile(
                "machine",
                &field("machine_session"),
                &spiffe_id,
                not_approved.clone().or(machine_only_refusal),
            ));

            // The role's login on this machine: same policies, the machine's
            // identity on the token (which is what widens it by the machine's
            // namespace assignment, as for any machine-bound session).
            let role_refusal = if bypass {
                Some("the role bypasses machine binding; its logins ignore a machine token".to_string())
            } else if binding.is_none() {
                Some(format!("machine {spiffe_id} is not bound to role {role_name}"))
            } else {
                None
            };
            let mut machine_auth = auth.clone();
            machine_auth.metadata.insert("machine_id".into(), machine_id.clone());
            machine_auth.metadata.insert("spiffe_id".into(), spiffe_id.clone());
            profiles.push(Profile {
                name: "effective",
                auth: machine_auth,
                binding_ns: login_ns.clone(),
                child_visible,
                refused: not_approved.or(role_refusal).or(root_refusal),
            });
        }
        self.finish_report(
            req,
            policy_store,
            scope_ns,
            machine_auth_available,
            profiles,
            json!({
                "approle": {
                    "mount": mount,
                    "role_name": role_name,
                    "login_namespace": login_ns,
                    "entity_id": entity_id,
                    "direct_policies": direct,
                    "group_policies": group_policies,
                    "token_policies": token_policies,
                    "bypass_machine_binding": bypass,
                    "bound_machines": bound_machines,
                },
                "machine": machine_subject,
            }),
            warnings,
        )
        .await
    }

    /// Every auth mount as `(path, type)`, e.g. `("userpass/", "userpass")`.
    fn auth_mount_types(&self) -> Result<Vec<(String, String)>, RvError> {
        let auth_module = self.get_module::<AuthModule>("auth")?;
        let entries = auth_module.mounts_router.entries.read()?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries.values() {
            let me = entry.read()?;
            out.push((me.path.clone(), me.logical_type.clone()));
        }
        out.sort();
        Ok(out)
    }

    /// The mounts of one namespace, as the ACL sees their paths; the root
    /// namespace also carries the auth mounts, which are global.
    async fn report_mounts(&self, ns_uuid: &str, ns_path: &str) -> Result<Vec<MountRow>, RvError> {
        let mut rows = Vec::new();
        if ns_path.is_empty() {
            {
                let mounts_router = self.core.mounts_router();
                let entries = mounts_router.entries.read()?;
                for entry in entries.values() {
                    let me = entry.read()?;
                    rows.push(MountRow {
                        path: me.path.clone(),
                        qualified: me.path.clone(),
                        kind: "secret",
                        logical_type: me.logical_type.clone(),
                        global: is_header_scoped_path(&me.path),
                    });
                }
            }
            for (path, logical_type) in self.auth_mount_types()? {
                rows.push(MountRow {
                    qualified: format!("auth/{path}"),
                    path,
                    kind: "auth",
                    logical_type,
                    global: true,
                });
            }
        } else {
            let registry = self.namespace_registry()?;
            for (mount_path, logical_type, _) in registry.list_mounts(self.core.clone(), ns_uuid, ns_path).await? {
                rows.push(MountRow {
                    qualified: format!("{ns_path}/{mount_path}"),
                    path: mount_path,
                    kind: "secret",
                    logical_type,
                    global: false,
                });
            }
        }
        // Secret engines first, then auth methods; each by path.
        rows.sort_by(|a, b| b.kind.cmp(a.kind).then_with(|| a.path.cmp(&b.path)));
        Ok(rows)
    }

    /// `profile`'s standing in namespace `ns`: whether the pipeline would let
    /// its token operate there and, if so, the ACL `build_acl` builds for a
    /// request addressed there. `global` builds the ACL for a request with no
    /// namespace (header-scoped paths), which binding enforcement skips.
    async fn evaluate_profile(
        &self,
        store: &PolicyStore,
        profile: &Profile,
        ns: &str,
        global: bool,
    ) -> Result<NsEval, RvError> {
        let refused = NsEval { operable: false, via: "login_refused", acl: None, evaluated: vec![], missing: vec![] };
        if profile.refused.is_some() {
            return Ok(refused);
        }
        let auth = &profile.auth;
        let via = if global {
            "binding"
        } else if auth.policies.iter().any(|p| p == "root") {
            "root_policy"
        } else if token_binding::token_operable(auth, ns) {
            if profile.binding_ns == ns {
                "binding"
            } else {
                "child_visible"
            }
        } else if token_binding::token_operable_checked(&self.core, auth, ns).await.map_err(|e| {
            bv_error_response_status!(
                500,
                &format!("the namespace assignment could not be read for namespace {}: {e}", ns_label(ns))
            )
        })? {
            "assignment"
        } else {
            return Ok(NsEval { via: "not_operable", ..refused });
        };

        let request_ns = if ns.is_empty() { None } else { Some(ns) };
        let (acl, resolution) =
            store.new_acl_in_namespace(&auth.policies, None, auth, request_ns, &profile.binding_ns, None).await?;
        // As the policy dry-run reports it: a missing `default` in a non-root
        // binding is not missing; the injected `namespace-self` /
        // `namespace-shared` pair stands in for it.
        let substituted_default = !profile.binding_ns.is_empty()
            && resolution.unresolved.iter().any(|n| n == policy_store::DEFAULT_POLICY_NAME);
        let mut evaluated: Vec<String> =
            auth.policies.iter().filter(|n| !resolution.unresolved.contains(n)).cloned().collect();
        if !profile.binding_ns.is_empty() {
            evaluated.push("namespace-self".into());
            evaluated.push("namespace-shared".into());
        } else if resolution.request_ns_shared {
            evaluated.push("namespace-shared".into());
        }
        let missing = resolution
            .unresolved
            .into_iter()
            .filter(|n| !(substituted_default && n == policy_store::DEFAULT_POLICY_NAME))
            .collect();
        Ok(NsEval { operable: true, via, acl: Some(acl), evaluated, missing })
    }

    /// FerroGate's own answer to "what would this machine's logins carry",
    /// read as the caller so its gate (sudo on the machine routes) applies.
    /// `user_binding` is the user session's `(namespace, child_visible)`, which
    /// the combined session inherits.
    #[allow(clippy::too_many_arguments)]
    async fn machine_login_preview(
        &self,
        caller: &Request,
        mount: &str,
        machine_id: &str,
        username: &str,
        user_policies: &[String],
        user_binding: (&str, bool),
        user_entity_id: &Option<String>,
        user_mount: &str,
    ) -> Result<Map<String, Value>, RvError> {
        let path = format!("auth/{mount}v2/machines/{machine_id}/login-preview");
        let (user_namespace, user_child_visible) = user_binding;
        let mut body = Map::new();
        body.insert("username".into(), Value::String(username.to_string()));
        body.insert("user_policies".into(), string_array(user_policies));
        body.insert("user_namespace".into(), Value::String(user_namespace.to_string()));
        body.insert("user_child_visible".into(), Value::Bool(user_child_visible));
        body.insert("user_entity_id".into(), Value::String(user_entity_id.clone().unwrap_or_default()));
        // The mount the user's own login stamps (`userpass/`, `oidc/`, `saml/`),
        // so the combined session is keyed by the same user assignment as the
        // user's profile (T575).
        body.insert("user_mount".into(), Value::String(user_mount.to_string()));
        let mut sub = Request::new(path.clone());
        sub.operation = Operation::Write;
        sub.client_token = caller.client_token.clone();
        sub.body = Some(body);
        // An MCP tool call keeps its dispatcher marking and audit block, as in
        // the namespace-transfer steps.
        sub.mcp_dispatch = caller.mcp_dispatch;
        sub.mcp_audit = caller.mcp_audit.clone();
        match VaultCtx::handle_request(self.core.as_ref(), &mut sub).await {
            Ok(Some(resp)) => resp.data.ok_or_else(|| {
                bv_error_response_status!(502, &format!("{path} returned no data; no report was produced"))
            }),
            Ok(None) => Err(bv_error_response_status!(404, &format!("unknown machine {machine_id} on auth/{mount}"))),
            Err(RvError::ErrPermissionDenied) => Err(bv_error_response_status!(
                403,
                &format!("permission denied: the caller may not preview machine logins ({path} needs sudo)")
            )),
            Err(e) => Err(e),
        }
    }
}

/// A machine-side session from FerroGate's `login-preview` (`machine_session`
/// or `combined_session`) as a profile. `refused` is a reason known before the
/// session's own (a namespace the machine's assignment excludes, or a `root`
/// policy set).
fn machine_session_profile(name: &'static str, session: &Value, spiffe_id: &str, refused: Option<String>) -> Profile {
    let metadata: HashMap<String, String> = session
        .get("metadata")
        .and_then(Value::as_object)
        .map(|m| m.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect())
        .unwrap_or_default();
    let (policies, root_refusal) = issued_policies(strings(session.get("policies")), false);
    // The binding FerroGate's login would stamp (T574): a machine session lands
    // where its namespace assignment sends an unscoped login, a combined one in
    // the user's namespace. The metadata also names the principals the
    // assignment widening is keyed by (T575), so `evaluate_profile` mirrors the
    // login.
    let (binding_ns, child_visible) = token_binding::binding_from_metadata(&metadata);
    let namespace_refusal = session.get("refused").and_then(Value::as_str).map(str::to_string);
    let auth = Auth {
        display_name: spiffe_id.to_string(),
        policies: policies.clone(),
        token_policies: policies,
        metadata,
        ..Default::default()
    };
    Profile { name, auth, binding_ns, child_visible, refused: refused.or(namespace_refusal).or(root_refusal) }
}

/// How a session may share the objects at a mount path (T588, T591):
/// `refused` when a `deny` sharing rule covers the whole mount (it binds root
/// too), else from the session's ungated verdict there: `unrestricted` (the
/// root ACL, or `admin`), `delegated` (`share`: objects it does not own too,
/// bounded to what it holds) or `owner_only` (its own objects).
fn sharing_verdict(acl: &ACL, admin: bool, verdict: &[String], covered_by_deny: bool) -> &'static str {
    if covered_by_deny {
        "refused"
    } else if acl.root || admin {
        "unrestricted"
    } else if verdict.iter().any(|c| c == "share") {
        "delegated"
    } else {
        "owner_only"
    }
}

/// Capabilities that grant something: not `deny`.
fn is_grant(cap: &str) -> bool {
    cap != "deny"
}

/// The sharing rules (T591) that can match an item under the mount.
fn rules_under_mount(rules: &[SharingRule], qualified: &str) -> Vec<Value> {
    rules
        .iter()
        .filter(|r| sharing_rules::pattern_reaches(&r.matcher.path, qualified))
        .map(|r| r.reference().to_json())
        .collect()
}

/// One profile's answer for one mount. `acl` is `None` when the profile cannot
/// reach the mount (namespace not operable, or no login would mint it).
/// `admin`: the session carries the `admin` policy, which shares any object.
/// `rules`: the sharing rules binding the mount's namespace (T591).
fn mount_result(acl: Option<&ACL>, qualified: &str, admin: bool, rules: &[SharingRule]) -> Value {
    let sharing_rules = rules_under_mount(rules, qualified);
    // Kept for the GUI type: now "a `deny` sharing rule reaches under the
    // mount", derived from sharing rules, never from ACLs (T591).
    let unsharable_below = rules
        .iter()
        .any(|r| r.share == ShareEffect::Deny && sharing_rules::pattern_reaches(&r.matcher.path, qualified));
    let covered_by_deny =
        rules.iter().any(|r| r.share == ShareEffect::Deny && sharing_rules::pattern_covers(&r.matcher.path, qualified));
    let Some(acl) = acl else {
        return json!({
            "reachable": false,
            "capabilities": [],
            "conditional_capabilities": [],
            "visible": false,
            "granted_below": [],
            "conditional": false,
            "sharing": "none",
            "unsharable_below": unsharable_below,
            "sharing_rules": sharing_rules,
            "rules": [],
        });
    };
    let rules = acl.rules_under_mount(qualified);
    // A summary of the rule list, not a verdict: what some ungated rule under
    // the mount grants. Verdicts are `capabilities` (the mount path itself).
    let granted_below = canonical_caps(
        rules
            .iter()
            .filter(|r| r.qualifier.is_none() && !r.capabilities.iter().any(|c| c == "deny"))
            .flat_map(|r| r.capabilities.iter().filter(|c| is_grant(c)).cloned()),
    );
    let conditional = rules.iter().any(|r| r.qualifier.is_some());
    // The verdict at the mount path counts only ungated rules. A capability
    // probe is a LIST, which skips a layered rule's gate, so the plain probe
    // reports share- and group-scoped grants (`default`'s `resources/*` with
    // `scopes = ["shared"]`) as held; those are listed apart instead.
    let verdict = acl.capabilities_ungated(qualified);
    let conditional_capabilities: Vec<String> =
        canonical_caps(acl.capabilities(qualified).into_iter().filter(|c| is_grant(c) && !verdict.contains(c)));
    let held = verdict.iter().any(|c| is_grant(c));
    let sharing = sharing_verdict(acl, admin, &verdict, covered_by_deny);
    let visible =
        acl.has_mount_access(qualified) && (held || !granted_below.is_empty() || conditional_capabilities.is_empty());
    let rule_rows: Vec<Value> = rules
        .iter()
        .map(|r| {
            json!({
                "path": r.path,
                "kind": r.kind.as_str(),
                "capabilities": r.capabilities,
                "policies": r.policies,
                "qualifier": r.qualifier,
            })
        })
        .collect();
    json!({
        "reachable": true,
        "capabilities": verdict,
        "conditional_capabilities": conditional_capabilities,
        "visible": visible,
        "granted_below": granted_below,
        "conditional": conditional,
        "sharing": sharing,
        "unsharable_below": unsharable_below,
        "sharing_rules": sharing_rules,
        "rules": rule_rows,
    })
}

/// At most this many `share_paths` per report.
const MAX_SHARE_PATHS: usize = 50;
/// At most this many violations are listed; then `share_violations_truncated`.
const MAX_SHARE_VIOLATIONS: usize = 500;

/// The request's `share_paths` (T591): trimmed, no empties, at most
/// [`MAX_SHARE_PATHS`]. A list of strings, or one comma-separated string.
fn share_paths_field(req: &Request) -> Result<Vec<String>, RvError> {
    let raw = match req.get_data("share_paths") {
        Ok(Value::Array(items)) => items
            .iter()
            .map(|v| v.as_str().map(str::to_string))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| bv_error_response_status!(400, "share_paths must be a list of strings"))?,
        Ok(Value::String(s)) => s.split(',').map(str::to_string).collect(),
        Ok(Value::Null) | Err(_) => Vec::new(),
        Ok(_) => return Err(bv_error_response_status!(400, "share_paths must be a list of strings")),
    };
    let paths: Vec<String> =
        raw.into_iter().map(|p| p.trim().trim_start_matches('/').to_string()).filter(|p| !p.is_empty()).collect();
    if paths.len() > MAX_SHARE_PATHS {
        return Err(bv_error_response_status!(400, format!("at most {MAX_SHARE_PATHS} share_paths per report")));
    }
    Ok(paths)
}

/// One `share_checks` row (T591): what the lock and the sharing rules say
/// about the item (or plain path) `path` in namespace `ns`, and whether each
/// profile may share it. A profile's `share` is its ungated verdict on the
/// item's policy path; `owner_only` means it may share the item only if it
/// owns it.
#[maybe_async::maybe_async]
async fn share_check(
    policy_store: &PolicyStore,
    ns_rules: &[SharingRule],
    path: &str,
    ns: Option<&str>,
    profiles: &[Profile],
    evals: &[NsEval],
) -> Result<Value, RvError> {
    let target = target_of_policy_path(&policy_store.router, path, ns)?;
    let (verdict, primary) = match &target {
        Some((kind, key)) => {
            let verdict = policy_store.sharing_verdict(*kind, key, ns).await?;
            (verdict, share_paths(&policy_store.router, *kind, key, ns)?.primary)
        }
        None => (sharing_rules::evaluate(ns_rules, &[path.to_string()], None), path.to_string()),
    };
    let shareable = verdict.shareable();
    let mut per_profile = Map::new();
    for (p, e) in profiles.iter().zip(evals) {
        let admin = p.auth.policies.iter().any(|name| name == "admin");
        let via = match e.acl.as_ref() {
            None => "none",
            Some(acl) if acl.root => "root",
            Some(_) if admin => "admin",
            Some(acl) if acl.explain_capability(&primary, Capability::Share).allowed => "share",
            Some(_) => "owner_only",
        };
        let may_share = shareable != "no" && matches!(via, "root" | "admin" | "share");
        per_profile.insert(p.name.into(), json!({ "may_share": may_share, "via": via }));
    }
    let mut row = verdict.to_json();
    row.insert("path".into(), json!(path));
    row.insert("namespace".into(), json!(ns.unwrap_or("")));
    row.insert("target_kind".into(), json!(target.as_ref().map(|(k, _)| k.as_str())));
    row.insert("target".into(), json!(target.as_ref().map(|(_, key)| key.clone())));
    row.insert("profiles".into(), Value::Object(per_profile));
    Ok(Value::Object(row))
}

/// An error's text for a report row: a status error's own message.
fn status_text(e: RvError) -> String {
    match e {
        RvError::ErrResponseStatus(_, m) => m,
        other => other.to_string(),
    }
}

/// The namespace (of `scope`) a share-store key belongs to: the deepest one
/// whose path prefixes it, else the root when it is in scope.
fn namespace_of_key<'a>(key: &str, scope: &'a [String]) -> Option<&'a str> {
    scope
        .iter()
        .filter(|ns| ns.is_empty() || key.starts_with(&format!("{ns}/")))
        .max_by_key(|ns| ns.len())
        .map(String::as_str)
}

/// Existing shares in the namespaces of `scope` that a lock or a sharing rule
/// would refuse now (T591): they are kept and keep working, so they are
/// reported. Expired shares are skipped. At most [`MAX_SHARE_VIOLATIONS`].
#[maybe_async::maybe_async]
async fn share_violations(policy_store: &PolicyStore, scope: &[String]) -> Result<(Vec<Value>, bool), RvError> {
    let Some(store): Option<std::sync::Arc<ShareStore>> = policy_store.share_store() else {
        return Ok((Vec::new(), false));
    };
    let kinds =
        [ShareTargetKind::KvSecret, ShareTargetKind::Resource, ShareTargetKind::File, ShareTargetKind::AssetGroup];
    let mut out = Vec::new();
    for kind in kinds {
        for key in store.list_target_canonicals(kind).await? {
            let Some(ns) = namespace_of_key(&key, scope) else {
                continue;
            };
            let ns_opt = if ns.is_empty() { None } else { Some(ns) };
            let verdict = match policy_store.sharing_verdict(kind, &key, ns_opt).await {
                Ok(v) => v,
                // A target whose paths no longer resolve (its mount is gone)
                // is not judged here; a rule read failure still fails.
                Err(RvError::ErrResponseStatus(400, _)) => continue,
                Err(e) => return Err(e),
            };
            if verdict.shareable() == "yes" {
                continue;
            }
            for share in store.list_shares_for_target(kind, &key).await? {
                if share.is_expired() {
                    continue;
                }
                let (violation, rule, detail) = if verdict.lock.is_some() {
                    let detail = match &verdict.via_member {
                        Some(m) => format!("its member {m} is locked"),
                        None => "the item is locked".to_string(),
                    };
                    ("locked", Value::Null, detail)
                } else if let Some(r) = &verdict.denied_by {
                    ("rule-deny", json!(r.label()), format!("sharing rule {} refuses sharing", r.label()))
                } else if let Some(ceiling) = &verdict.ceiling {
                    let start = chrono::DateTime::parse_from_rfc3339(&share.granted_at)
                        .map(|t| t.with_timezone(&chrono::Utc))
                        .unwrap_or_else(|_| chrono::Utc::now());
                    let grantee = grantee_key(&share.grantee_kind, &share.grantee_entity_id);
                    match ceiling.check(&[grantee], &share.capabilities, &share.expires_at, start) {
                        Ok(()) => continue,
                        Err(e) => ("rule-restrict", json!(ceiling.rules.join(", ")), status_text(e)),
                    }
                } else {
                    continue;
                };
                if out.len() >= MAX_SHARE_VIOLATIONS {
                    return Ok((out, true));
                }
                out.push(json!({
                    "target_kind": kind.as_str(),
                    "target_path": key,
                    "namespace": ns,
                    "grantee_kind": if share.grantee_kind.is_empty() { "entity" } else { share.grantee_kind.as_str() },
                    "grantee": share.grantee_entity_id,
                    "capabilities": share.capabilities,
                    "expires_at": share.expires_at,
                    "violation": violation,
                    "rule": rule,
                    "detail": detail,
                }));
            }
        }
    }
    Ok((out, false))
}

/// `sys/permission-report` end to end, through `Core::handle_request` with real
/// tokens, userpass users, identity groups, namespaces and FerroGate machines.
#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Arc};

    use serde_json::{json, Value};

    use crate::{
        core::Core,
        errors::RvError,
        logical::{Operation, Request, Response},
        test_utils::new_unseal_test_bastion_vault,
    };

    const PASSWORD: &str = "hunter22XX!report";
    const NS_HEADER: &str = "x-bastionvault-namespace";

    #[maybe_async::maybe_async]
    async fn send(
        core: &Arc<Core>,
        token: &str,
        op: Operation,
        path: &str,
        ns: Option<&str>,
        body: Value,
    ) -> Result<Option<Response>, RvError> {
        let mut req = Request::new(path);
        req.operation = op;
        req.client_token = token.to_string();
        req.body = body.as_object().cloned();
        if let Some(ns) = ns {
            req.headers = Some(HashMap::from([(NS_HEADER.to_string(), ns.to_string())]));
        }
        core.handle_request(&mut req).await
    }

    /// `send`, which must succeed; the response data.
    #[maybe_async::maybe_async]
    async fn ok(core: &Arc<Core>, token: &str, op: Operation, path: &str, ns: Option<&str>, body: Value) -> Value {
        let resp = send(core, token, op, path, ns, body).await.unwrap_or_else(|e| panic!("{path}: {e:?}"));
        resp.and_then(|r| r.data).map(Value::Object).unwrap_or(Value::Null)
    }

    #[maybe_async::maybe_async]
    async fn policy(core: &Arc<Core>, root: &str, ns: Option<&str>, name: &str, hcl: &str) {
        ok(core, root, Operation::Write, &format!("sys/policies/acl/{name}"), ns, json!({ "policy": hcl })).await;
    }

    #[maybe_async::maybe_async]
    async fn user(core: &Arc<Core>, root: &str, name: &str, policies: &str) {
        let body = json!({ "password": PASSWORD, "policies": policies });
        ok(core, root, Operation::Write, &format!("auth/userpass/users/{name}"), None, body).await;
    }

    #[maybe_async::maybe_async]
    async fn report(core: &Arc<Core>, token: &str, body: Value) -> Result<Value, RvError> {
        let resp = send(core, token, Operation::Write, "sys/permission-report", None, body).await?;
        Ok(resp.and_then(|r| r.data).map(Value::Object).unwrap_or(Value::Null))
    }

    /// Root vault with userpass, a `grp/` and an `mkv/` KV mount, and these
    /// policies: `p-user` (`secret/*` read+list), `p-group` (`grp/*` read),
    /// `p-machine` (`mkv/*` read), `p-deny` (`secret/*` deny).
    #[maybe_async::maybe_async]
    async fn vault(name: &str) -> (bastion_vault::BastionVault, Arc<Core>, String) {
        let (bvault, core, root) = new_unseal_test_bastion_vault(name).await;
        ok(&core, &root, Operation::Write, "sys/auth/userpass", None, json!({ "type": "userpass" })).await;
        for m in ["grp", "mkv"] {
            ok(&core, &root, Operation::Write, &format!("sys/mounts/{m}"), None, json!({ "type": "kv" })).await;
        }
        policy(&core, &root, None, "p-user", r#"path "secret/*" { capabilities = ["read", "list"] }"#).await;
        policy(&core, &root, None, "p-group", r#"path "grp/*" { capabilities = ["read"] }"#).await;
        policy(&core, &root, None, "p-machine", r#"path "mkv/*" { capabilities = ["read"] }"#).await;
        policy(&core, &root, None, "p-deny", r#"path "secret/*" { capabilities = ["deny"] }"#).await;
        (bvault, core, root)
    }

    fn namespace<'a>(report: &'a Value, ns: &str) -> &'a Value {
        report["namespaces"]
            .as_array()
            .and_then(|a| a.iter().find(|n| n["path"] == ns))
            .unwrap_or_else(|| panic!("namespace {ns:?} missing from {report}"))
    }

    fn mount<'a>(report: &'a Value, ns: &str, path: &str) -> &'a Value {
        namespace(report, ns)["mounts"]
            .as_array()
            .and_then(|a| a.iter().find(|m| m["path"] == path))
            .unwrap_or_else(|| panic!("mount {path:?} missing from namespace {ns:?}"))
    }

    fn caps(mount: &Value, profile: &str) -> Vec<String> {
        mount["results"][profile]["capabilities"]
            .as_array()
            .map(|a| a.iter().filter_map(|c| c.as_str().map(String::from)).collect())
            .unwrap_or_default()
    }

    fn names(v: &Value) -> Vec<String> {
        v.as_array().map(|a| a.iter().filter_map(|c| c.as_str().map(String::from)).collect()).unwrap_or_default()
    }

    fn status(r: &Result<Value, RvError>) -> Option<(u16, String)> {
        match r {
            Err(RvError::ErrResponseStatus(s, m)) => Some((*s, m.clone())),
            _ => None,
        }
    }

    /// A token carrying `policy` (and `default`).
    #[maybe_async::maybe_async]
    async fn mint(core: &Arc<Core>, root: &str, policy: &str) -> String {
        let body = json!({ "policies": [policy] });
        let resp = send(core, root, Operation::Write, "auth/token/create", None, body).await.unwrap().unwrap();
        resp.auth.expect("token create returns an auth block").client_token
    }

    #[maybe_async::maybe_async]
    async fn register_machine(core: &Arc<Core>, root: &str, host: &str, policies: Option<&str>) -> String {
        let body = json!({ "spiffe_id": format!("spiffe://test.local/host/{host}") });
        let id = ok(core, root, Operation::Write, "auth/ferrogate/register", None, body).await["id"]
            .as_str()
            .expect("register returns the machine id")
            .to_string();
        if let Some(policies) = policies {
            let path = format!("auth/ferrogate/machines/{id}/approve");
            send(core, root, Operation::Write, &path, None, json!({ "policies": policies })).await.unwrap();
        }
        id
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn user_report_lists_capabilities_rules_and_group_policies() {
        let (_bv, core, root) = vault("permission_report_user").await;
        user(&core, &root, "alice", "p-user").await;
        let body = json!({ "members": "alice", "policies": "p-group" });
        ok(&core, &root, Operation::Write, "identity/group/user/devs", None, body).await;

        let r = report(&core, &root, json!({ "username": "alice" })).await.unwrap();
        assert_eq!(r["subject"]["user"]["login_namespace"], "");
        assert_eq!(names(&r["subject"]["user"]["direct_policies"]), vec!["p-user"]);
        assert_eq!(names(&r["subject"]["user"]["group_policies"]), vec!["p-group"]);
        let issued = names(&r["subject"]["user"]["token_policies"]);
        for p in ["p-user", "p-group", "default"] {
            assert!(issued.contains(&p.to_string()), "{p} must be issued: {issued:?}");
        }
        let profile_names: Vec<&str> =
            r["profiles"].as_array().unwrap().iter().filter_map(|p| p["name"].as_str()).collect();
        assert_eq!(profile_names, ["user"]);
        assert_eq!(namespace(&r, "")["profiles"]["user"]["via"], "binding");

        let secret = mount(&r, "", "secret/");
        let c = caps(secret, "user");
        assert!(c.contains(&"read".to_string()) && c.contains(&"list".to_string()), "secret/: {c:?}");
        let rule = secret["results"]["user"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"] == "secret/*")
            .expect("the p-user rule is listed");
        assert_eq!(names(&rule["policies"]), vec!["p-user"]);

        assert!(caps(mount(&r, "", "grp/"), "user").contains(&"read".to_string()), "group policy reaches grp/");
        assert_eq!(caps(mount(&r, "", "mkv/"), "user"), vec!["deny"]);
        let auth = mount(&r, "", "userpass/");
        assert_eq!(auth["kind"], "auth");
        assert_eq!(auth["qualified_path"], "auth/userpass/");
    }

    /// A share-scoped rule (`default`'s `secret/*` with `scopes = ["shared"]`)
    /// is not a grant on the mount: it is reported apart, so a session that
    /// holds no share is not shown as able to read.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn a_share_scoped_grant_is_reported_apart_from_the_verdict() {
        let (_bv, core, root) = vault("permission_report_shared_only").await;
        policy(&core, &root, None, "p-shared", r#"path "kv-none/*" { capabilities = ["read"] }"#).await;
        user(&core, &root, "dave", "p-shared").await;
        let r = report(&core, &root, json!({ "username": "dave" })).await.unwrap();
        let secret = mount(&r, "", "secret/");
        let res = &secret["results"]["user"];
        let c = caps(secret, "user");
        assert!(!c.contains(&"read".to_string()), "no share, no read on secret/: {c:?}");
        let scoped = names(&res["conditional_capabilities"]);
        assert!(scoped.contains(&"read".to_string()), "default's shared rule is listed apart: {scoped:?}");
        assert_eq!(res["conditional"], true);

        // An ungated grant still lands in the verdict and not in the conditional list.
        user(&core, &root, "erin", "p-user").await;
        let r = report(&core, &root, json!({ "username": "erin" })).await.unwrap();
        let res = &mount(&r, "", "secret/")["results"]["user"];
        assert!(names(&res["capabilities"]).contains(&"read".to_string()));
        assert!(!names(&res["conditional_capabilities"]).contains(&"read".to_string()));
    }

    /// T591: `share` decides the ACL part of the sharing verdict; an
    /// `unsharable` a 0.53.0 policy still stores has no effect and is warned
    /// about; sharing rules decide whether the items may be shared (`refused`
    /// when a `deny` covers the mount, `unsharable_below` when one reaches
    /// under it), are checked per path, and an existing share they would
    /// refuse now is reported, not deleted.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn sharing_rules_decide_the_sharing_verdict() {
        use std::str::FromStr;

        // The vault's modules are the facade's build of this crate (the
        // dev-dependency cycle), so its module is looked up by that type.
        use bastion_vault::modules::policy::{Policy, PolicyModule};

        use crate::modules::identity::{SecretShare, ShareStore, ShareTargetKind};

        let (_bv, core, root) = vault("permission_report_sharing").await;
        policy(&core, &root, None, "p-share", r#"path "grp/*" { capabilities = ["share", "read"] }"#).await;
        // As 0.53.0 stored it: the write API refuses `unsharable` now.
        let store = core.module_manager().get_module::<PolicyModule>("policy").unwrap().policy_store.load_full();
        let mut old = Policy::from_str("path \"mkv/*\" {\n  capabilities = [\"share\", \"unsharable\"]\n}").unwrap();
        old.name = "p-lock".into();
        store.set_policy(old).await.unwrap();
        let deny = json!({ "path": "mkv/*", "share": "deny" });
        ok(&core, &root, Operation::Write, "sys/sharing-rules/mkv-closed", None, deny).await;
        let restrict = json!({ "path": "secret/data/prod/*", "share": "restrict", "allowed_grantees": ["group:sre"] });
        ok(&core, &root, Operation::Write, "sys/sharing-rules/secret-sre", None, restrict).await;
        user(&core, &root, "sam", "p-share,p-lock,p-user").await;
        // A share that predates the deny rule: kept, and reported.
        let shares = ShareStore::new(core.as_ref()).await.unwrap();
        let old_share = SecretShare {
            target_kind: "kv-secret".into(),
            target_path: "mkv/old".into(),
            grantee_entity_id: "e-bob".into(),
            granted_by_entity_id: "e-sam".into(),
            capabilities: vec!["read".into()],
            ..Default::default()
        };
        shares.set_share(old_share).await.unwrap();

        let body = json!({ "username": "sam", "share_paths": ["mkv/x", "secret/data/prod/db", "grp/x"] });
        let r = report(&core, &root, body).await.unwrap();

        let grp = &mount(&r, "", "grp/")["results"]["user"];
        assert_eq!(names(&grp["capabilities"]), ["read", "share"]);
        assert_eq!(grp["sharing"], "delegated");
        assert_eq!(grp["unsharable_below"], false);
        assert_eq!(grp["sharing_rules"], json!([]));

        let mkv = &mount(&r, "", "mkv/")["results"]["user"];
        assert_eq!(names(&mkv["capabilities"]), ["share"], "the stored `unsharable` withholds nothing");
        assert_eq!(mkv["sharing"], "refused", "a deny rule covers the mount");
        assert_eq!(mkv["unsharable_below"], true);
        assert_eq!(mkv["sharing_rules"][0]["name"], "mkv-closed");

        let secret = &mount(&r, "", "secret/")["results"]["user"];
        assert_eq!(secret["sharing"], "owner_only");
        assert_eq!(secret["unsharable_below"], false, "a restrict rule is not a refusal");
        assert_eq!(secret["sharing_rules"][0]["name"], "secret-sre");

        let warnings = names(&r["warnings"]).join("\n");
        assert!(warnings.contains("\"p-lock\"") && warnings.contains("unsharable"), "{warnings}");

        let checks = r["share_checks"].as_array().unwrap();
        let check = |p: &str| checks.iter().find(|c| c["path"] == p).unwrap_or_else(|| panic!("{p} in {checks:?}"));
        let m = check("mkv/x");
        assert_eq!((m["shareable"].as_str(), m["target_kind"].as_str()), (Some("no"), Some("kv-secret")));
        assert_eq!(m["refused_by"]["rule"], "mkv-closed");
        assert_eq!(m["profiles"]["user"], json!({ "may_share": false, "via": "share" }));
        let p = check("secret/data/prod/db");
        assert_eq!(p["shareable"], "restricted");
        assert_eq!(p["ceiling"]["allowed_grantees"], json!(["group_user:sre"]));
        assert_eq!(p["profiles"]["user"]["via"], "owner_only");
        let g = check("grp/x");
        assert_eq!(g["shareable"], "yes");
        assert_eq!(g["profiles"]["user"], json!({ "may_share": true, "via": "share" }));

        let violations = r["share_violations"].as_array().unwrap();
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert_eq!(violations[0]["target_path"], "mkv/old");
        assert_eq!(
            (violations[0]["violation"].as_str(), violations[0]["rule"].as_str()),
            (Some("rule-deny"), Some("mkv-closed"))
        );
        assert_eq!(r["share_violations_truncated"], false);
        // Reported, never deleted.
        assert_eq!(shares.list_shares_for_target(ShareTargetKind::KvSecret, "mkv/old").await.unwrap().len(), 1);

        let outside = report(&core, &root, json!({ "username": "sam", "share_paths": [1] })).await;
        assert_eq!(status(&outside).map(|(c, _)| c), Some(400));
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn a_deny_rule_wins_over_a_grant_on_the_same_path() {
        let (_bv, core, root) = vault("permission_report_deny").await;
        user(&core, &root, "bob", "p-user,p-deny").await;
        let r = report(&core, &root, json!({ "username": "bob" })).await.unwrap();
        let secret = mount(&r, "", "secret/");
        assert_eq!(caps(secret, "user"), vec!["deny"]);
        assert!(names(&secret["results"]["user"]["granted_below"]).is_empty(), "a deny rule grants nothing below");
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn machine_report_shows_user_machine_and_the_intersection() {
        let (_bv, core, root) = vault("permission_report_machine").await;
        ok(&core, &root, Operation::Write, "sys/auth/ferrogate", None, json!({ "type": "ferrogate" })).await;
        user(&core, &root, "carol", "p-user").await;
        let id = register_machine(&core, &root, "a", Some("p-user,p-machine")).await;

        let opts = ok(&core, &root, Operation::Read, "sys/permission-report", None, Value::Null).await;
        assert_eq!(opts["machine_auth_available"], true);
        assert_eq!(names(&opts["machine_mounts"]), vec!["ferrogate/"]);

        let r = report(&core, &root, json!({ "username": "carol", "machine_id": id })).await.unwrap();
        let profiles: Vec<&Value> = r["profiles"].as_array().unwrap().iter().collect();
        assert_eq!(
            profiles.iter().map(|p| p["name"].as_str().unwrap()).collect::<Vec<_>>(),
            ["user", "machine", "effective"]
        );
        let effective = names(&profiles[2]["policies"]);
        assert!(effective.contains(&"p-user".to_string()) && !effective.contains(&"p-machine".to_string()));
        assert!(names(&profiles[1]["policies"]).contains(&"p-machine".to_string()));
        assert_eq!(r["subject"]["machine"]["status"], "approved");

        let mkv = mount(&r, "", "mkv/");
        assert!(caps(mkv, "machine").contains(&"read".to_string()), "the machine alone reads mkv/");
        assert_eq!(caps(mkv, "user"), vec!["deny"]);
        assert_eq!(caps(mkv, "effective"), vec!["deny"], "the user lacks p-machine, so the combined login drops it");
        assert!(caps(mount(&r, "", "secret/"), "effective").contains(&"read".to_string()));

        // A machine that is not approved reaches nothing, alone or combined.
        let pending = register_machine(&core, &root, "b", None).await;
        let r = report(&core, &root, json!({ "username": "carol", "machine_id": pending })).await.unwrap();
        assert!(r["profiles"][1]["refused"].as_str().unwrap_or_default().contains("pending"));
        let secret = mount(&r, "", "secret/");
        assert_eq!(secret["results"]["effective"]["reachable"], false);
        assert_eq!(secret["results"]["user"]["reachable"], true);

        // An unknown machine is an explicit 404.
        let unknown = "0".repeat(64);
        let e = report(&core, &root, json!({ "username": "carol", "machine_id": unknown })).await;
        assert_eq!(status(&e).map(|s| s.0), Some(404), "{e:?}");
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn without_ferrogate_a_machine_is_refused_and_the_flag_is_off() {
        let (_bv, core, root) = vault("permission_report_no_ferrogate").await;
        user(&core, &root, "dave", "p-user").await;
        let opts = ok(&core, &root, Operation::Read, "sys/permission-report", None, Value::Null).await;
        assert_eq!(opts["machine_auth_available"], false);
        assert_eq!(names(&opts["user_mounts"]), vec!["userpass/"]);

        let e = report(&core, &root, json!({ "username": "dave", "machine_id": "a".repeat(64) })).await;
        let (code, msg) = status(&e).expect("an explicit status");
        assert_eq!(code, 400);
        assert!(msg.contains("not enabled"), "{msg}");
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn unknown_or_malformed_users_are_explicit_errors() {
        let (_bv, core, root) = vault("permission_report_unknown").await;
        let e = report(&core, &root, json!({ "username": "nobody" })).await;
        assert_eq!(status(&e).map(|s| s.0), Some(404), "{e:?}");
        let e = report(&core, &root, json!({ "username": "../user/x" })).await;
        assert_eq!(status(&e).map(|s| s.0), Some(400), "{e:?}");
        let e = report(&core, &root, json!({ "username": "x", "user_mount": "token" })).await;
        assert_eq!(status(&e).map(|s| s.0), Some(400), "{e:?}");
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn namespace_policies_apply_only_in_their_namespace() {
        let (_bv, core, root) = vault("permission_report_namespace").await;
        ok(&core, &root, Operation::Write, "sys/namespaces/tenant", None, json!({})).await;
        policy(&core, &root, Some("tenant"), "t-read", r#"path "tenant/secret/*" { capabilities = ["read", "list"] }"#)
            .await;
        user(&core, &root, "erin", "t-read").await;

        let r = report(&core, &root, json!({ "username": "erin", "login_namespace": "tenant" })).await.unwrap();
        assert_eq!(r["profiles"][0]["binding_namespace"], "tenant");
        let tenant = namespace(&r, "tenant");
        assert_eq!(tenant["profiles"]["user"]["operable"], true);
        assert!(names(&tenant["profiles"]["user"]["evaluated_policies"]).contains(&"t-read".to_string()));
        let tsecret = mount(&r, "tenant", "secret/");
        assert_eq!(tsecret["qualified_path"], "tenant/secret/");
        assert!(caps(tsecret, "user").contains(&"read".to_string()), "{tsecret}");

        // The session is bound to `tenant`: root's mounts are out of reach,
        // root's header-scoped mounts are not.
        let root_ns = namespace(&r, "");
        assert_eq!(root_ns["profiles"]["user"]["operable"], false);
        assert_eq!(root_ns["profiles"]["user"]["via"], "not_operable");
        assert_eq!(mount(&r, "", "secret/")["results"]["user"]["reachable"], false);
        assert_eq!(mount(&r, "", "sys/")["results"]["user"]["reachable"], true);

        // Logged in at root instead, `t-read` resolves nowhere.
        let r = report(&core, &root, json!({ "username": "erin", "login_namespace": "" })).await.unwrap();
        assert!(names(&namespace(&r, "")["profiles"]["user"]["missing_policies"]).contains(&"t-read".to_string()));
        assert_eq!(namespace(&r, "tenant")["profiles"]["user"]["operable"], false);
    }

    /// T574: the machine session lands where the machine's namespace
    /// assignment sends an unscoped login, the combined one in the user's
    /// namespace. T575: the combined one is widened only where the user's and
    /// the machine's assignments both allow, never by either alone.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn machine_namespace_assignment_binds_the_machine_and_the_combined_session() {
        let (_bv, core, root) = vault("permission_report_machine_ns").await;
        ok(&core, &root, Operation::Write, "sys/auth/ferrogate", None, json!({ "type": "ferrogate" })).await;
        ok(&core, &root, Operation::Write, "sys/namespaces/tenant", None, json!({})).await;
        policy(&core, &root, Some("tenant"), "t-read", r#"path "tenant/secret/*" { capabilities = ["read"] }"#).await;
        user(&core, &root, "gina", "t-read,p-user").await;
        let id = register_machine(&core, &root, "ns", Some("t-read,p-machine")).await;
        let assignment = format!("sys/identity/ns-assignment/ferrogate/{id}");
        let profile = |r: &Value, i: usize| r["profiles"][i].clone();

        // No assignment: the machine alone stays at root, as before; the
        // combined session follows the user into `tenant`, where `t-read` is.
        let body = json!({ "username": "gina", "login_namespace": "tenant", "machine_id": id });
        let r = report(&core, &root, body.clone()).await.unwrap();
        assert_eq!(profile(&r, 1)["binding_namespace"], "");
        assert_eq!(profile(&r, 2)["binding_namespace"], "tenant");
        let combined = names(&profile(&r, 2)["policies"]);
        assert!(combined.contains(&"t-read".to_string()), "{combined:?}");
        assert!(!combined.iter().any(|p| p == "p-user" || p == "p-machine"), "{combined:?}");
        let tenant = namespace(&r, "tenant");
        assert_eq!(tenant["profiles"]["effective"]["via"], "binding");
        assert!(caps(mount(&r, "tenant", "secret/"), "effective").contains(&"read".to_string()));
        assert_eq!(tenant["profiles"]["machine"]["operable"], false);

        // Assigned to `tenant` only: the unscoped machine login lands there.
        ok(&core, &root, Operation::Write, &assignment, None, json!({ "namespaces": ["tenant"] })).await;
        let r = report(&core, &root, body.clone()).await.unwrap();
        assert_eq!(profile(&r, 1)["binding_namespace"], "tenant");
        assert_eq!(namespace(&r, "tenant")["profiles"]["machine"]["via"], "binding");
        assert_eq!(namespace(&r, "")["profiles"]["machine"]["operable"], false);
        assert!(profile(&r, 2)["refused"].is_null(), "{r}");

        // A user session at root cannot be combined on a machine not assigned there.
        let at_root = json!({ "username": "gina", "login_namespace": "", "machine_id": id });
        let r = report(&core, &root, at_root.clone()).await.unwrap();
        let refused = profile(&r, 2)["refused"].as_str().unwrap_or_default().to_string();
        assert!(refused.contains("namespace_not_assigned"), "{refused}");
        assert_eq!(mount(&r, "", "secret/")["results"]["effective"]["reachable"], false);

        // Assigned to root and `tenant`: the machine stays at root and reaches
        // `tenant` through its assignment; the combined session at root does
        // not, because the user has no assignment record (missing ⇒ strict).
        ok(&core, &root, Operation::Write, &assignment, None, json!({ "namespaces": ["", "tenant"] })).await;
        let r = report(&core, &root, at_root.clone()).await.unwrap();
        assert_eq!(profile(&r, 1)["binding_namespace"], "");
        let tenant = namespace(&r, "tenant");
        assert_eq!(tenant["profiles"]["machine"]["via"], "assignment");
        assert_eq!(tenant["profiles"]["effective"]["operable"], false, "{tenant}");

        // The user assigned to root and `tenant` too: both principals allow
        // `tenant`, so the combined session reaches it through assignment, with
        // the intersection of their policies (`t-read`).
        let user_assignment = "sys/identity/ns-assignment/userpass/gina";
        ok(&core, &root, Operation::Write, user_assignment, None, json!({ "namespaces": ["", "tenant"] })).await;
        let r = report(&core, &root, at_root.clone()).await.unwrap();
        assert_eq!(profile(&r, 2)["binding_namespace"], "", "the combined session stays bound at root");
        let tenant = namespace(&r, "tenant");
        assert_eq!(tenant["profiles"]["user"]["via"], "assignment");
        assert_eq!(tenant["profiles"]["effective"]["via"], "assignment", "{tenant}");
        assert!(caps(mount(&r, "tenant", "secret/"), "effective").contains(&"read".to_string()));

        // Bound in `tenant` instead (root covers every namespace, so a root
        // binding cannot show a narrower machine): the user may also use the
        // sibling `other`, the machine only `tenant`. The user alone reaches
        // `other`; the combined session does not until the machine may too.
        ok(&core, &root, Operation::Write, "sys/namespaces/other", None, json!({})).await;
        ok(&core, &root, Operation::Write, user_assignment, None, json!({ "namespaces": ["tenant", "other"] })).await;
        ok(&core, &root, Operation::Write, &assignment, None, json!({ "namespaces": ["tenant"] })).await;
        let r = report(&core, &root, body.clone()).await.unwrap();
        assert_eq!(profile(&r, 2)["binding_namespace"], "tenant");
        let other = namespace(&r, "other");
        assert_eq!(other["profiles"]["user"]["via"], "assignment");
        assert_eq!(other["profiles"]["effective"]["operable"], false, "the machine is not allowed in `other`: {other}");
        ok(&core, &root, Operation::Write, &assignment, None, json!({ "namespaces": ["tenant", "other"] })).await;
        let r = report(&core, &root, body).await.unwrap();
        assert_eq!(namespace(&r, "other")["profiles"]["effective"]["via"], "assignment");
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn the_caller_needs_sudo_and_read_on_the_user() {
        let (_bv, core, root) = vault("permission_report_authz").await;
        user(&core, &root, "frank", "p-user").await;
        policy(
            &core,
            &root,
            None,
            "rep-nosudo",
            r#"path "sys/permission-report" { capabilities = ["read", "update"] }"#,
        )
        .await;
        policy(
            &core,
            &root,
            None,
            "rep-sudo",
            r#"path "sys/permission-report" { capabilities = ["read", "update", "sudo"] }"#,
        )
        .await;
        let no_sudo = mint(&core, &root, "rep-nosudo").await;
        let e = report(&core, &no_sudo, json!({ "username": "frank" })).await;
        assert!(e.is_err(), "without sudo the report is refused: {e:?}");

        let sudo = mint(&core, &root, "rep-sudo").await;
        let e = report(&core, &sudo, json!({ "username": "frank" })).await;
        let (code, msg) = status(&e).expect("an explicit status");
        assert_eq!(code, 403);
        assert!(msg.contains("auth/userpass/users/frank"), "{msg}");
    }

    /// AppRole mount plus a role carrying `policies`; `bypass` skips the
    /// FerroGate machine requirement, which these tests do not exercise.
    #[maybe_async::maybe_async]
    async fn approle_role(core: &Arc<Core>, root: &str, name: &str, policies: &str, bypass: bool) {
        let body = json!({ "policies": policies, "bypass_machine_binding": bypass });
        ok(core, root, Operation::Write, &format!("auth/approle/role/{name}"), None, body).await;
    }

    #[maybe_async::maybe_async]
    async fn approle_vault(name: &str) -> (bastion_vault::BastionVault, Arc<Core>, String) {
        let (bvault, core, root) = vault(name).await;
        ok(&core, &root, Operation::Write, "sys/auth/approle", None, json!({ "type": "approle" })).await;
        (bvault, core, root)
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn approle_report_lists_role_and_app_group_policies() {
        let (_bv, core, root) = approle_vault("permission_report_approle").await;
        approle_role(&core, &root, "payments", "p-user", true).await;
        let body = json!({ "members": "payments", "policies": "p-group" });
        ok(&core, &root, Operation::Write, "identity/group/app/apps", None, body).await;

        let opts = ok(&core, &root, Operation::Read, "sys/permission-report", None, Value::Null).await;
        assert_eq!(names(&opts["approle_mounts"]), vec!["approle/"]);

        let r = report(&core, &root, json!({ "subject_type": "approle", "role_name": "Payments" })).await.unwrap();
        let subject = &r["subject"]["approle"];
        assert_eq!(subject["role_name"], "payments");
        assert_eq!(subject["login_namespace"], "");
        assert_eq!(names(&subject["direct_policies"]), vec!["p-user"]);
        assert_eq!(names(&subject["group_policies"]), vec!["p-group"]);
        let issued = names(&subject["token_policies"]);
        for p in ["p-user", "p-group", "default"] {
            assert!(issued.contains(&p.to_string()), "{p} must be issued: {issued:?}");
        }
        let profile_names: Vec<&str> =
            r["profiles"].as_array().unwrap().iter().filter_map(|p| p["name"].as_str()).collect();
        assert_eq!(profile_names, ["approle"]);
        assert!(r["subject"]["user"].is_null(), "no user subject on an approle report");

        let c = caps(mount(&r, "", "secret/"), "approle");
        assert!(c.contains(&"read".to_string()) && c.contains(&"list".to_string()), "secret/: {c:?}");
        assert!(caps(mount(&r, "", "grp/"), "approle").contains(&"read".to_string()), "app-group policy reaches grp/");
        assert_eq!(caps(mount(&r, "", "mkv/"), "approle"), vec!["deny"]);
        assert_eq!(namespace(&r, "")["profiles"]["approle"]["via"], "binding");
        let warnings = names(&r["warnings"]).join("\n");
        assert!(!warnings.contains("binds no FerroGate machine"), "a bypassed role needs no machine: {warnings}");
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn an_approle_deny_wins_and_a_missing_machine_is_warned_about() {
        let (_bv, core, root) = approle_vault("permission_report_approle_deny").await;
        approle_role(&core, &root, "locked", "p-user,p-deny", true).await;
        let r = report(&core, &root, json!({ "subject_type": "approle", "role_name": "locked" })).await.unwrap();
        assert_eq!(caps(mount(&r, "", "secret/"), "approle"), vec!["deny"]);

        // Without the bypass the role needs a bound machine under the server's
        // default machine gate; it has none.
        approle_role(&core, &root, "nomachine", "p-user", false).await;
        let r = report(&core, &root, json!({ "subject_type": "approle", "role_name": "nomachine" })).await;
        let warnings = names(&r.unwrap()["warnings"]).join("\n");
        assert!(warnings.contains("binds no FerroGate machine"), "{warnings}");
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn approle_subjects_fail_explicitly() {
        let (_bv, core, root) = approle_vault("permission_report_approle_errors").await;
        let missing = report(&core, &root, json!({ "subject_type": "approle", "role_name": "ghost-role" })).await;
        assert_eq!(status(&missing).map(|s| s.0), Some(404), "{missing:?}");
        for bad in ["", "x", "../escape", "a b c", "-lead"] {
            let r = report(&core, &root, json!({ "subject_type": "approle", "role_name": bad })).await;
            assert_eq!(status(&r).map(|s| s.0), Some(400), "role {bad:?}: {r:?}");
        }
        let wrong_mount = report(
            &core,
            &root,
            json!({ "subject_type": "approle", "role_name": "payments", "approle_mount": "userpass/" }),
        )
        .await;
        assert_eq!(status(&wrong_mount).map(|s| s.0), Some(400), "{wrong_mount:?}");
        let unknown_type = report(&core, &root, json!({ "subject_type": "oidc", "role_name": "payments" })).await;
        assert_eq!(status(&unknown_type).map(|s| s.0), Some(400), "{unknown_type:?}");
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn the_caller_needs_read_on_the_role() {
        let (_bv, core, root) = approle_vault("permission_report_approle_authz").await;
        approle_role(&core, &root, "payments", "p-user", true).await;
        policy(
            &core,
            &root,
            None,
            "rep-sudo",
            r#"path "sys/permission-report" { capabilities = ["read", "update", "sudo"] }"#,
        )
        .await;
        let sudo = mint(&core, &root, "rep-sudo").await;
        let e = report(&core, &sudo, json!({ "subject_type": "approle", "role_name": "payments" })).await;
        let (code, msg) = status(&e).expect("an explicit status");
        assert_eq!(code, 403);
        assert!(msg.contains("auth/approle/role/payments"), "{msg}");
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn an_approle_on_a_machine_reports_machine_and_effective_sessions() {
        let (_bv, core, root) = approle_vault("permission_report_approle_machine").await;
        ok(&core, &root, Operation::Write, "sys/auth/ferrogate", None, json!({ "type": "ferrogate" })).await;
        approle_role(&core, &root, "payments", "p-user", false).await;
        let bound = register_machine(&core, &root, "bound", Some("p-machine")).await;
        let other = register_machine(&core, &root, "other", Some("p-machine")).await;
        let pending = register_machine(&core, &root, "pending", None).await;
        let path = "auth/approle/role/payments/machine";
        ok(&core, &root, Operation::Write, path, None, json!({ "machine_id": bound, "environments": "prod-*" })).await;
        ok(&core, &root, Operation::Write, path, None, json!({ "machine_id": pending })).await;

        let body = |id: &str| json!({ "subject_type": "approle", "role_name": "payments", "machine_id": id });
        let r = report(&core, &root, body(&bound)).await.unwrap();
        let profiles: Vec<&str> = r["profiles"].as_array().unwrap().iter().filter_map(|p| p["name"].as_str()).collect();
        assert_eq!(profiles, ["approle", "machine", "effective"]);
        assert_eq!(r["subject"]["machine"]["bound_to_role"], true);
        assert_eq!(names(&r["subject"]["machine"]["environments"]), vec!["prod-*"]);
        let profile = |n: &str| r["profiles"].as_array().unwrap().iter().find(|p| p["name"] == n).unwrap().clone();
        assert!(profile("effective")["refused"].is_null(), "{}", profile("effective"));
        // The machine does not narrow the role's policies; it is a separate session.
        assert!(names(&profile("effective")["policies"]).contains(&"p-user".to_string()));
        assert!(names(&profile("machine")["policies"]).contains(&"p-machine".to_string()));
        assert!(caps(mount(&r, "", "secret/"), "effective").contains(&"read".to_string()));
        assert!(caps(mount(&r, "", "mkv/"), "machine").contains(&"read".to_string()));
        assert_eq!(caps(mount(&r, "", "mkv/"), "effective"), vec!["deny"]);

        let r = report(&core, &root, body(&other)).await.unwrap();
        assert_eq!(r["subject"]["machine"]["bound_to_role"], false);
        let refused = r["profiles"].as_array().unwrap().iter().find(|p| p["name"] == "effective").unwrap()["refused"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(refused.contains("not bound to role"), "{refused}");
        assert!(!caps(mount(&r, "", "secret/"), "approle").is_empty(), "the role alone is still reported");
        assert_eq!(caps(mount(&r, "", "secret/"), "effective"), Vec::<String>::new());

        let r = report(&core, &root, body(&pending)).await.unwrap();
        let refused = r["profiles"].as_array().unwrap().iter().find(|p| p["name"] == "effective").unwrap()["refused"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(refused.contains("\"pending\""), "{refused}");
    }

    // ── SSO subject (T584) ────────────────────────────────────────────────

    const SSO_USER: &str = "felipe.quintella@fgv.br";

    /// OIDC mount with a `staff` role carrying `p-user`, and a directory
    /// record for [`SSO_USER`] (what a callback writes) assigned `p-group`.
    #[maybe_async::maybe_async]
    async fn sso_vault(name: &str, assigned: &[&str]) -> (bastion_vault::BastionVault, Arc<Core>, String) {
        use crate::modules::credential::login_audit_store::sso_users::{SsoLogin, SsoUserStore};
        let (bvault, core, root) = vault(name).await;
        ok(&core, &root, Operation::Write, "sys/auth/oidc", None, json!({ "type": "oidc" })).await;
        ok(&core, &root, Operation::Write, "auth/oidc/role/staff", None, json!({ "policies": "p-user" })).await;
        let store = SsoUserStore::from_core(core.as_ref()).unwrap();
        let login = SsoLogin::new("oidc/", "oidc", SSO_USER, "staff", "sub-1", Some(SSO_USER)).unwrap();
        store.record_login(&login).await.unwrap();
        if !assigned.is_empty() {
            let assigned: Vec<String> = assigned.iter().map(|p| p.to_string()).collect();
            store.set_policies("oidc/", SSO_USER, &assigned).await.unwrap();
        }
        (bvault, core, root)
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn an_sso_report_adds_the_assigned_policies_to_the_roles() {
        let (_bv, core, root) = sso_vault("permission_report_sso", &["p-group"]).await;

        let opts = send(&core, &root, Operation::Read, "sys/permission-report", None, json!({})).await.unwrap();
        let opts = opts.and_then(|r| r.data).map(Value::Object).unwrap();
        assert_eq!(opts["sso_mounts"][0]["path"], "oidc/");
        assert_eq!(opts["sso_mounts"][0]["type"], "oidc");

        let body = json!({ "subject_type": "sso", "sso_mount": "oidc/", "username": SSO_USER });
        let r = report(&core, &root, body).await.unwrap();
        let sso = &r["subject"]["sso"];
        assert_eq!(sso["auth_method"], "oidc");
        assert_eq!(sso["role_name"], "staff", "the role of the last login is the default");
        assert_eq!(names(&sso["role_policies"]), vec!["p-user"]);
        assert_eq!(names(&sso["assigned_policies"]), vec!["p-group"]);
        let token = names(&sso["token_policies"]);
        assert!(["p-user", "p-group", "default"].iter().all(|p| token.contains(&p.to_string())), "{token:?}");
        assert!(r["subject"]["user"].is_null(), "no userpass subject on an sso report");
        let profile_names: Vec<&str> =
            r["profiles"].as_array().unwrap().iter().filter_map(|p| p["name"].as_str()).collect();
        assert_eq!(profile_names, ["sso"]);

        assert!(caps(mount(&r, "", "secret/"), "sso").contains(&"read".to_string()), "role policy");
        assert!(caps(mount(&r, "", "grp/"), "sso").contains(&"read".to_string()), "assigned policy");
        assert_eq!(namespace(&r, "")["profiles"]["sso"]["via"], "binding");
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn an_sso_report_can_add_a_machine_and_the_combined_session() {
        let (_bv, core, root) = sso_vault("permission_report_sso_machine", &["p-group"]).await;
        ok(&core, &root, Operation::Write, "sys/auth/ferrogate", None, json!({ "type": "ferrogate" })).await;
        let id = register_machine(&core, &root, "a", Some("p-user,p-machine")).await;

        let body = json!({ "subject_type": "sso", "sso_mount": "oidc/", "username": SSO_USER, "machine_id": id });
        let r = report(&core, &root, body).await.unwrap();
        let profile_names: Vec<&str> =
            r["profiles"].as_array().unwrap().iter().filter_map(|p| p["name"].as_str()).collect();
        assert_eq!(profile_names, ["sso", "machine", "effective"]);
        assert_eq!(r["subject"]["machine"]["status"], "approved");
        let profile = |n: &str| r["profiles"].as_array().unwrap().iter().find(|p| p["name"] == n).unwrap();
        let effective = names(&profile("effective")["policies"]);
        assert!(effective.contains(&"p-user".to_string()), "{effective:?}");
        assert!(!effective.contains(&"p-machine".to_string()), "the token lacks p-machine: {effective:?}");
        assert!(
            !names(&r["warnings"]).iter().any(|w| w.contains("machine identity is not modelled")),
            "{}",
            r["warnings"]
        );
        let mkv = mount(&r, "", "mkv/");
        assert!(caps(mkv, "machine").contains(&"read".to_string()));
        assert_eq!(caps(mkv, "effective"), vec!["deny"]);

        // Without a machine the report is the SSO session alone.
        let alone = json!({ "subject_type": "sso", "sso_mount": "oidc/", "username": SSO_USER });
        let r = report(&core, &root, alone).await.unwrap();
        assert!(r["subject"]["machine"].is_null());
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn an_sso_assignment_is_not_reported_for_a_principal_without_a_record_or_through_groups() {
        let (_bv, core, root) = sso_vault("permission_report_sso_norecord", &[]).await;
        // An identity group naming the principal does not reach an SSO token.
        let grp = json!({ "members": SSO_USER, "policies": "p-group" });
        ok(&core, &root, Operation::Write, "identity/group/user/devs", None, grp).await;

        let body = json!({ "subject_type": "sso", "sso_mount": "oidc/", "username": SSO_USER });
        let r = report(&core, &root, body).await.unwrap();
        assert!(
            !caps(mount(&r, "", "grp/"), "sso").contains(&"read".to_string()),
            "groups are not expanded at an SSO login"
        );
        assert!(
            names(&r["warnings"]).iter().any(|w| w.contains("does not expand identity groups")),
            "{}",
            r["warnings"]
        );

        // Never logged in: no role on record, so one must be named; the report
        // then says no assignments could apply.
        let nobody = json!({ "subject_type": "sso", "sso_mount": "oidc/", "username": "new.person@fgv.br" });
        let e = report(&core, &root, nobody.clone()).await;
        assert_eq!(status(&e).expect("an explicit status").0, 400);
        let mut named = nobody;
        named["role_name"] = json!("staff");
        let r = report(&core, &root, named).await.unwrap();
        assert_eq!(r["subject"]["sso"]["has_directory_record"], false);
        assert!(caps(mount(&r, "", "secret/"), "sso").contains(&"read".to_string()));
        assert!(names(&r["warnings"]).iter().any(|w| w.contains("holds no record")), "{}", r["warnings"]);
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn sso_subjects_fail_explicitly() {
        let (_bv, core, root) = sso_vault("permission_report_sso_errors", &[]).await;
        let sso = |extra: Value| {
            let mut b = json!({ "subject_type": "sso", "sso_mount": "oidc/", "username": SSO_USER });
            b.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            b
        };
        let e = report(&core, &root, sso(json!({ "role_name": "ghost" }))).await;
        assert_eq!(status(&e).expect("an explicit status").0, 404, "{e:?}");
        for bad in ["a/b", " padded", ""] {
            let e = report(&core, &root, sso(json!({ "username": bad }))).await;
            assert_eq!(status(&e).expect("an explicit status").0, 400, "{bad:?}: {e:?}");
        }
        let e = report(&core, &root, sso(json!({ "sso_mount": "userpass/" }))).await;
        assert_eq!(status(&e).expect("an explicit status").0, 400, "{e:?}");
        let e = report(&core, &root, sso(json!({ "sso_mount": "nowhere/" }))).await;
        assert_eq!(status(&e).expect("an explicit status").0, 400, "{e:?}");
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn an_sso_report_needs_read_on_the_directory_record_and_the_role() {
        let (_bv, core, root) = sso_vault("permission_report_sso_authz", &[]).await;
        let acl = |extra: &str| {
            format!("path \"sys/permission-report\" {{ capabilities = [\"read\", \"update\", \"sudo\"] }}\n{extra}")
        };
        policy(&core, &root, None, "rep-sso-none", &acl("")).await;
        policy(&core, &root, None, "rep-sso-dir", &acl(r#"path "sys/sso/users/oidc/*" { capabilities = ["read"] }"#))
            .await;
        let body = json!({ "subject_type": "sso", "sso_mount": "oidc/", "username": SSO_USER });

        let none = mint(&core, &root, "rep-sso-none").await;
        let e = report(&core, &none, body.clone()).await;
        let (code, msg) = status(&e).expect("an explicit status");
        assert_eq!(code, 403);
        assert!(msg.contains("sys/sso/users/oidc/"), "{msg}");

        let dir = mint(&core, &root, "rep-sso-dir").await;
        let e = report(&core, &dir, body).await;
        let (code, msg) = status(&e).expect("an explicit status");
        assert_eq!(code, 403);
        assert!(msg.contains("auth/oidc/role/staff"), "{msg}");
    }
}

//! The `v2/mfa/*` logical paths an SSO backend mounts, and the login-audit
//! records their outcomes produce. Codes, assertions and the `mfa_token` are
//! never logged or audited.

use std::{collections::HashMap, sync::Arc};

use bv_auth_audit::sso_users::{record_sso_login, SsoUserStore};
use serde_json::{Map, Value};

use bv_context::Context;

use crate::{
    config::{MfaRpConfig, MFA_CONFIG_KEY},
    errors::RvError,
    flow::{self, Env, FlowResult, Step},
    kernel_api::VaultCtx,
    logical::{Backend, Field, FieldType, LogicalBackend, Operation, Path, PathOperation, Request, Response},
    new_fields, new_fields_internal, new_path, new_path_internal,
};

/// The second-factor paths a caller without a token must reach. Exact
/// matches; `v2/mfa/config` is deliberately absent (admin only).
pub const MFA_UNAUTH_PATHS: [&str; 5] = [
    "v2/mfa/totp",
    "v2/mfa/fido2/begin",
    "v2/mfa/fido2/complete",
    "v2/mfa/fido2/register/begin",
    "v2/mfa/fido2/register/complete",
];

/// Mount the `v2/mfa/*` paths on an SSO backend whose directory mount label
/// is `mount` (`oidc/`, `saml/`) and open the factor paths to unauthenticated
/// callers. A token they issue renews through the backend's own renew
/// handler, like one from its callback.
pub fn register(backend: &mut LogicalBackend, core: Arc<dyn VaultCtx>, mount: &str) {
    let this = Arc::new(SsoMfaHandlers { core, mount: mount.to_string() });
    backend.paths.push(Arc::new(totp_path(this.clone())));
    backend.paths.push(Arc::new(fido2_begin_path(this.clone())));
    backend.paths.push(Arc::new(fido2_complete_path(this.clone())));
    backend.paths.push(Arc::new(register_begin_path(this.clone())));
    backend.paths.push(Arc::new(register_complete_path(this.clone())));
    backend.paths.push(Arc::new(admin_register_begin_path(this.clone())));
    backend.paths.push(Arc::new(admin_register_complete_path(this.clone())));
    backend.paths.push(Arc::new(config_path(this)));
    let mut unauth: Vec<String> = backend.unauth_paths.as_ref().clone();
    unauth.extend(MFA_UNAUTH_PATHS.iter().map(|p| p.to_string()));
    backend.unauth_paths = Arc::new(unauth);
}

pub struct SsoMfaHandlers {
    core: Arc<dyn VaultCtx>,
    mount: String,
}

fn totp_path(this: Arc<SsoMfaHandlers>) -> Path {
    new_path!({
        pattern: r"v2/mfa/totp$",
        fields: {
            "mfa_token": { field_type: FieldType::SecretStr, required: true, description: "The callback's mfa_token." },
            "code": { field_type: FieldType::SecretStr, required: true, description: "Current TOTP code." }
        },
        operations: [{op: Operation::Write, handler: this.handle_totp}],
        help: "Finish a pending SSO login with a TOTP code; returns the vault token."
    })
}

fn fido2_begin_path(this: Arc<SsoMfaHandlers>) -> Path {
    new_path!({
        pattern: r"v2/mfa/fido2/begin$",
        fields: {
            "mfa_token": { field_type: FieldType::SecretStr, required: true, description: "The callback's mfa_token." }
        },
        operations: [{op: Operation::Write, handler: this.handle_fido2_begin}],
        help: "Get a FIDO2 assertion challenge for a pending SSO login."
    })
}

fn fido2_complete_path(this: Arc<SsoMfaHandlers>) -> Path {
    new_path!({
        pattern: r"v2/mfa/fido2/complete$",
        fields: {
            "mfa_token": { field_type: FieldType::SecretStr, required: true, description: "The callback's mfa_token." },
            "credential": { field_type: FieldType::Str, required: true, description: "JSON-encoded PublicKeyCredentialAssertion." }
        },
        operations: [{op: Operation::Write, handler: this.handle_fido2_complete}],
        help: "Finish a pending SSO login with a FIDO2 assertion; returns the vault token."
    })
}

fn register_begin_path(this: Arc<SsoMfaHandlers>) -> Path {
    new_path!({
        pattern: r"v2/mfa/fido2/register/begin$",
        fields: {
            "mfa_token": { field_type: FieldType::SecretStr, required: true, description: "The callback's mfa_token." }
        },
        operations: [{op: Operation::Write, handler: this.handle_register_begin}],
        help: "Get a FIDO2 registration challenge; only when the callback said needs_enrollment."
    })
}

fn register_complete_path(this: Arc<SsoMfaHandlers>) -> Path {
    new_path!({
        pattern: r"v2/mfa/fido2/register/complete$",
        fields: {
            "mfa_token": { field_type: FieldType::SecretStr, required: true, description: "The callback's mfa_token." },
            "credential": { field_type: FieldType::Str, required: true, description: "JSON-encoded PublicKeyCredentialAttestation." },
            "label": { field_type: FieldType::Str, required: false, description: "Name for the key, shown to admins." }
        },
        operations: [{op: Operation::Write, handler: this.handle_register_complete}],
        help: "Enroll the first security key of a pending SSO login; it must then sign through v2/mfa/fido2/*."
    })
}

fn admin_register_begin_path(this: Arc<SsoMfaHandlers>) -> Path {
    new_path!({
        pattern: r"v2/mfa/admin/register/begin$",
        fields: {
            "username": { field_type: FieldType::Str, required: true, description: "The SSO user to register a security key for." }
        },
        operations: [{op: Operation::Write, handler: this.handle_admin_register_begin}],
        help: "Administrator: get a FIDO2 registration challenge for an existing SSO user. ACL-gated, not an unauthenticated path."
    })
}

fn admin_register_complete_path(this: Arc<SsoMfaHandlers>) -> Path {
    new_path!({
        pattern: r"v2/mfa/admin/register/complete$",
        fields: {
            "username": { field_type: FieldType::Str, required: true, description: "The SSO user to register a security key for." },
            "credential": { field_type: FieldType::Str, required: true, description: "JSON-encoded PublicKeyCredentialAttestation." },
            "label": { field_type: FieldType::Str, required: false, description: "Name for the key, shown to admins." }
        },
        operations: [{op: Operation::Write, handler: this.handle_admin_register_complete}],
        help: "Administrator: finish registering a security key for an existing SSO user."
    })
}

fn config_path(this: Arc<SsoMfaHandlers>) -> Path {
    let (read, write, delete) = (this.clone(), this.clone(), this);
    new_path!({
        pattern: r"v2/mfa/config$",
        fields: {
            "rp_id": { field_type: FieldType::Str, required: false, description: "Relying party id, e.g. vault.example.com." },
            "rp_origin": { field_type: FieldType::Str, required: false, description: "Origin the client signs for, e.g. https://vault.example.com." },
            "rp_name": { field_type: FieldType::Str, required: false, description: "Display name; default BastionVault." }
        },
        operations: [
            {op: Operation::Read, handler: read.handle_config_read},
            {op: Operation::Write, handler: write.handle_config_write},
            {op: Operation::Delete, handler: delete.handle_config_delete}
        ],
        help: "The FIDO2 relying party this mount's SSO second factor uses."
    })
}

fn field(req: &Request, key: &str) -> String {
    req.get_data(key).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

fn mount_storage(req: &Request) -> Result<Arc<dyn crate::storage::Storage>, RvError> {
    req.storage.clone().ok_or(RvError::ErrRequestNotReady)
}

#[maybe_async::maybe_async]
impl SsoMfaHandlers {
    /// Turn a step's outcome into the reply, auditing a verification
    /// attempt (`audited`) and every completed login.
    async fn finish(
        &self,
        req: &Request,
        method: &str,
        audited: bool,
        result: FlowResult,
    ) -> Result<Option<Response>, RvError> {
        let remote_addr = req.connection.as_ref().map(|c| c.peer_addr.clone()).unwrap_or_default();
        match result {
            Ok(Step::Completed(done)) => {
                let mut details = format!("method={method} stage=mfa");
                if done.enrolled {
                    details.push_str(" fido2_enrolled=true");
                }
                if !done.auth.policies.is_empty() {
                    details.push_str(&format!(" policies={}", done.auth.policies.join(",")));
                }
                bv_auth_audit::record_login(&self.core, &self.mount, &done.username, true, &remote_addr, &details)
                    .await;
                if let Some(login) = &done.login {
                    record_sso_login(self.core.as_ref(), login).await;
                }
                Ok(Some(Response { auth: Some(done.auth), ..Default::default() }))
            }
            Ok(Step::Data(data)) => Ok(Some(Response::data_response(Some(data)))),
            Err(failure) => {
                // An unknown session is noise any caller can make; the login
                // audit records attempts against a real pending login.
                if audited && failure.username != "(unknown)" {
                    let details = format!("method={method} stage=mfa {}", failure.error);
                    bv_auth_audit::record_login(
                        &self.core,
                        &self.mount,
                        &failure.username,
                        false,
                        &remote_addr,
                        &details,
                    )
                    .await;
                }
                Err(failure.error)
            }
        }
    }

    async fn users(&self) -> Result<SsoUserStore, RvError> {
        SsoUserStore::from_core(self.core.as_ref())
    }

    pub async fn handle_totp(&self, _backend: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let storage = mount_storage(req)?;
        let users = self.users().await?;
        let env = Env { storage: storage.as_ref(), users: &users, totp: self.core.totp_mfa(), now: flow::unix_now() };
        let result = flow::verify_totp(&env, &field(req, "mfa_token"), &field(req, "code")).await;
        self.finish(req, "totp", true, result).await
    }

    pub async fn handle_fido2_begin(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let storage = mount_storage(req)?;
        let users = self.users().await?;
        let env = Env { storage: storage.as_ref(), users: &users, totp: None, now: flow::unix_now() };
        let result = flow::fido2_begin(&env, &field(req, "mfa_token")).await;
        self.finish(req, "fido2", false, result).await
    }

    pub async fn handle_fido2_complete(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let storage = mount_storage(req)?;
        let users = self.users().await?;
        let env = Env { storage: storage.as_ref(), users: &users, totp: None, now: flow::unix_now() };
        let result = flow::fido2_complete(&env, &field(req, "mfa_token"), &field(req, "credential")).await;
        self.finish(req, "fido2", true, result).await
    }

    pub async fn handle_register_begin(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let storage = mount_storage(req)?;
        let users = self.users().await?;
        let env = Env { storage: storage.as_ref(), users: &users, totp: None, now: flow::unix_now() };
        let result = flow::register_begin(&env, &field(req, "mfa_token")).await;
        self.finish(req, "fido2-enroll", false, result).await
    }

    pub async fn handle_register_complete(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let storage = mount_storage(req)?;
        let users = self.users().await?;
        let env = Env { storage: storage.as_ref(), users: &users, totp: None, now: flow::unix_now() };
        let result =
            flow::register_complete(&env, &field(req, "mfa_token"), &field(req, "credential"), &field(req, "label"))
                .await;
        self.finish(req, "fido2-enroll", true, result).await
    }

    pub async fn handle_admin_register_begin(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let storage = mount_storage(req)?;
        let users = self.users().await?;
        let env = Env { storage: storage.as_ref(), users: &users, totp: None, now: flow::unix_now() };
        let result = flow::admin_register_begin(&env, &self.mount, &field(req, "username")).await;
        self.finish(req, "fido2-admin-enroll", false, result).await
    }

    pub async fn handle_admin_register_complete(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let storage = mount_storage(req)?;
        let users = self.users().await?;
        let env = Env { storage: storage.as_ref(), users: &users, totp: None, now: flow::unix_now() };
        let result = flow::admin_register_complete(
            &env,
            &self.mount,
            &field(req, "username"),
            &field(req, "credential"),
            &field(req, "label"),
        )
        .await;
        self.finish(req, "fido2-admin-enroll", false, result).await
    }

    pub async fn handle_config_read(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let storage = mount_storage(req)?;
        let Some(cfg) = MfaRpConfig::load(storage.as_ref()).await? else {
            return Ok(None);
        };
        let mut data = Map::new();
        data.insert("rp_id".into(), Value::String(cfg.rp_id));
        data.insert("rp_origin".into(), Value::String(cfg.rp_origin));
        data.insert("rp_name".into(), Value::String(cfg.rp_name));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_config_write(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let storage = mount_storage(req)?;
        let cfg = MfaRpConfig::new(&field(req, "rp_id"), &field(req, "rp_origin"), &field(req, "rp_name"))?;
        cfg.save(storage.as_ref()).await?;
        Ok(None)
    }

    pub async fn handle_config_delete(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        mount_storage(req)?.delete(MFA_CONFIG_KEY).await?;
        Ok(None)
    }
}

//! `sys/sharing-rules[/<name>]` (T591, `features/sharing-rules.md`): the admin
//! API of the sharing rules. Sudo-gated by the sys backend's `root_paths`, so a
//! target's owner cannot edit them; the namespace header selects the
//! namespace, as for policies. HTTP: `/v2/sys` only.

use std::sync::Arc;

use serde_json::{json, Map, Value};

use super::SystemBackend;
use crate::{
    bv_error_response_status,
    errors::RvError,
    logical::{Backend, Request, Response},
    modules::{
        identity::{
            caller_audit_actor,
            share_store::{SHARE_OP_RULE_DELETE, SHARE_OP_RULE_WRITE},
            IdentityModule,
        },
        namespace::policy_scope::writer_namespace_path,
        policy::{
            sharing_rules::{self, rule_label, ShareEffect, SharingRuleStore},
            PolicyModule,
        },
    },
};

#[maybe_async::maybe_async]
impl SystemBackend {
    fn sharing_rule_store(&self) -> Result<SharingRuleStore, RvError> {
        let policy = self.get_module::<PolicyModule>("policy")?;
        let store: Arc<crate::modules::policy::PolicyStore> = policy.policy_store.load_full();
        store.sharing_rule_store()
    }

    /// One share-history row for a rule change, beside the request's own
    /// audit entry. A history failure is logged, never fails the change.
    async fn record_rule_change(&self, req: &Request, op: &str, ns: &str, name: &str) {
        let store = self.get_module::<IdentityModule>("identity").ok().and_then(|m| m.share_store());
        match store {
            Some(store) => store.record(op, "sharing-rule", &rule_label(ns, name), &caller_audit_actor(req)).await,
            None => log::warn!("share history: the {op} of sharing rule {} was not recorded", rule_label(ns, name)),
        }
    }

    /// `LIST`/`GET sys/sharing-rules`: this namespace's rules (`keys`,
    /// `rules`) and its ancestors' (`inherited`, which also bind here).
    pub async fn handle_sharing_rules_list(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let ns = writer_namespace_path(req.headers.as_ref());
        let store = self.sharing_rule_store()?;
        let own = store.list(&ns).await?;
        let mut inherited = Vec::new();
        for parent in sharing_rules::namespace_chain(&ns).into_iter().filter(|n| *n != ns) {
            inherited.extend(store.list(&parent).await?);
        }
        let data = json!({
            "namespace": ns,
            "keys": own.iter().map(|r| r.name.clone()).collect::<Vec<_>>(),
            "rules": own.iter().map(|r| r.to_json()).collect::<Vec<_>>(),
            "inherited": inherited.iter().map(|r| r.to_json()).collect::<Vec<_>>(),
        });
        Ok(Some(Response::data_response(data.as_object().cloned())))
    }

    /// `GET sys/sharing-rules/<name>`.
    pub async fn handle_sharing_rule_read(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let ns = writer_namespace_path(req.headers.as_ref());
        let name = sharing_rules::validate_name(&req.get_data_as_str("name")?)?;
        match self.sharing_rule_store()?.get(&ns, &name).await? {
            Some(rule) => Ok(Some(Response::data_response(rule.to_json().as_object().cloned()))),
            None => Err(bv_error_response_status!(404, format!("no sharing rule named {name}"))),
        }
    }

    /// `POST|PUT sys/sharing-rules/<name>`: create or replace. Body: `rule`
    /// (an HCL or JSON document) or the rule's fields.
    pub async fn handle_sharing_rule_write(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let ns = writer_namespace_path(req.headers.as_ref());
        let url_name = req.get_data_as_str("name")?;
        // The raw body, so an unknown or misspelt field is refused by the
        // parser instead of being dropped by the field table.
        let mut fields: Map<String, Value> = req.body.clone().unwrap_or_default();
        fields.remove("name");
        let mut rule = sharing_rules::parse_rule(&url_name, &ns, &fields)?;
        rule.updated_at = chrono::Utc::now().to_rfc3339();
        rule.updated_by = caller_audit_actor(req);
        let store = self.sharing_rule_store()?;
        store.put(&rule).await?;
        self.record_rule_change(req, SHARE_OP_RULE_WRITE, &ns, &rule.name).await;

        let mut resp = Response::data_response(rule.to_json().as_object().cloned());
        if rule.share == ShareEffect::Allow {
            resp.warnings.push(
                "an `allow` rule is neutral: it documents intent and never overrides a `deny` or a `restrict` rule"
                    .to_string(),
            );
        }
        resp.warnings.push(
            "sharing rules bind every caller, root and owners included; existing shares are kept and the \
             Permission Validator lists those this rule would refuse now"
                .to_string(),
        );
        Ok(Some(resp))
    }

    /// `DELETE sys/sharing-rules/<name>`: the break-glass path; audited.
    pub async fn handle_sharing_rule_delete(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let ns = writer_namespace_path(req.headers.as_ref());
        let name = sharing_rules::validate_name(&req.get_data_as_str("name")?)?;
        if !self.sharing_rule_store()?.delete(&ns, &name).await? {
            return Err(bv_error_response_status!(404, format!("no sharing rule named {name}")));
        }
        self.record_rule_change(req, SHARE_OP_RULE_DELETE, &ns, &name).await;
        Ok(None)
    }
}

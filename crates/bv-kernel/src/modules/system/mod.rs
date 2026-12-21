//! The system module is mainly used to configure BastionVault itself. For instance, the 'mount/'
//! path is provided here to support mounting new modules in BastionVault via RESTful HTTP request.

pub mod access_audit_reconciler;
pub mod access_audit_store;
pub mod audit_retention;
pub mod dashboard_stats;
pub mod denial_audit_store;
pub mod housekeeping;
mod leases;
pub mod mcp;
pub mod permission_report;
pub mod self_profile;
mod sharing_rules;
mod sso_users;
mod transfer;

use std::{
    any::Any,
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Weak,
    },
};

use serde_json::{json, Map, Value};

use crate::kernel_api::VaultCtx;
use crate::{
    bv_error_response_status, bv_error_string,
    context::Context,
    core::Core,
    errors::RvError,
    logical::{
        field::FieldTrait, optional_param, page_response, paginate, Backend, Field, FieldType, LogicalBackend,
        Operation, PageLimits, Path, PathOperation, Request, Response,
    },
    modules::{
        auth::{AuthModule, AUTH_TABLE_TYPE},
        identity::IdentityModule,
        namespace::{
            router::namespace_header_from_map, NamespaceModule, NamespaceQuotas, NamespaceStore, NAMESPACE_MODULE_NAME,
        },
        policy::{acl::ACL, PolicyModule},
        resource_group::ResourceGroupModule,
        Module,
    },
    mount::{MountEntry, MOUNT_TABLE_TYPE},
    new_fields, new_fields_internal, new_logical_backend, new_logical_backend_internal, new_path, new_path_internal,
    storage::StorageEntry,
};

/// Per-event row in the aggregated audit trail. One instance per
/// history entry we pull from a subsystem's change log; we build a
/// Vec of these across policies, identity groups, and asset groups,
/// then serialize newest-first in `handle_audit_events`.
struct AuditEventBuilder {
    ts: String,
    user: String,
    /// SPIFFE id of the machine that attested the session, for the rows
    /// that have one (FerroGate machine+user sessions). Empty elsewhere,
    /// and omitted from the serialized event when empty so the GUI can
    /// treat "absent" as "not a machine session". Kept full-length here;
    /// the GUI abbreviates it for display.
    machine: String,
    op: String,
    category: String,
    target: String,
    changed_fields: Vec<String>,
    summary: String,
}

impl AuditEventBuilder {
    fn into_value(self) -> Value {
        let mut m = Map::new();
        m.insert("ts".into(), Value::String(self.ts));
        m.insert("user".into(), Value::String(self.user));
        if !self.machine.is_empty() {
            m.insert("machine".into(), Value::String(self.machine));
        }
        m.insert("op".into(), Value::String(self.op));
        m.insert("category".into(), Value::String(self.category));
        m.insert("target".into(), Value::String(self.target));
        m.insert("changed_fields".into(), Value::Array(self.changed_fields.into_iter().map(Value::String).collect()));
        m.insert("summary".into(), Value::String(self.summary));
        Value::Object(m)
    }
}

/// One audit source's events, or why the source could not be read.
type AuditSourceResult = Result<Vec<AuditEventBuilder>, String>;

/// Every audit source's events since an instant, in the fixed source order of
/// `SystemBackend::AUDIT_SOURCE_NAMES`, plus the sources whose read failed
/// (their group is empty).
struct AuditEventGroups {
    groups: [Vec<AuditEventBuilder>; 11],
    failed: Vec<&'static str>,
}

static SYSTEM_BACKEND_HELP: &str = r#"
The system backend is built-in to BastionVault and cannot be remounted or
unmounted. It contains the paths that are used to configure BastionVault itself
as well as perform core operations.
"#;

pub struct SystemModule {
    pub name: String,
    pub backend: Arc<SystemBackend>,
    /// `start_background` runs on every unseal; the housekeeping task
    /// survives a seal (it skips while sealed), so it is started once per
    /// module instance.
    housekeeping_started: AtomicBool,
}

pub struct SystemBackend {
    pub core: Arc<Core>,
    pub self_ptr: Weak<SystemBackend>,
}

#[maybe_async::maybe_async]
impl SystemBackend {
    pub fn new(core: Arc<Core>) -> Arc<Self> {
        let system_backend = SystemBackend { core, self_ptr: Weak::default() };

        system_backend.wrap()
    }

    pub fn wrap(self) -> Arc<Self> {
        let mut wrap_self = Arc::new(self);
        let weak_self = Arc::downgrade(&wrap_self);
        unsafe {
            let ptr_self = Arc::into_raw(wrap_self) as *mut Self;
            (*ptr_self).self_ptr = weak_self;
            wrap_self = Arc::from_raw(ptr_self);
        }

        wrap_self
    }

    pub fn new_backend(&self) -> LogicalBackend {
        let sys_backend_mount_table = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_mount_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_mount_delete = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_remount = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_renew = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_revoke = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_revoke_prefix = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_revoke_failed_list = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_revoke_failed_clear = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_auth_table = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_auth_enable = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_auth_disable = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_policy_list1 = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_policy_list2 = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_policy_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_policy_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_policy_delete = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_policies_list1 = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_policies_list2 = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_policies_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_policies_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_policies_delete = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_policies_history = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_kv_owner_transfer = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_kv_owner_claim = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_resource_owner_transfer = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_asset_group_owner_transfer = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_file_owner_transfer = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_audit_table = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_audit_events = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_audit_retention_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_audit_retention_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_audit_enable = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_audit_disable = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_raw_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_raw_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_raw_delete = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_internal_ui_mounts_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_internal_ui_mount_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_cache_flush = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_capabilities_self = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_permission_report_options = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_permission_report = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_sharing_rules_list = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_sharing_rules_read_all = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_sharing_rule_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_sharing_rule_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_sharing_rule_delete = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_namespace_transfer = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_policy_test = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_policy_tests_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_policy_tests_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_dashboard_summary = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_hsm_status = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_hsm_members = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_hsm_member_add = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_hsm_member_retire = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_hsm_member_reenter = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_hsm_nodes = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_hsm_node_enroll = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_hsm_node_revoke = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_hsm_repair_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_hsm_repair_run = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_hsm_rotate_epoch = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_policy_schema = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_owner_backfill = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_sso_settings_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_sso_settings_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_sso_providers = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_sso_users_list = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_sso_users_read_all = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_sso_user_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_sso_user_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_sso_user_delete = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_namespace_list = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_namespaces_self = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_namespace_list_info = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_cache_version = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_namespace_self_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_namespace_self_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_namespace_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_namespace_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_namespace_delete = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_nslink_list = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_nslink_create = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_nslink_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_nslink_delete = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_nsassign_list = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_nsassign_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_nsassign_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_nsassign_delete = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_defacct_list = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_defacct_self = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_defacct_self_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_profile_self = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_profile_password = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_profile_contact = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_defacct_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_defacct_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_defacct_delete = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_skkey_list = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_skkey_self = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_skkey_self_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_skkey_self_delete = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_skkey_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_skkey_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_skkey_delete = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_dos_config_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_dos_config_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_dos_stats = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_dos_ban = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_dos_unban = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_mcp_config_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_mcp_config_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_mcp_apps_list = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_mcp_app_read = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_mcp_app_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_mcp_app_delete = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_mcp_app_waiver_write = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_mcp_app_waiver_delete = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_mcp_tokens_list = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_mcp_token_delete = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_mcp_token_exchange = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_mcp_pairing_delete = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_mcp_transcripts_list = self.self_ptr.upgrade().unwrap().clone();
        let sys_backend_mcp_transcript_read = self.self_ptr.upgrade().unwrap().clone();

        let backend = new_logical_backend!({
            paths: [
                {
                    pattern: "mounts$",
                    operations: [
                        {op: Operation::Read, handler: sys_backend_mount_table.handle_mount_table}
                    ]
                },
                {
                    pattern: "mounts/(?P<path>.+)",
                    fields: {
                        "path": {
                            field_type: FieldType::Str,
                            description: r#"The path to mount to. Example: "aws/east""#
                        },
                        "type": {
                            field_type: FieldType::Str,
                            description: r#"The type of the backend. Example: "kv""#
                        },
                        "description": {
                            field_type: FieldType::Str,
                            default: "",
                            description: r#"User-friendly description for this mount."#
                        },
                        "options": {
                            field_type: FieldType::Map,
                            required: false,
                            description: r#"The options to pass into the backend. Should be a json object with string keys and values."#
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_mount_write.handle_mount},
                        {op: Operation::Delete, handler: sys_backend_mount_delete.handle_unmount}
                    ]
                },
                {
                    pattern: "remount",
                    fields: {
                        "from": {
                            field_type: FieldType::Str
                        },
                        "to": {
                            field_type: FieldType::Str
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_remount.handle_remount}
                    ]
                },
                {
                    pattern: "renew/(?P<lease_id>.+)",
                    fields: {
                        "lease_id": {
                            field_type: FieldType::Str,
                            description: "The lease identifier to renew. This is included with a lease."
                        },
                        "increment": {
                            field_type: FieldType::Int,
                            description: "The desired increment in seconds to the lease"
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_renew.handle_renew}
                    ]
                },
                {
                    pattern: "revoke/(?P<lease_id>.+)",
                    fields: {
                        "lease_id": {
                            field_type: FieldType::Str,
                            description: "The lease identifier to revoke. This is included with a lease."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_revoke.handle_revoke}
                    ]
                },
                {
                    pattern: "revoke-prefix/(?P<prefix>.+)",
                    fields: {
                        "prefix": {
                            field_type: FieldType::Str,
                            description: r#"The path to revoke keys under. Example: "prod/aws/ops""#
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_revoke_prefix.handle_revoke_prefix}
                    ]
                },
                {
                    // Leases whose secret backend failed to revoke them (T62,
                    // features/dynamic-secrets.md). Sudo-gated via
                    // `root_paths`. HTTP shim under /v2/sys only.
                    pattern: "leases/revoke-failed/?$",
                    operations: [
                        {op: Operation::List, handler: sys_backend_revoke_failed_list.handle_revoke_failed_list}
                    ],
                    help: "List leases whose secret backend failed to revoke them."
                },
                {
                    pattern: "leases/revoke-failed/(?P<lease_id>.+)",
                    fields: {
                        "lease_id": {
                            field_type: FieldType::Str,
                            description: "The revoke_failed lease to drop without revoking it in its backend."
                        }
                    },
                    operations: [
                        {op: Operation::Delete, handler: sys_backend_revoke_failed_clear.handle_revoke_failed_clear}
                    ],
                    help: "Force-clear a revoke_failed lease after cleaning its target up by hand."
                },
                {
                    pattern: "auth$",
                    operations: [
                        {op: Operation::Read, handler: sys_backend_auth_table.handle_auth_table}
                    ]
                },
                {
                    pattern: "auth/(?P<path>.+)",
                    fields: {
                        "path": {
                            field_type: FieldType::Str,
                            description: r#"The path to mount to. Cannot be delimited. Example: "user""#
                        },
                        "type": {
                            field_type: FieldType::Str,
                            description: r#"The type of the backend. Example: "userpass""#
                        },
                        "description": {
                            field_type: FieldType::Str,
                            default: "",
                            description: r#"User-friendly description for this crential backend."#
                        },
                        "options": {
                            field_type: FieldType::Map,
                            required: false,
                            description: r#"The options to pass into the backend. Should be a json object with string keys and values."#
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_auth_enable.handle_auth_enable},
                        {op: Operation::Delete, handler: sys_backend_auth_disable.handle_auth_disable}
                    ]
                },
                {
                    pattern: "policy/?$",
                    operations: [
                        {op: Operation::Read, handler: sys_backend_policy_list1.handle_policy_list},
                        {op: Operation::List, handler: sys_backend_policy_list2.handle_policy_list}
                    ]
                },
                {
                    pattern: "policy/(?P<name>.+)",
                    fields: {
                        "name": {
                            field_type: FieldType::Str,
                            description: r#"The name of the policy. Example: "ops""#
                        },
                        "policy": {
                            field_type: FieldType::Str,
                            description: r#"The rules of the policy. Either given in HCL or JSON format."#
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: sys_backend_policy_read.handle_policy_read},
                        {op: Operation::Write, handler: sys_backend_policy_write.handle_policy_write},
                        {op: Operation::Delete, handler: sys_backend_policy_delete.handle_policy_delete}
                    ]
                },
                {
                    pattern: "policies/acl/?$",
                    operations: [
                        {op: Operation::Read, handler: sys_backend_policies_list1.handle_policy_list},
                        {op: Operation::List, handler: sys_backend_policies_list2.handle_policy_list}
                    ]
                },
                {
                    pattern: r"policies/acl/(?P<name>[^/]+)/history/?$",
                    fields: {
                        "name": {
                            field_type: FieldType::Str,
                            description: r#"The name of the policy."#
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: sys_backend_policies_history.handle_policy_history}
                    ]
                },
                {
                    // Stateless dry-run for the graphical policy
                    // builder/validator: parse a *draft* HCL policy and
                    // evaluate `(path, capability)` cases against it
                    // without ever persisting. Shares the
                    // `sys/policies/acl/*` ACL prefix so a policy author
                    // is already authorized. MUST be ordered before the
                    // `policies/acl/(?P<name>.+)` catch-all below; as a
                    // result `test` is a reserved policy name (writing a
                    // policy literally named "test" is not possible — see
                    // features/policy-builder-validator.md).
                    pattern: r"policies/acl/test$",
                    fields: {
                        "policy": {
                            field_type: FieldType::Str,
                            description: r#"The draft policy to evaluate, in HCL (or base64-encoded HCL)."#
                        },
                        "name": {
                            field_type: FieldType::Str,
                            description: r#"The name the draft would be saved under. Used to attribute the draft's own rules in `granting_policies`, and to skip an attached policy that *is* the draft."#
                        },
                        "cases": {
                            field_type: FieldType::Array,
                            description: r#"Array of { path, capability, env?, policies? } cases to evaluate against the draft. `policies` names the policies a real token carries alongside it: absent means ["default"], an empty array means the draft alone."#
                        },
                        "binding_namespace": {
                            field_type: FieldType::Str,
                            description: r#"The namespace the modelled token is bound to: the namespace under test (the default) or an ancestor of it, e.g. "" for a root sign-in working in the namespace. Names that do not resolve there are looked up in the namespace under test and confined to it, as the request pipeline does (T471)."#
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_policy_test.handle_policy_test}
                    ]
                },
                {
                    // Savable effectivity test cases attached to a policy
                    // (the builder's regression gate). Stored alongside,
                    // not inside, the policy HCL — see
                    // features/policy-builder-validator.md. v2-only HTTP
                    // shim registered under /v2/sys.
                    pattern: r"policy-tests/(?P<name>.+)",
                    fields: {
                        "name": {
                            field_type: FieldType::Str,
                            description: r#"The name of the policy the test cases belong to."#
                        },
                        "cases": {
                            field_type: FieldType::Array,
                            description: r#"Array of { path, capability, expect, note? } test cases."#
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: sys_backend_policy_tests_read.handle_policy_tests_read},
                        {op: Operation::Write, handler: sys_backend_policy_tests_write.handle_policy_tests_write}
                    ]
                },
                {
                    // Admin-only: transfer ownership of a KV secret to a
                    // different entity. Gated by the usual ACL on
                    // `sys/kv-owner/transfer`. Body:
                    //   { path, new_owner_entity_id }
                    pattern: r"kv-owner/transfer$",
                    fields: {
                        "path": {
                            field_type: FieldType::Str,
                            description: "Full logical path of the KV secret (e.g., secret/foo/bar or secret/data/foo/bar)."
                        },
                        "new_owner_entity_id": {
                            field_type: FieldType::Str,
                            description: "The entity_id that will become the new owner."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_kv_owner_transfer.handle_kv_owner_transfer}
                    ]
                },
                {
                    // Claim ownership of a currently *unowned* KV
                    // secret. Gated by the ACL on
                    // `sys/kv-owner/claim` — typical policy grants this
                    // to any authenticated entity, but the handler
                    // refuses to overwrite an existing owner so it
                    // cannot be used to steal a path. The caller's
                    // entity_id (or display_name fallback) is stamped
                    // as the owner.
                    pattern: r"kv-owner/claim$",
                    fields: {
                        "path": {
                            field_type: FieldType::Str,
                            description: "Full logical path of the KV secret (e.g., secret/foo/bar or secret/data/foo/bar)."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_kv_owner_claim.handle_kv_owner_claim}
                    ]
                },
                {
                    // Admin-only: transfer ownership of a resource.
                    // Body: { resource, new_owner_entity_id }
                    pattern: r"resource-owner/transfer$",
                    fields: {
                        "resource": {
                            field_type: FieldType::Str,
                            description: "Resource name."
                        },
                        "new_owner_entity_id": {
                            field_type: FieldType::Str,
                            description: "The entity_id that will become the new owner."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_resource_owner_transfer.handle_resource_owner_transfer}
                    ]
                },
                {
                    // Admin-only: transfer ownership of an asset group.
                    // Body: { name, new_owner_entity_id }
                    pattern: r"asset-group-owner/transfer$",
                    fields: {
                        "name": {
                            field_type: FieldType::Str,
                            description: "Asset group name."
                        },
                        "new_owner_entity_id": {
                            field_type: FieldType::Str,
                            description: "The entity_id that will become the new owner."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_asset_group_owner_transfer.handle_asset_group_owner_transfer}
                    ]
                },
                {
                    // Admin-only: transfer ownership of a file resource.
                    // Body: { id, new_owner_entity_id }
                    pattern: r"file-owner/transfer$",
                    fields: {
                        "id": {
                            field_type: FieldType::Str,
                            description: "File id (UUID)."
                        },
                        "new_owner_entity_id": {
                            field_type: FieldType::Str,
                            description: "The entity_id that will become the new owner."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_file_owner_transfer.handle_file_owner_transfer}
                    ]
                },
                {
                    pattern: "policies/acl/(?P<name>.+)",
                    fields: {
                        "name": {
                            field_type: FieldType::Str,
                            description: r#"The name of the policy. Example: "ops""#
                        },
                        "policy": {
                            field_type: FieldType::Str,
                            description: r#"The rules of the policy. Either given in HCL or JSON format."#
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: sys_backend_policies_read.handle_policy_read},
                        {op: Operation::Write, handler: sys_backend_policies_write.handle_policy_write},
                        {op: Operation::Delete, handler: sys_backend_policies_delete.handle_policy_delete}
                    ]
                },
                {
                    pattern: "audit$",
                    operations: [
                        {op: Operation::Read, handler: sys_backend_audit_table.handle_audit_table}
                    ]
                },
                {
                    // Unified audit trail — aggregates per-subsystem
                    // history logs (policies, identity groups, asset
                    // groups, resources) into a flat newest-first
                    // timeline. Intended for the Admin → Audit GUI
                    // page. Routed ahead of the generic
                    // `audit/(?P<path>.+)` catch-all so it matches.
                    pattern: "audit/events/?$",
                    fields: {
                        "from": {
                            required: false,
                            field_type: FieldType::Str,
                            description: "Optional RFC3339 lower-bound timestamp."
                        },
                        "to": {
                            required: false,
                            field_type: FieldType::Str,
                            description: "Optional RFC3339 upper-bound timestamp."
                        },
                        "limit": {
                            required: false,
                            field_type: FieldType::Int,
                            description: "Maximum number of events to return (default 500)."
                        },
                        "category": {
                            required: false,
                            field_type: FieldType::Str,
                            description: "Only events of this category (e.g. share, user), applied before `limit`."
                        },
                        "op": {
                            required: false,
                            field_type: FieldType::Str,
                            description: "Only events with this operation (e.g. grant, update), applied before `limit`."
                        },
                        "search": {
                            required: false,
                            field_type: FieldType::Str,
                            description: "Case-insensitive substring over user, target, category, op and changed fields, applied before `limit`."
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: sys_backend_audit_events.handle_audit_events}
                    ]
                },
                {
                    // Retention of the replicated audit stores and the state of
                    // the daily housekeeping run. Deployment-wide, sudo-gated
                    // via `root_paths`. A sibling of `audit/…` rather than a
                    // child so it can never collide with an audit device named
                    // `retention`. HTTP shim under /v2/sys only.
                    pattern: "audit-retention$",
                    fields: {
                        "retention_days": {
                            required: false,
                            field_type: FieldType::Int,
                            description: "Delete audit records older than this many days (1-36500)."
                        },
                        "enabled": {
                            required: false,
                            field_type: FieldType::Bool,
                            description: "false keeps every audit record forever."
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: sys_backend_audit_retention_read.handle_audit_retention_read},
                        {op: Operation::Write, handler: sys_backend_audit_retention_write.handle_audit_retention_write}
                    ]
                },
                {
                    pattern: "audit/(?P<path>.+)",
                    fields: {
                        "path": {
                            field_type: FieldType::Str,
                            description: r#"The name of the backend. Cannot be delimited. Example: "mysql""#
                        },
                        "type": {
                            field_type: FieldType::Str,
                            description: r#"The type of the backend. Example: "mysql""#
                        },
                        "description": {
                            required: false,
                            field_type: FieldType::Str,
                            description: r#"User-friendly description for this audit backend."#
                        },
                        "options": {
                            field_type: FieldType::Map,
                            description: r#"Configuration options for the audit backend."#
                        },
                        "mirror": {
                            required: false,
                            field_type: FieldType::Bool,
                            description: r#"Root-only superuser mirror: when true on a root-namespace device, it additionally receives every namespace's audit stream."#
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_audit_enable.handle_audit_enable},
                        {op: Operation::Delete, handler: sys_backend_audit_disable.handle_audit_disable}
                    ]
                },
                {
                    pattern: "raw/(?P<path>.+)",
                    fields: {
                        "path": {
                            field_type: FieldType::Str
                        },
                        "value": {
                            field_type: FieldType::Str
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: sys_backend_raw_read.handle_raw_read},
                        {op: Operation::Write, handler: sys_backend_raw_write.handle_raw_write},
                        {op: Operation::Delete, handler: sys_backend_raw_delete.handle_raw_delete}
                    ]
                },
                {
                    pattern: "internal/ui/mounts",
                    operations: [
                        {op: Operation::Read, handler: sys_backend_internal_ui_mounts_read.handle_internal_ui_mounts_read}
                    ]
                },
                {
                    pattern: "internal/ui/mounts/(?P<path>.+)",
                    fields: {
                        "path": {
                            field_type: FieldType::Str,
                            description: r#"The path of the mount."#
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: sys_backend_internal_ui_mount_read.handle_internal_ui_mount_read}
                    ]
                },
                {
                    // Report the calling token's effective capabilities on a
                    // set of paths, so the GUI can filter affordances it must
                    // not offer (e.g. hide credential values when the caller
                    // holds only `connect`, not `read`). Vault-compatible
                    // shape. v2-only (HTTP shim registered under /v2/sys).
                    pattern: "capabilities-self$",
                    fields: {
                        "paths": {
                            field_type: FieldType::Array,
                            description: r#"Paths to evaluate the caller's capabilities against."#
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_capabilities_self.handle_capabilities_self}
                    ]
                },
                {
                    // Sharing rules (T591, features/sharing-rules.md): whether
                    // items may be shared, by path; bind everyone. Sudo-gated
                    // via `root_paths`. HTTP shim under /v2/sys only.
                    pattern: "sharing-rules/?$",
                    operations: [
                        {op: Operation::List, handler: sys_backend_sharing_rules_list.handle_sharing_rules_list},
                        {op: Operation::Read, handler: sys_backend_sharing_rules_read_all.handle_sharing_rules_list}
                    ],
                    help: "List the namespace's sharing rules and the inherited ones."
                },
                {
                    pattern: r"sharing-rules/(?P<name>[^/]+)$",
                    fields: {
                        "name": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Rule name: a-z, 0-9, '.', '_', '-'."
                        },
                        "rule": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "The rule as an HCL `sharing_rule` block or a JSON object (instead of the fields)."
                        },
                        "path": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "match.path: a namespace-qualified policy-style glob."
                        },
                        "share": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "deny | allow | restrict."
                        },
                        "allowed_grantees": {
                            field_type: FieldType::Array,
                            required: false,
                            description: "restrict: entity:<id>, group:<name>, group_app:<name>."
                        },
                        "max_capabilities": {
                            field_type: FieldType::Array,
                            required: false,
                            description: "restrict: the most a share may grant."
                        },
                        "require_expiry": {
                            field_type: FieldType::Bool,
                            required: false,
                            description: "restrict: every share needs expires_at."
                        },
                        "max_ttl": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "restrict: the longest a share may last (e.g. 72h)."
                        },
                        "deny_external_static": {
                            field_type: FieldType::Bool,
                            required: false,
                            description: "restrict: a third-party share must be a dynamic credential (T613)."
                        },
                        "max_external_uses": {
                            field_type: FieldType::Int,
                            required: false,
                            description: "restrict: the most reveals a third-party share may allow, 1-100 (T613)."
                        },
                        "description": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Free text."
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: sys_backend_sharing_rule_read.handle_sharing_rule_read},
                        {op: Operation::Write, handler: sys_backend_sharing_rule_write.handle_sharing_rule_write},
                        {op: Operation::Delete, handler: sys_backend_sharing_rule_delete.handle_sharing_rule_delete}
                    ],
                    help: "Read, write or delete one sharing rule."
                },
                {
                    // Permission validator (T573, features/permission-validator.md):
                    // what a user's session, a FerroGate machine and the two
                    // combined may do on every mount in scope. Read-only;
                    // sudo-gated via `root_paths`. HTTP shim under /v2/sys only.
                    pattern: "permission-report$",
                    fields: {
                        "subject_type": {
                            field_type: FieldType::Str,
                            description: r#"`userpass` (default), `approle` or `sso`."#
                        },
                        "sso_mount": {
                            field_type: FieldType::Str,
                            description: r#"OIDC or SAML auth mount whose roles the principal logs in through; `subject_type` `sso` only."#
                        },
                        "approle_mount": {
                            field_type: FieldType::Str,
                            description: r#"AppRole mount of the role (default `approle/`); `subject_type` `approle` only."#
                        },
                        "role_name": {
                            field_type: FieldType::Str,
                            description: r#"The AppRole role to report on; `subject_type` `approle` only. For `sso`, the OIDC/SAML role the principal logs in through (default: the role of its last login)."#
                        },
                        "user_mount": {
                            field_type: FieldType::Str,
                            description: r#"Userpass mount of the user (default `userpass/`)."#
                        },
                        "username": {
                            field_type: FieldType::Str,
                            description: r#"The user to report on; for `sso`, the principal's exact SSO name."#
                        },
                        "login_namespace": {
                            field_type: FieldType::Str,
                            description: r#"Namespace the modelled login lands in; omit for the login's own default."#
                        },
                        "machine_mount": {
                            field_type: FieldType::Str,
                            description: r#"FerroGate mount of the machine (default `ferrogate/`)."#
                        },
                        "machine_id": {
                            field_type: FieldType::Str,
                            description: r#"Machine handle (64-hex); omit to report the user alone."#
                        },
                        "share_paths": {
                            field_type: FieldType::Array,
                            description: r#"Namespace-qualified paths (at most 50) to check against sharing rules and locks (T591)."#
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: sys_backend_permission_report_options.handle_permission_report_options},
                        {op: Operation::Write, handler: sys_backend_permission_report.handle_permission_report}
                    ]
                },
                {
                    // Copy or move one resource or KV secret to another
                    // namespace (T494, features/cross-namespace-copy-move.md).
                    // Every step runs as the caller in the namespace it
                    // touches. HTTP shim under /v2/sys only.
                    pattern: r"namespace-transfer/(?P<op>copy|move)$",
                    fields: {
                        "op": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "copy or move."
                        },
                        "kind": {
                            field_type: FieldType::Str,
                            description: "resource or kv-secret."
                        },
                        "source": {
                            field_type: FieldType::Map,
                            description: "{namespace, mount, path} of the item to read."
                        },
                        "destination": {
                            field_type: FieldType::Map,
                            description: "{namespace, mount, path} to write it to."
                        },
                        "on_conflict": {
                            field_type: FieldType::Str,
                            description: "refuse (default), rename or overwrite."
                        },
                        "dry_run": {
                            field_type: FieldType::Bool,
                            description: "Read, probe and check collisions, but write nothing."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_namespace_transfer.handle_namespace_transfer}
                    ]
                },
                {
                    // One-shot operational snapshot for the GUI Dashboard
                    // landing page: seal state + ACL-gated mount / policy /
                    // entity counts + a 24h audit-event total. Read-only;
                    // HTTP shim registered under /v1/sys.
                    pattern: "dashboard/summary$",
                    operations: [
                        {op: Operation::Read, handler: sys_backend_dashboard_summary.handle_dashboard_summary}
                    ]
                },
                {
                    // HSM seal status: seal type, backend, device serial,
                    // cluster epoch, enrolled-node count, recovery posture.
                    // Read-only, no secret material. HTTP shim under /v2/sys.
                    pattern: "hsm/status$",
                    operations: [
                        {op: Operation::Read, handler: sys_backend_hsm_status.handle_hsm_status}
                    ]
                },
                {
                    // HSM pool ceremonies (features/hsm-pool-ha.md, T454
                    // phase 4). Sudo-gated via `root_paths` ("hsm/members",
                    // "hsm/nodes", "hsm/repair" and their children). Admin
                    // credentials ride in the body for one request and are
                    // never stored or returned. HTTP shims under /v2/sys.
                    pattern: "hsm/members$",
                    operations: [
                        {op: Operation::Read, handler: sys_backend_hsm_members.handle_hsm_members}
                    ]
                },
                {
                    pattern: r"hsm/members/(?P<name>[A-Za-z0-9._-]{1,64})/retire$",
                    fields: {
                        "name": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Pool member to retire."
                        },
                        "reason": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "replaced (default), lost or compromised; recorded with the member."
                        },
                        "allow_below_min_copies": {
                            field_type: FieldType::Bool,
                            required: false,
                            description: "Skip the min_wrap_copies check for this retire only (audited)."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_hsm_member_retire.handle_hsm_member_retire}
                    ]
                },
                {
                    // T478: a retired member's reset, re-provisioned device
                    // rejoins as a new incarnation (features/hsm-member-reentry.md).
                    pattern: r"hsm/members/(?P<name>[A-Za-z0-9._-]{1,64})/reenter$",
                    fields: {
                        "name": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Retired pool member whose reset device rejoins."
                        },
                        "bundle": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Attestation bundle (JSON) that `provision` produced on the reset device."
                        },
                        "gateway": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "https:// mTLS gateway URL of the member (yubihsm2)."
                        },
                        "admin_credentials": {
                            field_type: FieldType::Map,
                            required: true,
                            description: "Member name to bv-admin credential, for this request only."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_hsm_member_reenter.handle_hsm_member_reenter}
                    ]
                },
                {
                    pattern: r"hsm/members/(?P<name>[A-Za-z0-9._-]{1,64})$",
                    fields: {
                        "name": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Name of the new pool member."
                        },
                        "bundle": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Attestation bundle (JSON) that `provision` produced."
                        },
                        "gateway": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "https:// mTLS gateway URL of the new member (yubihsm2)."
                        },
                        "admin_credentials": {
                            field_type: FieldType::Map,
                            required: true,
                            description: "Member name to bv-admin credential, for this request only."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_hsm_member_add.handle_hsm_member_add}
                    ]
                },
                {
                    pattern: "hsm/nodes$",
                    operations: [
                        {op: Operation::Read, handler: sys_backend_hsm_nodes.handle_hsm_nodes}
                    ]
                },
                {
                    pattern: r"hsm/nodes/(?P<node_id>[A-Za-z0-9._-]{1,128})$",
                    fields: {
                        "node_id": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Node to enroll or revoke."
                        },
                        "transport_fp": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "The node's transport key fingerprint, confirmed out of band (enroll)."
                        },
                        "admin_credentials": {
                            field_type: FieldType::Map,
                            required: false,
                            description: "Member name to bv-admin credential, for this request only."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_hsm_node_enroll.handle_hsm_node_enroll},
                        {op: Operation::Delete, handler: sys_backend_hsm_node_revoke.handle_hsm_node_revoke}
                    ]
                },
                {
                    pattern: "hsm/rotate-epoch$",
                    fields: {
                        "admin_credentials": {
                            field_type: FieldType::Map,
                            required: true,
                            description: "Member name to bv-admin credential (every active member), for this request only."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_hsm_rotate_epoch.handle_hsm_rotate_epoch}
                    ]
                },
                {
                    pattern: "hsm/repair$",
                    fields: {
                        "admin_credentials": {
                            field_type: FieldType::Map,
                            required: false,
                            description: "Optional: applies pending revocations and promotes joining members."
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: sys_backend_hsm_repair_read.handle_hsm_repair_status},
                        {op: Operation::Write, handler: sys_backend_hsm_repair_run.handle_hsm_repair}
                    ]
                },
                {
                    // The `sql_*` rolling-upgrade write gate: open or
                    // closed and why, each node's policy schema and ABI,
                    // the gated baselines. Read-only, no secret material.
                    // HTTP shim under /v2/sys (features/sql-browser.md §13).
                    pattern: "policy-schema$",
                    operations: [
                        {op: Operation::Read, handler: sys_backend_policy_schema.handle_policy_schema_status}
                    ]
                },
                {
                    // Flush every in-memory cache (policy / token /
                    // secret) and zeroize held payloads. Sudo-gated.
                    // Intended for operator use after a revocation
                    // storm or suspected compromise; the vault will
                    // repopulate lazily.
                    pattern: "cache/flush$",
                    operations: [
                        {op: Operation::Write, handler: sys_backend_cache_flush.handle_cache_flush}
                    ]
                },
                {
                    // Admin-only: stamp ownership on currently-unowned
                    // KV paths and/or resource names. Intended as the
                    // one-shot migration tool for deployments that were
                    // running before per-user-scoping landed (owner
                    // records did not exist, so `owner`/`shared` ACL
                    // scopes deny those objects until they are claimed).
                    // Body:
                    //   { entity_id, resources?, kv_paths?, dry_run? }
                    // Only unowned targets are touched — existing
                    // owners are never overwritten (use the
                    // `*-owner/transfer` endpoints for that).
                    pattern: "owner/backfill$",
                    fields: {
                        "entity_id": {
                            field_type: FieldType::Str,
                            description: "Entity id to stamp as owner on every currently-unowned target in the request. Use 'root' for admin-managed objects."
                        },
                        "resources": {
                            field_type: FieldType::Array,
                            description: "Resource names to backfill."
                        },
                        "kv_paths": {
                            field_type: FieldType::Array,
                            description: "KV logical paths to backfill (e.g., 'secret/data/foo')."
                        },
                        "file_ids": {
                            field_type: FieldType::Array,
                            description: "File-resource ids (UUIDs) to backfill."
                        },
                        "dry_run": {
                            field_type: FieldType::Bool,
                            default: false,
                            description: "When true, returns what would be stamped without writing any owner records."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_owner_backfill.handle_owner_backfill}
                    ]
                },
                {
                    // Global SSO enable/disable toggle. Root-gated —
                    // flipping this off makes `sys/sso/providers` return
                    // an empty list, which the GUI uses to hide the
                    // SSO login tab entirely.
                    pattern: "sso/settings$",
                    fields: {
                        "enabled": {
                            field_type: FieldType::Bool,
                            default: false,
                            description: "When true, configured SSO backends are advertised via sys/sso/providers."
                        }
                    },
                    operations: [
                        {op: Operation::Read,  handler: sys_backend_sso_settings_read.handle_sso_settings_read},
                        {op: Operation::Write, handler: sys_backend_sso_settings_write.handle_sso_settings_write}
                    ]
                },
                {
                    // Unauthenticated discovery endpoint for the login
                    // page: returns a list of configured SSO backends
                    // by mount path + operator-supplied description.
                    // Returns an empty list when the toggle is off
                    // or when no SSO-capable backends are mounted.
                    // Deliberately does NOT expose provider config
                    // (discovery URL, client id) — only display metadata.
                    pattern: "sso/providers$",
                    operations: [
                        {op: Operation::Read, handler: sys_backend_sso_providers.handle_sso_providers}
                    ]
                },
                {
                    // SSO user directory (T555, sso_users.rs): one record per
                    // OIDC/SAML principal that has logged in. ACL-gated like
                    // `auth/<mount>/users-info`. HTTP shim under /v2/sys only.
                    pattern: "sso/users/?$",
                    operations: [
                        {op: Operation::List, handler: sys_backend_sso_users_list.handle_sso_users_list},
                        {op: Operation::Read, handler: sys_backend_sso_users_read_all.handle_sso_users_list}
                    ],
                    help: "List the SSO user directory."
                },
                {
                    pattern: r"sso/users/(?P<mount>[^/]+)/(?P<name>.+)$",
                    fields: {
                        "mount": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "SSO auth mount the principal logged in through (oidc or saml)."
                        },
                        "name": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Principal name, as the login recorded it."
                        },
                        "email": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Contact e-mail; an admin-set address is kept across logins. Empty clears it."
                        },
                        "policies": {
                            field_type: FieldType::CommaStringSlice,
                            required: false,
                            description: "Policies added to the SSO role's at each login (T571). Never root. Empty clears them."
                        },
                        "mfa_required": {
                            field_type: FieldType::Bool,
                            required: false,
                            description: "Withhold the token until a second factor is verified (T590)."
                        },
                        "totp_mount": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "TOTP engine mount of the bound key (T590); sent with totp_key, both empty clear."
                        },
                        "totp_key": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Key name in totp_mount bound as the user's TOTP factor (T590)."
                        },
                        "revoke_fido2": {
                            field_type: FieldType::CommaStringSlice,
                            required: false,
                            description: "Credential ids of enrolled security keys to remove (T590)."
                        }
                    },
                    operations: [
                        {op: Operation::Read,   handler: sys_backend_sso_user_read.handle_sso_user_read},
                        {op: Operation::Write,  handler: sys_backend_sso_user_write.handle_sso_user_write},
                        {op: Operation::Delete, handler: sys_backend_sso_user_delete.handle_sso_user_delete}
                    ],
                    help: "Read, edit (e-mail, assigned policies, second factor) or remove one SSO user directory record."
                },
                {
                    // Multi-tenancy: operate on the caller's *own* namespace —
                    // the one named by the X-BastionVault-Namespace header, or
                    // the root namespace when the request is unscoped. LIST
                    // returns the caller namespace's direct children; READ/WRITE
                    // read and update the caller namespace's own config. This is
                    // the only supported way to configure the *root* namespace:
                    // the by-path catch-all below requires a non-empty path, so
                    // the root record (path "") is unreachable through it.
                    pattern: "namespaces/?$",
                    fields: {
                        "max_storage_bytes": {
                            field_type: FieldType::Int,
                            default: 0,
                            description: "Quota: max barrier-encrypted bytes (0 = unlimited)."
                        },
                        "max_leases": {
                            field_type: FieldType::Int,
                            default: 0,
                            description: "Quota: max live leases (0 = unlimited)."
                        },
                        "request_rate": {
                            field_type: FieldType::Int,
                            default: 0,
                            description: "Quota: requests/sec token-bucket rate (0 = unlimited)."
                        },
                        "max_mounts": {
                            field_type: FieldType::Int,
                            default: 0,
                            description: "Quota: max mounts (0 = unlimited)."
                        },
                        "max_entities": {
                            field_type: FieldType::Int,
                            default: 0,
                            description: "Quota: max identity entities (0 = unlimited)."
                        },
                        "max_child_namespaces": {
                            field_type: FieldType::Int,
                            default: 0,
                            description: "Quota: max child namespaces (0 = unlimited)."
                        },
                        "child_visible_default": {
                            field_type: FieldType::Bool,
                            default: false,
                            description: "Default child_visible flag for tokens minted in this namespace. WARNING: setting this on the root namespace makes every token minted at a root login able to operate in EVERY descendant namespace."
                        }
                    },
                    operations: [
                        {op: Operation::List,  handler: sys_backend_namespace_list.handle_namespace_list},
                        {op: Operation::Read,  handler: sys_backend_namespace_self_read.handle_namespace_self_read},
                        {op: Operation::Write, handler: sys_backend_namespace_self_write.handle_namespace_self_write}
                    ],
                    help: "List child namespaces, or read/update the caller's own (root when unscoped) namespace config."
                },
                {
                    // Caller-introspecting namespace list: the namespaces the
                    // calling token may actually operate in. Distinct route (not
                    // `namespaces`) because the CRUD surface above is root/sudo
                    // gated, which leaves a tenant principal unable to discover
                    // even its own namespace. Safe for every authenticated token —
                    // the handler filters through the same binding + assignment
                    // verdict the request-time enforcer uses, so it can only ever
                    // reveal namespaces the caller already reaches. Registered
                    // before the `namespaces/(?P<path>.+)` catch-all for clarity;
                    // the patterns cannot collide (`-self` is not under
                    // `namespaces/`).
                    pattern: "namespaces-self$",
                    operations: [
                        {op: Operation::Read, handler: sys_backend_namespaces_self.handle_namespaces_self}
                    ],
                    help: "List the namespaces the calling token may operate in."
                },
                {
                    // Cache coherence: the change epochs for the mounts the
                    // caller names. A **Read** with the topics in the query
                    // string, so a read-only session can subscribe; the HTTP
                    // shim adds the `?watch=1` long-poll and the ETag. The
                    // caller must name its topics — this route deliberately
                    // cannot enumerate, so it never reveals a mount the
                    // caller did not already know about — and each named
                    // topic is checked against the caller's own capabilities
                    // before its counter is reported.
                    pattern: "cache/version$",
                    fields: {
                        "topics": {
                            field_type: FieldType::Str,
                            default: "",
                            description: r#"Comma-separated mount paths to report epochs for (e.g. `pki/,auth/userpass/`)."#
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: sys_backend_cache_version.handle_cache_version}
                    ],
                    help: "Change epochs for the named mounts, so a client can drop stale cached listings."
                },
                {
                    // Bulk counterpart to `namespaces` LIST: one page of child
                    // namespaces *with their records*, so a client does not read
                    // each child individually. Same root/sudo gating as the CRUD
                    // surface above — this is a projection of reads the caller can
                    // already perform, not a new grant. Named `-info` for the same
                    // reason `-self` is: `namespaces/(?P<path>.+)` would match
                    // `namespaces/info`, making `info` an unusable namespace name.
                    pattern: "namespaces-info$",
                    fields: {
                        "after": {
                            field_type: FieldType::Str,
                            default: "",
                            description: "Cursor: return child paths ordered after this one, exclusive. Omit for the first page."
                        },
                        "limit": {
                            field_type: FieldType::Int,
                            default: 0,
                            description: "Page size (default 100, max 500)."
                        }
                    },
                    operations: [
                        {op: Operation::Read, handler: sys_backend_namespace_list_info.handle_namespace_list_info}
                    ],
                    help: "One page of child namespaces, each with the record `namespaces/<path>` returns."
                },
                {
                    // Read / create-or-update / delete a namespace by path.
                    // `path` may be multi-segment (e.g. engineering/platform).
                    pattern: r"namespaces/(?P<path>.+)$",
                    fields: {
                        "path": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Slash-delimited namespace path."
                        },
                        "max_storage_bytes": {
                            field_type: FieldType::Int,
                            default: 0,
                            description: "Quota: max barrier-encrypted bytes (0 = unlimited)."
                        },
                        "max_leases": {
                            field_type: FieldType::Int,
                            default: 0,
                            description: "Quota: max live leases (0 = unlimited)."
                        },
                        "request_rate": {
                            field_type: FieldType::Int,
                            default: 0,
                            description: "Quota: requests/sec token-bucket rate (0 = unlimited)."
                        },
                        "max_mounts": {
                            field_type: FieldType::Int,
                            default: 0,
                            description: "Quota: max mounts (0 = unlimited)."
                        },
                        "max_entities": {
                            field_type: FieldType::Int,
                            default: 0,
                            description: "Quota: max identity entities (0 = unlimited)."
                        },
                        "max_child_namespaces": {
                            field_type: FieldType::Int,
                            default: 0,
                            description: "Quota: max child namespaces (0 = unlimited)."
                        },
                        "child_visible_default": {
                            field_type: FieldType::Bool,
                            default: false,
                            description: "Default child_visible flag for tokens minted in this namespace."
                        }
                    },
                    operations: [
                        {op: Operation::Read,   handler: sys_backend_namespace_read.handle_namespace_read},
                        {op: Operation::Write,  handler: sys_backend_namespace_write.handle_namespace_write},
                        {op: Operation::Delete, handler: sys_backend_namespace_delete.handle_namespace_delete}
                    ],
                    help: "Read metadata + quotas, create/update, or delete a namespace."
                },
                {
                    // Cross-tenant identity links owned by the caller's namespace
                    // (the X-BastionVault-Namespace header). List existing links
                    // or create a new one. Distinct prefix from `namespaces/` so
                    // it does not collide with the namespace catch-all pattern.
                    pattern: "namespace-links/?$",
                    fields: {
                        "label": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Human-friendly label for the link (e.g. the person's name)."
                        },
                        "members": {
                            field_type: FieldType::Array,
                            required: false,
                            description: "Array of {namespace, entity_id} objects to correlate. Each namespace must be the caller's namespace or a descendant."
                        }
                    },
                    operations: [
                        {op: Operation::List,  handler: sys_backend_nslink_list.handle_namespace_link_list},
                        {op: Operation::Write, handler: sys_backend_nslink_create.handle_namespace_link_create}
                    ],
                    help: "List or create cross-tenant identity links."
                },
                {
                    pattern: r"namespace-links/(?P<id>.+)$",
                    fields: {
                        "id": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Identity-link UUID."
                        }
                    },
                    operations: [
                        {op: Operation::Read,   handler: sys_backend_nslink_read.handle_namespace_link_read},
                        {op: Operation::Delete, handler: sys_backend_nslink_delete.handle_namespace_link_delete}
                    ],
                    help: "Read or delete a cross-tenant identity link."
                },
                {
                    // Per-principal namespace assignment (login-restriction).
                    // List every principal that has a restriction on record.
                    // Root-scoped: these govern *where a credential may
                    // authenticate* and are operator-authored, independent of
                    // the request's active namespace.
                    pattern: "identity/ns-assignment/?$",
                    operations: [
                        {op: Operation::List, handler: sys_backend_nsassign_list.handle_ns_assignment_list}
                    ],
                    help: "List principals that have a namespace assignment."
                },
                {
                    // Address one principal by mount + name. `mount` is a single
                    // path segment (e.g. `userpass`); `name` is the remainder
                    // (the username or role name).
                    pattern: r"identity/ns-assignment/(?P<mount>[^/]+)/(?P<name>.+)$",
                    fields: {
                        "mount": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Auth mount the principal belongs to (e.g. userpass, approle)."
                        },
                        "name": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Principal name (username or role name)."
                        },
                        "namespaces": {
                            field_type: FieldType::Array,
                            required: false,
                            description: "Allowed namespace paths (canonical; \"\" = root). An empty array clears the restriction (unrestricted)."
                        }
                    },
                    operations: [
                        {op: Operation::Read,   handler: sys_backend_nsassign_read.handle_ns_assignment_read},
                        {op: Operation::Write,  handler: sys_backend_nsassign_write.handle_ns_assignment_write},
                        {op: Operation::Delete, handler: sys_backend_nsassign_delete.handle_ns_assignment_delete}
                    ],
                    help: "Read, set, or clear a principal's allowed namespaces."
                },
                {
                    // IP-based DoS / request-abuse protection thresholds.
                    // Root-scoped: a single process-wide configuration.
                    pattern: "dos/config$",
                    fields: {
                        "enabled": {
                            field_type: FieldType::Bool,
                            required: false,
                            description: "Master switch for the DoS guard."
                        },
                        "window_secs": {
                            field_type: FieldType::Int,
                            required: false,
                            description: "Length of the per-IP counting window in seconds."
                        },
                        "max_requests": {
                            field_type: FieldType::Int,
                            required: false,
                            description: "Max requests per IP per window before a ban (0 disables)."
                        },
                        "auth_max_requests": {
                            field_type: FieldType::Int,
                            required: false,
                            description: "Stricter per-window ceiling for auth/login paths (0 disables)."
                        },
                        "ban_secs": {
                            field_type: FieldType::Int,
                            required: false,
                            description: "Automatic ban duration in seconds (0 = never auto-ban)."
                        },
                        "refresh_secs": {
                            field_type: FieldType::Int,
                            required: false,
                            description: "How often each node reloads manual bans and sweeps expired state."
                        }
                    },
                    operations: [
                        {op: Operation::Read,  handler: sys_backend_dos_config_read.handle_dos_config_read},
                        {op: Operation::Write, handler: sys_backend_dos_config_write.handle_dos_config_write}
                    ],
                    help: "Read or update the IP-based DoS-protection thresholds."
                },
                {
                    // Live per-IP usage statistics and active bans (per node).
                    pattern: "dos/stats$",
                    operations: [
                        {op: Operation::Read, handler: sys_backend_dos_stats.handle_dos_stats_read}
                    ],
                    help: "Read live per-IP request statistics and active bans."
                },
                {
                    // Manually ban (Write) or unban (Delete) a single client IP.
                    pattern: r"dos/bans/(?P<ip>.+)$",
                    fields: {
                        "ip": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Client IP address to ban or unban."
                        },
                        "ttl_secs": {
                            field_type: FieldType::Int,
                            required: false,
                            description: "Ban duration in seconds (Write only). Defaults to the configured ban_secs."
                        },
                        "reason": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Free-text reason recorded with the ban (Write only)."
                        }
                    },
                    operations: [
                        {op: Operation::Write,  handler: sys_backend_dos_ban.handle_dos_ban_write},
                        {op: Operation::Delete, handler: sys_backend_dos_unban.handle_dos_unban_delete}
                    ],
                    help: "Manually ban or unban a client IP."
                },
                {
                    // MCP Access (features/mcp-access.md): runtime policy
                    // settings. Sudo-gated via `root_paths` below.
                    pattern: "mcp/config$",
                    fields: {
                        "default_ttl_secs": { field_type: FieldType::Int, required: false, description: "Default MCP token TTL in seconds." },
                        "max_ttl_secs": { field_type: FieldType::Int, required: false, description: "Maximum MCP token TTL in seconds." },
                        "waiver_max_days": { field_type: FieldType::Int, required: false, description: "Maximum machine-waiver duration in days (<= 90)." },
                        "catalogue_pin": { field_type: FieldType::Str, required: false, description: "Expected tools/list catalogue hash; empty clears the pin." },
                        "brokered_sessions_enabled": { field_type: FieldType::Bool, required: false, description: "Runtime switch for MCP brokered sessions; every session call also needs the server config's mcp.brokered_sessions." },
                        "brokered_sessions_allowed_target_cidrs": { field_type: FieldType::Array, required: false, description: "Brokered-session destination allow-list (CIDRs). null resets to the server config's list; an empty list allows no destination. Loopback, link-local, multicast and the vault's own addresses stay denied whatever is listed." }
                    },
                    operations: [
                        {op: Operation::Read,  handler: sys_backend_mcp_config_read.handle_mcp_config_read},
                        {op: Operation::Write, handler: sys_backend_mcp_config_write.handle_mcp_config_write}
                    ],
                    help: "Read or update MCP Access runtime policy settings."
                },
                {
                    pattern: "mcp/apps/?$",
                    operations: [
                        {op: Operation::List, handler: sys_backend_mcp_apps_list.handle_mcp_apps_list}
                    ],
                    help: "List registered MCP apps."
                },
                {
                    // Create-or-update / read / delete an MCP app record by
                    // name. Deleting an app revokes its outstanding
                    // MCP-bound tokens (see mcp.rs's module doc).
                    pattern: r"mcp/apps/(?P<name>[^/]+)$",
                    fields: {
                        "name": { field_type: FieldType::Str, required: true, description: "MCP app name, [a-z0-9-]+." },
                        "approle_role": { field_type: FieldType::Str, required: false, description: "AppRole role this app logs in as." },
                        "entity_id": { field_type: FieldType::Str, required: false, description: "Entity id shares may be granted to." },
                        "description": { field_type: FieldType::Str, required: false, description: "Free-text description." },
                        "tool_allowlist": { field_type: FieldType::CommaStringSlice, required: false, description: "Tool names this app may call. Empty means deny-all." },
                        "path_scope": { field_type: FieldType::CommaStringSlice, required: false, description: "Path-glob prefixes this app's tool calls may target. Empty means deny-all." },
                        "reveal_allowed": { field_type: FieldType::Bool, required: false, description: "May this app request reveal: true?" },
                        "destructive_allowed": { field_type: FieldType::Bool, required: false, description: "May this app call destructive tools (Phase 6)?" },
                        "ttl_secs": { field_type: FieldType::Int, required: false, description: "MCP token TTL in seconds, max 86400." }
                    },
                    operations: [
                        {op: Operation::Read,   handler: sys_backend_mcp_app_read.handle_mcp_app_read},
                        {op: Operation::Write,  handler: sys_backend_mcp_app_write.handle_mcp_app_write},
                        {op: Operation::Delete, handler: sys_backend_mcp_app_delete.handle_mcp_app_delete}
                    ],
                    help: "Read, create/update, or delete an MCP app record."
                },
                {
                    // Sudo-gated via `root_paths` below: a machine-identity
                    // waiver bypasses FerroGate attestation for this app.
                    pattern: r"mcp/apps/(?P<name>[^/]+)/machine-waiver$",
                    fields: {
                        "name": { field_type: FieldType::Str, required: true, description: "MCP app name." },
                        "reason": { field_type: FieldType::Str, required: false, description: "Required, non-empty reason for the waiver." },
                        "expires_in_days": { field_type: FieldType::Int, required: false, description: "Required, 1-90." }
                    },
                    operations: [
                        {op: Operation::Write,  handler: sys_backend_mcp_app_waiver_write.handle_mcp_app_waiver_write},
                        {op: Operation::Delete, handler: sys_backend_mcp_app_waiver_delete.handle_mcp_app_waiver_delete}
                    ],
                    help: "Grant or revoke a machine-identity waiver for an MCP app."
                },
                {
                    pattern: "mcp/tokens/?$",
                    operations: [
                        {op: Operation::List, handler: sys_backend_mcp_tokens_list.handle_mcp_tokens_list}
                    ],
                    help: "List active MCP-bound tokens across every app."
                },
                {
                    pattern: r"mcp/tokens/(?P<accessor>[^/]+)$",
                    fields: {
                        "accessor": { field_type: FieldType::Str, required: true, description: "MCP token accessor (hex, from the tokens list)." }
                    },
                    operations: [
                        {op: Operation::Delete, handler: sys_backend_mcp_token_delete.handle_mcp_token_delete}
                    ],
                    help: "Revoke one MCP-bound token by accessor."
                },
                {
                    pattern: r"mcp/pairings/(?P<id>[^/]+)$",
                    fields: {
                        "id": { field_type: FieldType::Str, required: true, description: "Local MCP pairing id." }
                    },
                    operations: [
                        {op: Operation::Delete, handler: sys_backend_mcp_pairing_delete.handle_mcp_pairing_delete}
                    ],
                    help: "Revoke every MCP-bound token minted for one local pairing."
                },
                {
                    // MCP brokered-session transcripts
                    // (features/mcp-brokered-sessions.md §10). Sudo-gated via
                    // `root_paths` below; every read is audited as
                    // `mcp.transcript.accessed`. HTTP shim under /v2/sys only.
                    pattern: "mcp/transcripts/?$",
                    operations: [
                        {op: Operation::List, handler: sys_backend_mcp_transcripts_list.handle_mcp_transcripts_list}
                    ],
                    help: "List MCP brokered-session transcripts, newest first."
                },
                {
                    pattern: r"mcp/transcripts/(?P<id>[^/]+)$",
                    fields: {
                        "id": { field_type: FieldType::Str, required: true, description: "Transcript id: <20-digit nanoseconds>-<session id>." }
                    },
                    operations: [
                        {op: Operation::Read, handler: sys_backend_mcp_transcript_read.handle_mcp_transcript_read}
                    ],
                    help: "Read one MCP brokered-session transcript."
                },
                {
                    // The public HTTP path is `/v2/mcp/token` (not under
                    // `/v2/sys/`); Phase 3's server route maps that to this
                    // logical path. See mcp.rs's handler doc for why this
                    // is routed normally rather than called directly.
                    pattern: "mcp/token$",
                    fields: {
                        "app": { field_type: FieldType::Str, required: false, description: "MCP app name to exchange for (network mode). Mutually exclusive with `pairing`." },
                        "pairing": { field_type: FieldType::Map, required: false, description: "Local-pairing grant: id, client_name, client_version, tool_allowlist, path_scope, reveal_allowed, destructive_allowed, ttl_secs, and vault_id (required: the vault identity the pairing was approved for; any other, or none, is refused with 403). Mutually exclusive with `app`." },
                        "vault_identity": { field_type: FieldType::Bool, required: false, description: "true: answer this vault's MCP identity ({vault_id}) instead of minting; generated on first use. Not combinable with `app` or `pairing`." },
                        "policies": { field_type: FieldType::CommaStringSlice, required: false, description: "Requested policies; must be a subset of the caller's own." },
                        "ttl_secs": { field_type: FieldType::Int, required: false, description: "Requested TTL in seconds; clamped to the app's configured max." },
                        "catalogue_hash": { field_type: FieldType::Str, required: false, description: "BLAKE3 tools/list hash to stamp on the minted binding." },
                        "namespace": { field_type: FieldType::Str, required: false, description: "Pairing mode only: bind the token to this namespace instead of the session's. Must be the session's own namespace or, for a child-visible session, a descendant (T457 Phase 2); refused otherwise, never downgraded." }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_mcp_token_exchange.handle_mcp_token_exchange}
                    ],
                    help: "Exchange a login token for an MCP-bound token (spec: mcp-access.md §4)."
                },
                {
                    // Per-principal default resource accounts (Resource Connect).
                    // List every principal that has default accounts on record.
                    // Root-scoped: operator-authored, independent of the
                    // request's active namespace.
                    pattern: "identity/default-account/?$",
                    operations: [
                        {op: Operation::List, handler: sys_backend_defacct_list.handle_default_account_list}
                    ],
                    help: "List principals that have default resource accounts."
                },
                {
                    // The *calling* principal's own default accounts, resolved
                    // from the request token. Readable by any authenticated
                    // caller (NOT root-scoped) so the Connect path can fetch the
                    // connecting operator's accounts with its own token, and
                    // writable by that caller so the operator owns the record
                    // that describes them (features/self-service-profile.md).
                    // The admin `{mount}/{name}` route below stays the only way
                    // to touch anyone else's.
                    pattern: "identity/default-account/self$",
                    fields: {
                        "linux": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Your default login name on Linux/Unix/BSD SSH targets. Omit to keep the stored value; empty string clears it."
                        },
                        "macos": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Your default login name on macOS SSH targets. Omit to keep the stored value; empty string clears it."
                        },
                        "windows": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Your default login name on Windows RDP targets. Omit to keep the stored value; empty string clears it."
                        },
                        "windows_password": {
                            field_type: FieldType::SecretStr,
                            required: false,
                            description: "Optional password for your Windows RDP account. Omit to keep the stored value; empty string clears it. Never echoed back on write."
                        }
                    },
                    operations: [
                        {op: Operation::Read,  handler: sys_backend_defacct_self.handle_default_account_self},
                        {op: Operation::Write, handler: sys_backend_defacct_self_write.handle_default_account_self_write}
                    ],
                    help: "Read or set the calling principal's own default resource accounts."
                },
                {
                    // Self-service profile for the calling operator. Caller-
                    // scoped like `default-account/self`: every handler resolves
                    // the principal from the request token, so a caller can only
                    // ever read or change their own account. Granted to every
                    // authenticated token by the built-in `default` /
                    // `namespace-self` policies. See `self_profile.rs`.
                    pattern: "identity/profile/self$",
                    operations: [
                        {op: Operation::Read, handler: sys_backend_profile_self.handle_self_profile_read}
                    ],
                    help: "Read the calling operator's own profile (identity, contact details, default resource accounts)."
                },
                {
                    pattern: "identity/profile/self/password$",
                    fields: {
                        "current_password": {
                            field_type: FieldType::SecretStr,
                            required: true,
                            description: "Your current password. Required: a self-service change re-authenticates."
                        },
                        "new_password": {
                            field_type: FieldType::SecretStr,
                            required: true,
                            description: "The new password."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_profile_password.handle_self_profile_password_write}
                    ],
                    help: "Change the calling operator's own password (requires the current password)."
                },
                {
                    pattern: "identity/profile/self/contact$",
                    fields: {
                        "email": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Your contact email. Informational only; never used for authentication or recovery. Omit to keep the stored value."
                        },
                        "phone": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Your contact phone number. Informational only. Omit to keep the stored value."
                        }
                    },
                    operations: [
                        {op: Operation::Write, handler: sys_backend_profile_contact.handle_self_profile_contact_write}
                    ],
                    help: "Update the calling operator's own contact details."
                },
                {
                    // Per-principal SSH security keys
                    // (features/connect-mfa-and-fido2-ssh.md). List every
                    // principal with an enrolment on record.
                    pattern: "identity/ssh-security-key/?$",
                    operations: [
                        {op: Operation::List, handler: sys_backend_skkey_list.handle_ssh_security_key_list}
                    ],
                    help: "List principals with an enrolled SSH security key."
                },
                {
                    // The *calling* principal's own enrolment. Caller-scoped,
                    // not root — the connect path resolves the connecting
                    // operator's key with that operator's own token, exactly
                    // like `identity/default-account/self`. Nothing here is
                    // secret: a public key and a CTAP credential handle.
                    pattern: "identity/ssh-security-key/self$",
                    fields: {
                        "algorithm": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "sk-ssh-ed25519@openssh.com or sk-ecdsa-sha2-nistp256@openssh.com."
                        },
                        "public_key": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Full authorized_keys line for the security key."
                        },
                        "credential_id": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "CTAP credential id, unpadded base64url."
                        },
                        "application": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "OpenSSH application string. Defaults to `ssh:`; must start with `ssh:`."
                        },
                        "comment": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Free-text label, e.g. the make of the key."
                        }
                    },
                    operations: [
                        {op: Operation::Read,   handler: sys_backend_skkey_self.handle_ssh_security_key_self},
                        {op: Operation::Write,  handler: sys_backend_skkey_self_write.handle_ssh_security_key_self_write},
                        {op: Operation::Delete, handler: sys_backend_skkey_self_delete.handle_ssh_security_key_self_delete}
                    ],
                    help: "Read, enrol, or remove the calling principal's own SSH security key."
                },
                {
                    // Admin view of one principal's enrolment.
                    pattern: r"identity/ssh-security-key/(?P<mount>[^/]+)/(?P<name>.+)$",
                    fields: {
                        "mount": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Auth mount the principal belongs to (e.g. userpass)."
                        },
                        "name": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Principal name."
                        },
                        "algorithm": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "sk-ssh-ed25519@openssh.com or sk-ecdsa-sha2-nistp256@openssh.com."
                        },
                        "public_key": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Full authorized_keys line for the security key."
                        },
                        "credential_id": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "CTAP credential id, unpadded base64url."
                        },
                        "application": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "OpenSSH application string. Defaults to `ssh:`; must start with `ssh:`."
                        },
                        "comment": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Free-text label, e.g. the make of the key."
                        }
                    },
                    operations: [
                        {op: Operation::Read,   handler: sys_backend_skkey_read.handle_ssh_security_key_read},
                        {op: Operation::Write,  handler: sys_backend_skkey_write.handle_ssh_security_key_write},
                        {op: Operation::Delete, handler: sys_backend_skkey_delete.handle_ssh_security_key_delete}
                    ],
                    help: "Read, enrol, or remove a principal's SSH security key."
                },
                {
                    // Address one principal by mount + name. `mount` is a single
                    // path segment (e.g. `userpass`); `name` is the remainder.
                    pattern: r"identity/default-account/(?P<mount>[^/]+)/(?P<name>.+)$",
                    fields: {
                        "mount": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Auth mount the principal belongs to (e.g. userpass, approle)."
                        },
                        "name": {
                            field_type: FieldType::Str,
                            required: true,
                            description: "Principal name (username or role name)."
                        },
                        "linux": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Default login name on Linux/Unix/BSD SSH targets."
                        },
                        "macos": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Default login name on macOS SSH targets."
                        },
                        "windows": {
                            field_type: FieldType::Str,
                            required: false,
                            description: "Default login name on Windows RDP targets."
                        },
                        "windows_password": {
                            field_type: FieldType::SecretStr,
                            required: false,
                            description: "Optional password for the Windows RDP account. Omit to keep the stored value; empty string clears it. Never returned on read (only `has_windows_password`)."
                        }
                    },
                    operations: [
                        {op: Operation::Read,   handler: sys_backend_defacct_read.handle_default_account_read},
                        {op: Operation::Write,  handler: sys_backend_defacct_write.handle_default_account_write},
                        {op: Operation::Delete, handler: sys_backend_defacct_delete.handle_default_account_delete}
                    ],
                    help: "Read, set, or clear a principal's default resource accounts."
                }
            ],
            // NB: `identity/default-account/*` and `identity/ssh-security-key/*`
            // are intentionally NOT root-scoped, for the same reason.
            // The `self` sub-path must stay readable by any authenticated caller
            // (the Connect path resolves the connecting operator's accounts with
            // its own token), and `root_paths` glob matching is longest-prefix —
            // a `default-account/*` entry would swallow `default-account/self`.
            // Admin reads/writes are gated by policy on the explicit
            // mount/name paths instead. `identity/profile/*` is caller-scoped
            // for the same reason and is likewise never root-scoped.
            root_paths: ["mounts/*", "auth/*", "remount", "policy", "policy/*", "audit", "audit/*", "audit-retention", "seal", "raw/*", "revoke-prefix/*", "leases/revoke-failed", "leases/revoke-failed/*", "cache/flush", "owner/backfill", "sso/settings", "namespaces", "namespaces/*", "namespace-links", "namespace-links/*", "identity/ns-assignment", "identity/ns-assignment/*", "dos/config", "dos/stats", "dos/bans/*", "mcp/config", "mcp/transcripts", "mcp/transcripts/*", "hsm/members", "hsm/members/*", "hsm/nodes", "hsm/nodes/*", "hsm/repair", "hsm/rotate-epoch", "permission-report", "sharing-rules", "sharing-rules/*"],
            // NB: `mcp/apps/<name>/machine-waiver` is NOT listed here even
            // though it is sudo-gated: `root_paths` only supports an exact
            // path or a trailing-`*` prefix (`new_radix_from_paths` in
            // `bv-kernel-api`'s router), and the variable segment here is
            // in the middle (`mcp/apps/<name>/machine-waiver`). The two
            // waiver handlers enforce `root_privs` themselves instead --
            // see `mcp.rs`.
            unauth_paths: ["internal/ui/mounts", "internal/ui/mounts/*", "init", "seal-status", "unseal", "sso/providers"],
            help: SYSTEM_BACKEND_HELP,
        });

        backend
    }

    pub async fn handle_mount_table(
        &self,
        _backend: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let mut data: Map<String, Value> = Map::new();

        // Namespace-scoped mount table when the request carries a namespace
        // header; otherwise the root mount table.
        if let Some((uuid, path)) = self.resolve_request_namespace(_req).await? {
            let registry = self.namespace_registry()?;
            for (mount_path, logical_type, description) in registry.list_mounts(self.core.clone(), &uuid, &path).await?
            {
                data.insert(mount_path, json!({ "type": logical_type, "description": description }));
            }
            return Ok(Some(Response::data_response(Some(data))));
        }

        let mounts_router = self.core.mounts_router();
        let mounts = mounts_router.entries.read()?;

        for mount_entry in mounts.values() {
            let entry = mount_entry.read()?;
            let info: Value = json!({
                "type": entry.logical_type.clone(),
                "description": entry.description.clone(),
            });
            data.insert(entry.path.clone(), info);
        }

        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_mount(&self, _backend: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let path = req.get_data("path")?;
        let logical_type = req.get_data("type")?;
        let description = req.get_data_or_default("description")?;
        let options = req.get_data_or_default("options")?;

        let path = path.as_str().unwrap();
        let logical_type = logical_type.as_str().unwrap();
        let description = description.as_str().unwrap();

        if logical_type.is_empty() {
            return Err(RvError::ErrRequestInvalid);
        }

        let mut me = MountEntry::new(MOUNT_TABLE_TYPE, path, logical_type, description);
        me.options = options.as_map();

        match self.resolve_request_namespace(req).await? {
            Some((uuid, ns_path)) => {
                // Quota: refuse when the namespace is already at its mount cap.
                let store = self.resolve_namespace_store()?;
                if let Some(ns) = store.get_by_path(&ns_path).await? {
                    let current = self.namespace_registry()?.mount_count(&uuid);
                    crate::modules::namespace::quota::check_capacity("mounts", current, ns.quotas.max_mounts)?;
                }
                self.namespace_registry()?.mount(self.core.clone(), &uuid, &ns_path, &me).await?;
            }
            None => self.core.mount(&me).await?,
        }
        Ok(None)
    }

    pub async fn handle_unmount(&self, _backend: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let suffix = req.path.trim_start_matches("mounts/").to_string();
        if suffix.is_empty() {
            return Err(RvError::ErrRequestInvalid);
        }

        match self.resolve_request_namespace(req).await? {
            Some((uuid, ns_path)) => {
                self.namespace_registry()?.unmount(self.core.clone(), &uuid, &ns_path, &suffix).await?;
            }
            None => {
                // Read before the entry goes: credentials minted for this
                // mount (T613) are ended once it is disabled.
                let delegate = self.root_mount_identity(&suffix)?;
                self.core.unmount(&suffix).await?;
                if let Some((mount_uuid, mount_path)) = delegate {
                    return self.end_delegated_leases(&mount_uuid, &mount_path).await;
                }
            }
        }
        Ok(None)
    }

    /// The UUID and router path of the root-table mount at exactly `path`.
    fn root_mount_identity(&self, path: &str) -> Result<Option<(String, String)>, RvError> {
        let mut path = path.to_string();
        if !path.ends_with('/') {
            path.push('/');
        }
        let router = self.core.router();
        if router.matching_mount(&path)? != path {
            return Ok(None);
        }
        Ok(router.matching_mount_entry(&path)?.and_then(|e| e.read().ok().map(|e| (e.uuid.clone(), path.clone()))))
    }

    /// End the leases a disabled mount had minted credentials under
    /// (`DelegatedLeases`). The unmount stands either way; what could not be
    /// ended now is said in a warning, and stays with the lease manager.
    async fn end_delegated_leases(&self, mount_uuid: &str, mount_path: &str) -> Result<Option<Response>, RvError> {
        let sweep = self.expiration_manager()?.revoke_delegated_to_mount(mount_uuid, mount_path).await;
        if sweep.revoked > 0 {
            log::info!("disabling {mount_path} revoked {} credential(s) minted for it", sweep.revoked);
        }
        let open = sweep.deferred + sweep.skipped;
        if open == 0 {
            return Ok(None);
        }
        let warning = format!(
            "{open} credential(s) minted for {mount_path} could not be revoked now: {} are kept as revoke_failed and \
             retried (see v2/sys/leases/revoke-failed), {} were busy or unreadable and end at their TTL at the latest",
            sweep.deferred, sweep.skipped
        );
        log::warn!("{warning}");
        let mut resp = Response::default();
        resp.add_warning(&warning);
        Ok(Some(resp))
    }

    pub async fn handle_remount(&self, _backend: &dyn Backend, req: &mut Request) -> Result<Option<Response>, RvError> {
        let from = req.get_data("from")?;
        let to = req.get_data("to")?;

        let from = from.as_str().unwrap();
        let to = to.as_str().unwrap();
        if from.is_empty() || to.is_empty() {
            return Err(RvError::ErrRequestInvalid);
        }

        let from_path = sanitize_path(from);
        let to_path = sanitize_path(to);

        if let Some(me) = self.core.router().matching_mount_entry(&from_path)? {
            let mount_entry_table_type;
            {
                let mount_entry = me.read()?;

                let dst_path_match = self.core.router().matching_mount(to)?;
                if !dst_path_match.is_empty() {
                    return Err(bv_error_response_status!(409, &format!("path already in use at {dst_path_match}")));
                }

                mount_entry_table_type = mount_entry.table.clone();

                std::mem::drop(mount_entry);
            }

            match mount_entry_table_type.as_str() {
                AUTH_TABLE_TYPE => {
                    let auth_module = self.get_module::<AuthModule>("auth")?;
                    auth_module.remount_auth(&from_path, &to_path).await?;
                }
                MOUNT_TABLE_TYPE => {
                    self.core.remount(&from_path, &to_path).await?;
                }
                _ => {
                    return Err(bv_error_response_status!(409, "Unknown mount table type."));
                }
            }
        } else {
            return Err(bv_error_response_status!(409, &format!("no matching mount at {from_path}")));
        }

        Ok(None)
    }

    pub async fn handle_auth_table(
        &self,
        _backend: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let mut data: Map<String, Value> = Map::new();

        let auth_module = self.get_module::<AuthModule>("auth")?;

        let mounts = auth_module.mounts_router.entries.read()?;

        for mount_entry in mounts.values() {
            let entry = mount_entry.read()?;
            let info: Value = json!({
                "type": entry.logical_type.clone(),
                "description": entry.description.clone(),
            });
            data.insert(entry.path.clone(), info);
        }

        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_auth_enable(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let path = req.get_data("path")?;
        let logical_type = req.get_data("type")?;
        let description = req.get_data_or_default("description")?;
        let options = req.get_data_or_default("options")?;

        let path = sanitize_path(path.as_str().unwrap());
        let logical_type = logical_type.as_str().unwrap();
        let description = description.as_str().unwrap();

        if logical_type.is_empty() {
            return Err(RvError::ErrRequestInvalid);
        }

        let mut me = MountEntry::new(AUTH_TABLE_TYPE, &path, logical_type, description);

        me.options = options.as_map();

        let auth_module = self.get_module::<AuthModule>("auth")?;

        auth_module.enable_auth(&me).await?;

        Ok(None)
    }

    pub async fn handle_auth_disable(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let path = sanitize_path(req.path.trim_start_matches("auth/"));
        if path.is_empty() {
            return Err(RvError::ErrRequestInvalid);
        }

        let auth_module = self.get_module::<AuthModule>("auth")?;

        // The mount is disabled even when forgetting its principals' entity
        // aliases (T522) failed partway; the response data says so (the HTTP
        // layer does not carry `Response::warnings`).
        let warnings = auth_module.disable_auth(&path).await?;
        if warnings.is_empty() {
            return Ok(None);
        }
        let mut data = Map::new();
        data.insert("warnings".into(), json!(warnings));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_policy_list(
        &self,
        backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let policy_module = self.get_module::<PolicyModule>("policy")?;

        policy_module.handle_policy_list(backend, req).await
    }

    pub async fn handle_policy_read(
        &self,
        backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let policy_module = self.get_module::<PolicyModule>("policy")?;

        policy_module.handle_policy_read(backend, req).await
    }

    /// `GET v2/sys/policy-schema` — the `sql_*` write gate.
    pub async fn handle_policy_schema_status(
        &self,
        backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let policy_module = self.get_module::<PolicyModule>("policy")?;

        policy_module.handle_policy_schema_status(backend, req).await
    }

    pub async fn handle_policy_write(
        &self,
        backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let policy_module = self.get_module::<PolicyModule>("policy")?;

        policy_module.handle_policy_write(backend, req).await
    }

    pub async fn handle_policy_delete(
        &self,
        backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let policy_module = self.get_module::<PolicyModule>("policy")?;

        policy_module.handle_policy_delete(backend, req).await
    }

    pub async fn handle_policy_history(
        &self,
        backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let policy_module = self.get_module::<PolicyModule>("policy")?;

        policy_module.handle_policy_history(backend, req).await
    }

    pub async fn handle_policy_test(
        &self,
        backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let policy_module = self.get_module::<PolicyModule>("policy")?;

        policy_module.handle_policy_test(backend, req).await
    }

    pub async fn handle_policy_tests_read(
        &self,
        backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let policy_module = self.get_module::<PolicyModule>("policy")?;

        policy_module.handle_policy_tests_read(backend, req).await
    }

    pub async fn handle_policy_tests_write(
        &self,
        backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let policy_module = self.get_module::<PolicyModule>("policy")?;

        policy_module.handle_policy_tests_write(backend, req).await
    }

    /// Admin-only: overwrite the KV-secret owner record with a new
    /// `entity_id`. Access is gated by the usual ACL on
    /// `sys/kv-owner/transfer` — no additional handler-level
    /// authorization.
    pub async fn handle_kv_owner_transfer(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let path = req.get_data("path").ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();
        let new_owner = req
            .get_data("new_owner_entity_id")
            .ok()
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_default();

        if path.trim().is_empty() || new_owner.trim().is_empty() {
            return Err(bv_error_response_status!(400, "path and new_owner_entity_id are required"));
        }

        let identity = self.get_module::<IdentityModule>("identity")?;
        let store =
            identity.owner_store().ok_or_else(|| bv_error_response_status!(500, "owner store not initialized"))?;

        // Scope to the namespace-qualified key so a transfer performed while a
        // child namespace is active reassigns the same record the owner-read,
        // ACL, and share paths use. The admin GUI sends the mount-relative
        // path with the active namespace in the request header.
        let key = crate::modules::identity::OwnerStore::client_kv_key_for_write(
            &path,
            req.namespace_path.as_deref(),
            store.kv_keys_split().await?,
        )?
        .ok_or_else(|| bv_error_response_status!(400, "invalid KV path"))?;
        store.set_kv_owner(&key, &new_owner).await?;

        let mut data = Map::new();
        data.insert("path".into(), Value::String(path));
        data.insert("new_owner_entity_id".into(), Value::String(new_owner));
        Ok(Some(Response::data_response(Some(data))))
    }

    /// Claim ownership of an *unowned* KV secret. Refuses if the path
    /// is already owned — the admin transfer endpoint must be used to
    /// reassign an existing owner, so this cannot be used to steal a
    /// path. The new owner is the caller's `entity_id` (preferring
    /// `caller_audit_actor`'s fallback to `display_name` so root-token
    /// claims still stamp a useful actor).
    pub async fn handle_kv_owner_claim(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let path = req.get_data("path").ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();
        if path.trim().is_empty() {
            return Err(bv_error_response_status!(400, "path is required"));
        }

        let caller_id = crate::modules::identity::caller_audit_actor(req);
        if caller_id.is_empty() {
            return Err(bv_error_response_status!(400, "caller has no entity_id; cannot claim ownership"));
        }

        let identity = self.get_module::<IdentityModule>("identity")?;
        let store =
            identity.owner_store().ok_or_else(|| bv_error_response_status!(500, "owner store not initialized"))?;

        // Claim under the namespace-qualified key so the "Claim ownership"
        // action captures the record the badge/ACL/share paths read (the GUI
        // sends the mount-relative path with the active namespace header).
        let key = crate::modules::identity::OwnerStore::client_kv_key_for_write(
            &path,
            req.namespace_path.as_deref(),
            store.kv_keys_split().await?,
        )?
        .ok_or_else(|| bv_error_response_status!(400, "invalid KV path"))?;

        if let Some(existing) = store.get_kv_owner(&key).await? {
            // Refuse to overwrite. Use sys/kv-owner/transfer (admin)
            // to reassign an existing owner.
            return Err(bv_error_response_status!(
                409,
                format!("path is already owned by entity_id={}; use kv-owner/transfer to reassign", existing.entity_id)
            ));
        }

        store.set_kv_owner(&key, &caller_id).await?;

        let mut data = Map::new();
        data.insert("path".into(), Value::String(path));
        data.insert("owner_entity_id".into(), Value::String(caller_id));
        Ok(Some(Response::data_response(Some(data))))
    }

    /// Admin-only: overwrite the file-resource owner record with a
    /// new `entity_id`. Gated by the ACL on `sys/file-owner/transfer`.
    pub async fn handle_file_owner_transfer(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let id = req.get_data("id").ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();
        let new_owner = req
            .get_data("new_owner_entity_id")
            .ok()
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_default();

        if id.trim().is_empty() || new_owner.trim().is_empty() {
            return Err(bv_error_response_status!(400, "id and new_owner_entity_id are required"));
        }

        let identity = self.get_module::<IdentityModule>("identity")?;
        let store =
            identity.owner_store().ok_or_else(|| bv_error_response_status!(500, "owner store not initialized"))?;

        // Namespace-scope the key: the transfer must land on the caller's own
        // namespace's file, never on a root file that happens to share the id.
        let key =
            crate::modules::identity::owner_store::OwnerStore::scope_target_name(&id, req.namespace_path.as_deref())
                .ok_or_else(|| bv_error_response_status!(400, "invalid file id"))?;
        store.set_file_owner(&key, &new_owner).await?;

        let mut data = Map::new();
        data.insert("id".into(), Value::String(id));
        data.insert("new_owner_entity_id".into(), Value::String(new_owner));
        Ok(Some(Response::data_response(Some(data))))
    }

    /// Admin-only: overwrite the resource owner record with a new
    /// `entity_id`.
    pub async fn handle_resource_owner_transfer(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let resource =
            req.get_data("resource").ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();
        let new_owner = req
            .get_data("new_owner_entity_id")
            .ok()
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_default();

        if resource.trim().is_empty() || new_owner.trim().is_empty() {
            return Err(bv_error_response_status!(400, "resource and new_owner_entity_id are required"));
        }

        let identity = self.get_module::<IdentityModule>("identity")?;
        let store =
            identity.owner_store().ok_or_else(|| bv_error_response_status!(500, "owner store not initialized"))?;

        let key = crate::modules::identity::owner_store::OwnerStore::scope_target_name(
            &resource,
            req.namespace_path.as_deref(),
        )
        .ok_or_else(|| bv_error_response_status!(400, "invalid resource name"))?;
        store.set_resource_owner(&key, &new_owner).await?;

        let mut data = Map::new();
        data.insert("resource".into(), Value::String(resource));
        data.insert("new_owner_entity_id".into(), Value::String(new_owner));
        Ok(Some(Response::data_response(Some(data))))
    }

    /// Admin-only: transfer ownership of an asset group (the
    /// resource-group store's internal representation). Access is
    /// gated by the usual ACL on `sys/asset-group-owner/transfer`.
    pub async fn handle_asset_group_owner_transfer(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let name = req.get_data("name").ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();
        let new_owner = req
            .get_data("new_owner_entity_id")
            .ok()
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_default();

        if name.trim().is_empty() || new_owner.trim().is_empty() {
            return Err(bv_error_response_status!(400, "name and new_owner_entity_id are required"));
        }

        let module = self.get_module::<ResourceGroupModule>("resource-group")?;
        let store =
            module.store().ok_or_else(|| bv_error_response_status!(500, "resource-group store not initialized"))?;

        // The namespace's own group only; an inherited one is transferred
        // from its home namespace.
        let scope = crate::modules::resource_group::header_scope(req)?;
        store.set_owner(&name, &new_owner, &scope).await?;

        let mut data = Map::new();
        data.insert("name".into(), Value::String(name));
        data.insert("new_owner_entity_id".into(), Value::String(new_owner));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_audit_table(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let Some(broker) = self.core.audit_broker.load().as_ref().cloned() else {
            let mut data = Map::new();
            data.insert("devices".into(), Value::Array(Vec::new()));
            return Ok(Some(Response::data_response(Some(data))));
        };

        // Multi-tenancy: list only the caller's namespace devices (plus the
        // root superuser mirror, which every namespace is shown).
        let namespace = crate::modules::namespace::policy_scope::writer_namespace_path(req.headers.as_ref());
        let entries = broker.list(&namespace);
        let mut arr: Vec<Value> = Vec::with_capacity(entries.len());
        for d in entries {
            let mut m = Map::new();
            m.insert("path".into(), Value::String(d.path));
            m.insert("type".into(), Value::String(d.device_type));
            m.insert("description".into(), Value::String(d.description));
            m.insert("namespace".into(), Value::String(d.namespace));
            m.insert("mirror".into(), Value::Bool(d.mirror));
            arr.push(Value::Object(m));
        }
        let mut data = Map::new();
        data.insert("devices".into(), Value::Array(arr));
        Ok(Some(Response::data_response(Some(data))))
    }

    /// Unified audit trail. Walks every per-subsystem change-history
    /// log we already maintain — ACL policies, identity user/app
    /// groups, and asset groups (resource-group store) — and presents
    /// them as a flat newest-first list. Admin-only (gated by the ACL
    /// on `sys/audit/events`). Optional `from` / `to` bound the time
    /// window and `limit` caps response size (default 500). Without
    /// `from` the window is the [`Self::AUDIT_EVENTS_DEFAULT_WINDOW_HOURS`]
    /// hours before `to` (or before now): the read is always bounded, and
    /// the bound actually applied is returned as `from`. Over HTTP
    /// all three may travel on the query string or in the request body
    /// — the endpoint's shim in `bv-server::sys` merges both, body
    /// winning — and on the embedded and in-process paths they arrive
    /// in the body. A filter that is present but unusable (a bound that
    /// is not RFC3339, a non-numeric limit) is a 400; it is never
    /// downgraded to an unfiltered read, which is indistinguishable
    /// from a working one at the call site.
    ///
    /// Resource-metadata history lives in the resource mount's own
    /// barrier view (`hist/<name>/…`), which isn't reachable from the
    /// system backend without routing a sub-request — it's omitted
    /// from this aggregator for now. Operators can still view per-
    /// resource history via the Resources tab's History panel.
    pub async fn handle_audit_events(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        // A filter the caller *did* supply but that cannot be used is
        // rejected, not ignored. Ignoring it is what makes the Admin →
        // Audit date pickers look inert: the operator asks for a window,
        // gets the unfiltered 500 newest events back, and has no way to
        // tell the difference. Those inputs are free-text RFC3339, so a
        // half-typed bound (`2026-01-01`, no time) is the common case,
        // not an exotic one.
        //
        // `get_data` distinguishes the two situations for us:
        // `ErrRequestFieldInvalid` means the key was present with the
        // wrong JSON type, anything else means it was absent.
        let supplied = |name: &str| -> Result<Option<Value>, RvError> {
            match req.get_data(name) {
                Ok(v) => Ok(Some(v)),
                Err(RvError::ErrRequestFieldInvalid) => {
                    Err(bv_error_response_status!(400, "`{}` has the wrong type", name))
                }
                Err(_) => Ok(None),
            }
        };

        let parse_bound = |name: &str| -> Result<Option<String>, RvError> {
            let Some(raw) = supplied(name)?.and_then(|v| v.as_str().map(|s| s.to_string())).filter(|s| !s.is_empty())
            else {
                return Ok(None);
            };
            if chrono::DateTime::parse_from_rfc3339(&raw).is_err() {
                return Err(bv_error_response_status!(
                    400,
                    "`{}` must be an RFC3339 timestamp (e.g. 2026-01-01T00:00:00Z), got `{}`",
                    name,
                    raw
                ));
            }
            Ok(Some(raw))
        };
        let from = parse_bound("from")?;
        let to = parse_bound("to")?;

        // Exact-match `category` / `op` and a case-insensitive substring
        // `search`, applied before `limit` so a rare event (a share, a user
        // change) is not pushed out of the window by high-volume login and
        // access rows. Empty means "no filter"; a non-string is a 400.
        let text_filter = |name: &str| -> Result<Option<String>, RvError> {
            match supplied(name)? {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.trim().to_string()).filter(|s| !s.is_empty())),
                Some(_) => Err(bv_error_response_status!(400, "`{}` must be a string", name)),
            }
        };
        let category = text_filter("category")?;
        let op = text_filter("op")?;
        let search = text_filter("search")?.map(|s| s.to_lowercase());

        // `limit` is a JSON number from a body-bearing caller and a
        // numeric string from the HTTP query shim; both are accepted, and
        // a present-but-unusable value is refused rather than quietly
        // becoming the 500 default.
        let limit = match supplied("limit")? {
            None | Some(Value::Null) => 500,
            Some(v) => match v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok())).filter(|n| *n > 0) {
                Some(n) => n,
                None => return Err(bv_error_response_status!(400, "`limit` must be a positive integer")),
            },
        } as usize;

        // Push the `from` bound into the collection so the append-only
        // stores range-scan only the recent tail instead of reading all
        // history. Both bounds were validated above. An absent `from` is
        // not "everything": it is the default window ending at `to` (or
        // now). An unbounded read of every audit store on every call is
        // what took a 184k-row deployment's dashboard down.
        let parse_utc =
            |raw: &str| chrono::DateTime::parse_from_rfc3339(raw).ok().map(|dt| dt.with_timezone(&chrono::Utc));
        let since = match from.as_deref().and_then(parse_utc) {
            Some(explicit) => explicit,
            None => {
                let end = to.as_deref().and_then(parse_utc).unwrap_or_else(chrono::Utc::now);
                end - chrono::Duration::hours(Self::AUDIT_EVENTS_DEFAULT_WINDOW_HOURS)
            }
        };
        // The string compare below needs the same RFC3339 spelling the
        // producers write (`Utc::to_rfc3339`), so a defaulted bound is
        // rendered that way; an explicit one is kept as the caller wrote it.
        let from: String = from.unwrap_or_else(|| since.to_rfc3339());
        let (mut events, failed_sources) = self.collect_audit_events_since(since).await;

        // Sort newest-first. Timestamps are RFC3339 strings;
        // lexicographic order matches chronological for that format.
        events.sort_by(|a, b| b.ts.cmp(&a.ts));

        // Apply from/to bounds. String comparison is fine for RFC3339
        // in a common offset, which is what every producer in-tree
        // writes (`Utc::now().to_rfc3339()`); the bounds themselves were
        // validated as RFC3339 above, so a caller supplying a different
        // offset compares lexicographically rather than chronologically.
        let filtered: Vec<_> = events
            .into_iter()
            .filter(|e| {
                if e.ts < from {
                    return false;
                }
                if let Some(t) = &to {
                    if e.ts > *t {
                        return false;
                    }
                }
                if category.as_deref().is_some_and(|c| e.category != c) {
                    return false;
                }
                if op.as_deref().is_some_and(|o| e.op != o) {
                    return false;
                }
                if let Some(q) = &search {
                    let hay = format!(
                        "{} {} {} {} {} {}",
                        e.user,
                        e.machine,
                        e.target,
                        e.category,
                        e.op,
                        e.changed_fields.join(" ")
                    )
                    .to_lowercase();
                    if !hay.contains(q) {
                        return false;
                    }
                }
                true
            })
            .take(limit)
            .collect();

        let arr = Value::Array(filtered.into_iter().map(|e| e.into_value()).collect());
        let mut data = Map::new();
        data.insert("events".into(), arr);
        // The lower bound that was applied — the caller's, or the default.
        data.insert("from".into(), Value::String(from));
        // Sources that could not be read are named rather than silently
        // dropped, so an empty or short trail is not mistaken for a quiet one.
        data.insert(
            "failed_sources".into(),
            Value::Array(failed_sources.into_iter().map(|s| Value::String(s.to_string())).collect()),
        );
        Ok(Some(Response::data_response(Some(data))))
    }

    /// Window `sys/audit/events` reads when the caller gives no `from`.
    const AUDIT_EVENTS_DEFAULT_WINDOW_HOURS: i64 = 24;

    /// `GET v2/sys/audit-retention` — the effective retention, where it came
    /// from, the schedule, and the last housekeeping run. Sudo-gated.
    pub async fn handle_audit_retention_read(
        &self,
        _backend: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let (cfg, source) = audit_retention::load_config(&self.core).await?;
        let status = audit_retention::load_status(&self.core).await?;
        Ok(Some(Response::data_response(Some(Self::audit_retention_response(
            &cfg,
            source,
            &status,
            chrono::Utc::now(),
        )))))
    }

    /// `POST|PUT v2/sys/audit-retention` — change `retention_days` and/or
    /// `enabled`. A partial write keeps the other field. Values are
    /// validated, never clamped: `0`, negatives, fractions and anything over
    /// [`audit_retention::MAX_RETENTION_DAYS`] are a 400. Takes effect at the
    /// next scheduled run (00:00 UTC). Sudo-gated.
    pub async fn handle_audit_retention_write(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let supplied = |name: &str| -> Result<Option<Value>, RvError> {
            match req.get_data(name) {
                Ok(Value::Null) => Ok(None),
                Ok(v) => Ok(Some(v)),
                Err(RvError::ErrRequestFieldInvalid) => {
                    Err(bv_error_response_status!(400, "`{}` has the wrong type", name))
                }
                Err(_) => Ok(None),
            }
        };
        let retention_days = match supplied("retention_days")? {
            Some(v) => {
                Some(audit_retention::validate_retention_days(&v).map_err(|msg| bv_error_response_status!(400, msg))?)
            }
            None => None,
        };
        let enabled = match supplied("enabled")? {
            Some(Value::Bool(b)) => Some(b),
            Some(_) => return Err(bv_error_response_status!(400, "`enabled` must be a boolean")),
            None => None,
        };
        if retention_days.is_none() && enabled.is_none() {
            return Err(bv_error_response_status!(400, "supply `retention_days` and/or `enabled`"));
        }

        // A partial update needs the current record. If it cannot be read the
        // write may still replace it, but only when it states both fields —
        // otherwise the missing one would silently become the default.
        let current = match audit_retention::load_config(&self.core).await {
            Ok((cfg, _)) => cfg,
            Err(e) if retention_days.is_some() && enabled.is_some() => {
                log::warn!(
                    target: "security",
                    "audit-retention: replacing a configuration that could not be read ({e})"
                );
                audit_retention::AuditRetentionConfig::default()
            }
            Err(e) => {
                return Err(bv_error_response_status!(
                    500,
                    "the current audit retention configuration could not be read ({}); supply both `retention_days` and `enabled` to replace it",
                    e
                ))
            }
        };

        let now = chrono::Utc::now();
        let updated_by = req
            .auth
            .as_ref()
            .map(|a| a.display_name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "(unknown)".to_string());
        let next = audit_retention::AuditRetentionConfig {
            version: audit_retention::RETENTION_RECORD_VERSION,
            retention_days: retention_days.unwrap_or(current.retention_days),
            enabled: enabled.unwrap_or(current.enabled),
            updated_at: now.to_rfc3339(),
            updated_by,
        };
        audit_retention::save_config(&self.core, &next).await?;
        let status = audit_retention::load_status(&self.core).await?;
        log::info!(
            target: "security",
            "audit-retention: configuration changed by {}: retention_days {} -> {}, enabled {} -> {}; applies from the run at {}",
            next.updated_by,
            current.retention_days,
            next.retention_days,
            current.enabled,
            next.enabled,
            audit_retention::next_run_at(&status, now).to_rfc3339()
        );

        Ok(Some(Response::data_response(Some(Self::audit_retention_response(
            &next,
            audit_retention::ConfigSource::Stored,
            &status,
            now,
        )))))
    }

    fn audit_retention_response(
        cfg: &audit_retention::AuditRetentionConfig,
        source: audit_retention::ConfigSource,
        status: &audit_retention::StoredStatus,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Map<String, Value> {
        let (armed_at, last_run, status_error) = match status {
            audit_retention::StoredStatus::Missing => (Value::Null, Value::Null, Value::Null),
            audit_retention::StoredStatus::Present(st) => (
                Value::String(st.armed_at.clone()),
                st.last_run.as_ref().and_then(|r| serde_json::to_value(r).ok()).unwrap_or(Value::Null),
                Value::Null,
            ),
            audit_retention::StoredStatus::Unreadable(reason) => {
                (Value::Null, Value::Null, Value::String(reason.clone()))
            }
        };
        json!({
            "retention_days": cfg.retention_days,
            "enabled": cfg.enabled,
            "source": source.as_str(),
            "updated_at": cfg.updated_at,
            "updated_by": cfg.updated_by,
            "min_retention_days": audit_retention::MIN_RETENTION_DAYS,
            "max_retention_days": audit_retention::MAX_RETENTION_DAYS,
            "schedule": "daily at 00:00 UTC",
            "next_run_at": audit_retention::next_run_at(status, now).to_rfc3339(),
            "armed_at": armed_at,
            "last_run": last_run,
            "status_error": status_error,
            "stores": audit_retention::RETENTION_STORES.iter().map(|s| s.name).collect::<Vec<_>>(),
            // Per store: whether it follows `retention_days` or a fixed rule
            // (the MCP session transcripts), and the retention in force for
            // it now (`null`: not pruned while retention is disabled).
            "store_rules": audit_retention::RETENTION_STORES
                .iter()
                .map(|s| json!({
                    "store": s.name,
                    "rule": s.rule.as_str(),
                    "retention_days": s.rule.days(cfg.enabled.then_some(cfg.retention_days)),
                }))
                .collect::<Vec<_>>(),
        })
        .as_object()
        .cloned()
        .unwrap_or_default()
    }

    /// Gather every change-history event across the subsystems we track
    /// (ACL policies, identity user/app groups, asset groups, shares,
    /// user/role lifecycle, file/login/SSH events) into one unsorted Vec.
    /// Shared by `handle_audit_events` (which sorts / filters / serializes
    /// it) and `handle_dashboard_summary` (which counts a 24h window).
    ///
    /// Restricted to events at or after `since`; there is deliberately no
    /// unbounded form. The flat timestamp-keyed stores (user/file/login/SSH/
    /// denial/access/share) push the bound into a range scan over their
    /// keys, so they read only the recent tail; the `{name}/{seq}` history
    /// sources (policy/identity-group/asset-group) are read as one bulk
    /// subtree scan each and filtered by RFC3339 timestamp in memory.
    ///
    /// The independent per-subsystem reads run concurrently (each is its
    /// own storage round-trip), so the wall-clock cost is the slowest
    /// single source rather than their sum.
    async fn collect_audit_events_since(
        &self,
        since: chrono::DateTime<chrono::Utc>,
    ) -> (Vec<AuditEventBuilder>, Vec<&'static str>) {
        let collected = self.collect_audit_event_groups_since(since).await;
        (collected.groups.into_iter().flatten().collect(), collected.failed)
    }

    /// Index of the login-event group in
    /// [`Self::collect_audit_event_groups_since`]'s result.
    const AUDIT_GROUP_LOGINS: usize = 6;
    /// Index of the denial-event group, likewise.
    const AUDIT_GROUP_DENIALS: usize = 9;
    /// Operator-facing name of each source, in group order.
    const AUDIT_SOURCE_NAMES: [&'static str; 11] = [
        "policy",
        "identity-group",
        "asset-group",
        "share",
        "user",
        "file",
        "login",
        "ssh-ca",
        "ssh-sign",
        "denial",
        "access",
    ];

    /// The per-source form of [`Self::collect_audit_events_since`], before
    /// the groups are flattened.
    ///
    /// The dashboard needs the denial and failed-login counts alongside the
    /// total. Deriving them from the flattened Vec would mean re-matching
    /// on category strings, and re-reading the two stores (what it used to
    /// do) means two more linearizable scans for numbers this pass already
    /// holds. Indexing the group is exact and free.
    ///
    /// A source that cannot be read leaves its group empty and is named in
    /// `failed`, so a caller can say its numbers are partial instead of
    /// silently under-counting. A subsystem that is not present at all is
    /// not a failure.
    async fn collect_audit_event_groups_since(&self, since: chrono::DateTime<chrono::Utc>) -> AuditEventGroups {
        // RFC3339 cutoff for the in-memory-filtered history sources, and
        // the matching zero-padded-nanos key for the range-scanned append
        // logs (`hist_seq` keys are nanoseconds since the epoch).
        let cutoff_rfc = since.to_rfc3339();
        let since_key = Self::hist_since_key(since);
        let cutoff = cutoff_rfc.as_str();
        let skey = since_key.as_str();

        // Group order is the array order below; the two indexed by the
        // dashboard are named so a reordering cannot silently repoint them.
        #[cfg(not(feature = "sync_handler"))]
        let results: [AuditSourceResult; 11] = {
            let (policy, idgroups, assets, shares, users, files, logins, ssh_ca, ssh_sign, denials, access) = tokio::join!(
                self.collect_policy_events(cutoff),
                self.collect_identity_group_events(cutoff),
                self.collect_asset_group_events(cutoff),
                self.collect_share_events(cutoff, skey),
                self.collect_user_events(skey),
                self.collect_file_events(skey),
                self.collect_login_events(skey),
                self.collect_ssh_ca_events(skey),
                self.collect_ssh_sign_events(skey),
                self.collect_denial_events(skey),
                self.collect_access_events(skey),
            );
            [policy, idgroups, assets, shares, users, files, logins, ssh_ca, ssh_sign, denials, access]
        };

        // The sync handler build cannot use `tokio::join!`; run the
        // sources sequentially (these maybe-async methods resolve to
        // plain calls under `is_sync`).
        #[cfg(feature = "sync_handler")]
        let results: [AuditSourceResult; 11] = [
            self.collect_policy_events(cutoff),
            self.collect_identity_group_events(cutoff),
            self.collect_asset_group_events(cutoff),
            self.collect_share_events(cutoff, skey),
            self.collect_user_events(skey),
            self.collect_file_events(skey),
            self.collect_login_events(skey),
            self.collect_ssh_ca_events(skey),
            self.collect_ssh_sign_events(skey),
            self.collect_denial_events(skey),
            self.collect_access_events(skey),
        ];

        let mut failed = Vec::new();
        let mut names = Self::AUDIT_SOURCE_NAMES.into_iter();
        let groups = results.map(|result| {
            let name = names.next().unwrap_or("unknown");
            match result {
                Ok(events) => events,
                Err(reason) => {
                    log::warn!("audit events: the {name} source could not be read and is left out: {reason}");
                    failed.push(name);
                    Vec::new()
                }
            }
        });
        AuditEventGroups { groups, failed }
    }

    /// ACL policy change-history, read as one bulk subtree scan rather
    /// than a `list_history` per policy — the per-name form costs a
    /// storage round-trip per history row. The `cutoff` (when set) is
    /// applied by RFC3339 timestamp in memory.
    ///
    /// Still restricted to policies that currently exist: history outlives
    /// a deleted policy, and surfacing it here would change what the Audit
    /// page reports.
    async fn collect_policy_events(&self, cutoff: &str) -> AuditSourceResult {
        use crate::modules::policy::PolicyModule;
        use std::collections::HashMap;

        let mut events = Vec::new();
        let Ok(policy_module) = self.get_module::<PolicyModule>("policy") else {
            return Ok(events);
        };
        let store = policy_module.policy_store.load();
        let names = store
            .list_policy(crate::modules::policy::PolicyType::Acl)
            .await
            .map_err(|e| format!("the policy list could not be read: {e}"))?;
        // History keys carry the sanitized (lowercased) name; the event's
        // `target` keeps the listed spelling, as before.
        let live: HashMap<String, String> = names.into_iter().map(|n| (n.to_lowercase(), n)).collect();
        let entries =
            store.list_history_all().await.map_err(|e| format!("the policy history could not be read: {e}"))?;
        for (key_name, e) in entries {
            let Some(target) = live.get(&key_name) else { continue };
            if e.ts.as_str() >= cutoff {
                events.push(AuditEventBuilder {
                    ts: e.ts,
                    user: e.user,
                    machine: String::new(),
                    op: e.op,
                    category: "policy".into(),
                    target: target.clone(),
                    changed_fields: Vec::new(),
                    summary: String::new(),
                });
            }
        }
        Ok(events)
    }

    /// Identity group change-history, both user and app kinds. One bulk
    /// subtree scan per kind rather than a `list_history` per group; see
    /// [`Self::collect_policy_events`] for why, and for why history of a
    /// deleted group stays out of the result.
    async fn collect_identity_group_events(&self, cutoff: &str) -> AuditSourceResult {
        use crate::modules::identity::{GroupKind, IdentityModule};
        use std::collections::HashMap;

        let mut events = Vec::new();
        let Some(gs) = self.get_module::<IdentityModule>("identity").ok().and_then(|m| m.group_store()) else {
            return Ok(events);
        };
        for (kind, label) in [(GroupKind::User, "identity-group-user"), (GroupKind::App, "identity-group-app")] {
            let names = gs.list_groups(kind).await.map_err(|e| format!("the {label} list could not be read: {e}"))?;
            let live: HashMap<String, String> = names.into_iter().map(|n| (n.to_lowercase(), n)).collect();
            let entries =
                gs.list_history_all(kind).await.map_err(|e| format!("the {label} history could not be read: {e}"))?;
            for (key_name, e) in entries {
                let Some(target) = live.get(&key_name) else { continue };
                if e.ts.as_str() >= cutoff {
                    events.push(AuditEventBuilder {
                        ts: e.ts,
                        user: e.user,
                        machine: String::new(),
                        op: e.op,
                        category: label.into(),
                        target: target.clone(),
                        changed_fields: e.changed_fields,
                        summary: String::new(),
                    });
                }
            }
        }
        Ok(events)
    }

    /// Asset-group (resource-group) change-history. One bulk subtree scan
    /// rather than a `list_history` per group; see
    /// [`Self::collect_policy_events`]. Root scope only, like the policy and
    /// identity-group sources beside it.
    async fn collect_asset_group_events(&self, cutoff: &str) -> AuditSourceResult {
        use crate::modules::resource_group::ResourceGroupModule;
        use std::collections::HashMap;

        let mut events = Vec::new();
        let Some(store) = self.get_module::<ResourceGroupModule>("resource-group").ok().and_then(|m| m.store()) else {
            return Ok(events);
        };
        let names = store.list_groups("").await.map_err(|e| format!("the asset-group list could not be read: {e}"))?;
        let live: HashMap<String, String> = names.into_iter().map(|n| (n.to_lowercase(), n)).collect();
        let entries =
            store.list_history_all("").await.map_err(|e| format!("the asset-group history could not be read: {e}"))?;
        for (key_name, e) in entries {
            let Some(target) = live.get(&key_name) else { continue };
            if e.ts.as_str() >= cutoff {
                events.push(AuditEventBuilder {
                    ts: e.ts,
                    user: e.user,
                    machine: String::new(),
                    op: e.op,
                    category: "asset-group".into(),
                    target: target.clone(),
                    changed_fields: e.changed_fields,
                    summary: String::new(),
                });
            }
        }
        Ok(events)
    }

    /// Share events — grants, revokes, cascade-revokes — drawn from the
    /// flat share history view. The `actor_entity_id` is used as the
    /// event's `user` so the Audit page's EntityLabel turns it back into
    /// a login.
    ///
    /// The share history view is keyed by bare nanoseconds, so `since_key`
    /// bounds the scan to the recent tail; `cutoff` still filters by the
    /// entry's own timestamp.
    async fn collect_share_events(&self, cutoff: &str, since_key: &str) -> AuditSourceResult {
        use crate::modules::identity::IdentityModule;

        let mut events = Vec::new();
        let Some(store) = self.get_module::<IdentityModule>("identity").ok().and_then(|m| m.share_store()) else {
            return Ok(events);
        };
        let entries = store
            .list_history_since(since_key)
            .await
            .map_err(|e| format!("the share history could not be read: {e}"))?;
        for e in entries {
            if e.ts.as_str() >= cutoff {
                let target = format!("{}:{}", e.target_kind, e.target_path);
                // Include the grantee on the changed_fields row
                // so the search box matches recipient-centric
                // queries like "shared with felipe".
                let mut fields = Vec::new();
                fields.push(format!("grantee={}", e.grantee_entity_id));
                if !e.capabilities.is_empty() {
                    fields.push(format!("caps={}", e.capabilities.join(",")));
                }
                if !e.expires_at.is_empty() {
                    fields.push(format!("expires={}", e.expires_at));
                }
                events.push(AuditEventBuilder {
                    ts: e.ts,
                    user: e.actor_entity_id,
                    machine: String::new(),
                    op: e.op,
                    category: "share".into(),
                    target,
                    changed_fields: fields,
                    summary: String::new(),
                });
            }
        }
        Ok(events)
    }

    /// User / role lifecycle events. Mount distinguishes userpass
    /// (`userpass/`) from approle (`approle/`); we preserve it on the
    /// `target` so the GUI can still show "mount:name" at a glance.
    async fn collect_user_events(&self, since_key: &str) -> AuditSourceResult {
        use crate::modules::identity::IdentityModule;

        let mut events = Vec::new();
        // No identity module or no store: the subsystem is absent, which is
        // not a read failure.
        let Some(store) = self.get_module::<IdentityModule>("identity").ok().and_then(|m| m.user_audit_store()) else {
            return Ok(events);
        };
        let entries = store.list_since(since_key).await.map_err(|e| format!("the store could not be read: {e}"))?;
        for e in entries {
            let mut fields = Vec::new();
            fields.push(format!("mount={}", e.mount));
            if !e.details.is_empty() {
                fields.push(e.details.clone());
            }
            events.push(AuditEventBuilder {
                ts: e.ts,
                user: e.actor_entity_id,
                machine: String::new(),
                op: e.op,
                category: "user".into(),
                target: format!("{}{}", e.mount, e.target),
                changed_fields: fields,
                summary: String::new(),
            });
        }
        Ok(events)
    }

    /// File-resource lifecycle events. Constructed lazily from the system
    /// view (see `FileAuditStore::from_core`); a store that cannot be opened
    /// or read is reported as a failed source, not skipped.
    async fn collect_file_events(&self, since_key: &str) -> AuditSourceResult {
        let store = crate::modules::files::files_audit_store::FileAuditStore::from_core(&self.core)
            .map_err(|e| format!("the store could not be opened: {e}"))?;
        let entries = store.list_since(since_key).await.map_err(|e| format!("the store could not be read: {e}"))?;
        let mut events = Vec::new();
        for e in entries {
            let mut fields = Vec::new();
            if !e.details.is_empty() {
                fields.push(e.details.clone());
            }
            // Display the human name when present, and fall back
            // to the id so the row is never empty. The id is
            // always appended as a separate field so search still
            // matches it.
            let target = if e.name.is_empty() { e.file_id.clone() } else { e.name.clone() };
            fields.push(format!("id={}", e.file_id));
            events.push(AuditEventBuilder {
                ts: e.ts,
                user: e.actor_entity_id,
                machine: String::new(),
                op: e.op,
                category: "file".into(),
                target,
                changed_fields: fields,
                summary: String::new(),
            });
        }
        Ok(events)
    }

    /// Authentication events (successful and failed logins, logouts) from
    /// the credential backends. Lazy-from-core, reported as failed when unreadable.
    async fn collect_login_events(&self, since_key: &str) -> AuditSourceResult {
        let store = crate::modules::credential::login_audit_store::LoginAuditStore::from_core(&self.core)
            .map_err(|e| format!("the store could not be opened: {e}"))?;
        let entries = store.list_since(since_key).await.map_err(|e| format!("the store could not be read: {e}"))?;
        let mut events = Vec::new();
        for e in entries {
            let mut fields = Vec::new();
            if !e.remote_addr.is_empty() {
                fields.push(format!("from={}", e.remote_addr));
            }
            if !e.details.is_empty() {
                fields.push(e.details.clone());
            }
            events.push(AuditEventBuilder {
                ts: e.ts,
                // The principal name is the most useful "who" for a
                // login row; it is not an entity id, so the GUI
                // renders it verbatim.
                user: e.username.clone(),
                // logout entries carry action="logout"; logins map
                // to login / login-failed by success.
                machine: String::new(),
                op: match e.action.as_str() {
                    "logout" => "logout".into(),
                    _ if e.success => "login".into(),
                    _ => "login-failed".into(),
                },
                category: "login".into(),
                target: format!("{}{}", e.mount, e.username),
                changed_fields: fields,
                summary: String::new(),
            });
        }
        Ok(events)
    }

    /// Permission-denied requests from the core-level denial store.
    /// Lazy-from-core, reported as failed when unreadable. `authenticated` distinguishes an
    /// ACL rejection (valid token, insufficient policy) from a
    /// missing/invalid token — both render as op `denied`, with the
    /// reason carried in the fields column.
    async fn collect_denial_events(&self, since_key: &str) -> AuditSourceResult {
        let store = crate::modules::system::denial_audit_store::DenialAuditStore::from_core(&self.core)
            .map_err(|e| format!("the store could not be opened: {e}"))?;
        let entries = store.list_since(since_key).await.map_err(|e| format!("the store could not be read: {e}"))?;
        let mut events = Vec::new();
        for e in entries {
            let mut fields = Vec::new();
            if !e.operation.is_empty() {
                fields.push(format!("op={}", e.operation));
            }
            // `reason` is authoritative when present. Entries written
            // before the field existed fall back to the coarse
            // authenticated flag.
            fields.push(if !e.reason.is_empty() {
                format!("reason={}", e.reason)
            } else if e.authenticated {
                "reason=policy".to_string()
            } else {
                "reason=invalid-token".to_string()
            });
            if !e.remote_addr.is_empty() {
                fields.push(format!("from={}", e.remote_addr));
            }
            // SQL privilege refusals (features/sql-browser.md §3.4) name what
            // was refused, in which namespace, and for which plugin.
            if !e.capability.is_empty() {
                fields.push(format!("capability={}", e.capability));
            }
            if !e.namespace.is_empty() {
                fields.push(format!("namespace={}", e.namespace));
            }
            if !e.plugin.is_empty() {
                fields.push(format!("plugin={}", e.plugin));
            }
            events.push(AuditEventBuilder {
                ts: e.ts,
                user: e.user,
                machine: e.machine,
                op: "denied".into(),
                category: "request".into(),
                target: e.path,
                changed_fields: fields,
                summary: String::new(),
            });
        }
        Ok(events)
    }

    /// Successful data-plane requests, reconciled from each node's local
    /// `audit.log` into the replicated access store (see
    /// [`crate::modules::system::access_audit_reconciler`]). This is the
    /// success-side counterpart to `collect_denial_events`: it is why a
    /// *successful* `secret/…` read now appears on the Audit page, not
    /// only a denied one. `op` carries the operation (`read`/`write`/…)
    /// so the GUI can colour it distinctly from a denial.
    async fn collect_access_events(&self, since_key: &str) -> AuditSourceResult {
        let store = crate::modules::system::access_audit_store::AccessAuditStore::from_core(&self.core)
            .map_err(|e| format!("the store could not be opened: {e}"))?;
        let entries = store.list_since(since_key).await.map_err(|e| format!("the store could not be read: {e}"))?;
        let mut events = Vec::new();
        for e in entries {
            let mut fields = Vec::new();
            if !e.operation.is_empty() {
                fields.push(format!("op={}", e.operation));
            }
            if !e.remote_addr.is_empty() {
                fields.push(format!("from={}", e.remote_addr));
            }
            if !e.namespace.is_empty() {
                fields.push(format!("ns={}", e.namespace));
            }
            events.push(AuditEventBuilder {
                ts: e.ts,
                user: e.user,
                machine: e.machine,
                op: if e.operation.is_empty() { "read".into() } else { e.operation },
                category: "access".into(),
                target: e.path,
                changed_fields: fields,
                summary: String::new(),
            });
        }
        Ok(events)
    }

    /// Zero-padded-nanoseconds key matching the append stores' `hist_seq`
    /// format, so a time instant can bound a range scan to the recent
    /// tail of a timestamp-keyed log.
    fn hist_since_key(t: chrono::DateTime<chrono::Utc>) -> String {
        let nanos = t.timestamp_nanos_opt().unwrap_or(0).max(0) as u128;
        format!("{nanos:020}")
    }

    /// SSH CA lifecycle (create / delete of the signing CA) from the SSH
    /// engine's append store. Lazy-from-core, reported as failed when unreadable.
    async fn collect_ssh_ca_events(&self, since_key: &str) -> AuditSourceResult {
        let store = crate::modules::ssh::ssh_ca_audit_store::SshCaAuditStore::from_core(&self.core)
            .map_err(|e| format!("the store could not be opened: {e}"))?;
        let entries = store.list_since(since_key).await.map_err(|e| format!("the store could not be read: {e}"))?;
        let mut events = Vec::new();
        for e in entries {
            let mut fields = Vec::new();
            if !e.algorithm.is_empty() {
                fields.push(format!("algorithm={}", e.algorithm));
            }
            let target = if e.mount.is_empty() { "config/ca".to_string() } else { format!("{}config/ca", e.mount) };
            events.push(AuditEventBuilder {
                ts: e.ts,
                user: e.actor_entity_id,
                machine: String::new(),
                op: e.op,
                category: "ssh-ca".into(),
                target,
                changed_fields: fields,
                summary: String::new(),
            });
        }
        Ok(events)
    }

    /// SSH certificate issuance (sign/:role) from the SSH engine's append
    /// store. Lazy-from-core, skip-on-sealed.
    async fn collect_ssh_sign_events(&self, since_key: &str) -> AuditSourceResult {
        let store = crate::modules::ssh::ssh_sign_audit_store::SshSignAuditStore::from_core(&self.core)
            .map_err(|e| format!("the store could not be opened: {e}"))?;
        let entries = store.list_since(since_key).await.map_err(|e| format!("the store could not be read: {e}"))?;
        let mut events = Vec::new();
        for e in entries {
            let mut fields = Vec::new();
            if !e.principals.is_empty() {
                fields.push(format!("principals={}", e.principals));
            }
            if !e.cert_type.is_empty() {
                fields.push(format!("cert_type={}", e.cert_type));
            }
            if !e.serial.is_empty() {
                fields.push(format!("serial={}", e.serial));
            }
            if !e.algorithm.is_empty() {
                fields.push(format!("algorithm={}", e.algorithm));
            }
            let role = if e.role.is_empty() { "?".to_string() } else { e.role.clone() };
            let target = if e.mount.is_empty() { format!("sign/{role}") } else { format!("{}sign/{role}", e.mount) };
            events.push(AuditEventBuilder {
                ts: e.ts,
                user: e.actor_entity_id,
                machine: String::new(),
                op: e.op,
                category: "ssh-sign".into(),
                target,
                changed_fields: fields,
                summary: String::new(),
            });
        }
        Ok(events)
    }

    pub async fn handle_audit_enable(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let Some(broker) = self.core.audit_broker.load().as_ref().cloned() else {
            return Err(bv_error_response_status!(503, "audit broker not initialized"));
        };

        let path = req.get_data("path")?.as_str().unwrap_or("").to_string();
        let device_type = req.get_data("type").ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();
        let description =
            req.get_data("description").ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();

        // `options` is declared as FieldType::Map on the route — it
        // resolves to a `serde_json::Map` of string values. Other
        // shapes fall through to empty.
        let options: std::collections::HashMap<String, String> = req
            .get_data("options")
            .ok()
            .and_then(|v| match v {
                Value::Object(m) => Some(
                    m.iter()
                        .map(|(k, v)| {
                            (
                                k.clone(),
                                match v {
                                    Value::String(s) => s.clone(),
                                    other => other.to_string(),
                                },
                            )
                        })
                        .collect(),
                ),
                _ => None,
            })
            .unwrap_or_default();

        if path.trim().is_empty() || device_type.trim().is_empty() {
            return Err(bv_error_response_status!(400, "path and type are required"));
        }

        // Multi-tenancy: the device is scoped to the namespace named by the
        // request header (root when absent). `mirror` is a root-only superuser
        // flag that shadows every namespace's stream onto this device.
        let namespace = crate::modules::namespace::policy_scope::writer_namespace_path(req.headers.as_ref());
        let mirror = req.get_data("mirror").ok().and_then(|v| v.as_bool()).unwrap_or(false);

        let cfg = crate::audit::AuditDeviceConfig { path, device_type, description, options, namespace, mirror };
        broker.enable_device(cfg).await?;
        Ok(None)
    }

    /// Admin-only: stamp `entity_id` as the owner of every
    /// currently-unowned target in `resources` + `kv_paths`. Intended
    /// as the one-shot migration tool for deployments that were
    /// running before per-user-scoping landed — existing unowned
    /// objects are invisible to `owner`/`shared`-scoped policies until
    /// they are claimed. Never overwrites an existing owner (use the
    /// `*-owner/transfer` endpoints for that).
    ///
    /// Request fields:
    ///   `entity_id` (required, non-empty) — owner to stamp.
    ///   `resources` (optional array) — resource names.
    ///   `kv_paths` (optional array)  — KV secrets as `<mount>/<name>`
    ///                                   (`OwnerStore::client_kv_key`, T499).
    ///   `dry_run` (optional bool)    — report-only when true.
    ///
    /// Response: per-kind counts (`stamped` / `already_owned` / `invalid`).
    pub async fn handle_owner_backfill(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let entity_id =
            req.get_data("entity_id").ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();
        if entity_id.trim().is_empty() {
            return Err(bv_error_response_status!(400, "entity_id is required and must be non-empty"));
        }

        let resources: Vec<String> = req
            .get_data("resources")
            .ok()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .filter(|s| !s.trim().is_empty())
            .collect();
        let kv_paths: Vec<String> = req
            .get_data("kv_paths")
            .ok()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .filter(|s| !s.trim().is_empty())
            .collect();
        let file_ids: Vec<String> = req
            .get_data("file_ids")
            .ok()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .filter(|s| !s.trim().is_empty())
            .collect();
        let dry_run = req.get_data("dry_run").ok().and_then(|v| v.as_bool()).unwrap_or(false);

        if resources.is_empty() && kv_paths.is_empty() && file_ids.is_empty() {
            return Err(bv_error_response_status!(
                400,
                "at least one of resources, kv_paths, or file_ids must be non-empty"
            ));
        }

        let identity = self.get_module::<IdentityModule>("identity")?;
        let store =
            identity.owner_store().ok_or_else(|| bv_error_response_status!(500, "owner store not initialized"))?;

        let mut res_stamped = 0usize;
        let mut res_already = 0usize;
        let mut res_invalid: Vec<String> = Vec::new();
        for name in &resources {
            // Namespace-qualify each name the same way the kv_paths loop below
            // qualifies its paths — the admin sends mount-relative names with
            // the active namespace in the request header, and a bare key would
            // stamp the *root* resource of that name. `scope_target_name`
            // rejects names containing `/` or `..`; surface those as "invalid"
            // in the response rather than failing the whole batch.
            let Some(key) = crate::modules::identity::owner_store::OwnerStore::scope_target_name(
                name,
                req.namespace_path.as_deref(),
            ) else {
                res_invalid.push(name.clone());
                continue;
            };
            match store.get_resource_owner(&key).await? {
                Some(_) => res_already += 1,
                None => {
                    if !dry_run {
                        store.record_resource_owner_if_absent(&key, &entity_id).await?;
                    }
                    res_stamped += 1;
                }
            }
        }

        let mut kv_stamped = 0usize;
        let mut kv_already = 0usize;
        let mut kv_invalid: Vec<String> = Vec::new();
        for path in &kv_paths {
            // Namespace-qualify each supplied path (admin sends mount-relative
            // paths with the active namespace in the request header) so the
            // stamped key matches what the write/owner-read/ACL paths use.
            // `canonicalize_kv_path_scoped` returns None for malformed input
            // (empty segments, `..`, etc.); we surface those separately so the
            // operator sees exactly which paths were skipped.
            // A real run refuses a name whose key moves at the pending T499 switch (T511).
            let split = store.kv_keys_split().await?;
            let key = match dry_run {
                true => crate::modules::identity::OwnerStore::client_kv_key(path, req.namespace_path.as_deref(), split),
                false => crate::modules::identity::OwnerStore::client_kv_key_for_write(
                    path,
                    req.namespace_path.as_deref(),
                    split,
                )?,
            };
            let Some(key) = key else {
                kv_invalid.push(path.clone());
                continue;
            };
            match store.get_kv_owner(&key).await? {
                Some(_) => kv_already += 1,
                None => {
                    if !dry_run {
                        store.record_kv_owner_if_absent(&key, &entity_id).await?;
                    }
                    kv_stamped += 1;
                }
            }
        }

        let mut resources_summary = Map::new();
        resources_summary.insert("stamped".into(), Value::from(res_stamped));
        resources_summary.insert("already_owned".into(), Value::from(res_already));
        resources_summary.insert("invalid".into(), Value::Array(res_invalid.into_iter().map(Value::String).collect()));

        let mut kv_summary = Map::new();
        kv_summary.insert("stamped".into(), Value::from(kv_stamped));
        kv_summary.insert("already_owned".into(), Value::from(kv_already));
        kv_summary.insert("invalid".into(), Value::Array(kv_invalid.into_iter().map(Value::String).collect()));

        let mut file_stamped = 0usize;
        let mut file_already = 0usize;
        let mut file_invalid: Vec<String> = Vec::new();
        for id in &file_ids {
            let Some(key) =
                crate::modules::identity::owner_store::OwnerStore::scope_target_name(id, req.namespace_path.as_deref())
            else {
                file_invalid.push(id.clone());
                continue;
            };
            match store.get_file_owner(&key).await? {
                Some(_) => file_already += 1,
                None => {
                    if !dry_run {
                        store.record_file_owner_if_absent(&key, &entity_id).await?;
                    }
                    file_stamped += 1;
                }
            }
        }

        let mut files_summary = Map::new();
        files_summary.insert("stamped".into(), Value::from(file_stamped));
        files_summary.insert("already_owned".into(), Value::from(file_already));
        files_summary.insert("invalid".into(), Value::Array(file_invalid.into_iter().map(Value::String).collect()));

        let mut data = Map::new();
        data.insert("entity_id".into(), Value::String(entity_id));
        data.insert("dry_run".into(), Value::Bool(dry_run));
        data.insert("resources".into(), Value::Object(resources_summary));
        data.insert("kv".into(), Value::Object(kv_summary));
        data.insert("files".into(), Value::Object(files_summary));
        Ok(Some(Response::data_response(Some(data))))
    }

    /// Flush every in-memory cache layer (policy / token / secret).
    /// Sudo-gated via `root_paths` — callers need a token whose policies
    /// grant capability on `sys/cache/flush`. Returns 204 on success
    /// matching the pattern used by `sys/audit` disable and `sys/seal`.
    pub async fn handle_cache_flush(
        &self,
        _backend: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        self.core.flush_caches();
        Ok(None)
    }

    pub async fn handle_audit_disable(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let Some(broker) = self.core.audit_broker.load().as_ref().cloned() else {
            return Ok(None);
        };
        let path = req.get_data("path")?.as_str().unwrap_or("").to_string();
        if path.trim().is_empty() {
            return Err(bv_error_response_status!(400, "path is required"));
        }
        let namespace = crate::modules::namespace::policy_scope::writer_namespace_path(req.headers.as_ref());
        broker.disable_device(&namespace, &path).await?;
        Ok(None)
    }

    pub async fn handle_raw_read(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let path = req.get_data("path")?;

        let path = path.as_str().unwrap();

        let entry = self.core.barrier().get(path).await?;
        if entry.is_none() {
            return Ok(None);
        }

        let data = json!({
            "value": String::from_utf8_lossy(&entry.unwrap().value),
        })
        .as_object()
        .cloned();

        Ok(Some(Response::data_response(data)))
    }

    pub async fn handle_raw_write(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let path = req.get_data("path")?;
        let value = req.get_data("value")?;

        let path = path.as_str().unwrap();
        let value = value.as_str().unwrap();

        let entry = StorageEntry { key: path.to_string(), value: value.as_bytes().to_vec() };

        self.core.barrier().put(&entry).await?;

        Ok(None)
    }

    /// Storage key for the global SSO toggle. Lives in the barrier
    /// (AEAD-encrypted at rest) alongside the rest of the system
    /// backend's persisted state.
    const SSO_SETTINGS_KEY: &'static str = "core/sso/settings";

    /// Auth-backend kinds that participate in the SSO login flow.
    /// The unauth `sys/sso/providers` endpoint filters the mount
    /// table by these kinds so only federation-capable backends
    /// surface to the login screen.
    const SSO_KINDS: &'static [&'static str] = &["oidc", "saml"];

    pub async fn handle_sso_settings_read(
        &self,
        _backend: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let enabled = self.load_sso_enabled().await?;
        let mut data = Map::new();
        data.insert("enabled".into(), Value::Bool(enabled));
        Ok(Some(Response::data_response(Some(data))))
    }

    pub async fn handle_sso_settings_write(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        // `get_data` goes through the field-layer's Bool coercion,
        // which accepts true/false/"true"/"false"/1/0.
        let enabled = req
            .get_data("enabled")
            .ok()
            .and_then(|v| match v {
                Value::Bool(b) => Some(b),
                Value::String(s) => match s.to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" | "on" => Some(true),
                    "false" | "0" | "no" | "off" => Some(false),
                    _ => None,
                },
                Value::Number(n) => n.as_i64().map(|i| i != 0),
                _ => None,
            })
            .ok_or_else(|| RvError::ErrString("sso/settings: `enabled` must be a boolean".into()))?;

        let payload = json!({ "enabled": enabled });
        let entry = StorageEntry { key: Self::SSO_SETTINGS_KEY.to_string(), value: serde_json::to_vec(&payload)? };
        self.core.barrier().put(&entry).await?;
        Ok(None)
    }

    pub async fn handle_sso_providers(
        &self,
        _backend: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        // Disabled: return an empty list rather than erroring so the
        // GUI's "no providers ⇒ hide tab" branch fires naturally.
        // This keeps the unauth surface minimal — callers learn
        // "SSO is not on", not "SSO exists but is turned off".
        let enabled = self.load_sso_enabled().await?;

        let mut providers: Vec<Value> = Vec::new();
        if enabled {
            let auth_module = self.get_module::<AuthModule>("auth")?;
            let mounts = auth_module.mounts_router.entries.read()?;
            for mount_entry in mounts.values() {
                let entry = mount_entry.read()?;
                if !Self::SSO_KINDS.iter().any(|k| *k == entry.logical_type) {
                    continue;
                }
                // `entry.path` already includes the trailing slash
                // enforced by the mount layer. Strip it for a clean
                // display/API shape; the OIDC callback routes accept
                // either form.
                let mount = entry.path.trim_end_matches('/').to_string();
                // Description is the operator-facing display label
                // (set via `sys/auth/<mount>` description field). Fall
                // back to the mount path so a blank description still
                // renders something clickable.
                let name = if entry.description.trim().is_empty() { mount.clone() } else { entry.description.clone() };
                let mut row = Map::new();
                row.insert("mount".into(), Value::String(mount));
                row.insert("name".into(), Value::String(name));
                row.insert("kind".into(), Value::String(entry.logical_type.clone()));
                providers.push(Value::Object(row));
            }
            // Stable ordering for the GUI — by display name, then by mount
            // so the list doesn't jitter between reads.
            providers.sort_by(|a, b| {
                let na = a.get("name").and_then(Value::as_str).unwrap_or("");
                let nb = b.get("name").and_then(Value::as_str).unwrap_or("");
                na.cmp(nb).then_with(|| {
                    let ma = a.get("mount").and_then(Value::as_str).unwrap_or("");
                    let mb = b.get("mount").and_then(Value::as_str).unwrap_or("");
                    ma.cmp(mb)
                })
            });
        }

        let mut data = Map::new();
        data.insert("enabled".into(), Value::Bool(enabled));
        data.insert("providers".into(), Value::Array(providers));
        Ok(Some(Response::data_response(Some(data))))
    }

    async fn load_sso_enabled(&self) -> Result<bool, RvError> {
        let Some(entry) = self.core.barrier().get(Self::SSO_SETTINGS_KEY).await? else {
            return Ok(false);
        };
        let parsed: Value = serde_json::from_slice(&entry.value).unwrap_or(Value::Null);
        Ok(parsed.get("enabled").and_then(Value::as_bool).unwrap_or(false))
    }

    pub async fn handle_raw_delete(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let path = req.get_data("path")?;

        let path = path.as_str().unwrap();

        self.core.barrier().delete(path).await?;

        Ok(None)
    }

    /// `GET sys/cache/version` (exposed as `/v2/sys/cache/version`).
    ///
    /// Reports the change epoch for each mount the caller names, so a client
    /// can drop the cached listings for whichever mounts moved instead of
    /// waiting out a TTL. The HTTP shim adds the `?watch=1` long-poll and the
    /// ETag; this handler answers the point-in-time question.
    ///
    /// # Why the caller must name its topics
    ///
    /// The registry is process-global: it holds a counter for every mount in
    /// every namespace that has been written to. Returning it wholesale would
    /// tell a tenant which mounts exist elsewhere, and tell any authenticated
    /// caller which mounts in its own namespace it is not allowed to read.
    /// So there is no enumeration: a caller learns only about mount names it
    /// supplied, and a supplied name is reported only if the caller's own
    /// capabilities cover reading it. A topic the caller cannot read is
    /// **omitted**, not zeroed — a zero is a claim about the mount, and the
    /// absence of a key is not.
    ///
    /// A counter is not secret material, but it is an activity signal: "the
    /// `payroll/` mount was written to 40 times in the last hour" is worth
    /// refusing to a caller who cannot read `payroll/`.
    pub async fn handle_cache_version(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let auth = req.auth.clone().ok_or(RvError::ErrPermissionDenied)?;

        let raw = optional_param(req, "topics").as_str().unwrap_or("").to_string();
        let requested: Vec<String> = raw
            .split(',')
            .map(|t| t.trim())
            .filter(|t| !t.is_empty())
            // A topic is a mount path. Refuse anything that could only be an
            // attempt to probe something else.
            .filter(|t| t.len() <= MAX_CACHE_TOPIC_LEN && !t.contains(".."))
            .take(MAX_CACHE_TOPICS)
            .map(|t| match t.ends_with('/') {
                true => t.to_string(),
                // Mounts are stored with a trailing slash; accept either.
                false => format!("{t}/"),
            })
            .collect();

        // Same namespace resolution the capability probe uses: the epochs are
        // keyed by namespace, and the answer must be for the namespace this
        // request is actually scoped to.
        let active_ns = self.resolve_request_namespace(req).await?.map(|(_, path)| path);
        let ns = active_ns.clone().unwrap_or_default();

        let allowed: Vec<String> = if requested.is_empty() {
            Vec::new()
        } else {
            let policy_module = self.get_module::<PolicyModule>("policy")?;
            let policy_store = policy_module.policy_store.load();
            let acl: ACL = policy_store.new_acl_for_request(&auth.policies, None, &auth, active_ns.as_deref()).await?;
            let ns_prefix = match active_ns.as_deref() {
                Some(p) if !p.is_empty() => format!("{}/", p.trim_end_matches('/')),
                _ => String::new(),
            };
            requested
                .into_iter()
                .filter(|mount| {
                    // Probe the string the router would authorize, exactly as
                    // `capabilities-self` does — a namespace-bound caller's
                    // policy rules are `<ns>/`-prefixed.
                    let probe = qualify_capability_path(&ns_prefix, mount);
                    let caps = acl.capabilities(probe);
                    caps.iter().any(|c| c == "root" || c == "read" || c == "list") && !caps.iter().any(|c| c == "deny")
                })
                .collect()
        };

        let snapshot = self.core.change_epochs.snapshot_for(&ns, &allowed);
        let data = serde_json::to_value(&snapshot)?.as_object().cloned();
        Ok(Some(Response::data_response(data)))
    }

    /// `POST sys/capabilities-self` (exposed as `/v2/sys/capabilities-self`).
    ///
    /// Returns the calling token's effective capabilities on each requested
    /// path. Vault-compatible response shape: a top-level `capabilities` map
    /// (path → list of capability strings) plus per-path keys for callers
    /// that index by path directly. The GUI uses this to decide, for a
    /// resource's secret path, whether to show credential values (`read`
    /// present) or only a brokered "Connect" button (`connect` only).
    ///
    /// Probes are namespace-qualified before evaluation — see
    /// [`qualify_capability_path`]. The endpoint's whole purpose is to predict
    /// what the request pipeline will decide, so it has to evaluate the same
    /// string the pipeline will.
    pub async fn handle_capabilities_self(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let policy_module = self.get_module::<PolicyModule>("policy")?;

        let paths: Vec<String> = match req.get_data("paths") {
            Ok(Value::Array(arr)) => arr.iter().filter_map(|v| v.as_str().map(String::from)).collect(),
            Ok(Value::String(s)) => vec![s],
            _ => Vec::new(),
        };
        if paths.is_empty() {
            return Err(bv_error_response_status!(400, "`paths` must be a non-empty array"));
        }

        // The capabilities are those of the authenticated caller. An
        // unauthenticated request cannot reach a `Write` route, so `auth`
        // is present; treat its absence as deny.
        let auth = req.auth.clone().ok_or(RvError::ErrPermissionDenied)?;

        // Multi-tenancy honesty: `sys/capabilities-self` is a `sys/` path, so it
        // is exempt from `enforce_request_token_binding` and would otherwise
        // report a token's *policy* capabilities on paths inside a namespace the
        // token may not actually operate in — the GUI then enables write
        // controls the server rejects with 403 at request time. Mirror the
        // request-time binding verdict here: when the active namespace header
        // names a namespace this token cannot operate in, advertise no
        // capabilities and surface the mismatch so the UI can explain it rather
        // than let the caller walk into an opaque denial.
        let active_ns = self.resolve_request_namespace(req).await?.map(|(_, path)| path);
        // `checked`, not `resolved`: this verdict is *reported* to the client,
        // and the GUI turns `false` into "you have no allowed-namespace entry".
        // A storage error (e.g. a hiqlite read timing out on an unhealthy
        // cluster) must surface as an error, not as that claim.
        let operable = match active_ns.as_deref() {
            Some(ns_path) => {
                crate::modules::namespace::token_binding::token_operable_checked(&self.core, &auth, ns_path).await?
            }
            None => true,
        };

        if !operable {
            let (token_ns, _) = crate::modules::namespace::token_binding::binding_from_metadata(&auth.metadata);
            let mut capabilities = Map::new();
            for path in &paths {
                capabilities.insert(path.clone(), Value::Array(vec![]));
            }
            let mut data = capabilities.clone();
            data.insert("capabilities".into(), Value::Object(capabilities));
            data.insert("namespace_operable".into(), Value::Bool(false));
            data.insert("token_namespace".into(), Value::String(token_ns));
            data.insert("active_namespace".into(), Value::String(active_ns.unwrap_or_default()));
            return Ok(Some(Response::data_response(Some(data))));
        }

        let policy_store = policy_module.policy_store.load();
        let acl: ACL = policy_store.new_acl_for_request(&auth.policies, None, &auth, active_ns.as_deref()).await?;

        // Probe the path the *router* would authorize, not the one the client
        // typed. See `qualify_capability_path`: without this every mount-backed
        // probe from a namespace-bound caller reported `deny` for grants they
        // actually hold, because their policy rules are `<ns>/`-prefixed.
        let ns_prefix = match active_ns.as_deref() {
            Some(p) if !p.is_empty() => format!("{}/", p.trim_end_matches('/')),
            _ => String::new(),
        };

        let mut capabilities = Map::new();
        for path in &paths {
            let probe = qualify_capability_path(&ns_prefix, path);
            // A transfer import route answers for the item it writes, as
            // `post_auth` authorizes it. Version 1 is the API version every
            // in-process and `/v1/` request carries; at 2 a kv-v2 mount reads
            // this shape as a secret name instead.
            let probe = match policy_store.transfer_import_target(&probe, 1)? {
                Some(target) => target.acl_path(),
                None => probe,
            };
            let mut caps = acl.capabilities(probe.clone());

            // `acl.capabilities` runs an `Operation::List` dry-run, and the
            // `is_list` short-circuit in `allow_operation` defers scope
            // filtering for genuine LISTs to post-route. That makes
            // scope-gated (`scopes = ["owner"|"shared"]`) rules advertise
            // their FULL capability set here without verifying the scope.
            // For capabilities-self that over-reports: a read-only
            // share-grantee would see `update`/`delete` they cannot exercise,
            // and the GUI would then enable Edit/Delete controls the server
            // rejects with 403. Re-verify each scope-sensitive capability
            // against the real gate (`can_operate` resolves ownership and
            // active shares) and drop any the caller cannot truly perform.
            // `root`/`deny` are absolute (never scope-gated) so leave them.
            if !caps.iter().any(|c| c == "root" || c == "deny") {
                for (cap_name, op) in [
                    ("read", Operation::Read),
                    ("list", Operation::List),
                    ("update", Operation::Write),
                    ("create", Operation::Write),
                    ("delete", Operation::Delete),
                ] {
                    if caps.iter().any(|c| c == cap_name)
                        && !policy_store.can_operate(&auth, &probe, op, active_ns.as_deref()).await
                    {
                        caps.retain(|c| c != cap_name);
                    }
                }

                // `connect` needs its own pass: it maps to no `Operation`, so
                // `can_operate` cannot express it, and left unverified it was
                // the one capability that still leaked its scope-gated grant
                // unchecked. The GUI reads exactly this field to decide
                // whether to offer the Connect button, so an unverified
                // `connect` renders a control the server then refuses.
                if caps.iter().any(|c| c == "connect") {
                    let mut probe_req = Request::new(&probe);
                    probe_req.operation = Operation::Read;
                    probe_req.auth = Some(auth.clone());
                    probe_req.namespace_path = active_ns.as_deref().filter(|p| !p.is_empty()).map(String::from);
                    if !policy_store.may_connect_target(&probe_req, &probe).await {
                        caps.retain(|c| c != "connect");
                    }
                }

                // `share` (T588) has no `Operation` either; a scope-gated grant
                // is re-judged with the target's owner, groups and shares, and
                // an applying `deny` withholds it. This is the caller's
                // capability only: sharing rules and locks (T591) decide
                // whether the item itself may be shared.
                if caps.iter().any(|c| c == "share") {
                    let mut probe_req = Request::new(&probe);
                    probe_req.operation = Operation::Read;
                    probe_req.auth = Some(auth.clone());
                    probe_req.namespace_path = active_ns.as_deref().filter(|p| !p.is_empty()).map(String::from);
                    if !policy_store.may_share_path(&probe_req, &probe).await {
                        caps.retain(|c| c != "share");
                    }
                }
            }

            capabilities.insert(path.clone(), Value::Array(caps.into_iter().map(Value::String).collect()));
        }

        // Vault returns both a `capabilities` map and per-path top-level
        // keys; mirror that so existing clients work unchanged.
        let mut data = capabilities.clone();
        data.insert("capabilities".into(), Value::Object(capabilities));
        // Binding-awareness flag (see the early-return above). `true` here means
        // the token may operate in the active namespace (or the request is
        // root-scoped), so the advertised capabilities are actionable.
        data.insert("namespace_operable".into(), Value::Bool(true));
        // Report *which* namespaces those capabilities were resolved for, on this
        // branch too. These used to be set only on the not-operable early return,
        // so a successful call omitted them — and a client that defaults an absent
        // string to `""` (the GUI's `capabilities_self` does) then reported a
        // tenant session as sitting at root. Both fields carry the same meaning in
        // both branches: `""` means the root namespace, and now says so because
        // that is the answer, not because the key was missing.
        let (token_ns, _) = crate::modules::namespace::token_binding::binding_from_metadata(&auth.metadata);
        data.insert("token_namespace".into(), Value::String(token_ns));
        data.insert("active_namespace".into(), Value::String(active_ns.unwrap_or_default()));

        Ok(Some(Response::data_response(Some(data))))
    }

    /// `POST sys/namespace-transfer/{copy|move}` (exposed as
    /// `/v2/sys/namespace-transfer/{copy|move}`, T494): copy or move one
    /// resource or KV secret between namespaces with the caller's own token.
    /// Answers counts and warnings only, never a value (`transfer::run_transfer`).
    pub async fn handle_namespace_transfer(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        if req.auth.is_none() {
            return Err(RvError::ErrPermissionDenied);
        }
        let raw_op = req.get_data("op")?.as_str().unwrap_or_default().to_string();
        let op = transfer::TransferOp::parse(&raw_op)
            .ok_or_else(|| bv_error_response_status!(404, &format!("unknown transfer operation '{raw_op}'")))?;
        let body = Value::Object(req.body.clone().unwrap_or_default());
        let request: transfer::TransferRequest = serde_json::from_value(body)
            .map_err(|e| bv_error_response_status!(400, &format!("invalid namespace transfer: {e}")))?;
        // The share planner reads entities and groups directly; everything
        // else the transfer does is a request made with the caller's token.
        let identity = self.get_module::<IdentityModule>("identity").ok();
        let asset_groups = self.get_module::<ResourceGroupModule>("resource-group").ok().and_then(|m| m.store());
        let stores = identity.and_then(|m| {
            Some(transfer::IdentityStores {
                entities: m.entity_store()?,
                groups: m.group_store()?,
                owners: m.owner_store(),
                asset_groups,
                shares: m.share_store(),
            })
        });
        let result = transfer::run_transfer(self.core.as_ref(), req, op, request, stores.as_ref()).await?;
        Ok(Some(Response::data_response(serde_json::to_value(&result)?.as_object().cloned())))
    }

    /// `GET sys/dashboard/summary` — one-shot operational snapshot for
    /// the GUI Dashboard landing page. Aggregates seal state, ACL-gated
    /// secret-engine / auth-method / policy / entity counts, and — for an
    /// audit-capable caller — the precomputed audit statistics (24h totals,
    /// hourly histogram, recent activity) so the dashboard makes a single
    /// call instead of fanning out N list requests. Every count respects the
    /// caller's effective ACL and the active namespace; a caller only ever
    /// sees totals their policies permit. The audit statistics are
    /// deployment-wide and read from `sys/dashboard-stats/record`, never
    /// computed per request.
    pub async fn handle_dashboard_summary(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        use crate::modules::{identity::IdentityModule, policy::PolicyModule};

        let policy_module = self.get_module::<PolicyModule>("policy")?;
        let auth_module = self.get_module::<AuthModule>("auth")?;

        // Build the caller's ACL from their token (this is a Read route,
        // so we resolve it the same way handle_internal_ui_mounts_read
        // does rather than relying on req.auth). No policies → no mount
        // visibility.
        let Some(token_store) = auth_module.token_store.load_full() else {
            return Err(RvError::ErrPermissionDenied);
        };
        let client_ip = req.connection.as_ref().map(|c| c.client_ip()).unwrap_or_default();
        let acl: Option<ACL> = match token_store.check_token(&req.path, &req.client_token, &client_ip, false).await? {
            Some(auth) if !auth.policies.is_empty() => Some(
                policy_module
                    .policy_store
                    .load()
                    .new_acl_for_request(&auth.policies, None, &auth, req.namespace_path.as_deref())
                    .await?,
            ),
            _ => None,
        };

        // Resolve the active namespace (None == root).
        let ns = self.resolve_request_namespace(req).await?;
        let ns_path = ns.as_ref().map(|(_, p)| p.clone()).unwrap_or_default();

        // --- Mount counts (secret engines + auth methods) -------------
        // Root: walk Core's mount table gated by the caller's ACL
        // (mirrors handle_internal_ui_mounts_read). Child namespace:
        // count the registry's mounts, already tenant-scoped.
        let (mut secret_mounts, mut auth_mounts) = (0usize, 0usize);
        if let Some((uuid, path)) = ns.as_ref() {
            if let Ok(registry) = self.namespace_registry() {
                if let Ok(mounts) = registry.list_mounts(self.core.clone(), uuid, path).await {
                    for (_p, logical_type, _desc) in mounts {
                        if logical_type != "system" {
                            secret_mounts += 1;
                        }
                    }
                }
            }
        } else {
            let mounts_router = self.core.mounts_router();
            let entries = mounts_router.entries.read()?;
            for entry in entries.values() {
                let me = entry.read()?;
                let visible = acl
                    .as_ref()
                    .map(|a| {
                        if me.table == AUTH_TABLE_TYPE {
                            a.has_mount_access(&format!("{}/{}", AUTH_TABLE_TYPE, me.path))
                        } else {
                            a.has_mount_access(me.path.as_str())
                        }
                    })
                    .unwrap_or(false);
                if !visible {
                    continue;
                }
                if me.table == AUTH_TABLE_TYPE {
                    auth_mounts += 1;
                } else if me.logical_type != "system" {
                    secret_mounts += 1;
                }
            }
        }

        // --- Policy count ---------------------------------------------
        let policy_store = policy_module.policy_store.load();
        let policies = if ns_path.is_empty() {
            policy_store.list_policy(crate::modules::policy::PolicyType::Acl).await
        } else {
            policy_store.list_policy_ns(crate::modules::policy::PolicyType::Acl, &ns_path).await
        }
        .map(|v| v.len())
        .unwrap_or(0);

        // --- Entity count ---------------------------------------------
        let entities = if let Ok(identity_module) = self.get_module::<IdentityModule>("identity") {
            if let Some(es) = identity_module.entity_store() {
                if ns_path.is_empty() { es.list_entities().await } else { es.list_entities_ns(&ns_path).await }
                    .map(|v| v.len())
                    .unwrap_or(0)
            } else {
                0
            }
        } else {
            0
        };

        // --- 24h audit counters (privileged) --------------------------
        // Unlike the counts above, these are deployment-wide: they are not
        // filtered by the caller's ACL and not scoped to `ns_path`. So they are
        // only produced for a caller that can already read the audit trail
        // itself. `default` grants `sys/dashboard/summary` to every
        // authenticated token (the Dashboard is every session's landing page),
        // and without this gate that grant would hand a tenant token the
        // deployment's denial and failed-login rates — a recon signal the
        // caller cannot otherwise obtain. Omitted, not zeroed: a zero is a
        // factual claim ("nothing failed"), while an absent field lets the GUI
        // distinguish "not visible to you" and hide the tiles.
        // `ACL::capabilities` collapses a root token to the single capability
        // `"root"` rather than enumerating grants, and `sys/audit/events` is
        // sudo-gated via `root_paths` ("audit/*"), so an audit-capable operator
        // presents `sudo`. Accept all three or the admin Dashboard loses the
        // tiles it has always shown.
        let audit_caps: Vec<String> = acl.as_ref().map(|a| a.capabilities("sys/audit/events")).unwrap_or_default();
        let has_cap = |cap: &str| audit_caps.iter().any(|c| c == cap);
        // The aggregate counters keep the gate they have always had.
        let audit_visible = has_cap("root") || has_cap("sudo") || has_cap("read");
        // The rows and the per-hour histogram are a different matter: they
        // are what `sys/audit/events` itself serves (who did what, where,
        // when — the histogram used to be built in the GUI from those rows),
        // so they need exactly what that endpoint needs. It is a Read on a
        // sudo-gated root path (`root_paths: "audit/*"`): `read` *and* `sudo`,
        // or root. `read` alone gets a refusal there and must not get the 20
        // newest rows here.
        let audit_detail_visible = has_cap("root") || (has_cap("read") && has_cap("sudo"));

        let now = chrono::Utc::now();
        // The audit numbers come from the precomputed statistics record that
        // the housekeeping job refreshes every 10 minutes on the cluster's
        // elected runner (`dashboard_stats`). This handler never scans an
        // audit store: on a store of hundreds of thousands of rows that is
        // what made every Dashboard load slow and memory-hungry. Without a
        // usable record the summary says so (`audit_stats.state = "pending"`)
        // and omits the counters rather than computing them here.
        let audit_view = if audit_visible {
            let stored = dashboard_stats::load(&self.core).await;
            if let Err(e) = &stored {
                log::warn!("dashboard-stats: the stored record could not be read for the summary: {e}");
            }
            Some(dashboard_stats::SummaryAuditView::from_stored(stored, now))
        } else {
            None
        };

        // Audit-write failures have no backing store yet, so they stay on the
        // in-memory, per-node counter and are read live.
        let now_secs = now.timestamp();
        let stats = &self.core.stats;

        let mut data = json!({
            "version": "1",
            "seal": {
                "sealed": self.core.sealed(),
                "initialized": self.core.inited().await.unwrap_or(false),
            },
            "namespace": ns_path,
            "counts": {
                "secret_mounts": secret_mounts,
                "auth_mounts": auth_mounts,
                "policies": policies,
                "entities": entities,
            },
        })
        .as_object()
        .cloned()
        .unwrap_or_default();

        // Privileged blocks are added only for an audit-capable caller, so the
        // response shape itself carries the verdict (see `audit_visible`).
        // `audit_24h` / `attention` additionally require a ready record: a
        // pending one has no counts to give, and a zero would be a claim.
        if let Some(view) = audit_view {
            if let dashboard_stats::SummaryAuditView::Ready { record, .. } = &view {
                data.insert(
                    "audit_24h".to_string(),
                    json!({
                        "total": record.audit_24h_total,
                        "denied": record.audit_24h_denied,
                        "write_failures": stats.audit_write_failures_24h(now_secs),
                    }),
                );
                data.insert("attention".to_string(), json!({ "failed_logins_1h": record.failed_logins_1h }));
            }
            data.insert("audit_stats".to_string(), view.to_json(audit_detail_visible));
        }

        let data = Some(data);

        Ok(Some(Response::data_response(data)))
    }

    /// `GET v2/sys/hsm/status` — HSM seal posture for operators and the GUI.
    /// Reports the active seal provider's type and, for the HSM provider, the
    /// backend, device serial, cluster epoch, enrolled-node count, and recovery
    /// mode. Never returns secret material.
    pub async fn handle_hsm_status(
        &self,
        _backend: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let provider = self.core.seal_provider();
        let mut status = provider.status().await?;
        if let Some(obj) = status.as_object_mut() {
            obj.insert("sealed".into(), json!(self.core.sealed()));
            obj.insert("initialized".into(), json!(self.core.inited().await.unwrap_or(false)));
        }
        Ok(Some(Response::data_response(status.as_object().cloned())))
    }

    /// The HSM pool seal provider, or a 400 naming why there is none.
    fn hsm_pool_provider(&self) -> Result<Arc<dyn bv_core::seal::SealProvider>, RvError> {
        let provider = self.core.seal_provider();
        if provider.as_hsm().is_none() {
            return Err(bv_error_response_status!(400, "this vault's seal is not an HSM seal"));
        }
        Ok(provider)
    }

    /// Operator refusals from a ceremony are a 400 with the reason; storage
    /// and other failures keep their own mapping.
    fn hsm_refusal(err: RvError) -> RvError {
        match err {
            RvError::ErrHsm(_) | RvError::ErrHsmAttestationInvalid(_) | RvError::ErrHsmConfigInvalid(_) => {
                bv_error_response_status!(400, &err.to_string())
            }
            other => other,
        }
    }

    fn hsm_admin_credentials(req: &Request) -> Result<bv_core::hsm::admin::AdminCredentials, RvError> {
        let raw = req.get_data("admin_credentials").ok();
        bv_core::hsm::admin::AdminCredentials::from_json(raw.as_ref()).map_err(Self::hsm_refusal)
    }

    fn hsm_json(value: Value) -> Result<Option<Response>, RvError> {
        Ok(Some(Response::data_response(value.as_object().cloned())))
    }

    /// `GET v2/sys/hsm/members` — the seal record's pool members (sudo).
    pub async fn handle_hsm_members(
        &self,
        _backend: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let provider = self.hsm_pool_provider()?;
        let hsm = provider.as_hsm().ok_or(RvError::ErrHsmUnavailable)?;
        Self::hsm_json(hsm.hsm_members().await.map_err(Self::hsm_refusal)?)
    }

    /// `POST v2/sys/hsm/members/:name` — attest and add a member (sudo).
    pub async fn handle_hsm_member_add(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let name = req.get_data_as_str("name")?;
        let raw_bundle = req.get_data_as_str("bundle")?;
        let gateway = req.get_data("gateway").ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let admin = Self::hsm_admin_credentials(req)?;
        let bundle =
            bv_core::hsm::ceremony::AttestationBundle::decode(raw_bundle.as_bytes()).map_err(Self::hsm_refusal)?;
        let actor = crate::modules::identity::caller_audit_actor(req);
        let provider = self.hsm_pool_provider()?;
        let hsm = provider.as_hsm().ok_or(RvError::ErrHsmUnavailable)?;
        Self::hsm_json(hsm.add_member(&name, &bundle, &gateway, &admin, &actor).await.map_err(Self::hsm_refusal)?)
    }

    /// `POST v2/sys/hsm/members/:name/retire` (sudo).
    pub async fn handle_hsm_member_retire(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let name = req.get_data_as_str("name")?;
        let actor = crate::modules::identity::caller_audit_actor(req);
        let provider = self.hsm_pool_provider()?;
        let hsm = provider.as_hsm().ok_or(RvError::ErrHsmUnavailable)?;
        let barrier: &dyn crate::storage::Storage = self.core.barrier.as_ref();
        let reason = match req.get_data("reason").ok().and_then(|v| v.as_str().map(str::to_string)) {
            Some(raw) => bv_core::seal::hsm::record::RetireReason::parse(&raw).map_err(Self::hsm_refusal)?,
            None => bv_core::seal::hsm::record::RetireReason::Replaced,
        };
        let below_min = req.get_data("allow_below_min_copies").ok().and_then(|v| v.as_bool()).unwrap_or(false);
        Self::hsm_json(
            hsm.retire_member_with(&name, Some(barrier), &actor, reason, below_min).await.map_err(Self::hsm_refusal)?,
        )
    }

    /// `POST v2/sys/hsm/members/:name/reenter` — a retired member's reset device rejoins (sudo).
    pub async fn handle_hsm_member_reenter(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let name = req.get_data_as_str("name")?;
        let raw_bundle = req.get_data_as_str("bundle")?;
        let gateway = req.get_data("gateway").ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let admin = Self::hsm_admin_credentials(req)?;
        let bundle =
            bv_core::hsm::ceremony::AttestationBundle::decode(raw_bundle.as_bytes()).map_err(Self::hsm_refusal)?;
        let actor = crate::modules::identity::caller_audit_actor(req);
        let provider = self.hsm_pool_provider()?;
        let hsm = provider.as_hsm().ok_or(RvError::ErrHsmUnavailable)?;
        let barrier: &dyn crate::storage::Storage = self.core.barrier.as_ref();
        Self::hsm_json(
            hsm.reenter_member(&name, &bundle, &gateway, &admin, Some(barrier), &actor)
                .await
                .map_err(Self::hsm_refusal)?,
        )
    }

    /// `GET v2/sys/hsm/nodes` — enrolled and pending nodes (sudo).
    pub async fn handle_hsm_nodes(
        &self,
        _backend: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let provider = self.hsm_pool_provider()?;
        let hsm = provider.as_hsm().ok_or(RvError::ErrHsmUnavailable)?;
        Self::hsm_json(hsm.hsm_nodes().await.map_err(Self::hsm_refusal)?)
    }

    /// `POST v2/sys/hsm/nodes/:node_id` — enroll a node (sudo, admin credentials).
    pub async fn handle_hsm_node_enroll(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let node_id = req.get_data_as_str("node_id")?;
        let fp = req.get_data("transport_fp").ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let admin = Self::hsm_admin_credentials(req)?;
        let actor = crate::modules::identity::caller_audit_actor(req);
        let provider = self.hsm_pool_provider()?;
        let hsm = provider.as_hsm().ok_or(RvError::ErrHsmUnavailable)?;
        Self::hsm_json(hsm.enroll_node(&node_id, &fp, &admin, &actor).await.map_err(Self::hsm_refusal)?)
    }

    /// `DELETE v2/sys/hsm/nodes/:node_id` — revoke a node (sudo, admin credentials).
    pub async fn handle_hsm_node_revoke(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let node_id = req.get_data_as_str("node_id")?;
        let admin = Self::hsm_admin_credentials(req)?;
        let actor = crate::modules::identity::caller_audit_actor(req);
        let provider = self.hsm_pool_provider()?;
        let hsm = provider.as_hsm().ok_or(RvError::ErrHsmUnavailable)?;
        Self::hsm_json(hsm.revoke_node(&node_id, &admin, &actor).await.map_err(Self::hsm_refusal)?)
    }

    /// `GET v2/sys/hsm/repair` — the last repair run on this node (sudo).
    pub async fn handle_hsm_repair_status(
        &self,
        _backend: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let provider = self.hsm_pool_provider()?;
        let hsm = provider.as_hsm().ok_or(RvError::ErrHsmUnavailable)?;
        Self::hsm_json(hsm.repair_status())
    }

    /// `POST v2/sys/hsm/repair` — run the repair job now (sudo). With admin
    /// credentials it also applies pending revocations and promotes members.
    pub async fn handle_hsm_repair(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let admin = Self::hsm_admin_credentials(req)?;
        let provider = self.hsm_pool_provider()?;
        let hsm = provider.as_hsm().ok_or(RvError::ErrHsmUnavailable)?;
        let barrier: Arc<dyn crate::storage::Storage> = self.core.barrier.clone();
        let admin = if admin.is_empty() { None } else { Some(&admin) };
        let report = hsm.repair(Some(barrier), admin).await.map_err(Self::hsm_refusal)?;
        Self::hsm_json(serde_json::to_value(report)?)
    }

    /// `POST v2/sys/hsm/rotate-epoch` — new wrap keys, every set re-wrapped (sudo, admin credentials).
    pub async fn handle_hsm_rotate_epoch(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let admin = Self::hsm_admin_credentials(req)?;
        let actor = crate::modules::identity::caller_audit_actor(req);
        let provider = self.hsm_pool_provider()?;
        let hsm = provider.as_hsm().ok_or(RvError::ErrHsmUnavailable)?;
        let barrier: Arc<dyn crate::storage::Storage> = self.core.barrier.clone();
        Self::hsm_json(hsm.rotate_epoch(&admin, Some(barrier), &actor).await.map_err(Self::hsm_refusal)?)
    }

    pub async fn handle_internal_ui_mounts_read(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let policy_module = self.get_module::<PolicyModule>("policy")?;
        let auth_module = self.get_module::<AuthModule>("auth")?;

        let Some(token_store) = auth_module.token_store.load_full() else {
            return Err(RvError::ErrPermissionDenied);
        };

        let mut secret_mounts = Map::new();
        let mut auth_mounts = Map::new();

        let mut is_authed = false;

        let client_ip = req.connection.as_ref().map(|c| c.client_ip()).unwrap_or_default();
        let acl: Option<ACL> =
            if let Some(auth) = token_store.check_token(&req.path, &req.client_token, &client_ip, false).await? {
                if auth.policies.is_empty() {
                    None
                } else {
                    is_authed = true;
                    Some(
                        policy_module
                            .policy_store
                            .load()
                            .new_acl_for_request(&auth.policies, None, &auth, req.namespace_path.as_deref())
                            .await?,
                    )
                }
            } else {
                None
            };

        let has_access = |me: &MountEntry| -> bool {
            if !is_authed {
                return false;
            }

            let Some(acl) = acl.as_ref() else {
                return false;
            };

            if me.table == AUTH_TABLE_TYPE {
                acl.has_mount_access(&format!("{}/{}", AUTH_TABLE_TYPE, me.path))
            } else {
                acl.has_mount_access(me.path.as_str())
            }
        };

        // Secret-engine mounts are namespace-scoped: in a child namespace they
        // live in the namespace registry, NOT Core's (root) mount router.
        // Returning the root table here is what made the GUI believe
        // `secret/`, `resources/`, … existed in a child namespace that has no
        // such mount (child namespaces start empty) — every subsequent
        // operation then 404'd with `ErrRouterMountNotFound`. Resolve the
        // active namespace and enumerate the correct table. (Mirrors
        // `handle_mount_table` / `handle_dashboard_summary`.)
        match self.resolve_request_namespace(req).await? {
            Some((uuid, path)) => {
                // Child namespace: list the registry's tenant-scoped mounts,
                // ACL-gated like the root branch. The registry gives only
                // `(path, type, description)`, which is all this endpoint's
                // consumers (`list_mounts` / `list_auth_methods`) read.
                if let Some(acl) = acl.as_ref().filter(|_| is_authed) {
                    let registry = self.namespace_registry()?;
                    for (mount_path, logical_type, description) in
                        registry.list_mounts(self.core.clone(), &uuid, &path).await?
                    {
                        // The registry stores mount paths mount-relative
                        // (`resources/`), but a namespaced request is rewritten to
                        // `<ns>/<mount>/…` before the ACL ever sees it, and
                        // `refuse_cross_namespace_paths` forces a tenant policy to
                        // use that same `<ns>/`-prefixed form. Checking the bare
                        // path here therefore missed every rule a tenant could
                        // possibly hold, so the endpoint returned an empty mount
                        // list for every non-root principal and the GUI's
                        // mount-gated nav (Resources / Secrets / Files) collapsed
                        // to nothing. Root never saw it: `ACL::has_mount_access`
                        // short-circuits on the root policy.
                        if acl.has_mount_access(&format!("{path}/{mount_path}")) {
                            secret_mounts
                                .insert(mount_path, json!({ "type": logical_type, "description": description }));
                        }
                    }
                }
            }
            None => {
                let mounts_router = self.core.mounts_router();
                let entries = mounts_router.entries.read()?;
                for (path, entry) in entries.iter() {
                    let me = entry.read()?;
                    if has_access(&me) {
                        if is_authed {
                            secret_mounts.insert(path.clone(), Value::Object(self.mount_info(&me)));
                        } else {
                            secret_mounts.insert(
                                path.clone(),
                                json!({
                                    "type": me.logical_type.clone(),
                                    "description": me.description.clone(),
                                    "options": me.options.clone(),
                                }),
                            );
                        }
                    }
                }
            }
        }

        // Auth methods are global (not namespace-scoped) in the current
        // phases, so they always come from the root auth router regardless of
        // the active namespace.
        let entries = auth_module.mounts_router.entries.read()?;
        for (path, entry) in entries.iter() {
            let me = entry.read()?;
            if has_access(&me) {
                if is_authed {
                    auth_mounts.insert(path.clone(), Value::Object(self.mount_info(&me)));
                } else {
                    auth_mounts.insert(
                        path.clone(),
                        json!({
                            "type": me.logical_type.clone(),
                            "description": me.description.clone(),
                            "options": me.options.clone(),
                        }),
                    );
                }
            }
        }

        let data = json!({
            "secret": secret_mounts,
            "auth": auth_mounts,
        })
        .as_object()
        .cloned();

        Ok(Some(Response::data_response(data)))
    }

    pub async fn handle_internal_ui_mount_read(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let policy_module = self.get_module::<PolicyModule>("policy")?;
        let auth_module = self.get_module::<AuthModule>("auth")?;

        let path = sanitize_path(req.get_data("path")?.as_str().ok_or(RvError::ErrRequestInvalid)?);

        if auth_module.token_store.load().is_none() {
            return Err(RvError::ErrPermissionDenied);
        }

        let client_ip = req.connection.as_ref().map(|c| c.client_ip()).unwrap_or_default();
        let acl = if let Some(auth) = auth_module
            .token_store
            .load()
            .as_ref()
            .unwrap()
            .check_token(&req.path, &req.client_token, &client_ip, false)
            .await?
        {
            if auth.policies.is_empty() {
                return Err(RvError::ErrPermissionDenied);
            } else {
                policy_module
                    .policy_store
                    .load()
                    .new_acl_for_request(&auth.policies, None, &auth, req.namespace_path.as_deref())
                    .await?
            }
        } else {
            return Err(RvError::ErrPermissionDenied);
        };

        let mount_entry =
            self.core.mounts_router().router.matching_mount_entry(&path)?.ok_or(RvError::ErrPermissionDenied)?;
        let me = mount_entry.read()?;

        let full_path =
            if me.table == AUTH_TABLE_TYPE { &format!("{}/{}", AUTH_TABLE_TYPE, me.path) } else { &me.path };

        if !acl.has_mount_access(full_path) {
            return Err(RvError::ErrPermissionDenied);
        }

        let mut data = self.mount_info(&me);
        data.insert("path".to_string(), Value::String(me.path.clone()));

        Ok(Some(Response::data_response(Some(data))))
    }

    fn get_module<T: Any + Send + Sync>(&self, name: &str) -> Result<Arc<T>, RvError> {
        if let Some(module) = self.core.module_manager().get_module::<T>(name) {
            return Ok(module);
        }

        Err(RvError::ErrModuleNotFound)
    }

    fn mount_info(&self, entry: &MountEntry) -> Map<String, Value> {
        let info = json!({
            "type": entry.logical_type.clone(),
            "description": entry.description.clone(),
            "uuid": entry.uuid.clone(),
            "options": entry.options.clone(),
        })
        .as_object()
        .unwrap()
        .clone();

        info.clone()
    }

    fn resolve_namespace_store(&self) -> Result<Arc<NamespaceStore>, RvError> {
        self.core
            .module_manager()
            .get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME)
            .and_then(|m| m.store())
            .ok_or_else(|| bv_error_string!("namespace store unavailable"))
    }

    fn namespace_registry(&self) -> Result<Arc<crate::modules::namespace::NamespaceMountRegistry>, RvError> {
        self.core
            .module_manager()
            .get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME)
            .map(|m| m.registry.clone())
            .ok_or_else(|| bv_error_string!("namespace registry unavailable"))
    }

    /// Resolve the namespace a `sys/mounts*` request targets from its
    /// `X-BastionVault-Namespace` header. Returns `None` for the root
    /// namespace (operate on `Core`'s mount table) or `Some((uuid, path))` for
    /// a child namespace (operate on the per-namespace registry).
    async fn resolve_request_namespace(&self, req: &Request) -> Result<Option<(String, String)>, RvError> {
        let Some(raw) = namespace_header_from_map(req.headers.as_ref()) else {
            return Ok(None);
        };
        let raw = raw.trim().to_string();
        if raw.is_empty() {
            return Ok(None);
        }
        let store = self.resolve_namespace_store()?;
        let ns = store
            .get_by_path(&raw)
            .await?
            .ok_or_else(|| bv_error_response_status!(404, &format!("no such namespace: {raw:?}")))?;
        if ns.is_root() {
            Ok(None)
        } else {
            Ok(Some((ns.uuid, ns.path)))
        }
    }

    /// The projection `sys/namespaces/<path>` returns for one namespace.
    ///
    /// Shared with the bulk `sys/namespaces-info` listing so the two cannot
    /// drift — a namespace record read one at a time and read as part of a
    /// page must describe the same quotas.
    fn namespace_to_data(ns: &crate::modules::namespace::Namespace) -> Value {
        let q = &ns.quotas;
        json!({
            "uuid": ns.uuid,
            "path": ns.path,
            "parent_uuid": ns.parent_uuid,
            "created_at": ns.created_at,
            "child_visible_default": ns.child_visible_default,
            "quotas": {
                "max_storage_bytes": q.max_storage_bytes,
                "max_leases": q.max_leases,
                "request_rate": q.request_rate,
                "max_mounts": q.max_mounts,
                "max_entities": q.max_entities,
                "max_child_namespaces": q.max_child_namespaces,
            },
        })
    }

    fn namespace_to_response(ns: &crate::modules::namespace::Namespace) -> Response {
        Response::data_response(Self::namespace_to_data(ns).as_object().cloned())
    }

    /// `GET sys/namespaces-info` — one page of child namespaces **with their
    /// records**.
    ///
    /// `sys/namespaces` LIST returns child paths only, so the Namespaces page
    /// read every child individually: `1 + N` requests to render the table,
    /// which is exactly the shape that trips the server's per-IP abuse guard.
    /// See `features/client-request-efficiency.md`.
    ///
    /// Authorization is unchanged: this is the same root/sudo-gated surface
    /// as the LIST and the per-path READ it replaces, listing children of the
    /// caller's own namespace. It cannot reveal a namespace the caller could
    /// not already read one at a time.
    pub async fn handle_namespace_list_info(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_namespace_store()?;
        let parent = namespace_header_from_map(req.headers.as_ref()).unwrap_or_default();
        let children = store.list_children(&parent).await?;
        let page = paginate(req, children, PageLimits::new(100, 500))?;
        let mut records: Vec<Value> = Vec::with_capacity(page.keys.len());
        for child in &page.keys {
            // Children are listed relative to the parent; the store is keyed
            // by full path.
            let full = match parent.is_empty() {
                true => child.clone(),
                false => format!("{}/{}", parent.trim_end_matches('/'), child),
            };
            records.push(match store.get_by_path(&full).await {
                Ok(Some(ns)) => Self::namespace_to_data(&ns),
                // A child that fails to load still contributes a row: a
                // namespace missing from the list is a tenant the operator
                // cannot see they have.
                _ => json!({ "path": full }),
            });
        }
        Ok(Some(page_response(&page, records)))
    }

    pub async fn handle_namespace_list(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_namespace_store()?;
        // List children of the caller's namespace: the namespace named by the
        // X-BastionVault-Namespace header, defaulting to root.
        let parent = namespace_header_from_map(req.headers.as_ref()).unwrap_or_default();
        let children = store.list_children(&parent).await?;
        Ok(Some(Response::list_response(&children)))
    }

    /// `GET sys/namespaces-self` — the namespaces the **calling token** may
    /// operate in, plus the namespace it is bound to.
    ///
    /// Caller-introspecting counterpart to the root/sudo-gated `sys/namespaces`
    /// CRUD surface: a tenant principal has no grant there, so without this route
    /// it cannot discover even the namespace it just logged into, and a namespace
    /// picker either shows nothing or offers tenants the caller will be 403'd in.
    ///
    /// Membership is decided by
    /// [`token_operable_resolved`](crate::modules::namespace::token_binding::token_operable_resolved)
    /// — the exact verdict `enforce_request_token_binding` applies per request —
    /// so the list can never advertise reach the caller does not have, and a root
    /// or child-visible token correctly sees the whole subtree. The root namespace
    /// participates as the empty string, so an operable root shows up as `""`.
    ///
    /// Response: `{ namespaces: [...], token_namespace: "...", root: bool }`.
    pub async fn handle_namespaces_self(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        // A `Read` route is only reachable authenticated; treat a missing auth as
        // deny rather than as "root namespace only".
        let auth = req.auth.clone().ok_or(RvError::ErrPermissionDenied)?;
        let (token_ns, _) = crate::modules::namespace::token_binding::binding_from_metadata(&auth.metadata);
        let is_root = auth.policies.iter().any(|p| p == "root");

        // Non-namespace builds (module absent) have exactly one namespace: root.
        // Degrade to that rather than erroring — the caller only wants to know
        // what it can switch between.
        let Ok(store) = self.resolve_namespace_store() else {
            let data = json!({ "namespaces": [""], "token_namespace": "", "root": is_root }).as_object().cloned();
            return Ok(Some(Response::data_response(data)));
        };

        let mut namespaces: Vec<String> = Vec::new();
        for ns in store.list_all().await? {
            // `checked`: a storage error must fail the listing, not silently
            // drop the namespaces whose assignment could not be read.
            if crate::modules::namespace::token_binding::token_operable_checked(&self.core, &auth, &ns.path).await? {
                namespaces.push(ns.path);
            }
        }
        namespaces.sort();

        let data = json!({
            "namespaces": namespaces,
            "token_namespace": token_ns,
            "root": is_root,
        })
        .as_object()
        .cloned();
        Ok(Some(Response::data_response(data)))
    }

    /// Read the caller's *own* namespace config — the namespace named by the
    /// X-BastionVault-Namespace header, or the root namespace when the request
    /// is unscoped. This is the only route that can read the root record, which
    /// the by-path catch-all cannot reach (it requires a non-empty path).
    pub async fn handle_namespace_self_read(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_namespace_store()?;
        let path = namespace_header_from_map(req.headers.as_ref()).unwrap_or_default();
        match store.get_by_path(&path).await? {
            Some(ns) => Ok(Some(Self::namespace_to_response(&ns))),
            None => Err(bv_error_response_status!(404, &format!("no such namespace: {path:?}"))),
        }
    }

    /// Update the caller's *own* namespace config (quotas + child-visible
    /// default). Update-only: the caller's namespace always exists, so this
    /// never creates. The primary use is configuring the *root* namespace,
    /// which the by-path catch-all cannot address.
    ///
    /// Security: enabling `child_visible_default` on the root namespace grants
    /// every token minted at a root login child-visible reach into *every*
    /// descendant namespace (see `token_binding::token_may_operate`). It is
    /// deliberately default-off and gated to root/sudo callers.
    pub async fn handle_namespace_self_write(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_namespace_store()?;
        let path = namespace_header_from_map(req.headers.as_ref()).unwrap_or_default();

        let quotas = NamespaceQuotas {
            max_storage_bytes: req.get_data_or_default("max_storage_bytes")?.as_u64().unwrap_or(0),
            max_leases: req.get_data_or_default("max_leases")?.as_u64().unwrap_or(0),
            request_rate: req.get_data_or_default("request_rate")?.as_u64().unwrap_or(0),
            max_mounts: req.get_data_or_default("max_mounts")?.as_u64().unwrap_or(0),
            max_entities: req.get_data_or_default("max_entities")?.as_u64().unwrap_or(0),
            max_child_namespaces: req.get_data_or_default("max_child_namespaces")?.as_u64().unwrap_or(0),
        };
        let child_visible_default = req.get_data_or_default("child_visible_default")?.as_bool().unwrap_or(false);

        let ns = store.update(&path, Some(quotas), Some(child_visible_default)).await?;
        Ok(Some(Self::namespace_to_response(&ns)))
    }

    pub async fn handle_namespace_read(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_namespace_store()?;
        let path = req.get_data_as_str("path")?;
        match store.get_by_path(&path).await? {
            Some(ns) => Ok(Some(Self::namespace_to_response(&ns))),
            None => Err(bv_error_response_status!(404, &format!("no such namespace: {path:?}"))),
        }
    }

    pub async fn handle_namespace_write(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_namespace_store()?;
        let path = req.get_data_as_str("path")?;

        let quotas = NamespaceQuotas {
            max_storage_bytes: req.get_data_or_default("max_storage_bytes")?.as_u64().unwrap_or(0),
            max_leases: req.get_data_or_default("max_leases")?.as_u64().unwrap_or(0),
            request_rate: req.get_data_or_default("request_rate")?.as_u64().unwrap_or(0),
            max_mounts: req.get_data_or_default("max_mounts")?.as_u64().unwrap_or(0),
            max_entities: req.get_data_or_default("max_entities")?.as_u64().unwrap_or(0),
            max_child_namespaces: req.get_data_or_default("max_child_namespaces")?.as_u64().unwrap_or(0),
        };
        let child_visible_default = req.get_data_or_default("child_visible_default")?.as_bool().unwrap_or(false);

        // Create-or-update (upsert): the logical operation model has no PATCH,
        // so a Write to an existing namespace updates its quotas and
        // child_visible default; a Write to a new path creates it.
        let ns = if store.get_by_path(&path).await?.is_some() {
            store.update(&path, Some(quotas), Some(child_visible_default)).await?
        } else {
            let ns = store.create(&path, quotas, child_visible_default).await?;
            // Seed the default secret engines so a new namespace is usable out
            // of the box (otherwise it starts empty and the GUI's mount-gated
            // nav collapses). Best-effort — see `seed_default_namespace_mounts`.
            self.seed_default_namespace_mounts(&ns.uuid, &ns.path).await;
            ns
        };
        Ok(Some(Self::namespace_to_response(&ns)))
    }

    /// Secret engines mounted into every newly created namespace so it is
    /// immediately usable. Mirrors the core defaults a fresh root install
    /// receives, minus `sys/` (implicit and global — never namespaced) and the
    /// bastion-fleet engines (`rustion/`, `ssh-broker/`) which are opt-in.
    /// `pki`/`ssh` are likewise not defaults anywhere and stay per-namespace.
    const DEFAULT_NAMESPACE_MOUNTS: &'static [(&'static str, &'static str, &'static str)] = &[
        ("secret/", "kv-v2", "key/value secret storage"),
        ("resources/", "resource", "infrastructure resource storage"),
        ("files/", "files", "binary file resources (keys, certs, configs)"),
        ("resource-group/", "resource-group", "named collections of resources"),
        ("identity/", "identity", "user and application group management"),
    ];

    /// Seed a freshly created namespace with [`Self::DEFAULT_NAMESPACE_MOUNTS`].
    /// Best-effort: a single mount failure is logged and does not abort the
    /// namespace creation, so the namespace still exists and the operator can
    /// mount the remainder manually.
    async fn seed_default_namespace_mounts(&self, ns_uuid: &str, ns_path: &str) {
        let Some(module) = self.core.module_manager().get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME) else {
            log::warn!(target: "namespace", "cannot seed default mounts: namespace module unavailable");
            return;
        };
        for (path, logical_type, description) in Self::DEFAULT_NAMESPACE_MOUNTS {
            let me = crate::mount::MountEntry {
                table: crate::mount::MOUNT_TABLE_TYPE.to_string(),
                tainted: false,
                uuid: crate::utils::generate_uuid(),
                path: path.to_string(),
                logical_type: logical_type.to_string(),
                description: description.to_string(),
                ..Default::default()
            };
            if let Err(e) = module.registry.mount(self.core.clone(), ns_uuid, ns_path, &me).await {
                log::warn!(
                    target: "namespace",
                    "seeding default mount {path} in namespace {ns_path:?} failed: {e}"
                );
            }
        }
    }

    pub async fn handle_namespace_delete(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_namespace_store()?;
        let path = req.get_data_as_str("path")?;

        // Cascade-unmount: tear down the namespace's engines (and their data)
        // before removing the namespace record. Namespaces are auto-seeded with
        // default engines, so a strict "unmount everything first" guard would
        // make even an unused namespace undeletable. Child namespaces still
        // block deletion (enforced in `store.delete`). `unmount_one` clears each
        // engine's barrier view, so this destroys any secrets/resources the
        // namespace held — deleting a tenant removes the tenant's data.
        if let Some(ns) = store.get_by_path(&path).await? {
            if let Some(module) = self.core.module_manager().get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME) {
                let mounts =
                    module.registry.list_mounts(self.core.clone(), &ns.uuid, &ns.path).await.unwrap_or_default();
                for (mount_path, _type, _desc) in mounts {
                    if let Err(e) = module.registry.unmount(self.core.clone(), &ns.uuid, &ns.path, &mount_path).await {
                        log::warn!(
                            target: "namespace",
                            "cascade-unmount {mount_path} in namespace {:?} failed: {e}",
                            ns.path
                        );
                    }
                }
                module.registry.forget(&ns.uuid);
            }
        }

        // Mounts are gone now; `store.delete` still refuses the root and any
        // namespace that has child namespaces.
        store.delete(&path, 0).await?;
        Ok(None)
    }

    fn resolve_namespace_link_store(&self) -> Result<Arc<crate::modules::namespace::IdentityLinkStore>, RvError> {
        self.core
            .module_manager()
            .get_module::<NamespaceModule>(NAMESPACE_MODULE_NAME)
            .and_then(|m| m.link_store())
            .ok_or_else(|| bv_error_string!("namespace identity-link store unavailable"))
    }

    fn link_to_response(link: &crate::modules::namespace::IdentityLink) -> Response {
        let members: Vec<Value> =
            link.members.iter().map(|m| json!({ "namespace": m.namespace, "entity_id": m.entity_id })).collect();
        let data = json!({
            "id": link.id,
            "parent_namespace": link.parent_namespace,
            "label": link.label,
            "members": members,
            "created_at": link.created_at,
        })
        .as_object()
        .cloned();
        Response::data_response(data)
    }

    pub async fn handle_namespace_link_list(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let links = self.resolve_namespace_link_store()?;
        let parent = namespace_header_from_map(req.headers.as_ref()).unwrap_or_default();
        let mut ids: Vec<String> = links.list(&parent).await?.into_iter().map(|l| l.id).collect();
        ids.sort();
        Ok(Some(Response::list_response(&ids)))
    }

    pub async fn handle_namespace_link_create(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let links = self.resolve_namespace_link_store()?;
        let ns_store = self.resolve_namespace_store()?;
        let parent = namespace_header_from_map(req.headers.as_ref()).unwrap_or_default();
        let label = req.get_data("label").ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();

        let members_val = req.get_data("members")?;
        let arr = members_val.as_array().ok_or_else(|| bv_error_response_status!(400, "members must be an array"))?;
        let mut members = Vec::with_capacity(arr.len());
        for m in arr {
            let namespace = m
                .get("namespace")
                .and_then(|v| v.as_str())
                .ok_or_else(|| bv_error_response_status!(400, "each member needs a namespace"))?
                .to_string();
            let entity_id = m
                .get("entity_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| bv_error_response_status!(400, "each member needs an entity_id"))?
                .to_string();
            members.push(crate::modules::namespace::IdentityLinkMember { namespace, entity_id });
        }

        let link = links.create(&ns_store, &parent, &label, members).await?;
        Ok(Some(Self::link_to_response(&link)))
    }

    pub async fn handle_namespace_link_read(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let links = self.resolve_namespace_link_store()?;
        let parent = namespace_header_from_map(req.headers.as_ref()).unwrap_or_default();
        let id = req.get_data_as_str("id")?;
        match links.get(&parent, &id).await? {
            Some(link) => Ok(Some(Self::link_to_response(&link))),
            None => Err(bv_error_response_status!(404, &format!("no such identity link: {id:?}"))),
        }
    }

    pub async fn handle_namespace_link_delete(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let links = self.resolve_namespace_link_store()?;
        let parent = namespace_header_from_map(req.headers.as_ref()).unwrap_or_default();
        let id = req.get_data_as_str("id")?;
        links.delete(&parent, &id).await?;
        Ok(None)
    }

    fn resolve_ns_assignment_store(&self) -> Result<crate::modules::namespace::NsAssignmentStore, RvError> {
        crate::modules::namespace::NsAssignmentStore::new(&self.core)
    }

    /// Normalize a captured mount segment (e.g. `userpass`) to the
    /// trailing-slash form the login paths key on (`userpass/`), so a record
    /// written via the API is found by `enforce_login_assignment`.
    fn normalize_assignment_mount(mount: &str) -> String {
        format!("{}/", mount.trim_end_matches('/'))
    }

    fn ns_assignment_to_response(mount: &str, name: &str, namespaces: &[String], updated_at: &str) -> Response {
        let data = json!({
            "mount": mount,
            "name": name,
            "namespaces": namespaces,
            "updated_at": updated_at,
        })
        .as_object()
        .cloned();
        Response::data_response(data)
    }

    pub async fn handle_ns_assignment_list(
        &self,
        _backend: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_ns_assignment_store()?;
        let mut records = store.list().await?;
        records.sort_by(|a, b| (a.mount.as_str(), a.name.as_str()).cmp(&(b.mount.as_str(), b.name.as_str())));
        let assignments: Vec<Value> = records
            .iter()
            .map(
                |a| json!({ "mount": a.mount, "name": a.name, "namespaces": a.namespaces, "updated_at": a.updated_at }),
            )
            .collect();
        Ok(Some(Response::data_response(json!({ "assignments": assignments }).as_object().cloned())))
    }

    pub async fn handle_ns_assignment_read(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_ns_assignment_store()?;
        let mount = Self::normalize_assignment_mount(&req.get_data_as_str("mount")?);
        let name = req.get_data_as_str("name")?;
        match store.get(&mount, &name).await? {
            Some(a) => Ok(Some(Self::ns_assignment_to_response(&a.mount, &a.name, &a.namespaces, &a.updated_at))),
            // No record ⇒ unrestricted; report it explicitly (empty list) rather
            // than 404 so the GUI can render the "all namespaces" state.
            None => Ok(Some(Self::ns_assignment_to_response(&mount, &name, &[], ""))),
        }
    }

    pub async fn handle_ns_assignment_write(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_ns_assignment_store()?;
        let ns_store = self.resolve_namespace_store()?;
        let mount = Self::normalize_assignment_mount(&req.get_data_as_str("mount")?);
        let name = req.get_data_as_str("name")?;
        let namespaces: Vec<String> = req
            .get_data("namespaces")
            .ok()
            .and_then(|v| v.as_array().cloned())
            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        match store.set(&ns_store, &mount, &name, namespaces).await? {
            Some(a) => Ok(Some(Self::ns_assignment_to_response(&a.mount, &a.name, &a.namespaces, &a.updated_at))),
            None => Ok(None), // empty list cleared the restriction
        }
    }

    pub async fn handle_ns_assignment_delete(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_ns_assignment_store()?;
        let mount = Self::normalize_assignment_mount(&req.get_data_as_str("mount")?);
        let name = req.get_data_as_str("name")?;
        store.delete(&mount, &name).await?;
        Ok(None)
    }

    // ─── DoS / IP request-abuse protection ──────────────────────────────

    fn dos_config_response(cfg: &crate::dos::DosConfig) -> Response {
        Response::data_response(
            json!({
                "enabled": cfg.enabled,
                "window_secs": cfg.window_secs,
                "max_requests": cfg.max_requests,
                "auth_max_requests": cfg.auth_max_requests,
                "ban_secs": cfg.ban_secs,
                "refresh_secs": cfg.refresh_secs,
            })
            .as_object()
            .cloned(),
        )
    }

    pub async fn handle_dos_config_read(
        &self,
        _backend: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        Ok(Some(Self::dos_config_response(&self.core.dos_guard.config())))
    }

    pub async fn handle_dos_config_write(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        // Partial update: start from the live config and overlay only the
        // fields the operator supplied.
        let mut cfg = self.core.dos_guard.config();
        if let Some(v) = req.get_data("enabled").ok().and_then(|v| v.as_bool()) {
            cfg.enabled = v;
        }
        if let Some(v) = req.get_data("window_secs").ok().and_then(|v| v.as_u64()) {
            cfg.window_secs = v;
        }
        if let Some(v) = req.get_data("max_requests").ok().and_then(|v| v.as_u64()) {
            cfg.max_requests = v;
        }
        if let Some(v) = req.get_data("auth_max_requests").ok().and_then(|v| v.as_u64()) {
            cfg.auth_max_requests = v;
        }
        if let Some(v) = req.get_data("ban_secs").ok().and_then(|v| v.as_u64()) {
            cfg.ban_secs = v;
        }
        if let Some(v) = req.get_data("refresh_secs").ok().and_then(|v| v.as_u64()) {
            cfg.refresh_secs = v;
        }
        self.core.set_dos_config(cfg).await?;
        // Echo the effective (sanitized) config so the GUI reflects any clamps.
        Ok(Some(Self::dos_config_response(&self.core.dos_guard.config())))
    }

    pub async fn handle_dos_stats_read(
        &self,
        _backend: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let stats = self.core.dos_guard.stats();
        let data = serde_json::to_value(&stats)
            .map_err(|e| bv_error_string!(&format!("encode dos stats: {e}")))?
            .as_object()
            .cloned();
        Ok(Some(Response::data_response(data)))
    }

    pub async fn handle_dos_ban_write(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let ip_str = req.get_data_as_str("ip")?;
        let ip: std::net::IpAddr =
            ip_str.parse().map_err(|_| bv_error_response_status!(400, &format!("invalid IP address: {ip_str}")))?;
        // Default the TTL to the configured ban duration, or 300s if auto-ban
        // is disabled (ban_secs == 0) so a manual ban still has an effect.
        let cfg_ban = self.core.dos_guard.config().ban_secs;
        let ttl = req.get_data("ttl_secs").ok().and_then(|v| v.as_u64()).filter(|&t| t > 0).unwrap_or(if cfg_ban > 0 {
            cfg_ban
        } else {
            300
        });
        let reason = req.get_data_as_str("reason").unwrap_or_else(|_| "manually banned by operator".to_string());
        self.core.dos_manual_ban(ip, ttl, &reason).await?;
        Ok(Some(Response::data_response(
            json!({ "ip": ip_str, "banned": true, "ttl_secs": ttl, "reason": reason }).as_object().cloned(),
        )))
    }

    pub async fn handle_dos_unban_delete(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let ip_str = req.get_data_as_str("ip")?;
        let ip: std::net::IpAddr =
            ip_str.parse().map_err(|_| bv_error_response_status!(400, &format!("invalid IP address: {ip_str}")))?;
        let existed = self.core.dos_unban(ip).await?;
        Ok(Some(Response::data_response(json!({ "ip": ip_str, "unbanned": existed }).as_object().cloned())))
    }

    fn resolve_default_account_store(&self) -> Result<crate::modules::identity::DefaultResourceAccountStore, RvError> {
        crate::modules::identity::DefaultResourceAccountStore::new(&self.core)
    }

    /// Build a default-account response. The Windows password is **never**
    /// echoed as plaintext on admin/list reads — only `has_windows_password` is
    /// surfaced. `reveal_password` is `Some` exactly on the caller-scoped `self`
    /// path, where the connect host needs the value to inject it.
    fn default_account_to_response(
        rec: Option<&crate::modules::identity::DefaultResourceAccount>,
        echo_mount: &str,
        echo_name: &str,
        reveal_password: bool,
    ) -> Response {
        let mut data = serde_json::Map::new();
        match rec {
            Some(a) => {
                data.insert("mount".into(), Value::String(a.mount.clone()));
                data.insert("name".into(), Value::String(a.name.clone()));
                data.insert("linux".into(), Value::String(a.linux.clone()));
                data.insert("macos".into(), Value::String(a.macos.clone()));
                data.insert("windows".into(), Value::String(a.windows.clone()));
                data.insert("has_windows_password".into(), Value::Bool(a.has_windows_password()));
                data.insert("updated_at".into(), Value::String(a.updated_at.clone()));
                if reveal_password {
                    data.insert("windows_password".into(), Value::String(a.windows_password.clone()));
                }
            }
            None => {
                // No record ⇒ unconfigured; report explicitly (empty fields)
                // rather than 404 so the GUI renders an editable empty form.
                data.insert("mount".into(), Value::String(echo_mount.to_string()));
                data.insert("name".into(), Value::String(echo_name.to_string()));
                data.insert("linux".into(), Value::String(String::new()));
                data.insert("macos".into(), Value::String(String::new()));
                data.insert("windows".into(), Value::String(String::new()));
                data.insert("has_windows_password".into(), Value::Bool(false));
                data.insert("updated_at".into(), Value::String(String::new()));
                if reveal_password {
                    data.insert("windows_password".into(), Value::String(String::new()));
                }
            }
        }
        Response::data_response(Some(data))
    }

    pub async fn handle_default_account_list(
        &self,
        _backend: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_default_account_store()?;
        let mut records = store.list().await?;
        records.sort_by(|a, b| (a.mount.as_str(), a.name.as_str()).cmp(&(b.mount.as_str(), b.name.as_str())));
        let accounts: Vec<Value> = records
            .iter()
            .map(|a| {
                // List never reveals stored passwords — only their presence.
                json!({
                    "mount": a.mount,
                    "name": a.name,
                    "linux": a.linux,
                    "macos": a.macos,
                    "windows": a.windows,
                    "has_windows_password": a.has_windows_password(),
                    "updated_at": a.updated_at,
                })
            })
            .collect();
        Ok(Some(Response::data_response(json!({ "accounts": accounts }).as_object().cloned())))
    }

    pub async fn handle_default_account_read(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_default_account_store()?;
        let mount = Self::normalize_assignment_mount(&req.get_data_as_str("mount")?);
        let name = req.get_data_as_str("name")?;
        let rec = store.get(&mount, &name).await?;
        // Admin read: password masked (has_windows_password only).
        Ok(Some(Self::default_account_to_response(rec.as_ref(), &mount, &name, false)))
    }

    pub async fn handle_default_account_write(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_default_account_store()?;
        let mount = Self::normalize_assignment_mount(&req.get_data_as_str("mount")?);
        let name = req.get_data_as_str("name")?;
        let linux = req.get_data_as_str("linux").unwrap_or_default();
        let macos = req.get_data_as_str("macos").unwrap_or_default();
        let windows = req.get_data_as_str("windows").unwrap_or_default();
        // Password write-preserve semantics: the field is only changed when the
        // request explicitly carries `windows_password` (empty string clears
        // it). Omitting the key keeps whatever is stored, so re-saving the
        // record without re-typing the password does not wipe it.
        let windows_password = match req.get_data("windows_password") {
            Ok(v) => v.as_str().unwrap_or("").to_string(),
            Err(_) => store.get(&mount, &name).await?.map(|a| a.windows_password).unwrap_or_default(),
        };
        let rec = store.set(&mount, &name, &linux, &macos, &windows, &windows_password).await?;
        match rec {
            // Echo back masked (never the plaintext that was just written).
            Some(a) => Ok(Some(Self::default_account_to_response(Some(&a), &mount, &name, false))),
            None => Ok(None), // all-empty cleared the record
        }
    }

    pub async fn handle_default_account_delete(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_default_account_store()?;
        let mount = Self::normalize_assignment_mount(&req.get_data_as_str("mount")?);
        let name = req.get_data_as_str("name")?;
        store.delete(&mount, &name).await?;
        Ok(None)
    }

    /// Resolve the *calling* principal's own default accounts from the request
    /// token. Tries, in order: the `(mount_path, username)` stamped at login
    /// (userpass / ferrogate fast path), then every alias on the caller's
    /// identity entity (covers approle / OIDC / SAML / cert — any entity-backed
    /// login). The first principal with a record wins. When nothing is on file
    /// the response carries empty fields and the Connect path fails closed.
    ///
    /// This is the only path that reveals the stored Windows password, and only
    /// ever the caller's *own* — the connect host injects it into the RDP
    /// session. The endpoint is caller-scoped (not root), so a token can read
    /// only its own record.
    pub async fn handle_default_account_self(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let (candidates, existing) = self.self_default_account(req).await?;
        if let Some(a) = existing {
            return Ok(Some(Self::default_account_to_response(Some(&a), &a.mount, &a.name, true)));
        }

        // Nothing on file — echo the best-known principal for context.
        let (em, en) = candidates.first().cloned().unwrap_or_default();
        Ok(Some(Self::default_account_to_response(None, &em, &en, true)))
    }

    /// The `(mount, name)` principals the calling token may own a default
    /// resource account under, in priority order.
    ///
    /// Mounts are normalized to the trailing-slash form the admin write path
    /// keys on. Order matters: the first candidate is the one a *new* record is
    /// created under, and the first candidate with an existing record is the
    /// one that resolves at connect time.
    pub(crate) async fn self_default_account_candidates(
        &self,
        req: &Request,
    ) -> Result<Vec<(String, String)>, RvError> {
        let auth_module = self.get_module::<AuthModule>("auth")?;
        let Some(token_store) = auth_module.token_store.load_full() else {
            return Err(RvError::ErrPermissionDenied);
        };
        let client_ip = req.connection.as_ref().map(|c| c.client_ip()).unwrap_or_default();
        let auth = token_store
            .check_token(&req.path, &req.client_token, &client_ip, false)
            .await?
            .ok_or(RvError::ErrPermissionDenied)?;

        let mut candidates: Vec<(String, String)> = Vec::new();
        let push = |c: &mut Vec<(String, String)>, mount: &str, name: &str| {
            if !mount.trim().is_empty() && !name.trim().is_empty() {
                let m = Self::normalize_assignment_mount(mount);
                if !c.iter().any(|(em, en)| em == &m && en == name) {
                    c.push((m, name.to_string()));
                }
            }
        };

        // 1) Fast path: backends that stamp mount_path + username.
        if let (Some(mp), Some(un)) = (auth.metadata.get("mount_path"), auth.metadata.get("username")) {
            push(&mut candidates, mp, un);
        }

        // 2) General path: every alias on the caller's identity entity.
        if let Some(eid) = auth.metadata.get("entity_id").filter(|s| !s.is_empty()) {
            if let Ok(identity) = self.get_module::<IdentityModule>("identity") {
                if let Some(entity_store) = identity.entity_store() {
                    if let Some(entity) = entity_store.get_entity(eid).await? {
                        push(&mut candidates, &entity.primary_mount, &entity.primary_name);
                        for alias in &entity.aliases {
                            push(&mut candidates, &alias.mount, &alias.name);
                        }
                    }
                }
            }
        }

        Ok(candidates)
    }

    /// The caller's candidate principals plus the first one that already has a
    /// default-account record on file (`None` when the caller has none).
    pub(crate) async fn self_default_account(
        &self,
        req: &Request,
    ) -> Result<(Vec<(String, String)>, Option<crate::modules::identity::DefaultResourceAccount>), RvError> {
        let candidates = self.self_default_account_candidates(req).await?;
        let store = self.resolve_default_account_store()?;
        for (mount, name) in &candidates {
            if let Some(a) = store.get(mount, name).await? {
                return Ok((candidates, Some(a)));
            }
        }
        Ok((candidates, None))
    }

    /// Set the *calling* principal's own default resource accounts.
    ///
    /// The caller-scoped sibling of [`Self::handle_default_account_write`]. It
    /// resolves the principal from the request token exactly like the `self`
    /// read, so a token can only ever rewrite its own record — the `{mount}` /
    /// `{name}` admin route stays the only way to touch someone else's.
    ///
    /// Every field is **write-preserve**: one that is absent from the body
    /// keeps its stored value, and an explicit empty string clears it. That
    /// makes a partial update (say, only the Windows login name) safe, and it
    /// means re-saving the form without re-typing the stored Windows RDP
    /// password does not wipe it. Clearing every field deletes the record,
    /// returning the principal to "unconfigured".
    ///
    /// The response is masked like the admin read — the stored Windows password
    /// is reported only as `has_windows_password`, never echoed back.
    pub async fn handle_default_account_self_write(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let (candidates, existing) = self.self_default_account(req).await?;
        // Update the record that already exists; otherwise create one under the
        // highest-priority principal, which is what the `self` read resolves.
        let (mount, name) = match (&existing, candidates.first()) {
            (Some(a), _) => (a.mount.clone(), a.name.clone()),
            (None, Some((m, n))) => (m.clone(), n.clone()),
            (None, None) => {
                return Err(bv_error_response_status!(
                    400,
                    "this token has no identity principal to attach a default resource account to"
                ))
            }
        };

        let field = |key: &str, stored: &str| -> Result<String, RvError> {
            match req.get_data(key) {
                Ok(v) => Ok(v.as_str().ok_or(RvError::ErrRequestFieldInvalid)?.to_string()),
                Err(_) => Ok(stored.to_string()),
            }
        };
        let stored = existing.unwrap_or_default();
        let linux = field("linux", &stored.linux)?;
        let macos = field("macos", &stored.macos)?;
        let windows = field("windows", &stored.windows)?;
        let windows_password = field("windows_password", &stored.windows_password)?;

        let store = self.resolve_default_account_store()?;
        let rec = store.set(&mount, &name, &linux, &macos, &windows, &windows_password).await?;

        Ok(Some(Self::default_account_to_response(rec.as_ref(), &mount, &name, false)))
    }

    // ── SSH security keys (features/connect-mfa-and-fido2-ssh.md) ────

    fn resolve_ssh_security_key_store(&self) -> Result<crate::modules::identity::SshSecurityKeyStore, RvError> {
        crate::modules::identity::SshSecurityKeyStore::new(&self.core)
    }

    /// Render an enrolment record. Everything here is public material (a
    /// public key and a CTAP credential handle), so unlike the default-account
    /// response there is nothing to mask — the admin and self views are
    /// identical.
    fn ssh_security_key_to_response(
        rec: Option<&crate::modules::identity::SshSecurityKey>,
        echo_mount: &str,
        echo_name: &str,
    ) -> Response {
        let mut data = serde_json::Map::new();
        match rec {
            Some(k) => {
                data.insert("mount".into(), Value::String(k.mount.clone()));
                data.insert("name".into(), Value::String(k.name.clone()));
                data.insert("enrolled".into(), Value::Bool(true));
                data.insert("algorithm".into(), Value::String(k.algorithm.clone()));
                data.insert("public_key".into(), Value::String(k.public_key.clone()));
                data.insert("credential_id".into(), Value::String(k.credential_id.clone()));
                data.insert("application".into(), Value::String(k.application.clone()));
                data.insert("comment".into(), Value::String(k.comment.clone()));
                data.insert("updated_at".into(), Value::String(k.updated_at.clone()));
            }
            None => {
                // Not enrolled ⇒ report explicitly rather than 404, so the GUI
                // renders an "enrol a key" form instead of an error.
                data.insert("mount".into(), Value::String(echo_mount.to_string()));
                data.insert("name".into(), Value::String(echo_name.to_string()));
                data.insert("enrolled".into(), Value::Bool(false));
                data.insert("algorithm".into(), Value::String(String::new()));
                data.insert("public_key".into(), Value::String(String::new()));
                data.insert("credential_id".into(), Value::String(String::new()));
                data.insert("application".into(), Value::String(String::new()));
                data.insert("comment".into(), Value::String(String::new()));
                data.insert("updated_at".into(), Value::String(String::new()));
            }
        }
        Response::data_response(Some(data))
    }

    pub async fn handle_ssh_security_key_list(
        &self,
        _backend: &dyn Backend,
        _req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_ssh_security_key_store()?;
        let mut records = store.list().await?;
        records.sort_by(|a, b| (a.mount.as_str(), a.name.as_str()).cmp(&(b.mount.as_str(), b.name.as_str())));
        let keys: Vec<Value> = records
            .iter()
            .map(|k| {
                json!({
                    "mount": k.mount,
                    "name": k.name,
                    "algorithm": k.algorithm,
                    "public_key": k.public_key,
                    "application": k.application,
                    "comment": k.comment,
                    "updated_at": k.updated_at,
                })
            })
            .collect();
        Ok(Some(Response::data_response(json!({ "keys": keys }).as_object().cloned())))
    }

    pub async fn handle_ssh_security_key_read(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_ssh_security_key_store()?;
        let mount = Self::normalize_assignment_mount(&req.get_data_as_str("mount")?);
        let name = req.get_data_as_str("name")?;
        let rec = store.get(&mount, &name).await?;
        Ok(Some(Self::ssh_security_key_to_response(rec.as_ref(), &mount, &name)))
    }

    pub async fn handle_ssh_security_key_write(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_ssh_security_key_store()?;
        let mount = Self::normalize_assignment_mount(&req.get_data_as_str("mount")?);
        let name = req.get_data_as_str("name")?;
        self.write_ssh_security_key(&store, req, &mount, &name).await
    }

    pub async fn handle_ssh_security_key_delete(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let store = self.resolve_ssh_security_key_store()?;
        let mount = Self::normalize_assignment_mount(&req.get_data_as_str("mount")?);
        let name = req.get_data_as_str("name")?;
        store.delete(&mount, &name).await?;
        Ok(None)
    }

    /// Resolve the *calling* principal's own enrolment. Caller-scoped (not
    /// root), because the connect path reads the connecting operator's key
    /// with that operator's own token — the same reason
    /// `identity/default-account/self` is not root-scoped.
    ///
    /// Reuses the default-account candidate walk so both records key off the
    /// identical principal for a given token; a key enrolled under one
    /// candidate and an account under another would silently fail to pair up
    /// at connect time.
    pub async fn handle_ssh_security_key_self(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let candidates = self.self_default_account_candidates(req).await?;
        let store = self.resolve_ssh_security_key_store()?;
        for (mount, name) in &candidates {
            if let Some(k) = store.get(mount, name).await? {
                return Ok(Some(Self::ssh_security_key_to_response(Some(&k), mount, name)));
            }
        }
        let (em, en) = candidates.first().cloned().unwrap_or_default();
        Ok(Some(Self::ssh_security_key_to_response(None, &em, &en)))
    }

    /// Enrol (or replace) the calling principal's own security key.
    pub async fn handle_ssh_security_key_self_write(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let candidates = self.self_default_account_candidates(req).await?;
        let store = self.resolve_ssh_security_key_store()?;

        // Replace an existing enrolment in place; otherwise create under the
        // highest-priority principal, which is what the `self` read resolves.
        let mut target: Option<(String, String)> = None;
        for (mount, name) in &candidates {
            if store.get(mount, name).await?.is_some() {
                target = Some((mount.clone(), name.clone()));
                break;
            }
        }
        let (mount, name) = match target.or_else(|| candidates.first().cloned()) {
            Some(p) => p,
            None => {
                return Err(bv_error_response_status!(
                    400,
                    "this token has no identity principal to attach an SSH security key to"
                ))
            }
        };

        self.write_ssh_security_key(&store, req, &mount, &name).await
    }

    /// Delete the calling principal's own enrolment.
    pub async fn handle_ssh_security_key_self_delete(
        &self,
        _backend: &dyn Backend,
        req: &mut Request,
    ) -> Result<Option<Response>, RvError> {
        let candidates = self.self_default_account_candidates(req).await?;
        let store = self.resolve_ssh_security_key_store()?;
        for (mount, name) in &candidates {
            if store.get(mount, name).await?.is_some() {
                store.delete(mount, name).await?;
                break;
            }
        }
        Ok(None)
    }

    /// Shared body parsing + write for the admin and self enrolment paths.
    ///
    /// Unlike the default-account record this is **not** write-preserve: an
    /// `sk-` enrolment is a single indivisible unit (algorithm, public key,
    /// credential id, and application all describe one credential on one
    /// authenticator), so a partial update could only ever produce a record
    /// that fails at connect time. Every field is required except the
    /// application, which defaults to OpenSSH's `ssh:`, and the comment.
    async fn write_ssh_security_key(
        &self,
        store: &crate::modules::identity::SshSecurityKeyStore,
        req: &mut Request,
        mount: &str,
        name: &str,
    ) -> Result<Option<Response>, RvError> {
        let required = |req: &mut Request, key: &str| -> Result<String, RvError> {
            let v =
                req.get_data(key).ok().and_then(|v| v.as_str().map(|s| s.trim().to_string())).filter(|s| !s.is_empty());
            v.ok_or_else(|| bv_error_response_status!(400, &format!("`{key}` is required")))
        };

        let algorithm = required(req, "algorithm")?;
        let public_key = required(req, "public_key")?;
        let credential_id = required(req, "credential_id")?;
        let application =
            req.get_data("application").ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let comment = req.get_data("comment").ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();

        let rec = store
            .set(mount, name, &algorithm, &public_key, &credential_id, &application, &comment)
            .await
            .map_err(|e| bv_error_response_status!(400, &format!("{e}")))?;

        Ok(Some(Self::ssh_security_key_to_response(Some(&rec), mount, name)))
    }
}

impl SystemModule {
    pub fn new(core: Arc<Core>) -> Self {
        Self {
            name: "system".to_string(),
            backend: SystemBackend::new(core),
            housekeeping_started: AtomicBool::new(false),
        }
    }
}

impl Module for SystemModule {
    fn name(&self) -> String {
        self.name.clone()
    }

    /// Publish the system module as the vault's denial-audit sink, so
    /// `Core::handle_request` can persist a 403 without naming this module.
    fn register(self: Arc<Self>, services: &crate::kernel_api::KernelServices) {
        services.set_denial_audit(self);
    }

    fn as_any_arc(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }

    /// Boot the access-audit reconciler. Each node tails its own local
    /// `audit.log` and ingests successful requests into the replicated access
    /// store, so a successful `secret/…` read shows on the unified Audit page
    /// (previously only *denied* requests did). Cluster-safe by construction:
    /// per-node local tailing plus idempotent digest-keyed writes, so the
    /// union of every node's ingest is what the page reads and re-scans never
    /// duplicate.
    ///
    /// Also boots the housekeeping task (once per module instance): the
    /// dashboard statistics refresh and the daily audit-retention run, both on
    /// the cluster's elected runner only. See [`housekeeping`].
    fn start_background(&self, _core: Arc<dyn VaultCtx>) {
        // Kernel tier: the system module holds the concrete `Core` the
        // reconciler still takes, so it uses its own rather than the
        // trait-object parameter.
        // Detached on purpose: dropping the handle does not stop the task.
        drop(access_audit_reconciler::start_access_audit_reconciler(self.backend.core.clone()));
        if !self.housekeeping_started.swap(true, Ordering::SeqCst) {
            drop(housekeeping::start_housekeeping(Arc::downgrade(&self.backend)));
        }
    }

    fn setup(&self, core: &dyn VaultCtx) -> Result<(), RvError> {
        let sys = self.backend.clone();
        let sys_backend_new_func = move |_c: Arc<dyn VaultCtx>| -> Result<Arc<dyn Backend>, RvError> {
            let mut sys_backend = sys.new_backend();
            sys_backend.init()?;
            Ok(Arc::new(sys_backend))
        };
        core.add_logical_backend("system", Arc::new(sys_backend_new_func))
    }

    fn cleanup(&self, core: &dyn VaultCtx) -> Result<(), RvError> {
        core.delete_logical_backend("system")
    }
}

fn sanitize_path(path: &str) -> String {
    let mut new_path = path.to_string();
    if !new_path.ends_with('/') {
        new_path.push('/');
    }
    if new_path.starts_with('/') {
        new_path = new_path[1..].to_string();
    }
    new_path
}

/// Rewrite a `sys/capabilities-self` probe into the path the request router
/// would actually authorize.
///
/// `rewrite_request_for_namespace` turns a namespaced request's
/// `resources/secrets/db/` into `<ns>/resources/secrets/db/` *before* the ACL
/// sees it, and a namespace policy's rules are authored against that rewritten
/// form — `refuse_cross_namespace_paths` refuses to let a tenant author
/// anything else, and `NAMESPACE_SHARED_POLICY` templates `{{namespace.path}}/`
/// onto its own rules for the same reason. Probing the caller's raw path
/// therefore matched no rule at all and reported `deny` for grants the caller
/// genuinely holds: capabilities-self contradicting the very pipeline it exists
/// to predict, for every namespace-bound principal.
///
/// The GUI reads those verdicts to decide whether a resource's credentials are
/// visible, whether profile editing is offered, and — via `connectOnly` — which
/// connection profiles may launch at all, so the false negative surfaced as a
/// tenant being told their own resources were read-only and unlaunchable.
///
/// Three cases pass through unchanged:
///   - **Root-scoped callers** (`ns_prefix` empty) — the pre-namespace hot path,
///     byte-for-byte.
///   - **Header-scoped mounts** (`sys/`, `auth/`, `identity/`, `rustion/`,
///     `notifications/`) — the
///     router exempts them from rewriting because they live only in the root
///     mount table, so raw *is* the authorized form. Sharing the predicate with
///     the router is deliberate: if one grows a mount the other must too.
///   - **Already-qualified paths** — a caller that passed `<ns>/…` itself, which
///     the router also leaves alone rather than double-prefixing.
///
/// The implementation moved to
/// [`crate::modules::namespace::router::qualify_path_for_namespace`] so the
/// policy dry-run shares it verbatim; this alias keeps the name every caller
/// and test here already uses.
use crate::modules::namespace::router::qualify_path_for_namespace as qualify_capability_path;

/// Longest topic string accepted by `sys/cache/version`. A topic is a mount
/// path; anything longer was never one.
const MAX_CACHE_TOPIC_LEN: usize = 256;
/// Most topics one `sys/cache/version` call may ask about. Each one costs a
/// capability evaluation, and a client watching more mounts than this is not
/// a client this endpoint is for.
const MAX_CACHE_TOPICS: usize = 64;

#[cfg(test)]
mod mod_system_tests {
    use super::*;
    use crate::test_utils::TestHttpServer;

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_system_internal_ui_mounts() {
        let mut test_http_server = TestHttpServer::new("test_system_internal_ui_mounts", true).await;

        // set token
        test_http_server.token = test_http_server.root_token.clone();

        let ret = test_http_server.read("sys/internal/ui/mounts", None);
        assert!(ret.is_ok());
        let ret = ret.unwrap().1;
        assert!(ret.is_object());
        let ret = ret.as_object().unwrap();
        assert!(ret.contains_key("auth"));
        assert!(ret.contains_key("secret"));
        assert_eq!(ret["auth"]["token/"]["type"], Value::String("token".into()));
        assert!(ret["auth"]["token/"].is_object());
        assert!(ret["secret"]["secret/"].is_object());
        assert_eq!(ret["secret"]["secret/"]["type"], Value::String("kv-v2".into()));
        assert!(ret["secret"]["sys/"].is_object());
        assert_eq!(ret["secret"]["sys/"]["type"], Value::String("system".into()));
        // Identity mount for user/application groups.
        assert!(ret["secret"]["identity/"].is_object());
        assert_eq!(ret["secret"]["identity/"]["type"], Value::String("identity".into()));
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_capabilities_self_connect_only_vs_read() {
        let mut server = TestHttpServer::new("test_capabilities_self_connect_only", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();
        // capabilities-self is a v2-only route; strip the hardcoded `/v1`
        // so `v2/sys/capabilities-self` resolves (mirrors the batch tests).
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        // A connect-only policy and a read+connect policy on the same path.
        server
            .write(
                "v1/sys/policies/acl/connect-only",
                serde_json::json!({
                    "policy": "path \"resources/secrets/db-prod/*\" { capabilities = [\"connect\"] }"
                })
                .as_object()
                .cloned(),
                Some(&root),
            )
            .unwrap();
        server
            .write(
                "v1/sys/policies/acl/read-connect",
                serde_json::json!({
                    "policy": "path \"resources/secrets/db-prod/*\" { capabilities = [\"read\", \"list\", \"connect\"] }"
                })
                .as_object()
                .cloned(),
                Some(&root),
            )
            .unwrap();

        // Two userpass users, one per policy.
        server
            .write("v1/sys/auth/pass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), Some(&root))
            .unwrap();
        for (user, policy) in [("conn", "connect-only"), ("both", "read-connect")] {
            server
                .write(
                    &format!("v1/auth/pass/users/{user}"),
                    serde_json::json!({
                        "password": "hunter22XX!",
                        "token_policies": policy,
                        "ttl": 0,
                    })
                    .as_object()
                    .cloned(),
                    Some(&root),
                )
                .unwrap();
        }

        let login = |user: &str| -> String {
            server
                .write(
                    &format!("v1/auth/pass/login/{user}"),
                    serde_json::json!({ "password": "hunter22XX!" }).as_object().cloned(),
                    None,
                )
                .unwrap()
                .1
                .get("auth")
                .and_then(|a| a.get("client_token"))
                .and_then(|v| v.as_str())
                .unwrap()
                .to_string()
        };

        let caps_for = |token: &str| -> Vec<String> {
            let (status, resp) = server
                .request(
                    "POST",
                    "v2/sys/capabilities-self",
                    serde_json::json!({ "paths": ["resources/secrets/db-prod/"] }).as_object().cloned(),
                    Some(token),
                    None,
                )
                .unwrap();
            assert_eq!(status, 200, "capabilities-self must succeed: {resp:?}");
            resp.get("capabilities")
                .and_then(|c| c.get("resources/secrets/db-prod/"))
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default()
        };

        // Connect-only token: `connect` present, `read` absent — the
        // signal the GUI uses to hide credentials.
        let conn_caps = caps_for(&login("conn"));
        assert!(conn_caps.contains(&"connect".to_string()), "got {conn_caps:?}");
        assert!(!conn_caps.contains(&"read".to_string()), "got {conn_caps:?}");

        // read+connect token: both present.
        let both_caps = caps_for(&login("both"));
        assert!(both_caps.contains(&"connect".to_string()), "got {both_caps:?}");
        assert!(both_caps.contains(&"read".to_string()), "got {both_caps:?}");
    }

    /// Regression (namespace token binding): `capabilities-self` must reflect
    /// whether the calling token may actually *operate* in the active
    /// namespace — not just its raw policy capabilities. A token bound to one
    /// namespace, browsing another it cannot operate in, previously saw full
    /// capabilities (the handler is `sys/`-scoped, hence exempt from the
    /// request-time binding check), so the GUI enabled write controls the
    /// server then rejected with 403. This test reproduces the reported bug
    /// (a root-bound login switched to a child namespace) and also verifies
    /// that `child_visible_default` is honored at login.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_capabilities_self_namespace_binding_aware() {
        let mut server = TestHttpServer::new("test_caps_self_ns_binding", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        // Namespace tree: `nsa` mints child-visible tokens, `nsb` does not.
        for (path, cvd) in [("nsa", true), ("nsa/sub", true), ("nsb", false), ("nsb/sub", false)] {
            let (s, r) = server
                .write(
                    &format!("v1/sys/namespaces/{path}"),
                    serde_json::json!({ "child_visible_default": cvd }).as_object().cloned(),
                    Some(&root),
                )
                .unwrap();
            assert!((200..300).contains(&s), "ns create {path}: {s} {r:?}");
        }

        // A wildcard policy so ACL would grant everything everywhere — this
        // proves the empty result below comes from *binding*, not from a
        // missing policy grant.
        server
            .write(
                "v1/sys/policies/acl/broad",
                serde_json::json!({
                    "policy": "path \"*\" { capabilities = [\"create\", \"read\", \"update\", \"delete\", \"list\"] }"
                })
                .as_object()
                .cloned(),
                Some(&root),
            )
            .unwrap();
        server
            .write("v1/sys/auth/pass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), Some(&root))
            .unwrap();
        server
            .write(
                "v1/auth/pass/users/alice",
                serde_json::json!({ "password": "hunter22XX!", "token_policies": "broad", "ttl": 0 })
                    .as_object()
                    .cloned(),
                Some(&root),
            )
            .unwrap();

        // Login carrying an optional namespace header; returns the token.
        let login_ns = |server: &TestHttpServer, ns: Option<&str>| -> String {
            let headers: Vec<(&str, &str)> = ns.map(|n| vec![("X-BastionVault-Namespace", n)]).unwrap_or_default();
            server
                .request_with_headers(
                    "POST",
                    "v1/auth/pass/login/alice",
                    serde_json::json!({ "password": "hunter22XX!" }).as_object().cloned(),
                    None,
                    None,
                    &headers,
                )
                .unwrap()
                .1
                .get("auth")
                .and_then(|a| a.get("client_token"))
                .and_then(|v| v.as_str())
                .unwrap()
                .to_string()
        };

        // capabilities-self against `secret/data/x` with an optional active-ns header.
        let caps_ns = |server: &TestHttpServer, token: &str, ns: Option<&str>| -> Value {
            let headers: Vec<(&str, &str)> = ns.map(|n| vec![("X-BastionVault-Namespace", n)]).unwrap_or_default();
            let (s, r) = server
                .request_with_headers(
                    "POST",
                    "v2/sys/capabilities-self",
                    serde_json::json!({ "paths": ["secret/data/x"] }).as_object().cloned(),
                    Some(token),
                    None,
                    &headers,
                )
                .unwrap();
            assert_eq!(s, 200, "capabilities-self must 200: {r:?}");
            r
        };

        // The reported bug: a token bound to root (login with no header;
        // root's child_visible_default is false) switched to a child namespace
        // must report itself inoperable with empty capabilities.
        let root_bound = login_ns(&server, None);
        let denied = caps_ns(&server, &root_bound, Some("nsa"));
        assert_eq!(
            denied["namespace_operable"],
            serde_json::json!(false),
            "root-bound token must be inoperable in a child namespace: {denied:?}"
        );
        assert_eq!(denied["token_namespace"], serde_json::json!(""));
        assert_eq!(denied["active_namespace"], serde_json::json!("nsa"));
        assert_eq!(
            denied["capabilities"]["secret/data/x"],
            serde_json::json!([]),
            "capabilities must be empty when the token cannot operate here"
        );

        // Control: the SAME token at root is operable, and the wildcard policy
        // surfaces — confirming the empty result above was binding, not ACL.
        let at_root = caps_ns(&server, &root_bound, None);
        assert_eq!(at_root["namespace_operable"], serde_json::json!(true));
        assert!(
            at_root["capabilities"]["secret/data/x"]
                .as_array()
                .map(|a| a.contains(&serde_json::json!("create")))
                .unwrap_or(false),
            "root-scoped caps must surface: {at_root:?}"
        );

        // Regression: the *operable* branch must report which namespaces the
        // capabilities were resolved for. It used to set `namespace_operable`
        // only, leaving both fields absent — and a client that defaults an
        // absent string to `""` then rendered a tenant session as sitting at
        // root. `""` must mean root because that is the answer, not because the
        // key was missing, so assert presence explicitly and not just the value.
        for k in ["token_namespace", "active_namespace"] {
            assert!(at_root.get(k).is_some(), "{k} must be present on a successful capabilities-self: {at_root:?}");
            assert_eq!(at_root[k], serde_json::json!(""), "{k} at root is the empty string");
        }

        // The tenant shape: a token minted *in* `nsa`, querying `nsa`, is
        // operable and must name `nsa` on both fields rather than looking rootish.
        let nsa_bound = login_ns(&server, Some("nsa"));
        let in_nsa = caps_ns(&server, &nsa_bound, Some("nsa"));
        assert_eq!(
            in_nsa["namespace_operable"],
            serde_json::json!(true),
            "a token minted in nsa must be operable there: {in_nsa:?}"
        );
        assert_eq!(
            in_nsa["token_namespace"],
            serde_json::json!("nsa"),
            "the token's own binding must be reported, not defaulted to root: {in_nsa:?}"
        );
        assert_eq!(
            in_nsa["active_namespace"],
            serde_json::json!("nsa"),
            "the namespace the caps were resolved for must be reported: {in_nsa:?}"
        );

        // child_visible_default honored at login: read the minted token's
        // binding straight from the login response's `auth.metadata` (no
        // follow-up call, which would need a per-namespace policy grant). A
        // token minted in `nsa` (child_visible_default = true) carries
        // child_visible = true; one minted in `nsb` (false) does not.
        let login_meta = |server: &TestHttpServer, ns: &str| -> Value {
            server
                .request_with_headers(
                    "POST",
                    "v1/auth/pass/login/alice",
                    serde_json::json!({ "password": "hunter22XX!" }).as_object().cloned(),
                    None,
                    None,
                    &[("X-BastionVault-Namespace", ns)],
                )
                .unwrap()
                .1["auth"]["metadata"]
                .clone()
        };

        let nsa_meta = login_meta(&server, "nsa");
        assert_eq!(
            nsa_meta["namespace_path"],
            serde_json::json!("nsa"),
            "token must be bound to its login namespace: {nsa_meta:?}"
        );
        assert_eq!(
            nsa_meta["child_visible"],
            serde_json::json!("true"),
            "login must honor child_visible_default = true: {nsa_meta:?}"
        );

        let nsb_meta = login_meta(&server, "nsb");
        assert_eq!(
            nsb_meta["child_visible"],
            serde_json::json!("false"),
            "login must honor child_visible_default = false: {nsb_meta:?}"
        );
    }

    /// Multi-tenancy regression: a token bound to a non-root namespace must be
    /// able to reach the self-service endpoints (`sys/capabilities-self`,
    /// `auth/token/lookup-self`, …). A child namespace "starts empty" — it has
    /// no `default` policy and inherits none from root — so before the implicit
    /// `namespace-self` grant these preflighted to 403, leaving a namespace
    /// principal unable to look itself up or query its own capabilities.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_namespace_bound_token_reaches_self_endpoints() {
        let mut server = TestHttpServer::new("test_ns_self_endpoints", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        // A child namespace and a userpass user whose only policy exists at
        // root (so it is absent from the child keyspace — the "empty
        // namespace" condition).
        let (s, r) =
            server.write("v1/sys/namespaces/nsx", serde_json::json!({}).as_object().cloned(), Some(&root)).unwrap();
        assert!((200..300).contains(&s), "ns create: {s} {r:?}");
        server
            .write(
                "v1/sys/policies/acl/rootonly",
                serde_json::json!({ "policy": "path \"secret/data/z\" { capabilities = [\"read\"] }" })
                    .as_object()
                    .cloned(),
                Some(&root),
            )
            .unwrap();
        server
            .write("v1/sys/auth/pass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), Some(&root))
            .unwrap();
        server
            .write(
                "v1/auth/pass/users/bob",
                serde_json::json!({ "password": "hunter22XX!", "token_policies": "rootonly", "ttl": 0 })
                    .as_object()
                    .cloned(),
                Some(&root),
            )
            .unwrap();

        // Log in inside `nsx` → the minted token is bound to `nsx`.
        let (s, r) = server
            .request_with_headers(
                "POST",
                "v1/auth/pass/login/bob",
                serde_json::json!({ "password": "hunter22XX!" }).as_object().cloned(),
                None,
                None,
                &[("X-BastionVault-Namespace", "nsx")],
            )
            .unwrap();
        assert_eq!(s, 200, "namespace login must succeed: {r:?}");
        let token = r["auth"]["client_token"].as_str().unwrap().to_string();
        assert_eq!(r["auth"]["metadata"]["namespace_path"], serde_json::json!("nsx"));

        // capabilities-self succeeds (was 403 before the fix) and reports the
        // token as operable in its own namespace.
        let (s, r) = server
            .request_with_headers(
                "POST",
                "v2/sys/capabilities-self",
                serde_json::json!({ "paths": ["secret/data/z"] }).as_object().cloned(),
                Some(&token),
                None,
                &[("X-BastionVault-Namespace", "nsx")],
            )
            .unwrap();
        assert_eq!(s, 200, "namespace-bound capabilities-self must succeed: {r:?}");
        assert_eq!(r["namespace_operable"], serde_json::json!(true));

        // lookup-self succeeds and returns the caller's own token record.
        let (s, r) = server.read("v1/auth/token/lookup-self", Some(&token)).unwrap();
        assert_eq!(s, 200, "namespace-bound lookup-self must succeed: {r:?}");
        assert_eq!(
            r["data"]["meta"]["namespace_path"],
            serde_json::json!("nsx"),
            "lookup-self must return the caller's own record: {r:?}"
        );
    }

    /// Reproduction of the operator-reported case: an admin whose *namespace
    /// assignment* lists root plus two child namespaces logs in at root (the
    /// GUI login page sends no namespace header), then uses the sidebar
    /// namespace switcher to move to `dti/esi`. The switcher only sets the
    /// active-namespace header — it does not re-authenticate — so the whole
    /// question is whether the assignment widens the root-bound token's
    /// operability. It must: otherwise the GUI shows its "Read-only here"
    /// banner and the operator is told to sign in again.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_assigned_admin_switches_namespace_without_relogin() {
        let mut server = TestHttpServer::new("test_assigned_admin_ns_switch", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        for path in ["dti", "dti/esi"] {
            let (s, r) = server
                .write(&format!("v1/sys/namespaces/{path}"), serde_json::json!({}).as_object().cloned(), Some(&root))
                .unwrap();
            assert!((200..300).contains(&s), "ns create {path}: {s} {r:?}");
        }

        server
            .write("v1/sys/auth/userpass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), Some(&root))
            .unwrap();
        let (s, r) = server
            .write(
                "v1/auth/userpass/users/felipe",
                serde_json::json!({
                    "password": "hunter22XX!",
                    "token_policies": "administrator",
                    "ttl": 0
                })
                .as_object()
                .cloned(),
                Some(&root),
            )
            .unwrap();
        assert!((200..300).contains(&s), "user create: {s} {r:?}");

        // Exactly what the GUI's "Allowed namespaces" chips write.
        let (s, r) = server
            .write(
                "v1/sys/identity/ns-assignment/userpass/felipe",
                serde_json::json!({ "namespaces": ["", "dti", "dti/esi"] }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert!((200..300).contains(&s), "ns-assignment write: {s} {r:?}");
        let (s, r) = server.read("v1/sys/identity/ns-assignment/userpass/felipe", Some(&root)).unwrap();
        assert_eq!(s, 200, "ns-assignment read: {r:?}");
        assert_eq!(
            r["namespaces"],
            serde_json::json!(["", "dti", "dti/esi"]),
            "assignment must round-trip with root included: {r:?}"
        );

        // GUI login page: no namespace header → root-bound token.
        let (s, r) = server
            .write(
                "v1/auth/userpass/login/felipe",
                serde_json::json!({ "password": "hunter22XX!" }).as_object().cloned(),
                None,
            )
            .unwrap();
        assert_eq!(s, 200, "login: {r:?}");
        let token = r["auth"]["client_token"].as_str().unwrap().to_string();
        assert_eq!(r["auth"]["metadata"]["namespace_path"], serde_json::json!(""));
        assert_eq!(r["auth"]["metadata"]["mount_path"], serde_json::json!("userpass/"));

        // The switcher moved to dti/esi. capabilities-self is what paints the
        // banner.
        let (s, caps) = server
            .request_with_headers(
                "POST",
                "v2/sys/capabilities-self",
                serde_json::json!({ "paths": ["sys/mounts"] }).as_object().cloned(),
                Some(&token),
                None,
                &[("X-BastionVault-Namespace", "dti/esi")],
            )
            .unwrap();
        assert_eq!(s, 200, "capabilities-self: {caps:?}");
        assert_eq!(
            caps["namespace_operable"],
            serde_json::json!(true),
            "an assigned admin must be operable in dti/esi without re-login: {caps:?}"
        );

        // The operator's real sequence: the session is already open when the
        // assignment is granted. The lookup is live, so the running session must
        // pick it up without re-authenticating.
        let (s, r) = server
            .write(
                "v1/sys/identity/ns-assignment/userpass/felipe",
                serde_json::json!({ "namespaces": [] }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert!((200..300).contains(&s), "assignment clear: {s} {r:?}");
        let (_, caps) = server
            .request_with_headers(
                "POST",
                "v2/sys/capabilities-self",
                serde_json::json!({ "paths": ["sys/mounts"] }).as_object().cloned(),
                Some(&token),
                None,
                &[("X-BastionVault-Namespace", "dti/esi")],
            )
            .unwrap();
        assert_eq!(
            caps["namespace_operable"],
            serde_json::json!(false),
            "clearing the assignment must revoke operability live: {caps:?}"
        );
        let (s, r) = server
            .write(
                "v1/sys/identity/ns-assignment/userpass/felipe",
                serde_json::json!({ "namespaces": ["", "dti", "dti/esi"] }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert!((200..300).contains(&s), "assignment re-grant: {s} {r:?}");
        let (_, caps) = server
            .request_with_headers(
                "POST",
                "v2/sys/capabilities-self",
                serde_json::json!({ "paths": ["sys/mounts"] }).as_object().cloned(),
                Some(&token),
                None,
                &[("X-BastionVault-Namespace", "dti/esi")],
            )
            .unwrap();
        assert_eq!(
            caps["namespace_operable"],
            serde_json::json!(true),
            "granting the assignment mid-session must take effect live: {caps:?}"
        );

        // And the switcher's own source of truth must offer the namespaces.
        let (s, selfns) =
            server.request_with_headers("GET", "v2/sys/namespaces-self", None, Some(&token), None, &[]).unwrap();
        assert_eq!(s, 200, "namespaces-self: {selfns:?}");
        assert_eq!(
            selfns["namespaces"],
            serde_json::json!(["", "dti", "dti/esi"]),
            "the switcher must list every assigned namespace: {selfns:?}"
        );
    }

    #[test]
    fn test_qualify_capability_path() {
        // Root-scoped callers: the pre-namespace hot path, untouched.
        assert_eq!(qualify_capability_path("", "resources/secrets/db/"), "resources/secrets/db/");

        // The regression: a mount-backed probe from a namespace-bound caller
        // has to become the string the router will authorize.
        assert_eq!(qualify_capability_path("dti/esi/", "resources/secrets/db/"), "dti/esi/resources/secrets/db/");
        assert_eq!(qualify_capability_path("dti/esi/", "ssh/sign/admins"), "dti/esi/ssh/sign/admins");

        // Header-scoped mounts live only in the root mount table, so the router
        // never rewrites them and neither may we. This is why `rustion/*` and
        // `sys/*` reported correctly while `resources/*` did not.
        for p in ["sys/capabilities-self", "auth/token/lookup-self", "identity/entity/self", "rustion/policy/effective"]
        {
            assert_eq!(qualify_capability_path("dti/esi/", p), p, "{p} is header-scoped");
        }

        // A caller that already qualified its own path must not be
        // double-prefixed — same guard the router applies.
        assert_eq!(
            qualify_capability_path("dti/esi/", "dti/esi/resources/secrets/db/"),
            "dti/esi/resources/secrets/db/"
        );

        // A sibling namespace's path is left alone: it is not this caller's
        // prefix, and prefixing would silently rewrite one tenant's probe into
        // another's path space.
        assert_eq!(qualify_capability_path("dti/esi/", "dti/other/resources/x"), "dti/esi/dti/other/resources/x");
    }

    /// capabilities-self must answer for the path the *router* authorizes.
    ///
    /// A namespace-bound token's policy rules are `<ns>/`-prefixed — a tenant
    /// cannot author anything else (`refuse_cross_namespace_paths`) — and the
    /// pipeline rewrites `secret/data/x` to `<ns>/secret/data/x` before the ACL
    /// sees it. Probing the raw path matched no rule and reported `deny` for
    /// grants the caller genuinely holds, so the GUI told tenants their own
    /// resources were unreadable, unlaunchable and read-only.
    ///
    /// The assertion that matters is *agreement*: the advertised verdict and a
    /// real request against the same path must not disagree.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_capabilities_self_namespace_qualifies_mount_paths() {
        let mut server = TestHttpServer::new("test_caps_self_ns_qualify", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        let ns_hdr: Vec<(&str, &str)> = vec![("X-BastionVault-Namespace", "tns")];

        let (s, r) =
            server.write("v1/sys/namespaces/tns", serde_json::json!({}).as_object().cloned(), Some(&root)).unwrap();
        assert!((200..300).contains(&s), "ns create: {s} {r:?}");

        // Authored *in* the namespace, so every rule must be `tns/`-prefixed —
        // exactly the shape a real tenant policy is forced into.
        let (s, r) = server
            .request_with_headers(
                "POST",
                "v1/sys/policies/acl/tenant-x",
                serde_json::json!({
                    "policy": "path \"tns/secret/data/x\" { capabilities = [\"read\", \"update\"] }"
                })
                .as_object()
                .cloned(),
                Some(&root),
                None,
                &ns_hdr,
            )
            .unwrap();
        assert!((200..300).contains(&s), "tenant policy write: {s} {r:?}");

        // Both secrets exist so a refusal is a real 403 rather than a 404 —
        // otherwise the "agreement" assertions below could pass on a missing
        // object instead of on the ACL.
        for name in ["x", "other"] {
            let (s, r) = server
                .request_with_headers(
                    "POST",
                    &format!("v1/secret/data/{name}"),
                    serde_json::json!({ "data": { "k": "v" } }).as_object().cloned(),
                    Some(&root),
                    None,
                    &ns_hdr,
                )
                .unwrap();
            assert!((200..300).contains(&s), "seed secret/{name} in tns: {s} {r:?}");
        }

        server
            .write("v1/sys/auth/pass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), Some(&root))
            .unwrap();
        server
            .write(
                "v1/auth/pass/users/tina",
                serde_json::json!({ "password": "hunter22XX!", "token_policies": "tenant-x", "ttl": 0 })
                    .as_object()
                    .cloned(),
                Some(&root),
            )
            .unwrap();

        // Logging in under the header binds the token to `tns`, so its named
        // policy resolves from that namespace's keyspace.
        let token = server
            .request_with_headers(
                "POST",
                "v1/auth/pass/login/tina",
                serde_json::json!({ "password": "hunter22XX!" }).as_object().cloned(),
                None,
                None,
                &ns_hdr,
            )
            .unwrap()
            .1
            .get("auth")
            .and_then(|a| a.get("client_token"))
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();

        let caps = |paths: serde_json::Value| -> Value {
            let (s, r) = server
                .request_with_headers(
                    "POST",
                    "v2/sys/capabilities-self",
                    serde_json::json!({ "paths": paths }).as_object().cloned(),
                    Some(&token),
                    None,
                    &ns_hdr,
                )
                .unwrap();
            assert_eq!(s, 200, "capabilities-self must 200: {r:?}");
            r
        };

        // The regression. Pre-fix this was `["deny"]`.
        let mount_relative = caps(serde_json::json!(["secret/data/x"]));
        let got = mount_relative["capabilities"]["secret/data/x"].as_array().cloned().unwrap_or_default();
        assert!(
            got.contains(&serde_json::json!("read")),
            "a mount-relative probe must resolve against the caller's namespace: {mount_relative:?}"
        );

        // Response keys stay exactly what the caller asked for, so no client
        // has to learn about the rewrite.
        assert!(
            mount_relative["capabilities"].get("secret/data/x").is_some(),
            "the response must be keyed by the caller's own path: {mount_relative:?}"
        );

        // Agreement with the pipeline, in both directions.
        let (read_status, _) =
            server.request_with_headers("GET", "v1/secret/data/x", None, Some(&token), None, &ns_hdr).unwrap();
        assert_ne!(read_status, 403, "advertised `read` must not be refused by the router");

        let ungranted = caps(serde_json::json!(["secret/data/other"]));
        let none = ungranted["capabilities"]["secret/data/other"].as_array().cloned().unwrap_or_default();
        assert!(
            !none.contains(&serde_json::json!("read")),
            "qualification must not turn into a blanket grant: {ungranted:?}"
        );
        let (denied_status, _) =
            server.request_with_headers("GET", "v1/secret/data/other", None, Some(&token), None, &ns_hdr).unwrap();
        assert_eq!(denied_status, 403, "an unadvertised path must really be refused");

        // Passing the already-qualified form keeps working — the guard against
        // double-prefixing, exercised end to end.
        let qualified = caps(serde_json::json!(["tns/secret/data/x"]));
        let q = qualified["capabilities"]["tns/secret/data/x"].as_array().cloned().unwrap_or_default();
        assert!(
            q.contains(&serde_json::json!("read")),
            "an already-qualified probe must not be double-prefixed: {qualified:?}"
        );
    }

    /// The other half of the namespace blind spot: qualifying the probe is not
    /// enough if the scope re-verify can't see the share.
    ///
    /// `can_operate` resolves the target's owner / groups / shares from the
    /// target's *mount-relative* name, so it cannot strip a `<ns>/` prefix it
    /// was never told about. Left namespace-blind it resolved no share at all,
    /// every scope-gated rule fail-closed, and capabilities-self stripped the
    /// caps it had just correctly matched — under-reporting exactly the
    /// share-derived access that `namespace-shared` exists to convey.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_capabilities_self_namespace_share_survives_scope_recheck() {
        let mut server = TestHttpServer::new("test_caps_self_ns_share", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        let ns_hdr: Vec<(&str, &str)> = vec![("X-BastionVault-Namespace", "sns")];

        let (s, r) =
            server.write("v1/sys/namespaces/sns", serde_json::json!({}).as_object().cloned(), Some(&root)).unwrap();
        assert!((200..300).contains(&s), "ns create: {s} {r:?}");

        let (s, r) = server
            .request_with_headers(
                "POST",
                "v1/resources/resources/r1",
                serde_json::json!({ "type": "server", "hostname": "r1.example" }).as_object().cloned(),
                Some(&root),
                None,
                &ns_hdr,
            )
            .unwrap();
        assert!((200..300).contains(&s), "seed resource in sns: {s} {r:?}");

        // The tenant's ONLY grant is scope-gated — the same shape
        // `NAMESPACE_SHARED_POLICY` carries. Without a share it grants nothing;
        // with one it must grant exactly the share's capabilities.
        let (s, r) = server
            .request_with_headers(
                "POST",
                "v1/sys/policies/acl/tenant-shared",
                serde_json::json!({
                    "policy": "path \"sns/resources/*\" {\n  capabilities = [\"read\", \"list\", \"update\"]\n  scopes = [\"shared\"]\n}"
                })
                .as_object()
                .cloned(),
                Some(&root),
                None,
                &ns_hdr,
            )
            .unwrap();
        assert!((200..300).contains(&s), "tenant policy write: {s} {r:?}");

        server
            .write("v1/sys/auth/pass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), Some(&root))
            .unwrap();
        server
            .write(
                "v1/auth/pass/users/tess",
                serde_json::json!({ "password": "hunter22XX!", "token_policies": "tenant-shared", "ttl": 0 })
                    .as_object()
                    .cloned(),
                Some(&root),
            )
            .unwrap();
        let token = server
            .request_with_headers(
                "POST",
                "v1/auth/pass/login/tess",
                serde_json::json!({ "password": "hunter22XX!" }).as_object().cloned(),
                None,
                None,
                &ns_hdr,
            )
            .unwrap()
            .1
            .get("auth")
            .and_then(|a| a.get("client_token"))
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();

        let caps = || -> Vec<Value> {
            let (s, r) = server
                .request_with_headers(
                    "POST",
                    "v2/sys/capabilities-self",
                    serde_json::json!({ "paths": ["resources/resources/r1"] }).as_object().cloned(),
                    Some(&token),
                    None,
                    &ns_hdr,
                )
                .unwrap();
            assert_eq!(s, 200, "capabilities-self must 200: {r:?}");
            r["capabilities"]["resources/resources/r1"].as_array().cloned().unwrap_or_default()
        };

        // No share yet: the scope-gated rule must contribute nothing. This is
        // also the proof that the recheck still gates rather than waving
        // everything through once the namespace is known.
        let before = caps();
        assert!(
            !before.contains(&serde_json::json!("read")),
            "a scope-gated rule with no share must grant nothing: {before:?}"
        );

        let entity_id =
            server.request_with_headers("GET", "v1/identity/entity/self", None, Some(&token), None, &ns_hdr).unwrap().1
                ["data"]["entity_id"]
                .as_str()
                .unwrap()
                .to_string();
        let target_b64 = {
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
            URL_SAFE_NO_PAD.encode("r1")
        };
        let (s, r) = server
            .request_with_headers(
                "POST",
                &format!("v1/identity/sharing/by-target/resource/{target_b64}/{entity_id}"),
                serde_json::json!({ "target_kind": "resource", "target_path": "r1", "capabilities": "read,update" })
                    .as_object()
                    .cloned(),
                Some(&root),
                None,
                &ns_hdr,
            )
            .unwrap();
        assert!((200..300).contains(&s), "share grant: {s} {r:?}");

        // The regression: pre-fix the recheck could not see the share, so these
        // came back stripped even though the router honours them.
        let after = caps();
        for want in ["read", "update"] {
            assert!(
                after.contains(&serde_json::json!(want)),
                "share-derived `{want}` must survive the scope recheck: {after:?}"
            );
        }

        // …and the router agrees.
        let (read_status, _) =
            server.request_with_headers("GET", "v1/resources/resources/r1", None, Some(&token), None, &ns_hdr).unwrap();
        assert_eq!(read_status, 200, "advertised `read` must actually work");
    }

    /// Regression: `capabilities-self` must not advertise scope-gated
    /// (`scopes = ["shared"|"owner"]`) capabilities the caller has not
    /// actually been granted via ownership or an active share. The
    /// `acl.capabilities` dry-run runs as `Operation::List`, whose
    /// `is_list` short-circuit defers scope filtering and would otherwise
    /// leak the rule's full capability set (e.g. `update`) — making the GUI
    /// enable Edit/Delete for a read-only share-grantee that the server
    /// then rejects with 403. Ungated rules must still report fully.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_capabilities_self_scope_gated_not_leaked() {
        let mut server = TestHttpServer::new("test_capabilities_self_scope_gated", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        // One policy with a scope-gated rule (no share/owner exists for the
        // caller, so its caps must NOT surface) and an ungated rule (must
        // surface fully — guards against over-pruning).
        let policy_hcl = r#"
            path "resources/resources/shared-thing" {
                capabilities = ["read", "list", "update"]
                scopes       = ["shared"]
            }
            path "resources/resources/plain-thing" {
                capabilities = ["read", "update"]
            }
        "#;
        let (pol_status, pol_resp) = server
            .write(
                "v1/sys/policies/acl/scoped-res",
                serde_json::json!({ "policy": policy_hcl }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert!((200..300).contains(&pol_status), "policy write must succeed: {pol_status} {pol_resp:?}");

        server
            .write("v1/sys/auth/pass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), Some(&root))
            .unwrap();
        server
            .write(
                "v1/auth/pass/users/grantee",
                serde_json::json!({
                    "password": "hunter22XX!",
                    "token_policies": "scoped-res",
                    "ttl": 0,
                })
                .as_object()
                .cloned(),
                Some(&root),
            )
            .unwrap();

        let token = server
            .write(
                "v1/auth/pass/login/grantee",
                serde_json::json!({ "password": "hunter22XX!" }).as_object().cloned(),
                None,
            )
            .unwrap()
            .1
            .get("auth")
            .and_then(|a| a.get("client_token"))
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();

        let caps_for = |path: &str| -> Vec<String> {
            let (status, resp) = server
                .request(
                    "POST",
                    "v2/sys/capabilities-self",
                    serde_json::json!({ "paths": [path] }).as_object().cloned(),
                    Some(&token),
                    None,
                )
                .unwrap();
            assert_eq!(status, 200, "capabilities-self must succeed: {resp:?}");
            resp.get("capabilities")
                .and_then(|c| c.get(path))
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default()
        };

        // Scope-gated rule, caller has no share/ownership: the rule's
        // capabilities (incl. `update`) must NOT leak.
        let shared = caps_for("resources/resources/shared-thing");
        assert!(
            !shared.contains(&"update".to_string()),
            "scope-gated `update` must not leak to a non-grantee: {shared:?}"
        );
        assert!(!shared.contains(&"read".to_string()), "scope-gated `read` must not leak to a non-grantee: {shared:?}");

        // Ungated rule: full capabilities still reported (no over-pruning).
        let plain = caps_for("resources/resources/plain-thing");
        assert!(plain.contains(&"read".to_string()), "got {plain:?}");
        assert!(plain.contains(&"update".to_string()), "got {plain:?}");
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_policy_acl_dry_run_endpoint() {
        let mut server = TestHttpServer::new("test_policy_acl_dry_run", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();
        // Dry-run lives under /v2 (project rule: new routes are v2-only);
        // strip the harness's hardcoded `/v1` so `v2/...` resolves.
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        // --- A draft exercising every match_kind + deny precedence ----
        let draft = r#"
            path "secret/data/exact" { capabilities = ["read"] }
            path "secret/data/team/*" { capabilities = ["read", "create"] }
            path "secret/data/team/+/config" { capabilities = ["update"] }
            path "secret/data/locked/*" { capabilities = ["deny"] }
        "#;
        let cases = serde_json::json!([
            { "path": "secret/data/exact", "capability": "read" },
            { "path": "secret/data/exact", "capability": "delete" },
            { "path": "secret/data/team/x/y", "capability": "create" },
            { "path": "secret/data/team/alpha/config", "capability": "update" },
            { "path": "secret/data/locked/thing", "capability": "read" },
            { "path": "nowhere/here", "capability": "read" }
        ]);
        let (status, resp) = server
            .request(
                "POST",
                "v2/sys/policies/acl/test",
                serde_json::json!({ "policy": draft, "cases": cases }).as_object().cloned(),
                Some(&root),
                None,
            )
            .unwrap();
        assert_eq!(status, 200, "dry-run must succeed: {resp:?}");
        assert_eq!(resp["parse_ok"], Value::Bool(true), "{resp:?}");
        let results = resp["results"].as_array().unwrap();
        assert_eq!(results.len(), 6);

        // exact grant
        assert_eq!(results[0]["allowed"], Value::Bool(true));
        assert_eq!(results[0]["match_kind"], "exact");
        assert_eq!(results[0]["matched_path"], "secret/data/exact");
        // exact rule present but capability absent
        assert_eq!(results[1]["allowed"], Value::Bool(false));
        assert_eq!(results[1]["match_kind"], "exact");
        // prefix grant
        assert_eq!(results[2]["allowed"], Value::Bool(true));
        assert_eq!(results[2]["match_kind"], "prefix");
        assert_eq!(results[2]["matched_path"], "secret/data/team/*");
        // segment-wildcard grant
        assert_eq!(results[3]["allowed"], Value::Bool(true));
        assert_eq!(results[3]["match_kind"], "segment_wildcard");
        assert_eq!(results[3]["matched_path"], "secret/data/team/+/config");
        // explicit deny
        assert_eq!(results[4]["allowed"], Value::Bool(false));
        assert_eq!(results[4]["denied_by_deny"], Value::Bool(true));
        // no match
        assert_eq!(results[5]["allowed"], Value::Bool(false));
        assert_eq!(results[5]["denied_by_deny"], Value::Bool(false));
        assert_eq!(results[5]["match_kind"], "none");
        assert_eq!(results[5]["matched_path"], Value::Null);

        // --- Parse error is a normal result, not an HTTP error --------
        let (status, resp) = server
            .request(
                "POST",
                "v2/sys/policies/acl/test",
                serde_json::json!({ "policy": "path \"x\" { capabilities = [", "cases": [] }).as_object().cloned(),
                Some(&root),
                None,
            )
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(resp["parse_ok"], Value::Bool(false), "{resp:?}");
        assert!(!resp["errors"].as_array().unwrap().is_empty());

        // --- The forbidden `+*` wildcard combo is reported as a parse
        //     error (the parser rejects it before save). --------------
        let (_status, resp) = server
            .request(
                "POST",
                "v2/sys/policies/acl/test",
                serde_json::json!({ "policy": "path \"secret/+*\" { capabilities = [\"read\"] }", "cases": [] })
                    .as_object()
                    .cloned(),
                Some(&root),
                None,
            )
            .unwrap();
        assert_eq!(resp["parse_ok"], Value::Bool(false), "{resp:?}");

        // --- Correct verdict for a built-in: administrator grants every
        //     capability on every path via a `*` prefix rule. ----------
        let (status, admin) = server.read("v1/sys/policies/acl/administrator", Some(&root)).unwrap();
        assert_eq!(status, 200, "{admin:?}");
        let admin_hcl = admin["policy"].as_str().expect("administrator policy HCL");
        let (status, resp) = server
            .request(
                "POST",
                "v2/sys/policies/acl/test",
                serde_json::json!({
                    "policy": admin_hcl,
                    "cases": [ { "path": "secret/data/anything", "capability": "sudo" } ]
                })
                .as_object()
                .cloned(),
                Some(&root),
                None,
            )
            .unwrap();
        assert_eq!(status, 200, "{resp:?}");
        assert_eq!(resp["parse_ok"], Value::Bool(true));
        assert_eq!(resp["results"][0]["allowed"], Value::Bool(true));
        assert_eq!(resp["results"][0]["match_kind"], "prefix");

        // --- The dry-run never persists. The draft above had no `name`
        //     (stored internally as `__draft__`); it must not appear in
        //     the policy list, and the built-ins are untouched. --------
        let (status, list) = server.read("v1/sys/policies/acl", Some(&root)).unwrap();
        assert_eq!(status, 200, "{list:?}");
        let keys: Vec<String> = list["keys"]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        assert!(!keys.iter().any(|k| k == "__draft__"), "dry-run must not persist: {keys:?}");
        assert!(keys.iter().any(|k| k == "administrator"), "built-ins intact: {keys:?}");
    }

    /// Multi-policy effectivity: the dry-run must report what a *token*
    /// gets, not what the draft says in isolation.
    ///
    /// ACL precedence picks one winning rule and unions capabilities only
    /// between identical path strings, and `default` rides on every token —
    /// so an admin draft validated alone looks correct while being narrowed
    /// in production. That is the defect class fixed by the `default`
    /// restatement in `policy_store.rs`; this asserts the validator can now
    /// see it. See features/policy-builder-validator.md.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_policy_acl_dry_run_multi_policy() {
        let mut server = TestHttpServer::new("test_policy_acl_dry_run_multi", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        // An "administrator"-shaped draft: everything, everywhere. Exactly
        // the policy an operator would validate and believe.
        let draft = r#"path "*" { capabilities = ["create", "read", "update", "delete", "list", "sudo"] }"#;

        let run = |server: &mut TestHttpServer, body: serde_json::Value| {
            let (status, resp) = server
                .request("POST", "v2/sys/policies/acl/test", body.as_object().cloned(), Some(&root), None)
                .unwrap();
            (status, resp)
        };

        // --- Default: `default` is attached, because every token has it --
        let (status, resp) = run(
            &mut server,
            serde_json::json!({
                "policy": draft,
                "name": "my-admin",
                "cases": [
                    { "path": "rustion/targets/abc", "capability": "delete" },
                    { "path": "sys/capabilities-self", "capability": "read" },
                    { "path": "secret/data/anything", "capability": "delete" }
                ]
            }),
        );
        assert_eq!(status, 200, "{resp:?}");
        assert_eq!(resp["parse_ok"], Value::Bool(true), "{resp:?}");
        let r = &resp["results"];

        // The exact regression: `default`'s read-only `rustion/targets/+`
        // out-specifies `path "*"`, so delete is withheld — and the row
        // names `default` as the author of the winning rule while still
        // reporting that the draft alone would have allowed it.
        assert_eq!(r[0]["allowed"], Value::Bool(false), "{:?}", r[0]);
        assert_eq!(r[0]["draft_only_allowed"], Value::Bool(true), "{:?}", r[0]);
        assert_eq!(r[0]["match_kind"], "segment_wildcard");
        assert_eq!(r[0]["matched_path"], "rustion/targets/+");
        assert_eq!(r[0]["granting_policies"], serde_json::json!(["default"]), "{:?}", r[0]);
        assert_eq!(r[0]["evaluated_policies"], serde_json::json!(["my-admin", "default"]));
        assert_eq!(r[0]["missing_policies"], serde_json::json!([]));

        // Same narrowing through an exact rule.
        assert_eq!(r[1]["allowed"], Value::Bool(false), "{:?}", r[1]);
        assert_eq!(r[1]["draft_only_allowed"], Value::Bool(true));
        assert_eq!(r[1]["match_kind"], "exact");
        assert_eq!(r[1]["granting_policies"], serde_json::json!(["default"]));

        // A path `default` only reaches through a scope-gated rule is not
        // narrowed: gated rules are stored unmerged and layered additively,
        // so they never out-specify anything.
        assert_eq!(r[2]["allowed"], Value::Bool(true), "{:?}", r[2]);
        assert_eq!(r[2]["granting_policies"], serde_json::json!(["my-admin"]));

        // --- Explicit empty array: the draft alone (old behaviour) ------
        let (_status, resp) = run(
            &mut server,
            serde_json::json!({
                "policy": draft,
                "name": "my-admin",
                "cases": [ { "path": "rustion/targets/abc", "capability": "delete", "policies": [] } ]
            }),
        );
        let r = &resp["results"][0];
        assert_eq!(r["allowed"], Value::Bool(true), "draft alone grants delete: {r:?}");
        assert_eq!(r["granting_policies"], serde_json::json!(["my-admin"]));
        assert_eq!(r["evaluated_policies"], serde_json::json!(["my-admin"]));

        // --- The built-in `administrator` restates `default`'s rules, so
        //     it is *not* narrowed, and both authors are named. ----------
        let (status, admin) = server.read("v1/sys/policies/acl/administrator", Some(&root)).unwrap();
        assert_eq!(status, 200, "{admin:?}");
        let admin_hcl = admin["policy"].as_str().expect("administrator policy HCL").to_string();
        let (_status, resp) = run(
            &mut server,
            serde_json::json!({
                "policy": admin_hcl,
                "name": "administrator",
                "cases": [ { "path": "rustion/targets/abc", "capability": "delete" } ]
            }),
        );
        let r = &resp["results"][0];
        assert_eq!(r["allowed"], Value::Bool(true), "restated path unions: {r:?}");
        let granting: Vec<String> =
            r["granting_policies"].as_array().unwrap().iter().filter_map(|v| v.as_str().map(String::from)).collect();
        assert!(granting.contains(&"administrator".to_string()), "{granting:?}");
        assert!(granting.contains(&"default".to_string()), "{granting:?}");

        // --- An attached policy that does not exist is reported, not
        //     silently dropped: the ACL is narrower than the token. -----
        let (_status, resp) = run(
            &mut server,
            serde_json::json!({
                "policy": draft,
                "name": "my-admin",
                "cases": [ { "path": "a/b", "capability": "read", "policies": ["default", "no-such-policy"] } ]
            }),
        );
        let r = &resp["results"][0];
        assert_eq!(r["missing_policies"], serde_json::json!(["no-such-policy"]), "{r:?}");
        assert_eq!(r["evaluated_policies"], serde_json::json!(["my-admin", "default"]));

        // --- Editing `default` itself: the draft *is* the attached policy,
        //     so the stored copy must not be merged back in underneath. --
        let (_status, resp) = run(
            &mut server,
            serde_json::json!({
                "policy": r#"path "sys/capabilities-self" { capabilities = ["update", "read"] }"#,
                "name": "default",
                "cases": [ { "path": "sys/capabilities-self", "capability": "read" } ]
            }),
        );
        let r = &resp["results"][0];
        assert_eq!(r["evaluated_policies"], serde_json::json!(["default"]), "{r:?}");
        assert_eq!(r["allowed"], Value::Bool(true), "the draft's own widening applies: {r:?}");

        // --- Naming `root` is refused rather than filtered ---------------
        let (status, _resp) = run(
            &mut server,
            serde_json::json!({
                "policy": draft,
                "name": "my-admin",
                "cases": [ { "path": "a/b", "capability": "read", "policies": ["root"] } ]
            }),
        );
        assert_eq!(status, 400, "root must be refused as an attached policy");

        // --- Still stateless: nothing above was persisted ---------------
        let (status, list) = server.read("v1/sys/policies/acl", Some(&root)).unwrap();
        assert_eq!(status, 200, "{list:?}");
        let keys: Vec<String> = list["keys"]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        assert!(!keys.iter().any(|k| k == "my-admin"), "dry-run must not persist: {keys:?}");
    }

    /// Attaching a policy reads it, so the dry-run must not hand its rules to
    /// a caller who could not fetch it directly. A token holding `update` on
    /// the dry-run route but no `read` on `sys/policies/acl/*` gets 403 for a
    /// named policy, and can still evaluate its draft alone.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_policy_acl_dry_run_requires_read_on_attached_policy() {
        let mut server = TestHttpServer::new("test_policy_acl_dry_run_authz", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();
        // The harness hardcodes `/v1` in `url_prefix`; strip it so both
        // `v1/...` and `v2/...` paths below resolve.
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        // The dry-run route and nothing else: no `read` anywhere under
        // `sys/policies/acl/`, so no policy may be attached.
        server
            .write(
                "v1/sys/policies/acl/dry-run-only",
                serde_json::json!({
                    "policy": r#"path "sys/policies/acl/test" { capabilities = ["update"] }"#
                })
                .as_object()
                .cloned(),
                Some(&root),
            )
            .unwrap();
        let (status, resp) = server
            .write("v1/sys/auth/pass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), Some(&root))
            .unwrap();
        assert!(status < 300, "mounting userpass: {status} {resp:?}");
        let (status, resp) = server
            .write(
                "v1/auth/pass/users/dryrun",
                serde_json::json!({
                    "password": "hunter22XX!",
                    "token_policies": "dry-run-only",
                    "ttl": 0,
                })
                .as_object()
                .cloned(),
                Some(&root),
            )
            .unwrap();
        assert!(status < 300, "creating the user: {status} {resp:?}");
        let (status, resp) = server
            .write(
                "v1/auth/pass/login/dryrun",
                serde_json::json!({ "password": "hunter22XX!" }).as_object().cloned(),
                None,
            )
            .unwrap();
        let token =
            resp["auth"]["client_token"].as_str().unwrap_or_else(|| panic!("login: {status} {resp:?}")).to_string();

        let draft = r#"path "a/b" { capabilities = ["read"] }"#;

        // The implicit `default` attachment is refused, loudly.
        let (status, resp) = server
            .request(
                "POST",
                "v2/sys/policies/acl/test",
                serde_json::json!({
                    "policy": draft,
                    "name": "scratch",
                    "cases": [ { "path": "a/b", "capability": "read" } ]
                })
                .as_object()
                .cloned(),
                Some(&token),
                None,
            )
            .unwrap();
        assert_eq!(status, 403, "attaching an unreadable policy must fail closed: {resp:?}");

        // Draft-alone still works — the caller's own text, nothing read.
        let (status, resp) = server
            .request(
                "POST",
                "v2/sys/policies/acl/test",
                serde_json::json!({
                    "policy": draft,
                    "name": "scratch",
                    "cases": [ { "path": "a/b", "capability": "read", "policies": [] } ]
                })
                .as_object()
                .cloned(),
                Some(&token),
                None,
            )
            .unwrap();
        assert_eq!(status, 200, "{resp:?}");
        assert_eq!(resp["results"][0]["allowed"], Value::Bool(true), "{resp:?}");
        assert_eq!(resp["results"][0]["evaluated_policies"], serde_json::json!(["scratch"]));
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_policy_tests_persistence_endpoint() {
        let mut server = TestHttpServer::new("test_policy_tests_persistence", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        // Empty by default.
        let (status, resp) = server.read("v2/sys/policy-tests/my-policy", Some(&root)).unwrap();
        assert_eq!(status, 200, "{resp:?}");
        assert_eq!(resp["cases"].as_array().unwrap().len(), 0);

        // Save two cases.
        let (status, _) = server
            .request(
                "POST",
                "v2/sys/policy-tests/my-policy",
                serde_json::json!({
                    "cases": [
                        { "path": "secret/data/x", "capability": "read", "expect": "allow", "note": "sre reads" },
                        { "path": "secret/data/x", "capability": "delete", "expect": "deny" }
                    ]
                })
                .as_object()
                .cloned(),
                Some(&root),
                None,
            )
            .unwrap();
        assert_eq!(status, 204, "write returns No Content");

        // Read them back intact.
        let (_status, resp) = server.read("v2/sys/policy-tests/my-policy", Some(&root)).unwrap();
        let cases = resp["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 2);
        assert_eq!(cases[0]["path"], "secret/data/x");
        assert_eq!(cases[0]["capability"], "read");
        assert_eq!(cases[0]["expect"], "allow");
        assert_eq!(cases[0]["note"], "sre reads");
        assert_eq!(cases[1]["expect"], "deny");
        // No `policies` field was sent, so none comes back — "unspecified"
        // must stay distinguishable from an explicit empty list, since the
        // two mean opposite things at run time (see `PolicyTestCase`).
        assert!(cases[0].get("policies").is_none(), "{:?}", cases[0]);

        // The tri-state round-trips: absent, explicitly empty, explicit set.
        let (status, _) = server
            .request(
                "POST",
                "v2/sys/policy-tests/my-policy",
                serde_json::json!({
                    "cases": [
                        { "path": "a", "capability": "read", "expect": "allow" },
                        { "path": "b", "capability": "read", "expect": "allow", "policies": [] },
                        { "path": "c", "capability": "read", "expect": "allow", "policies": ["default", "totp-admin"] }
                    ]
                })
                .as_object()
                .cloned(),
                Some(&root),
                None,
            )
            .unwrap();
        assert_eq!(status, 204);
        let (_status, resp) = server.read("v2/sys/policy-tests/my-policy", Some(&root)).unwrap();
        let cases = resp["cases"].as_array().unwrap();
        assert!(cases[0].get("policies").is_none(), "absent stays absent: {:?}", cases[0]);
        assert_eq!(cases[1]["policies"], serde_json::json!([]), "{:?}", cases[1]);
        assert_eq!(cases[2]["policies"], serde_json::json!(["default", "totp-admin"]));

        // An empty array clears them.
        let (status, _) = server
            .request(
                "POST",
                "v2/sys/policy-tests/my-policy",
                serde_json::json!({ "cases": [] }).as_object().cloned(),
                Some(&root),
                None,
            )
            .unwrap();
        assert_eq!(status, 204);
        let (_status, resp) = server.read("v2/sys/policy-tests/my-policy", Some(&root)).unwrap();
        assert_eq!(resp["cases"].as_array().unwrap().len(), 0);
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_cache_flush_endpoint_as_root_succeeds() {
        let mut server = TestHttpServer::new("test_cache_flush_endpoint", true).await;
        server.token = server.root_token.clone();

        // POST sys/cache/flush as root succeeds. Same response shape as
        // sys/audit disable (204 No Content via Ok(None)).
        let _ = server.write("sys/cache/flush", None, None).unwrap();
    }

    /// Defense-in-depth regression: a userpass caller with only the
    /// `default` policy must NOT see any secret-engine or auth-method
    /// mounts via `sys/internal/ui/mounts`. This is the endpoint the
    /// Tauri dashboard now routes through after we closed the
    /// bypass that previously read the router's mount table directly.
    /// If a regression reintroduces that bypass — or the ACL filter
    /// in `handle_internal_ui_mounts_read` starts leaking — this test
    /// catches it.
    /// Userpass create / password-change / delete all show up in
    /// the audit trail under the `user` category. Regression for the
    /// gap where user lifecycle operations were invisible on the
    /// Admin → Audit page.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_audit_events_includes_user_lifecycle() {
        let mut server = TestHttpServer::new("test_audit_events_includes_user_lifecycle", true).await;
        server.token = server.root_token.clone();

        let _ = server
            .write("sys/auth/pass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), None)
            .unwrap();

        let _ = server
            .write(
                "auth/pass/users/alice",
                serde_json::json!({ "password": "hunter22XX!", "token_policies": "default" }).as_object().cloned(),
                None,
            )
            .unwrap();

        let _ = server
            .write(
                "auth/pass/users/alice/password",
                serde_json::json!({ "password": "hunter22XX_new!" }).as_object().cloned(),
                None,
            )
            .unwrap();

        let _ = server.delete("auth/pass/users/alice", None, None).unwrap();

        let ret = server.read("sys/audit/events", None).unwrap().1;
        let events = ret.get("events").and_then(|v| v.as_array()).cloned().unwrap_or_default();

        let matching: Vec<_> = events
            .iter()
            .filter(|e| {
                e.get("category").and_then(|v| v.as_str()) == Some("user")
                    && e.get("target").and_then(|v| v.as_str()) == Some("userpass/alice")
            })
            .collect();

        let ops: Vec<String> =
            matching.iter().map(|e| e.get("op").and_then(|v| v.as_str()).unwrap_or("").to_string()).collect();

        assert!(ops.contains(&"create".to_string()), "missing create in {ops:?}");
        assert!(ops.contains(&"password-change".to_string()), "missing password-change in {ops:?}",);
        assert!(ops.contains(&"delete".to_string()), "missing delete in {ops:?}");

        // Regression: root-token operations used to store an empty
        // actor (no `entity_id`), which rendered as "(unknown)" in
        // the Admin → Audit page. `caller_audit_actor` now falls
        // back to `auth.display_name` so root writes surface as
        // `"root"`.
        let users: Vec<String> =
            matching.iter().map(|e| e.get("user").and_then(|v| v.as_str()).unwrap_or("").to_string()).collect();
        assert!(users.iter().all(|u| u == "root"), "root-token audit rows should surface as 'root', got {users:?}",);
    }

    /// A password login records a `login` op and a self-revoke records a
    /// `logout` op, both under the `login` category. Regression for two
    /// gaps: the GUI's security-key login hits the userpass-integrated
    /// FIDO2 path (which v0.18.1 left un-instrumented while wiring the
    /// unused standalone `fido2/` backend), and logout neither revoked
    /// the token server-side nor produced an audit row.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_audit_events_includes_login_and_logout() {
        let mut server = TestHttpServer::new("test_audit_events_includes_login_and_logout", true).await;
        server.token = server.root_token.clone();

        server.write("sys/auth/pass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), None).unwrap();
        server
            .write(
                "auth/pass/users/bob",
                serde_json::json!({ "password": "hunter22XX!", "token_policies": "default" }).as_object().cloned(),
                None,
            )
            .unwrap();

        // Password login -> records a `login` event and mints bob's token.
        let login = server
            .write("auth/pass/login/bob", serde_json::json!({ "password": "hunter22XX!" }).as_object().cloned(), None)
            .unwrap()
            .1;
        let bob_token = login
            .get("auth")
            .and_then(|a| a.get("client_token"))
            .and_then(|v| v.as_str())
            .expect("login should mint a client_token")
            .to_string();

        // Self-revoke with bob's own token -> records a `logout` event.
        // `default` policy is granted `update` on this path, so this also
        // exercises the ACL grant that was previously unserved.
        server.write("auth/token/revoke-self", None, Some(&bob_token)).unwrap();

        let ret = server.read("sys/audit/events", None).unwrap().1;
        let ops: Vec<String> = ret
            .get("events")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter(|e| e.get("category").and_then(|v| v.as_str()) == Some("login"))
            .map(|e| e.get("op").and_then(|v| v.as_str()).unwrap_or("").to_string())
            .collect();

        assert!(ops.contains(&"login".to_string()), "missing login op in {ops:?}");
        assert!(ops.contains(&"logout".to_string()), "missing logout op in {ops:?}");
    }

    /// A GUI token sign-in (presenting an existing token, validated via
    /// `lookup-self`) records a `login` event under the `token/` mount
    /// through the self-service `auth/token/audit-login` endpoint.
    /// Regression for the gap where token logins — unlike password /
    /// FIDO2 / approle — left no row on the Admin → Audit page because
    /// presenting a token is not a credential-backend login event.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_audit_events_includes_token_login() {
        let mut server = TestHttpServer::new("test_audit_events_includes_token_login", true).await;
        server.token = server.root_token.clone();

        // The endpoint any authenticated token may call (granted by the
        // `default` policy) — this is the exact call the GUI makes after
        // a pasted token validates against `lookup-self`.
        let tok = server.root_token.clone();
        server.write("auth/token/audit-login", None, Some(&tok)).unwrap();

        let ret = server.read("sys/audit/events", None).unwrap().1;
        let rows: Vec<(String, String)> = ret
            .get("events")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter(|e| e.get("category").and_then(|v| v.as_str()) == Some("login"))
            .map(|e| {
                (
                    e.get("op").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    e.get("target").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                )
            })
            .collect();

        assert!(
            rows.iter().any(|(op, target)| op == "login" && target.starts_with("token/")),
            "missing token login row in {rows:?}"
        );
    }

    /// A rejected SSO callback records a `login-failed` event under the
    /// backend's mount (`oidc/` here) so failed federated sign-ins are
    /// auditable. Regression for the gap where the OIDC/SAML callback
    /// handlers minted tokens (or rejected attempts) without ever
    /// touching the login-audit trail. We exercise the failure path: a
    /// callback with an unknown `state` is rejected before any token is
    /// issued, which the wrapper still records.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_audit_events_includes_sso_callback_failure() {
        let mut server = TestHttpServer::new("test_audit_events_includes_sso_callback_failure", true).await;
        server.token = server.root_token.clone();

        // Mount OIDC + SAML; both `callback` endpoints are unauth paths.
        server.write("sys/auth/oidc", serde_json::json!({ "type": "oidc" }).as_object().cloned(), None).unwrap();
        server.write("sys/auth/saml", serde_json::json!({ "type": "saml" }).as_object().cloned(), None).unwrap();

        // Unknown state (OIDC) / unconfigured mount (SAML) → both reject
        // before minting a token, exercising the failure-recording path.
        let _ = server.write(
            "auth/oidc/callback",
            serde_json::json!({ "state": "nope", "code": "nope" }).as_object().cloned(),
            Some(""),
        );
        let _ = server.write(
            "auth/saml/callback",
            serde_json::json!({ "saml_response": "bm9wZQ==", "relay_state": "nope" }).as_object().cloned(),
            Some(""),
        );

        let ret = server.read("sys/audit/events", None).unwrap().1;
        let rows: Vec<(String, String)> = ret
            .get("events")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter(|e| e.get("category").and_then(|v| v.as_str()) == Some("login"))
            .map(|e| {
                (
                    e.get("op").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    e.get("target").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                )
            })
            .collect();

        assert!(
            rows.iter().any(|(op, target)| op == "login-failed" && target.starts_with("oidc/")),
            "missing oidc login-failed row in {rows:?}"
        );
        assert!(
            rows.iter().any(|(op, target)| op == "login-failed" && target.starts_with("saml/")),
            "missing saml login-failed row in {rows:?}"
        );
    }

    /// Share grants and revocations show up in the audit trail under
    /// the `share` category. Regression for the original gap where
    /// the aggregator only pulled policy/group history and sharing
    /// activity was invisible on the Admin → Audit page.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_audit_events_includes_share_grants_and_revokes() {
        let mut server = TestHttpServer::new("test_audit_events_includes_share_grants_and_revokes", true).await;
        server.token = server.root_token.clone();

        // Grant a share — generates a `share`/`grant` row.
        // The URL segment is base64url(canonical_path) per the sharing
        // route definition; "secret/foo" encodes to "c2VjcmV0L2Zvbw".
        let target_b64 = "c2VjcmV0L2Zvbw";
        let grantee = "ent-grantee-uuid-111";
        let _ = server
            .write(
                &format!("identity/sharing/by-target/kv-secret/{target_b64}/{grantee}"),
                serde_json::json!({
                    "target_kind": "kv-secret",
                    "target_path": "secret/foo",
                    "capabilities": "read,list",
                })
                .as_object()
                .cloned(),
                None,
            )
            .unwrap();

        // Revoke it — generates a `share`/`revoke` row.
        let _ =
            server.delete(&format!("identity/sharing/by-target/kv-secret/{target_b64}/{grantee}"), None, None).unwrap();

        let ret = server.read("sys/audit/events", None).unwrap().1;
        let events = ret.get("events").and_then(|v| v.as_array()).cloned().unwrap_or_default();

        let has_grant = events.iter().any(|e| {
            e.get("category").and_then(|v| v.as_str()) == Some("share")
                && e.get("op").and_then(|v| v.as_str()) == Some("grant")
                && e.get("target").and_then(|v| v.as_str()) == Some("kv-secret:secret/foo")
        });
        let has_revoke = events.iter().any(|e| {
            e.get("category").and_then(|v| v.as_str()) == Some("share")
                && e.get("op").and_then(|v| v.as_str()) == Some("revoke")
                && e.get("target").and_then(|v| v.as_str()) == Some("kv-secret:secret/foo")
        });
        assert!(has_grant, "expected share/grant event in {events:?}");
        assert!(has_revoke, "expected share/revoke event in {events:?}");
    }

    /// The audit aggregator returns a newest-first list of events
    /// drawn from policy, identity-group, and asset-group history.
    /// Smoke test: root creates a policy + group, reads
    /// `sys/audit/events`, gets at least those two events back.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_audit_events_aggregator_basic() {
        let mut server = TestHttpServer::new("test_audit_events_aggregator_basic", true).await;
        server.token = server.root_token.clone();

        // Create a policy — shows up as a "policy" create event.
        let _ = server
            .write(
                "sys/policies/acl/audit-test-pol",
                serde_json::json!({ "policy": r#"path "secret/*" { capabilities = ["read"] }"# }).as_object().cloned(),
                None,
            )
            .unwrap();

        // Create an identity user-group — shows up as "identity-group-user".
        let _ = server
            .write(
                "identity/group/user/audit-test-grp",
                serde_json::json!({ "members": "alice" }).as_object().cloned(),
                None,
            )
            .unwrap();

        let ret = server.read("sys/audit/events", None).unwrap().1;
        let events = ret.get("events").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        assert!(!events.is_empty(), "audit trail should not be empty");

        let has_policy = events.iter().any(|e| {
            e.get("category").and_then(|v| v.as_str()) == Some("policy")
                && e.get("target").and_then(|v| v.as_str()) == Some("audit-test-pol")
        });
        let has_group = events.iter().any(|e| {
            e.get("category").and_then(|v| v.as_str()) == Some("identity-group-user")
                && e.get("target").and_then(|v| v.as_str()) == Some("audit-test-grp")
        });
        assert!(has_policy, "expected policy event in {events:?}");
        assert!(has_group, "expected identity-group-user event in {events:?}");
    }

    /// The policy / identity-group / asset-group collectors read their
    /// whole history keyspace in one bulk scan, re-deriving the object
    /// name from the `{name}/{seq}` key rather than calling
    /// `list_history` per object.
    ///
    /// Pins the two properties that rewrite could break: every name's
    /// rows survive, attributed to the right name, with multiple rows per
    /// name; and history of an object that no longer exists stays out.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_audit_events_bulk_history_scan_covers_every_name() {
        let mut server = TestHttpServer::new("test_audit_events_bulk_history_scan_covers_every_name", true).await;
        server.token = server.root_token.clone();

        let policy_body = |caps: &str| {
            serde_json::json!({
                "policy": format!(r#"path "secret/*" {{ capabilities = [{caps}] }}"#)
            })
            .as_object()
            .cloned()
        };

        // Two live policies, one written twice so it carries two history
        // rows under the same name prefix.
        let _ = server.write("sys/policies/acl/bulk-pol-a", policy_body(r#""read""#), None).unwrap();
        let _ = server.write("sys/policies/acl/bulk-pol-a", policy_body(r#""read", "list""#), None).unwrap();
        let _ = server.write("sys/policies/acl/bulk-pol-b", policy_body(r#""read""#), None).unwrap();

        // A third policy, then deleted: its history rows remain in storage
        // but must not surface.
        let _ = server.write("sys/policies/acl/bulk-pol-gone", policy_body(r#""read""#), None).unwrap();
        let _ = server.delete("sys/policies/acl/bulk-pol-gone", None, None).unwrap();

        for name in ["bulk-grp-a", "bulk-grp-b"] {
            let _ = server
                .write(
                    &format!("identity/group/user/{name}"),
                    serde_json::json!({ "members": "alice" }).as_object().cloned(),
                    None,
                )
                .unwrap();
        }
        let _ = server
            .write(
                "resource-group/groups/bulk-asset-a",
                serde_json::json!({ "resources": "secret/data/x" }).as_object().cloned(),
                None,
            )
            .unwrap();

        let ret = server.read("sys/audit/events", None).unwrap().1;
        let events = ret.get("events").and_then(|v| v.as_array()).cloned().unwrap_or_default();

        let count = |category: &str, target: &str| {
            events
                .iter()
                .filter(|e| {
                    e.get("category").and_then(|v| v.as_str()) == Some(category)
                        && e.get("target").and_then(|v| v.as_str()) == Some(target)
                })
                .count()
        };

        assert_eq!(
            count("policy", "bulk-pol-a"),
            2,
            "both history rows of the twice-written policy must survive: {events:?}"
        );
        assert_eq!(count("policy", "bulk-pol-b"), 1, "the second policy's row: {events:?}");
        assert_eq!(count("policy", "bulk-pol-gone"), 0, "history of a deleted policy must stay out: {events:?}");
        for name in ["bulk-grp-a", "bulk-grp-b"] {
            assert_eq!(
                count("identity-group-user", name),
                1,
                "group {name} must be attributed to its own name: {events:?}"
            );
        }
        assert_eq!(count("asset-group", "bulk-asset-a"), 1, "the asset group's create row: {events:?}");
    }

    /// Regression: the `bv-client` remote backend sends a GET whose
    /// `from`/`to`/`limit` live in the JSON *body*, not the query string.
    /// The HTTP shim must read the body too, otherwise remote callers
    /// (the desktop GUI in remote mode) get an unwindowed, unbounded
    /// event list — which made the dashboard's "Recent activity" panel
    /// show stale events while the 24h KPI correctly read zero.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_audit_events_filters_from_json_body() {
        let mut server = TestHttpServer::new("test_audit_events_filters_from_json_body", true).await;
        server.token = server.root_token.clone();

        for n in ["p-alpha", "p-beta", "p-gamma"] {
            let _ = server
                .write(
                    &format!("sys/policies/acl/{n}"),
                    serde_json::json!({ "policy": r#"path "secret/*" { capabilities = ["read"] }"# })
                        .as_object()
                        .cloned(),
                    None,
                )
                .unwrap();
        }

        let count = |v: &Value| v.get("events").and_then(|e| e.as_array()).map(|a| a.len()).unwrap_or(0);

        // Baseline: no params → every event present.
        let all = server.read("sys/audit/events", None).unwrap().1;
        assert!(count(&all) >= 3, "expected the three policy events: {all:?}");

        // `limit` in the JSON body of the GET must cap the result.
        let limited = server
            .request(
                "GET",
                "sys/audit/events",
                serde_json::json!({ "limit": 2 }).as_object().cloned(),
                Some(&server.root_token),
                None,
            )
            .unwrap()
            .1;
        assert_eq!(count(&limited), 2, "limit in the JSON body must cap results: {limited:?}");

        // A far-future `from` in the body must window everything out.
        let windowed = server
            .request(
                "GET",
                "sys/audit/events",
                serde_json::json!({ "from": "2099-01-01T00:00:00+00:00" }).as_object().cloned(),
                Some(&server.root_token),
                None,
            )
            .unwrap()
            .1;
        assert_eq!(count(&windowed), 0, "a future `from` must filter all events out: {windowed:?}");
    }

    /// A plain authenticated principal (only the built-in `default` policy) can
    /// read `sys/dashboard/summary` — the Dashboard is the landing page for every
    /// session, so without the grant its single fetch always 403'd and the page
    /// rendered nothing but "HTTP 403: Permission denied".
    ///
    /// The privileged half must stay privileged: the `audit_24h` / `attention`
    /// blocks are deployment-wide (not ACL-filtered, not namespace-scoped), so
    /// they are **omitted** for a caller that cannot read `sys/audit/events`.
    /// Omitted rather than zeroed — a zero would assert "nothing failed" and
    /// hand every tenant token the deployment's denial and failed-login rates.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_dashboard_summary_for_a_default_only_principal() {
        let mut server = TestHttpServer::new("test_dashboard_summary_default_only", true).await;
        server.token = server.root_token.clone();
        let root = server.root_token.clone();

        let _ = server
            .write("sys/auth/pass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), None)
            .unwrap();
        let _ = server
            .write(
                "auth/pass/users/plainuser",
                serde_json::json!({ "password": "dash-pw-plain-1", "token_policies": "default", "ttl": 0 })
                    .as_object()
                    .cloned(),
                None,
            )
            .unwrap();
        let token = server
            .write(
                "auth/pass/login/plainuser",
                serde_json::json!({ "password": "dash-pw-plain-1" }).as_object().cloned(),
                None,
            )
            .unwrap()
            .1
            .get("auth")
            .and_then(|a| a.get("client_token"))
            .and_then(|v| v.as_str())
            .expect("client_token")
            .to_string();

        // The grant: this used to be a 403.
        let (status, ret) = server.read("sys/dashboard/summary", Some(&token)).unwrap();
        assert_eq!(status, 200, "`default` must be able to read the dashboard summary: {ret:?}");
        assert!(ret.get("seal").is_some(), "seal block must be present: {ret:?}");
        assert!(ret.get("counts").is_some(), "counts block must be present: {ret:?}");

        // The gate: no audit visibility ⇒ no deployment-wide counters at all.
        assert!(
            ret.get("audit_24h").is_none(),
            "a default-only caller must not receive deployment-wide audit counters: {ret:?}"
        );
        assert!(
            ret.get("attention").is_none(),
            "a default-only caller must not receive the failed-login rate: {ret:?}"
        );

        assert!(
            ret.get("audit_stats").is_none(),
            "a default-only caller must not learn whether audit statistics exist: {ret:?}"
        );

        // Root still sees them, so the admin Dashboard is unchanged. The
        // numbers come from the statistics record the housekeeping task
        // computes on its first tick after unseal, so wait for it.
        let root_ret = wait_for_dashboard_stats(&server, &root).await;
        assert!(
            root_ret.get("audit_24h").is_some() && root_ret.get("attention").is_some(),
            "an audit-capable caller must still get both blocks: {root_ret:?}"
        );
    }

    /// Poll `sys/dashboard/summary` as `token` until the housekeeping task's
    /// startup computation has produced a statistics record, and return that
    /// summary. The summary itself never computes statistics. Async on
    /// purpose: the housekeeping task was spawned on this test's runtime by
    /// the unseal, and only runs while the test yields.
    async fn wait_for_dashboard_stats(server: &TestHttpServer, token: &str) -> Value {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let ret = server.read("sys/dashboard/summary", Some(token)).unwrap().1;
            let state =
                ret.get("audit_stats").and_then(|s| s.get("state")).and_then(|v| v.as_str()).map(str::to_string);
            if state.as_deref() == Some("ready") {
                return ret;
            }
            assert_eq!(
                state.as_deref(),
                Some("pending"),
                "an audit-capable caller always gets an audit_stats block: {ret:?}"
            );
            assert!(
                ret.get("audit_24h").is_none() && ret.get("attention").is_none(),
                "pending statistics must not carry counters: {ret:?}"
            );
            assert!(std::time::Instant::now() < deadline, "statistics never became ready: {ret:?}");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    /// The same grant, for a principal bound to a **child namespace** — the shape
    /// that actually shipped broken.
    ///
    /// A namespace-bound token resolves its named policies from its own
    /// (initially empty) namespace keyspace, so it never loads `default`; the
    /// implicit `namespace-self` policy is the whole of its ACL. Granting
    /// `sys/dashboard/summary` in `default` alone therefore fixed a non-root
    /// principal at root while every tenant session kept getting the identical
    /// 403 — which is exactly what happened between 0.38.5 and 0.38.6 in
    /// production. Both policies must carry the grant.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_dashboard_summary_for_a_namespace_bound_principal() {
        let mut server = TestHttpServer::new("test_dashboard_summary_tenant", true).await;
        server.token = server.root_token.clone();
        let root = server.root_token.clone();
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        // A nested tenant, mirroring the reported `dti/esi`.
        for path in ["v1/sys/namespaces/dti", "v1/sys/namespaces/dti/esi"] {
            let (s, r) = server.write(path, serde_json::json!({}).as_object().cloned(), Some(&root)).unwrap();
            assert!((200..300).contains(&s), "ns create {path}: {s} {r:?}");
        }
        server
            .write("v1/sys/auth/userpass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), Some(&root))
            .unwrap();
        server
            .write(
                "v1/auth/userpass/users/tenantuser",
                serde_json::json!({ "password": "tenant-pw-dash-1", "token_policies": "default", "ttl": 0 })
                    .as_object()
                    .cloned(),
                Some(&root),
            )
            .unwrap();
        server
            .write(
                "v1/sys/identity/ns-assignment/userpass/tenantuser",
                serde_json::json!({ "namespaces": ["dti/esi"] }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();

        // Unscoped login → binds to the assigned namespace (0.38.2 behaviour).
        let token = server
            .request_with_headers(
                "POST",
                "v1/auth/userpass/login/tenantuser",
                serde_json::json!({ "password": "tenant-pw-dash-1" }).as_object().cloned(),
                None,
                None,
                &[],
            )
            .unwrap()
            .1
            .get("auth")
            .and_then(|a| a.get("client_token"))
            .and_then(|v| v.as_str())
            .expect("client_token")
            .to_string();

        // Read the summary the way the GUI does: with the active-namespace header
        // the session lands on after login.
        let (status, ret) = server
            .request_with_headers(
                "GET",
                "v1/sys/dashboard/summary",
                None,
                Some(&token),
                None,
                &[("X-BastionVault-Namespace", "dti/esi")],
            )
            .unwrap();
        assert_eq!(status, 200, "a namespace-bound principal must be able to read the dashboard summary: {ret:?}");
        assert_eq!(
            ret.get("namespace").and_then(|v| v.as_str()),
            Some("dti/esi"),
            "the summary must be scoped to the caller's namespace: {ret:?}"
        );

        // And the privileged blocks stay withheld — a tenant cannot read
        // `sys/audit/events`, so it must not receive deployment-wide telemetry.
        assert!(
            ret.get("audit_24h").is_none() && ret.get("attention").is_none() && ret.get("audit_stats").is_none(),
            "a tenant must not receive deployment-wide audit counters: {ret:?}"
        );

        // Header-scoped backends must be reachable too. `identity/…` is left
        // un-rewritten by the namespace router (its handlers scope themselves by
        // the header), so `enforce_request_token_binding` resolved it positionally
        // to root and refused every namespace-bound token — a 403 on paths the
        // implicit `namespace-self` policy plainly grants. This is what actually
        // kept the tenant Dashboard showing "HTTP 403: Permission denied" after
        // the dashboard-summary grant landed: `UserDashboard` fetches
        // `identity/sharing/for-me`, and `identity/entity/self` failed the same
        // way, which is why the header never rendered "Signed in as".
        for (op, path) in [("LIST", "v1/identity/sharing/for-me"), ("GET", "v1/identity/entity/self")] {
            let (s, r) = server
                .request_with_headers(op, path, None, Some(&token), None, &[("X-BastionVault-Namespace", "dti/esi")])
                .unwrap();
            assert_eq!(
                s, 200,
                "{op} {path} must be reachable from a namespace-bound token \
                 (header-scoped paths are not positionally root): {r:?}"
            );
        }
    }

    /// Regression: permission-denied requests must be persisted to the
    /// audit trail (`sys/audit/events`), not just tallied in the
    /// in-memory per-node dashboard counter. Covers both denial kinds:
    /// an authenticated ACL rejection (valid token, insufficient
    /// policy → `reason=policy`, user = display name) and an invalid
    /// token (`reason=invalid-token`, user = `(unauthenticated)`).
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_audit_events_include_denied_requests() {
        let mut server = TestHttpServer::new("test_audit_events_include_denied_requests", true).await;
        server.token = server.root_token.clone();

        // Provision a low-privilege user (default policy only) and log in.
        let _ = server
            .write("sys/auth/pass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), None)
            .unwrap();
        let _ = server
            .write(
                "auth/pass/users/lowpriv",
                serde_json::json!({ "password": "hunter22XX!", "token_policies": "default", "ttl": 0 })
                    .as_object()
                    .cloned(),
                None,
            )
            .unwrap();
        let token = server
            .write(
                "auth/pass/login/lowpriv",
                serde_json::json!({ "password": "hunter22XX!" }).as_object().cloned(),
                None,
            )
            .unwrap()
            .1
            .get("auth")
            .and_then(|a| a.get("client_token"))
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();

        // An ACL denial: default policy cannot create ACL policies.
        let denied = server
            .write(
                "sys/policies/acl/denied-into-audit",
                serde_json::json!({ "policy": r#"path "x" { capabilities = ["read"] }"# }).as_object().cloned(),
                Some(&token),
            )
            .unwrap();
        assert_eq!(denied.0, 403, "low-priv policy write must be forbidden");

        // An invalid-token denial.
        let bad = server.read("sys/policies/acl", Some("not-a-real-token")).unwrap();
        assert_eq!(bad.0, 403, "an invalid token must be forbidden");

        // Both denials must now be visible in the unified audit trail.
        let ret = server.read("sys/audit/events", Some(&server.root_token)).unwrap().1;
        let events = ret.get("events").and_then(|v| v.as_array()).expect("events array");
        let denied_events: Vec<_> =
            events.iter().filter(|e| e.get("op").and_then(|v| v.as_str()) == Some("denied")).collect();

        let acl_denial = denied_events
            .iter()
            .find(|e| e.get("target").and_then(|v| v.as_str()) == Some("sys/policies/acl/denied-into-audit"))
            .unwrap_or_else(|| panic!("ACL denial missing from audit trail: {events:?}"));
        assert_eq!(
            acl_denial.get("category").and_then(|v| v.as_str()),
            Some("request"),
            "denials carry the request category"
        );
        let who = acl_denial.get("user").and_then(|v| v.as_str()).unwrap_or_default();
        assert!(who.contains("lowpriv"), "ACL denial records the caller's display name: {who}");
        let fields = acl_denial
            .get("changed_fields")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|f| f.as_str()).collect::<Vec<_>>())
            .unwrap_or_default();
        assert!(fields.contains(&"reason=policy"), "a valid-token denial is a policy rejection: {fields:?}");

        let token_denial = denied_events
            .iter()
            .find(|e| e.get("user").and_then(|v| v.as_str()) == Some("(unauthenticated)"))
            .unwrap_or_else(|| panic!("invalid-token denial missing from audit trail: {events:?}"));
        let fields = token_denial
            .get("changed_fields")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|f| f.as_str()).collect::<Vec<_>>())
            .unwrap_or_default();
        assert!(
            fields.contains(&"reason=invalid-token"),
            "an invalid-token denial must not claim a policy rejection: {fields:?}"
        );
    }

    /// Regression: a denial raised by the FerroGate machine-identity
    /// chokepoint must be labelled `reason=machine-identity`, not
    /// `reason=policy`.
    ///
    /// The chokepoint (`TokenStore::pre_route`) runs after `req.auth` is set,
    /// and `denial_reason` classified every authenticated denial as `policy` —
    /// so enabling `require_machine_identity` made a valid, correctly-policied
    /// session fail with an audit trail that blamed policy. Operators audited
    /// ACLs for a denial no policy change could fix. Also pins the root
    /// exemption: mislabelling aside, break-glass must keep working.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_machine_identity_denial_is_labelled_distinctly() {
        let mut server = TestHttpServer::new("test_machine_identity_denial_is_labelled_distinctly", true).await;
        server.token = server.root_token.clone();

        // A low-privilege user whose `default` policy DOES permit
        // `auth/token/lookup-self` — so any denial on that path is the machine
        // gate, never an ACL rejection.
        let _ = server
            .write("sys/auth/pass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), None)
            .unwrap();
        let _ = server
            .write(
                "auth/pass/users/machineless",
                serde_json::json!({ "password": "hunter22XX!", "token_policies": "default", "ttl": 0 })
                    .as_object()
                    .cloned(),
                None,
            )
            .unwrap();
        let token = server
            .write(
                "auth/pass/login/machineless",
                serde_json::json!({ "password": "hunter22XX!" }).as_object().cloned(),
                None,
            )
            .unwrap()
            .1
            .get("auth")
            .and_then(|a| a.get("client_token"))
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();

        // Baseline: the token works while machine identity is not required.
        let before = server.read("auth/token/lookup-self", Some(&token)).unwrap();
        assert_eq!(before.0, 200, "lookup-self must succeed before the gate is armed");

        server.core.set_require_machine_identity(true).await.unwrap();

        // The same request, same policies — now refused by the chokepoint
        // because the token carries no `spiffe_id` metadata.
        let denied = server.read("auth/token/lookup-self", Some(&token)).unwrap();
        assert_eq!(denied.0, 403, "a non-machine-bound token must be refused when the gate is armed");

        // Root stays exempt: the break-glass recovery path must survive, or an
        // operator who arms the gate can never disarm it.
        let as_root = server.read("auth/token/lookup-self", Some(&server.root_token)).unwrap();
        assert_eq!(as_root.0, 200, "root tokens are exempt from the machine-identity gate");

        server.core.set_require_machine_identity(false).await.unwrap();

        // Proves the 403 above was the gate and not a policy change.
        let after = server.read("auth/token/lookup-self", Some(&token)).unwrap();
        assert_eq!(after.0, 200, "disarming the gate must restore the same token");

        let ret = server.read("sys/audit/events", Some(&server.root_token)).unwrap().1;
        let events = ret.get("events").and_then(|v| v.as_array()).expect("events array");
        let gate_denial = events
            .iter()
            .filter(|e| e.get("op").and_then(|v| v.as_str()) == Some("denied"))
            .find(|e| e.get("target").and_then(|v| v.as_str()) == Some("auth/token/lookup-self"))
            .unwrap_or_else(|| panic!("machine-identity denial missing from audit trail: {events:?}"));
        let fields = gate_denial
            .get("changed_fields")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|f| f.as_str()).collect::<Vec<_>>())
            .unwrap_or_default();
        assert!(
            fields.contains(&"reason=machine-identity"),
            "a machine-gate denial must name the gate, not blame policy: {fields:?}"
        );
        assert!(
            !fields.contains(&"reason=policy"),
            "a machine-gate denial must not be labelled a policy rejection: {fields:?}"
        );
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_system_internal_ui_mounts_default_policy_shareable_mounts() {
        let mut test_http_server =
            TestHttpServer::new("test_system_internal_ui_mounts_default_policy_shareable_mounts", true).await;

        // Mount userpass and provision a user with only `default`.
        test_http_server.token = test_http_server.root_token.clone();
        let _ = test_http_server
            .write("sys/auth/pass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), None)
            .unwrap();
        let _ = test_http_server
            .write(
                "auth/pass/users/felipe",
                serde_json::json!({
                    "password": "hunter22XX!",
                    "token_policies": "default",
                    "ttl": 0,
                })
                .as_object()
                .cloned(),
                None,
            )
            .unwrap();

        // Log in as felipe.
        let login = test_http_server
            .write(
                "auth/pass/login/felipe",
                serde_json::json!({ "password": "hunter22XX!" }).as_object().cloned(),
                None,
            )
            .unwrap()
            .1;
        let felipe_token =
            login.get("auth").and_then(|a| a.get("client_token")).and_then(|v| v.as_str()).unwrap().to_string();

        // IMPORTANT: pass felipe's token explicitly. The helper falls
        // back to `self.root_token` when the per-call token is `None`;
        // using `test_http_server.token = ...` only helps the sidecar
        // VAULT_TOKEN path, not the HTTP `request` method.
        let ret = test_http_server.read("sys/internal/ui/mounts", Some(&felipe_token));
        assert!(ret.is_ok(), "felipe should still be able to hit the endpoint");
        let body = ret.unwrap().1;
        let secret = body.get("secret").and_then(|v| v.as_object()).cloned().unwrap_or_default();
        let auth = body.get("auth").and_then(|v| v.as_object()).cloned().unwrap_or_default();

        // Mounts felipe MAY now see: the `default` policy carries
        // share-scoped grants (`scopes = ["shared"]`) on secret/,
        // resources/, and resource-group/ so a share *recipient* can
        // navigate to what was shared with them. Mount-level visibility
        // follows from carrying any grant under the mount (see
        // `ACL::has_mount_access`) and matches `standard-user`; it does
        // NOT imply item access — reading a specific resource/secret
        // still requires an active SecretShare resolved at authorize
        // time (covered by the policy/acl share-scope tests).
        for visible in ["secret/", "resources/", "resource-group/"] {
            assert!(
                secret.contains_key(visible),
                "felipe should see the shareable mount {visible} on dashboard, got {:?}",
                secret.keys().collect::<Vec<_>>(),
            );
        }
        // Mounts felipe MAY see (default grants paths under these):
        // sys/ via sys/capabilities-self etc., identity/ via the
        // templated identity/entity/id/{{identity.entity.id}} rule
        // (resolves to felipe's entity_id), auth/token/ via
        // auth/token/lookup-self etc. No assertion that these must
        // be present — only that the hidden mounts are absent.
        {
            let forbidden_auth = "pass/";
            assert!(
                !auth.contains_key(forbidden_auth),
                "felipe must not see {forbidden_auth} auth mount, got {:?}",
                auth.keys().collect::<Vec<_>>(),
            );
        }
    }

    /// `sys/internal/ui/mounts` must report the *active namespace's* secret
    /// engines, not the root mount table. Regression for the GUI showing
    /// root's full engine list inside a child namespace, so every real
    /// operation there 404'd with `ErrRouterMountNotFound`. Also covers mount
    /// seeding: a newly created namespace carries its own default engines.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_system_internal_ui_mounts_namespace_scoped() {
        let mut server = TestHttpServer::new("test_ui_mounts_ns_scoped", true).await;
        let root = server.root_token.clone();
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        // Creating a namespace seeds it with the default engines.
        let (s, r) =
            server.write("v1/sys/namespaces/nschild", serde_json::json!({}).as_object().cloned(), Some(&root)).unwrap();
        assert!((200..300).contains(&s), "ns create: {s} {r:?}");

        let ui_mounts = |ns: Option<&str>| -> serde_json::Map<String, Value> {
            let headers: Vec<(&str, &str)> = ns.map(|n| vec![("X-BastionVault-Namespace", n)]).unwrap_or_default();
            let (s, r) = server
                .request_with_headers("GET", "v1/sys/internal/ui/mounts", None, Some(&root), None, &headers)
                .unwrap();
            assert_eq!(s, 200, "ui/mounts must 200: {r:?}");
            r.get("secret").and_then(|v| v.as_object()).cloned().unwrap_or_default()
        };

        // Root (no header): the default engines are present.
        let root_secret = ui_mounts(None);
        assert!(
            root_secret.contains_key("resources/") && root_secret.contains_key("secret/"),
            "root must list its default engines: {:?}",
            root_secret.keys().collect::<Vec<_>>()
        );

        // Child namespace: reports its OWN seeded default engines...
        let child_secret = ui_mounts(Some("nschild"));
        for engine in ["secret/", "resources/", "files/", "resource-group/", "identity/"] {
            assert!(
                child_secret.contains_key(engine),
                "seeded child namespace must report its default engine {engine}: {:?}",
                child_secret.keys().collect::<Vec<_>>()
            );
        }
        // ...but NOT root-only mounts (`rustion/`, `ssh-broker/` are core
        // defaults at root yet deliberately excluded from the namespace seed),
        // proving the listing is the child's tenant-scoped table — not root's
        // returned verbatim (the original bug).
        assert!(
            !child_secret.contains_key("rustion/"),
            "child namespace must not report root-only mounts (no cross-namespace leak): {:?}",
            child_secret.keys().collect::<Vec<_>>()
        );
    }

    /// `sys/internal/ui/mounts` must report the namespace's engines to a
    /// *tenant* token, not just to root. Regression for the production report
    /// "there is no Resources tab even though the namespace has the mount and
    /// the user has resources shared with them": the endpoint returned an empty
    /// secret-mount map for every namespace-bound principal, and the GUI hides
    /// each mount-gated nav entry (Resources / Secrets / Files) when its mount
    /// type is absent, so the sidebar collapsed to Dashboard + Sharing.
    ///
    /// Two independent defects produced that empty map, and this test covers
    /// both — it fails if either regresses:
    ///   1. the ACL gate checked the registry's mount-relative path
    ///      (`resources/`) while a namespaced request authorizes against
    ///      `<ns>/resources/…`, so no tenant rule could ever match;
    ///   2. a namespace is seeded with mounts but no policies, so a tenant
    ///      token carried no grant on its own namespace's mounts at all.
    ///
    /// The pre-existing sibling test uses the root token, which short-circuits
    /// `has_mount_access` — that is exactly why neither defect was caught.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_internal_ui_mounts_visible_to_a_tenant_token() {
        let mut server = TestHttpServer::new("test_ui_mounts_tenant", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        // Namespace (auto-seeded with the default engines) plus a userpass user
        // whose only named policy lives at root — so the namespace keyspace is
        // empty and the token carries nothing but the implicit policies. This
        // is the shape every tenant login has today.
        let (s, r) =
            server.write("v1/sys/namespaces/nsui", serde_json::json!({}).as_object().cloned(), Some(&root)).unwrap();
        assert!((200..300).contains(&s), "ns create: {s} {r:?}");
        server
            .write(
                "v1/sys/policies/acl/rootonly",
                serde_json::json!({ "policy": "path \"secret/data/z\" { capabilities = [\"read\"] }" })
                    .as_object()
                    .cloned(),
                Some(&root),
            )
            .unwrap();
        server
            .write("v1/sys/auth/pass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), Some(&root))
            .unwrap();
        server
            .write(
                "v1/auth/pass/users/tina",
                serde_json::json!({ "password": "hunter22XX!", "token_policies": "rootonly", "ttl": 0 })
                    .as_object()
                    .cloned(),
                Some(&root),
            )
            .unwrap();

        let (s, r) = server
            .request_with_headers(
                "POST",
                "v1/auth/pass/login/tina",
                serde_json::json!({ "password": "hunter22XX!" }).as_object().cloned(),
                None,
                None,
                &[("X-BastionVault-Namespace", "nsui")],
            )
            .unwrap();
        assert_eq!(s, 200, "namespace login must succeed: {r:?}");
        let tenant = r["auth"]["client_token"].as_str().unwrap().to_string();

        let (s, r) = server
            .request_with_headers(
                "GET",
                "v1/sys/internal/ui/mounts",
                None,
                Some(&tenant),
                None,
                &[("X-BastionVault-Namespace", "nsui")],
            )
            .unwrap();
        assert_eq!(s, 200, "tenant ui/mounts must 200: {r:?}");
        let secret = r.get("secret").and_then(|v| v.as_object()).cloned().unwrap_or_default();
        for engine in ["secret/", "resources/", "resource-group/"] {
            assert!(
                secret.contains_key(engine),
                "tenant must see its namespace's {engine} mount (empty map = no Resources tab): {:?}",
                secret.keys().collect::<Vec<_>>()
            );
        }
        assert!(
            !secret.contains_key("rustion/"),
            "tenant must not see root-only mounts: {:?}",
            secret.keys().collect::<Vec<_>>()
        );

        // Visibility is not access. The implicit grant behind it is
        // `scopes = ["shared"]`, so with no share in place the tenant must
        // still be refused on the mount's contents — the nav entry appearing
        // must never imply blanket access to the namespace's resources.
        let (s, r) = server
            .request_with_headers(
                "GET",
                "v1/resources/resources/not-shared-with-tina",
                None,
                Some(&tenant),
                None,
                &[("X-BastionVault-Namespace", "nsui")],
            )
            .unwrap();
        assert_eq!(s, 403, "share-scoped grant must not read an unshared resource: {s} {r:?}");
    }

    /// End-to-end: a resource shared with a tenant inside a namespace must be
    /// readable by that tenant, and a same-named resource at root must stay
    /// out of reach.
    ///
    /// This is the whole reported scenario in one test — "there is no Resources
    /// tab even though the namespace has the mount and the user has resources
    /// shared with them". It covers the pieces that each failed on their own:
    /// the tenant's implicit `namespace-shared` grant, the `<ns>/`-prefixed
    /// mount-access check, the mount-relative path extraction in the ACL
    /// resolution helpers, and the namespace-scoped owner/share keys.
    ///
    /// The root half is the security half: root and the tenant both own a
    /// resource called `shared-db`, and the share is granted only on the
    /// tenant's. Before the keys were namespace-scoped both resolved to one
    /// share record, so this grant would also have opened root's.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_tenant_reads_a_resource_shared_inside_its_namespace() {
        let mut server = TestHttpServer::new("test_tenant_shared_resource", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        let ns = "dti/esi";
        let ns_header = [("X-BastionVault-Namespace", ns)];

        // `dti` must exist before `dti/esi` (segment-wise creation).
        for path in ["v1/sys/namespaces/dti", "v1/sys/namespaces/dti/esi"] {
            let (s, r) = server.write(path, serde_json::json!({}).as_object().cloned(), Some(&root)).unwrap();
            assert!((200..300).contains(&s), "ns create {path}: {s} {r:?}");
        }

        // A resource of the SAME NAME at root and in the namespace.
        let (s, r) = server
            .write(
                "v1/resources/resources/shared-db",
                serde_json::json!({ "type": "server" }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        assert!((200..300).contains(&s), "root resource create: {s} {r:?}");
        let (s, r) = server
            .request_with_headers(
                "POST",
                "v1/resources/resources/shared-db",
                serde_json::json!({ "type": "server" }).as_object().cloned(),
                Some(&root),
                None,
                &ns_header,
            )
            .unwrap();
        assert!((200..300).contains(&s), "tenant resource create: {s} {r:?}");

        // A tenant principal, with no policy in the namespace keyspace.
        server
            .write("v1/sys/auth/pass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), Some(&root))
            .unwrap();
        server
            .write(
                "v1/auth/pass/users/tina",
                serde_json::json!({ "password": "hunter22XX!", "ttl": 0 }).as_object().cloned(),
                Some(&root),
            )
            .unwrap();
        let (s, r) = server
            .request_with_headers(
                "POST",
                "v1/auth/pass/login/tina",
                serde_json::json!({ "password": "hunter22XX!" }).as_object().cloned(),
                None,
                None,
                &ns_header,
            )
            .unwrap();
        assert_eq!(s, 200, "tenant login: {r:?}");
        let tenant = r["auth"]["client_token"].as_str().unwrap().to_string();
        let tina_entity = r["auth"]["metadata"]["entity_id"].as_str().unwrap_or("").to_string();
        assert!(!tina_entity.is_empty(), "login must provision an entity: {r:?}");

        // Grant tina read on the *namespace's* shared-db. Root performs the
        // grant with the namespace header, so it keys on `dti/esi/shared-db`.
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let target_b64 = URL_SAFE_NO_PAD.encode(b"shared-db");
        let (s, r) = server
            .request_with_headers(
                "POST",
                &format!("v2/identity/sharing/by-target/resource/{target_b64}/{tina_entity}"),
                serde_json::json!({ "capabilities": ["read"] }).as_object().cloned(),
                Some(&root),
                None,
                &ns_header,
            )
            .unwrap();
        assert!((200..300).contains(&s), "share grant: {s} {r:?}");

        // The "Shared with me" feed must name the target the way the caller
        // addresses it — mount-relative. The storage key is namespace-scoped
        // (`dti/esi/shared-db`), but clients feed `target_path` straight back
        // into a resource read and render it in the UI, so leaking the key
        // makes every shared resource unopenable and prints the key on screen.
        let (s, r) = server
            .request_with_headers("LIST", "v2/identity/sharing/for-me", None, Some(&tenant), None, &ns_header)
            .unwrap();
        assert_eq!(s, 200, "for-me feed: {s} {r:?}");
        let entries = r["data"]["entries"].as_array().cloned().unwrap_or_default();
        let targets: Vec<&str> = entries.iter().filter_map(|e| e["target_path"].as_str()).collect();
        assert_eq!(
            targets,
            vec!["shared-db"],
            "for-me must return the mount-relative name, not the storage key: {r:?}"
        );

        // The tenant can now read the namespace's resource…
        let (s, r) = server
            .request_with_headers("GET", "v1/resources/resources/shared-db", None, Some(&tenant), None, &ns_header)
            .unwrap();
        assert_eq!(s, 200, "tenant must read the resource shared with them: {s} {r:?}");

        // …and the share must NOT reach root's same-named resource.
        let (s, r) = server.read("v1/resources/resources/shared-db", Some(&tenant)).unwrap();
        assert_eq!(s, 403, "a share granted in a namespace must not open root's same-named resource: {s} {r:?}");
    }

    /// A namespace-bound principal whose `group_shared_resources` policy and
    /// identity group both live in its namespace must see — and open — a
    /// resource shared with that group. Regression: the opt-in tag and the
    /// group membership were both read from root's keyspace, so the feed
    /// showed only direct shares and the ACL refused the group-shared target,
    /// while the same setup authored at root worked.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_tenant_sees_group_share_inside_its_namespace() {
        let mut server = TestHttpServer::new("test_tenant_group_share", true).await;
        let root = server.root_token.clone();
        server.token = root.clone();
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        let ns_header = [("X-BastionVault-Namespace", "dti/esi")];
        for path in ["v1/sys/namespaces/dti", "v1/sys/namespaces/dti/esi"] {
            let (s, r) = server.write(path, serde_json::json!({}).as_object().cloned(), Some(&root)).unwrap();
            assert!((200..300).contains(&s), "ns create {path}: {s} {r:?}");
        }

        // The opt-in policy, authored in the namespace.
        let (s, r) = server
            .request_with_headers(
                "POST",
                "v1/sys/policies/acl/grp-share",
                serde_json::json!({
                    "policy": "path \"dti/esi/secret/data/unused\" { capabilities = [\"read\"] }\nmetadata {\n  group_shared_resources = \"true\"\n}\n"
                })
                .as_object()
                .cloned(),
                Some(&root),
                None,
                &ns_header,
            )
            .unwrap();
        assert!((200..300).contains(&s), "tenant policy write: {s} {r:?}");

        let (s, r) = server
            .request_with_headers(
                "POST",
                "v1/resources/resources/team-db",
                serde_json::json!({ "type": "server" }).as_object().cloned(),
                Some(&root),
                None,
                &ns_header,
            )
            .unwrap();
        assert!((200..300).contains(&s), "tenant resource create: {s} {r:?}");

        // The identity group, also in the namespace.
        let (s, r) = server
            .request_with_headers(
                "POST",
                "v1/identity/group/user/team",
                serde_json::json!({ "members": ["tina"] }).as_object().cloned(),
                Some(&root),
                None,
                &ns_header,
            )
            .unwrap();
        assert!((200..300).contains(&s), "tenant group create: {s} {r:?}");

        server
            .write("v1/sys/auth/pass", serde_json::json!({ "type": "userpass" }).as_object().cloned(), Some(&root))
            .unwrap();
        server
            .write(
                "v1/auth/pass/users/tina",
                serde_json::json!({ "password": "hunter22XX!", "token_policies": "grp-share", "ttl": 0 })
                    .as_object()
                    .cloned(),
                Some(&root),
            )
            .unwrap();
        let (s, r) = server
            .request_with_headers(
                "POST",
                "v1/auth/pass/login/tina",
                serde_json::json!({ "password": "hunter22XX!" }).as_object().cloned(),
                None,
                None,
                &ns_header,
            )
            .unwrap();
        assert_eq!(s, 200, "tenant login: {r:?}");
        let tenant = r["auth"]["client_token"].as_str().unwrap().to_string();

        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let target_b64 = URL_SAFE_NO_PAD.encode(b"team-db");
        let (s, r) = server
            .request_with_headers(
                "POST",
                &format!("v2/identity/sharing/by-target/resource/{target_b64}/team"),
                serde_json::json!({ "capabilities": ["read"], "grantee_kind": "group_user" }).as_object().cloned(),
                Some(&root),
                None,
                &ns_header,
            )
            .unwrap();
        assert!((200..300).contains(&s), "group share grant: {s} {r:?}");

        let (s, r) = server
            .request_with_headers("LIST", "v2/identity/sharing/for-me", None, Some(&tenant), None, &ns_header)
            .unwrap();
        assert_eq!(s, 200, "for-me feed: {s} {r:?}");
        assert_eq!(
            r["data"]["group_shared_resources"],
            serde_json::json!(true),
            "the namespace policy's opt-in tag must be honoured: {r:?}"
        );
        let entries = r["data"]["entries"].as_array().cloned().unwrap_or_default();
        assert!(
            entries.iter().any(|e| e["target_path"] == "team-db"),
            "the group share must appear in the feed: {r:?}"
        );

        let (s, r) = server
            .request_with_headers("GET", "v1/resources/resources/team-db", None, Some(&tenant), None, &ns_header)
            .unwrap();
        assert_eq!(s, 200, "tenant must read the resource shared with its group: {s} {r:?}");
    }

    /// Mounting/unmounting/listing via `sys/mounts` must target the *active
    /// namespace*, never root. Regression for the header-forwarding gap in the
    /// mount shims: engines enabled from a child namespace landed on root
    /// ("already exists"), and an unmount from a child reached into root's
    /// table (clearing its data).
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_sys_mounts_are_namespace_scoped() {
        let mut server = TestHttpServer::new("test_sys_mounts_ns_scoped", true).await;
        let root = server.root_token.clone();
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        let (s, r) =
            server.write("v1/sys/namespaces/tns", serde_json::json!({}).as_object().cloned(), Some(&root)).unwrap();
        assert!((200..300).contains(&s), "ns create: {s} {r:?}");

        // `pki` is not in the namespace seed set, so it's a clean probe: mount
        // it into `tns` and it must appear THERE, not at root.
        let (s, r) = server
            .request_with_headers(
                "POST",
                "v1/sys/mounts/pki/",
                serde_json::json!({ "type": "pki" }).as_object().cloned(),
                Some(&root),
                None,
                &[("X-BastionVault-Namespace", "tns")],
            )
            .unwrap();
        assert!((200..300).contains(&s), "namespaced mount must succeed: {s} {r:?}");

        // Listed under the namespace...
        let (s, r) = server
            .request_with_headers(
                "GET",
                "v1/sys/mounts",
                None,
                Some(&root),
                None,
                &[("X-BastionVault-Namespace", "tns")],
            )
            .unwrap();
        assert_eq!(s, 200, "namespaced list mounts: {r:?}");
        assert!(
            r.as_object().map(|m| m.contains_key("pki/")).unwrap_or(false),
            "engine mounted with the namespace header must land in that namespace: {r:?}"
        );

        // ...but NOT at root (no cross-namespace leak).
        let (s, r) = server.request_with_headers("GET", "v1/sys/mounts", None, Some(&root), None, &[]).unwrap();
        assert_eq!(s, 200, "root list mounts: {r:?}");
        assert!(
            !r.as_object().map(|m| m.contains_key("pki/")).unwrap_or(false),
            "namespaced mount must NOT appear in root's table (no cross-namespace leak): {r:?}"
        );
    }

    /// Policy CRUD via `sys/policies/acl` is scoped by the active namespace
    /// (`writer_namespace_path` reads the header). Regression for the policy
    /// shims not forwarding it — the Policies page in a child namespace then
    /// listed/edited root's policies.
    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_sys_policies_are_namespace_scoped() {
        let mut server = TestHttpServer::new("test_sys_policies_ns_scoped", true).await;
        let root = server.root_token.clone();
        server.url_prefix = server.url_prefix.trim_end_matches("/v1").to_string();

        let (s, r) =
            server.write("v1/sys/namespaces/pns", serde_json::json!({}).as_object().cloned(), Some(&root)).unwrap();
        assert!((200..300).contains(&s), "ns create: {s} {r:?}");

        // A policy written at root (no header).
        let (s, r) = server
            .request_with_headers(
                "POST",
                "v1/sys/policies/acl/root-only-pol",
                serde_json::json!({ "policy": "path \"secret/*\" { capabilities = [\"read\"] }" }).as_object().cloned(),
                Some(&root),
                None,
                &[],
            )
            .unwrap();
        assert!((200..300).contains(&s), "root policy write: {s} {r:?}");

        // Listing at root includes it...
        let (s, r) = server.request_with_headers("GET", "v1/sys/policies/acl", None, Some(&root), None, &[]).unwrap();
        assert_eq!(s, 200, "root policy list: {r:?}");
        assert!(
            serde_json::to_string(&r).unwrap().contains("root-only-pol"),
            "root's policy must appear in the root list: {r:?}"
        );

        // ...but listing scoped to `pns` must NOT (the header scopes the query
        // to the child's own — empty — policy keyspace).
        let (s, r) = server
            .request_with_headers(
                "GET",
                "v1/sys/policies/acl",
                None,
                Some(&root),
                None,
                &[("X-BastionVault-Namespace", "pns")],
            )
            .unwrap();
        assert_eq!(s, 200, "namespaced policy list: {r:?}");
        assert!(
            !serde_json::to_string(&r).unwrap().contains("root-only-pol"),
            "root's policy must NOT leak into a child namespace's policy list: {r:?}"
        );
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_system_internal_ui_mounts_path() {
        let mut test_http_server = TestHttpServer::new("test_system_internal_ui_mounts_path", true).await;

        // set token
        test_http_server.token = test_http_server.root_token.clone();

        let ret = test_http_server.read("sys/internal/ui/mounts/secret", None);
        assert!(ret.is_ok());
        let ret = ret.unwrap().1;
        assert!(ret.is_object());
        let ret = ret.as_object().unwrap();
        assert_eq!(ret["type"], Value::String("kv-v2".into()));
    }
}

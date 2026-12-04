//! `bastion_vault::logical` is a low level crate that defines 'backend' and relevant data
//! structures such as `Path`, `Request`, etc and traits.
//!
//! The term 'backend' is generic in BastionVault. It represents for a module that provides real
//! features, as what you can see in the modules directory. The `Backend` trait in this module is
//! designed to represent the concept of backend. Modules of BastionVault need to implement this
//! trait for their own types.
//!
//! Since modules may have common attributes, a specific data structure named `LogicalBackend` is
//! also defined in this module. Other BastionVault modules can instantiate a `LogicalBackend`
//! object and implement `bastion_vault::logical::Backend` trait for it. Thus, this module can be
//! included in the API routing process.
//!
//! Tier 0 of the workspace decomposition
//! (`roadmaps/workspace-decomposition.md` § Phase 1). Re-exported by the root
//! crate as `bastion_vault::logical`, with [`handler`] as
//! `bastion_vault::handler`, so no call site outside these files changed.
//!
//! [`handler`] lives here rather than in the kernel because
//! [`request::Request`] holds an `Arc<dyn Handler>` — the two are one
//! compilation unit whatever directory they sit in.

use std::sync::Arc;

use enum_map::Enum;
use serde::{Deserialize, Serialize};
use strum::{Display, EnumString};

use bv_context::Context;
use bv_errors::RvError;

pub mod auth;
pub mod backend;
pub mod connection;
pub mod field;
pub mod handler;
pub mod lease;
pub mod page;
pub mod path;
pub mod request;
pub mod response;
pub mod secret;
pub mod util;

pub use auth::{
    is_open_world_mcp_tool, is_reserved_token_meta_key, split_principal, Auth, McpBinding, McpBindingKind,
    McpOperatorRef, McpPolicyNamespace, CHILD_VISIBLE_META, COMBINED_MACHINE_ID_META, COMBINED_USER_MOUNT_META,
    ENTITY_ID_META, MCP_OPEN_WORLD_TOOLS, MCP_POLICY_NAMESPACES_MAX, NS_ID_META, NS_PATH_META,
    RESERVED_TOKEN_META_KEYS, RESERVED_TOKEN_META_PREFIXES, SPIFFE_ID_META, USERNAME_META,
};
pub use backend::{LogicalBackend, CTX_KEY_BACKEND_PATH};
pub use connection::Connection;
pub use field::{Field, FieldType};
pub use lease::Lease;
pub use page::{optional_param, page_response, paginate, Page, PageLimits};
pub use path::{Path, PathOperation};
pub use request::{McpAuditContext, Request};
pub use response::Response;
pub use secret::{Secret, SecretData};
pub use util::{parse_query_allowlist, split_path_query};

#[derive(Eq, PartialEq, Copy, Clone, Debug, EnumString, Display, Enum, Serialize, Deserialize)]
pub enum Operation {
    #[strum(to_string = "list")]
    List,
    #[strum(to_string = "read")]
    Read,
    #[strum(to_string = "write")]
    Write,
    #[strum(to_string = "delete")]
    Delete,
    #[strum(to_string = "help")]
    Help,
    #[strum(to_string = "renew")]
    Renew,
    #[strum(to_string = "revoke")]
    Revoke,
    #[strum(to_string = "rollback")]
    Rollback,
}

#[maybe_async::maybe_async]
pub trait Backend: Send + Sync {
    fn init(&mut self) -> Result<(), RvError>;
    fn setup(&self, key: &str) -> Result<(), RvError>;
    fn cleanup(&self) -> Result<(), RvError>;
    fn get_unauth_paths(&self) -> Option<Arc<Vec<String>>>;
    fn get_root_paths(&self) -> Option<Arc<Vec<String>>>;
    fn get_ctx(&self) -> Option<Arc<Context>>;
    async fn handle_request(&self, req: &mut Request) -> Result<Option<Response>, RvError>;
    fn secret(&self, key: &str) -> Option<&Arc<secret::Secret>>;
}

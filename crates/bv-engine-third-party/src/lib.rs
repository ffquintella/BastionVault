//! Third Party Sharing (T611, `features/third-party-sharing.md`): publish one
//! KV secret to a registered Share Viewer under a use- and time-limited grant.
//! The token only that viewer can open carries a reference, never the value;
//! the vault reads the item at each reveal.

// Served under `v2/` only, from the root namespace only. `redeem` and
// `revocations` take no vault token: the viewer signs every request with its
// pinned ML-DSA-65 key instead (mTLS between viewer and vault is T612).

// The substrate under the names the other engines spell it by.
use bv_context as context;
use bv_errors as errors;
use bv_kernel_api as kernel_api;
use bv_logical as logical;
use bv_storage as storage;

pub use bv_errors::{bv_error_response, bv_error_response_status, bv_error_string};
pub use bv_logical::{
    new_fields, new_fields_internal, new_logical_backend, new_logical_backend_internal, new_path, new_path_internal,
};

use std::{any::Any, sync::Arc};

use crate::{
    errors::RvError,
    logical::{Backend, LogicalBackend},
};
use bv_kernel_api::{Module, VaultCtx};

pub mod backend;
pub mod claim_code;
pub mod keys;
pub mod model;
pub mod notice;
pub mod service;
pub mod token;
pub mod viewer_request;

#[cfg(test)]
mod tests;

/// The logical type an operator mounts: `sys/mounts/third-party type=third-party`.
pub const THIRD_PARTY_LOGICAL_TYPE: &str = "third-party";

pub struct ThirdPartyModule {
    pub name: String,
    pub backend: Arc<backend::ThirdPartyBackend>,
}

impl ThirdPartyModule {
    pub fn new(core: Arc<dyn VaultCtx>) -> Self {
        Self { name: THIRD_PARTY_LOGICAL_TYPE.to_string(), backend: Arc::new(backend::ThirdPartyBackend::new(core)) }
    }
}

impl Module for ThirdPartyModule {
    fn name(&self) -> String {
        self.name.clone()
    }

    fn as_any_arc(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }

    fn setup(&self, core: &dyn VaultCtx) -> Result<(), RvError> {
        let backend = self.backend.clone();
        let new_func = move |_c: Arc<dyn VaultCtx>| -> Result<Arc<dyn Backend>, RvError> {
            let mut b: LogicalBackend = backend.new_backend();
            b.init()?;
            Ok(Arc::new(b))
        };
        core.add_logical_backend(THIRD_PARTY_LOGICAL_TYPE, Arc::new(new_func))
    }

    fn cleanup(&self, core: &dyn VaultCtx) -> Result<(), RvError> {
        core.delete_logical_backend(THIRD_PARTY_LOGICAL_TYPE)
    }
}

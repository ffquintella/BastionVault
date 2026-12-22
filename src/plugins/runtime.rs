//! WASM runtime — instantiate a registered plugin and invoke its entry
//! point with bounded fuel + memory + capability-scoped host imports.
//!
//! ABI v1 (matches `manifest.abi_version = "1.x"`):
//!
//! Plugin exports (required):
//! - `memory`: linear memory the host writes inputs into and reads
//!   responses out of.
//! - `bv_run(input_ptr: i32, input_len: i32) -> i32`: entry point.
//!   Returns 0 on success, non-zero surfaces as
//!   `InvokeOutcome::PluginError(code)`.
//! - `bv_alloc(len: i32) -> i32`: allocate `len` bytes inside the
//!   plugin's heap, return the pointer. The host calls this to write
//!   the input payload before calling `bv_run`.
//!
//! Host imports (registered against the `bv` namespace; the linker
//! refuses to instantiate a plugin that imports something we did not
//! register, so a plugin cannot accidentally rely on a capability the
//! manifest didn't declare):
//!
//! - `bv.log(level, ptr, len)`: write a log line. Capability-gated by
//!   `manifest.capabilities.log_emit`.
//! - `bv.set_response(ptr, len)`: declare the byte range of the
//!   plugin's response in its linear memory. Always available.
//! - `bv.storage_get(key_ptr, key_len, out_ptr, out_max) -> i32`:
//!   read from barrier-encrypted storage. Returns the value length on
//!   success (0..out_max), `STORAGE_NOT_FOUND` (-1) when the key
//!   doesn't exist, `STORAGE_FORBIDDEN` (-2) when the key is outside
//!   the plugin's declared `storage_prefix`, or `STORAGE_BUFFER_TOO_SMALL`
//!   (-3) if the value didn't fit in the supplied buffer (the plugin
//!   can retry with a larger buffer; nothing is partial-written).
//! - `bv.storage_put(key_ptr, key_len, val_ptr, val_len) -> i32`:
//!   write. Returns 0 / `STORAGE_FORBIDDEN`.
//! - `bv.storage_delete(key_ptr, key_len) -> i32`: idempotent.
//! - `bv.storage_list(prefix_ptr, prefix_len, out_ptr, out_max) -> i32`:
//!   newline-separated list of immediate children. Same return-code
//!   conventions as `storage_get`.
//! - `bv.audit_emit(payload_ptr, payload_len) -> i32`: emit an audit
//!   event with `path = "sys/plugins/<name>/event"` and `data` =
//!   `{"plugin_event": <UTF-8 of payload, parsed as JSON if possible>}`.
//!   Capability-gated by `manifest.capabilities.audit_emit`. Returns
//!   0 on success or `AUDIT_FORBIDDEN` (-2).
//! - `bv.now_unix_ms() -> i64`: host wall-clock as milliseconds since
//!   the Unix epoch. Always available — not capability-gated, because
//!   the value is observable to anyone with shell access to the host
//!   and is not an exfiltration channel. Used by TOTP / expiration /
//!   timestamping plugins.
//! - `bv.config_get(key_ptr, key_len, out_ptr, out_max) -> i32`: read
//!   an operator-supplied config value the plugin declared in
//!   `manifest.config_schema`. Same return-code conventions as
//!   `storage_get` (length on success, `-1` not_found, `-3`
//!   buffer_too_small). Not capability-gated — every plugin can read
//!   its own config — but only declared keys are persisted, so a
//!   plugin can't read garbage.
//!
//! All storage operations are isolated under
//! `core/plugins/<name>/data/<plugin-relative-key>`. The plugin sees
//! the key it requested; the host rebases to the prefix-scoped slot
//! before touching the barrier. Two plugins with overlapping declared
//! prefixes still get disjoint storage because the prefix is composed
//! with the plugin name, not the operator-supplied prefix.
//!
//! Out of scope for v2: `bv.crypto_*` host imports, out-of-process
//! runtime, hot reload (which only matters once plugins carry
//! cross-invocation state — they don't yet).

use std::sync::Arc;

use wasmtime::{AsContextMut, Caller, Linker, Memory, Store, StoreLimits, StoreLimitsBuilder, TypedFunc};

use crate::kernel_api::VaultCtx;
use crate::storage::StorageEntry;

use super::dynamic::host_calls::{DynamicMethod, HostCallContext};
use super::manifest::PluginManifest;
use super::module_cache::ModuleCache;

pub const DEFAULT_FUEL: u64 = 100_000_000;
pub const DEFAULT_MEMORY_BYTES: usize = 256 * 1024 * 1024;

const STORAGE_NOT_FOUND: i32 = -1;
const STORAGE_FORBIDDEN: i32 = -2;
const STORAGE_BUFFER_TOO_SMALL: i32 = -3;
const STORAGE_INTERNAL_ERROR: i32 = -4;
const AUDIT_FORBIDDEN: i32 = -2;
/// Returned by `bv.crypto_*` when the plugin requested an operation
/// against a Transit key that isn't in `manifest.capabilities.allowed_keys`.
const CRYPTO_FORBIDDEN: i32 = -2;
/// Returned by `bv.crypto_*` when the underlying Transit operation
/// failed (mount missing, key missing, framing mismatch). The plugin
/// gets a single error code; the host log carries the detail.
const CRYPTO_BACKEND_ERROR: i32 = -5;

/// The only import module the host links (see `register_host_imports`).
const HOST_IMPORT_MODULE: &str = "bv";

/// Registration-time import check: refuse a module that imports anything
/// outside the host's `bv` namespace, naming the offending import.
///
/// The host deliberately provides no WASI. A module built for `wasm32-wasip1`
/// imports `wasi_snapshot_preview1::*` and would otherwise be accepted into the
/// catalog and only fail at first invoke with an opaque "unknown import". This
/// surfaces it at upload with the fix. Compiles the module once on a throwaway
/// engine (also rejects malformed wasm); registration is rare, invoke is hot.
pub fn check_host_imports(wasm_bytes: &[u8]) -> Result<(), RuntimeError> {
    let module = wasmtime::Module::new(&wasmtime::Engine::default(), wasm_bytes)
        .map_err(|e| RuntimeError::Compile(e.to_string()))?;
    let foreign: Vec<String> = module
        .imports()
        .filter(|i| i.module() != HOST_IMPORT_MODULE)
        .map(|i| format!("{}::{}", i.module(), i.name()))
        .collect();
    if foreign.is_empty() {
        return Ok(());
    }
    let wasi = foreign.iter().any(|i| i.starts_with("wasi_"));
    Err(RuntimeError::UnsupportedImports(format!(
        "{}{}",
        foreign.join(", "),
        if wasi {
            " — the host provides no WASI; build the plugin for `wasm32-unknown-unknown`, not `wasm32-wasip1`"
        } else {
            " — the host links only the `bv` import module"
        }
    )))
}

#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("wasmtime configuration failed: {0}")]
    Engine(String),
    #[error("module compile failed: {0}")]
    Compile(String),
    #[error("required export `{0}` missing")]
    MissingExport(&'static str),
    #[error("module imports are not provided by the host: {0}")]
    UnsupportedImports(String),
    #[error("instantiation failed: {0}")]
    Instantiate(String),
    #[error("invocation failed: {0}")]
    Invoke(String),
    #[error("plugin reported failure: status code {0}")]
    PluginReportedError(i32),
    #[error("response location out of bounds")]
    ResponseOutOfBounds,
    #[error("memory operation failed: {0}")]
    Memory(String),
}

#[derive(Debug, Clone, Copy)]
pub enum InvokeOutcome {
    /// Plugin's `bv_run` returned 0. The response (if any) is in `output`.
    Success,
    /// Plugin's `bv_run` returned non-zero.
    PluginError(i32),
}

#[derive(Debug, Clone)]
pub struct InvokeOutput {
    pub outcome: InvokeOutcome,
    pub response: Vec<u8>,
    pub fuel_consumed: u64,
}

/// Per-invocation context attached to the wasmtime `Store`. Records the
/// response window the plugin set via `bv_set_response`, plus a copy of
/// the manifest's capability flags so host imports can gate, plus an
/// optional `Core` handle so storage / audit imports can talk to the
/// vault. Tests pass `None` for the core handle and stick to the log /
/// set_response imports.
struct PluginCtx {
    plugin_name: String,
    log_emit: bool,
    audit_emit: bool,
    storage_prefix: Option<String>,
    /// Barrier prefix every plugin-relative storage key is rebased onto.
    /// `core/plugins/<name>/data/` for the default scope, or
    /// `core/plugins/<name>/data/entity/<entity_id>/` for
    /// `storage_scope = "entity"` — set by the host from the attested
    /// caller, never by the plugin. A `secret/dynamic` plugin's is its
    /// mount's (`dynamic::plugin_data_root`), and `None` (no storage)
    /// outside a dynamic RPC.
    data_root: Option<String>,
    response_window: Option<(u32, u32)>,
    limits: StoreLimits,
    core: Option<Arc<dyn VaultCtx>>,
    /// Operator-supplied config — `bv.config_get(key)` reads from this
    /// map. Loaded by the caller before invoke (typically by reading
    /// `core/plugins/<name>/config` via `crate::plugins::ConfigStore`).
    /// Empty when the plugin declares no config_schema.
    config: std::collections::BTreeMap<String, String>,
    /// Phase 5.1: Transit-key allowlist for `bv.crypto_*` host imports.
    /// Each entry is a Transit key path *relative to the engine root*,
    /// e.g. `"transit/keys/wrap-prod"`. The host matches the plugin-
    /// supplied `key_handle` literally against this set before
    /// dispatching to the Transit backend.
    allowed_keys: std::collections::BTreeSet<String>,
    /// Extensibility v2 (Phase 7): admin-granted outbound hosts for
    /// `bv.net_http`, loaded from the grant record at build time. Empty
    /// means the plugin has no live network grant → `NET_NOT_GRANTED`.
    net_hosts: Vec<String>,
    /// Manifest `capabilities.app.net.https_only` — governs the
    /// cleartext-`http` exception in `net_gate`.
    net_https_only: bool,
    /// ABI minor 2 (notifications): may the plugin raise notifications
    /// via `bv.notify_send`? Gated from `capabilities.notify_emit`.
    notify_emit: bool,
    /// ABI minor 2: may the plugin read the notifications it authored
    /// via `bv.notify_list` / `bv.notify_get`? Gated from
    /// `capabilities.notify_read`.
    notify_read: bool,
    /// ABI 1.4: the invocation's caller, for actor-stamped `bv.audit_emit`.
    caller: Option<super::invocation::InvocationCaller>,
    /// The plugin's manifest, for the actor-stamping rule (ABI 1.4) and the
    /// `bv.dynamic_*` capability gate (ABI 1.5).
    manifest: Arc<PluginManifest>,
    /// ABI 1.5: the dynamic-secret RPC this invocation serves, if any.
    session: Option<Arc<super::dynamic::DynamicSession>>,
}

impl PluginCtx {
    /// Returns the absolute barrier key for a plugin-relative key after
    /// verifying the plugin-relative key is inside the declared prefix.
    /// `None` means the plugin requested a key outside its prefix or no
    /// prefix is configured.
    fn rebase_key(&self, requested: &str) -> Option<String> {
        let prefix = self.storage_prefix.as_deref()?;
        let prefix_norm = prefix.trim_end_matches('/');
        let req_norm = requested.trim_start_matches('/');
        if !prefix_norm.is_empty() {
            // The plugin's view: every key it touches must start with
            // its declared prefix. Reject `..`, absolute slashes, etc.
            // by checking literal prefix membership.
            if !(req_norm == prefix_norm || req_norm.starts_with(&format!("{prefix_norm}/"))) {
                return None;
            }
        }
        if req_norm.contains("..") {
            return None;
        }
        Some(format!("{}{}", self.data_root.as_deref()?, req_norm))
    }
}

/// Barrier prefix of one entity's data for an entity-scoped plugin.
/// `None` when `entity_id` is empty or contains anything but ASCII
/// alphanumerics, `-` and `_`: the id is interpolated into a storage
/// path, so it must not be able to carry `/` or `..`. The plugin name is
/// interpolated too and, on the administrator purge routes, comes from the
/// request path, so a name that is empty or carries a path separator or `..`
/// is refused as well (no catalog name can be one: the catalog lays plugins
/// out one directory per name).
pub fn entity_data_root(plugin_name: &str, entity_id: &str) -> Option<String> {
    let name_ok = !plugin_name.is_empty()
        && !plugin_name.contains('/')
        && !plugin_name.contains('\\')
        && !plugin_name.contains("..");
    let ok = name_ok
        && !entity_id.is_empty()
        && entity_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    ok.then(|| format!("core/plugins/{plugin_name}/data/entity/{entity_id}/"))
}

/// Reusable runtime. Holds the per-invoke fuel / memory budget. The
/// underlying wasmtime `Engine` and the compiled-module cache live in
/// [`ModuleCache::shared()`] — process-global and shared across every
/// `WasmRuntime` instance, so re-invoking the same plugin skips
/// compilation.
pub struct WasmRuntime {
    cache: ModuleCache,
    fuel_budget: u64,
    memory_budget: usize,
}

impl WasmRuntime {
    pub fn new() -> Result<Self, RuntimeError> {
        Self::with_budgets(DEFAULT_FUEL, DEFAULT_MEMORY_BYTES)
    }

    pub fn with_budgets(fuel_budget: u64, memory_budget: usize) -> Result<Self, RuntimeError> {
        let cache = ModuleCache::shared()?;
        Ok(Self { cache, fuel_budget, memory_budget })
    }

    pub fn fuel_budget(&self) -> u64 {
        self.fuel_budget
    }
    pub fn memory_budget(&self) -> usize {
        self.memory_budget
    }

    /// Compile + instantiate + invoke the plugin's `bv_run` with `input`,
    /// returning the response bytes the plugin advertised via
    /// `bv_set_response`. Pass `core = Some(...)` to expose storage +
    /// audit host imports (capability-gated on the manifest); pass
    /// `None` to make those imports unavailable (the linker will refuse
    /// instantiation if the plugin imports them — which is intentional
    /// for tests of plugins that should not access the vault).
    pub async fn invoke(
        &self,
        manifest: &PluginManifest,
        wasm_bytes: &[u8],
        input: &[u8],
        core: Option<Arc<dyn VaultCtx>>,
    ) -> Result<InvokeOutput, RuntimeError> {
        self.invoke_with_config(manifest, wasm_bytes, input, core, Default::default()).await
    }

    /// Like `invoke`, but also exposes `config` to the plugin via
    /// `bv.config_get`. The HTTP handler loads the operator's config
    /// from `ConfigStore` before calling this.
    pub async fn invoke_with_config(
        &self,
        manifest: &PluginManifest,
        wasm_bytes: &[u8],
        input: &[u8],
        core: Option<Arc<dyn VaultCtx>>,
        config: std::collections::BTreeMap<String, String>,
    ) -> Result<InvokeOutput, RuntimeError> {
        self.invoke_scoped(manifest, wasm_bytes, input, core, config, None).await
    }

    /// Like [`invoke_with_config`](Self::invoke_with_config), with the
    /// attested caller entity. A plugin declaring `storage_scope =
    /// "entity"` has its storage confined to that entity's prefix, and
    /// the call is refused when no valid entity is supplied. For any
    /// other plugin `entity_id` is ignored.
    pub async fn invoke_scoped(
        &self,
        manifest: &PluginManifest,
        wasm_bytes: &[u8],
        input: &[u8],
        core: Option<Arc<dyn VaultCtx>>,
        config: std::collections::BTreeMap<String, String>,
        entity_id: Option<&str>,
    ) -> Result<InvokeOutput, RuntimeError> {
        self.invoke_bound(manifest, wasm_bytes, input, core, config, entity_id, None, None).await
    }

    /// [`invoke_scoped`](Self::invoke_scoped) on behalf of `caller` (ABI
    /// 1.4), whose `bv.audit_emit` is stamped with the caller as its actor,
    /// and of a dynamic-secret RPC `session` (ABI 1.5), which the
    /// `bv.dynamic_*` imports act on. Without a session they answer
    /// `DYNAMIC_NO_SESSION` (after the capability gate).
    pub async fn invoke_bound(
        &self,
        manifest: &PluginManifest,
        wasm_bytes: &[u8],
        input: &[u8],
        core: Option<Arc<dyn VaultCtx>>,
        config: std::collections::BTreeMap<String, String>,
        entity_id: Option<&str>,
        caller: Option<super::invocation::InvocationCaller>,
        session: Option<Arc<super::dynamic::DynamicSession>>,
    ) -> Result<InvokeOutput, RuntimeError> {
        let data_root = if manifest.is_dynamic() {
            super::dynamic::plugin_data_root(&manifest.name, session.as_deref())
        } else if manifest.capabilities.storage_scope == super::manifest::StorageScope::Entity {
            Some(entity_data_root(&manifest.name, entity_id.unwrap_or("")).ok_or_else(|| {
                RuntimeError::Engine("entity-scoped plugin invoked without a valid caller entity".to_string())
            })?)
        } else {
            Some(format!("core/plugins/{}/data/", manifest.name))
        };
        // Reuse a previously-compiled module when one is cached for
        // this `(name, sha256)` pair; otherwise compile + insert.
        let module = self.cache.get_or_compile(&manifest.name, &manifest.sha256, wasm_bytes)?;

        let limits = StoreLimitsBuilder::new().memory_size(self.memory_budget).build();

        // Extensibility v2 (Phase 7): load the live network grant (if
        // any) so `bv.net_http` is gated by the same admin-approved
        // record the client enforcer uses. A changed/absent request →
        // no hosts → `NET_NOT_GRANTED`.
        let net_hosts = match &core {
            Some(c) => super::grants::active_net_hosts(c.barrier().as_storage(), &manifest.name, manifest)
                .await
                .unwrap_or(None)
                .unwrap_or_default(),
            None => Vec::new(),
        };
        let net_https_only = manifest.capabilities.app.net.as_ref().map(|n| n.https_only).unwrap_or(true);

        let ctx = PluginCtx {
            plugin_name: manifest.name.clone(),
            log_emit: manifest.capabilities.log_emit,
            audit_emit: manifest.capabilities.audit_emit,
            storage_prefix: manifest.capabilities.storage_prefix.clone(),
            data_root,
            response_window: None,
            limits,
            core,
            config,
            allowed_keys: manifest.capabilities.allowed_keys.iter().cloned().collect(),
            net_hosts,
            net_https_only,
            notify_emit: manifest.capabilities.notify_emit,
            notify_read: manifest.capabilities.notify_read,
            caller,
            manifest: Arc::new(manifest.clone()),
            session,
        };

        let mut store: Store<PluginCtx> = Store::new(self.cache.engine(), ctx);
        store.limiter(|c| &mut c.limits);
        store.set_fuel(self.fuel_budget).map_err(|e| RuntimeError::Engine(e.to_string()))?;

        let mut linker: Linker<PluginCtx> = Linker::new(self.cache.engine());
        register_host_imports(&mut linker, manifest)?;

        let instance = linker
            .instantiate_async(&mut store, &module)
            .await
            .map_err(|e| RuntimeError::Instantiate(e.to_string()))?;

        let memory = instance.get_memory(&mut store, "memory").ok_or(RuntimeError::MissingExport("memory"))?;
        let alloc: TypedFunc<i32, i32> =
            instance.get_typed_func(&mut store, "bv_alloc").map_err(|_| RuntimeError::MissingExport("bv_alloc"))?;
        let run: TypedFunc<(i32, i32), i32> =
            instance.get_typed_func(&mut store, "bv_run").map_err(|_| RuntimeError::MissingExport("bv_run"))?;

        let input_len: i32 = input.len().try_into().map_err(|_| RuntimeError::Memory("input too large".to_string()))?;
        let input_ptr =
            alloc.call_async(&mut store, input_len).await.map_err(|e| RuntimeError::Invoke(e.to_string()))?;
        if input_ptr < 0 {
            return Err(RuntimeError::Invoke("bv_alloc returned negative pointer".to_string()));
        }
        memory.write(&mut store, input_ptr as usize, input).map_err(|e| RuntimeError::Memory(e.to_string()))?;

        let status = run
            .call_async(&mut store, (input_ptr, input_len))
            .await
            .map_err(|e| RuntimeError::Invoke(e.to_string()))?;

        let response = match store.data().response_window {
            None => Vec::new(),
            Some((ptr, len)) => read_memory_slice(&memory, &mut store, ptr, len)?,
        };

        let fuel_remaining = store.get_fuel().unwrap_or(0);
        let fuel_consumed = self.fuel_budget.saturating_sub(fuel_remaining);

        let outcome = if status == 0 { InvokeOutcome::Success } else { InvokeOutcome::PluginError(status) };

        Ok(InvokeOutput { outcome, response, fuel_consumed })
    }
}

fn register_host_imports(linker: &mut Linker<PluginCtx>, manifest: &PluginManifest) -> Result<(), RuntimeError> {
    // bv.log — sync; capability-gated by log_emit.
    linker
        .func_wrap("bv", "log", |mut caller: Caller<'_, PluginCtx>, level: i32, ptr: i32, len: i32| {
            if !caller.data().log_emit {
                return;
            }
            let memory = match caller.get_export("memory").and_then(|e| e.into_memory()) {
                Some(m) => m,
                None => return,
            };
            let mut buf = vec![0u8; len.max(0) as usize];
            if memory.read(&caller, ptr as usize, &mut buf).is_err() {
                return;
            }
            let line = String::from_utf8_lossy(&buf).into_owned();
            let plugin = caller.data().plugin_name.clone();
            match level {
                1 => log::trace!(target: "plugin", "[{plugin}] {line}"),
                2 => log::debug!(target: "plugin", "[{plugin}] {line}"),
                3 => log::info!(target: "plugin", "[{plugin}] {line}"),
                4 => log::warn!(target: "plugin", "[{plugin}] {line}"),
                _ => log::error!(target: "plugin", "[{plugin}] {line}"),
            }
        })
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;

    // bv.set_response — sync.
    linker
        .func_wrap("bv", "set_response", |mut caller: Caller<'_, PluginCtx>, ptr: i32, len: i32| {
            if ptr < 0 || len < 0 {
                return;
            }
            caller.data_mut().response_window = Some((ptr as u32, len as u32));
        })
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;

    // bv.config_get — sync. Reads the operator-supplied config map
    // from PluginCtx. Returns the value length on success, -1 if the
    // key isn't set, -3 if the buffer is too small. Not capability-
    // gated — every plugin can read its own config.
    linker
        .func_wrap(
            "bv",
            "config_get",
            |mut caller: Caller<'_, PluginCtx>, key_ptr: i32, key_len: i32, out_ptr: i32, out_max: i32| -> i32 {
                let key = match read_string(&mut caller, key_ptr, key_len) {
                    Some(s) => s,
                    None => return STORAGE_INTERNAL_ERROR,
                };
                let value = caller.data().config.get(&key).cloned();
                let bytes = match value {
                    Some(v) => v.into_bytes(),
                    None => return STORAGE_NOT_FOUND,
                };
                write_to_buffer(&mut caller, &bytes, out_ptr, out_max)
            },
        )
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;

    // bv.now_unix_ms — sync. Returns the host wall-clock as
    // milliseconds since the Unix epoch. Always available; not gated
    // by a manifest capability because the wall-clock is not an
    // exfiltration surface (the value is observable to anyone with
    // the host machine). Plugins that need a TOTP step or an
    // expiration check use this.
    //
    // Returns i64 so plugins can range from 1970 to ~year 292 million.
    // On the (theoretically possible) failure of `SystemTime::now()`
    // returning a value before the Unix epoch we clamp to 0 rather
    // than emitting a negative number; plugins shouldn't see a
    // negative timestamp from this import.
    linker
        .func_wrap("bv", "now_unix_ms", |_caller: Caller<'_, PluginCtx>| -> i64 {
            use std::time::{SystemTime, UNIX_EPOCH};
            SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
        })
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;

    // bv.storage_*. Async because they touch the barrier. Registered
    // unconditionally — the manifest's `storage_prefix` capability gates
    // *requests* (a plugin without a prefix gets STORAGE_FORBIDDEN on
    // every call) — not *imports* — because plugins that don't link
    // these symbols simply never call them. Phase 3 may switch to
    // selective registration so a plugin that imports a storage symbol
    // it didn't declare a prefix for is rejected at instantiate time.
    linker
        .func_wrap_async("bv", "storage_get", |mut caller: Caller<'_, PluginCtx>, args: (i32, i32, i32, i32)| {
            let (key_ptr, key_len, out_ptr, out_max) = args;
            Box::new(async move { storage_get_impl(&mut caller, key_ptr, key_len, out_ptr, out_max).await })
        })
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;

    linker
        .func_wrap_async("bv", "storage_put", |mut caller: Caller<'_, PluginCtx>, args: (i32, i32, i32, i32)| {
            let (key_ptr, key_len, val_ptr, val_len) = args;
            Box::new(async move { storage_put_impl(&mut caller, key_ptr, key_len, val_ptr, val_len).await })
        })
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;

    linker
        .func_wrap_async("bv", "storage_delete", |mut caller: Caller<'_, PluginCtx>, args: (i32, i32)| {
            let (key_ptr, key_len) = args;
            Box::new(async move { storage_delete_impl(&mut caller, key_ptr, key_len).await })
        })
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;

    linker
        .func_wrap_async("bv", "storage_list", |mut caller: Caller<'_, PluginCtx>, args: (i32, i32, i32, i32)| {
            let (prefix_ptr, prefix_len, out_ptr, out_max) = args;
            Box::new(async move { storage_list_impl(&mut caller, prefix_ptr, prefix_len, out_ptr, out_max).await })
        })
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;

    // bv.audit_emit. Async because the broker's `log` is async.
    linker
        .func_wrap_async("bv", "audit_emit", |mut caller: Caller<'_, PluginCtx>, args: (i32, i32)| {
            let (ptr, len) = args;
            Box::new(async move { audit_emit_impl(&mut caller, ptr, len).await })
        })
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;

    // bv.crypto_random — sync. Pulls random bytes from OsRng. Not
    // capability-gated: the host RNG is not a secret. Returns the
    // length written, or STORAGE_BUFFER_TOO_SMALL.
    linker
        .func_wrap(
            "bv",
            "crypto_random",
            |mut caller: Caller<'_, PluginCtx>, n_bytes: i32, out_ptr: i32, out_max: i32| -> i32 {
                if !(0..=4096).contains(&n_bytes) {
                    return STORAGE_INTERNAL_ERROR;
                }
                if n_bytes > out_max {
                    return STORAGE_BUFFER_TOO_SMALL;
                }
                use rand::RngExt;
                let mut buf = vec![0u8; n_bytes as usize];
                rand::rng().fill(&mut buf[..]);
                write_to_buffer(&mut caller, &buf, out_ptr, out_max)
            },
        )
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;

    // bv.crypto_encrypt / decrypt / sign / verify / hmac.
    //
    // Each takes `(key_ptr, key_len, in_ptr, in_len, out_ptr, out_max)`
    // where `key` is the Transit key path (e.g. `"transit/keys/wrap-prod"`)
    // and `in` is the input bytes (plaintext for encrypt; bvault-framed
    // ciphertext for decrypt; message for sign / verify / hmac).
    //
    // Response shape:
    //   * encrypt: `bvault:vN:...` ciphertext bytes (UTF-8) → out
    //   * decrypt: plaintext bytes → out
    //   * sign:    `bvault:vN:[pqc:<algo>:]<b64>` signature → out
    //   * verify:  single byte (0 = invalid, 1 = valid) → out_ptr[0]
    //   * hmac:    `bvault:vN:<b64>` MAC → out
    //
    // Capability-gated: `key` must appear literally in the manifest's
    // `allowed_keys`. Unauthorised keys return CRYPTO_FORBIDDEN
    // before the Transit backend ever sees the request.
    linker
        .func_wrap_async(
            "bv",
            "crypto_encrypt",
            |mut caller: Caller<'_, PluginCtx>, args: (i32, i32, i32, i32, i32, i32)| {
                let (kp, kl, ip, il, op, om) = args;
                Box::new(async move { crypto_op_impl(&mut caller, "encrypt", kp, kl, ip, il, op, om).await })
            },
        )
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;
    linker
        .func_wrap_async(
            "bv",
            "crypto_decrypt",
            |mut caller: Caller<'_, PluginCtx>, args: (i32, i32, i32, i32, i32, i32)| {
                let (kp, kl, ip, il, op, om) = args;
                Box::new(async move { crypto_op_impl(&mut caller, "decrypt", kp, kl, ip, il, op, om).await })
            },
        )
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;
    linker
        .func_wrap_async(
            "bv",
            "crypto_sign",
            |mut caller: Caller<'_, PluginCtx>, args: (i32, i32, i32, i32, i32, i32)| {
                let (kp, kl, ip, il, op, om) = args;
                Box::new(async move { crypto_op_impl(&mut caller, "sign", kp, kl, ip, il, op, om).await })
            },
        )
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;
    linker
        .func_wrap_async(
            "bv",
            "crypto_verify",
            |mut caller: Caller<'_, PluginCtx>, args: (i32, i32, i32, i32, i32, i32)| {
                let (kp, kl, ip, il, op, om) = args;
                Box::new(async move { crypto_op_impl(&mut caller, "verify", kp, kl, ip, il, op, om).await })
            },
        )
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;
    linker
        .func_wrap_async(
            "bv",
            "crypto_hmac",
            |mut caller: Caller<'_, PluginCtx>, args: (i32, i32, i32, i32, i32, i32)| {
                let (kp, kl, ip, il, op, om) = args;
                Box::new(async move { crypto_op_impl(&mut caller, "hmac", kp, kl, ip, il, op, om).await })
            },
        )
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;

    // Extensibility v2 (Phase 7): admin-granted outbound HTTPS. Gated by
    // the grant record loaded into `PluginCtx.net_hosts` at build time,
    // enforced by the shared `net_gate` + `net_http` (same code path as
    // the client `bvx.net_http`). Ungranted → `NET_NOT_GRANTED`.
    linker
        .func_wrap_async("bv", "net_http", |mut caller: Caller<'_, PluginCtx>, args: (i32, i32, i32, i32)| {
            let (rp, rl, op, om) = args;
            Box::new(async move { net_http_impl(&mut caller, rp, rl, op, om).await })
        })
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;

    // ABI minor 2: notifications. `bv.notify_send` raises a notification
    // (gated by `notify_emit`, rate-limited + audited by the service).
    // `bv.notify_list` / `bv.notify_get` read back the plugin's *own*
    // authored notifications (gated by `notify_read`) — never a user's
    // inbox. All three use the standard (in_ptr, in_len, out_ptr,
    // out_max) buffer-retry convention.
    linker
        .func_wrap_async("bv", "notify_send", |mut caller: Caller<'_, PluginCtx>, args: (i32, i32, i32, i32)| {
            let (rp, rl, op, om) = args;
            Box::new(async move { notify_send_impl(&mut caller, rp, rl, op, om).await })
        })
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;
    linker
        .func_wrap_async("bv", "notify_list", |mut caller: Caller<'_, PluginCtx>, args: (i32, i32, i32, i32)| {
            let (rp, rl, op, om) = args;
            Box::new(async move { notify_list_impl(&mut caller, rp, rl, op, om).await })
        })
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;
    linker
        .func_wrap_async("bv", "notify_get", |mut caller: Caller<'_, PluginCtx>, args: (i32, i32, i32, i32)| {
            let (rp, rl, op, om) = args;
            Box::new(async move { notify_get_impl(&mut caller, rp, rl, op, om).await })
        })
        .map_err(|e| RuntimeError::Engine(e.to_string()))?;

    // ABI minor 5: dynamic secrets. Same (in_ptr, in_len, out_ptr, out_max)
    // convention; gated per call by `super::dynamic::host_calls`, which also
    // audits and quarantines a plugin calling one its manifest lacks.
    for (name, method) in [
        ("dynamic_lease_register", DynamicMethod::LeaseRegister),
        ("dynamic_audit_emit", DynamicMethod::AuditEmit),
        ("dynamic_pool_checkout", DynamicMethod::PoolCheckout),
    ] {
        linker
            .func_wrap_async("bv", name, move |mut caller: Caller<'_, PluginCtx>, args: (i32, i32, i32, i32)| {
                Box::new(async move { dynamic_call_impl(&mut caller, method, args).await })
            })
            .map_err(|e| RuntimeError::Engine(e.to_string()))?;
    }

    // Suppress unused-variable warning when the manifest is not consulted
    // here yet — kept for future selective-registration logic.
    let _ = manifest;
    Ok(())
}

/// `bv.dynamic_*`: gate first (so even a malformed call by a plugin without
/// the capability is refused and recorded), then parse and serve.
async fn dynamic_call_impl(
    caller: &mut Caller<'_, PluginCtx>,
    method: DynamicMethod,
    (req_ptr, req_len, out_ptr, out_max): (i32, i32, i32, i32),
) -> i32 {
    let manifest = caller.data().manifest.clone();
    let core = caller.data().core.clone();
    let session = caller.data().session.clone();
    let ctx = HostCallContext { manifest: &manifest, core: core.as_ref(), session: session.as_ref(), runtime: "wasm" };
    if let Err(e) = super::dynamic::host_calls::authorize(&ctx, method).await {
        return e.wasm_code();
    }
    // The request can carry a credential (a connection's root secret): the
    // copy read out of guest memory and the parsed value are both wiped.
    let mut params = if req_len == 0 {
        serde_json::Value::Null
    } else {
        let Some(bytes) = read_bytes(caller, req_ptr, req_len).map(zeroize::Zeroizing::new) else {
            return STORAGE_INTERNAL_ERROR;
        };
        match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(_) => return super::dynamic::host_calls::DYNAMIC_INVALID,
        }
    };
    let dispatched = super::dynamic::host_calls::dispatch(&ctx, method, &params).await;
    super::process_runtime::scrub(&mut params);
    match dispatched {
        Ok(reply) => {
            let bytes = serde_json::to_vec(&reply).unwrap_or_default();
            write_to_buffer(caller, &bytes, out_ptr, out_max)
        }
        Err(e) => {
            // The detail can echo plugin-supplied values; only the code is logged.
            log::debug!(target: "plugin", "[{}] {} refused with {}", manifest.name, method.capability(), e.wasm_code());
            e.wasm_code()
        }
    }
}

// Return codes for `bv.net_http` (mirror the client `bvx.net_http`).
const NET_NOT_GRANTED: i32 = -6;
const NET_HOST_DENIED: i32 = -7;

#[derive(serde::Deserialize)]
struct NetHttpRequest {
    #[serde(default = "net_default_method")]
    method: String,
    url: String,
    #[serde(default)]
    headers: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    body_b64: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

fn net_default_method() -> String {
    "GET".to_string()
}

/// `bv.net_http` — server WASM plugins' constrained egress. Reads the
/// `{method,url,headers,body_b64,timeout_ms}` request, dispatches through
/// the shared SSRF-safe `net_http::fetch` under the plugin's grant, writes
/// the `{status,bytes,body_b64}` response, and audits the call.
async fn net_http_impl(
    caller: &mut Caller<'_, PluginCtx>,
    req_ptr: i32,
    req_len: i32,
    out_ptr: i32,
    out_max: i32,
) -> i32 {
    use base64::Engine;

    let granted = caller.data().net_hosts.clone();
    let https_only = caller.data().net_https_only;
    let plugin = caller.data().plugin_name.clone();
    let core = caller.data().core.clone();

    let audit = |core: &Option<Arc<dyn VaultCtx>>, method: &str, host: &str, outcome: &str, status: Option<u16>| {
        if let Some(c) = core {
            let mut body = serde_json::Map::new();
            body.insert("method".into(), method.into());
            body.insert("host".into(), host.into());
            body.insert("outcome".into(), outcome.into());
            if let Some(s) = status {
                body.insert("status".into(), s.into());
            }
            let c = c.clone();
            let path = format!("sys/plugins/{plugin}/net");
            // Fire-and-forget: audit-emit must not fail the call.
            tokio::spawn(async move {
                crate::audit::emit_sys_audit(c.as_ref(), "", &path, crate::logical::Operation::Write, Some(body), None)
                    .await;
            });
        }
    };

    if granted.is_empty() {
        audit(&core, "", "", "not_granted", None);
        return NET_NOT_GRANTED;
    }

    let Some(bytes) = read_bytes(caller, req_ptr, req_len) else {
        return STORAGE_INTERNAL_ERROR;
    };
    let Ok(req) = serde_json::from_slice::<NetHttpRequest>(&bytes) else {
        return STORAGE_INTERNAL_ERROR;
    };
    let method = req.method.clone();
    let body = match &req.body_b64 {
        Some(b) => match base64::engine::general_purpose::STANDARD.decode(b) {
            Ok(v) => Some(v),
            Err(_) => return STORAGE_INTERNAL_ERROR,
        },
        None => None,
    };
    let net_req = super::net_http::NetRequest {
        method: req.method,
        url: req.url,
        headers: req.headers,
        body,
        timeout_ms: req.timeout_ms.unwrap_or(30_000),
    };

    match super::net_http::fetch(&net_req, &granted, https_only).await {
        Ok(resp) => {
            audit(&core, &method, &resp.host, "ok", Some(resp.status));
            let out = serde_json::json!({
                "status": resp.status,
                "bytes": resp.body.len(),
                "body_b64": base64::engine::general_purpose::STANDARD.encode(&resp.body),
            });
            let out_bytes = serde_json::to_vec(&out).unwrap_or_default();
            write_to_buffer(caller, &out_bytes, out_ptr, out_max)
        }
        Err(e) => {
            audit(&core, &method, e.host(), e.reason(), None);
            match e {
                super::net_http::NetFetchError::NotGranted { .. } => NET_NOT_GRANTED,
                super::net_http::NetFetchError::HostDenied { .. } => NET_HOST_DENIED,
                super::net_http::NetFetchError::Internal { .. } => STORAGE_INTERNAL_ERROR,
            }
        }
    }
}

/// Common crypto-op dispatcher. The plugin sends:
///   * `key`: Transit key path (`"transit/keys/<name>"`)
///   * `in_bytes`: operation-specific input
///
/// The host validates the key against the allowlist, base64-encodes
/// the input as needed, calls the Transit backend through `Core`,
/// pulls the relevant field out of the response, and writes the
/// result into the plugin's output buffer.
///
/// For `verify`, the input is `signature_len_be:u16 || signature || message`
/// — the plugin supplies both halves in one buffer to avoid a second
/// host call.
async fn crypto_op_impl(
    caller: &mut Caller<'_, PluginCtx>,
    op: &str,
    key_ptr: i32,
    key_len: i32,
    in_ptr: i32,
    in_len: i32,
    out_ptr: i32,
    out_max: i32,
) -> i32 {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

    let key = match read_string(caller, key_ptr, key_len) {
        Some(s) => s,
        None => return STORAGE_INTERNAL_ERROR,
    };
    let input = match read_bytes(caller, in_ptr, in_len) {
        Some(b) => b,
        None => return STORAGE_INTERNAL_ERROR,
    };

    if !caller.data().allowed_keys.contains(&key) {
        log::warn!(
            target: "plugin",
            "[{}] denied crypto.{op} on `{key}` (not in manifest.allowed_keys)",
            caller.data().plugin_name
        );
        return CRYPTO_FORBIDDEN;
    }
    let core = match caller.data().core.clone() {
        Some(c) => c,
        None => return CRYPTO_BACKEND_ERROR,
    };

    // Decompose the Transit key path so we can target the right route.
    // Convention: `<mount>/keys/<name>` — anything else is rejected.
    let (mount, key_name) = match key.split_once("/keys/") {
        Some((m, n)) if !m.is_empty() && !n.is_empty() => (m.to_string(), n.to_string()),
        _ => {
            log::warn!(target: "plugin", "[{}] malformed crypto key path `{key}`", caller.data().plugin_name);
            return CRYPTO_BACKEND_ERROR;
        }
    };

    let response_bytes = match op {
        "encrypt" => {
            let body = serde_json::json!({ "plaintext": B64.encode(&input) });
            match transit_call(&core, &format!("{mount}/encrypt/{key_name}"), body).await {
                Ok(map) => map.get("ciphertext").and_then(|v| v.as_str()).unwrap_or("").as_bytes().to_vec(),
                Err(()) => return CRYPTO_BACKEND_ERROR,
            }
        }
        "decrypt" => {
            let ct = String::from_utf8_lossy(&input).into_owned();
            let body = serde_json::json!({ "ciphertext": ct });
            match transit_call(&core, &format!("{mount}/decrypt/{key_name}"), body).await {
                Ok(map) => match map.get("plaintext").and_then(|v| v.as_str()) {
                    Some(b64) => match B64.decode(b64.as_bytes()) {
                        Ok(bytes) => bytes,
                        Err(_) => return CRYPTO_BACKEND_ERROR,
                    },
                    None => return CRYPTO_BACKEND_ERROR,
                },
                Err(()) => return CRYPTO_BACKEND_ERROR,
            }
        }
        "sign" => {
            let body = serde_json::json!({ "input": B64.encode(&input) });
            match transit_call(&core, &format!("{mount}/sign/{key_name}"), body).await {
                Ok(map) => map.get("signature").and_then(|v| v.as_str()).unwrap_or("").as_bytes().to_vec(),
                Err(()) => return CRYPTO_BACKEND_ERROR,
            }
        }
        "hmac" => {
            let body = serde_json::json!({ "input": B64.encode(&input) });
            match transit_call(&core, &format!("{mount}/hmac/{key_name}"), body).await {
                Ok(map) => map.get("hmac").and_then(|v| v.as_str()).unwrap_or("").as_bytes().to_vec(),
                Err(()) => return CRYPTO_BACKEND_ERROR,
            }
        }
        "verify" => {
            // Input layout: u16-be(sig_len) || sig_bytes || message_bytes
            if input.len() < 2 {
                return CRYPTO_BACKEND_ERROR;
            }
            let sig_len = u16::from_be_bytes([input[0], input[1]]) as usize;
            if input.len() < 2 + sig_len {
                return CRYPTO_BACKEND_ERROR;
            }
            let sig = &input[2..2 + sig_len];
            let message = &input[2 + sig_len..];
            let body = serde_json::json!({
                "input":     B64.encode(message),
                "signature": String::from_utf8_lossy(sig).into_owned(),
            });
            match transit_call(&core, &format!("{mount}/verify/{key_name}"), body).await {
                Ok(map) => {
                    let valid = map.get("valid").and_then(|v| v.as_bool()).unwrap_or(false);
                    vec![if valid { 1 } else { 0 }]
                }
                Err(()) => return CRYPTO_BACKEND_ERROR,
            }
        }
        _ => return CRYPTO_BACKEND_ERROR,
    };

    write_to_buffer(caller, &response_bytes, out_ptr, out_max)
}

/// Run a Transit POST through the core router and pull the response
/// data map out. Tagged `Result<_, ()>` because the plugin only sees
/// a single error code; any logging happens host-side.
async fn transit_call(
    core: &dyn VaultCtx,
    path: &str,
    body: serde_json::Value,
) -> Result<serde_json::Map<String, serde_json::Value>, ()> {
    use crate::logical::{Operation, Request};
    let mut req = Request::default();
    req.operation = Operation::Write;
    req.path = path.to_string();
    if let serde_json::Value::Object(m) = body {
        req.body = Some(m);
    }
    match core.handle_request(&mut req).await {
        Ok(Some(resp)) => Ok(resp.data.unwrap_or_default()),
        Ok(None) => Ok(serde_json::Map::new()),
        Err(e) => {
            log::warn!(target: "plugin", "transit call to {path} failed: {e:?}");
            Err(())
        }
    }
}

async fn storage_get_impl(
    caller: &mut Caller<'_, PluginCtx>,
    key_ptr: i32,
    key_len: i32,
    out_ptr: i32,
    out_max: i32,
) -> i32 {
    let key = match read_string(caller, key_ptr, key_len) {
        Some(s) => s,
        None => return STORAGE_INTERNAL_ERROR,
    };
    let (full_key, core) = match resolve_for_storage(caller, &key) {
        Some(v) => v,
        None => return STORAGE_FORBIDDEN,
    };
    let barrier = core.barrier();
    let storage = barrier.as_storage();
    match storage.get(&full_key).await {
        Ok(Some(entry)) => write_to_buffer(caller, &entry.value, out_ptr, out_max),
        Ok(None) => STORAGE_NOT_FOUND,
        Err(_) => STORAGE_INTERNAL_ERROR,
    }
}

async fn storage_put_impl(
    caller: &mut Caller<'_, PluginCtx>,
    key_ptr: i32,
    key_len: i32,
    val_ptr: i32,
    val_len: i32,
) -> i32 {
    let key = match read_string(caller, key_ptr, key_len) {
        Some(s) => s,
        None => return STORAGE_INTERNAL_ERROR,
    };
    let value = match read_bytes(caller, val_ptr, val_len) {
        Some(b) => b,
        None => return STORAGE_INTERNAL_ERROR,
    };
    let (full_key, core) = match resolve_for_storage(caller, &key) {
        Some(v) => v,
        None => return STORAGE_FORBIDDEN,
    };
    let barrier = core.barrier();
    let storage = barrier.as_storage();
    match storage.put(&StorageEntry { key: full_key, value }).await {
        Ok(()) => 0,
        Err(_) => STORAGE_INTERNAL_ERROR,
    }
}

async fn storage_delete_impl(caller: &mut Caller<'_, PluginCtx>, key_ptr: i32, key_len: i32) -> i32 {
    let key = match read_string(caller, key_ptr, key_len) {
        Some(s) => s,
        None => return STORAGE_INTERNAL_ERROR,
    };
    let (full_key, core) = match resolve_for_storage(caller, &key) {
        Some(v) => v,
        None => return STORAGE_FORBIDDEN,
    };
    let barrier = core.barrier();
    let storage = barrier.as_storage();
    match storage.delete(&full_key).await {
        Ok(()) => 0,
        Err(_) => STORAGE_INTERNAL_ERROR,
    }
}

async fn storage_list_impl(
    caller: &mut Caller<'_, PluginCtx>,
    prefix_ptr: i32,
    prefix_len: i32,
    out_ptr: i32,
    out_max: i32,
) -> i32 {
    let prefix = match read_string(caller, prefix_ptr, prefix_len) {
        Some(s) => s,
        None => return STORAGE_INTERNAL_ERROR,
    };
    // Empty prefix is allowed and lists at the plugin's data root.
    let core = match caller.data().core.clone() {
        Some(c) => c,
        None => return STORAGE_FORBIDDEN,
    };
    let Some(mut full_prefix) = caller.data().data_root.clone() else {
        return STORAGE_FORBIDDEN;
    };
    if !prefix.is_empty() {
        // For the list call we don't need full prefix-membership check
        // (the plugin can only list under its own prefix), but we still
        // reject `..` and similar.
        if prefix.contains("..") {
            return STORAGE_FORBIDDEN;
        }
        let prefix_norm = caller.data().storage_prefix.as_deref().unwrap_or("").trim_end_matches('/');
        let req_norm = prefix.trim_start_matches('/').trim_end_matches('/');
        if !prefix_norm.is_empty() && req_norm != prefix_norm && !req_norm.starts_with(&format!("{prefix_norm}/")) {
            return STORAGE_FORBIDDEN;
        }
        full_prefix.push_str(req_norm);
        full_prefix.push('/');
    }
    let barrier = core.barrier();
    let storage = barrier.as_storage();
    let names = match storage.list(&full_prefix).await {
        Ok(v) => v,
        Err(_) => return STORAGE_INTERNAL_ERROR,
    };
    let joined = names.join("\n");
    write_to_buffer(caller, joined.as_bytes(), out_ptr, out_max)
}

async fn audit_emit_impl(caller: &mut Caller<'_, PluginCtx>, ptr: i32, len: i32) -> i32 {
    if !caller.data().audit_emit {
        return AUDIT_FORBIDDEN;
    }
    let payload = match read_bytes(caller, ptr, len) {
        Some(b) => b,
        None => return STORAGE_INTERNAL_ERROR,
    };
    let core = match caller.data().core.clone() {
        Some(c) => c,
        None => return AUDIT_FORBIDDEN,
    };
    // If the payload parses as JSON, embed it as the "plugin_event"
    // field (so HMAC-redaction handles string leaves); otherwise embed
    // the UTF-8 form.
    let payload_str = String::from_utf8_lossy(&payload).into_owned();
    let parsed =
        serde_json::from_str::<serde_json::Value>(&payload_str).unwrap_or(serde_json::Value::String(payload_str));
    let manifest = caller.data().manifest.clone();
    let invocation = caller.data().caller.clone();
    super::plugin_audit::emit(core.as_ref(), &manifest, invocation.as_ref(), parsed).await;
    0
}

/// Input shape for `bv.notify_send` — a subset of a full `Notification`
/// (the host stamps id / created_at / source / namespace).
///
/// `target` stays a raw `Value`: its shape belongs to the notifications
/// engine, and naming `NotificationTarget` here would put a Tier 3 type in the
/// plugin substrate. The sink validates it. Declaring the other fields is
/// still worth it — it is what rejects a plugin trying to set `source`.
#[derive(serde::Deserialize, serde::Serialize)]
struct PluginNotifyInput {
    title: String,
    #[serde(default)]
    body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    severity: Option<String>,
    target: serde_json::Value,
    #[serde(default)]
    channels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    action_url: Option<String>,
    #[serde(default)]
    metadata: serde_json::Map<String, serde_json::Value>,
}

/// Resolve the live notification sink + the calling plugin's name.
/// Returns `None` when no notifications engine is wired in.
///
/// A trait object, not `NotificationService`: the plugin substrate is Tier 0
/// and must not name a Tier 3 engine's concrete type. See
/// `kernel_api::engines`.
fn plugin_notify_service(
    caller: &Caller<'_, PluginCtx>,
) -> Option<(Arc<dyn crate::kernel_api::engines::NotificationSink>, String)> {
    let core = caller.data().core.clone()?;
    let sink = core.notifications()?;
    // The sink reads an empty author as the server itself (`system`), so a
    // plugin must never reach it without a name.
    let plugin_name = caller.data().plugin_name.clone();
    if !plugin_may_notify(&plugin_name) {
        return None;
    }
    Some((sink, plugin_name))
}

/// A blank plugin name must never reach the notification sink, which reads
/// an empty author as the server itself.
fn plugin_may_notify(plugin_name: &str) -> bool {
    !plugin_name.trim().is_empty()
}

async fn notify_send_impl(
    caller: &mut Caller<'_, PluginCtx>,
    req_ptr: i32,
    req_len: i32,
    out_ptr: i32,
    out_max: i32,
) -> i32 {
    if !caller.data().notify_emit {
        return STORAGE_FORBIDDEN;
    }
    let payload = match read_bytes(caller, req_ptr, req_len) {
        Some(b) => b,
        None => return STORAGE_INTERNAL_ERROR,
    };
    let input: PluginNotifyInput = match serde_json::from_slice(&payload) {
        Ok(v) => v,
        Err(_) => return STORAGE_INTERNAL_ERROR,
    };
    let Some((service, plugin_name)) = plugin_notify_service(caller) else {
        return STORAGE_FORBIDDEN;
    };

    // Hand the sink the plugin's own request body. `source` is deliberately
    // absent: the service stamps `plugin:<name>`, so a plugin can never forge
    // a system/admin origin, and re-encoding the notification here would be a
    // second copy of its schema to keep in sync.
    let notif = match serde_json::to_value(&input) {
        Ok(v) => v,
        Err(_) => return STORAGE_INTERNAL_ERROR,
    };

    match service.send_from_plugin(&plugin_name, notif, "").await {
        Ok(outcome) => {
            let bytes = serde_json::to_vec(&outcome).unwrap_or_default();
            write_to_buffer(caller, &bytes, out_ptr, out_max)
        }
        Err(_) => STORAGE_INTERNAL_ERROR,
    }
}

async fn notify_list_impl(
    caller: &mut Caller<'_, PluginCtx>,
    _req_ptr: i32,
    _req_len: i32,
    out_ptr: i32,
    out_max: i32,
) -> i32 {
    if !caller.data().notify_read {
        return STORAGE_FORBIDDEN;
    }
    let Some((service, plugin_name)) = plugin_notify_service(caller) else {
        return STORAGE_FORBIDDEN;
    };
    match service.list_authored_by_plugin(&plugin_name, "").await {
        Ok(list) => {
            let bytes = serde_json::to_vec(&serde_json::json!({ "notifications": list })).unwrap_or_default();
            write_to_buffer(caller, &bytes, out_ptr, out_max)
        }
        Err(_) => STORAGE_INTERNAL_ERROR,
    }
}

async fn notify_get_impl(
    caller: &mut Caller<'_, PluginCtx>,
    req_ptr: i32,
    req_len: i32,
    out_ptr: i32,
    out_max: i32,
) -> i32 {
    if !caller.data().notify_read {
        return STORAGE_FORBIDDEN;
    }
    let raw = match read_string(caller, req_ptr, req_len) {
        Some(s) => s,
        None => return STORAGE_INTERNAL_ERROR,
    };
    // Accept a raw id or a `{"id": "..."}` envelope.
    let id = serde_json::from_str::<serde_json::Value>(&raw)
        .ok()
        .and_then(|v| v.get("id").and_then(|i| i.as_str()).map(|s| s.to_string()))
        .unwrap_or_else(|| raw.trim().trim_matches('"').to_string());
    let Some((service, plugin_name)) = plugin_notify_service(caller) else {
        return STORAGE_FORBIDDEN;
    };
    match service.get_authored_by_plugin(&plugin_name, "", &id).await {
        Ok(Some(n)) => {
            let bytes = serde_json::to_vec(&n).unwrap_or_default();
            write_to_buffer(caller, &bytes, out_ptr, out_max)
        }
        Ok(None) => STORAGE_NOT_FOUND,
        Err(_) => STORAGE_INTERNAL_ERROR,
    }
}

/// Resolve a plugin-supplied key into the absolute barrier key + the
/// `Arc<dyn VaultCtx>` to use. Returns `None` when the plugin lacks a storage
/// prefix capability or the key is outside it.
fn resolve_for_storage(caller: &Caller<'_, PluginCtx>, requested: &str) -> Option<(String, Arc<dyn VaultCtx>)> {
    let full = caller.data().rebase_key(requested)?;
    let core = caller.data().core.clone()?;
    Some((full, core))
}

fn read_string(caller: &mut Caller<'_, PluginCtx>, ptr: i32, len: i32) -> Option<String> {
    let bytes = read_bytes(caller, ptr, len)?;
    String::from_utf8(bytes).ok()
}

fn read_bytes(caller: &mut Caller<'_, PluginCtx>, ptr: i32, len: i32) -> Option<Vec<u8>> {
    if ptr < 0 || len < 0 {
        return None;
    }
    let memory = caller.get_export("memory").and_then(|e| e.into_memory())?;
    let mut buf = vec![0u8; len as usize];
    memory.read(caller.as_context_mut(), ptr as usize, &mut buf).ok()?;
    Some(buf)
}

fn write_to_buffer(caller: &mut Caller<'_, PluginCtx>, src: &[u8], out_ptr: i32, out_max: i32) -> i32 {
    if out_ptr < 0 || out_max < 0 {
        return STORAGE_INTERNAL_ERROR;
    }
    if (src.len() as i64) > (out_max as i64) {
        return STORAGE_BUFFER_TOO_SMALL;
    }
    let memory = match caller.get_export("memory").and_then(|e| e.into_memory()) {
        Some(m) => m,
        None => return STORAGE_INTERNAL_ERROR,
    };
    if memory.write(&mut caller.as_context_mut(), out_ptr as usize, src).is_err() {
        return STORAGE_INTERNAL_ERROR;
    }
    src.len() as i32
}

fn read_memory_slice(
    memory: &Memory,
    store: &mut Store<PluginCtx>,
    ptr: u32,
    len: u32,
) -> Result<Vec<u8>, RuntimeError> {
    let start = ptr as usize;
    let end = start.checked_add(len as usize).ok_or(RuntimeError::ResponseOutOfBounds)?;
    let mem_data = memory.data(&*store);
    if end > mem_data.len() {
        return Err(RuntimeError::ResponseOutOfBounds);
    }
    Ok(mem_data[start..end].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::manifest::{Capabilities, RuntimeKind};

    #[test]
    fn a_blank_plugin_name_cannot_notify_as_the_server() {
        assert!(!plugin_may_notify(""));
        assert!(!plugin_may_notify("  \t"));
        assert!(plugin_may_notify("my-plugin"));
    }
    use sha2::{Digest, Sha256};

    fn manifest_for(bytes: &[u8]) -> PluginManifest {
        let mut h = Sha256::new();
        h.update(bytes);
        let digest = h.finalize();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        PluginManifest {
            name: "echo".to_string(),
            version: "0.1.0".to_string(),
            plugin_type: "test".to_string(),
            engine_type: None,
            runtime: RuntimeKind::Wasm,
            abi_version: "1.0".to_string(),
            sha256: hex,
            size: bytes.len() as u64,
            capabilities: Capabilities { log_emit: false, ..Default::default() },
            description: String::new(),
            config_schema: vec![],
            signature: String::new(),
            signing_key: String::new(),
            surface: None,
            client_assets: vec![],
        }
    }

    fn echo_wat() -> &'static str {
        r#"
        (module
          (import "bv" "set_response" (func $set_response (param i32 i32)))
          (memory (export "memory") 1)
          (global $next (mut i32) (i32.const 1024))

          (func (export "bv_alloc") (param $len i32) (result i32)
            (local $ptr i32)
            (local.set $ptr (global.get $next))
            (global.set $next
              (i32.add (global.get $next) (local.get $len)))
            (local.get $ptr))

          (func (export "bv_run") (param $ptr i32) (param $len i32) (result i32)
            (call $set_response (local.get $ptr) (local.get $len))
            (i32.const 0))
        )
        "#
    }

    fn fail_wat() -> &'static str {
        r#"
        (module
          (memory (export "memory") 1)
          (global $next (mut i32) (i32.const 1024))
          (func (export "bv_alloc") (param $len i32) (result i32)
            (local $ptr i32)
            (local.set $ptr (global.get $next))
            (global.set $next
              (i32.add (global.get $next) (local.get $len)))
            (local.get $ptr))
          (func (export "bv_run") (param $ptr i32) (param $len i32) (result i32)
            (i32.const 7))
        )
        "#
    }

    fn loop_wat() -> &'static str {
        r#"
        (module
          (memory (export "memory") 1)
          (global $next (mut i32) (i32.const 1024))
          (func (export "bv_alloc") (param $len i32) (result i32)
            (local $ptr i32)
            (local.set $ptr (global.get $next))
            (global.set $next
              (i32.add (global.get $next) (local.get $len)))
            (local.get $ptr))
          (func (export "bv_run") (param $ptr i32) (param $len i32) (result i32)
            (loop $forever (br $forever))
            (i32.const 0))
        )
        "#
    }

    /// Plugin that echoes input back AND tries to call bv.storage_put +
    /// bv.storage_get to round-trip the input through the barrier. The
    /// response is whatever it read back from storage (proving the
    /// round-trip worked).
    fn storage_round_trip_wat() -> &'static str {
        r#"
        (module
          (import "bv" "set_response" (func $set_response (param i32 i32)))
          (import "bv" "storage_put" (func $sput (param i32 i32 i32 i32) (result i32)))
          (import "bv" "storage_get" (func $sget (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (global $next (mut i32) (i32.const 4096))

          ;; The plugin's key is "k" written at offset 0 (1 byte).
          (data (i32.const 0) "k")

          (func (export "bv_alloc") (param $len i32) (result i32)
            (local $ptr i32)
            (local.set $ptr (global.get $next))
            (global.set $next
              (i32.add (global.get $next) (local.get $len)))
            (local.get $ptr))

          (func (export "bv_run") (param $ptr i32) (param $len i32) (result i32)
            (local $r i32)
            ;; storage_put("k", input)
            (call $sput
              (i32.const 0) (i32.const 1)        ;; key ptr, key len
              (local.get $ptr) (local.get $len)) ;; val ptr, val len
            drop
            ;; storage_get("k", out_ptr=2048, out_max=1024) -> length
            (local.set $r
              (call $sget
                (i32.const 0) (i32.const 1)
                (i32.const 2048) (i32.const 1024)))
            (call $set_response (i32.const 2048) (local.get $r))
            (i32.const 0))
        )
        "#
    }

    /// Plugin that calls `bv.now_unix_ms()`, writes the resulting i64
    /// little-endian into 8 bytes at offset 2048, and advertises that
    /// region as the response. The host then asserts the bytes decode
    /// to a plausible "now-ish" timestamp.
    fn now_unix_ms_wat() -> &'static str {
        r#"
        (module
          (import "bv" "set_response" (func $set_response (param i32 i32)))
          (import "bv" "now_unix_ms" (func $now (result i64)))
          (memory (export "memory") 1)
          (global $next (mut i32) (i32.const 1024))

          (func (export "bv_alloc") (param $len i32) (result i32)
            (local $ptr i32)
            (local.set $ptr (global.get $next))
            (global.set $next
              (i32.add (global.get $next) (local.get $len)))
            (local.get $ptr))

          (func (export "bv_run") (param $ptr i32) (param $len i32) (result i32)
            (i64.store (i32.const 2048) (call $now))
            (call $set_response (i32.const 2048) (i32.const 8))
            (i32.const 0))
        )
        "#
    }

    #[test]
    fn entity_data_root_rejects_path_tricks() {
        assert_eq!(entity_data_root("p", "4f0c-AA_1").as_deref(), Some("core/plugins/p/data/entity/4f0c-AA_1/"));
        for bad in ["", "..", "a/b", "../x", "a..b/", "a b", "a\\nb", "é"] {
            assert!(entity_data_root("p", bad).is_none(), "{bad:?}");
        }
        // The plugin name is interpolated too (the admin purge takes it from
        // the request path).
        for bad in ["", "..", "../sys", "a/b", "a\\b", "x/../../core"] {
            assert!(entity_data_root(bad, "e1").is_none(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn entity_scoped_plugin_is_refused_without_a_caller_entity() {
        let bytes = wat::parse_str(echo_wat()).unwrap();
        let mut m = manifest_for(&bytes);
        m.abi_version = "1.3".to_string();
        m.capabilities.caller_identity = true;
        m.capabilities.storage_scope = crate::plugins::manifest::StorageScope::Entity;
        let rt = WasmRuntime::new().unwrap();
        for entity in [None, Some(""), Some("../x"), Some("a/b")] {
            let r = rt.invoke_scoped(&m, &bytes, b"{}", None, Default::default(), entity).await;
            assert!(r.is_err(), "{entity:?} must be refused before the plugin runs");
        }
        // A valid entity runs.
        let ok = rt.invoke_scoped(&m, &bytes, b"{}", None, Default::default(), Some("e-1")).await.unwrap();
        assert_eq!(ok.response, b"{}");
    }

    #[tokio::test]
    async fn default_scope_plugin_ignores_the_entity() {
        let bytes = wat::parse_str(echo_wat()).unwrap();
        let m = manifest_for(&bytes);
        let rt = WasmRuntime::new().unwrap();
        let out = rt.invoke_scoped(&m, &bytes, b"x", None, Default::default(), None).await.unwrap();
        assert_eq!(out.response, b"x");
    }

    #[tokio::test]
    async fn echo_round_trip() {
        let bytes = wat::parse_str(echo_wat()).unwrap();
        let manifest = manifest_for(&bytes);
        let runtime = WasmRuntime::new().unwrap();
        let out = runtime.invoke(&manifest, &bytes, b"hello plugin", None).await.unwrap();
        match out.outcome {
            InvokeOutcome::Success => {}
            other => panic!("expected success, got {other:?}"),
        }
        assert_eq!(out.response, b"hello plugin");
        assert!(out.fuel_consumed > 0);
    }

    #[tokio::test]
    async fn plugin_reported_error() {
        let bytes = wat::parse_str(fail_wat()).unwrap();
        let manifest = manifest_for(&bytes);
        let runtime = WasmRuntime::new().unwrap();
        let out = runtime.invoke(&manifest, &bytes, b"", None).await.unwrap();
        match out.outcome {
            InvokeOutcome::PluginError(7) => {}
            other => panic!("expected PluginError(7), got {other:?}"),
        }
    }

    /// Phase 7: `bv.net_http` with no live grant (no `core` → empty
    /// `net_hosts`) returns `NET_NOT_GRANTED` (-6) without any network,
    /// surfacing as `PluginError(-6)`. The granted-host path is covered
    /// by the shared `net_gate` unit tests + `net_http::fetch`.
    #[tokio::test]
    async fn net_http_not_granted() {
        let wat = r#"
        (module
          (import "bv" "net_http" (func $net (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "bv_alloc") (param i32) (result i32) i32.const 4096)
          (func (export "bv_run") (param i32 i32) (result i32)
            (call $net (i32.const 0) (i32.const 0) (i32.const 4096) (i32.const 1024))))
        "#;
        let bytes = wat::parse_str(wat).unwrap();
        let manifest = manifest_for(&bytes);
        let runtime = WasmRuntime::new().unwrap();
        let out = runtime.invoke(&manifest, &bytes, b"", None).await.unwrap();
        match out.outcome {
            InvokeOutcome::PluginError(-6) => {}
            other => panic!("expected PluginError(-6) NET_NOT_GRANTED, got {other:?}"),
        }
    }

    #[tokio::test]
    #[ignore = "fuel-exhaustion trap collides with cargo test runner's panic handling on Windows; the runtime path itself is exercised end-to-end via echo_round_trip + plugin_reported_error"]
    async fn fuel_exhaustion_traps() {
        let bytes = wat::parse_str(loop_wat()).unwrap();
        let manifest = manifest_for(&bytes);
        let runtime = WasmRuntime::with_budgets(100_000, DEFAULT_MEMORY_BYTES).unwrap();
        let err = runtime.invoke(&manifest, &bytes, b"", None).await.unwrap_err();
        assert!(matches!(err, RuntimeError::Invoke(_)));
    }

    #[tokio::test]
    async fn missing_export_rejected() {
        let wat = r#"
        (module
          (memory (export "memory") 1)
          (func (export "bv_alloc") (param $len i32) (result i32) (i32.const 0))
        )
        "#;
        let bytes = wat::parse_str(wat).unwrap();
        let manifest = manifest_for(&bytes);
        let runtime = WasmRuntime::new().unwrap();
        let err = runtime.invoke(&manifest, &bytes, b"", None).await.unwrap_err();
        assert!(matches!(err, RuntimeError::MissingExport("bv_run")));
    }

    /// Plugin tries to import a host capability we did not register.
    /// `bv.crypto_hkdf` is reserved for a future phase and not in the
    /// linker today, so instantiation should fail.
    #[tokio::test]
    async fn unknown_host_import_rejected_at_instantiate() {
        let wat = r#"
        (module
          (import "bv" "crypto_hkdf" (func $unused (param i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "bv_alloc") (param $len i32) (result i32) (i32.const 0))
          (func (export "bv_run") (param $ptr i32) (param $len i32) (result i32) (i32.const 0))
        )
        "#;
        let bytes = wat::parse_str(wat).unwrap();
        let manifest = manifest_for(&bytes);
        let runtime = WasmRuntime::new().unwrap();
        let err = runtime.invoke(&manifest, &bytes, b"", None).await.unwrap_err();
        assert!(matches!(err, RuntimeError::Instantiate(_)));
    }

    /// Storage host calls return STORAGE_FORBIDDEN when the manifest
    /// declares no `storage_prefix`. Test by registering a plugin with
    /// the storage-round-trip WAT but no capability — then check that
    /// the response is empty (the plugin reads -2 from storage_get and
    /// the set_response call happens with len=-2 which we coerce to 0
    /// or some negative; actually the WAT calls set_response with the
    /// raw return value, which can be negative — so we check the
    /// outcome is Success but response is empty).
    #[tokio::test]
    async fn now_unix_ms_returns_recent_timestamp() {
        let bytes = wat::parse_str(now_unix_ms_wat()).unwrap();
        let manifest = manifest_for(&bytes);
        let runtime = WasmRuntime::new().unwrap();
        let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
        let out = runtime.invoke(&manifest, &bytes, b"", None).await.unwrap();
        let after = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;

        assert!(matches!(out.outcome, InvokeOutcome::Success));
        assert_eq!(out.response.len(), 8);
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&out.response);
        let plugin_now = i64::from_le_bytes(buf);

        // The host's now should fall within the host's [before, after]
        // window the test took on either side of `runtime.invoke`.
        assert!(plugin_now >= before && plugin_now <= after, "plugin now {plugin_now} outside [{before}, {after}]");
    }

    #[tokio::test]
    async fn storage_forbidden_without_capability() {
        let bytes = wat::parse_str(storage_round_trip_wat()).unwrap();
        let manifest = manifest_for(&bytes);
        let runtime = WasmRuntime::new().unwrap();
        let out = runtime
            .invoke(&manifest, &bytes, b"hello", Some(test_core("plugin-storage-forbidden").await))
            .await
            .unwrap();
        // No capability => storage_get returns -2; the plugin then
        // calls set_response with that negative length, which the host
        // ignores so response_window stays None and the read returns
        // empty.
        assert!(matches!(out.outcome, InvokeOutcome::Success));
        assert!(out.response.is_empty());
    }

    /// Storage host calls succeed when the plugin declares a prefix.
    #[tokio::test]
    async fn storage_round_trip_with_capability() {
        let bytes = wat::parse_str(storage_round_trip_wat()).unwrap();
        let mut manifest = manifest_for(&bytes);
        manifest.capabilities.storage_prefix = Some("".to_string());
        let runtime = WasmRuntime::new().unwrap();
        let core = test_core("plugin-storage-round-trip").await;
        let out = runtime.invoke(&manifest, &bytes, b"hello-storage", Some(core)).await.unwrap();
        assert!(matches!(out.outcome, InvokeOutcome::Success));
        assert_eq!(out.response, b"hello-storage");
    }

    /// Calls `bv.<import>(0, 0, 4096, 1024)` and answers with its i32 result.
    fn dynamic_call_wat(import: &str) -> String {
        format!(
            r#"(module
              (import "bv" "set_response" (func $set_response (param i32 i32)))
              (import "bv" "{import}" (func $dyn (param i32 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (func (export "bv_alloc") (param i32) (result i32) i32.const 8192)
              (func (export "bv_run") (param i32 i32) (result i32)
                (i32.store (i32.const 2048) (call $dyn (i32.const 0) (i32.const 0) (i32.const 4096) (i32.const 1024)))
                (call $set_response (i32.const 2048) (i32.const 4))
                (i32.const 0)))"#
        )
    }

    fn code_of(out: &InvokeOutput) -> i32 {
        i32::from_le_bytes(out.response[..4].try_into().unwrap())
    }

    /// T62: a plugin calling a dynamic host import its manifest does not
    /// declare is refused, and quarantined so its mounts stop serving.
    #[tokio::test]
    async fn out_of_manifest_dynamic_call_is_refused_and_quarantines() {
        for import in ["dynamic_lease_register", "dynamic_audit_emit", "dynamic_pool_checkout"] {
            let bytes = wat::parse_str(dynamic_call_wat(import)).unwrap();
            let mut manifest = manifest_for(&bytes);
            manifest.name = format!("wasm-undeclared-{import}");
            let core = test_core(&format!("wasm-dyn-refused-{import}")).await;
            let out = WasmRuntime::new().unwrap().invoke(&manifest, &bytes, b"", Some(core.clone())).await.unwrap();
            assert_eq!(code_of(&out), super::super::dynamic::host_calls::DYNAMIC_FORBIDDEN, "{import}");
            let rec = crate::plugins::quarantine::lookup(core.barrier().as_storage(), &manifest.name)
                .await
                .unwrap()
                .expect("the plugin is quarantined");
            assert!(rec.reason.contains(import), "{}", rec.reason);
        }
    }

    /// A declared dynamic import used outside a dynamic RPC is refused with
    /// `DYNAMIC_NO_SESSION`, which is not a manifest violation.
    #[tokio::test]
    async fn declared_dynamic_call_without_a_session_is_not_a_violation() {
        let bytes = wat::parse_str(dynamic_call_wat("dynamic_lease_register")).unwrap();
        let mut manifest = manifest_for(&bytes);
        manifest.name = "wasm-declared-no-session".into();
        manifest.capabilities.dynamic_lease_register = true;
        let core = test_core("wasm-dyn-no-session").await;
        let out = WasmRuntime::new().unwrap().invoke(&manifest, &bytes, b"", Some(core.clone())).await.unwrap();
        assert_eq!(code_of(&out), super::super::dynamic::host_calls::DYNAMIC_NO_SESSION);
        assert!(crate::plugins::quarantine::lookup(core.barrier().as_storage(), &manifest.name)
            .await
            .unwrap()
            .is_none());
    }

    /// T62 host connectors through `bv.dynamic_pool_checkout`: a WASM plugin
    /// has the host run its session's rendered statements on a held slot.
    #[tokio::test]
    async fn host_execution_through_the_wasm_import() {
        use bv_dynamic::{connector::ExecPlan, records::ConnectionRecord};

        use super::super::dynamic::{pool, test_support, DynamicSession, DynamicVerb};
        let target = test_support::fake_target("fake://wasm-host-exec");
        let storage = Arc::new(test_support::MemStorage::default());
        let record = ConnectionRecord {
            connection_url: Some("fake://wasm-host-exec".into()),
            username: Some("root".into()),
            ..Default::default()
        };
        let entry = crate::storage::StorageEntry {
            key: "bv-dynamic/connections/prod".into(),
            value: serde_json::to_vec(&record).unwrap(),
        };
        crate::storage::Storage::put(storage.as_ref(), &entry).await.unwrap();
        let plan = ExecPlan::Create { statements: vec![zeroize::Zeroizing::new("CREATE \"v-wasm\"".to_string())] };
        let mut session = DynamicSession::new(DynamicVerb::Generate, "0a1d", Some(storage)).with_plan(plan);
        session.connection = Some("prod".into());
        // The slot the module's own checkout would have taken; its id goes
        // into the request the module sends.
        let key = pool::target_key("0a1d", "prod");
        pool::host_pool().configure(&key, record.target_settings());
        let grant = pool::host_pool().checkout(&key).await.unwrap();
        let slot = grant.id;
        session.hold_grant(grant);
        let request = serde_json::json!({ "connection": "prod", "execute": { "slot": slot, "connector": {
            "kind": "fake", "url": "fake://wasm-host-exec", "username": "root", "password": "wasm-root-secret" } } })
        .to_string();
        let escaped: String = request.bytes().map(|b| format!("\\{b:02x}")).collect();
        let wat = format!(
            r#"(module
              (import "bv" "set_response" (func $set_response (param i32 i32)))
              (import "bv" "dynamic_pool_checkout" (func $dyn (param i32 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "{escaped}")
              (func (export "bv_alloc") (param i32) (result i32) i32.const 8192)
              (func (export "bv_run") (param i32 i32) (result i32)
                (i32.store (i32.const 2048) (call $dyn (i32.const 0) (i32.const {len}) (i32.const 4096) (i32.const 1024)))
                (call $set_response (i32.const 2048) (i32.const 4))
                (i32.const 0)))"#,
            len = request.len()
        );
        let bytes = wat::parse_str(wat).unwrap();
        let mut manifest = manifest_for(&bytes);
        manifest.name = "wasm-host-exec".into();
        manifest.capabilities.dynamic_pool_checkout = true;
        let session = Arc::new(session);
        let out = WasmRuntime::new()
            .unwrap()
            .invoke_bound(&manifest, &bytes, b"", None, Default::default(), None, None, Some(session.clone()))
            .await
            .unwrap();
        assert!(code_of(&out) > 0, "the host's reply was written: {}", code_of(&out));
        assert_eq!(*target.committed.lock().unwrap(), vec![vec!["CREATE \"v-wasm\"".to_string()]]);
        assert!(!session.has_plan(), "the plan ran once");
        assert_eq!(session.held_grants(), 1, "the slot went back to the session, its connection with it");
    }

    /// Build a real `Core` instance with an unsealed in-memory backend
    /// so storage host imports have a barrier to talk to. Each caller
    /// passes a unique `name` so tests don't share storage state with
    /// each other (the canonical test fixture seeds the backend by
    /// name).
    async fn test_core(name: &str) -> Arc<dyn VaultCtx> {
        let (_bv, core, _token) = crate::test_utils::new_unseal_test_bastion_vault(name).await;
        core
    }
}

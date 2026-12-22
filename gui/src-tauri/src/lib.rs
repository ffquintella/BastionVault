mod backend;
mod commands;
mod embedded;
mod error;
mod file_log;
mod local_keystore;
mod mcp_host;
mod plugin_apps;
mod plugin_hooks;
mod preferences;
mod secure_store;
mod session;
mod state;
#[cfg(test)]
mod window_acl_tests;
mod yubikey_bridge;

use state::AppState;

/// Disable WebView2 form-autofill features so typed secret values are not
/// persisted to Chromium's Web Data SQLite cache. Defense-in-depth paired
/// with the frontend `SecretInput` component and the Chromium-flag env var
/// set in `run()`. Called from the Tauri `setup` hook once the WebView2
/// controller is available.
#[cfg(target_os = "windows")]
fn harden_webview_autofill(window: &tauri::WebviewWindow) -> Result<(), Box<dyn std::error::Error>> {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Settings6;
    use windows::core::Interface;

    window.with_webview(|webview| unsafe {
        let controller = webview.controller();
        let core = match controller.CoreWebView2() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("harden_webview_autofill: CoreWebView2 unavailable: {e}");
                return;
            }
        };
        let settings = match core.Settings() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("harden_webview_autofill: Settings unavailable: {e}");
                return;
            }
        };
        match settings.cast::<ICoreWebView2Settings6>() {
            Ok(settings6) => {
                if let Err(e) = settings6.SetIsGeneralAutofillEnabled(false) {
                    eprintln!("harden_webview_autofill: SetIsGeneralAutofillEnabled failed: {e}");
                }
                if let Err(e) = settings6.SetIsPasswordAutosaveEnabled(false) {
                    eprintln!("harden_webview_autofill: SetIsPasswordAutosaveEnabled failed: {e}");
                }
            }
            Err(e) => {
                eprintln!(
                    "harden_webview_autofill: ICoreWebView2Settings6 not supported on this \
                     runtime (WebView2 SDK too old): {e}"
                );
            }
        }
    })?;
    Ok(())
}

/// `bastion-vault-gui --mcp-stdio`: `Some(exit status)` when this process
/// was launched by an AI assistant as its MCP server (it relays to the
/// running app and must not start a window), `None` to start the app. Call
/// before anything else in `main`. See `mcp_host::relay`.
pub fn mcp_stdio_relay(args: Vec<std::ffi::OsString>) -> Option<i32> {
    mcp_host::relay::main(args)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Initialize a logger so `log::info!` / `log::warn!` calls in the
    // GUI crate (and dependencies like russh) actually surface. Without
    // this, every log line is silently dropped because the `log` facade
    // has no registered backend. Default filter keeps things quiet;
    // override via `RUST_LOG` (e.g. `RUST_LOG=bastion_vault_gui=debug,russh=debug`).
    //
    // `ironrdp_cliprdr` is capped at `error`, after the environment is read
    // so `RUST_LOG` cannot lift it: while it sanitises a remote file list it
    // logs the *original* remote file names at `warn` (and file metadata at
    // `debug`), and clipboard file names must never reach a log (T35,
    // features/rdp-clipboard-redirection.md §9). Our own clipboard logging
    // lives under `bastion_vault_gui::session::rdp_clipboard` and carries
    // counts, reasons and outcomes only.
    //
    // Output goes to stderr and the log file (`file_log`). Without
    // `RUST_LOG` the filter is wide open and the saved level is applied as
    // the global maximum, so Settings can change it at runtime; with
    // `RUST_LOG` set the environment decides and the setting is inert.
    let env_override = file_log::env_override();
    let (log_target, log_file) = file_log::target();
    let mut log_builder = env_logger::Builder::new();
    if env_override {
        log_builder.parse_env("RUST_LOG");
    } else {
        log_builder.filter_level(log::LevelFilter::Trace);
    }
    let _ = log_builder.filter_module("ironrdp_cliprdr", log::LevelFilter::Error).target(log_target).try_init();
    if !env_override {
        log::set_max_level(preferences::load().unwrap_or_default().log.filter());
    }
    match &log_file {
        Some(path) => log::info!("logging to {}", path.display()),
        None => log::info!("logging to stderr only"),
    }

    // Best-effort Chromium-flag disable for autofill-related features. Runs
    // before Tauri initializes WebView2 so the runtime picks it up at launch.
    // The authoritative hardening happens in `harden_webview_autofill` below.
    #[cfg(target_os = "windows")]
    {
        const EXTRA_ARGS: &str = "--disable-features=AutofillServerCommunication,AutofillEnableAccountWalletStorage";
        // Preserve any pre-existing value the user set.
        match std::env::var("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS") {
            Ok(existing) if !existing.is_empty() => {
                std::env::set_var("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", format!("{existing} {EXTRA_ARGS}"));
            }
            _ => {
                std::env::set_var("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", EXTRA_ARGS);
            }
        }
    }

    // Pin the rustls process-level CryptoProvider before any TLS-using
    // code runs. Both `aws_lc_rs` and `ring` end up enabled on rustls
    // through transitive feature unification (hyper-rustls, quinn,
    // ureq, reqwest, …), so rustls 0.23 refuses to auto-pick and panics
    // on first use otherwise. Match the rest of the host crate
    // (`src/cli/command/server.rs`, `src/storage/hiqlite/mod.rs`) by
    // pinning aws-lc-rs. `install_default` is idempotent — `let _ =`
    // because re-install on a hot-reload is fine.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        // `dialog` exposes OS-native file / directory pickers; the
        // Add Local Vault modal uses the directory picker so the
        // operator can browse to the storage location instead of
        // typing the full path.
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::new())
        .menu(|app_handle| {
            // Application menu. We start from Tauri's default menu
            // rather than building one from scratch: that default
            // carries the macOS App / File / Edit / View / Window /
            // Help submenus, and dropping them cost us the Window
            // submenu — which is the only place macOS lists an
            // app's open windows. Without it the RDP / SSH session
            // windows could not be enumerated or raised from the
            // menu bar. The "Server" submenu hosts the "Server
            // Info" entry that posts an `open-server-info` event
            // the frontend listens for to open the corresponding
            // modal. Built once at startup and attached to every
            // window the harness opens.
            use tauri::menu::{Menu, MenuItemBuilder, SubmenuBuilder, WINDOW_SUBMENU_ID};
            let menu = Menu::default(app_handle)?;
            let server_info = MenuItemBuilder::with_id("server_info", "Server Info...").build(app_handle)?;
            let server_menu = SubmenuBuilder::new(app_handle, "Server").item(&server_info).build()?;
            // Slot "Server" just before "Window" so the two OS-owned
            // trailing submenus keep their conventional position;
            // fall back to appending if the default menu ever stops
            // carrying a Window submenu.
            let window_pos = menu.items()?.iter().position(|item| item.id().as_ref() == WINDOW_SUBMENU_ID);
            match window_pos {
                Some(pos) => menu.insert(&server_menu, pos)?,
                None => menu.append(&server_menu)?,
            }
            // Registering the submenu as NSApp's windows menu is what
            // makes AppKit append every open titled window to it, so
            // each session window becomes listable and selectable.
            // Tauri's default menu builds the submenu but does not
            // register it.
            #[cfg(target_os = "macos")]
            if let Some(tauri::menu::MenuItemKind::Submenu(window_menu)) = menu.get(WINDOW_SUBMENU_ID) {
                window_menu.set_as_windows_menu_for_nsapp()?;
            }
            Ok(menu)
        })
        .on_menu_event(|app_handle, event| {
            if event.id().as_ref() == "server_info" {
                use tauri::{Emitter, Manager};
                // Target the focused webview window when there is
                // one; fall back to the main window so the modal
                // also reachable from a stripped-down session
                // window (RDP / SSH) — those still belong to the
                // same app instance.
                let target = app_handle
                    .webview_windows()
                    .values()
                    .find(|w| w.is_focused().unwrap_or(false))
                    .cloned()
                    .or_else(|| app_handle.get_webview_window("main"));
                if let Some(win) = target {
                    let _ = win.emit("open-server-info", ());
                }
            }
        })
        .setup(|app| {
            // Stamp the GUI process start time. The embedded-mode
            // ServerInfo dialog reads from this same OnceLock; the
            // HTTP server's own `record_start_now()` is a no-op for
            // the GUI path because there's no HTTP listener.
            bastion_vault::server_info::record_start_now();

            // Point the process-plugin runtime at an app-scoped,
            // user-writable staging directory. Without this the
            // `bastion_vault` crate falls back to a server deployment
            // path (`/var/lib/bvault/plugin-run`) that a desktop app
            // cannot create, so registering a `process`-runtime plugin
            // fails with EACCES. `set_plugin_runtime_dir` records the
            // first non-empty value and the `BV_PLUGIN_RUNTIME_DIR`
            // env var still takes precedence, so an operator override
            // is preserved. Best-effort: a failure here just leaves
            // the crate default in place.
            // T38 Phase 2: stop sessions whose rendering window is gone
            // or has lost its renderer (see `session::attachments`).
            commands::session_workspace::spawn_watchdog(app.handle().clone());

            match embedded::plugin_runtime_dir() {
                Ok(dir) => bastion_vault::plugins::set_plugin_runtime_dir(dir),
                Err(e) => eprintln!("embedded: could not resolve plugin runtime dir: {e}"),
            }
            #[cfg(target_os = "windows")]
            {
                use tauri::Manager;
                if let Some(window) = app.get_webview_window("main") {
                    if let Err(e) = harden_webview_autofill(&window) {
                        eprintln!("WebView2 autofill hardening failed: {e}");
                    }
                }
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = app;
            }
            Ok(())
        })
        // App-command ACL (T110): build.rs reads this list (one plain
        // `path::command,` per entry, `//` comments only) and registers it
        // as the app's ACL manifest. A command added here is granted to the
        // main and plugin windows (`app-all-commands`) and to no session
        // window until a set in permissions/window-sets.json names it.
        .invoke_handler(tauri::generate_handler![
            // Cloud storage targets (OAuth consent orchestration)
            commands::cloud_target::cloud_target_start_connect,
            commands::cloud_target::cloud_target_complete_connect,
            commands::cloud_target::cloud_target_cancel_connect,
            // Cloud Vault (embedded vault backed by a cloud target)
            commands::cloud_target::set_cloud_vault_config,
            commands::cloud_target::clear_cloud_vault_config,
            commands::cloud_target::get_cloud_vault_config,
            commands::cloud_target::suggest_credentials_ref_path,
            commands::cloud_target::save_s3_credentials,
            commands::cloud_target::get_oauth_redirect_uri,
            commands::cloud_target::save_pasted_token,
            // OIDC login flow (embedded or remote vault)
            commands::oidc::oidc_login_start,
            commands::oidc::oidc_login_complete,
            // T590: finish an SSO login the vault held for its second factor.
            commands::sso_mfa::sso_mfa_totp,
            commands::sso_mfa::sso_mfa_fido2,
            commands::sso_mfa::sso_mfa_enroll,
            commands::sso_mfa::sso_user_register_key,
            commands::sso_mfa::sso_mfa_rp_read,
            commands::sso_mfa::sso_mfa_rp_write,
            commands::oidc::oidc_login_cancel,
            commands::oidc::oidc_test_complete,
            // Saved vault profiles (multi-vault chooser)
            commands::vaults::list_vault_profiles,
            commands::vaults::add_vault_profile,
            commands::vaults::update_vault_profile,
            commands::vaults::remove_vault_profile,
            commands::vaults::set_last_used_vault,
            commands::vaults::clear_last_used_vault,
            commands::vaults::get_vault_profile,
            commands::vaults::get_default_local_data_dir,
            // Connection
            commands::connection::get_mode,
            commands::connection::set_mode,
            commands::connection::is_vault_initialized,
            commands::connection::get_remote_profile,
            commands::connection::connect_remote,
            commands::connection::disconnect_remote,
            commands::connection::get_remote_status,
            commands::connection::get_selected_node,
            commands::connection::cluster_discover,
            commands::connection::test_system_proxy,
            commands::connection::remote_login_token,
            commands::connection::remote_login_userpass,
            commands::connection::load_preferences,
            commands::connection::save_preferences,
            commands::connection::get_password_policy,
            commands::connection::set_password_policy,
            // System
            commands::system::init_vault,
            commands::system::open_vault,
            commands::system::seal_vault,
            commands::system::unseal_vault,
            commands::system::remote_unseal_profile,
            commands::system::reset_vault,
            commands::system::reset_local_keystore,
            commands::system::recover_unseal_key,
            commands::system::disconnect_vault,
            commands::system::get_vault_status,
            commands::system::get_server_info,
            commands::system::list_mounts,
            commands::system::list_auth_methods,
            commands::system::hsm_status,
            commands::system::list_audit_events,
            commands::system::dashboard_summary,
            commands::system::list_sso_providers,
            commands::system::get_sso_settings,
            commands::system::set_sso_settings,
            commands::sso_admin::sso_admin_list,
            commands::sso_admin::sso_admin_get,
            commands::sso_admin::sso_admin_create,
            commands::sso_admin::sso_admin_update,
            commands::sso_admin::sso_admin_delete,
            commands::sso_admin::sso_admin_callback_hints,
            commands::yubikey::yubikey_list_devices,
            commands::yubikey::yubikey_list_registered,
            commands::yubikey::yubikey_provision_slot_9a,
            commands::yubikey::yubikey_register,
            commands::yubikey::yubikey_remove,
            commands::yubikey::yubikey_enable_keychain_slot,
            commands::yubikey::yubikey_keychain_slot_present,
            commands::yubikey::yubikey_set_pin,
            commands::yubikey::yubikey_clear_pin,
            // Auth
            commands::auth::login_token,
            commands::auth::login_userpass,
            commands::auth::get_current_token,
            commands::auth::token_status,
            commands::auth::session_principal,
            commands::auth::logout,
            // Full-vault password-encrypted backup / restore
            commands::backup::backup_export,
            commands::backup::backup_restore,
            // Exchange (import / export module)
            commands::exchange::exchange_export,
            commands::exchange::exchange_preview,
            commands::exchange::exchange_apply,
            // Scheduled exports
            commands::scheduled_exports::scheduled_exports_list,
            commands::scheduled_exports::scheduled_exports_create,
            commands::scheduled_exports::scheduled_exports_update,
            commands::scheduled_exports::scheduled_exports_delete,
            commands::scheduled_exports::scheduled_exports_runs,
            commands::scheduled_exports::scheduled_exports_run_now,
            commands::scheduled_exports::scheduled_exports_backups_list,
            commands::scheduled_exports::scheduled_exports_restore,
            // Leases and dynamic secrets (T62)
            commands::leases::leases_list_revoke_failed,
            commands::leases::leases_force_clear_revoke_failed,
            commands::leases::leases_renew,
            commands::leases::leases_revoke,
            commands::dynamic_secrets::dynamic_list_roles,
            commands::dynamic_secrets::dynamic_generate_creds,
            // Plugins
            commands::plugins::plugins_list,
            commands::plugins::plugins_list_by_kind,
            commands::plugins::plugins_get,
            commands::plugins::plugins_register,
            commands::plugins::plugins_delete,
            commands::plugins::plugins_invoke,
            commands::plugins::plugins_get_accept_unsigned,
            commands::plugins::plugins_set_accept_unsigned,
            commands::plugins::plugins_get_publishers,
            commands::plugins::plugins_set_publishers,
            commands::plugins::plugins_get_config,
            commands::plugins::plugins_set_config,
            commands::plugins::plugins_get_grants,
            commands::plugins::plugins_set_grants,
            commands::plugins::plugins_delete_grants,
            commands::plugins::plugins_get_provider_grant,
            commands::plugins::plugins_set_provider_grant,
            commands::plugins::plugins_delete_provider_grant,
            commands::plugins::plugins_get_sql_grant,
            commands::plugins::plugins_set_sql_grant,
            commands::plugins::plugins_delete_sql_grant,
            commands::plugins::policy_schema_status,
            commands::plugins::plugins_entity_data_usage,
            commands::plugins::plugins_purge_entity_data,
            commands::plugins::plugins_versions,
            commands::plugins::plugins_activate_version,
            commands::plugins::plugins_delete_version,
            commands::plugins::plugins_reload,
            commands::plugins::plugins_metrics,
            commands::plugins::read_local_file_b64,
            // Plugin Extensibility v1 — surface manifest fetch + cache + dispatch
            commands::plugin_surface::plugin_surfaces_refresh,
            commands::plugin_surface::plugin_surface_asset,
            commands::plugin_surface::plugin_surface_dispatch,
            commands::plugin_surface::plugin_surface_hook,
            commands::plugin_surface::plugin_surface_watch_tick,
            // Plugin App Extensions v2 — dynamic-menu click callback + status
            plugin_apps::plugin_app_menu_click,
            plugin_apps::plugin_app_status,
            plugin_apps::plugin_app_net_calls,
            // Secrets
            commands::secrets::list_secrets,
            commands::secrets::read_secret,
            commands::secrets::write_secret,
            commands::secrets::write_secret_env,
            commands::secrets::delete_secret,
            commands::secrets::list_secret_versions,
            commands::secrets::read_secret_tags,
            commands::secrets::write_secret_tags,
            commands::secrets::read_secret_version,
            commands::secrets::soft_delete_secret_versions,
            commands::secrets::undelete_secret_versions,
            commands::secrets::destroy_secret_versions,
            commands::secrets::write_secret_cas,
            commands::secrets::read_kv_v2_engine_config,
            commands::secrets::write_kv_v2_engine_config,
            commands::secrets::mount_engine,
            commands::secrets::unmount_engine,
            commands::secrets::enable_auth_method,
            commands::secrets::disable_auth_method,
            // Users
            commands::users::list_users,
            commands::users::list_users_info,
            commands::users::get_user,
            commands::users::create_user,
            commands::users::update_user,
            commands::users::delete_user,
            commands::users::unlock_user,
            commands::users::get_lockout_config,
            commands::users::set_lockout_config,
            commands::users::get_mfa_config,
            commands::users::set_mfa_config,
            commands::users::get_default_account,
            commands::users::get_default_account_self,
            commands::users::set_default_account,
            commands::users::list_sso_users,
            commands::users::update_sso_user,
            commands::users::delete_sso_user,
            commands::profile::get_my_profile,
            commands::profile::change_my_password,
            commands::profile::update_my_contact,
            commands::profile::set_my_default_account,
            // Policies
            commands::policies::list_policies,
            commands::policies::list_policies_in,
            commands::policies::read_policy,
            commands::policies::write_policy,
            commands::policies::delete_policy,
            commands::policies::list_policy_history,
            commands::policies::policy_test,
            commands::policies::read_policy_tests,
            commands::policies::write_policy_tests,
            // Namespaces (multi-tenancy)
            commands::namespaces::list_namespaces,
            commands::namespaces::list_namespaces_info,
            commands::system::cache_version,
            commands::namespaces::namespaces_self,
            commands::namespaces::read_namespace,
            commands::namespaces::write_namespace,
            commands::namespaces::delete_namespace,
            commands::namespaces::set_active_namespace,
            commands::namespaces::get_active_namespace,
            commands::namespaces::get_ns_assignment,
            commands::namespaces::set_ns_assignment,
            commands::namespaces::delete_ns_assignment,
            commands::notifications::notifications_inbox,
            commands::notifications::notifications_unread_count,
            commands::notifications::notifications_mark_read,
            commands::notifications::notifications_mark_all_read,
            commands::notifications::notifications_dismiss,
            commands::notifications::notifications_send,
            commands::notifications::notifications_channels,
            commands::notifications::notifications_channel_test,
            commands::notifications::notifications_sent,
            commands::notifications::notifications_config_get,
            commands::notifications::notifications_config_put,
            commands::dos::get_dos_config,
            commands::dos::set_dos_config,
            commands::dos::get_dos_stats,
            commands::dos::ban_ip,
            commands::dos::unban_ip,
            // Resources
            commands::resources::resource_types_read,
            commands::resources::resource_types_read_effective,
            commands::resources::resource_types_write,
            commands::resources::list_resources,
            commands::resources::search_resources,
            commands::resources::read_resource,
            commands::resources::resource_sql_privileges,
            commands::resources::write_resource,
            commands::resources::delete_resource,
            commands::resources::rename_resource,
            commands::resources::transfer_object,
            commands::resources::list_resource_secrets,
            commands::resources::read_resource_secret,
            commands::resources::write_resource_secret,
            commands::resources::delete_resource_secret,
            commands::resources::list_resource_history,
            commands::resources::list_resource_secret_versions,
            commands::resources::read_resource_secret_version,
            // File Resources
            commands::files::list_files,
            commands::files::read_file_meta,
            commands::files::read_file_content,
            commands::files::create_file,
            commands::files::update_file_content,
            commands::files::delete_file,
            commands::files::move_file,
            commands::files::list_file_folders,
            commands::files::create_file_folder,
            commands::files::rename_file_folder,
            commands::files::delete_file_folder,
            commands::files::list_file_history,
            commands::files::list_file_sync_targets,
            commands::files::write_file_sync_target,
            commands::files::delete_file_sync_target,
            commands::files::push_file_sync_target,
            commands::files::list_file_versions,
            commands::files::read_file_version_content,
            commands::files::restore_file_version,
            commands::files::export_file_to_path,
            // AppRole
            commands::approle::get_approle_mount,
            commands::approle::list_approles,
            commands::approle::read_approle,
            commands::approle::write_approle,
            commands::approle::delete_approle,
            commands::approle::read_role_id,
            commands::approle::generate_secret_id,
            commands::approle::list_secret_id_accessors,
            commands::approle::lookup_secret_id_accessor,
            commands::approle::destroy_secret_id_accessor,
            commands::approle::list_role_machines,
            commands::approle::add_role_machine,
            commands::approle::delete_role_machine,
            // FerroGate machine auth
            commands::ferrogate::ferrogate_requirement,
            commands::ferrogate::ferrogate_read_config,
            commands::ferrogate::ferrogate_write_config,
            commands::ferrogate::ferrogate_list_machines,
            commands::ferrogate::ferrogate_register,
            commands::ferrogate::ferrogate_approve,
            commands::ferrogate::ferrogate_reject,
            commands::ferrogate::ferrogate_revoke,
            commands::ferrogate::ferrogate_delete_machine,
            // FerroGate MIA client (self-bootstrap / machine login)
            commands::ferrogate::ferrogate_default_socket,
            commands::ferrogate::ferrogate_list_environments,
            commands::ferrogate::ferrogate_autoconfig,
            commands::ferrogate::ferrogate_machine_login,
            commands::ferrogate::ferrogate_machine_status,
            commands::ferrogate::ferrogate_whoami,
            commands::ferrogate::ferrogate_register_self,
            // Identity provider (T52 Phase 7): v2-only, root-namespace admin + self-service.
            commands::idp::idp_enable_mount,
            commands::idp::idp_read_settings,
            commands::idp::idp_write_settings,
            commands::idp::idp_list,
            commands::idp::idp_read,
            commands::idp::idp_write,
            commands::idp::idp_delete,
            commands::idp::idp_set_identity_state,
            commands::idp::idp_list_entitlements,
            commands::idp::idp_write_entitlement,
            commands::idp::idp_revoke_entitlement,
            commands::idp::idp_read_keys,
            commands::idp::idp_rotate_keys,
            commands::idp::idp_ssh_krl,
            commands::idp::idp_deny_feed,
            commands::idp::idp_deny_feed_key,
            commands::idp::idp_saml_metadata,
            commands::idp::idp_ssh_sign,
            commands::idp::idp_radius_passcode,
            commands::idp::idp_ldap_passcode,
            // Third Party Sharing (T614): v2-only, root namespace; the
            // create answer's token passes through once, never stored.
            commands::third_party::third_party_enable_mount,
            commands::third_party::third_party_list_viewers,
            commands::third_party::third_party_read_viewer,
            commands::third_party::third_party_register_viewer,
            commands::third_party::third_party_rotate_viewer,
            commands::third_party::third_party_disable_viewer,
            commands::third_party::third_party_set_viewer_offline,
            commands::third_party::third_party_signing_key,
            commands::third_party::third_party_list_grants,
            commands::third_party::third_party_create_grant,
            commands::third_party::third_party_read_grant,
            commands::third_party::third_party_revoke_grant,
            // MCP Access: vault-side app registry + local pairing store.
            commands::mcp::mcp_list_apps,
            commands::mcp::mcp_write_app,
            commands::mcp::mcp_delete_app,
            commands::mcp::mcp_grant_waiver,
            commands::mcp::mcp_revoke_waiver,
            commands::mcp::mcp_list_tokens,
            commands::mcp::mcp_revoke_token,
            commands::mcp::mcp_read_config,
            commands::mcp::mcp_write_config,
            commands::mcp::mcp_catalogue,
            commands::mcp::mcp_pairings_path,
            commands::mcp::mcp_list_pairings,
            commands::mcp::mcp_revoke_pairing,
            // T548: which vault this window is signed in to, and binding a
            // pre-binding pairing to it (the main window's alone).
            commands::mcp::mcp_vault_identity,
            commands::mcp::mcp_rebind_pairing,
            // The desktop-hosted local MCP server (T131): lifecycle, client
            // setup, and the operator's answers to its prompts.
            commands::mcp::mcp_server_status,
            commands::mcp::mcp_server_set_enabled,
            commands::mcp::mcp_server_autostart,
            commands::mcp::mcp_client_setup,
            commands::mcp::mcp_prompt_pending,
            commands::mcp::mcp_prompt_answer,
            // PKI Secret Engine
            commands::pki::pki_list_mounts,
            commands::pki::pki_enable_mount,
            commands::pki::pki_disable_mount,
            commands::pki::pki_list_issuers,
            commands::pki::pki_read_issuer,
            commands::pki::pki_rename_issuer,
            commands::pki::pki_set_issuer_usages,
            commands::pki::pki_renew_issuer,
            commands::pki::pki_delete_issuer,
            commands::pki::pki_read_default_issuer,
            commands::pki::pki_set_default_issuer,
            commands::pki::pki_generate_root,
            commands::pki::pki_generate_intermediate,
            commands::pki::pki_set_signed_intermediate,
            commands::pki::pki_sign_intermediate,
            commands::pki::pki_csr_generate,
            commands::pki::pki_csr_list,
            commands::pki::pki_csr_read,
            commands::pki::pki_csr_delete,
            commands::pki::pki_csr_set_signed,
            commands::pki::pki_export_cert,
            commands::pki::pki_export_issuer,
            commands::pki::pki_export_cert_to_path,
            commands::pki::pki_export_issuer_to_path,
            commands::pki::pki_import_ca_bundle,
            commands::pki::pki_import_ca_pkcs12,
            commands::pki::pki_parse_chain,
            commands::pki::pki_list_roles,
            commands::pki::pki_read_role,
            commands::pki::pki_write_role,
            commands::pki::pki_delete_role,
            commands::pki::pki_issue_cert,
            commands::pki::pki_sign_csr,
            commands::pki::pki_sign_request_import,
            commands::pki::pki_sign_request_list,
            commands::pki::pki_sign_request_read,
            commands::pki::pki_sign_request_delete,
            commands::pki::pki_sign_request_preflight,
            commands::pki::pki_sign_request_approve,
            commands::pki::pki_sign_request_reject,
            commands::pki::pki_sign_verbatim,
            commands::pki::pki_list_certs,
            commands::pki::pki_list_certs_info,
            commands::pki::pki_csr_list_info,
            commands::pki::pki_sign_request_list_info,
            commands::pki::pki_read_cert,
            commands::pki::pki_associate_key,
            commands::pki::pki_clear_cert_key,
            commands::pki::pki_import_cert,
            commands::pki::pki_import_certs_file,
            commands::pki::pki_revoke_cert,
            commands::pki::pki_delete_cert,
            commands::pki::pki_read_ca,
            commands::pki::pki_read_crl,
            commands::pki::pki_read_issuer_crl,
            commands::pki::pki_rotate_crl,
            commands::pki::pki_run_tidy,
            commands::pki::pki_read_tidy_status,
            commands::pki::pki_read_auto_tidy,
            commands::pki::pki_write_auto_tidy,
            commands::pki::pki_read_config_urls,
            commands::pki::pki_write_config_urls,
            commands::pki::pki_read_config_crl,
            commands::pki::pki_write_config_crl,
            // PKI managed key store (Phase L1)
            commands::pki::pki_list_keys,
            commands::pki::pki_read_key,
            commands::pki::pki_generate_key,
            commands::pki::pki_import_key,
            commands::pki::pki_delete_key,
            // PKI issuer chain (Phase L3)
            commands::pki::pki_read_issuer_chain,
            // Cert-lifecycle module (Phases L5–L7)
            commands::cert_lifecycle::cert_lifecycle_list_mounts,
            commands::cert_lifecycle::cert_lifecycle_enable_mount,
            commands::cert_lifecycle::cert_lifecycle_list_targets,
            commands::cert_lifecycle::cert_lifecycle_list_targets_info,
            commands::cert_lifecycle::cert_lifecycle_read_target,
            commands::cert_lifecycle::cert_lifecycle_write_target,
            commands::cert_lifecycle::cert_lifecycle_delete_target,
            commands::cert_lifecycle::cert_lifecycle_read_state,
            commands::cert_lifecycle::cert_lifecycle_renew,
            commands::cert_lifecycle::cert_lifecycle_read_scheduler_config,
            commands::cert_lifecycle::cert_lifecycle_write_scheduler_config,
            commands::cert_lifecycle::cert_lifecycle_list_deliverers,
            // SSH Secret Engine (Phase 4 GUI)
            commands::ssh::ssh_list_mounts,
            commands::ssh::ssh_enable_mount,
            commands::ssh::ssh_read_ca,
            commands::ssh::ssh_generate_ca,
            commands::ssh::ssh_delete_ca,
            commands::ssh::ssh_list_roles,
            commands::ssh::ssh_list_roles_info,
            commands::ssh::ssh_read_role,
            commands::ssh::ssh_write_role,
            commands::ssh::ssh_delete_role,
            commands::ssh::ssh_sign,
            commands::ssh::ssh_creds,
            commands::ssh::ssh_lookup,
            // TOTP Secret Engine (Phase 4 GUI)
            commands::totp::totp_list_mounts,
            commands::totp::totp_enable_mount,
            commands::totp::totp_list_keys,
            commands::totp::totp_read_key,
            commands::totp::totp_create_key,
            commands::totp::totp_delete_key,
            commands::totp::totp_get_code,
            commands::totp::totp_validate_code,
            // OpenLDAP / AD password-rotation engine (Phase 4 GUI)
            commands::ldap::ldap_list_mounts,
            commands::ldap::ldap_enable_mount,
            commands::ldap::ldap_read_config,
            commands::ldap::ldap_write_config,
            commands::ldap::ldap_delete_config,
            commands::ldap::ldap_rotate_root,
            commands::ldap::ldap_check_connection,
            commands::connect::session_open_ssh,
            commands::connect::session_open_rdp,
            commands::connect_web::session_open_web,
            commands::connect_sftp::session_open_sftp,
            // SMB opens the same dual-pane window; its window calls the
            // `sftp_*` commands below (features/smb-connect.md).
            commands::connect_smb::session_open_smb,
            commands::connect_sftp::sftp_home,
            commands::connect_sftp::sftp_list,
            commands::connect_sftp::sftp_mkdir,
            commands::connect_sftp::sftp_rename,
            commands::connect_sftp::sftp_remove,
            commands::connect_sftp::sftp_transfer,
            commands::connect_sftp::sftp_cancel_transfer,
            commands::connect_sftp::sftp_local_home,
            commands::connect_sftp::sftp_local_list,
            commands::connect_sftp::sftp_local_mkdir,
            // SQL workspace (features/sql-browser.md §10, T125 Phase 4).
            commands::sql_workspace::sql_session_open,
            commands::sql_workspace::sql_session_status,
            commands::sql_workspace::sql_session_reconnect,
            commands::sql_workspace::sql_privileges,
            commands::sql_workspace::sql_execute,
            commands::sql_workspace::sql_run,
            commands::sql_workspace::sql_cancel,
            commands::sql_workspace::sql_objects,
            commands::sql_workspace::sql_rows,
            commands::sql_workspace::sql_history,
            commands::sql_workspace::sql_session_close,
            commands::sql_workspace::sql_script,
            commands::sql_workspace::sql_export_to_file,
            commands::sql_workspace::sql_export_cancel,
            commands::sql_workspace::sql_step_up_begin,
            commands::sql_workspace::sql_step_up_verify,
            commands::connect_web::web_recipe_test,
            commands::connect_web::web_proxy_mode_support,
            commands::connect_web_tls_pin::web_tls_fingerprint,
            commands::connect_web_chrome::web_chrome_state,
            commands::connect_web_chrome::web_chrome_disconnect,
            commands::connect_web_chrome::web_chrome_relogin,
            commands::connect::ssh_probe_host_key,
            commands::connect::session_input,
            commands::connect::session_attach_ssh_output,
            commands::connect::session_attach_rdp_frames,
            commands::connect::session_input_rdp_mouse,
            commands::connect::session_input_rdp_wheel,
            commands::connect::session_input_rdp_key,
            commands::connect::session_input_rdp_resize,
            commands::connect::session_resize,
            commands::connect::session_close,
            commands::connect::session_rustion_info,
            // Session Workspace (T38): layout preference, attachment
            // registry and liveness.
            commands::log_settings::get_log_settings,
            commands::log_settings::set_log_level,
            commands::oidc::get_oidc_callback_prefs,
            commands::oidc::set_oidc_callback_prefs,
            commands::session_workspace::get_session_workspace_prefs,
            commands::session_workspace::set_session_workspace_prefs,
            commands::session_workspace::session_list_open,
            commands::session_workspace::session_replay_take,
            commands::session_workspace::session_attach,
            commands::session_workspace::session_detach,
            commands::session_workspace::session_heartbeat,
            // Phase 5: saved layouts; Phase 6: moving a live session.
            commands::session_workspace::session_layout_save,
            commands::session_workspace::session_layout_get,
            commands::session_workspace::session_layout_forget,
            commands::session_workspace::session_workspace_open,
            commands::session_workspace::session_move,
            // T108: a session window's page answers its close request and
            // closes itself, acting on the calling window only.
            commands::session_workspace::session_window_closing,
            commands::session_workspace::session_window_close,
            commands::connect::resource_login_class,
            commands::ldap::ldap_list_static_roles,
            commands::ldap::ldap_read_static_role,
            commands::ldap::ldap_write_static_role,
            commands::ldap::ldap_delete_static_role,
            commands::ldap::ldap_read_static_cred,
            commands::ldap::ldap_rotate_role,
            commands::ldap::ldap_list_libraries,
            commands::ldap::ldap_read_library,
            commands::ldap::ldap_write_library,
            commands::ldap::ldap_delete_library,
            commands::ldap::ldap_check_out,
            commands::ldap::ldap_check_in,
            commands::ldap::ldap_library_status,
            // Identity groups
            commands::groups::list_groups,
            commands::groups::read_group,
            commands::groups::write_group,
            commands::groups::delete_group,
            commands::groups::list_group_history,
            // Asset groups (resources + KV secrets)
            commands::asset_groups::list_asset_groups,
            commands::asset_groups::read_asset_group,
            commands::asset_groups::write_asset_group,
            commands::asset_groups::delete_asset_group,
            commands::asset_groups::list_asset_group_history,
            commands::asset_groups::asset_groups_for_resource,
            commands::asset_groups::asset_groups_for_secret,
            commands::asset_groups::asset_groups_batch,
            // Rustion bastion integration (Phase 1: registry, health,
            // master-cert config slot)
            commands::rustion::rustion_target_list,
            commands::rustion::rustion_target_read,
            commands::rustion::rustion_target_upsert,
            commands::rustion::rustion_target_delete,
            commands::rustion::rustion_target_refresh_listeners,
            commands::rustion::rustion_target_health_all,
            commands::rustion::rustion_sql_relay_status,
            commands::rustion::rustion_target_probe,
            commands::rustion::rustion_master_read,
            commands::rustion::rustion_master_write,
            commands::rustion::rustion_master_issue,
            commands::rustion::rustion_master_pubkey_export,
            commands::rustion::rustion_session_open,
            commands::rustion::rustion_session_renew,
            commands::rustion::rustion_session_kill,
            commands::rustion::session_rustion_renew,
            commands::rustion::session_rustion_kill,
            commands::rustion::rustion_authority_attest,
            commands::rustion::rustion_target_deenrol,
            commands::rustion::rustion_recordings_list,
            commands::rustion::rustion_recording_read,
            commands::rustion::rustion_recording_pull,
            commands::rustion::rustion_recordings_reconcile,
            commands::rustion::rustion_recording_blob,
            commands::rustion::rustion_recording_blob_chunk,
            commands::rustion::rustion_recording_replay_log,
            commands::rustion::rustion_recording_keystrokes,
            commands::rustion::rustion_keystrokes_index,
            commands::rustion::rustion_keystroke_search,
            commands::rustion::rustion_deployment_id_read,
            commands::rustion::rustion_open_replay_window,
            commands::rustion::rustion_open_replay_in_workspace,
            commands::rustion::rustion_policy_global_read,
            commands::rustion::rustion_policy_global_write,
            commands::rustion::rustion_bastion_group_list,
            commands::rustion::rustion_bastion_group_read,
            commands::rustion::rustion_bastion_group_create,
            commands::rustion::rustion_bastion_group_update,
            commands::rustion::rustion_bastion_group_delete,
            commands::rustion::rustion_policy_type_read,
            commands::rustion::rustion_policy_type_write,
            commands::rustion::rustion_policy_type_delete,
            commands::rustion::rustion_policy_asset_group_read,
            commands::rustion::rustion_policy_asset_group_write,
            commands::rustion::rustion_policy_resource_read,
            commands::rustion::rustion_policy_resource_write,
            commands::rustion::rustion_policy_force_rustion,
            commands::rustion::rustion_policy_effective,
            commands::rustion::rustion_dispatcher_preview,
            commands::rustion::rustion_telemetry_list,
            commands::rustion::rustion_telemetry_poll,
            // Per-user scoping: entity, owner, sharing, transfer
            commands::sharing::get_entity_self,
            commands::sharing::list_entity_aliases,
            commands::sharing::get_kv_owner,
            commands::sharing::get_resource_owner,
            commands::sharing::get_file_owner,
            commands::sharing::list_shares_for_grantee,
            commands::sharing::list_shares_for_me,
            commands::sharing::list_shares_for_target,
            commands::sharing::put_share,
            commands::sharing::list_sharing_rules,
            commands::sharing::read_sharing_rule,
            commands::sharing::write_sharing_rule,
            commands::sharing::delete_sharing_rule,
            commands::sharing::get_sharing_lock,
            commands::sharing::set_sharing_lock,
            commands::sharing::clear_sharing_lock,
            commands::sharing::delete_share,
            commands::sharing::transfer_kv_owner,
            commands::sharing::claim_kv_owner,
            commands::sharing::transfer_resource_owner,
            commands::sharing::transfer_file_owner,
            commands::sharing::transfer_asset_group_owner,
            commands::capabilities::capabilities_self,
            // Permission validator (T573)
            commands::permission_report::permission_report_options,
            commands::permission_report::permission_report,
            // FIDO2
            commands::fido2_native::fido2_native_register,
            commands::fido2_native::fido2_native_login,
            commands::fido2_native::fido2_submit_pin,
            // Connect-time MFA re-validation + SSH security keys
            // (features/connect-mfa-and-fido2-ssh.md)
            commands::connect_mfa::connect_mfa_begin,
            commands::connect_mfa::connect_mfa_verify_totp,
            commands::connect_mfa::connect_mfa_verify_fido2,
            // Credential providers at Connect (features/self-accounts.md §6):
            // the profile editor's provider list and the picker's accounts,
            // metadata only.
            commands::connect_provider::connect_credential_providers,
            commands::connect_provider::connect_provider_candidates,
            commands::ssh_security_key::ssh_security_key_self_read,
            commands::ssh_security_key::ssh_security_key_self_delete,
            commands::ssh_security_key::ssh_security_key_enroll,
            commands::ssh_security_key::ssh_security_key_list,
            commands::ssh_security_key::ssh_security_key_admin_delete,
            commands::fido2::fido2_config_read,
            commands::fido2::fido2_config_write,
            commands::fido2::fido2_register_begin,
            commands::fido2::fido2_register_complete,
            commands::fido2::fido2_login_begin,
            commands::fido2::fido2_login_complete,
            commands::fido2::fido2_list_credentials,
            commands::fido2::fido2_delete_credential,
        ]);

    // T38 Phase 2: a window whose web content process dies keeps its
    // native window, so no close event ever fires and its sessions would
    // run on with nothing rendering them. macOS reports the death; stop
    // that window's sessions on it. (Windows and Linux have no equivalent
    // hook in Tauri 2.11; the heartbeat watchdog covers them.) T108: the
    // dead page's close veto is still registered, so the window's next
    // close is forced at once rather than waiting for an answer.
    #[cfg(target_os = "macos")]
    let builder = builder.on_web_content_process_terminate(|webview| {
        use tauri::Manager;
        commands::session_workspace::renderer_terminated(webview.app_handle(), webview.label());
    });

    #[cfg(all(debug_assertions, feature = "mcp_local_dev"))]
    let builder = {
        if matches!(std::env::var("BASTION_TAURI_MCP").as_deref(), Ok("1")) {
            builder.plugin(tauri_plugin_mcp_bridge::Builder::new().bind_address("127.0.0.1").build())
        } else {
            builder
        }
    };

    let app = builder.build(tauri::generate_context!()).expect("error while building tauri application");
    app.run(|handle, event| {
        // Web Application Connect: a form launch still open at exit is
        // reported and closed (`v2/connect/web/close`, which also checks an
        // LDAP library account back in) within a short budget.
        if let tauri::RunEvent::Exit = event {
            // The AI-assistant server: cut its clients, remove its socket.
            {
                use tauri::Manager;
                handle.state::<AppState>().mcp_host.stop(None, "the app is quitting");
            }
            commands::connect_web::close_web_sessions_on_exit(handle);
            // T108: SSH/RDP sessions still live, and window teardowns still
            // running, get their cleanup (LDAP library check-in) too.
            commands::session_workspace::stop_sessions_on_exit(handle);
        }
    });
}

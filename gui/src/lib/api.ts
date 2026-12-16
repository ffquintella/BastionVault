// Every command in this file goes through the rate-gated wrapper rather
// than Tauri's `invoke` directly, so no page can fan out fast enough to
// trip the server's IP abuse guard. See lib/invoke.ts.
import { invoke } from "./invoke";
import { emitAssetGroupsChanged } from "./assetGroupEvents";
import type { RustionSessionKillResult, RustionSessionRenewResult } from "./rustion";
import type {
  ConnectProfileHint,
  VaultMode,
  VaultStatus,
  UnsealOutcome,
  SealOutcome,
  Preferences,
  InitResponse,
  LoginResponse,
  TokenStatus,
  MountInfo,
  SecretData,
  SecretListResult,
  UserListResult,
  UserInfo,
  SsoUserInfo,
  LockoutConfig,
  MfaConfig,
  PolicyListResult,
  PolicyContent,
  PolicyHistoryResult,
  PolicyTestCaseInput,
  PolicyTestResult,
  PolicyTestCase,
  PermissionReport,
  SharingRuleList,
  SharingRule,
  SharingRuleFields,
  SharingRuleWriteResult,
  SharingStatus,
  PermissionReportOptions,
  NamespaceListResult,
  NamespaceInfo,
  NamespaceQuotas,
  ResourceMetadata,
  ResourceListResult,
  ResourceSecretListResult,
  ResourceSecretData,
  SecretVersionListResult,
  SecretVersionData,
  ResourceHistoryResult,
  ResourceSecretVersionListResult,
  ResourceSecretVersionData,
  FileMeta,
  FileListResult,
  FileContentResult,
  FileSyncListResult,
  FileHistoryResult,
  FileVersionListResult,
  AppRoleListResult,
  AppRoleInfo,
  RoleIdInfo,
  SecretIdResponse,
  SecretIdAccessorList,
  SecretIdAccessorInfo,
  MachineBindingList,
  FerroGateConfig,
  FerroGateRequirement,
  FerroGateMachine,
  FerroGateLoginResult,
  McpApp,
  McpToken,
  McpConfig,
  McpCatalogue,
  McpPairing,
  McpServerStatus,
  McpClientSetup,
  McpPrompt,
  McpPromptAnswer,
  GroupKind,
  GroupListResult,
  GroupInfo,
  GroupHistoryResult,
  AssetGroupListResult,
  AssetGroupInfo,
  AssetGroupHistoryResult,
  AssetGroupLookupResult,
  AssetGroupBatchShape,
  AssetGroupBatchResult,
  EntitySelf,
  EntityAliasInfo,
  AuditEvent,
  OwnerInfo,
  ShareEntry,
  SharePointer,
  ShareTargetKind,
  Fido2Config,
  Fido2ChallengeResponse,
  Fido2LoginResponse,
  Fido2CredentialInfo,
  RemoteProfile,
  RemoteStatus,
  SelectedNode,
  ClusterDiagnostics,
  ProxyTestResult,
  PasswordPolicy,
  PkiMountInfo,
  PkiIssuerListResult,
  PkiIssuerDetail,
  PkiIssuerRenewResult,
  PkiDefaultIssuer,
  PkiGenerateRootRequest,
  PkiRootResult,
  PkiGenerateIntermediateRequest,
  PkiIntermediateResult,
  PkiSetSignedIntermediateRequest,
  PkiSetSignedResult,
  PkiSignIntermediateRequest,
  PkiSignIntermediateResult,
  PkiImportCaBundleRequest,
  PkiImportCaPkcs12Request,
  PkiCaImportResult,
  PkiChainPreview,
  PkiImportCertRequest,
  PkiImportCertResult,
  PkiImportCertsFileRequest,
  PkiImportCertsFileResult,
  PkiRoleConfig,
  PkiIssueRequest,
  PkiIssueResult,
  PkiSignCsrRequest,
  PkiSignVerbatimRequest,
  PkiSignResult,
  PkiCertRecord,
  CacheVersionSnapshot,
  PkiCertSummaryPage,
  UserPage,
  NamespaceTreeResult,
  SshRolePage,
  CertLifecycleTargetPage,
  PkiRevokeResult,
  PkiCaResult,
  PkiCrlResult,
  PkiRotateCrlResult,
  PkiTidyRequest,
  PkiTidyResult,
  PkiTidyStatus,
  PkiAutoTidyConfig,
  PkiUrlsConfig,
  PkiCrlConfig,
  SshMountInfo,
  SshCaInfo,
  SshGenerateCaRequest,
  SshRoleConfig,
  SshSignRequest,
  SshSignResult,
  SshCredsRequest,
  SshCredsResult,
  SshLookupRequest,
  SshLookupResult,
  TotpMountInfo,
  TotpKeyInfo,
  TotpCreateKeyRequest,
  TotpCreateKeyResult,
  TotpCodeResult,
  TotpValidateResult,
  LdapMountInfo,
  LdapConfigInfo,
  LdapWriteConfigRequest,
  LdapStaticRole,
  LdapStaticCred,
  LdapRotateRoleResult,
  LdapLibrarySet,
  LdapCheckOutResult,
  LdapLibraryStatus,
  PkiManagedKey,
  PkiGenerateKeyRequest,
  PkiGenerateKeyResult,
  PkiImportKeyRequest,
  PkiIssuerChain,
  CertLifecycleMountInfo,
  CertLifecycleTarget,
  CertLifecycleState,
  CertLifecycleRenewResult,
  CertLifecycleSchedulerConfig,
  WebLoginRecipe,
} from "./types";

// Connection
export const getMode = () => invoke<VaultMode>("get_mode");
export const setMode = (mode: VaultMode) => invoke<void>("set_mode", { mode });
export const isVaultInitialized = () => invoke<boolean>("is_vault_initialized");
export const getRemoteProfile = () => invoke<RemoteProfile | null>("get_remote_profile");
export const connectRemote = (profile: RemoteProfile) =>
  invoke<void>("connect_remote", { profile });
export const disconnectRemote = () => invoke<void>("disconnect_remote");
export const getSelectedNode = () =>
  invoke<SelectedNode | null>("get_selected_node");
export const clusterDiscover = (profile: RemoteProfile) =>
  invoke<ClusterDiagnostics>("cluster_discover", { profile });
export const testSystemProxy = (profile: RemoteProfile) =>
  invoke<ProxyTestResult>("test_system_proxy", { profile });
export const getRemoteStatus = () => invoke<RemoteStatus>("get_remote_status");
export const loadPreferences = () => invoke<Preferences>("load_preferences");
export const savePreferences = (mode: VaultMode, remoteProfile?: RemoteProfile) =>
  invoke<void>("save_preferences", { mode, remoteProfile: remoteProfile ?? null });
export const getPasswordPolicy = () => invoke<PasswordPolicy>("get_password_policy");
/**
 * Change epochs for the named mounts — the signal that tells this client
 * another client wrote something, so it can drop the affected cached listings
 * instead of waiting out a TTL. Driven by `lib/changeWatcher.ts`; pages
 * subscribe rather than calling this directly.
 *
 * A mount the caller may not read is absent from `topics` rather than zero:
 * an epoch is an activity signal, and the server declines to give one for a
 * mount the caller cannot read.
 */
export const cacheVersion = (topics: string[]) =>
  invoke<CacheVersionSnapshot>("cache_version", { topics });
export const setPasswordPolicy = (policy: PasswordPolicy) =>
  invoke<void>("set_password_policy", { policy });
export const remoteLoginToken = (token: string) =>
  invoke<LoginResponse>("remote_login_token", { token });
export const remoteLoginUserpass = (username: string, password: string, totpCode?: string) =>
  invoke<LoginResponse>("remote_login_userpass", { username, password, totpCode: totpCode || null });

// System
export const initVault = () => invoke<InitResponse>("init_vault");
export const openVault = () => invoke<void>("open_vault");
/** Seal the vault and return the aggregate status + per-node results.
 *  In remote mode the seal is fanned out to every node of the connected
 *  cluster (mirroring `bvault operator seal`); `nodes` reports each
 *  member, including any that failed to seal. */
export const sealVault = () => invoke<SealOutcome>("seal_vault");
/** Unseal the vault and return the aggregate status + per-node results.
 *  In embedded mode the key is optional — leaving it undefined falls back
 *  to the unseal key cached on this device. In remote mode a hex key is
 *  required and is fanned out to every node of the connected cluster
 *  (multi-share setups need each share submitted in turn; `status.sealed`
 *  stays true until all nodes are open). */
export const unsealVault = (unsealKeyHex?: string) =>
  invoke<UnsealOutcome>("unseal_vault", { unsealKeyHex: unsealKeyHex ?? null });
/** Unseal a remote cluster identified by an explicit profile, without a
 *  prior `connectRemote`. Used by the Connect screen when a connect
 *  attempt fails because every node is sealed (cluster discovery finds
 *  no healthy node, so no profile is stored in AppState to target). The
 *  share is fanned out across the cluster's roster (SRV-discovered)
 *  exactly like the connected unseal path. */
export const remoteUnsealProfile = (profile: RemoteProfile, unsealKeyHex: string) =>
  invoke<UnsealOutcome>("remote_unseal_profile", { profile, unsealKeyHex });
export const resetVault = () => invoke<void>("reset_vault");
/** Recovery escape hatch — wipes the local keystore (the encrypted
 *  file + the OS-keychain entry that seals it) while leaving every
 *  vault's actual data intact. Used when the local keystore file is
 *  unreadable because the OS keychain entry was regenerated between
 *  runs. Operators re-enter each vault's unseal key on next open to
 *  repopulate the cache. */
export const resetLocalKeystore = () =>
  invoke<void>("reset_local_keystore");
/** Recovery flow — wipe the current local keystore cache and
 *  replace it with an operator-supplied unseal key (hex-encoded,
 *  as shown at init time). After this succeeds the normal open
 *  path can unseal the vault using the freshly-cached key. */
export const recoverUnsealKey = (unsealKeyHex: string) =>
  invoke<void>("recover_unseal_key", { unsealKeyHex });
/** Close the active embedded vault handle without touching on-disk
 *  data or saved preferences. Used by the Switch-vault flow so the
 *  AppState slot is free for a subsequent `openVault` against a
 *  different profile. */
export const disconnectVault = () => invoke<void>("disconnect_vault");

// ── YubiKey failsafe (Phase 2) ─────────────────────────────────────
//
// Lets the Settings page register additional YubiKeys as spare
// unlock paths for the vault-keys file. See
// `src-tauri/src/local_keystore.rs` for the envelope layout and
// `docs/docs/security-structure.md` for the threat model.

export interface YubiKeyDeviceInfo {
  serial: number;
  slot_occupied: boolean;
}

export interface RegisteredYubiKeyDto {
  serial: number;
  key_id: string;
  registered_at: number;
}

export const yubikeyListDevices = () =>
  invoke<YubiKeyDeviceInfo[]>("yubikey_list_devices");

export const yubikeyListRegistered = () =>
  invoke<RegisteredYubiKeyDto[]>("yubikey_list_registered");

/** Register a YubiKey as an unlock slot. When `require = true`,
 *  drops the OS-keychain slot from the re-sealed file so ONLY
 *  registered YubiKeys can unlock. Defaults to `false` (failsafe
 *  posture: keychain stays, the YubiKey is an additional path). */
export const yubikeyRegister = (
  serial: number,
  pin: string,
  require?: boolean,
) =>
  invoke<RegisteredYubiKeyDto>("yubikey_register", { serial, pin, require });

/** Re-enable the OS-keychain unlock path after a previous
 *  yubikey-required registration removed it. Idempotent. */
export const yubikeyEnableKeychainSlot = () =>
  invoke<void>("yubikey_enable_keychain_slot");

/** Whether the keystore currently has a keychain unlock slot
 *  enrolled. False means YubiKey-only posture is active. */
export const yubikeyKeychainSlotPresent = () =>
  invoke<boolean>("yubikey_keychain_slot_present");

/** Generate a fresh RSA-2048 keypair in PIV slot 9a and self-sign a
 *  minimal X.509 certificate over it. Used when the operator picks
 *  a YubiKey whose slot 9a was empty — without this bootstrap the
 *  subsequent `yubikeyRegister` call would fail reading the
 *  non-existent signing cert. Assumes the management key is still
 *  the factory default; cards with rotated management keys need to
 *  be pre-provisioned via `ykman piv` or reset. */
export const yubikeyProvisionSlot9a = (serial: number, pin: string) =>
  invoke<void>("yubikey_provision_slot_9a", { serial, pin });

export const yubikeyRemove = (serial: number) =>
  invoke<void>("yubikey_remove", { serial });

export const yubikeySetPin = (pin: string) =>
  invoke<void>("yubikey_set_pin", { pin });

export const yubikeyClearPin = () => invoke<void>("yubikey_clear_pin");
export const getVaultStatus = () => invoke<VaultStatus>("get_vault_status");

export interface ServerInfo {
  connection_kind: "embedded" | "remote";
  endpoint: string;
  version: string;
  started_at: string;
  uptime_seconds: number;
  initialized: boolean;
  sealed: boolean;
  storage_type: string;
}
export const getServerInfo = () => invoke<ServerInfo>("get_server_info");
export const listMounts = () => invoke<MountInfo[]>("list_mounts");
export const listAuthMethods = () => invoke<MountInfo[]>("list_auth_methods");

// Seal / HSM posture from `v2/sys/hsm/status`. The response is
// polymorphic by seal provider: a Shamir seal returns only `type`,
// `auto_unseal`, `sealed`, `initialized`; the HSM provider adds the
// backend, device serial, cluster epoch, enrolled-node count, and
// recovery mode. Fields absent for the active provider are `undefined`.
export interface HsmStatus {
  type: string;
  auto_unseal: boolean;
  sealed: boolean;
  initialized: boolean;
  backend?: string;
  device_serial?: string | null;
  node_id?: string;
  cluster_uuid?: string | null;
  epoch?: number | null;
  enrolled_nodes?: number;
  this_node_enrolled?: boolean;
  recovery?: string;
  pqc_key_cache_ttl_secs?: number;
  // HSM pool HA (features/hsm-pool-ha.md). Every field below is absent on
  // older servers and on per-node topologies; render defensively.
  topology?: "per-node" | "pool" | string;
  seal_record_version?: number;
  min_wrap_copies?: number;
  under_replicated_sets?: number;
  kek_under_replicated?: boolean;
  // Pool of one (features/hsm-pool-ha.md): "none" while the pool has a
  // single active member, "full" at two. `redundancy_warning` is null
  // unless redundancy is "none".
  redundancy?: "none" | "full" | string;
  members_active?: number;
  members_expected?: number;
  redundancy_warning?: string | null;
  members?: HsmPoolMember[];
  pending_revocations?: HsmPendingRevocation[];
  repair?: HsmRepairStatus;
  device_audit?: HsmDeviceAuditStatus;
  recovery_configured?: boolean;
  recovery_requested?: boolean;
  recovery_fingerprint?: string;
  recovery_threshold?: number;
  recovery_shares?: number;
  kek_recovery_copy?: boolean;
  recovery_progress?: number;
}
export interface HsmPoolMember {
  name: string;
  hsm_id?: string;
  serial?: string;
  state?: "active" | "joining" | "retired" | "faulted" | "bootstrap" | string;
  up?: boolean;
  faulted?: boolean;
  prefer?: boolean;
  holds_kek_copy?: boolean;
  last_error?: string | null;
  /** Wall time of the last successful command from this node, in ms. */
  latency_ms?: number | null;
  pending_revocations?: string[];
  /** Which life of the device this is; 2+ after a reset device re-entered. */
  incarnation?: number | null;
  retire_reason?: "replaced" | "lost" | "compromised" | null;
  /** Earlier incarnations, oldest first: fingerprints only, never keys. */
  previous?: HsmPreviousIncarnation[] | null;
}
export interface HsmPreviousIncarnation {
  incarnation: number;
  name?: string;
  attestation_fps?: string[];
  unapplied_revocations?: string[];
  retired_with?: string;
  superseded_at?: number;
  superseded_by?: string;
}
export interface HsmPendingRevocation {
  member: string;
  node: string;
}
export interface HsmRepairRun {
  started_at?: number | string;
  finished_at?: number | string;
  sets_scanned?: number;
  copies_added?: number;
  copies_removed?: number;
  recovery_copies_added?: number;
  under_replicated?: number;
  failures?: string[];
  ready_to_promote?: string[];
  promoted?: string[];
  revocations_pending?: string[];
  revocations_applied?: string[];
  /** Members given a new `bv-auditor` key by an admin-credentialed run. */
  auditors_installed?: string[];
  custody_scanned?: boolean;
}
export interface HsmRepairStatus {
  repair_rate?: number | null;
  interval_secs?: number;
  last_run?: HsmRepairRun | null;
}
export interface HsmDeviceAuditMember {
  name: string;
  hsm_id?: string;
  /** Whether a `bv-auditor` credential exists; null until this node drained. */
  enrolled?: boolean | null;
  last_index?: number | null;
  last_drain_at?: number | null;
  drained_by?: string | null;
  entries_drained?: number;
  gaps?: number;
  last_error?: string | null;
}
export interface HsmDeviceAuditStatus {
  mode?: "drain" | "forced" | "off" | string;
  interval_secs?: number;
  members?: HsmDeviceAuditMember[];
}
export const hsmStatus = () => invoke<HsmStatus>("hsm_status");
export const listAuditEvents = (
  from: string,
  to: string,
  limit?: number,
  filters?: { category?: string; op?: string; search?: string },
) =>
  invoke<AuditEvent[]>("list_audit_events", {
    from,
    to,
    limit,
    category: filters?.category || undefined,
    op: filters?.op || undefined,
    search: filters?.search || undefined,
  });

/** Precomputed audit statistics (`audit_stats` of `sys/dashboard/summary`).
 *  The server refreshes them every 10 minutes in the background, so the
 *  Dashboard never reads the audit trail itself. */
export interface DashboardAuditStats {
  /** `pending` until the first computation has run (or when the stored
   *  record cannot be used); counts are then absent, not zero. */
  state: "ready" | "pending";
  reason: string | null;
  /** RFC3339 instant the statistics describe. */
  computed_at: string | null;
  /** True when the record is 30 minutes old or more. */
  stale: boolean;
  /** At least one audit source could not be read; the numbers under-count. */
  partial: boolean;
  /** The sources that could not be read. */
  failed_sources: string[];
  /** 24 hourly counts, oldest first, ending at `computed_at`. `null` when the
   *  caller lacks what `sys/audit/events` requires (read + sudo). */
  histogram_24h: number[] | null;
  /** Newest audit rows, newest first. `null` under the same gate. */
  recent: AuditEvent[] | null;
}

export interface DashboardSummary {
  version: string;
  namespace: string;
  seal: { sealed: boolean; initialized: boolean };
  counts: {
    secret_mounts: number;
    auth_mounts: number;
    policies: number;
    entities: number;
  };
  /** Deployment-wide audit counters. `null` when the caller cannot read
   *  `sys/audit/events`, or while `audit_stats.state` is `pending` — the
   *  server omits them rather than reporting a zero, which would be a false
   *  "nothing failed". Render as unavailable, not 0. */
  audit_24h_total: number | null;
  audit_24h_denied: number | null;
  audit_24h_write_failures: number | null;
  failed_logins_1h: number | null;
  /** `null` when the caller cannot read the audit trail. */
  audit_stats: DashboardAuditStats | null;
}
// One-shot operational snapshot for the Dashboard landing page. Routes
// through the Backend trait server-side, so it works embedded + remote.
export const dashboardSummary = () =>
  invoke<DashboardSummary>("dashboard_summary");

// Auth
export const loginToken = (token: string) =>
  invoke<LoginResponse>("login_token", { token });
export const loginUserpass = (username: string, password: string, totpCode?: string) =>
  invoke<LoginResponse>("login_userpass", { username, password, totpCode: totpCode || null });
export const getCurrentToken = () => invoke<string | null>("get_current_token");
export const tokenStatus = () => invoke<TokenStatus>("token_status");
export const logout = () => invoke<void>("logout");

// Secrets (mount/mountType passed for kv-v2 path handling)
export const listSecrets = (path: string, mount?: string, mountType?: string) =>
  invoke<SecretListResult>("list_secrets", { path, mount, mountType });
export const readSecret = (path: string, mount?: string, mountType?: string, env?: string) =>
  invoke<SecretData>("read_secret", { path, mount, mountType, env });
export const writeSecret = (path: string, data: Record<string, string>, mount?: string, mountType?: string) =>
  invoke<void>("write_secret", { path, data, mount, mountType });
/** KV v2: write key/value pairs as overrides for a single environment. Base
 *  values and other environments are preserved server-side. */
export const writeSecretEnv = (
  path: string,
  env: string,
  data: Record<string, string>,
  mount?: string,
  mountType?: string,
) => invoke<void>("write_secret_env", { path, env, data, mount, mountType });
/** KV v2: the tags on a secret (empty on KV v1). */
export const readSecretTags = (path: string, mount?: string, mountType?: string) =>
  invoke<string[]>("read_secret_tags", { path, mount, mountType });
/** KV v2: replace a secret's tags; the server trims, lower-cases and dedupes. */
export const writeSecretTags = (path: string, tags: string[], mount?: string, mountType?: string) =>
  invoke<void>("write_secret_tags", { path, tags, mount, mountType });
export const deleteSecret = (path: string, mount?: string, mountType?: string) =>
  invoke<void>("delete_secret", { path, mount, mountType });

// KV secret version history (kv-v2 only -- kv-v1 returns empty).
export const listSecretVersions = (path: string, mount?: string, mountType?: string) =>
  invoke<SecretVersionListResult>("list_secret_versions", { path, mount, mountType });
export const readSecretVersion = (
  path: string,
  version: number,
  mount?: string,
  mountType?: string,
) => invoke<SecretVersionData>("read_secret_version", { path, version, mount, mountType });

// KV-v2 per-version actions. All three reject when called against a
// kv-v1 mount (the GUI gates the buttons on `mountType === "kv-v2"`).
export const softDeleteSecretVersions = (
  path: string,
  versions: number[],
  mount?: string,
  mountType?: string,
) =>
  invoke<void>("soft_delete_secret_versions", { path, versions, mount, mountType });
export const undeleteSecretVersions = (
  path: string,
  versions: number[],
  mount?: string,
  mountType?: string,
) =>
  invoke<void>("undelete_secret_versions", { path, versions, mount, mountType });
export const destroySecretVersions = (
  path: string,
  versions: number[],
  mount?: string,
  mountType?: string,
) =>
  invoke<void>("destroy_secret_versions", { path, versions, mount, mountType });

/** CAS-aware write. `cas` must equal the current version (0 for a brand
 *  new secret). Returns the freshly-created version number. */
export const writeSecretCas = (
  path: string,
  data: Record<string, string>,
  cas: number,
  mount?: string,
  mountType?: string,
) =>
  invoke<number>("write_secret_cas", { path, data, cas, mount, mountType });

// KV-v2 engine config (max_versions / cas_required / delete_version_after)
export interface KvV2EngineConfig {
  max_versions: number;
  cas_required: boolean;
  delete_version_after: string;
  /** Advisory environment names offered in the env selector. */
  environments?: string[];
}
export const readKvV2EngineConfig = (mount: string) =>
  invoke<KvV2EngineConfig>("read_kv_v2_engine_config", { mount });
export const writeKvV2EngineConfig = (mount: string, config: KvV2EngineConfig) =>
  invoke<void>("write_kv_v2_engine_config", { mount, config });

// Mounts
export const mountEngine = (
  path: string,
  engineType: string,
  description: string,
  options?: Record<string, string>,
) =>
  invoke<void>("mount_engine", { path, engineType, description, options });
export const unmountEngine = (path: string) =>
  invoke<void>("unmount_engine", { path });
export const enableAuthMethod = (path: string, authType: string, description: string) =>
  invoke<void>("enable_auth_method", { path, authType, description });
export const disableAuthMethod = (path: string) =>
  invoke<void>("disable_auth_method", { path });

// Users
export const listUsers = (mountPath: string) =>
  invoke<UserListResult>("list_users", { mountPath });
export const getUser = (mountPath: string, username: string) =>
  invoke<UserInfo>("get_user", { mountPath, username });
/**
 * One page of user records. Replaces `listUsers` followed by a `getUser` and
 * a `fido2ListCredentials` per user — `1 + 2N` requests to render the admin
 * table, enough on a real directory to trip the server's per-IP abuse guard.
 * Both extra reads came off the same stored record.
 */
export const listUsersInfo = (
  mountPath: string,
  after?: string,
  limit?: number,
) =>
  invoke<UserPage>("list_users_info", {
    mountPath,
    after: after ?? null,
    limit: limit ?? null,
  });
export const createUser = (
  mountPath: string,
  username: string,
  password: string,
  policies: string,
  email = "",
  phone = "",
) =>
  invoke<void>("create_user", { mountPath, username, password, policies, email, phone });
export const updateUser = (
  mountPath: string,
  username: string,
  password: string,
  policies: string,
  opts?: {
    disabled?: boolean;
    totpMfaEnabled?: boolean;
    totpMount?: string;
    totpKey?: string;
    email?: string;
    phone?: string;
  },
) =>
  invoke<void>("update_user", {
    mountPath,
    username,
    password,
    policies,
    disabled: opts?.disabled ?? null,
    totpMfaEnabled: opts?.totpMfaEnabled ?? null,
    totpMount: opts?.totpMount ?? null,
    totpKey: opts?.totpKey ?? null,
    email: opts?.email ?? null,
    phone: opts?.phone ?? null,
  });
export const deleteUser = (mountPath: string, username: string) =>
  invoke<void>("delete_user", { mountPath, username });
export const unlockUser = (mountPath: string, username: string) =>
  invoke<void>("unlock_user", { mountPath, username });

// SSO user directory (T555): principals that signed in through OIDC / SAML.
export const listSsoUsers = () => invoke<SsoUserInfo[]>("list_sso_users");
/** What an SSO user edit changes; omitted fields are left alone. */
export interface SsoUserChanges {
  /** "" clears. */
  email?: string;
  /** [] clears (T571). */
  policies?: string[];
  /** T590: withhold the token until a second factor is verified. */
  mfaRequired?: boolean;
  /** T590: sent as a pair; both "" clear the TOTP binding. */
  totpMount?: string;
  totpKey?: string;
  /** T590: credential ids of security keys to remove. */
  revokeFido2?: string[];
}
/** Send only the fields that change. */
export const updateSsoUser = (mount: string, username: string, changes: SsoUserChanges) =>
  invoke<SsoUserInfo>("update_sso_user", {
    mount,
    username,
    email: changes.email,
    policies: changes.policies,
    mfaRequired: changes.mfaRequired,
    totpMount: changes.totpMount,
    totpKey: changes.totpKey,
    revokeFido2: changes.revokeFido2,
  });
export const deleteSsoUser = (mount: string, username: string) =>
  invoke<void>("delete_sso_user", { mount, username });

// Account-security config (userpass mount-level)
export const getLockoutConfig = (mountPath: string) =>
  invoke<LockoutConfig>("get_lockout_config", { mountPath });
export const setLockoutConfig = (
  mountPath: string,
  enabled: boolean,
  maxFailedAttempts: number,
  lockoutDurationSecs: number,
) =>
  invoke<void>("set_lockout_config", {
    mountPath,
    enabled,
    maxFailedAttempts,
    lockoutDurationSecs,
  });
export const getMfaConfig = (mountPath: string) =>
  invoke<MfaConfig>("get_mfa_config", { mountPath });
export const setMfaConfig = (mountPath: string, enabled: boolean, defaultMount: string) =>
  invoke<void>("set_mfa_config", { mountPath, enabled, defaultMount });

// Policies
export const listPolicies = () => invoke<PolicyListResult>("list_policies");
/** Policies of one namespace (`""` = root), regardless of the active namespace. */
export const listPoliciesIn = (namespace: string) =>
  invoke<PolicyListResult>("list_policies_in", { namespace });
export const readPolicy = (name: string) => invoke<PolicyContent>("read_policy", { name });

// Permission validator (T573): sudo-gated `v2/sys/permission-report`, scoped
// to the active namespace and its descendants.
export const permissionReportOptions = () =>
  invoke<PermissionReportOptions>("permission_report_options");
/** `loginNamespace` `null` lets the server pick where the login would land. */
export const permissionReport = (req: {
  /** Defaults to `userpass`. */
  subjectType?: "userpass" | "approle" | "sso";
  userMount?: string;
  username?: string;
  approleMount?: string;
  /** OIDC/SAML auth mount, for the `sso` subject (`username` is the principal). */
  ssoMount?: string;
  roleName?: string;
  loginNamespace: string | null;
  machineMount?: string | null;
  machineId?: string | null;
  /** Namespace-qualified policy paths to sharing-check (T591, at most 50). */
  sharePaths?: string[];
}) =>
  invoke<PermissionReport>("permission_report", {
    subjectType: req.subjectType ?? "userpass",
    userMount: req.userMount ?? null,
    username: req.username ?? null,
    approleMount: req.approleMount ?? null,
    ssoMount: req.ssoMount ?? null,
    roleName: req.roleName ?? null,
    loginNamespace: req.loginNamespace,
    machineMount: req.machineMount ?? null,
    machineId: req.machineId ?? null,
    sharePaths: req.sharePaths?.length ? req.sharePaths : null,
  });
export const writePolicy = (name: string, policy: string) =>
  invoke<void>("write_policy", { name, policy });
export const deletePolicy = (name: string) => invoke<void>("delete_policy", { name });
export const listPolicyHistory = (name: string) =>
  invoke<PolicyHistoryResult>("list_policy_history", { name });
/**
 * Dry-run a draft policy: parse it and evaluate `(path, capability)`
 * cases against the authoritative backend ACL matcher, without
 * persisting. Returns parse errors (when the draft is invalid) and a
 * per-case allow/deny verdict with the matched rule.
 *
 * Each case is evaluated against the draft *plus* the policies it names in
 * `policies` (defaulting to `["default"]`, which every token carries), so
 * the verdict matches what a token actually gets. `name` is the name the
 * draft would be saved under — the server needs it to attribute the draft's
 * own rules and to skip an attached policy that *is* the draft.
 */
export const policyTest = (policy: string, cases: PolicyTestCaseInput[], name?: string) =>
  invoke<PolicyTestResult>("policy_test", { policy, cases, name });
/** Read the saved effectivity test cases attached to a policy. */
export const readPolicyTests = (name: string) =>
  invoke<PolicyTestCase[]>("read_policy_tests", { name });
/** Overwrite the saved effectivity test cases attached to a policy. */
export const writePolicyTests = (name: string, cases: PolicyTestCase[]) =>
  invoke<void>("write_policy_tests", { name, cases });

// Namespaces (multi-tenancy)
export const listNamespaces = () =>
  invoke<NamespaceListResult>("list_namespaces");
/**
 * Every descendant namespace *with its record*, one request per tree level.
 * Replaces `listNamespaces` followed by a `readNamespace` per path.
 */
export const listNamespacesInfo = () =>
  invoke<NamespaceTreeResult>("list_namespaces_info");

/** The namespaces the *session token* may operate in.
 *
 *  `namespaces` is sorted and uses `""` for the root namespace, so root is
 *  present exactly when the caller may operate there. `token_namespace` is the
 *  namespace the token is bound to — where the session should start.
 *
 *  Unlike {@link listNamespaces} (which walks the sudo-gated `sys/namespaces`
 *  CRUD surface and only works for an admin) this is granted to every
 *  authenticated token, so it is the source of truth for the namespace switcher
 *  and for post-login landing. */
export interface NamespacesSelfResult {
  namespaces: string[];
  token_namespace: string;
  root: boolean;
}
export const namespacesSelf = () =>
  invoke<NamespacesSelfResult>("namespaces_self");
export const readNamespace = (path: string) =>
  invoke<NamespaceInfo>("read_namespace", { path });
export const writeNamespace = (
  path: string,
  quotas: NamespaceQuotas,
  childVisibleDefault: boolean,
) =>
  invoke<NamespaceInfo>("write_namespace", {
    path,
    maxStorageBytes: quotas.max_storage_bytes,
    maxLeases: quotas.max_leases,
    requestRate: quotas.request_rate,
    maxMounts: quotas.max_mounts,
    maxEntities: quotas.max_entities,
    maxChildNamespaces: quotas.max_child_namespaces,
    childVisibleDefault,
  });
export const deleteNamespace = (path: string) =>
  invoke<void>("delete_namespace", { path });
export const setActiveNamespace = (path: string) =>
  invoke<void>("set_active_namespace", { path });
export const getActiveNamespace = () =>
  invoke<string>("get_active_namespace");

/** Per-principal namespace assignment (login-restriction). An empty
 *  `namespaces` list means the principal is unrestricted (may authenticate
 *  into any namespace). `mount` is the auth mount (e.g. "userpass/"). */
export interface NsAssignmentResult {
  namespaces: string[];
}
export const getNsAssignment = (mount: string, name: string) =>
  invoke<NsAssignmentResult>("get_ns_assignment", { mount, name });
export const setNsAssignment = (mount: string, name: string, namespaces: string[]) =>
  invoke<void>("set_ns_assignment", { mount, name, namespaces });
export const deleteNsAssignment = (mount: string, name: string) =>
  invoke<void>("delete_ns_assignment", { mount, name });

/** The `(mount, name)` pair the current session's token identifies its
 *  principal by — the key a namespace assignment is stored under. `known` is
 *  false for a token that stamps neither (a raw root token, or an auth backend
 *  that does not identify its principal), in which case no assignment can be
 *  matched to the session and the UI must not offer to write one. */
export interface SessionPrincipal {
  mount: string;
  name: string;
  known: boolean;
  /** A combined FerroGate machine+user session: `mount`/`name` are the
   *  user's, this is the machine's (`ferrogate/`, machine id). Both
   *  assignments must cover a namespace for the session to operate there. */
  machine?: { mount: string; name: string } | null;
}
export const sessionPrincipal = () =>
  invoke<SessionPrincipal>("session_principal");

/** IP-based DoS / request-abuse protection (`v2/sys/dos/*`).
 *  Thresholds use 0 to mean "this rule disabled". */
export interface DosConfig {
  enabled: boolean;
  window_secs: number;
  max_requests: number;
  auth_max_requests: number;
  ban_secs: number;
  refresh_secs: number;
}
export interface DosIpUsage {
  ip: string;
  requests: number;
  auth_requests: number;
  window_secs: number;
}
export interface DosBanRecord {
  ip: string;
  kind: "auto" | "manual";
  reason: string;
  expires_in_secs: number;
  until_unix: number | null;
}
export interface DosStats {
  config: DosConfig;
  tracked: DosIpUsage[];
  bans: DosBanRecord[];
}
export const getDosConfig = () => invoke<DosConfig>("get_dos_config");
export const setDosConfig = (config: Partial<DosConfig>) =>
  invoke<DosConfig>("set_dos_config", { config });
export const getDosStats = () => invoke<DosStats>("get_dos_stats");
export const banIp = (ip: string, ttlSecs?: number, reason?: string) =>
  invoke<unknown>("ban_ip", { ip, ttlSecs, reason });
export const unbanIp = (ip: string) => invoke<unknown>("unban_ip", { ip });

/** Per-principal default resource accounts (Resource Connect). Each field is
 *  the OS login name the operator uses on that OS family's targets; an empty
 *  string means "unconfigured" for that family. Consumed only by connection
 *  profiles whose credential source is `default-account`. `mount` is the auth
 *  mount (e.g. "userpass/"). */
export interface DefaultAccountResult {
  linux: string;
  macos: string;
  windows: string;
  /** Whether a Windows RDP password is stored (the plaintext is never
   *  returned to the frontend — only this flag). */
  has_windows_password: boolean;
}
export const getDefaultAccount = (mountPath: string, username: string) =>
  invoke<DefaultAccountResult>("get_default_account", { mountPath, username });
/** The logged-in operator's own default accounts (resolved server-side from the
 *  token). Used to decide whether an RDP default-account connect needs a
 *  password prompt. */
export const getDefaultAccountSelf = () =>
  invoke<DefaultAccountResult>("get_default_account_self");
export const setDefaultAccount = (
  mountPath: string,
  username: string,
  linux: string,
  macos: string,
  windows: string,
  // undefined keeps the stored password; "" clears it; a value sets a new one.
  windowsPassword?: string,
) =>
  invoke<void>("set_default_account", {
    mountPath,
    username,
    linux,
    macos,
    windows,
    windowsPassword,
  });

// ── Self-service profile (features/self-service-profile.md) ────────────
//
// Everything below is caller-scoped: the server resolves the principal from
// the request token, so none of these take a username and none can reach
// another operator's record. The admin equivalents live above
// (`getUser` / `updateUser` / `setDefaultAccount`).

/** The signed-in operator's own default resource accounts. */
export interface MyDefaultAccount {
  /** Auth mount of the identity principal the record is keyed on. */
  mount: string;
  /** Principal name the record is keyed on. */
  name: string;
  linux: string;
  macos: string;
  windows: string;
  /** Whether a Windows RDP password is stored. The plaintext never reaches
   *  the frontend — only the connect path (in Rust) reads it. */
  has_windows_password: boolean;
  updated_at: string;
}

/** The signed-in operator's profile. The `can_*` flags are decided
 *  server-side: whether a password can be changed depends on how the token
 *  was minted (userpass vs AppRole / OIDC / root) and on account state
 *  (disabled, FIDO2-only), neither of which the UI can determine itself. */
export interface MyProfile {
  username: string;
  display_name: string;
  entity_id: string;
  /** Real auth mount that issued the token (e.g. "auth/pass/"); empty when
   *  the login was not username/password. */
  auth_mount: string;
  auth_method: string;
  policies: string[];
  email: string;
  phone: string;
  disabled: boolean;
  fido2_enabled: boolean;
  totp_mfa_enabled: boolean;
  can_change_password: boolean;
  can_edit_contact: boolean;
  can_edit_default_account: boolean;
  default_account: MyDefaultAccount;
}

export const getMyProfile = () => invoke<MyProfile>("get_my_profile");

/** Change your own password. The server re-authenticates with
 *  `currentPassword`, so holding a token is not enough to rotate it. */
export const changeMyPassword = (currentPassword: string, newPassword: string) =>
  invoke<void>("change_my_password", { currentPassword, newPassword });

/** Update your own contact details. `undefined` leaves a field untouched;
 *  `""` clears it. */
export const updateMyContact = (email?: string, phone?: string) =>
  invoke<void>("update_my_contact", { email, phone });

/** Set your own default resource accounts. Every field is write-preserve:
 *  `undefined` keeps the stored value, `""` clears it. */
export const setMyDefaultAccount = (
  linux?: string,
  macos?: string,
  windows?: string,
  windowsPassword?: string,
) =>
  invoke<void>("set_my_default_account", {
    linux,
    macos,
    windows,
    windowsPassword,
  });

// Resource type configuration
export const resourceTypesRead = () =>
  invoke<Record<string, unknown> | null>("resource_types_read");
export const resourceTypesWrite = (types: Record<string, unknown>) =>
  invoke<void>("resource_types_write", { types });
/** Where the effective type configuration comes from: the active
 *  namespace's own saved one (`mount`), the root namespace's because this
 *  namespace saved none (`root`), or nothing saved at all (`none`). */
export type TypeConfigSource = "mount" | "root" | "none";
export interface EffectiveTypeConfig {
  source: TypeConfigSource;
  /** The raw saved object (same shape as `resourceTypesRead`), or null. */
  types: Record<string, unknown> | null;
}
/** The type configuration the server enforces for the active namespace —
 *  what the connect path reads. Use this, not `resourceTypesRead`, wherever
 *  the answer feeds a policy decision or its preview. */
export const resourceTypesReadEffective = () =>
  invoke<EffectiveTypeConfig>("resource_types_read_effective");

// Resources — uses dedicated resource engine (auto-mounted at resources/)
export const listResources = () =>
  invoke<ResourceListResult>("list_resources", {});

/// Card-shaped projection of a resource returned by the paginated
/// search endpoint. Just enough to render the list view; the detail
/// page still uses `readResource` for the full metadata blob.
export interface ResourceCardEntry {
  name: string;
  type: string;
  hostname?: string;
  ip_address?: string;
  tags?: string;
  /**
   * Card-level Connect gating inputs — see `ConnectProfileHint`. Absent on
   * a resource with no profiles, and on cards built by paths that predate
   * the field; a card without it can't prove Connect is useless, so the
   * button stays enabled and the Connection tab does the explaining.
   */
  connect_profiles?: ConnectProfileHint[];
}

export interface ResourceSearchResult {
  items: ResourceCardEntry[];
  total: number;
  has_more: boolean;
}

export const searchResources = (input: {
  q?: string;
  type?: string;
  offset?: number;
  limit?: number;
}) =>
  invoke<ResourceSearchResult>("search_resources", {
    input: {
      q: input.q,
      type: input.type,
      offset: input.offset,
      limit: input.limit,
    },
  });
export const readResource = (name: string) =>
  invoke<ResourceMetadata>("read_resource", { name });
export const writeResource = (name: string, metadata: ResourceMetadata) =>
  invoke<void>("write_resource", { name, metadata });
export const deleteResource = (name: string) =>
  invoke<void>("delete_resource", { name });
/// Rename a resource, migrating metadata, history, secrets, shares, group
/// membership, ownership, and attached files to the new name. Returns the
/// canonical (trimmed + lowercased) new name.
export const renameResource = (oldName: string, newName: string) =>
  invoke<string>("rename_resource", { oldName, newName });

// ── Namespace transfer (copy / move to another namespace) ──────────

export type TransferOp = "copy" | "move";
/** `kv-secret` is for the KV secrets page; the Resources page sends `resource`. */
export type TransferKind = "resource" | "kv-secret";
export type TransferOnConflict = "refuse" | "rename" | "overwrite";

/** `namespace` is `""` for root; `mount` never carries a namespace prefix. */
export interface TransferLocation {
  namespace: string;
  mount: string;
  path: string;
}

/** A non-fatal finding, e.g. a share the destination cannot carry. */
export interface TransferWarning {
  code: string;
  subject: string;
  message: string;
}

/** Counts and warnings only; the server never returns a secret value. */
export interface TransferResult {
  transferred: { secrets: number; versions: number; history: number; shares: number };
  warnings: TransferWarning[];
  dry_run: boolean;
  destination: TransferLocation;
}

/**
 * Copy or move one object to another namespace. `dryRun` reads and checks
 * everything and writes nothing; the Move source is deleted only by a real run.
 */
export const transferObject = (args: {
  op: TransferOp;
  kind: TransferKind;
  source: TransferLocation;
  destination: TransferLocation;
  onConflict: TransferOnConflict;
  dryRun: boolean;
}) => invoke<TransferResult>("transfer_object", args);
export const listResourceSecrets = (name: string) =>
  invoke<ResourceSecretListResult>("list_resource_secrets", { name });
export const readResourceSecret = (name: string, key: string) =>
  invoke<ResourceSecretData>("read_resource_secret", { name, key });
export const writeResourceSecret = (name: string, key: string, data: Record<string, string>) =>
  invoke<void>("write_resource_secret", { name, key, data });
export const deleteResourceSecret = (name: string, key: string) =>
  invoke<void>("delete_resource_secret", { name, key });

// Resource change history (metadata edits -- field names only, no values).
export const listResourceHistory = (name: string) =>
  invoke<ResourceHistoryResult>("list_resource_history", { name });

// Resource-secret version history (full value retained per version).
export const listResourceSecretVersions = (name: string, key: string) =>
  invoke<ResourceSecretVersionListResult>("list_resource_secret_versions", { name, key });
export const readResourceSecretVersion = (name: string, key: string, version: number) =>
  invoke<ResourceSecretVersionData>("read_resource_secret_version", { name, key, version });

// AppID (API type "approle")
/** Mount path (trailing slash) the AppID backend is enabled at; operator-chosen, e.g. `appid/`. */
export const getApproleMount = () => invoke<string>("get_approle_mount");
export const listAppRoles = () => invoke<AppRoleListResult>("list_approles");
export const readAppRole = (name: string) => invoke<AppRoleInfo>("read_approle", { name });
export const writeAppRole = (
  name: string,
  bindSecretId: boolean,
  tokenPolicies: string,
  secretIdNumUses: number,
  secretIdTtl: string,
  tokenTtl: string,
  tokenMaxTtl: string,
  boundSourceIps: string,
  bypassMachineBinding: boolean,
) =>
  invoke<void>("write_approle", {
    name,
    bindSecretId,
    tokenPolicies,
    secretIdNumUses,
    secretIdTtl,
    tokenTtl,
    tokenMaxTtl,
    boundSourceIps,
    bypassMachineBinding,
  });
export const deleteAppRole = (name: string) => invoke<void>("delete_approle", { name });
export const readRoleId = (name: string) => invoke<RoleIdInfo>("read_role_id", { name });
export const generateSecretId = (name: string, metadata: string, environments: string[] = []) =>
  invoke<SecretIdResponse>("generate_secret_id", { name, metadata, environments });
export const listSecretIdAccessors = (name: string) =>
  invoke<SecretIdAccessorList>("list_secret_id_accessors", { name });
export const lookupSecretIdAccessor = (name: string, accessor: string) =>
  invoke<SecretIdAccessorInfo>("lookup_secret_id_accessor", { name, accessor });
export const destroySecretIdAccessor = (name: string, accessor: string) =>
  invoke<void>("destroy_secret_id_accessor", { name, accessor });
export const listRoleMachines = (name: string) =>
  invoke<MachineBindingList>("list_role_machines", { name });
export const addRoleMachine = (
  name: string,
  machineId: string,
  spiffeId: string,
  environments: string[],
) => invoke<void>("add_role_machine", { name, machineId, spiffeId, environments });
export const deleteRoleMachine = (name: string, machineId: string) =>
  invoke<void>("delete_role_machine", { name, machineId });

// FerroGate machine auth
export const ferrogateRequirement = () => invoke<FerroGateRequirement>("ferrogate_requirement");
export const ferrogateReadConfig = () => invoke<FerroGateConfig>("ferrogate_read_config");
export const ferrogateWriteConfig = (cfg: {
  trustDomain: string;
  expectedAudience: string;
  jwksSource: string;
  cmisEndpoint: string;
  cmisSrv: string;
  cmisSpkiPins: string;
  staticJwks: string;
  acceptSvid: boolean;
  cmisTlsEnable: boolean;
  cmisSameHost: boolean;
  bootstrapRootAutoApprove: boolean;
  bootstrapPolicies: string;
  requireUserToken: boolean;
  requireMachineIdentity: boolean;
  miaEnvironment: string;
  selfEnrollEnabled: boolean;
  selfEnrollAllowlist: string;
  selfEnrollBlocklist: string;
  selfEnrollRateLimitPerMin: number;
}) =>
  invoke<void>("ferrogate_write_config", {
    trustDomain: cfg.trustDomain,
    expectedAudience: cfg.expectedAudience,
    jwksSource: cfg.jwksSource,
    cmisEndpoint: cfg.cmisEndpoint,
    cmisSrv: cfg.cmisSrv,
    cmisSpkiPins: cfg.cmisSpkiPins,
    staticJwks: cfg.staticJwks,
    acceptSvid: cfg.acceptSvid,
    cmisTlsEnable: cfg.cmisTlsEnable,
    cmisSameHost: cfg.cmisSameHost,
    bootstrapRootAutoApprove: cfg.bootstrapRootAutoApprove,
    bootstrapPolicies: cfg.bootstrapPolicies,
    requireUserToken: cfg.requireUserToken,
    requireMachineIdentity: cfg.requireMachineIdentity,
    miaEnvironment: cfg.miaEnvironment,
    selfEnrollEnabled: cfg.selfEnrollEnabled,
    selfEnrollAllowlist: cfg.selfEnrollAllowlist,
    selfEnrollBlocklist: cfg.selfEnrollBlocklist,
    selfEnrollRateLimitPerMin: cfg.selfEnrollRateLimitPerMin,
  });
export const ferrogateListMachines = () => invoke<FerroGateMachine[]>("ferrogate_list_machines");
export const ferrogateRegister = (spiffeId: string, comment: string) =>
  invoke<{ id: string; spiffe_id: string; status: string }>("ferrogate_register", { spiffeId, comment });
export const ferrogateApprove = (id: string, policies: string, ttlSeconds: number, comment: string) =>
  invoke<void>("ferrogate_approve", { id, policies, ttlSeconds, comment });
export const ferrogateReject = (id: string, reason: string) =>
  invoke<void>("ferrogate_reject", { id, reason });
export const ferrogateRevoke = (id: string) => invoke<void>("ferrogate_revoke", { id });
export const ferrogateDeleteMachine = (id: string) => invoke<void>("ferrogate_delete_machine", { id });
// FerroGate MIA client (self-bootstrap / machine login)
/** Resolve the local MIA helper socket; `environment` picks `mia-<env>.toml` (blank ⇒ default `mia.toml`). */
export const ferrogateDefaultSocket = (environment?: string) =>
  invoke<string>("ferrogate_default_socket", { environment: environment?.trim() || null });
/** MIA environment selectors installed on this host (the `<env>` of each `mia-<env>.toml`). */
export const ferrogateListEnvironments = () => invoke<string[]>("ferrogate_list_environments");
/** A `ferrogate` mount config derived from the local MIA (snake_case from Rust). */
export type FerroGateAutoConfig = {
  trust_domain: string;
  expected_audience: string;
  jwks_source: string;
  cmis_endpoint: string;
  cmis_srv: string;
  cmis_spki_pins: string[];
  cmis_tls_enable: boolean;
  fetched_jwks: string;
  jwks_kids: string[];
  warnings: string[];
};
export const ferrogateAutoconfig = (audience: string, environment?: string) =>
  invoke<FerroGateAutoConfig>("ferrogate_autoconfig", { audience, environment: environment?.trim() || null });
export const ferrogateMachineLogin = (
  audience: string,
  socket: string,
  mount: string,
  ttl: number,
  userToken?: string,
  environment?: string,
) =>
  invoke<FerroGateLoginResult>("ferrogate_machine_login", {
    audience,
    socket,
    mount,
    ttl,
    userToken,
    environment: environment?.trim() || null,
  });
export const ferrogateMachineStatus = (
  audience: string,
  socket: string,
  mount: string,
  ttl: number,
  environment?: string,
) =>
  invoke<unknown>("ferrogate_machine_status", {
    audience,
    socket,
    mount,
    ttl,
    environment: environment?.trim() || null,
  });
export const ferrogateWhoami = (socket: string) => invoke<string>("ferrogate_whoami", { socket });
/** What the MIA did with a self-registration request (snake_case from Rust). */
export type FerroGateRegistrationOutcome = {
  /** queued | pending | approved | denied | expired | refused */
  state: string;
  retry_after: number | null;
  message: string;
};
/** Ask the local MIA to register this application for administrator approval (MIA `RegisterSelf`). */
export const ferrogateRegisterSelf = (socket: string, environment?: string, reason?: string) =>
  invoke<FerroGateRegistrationOutcome>("ferrogate_register_self", {
    socket,
    environment: environment?.trim() || null,
    reason: reason?.trim() || null,
  });
/** Whether a MIA error is the "caller is not on the MIA's local allowlist" refusal. */
export const isMiaNotAllowlisted = (message: string) => message.includes("not on the MIA's local allowlist");

// Identity groups
export const listGroups = (kind: GroupKind) =>
  invoke<GroupListResult>("list_groups", { kind });
export const readGroup = (kind: GroupKind, name: string) =>
  invoke<GroupInfo>("read_group", { kind, name });
export const writeGroup = (
  kind: GroupKind,
  name: string,
  description: string,
  members: string,
  policies: string,
) => invoke<void>("write_group", { kind, name, description, members, policies });
export const deleteGroup = (kind: GroupKind, name: string) =>
  invoke<void>("delete_group", { kind, name });
export const listGroupHistory = (kind: GroupKind, name: string) =>
  invoke<GroupHistoryResult>("list_group_history", { kind, name });

// Asset groups (resources + KV secrets)

/** Settle a group mutation, then tell open pages (also on failure: a refused
 *  write may still have applied part of its change). */
function afterAssetGroupWrite<T>(p: Promise<T>): Promise<T> {
  return p.finally(() => emitAssetGroupsChanged());
}

export const listAssetGroups = () =>
  invoke<AssetGroupListResult>("list_asset_groups");
export const readAssetGroup = (name: string) =>
  invoke<AssetGroupInfo>("read_asset_group", { name });
/** Every group the caller may list and read, in one request. Prefer
 *  `lib/assetGroupCache`, which revalidates with `since`. */
export const assetGroupsBatch = (shape: AssetGroupBatchShape, since?: string | null) =>
  invoke<AssetGroupBatchResult>("asset_groups_batch", { shape, since: since ?? null });
export const writeAssetGroup = (
  name: string,
  description: string,
  members: string,
  secrets: string,
) =>
  afterAssetGroupWrite(
    invoke<void>("write_asset_group", { name, description, members, secrets }),
  );
export const deleteAssetGroup = (name: string) =>
  afterAssetGroupWrite(invoke<void>("delete_asset_group", { name }));
export const listAssetGroupHistory = (name: string) =>
  invoke<AssetGroupHistoryResult>("list_asset_group_history", { name });
export const assetGroupsForResource = (resource: string) =>
  invoke<AssetGroupLookupResult>("asset_groups_for_resource", { resource });
export const assetGroupsForSecret = (path: string) =>
  invoke<AssetGroupLookupResult>("asset_groups_for_secret", { path });

// Per-user scoping: entity introspection, owner lookup, sharing,
// admin ownership transfer. See features/per-user-scoping.md.
export const getEntitySelf = () => invoke<EntitySelf>("get_entity_self");
export const listEntityAliases = () =>
  invoke<EntityAliasInfo[]>("list_entity_aliases");
export const getKvOwner = (path: string) =>
  invoke<OwnerInfo>("get_kv_owner", { path });
export const getResourceOwner = (name: string) =>
  invoke<OwnerInfo>("get_resource_owner", { name });
/** Owner record for a file resource, keyed by its server-assigned UUID. */
export const getFileOwner = (id: string) =>
  invoke<OwnerInfo>("get_file_owner", { id });
export const listSharesForGrantee = (grantee: string) =>
  invoke<SharePointer[]>("list_shares_for_grantee", { grantee });
/** Caller-introspecting share list: direct entity shares + group
 *  shares the caller is entitled to. The host resolves group
 *  membership and the `group_shared_resources` policy meta tag — the
 *  frontend just renders the rows. */
export const listSharesForMe = () =>
  invoke<{ entity_id: string; group_shared_resources: boolean; entries: SharePointer[] }>(
    "list_shares_for_me",
  );
export const listSharesForTarget = (kind: ShareTargetKind, targetPath: string) =>
  invoke<ShareEntry[]>("list_shares_for_target", { kind, targetPath });
export const putShare = (
  kind: ShareTargetKind,
  targetPath: string,
  grantee: string,
  capabilities: string[],
  expiresAt: string,
  granteeKind: import("./types").ShareGranteeKind = "entity",
) =>
  invoke<ShareEntry>("put_share", {
    kind,
    targetPath,
    grantee,
    granteeKind,
    capabilities,
    expiresAt,
  });
export const deleteShare = (
  kind: ShareTargetKind,
  targetPath: string,
  grantee: string,
  granteeKind: import("./types").ShareGranteeKind = "entity",
) => invoke<void>("delete_share", { kind, targetPath, grantee, granteeKind });
// Sharing rules and item locks (T591): sudo-gated `v2/sys/sharing-rules`, and
// the per-item lock under `v2/identity/sharing/locks`.
export const listSharingRules = () => invoke<SharingRuleList>("list_sharing_rules");
export const readSharingRule = (name: string) =>
  invoke<SharingRule>("read_sharing_rule", { name });
/** Pass `rule` (HCL or JSON text) or `fields`; the other is ignored. */
export const writeSharingRule = (
  name: string,
  body: { rule?: string; fields?: SharingRuleFields },
) =>
  invoke<SharingRuleWriteResult>("write_sharing_rule", {
    name,
    rule: body.rule ?? null,
    fields: body.fields ?? null,
  });
export const deleteSharingRule = (name: string) =>
  invoke<void>("delete_sharing_rule", { name });
export const getSharingLock = (kind: ShareTargetKind, targetPath: string) =>
  invoke<SharingStatus>("get_sharing_lock", { kind, targetPath });
export const setSharingLock = (kind: ShareTargetKind, targetPath: string, reason?: string) =>
  invoke<SharingStatus>("set_sharing_lock", { kind, targetPath, reason: reason ?? null });
export const clearSharingLock = (kind: ShareTargetKind, targetPath: string) =>
  invoke<SharingStatus>("clear_sharing_lock", { kind, targetPath });
export const transferKvOwner = (path: string, newOwnerEntityId: string) =>
  invoke<void>("transfer_kv_owner", { path, newOwnerEntityId });
export const claimKvOwner = (path: string) =>
  invoke<void>("claim_kv_owner", { path });
export const transferResourceOwner = (resource: string, newOwnerEntityId: string) =>
  invoke<void>("transfer_resource_owner", { resource, newOwnerEntityId });
export const transferFileOwner = (id: string, newOwnerEntityId: string) =>
  invoke<void>("transfer_file_owner", { id, newOwnerEntityId });
export const transferAssetGroupOwner = (name: string, newOwnerEntityId: string) =>
  afterAssetGroupWrite(
    invoke<void>("transfer_asset_group_owner", { name, newOwnerEntityId }),
  );

// FIDO2
export const fido2ConfigRead = () => invoke<Fido2Config | null>("fido2_config_read");
export const fido2ConfigWrite = (rpId: string, rpOrigin: string, rpName: string) =>
  invoke<void>("fido2_config_write", { rpId, rpOrigin, rpName });
export const fido2RegisterBegin = (username: string) =>
  invoke<Fido2ChallengeResponse>("fido2_register_begin", { username });
export const fido2RegisterComplete = (username: string, credential: string) =>
  invoke<void>("fido2_register_complete", { username, credential });
export const fido2LoginBegin = (username: string) =>
  invoke<Fido2ChallengeResponse>("fido2_login_begin", { username });
export const fido2LoginComplete = (username: string, credential: string) =>
  invoke<Fido2LoginResponse>("fido2_login_complete", { username, credential });
export const fido2ListCredentials = (username: string) =>
  invoke<Fido2CredentialInfo | null>("fido2_list_credentials", { username });
export const fido2DeleteCredential = (username: string) =>
  invoke<void>("fido2_delete_credential", { username });

// File Resources
export const listFiles = () => invoke<FileListResult>("list_files");
export const readFileMeta = (id: string) =>
  invoke<FileMeta>("read_file_meta", { id });
export const readFileContent = (id: string) =>
  invoke<FileContentResult>("read_file_content", { id });
export const createFile = (args: {
  name: string;
  contentBase64: string;
  resource?: string;
  folder?: string;
  mimeType?: string;
  tags?: string[];
  notes?: string;
}) => invoke<FileMeta>("create_file", args);
export const moveFile = (id: string, folder: string) =>
  invoke<void>("move_file", { id, folder });
export const listFileFolders = () =>
  invoke<string[]>("list_file_folders");
export const createFileFolder = (path: string) =>
  invoke<void>("create_file_folder", { path });
export const renameFileFolder = (oldPath: string, newPath: string) =>
  invoke<number>("rename_file_folder", { oldPath, newPath });
export const deleteFileFolder = (path: string) =>
  invoke<void>("delete_file_folder", { path });
export const updateFileContent = (args: {
  id: string;
  contentBase64: string;
  name?: string;
  resource?: string;
  mimeType?: string;
  tags?: string[];
  notes?: string;
}) => invoke<FileMeta>("update_file_content", args);
export const deleteFile = (id: string) => invoke<void>("delete_file", { id });
export const exportFileToPath = (args: {
  id: string;
  targetPath: string;
  version?: number;
}) => invoke<number>("export_file_to_path", args);
export const listFileHistory = (id: string) =>
  invoke<FileHistoryResult>("list_file_history", { id });

export const listFileSyncTargets = (id: string) =>
  invoke<FileSyncListResult>("list_file_sync_targets", { id });
export const writeFileSyncTarget = (args: {
  id: string;
  name: string;
  kind: string;
  targetPath: string;
  mode?: string;
  syncOnWrite?: boolean;
}) => invoke<void>("write_file_sync_target", args);
export const deleteFileSyncTarget = (id: string, name: string) =>
  invoke<void>("delete_file_sync_target", { id, name });
export const pushFileSyncTarget = (id: string, name: string) =>
  invoke<Record<string, unknown>>("push_file_sync_target", { id, name });

export const listFileVersions = (id: string) =>
  invoke<FileVersionListResult>("list_file_versions", { id });
export const readFileVersionContent = (id: string, version: number) =>
  invoke<FileContentResult>("read_file_version_content", { id, version });
export const restoreFileVersion = (id: string, version: number) =>
  invoke<Record<string, unknown>>("restore_file_version", { id, version });

// Native FIDO2 (CTAP2 over USB, bypasses browser WebAuthn API)
export const fido2NativeRegister = (username: string) =>
  invoke<void>("fido2_native_register", { username });
export const fido2NativeLogin = (username: string) =>
  invoke<Fido2LoginResponse>("fido2_native_login", { username });
export const fido2SubmitPin = (pin: string) =>
  invoke<void>("fido2_submit_pin", { pin });

// ── Cloud Storage Targets ─────────────────────────────────────────
//
// OAuth consent flow for OneDrive / Google Drive / Dropbox. The
// two-step split (start/complete) is so the frontend can drive the
// browser open itself via the Tauri shell plugin between commands —
// keeps the consent URL in the browser chrome a user can see and
// copy, rather than inside a Tauri webview popup.

export interface CloudTargetStartResult {
  sessionId: string;
  consentUrl: string;
}

export const cloudTargetStartConnect = (args: {
  target: "onedrive" | "gdrive" | "dropbox";
  clientId: string;
  clientSecret?: string;
  credentialsRef: string;
}) =>
  invoke<CloudTargetStartResult>("cloud_target_start_connect", args);

export const cloudTargetCompleteConnect = (args: {
  sessionId: string;
  timeoutSecs?: number;
}) => invoke<void>("cloud_target_complete_connect", args);

export const cloudTargetCancelConnect = (sessionId: string) =>
  invoke<void>("cloud_target_cancel_connect", { sessionId });

// Cloud Vault — embedded vault mode backed by a cloud target.

export interface CloudVaultStoredConfig {
  target: string;
  [key: string]: unknown;
}

export const setCloudVaultConfig = (args: {
  target: "s3" | "onedrive" | "gdrive" | "dropbox";
  config: Record<string, unknown>;
}) => invoke<void>("set_cloud_vault_config", { input: args });

export const clearCloudVaultConfig = () =>
  invoke<void>("clear_cloud_vault_config");

export const getCloudVaultConfig = () =>
  invoke<CloudVaultStoredConfig | null>("get_cloud_vault_config");

// ── Saved vault profiles ──────────────────────────────────────────
//
// The preferences file holds a list of saved vault profiles (Local
// / Remote / Cloud). The Get Started screen enumerates them and
// lets the user pick one, add a new one, or remove an existing one.

export type VaultSpec =
  | { kind: "local"; data_dir?: string | null; storage_kind: string }
  | { kind: "remote"; profile: RemoteProfile }
  | { kind: "cloud"; config: { target: string } & Record<string, unknown> };

export interface VaultProfile {
  id: string;
  name: string;
  spec: VaultSpec;
}

export interface VaultProfileList {
  vaults: VaultProfile[];
  lastUsedId: string | null;
}

export const listVaultProfiles = () =>
  invoke<VaultProfileList>("list_vault_profiles");

export const addVaultProfile = (args: {
  name: string;
  spec: VaultSpec;
  setDefault?: boolean;
}) => invoke<string>("add_vault_profile", args);

export const updateVaultProfile = (args: {
  id: string;
  name: string;
  spec: VaultSpec;
}) => invoke<void>("update_vault_profile", args);

export const removeVaultProfile = (id: string) =>
  invoke<void>("remove_vault_profile", { id });

export const setLastUsedVault = (id: string) =>
  invoke<void>("set_last_used_vault", { id });

export const clearLastUsedVault = () =>
  invoke<void>("clear_last_used_vault");

export const getVaultProfile = (id: string) =>
  invoke<VaultProfile>("get_vault_profile", { id });

// Add-vault helpers — suggestion + S3 credential save.

export const suggestCredentialsRefPath = (
  target: "s3" | "onedrive" | "gdrive" | "dropbox",
) => invoke<string>("suggest_credentials_ref_path", { target });

export const saveS3Credentials = (args: {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}) => invoke<string>("save_s3_credentials", { input: args });

export const getOAuthRedirectUri = () =>
  invoke<string>("get_oauth_redirect_uri");

/**
 * Shortcut for users who generated a token directly at the
 * provider's dev console (Dropbox has a "Generate" button for
 * this) — skips the redirect-URI round-trip entirely. Writes the
 * pasted token as the credentials_ref file the target will read.
 */
export const savePastedToken = (args: { target: "s3" | "onedrive" | "gdrive" | "dropbox"; token: string }) =>
  invoke<string>("save_pasted_token", args);

/**
 * Canonical default data directory for a local vault of the given
 * storage engine. Used by the Add Local Vault modal to pre-populate
 * the path field and for the "Reset to default" button.
 */
export const getDefaultLocalDataDir = (kind: "file" | "hiqlite") =>
  invoke<string>("get_default_local_data_dir", { kind });

// ── OIDC login (browser consent flow) ─────────────────────────────
//
/**
 * T590: the vault held an SSO login for its second factor. `mfaToken` is the
 * single-use, short-lived id the `v2/mfa/*` steps take; it is not a vault token.
 */
export interface SsoMfaChallenge {
  mount: string;
  mfaToken: string;
  /** Factors that can finish the login now, preferred first: `fido2`, `totp`. */
  factors: string[];
  /** Nothing is enrolled yet: register a security key, then sign with it. */
  needsEnrollment: boolean;
  username: string;
  expiresIn: number;
}

/** An SSO sign-in's outcome: a token, or (T590) a second factor still owed. */
export interface SsoLoginResult {
  token: string | null;
  policies: string[];
  mfa: SsoMfaChallenge | null;
}

/** T590: finish a held SSO login with a TOTP code. */
export const ssoMfaTotp = (mount: string, mfaToken: string, code: string) =>
  invoke<LoginResponse>("sso_mfa_totp", { mount, mfaToken, code });
/** T590: finish a held SSO login with an enrolled security key. */
export const ssoMfaFido2 = (mount: string, mfaToken: string) =>
  invoke<LoginResponse>("sso_mfa_fido2", { mount, mfaToken });
/** T590: enroll the first security key of a held SSO login; it must then sign. */
export const ssoMfaEnroll = (mount: string, mfaToken: string, label: string) =>
  invoke<{ factors: string[]; needsEnrollment: boolean }>("sso_mfa_enroll", { mount, mfaToken, label });

/**
 * An administrator registers a security key for an SSO user, with the key at
 * this machine (the `v2/mfa/admin/register/*` paths, ACL-gated).
 */
export const ssoUserRegisterKey = (mount: string, username: string, label: string) =>
  invoke<void>("sso_user_register_key", { mount, username, label });

/** The mount's FIDO2 relying party (`v2/mfa/config`). */
export interface SsoMfaRp {
  rp_id: string;
  rp_origin: string;
  rp_name: string;
}
/** The mount's relying party, or null when none is configured yet. */
export const ssoMfaRpRead = (mount: string) => invoke<SsoMfaRp | null>("sso_mfa_rp_read", { mount });
/** Set the mount's relying party; security keys cannot be registered without one. */
export const ssoMfaRpWrite = (mount: string, rpId: string, rpOrigin: string, rpName: string) =>
  invoke<void>("sso_mfa_rp_write", { mount, rpId, rpOrigin, rpName });

// Bridges the system browser to the vault's `oidc` auth backend.
// Three-command shape matches the Cloud Storage Targets flow so the
// frontend can shell-open the auth URL in the real browser between
// the start and complete calls.

export interface OidcLoginStartResult {
  sessionId: string;
  authUrl: string;
}

export const oidcLoginStart = (args: { mount: string; role?: string }) =>
  invoke<OidcLoginStartResult>("oidc_login_start", args);

export const oidcLoginComplete = (args: {
  sessionId: string;
  timeoutSecs?: number;
}) => invoke<SsoLoginResult>("oidc_login_complete", args);

export const oidcLoginCancel = (sessionId: string) =>
  invoke<void>("oidc_login_cancel", { sessionId });

// ── SSO test login ────────────────────────────────────────────────
//
// Same start call as a real login (`oidcLoginStart`), but completed with
// `oidcTestComplete`: the vault runs its real callback, the token it mints
// is revoked at once and the GUI is NOT signed in. Failures arrive inside
// the report (`ok: false` plus the failing step), not as a rejection.

export type SsoTestStatus = "ok" | "warn" | "fail" | "info";

export interface SsoTestStep {
  name: string;
  status: SsoTestStatus;
  detail: string;
}

export interface SsoTestReport {
  ok: boolean;
  steps: SsoTestStep[];
  display_name: string;
  role: string;
  subject: string;
  groups: string[];
  policies: string[];
  ttl_secs: number | null;
  metadata: Record<string, string>;
  token_revoked: boolean;
}

export const oidcTestComplete = (args: {
  sessionId: string;
  timeoutSecs?: number;
}) => invoke<SsoTestReport>("oidc_test_complete", args);

// ── SSO discovery + admin toggle ───────────────────────────────────
//
// The login page calls `listSsoProviders` unauthenticated — the
// backend's `sys/sso/providers` route is marked unauth. Zero results
// (either disabled or no SSO backends mounted) means the SSO tab
// should be hidden.

export interface SsoProvider {
  mount: string;
  name: string;
  kind: string;
}

export interface SsoProvidersResult {
  enabled: boolean;
  providers: SsoProvider[];
}

export const listSsoProviders = () =>
  invoke<SsoProvidersResult>("list_sso_providers");

export const getSsoSettings = () => invoke<boolean>("get_sso_settings");

export const setSsoSettings = (enabled: boolean) =>
  invoke<void>("set_sso_settings", { enabled });

// ── SSO admin (Settings page — root-token flow) ─────────────────────
//
// Drive mount + config + role as one unit so the admin never has to
// touch the raw `sys/auth/<mount>` / `auth/<mount>/config` /
// `auth/<mount>/role/<name>` surface. `client_secret_set` is the
// redacted-secret presence hint; the actual secret is never returned.

// ── OIDC shapes ─────────────────────────────────────────────────────

export interface OidcAdminConfig {
  kind: "oidc";
  discovery_url: string;
  client_id: string;
  client_secret_set: boolean;
  scopes: string[];
  allowed_redirect_uris: string[];
  /** Extra CA certificate(s) (PEM) trusted for this IdP (T493). */
  discovery_ca_pem: string;
  /** Reach this IdP over the legacy TLS 1.2 CBC client (T551). */
  discovery_legacy_tls: boolean;
  /** Whether the vault was built with that client; `null` if it does not say. */
  legacy_tls_available: boolean | null;
}

export interface OidcAdminRole {
  kind: "oidc";
  name: string;
  user_claim: string;
  groups_claim: string;
  bound_audiences: string[];
  bound_claims_json: string;
  policies: string[];
  token_ttl_secs: number;
}

export interface OidcAdminInputConfig {
  kind: "oidc";
  discovery_url: string;
  client_id: string;
  client_secret: string;
  scopes: string[];
  allowed_redirect_uris: string[];
  /** Sent on every save; an empty string clears the stored value. */
  discovery_ca_pem: string;
  /** Sent on every save, `false` included, so switching it off clears it. */
  discovery_legacy_tls: boolean;
}

// ── SAML shapes ─────────────────────────────────────────────────────

export interface SamlAdminConfig {
  kind: "saml";
  entity_id: string;
  acs_url: string;
  idp_sso_url: string;
  idp_slo_url: string;
  idp_metadata_url: string;
  idp_metadata_xml_set: boolean;
  idp_cert_set: boolean;
  allowed_redirect_uris: string[];
}

export interface SamlAdminRole {
  kind: "saml";
  name: string;
  bound_subjects: string[];
  bound_subjects_type: string;
  bound_attributes_json: string;
  attribute_mappings_json: string;
  groups_attribute: string;
  policies: string[];
  token_ttl_secs: number;
}

export interface SamlAdminInputConfig {
  kind: "saml";
  entity_id: string;
  acs_url: string;
  idp_sso_url: string;
  idp_slo_url: string;
  idp_metadata_url: string;
  idp_metadata_xml: string;
  idp_cert: string;
  allowed_redirect_uris: string[];
}

// ── Unions + provider ──────────────────────────────────────────────
//
// SsoAdminProvider is a discriminated union on `kind` so TS narrows
// both `config` and `role` correctly in consumer code (e.g.
// `p.kind === "oidc" ? p.config.discovery_url : …`). The wire
// format from Rust uses the same tagged-union shape via serde's
// `#[serde(tag = "kind")]` on `SsoProviderConfig` / `SsoAdminRole`,
// so the top-level `kind` and the nested `config.kind` always
// agree.

export type SsoProviderConfig = OidcAdminConfig | SamlAdminConfig;
export type SsoAdminRole = OidcAdminRole | SamlAdminRole;
export type SsoAdminInputConfig = OidcAdminInputConfig | SamlAdminInputConfig;

interface SsoAdminProviderBase {
  mount: string;
  display_name: string;
  default_role: string;
}

export interface SsoAdminProviderOidc extends SsoAdminProviderBase {
  kind: "oidc";
  config: OidcAdminConfig;
  role: OidcAdminRole | null;
}

export interface SsoAdminProviderSaml extends SsoAdminProviderBase {
  kind: "saml";
  config: SamlAdminConfig;
  role: SamlAdminRole | null;
}

export type SsoAdminProvider = SsoAdminProviderOidc | SsoAdminProviderSaml;

interface SsoAdminInputBase {
  mount: string;
  display_name: string;
  default_role: string;
}

export interface SsoAdminInputOidc extends SsoAdminInputBase {
  kind: "oidc";
  config: OidcAdminInputConfig;
  role: OidcAdminRole;
}

export interface SsoAdminInputSaml extends SsoAdminInputBase {
  kind: "saml";
  config: SamlAdminInputConfig;
  role: SamlAdminRole;
}

export type SsoAdminInput = SsoAdminInputOidc | SsoAdminInputSaml;

export interface SsoCallbackNode {
  /** Full callback URL to register with the IdP. */
  url: string;
  /** `scheme://host:port` the callback hangs off — a short label. */
  host: string;
  available: boolean;
  /** leader | follower | sealed | uninitialized | unreachable */
  state: string;
  rtt_ms: number;
}

export interface SsoCallbackHints {
  mode: string;
  suggested: string[];
  notes: string[];
  /** Per-node callback URLs + availability for a clustered remote
   *  deployment. Empty for embedded/loopback and single-node profiles. */
  nodes?: SsoCallbackNode[];
  /** One available node's callback URL — the node a login started now
   *  would complete on. `null` when nothing is reachable. */
  selected?: string | null;
}

export const ssoAdminList = () => invoke<SsoAdminProvider[]>("sso_admin_list");

export const ssoAdminGet = (mount: string) =>
  invoke<SsoAdminProvider>("sso_admin_get", { mount });

export const ssoAdminCreate = (input: SsoAdminInput) =>
  invoke<void>("sso_admin_create", { input });

export const ssoAdminUpdate = (input: SsoAdminInput) =>
  invoke<void>("sso_admin_update", { input });

export const ssoAdminDelete = (mount: string) =>
  invoke<void>("sso_admin_delete", { mount });

export const ssoAdminCallbackHints = (mount: string, kind: "oidc" | "saml") =>
  invoke<SsoCallbackHints>("sso_admin_callback_hints", { mount, kind });

// ── Exchange (Import / Export) ──────────────────────────────────────────────
//
// User-facing portable export of vault subsets, with optional Argon2id +
// XChaCha20-Poly1305 password-encrypted .bvx envelope. Distinct from the
// operator-level BVBK backup. See `features/import-export-module.md`.

/**
 * `selective` = the listed selectors; `full` = everything the caller can read
 * in the namespace the request targets; `all_namespaces` = that same full
 * sweep run once per namespace, root-only, with each tenant packed into its
 * own bundle inside the document.
 */
export type ExchangeScopeKind = "selective" | "full" | "all_namespaces";

export interface ExchangeScopeSelector {
  /** `mount` = one whole engine mount (`mount`); `engine_type` = every mount
   *  of an engine type such as `pki` (`engine`). */
  type: "kv_path" | "resource" | "asset_group" | "resource_group" | "mount" | "engine_type";
  mount?: string;
  path?: string;
  id?: string;
  engine?: string;
}

export interface ExchangeExportFile {
  /** Namespace path; `""` is the root namespace. */
  namespace: string;
  size_bytes: number;
  file_b64: string;
}

export interface ExchangeExportResult {
  /** Base64-encoded `.bvx` envelope (or plaintext JSON when format = "json").
   *  Empty for a split export — read `files` instead. */
  file_b64: string;
  size_bytes: number;
  format: string;
  /** One entry per namespace for a split export; empty otherwise. */
  files?: ExchangeExportFile[];
}

export interface ExchangePreviewItem {
  mount: string;
  path: string;
  classification: "new" | "identical" | "conflict";
}

export interface ExchangePreviewResult {
  token: string;
  expires_in_secs: number;
  total: number;
  new: number;
  identical: number;
  conflict: number;
  items: ExchangePreviewItem[];
  /** Non-fatal problems — e.g. the file carries data for a namespace this
   *  vault does not have, whose items will be skipped on apply. */
  warnings?: string[];
}

export interface ExchangeApplyResult {
  written: number;
  unchanged: number;
  skipped: number;
  renamed: number;
  warnings?: string[];
}

/**
 * `scopeKind: "full"` exports everything the caller can read (every KV mount,
 * resource, file blob, group, and non-KV engine subtree) and ignores the
 * `include` list — no selectors needed. `"all_namespaces"` does the same for
 * every namespace in the deployment, not just the one the session targets
 * (root only). `"selective"` (default) exports only the listed selectors.
 */
export const exchangeExport = (
  include: ExchangeScopeSelector[],
  format: "bvx" | "json",
  password?: string,
  allowPlaintext: boolean = false,
  comment?: string,
  scopeKind: ExchangeScopeKind = "selective",
  /** Restrict a fan-out export to these namespaces (`""` = root). Empty =
   *  all for `all_namespaces`, current namespace only for `selective`. */
  namespaces: string[] = [],
  /** One file per namespace instead of one combined file. */
  split: boolean = false,
) =>
  invoke<ExchangeExportResult>("exchange_export", {
    include,
    format,
    password: password ?? null,
    allowPlaintext,
    comment: comment ?? null,
    scopeKind,
    namespaces: namespaces.length ? namespaces : null,
    split: split || null,
  });

export const exchangePreview = (
  fileB64: string,
  format: "bvx" | "json",
  password?: string,
  allowPlaintext: boolean = false,
  /** Import only these namespaces out of the file (`""`/`root` = root). */
  namespaces: string[] = [],
  /** Import only these engine mounts (`pki/`, `secret/`). */
  mounts: string[] = [],
) =>
  invoke<ExchangePreviewResult>("exchange_preview", {
    fileB64,
    format,
    password: password ?? null,
    allowPlaintext,
    namespaces: namespaces.length ? namespaces : null,
    mounts: mounts.length ? mounts : null,
  });

export const exchangeApply = (
  token: string,
  conflictPolicy: "skip" | "overwrite" | "rename" = "skip",
) =>
  invoke<ExchangeApplyResult>("exchange_apply", {
    token,
    conflictPolicy,
  });

// ── Scheduled Exports ───────────────────────────────────────────────────────
//
// CRUD over recurring `.bvx` (or plaintext JSON) backups driven by cron.
// See `features/scheduled-exports.md`.

export type ScheduleFormat = "bvx" | "json";

export interface ScheduleDestinationLocalPath {
  kind: "local_path";
  path: string;
}
export type ScheduleDestination = ScheduleDestinationLocalPath;

export interface SchedulePasswordRefLiteral {
  kind: "literal";
  password: string;
}
export interface SchedulePasswordRefStaticSecret {
  kind: "static_secret";
  mount: string;
  path: string;
}
export type SchedulePasswordRef =
  | SchedulePasswordRefLiteral
  | SchedulePasswordRefStaticSecret;

export interface ScheduleScopeSpec {
  kind: ExchangeScopeKind;
  include: ExchangeScopeSelector[];
}

export interface Schedule {
  id: string;
  name: string;
  cron: string;
  format: ScheduleFormat;
  scope: ScheduleScopeSpec;
  destination: ScheduleDestination;
  password_ref: SchedulePasswordRef | null;
  allow_plaintext: boolean;
  comment: string | null;
  created_at: string;
  updated_at: string;
  enabled: boolean;
}

export interface ScheduleInput {
  name: string;
  cron: string;
  format: ScheduleFormat;
  scope: ScheduleScopeSpec;
  destination: ScheduleDestination;
  password_ref: SchedulePasswordRef | null;
  allow_plaintext: boolean;
  comment: string | null;
  enabled: boolean;
}

export interface RunRecord {
  schedule_id: string;
  run_at: string;
  status: "success" | "failed";
  bytes_written: number;
  destination: ScheduleDestination;
  error: string | null;
}

export const scheduledExportsList = () =>
  invoke<{ schedules: Schedule[] }>("scheduled_exports_list").then((r) => r.schedules);

export const scheduledExportsCreate = (input: ScheduleInput) =>
  invoke<Schedule>("scheduled_exports_create", { input });

export const scheduledExportsUpdate = (id: string, input: ScheduleInput) =>
  invoke<Schedule>("scheduled_exports_update", { id, input });

export const scheduledExportsDelete = (id: string) =>
  invoke<void>("scheduled_exports_delete", { id });

export const scheduledExportsRuns = (id: string) =>
  invoke<{ runs: RunRecord[] }>("scheduled_exports_runs", { id }).then((r) => r.runs);

export const scheduledExportsRunNow = (id: string) =>
  invoke<RunRecord>("scheduled_exports_run_now", { id });

// Backup files produced by a schedule's runs, discovered on disk in the
// schedule's local destination directory. In embedded mode this is the GUI
// host's disk; in remote mode the server enumerates its own filesystem.
export interface BackupFile {
  name: string;
  size_bytes: number;
  /** RFC3339 last-modified timestamp, when the platform reports one. */
  modified: string | null;
  format: ScheduleFormat;
  /**
   * Cluster node holding the file, from the replicated backup catalog. Every
   * node runs the scheduler but they share one set of run records, so a cron
   * instant is claimed by whichever node reaches it first and only that node
   * has the bytes. Empty/undefined on a single-node or embedded vault.
   */
  node_id?: number | null;
  node_name?: string;
  api_addr?: string | null;
  /** File is on the answering node — restorable without a cross-node fetch. */
  local?: boolean;
  /** False when a catalog record's file has vanished from its owning node. */
  present?: boolean;
}

export interface BackupListResult {
  /** The destination directory as resolved on the answering node. */
  dir: string;
  files: BackupFile[];
}

export const scheduledExportsBackupsList = (id: string) =>
  invoke<BackupListResult>("scheduled_exports_backups_list", { id });

export interface RestoreItem {
  mount: string;
  path: string;
  classification: "new" | "identical" | "conflict";
}

// Outcome of a restore. On a dry-run the new/identical/conflict counts and
// items describe the classification; on a real apply the
// written/unchanged/skipped/renamed counts describe what was written.
export interface RestoreResult {
  dry_run: boolean;
  total: number;
  new: number;
  identical: number;
  conflict: number;
  written: number;
  unchanged: number;
  skipped: number;
  renamed: number;
  items: RestoreItem[];
}

/**
 * Restore one of a schedule's backup files into the vault. Reading the file
 * and writing the items both happen on the vault host (in-process when
 * embedded, server-side when remote), so a remote restore never round-trips
 * the backup through the GUI. `dryRun` classifies without writing.
 */
export const scheduledExportsRestore = (args: {
  id: string;
  filename: string;
  password?: string;
  allowPlaintext?: boolean;
  conflictPolicy?: "skip" | "overwrite" | "rename";
  dryRun: boolean;
}) =>
  invoke<RestoreResult>("scheduled_exports_restore", {
    id: args.id,
    filename: args.filename,
    password: args.password,
    allowPlaintext: args.allowPlaintext,
    conflictPolicy: args.conflictPolicy,
    dryRun: args.dryRun,
  });

// ── Plugins (admin) ───────────────────────────────────────────────────────
//
// WASM plugin catalog management. See `features/plugin-system.md`.
// Backend: `crate::plugins::PluginCatalog` + `WasmRuntime` via the
// `plugins_*` Tauri commands.

export interface PluginCapabilities {
  log_emit: boolean;
  storage_prefix: string | null;
  audit_emit: boolean;
  allowed_keys: string[];
  allowed_hosts: string[];
  /** ABI 1.3: the host adds an attested `caller` block to every envelope. */
  caller_identity?: boolean;
  /** ABI 1.3: `"entity"` confines `bv.storage_*` to the caller's entity. */
  storage_scope?: "plugin" | "entity";
  /** ABI 1.3: declares the plugin a connect-time credential provider. */
  credential_provider?: PluginCredentialProviderCap | null;
  /** ABI 1.4: the caller-bound SQL target / authorize / MFA-ticket host calls (needs the `sql-gate` grant). */
  sql_gate?: boolean;
  /** ABI 1.4: credential kinds the plugin may ask the host to release (needs the `resource-credentials` grant). */
  resource_credentials?: string[];
  /** ABI 1.4: the GUI renders its SQL workspace against this plugin; grants no authority. */
  sql_console?: boolean;
  /** Extensibility v2 app-module capabilities (absent for v1 plugins). */
  app?: {
    dynamic_menus?: boolean;
    windows?: { max_open: number };
    api_paths?: string[];
    net?: { hosts: string[]; https_only?: boolean } | null;
  };
  /** ABI 1.5, `secret/dynamic` only (T62): the host-owned dynamic-secret gates. */
  dynamic_lease_register?: boolean;
  dynamic_audit_emit?: boolean;
  dynamic_pool_checkout?: boolean;
}

/** `plugin_type` of a dynamic-secret engine plugin (features/dynamic-secrets.md). */
export const PLUGIN_TYPE_DYNAMIC = "secret/dynamic";

export interface PluginManifest {
  name: string;
  version: string;
  plugin_type: string;
  /** `secret/dynamic` only: `database`, `aws`, `gcp`, `azure` or `ssh`. */
  engine_type?: string | null;
  /** "wasm" or "process" — Phase 2 lights up out-of-process plugins. */
  runtime: "wasm" | "process";
  abi_version: string;
  /** SHA-256 of the binary, hex-encoded. */
  sha256: string;
  size: number;
  capabilities: PluginCapabilities;
  description: string;
  /** Operator-configurable knobs declared by the plugin author. */
  config_schema?: PluginConfigField[];
  /**
   * Hex ML-DSA-65 publisher signature, present on signed `.bvplugin`
   * bundles (produced by `make plugins-sign`). Must be forwarded to the
   * host unchanged — the host re-derives the canonical signing message
   * and verifies it against the `signing_key` publisher. Empty/omitted
   * for unsigned plugins.
   */
  signature?: string;
  /** Publisher identifier the signature was made with; must match the host allowlist. */
  signing_key?: string;
  /**
   * Extensibility v1: reference to the plugin's `surface.json` (menus /
   * pages / forms), when it ships one. Present on parsed bundles;
   * forwarded to the host at registration.
   */
  surface?: PluginSurfaceRef;
  /**
   * Extensibility v1/v2: client-side assets the plugin ships. Today the
   * relevant kind is `"app-module"` — the app-module WASM re-declared so
   * the host can content-address and serve it to the Tauri runtime. Its
   * `sha256`/`size` are stamped to match the embedded binary.
   */
  client_assets?: PluginClientAsset[];
}

/** Extensibility v1: pointer to a plugin's `surface.json`. */
export interface PluginSurfaceRef {
  schema_version: number;
  sha256: string;
  size: number;
}

/** Extensibility v1/v2: one declared client-side asset. */
export interface PluginClientAsset {
  name: string;
  kind: string;
  sha256: string;
  size: number;
}

/** One uploaded client asset: declared name + base64 bytes. */
export interface PluginRegisterAsset {
  name: string;
  bytes_b64: string;
}

export interface PluginInvokeResult {
  status: "success" | "plugin_error";
  plugin_status_code: number;
  fuel_consumed: number;
  response_b64: string;
}

export const pluginsList = () =>
  invoke<{ plugins: PluginManifest[] }>("plugins_list").then((r) => r.plugins);

/** The catalog narrowed to one `plugin_type` (`GET /v2/sys/plugins?kind=…`). */
export const pluginsListByKind = (kind: string) =>
  invoke<{ plugins: PluginManifest[] }>("plugins_list_by_kind", { kind }).then(
    (r) => r.plugins,
  );

// ── Leases and dynamic secrets (T62) ─────────────────────────────────────
//
// `features/dynamic-secrets.md` Phase 5, `docs/api.md` § Leases. The host has
// no listing of live leases; only `revoke_failed` ones are listed.

/** One lease the host failed to revoke. State only, never the lease's data. */
export interface RevokeFailedLease {
  lease_id: string;
  path: string;
  issue_time: string | null;
  expire_time: string | null;
  attempts: number;
  max_attempts: number;
  exhausted: boolean;
  first_failed_at: string | null;
  last_failed_at: string | null;
  /** Absent once the retries are exhausted. */
  next_attempt_at: string | null;
  /** Already cut to 256 characters by the host. */
  last_error: string;
  origin: string;
}

/** `lease_duration` / `renewable` are null when the host did not report them. */
export interface LeaseRenewResult {
  lease_id: string;
  lease_duration: number | null;
  renewable: boolean | null;
}

export const leasesListRevokeFailed = () =>
  invoke<RevokeFailedLease[]>("leases_list_revoke_failed");

export const leasesForceClearRevokeFailed = (leaseId: string) =>
  invoke<void>("leases_force_clear_revoke_failed", { leaseId });

export const leasesRenew = (leaseId: string, increment?: number) =>
  invoke<LeaseRenewResult>("leases_renew", { leaseId, increment: increment ?? null });

export const leasesRevoke = (leaseId: string) =>
  invoke<void>("leases_revoke", { leaseId });

/** A credential from `<mount>/creds/<role>`: shown once, never stored. */
export interface DynamicCredsResult {
  data: Record<string, unknown>;
  lease_id: string | null;
  lease_duration: number | null;
  renewable: boolean | null;
  /** Served from the credential cache: the lease is shared. */
  cache_hit: boolean;
  warnings: string[];
}

export const dynamicListRoles = (mount: string) =>
  invoke<string[]>("dynamic_list_roles", { mount });

export const dynamicGenerateCreds = (mount: string, role: string) =>
  invoke<DynamicCredsResult>("dynamic_generate_creds", { mount, role });

export const pluginsGetAcceptUnsigned = () =>
  invoke<boolean>("plugins_get_accept_unsigned");

export const pluginsSetAcceptUnsigned = (on: boolean) =>
  invoke<boolean>("plugins_set_accept_unsigned", { on });

/**
 * Map from publisher identifier → hex-encoded ML-DSA-65 public key.
 * The host validates length + hex on `plugins_set_publishers`, so the
 * GUI just round-trips strings.
 */
export const pluginsGetPublishers = () =>
  invoke<Record<string, string>>("plugins_get_publishers");

export const pluginsSetPublishers = (publishers: Record<string, string>) =>
  invoke<void>("plugins_set_publishers", { publishers });

export const pluginsGet = (name: string) =>
  invoke<PluginManifest | null>("plugins_get", { name });

export const pluginsRegister = (
  manifest: PluginManifest,
  binaryB64: string,
  clientAssetsB64: PluginRegisterAsset[] = [],
  surfaceB64?: string,
) =>
  invoke<PluginManifest>("plugins_register", {
    input: {
      manifest,
      binary_b64: binaryB64,
      client_assets_b64: clientAssetsB64,
      surface_b64: surfaceB64 ?? null,
    },
  });

export const pluginsDelete = (name: string) =>
  invoke<void>("plugins_delete", { name });

export const pluginsInvoke = (name: string, inputB64?: string, fuel?: number) =>
  invoke<PluginInvokeResult>("plugins_invoke", {
    name,
    inputB64: inputB64 ?? null,
    fuel: fuel ?? null,
  });

/** Read a file from the user's local filesystem and return its bytes
 * as base64. Used by flows like PKI Import XCA where the plugin can
 * run on a remote server but the file lives on the client machine. */
export const readLocalFileB64 = (path: string) =>
  invoke<string>("read_local_file_b64", { path });

// ── Plugin config ──────────────────────────────────────────────────────────
//
// Plugins declare a `config_schema` in their manifest; operators set
// values via the GUI Configure modal; the host persists at
// `core/plugins/<name>/config`; the plugin reads at run time via
// `bv.config_get`.

export type PluginConfigFieldKind = "string" | "int" | "bool" | "secret" | "select";

/**
 * Conditional requirement declared by the plugin: the field is
 * mandatory whenever `field`'s effective value (the current value, or
 * the schema default when unset) is one of `equals`. Lets a multi-mode
 * plugin — e.g. the email channel's smtp / office365 split — mark only
 * the fields the selected mode actually needs.
 */
export interface PluginConfigCondition {
  field: string;
  equals: string[];
}

export interface PluginConfigField {
  name: string;
  kind: PluginConfigFieldKind;
  label?: string | null;
  description?: string | null;
  required?: boolean;
  default?: string | null;
  options?: string[];
  required_if?: PluginConfigCondition | null;
}

export interface PluginConfigResult {
  schema: PluginConfigField[];
  /** Map of name → string value. Secret-kind fields show as `"<set>"` if populated. */
  values: Record<string, string>;
}

export const pluginsGetConfig = (name: string) =>
  invoke<PluginConfigResult>("plugins_get_config", { name });

export const pluginsSetConfig = (name: string, values: Record<string, string>) =>
  invoke<void>("plugins_set_config", { name, values });

// ── Plugin reload + versioning (Phase 3) ─────────────────────────────────

export interface PluginVersionsResult {
  versions: PluginManifest[];
  active: string | null;
}

export interface PluginReloadResult {
  name: string;
  active_version: string;
  sha256: string;
  cache_entries_evicted: number;
}

export const pluginsVersions = (name: string) =>
  invoke<PluginVersionsResult>("plugins_versions", { name });

export const pluginsActivateVersion = (name: string, version: string) =>
  invoke<void>("plugins_activate_version", { name, version });

export const pluginsDeleteVersion = (name: string, version: string) =>
  invoke<void>("plugins_delete_version", { name, version });

export const pluginsReload = (name: string) =>
  invoke<PluginReloadResult>("plugins_reload", { name });

// Phase 5.12 — per-plugin metrics for the GUI panel.
export interface PluginMetricsSnapshot {
  plugin: string;
  invokes_success: number;
  invokes_plugin_error: number;
  invokes_runtime_error: number;
  fuel_consumed_total: number;
  invoke_duration_count: number;
  invoke_duration_sum_secs: number;
}

export const pluginsMetrics = () =>
  invoke<{ snapshots: PluginMetricsSnapshot[] }>("plugins_metrics").then(
    (r) => r.snapshots,
  );

// ── Plugin Extensibility v1: surface manifest + dispatch ─────────
//
// The active-surface bundle drives dynamic GUI extension: each
// plugin contributes menus + pages + forms via a `surface.json`
// shipped in its bundle. The renderer (gui/src/components/surface/)
// fetches the bundle on login and dispatches form submits / row
// actions through `pluginSurfaceDispatch`, which is a thin shell
// over the existing backend.handle({op, path, body}).

export type SurfaceOp = "read" | "write" | "delete" | "list";
export type SurfaceSection = "secrets" | "sharing" | "admin" | "settings";

/** Highest surface `schema_version` this GUI renders (mirrors
 *  `bv_plugin_surface::CURRENT_SCHEMA_VERSION`). A page from a newer
 *  surface is not rendered: its keys would be dropped on the way here,
 *  so it would render as something else. v2 adds modal forms, table
 *  actions and row actions that open a form. */
export const SUPPORTED_SURFACE_SCHEMA_VERSION = 2;

export interface SurfaceBinding {
  op: SurfaceOp;
  path: string;
}

export interface SurfaceMenu {
  id: string;
  label: string;
  icon?: string;
  section: SurfaceSection;
  route: string;
  min_policy?: string;
  /** Extensibility v2: optional badge text (e.g. a pending count) a
   *  dynamic menu can attach. Ignored on static menus. */
  badge?: string;
}

/** Extensibility v2: a menu a plugin app module created at runtime via
 *  `bvx.menu_upsert`, pushed to the frontend on the `plugin-menus-updated`
 *  event. Same shape as a static `SurfaceMenu` plus the owning `plugin`. */
export interface DynamicMenu extends SurfaceMenu {
  plugin: string;
}

export interface SurfaceColumn {
  field: string;
  label: string;
}

export interface SurfaceRowAction {
  label: string;
  /** The operation the action issues; a `read` that prefills the form
   *  when `open_form` is set. */
  binding: SurfaceBinding;
  confirm?: boolean;
  /** Schema v2: open a modal form for the row instead of issuing
   *  `binding` as the action. */
  open_form?: SurfaceOpenForm | null;
}

/** Schema v2: which modal form a row action opens — `form` for every
 *  row, or the row's `select_by` field looked up in `forms_by_value`. */
export interface SurfaceOpenForm {
  form?: string;
  select_by?: string;
  forms_by_value?: Record<string, string>;
}

/** Schema v2: a button shown with a table that opens a modal form; with
 *  several `forms` the modal first asks which one. */
export interface SurfaceTableAction {
  label: string;
  forms: string[];
  prompt?: string;
}

export interface SurfaceTable {
  kind: "table";
  id: string;
  binding: SurfaceBinding;
  columns: SurfaceColumn[];
  row_actions?: SurfaceRowAction[];
  empty_text?: string;
  /** Schema v2: toolbar buttons that open modal forms. */
  actions?: SurfaceTableAction[];
  /** Extensibility v2 (Phase 3): in a plugin window, refresh from
   *  `plugin-window-data-<handle>` events instead of polling. */
  subscribe?: boolean;
}

export interface SurfaceSubmit {
  label: string;
  binding: SurfaceBinding;
}

export interface SurfaceForm {
  kind: "form";
  id: string;
  title?: string;
  schema: Record<string, unknown>;
  submit: SurfaceSubmit;
  hook?: string;
  /** Schema v2: `modal` keeps the form off the page until a table action
   *  or a row action opens it. Absent means inline. */
  presentation?: "inline" | "modal";
}

export interface SurfaceDetailField {
  field: string;
  label: string;
  live?: boolean;
}

export interface SurfaceDetail {
  kind: "detail";
  id: string;
  binding: SurfaceBinding;
  fields: SurfaceDetailField[];
  /** Extensibility v2 (Phase 3): in a plugin window, refresh from
   *  `plugin-window-data-<handle>` events instead of the `live` poll. */
  subscribe?: boolean;
}

export type SurfaceComponent = SurfaceTable | SurfaceForm | SurfaceDetail;

export interface SurfacePage {
  route: string;
  title: string;
  components: SurfaceComponent[];
}

export interface SurfaceManifest {
  schema_version: number;
  title: string;
  icon?: string;
  menus?: SurfaceMenu[];
  pages?: SurfacePage[];
  config_form?: SurfaceForm | null;
}

export interface ActiveSurfaceEntry {
  plugin: string;
  version: string;
  mount: string;
  surface: SurfaceManifest;
  /// `[asset_name, sha256]` pairs.
  assets: [string, string][];
  /** Extensibility v2: live admin network grant (hosts only). */
  grant?: { net_hosts: string[] } | null;
  /** Extensibility v2: app-module descriptor when the plugin ships one. */
  app_module?: {
    asset_name: string;
    sha256: string;
    dynamic_menus: boolean;
    windows_max_open: number;
    api_paths: string[];
  } | null;
}

export interface ActiveSurfaceBundle {
  etag: string;
  entries: ActiveSurfaceEntry[];
}

export const pluginSurfacesRefresh = () =>
  invoke<{ bundle: ActiveSurfaceBundle }>("plugin_surfaces_refresh").then(
    (r) => r.bundle,
  );

export const pluginSurfaceAsset = (plugin: string, version: string, sha256: string) =>
  invoke<{ bytes_b64: string | null }>("plugin_surface_asset", {
    args: { plugin, version, sha256 },
  }).then((r) => r.bytes_b64);

export const pluginSurfaceDispatch = (
  op: SurfaceOp,
  path: string,
  mount: string,
  params: Record<string, string> = {},
  body?: Record<string, unknown>,
) =>
  invoke<{ data: Record<string, unknown> | null }>("plugin_surface_dispatch", {
    args: { op, path, mount, params, body: body ?? null },
  }).then((r) => r.data);

/** Same dispatch, also returning the warnings the plugin attached to a
 *  successful response (shown by modal forms after a save). */
export const pluginSurfaceDispatchWithWarnings = (
  op: SurfaceOp,
  path: string,
  mount: string,
  params: Record<string, string> = {},
  body?: Record<string, unknown>,
) =>
  invoke<{ data: Record<string, unknown> | null; warnings?: string[] }>(
    "plugin_surface_dispatch",
    { args: { op, path, mount, params, body: body ?? null } },
  ).then((r) => ({
    data: r?.data ?? null,
    warnings: Array.isArray(r?.warnings)
      ? r.warnings.filter((w): w is string => typeof w === "string")
      : [],
  }));

/**
 * Run one form-hook export inside the Tauri-side wasmtime sandbox.
 * The hook bytes are resolved through the existing surface cache
 * (content-addressed by `sha256`), so a hot cache short-circuits
 * the round-trip. `inputJson` and the returned `outputJson` are
 * raw JSON strings — the caller `JSON.parse`s on the way out so
 * the GUI doesn't need to know each hook's response shape.
 *
 * Plugin Extensibility v1, Phase 4.
 */
export const pluginSurfaceHook = (
  plugin: string,
  version: string,
  sha256: string,
  exportName: string,
  inputJson: string,
) =>
  invoke<{ output_json: string }>("plugin_surface_hook", {
    args: { plugin, version, sha256, export: exportName, inputJson },
  }).then((r) => r.output_json);

/**
 * One iteration of the active-surface long-poll. Calls the Tauri
 * `plugin_surface_watch_tick` command, which blocks for up to ~25 s
 * on the server before returning. Resolves with `{ updated: true,
 * bundle }` when the operator activates a new plugin version, or
 * `{ updated: false }` on timeout / no change. The caller drives
 * the loop — typically the plugin-surfaces store while the user is
 * signed in. Plugin Extensibility v1, Phase 5.
 */
export const pluginSurfaceWatchTick = () =>
  invoke<{ updated: boolean; bundle: ActiveSurfaceBundle | null }>(
    "plugin_surface_watch_tick",
  );

// ── Plugin App Extensions v2 (Phases 2/3) ────────────────────────────

/** Notify a plugin's app module that the user clicked one of its
 *  dynamic menus, so it can react (`bvx_menu_click`) — e.g. open a
 *  window or refresh a badge. */
export const pluginAppMenuClick = (plugin: string, menuId: string) =>
  invoke<void>("plugin_app_menu_click", { plugin, menuId });

export interface AppModuleStatus {
  plugin: string;
  version: string;
  menu_count: number;
  errored: string | null;
}

/** Per-plugin app-module runtime state for the Plugins admin page. */
export const pluginAppStatus = () =>
  invoke<AppModuleStatus[]>("plugin_app_status");

// ── Admin network grants (Phase 5) ───────────────────────────────────

export interface PluginNetGrant {
  hosts: string[];
  granted_by: string;
  granted_at: string;
  capability_sha256: string;
}

export interface PluginGrantsInfo {
  /** Stored grant (or null when never granted). */
  net: PluginNetGrant | null;
  /** Whether the stored grant still matches the active manifest request. */
  live: boolean;
  /** Hosts the manifest requests — shown verbatim in the consent UI. */
  requested_net_hosts: string[];
}

export const pluginGetGrants = (name: string) =>
  invoke<PluginGrantsInfo>("plugins_get_grants", { name });

/** Authorize (create/replace) the network grant. `hosts` must be a
 *  subset of the manifest's requested hosts — the server refuses a
 *  superset. */
export const pluginSetGrants = (name: string, hosts: string[]) =>
  invoke<void>("plugins_set_grants", { name, hosts });

export const pluginDeleteGrants = (name: string) =>
  invoke<void>("plugins_delete_grants", { name });

// ── Credential-provider grant (ABI 1.3) ──────────────────────────────

export interface PluginCredentialProviderCap {
  display_name: string;
  selection: "operator";
  protocols: string[];
  secret_kinds: string[];
}

export interface PluginProviderGrantInfo {
  /** The manifest's `credential_provider` block, or null if it has none. */
  requested: PluginCredentialProviderCap | null;
  /** The plugin also requests network egress; the consent panel warns. */
  requests_network: boolean;
  grant: { granted_by: string; granted_at: string; capability_sha256: string } | null;
  /** The stored grant still matches the active manifest's block. */
  live: boolean;
}

export const pluginGetProviderGrant = (name: string) =>
  invoke<PluginProviderGrantInfo>("plugins_get_provider_grant", { name });

export const pluginSetProviderGrant = (name: string) =>
  invoke<void>("plugins_set_provider_grant", { name });

export const pluginDeleteProviderGrant = (name: string) =>
  invoke<void>("plugins_delete_provider_grant", { name });

// ── SQL browser: ABI 1.4 grants, write gate, privileges (features/sql-browser.md) ──

/** The two ABI 1.4 grants, by their route segment under `grants/`. */
export type PluginSqlGrantKind = "sql-gate" | "resource-credentials";

export interface PluginSqlGrantInfo {
  /** The active manifest requests this capability. */
  requested: boolean;
  /** SHA-256 of the manifest's whole `[capabilities]` block; approvals are pinned to it. */
  capability_sha256: string;
  grant: { v: number; granted_by: string; granted_at: string; capability_sha256: string } | null;
  /** The stored approval still matches the active manifest. */
  live: boolean;
}

export const pluginGetSqlGrant = (name: string, kind: PluginSqlGrantKind) =>
  invoke<PluginSqlGrantInfo>("plugins_get_sql_grant", { name, kind });

export const pluginSetSqlGrant = (name: string, kind: PluginSqlGrantKind) =>
  invoke<void>("plugins_set_sql_grant", { name, kind });

export const pluginDeleteSqlGrant = (name: string, kind: PluginSqlGrantKind) =>
  invoke<void>("plugins_delete_sql_grant", { name, kind });

/** `GET v2/sys/policy-schema`: may `sql_*` be written yet, and which node says no. */
export const policySchemaStatus = () =>
  invoke<import("./sqlPrivileges").PolicySchemaStatus>("policy_schema_status");

/** The caller's own effective SQL capabilities on a database resource (display only). */
export const resourceSqlPrivileges = (resource: string, objects?: string[]) =>
  invoke<import("./sqlPrivileges").SqlPrivileges>("resource_sql_privileges", { resource, objects });

// ── Entity-scoped plugin data: counts only (features/self-accounts.md Phase 5) ──

export interface PluginEntityUsage {
  entity_id: string;
  /** The entity's name from the identity store, when it has one. */
  display_name?: string | null;
  /** Records (`accounts/<id>/meta`) this entity holds. A count, never content. */
  accounts: number;
}

export interface PluginEntityDataUsage {
  entities: PluginEntityUsage[];
  total_accounts: number;
  total_entities: number;
  /** Automatic purges that failed and wait for a retry (any plugin). */
  pending_purges: number;
}

/** `GET v2/sys/plugins/<name>/entity-data`: per-user record counts for an
 *  entity-scoped plugin. Admin-only; lists keys and reads no value. */
export const pluginEntityDataUsage = (name: string) =>
  invoke<PluginEntityDataUsage>("plugins_entity_data_usage", { name });

/** `DELETE v2/sys/plugins/<name>/entity-data/<entity_id>`: purge one user's
 *  data under this plugin (offboarding). Also retries pending automatic purges. */
export const pluginPurgeEntityData = (name: string, entityId: string) =>
  invoke<void>("plugins_purge_entity_data", { name, entityId });

export interface PluginNetCall {
  at_unix_ms: number;
  method: string;
  host: string;
  status: number | null;
  bytes: number;
  outcome: string;
}

/** The plugin's `bvx.net_http` call ring buffer (last 100). */
export const pluginAppNetCalls = (plugin: string) =>
  invoke<PluginNetCall[]>("plugin_app_net_calls", { plugin });

// ── PKI Secret Engine ─────────────────────────────────────────────

export const pkiListMounts = () => invoke<PkiMountInfo[]>("pki_list_mounts");
export const pkiEnableMount = (path: string) => invoke<void>("pki_enable_mount", { path });
/** Unmount (delete) the PKI engine at `path`. Destroys all data in the mount. */
export const pkiDisableMount = (path: string) => invoke<void>("pki_disable_mount", { path });

export const pkiListIssuers = (mount: string) =>
  invoke<PkiIssuerListResult>("pki_list_issuers", { mount });
export const pkiReadIssuer = (mount: string, reference: string) =>
  invoke<PkiIssuerDetail>("pki_read_issuer", { mount, reference });
export const pkiRenameIssuer = (mount: string, reference: string, newName: string) =>
  invoke<void>("pki_rename_issuer", { mount, reference, newName });
export const pkiSetIssuerUsages = (mount: string, reference: string, usages: string[]) =>
  invoke<void>("pki_set_issuer_usages", { mount, reference, usages });
/** `POST v2/<mount>/issuer/<ref>/renew`: re-issue the issuer's CA certificate
 *  for the same key and subject. Omit `ttl` to keep the current validity span. */
export const pkiRenewIssuer = (mount: string, reference: string, ttl?: string) =>
  invoke<PkiIssuerRenewResult>("pki_renew_issuer", { mount, reference, ttl: ttl || null });
export const pkiDeleteIssuer = (mount: string, reference: string) =>
  invoke<void>("pki_delete_issuer", { mount, reference });
export const pkiReadDefaultIssuer = (mount: string) =>
  invoke<PkiDefaultIssuer>("pki_read_default_issuer", { mount });
export const pkiSetDefaultIssuer = (mount: string, reference: string) =>
  invoke<void>("pki_set_default_issuer", { mount, reference });

export const pkiGenerateRoot = (request: PkiGenerateRootRequest) =>
  invoke<PkiRootResult>("pki_generate_root", { request });
export const pkiGenerateIntermediate = (request: PkiGenerateIntermediateRequest) =>
  invoke<PkiIntermediateResult>("pki_generate_intermediate", { request });
export const pkiSetSignedIntermediate = (request: PkiSetSignedIntermediateRequest) =>
  invoke<PkiSetSignedResult>("pki_set_signed_intermediate", { request });
export const pkiSignIntermediate = (request: PkiSignIntermediateRequest) =>
  invoke<PkiSignIntermediateResult>("pki_sign_intermediate", { request });

// ── External-signing CSR flow (`pki/csr/*`) ──────────────────────────

export interface PkiCsrGenerateRequest {
  mount: string;
  role: string;
  common_name: string;
  alt_names?: string;
  ip_sans?: string;
  /** rfc822Name SANs to request. Requires `role.allow_email_sans`. */
  email_sans?: string;
  /** Subject Organization, for roles that leave `organization` empty. */
  organization?: string;
  key_ref?: string;
  exported?: boolean;
}

export interface PkiCsrGenerateResult {
  csr_id: string;
  csr: string;
  key_id: string;
  role: string;
  common_name: string;
  private_key: string | null;
  private_key_type: string | null;
}

export interface PkiCsrPending {
  csr_id: string;
  role: string;
  key_id: string;
  common_name: string;
  csr: string;
  created_at: number;
}

/** One page of pending-CSR summaries. The CSR PEM is fetched on demand. */
export interface PkiCsrSummary {
  csr_id: string;
  role: string;
  key_id: string;
  common_name: string;
  created_at: number;
}

export interface PkiCsrSummaryPage {
  records: PkiCsrSummary[];
  total: number;
  next: string;
}

export interface PkiCsrSetSignedRequest {
  mount: string;
  csr_id: string;
  certificate: string;
}

export interface PkiCsrSetSignedResult {
  serial_number: string;
  not_after: number;
  key_id: string;
  source: string;
  is_orphaned: boolean;
}

export const pkiCsrGenerate = (request: PkiCsrGenerateRequest) =>
  invoke<PkiCsrGenerateResult>("pki_csr_generate", { request });
export const pkiCsrList = (mount: string) =>
  invoke<string[]>("pki_csr_list", { mount });
/**
 * One page of pending-CSR summaries. Replaces `pkiCsrList` followed by a
 * `pkiCsrRead` per ID. The CSR PEM is not included — the row's copy action
 * reads the single record on demand.
 */
export const pkiCsrListInfo = (mount: string, after?: string, limit?: number) =>
  invoke<PkiCsrSummaryPage>("pki_csr_list_info", {
    mount,
    after: after ?? null,
    limit: limit ?? null,
  });
export const pkiCsrRead = (mount: string, csrId: string) =>
  invoke<PkiCsrPending | null>("pki_csr_read", { mount, csrId });
export const pkiCsrDelete = (mount: string, csrId: string) =>
  invoke<void>("pki_csr_delete", { mount, csrId });
export const pkiCsrSetSigned = (request: PkiCsrSetSignedRequest) =>
  invoke<PkiCsrSetSignedResult>("pki_csr_set_signed", { request });

// ── Inbound sign requests (`pki/sign-request/*`) ─────────────────────
//
// The mirror of the outgoing `pki/csr/*` flow above: a CSR generated
// elsewhere, parked while an operator decides how — or whether — to sign
// it. See features/pki-inbound-sign-requests.md.

export type PkiSignRequestStatus = "pending" | "signed" | "rejected";

export interface PkiSignRequest {
  request_id: string;
  status: PkiSignRequestStatus | string;
  subject_dn: string;
  common_name: string;
  dns_sans: string[];
  ip_sans: string[];
  /** rfc822Name SANs the CSR asks for. Optional: a vault older than the
   *  S/MIME work omits it, and the field is absent from records imported
   *  before it existed. */
  email_sans?: string[];
  /** `rsa-2048` | `ec-p256` | `ml-dsa-65` | … — presentation only. */
  key_description: string;
  /** SHA-256 of the DER SubjectPublicKeyInfo, lower-case hex. */
  spki_sha256: string;
  requester: string;
  notes: string;
  suggested_role: string;
  created_at: number;
  imported_by: string;
  decided_at: number;
  decided_by: string;
  reject_reason: string;
  sign_mode: string;
  role: string;
  serial_number: string;
  issuer_id: string;
  /** Present on read; empty in summaries. */
  csr: string;
  /** Present once approved. */
  certificate: string;
}

export interface PkiSignRequestImportRequest {
  mount: string;
  csr: string;
  requester?: string;
  notes?: string;
  suggested_role?: string;
  /** Accept a CSR whose public key already has a pending request. */
  allow_duplicate?: boolean;
}

/** Shared body for preflight and approve. On preflight, omitting both
 *  `mode` and `role` evaluates verbatim plus every role on the mount. */
export interface PkiSignRequestDecideRequest {
  mount: string;
  request_id: string;
  /** `role` (policy applies) | `verbatim` (policy bypassed). */
  mode?: string;
  role?: string;
  common_name?: string;
  alt_names?: string;
  ttl?: string;
  issuer_ref?: string;
  key_ref?: string;
  upn_sans?: string;
  /** rfc822Name SAN override, for roles with `use_csr_sans = false`. */
  email_sans?: string;
  ad_sid?: string;
}

/** What one mode/role would produce — or why it would refuse. */
export interface PkiSignVerdict {
  mode: string;
  role: string;
  allowed: boolean;
  reason: string;
  /** Which specific value the role refused. */
  hints: string[];
  common_name: string;
  dns_sans: string[];
  ip_sans: string[];
  upn_sans: string[];
  email_sans?: string[];
  ad_sid: string;
  ttl_seconds: number;
  ttl_clamped: boolean;
  not_after: number;
  issuer_id: string;
  issuer_name: string;
  issuer_not_after: number;
  key_description: string;
  key_id: string;
  /** Legal but notable — policy bypass, dropped SANs, key-type drift. */
  warnings: string[];
}

export interface PkiSignRequestPreflight {
  request: PkiSignRequest;
  verdicts: PkiSignVerdict[];
}

export interface PkiSignRequestApproval {
  request: PkiSignRequest;
  certificate: string;
  issuing_ca: string;
  ca_chain: string[];
  ttl_seconds: number;
  not_after: number;
  warnings: string[];
  key_id: string;
}

export interface PkiSignRequestRejectRequest {
  mount: string;
  request_id: string;
  reason: string;
}

/** Park an externally generated CSR for a decision. The engine verifies
 *  the CSR's self-signature first and refuses a duplicate of a pending
 *  request unless `allow_duplicate` is set. */
export const pkiSignRequestImport = (request: PkiSignRequestImportRequest) =>
  invoke<PkiSignRequest>("pki_sign_request_import", { request });
/** One page of sign-request queue rows, without the CSR/certificate bodies. */
export interface PkiSignRequestPage {
  records: PkiSignRequest[];
  total: number;
  next: string;
}

export const pkiSignRequestList = (mount: string) =>
  invoke<string[]>("pki_sign_request_list", { mount });
/**
 * One page of sign-request summaries. Replaces `pkiSignRequestList` followed
 * by a `pkiSignRequestRead` per ID; the rows carry every field the single
 * read returns except the CSR and certificate bodies.
 */
export const pkiSignRequestListInfo = (
  mount: string,
  after?: string,
  limit?: number,
) =>
  invoke<PkiSignRequestPage>("pki_sign_request_list_info", {
    mount,
    after: after ?? null,
    limit: limit ?? null,
  });
export const pkiSignRequestRead = (mount: string, requestId: string) =>
  invoke<PkiSignRequest | null>("pki_sign_request_read", { mount, requestId });
export const pkiSignRequestDelete = (mount: string, requestId: string) =>
  invoke<void>("pki_sign_request_delete", { mount, requestId });
/** Dry run — reports what would be issued without issuing anything. */
export const pkiSignRequestPreflight = (request: PkiSignRequestDecideRequest) =>
  invoke<PkiSignRequestPreflight>("pki_sign_request_preflight", { request });
export const pkiSignRequestApprove = (request: PkiSignRequestDecideRequest) =>
  invoke<PkiSignRequestApproval>("pki_sign_request_approve", { request });
/** Refuse a request. `reason` is required and is kept on the record. */
export const pkiSignRequestReject = (request: PkiSignRequestRejectRequest) =>
  invoke<PkiSignRequest>("pki_sign_request_reject", { request });

// ── Cert / issuer export (PEM / PKCS#7) ──────────────────────────────

export interface PkiExportCertRequest {
  mount: string;
  serial: string;
  /** `pem` (default) | `pkcs7` | `pkcs12`. */
  format?: string;
  include_private_key?: boolean;
  /** `normal` (default) | `backup`. */
  mode?: string;
  /** Required when `format=pkcs12` (the file's encryption key). */
  password?: string;
}

export interface PkiExportIssuerRequest {
  mount: string;
  issuer_ref: string;
  format?: string;
  include_chain?: boolean;
  password?: string;
}

export interface PkiExportResult {
  format: string;
  filename_extension: string;
  body: string;
  /** `utf8` (PEM, PKCS#7) | `base64` (PKCS#12 raw DER). */
  body_encoding?: string;
  includes_private_key: boolean;
  backup_mode?: boolean;
  serial_number?: string;
  issuer_id?: string;
  issuer_name?: string;
}

export interface PkiExportFileResult {
  format: string;
  path: string;
  bytes_written: number;
  includes_private_key: boolean;
  backup_mode: boolean;
}

export const pkiExportCert = (request: PkiExportCertRequest) =>
  invoke<PkiExportResult>("pki_export_cert", { request });
export const pkiExportIssuer = (request: PkiExportIssuerRequest) =>
  invoke<PkiExportResult>("pki_export_issuer", { request });

/**
 * Export straight to a file the operator picked, without the payload
 * passing through the webview. Used for PKCS#12: the bag is raw DER
 * (nothing to preview, nothing useful to copy) and may carry the bound
 * private key.
 */
export const pkiExportCertToPath = (
  request: PkiExportCertRequest,
  targetPath: string,
) =>
  invoke<PkiExportFileResult>("pki_export_cert_to_path", {
    request,
    targetPath,
  });
export const pkiExportIssuerToPath = (
  request: PkiExportIssuerRequest,
  targetPath: string,
) =>
  invoke<PkiExportFileResult>("pki_export_issuer_to_path", {
    request,
    targetPath,
  });
export const pkiImportCaBundle = (request: PkiImportCaBundleRequest) =>
  invoke<PkiCaImportResult>("pki_import_ca_bundle", { request });
export const pkiImportCaPkcs12 = (request: PkiImportCaPkcs12Request) =>
  invoke<PkiCaImportResult>("pki_import_ca_pkcs12", { request });
/** Parse a pasted PEM bundle locally (no vault call) into a chain
 *  preview: one node per cert + whether a private key is present. */
export const pkiParseChain = (pemBundle: string) =>
  invoke<PkiChainPreview>("pki_parse_chain", { pemBundle });

export const pkiListRoles = (mount: string) => invoke<string[]>("pki_list_roles", { mount });
export const pkiReadRole = (mount: string, name: string) =>
  invoke<PkiRoleConfig>("pki_read_role", { mount, name });
export const pkiWriteRole = (mount: string, name: string, config: PkiRoleConfig) =>
  invoke<void>("pki_write_role", { mount, name, config });
export const pkiDeleteRole = (mount: string, name: string) =>
  invoke<void>("pki_delete_role", { mount, name });

export const pkiIssueCert = (request: PkiIssueRequest) =>
  invoke<PkiIssueResult>("pki_issue_cert", { request });
export const pkiSignCsr = (request: PkiSignCsrRequest) =>
  invoke<PkiSignResult>("pki_sign_csr", { request });
export const pkiSignVerbatim = (request: PkiSignVerbatimRequest) =>
  invoke<PkiSignResult>("pki_sign_verbatim", { request });

export const pkiListCerts = (mount: string) => invoke<string[]>("pki_list_certs", { mount });
/**
 * One page of certificate summaries. Replaces `pkiListCerts` followed by a
 * `pkiReadCert` per serial: that shape cost `1 + N` requests and shipped
 * every PEM to render two columns, which is enough to trip the server's
 * per-IP abuse guard on a mount with a few hundred certificates.
 *
 * `after` is the `next` cursor from the previous page; omit it for the first.
 */
export const pkiListCertsInfo = (
  mount: string,
  after?: string,
  limit?: number,
) =>
  invoke<PkiCertSummaryPage>("pki_list_certs_info", {
    mount,
    after: after ?? null,
    limit: limit ?? null,
  });
export const pkiReadCert = (mount: string, serial: string) =>
  invoke<PkiCertRecord>("pki_read_cert", { mount, serial });
export const pkiImportCert = (request: PkiImportCertRequest) =>
  invoke<PkiImportCertResult>("pki_import_cert", { request });
/** Import one or more certs from a PEM / PKCS#7 / PKCS#12 file into the
 *  orphan-cert index. Multi-cert files are indexed cert-by-cert; the
 *  result carries a per-cert outcome. No private key is stored. */
export const pkiImportCertsFile = (request: PkiImportCertsFileRequest) =>
  invoke<PkiImportCertsFileResult>("pki_import_certs_file", { request });
export const pkiRevokeCert = (mount: string, serial: string) =>
  invoke<PkiRevokeResult>("pki_revoke_cert", { mount, serial });
/** Associate a managed key with a certificate (or re-point a wrong
 *  binding). The server verifies the key's public half matches the
 *  cert's SubjectPublicKeyInfo and rejects a mismatch. */
export const pkiAssociateKey = (mount: string, serial: string, keyRef: string) =>
  invoke<void>("pki_associate_key", { mount, serial, keyRef });
/** Clear the managed-key binding on a certificate. */
export const pkiClearCertKey = (mount: string, serial: string) =>
  invoke<void>("pki_clear_cert_key", { mount, serial });
export const pkiDeleteCert = (mount: string, serial: string, force = false) =>
  invoke<void>("pki_delete_cert", { mount, serial, force });
export const pkiReadCa = (mount: string) => invoke<PkiCaResult>("pki_read_ca", { mount });
export const pkiReadCrl = (mount: string) => invoke<PkiCrlResult>("pki_read_crl", { mount });
export const pkiReadIssuerCrl = (mount: string, reference: string) =>
  invoke<PkiCrlResult>("pki_read_issuer_crl", { mount, reference });
export const pkiRotateCrl = (mount: string) =>
  invoke<PkiRotateCrlResult>("pki_rotate_crl", { mount });

export const pkiRunTidy = (request: PkiTidyRequest) =>
  invoke<PkiTidyResult>("pki_run_tidy", { request });
export const pkiReadTidyStatus = (mount: string) =>
  invoke<PkiTidyStatus>("pki_read_tidy_status", { mount });
export const pkiReadAutoTidy = (mount: string) =>
  invoke<PkiAutoTidyConfig>("pki_read_auto_tidy", { mount });
export const pkiWriteAutoTidy = (mount: string, config: PkiAutoTidyConfig) =>
  invoke<void>("pki_write_auto_tidy", { mount, config });

export const pkiReadConfigUrls = (mount: string) =>
  invoke<PkiUrlsConfig>("pki_read_config_urls", { mount });
export const pkiWriteConfigUrls = (mount: string, config: PkiUrlsConfig) =>
  invoke<void>("pki_write_config_urls", { mount, config });
export const pkiReadConfigCrl = (mount: string) =>
  invoke<PkiCrlConfig>("pki_read_config_crl", { mount });
export const pkiWriteConfigCrl = (mount: string, config: PkiCrlConfig) =>
  invoke<void>("pki_write_config_crl", { mount, config });

// ── PKI managed key store (Phase L1) ──────────────────────────────

export const pkiListKeys = (mount: string) => invoke<string[]>("pki_list_keys", { mount });
export const pkiReadKey = (mount: string, keyRef: string) =>
  invoke<PkiManagedKey>("pki_read_key", { mount, keyRef });
export const pkiGenerateKey = (request: PkiGenerateKeyRequest) =>
  invoke<PkiGenerateKeyResult>("pki_generate_key", { request });
export const pkiImportKey = (request: PkiImportKeyRequest) =>
  invoke<PkiGenerateKeyResult>("pki_import_key", { request });
export const pkiDeleteKey = (mount: string, keyRef: string, force = false) =>
  invoke<void>("pki_delete_key", { mount, keyRef, force });

// ── PKI issuer chain (Phase L3) ───────────────────────────────────

export const pkiReadIssuerChain = (mount: string, issuerRef: string) =>
  invoke<PkiIssuerChain>("pki_read_issuer_chain", { mount, issuerRef });

// ── Cert-Lifecycle module (Phases L5–L7) ─────────────────────────

export const certLifecycleListMounts = () =>
  invoke<CertLifecycleMountInfo[]>("cert_lifecycle_list_mounts");
export const certLifecycleEnableMount = (path: string) =>
  invoke<void>("cert_lifecycle_enable_mount", { path });
export const certLifecycleListTargets = (mount: string) =>
  invoke<string[]>("cert_lifecycle_list_targets", { mount });
/**
 * One page of targets *with their renewer state*. Replaces
 * `certLifecycleListTargets` followed by two reads per target, which was the
 * largest fan-out in the app at `1 + 2N` requests.
 */
export const certLifecycleListTargetsInfo = (
  mount: string,
  after?: string,
  limit?: number,
) =>
  invoke<CertLifecycleTargetPage>("cert_lifecycle_list_targets_info", {
    mount,
    after: after ?? null,
    limit: limit ?? null,
  });
export const certLifecycleReadTarget = (mount: string, name: string) =>
  invoke<CertLifecycleTarget>("cert_lifecycle_read_target", { mount, name });
export const certLifecycleWriteTarget = (mount: string, target: CertLifecycleTarget) =>
  invoke<void>("cert_lifecycle_write_target", { mount, target });
export const certLifecycleDeleteTarget = (mount: string, name: string) =>
  invoke<void>("cert_lifecycle_delete_target", { mount, name });
export const certLifecycleReadState = (mount: string, name: string) =>
  invoke<CertLifecycleState>("cert_lifecycle_read_state", { mount, name });
export const certLifecycleRenew = (mount: string, name: string) =>
  invoke<CertLifecycleRenewResult>("cert_lifecycle_renew", { mount, name });
export const certLifecycleReadSchedulerConfig = (mount: string) =>
  invoke<CertLifecycleSchedulerConfig>("cert_lifecycle_read_scheduler_config", { mount });
export const certLifecycleWriteSchedulerConfig = (
  mount: string,
  config: CertLifecycleSchedulerConfig,
) => invoke<void>("cert_lifecycle_write_scheduler_config", { mount, config });
export const certLifecycleListDeliverers = (mount: string) =>
  invoke<string[]>("cert_lifecycle_list_deliverers", { mount });

// ── SSH Secret Engine (Phase 4) ─────────────────────────────────

export const sshListMounts = () => invoke<SshMountInfo[]>("ssh_list_mounts");
export const sshEnableMount = (path: string) =>
  invoke<void>("ssh_enable_mount", { path });

export const sshReadCa = (mount: string) =>
  invoke<SshCaInfo>("ssh_read_ca", { mount });
export const sshGenerateCa = (request: SshGenerateCaRequest) =>
  invoke<SshCaInfo>("ssh_generate_ca", { request });
export const sshDeleteCa = (mount: string) =>
  invoke<void>("ssh_delete_ca", { mount });

export const sshListRoles = (mount: string) =>
  invoke<string[]>("ssh_list_roles", { mount });
/**
 * One page of role configurations. Replaces `sshListRoles` followed by an
 * `sshReadRole` per name — a cost the page paid once per tab, since each tab
 * filters the list by `key_type`.
 */
export const sshListRolesInfo = (mount: string, after?: string, limit?: number) =>
  invoke<SshRolePage>("ssh_list_roles_info", {
    mount,
    after: after ?? null,
    limit: limit ?? null,
  });
export const sshReadRole = (mount: string, name: string) =>
  invoke<SshRoleConfig>("ssh_read_role", { mount, name });
export const sshWriteRole = (mount: string, name: string, config: SshRoleConfig) =>
  invoke<void>("ssh_write_role", { mount, name, config });
export const sshDeleteRole = (mount: string, name: string) =>
  invoke<void>("ssh_delete_role", { mount, name });

export const sshSign = (request: SshSignRequest) =>
  invoke<SshSignResult>("ssh_sign", { request });
export const sshCreds = (request: SshCredsRequest) =>
  invoke<SshCredsResult>("ssh_creds", { request });
export const sshLookup = (request: SshLookupRequest) =>
  invoke<SshLookupResult>("ssh_lookup", { request });

// ── TOTP Secret Engine (Phase 4) ────────────────────────────────

export const totpListMounts = () => invoke<TotpMountInfo[]>("totp_list_mounts");
export const totpEnableMount = (path: string) =>
  invoke<void>("totp_enable_mount", { path });

export const totpListKeys = (mount: string) =>
  invoke<string[]>("totp_list_keys", { mount });
export const totpReadKey = (mount: string, name: string) =>
  invoke<TotpKeyInfo>("totp_read_key", { mount, name });
export const totpCreateKey = (request: TotpCreateKeyRequest) =>
  invoke<TotpCreateKeyResult>("totp_create_key", { request });
export const totpDeleteKey = (mount: string, name: string) =>
  invoke<void>("totp_delete_key", { mount, name });

export const totpGetCode = (mount: string, name: string) =>
  invoke<TotpCodeResult>("totp_get_code", { mount, name });
export const totpValidateCode = (mount: string, name: string, code: string) =>
  invoke<TotpValidateResult>("totp_validate_code", { mount, name, code });

// ── OpenLDAP / AD password-rotation engine (Phase 4) ────────────

export const ldapListMounts = () => invoke<LdapMountInfo[]>("ldap_list_mounts");
export const ldapEnableMount = (path: string) =>
  invoke<void>("ldap_enable_mount", { path });

export const ldapReadConfig = (mount: string) =>
  invoke<LdapConfigInfo | null>("ldap_read_config", { mount });
export const ldapWriteConfig = (request: LdapWriteConfigRequest) =>
  invoke<void>("ldap_write_config", { request });
export const ldapDeleteConfig = (mount: string) =>
  invoke<void>("ldap_delete_config", { mount });
// ── Resource Connect — SSH session window ──────────────────────────

/** Where a session renders (T38, features/session-workspace.md). Absent =
 *  the operator's preference default (`workspace-tab` unless they chose
 *  otherwise). In the *Separate windows* layout a `workspace-*` value is
 *  refused before dialling. */
export type SessionPlacement =
  | "own-window"
  | "workspace-tab"
  | "workspace-split-right"
  | "workspace-split-down";

export type OperatorCredential = {
  username: string;
  password: string;
};

export type SessionOpenSshRequest = {
  resource_name: string;
  profile_id: string;
  /** Required only for `LdapBindMode::Operator` profiles. The
   *  Connection panel pops a small modal that collects these and
   *  forwards them through this field. */
  operator_credential?: OperatorCredential;
  /** Single-use ticket from the connect-time MFA ceremony. Required when the
   *  profile carries `require_mfa` — the server decides that, so omitting it
   *  on a gated profile is refused rather than ignored. Obtain it with
   *  {@link connectMfaBegin} + {@link connectMfaVerifyTotp} /
   *  {@link connectMfaVerifyFido2}. */
  connect_ticket?: string;
  /** The account picked in the provider account picker
   *  ({@link connectProviderCandidates}). Required for a profile whose
   *  credential source is `provider`, refused for any other. An opaque id;
   *  the credential is released inside the host, never to the webview. */
  provider_account_id?: string;
  /** See {@link SessionPlacement}. */
  placement?: SessionPlacement;
  /** Set only when re-opening a pane of a saved layout. */
  restore?: SessionRestoreRef;
};

/** A layout restore's per-pane context (T38 Phase 5). The host refuses
 *  the open before reading anything when the active namespace is not
 *  `namespace`, and tags the session with `pane_ref` so the workspace
 *  fills that placeholder. */
export type SessionRestoreRef = {
  /** Namespace the pane was saved in (`""` = root). */
  namespace: string;
  /** The workspace's placeholder id (`[A-Za-z0-9_-]{1,32}`). */
  pane_ref: string;
};

export type SessionOpenSshResponse = {
  token: string;
  stdout_event: string;
  closed_event: string;
  window_label: string;
};

export const sessionOpenSsh = (request: SessionOpenSshRequest) =>
  invoke<SessionOpenSshResponse>("session_open_ssh", { request });

/** Open an SFTP session (features/sftp-connect.md). Always its own
 *  dual-pane window; direct transport only. */
export type SessionOpenSftpRequest = {
  resource_name: string;
  profile_id: string;
  /** See {@link SessionOpenSshRequest.operator_credential}. */
  operator_credential?: OperatorCredential;
  /** See {@link SessionOpenSshRequest.connect_ticket}. */
  connect_ticket?: string;
};

export type SessionOpenSftpResponse = {
  token: string;
  closed_event: string;
  window_label: string;
};

export const sessionOpenSftp = (request: SessionOpenSftpRequest) =>
  invoke<SessionOpenSftpResponse>("session_open_sftp", { request });

/** Open an SMB session (features/smb-connect.md): the SFTP dual-pane window
 *  over an SMB share. Always its own window; direct transport only. The
 *  password is resolved by the host and never returned. */
export type SessionOpenSmbRequest = SessionOpenSftpRequest;

export type SessionOpenSmbResponse = SessionOpenSftpResponse;

export const sessionOpenSmb = (request: SessionOpenSmbRequest) =>
  invoke<SessionOpenSmbResponse>("session_open_smb", { request });

// ── SFTP / SMB session window (features/sftp-connect.md) ─────────────
// Every call names the session token; the host refuses it unless the
// calling window holds that live SFTP or SMB session, and dispatches it on
// the session's kind (one remote-pane API for both protocols).

export type SftpEntryKind = "file" | "dir" | "symlink" | "other";

export type SftpEntry = {
  name: string;
  kind: SftpEntryKind;
  /** What a symlink points at (`dir` makes it navigable); else `kind`. */
  target_kind: SftpEntryKind;
  size: number;
  /** Seconds since the Unix epoch. */
  mtime: number | null;
  permissions: number | null;
};

export type SftpListing = {
  path: string;
  entries: SftpEntry[];
  /** Entries hidden because their name was unsafe. */
  skipped_unsafe: number;
};

export type SftpDirection = "upload" | "download";

export type SftpTransferProgress = {
  transfer_id: string;
  state: "planning" | "running" | "completed" | "cancelled" | "failed";
  current: string;
  files_done: number;
  files_total: number;
  bytes_done: number;
  bytes_total: number;
};

export type SftpTransferOutcome = {
  transfer_id: string;
  outcome: "completed" | "cancelled" | "failed";
  files: number;
  bytes: number;
  skipped: number;
  error: string | null;
};

export const sftpHome = (token: string) => invoke<string>("sftp_home", { request: { token } });

export const sftpList = (token: string, path: string) =>
  invoke<SftpListing>("sftp_list", { request: { token, path } });

export const sftpMkdir = (token: string, path: string, name: string) =>
  invoke<string>("sftp_mkdir", { request: { token, path, name } });

export const sftpRename = (token: string, path: string, name: string) =>
  invoke<string>("sftp_rename", { request: { token, path, name } });

export const sftpRemove = (token: string, path: string) =>
  invoke<void>("sftp_remove", { request: { token, path } });

export const sftpTransfer = (request: {
  token: string;
  transfer_id: string;
  direction: SftpDirection;
  sources: string[];
  dest_dir: string;
  overwrite?: boolean;
}) => invoke<SftpTransferOutcome>("sftp_transfer", { request });

export const sftpCancelTransfer = (token: string, transfer_id: string) =>
  invoke<void>("sftp_cancel_transfer", { request: { token, transfer_id } });

export const sftpLocalHome = (token: string) => invoke<string>("sftp_local_home", { request: { token } });

export const sftpLocalList = (token: string, path: string) =>
  invoke<SftpListing>("sftp_local_list", { request: { token, path } });

export const sftpLocalMkdir = (token: string, path: string, name: string) =>
  invoke<string>("sftp_local_mkdir", { request: { token, path, name } });

// ── SQL workspace (features/sql-browser.md §10, T125 Phase 4) ─────────
// The session lives in the `dbms-management` plugin on the server. Every
// call below except the open names the local session token; the host refuses
// it unless the calling window holds that SQL session, and addresses the
// plugin with the host-held vault token. The webview never sees that token,
// the plugin's session id or a database credential. Authorization is the
// plugin's and the vault's, per statement: nothing here is a control.

export type SqlColumnKind = "string" | "number" | "boolean" | "null" | "binary" | "json" | "datetime";

export interface SqlColumn {
  name: string;
  /** The native type name, e.g. `int8`, `timestamptz`. */
  type: string;
  kind: SqlColumnKind;
}

/** One check the vault decided for a statement. `target` is `"server"` or
 *  `{catalog, schema, object}`. */
export interface SqlCheckVerdict {
  capability: string;
  target: unknown;
  allowed: boolean;
  denied_by_deny?: boolean;
}

export interface SqlStatementReport {
  index: number;
  kinds: string[];
  unclassified: boolean;
  required: SqlCheckVerdict[];
  verdict: "allowed" | "refused";
}

export interface SqlExecuteReply {
  /** Set when the run started. */
  run_id?: string;
  /** `step_up_required` (T126): the profile wants a fresh factor for `action`;
   *  nothing ran and no ticket was spent. */
  state: "running" | "refused" | "step_up_required";
  /** Refused: the vault's verdict, e.g. "needs `sql_update` on `app.public.t`". */
  message?: string;
  statements: SqlStatementReport[];
  /** step_up_required: the `sql_*` names, comma-separated, to step up for. */
  action?: string;
}

/** `sql_script` (§8.2). Refused scripts name the first refused statement. */
export interface SqlScriptReply extends SqlExecuteReply {
  /** The request's own checks (`sql_script` on the server). */
  request?: SqlCheckVerdict[];
  refused_statement?: number | null;
  warnings?: string[];
  on_error?: "stop" | "continue";
  transaction?: "none" | "single";
}

export type SqlExportFormat = "csv" | "jsonl" | "sql-insert";

export interface SqlExportRequest {
  sql: string;
  format: SqlExportFormat;
  max_rows?: number;
  /** CSV only; on unless turned off. */
  formula_guard?: boolean;
  /** sql-insert only: the table the INSERTs name. */
  table?: { schema?: string; name: string };
}

/** What `sql_export_to_file` ended with. The host wrote the file; the
 *  webview gets counts, the stream's SHA-256 and the file's name only. */
export interface SqlExportOutcome {
  state: "done" | "limit_reached" | "cancelled" | "refused" | "step_up_required" | string;
  rows: number;
  bytes: number;
  sha256: string | null;
  file: string | null;
  /** limit_reached: `row_limit` or `byte_limit`. */
  limit: string | null;
  /** The plugin's own reply when the export did not start. */
  reply: SqlExecuteReply | null;
}

export interface SqlStatementMessage {
  index: number;
  kind: string;
  outcome: string;
  rows_affected: number | null;
  rows_returned: number;
  duration_ms: number;
  truncated: boolean;
  /** The database's own message; may echo values, so it is never stored. */
  error: { sqlstate: string | null; message: string } | null;
}

export interface SqlRunPage {
  run_id: string;
  state: "running" | "done" | "failed" | "cancelled";
  statement_index: number | null;
  columns: SqlColumn[];
  rows: unknown[][];
  truncated_cells: { row: number; column: number; full_length: number }[];
  has_more: boolean;
  rows_read: number;
  row_budget_exhausted: boolean;
  messages: SqlStatementMessage[];
  elapsed_ms: number;
  /** A script run's progress (T126). */
  script?: {
    statements: number;
    completed: number;
    on_error: "stop" | "continue";
    transaction: "none" | "single";
    tx_outcome: string | null;
  };
}

export interface SqlSessionStatus {
  resource: string;
  profile: string;
  catalog: string;
  engine: string;
  server_version: string;
  enforcement: "database-first" | "classifier-only";
  /** False when the login can do more than the vault grants (§5.1). */
  db_enforced: boolean;
  read_only: boolean;
  database_read_only: boolean;
  /** The caller's server-level SQL grant the session was opened with. */
  privileges: string[];
  /** What the profile's login can do. */
  ceiling: string[];
  /** Capabilities only the vault enforces (the ceiling's excess). */
  vault_only: string[];
  /** Grant capabilities above the profile's ceiling: refused by this session. */
  narrowed_out?: string[];
  /** What this engine cannot enforce at the protocol or database level (§4.3; SQL Server T128, Oracle T129). */
  residuals?: string[];
  transport: string;
  tls_mode: string;
  search_path?: string;
  current_schema?: string;
  transaction: { open: boolean; failed: boolean; statements: number; open_secs: number | null };
  active_run: string | null;
  /** A running export job (T126). */
  active_export?: string | null;
  /** Capabilities whose use asks for a fresh MFA step-up (§8.3, T126). */
  step_up?: string[];
  idle_secs: number;
  age_secs: number;
  rows_read: number;
  closed: string | null;
  taint: string | null;
  invalid_profiles?: { id: string; reason: string }[];
}

export interface SqlSchemaList {
  catalog: string;
  keys: string[];
}

export interface SqlObjectList {
  catalog: string;
  schema: string;
  objects: { name: string; kind: string }[];
  truncated: boolean;
}

export interface SqlDescribe {
  catalog: string;
  schema: string;
  name: string;
  kind: string;
  definition: string | null;
  columns: { name: string | null; type: string | null; not_null: boolean | null; default: string | null }[];
  constraints: { name: string | null; type: string | null; definition: string | null }[];
  indexes: { name: string | null; definition: string | null }[];
  triggers: { name: string | null; definition: string | null }[];
  routines: { kind: string | null; definition: string | null }[];
  /** Whether the grid may edit it, its key, and why not. */
  edit: { editable: boolean; key: string[] | null; reason: string | null };
}

export type SqlEditOp = "insert" | "update" | "delete";

/** A structured grid edit: never SQL text. */
export interface SqlRowEdit {
  object: { schema: string; name: string };
  op: SqlEditOp;
  key?: Record<string, unknown>;
  values?: Record<string, unknown>;
  original?: Record<string, unknown>;
}

export type SqlRowEditReply =
  | { state: "done"; rows_affected: number }
  | { state: "conflict"; rows_affected: number; message: string }
  | { state: "refused"; message: string; verdicts: { capability: string; allowed: boolean }[] }
  | { state: "step_up_required"; action: string; message: string }
  | { state: "error"; error: { sqlstate: string | null; message: string } };

export interface SqlJournalEntry {
  run?: string;
  index?: number;
  at_ms: number;
  kinds: string[];
  unclassified?: boolean;
  /** Per the resource's `journal_text`: redacted (literals as `?`) by default. */
  text?: string | null;
  outcome: string;
  rows_affected?: number | null;
  rows_returned?: number | null;
  duration_ms?: number | null;
  op?: string;
  object?: string;
  columns?: string[];
}

export interface SqlJournalRecord {
  v: number;
  session: string;
  resource: string;
  profile: string;
  opened_at_ms: number;
  closed_at_ms: number | null;
  close_reason: string | null;
  statements: SqlJournalEntry[];
  statements_dropped: number;
}

export interface SqlOpenRequest {
  resource_name: string;
  /** Absent: the plugin picks the smallest profile that covers the grant. */
  profile_id?: string;
  catalog?: string;
  /** From the connect-time MFA ceremony, for a `require_mfa` profile. */
  connect_ticket?: string;
  placement?: SessionPlacement;
}

export interface SqlOpenResponse {
  token: string;
  window_label: string;
  label: string;
  status: SqlSessionStatus;
}

export const sqlSessionOpen = (request: SqlOpenRequest) =>
  invoke<SqlOpenResponse>("sql_session_open", { request });

export const sqlSessionStatus = (token: string) =>
  invoke<SqlSessionStatus>("sql_session_status", { request: { token } });

/** Reopen the plugin session behind this token after the plugin lost it
 *  (`session_on_other_node`); the token, window and editors stay. */
export const sqlSessionReconnect = (token: string) =>
  invoke<SqlSessionStatus>("sql_session_reconnect", { request: { token } });

/** The caller's own effective SQL capabilities (display only). */
export const sqlPrivileges = (token: string, objects: { schema: string; object: string }[] = []) =>
  invoke<import("./sqlPrivileges").SqlPrivileges>("sql_privileges", { request: { token, objects } });

export const sqlExecute = (token: string, sql: string) =>
  invoke<SqlExecuteReply>("sql_execute", { request: { token, sql } });

export const sqlRun = (token: string, runId: string) =>
  invoke<SqlRunPage>("sql_run", { request: { token, run_id: runId } });

export const sqlCancel = (token: string, runId: string) =>
  invoke<{ run_id: string; state: string; cancel_requested: boolean }>("sql_cancel", {
    request: { token, run_id: runId },
  });

export const sqlSchemas = (token: string) => invoke<SqlSchemaList>("sql_objects", { request: { token } });

export const sqlSchemaObjects = (token: string, schema: string) =>
  invoke<SqlObjectList>("sql_objects", { request: { token, schema } });

export const sqlDescribe = (token: string, schema: string, object: string) =>
  invoke<SqlDescribe>("sql_objects", { request: { token, schema, object } });

export const sqlRows = (token: string, edit: SqlRowEdit) =>
  invoke<SqlRowEditReply>("sql_rows", { request: { token, edit } });

/** This session's journal record (no date), a day's sessions (date), or one record. */
export const sqlHistory = (token: string, date?: string, session?: string) =>
  invoke<SqlJournalRecord & { sessions?: unknown[]; keys?: string[] }>("sql_history", {
    request: { token, date, session },
  });

export const sqlSessionClose = (token: string) =>
  invoke<{ closed?: boolean }>("sql_session_close", { request: { token } });

/** Run a multi-statement script (§8.2): every statement is authorized
 *  before the first runs; progress comes through `sqlRun`. */
export const sqlScript = (
  token: string,
  sql: string,
  opts: { on_error?: "stop" | "continue"; transaction?: "none" | "single" } = {},
) => invoke<SqlScriptReply>("sql_script", { request: { token, sql, ...opts } });

/** Export (§8.1): the host asks where to save and writes the chunks there;
 *  this resolves when the file is complete, cancelled or refused. */
export const sqlExportToFile = (token: string, req: SqlExportRequest) =>
  invoke<SqlExportOutcome>("sql_export_to_file", { request: { token, ...req } });

export const sqlExportCancel = (token: string) => invoke<void>("sql_export_cancel", { request: { token } });

/** Per-action step-up (§8.3): factors for `action` on this session's profile. */
export const sqlStepUpBegin = (token: string, action: string) =>
  invoke<ConnectMfaChallenge>("sql_step_up_begin", { request: { token, action } });

/** Prove a factor for `action`. The host keeps the ticket and attaches it to
 *  the session's next request; it is never returned here. */
export const sqlStepUpVerify = (
  token: string,
  action: string,
  method: "totp" | "fido2",
  proof: { code?: string; challenge?: unknown } = {},
) =>
  invoke<{ action: string; method: string; expires_at: string }>("sql_step_up_verify", {
    request: { token, action, method, ...proof },
  });

export type SessionOpenRdpRequest = {
  resource_name: string;
  profile_id: string;
  operator_credential?: OperatorCredential;
  /** See {@link SessionOpenSshRequest.connect_ticket}. */
  connect_ticket?: string;
  /** See {@link SessionOpenSshRequest.provider_account_id}. */
  provider_account_id?: string;
  /** See {@link SessionPlacement}. */
  placement?: SessionPlacement;
  /** See {@link SessionOpenSshRequest.restore}. */
  restore?: SessionRestoreRef;
};

export type SessionOpenRdpResponse = {
  token: string;
  closed_event: string;
  window_label: string;
  width: number;
  height: number;
};

export const sessionOpenRdp = (request: SessionOpenRdpRequest) =>
  invoke<SessionOpenRdpResponse>("session_open_rdp", { request });

// ── Session Workspace (T38) ────────────────────────────────────────

/** The session-layout preference. `windows` keeps one window (and webview)
 *  per session — on macOS they group as native window tabs; `workspace`
 *  lets sessions share the Session Workspace window. */
export type SessionLayoutMode = "workspace" | "windows";

export type SessionWorkspacePrefs = {
  layout_mode: SessionLayoutMode;
  default_placement: SessionPlacement;
  /** Ask before a paste with a line break reaches a terminal pane. */
  confirm_multiline_paste: boolean;
  /** Workspace action id → chord string (`lib/reservedChords`). */
  chord_overrides: Record<string, string>;
  /** Keep the last 256 KiB of each SSH session's output in host memory so
   *  a session moved between windows redraws it (T38 Phase 6). Off by
   *  default; applies to sessions opened after it changes. */
  replay_buffer: boolean;
};

export const getSessionWorkspacePrefs = () =>
  invoke<SessionWorkspacePrefs>("get_session_workspace_prefs");
export const setSessionWorkspacePrefs = (prefs: SessionWorkspacePrefs) =>
  invoke<void>("set_session_workspace_prefs", { prefs });

/** Where the GUI listens for the OIDC login callback. `fixed`: the first
 *  free port of `ports` (1 to 3, tried in order); each must be registered
 *  at the identity provider as `http://127.0.0.1:<port>/callback`.
 *  `dynamic`: the OS picks a port per login (providers that allow any
 *  loopback port). */
/** The GUI's log level and file. `env_override`: `RUST_LOG` is set, so it
 *  decides the level and the saved setting is inert. */
export type LogSettings = {
  level: string;
  levels: string[];
  path: string | null;
  env_override: boolean;
};
export const getLogSettings = () => invoke<LogSettings>("get_log_settings");
export const setLogLevel = (level: string) => invoke<LogSettings>("set_log_level", { level });

export type OidcCallbackPrefs = { mode: "fixed" | "dynamic"; ports: number[] };
export const getOidcCallbackPrefs = () => invoke<OidcCallbackPrefs>("get_oidc_callback_prefs");
export const setOidcCallbackPrefs = (prefs: OidcCallbackPrefs) =>
  invoke<void>("set_oidc_callback_prefs", { prefs });

/** One live SSH/RDP session as `session_list_open` reports it: identity
 *  and routing only — never a credential or session output. */
export type OpenSessionListing = {
  token: string;
  /** `sql`: a SQL browser pane (features/sql-browser.md §10). */
  protocol: "ssh" | "rdp" | "sql";
  label: string;
  resource_name: string;
  profile_id: string;
  stdout_event: string | null;
  closed_event: string;
  resize_event: string | null;
  cursor_event: string | null;
  /** RDP: the desktop size negotiated at open. */
  width: number | null;
  height: number | null;
  opened_at: string;
  /** Where the open request asked for it to render. */
  placement: SessionPlacement;
  /** The restore placeholder it fills (T38 Phase 5); null otherwise. */
  pane_ref: string | null;
  /** Label of the window rendering it; null while detached. */
  attached_to: string | null;
  /** Moves on every change of holder (T38 Phase 6). */
  attach_epoch: number;
};

/** Label of the Session Workspace window. */
export const SESSION_WORKSPACE_LABEL = "session-workspace";
/** Sent to the workspace when a session has been attached to it. Carries
 *  no payload: the workspace reads the session from {@link sessionListOpen}. */
export const SESSION_PLACED_EVENT = "session://placed";

/** Stop a live SSH/RDP session. Refused when another window holds it. */
export const sessionClose = (token: string) =>
  invoke<void>("session_close", { request: { token } });

/** Every live session. Only the main window and the Session Workspace may
 *  call this; any other window is refused. */
export const sessionListOpen = () => invoke<OpenSessionListing[]>("session_list_open");

/** A recording the main window handed to the workspace to open as a replay
 *  pane (T109). Identified by recording id, never by a session token. */
export type ReplayRequest = { recording_id: string; at_ms: number | null };

/** Drain the recordings queued for the workspace. Workspace window only;
 *  each request is delivered once. */
export const sessionReplayTake = () => invoke<ReplayRequest[]>("session_replay_take");

/** Claim a session for the calling window (its own window or the
 *  workspace). The host identifies the window from the call. */
export const sessionAttach = (token: string) =>
  invoke<{ window_label: string; took_over_from: string | null }>("session_attach", {
    request: { token },
  });

/** Release a session from the calling window without closing it. One
 *  nothing re-attaches is closed by the host after a short grace. */
export const sessionDetach = (token: string) =>
  invoke<void>("session_detach", { request: { token } });

/** Window liveness for the orphan watchdog — see `lib/sessionHeartbeat`. */
export const sessionHeartbeat = () =>
  invoke<{ attached: number }>("session_heartbeat");

/** Move a live session from the calling window to its own window or to the
 *  Session Workspace without stopping it (T38 Phase 6). Only the window
 *  holding it may; moving into the workspace is refused in the *Separate
 *  windows* layout. Moving to the workspace closes the calling window. */
export const sessionMove = (token: string, to: "own-window" | "workspace") =>
  invoke<{ window_label: string }>("session_move", { request: { token, to } });

/** Open (or raise) the Session Workspace from the main window. */
export const sessionWorkspaceOpen = () => invoke<void>("session_workspace_open");

/** T108: tell the host this window's page has its native close request and
 *  is asking the operator, so the host does not force the close. Answers for
 *  the calling window only — see `lib/sessionWindowClose`. */
export const sessionWindowClosing = () => invoke<void>("session_window_closing");

/** T108: close the calling window (the host destroys it, and every session
 *  still attached to it stops). Acts on the calling window only. */
export const sessionWindowClose = () => invoke<void>("session_window_close");

// ── Saved Session Workspace layouts (T38 Phase 5) ─────────────────

/** The tree the workspace sends to be saved: each leaf names a live
 *  session by token; the host writes only what the session was opened
 *  from (resource, profile, protocol, namespace). */
export type LayoutSaveNode =
  | { kind: "pane"; token: string }
  | { kind: "split"; dir: "row" | "col"; ratio: number; a: LayoutSaveNode; b: LayoutSaveNode };

export type SavedLayoutPane = {
  kind: "pane";
  resource_name: string;
  profile_id: string;
  protocol: "ssh" | "rdp";
  /** Namespace the session was opened in (`""` = root). */
  namespace: string;
};
export type SavedLayoutNode =
  | SavedLayoutPane
  | { kind: "split"; dir: "row" | "col"; ratio: number; a: SavedLayoutNode; b: SavedLayoutNode };

export type SavedLayout = { saved_at: string; tabs: { root: SavedLayoutNode }[] };

export type SessionLayoutView = {
  vault_id: string;
  /** The session's active namespace (`""` = root). */
  active_namespace: string;
  layout: SavedLayout | null;
};

/** Save the workspace's layout skeleton (workspace window only). */
export const sessionLayoutSave = (tabs: { root: LayoutSaveNode }[]) =>
  invoke<{ saved_panes: number }>("session_layout_save", { layout: { tabs } });
/** The open vault's saved layout and the active namespace. */
export const sessionLayoutGet = () => invoke<SessionLayoutView>("session_layout_get");
/** Forget the open vault's saved layout; whether there was one. */
export const sessionLayoutForget = () => invoke<boolean>("session_layout_forget");

/** Web Application Connect (T96). Neither login mode takes a credential
 *  from the GUI, so there is no `operator_credential` slot: `open` releases
 *  none, and `form` has the host fetch it from
 *  `resources/v2/connect/web/launch`, which also redeems the ticket. */
export type SessionOpenWebRequest = {
  resource_name: string;
  profile_id: string;
  /** See {@link SessionOpenSshRequest.connect_ticket}. */
  connect_ticket?: string;
  /** `form` with a `provider` source; see
   *  {@link SessionOpenSshRequest.provider_account_id}. */
  provider_account_id?: string;
};

export type SessionOpenWebResponse = {
  token: string;
  window_label: string;
  /** `form` and `http-auth` sessions sign in by themselves; the outcome
   *  shows in the session window's title. */
  login_mode: "open" | "form" | "http-auth";
};

export const sessionOpenWeb = (request: SessionOpenWebRequest) =>
  invoke<SessionOpenWebResponse>("session_open_web", { request });

/** Dry-run a login recipe (`web_recipe_test`). No credential is involved:
 *  the host opens a web session window on `url`, runs every check of the
 *  fill routine without filling, clicking or submitting, and reports what
 *  each step's selectors matched. Later pages are checked if you sign in by
 *  hand in the test window. */
export type WebRecipeTestRequest = {
  url: string;
  recipe: WebLoginRecipe;
  allowed_origins?: string[];
  allow_insecure_http?: boolean;
  /** The profile's pins, so the dry run reaches a self-signed appliance the
   *  way the session will. */
  tls_pin_sha256?: string[];
};

export type WebRecipeActionCheck = {
  index: number;
  kind: "fill" | "click" | "submit" | "wait";
  /** The value a fill would write (`username`, `password`, `totp`,
   *  `literal`) — never the value itself. */
  value: string | null;
  /** The routine's verdict (`ok`, `no_match`, `ambiguous`, `not_visible`,
   *  `occluded`, `form_action`, …) or `not_reached`. */
  status: string;
  matches: number | null;
};

export type WebRecipeStepCheck = {
  index: number;
  reached: boolean;
  origin: string | null;
  actions: WebRecipeActionCheck[];
};

export type WebRecipeTestResponse = {
  /** The `recipe_hash` a launch of this recipe would carry. */
  recipe_hash: string;
  report: {
    /** `complete`, `timeout` or `aborted:<check>`. */
    outcome: string;
    heuristic: boolean;
    steps: WebRecipeStepCheck[];
    heuristic_check: {
      scan: { username: number; current_password: number; password: number; otp: number };
      would_fill: string[];
      verdict: string;
    } | null;
    origins_seen: string[];
    success_seen: boolean;
    failure_seen: boolean;
  };
};

export const webRecipeTest = (request: WebRecipeTestRequest) =>
  invoke<WebRecipeTestResponse>("web_recipe_test", { request });

/** Whether this computer and build can open a proxy-mode web session
 *  (`web_proxy_mode_support`, T106): macOS 14+ in a `web_proxy_mode` build;
 *  unavailable on Windows and Linux until a run there confirms it. */
export type WebProxyModeSupport = { available: boolean; reason: string | null };

export const webProxyModeSupport = () => invoke<WebProxyModeSupport>("web_proxy_mode_support");

/** The SSH host-key fingerprint (`SHA256:…`) a target offers from this
 *  machine. **Trust on first use**: nothing is authenticated, and the
 *  operator confirms it before pinning. */
export const sshProbeHostKey = (host: string, port: number) =>
  invoke<string>("ssh_probe_host_key", { request: { host, port } });

/** One certificate an https origin presented to `web_tls_fingerprint`. */
export type WebPresentedCertificate = {
  /** 0 = the server's own (leaf) certificate. */
  depth: number;
  /** `sha256:<hex>`, ready for `tls_pin_sha256`. */
  pin: string;
  /** The same digest as RFC 7469 / curl base64. */
  pin_base64: string;
  /** Server-chosen text, cut at 256 characters. */
  subject: string;
  issuer: string;
  /** Unix seconds. */
  not_before: number;
  not_after: number;
  self_issued: boolean;
  ca: boolean;
};

export type WebTlsFingerprintResponse = {
  origin: string;
  chain: WebPresentedCertificate[];
};

/** Fetch the certificate chain an https origin presents, with each key's pin
 *  (Web Connect TLS pinning, T96 Phase 4). **Trust on first use**: it shows
 *  whoever answered from this machine; the operator confirms before pinning.
 *  Nothing is sent and nothing is trusted by the call itself. */
export const webTlsFingerprint = (url: string) =>
  invoke<WebTlsFingerprintResponse>("web_tls_fingerprint", { request: { url } });


// ── Connect-time MFA re-validation + SSH security keys ──────────
// features/connect-mfa-and-fido2-ssh.md

/** What the server says about a profile's MFA gate. `required: false` means
 *  connect straight through — the frontend never decides this itself. */
export type ConnectMfaChallenge = {
  required: boolean;
  /** Factors the calling operator can actually use, server-ordered
   *  (FIDO2 first when available). Empty on an ungated profile. */
  methods: string[];
  /** WebAuthn request options, present only when `fido2` is in `methods`.
   *  Opaque — hand it straight back to {@link connectMfaVerifyFido2}. */
  fido2?: unknown;
};

export type ConnectMfaTicket = {
  connect_ticket: string;
  expires_at: string;
  method: string;
};

export const connectMfaBegin = (resourceName: string, profileId: string) =>
  invoke<ConnectMfaChallenge>("connect_mfa_begin", {
    resourceName,
    profileId,
  });

export const connectMfaVerifyTotp = (
  resourceName: string,
  profileId: string,
  code: string,
) =>
  invoke<ConnectMfaTicket>("connect_mfa_verify_totp", {
    resourceName,
    profileId,
    code,
  });

export const connectMfaVerifyFido2 = (
  resourceName: string,
  profileId: string,
  challenge: unknown,
) =>
  invoke<ConnectMfaTicket>("connect_mfa_verify_fido2", {
    resourceName,
    profileId,
    challenge,
  });

// ── Credential providers at Connect (features/self-accounts.md §6) ──

/** An approved, active credential provider a connection profile can name.
 *  Protocols and secret kinds this build does not know are dropped by the
 *  host. */
export type CredentialProviderInfo = {
  name: string;
  display_name: string;
  protocols: ("ssh" | "rdp" | "web")[];
  secret_kinds: ("password" | "ssh-key")[];
};

/** The providers the profile editor may offer (`GET
 *  resources/v2/connect/providers`, through the caller's token). */
export const connectCredentialProviders = () =>
  invoke<CredentialProviderInfo[]>("connect_credential_providers");

/** What the operator is connecting to, as the *server* computed it from the
 *  stored record. */
export type ProviderTarget =
  | { kind: "host"; host: string; port: number }
  | { kind: "origins"; origins: string[] };

/** One account the operator may pick. Metadata only; every string has been
 *  checked by the host as safe to show as plain text. */
export type ProviderCandidate = {
  id: string;
  label: string;
  username: string;
  domain: string | null;
  secret_kind: "password" | "ssh-key";
  has_totp: boolean;
  /** RFC 3339, UTC; null when never used. */
  last_used_at: string | null;
  /** Never released for this target (Phase 5): the picker shows a caution.
   *  Absent or false when the provider does not report it. */
  first_use_on_target?: boolean;
  /** RFC 3339, UTC: the last release for this same target; the picker
   *  preselects the most recent. A time only, never the target. */
  last_used_on_target?: string | null;
};

export type ProviderCandidates = {
  provider: string;
  display_name: string;
  protocol: "ssh" | "rdp" | "web";
  resource_type: string;
  os_type: string | null;
  target: ProviderTarget;
  candidates: ProviderCandidate[];
  /** Accounts the host withheld because a field could not be shown safely. */
  hidden: number;
};

/** The operator's accounts that match a `provider` profile, for the
 *  host-rendered picker. Never carries a secret: the release happens inside
 *  `session_open_*` with the picked `provider_account_id`. */
export const connectProviderCandidates = (resourceName: string, profileId: string) =>
  invoke<ProviderCandidates>("connect_provider_candidates", {
    resourceName,
    profileId,
  });

/** One principal's SSH security-key enrolment. Everything here is public
 *  material: an OpenSSH public key and a CTAP credential handle. */
export type SshSecurityKeyInfo = {
  mount: string;
  name: string;
  enrolled: boolean;
  algorithm: string;
  /** Full authorized_keys line to install on target hosts. */
  public_key: string;
  credential_id: string;
  application: string;
  comment: string;
  updated_at: string;
};

export const sshSecurityKeySelfRead = () =>
  invoke<SshSecurityKeyInfo>("ssh_security_key_self_read");
export const sshSecurityKeySelfDelete = () =>
  invoke<void>("ssh_security_key_self_delete");
export const sshSecurityKeyEnroll = (
  userLabel: string,
  application?: string,
  comment?: string,
) =>
  invoke<SshSecurityKeyInfo>("ssh_security_key_enroll", {
    userLabel,
    application,
    comment,
  });
export const sshSecurityKeyList = () =>
  invoke<SshSecurityKeyInfo[]>("ssh_security_key_list");
export const sshSecurityKeyAdminDelete = (mount: string, name: string) =>
  invoke<void>("ssh_security_key_admin_delete", { mount, name });

/// Phase 7.4: per-session Rustion bundle. Returned by
/// `session_rustion_info` when the open path routed through a bastion;
/// `null` for direct dials.
export type SessionRustionInfo = {
  session_id: string;
  bastion_id: string;
  bastion_name: string;
  correlation_id: string;
  expires_at: string;
  max_renewals: number;
  protocol: string;
};

export const sessionRustionInfo = (token: string) =>
  invoke<SessionRustionInfo | null>("session_rustion_info", { request: { token } });

/// T145: renew / end the bastion session behind a session window's own
/// token. The host refuses a window that does not hold `token` and takes
/// the bastion, session and correlation ids from its own bundle; the raw-id
/// `rustionSessionRenew` / `rustionSessionKill` are main-window only.
export const sessionRustionRenew = (token: string, extendSecs: number) =>
  invoke<RustionSessionRenewResult>("session_rustion_renew", { request: { token, extendSecs } });

export const sessionRustionKill = (token: string) =>
  invoke<RustionSessionKillResult>("session_rustion_kill", { request: { token } });

/// Effective capabilities of the current token on a set of paths. Used to
/// filter UI affordances — e.g. hide a resource's credential values when the
/// caller holds only `connect`, not `read`, on `resources/secrets/<name>/`.
export type CapabilitiesResult = {
  /** Path → capability strings, e.g. `{"resources/secrets/db/": ["connect"]}`. */
  paths: Record<string, string[]>;
  /**
   * Multi-tenancy: `false` when the active namespace names a tenant the current
   * token may not operate in (a token bound to another namespace, without
   * child-visibility). In that case every capability set above is empty and the
   * UI should surface the binding mismatch rather than offer controls the
   * server will 403. `true` for root-scoped requests and operable namespaces.
   * Older/single-tenant servers omit it; the bridge defaults it to `true`.
   */
  namespace_operable: boolean;
  /** Namespace the token is bound to (`""` = root). Meaningful only when
   *  `namespace_operable` is `false`. */
  token_namespace: string;
  /** Active namespace the request targeted (`""` = root). Meaningful only when
   *  `namespace_operable` is `false`. */
  active_namespace: string;
};

export const capabilitiesSelf = (paths: string[]) =>
  invoke<CapabilitiesResult>("capabilities_self", { paths });

export type LdapCheckConnectionResult = {
  ok: boolean;
  url: string;
  binddn: string;
  latency_ms: number;
  stage?: "config" | "url" | "dns" | "tcp" | "ldap-connect" | "ldap-bind" | "bind" | "ldap";
  host?: string;
  port?: number;
  scheme?: string;
  resolved?: string[];
  dns_ms?: number;
  tcp_ms?: number;
  tcp_attempts?: string[];
  bind_ms?: number;
  error?: string;
};
export const ldapCheckConnection = (mount: string) =>
  invoke<LdapCheckConnectionResult>("ldap_check_connection", { mount });
export const ldapRotateRoot = (mount: string) =>
  invoke<void>("ldap_rotate_root", { mount });

export const ldapListStaticRoles = (mount: string) =>
  invoke<string[]>("ldap_list_static_roles", { mount });
export const ldapReadStaticRole = (mount: string, name: string) =>
  invoke<LdapStaticRole | null>("ldap_read_static_role", { mount, name });
export const ldapWriteStaticRole = (
  mount: string,
  name: string,
  role: LdapStaticRole,
) => invoke<void>("ldap_write_static_role", { mount, name, role });
export const ldapDeleteStaticRole = (mount: string, name: string) =>
  invoke<void>("ldap_delete_static_role", { mount, name });
export const ldapReadStaticCred = (mount: string, name: string) =>
  invoke<LdapStaticCred>("ldap_read_static_cred", { mount, name });
export const ldapRotateRole = (mount: string, name: string) =>
  invoke<LdapRotateRoleResult>("ldap_rotate_role", { mount, name });

export const ldapListLibraries = (mount: string) =>
  invoke<string[]>("ldap_list_libraries", { mount });
export const ldapReadLibrary = (mount: string, set: string) =>
  invoke<LdapLibrarySet | null>("ldap_read_library", { mount, set });
export const ldapWriteLibrary = (
  mount: string,
  set: string,
  config: LdapLibrarySet,
) => invoke<void>("ldap_write_library", { mount, set, config });
export const ldapDeleteLibrary = (mount: string, set: string) =>
  invoke<void>("ldap_delete_library", { mount, set });
export const ldapCheckOut = (mount: string, set: string, ttl?: number) =>
  invoke<LdapCheckOutResult>("ldap_check_out", { mount, set, ttl });
export const ldapCheckIn = (mount: string, set: string, account?: string) =>
  invoke<void>("ldap_check_in", { mount, set, account });
export const ldapLibraryStatus = (mount: string, set: string) =>
  invoke<LdapLibraryStatus>("ldap_library_status", { mount, set });

// ── Notifications ─────────────────────────────────────────────────────
// In-app notification system + plugin channels. See features/notifications.md.

export type NotificationSeverity = "info" | "success" | "warning" | "critical";

export interface NotificationItem {
  id: string;
  title: string;
  body: string;
  severity: NotificationSeverity;
  /** "system" | "user:<entity>" | "plugin:<name>" */
  source: string;
  action_url?: string | null;
  created_at: string;
  namespace?: string;
  /** Per-recipient fields (present on inbox reads). */
  delivered_at?: string;
  read?: boolean;
  read_at?: string;
  /** Admin "sent" view only. */
  recipient_count?: number;
  channels?: string[];
}

export interface NotificationChannelInfo {
  /** "in-app" or "<plugin>:<channel>". */
  id: string;
  name: string;
  /** "in-app" | "email" | "sms" | "slack" | "teams" | "whatsapp" | "webhook" | "other" */
  kind: string;
  description: string;
  /** "builtin" | "plugin:<name>" */
  provider: string;
  enabled: boolean;
}

export type NotificationTargetInput =
  | { kind: "all_users" }
  | { kind: "user"; entity_id: string }
  | { kind: "username"; name: string }
  | { kind: "group"; group_kind: string; name: string };

export interface NotificationSendResult {
  id: string;
  recipient_count: number;
  channel_results?: {
    channel: string;
    delivered: number;
    failed: number;
    error?: string | null;
  }[];
}

export interface NotificationConfig {
  inbox_cap: number;
  plugin_rate_per_min: number;
}

export const notificationsInbox = () =>
  invoke<NotificationItem[]>("notifications_inbox");
export const notificationsUnreadCount = () =>
  invoke<number>("notifications_unread_count");
export const notificationsMarkRead = (id: string) =>
  invoke<void>("notifications_mark_read", { id });
export const notificationsMarkAllRead = () =>
  invoke<number>("notifications_mark_all_read");
export const notificationsDismiss = (id: string) =>
  invoke<void>("notifications_dismiss", { id });
export const notificationsSend = (
  title: string,
  body: string,
  severity: NotificationSeverity,
  target: NotificationTargetInput,
  channels: string[],
  actionUrl?: string,
) =>
  invoke<NotificationSendResult>("notifications_send", {
    title,
    body,
    severity,
    target,
    channels,
    actionUrl,
  });
export const notificationsChannels = () =>
  invoke<NotificationChannelInfo[]>("notifications_channels");
export const notificationsChannelTest = (channel: string, to: string) =>
  invoke<{ channel: string; delivered: number; failed: number; error?: string | null }>(
    "notifications_channel_test",
    { channel, to },
  );
export const notificationsSent = () =>
  invoke<NotificationItem[]>("notifications_sent");
export const notificationsConfigGet = () =>
  invoke<NotificationConfig>("notifications_config_get");
export const notificationsConfigPut = (
  inboxCap?: number,
  pluginRatePerMin?: number,
) => invoke<void>("notifications_config_put", { inboxCap, pluginRatePerMin });

// MCP Access (vault-side registry + local pairings)
export const mcpListApps = () => invoke<McpApp[]>("mcp_list_apps");
export const mcpWriteApp = (app: {
  name: string;
  approleRole: string;
  description: string;
  toolAllowlist: string[];
  pathScope: string[];
  revealAllowed: boolean;
  destructiveAllowed: boolean;
  ttlSecs: number;
}) => invoke<void>("mcp_write_app", app);
export const mcpDeleteApp = (name: string) => invoke<void>("mcp_delete_app", { name });
export const mcpGrantWaiver = (name: string, reason: string, expiresInDays: number) =>
  invoke<void>("mcp_grant_waiver", { name, reason, expiresInDays });
export const mcpRevokeWaiver = (name: string) => invoke<void>("mcp_revoke_waiver", { name });
export const mcpListTokens = () => invoke<McpToken[]>("mcp_list_tokens");
export const mcpRevokeToken = (accessor: string) => invoke<void>("mcp_revoke_token", { accessor });
export const mcpReadConfig = () => invoke<McpConfig>("mcp_read_config");
export const mcpWriteConfig = (cfg: {
  defaultTtlSecs: number;
  maxTtlSecs: number;
  waiverMaxDays: number;
  cataloguePin: string;
  brokeredSessionsEnabled: boolean;
  /** null resets to the server config / default; [] denies every destination. */
  allowedTargetCidrs: string[] | null;
}) => invoke<void>("mcp_write_config", cfg);
export const mcpCatalogue = () => invoke<McpCatalogue>("mcp_catalogue");
export const mcpPairingsPath = () => invoke<string>("mcp_pairings_path");
export const mcpListPairings = () => invoke<McpPairing[]>("mcp_list_pairings");
export const mcpRevokePairing = (id: string) => invoke<void>("mcp_revoke_pairing", { id });
/** The MCP identity of the vault this window is signed in to (T548). Not secret. */
export const mcpVaultIdentity = () => invoke<string>("mcp_vault_identity");
/** Binds an unassigned pairing to the vault this window is signed in to; the host picks the vault. */
export const mcpRebindPairing = (id: string) => invoke<void>("mcp_rebind_pairing", { id });
// The AI-assistant server this app hosts (T131). None of these carries a token.
export const mcpServerStatus = () => invoke<McpServerStatus>("mcp_server_status");
export const mcpServerSetEnabled = (enabled: boolean) =>
  invoke<McpServerStatus>("mcp_server_set_enabled", { enabled });
export const mcpServerAutostart = () => invoke<McpServerStatus>("mcp_server_autostart");
export const mcpClientSetup = () => invoke<McpClientSetup>("mcp_client_setup");
export const mcpPromptPending = () => invoke<McpPrompt | null>("mcp_prompt_pending");
export const mcpPromptAnswer = (id: string, answer: McpPromptAnswer) =>
  invoke<void>("mcp_prompt_answer", { id, answer });

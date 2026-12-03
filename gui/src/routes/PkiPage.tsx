import { useState, useEffect, useCallback, useMemo, useRef } from "react";
import { Layout } from "../components/Layout";
import {
  Button,
  Card,
  Input,
  Select,
  Textarea,
  Badge,
  Tabs,
  Table,
  Modal,
  ConfirmModal,
  EmptyState,
  useToast,
} from "../components/ui";
import type {
  PkiMountInfo,
  PkiIssuerSummary,
  PkiIssuerDetail,
  PkiRoleConfig,
  PkiIssueResult,
  PkiTidyStatus,
  PkiAutoTidyConfig,
  PkiManagedKey,
  PkiCertRecord,
  PkiChainNode,
  PkiChainPreview,
  PkiCaImportResult,
  PkiImportedCert,
  PkiCertImportFormat,
} from "../lib/types";
import * as api from "../lib/api";
import { PkiKeyRefPicker } from "../components/PkiKeyRefPicker";
import { extractError, isRouteUnsupported } from "../lib/error";
import { cachedRead, invalidateTopic } from "../lib/cache";
import { watchTopic } from "../lib/changeWatcher";
import { topicFor } from "../lib/topics";
import { useAuthStore } from "../stores/authStore";
import { useNamespaceStore } from "../stores/namespaceStore";
import { SUPER_ADMIN } from "../lib/access";

// Remember the last-selected PKI mount per namespace so returning to the page
// (or switching back to a namespace) re-selects it instead of defaulting to the
// first mount. Keyed by the active namespace — mounts are namespace-scoped, so
// a `pki/` in one namespace is unrelated to a `pki/` in another. Root/empty
// namespace uses a stable "" key.
const LAST_MOUNT_KEY = "bv.pki.lastMount";

function readLastMount(namespace: string): string {
  try {
    const raw = localStorage.getItem(LAST_MOUNT_KEY);
    if (!raw) return "";
    const map = JSON.parse(raw);
    const v = map?.[namespace];
    return typeof v === "string" ? v : "";
  } catch {
    return "";
  }
}

function writeLastMount(namespace: string, mount: string): void {
  try {
    const raw = localStorage.getItem(LAST_MOUNT_KEY);
    let map: Record<string, string> = {};
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object") map = parsed;
    }
    if (mount) {
      map[namespace] = mount;
    } else {
      delete map[namespace];
    }
    localStorage.setItem(LAST_MOUNT_KEY, JSON.stringify(map));
  } catch {
    /* storage unavailable — selection still holds in-memory this session */
  }
}

/** Read a picked File into a base64 string. Chunked so large containers
 *  (>~50 KB) don't blow the call-stack limit when fanning the byte array
 *  into `String.fromCharCode` in one shot. Shared by the PKCS#12 key
 *  import and the PEM/PKCS#7/PKCS#12 cert import. */
async function fileToBase64(file: File): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

// Full-admin policy names carry `*`/sudo everywhere, so PKI administration is
// implied without a capability round-trip. `pki-admin` is deliberately NOT in
// this set: its grant is scoped to a specific mount prefix (`pki/*` for the
// builtin policy), so whether it confers admin depends on which mount is being
// viewed — that is resolved per-mount in `usePkiAdmin` below.
const SUPER_ADMIN_POLICIES = new Set<string>(SUPER_ADMIN);

// Capabilities on a mount's admin-only `keys` path that mark the caller as an
// administrator of that mount. `pki-user` has no ACL on `<mount>/keys`, so it
// resolves to a non-admin; `pki-admin` (or a custom per-mount policy) does.
const PKI_ADMIN_CAPS = ["create", "update", "delete", "list", "sudo", "root"];

/**
 * Whether the caller may administer the PKI engine mounted at `mount`
 * (issuer/role/key lifecycle, tidy). Full admins are granted immediately;
 * everyone else is resolved per-mount against `capabilities-self` on the
 * mount's admin-only `keys` path. This makes the GUI reflect per-mount access:
 * a policy scoped to `pki-corp/*` grants admin on `pki-corp/` but not on
 * `pki/`. Returns `false` while the check is in flight and on denial, so
 * read-only callers never see admin controls flash then 403. GUI gating only —
 * the server still enforces every request.
 */
function usePkiAdmin(mount: string): boolean {
  const policies = useAuthStore((s) => s.policies);
  const isSuper = policies.some((p) => SUPER_ADMIN_POLICIES.has(p));
  const [allowed, setAllowed] = useState(isSuper);
  useEffect(() => {
    if (isSuper) {
      setAllowed(true);
      return;
    }
    const m = mount.replace(/\/$/, "");
    if (!m) {
      setAllowed(false);
      return;
    }
    let cancelled = false;
    setAllowed(false);
    const path = `${m}/keys`;
    api
      .capabilitiesSelf([path])
      .then((r) => {
        if (cancelled) return;
        const caps = r.paths[path] ?? [];
        setAllowed(caps.some((c) => PKI_ADMIN_CAPS.includes(c)));
      })
      .catch(() => {
        if (!cancelled) setAllowed(false);
      });
    return () => {
      cancelled = true;
    };
  }, [mount, isSuper]);
  return allowed;
}

type TabId =
  | "issuers"
  | "roles"
  | "keys"
  | "issue"
  | "certs"
  | "csr"
  | "signreq"
  | "tidy"
  | "xca";

const KEY_TYPE_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "ec", label: "ECDSA P-256 (default)" },
  { value: "rsa", label: "RSA" },
  { value: "ed25519", label: "Ed25519" },
  { value: "ml-dsa-44", label: "ML-DSA-44 (PQC)" },
  { value: "ml-dsa-65", label: "ML-DSA-65 (PQC)" },
  { value: "ml-dsa-87", label: "ML-DSA-87 (PQC)" },
];

const RSA_BITS = [
  { value: "2048", label: "2048" },
  { value: "3072", label: "3072" },
  { value: "4096", label: "4096" },
];
const EC_BITS = [
  { value: "256", label: "256 (P-256)" },
  { value: "384", label: "384 (P-384)" },
];

const ALL_USAGES = ["issuing-certificates", "crl-signing", "ocsp-signing"] as const;

// `humantime::parse_duration` (the parser the PKI engine runs on the
// backend) accepts these unit suffixes. Validate against this list at
// submit time so a user who types bare digits gets immediate feedback
// instead of a server round-trip with a generic error.
const DURATION_UNIT_RE = /^\s*(\d+\s*(ns|us|µs|ms|s|m|h|d|w|y))(\s*\d+\s*(ns|us|µs|ms|s|m|h|d|w|y))*\s*$/;

function splitCommaList(value: string): string[] {
  return value
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function defaultRoleConfig(): PkiRoleConfig {
  return {
    // Pre-fill with sensible defaults that are valid duration strings.
    // Empty is also accepted by the backend (falls back to engine defaults),
    // but a no-touch submit with valid units beats a no-touch submit that
    // round-trips an error.
    ttl: "720h",
    max_ttl: "2160h",
    key_type: "ec",
    key_bits: 0,
    allow_localhost: true,
    allow_any_name: true,
    allow_subdomains: false,
    allow_bare_domains: false,
    allow_ip_sans: true,
    server_flag: true,
    client_flag: true,
    use_csr_sans: true,
    use_csr_common_name: true,
    key_usage: ["DigitalSignature", "KeyEncipherment"],
    ext_key_usage: [],
    country: "",
    province: "",
    locality: "",
    organization: "",
    ou: "",
    no_store: false,
    generate_lease: false,
    issuer_ref: "",
    allow_key_reuse: false,
    allowed_key_refs: [],
    manage_private_key: false,
    allowed_domains: [],
    allow_glob_domains: false,
    acme_enabled: true,
    allow_email_sans: false,
    allowed_email_domains: [],
    allow_upn_sans: false,
    allowed_upn_domains: [],
    ext_key_usage_oids: [],
    allow_ad_sid: false,
    ad_sid: "",
    signature_bits: 0,
    not_before_duration: 30,
  };
}

/// Validate a duration string the way the backend's `humantime::parse_duration`
/// would. Empty is allowed (the backend falls back to engine defaults).
/// Returns a human-readable error message on rejection, or `null` on accept.
function validateDurationField(label: string, value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (!DURATION_UNIT_RE.test(trimmed)) {
    return `${label} '${value}' needs a unit suffix — try '720h', '5m', or '8760h'`;
  }
  return null;
}

// Mirrors the engine's route grammar for `roles/<name>`, `issue/<role>` and
// `sign/<role>` (`\w[\w-]*\w` in bv-engine-pki). A name outside it matches
// no route, so the server answers a bare 404 instead of a validation error.
const ROLE_NAME_RE = /^[\p{L}\p{N}_][\p{L}\p{N}_-]*[\p{L}\p{N}_]$/u;

function validateRoleName(name: string): string | null {
  if (!name || ROLE_NAME_RE.test(name)) return null;
  return "Use at least two characters: letters, digits, '_' and '-' only, not starting or ending with '-'. No spaces.";
}

function fmtUnix(t: number | null | undefined): string {
  if (!t || t === 0) return "—";
  return new Date(t * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

/** Pull the CN attribute out of an RFC 4514-style DN string. Returns
 *  empty when no CN= component is present so the caller can fall
 *  back to the full DN. Handles `CN=foo,O=bar` and the variant
 *  produced by `x509-cert`'s `Display` (which separates RDNs with
 *  `,` and unescapes nothing). */
function extractCn(dn: string): string {
  for (const piece of dn.split(",")) {
    const t = piece.trim();
    if (t.toUpperCase().startsWith("CN=")) {
      return t.slice(3);
    }
  }
  return "";
}

export function PkiPage() {
  const { toast } = useToast();
  const namespace = useNamespaceStore((s) => s.active);
  const [mounts, setMounts] = useState<PkiMountInfo[]>([]);
  const [activeMount, setActiveMount] = useState<string>("");
  // Per-mount admin gates the in-mount surfaces (Keys/Tidy tabs, issuer/role/
  // key lifecycle). Mounting and unmounting are mount-table operations that
  // route through `sys/mounts/*` — a root/sudo path — so they are gated on
  // full-admin (`isFullAdmin`) instead, matching the Mounts admin page. A
  // delegated `pki-admin` administers the mount's contents but cannot create
  // or destroy the mount itself.
  const isAdmin = usePkiAdmin(activeMount);
  // Mount-table ops route through the root/sudo `sys/mounts/*` path, so only a
  // true super-admin (not a scoped `exchange-admin`/`plugin-admin`) can mount
  // or unmount — offering the button to anyone else would just 403.
  const isFullAdmin = useAuthStore((s) =>
    s.policies.some((p) => SUPER_ADMIN_POLICIES.has(p)),
  );
  const [tab, setTab] = useState<TabId>("issuers");
  const [showEnable, setShowEnable] = useState(false);
  const [newMountPath, setNewMountPath] = useState("pki/");
  const [enabling, setEnabling] = useState(false);
  const [unmountTarget, setUnmountTarget] = useState<string | null>(null);
  const [unmounting, setUnmounting] = useState(false);
  // The XCA importer ships as an external plugin; the tab only appears
  // when the plugin (named `xca-import`) is registered on this vault.
  const [xcaPluginPresent, setXcaPluginPresent] = useState(false);
  const [xcaPluginVersion, setXcaPluginVersion] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const list = await api.pluginsList();
        if (!cancelled) {
          const found = list.find((p) => p.name === "xca-import");
          setXcaPluginPresent(!!found);
          setXcaPluginVersion(found?.version ?? null);
        }
      } catch {
        /* plugin admin may be gated; treat as absent */
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const refreshMounts = useCallback(async () => {
    try {
      const list = await api.pkiListMounts();
      setMounts(list);
      if (list.length > 0 && !activeMount) {
        const paths = list.map((m) => m.path.replace(/\/$/, ""));
        // Re-select the mount last used in this namespace if it still exists,
        // otherwise fall back to the first mount.
        const remembered = readLastMount(namespace);
        setActiveMount(
          remembered && paths.includes(remembered) ? remembered : paths[0],
        );
      }
    } catch (e) {
      toast("error", extractError(e));
    }
  }, [activeMount, namespace, toast]);

  useEffect(() => {
    refreshMounts();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Persist the current selection per namespace so navigating away and back
  // (or returning to this namespace later) restores it. Covers every setter —
  // the picker, mount-enable, and unmount fallback.
  useEffect(() => {
    if (activeMount) writeLastMount(namespace, activeMount);
  }, [activeMount, namespace]);

  async function handleEnableMount() {
    if (!newMountPath.trim()) return;
    setEnabling(true);
    try {
      await api.pkiEnableMount(newMountPath.trim());
      toast("success", `Mounted PKI engine at ${newMountPath}`);
      setShowEnable(false);
      setNewMountPath("pki/");
      await refreshMounts();
      setActiveMount(newMountPath.trim().replace(/\/$/, ""));
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setEnabling(false);
    }
  }

  async function handleUnmount() {
    const target = unmountTarget;
    if (!target) return;
    setUnmounting(true);
    try {
      await api.pkiDisableMount(target);
      toast("success", `Unmounted PKI engine at ${target}/`);
      setUnmountTarget(null);
      // Drop the active selection if we just removed it, then re-list so the
      // picker falls back to whatever remains (or the empty state).
      const remaining = mounts.filter(
        (m) => m.path.replace(/\/$/, "") !== target,
      );
      setActiveMount(remaining[0]?.path.replace(/\/$/, "") ?? "");
      await refreshMounts();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setUnmounting(false);
    }
  }

  const mountOptions = mounts.length === 0
    ? [{ value: "", label: "No PKI mounts" }]
    : mounts.map((m) => ({
        value: m.path.replace(/\/$/, ""),
        label: m.path,
      }));

  return (
    <Layout>
      <div className="space-y-4">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <h1 className="text-xl font-semibold">PKI</h1>
          {isFullAdmin && (
            <Button onClick={() => setShowEnable(true)}>+ Mount PKI engine</Button>
          )}
        </div>

        <Card>
          <div className="flex items-center gap-3 flex-wrap">
            <label className="text-sm text-[var(--color-text-muted)]">Mount</label>
            <Select
              label=""
              value={activeMount}
              onChange={(e) => setActiveMount(e.target.value)}
              disabled={mounts.length === 0}
              options={mountOptions}
              className="min-w-[200px]"
            />
            <Button variant="ghost" onClick={refreshMounts}>
              Refresh
            </Button>
            {isFullAdmin && activeMount && (
              <Button
                variant="danger"
                className="ml-auto"
                onClick={() => setUnmountTarget(activeMount)}
              >
                Unmount
              </Button>
            )}
          </div>
        </Card>

        {!activeMount ? (
          <Card>
            <EmptyState
              title="No PKI engine mounted"
              description={
                isFullAdmin
                  ? "Mount the PKI engine on a path (typically `pki/`) to manage CAs, roles, and certificate issuance."
                  : "No PKI engine is available. Contact an administrator."
              }
              action={
                isFullAdmin ? (
                  <Button onClick={() => setShowEnable(true)}>Mount PKI engine</Button>
                ) : undefined
              }
            />
          </Card>
        ) : (
          <>
            <Card>
              <Tabs
                tabs={[
                  { id: "issuers", label: "Issuers" },
                  { id: "roles", label: "Roles" },
                  // Keys and Tidy are admin-only surfaces — pki-user
                  // doesn't have ACL on `pki/keys` or `pki/tidy*`.
                  ...(isAdmin
                    ? ([
                        { id: "keys", label: "Keys" },
                      ] as { id: TabId; label: string }[])
                    : []),
                  { id: "issue", label: "Issue" },
                  { id: "certs", label: "Certificates" },
                  { id: "csr", label: "Outgoing CSR" },
                  { id: "signreq", label: "Sign Requests" },
                  ...(isAdmin
                    ? ([{ id: "tidy", label: "Tidy" }] as { id: TabId; label: string }[])
                    : []),
                  ...(xcaPluginPresent && isAdmin
                    ? [{ id: "xca", label: "Import XCA" }]
                    : []),
                ]}
                active={tab}
                onChange={(t) => setTab(t as TabId)}
              />
            </Card>

            {tab === "issuers" && <IssuersTab mount={activeMount} />}
            {tab === "roles" && <RolesTab mount={activeMount} />}
            {tab === "keys" && <KeysTab mount={activeMount} />}
            {tab === "issue" && <IssueTab mount={activeMount} />}
            {tab === "certs" && <CertsTab mount={activeMount} />}
            {tab === "csr" && <ExternalCsrTab mount={activeMount} />}
            {tab === "signreq" && <SignRequestsTab mount={activeMount} />}
            {tab === "tidy" && <TidyTab mount={activeMount} />}
            {tab === "xca" && xcaPluginPresent && (
              <XcaImportTab mount={activeMount} pluginVersion={xcaPluginVersion} />
            )}
          </>
        )}
      </div>

      <Modal
        open={showEnable}
        onClose={() => setShowEnable(false)}
        title="Mount PKI engine"
        size="sm"
        actions={
          <>
            <Button variant="ghost" onClick={() => setShowEnable(false)}>
              Cancel
            </Button>
            <Button onClick={handleEnableMount} disabled={enabling || !newMountPath.trim()}>
              {enabling ? "Mounting..." : "Mount"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Input
            label="Mount path"
            value={newMountPath}
            onChange={(e) => setNewMountPath(e.target.value)}
            placeholder="pki/"
            autoFocus
          />
          <p className="text-xs text-[var(--color-text-muted)]">
            The engine is mounted at <code>/v1/&lt;path&gt;/*</code>. Common choices:{" "}
            <code>pki/</code> for the default mount, <code>pki-int/</code> for an intermediate
            mount.
          </p>
        </div>
      </Modal>

      <ConfirmModal
        open={unmountTarget !== null}
        onClose={() => setUnmountTarget(null)}
        onConfirm={handleUnmount}
        loading={unmounting}
        title="Unmount PKI engine"
        message={`Unmount the PKI engine at "${unmountTarget}/"? This permanently destroys every issuer, key, role, and stored certificate under this mount. This cannot be undone.`}
        confirmPhrase={unmountTarget ?? ""}
        confirmPhraseLabel={`Type the mount path "${unmountTarget}" to confirm`}
        confirmLabel="Unmount"
      />
    </Layout>
  );
}

// ── Issuers Tab ───────────────────────────────────────────────────

function IssuersTab({ mount }: { mount: string }) {
  const { toast } = useToast();
  const isAdmin = usePkiAdmin(mount);
  const [issuers, setIssuers] = useState<PkiIssuerSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [detail, setDetail] = useState<PkiIssuerDetail | null>(null);
  const [showGenerate, setShowGenerate] = useState(false);
  const [showImportCa, setShowImportCa] = useState(false);
  const [showRename, setShowRename] = useState(false);
  const [showUsages, setShowUsages] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<PkiIssuerSummary | null>(null);
  const [exportTarget, setExportTarget] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState("");
  const [usageValues, setUsageValues] = useState<string[]>([]);
  const [showRenew, setShowRenew] = useState(false);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const result = await api.pkiListIssuers(mount);
      setIssuers(result.issuers);
      if (result.issuers.length > 0) {
        const first = detail
          ? result.issuers.find((i) => i.id === detail.id) ?? result.issuers[0]
          : result.issuers[0];
        // pki-user holders can list issuers but not read full issuer
        // detail (only /json, /pem, /der, /crl). Auto-select read is
        // best-effort — swallow ACL errors so the list still renders
        // without toast spam.
        try {
          const d = await api.pkiReadIssuer(mount, first.id);
          setDetail(d);
        } catch {
          setDetail(null);
        }
      } else {
        setDetail(null);
      }
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mount]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  async function selectIssuer(id: string) {
    try {
      const d = await api.pkiReadIssuer(mount, id);
      setDetail(d);
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function setAsDefault(id: string) {
    try {
      await api.pkiSetDefaultIssuer(mount, id);
      toast("success", "Default issuer updated");
      await refresh();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function handleRename() {
    if (!detail || !renameValue.trim()) return;
    try {
      await api.pkiRenameIssuer(mount, detail.id, renameValue.trim());
      toast("success", "Issuer renamed");
      setShowRename(false);
      setRenameValue("");
      await refresh();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function handleSetUsages() {
    if (!detail) return;
    try {
      await api.pkiSetIssuerUsages(mount, detail.id, usageValues);
      toast("success", "Usages updated");
      setShowUsages(false);
      await refresh();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  // The engine refuses to delete the mount's default issuer while other
  // issuers exist — every call that omits `issuer_ref` would then resolve
  // to nothing — and answers 409. We know both facts client-side, so say
  // it in the dialog instead of firing a request that cannot succeed.
  // Deleting the *only* issuer is allowed: that resets the mount.
  const deleteBlocked = !!deleteTarget && deleteTarget.is_default && issuers.length > 1;

  async function handleDelete() {
    if (!deleteTarget || deleteBlocked) return;
    try {
      await api.pkiDeleteIssuer(mount, deleteTarget.id);
      toast("success", `Issuer ${deleteTarget.name} deleted`);
      setDeleteTarget(null);
      await refresh();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  return (
    <Card
      title="Issuers"
      actions={
        isAdmin ? (
          <>
            <Button variant="ghost" onClick={() => setShowImportCa(true)}>
              Import root CA
            </Button>
            <Button onClick={() => setShowGenerate(true)}>+ Generate root CA</Button>
          </>
        ) : undefined
      }
    >
      {loading ? (
        <p className="text-sm text-[var(--color-text-muted)]">Loading…</p>
      ) : issuers.length === 0 ? (
        <EmptyState
          title="No issuers configured"
          description={
            isAdmin
              ? "Generate a root CA to start issuing certificates. The first issuer becomes the mount default automatically."
              : "No issuers are configured yet. Contact an administrator."
          }
          action={
            isAdmin ? (
              <div className="flex items-center gap-2">
                <Button variant="ghost" onClick={() => setShowImportCa(true)}>
                  Import root CA
                </Button>
                <Button onClick={() => setShowGenerate(true)}>Generate root CA</Button>
              </div>
            ) : undefined
          }
        />
      ) : (
        // `min-h` on the grid stretches the panel to fill the
        // viewport vertically; the right-hand detail column inherits
        // that height via grid auto-stretch. `max-h` on the left list
        // bounds it so a long issuer list scrolls inside its column
        // instead of pushing the rest of the page off-screen. See
        // also the CertsTab table for the same pattern.
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 min-h-[calc(100vh-22rem)]">
          <div className="min-h-0">
            <div className="space-y-1 max-h-[calc(100vh-22rem)] overflow-auto">
              {issuers.map((i) => (
                <button
                  key={i.id}
                  onClick={() => selectIssuer(i.id)}
                  className={`block w-full text-left px-3 py-2 rounded-lg text-sm transition-colors ${
                    detail?.id === i.id
                      ? "bg-[var(--color-surface-hover)] font-semibold"
                      : "hover:bg-[var(--color-surface-hover)]"
                  }`}
                >
                  <span className="truncate">{i.name}</span>
                  {i.is_default && (
                    <Badge label="default" variant="success" />
                  )}
                </button>
              ))}
            </div>
          </div>

          {detail && (
            <div className="lg:col-span-2 space-y-3 min-w-0">
              <div className="grid grid-cols-2 gap-3">
                <Field label="Name" value={detail.name} />
                <Field label="Kind" value={detail.ca_kind} />
                <Field label="Common Name" value={detail.common_name} />
                <Field label="Key Type" value={detail.key_type} />
                <Field
                  label="Not After"
                  value={
                    fmtUnix(detail.not_after) +
                    (detail.not_after > 0 && detail.not_after * 1000 < Date.now() ? " (expired)" : "")
                  }
                />
                <Field label="Default" value={detail.is_default ? "yes" : "no"} />
                <Field label="Issuer ID" value={detail.id} mono />
                <Field label="Usages" value={detail.usage.join(", ") || "(none)"} />
                {detail.key_id && (
                  <Field
                    label="Backing key (managed-key UUID)"
                    value={detail.key_id}
                    mono
                  />
                )}
              </div>
              <div className="flex gap-2 flex-wrap">
                {isAdmin && !detail.is_default && (
                  <Button variant="ghost" onClick={() => setAsDefault(detail.id)}>
                    Set as default
                  </Button>
                )}
                {isAdmin && (
                  <Button
                    variant="ghost"
                    onClick={() => {
                      setRenameValue(detail.name);
                      setShowRename(true);
                    }}
                  >
                    Rename
                  </Button>
                )}
                {isAdmin && (
                  <Button
                    variant="ghost"
                    onClick={() => {
                      setUsageValues(detail.usage);
                      setShowUsages(true);
                    }}
                  >
                    Edit usages
                  </Button>
                )}
                {/* Key-less (trust/chain-only) issuers have no backing key
                    to certify; the engine refuses them, so don't offer it. */}
                {isAdmin && !!detail.key_id && (
                  <Button variant="ghost" onClick={() => setShowRenew(true)}>
                    Renew
                  </Button>
                )}
                <Button
                  variant="ghost"
                  onClick={() => setExportTarget(detail.id)}
                >
                  Export
                </Button>
                {isAdmin && (
                  <Button
                    variant="ghost"
                    onClick={() =>
                      setDeleteTarget({
                        id: detail.id,
                        name: detail.name,
                        is_default: detail.is_default,
                      })
                    }
                  >
                    Delete
                  </Button>
                )}
              </div>
              <Textarea
                label="Certificate (PEM)"
                value={detail.certificate}
                readOnly
                rows={8}
                className="font-mono text-xs"
              />
            </div>
          )}
        </div>
      )}

      <GenerateRootModal
        open={showGenerate}
        onClose={() => setShowGenerate(false)}
        mount={mount}
        onSuccess={refresh}
      />

      <ImportRootCaModal
        open={showImportCa}
        onClose={() => setShowImportCa(false)}
        mount={mount}
        onSuccess={refresh}
      />

      <Modal
        open={showRename}
        onClose={() => setShowRename(false)}
        title="Rename issuer"
        size="sm"
        actions={
          <>
            <Button variant="ghost" onClick={() => setShowRename(false)}>
              Cancel
            </Button>
            <Button onClick={handleRename} disabled={!renameValue.trim()}>
              Rename
            </Button>
          </>
        }
      >
        <Input
          label="New name"
          value={renameValue}
          onChange={(e) => setRenameValue(e.target.value)}
          autoFocus
        />
      </Modal>

      <Modal
        open={showUsages}
        onClose={() => setShowUsages(false)}
        title="Edit issuer usages"
        size="sm"
        actions={
          <>
            <Button variant="ghost" onClick={() => setShowUsages(false)}>
              Cancel
            </Button>
            <Button onClick={handleSetUsages} disabled={usageValues.length === 0}>
              Save
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {ALL_USAGES.map((u) => (
            <label key={u} className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={usageValues.includes(u)}
                onChange={(e) => {
                  if (e.target.checked) {
                    setUsageValues((prev) => Array.from(new Set([...prev, u])));
                  } else {
                    setUsageValues((prev) => prev.filter((v) => v !== u));
                  }
                }}
              />
              <code>{u}</code>
            </label>
          ))}
          <p className="text-xs text-[var(--color-text-muted)]">
            At least one usage must be enabled. An issuer with no usages can never be invoked.
          </p>
        </div>
      </Modal>

      <RenewIssuerModal
        open={showRenew}
        onClose={() => setShowRenew(false)}
        mount={mount}
        issuer={detail}
        onRenewed={selectIssuer}
      />

      <ConfirmModal
        open={!!deleteTarget}
        onClose={() => setDeleteTarget(null)}
        onConfirm={handleDelete}
        title="Delete issuer?"
        message={
          !deleteTarget
            ? ""
            : deleteBlocked
              ? `"${deleteTarget.name}" is this mount's default issuer and other issuers still exist. Select another issuer, use "Set as default", then delete this one.`
              : `Delete issuer "${deleteTarget.name}"? Certs already issued by this issuer remain in the cert store and tidy will sweep them after expiry.`
        }
        confirmLabel="Delete"
        variant="danger"
        confirmDisabled={deleteBlocked}
      />
      <ExportModal
        open={!!exportTarget}
        kind="issuer"
        mount={mount}
        target={exportTarget ?? ""}
        onClose={() => setExportTarget(null)}
      />
    </Card>
  );
}

// ── Renew Issuer Modal ───────────────────────────────────────────

/** Re-issue an issuer CA certificate for the same key and subject (T455).
 *  Id, name, default pointer and usages survive, so the caller only needs
 *  to re-read the issuer detail afterwards (`onRenewed`). */
function RenewIssuerModal({
  open,
  onClose,
  mount,
  issuer,
  onRenewed,
}: {
  open: boolean;
  onClose: () => void;
  mount: string;
  issuer: PkiIssuerDetail | null;
  onRenewed: (issuerId: string) => Promise<void> | void;
}) {
  const { toast } = useToast();
  const [ttl, setTtl] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (open) setTtl("");
  }, [open]);

  async function submit() {
    if (!issuer || busy) return;
    setBusy(true);
    try {
      const r = await api.pkiRenewIssuer(mount, issuer.id, ttl.trim() || undefined);
      const by = r.signed_by === "self" ? "re-signed with its own key" : "re-signed by " + r.signed_by;
      const clamped = r.ttl_clamped ? "; validity capped at the parent issuer expiry" : "";
      toast("success", "Issuer " + r.issuer_name + " renewed until " + fmtUnix(r.not_after) + " (" + by + clamped + ")");
      onClose();
      await onRenewed(r.issuer_id);
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onClose={() => {
        if (!busy) onClose();
      }}
      title="Renew issuer certificate"
      size="md"
      actions={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={busy || !issuer}>
            {busy ? "Renewing…" : "Renew"}
          </Button>
        </>
      }
    >
      {issuer && (
        <div className="space-y-3 min-w-0">
          <p className="text-sm">
            Issue a new CA certificate for <strong className="break-all">{issuer.name}</strong> with the
            same key and subject (<span className="break-all">{issuer.common_name || "no CN"}</span>).
            Certificates it already issued keep chaining to it. The current certificate (Not After{" "}
            {fmtUnix(issuer.not_after)}) is kept in the issuer history.
          </p>
          <p className="text-xs text-[var(--color-text-muted)]">
            A self-signed issuer is re-signed with its own key. An intermediate is re-signed by its
            parent issuer on this mount and cannot outlive it; one whose parent is not on this mount
            must be renewed at that CA.
          </p>
          <Input
            label="Validity (TTL)"
            value={ttl}
            onChange={(e) => setTtl(e.target.value)}
            placeholder="e.g. 87600h"
            hint="Leave empty to keep the validity span of the current certificate."
            autoFocus
          />
        </div>
      )}
    </Modal>
  );
}

// ── Generate Root Modal ──────────────────────────────────────────

function GenerateRootModal({
  open,
  onClose,
  mount,
  onSuccess,
}: {
  open: boolean;
  onClose: () => void;
  mount: string;
  onSuccess: () => void;
}) {
  const { toast } = useToast();
  const [commonName, setCommonName] = useState("");
  const [organization, setOrganization] = useState("");
  const [keyType, setKeyType] = useState("ec");
  const [keyBits, setKeyBits] = useState("0");
  const [ttl, setTtl] = useState("87600h");
  const [issuerName, setIssuerName] = useState("");
  const [exported, setExported] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ private_key?: string } | null>(null);

  function reset() {
    setCommonName("");
    setOrganization("");
    setKeyType("ec");
    setKeyBits("0");
    setTtl("87600h");
    setIssuerName("");
    setExported(false);
    setResult(null);
  }

  async function submit() {
    if (!commonName.trim()) return;
    setBusy(true);
    try {
      const r = await api.pkiGenerateRoot({
        mount,
        mode: exported ? "exported" : "internal",
        common_name: commonName.trim(),
        organization: organization.trim() || undefined,
        key_type: keyType,
        key_bits: Number(keyBits) || undefined,
        ttl: ttl.trim() || undefined,
        issuer_name: issuerName.trim() || undefined,
      });
      toast("success", `Root CA generated as issuer "${r.issuer_name}"`);
      setResult({ private_key: r.private_key });
      onSuccess();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  function handleClose() {
    reset();
    onClose();
  }

  const bitsOptions = keyType === "rsa" ? RSA_BITS : keyType === "ec" ? EC_BITS : [];

  return (
    <Modal
      open={open}
      onClose={handleClose}
      title="Generate root CA"
      size="md"
      actions={
        result ? (
          <Button onClick={handleClose}>Close</Button>
        ) : (
          <>
            <Button variant="ghost" onClick={handleClose}>
              Cancel
            </Button>
            <Button onClick={submit} disabled={busy || !commonName.trim()}>
              {busy ? "Generating…" : "Generate"}
            </Button>
          </>
        )
      }
    >
      {result ? (
        <div className="space-y-3">
          <p className="text-sm text-green-500">Root CA generated.</p>
          {result.private_key && (
            <Textarea
              label="Private key (PKCS#8 PEM) — store this securely; it will not be shown again"
              value={result.private_key}
              readOnly
              rows={8}
              className="font-mono text-xs"
            />
          )}
        </div>
      ) : (
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-3">
            <Input
              label="Common Name"
              value={commonName}
              onChange={(e) => setCommonName(e.target.value)}
              placeholder="My Internal Root"
              autoFocus
            />
            <Input
              label="Organization (optional)"
              value={organization}
              onChange={(e) => setOrganization(e.target.value)}
            />
            <Select
              label="Key type"
              value={keyType}
              onChange={(e) => {
                setKeyType(e.target.value);
                setKeyBits("0");
              }}
              options={KEY_TYPE_OPTIONS}
            />
            {bitsOptions.length > 0 && (
              <Select
                label="Key bits"
                value={keyBits === "0" ? bitsOptions[0].value : keyBits}
                onChange={(e) => setKeyBits(e.target.value)}
                options={bitsOptions}
              />
            )}
            <Input
              label="TTL"
              value={ttl}
              onChange={(e) => setTtl(e.target.value)}
              placeholder="87600h (10 years)"
            />
            <Input
              label="Issuer name (optional)"
              value={issuerName}
              onChange={(e) => setIssuerName(e.target.value)}
              placeholder="default | issuer-2 | …"
            />
          </div>
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={exported}
              onChange={(e) => setExported(e.target.checked)}
            />
            Export private key (returns the key in the response — copy it before closing)
          </label>
        </div>
      )}
    </Modal>
  );
}

// ── CA chain tree ─────────────────────────────────────────────────

/** Normalised node the {@link ChainTree} renders. Both the pre-import
 *  preview ({@link PkiChainNode}) and the post-import result
 *  ({@link PkiImportedCert}) adapt into this shape. */
type ChainTreeNode = {
  key: string;
  subject: string;
  issuer: string;
  label: string;
  serial: string;
  selfSigned: boolean;
  isCa?: boolean;
  hasKey?: boolean;
  keyless?: boolean;
  skipped?: boolean;
  issuerName?: string;
};

function previewToTree(nodes: PkiChainNode[]): ChainTreeNode[] {
  return nodes.map((n, i) => ({
    key: `${n.serial}-${i}`,
    subject: n.subject,
    issuer: n.issuer,
    label: n.common_name || n.subject || `serial ${n.serial}`,
    serial: n.serial,
    selfSigned: n.self_signed,
    isCa: n.is_ca,
  }));
}

function importedToTree(certs: PkiImportedCert[]): ChainTreeNode[] {
  return certs.map((c, i) => ({
    key: `${c.serial}-${i}`,
    subject: c.subject,
    issuer: c.issuer,
    label: c.common_name || c.subject || `serial ${c.serial}`,
    serial: c.serial,
    selfSigned: c.self_signed,
    hasKey: c.has_key,
    keyless: c.keyless,
    skipped: c.skipped,
    issuerName: c.issuer_name,
  }));
}

/** Render a set of CA certs as a hierarchy: each node is placed under
 *  the node whose Subject DN equals its Issuer DN. Self-signed certs (or
 *  certs whose issuer isn't in the set) are roots. Cycle- and
 *  duplicate-subject-safe. */
function ChainTree({ nodes }: { nodes: ChainTreeNode[] }) {
  const { roots, childrenOf } = useMemo(() => {
    const bySubject = new Map<string, ChainTreeNode>();
    for (const n of nodes) if (!bySubject.has(n.subject)) bySubject.set(n.subject, n);
    const childrenOf = new Map<string, ChainTreeNode[]>();
    const roots: ChainTreeNode[] = [];
    for (const n of nodes) {
      const parent =
        !n.selfSigned && n.issuer !== n.subject ? bySubject.get(n.issuer) : undefined;
      if (parent && parent.subject !== n.subject) {
        const arr = childrenOf.get(parent.subject) ?? [];
        arr.push(n);
        childrenOf.set(parent.subject, arr);
      } else {
        roots.push(n);
      }
    }
    return { roots, childrenOf };
  }, [nodes]);

  if (nodes.length === 0) return null;

  const renderNode = (node: ChainTreeNode, depth: number, visited: Set<string>) => {
    if (visited.has(node.subject)) return null;
    visited.add(node.subject);
    const kids = childrenOf.get(node.subject) ?? [];
    return (
      <div
        key={node.key}
        className={
          depth > 0 ? "ml-3 border-l border-[var(--color-border)] pl-3" : ""
        }
      >
        <div className="flex flex-wrap items-center gap-2 py-1">
          <span className="text-sm font-medium truncate min-w-0">{node.label}</span>
          <Badge label={node.selfSigned ? "root" : "intermediate"} variant={node.selfSigned ? "info" : "neutral"} />
          {node.isCa === false && <Badge label="not a CA" variant="error" />}
          {node.hasKey && <Badge label="signing (has key)" variant="success" />}
          {node.keyless && <Badge label="trust-only" variant="warning" />}
          {node.skipped && <Badge label="already present" variant="neutral" />}
          {node.issuerName ? (
            <code className="text-xs text-[var(--color-text-muted)] truncate min-w-0">
              {node.issuerName}
            </code>
          ) : null}
        </div>
        {kids.map((k) => renderNode(k, depth + 1, visited))}
      </div>
    );
  };

  const visited = new Set<string>();
  return (
    <div className="rounded-lg border border-[var(--color-border)] bg-[var(--color-surface)] p-3 overflow-x-auto">
      {roots.map((r) => renderNode(r, 0, visited))}
    </div>
  );
}

// ── Import root CA Modal ──────────────────────────────────────────

/** Two-mode root CA importer:
 *  - **PEM bundle**: textarea, accepts one or more CA cert PEM blocks
 *    and (optionally) an unencrypted private key concatenated. As the
 *    operator types, the paste is parsed locally into a live chain tree.
 *  - **PKCS#12**: file picker (`.p12` / `.pfx`) + passphrase. The
 *    file is read in the renderer, base64-encoded, and unwrapped on
 *    the Tauri side; the passphrase never leaves the local process.
 *
 *  Both modes go through `pki/config/ca`. The cert matching the private
 *  key (if any) becomes a signing issuer; every other CA cert imports as
 *  a key-less trust/chain anchor. The imported hierarchy is shown as a
 *  tree on success. */
function ImportRootCaModal({
  open,
  onClose,
  mount,
  onSuccess,
}: {
  open: boolean;
  onClose: () => void;
  mount: string;
  onSuccess: () => void;
}) {
  const { toast } = useToast();
  const [mode, setMode] = useState<"pem" | "pkcs12">("pem");
  const [issuerName, setIssuerName] = useState("");
  const [pemBundle, setPemBundle] = useState("");
  const [pkcs12Name, setPkcs12Name] = useState("");
  const [pkcs12B64, setPkcs12B64] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState<PkiChainPreview | null>(null);
  const [imported, setImported] = useState<PkiCaImportResult | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Live preview: parse the pasted PEM locally (no vault call) on a
  // short debounce so the tree tracks typing without a parse per keystroke.
  useEffect(() => {
    if (mode !== "pem" || !pemBundle.trim()) {
      setPreview(null);
      return;
    }
    let cancelled = false;
    const handle = setTimeout(() => {
      api
        .pkiParseChain(pemBundle)
        .then((p) => {
          if (!cancelled) setPreview(p);
        })
        .catch(() => {
          if (!cancelled) setPreview(null);
        });
    }, 300);
    return () => {
      cancelled = true;
      clearTimeout(handle);
    };
  }, [pemBundle, mode]);

  function reset() {
    setMode("pem");
    setIssuerName("");
    setPemBundle("");
    setPkcs12Name("");
    setPkcs12B64("");
    setPassphrase("");
    setPreview(null);
    setImported(null);
  }

  function handleClose() {
    reset();
    onClose();
  }

  async function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setPkcs12Name(file.name);
    const buf = await file.arrayBuffer();
    // Encode as base64 — chunked to dodge the call-stack limit on
    // large containers (>~50 KB) when fanning the byte array into
    // String.fromCharCode in one shot.
    const bytes = new Uint8Array(buf);
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
    }
    setPkcs12B64(btoa(binary));
  }

  async function submit() {
    setBusy(true);
    try {
      let r: PkiCaImportResult;
      if (mode === "pem") {
        if (!pemBundle.trim()) {
          toast("error", "Paste a PEM bundle (one or more CA certs, optionally a key).");
          return;
        }
        r = await api.pkiImportCaBundle({
          mount,
          pem_bundle: pemBundle.trim(),
          issuer_name: issuerName.trim() || undefined,
        });
      } else {
        if (!pkcs12B64) {
          toast("error", "Select a .p12 / .pfx file first.");
          return;
        }
        r = await api.pkiImportCaPkcs12({
          mount,
          pkcs12_b64: pkcs12B64,
          passphrase,
          issuer_name: issuerName.trim() || undefined,
        });
      }
      const newCount = r.imported_issuers.length;
      const keyCount = r.imported_keys.length;
      toast(
        "success",
        newCount === 0
          ? "Nothing new — every cert was already present."
          : `Imported ${newCount} issuer${newCount === 1 ? "" : "s"}` +
              (keyCount ? ` (${keyCount} signing)` : " (trust-only)"),
      );
      setImported(r);
      onSuccess();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  const canSubmit =
    !busy &&
    (mode === "pem" ? pemBundle.trim().length > 0 : pkcs12B64.length > 0);

  // ── Result view: shown after a successful import ──────────────────
  if (imported) {
    const treeNodes = importedToTree(imported.chain);
    const newCount = imported.imported_issuers.length;
    return (
      <Modal
        open={open}
        onClose={handleClose}
        title="Import complete"
        size="lg"
        actions={
          <Button onClick={handleClose}>Done</Button>
        }
      >
        <div className="space-y-3">
          <p className="text-sm text-[var(--color-text-muted)]">
            {newCount === 0
              ? "Every certificate was already present at this mount — nothing changed."
              : `Imported ${newCount} issuer${newCount === 1 ? "" : "s"}. ` +
                (imported.imported_keys.length
                  ? "The cert matching the private key is a signing issuer; the rest are trust/chain anchors."
                  : "All certs were imported as trust/chain anchors (no signing key).")}
          </p>
          {treeNodes.length > 0 ? <ChainTree nodes={treeNodes} /> : null}
        </div>
      </Modal>
    );
  }

  return (
    <Modal
      open={open}
      onClose={handleClose}
      title="Import root CA"
      size="lg"
      actions={
        <>
          <Button variant="ghost" onClick={handleClose}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={!canSubmit}>
            {busy ? "Importing…" : "Import"}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="flex items-center gap-2 text-sm">
          <button
            type="button"
            className={`px-3 py-1.5 rounded-lg border ${
              mode === "pem"
                ? "border-[var(--color-primary)] text-[var(--color-primary)]"
                : "border-[var(--color-border)] text-[var(--color-text-muted)]"
            }`}
            onClick={() => setMode("pem")}
          >
            PEM bundle
          </button>
          <button
            type="button"
            className={`px-3 py-1.5 rounded-lg border ${
              mode === "pkcs12"
                ? "border-[var(--color-primary)] text-[var(--color-primary)]"
                : "border-[var(--color-border)] text-[var(--color-text-muted)]"
            }`}
            onClick={() => setMode("pkcs12")}
          >
            PKCS#12 (.p12 / .pfx)
          </button>
        </div>

        <Input
          label="Issuer name (optional)"
          value={issuerName}
          onChange={(e) => setIssuerName(e.target.value)}
          placeholder="Names the signing issuer; chain certs use their CN"
        />

        {mode === "pem" ? (
          <>
            <Textarea
              label="PEM bundle"
              value={pemBundle}
              onChange={(e) => setPemBundle(e.target.value)}
              rows={12}
              placeholder={
                "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----\n" +
                "-----BEGIN PRIVATE KEY-----\n…\n-----END PRIVATE KEY-----"
              }
            />
            <p className="text-xs text-[var(--color-text-muted)]">
              Paste one or more CA certificates. Include the unencrypted
              private key (PKCS#8 / RSA / EC) to import a signing issuer; the
              cert it matches becomes the signer and any other CA certs
              (root, intermediates) import as trust/chain anchors. With no
              key, every CA imports as trust-only.
            </p>
            {preview ? (
              <div className="space-y-2">
                {preview.nodes.length > 0 ? (
                  <>
                    <div className="text-xs font-medium text-[var(--color-text-muted)]">
                      Chain preview
                    </div>
                    <ChainTree nodes={previewToTree(preview.nodes)} />
                  </>
                ) : null}
                {preview.warnings.map((w, i) => (
                  <p
                    key={i}
                    className="text-xs text-yellow-400 flex items-start gap-1.5"
                  >
                    <span aria-hidden>⚠</span>
                    <span className="min-w-0">{w}</span>
                  </p>
                ))}
              </div>
            ) : null}
          </>
        ) : (
          <>
            <div className="space-y-1">
              <label className="text-xs text-[var(--color-text-muted)]">
                PKCS#12 file
              </label>
              <input
                ref={fileInputRef}
                type="file"
                accept=".p12,.pfx,application/x-pkcs12"
                onChange={onFile}
                className="hidden"
              />
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="px-3 py-1.5 rounded-lg border border-[var(--color-border)] text-sm hover:border-[var(--color-primary)] hover:text-[var(--color-primary)]"
                >
                  {pkcs12Name ? "Choose a different file" : "Choose file…"}
                </button>
                {pkcs12Name ? (
                  <code className="text-xs text-[var(--color-text-muted)] truncate min-w-0">
                    {pkcs12Name}
                  </code>
                ) : (
                  <span className="text-xs text-[var(--color-text-muted)]">
                    No file selected
                  </span>
                )}
              </div>
            </div>
            <Input
              label="Passphrase"
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder="Leave blank for password-less containers"
            />
            <p className="text-xs text-[var(--color-text-muted)]">
              The container is unwrapped locally inside the Tauri process —
              the passphrase is not sent over the network. Encrypted private
              keys are re-emitted as unencrypted PKCS#8 before being handed
              to the engine, which seals them with the mount's barrier.
            </p>
          </>
        )}
      </div>
    </Modal>
  );
}

// ── Roles Tab ─────────────────────────────────────────────────────

function RolesTab({ mount }: { mount: string }) {
  const { toast } = useToast();
  const [roles, setRoles] = useState<string[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [config, setConfig] = useState<PkiRoleConfig | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [newName, setNewName] = useState("");
  const [draft, setDraft] = useState<PkiRoleConfig>(defaultRoleConfig());
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const list = await api.pkiListRoles(mount);
      setRoles(list);
      if (selected && !list.includes(selected)) setSelected(null);
      if (selected && list.includes(selected)) {
        const c = await api.pkiReadRole(mount, selected);
        setConfig(c);
      }
    } catch (e) {
      toast("error", extractError(e));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mount, selected]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  async function selectRole(name: string) {
    try {
      const c = await api.pkiReadRole(mount, name);
      setSelected(name);
      setConfig(c);
      setEditing(false);
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function handleCreate() {
    if (!newName.trim() || validateRoleName(newName.trim())) return;
    const ttlError = validateDurationField("TTL", draft.ttl);
    if (ttlError) {
      toast("error", ttlError);
      return;
    }
    const maxTtlError = validateDurationField("Max TTL", draft.max_ttl);
    if (maxTtlError) {
      toast("error", maxTtlError);
      return;
    }
    try {
      await api.pkiWriteRole(mount, newName.trim(), draft);
      toast("success", `Role ${newName} created`);
      setShowCreate(false);
      setNewName("");
      setDraft(defaultRoleConfig());
      await refresh();
      const created = newName.trim();
      setSelected(created);
      const c = await api.pkiReadRole(mount, created);
      setConfig(c);
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function handleSaveEdit() {
    if (!selected || !config) return;
    const ttlError = validateDurationField("TTL", config.ttl);
    if (ttlError) {
      toast("error", ttlError);
      return;
    }
    const maxTtlError = validateDurationField("Max TTL", config.max_ttl);
    if (maxTtlError) {
      toast("error", maxTtlError);
      return;
    }
    try {
      await api.pkiWriteRole(mount, selected, config);
      toast("success", "Role updated");
      setEditing(false);
      await refresh();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    try {
      await api.pkiDeleteRole(mount, deleteTarget);
      toast("success", `Role ${deleteTarget} deleted`);
      setDeleteTarget(null);
      if (selected === deleteTarget) {
        setSelected(null);
        setConfig(null);
      }
      await refresh();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  return (
    <Card title="Roles" actions={<Button onClick={() => setShowCreate(true)}>+ Create role</Button>}>
      {roles.length === 0 ? (
        <EmptyState
          title="No roles configured"
          description="Create a role to define which CN, SANs, and TTLs are allowed when issuing certificates."
          action={<Button onClick={() => setShowCreate(true)}>Create role</Button>}
        />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="space-y-1">
            {roles.map((r) => (
              <button
                key={r}
                onClick={() => selectRole(r)}
                className={`block w-full text-left px-3 py-2 rounded-lg text-sm transition-colors ${
                  selected === r
                    ? "bg-[var(--color-surface-hover)] font-semibold"
                    : "hover:bg-[var(--color-surface-hover)]"
                }`}
              >
                {r}
              </button>
            ))}
          </div>
          <div className="lg:col-span-2 min-w-0">
            {config ? (
              <RoleEditor
                config={config}
                editing={editing}
                onChange={setConfig}
                onEdit={() => setEditing(true)}
                onSave={handleSaveEdit}
                onCancel={() => {
                  setEditing(false);
                  if (selected) selectRole(selected);
                }}
                onDelete={() => selected && setDeleteTarget(selected)}
              />
            ) : (
              <p className="text-sm text-[var(--color-text-muted)]">
                Select a role to view its configuration.
              </p>
            )}
          </div>
        </div>
      )}

      <Modal
        open={showCreate}
        onClose={() => setShowCreate(false)}
        title="Create role"
        size="lg"
        actions={
          <>
            <Button variant="ghost" onClick={() => setShowCreate(false)}>
              Cancel
            </Button>
            <Button
              onClick={handleCreate}
              disabled={!newName.trim() || validateRoleName(newName.trim()) !== null}
            >
              Create
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Input
            label="Role name"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            placeholder="web-server"
            error={validateRoleName(newName.trim()) ?? undefined}
            autoFocus
          />
          <RoleEditor config={draft} editing={true} onChange={setDraft} compact />
        </div>
      </Modal>

      <ConfirmModal
        open={!!deleteTarget}
        onClose={() => setDeleteTarget(null)}
        onConfirm={handleDelete}
        title="Delete role?"
        message={`Delete role "${deleteTarget}"? Existing certs issued under this role keep working until they expire or are revoked.`}
        confirmLabel="Delete"
        variant="danger"
      />
    </Card>
  );
}

function RoleEditor({
  config,
  editing,
  onChange,
  onEdit,
  onSave,
  onCancel,
  onDelete,
  compact,
}: {
  config: PkiRoleConfig;
  editing: boolean;
  onChange: (c: PkiRoleConfig) => void;
  onEdit?: () => void;
  onSave?: () => void;
  onCancel?: () => void;
  onDelete?: () => void;
  compact?: boolean;
}) {
  const set = (patch: Partial<PkiRoleConfig>) => onChange({ ...config, ...patch });

  return (
    <div className="space-y-3">
      <div className="grid grid-cols-2 gap-3">
        <Input
          label="TTL"
          value={config.ttl}
          onChange={(e) => set({ ttl: e.target.value })}
          disabled={!editing}
          placeholder="720h"
        />
        <Input
          label="Max TTL"
          value={config.max_ttl}
          onChange={(e) => set({ max_ttl: e.target.value })}
          disabled={!editing}
          placeholder="2160h"
        />
        <Select
          label="Key type"
          value={config.key_type}
          onChange={(e) => set({ key_type: e.target.value })}
          disabled={!editing}
          options={KEY_TYPE_OPTIONS}
        />
        <Input
          label="Key bits (0 = default)"
          type="number"
          value={config.key_bits}
          onChange={(e) => set({ key_bits: Number(e.target.value) })}
          disabled={!editing}
        />
        <Input
          label="Issuer ref (empty = mount default)"
          value={config.issuer_ref}
          onChange={(e) => set({ issuer_ref: e.target.value })}
          disabled={!editing}
          placeholder="default | uuid"
        />
        <Input
          label="Organization"
          value={config.organization}
          onChange={(e) => set({ organization: e.target.value })}
          disabled={!editing}
        />
        <Input
          label="Organizational unit (OU)"
          value={config.ou}
          onChange={(e) => set({ ou: e.target.value })}
          disabled={!editing}
        />
        <Input
          label="Country (C)"
          value={config.country}
          onChange={(e) => set({ country: e.target.value })}
          disabled={!editing}
          placeholder="BR"
        />
        <Input
          label="Province / state (ST)"
          value={config.province}
          onChange={(e) => set({ province: e.target.value })}
          disabled={!editing}
        />
        <Input
          label="Locality (L)"
          value={config.locality}
          onChange={(e) => set({ locality: e.target.value })}
          disabled={!editing}
        />
      </div>

      {!compact && (
        <div className="grid grid-cols-2 gap-2">
          <Toggle
            label="allow_any_name"
            checked={config.allow_any_name}
            onChange={(b) => set({ allow_any_name: b })}
            disabled={!editing}
          />
          <Toggle
            label="allow_localhost"
            checked={config.allow_localhost}
            onChange={(b) => set({ allow_localhost: b })}
            disabled={!editing}
          />
          <Toggle
            label="allow_subdomains"
            checked={config.allow_subdomains}
            onChange={(b) => set({ allow_subdomains: b })}
            disabled={!editing}
          />
          <Toggle
            label="allow_bare_domains"
            checked={config.allow_bare_domains}
            onChange={(b) => set({ allow_bare_domains: b })}
            disabled={!editing}
          />
          <Toggle
            label="allow_ip_sans"
            checked={config.allow_ip_sans}
            onChange={(b) => set({ allow_ip_sans: b })}
            disabled={!editing}
          />
          <Toggle
            label="server_flag (ServerAuth EKU)"
            checked={config.server_flag}
            onChange={(b) => set({ server_flag: b })}
            disabled={!editing}
          />
          <Toggle
            label="client_flag (ClientAuth EKU)"
            checked={config.client_flag}
            onChange={(b) => set({ client_flag: b })}
            disabled={!editing}
          />
          <Toggle
            label="no_store"
            checked={config.no_store}
            onChange={(b) => set({ no_store: b })}
            disabled={!editing || (config.manage_private_key && !config.no_store)}
          />
          <Toggle
            label="allow_glob_domains"
            checked={config.allow_glob_domains}
            onChange={(b) => set({ allow_glob_domains: b })}
            disabled={!editing}
          />
          <Toggle
            label="acme_enabled"
            checked={config.acme_enabled}
            onChange={(b) => set({ acme_enabled: b })}
            disabled={!editing}
          />
          <Toggle
            label="allow_key_reuse"
            checked={config.allow_key_reuse}
            onChange={(b) => set({ allow_key_reuse: b })}
            disabled={!editing}
          />
          <ManagePrivateKeyToggle config={config} editing={editing} set={set} />
          <Toggle
            label="allow_email_sans (rfc822Name / S/MIME)"
            checked={config.allow_email_sans}
            onChange={(b) => set({ allow_email_sans: b })}
            disabled={!editing}
          />
          <Toggle
            label="allow_upn_sans (AD smart-card UPN)"
            checked={config.allow_upn_sans}
            onChange={(b) => set({ allow_upn_sans: b })}
            disabled={!editing}
          />
          <Toggle
            label="allow_ad_sid (KB5014754 SID extension)"
            checked={config.allow_ad_sid}
            onChange={(b) => set({ allow_ad_sid: b })}
            disabled={!editing}
          />
        </div>
      )}

      {compact && <ManagePrivateKeyToggle config={config} editing={editing} set={set} />}

      {config.manage_private_key && (
        <p className="text-xs text-[var(--color-text-muted)]">
          Every certificate issued under this role keeps its private key in{" "}
          <strong>Keys</strong>, bound to the certificate. Export it from{" "}
          <strong>Certificates → Export</strong> with “Include private key”.
          Does not apply to CSR signing. Requires <code>no_store</code> off.
        </p>
      )}

      {!compact && (
        <div className="grid grid-cols-1 gap-3">
          <Input
            label="allowed_domains (comma-separated)"
            value={config.allowed_domains.join(",")}
            onChange={(e) =>
              set({
                allowed_domains: e.target.value
                  .split(",")
                  .map((s) => s.trim())
                  .filter((s) => s.length > 0),
              })
            }
            disabled={!editing}
            placeholder="example.com,*.svc.cluster.local"
          />
          <Input
            label="allowed_email_domains (comma-separated; needs allow_email_sans)"
            value={config.allowed_email_domains.join(",")}
            onChange={(e) =>
              set({
                allowed_email_domains: e.target.value
                  .split(",")
                  .map((s) => s.trim())
                  .filter((s) => s.length > 0),
              })
            }
            disabled={!editing || !config.allow_email_sans}
            placeholder="fgv.br,example.com — exact match, subdomains not implied"
          />
          <Input
            label="allowed_key_refs (comma-separated; needs allow_key_reuse)"
            value={config.allowed_key_refs.join(",")}
            onChange={(e) =>
              set({
                allowed_key_refs: e.target.value
                  .split(",")
                  .map((s) => s.trim())
                  .filter((s) => s.length > 0),
              })
            }
            disabled={!editing || !config.allow_key_reuse}
            placeholder="key-name | uuid"
          />
          <Input
            label="allowed_upn_domains (comma-separated; needs allow_upn_sans)"
            value={config.allowed_upn_domains.join(",")}
            onChange={(e) => set({ allowed_upn_domains: splitCommaList(e.target.value) })}
            disabled={!editing || !config.allow_upn_sans}
            placeholder="corp.example.com — exact match, subdomains not implied"
          />
          <MultiSelect
            label="key_usage"
            options={KEY_USAGE_OPTIONS}
            value={config.key_usage}
            onChange={(v) => set({ key_usage: v })}
            disabled={!editing}
          />
          <MultiSelect
            label="ext_key_usage (in addition to server_flag / client_flag)"
            options={EXT_KEY_USAGE_OPTIONS}
            value={config.ext_key_usage}
            onChange={(v) => set({ ext_key_usage: v })}
            disabled={!editing}
          />
          <Input
            label="ext_key_usage_oids (comma-separated dotted OIDs)"
            value={config.ext_key_usage_oids.join(",")}
            onChange={(e) => set({ ext_key_usage_oids: splitCommaList(e.target.value) })}
            disabled={!editing}
            placeholder="1.3.6.1.4.1.311.20.2.2 (Smart Card Logon)"
          />
          {/* Left editable while allow_ad_sid is off so a stale SID can be
              cleared; the engine rejects a SID without allow_ad_sid. */}
          <Input
            label="ad_sid (default SID; needs allow_ad_sid)"
            value={config.ad_sid}
            onChange={(e) => set({ ad_sid: e.target.value })}
            disabled={!editing}
            placeholder="S-1-5-21-…"
          />
        </div>
      )}

      {!compact && (onEdit || onSave) && (
        <div className="flex gap-2 justify-end">
          {editing ? (
            <>
              <Button variant="ghost" onClick={onCancel}>
                Cancel
              </Button>
              <Button onClick={onSave}>Save</Button>
            </>
          ) : (
            <>
              {onDelete && (
                <Button variant="ghost" onClick={onDelete}>
                  Delete
                </Button>
              )}
              <Button onClick={onEdit}>Edit</Button>
            </>
          )}
        </div>
      )}
    </div>
  );
}

/** Role option `manage_private_key`. Cannot be turned on while `no_store`
 *  is set: the engine refuses that pair, since the key binds to the stored
 *  cert record. Shown in both the full editor and the compact create form. */
function ManagePrivateKeyToggle({
  config,
  editing,
  set,
}: {
  config: PkiRoleConfig;
  editing: boolean;
  set: (patch: Partial<PkiRoleConfig>) => void;
}) {
  return (
    <Toggle
      label="manage_private_key (store key in Keys, exportable)"
      checked={config.manage_private_key}
      onChange={(b) => set({ manage_private_key: b })}
      disabled={!editing || (config.no_store && !config.manage_private_key)}
    />
  );
}

function Toggle({
  label,
  checked,
  onChange,
  disabled,
}: {
  label: string;
  checked: boolean;
  onChange: (b: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <label className="flex items-center gap-2 text-sm">
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        disabled={disabled}
      />
      <code className="text-xs">{label}</code>
    </label>
  );
}

const KEY_USAGE_OPTIONS = [
  "DigitalSignature",
  "ContentCommitment",
  "KeyEncipherment",
  "DataEncipherment",
  "KeyAgreement",
  "KeyCertSign",
  "CrlSign",
  "EncipherOnly",
  "DecipherOnly",
];

const EXT_KEY_USAGE_OPTIONS = [
  "ServerAuth",
  "ClientAuth",
  "CodeSigning",
  "EmailProtection",
  "TimeStamping",
  "OcspSigning",
  "SmartCardLogon",
  "KdcAuthentication",
  "Any",
];

/** Chip-style multiselect. Values already stored on the role that are not in
 * `options` (legacy spellings, raw OIDs) stay visible and removable so saving
 * never silently drops them. Matching is case-insensitive, as the engine's is. */
function MultiSelect({
  label,
  options,
  value,
  onChange,
  disabled,
}: {
  label: string;
  options: string[];
  value: string[];
  onChange: (v: string[]) => void;
  disabled?: boolean;
}) {
  const lower = (x: string) => x.toLowerCase();
  const has = (o: string) => value.some((v) => lower(v) === lower(o));
  const extras = value.filter((v) => !options.some((o) => lower(o) === lower(v)));
  const toggle = (o: string) =>
    onChange(has(o) ? value.filter((v) => lower(v) !== lower(o)) : [...value, o]);
  const chip = (o: string, on: boolean) => (
    <button
      key={o}
      type="button"
      disabled={disabled}
      aria-pressed={on}
      onClick={() => (extras.includes(o) ? onChange(value.filter((v) => v !== o)) : toggle(o))}
      className={`px-2.5 py-1 rounded-full text-xs font-mono border transition-colors disabled:opacity-60 ${
        on
          ? "bg-blue-500/20 text-blue-400 border-blue-500/40"
          : "bg-[var(--color-surface-hover)] text-[var(--color-text-muted)] border-[var(--color-border)] hover:text-[var(--color-text)]"
      }`}
    >
      {o}
    </button>
  );
  return (
    <div className="col-span-2">
      <div className="text-sm text-[var(--color-text-muted)] mb-1.5">{label}</div>
      <div className="flex flex-wrap gap-1.5">
        {options.map((o) => chip(o, has(o)))}
        {extras.map((o) => chip(o, true))}
      </div>
    </div>
  );
}

// ── Issue Tab ────────────────────────────────────────────────────

// ── Keys tab — managed key store (Phase L1 + reuse from L2/L3) ────

const KEYS_PAGE_SIZE = 25;

function KeysTab({ mount }: { mount: string }) {
  const { toast } = useToast();
  const [ids, setIds] = useState<string[]>([]);
  const [details, setDetails] = useState<Record<string, PkiManagedKey>>({});
  const [loading, setLoading] = useState(true);
  const [showCreate, setShowCreate] = useState(false);
  const [showImport, setShowImport] = useState(false);
  const [showExportedKey, setShowExportedKey] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [confirmDelete, setConfirmDelete] = useState<{
    id: string;
    name: string;
    issuerRefs: number;
    certRefs: number;
  } | null>(null);

  const reload = useCallback(async () => {
    setLoading(true);
    try {
      const list = await api.pkiListKeys(mount);
      setIds(list);
      const entries = await Promise.all(
        list.map(async (id) => {
          try {
            return [id, await api.pkiReadKey(mount, id)] as const;
          } catch {
            return null;
          }
        }),
      );
      const map: Record<string, PkiManagedKey> = {};
      for (const e of entries) {
        if (e) map[e[0]] = e[1];
      }
      setDetails(map);
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setLoading(false);
    }
  }, [mount, toast]);

  const filteredIds = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return ids;
    return ids.filter((id) => {
      if (id.toLowerCase().includes(q)) return true;
      const name = details[id]?.name?.toLowerCase() ?? "";
      return name.includes(q);
    });
  }, [ids, details, search]);

  const totalPages = Math.max(1, Math.ceil(filteredIds.length / KEYS_PAGE_SIZE));
  const currentPage = Math.min(page, totalPages);
  const pageStart = (currentPage - 1) * KEYS_PAGE_SIZE;
  const pageIds = filteredIds.slice(pageStart, pageStart + KEYS_PAGE_SIZE);

  useEffect(() => {
    setPage(1);
  }, [search, mount]);

  useEffect(() => {
    void reload();
  }, [reload]);

  async function deleteKey(id: string, force: boolean) {
    try {
      await api.pkiDeleteKey(mount, id, force);
      toast("success", force ? "Key force-deleted" : "Key deleted");
      await reload();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  return (
    <Card title="Managed keys">
      <div className="flex justify-between items-center mb-3">
        <div className="text-sm text-[var(--color-text-muted)]">
          Generate or import private keys, then pin them on root /
          intermediate generation or on issue / sign with{" "}
          <code>key_ref</code>.
        </div>
        <div className="flex gap-2">
          <Button variant="ghost" onClick={() => setShowImport(true)}>
            Import
          </Button>
          <Button onClick={() => setShowCreate(true)}>Generate</Button>
        </div>
      </div>
      {!loading && ids.length > 0 && (
        <div className="flex flex-wrap items-center gap-3 mb-3">
          <div className="flex-1 min-w-[240px]">
            <Input
              placeholder="Search by name or ID…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <div className="text-xs text-[var(--color-text-muted)]">
            {filteredIds.length} of {ids.length} key
            {ids.length === 1 ? "" : "s"}
          </div>
        </div>
      )}
      {loading ? (
        <div className="text-sm text-[var(--color-text-muted)]">Loading…</div>
      ) : ids.length === 0 ? (
        <EmptyState
          title="No managed keys"
          description="Generate one or import a PEM-encoded private key."
        />
      ) : filteredIds.length === 0 ? (
        <div className="text-sm text-[var(--color-text-muted)]">
          No keys match “{search}”.
        </div>
      ) : (
        <Table<{ id: string }>
          columns={[
            {
              key: "name",
              header: "Name",
              render: ({ id }) => (
                <span className="text-sm">{details[id]?.name || "—"}</span>
              ),
            },
            {
              key: "id",
              header: "ID",
              render: ({ id }) => (
                <code className="text-xs break-all">{id}</code>
              ),
            },
            {
              key: "alg",
              header: "Algorithm",
              render: ({ id }) => {
                const k = details[id];
                return (
                  <span className="text-sm">
                    {k
                      ? `${k.key_type}${k.key_bits > 0 ? `-${k.key_bits}` : ""}`
                      : "?"}
                  </span>
                );
              },
            },
            {
              key: "source",
              header: "Source",
              render: ({ id }) => (
                <Badge
                  label={details[id]?.source || "?"}
                  variant={details[id]?.source === "imported" ? "warning" : "neutral"}
                />
              ),
            },
            {
              key: "issuers",
              header: "Issuers",
              render: ({ id }) => (
                <span className="text-sm">
                  {details[id]?.issuer_ref_count ?? 0}
                </span>
              ),
            },
            {
              key: "certs",
              header: "Certs",
              render: ({ id }) => (
                <span className="text-sm">
                  {details[id]?.cert_ref_count ?? 0}
                </span>
              ),
            },
            {
              key: "actions",
              header: "",
              render: ({ id }) => {
                const k = details[id];
                return (
                  <Button
                    variant="ghost"
                    onClick={() =>
                      setConfirmDelete({
                        id,
                        name: k?.name || id,
                        issuerRefs: k?.issuer_ref_count ?? 0,
                        certRefs: k?.cert_ref_count ?? 0,
                      })
                    }
                    disabled={!k}
                  >
                    Delete
                  </Button>
                );
              },
            },
          ]}
          data={pageIds.map((id) => ({ id }))}
          rowKey={(r) => r.id}
        />
      )}
      {!loading && filteredIds.length > KEYS_PAGE_SIZE && (
        <div className="flex justify-between items-center mt-3 text-sm">
          <div className="text-[var(--color-text-muted)]">
            Showing {pageStart + 1}–
            {Math.min(pageStart + KEYS_PAGE_SIZE, filteredIds.length)} of{" "}
            {filteredIds.length}
          </div>
          <div className="flex items-center gap-2">
            <Button
              variant="ghost"
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={currentPage <= 1}
            >
              Previous
            </Button>
            <span className="text-[var(--color-text-muted)]">
              Page {currentPage} of {totalPages}
            </span>
            <Button
              variant="ghost"
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              disabled={currentPage >= totalPages}
            >
              Next
            </Button>
          </div>
        </div>
      )}
      <GenerateKeyModal
        open={showCreate}
        mount={mount}
        onClose={() => setShowCreate(false)}
        onGenerated={(pkcs8) => {
          void reload();
          if (pkcs8) setShowExportedKey(pkcs8);
        }}
      />
      <ImportKeyModal
        open={showImport}
        mount={mount}
        onClose={() => setShowImport(false)}
        onImported={() => {
          setShowImport(false);
          void reload();
        }}
      />
      {showExportedKey && (
        <Modal
          open
          onClose={() => setShowExportedKey(null)}
          title="Generated key (exported mode)"
          size="lg"
        >
          <div className="space-y-3">
            <div className="text-sm text-[var(--color-text-muted)]">
              The engine returns the PKCS#8 PEM exactly once. Save it
              now if you need to deliver it to a consumer; the engine
              keeps a copy under the barrier so future renewals can
              reuse it via <code>key_ref</code>.
            </div>
            <Textarea
              label="Private key"
              value={showExportedKey}
              readOnly
              rows={14}
            />
            <div className="flex justify-end gap-2">
              <Button
                variant="ghost"
                onClick={() => {
                  navigator.clipboard.writeText(showExportedKey);
                  toast("success", "Private key copied");
                }}
              >
                Copy
              </Button>
              <Button onClick={() => setShowExportedKey(null)}>Close</Button>
            </div>
          </div>
        </Modal>
      )}
      <ConfirmModal
        open={confirmDelete !== null}
        onClose={() => setConfirmDelete(null)}
        onConfirm={async () => {
          if (!confirmDelete) return;
          const { id, issuerRefs, certRefs } = confirmDelete;
          const force = issuerRefs > 0 || certRefs > 0;
          setConfirmDelete(null);
          await deleteKey(id, force);
        }}
        title={
          confirmDelete && (confirmDelete.issuerRefs > 0 || confirmDelete.certRefs > 0)
            ? "Force-delete managed key"
            : "Delete managed key"
        }
        message={
          confirmDelete
            ? confirmDelete.issuerRefs > 0 || confirmDelete.certRefs > 0
              ? `Key \`${confirmDelete.name}\` is bound to ${confirmDelete.issuerRefs} issuer(s) and ${confirmDelete.certRefs} cert(s). ` +
                `Each bound issuer keeps its own private-key copy at issuers/<id>/key, so the issuer keeps signing — ` +
                `but the audit trail linking this managed-key entry to those issuers and certs is dropped. Continue?`
              : `Delete key \`${confirmDelete.name}\`?`
            : ""
        }
        confirmLabel={
          confirmDelete && (confirmDelete.issuerRefs > 0 || confirmDelete.certRefs > 0)
            ? "Force delete"
            : "Delete"
        }
        variant="danger"
      />
    </Card>
  );
}

function GenerateKeyModal({
  open,
  mount,
  onClose,
  onGenerated,
}: {
  open: boolean;
  mount: string;
  onClose: () => void;
  onGenerated: (pkcs8: string | null) => void;
}) {
  const { toast } = useToast();
  const [name, setName] = useState("");
  const [keyType, setKeyType] = useState("ec");
  const [keyBits, setKeyBits] = useState(0);
  const [mode, setMode] = useState<"internal" | "exported">("internal");
  const [busy, setBusy] = useState(false);

  async function submit() {
    setBusy(true);
    try {
      const r = await api.pkiGenerateKey({
        mount,
        mode,
        key_type: keyType,
        key_bits: keyBits || undefined,
        name: name.trim() || undefined,
      });
      toast("success", `Key ${r.key_id} generated`);
      onGenerated(r.private_key ?? null);
      onClose();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal open={open} onClose={onClose} title="Generate managed key" size="md">
      <div className="grid grid-cols-2 gap-3">
        <Input
          label="Name (optional)"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="svc-key"
        />
        <Select
          label="Mode"
          value={mode}
          onChange={(e) => setMode(e.target.value as "internal" | "exported")}
          options={[
            { value: "internal", label: "internal (private not echoed)" },
            { value: "exported", label: "exported (PKCS#8 returned once)" },
          ]}
        />
        <Select
          label="Key type"
          value={keyType}
          onChange={(e) => setKeyType(e.target.value)}
          options={KEY_TYPE_OPTIONS}
        />
        <Input
          label="Key bits (0 = default)"
          type="number"
          value={keyBits}
          onChange={(e) => setKeyBits(Number(e.target.value))}
        />
      </div>
      <div className="mt-4 flex justify-end gap-2">
        <Button variant="ghost" onClick={onClose}>
          Cancel
        </Button>
        <Button onClick={submit} disabled={busy}>
          {busy ? "Generating…" : "Generate"}
        </Button>
      </div>
    </Modal>
  );
}

function ImportKeyModal({
  open,
  mount,
  onClose,
  onImported,
}: {
  open: boolean;
  mount: string;
  onClose: () => void;
  onImported: () => void;
}) {
  const { toast } = useToast();
  const [mode, setMode] = useState<"pem" | "pkcs12">("pem");
  const [name, setName] = useState("");
  const [pem, setPem] = useState("");
  const [pkcs12Name, setPkcs12Name] = useState("");
  const [pkcs12B64, setPkcs12B64] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  function reset() {
    setMode("pem");
    setName("");
    setPem("");
    setPkcs12Name("");
    setPkcs12B64("");
    setPassphrase("");
  }

  function handleClose() {
    reset();
    onClose();
  }

  async function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setPkcs12Name(file.name);
    setPkcs12B64(await fileToBase64(file));
  }

  const canSubmit =
    !busy && (mode === "pem" ? pem.trim().length > 0 : pkcs12B64.length > 0);

  async function submit() {
    if (!canSubmit) return;
    setBusy(true);
    try {
      const r = await api.pkiImportKey(
        mode === "pem"
          ? {
              mount,
              private_key: pem.trim(),
              name: name.trim() || undefined,
            }
          : {
              mount,
              pkcs12_b64: pkcs12B64,
              passphrase,
              name: name.trim() || undefined,
            },
      );
      toast("success", `Key ${r.key_id} imported`);
      handleClose();
      onImported();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onClose={handleClose}
      title="Import managed key"
      size="lg"
      actions={
        <>
          <Button variant="ghost" onClick={handleClose}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={!canSubmit}>
            {busy ? "Importing…" : "Import"}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="flex items-center gap-2 text-sm">
          <button
            type="button"
            className={`px-3 py-1.5 rounded-lg border ${
              mode === "pem"
                ? "border-[var(--color-primary)] text-[var(--color-primary)]"
                : "border-[var(--color-border)] text-[var(--color-text-muted)]"
            }`}
            onClick={() => setMode("pem")}
          >
            PEM
          </button>
          <button
            type="button"
            className={`px-3 py-1.5 rounded-lg border ${
              mode === "pkcs12"
                ? "border-[var(--color-primary)] text-[var(--color-primary)]"
                : "border-[var(--color-border)] text-[var(--color-text-muted)]"
            }`}
            onClick={() => setMode("pkcs12")}
          >
            PKCS#12 (.p12 / .pfx)
          </button>
        </div>

        <Input
          label="Name (optional)"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="svc-key"
        />

        {mode === "pem" ? (
          <Textarea
            label="Private key (PEM)"
            value={pem}
            onChange={(e) => setPem(e.target.value)}
            rows={12}
            placeholder="-----BEGIN PRIVATE KEY-----"
          />
        ) : (
          <>
            <div className="space-y-1">
              <label className="text-xs text-[var(--color-text-muted)]">
                PKCS#12 file
              </label>
              <input
                ref={fileInputRef}
                type="file"
                accept=".p12,.pfx,application/x-pkcs12"
                onChange={onFile}
                className="hidden"
              />
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="px-3 py-1.5 rounded-lg border border-[var(--color-border)] text-sm hover:border-[var(--color-primary)] hover:text-[var(--color-primary)]"
                >
                  {pkcs12Name ? "Choose a different file" : "Choose file…"}
                </button>
                {pkcs12Name ? (
                  <code className="text-xs text-[var(--color-text-muted)] truncate min-w-0">
                    {pkcs12Name}
                  </code>
                ) : (
                  <span className="text-xs text-[var(--color-text-muted)]">
                    No file selected
                  </span>
                )}
              </div>
            </div>
            <Input
              label="Passphrase"
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder="Leave blank for password-less containers"
            />
            <p className="text-xs text-[var(--color-text-muted)]">
              The container is unwrapped locally inside the Tauri process —
              the passphrase is not sent over the network. Only the private
              key is imported (as unencrypted PKCS#8, sealed by the mount's
              barrier); any certificates in the file are ignored here. To
              index those, use the Certificates tab's Import.
            </p>
          </>
        )}
      </div>
    </Modal>
  );
}

/**
 * Whether the picked role leaves the subject Organization to the requester.
 * A role's `organization` is optional: set, it is locked onto every
 * certificate / CSR; empty, the issue and CSR forms ask for one. Returns
 * `false` until the role has loaded (and when it cannot be read), so the field
 * never flashes for a role that fixes the value.
 */
function useRoleAsksForOrganization(mount: string, role: string): boolean {
  const [asks, setAsks] = useState(false);
  useEffect(() => {
    setAsks(false);
    if (!role) return;
    let live = true;
    api
      .pkiReadRole(mount, role)
      .then((cfg) => {
        if (live) setAsks(!(cfg.organization ?? "").trim());
      })
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [mount, role]);
  return asks;
}

function IssueTab({ mount }: { mount: string }) {
  const { toast } = useToast();
  const [roles, setRoles] = useState<string[]>([]);
  const [role, setRole] = useState("");
  const [commonName, setCommonName] = useState("");
  const [altNames, setAltNames] = useState("");
  const [ipSans, setIpSans] = useState("");
  const [emailSans, setEmailSans] = useState("");
  const [ttl, setTtl] = useState("");
  const [issuerRef, setIssuerRef] = useState("");
  const [keyRef, setKeyRef] = useState("");
  const [organization, setOrganization] = useState("");
  const asksOrganization = useRoleAsksForOrganization(mount, role);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<PkiIssueResult | null>(null);

  useEffect(() => {
    api
      .pkiListRoles(mount)
      .then((list) => {
        setRoles(list);
        if (list.length > 0 && !role) setRole(list[0]);
      })
      .catch((e) => toast("error", extractError(e)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mount]);

  async function submit() {
    if (!role || !commonName.trim()) return;
    setBusy(true);
    try {
      const r = await api.pkiIssueCert({
        mount,
        role,
        common_name: commonName.trim(),
        alt_names: altNames.trim() || undefined,
        ip_sans: ipSans.trim() || undefined,
        email_sans: emailSans.trim() || undefined,
        organization: asksOrganization ? organization.trim() || undefined : undefined,
        ttl: ttl.trim() || undefined,
        issuer_ref: issuerRef.trim() || undefined,
        key_ref: keyRef.trim() || undefined,
      });
      setResult(r);
      toast("success", `Certificate issued (serial ${r.serial_number})`);
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  function copy(text: string, label: string) {
    navigator.clipboard.writeText(text).then(
      () => toast("success", `${label} copied`),
      () => toast("error", `Failed to copy ${label}`),
    );
  }

  if (roles.length === 0) {
    return (
      <Card>
        <EmptyState
          title="No roles configured"
          description="Create a role on the Roles tab before issuing a certificate."
        />
      </Card>
    );
  }

  return (
    <Card title="Issue a certificate">
      <div className="grid grid-cols-2 gap-3">
        <Select
          label="Role"
          value={role}
          onChange={(e) => setRole(e.target.value)}
          options={roles.map((r) => ({ value: r, label: r }))}
        />
        <Input
          label="Common Name"
          value={commonName}
          onChange={(e) => setCommonName(e.target.value)}
          placeholder="api.example.com"
        />
        <Input
          label="DNS / IP SANs (comma-separated)"
          value={altNames}
          onChange={(e) => setAltNames(e.target.value)}
          placeholder="api-alt.example.com, 127.0.0.1"
        />
        <Input
          label="Extra IP SANs (comma-separated)"
          value={ipSans}
          onChange={(e) => setIpSans(e.target.value)}
        />
        <Input
          label="Email SANs / rfc822Name (comma-separated)"
          value={emailSans}
          onChange={(e) => setEmailSans(e.target.value)}
          placeholder="user@example.com — needs allow_email_sans on the role"
        />
        {asksOrganization && (
          <Input
            label="Organization (optional)"
            value={organization}
            onChange={(e) => setOrganization(e.target.value)}
            placeholder="This role does not fix an organization"
          />
        )}
        <Input
          label="TTL (optional)"
          value={ttl}
          onChange={(e) => setTtl(e.target.value)}
          placeholder="720h"
        />
        <Input
          label="Issuer override (optional)"
          value={issuerRef}
          onChange={(e) => setIssuerRef(e.target.value)}
          placeholder="default | uuid"
        />
        <PkiKeyRefPicker mount={mount} role={role} value={keyRef} onChange={setKeyRef} />
      </div>
      <div className="mt-4">
        <Button onClick={submit} disabled={busy || !role || !commonName.trim()}>
          {busy ? "Issuing…" : "Issue"}
        </Button>
      </div>

      {result && (
        <div className="mt-4 space-y-3">
          <div className="flex items-center gap-2 flex-wrap">
            <Badge label="issued" variant="success" />
            <code className="text-sm break-all">{result.serial_number}</code>
            <span className="text-xs text-[var(--color-text-muted)]">
              issuer {result.issuer_id}
            </span>
            {result.key_id && (
              <span className="text-xs text-[var(--color-text-muted)]">
                key {result.key_id}
              </span>
            )}
            {result.ca_chain && result.ca_chain.length > 1 && (
              <span className="text-xs text-[var(--color-text-muted)]">
                chain depth {result.ca_chain.length}
              </span>
            )}
          </div>
          <PemBlock
            label="Certificate"
            value={result.certificate}
            onCopy={() => copy(result.certificate, "certificate")}
          />
          <PemBlock
            label="Private key (PKCS#8)"
            value={result.private_key}
            onCopy={() => copy(result.private_key, "private key")}
          />
          <PemBlock
            label="Issuing CA"
            value={result.issuing_ca}
            onCopy={() => copy(result.issuing_ca, "issuing CA")}
          />
        </div>
      )}
    </Card>
  );
}

function PemBlock({
  label,
  value,
  onCopy,
}: {
  label: string;
  value: string;
  onCopy: () => void;
}) {
  return (
    <div>
      <div className="flex items-center justify-between mb-1">
        <span className="text-xs font-medium text-[var(--color-text-muted)]">{label}</span>
        <Button variant="ghost" onClick={onCopy}>
          Copy
        </Button>
      </div>
      <Textarea label="" value={value} readOnly rows={6} className="font-mono text-xs" />
    </div>
  );
}

/** Renew a certificate by re-issuing a fresh one with the same subject
 *  and SANs. The cert store keeps no record of which role (or requested
 *  TTL) originally minted a serial — only the resulting PEM — so renewal
 *  is a re-issue the operator confirms a role for, pre-filled from the
 *  selected cert's parsed CN / DNS SANs / IP SANs and defaulting the
 *  issuer to whoever signed the original. This mirrors how the
 *  cert-lifecycle module renews a managed target (dispatch
 *  `pki/issue/<role>` with the same subject), kept GUI-side so no new
 *  server route is introduced. A fresh keypair is generated unless the
 *  operator pins a managed key (requires `role.allow_key_reuse`).
 *
 *  Offered for any selected cert, including orphan (externally-imported)
 *  ones — those carry no issuer on this mount, so the issuer field
 *  defaults to empty (the mount's default issuer signs the renewal) and
 *  the operator can override it. This is how an imported/expired cert is
 *  turned into a fresh, valid cert with the same identity.
 *
 *  The new private key is returned by the engine exactly once, so the
 *  result stays visible in the modal until the operator closes it —
 *  never auto-dismissed on success. Optionally revokes the old serial
 *  after a successful renewal. */
function RenewCertModal({
  open,
  mount,
  serial,
  cert,
  onClose,
  onRenewed,
}: {
  open: boolean;
  mount: string;
  serial: string;
  cert: PkiCertRecord | null;
  onClose: () => void;
  onRenewed: () => void;
}) {
  const { toast } = useToast();
  const [roles, setRoles] = useState<string[]>([]);
  const [rolesLoaded, setRolesLoaded] = useState(false);
  const [role, setRole] = useState("");
  const [commonName, setCommonName] = useState("");
  const [altNames, setAltNames] = useState("");
  const [ipSans, setIpSans] = useState("");
  const [emailSans, setEmailSans] = useState("");
  const [ttl, setTtl] = useState("");
  const [issuerRef, setIssuerRef] = useState("");
  const [keyRef, setKeyRef] = useState("");
  const [revokeOld, setRevokeOld] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<PkiIssueResult | null>(null);

  // Load the mount's roles when the modal opens.
  useEffect(() => {
    if (!open) return;
    setRolesLoaded(false);
    api
      .pkiListRoles(mount)
      .then((list) => {
        setRoles(list);
        setRole((r) => r || list[0] || "");
      })
      .catch((e) => toast("error", extractError(e)))
      .finally(() => setRolesLoaded(true));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, mount]);

  // Pre-fill subject / SANs / issuer each time the modal opens for a
  // (possibly different) serial, and clear any prior renewal result.
  useEffect(() => {
    if (!open || !cert) return;
    setCommonName(cert.common_name || "");
    setAltNames((cert.san_dns ?? []).join(", "));
    setIpSans((cert.san_ip ?? []).join(", "));
    // Carry the rfc822Name forward: a renewal that quietly drops the
    // mailbox produces a certificate the operator's mail client will
    // refuse, with nothing on screen to say why.
    setEmailSans((cert.san_email ?? []).join(", "));
    setIssuerRef(cert.issuer_id || "");
    setTtl("");
    setKeyRef("");
    setRevokeOld(false);
    setResult(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, serial]);

  function copy(text: string, label: string) {
    navigator.clipboard.writeText(text).then(
      () => toast("success", `${label} copied`),
      () => toast("error", `Failed to copy ${label}`),
    );
  }

  async function submit() {
    if (!role || !commonName.trim()) return;
    setBusy(true);
    try {
      const r = await api.pkiIssueCert({
        mount,
        role,
        common_name: commonName.trim(),
        alt_names: altNames.trim() || undefined,
        ip_sans: ipSans.trim() || undefined,
        email_sans: emailSans.trim() || undefined,
        ttl: ttl.trim() || undefined,
        issuer_ref: issuerRef.trim() || undefined,
        key_ref: keyRef.trim() || undefined,
      });
      setResult(r);
      // Revoke the superseded cert only after the renewal succeeded, so a
      // failed re-issue never leaves the operator without a valid cert. A
      // revoke failure is surfaced but does not undo the renewal.
      let revokedNote = "";
      if (revokeOld && serial) {
        try {
          await api.pkiRevokeCert(mount, serial);
          revokedNote = `; old ${serial} revoked`;
        } catch (e) {
          toast("error", `Renewed, but revoking the old cert failed: ${extractError(e)}`);
        }
      }
      toast("success", `Renewed — new serial ${r.serial_number}${revokedNote}`);
      onRenewed();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  const canSubmit = !busy && !!role && !!commonName.trim();

  if (open && rolesLoaded && roles.length === 0) {
    return (
      <Modal
        open={open}
        onClose={onClose}
        title="Renew certificate"
        size="md"
        actions={
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
        }
      >
        <EmptyState
          title="No roles configured"
          description="Renewal re-issues under a role. Create a role on the Roles tab first."
        />
      </Modal>
    );
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Renew certificate"
      size="lg"
      actions={
        result ? (
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
        ) : (
          <>
            <Button variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button onClick={submit} disabled={!canSubmit}>
              {busy ? "Renewing…" : "Renew"}
            </Button>
          </>
        )
      }
    >
      <div className="space-y-3">
        <p className="text-xs text-[var(--color-text-muted)]">
          Renewing re-issues a new certificate with the same subject and SANs.
          The cert store doesn't record which role first issued{" "}
          {serial ? <code className="break-all">{serial}</code> : "this serial"},
          so confirm the role below. A fresh private key is generated unless you
          pin a managed key.
        </p>

        <div className="grid grid-cols-2 gap-3">
          <Select
            label="Role"
            value={role}
            onChange={(e) => setRole(e.target.value)}
            options={roles.map((r) => ({ value: r, label: r }))}
            disabled={!!result}
          />
          <Input
            label="Common Name"
            value={commonName}
            onChange={(e) => setCommonName(e.target.value)}
            placeholder="api.example.com"
            disabled={!!result}
          />
          <Input
            label="DNS / IP SANs (comma-separated)"
            value={altNames}
            onChange={(e) => setAltNames(e.target.value)}
            className="col-span-2"
            disabled={!!result}
          />
          <Input
            label="Extra IP SANs (comma-separated)"
            value={ipSans}
            onChange={(e) => setIpSans(e.target.value)}
            disabled={!!result}
          />
          <Input
            label="Email SANs / rfc822Name (comma-separated)"
            value={emailSans}
            onChange={(e) => setEmailSans(e.target.value)}
            placeholder="needs allow_email_sans on the role"
            disabled={!!result}
          />
          <Input
            label="TTL (optional)"
            value={ttl}
            onChange={(e) => setTtl(e.target.value)}
            placeholder="role default"
            disabled={!!result}
          />
          <Input
            label="Issuer (optional)"
            value={issuerRef}
            onChange={(e) => setIssuerRef(e.target.value)}
            placeholder="default | uuid"
            disabled={!!result}
          />
          <PkiKeyRefPicker
            mount={mount}
            role={role}
            value={keyRef}
            onChange={setKeyRef}
            disabled={!!result}
          />
        </div>

        {!result && !!serial && (
          <Toggle
            label="revoke_old_certificate_after_renewal"
            checked={revokeOld}
            onChange={setRevokeOld}
          />
        )}

        {result && (
          <div className="space-y-3">
            <div className="flex items-center gap-2 flex-wrap">
              <Badge label="renewed" variant="success" />
              <code className="text-sm break-all">{result.serial_number}</code>
              <span className="text-xs text-[var(--color-text-muted)]">
                issuer {result.issuer_id}
              </span>
            </div>
            <p className="text-xs text-[var(--color-warning)]">
              The private key is shown only once — copy it before closing.
            </p>
            <PemBlock
              label="Certificate"
              value={result.certificate}
              onCopy={() => copy(result.certificate, "certificate")}
            />
            <PemBlock
              label="Private key (PKCS#8)"
              value={result.private_key}
              onCopy={() => copy(result.private_key, "private key")}
            />
            <PemBlock
              label="Issuing CA"
              value={result.issuing_ca}
              onCopy={() => copy(result.issuing_ca, "issuing CA")}
            />
          </div>
        )}
      </div>
    </Modal>
  );
}

/** Associate a managed key with the selected certificate. Lists the
 *  mount's managed keys for the operator to pick; the server verifies the
 *  chosen key's public half matches the cert's SubjectPublicKeyInfo and
 *  rejects a mismatch, so a wrong or missing import binding is corrected
 *  without ever storing a mismatched pair. */
function AssociateKeyModal({
  open,
  mount,
  serial,
  currentKeyId,
  onClose,
  onDone,
}: {
  open: boolean;
  mount: string;
  serial: string;
  currentKeyId: string;
  onClose: () => void;
  onDone: () => void;
}) {
  const { toast } = useToast();
  const [keys, setKeys] = useState<PkiManagedKey[]>([]);
  const [keyRef, setKeyRef] = useState("");
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    setLoading(true);
    setKeyRef("");
    (async () => {
      try {
        const refs = await api.pkiListKeys(mount);
        const entries = await Promise.all(
          refs.map((r) => api.pkiReadKey(mount, r).catch(() => null)),
        );
        const list = entries.filter((k): k is PkiManagedKey => !!k);
        setKeys(list);
        // Default to the first key that isn't already bound here.
        const firstOther = list.find((k) => k.key_id !== currentKeyId) ?? list[0];
        if (firstOther) setKeyRef(firstOther.key_id);
      } catch (e) {
        toast("error", extractError(e));
      } finally {
        setLoading(false);
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, mount]);

  async function submit() {
    if (!keyRef) return;
    setBusy(true);
    try {
      await api.pkiAssociateKey(mount, serial, keyRef);
      toast("success", "Key associated with certificate");
      onDone();
      onClose();
    } catch (e) {
      // The most common failure is a public-key mismatch — surface the
      // server's message verbatim so the operator knows the key is wrong.
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  const noKeys = !loading && keys.length === 0;

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Associate a managed key"
      size="md"
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={busy || loading || !keyRef}>
            {busy ? "Associating…" : "Associate"}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <p className="text-xs text-[var(--color-text-muted)]">
          Bind the managed key whose private half matches{" "}
          {serial ? <code className="break-all">{serial}</code> : "this certificate"}.
          The server verifies the key's public key equals the certificate's
          SubjectPublicKeyInfo and rejects a mismatch, so only the correct key
          can be attached.
          {currentKeyId && (
            <>
              {" "}This replaces the current binding (
              <code className="break-all">{currentKeyId}</code>).
            </>
          )}
        </p>

        {noKeys ? (
          <EmptyState
            title="No managed keys on this mount"
            description="Import the certificate's private key on the Keys tab first (PEM or PKCS#12), then associate it here."
          />
        ) : (
          <Select
            label="Managed key"
            value={keyRef}
            onChange={(e) => setKeyRef(e.target.value)}
            disabled={loading}
            options={keys.map((k) => ({
              value: k.key_id,
              label: `${k.name || "(unnamed)"} · ${k.key_type}${k.key_bits ? `-${k.key_bits}` : ""} · ${k.key_id.slice(0, 8)}…`,
            }))}
          />
        )}
      </div>
    </Modal>
  );
}

// ── Certificates Tab ──────────────────────────────────────────────

/** Import externally-issued certificates into the orphan-cert index from
 *  a PEM bundle, a PKCS#7 (`.p7b` / `.p7c`) chain, or a PKCS#12
 *  (`.p12` / `.pfx`) container. All three may hold more than one cert;
 *  each is indexed independently and a per-cert summary is shown on
 *  completion. No private key is stored — a PKCS#12's key is ignored
 *  here (use the Keys tab to grab it). */
function ImportCertModal({
  open,
  mount,
  onClose,
  onImported,
}: {
  open: boolean;
  mount: string;
  onClose: () => void;
  onImported: () => void;
}) {
  const { toast } = useToast();
  const [format, setFormat] = useState<PkiCertImportFormat>("pem");
  const [pem, setPem] = useState("");
  const [fileName, setFileName] = useState("");
  const [fileB64, setFileB64] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  function reset() {
    setFormat("pem");
    setPem("");
    setFileName("");
    setFileB64("");
    setPassphrase("");
  }

  function handleClose() {
    reset();
    onClose();
  }

  async function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setFileName(file.name);
    setFileB64(await fileToBase64(file));
  }

  // PEM can be pasted directly; PKCS#7/#12 need a file. (A pasted PEM is
  // encoded to base64 at submit time so the backend sees one shape.)
  const canSubmit =
    !busy &&
    (format === "pem" ? pem.trim().length > 0 || fileB64.length > 0 : fileB64.length > 0);

  async function submit() {
    if (!canSubmit) return;
    setBusy(true);
    try {
      const data_b64 =
        format === "pem" && fileB64.length === 0 ? btoa(pem) : fileB64;
      const r = await api.pkiImportCertsFile({
        mount,
        format,
        data_b64,
        passphrase: format === "pkcs12" ? passphrase : undefined,
      });
      const parts: string[] = [];
      if (r.imported) parts.push(`${r.imported} imported`);
      if (r.skipped) parts.push(`${r.skipped} already present`);
      if (r.failed) parts.push(`${r.failed} failed`);
      const summary = parts.length ? parts.join(", ") : "nothing to import";
      if (r.failed > 0) {
        const firstErr = r.entries.find((e) => e.error)?.error;
        toast(
          r.imported > 0 ? "success" : "error",
          `${summary}${firstErr ? ` — ${firstErr}` : ""}`,
        );
      } else {
        toast("success", summary);
      }
      handleClose();
      onImported();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  const fileAccept =
    format === "pkcs7"
      ? ".p7b,.p7c,.p7,application/x-pkcs7-certificates"
      : format === "pkcs12"
        ? ".p12,.pfx,application/x-pkcs12"
        : ".pem,.crt,.cer,application/x-pem-file";

  return (
    <Modal
      open={open}
      onClose={handleClose}
      title="Import certificates"
      size="lg"
      actions={
        <>
          <Button variant="ghost" onClick={handleClose}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={!canSubmit}>
            {busy ? "Importing…" : "Import"}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="flex items-center gap-2 text-sm">
          {(
            [
              { id: "pem", label: "PEM" },
              { id: "pkcs7", label: "PKCS#7 (.p7b)" },
              { id: "pkcs12", label: "PKCS#12 (.p12 / .pfx)" },
            ] as { id: PkiCertImportFormat; label: string }[]
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              className={`px-3 py-1.5 rounded-lg border ${
                format === t.id
                  ? "border-[var(--color-primary)] text-[var(--color-primary)]"
                  : "border-[var(--color-border)] text-[var(--color-text-muted)]"
              }`}
              onClick={() => {
                setFormat(t.id);
                // Clear the file when switching so a stale .p12 can't be
                // submitted as if it were PEM.
                setFileName("");
                setFileB64("");
              }}
            >
              {t.label}
            </button>
          ))}
        </div>

        <div className="space-y-1">
          <label className="text-xs text-[var(--color-text-muted)]">
            {format === "pem"
              ? "Certificate file (optional if pasting below)"
              : "Certificate file"}
          </label>
          <input
            ref={fileInputRef}
            type="file"
            accept={fileAccept}
            onChange={onFile}
            className="hidden"
          />
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="px-3 py-1.5 rounded-lg border border-[var(--color-border)] text-sm hover:border-[var(--color-primary)] hover:text-[var(--color-primary)]"
            >
              {fileName ? "Choose a different file" : "Choose file…"}
            </button>
            {fileName ? (
              <code className="text-xs text-[var(--color-text-muted)] truncate min-w-0">
                {fileName}
              </code>
            ) : (
              <span className="text-xs text-[var(--color-text-muted)]">
                No file selected
              </span>
            )}
          </div>
        </div>

        {format === "pem" && (
          <Textarea
            label="…or paste PEM"
            value={pem}
            onChange={(e) => setPem(e.target.value)}
            rows={10}
            placeholder={"-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----"}
            disabled={fileB64.length > 0}
          />
        )}

        {format === "pkcs12" && (
          <Input
            label="Passphrase"
            type="password"
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            placeholder="Leave blank for password-less containers"
          />
        )}

        <p className="text-xs text-[var(--color-text-muted)]">
          Certificates are added to the orphan-cert index (
          <code>certs/import</code>) — they're listed here without being
          treated as issuers (no key, no CRL participation). Files may hold
          more than one certificate; each is indexed independently.
          {format === "pkcs12"
            ? " The container is unwrapped locally; the passphrase is not sent over the network, and its private key is not stored."
            : ""}
        </p>
      </div>
    </Modal>
  );
}

interface CertSummary {
  serial: string;
  common_name: string;
  not_after: number;
  revoked_at: number | null;
  is_orphaned: boolean;
  source: string;
  /** UUID of the signing issuer when known (engine-issued certs and
   *  intermediates imported via `pki/config/ca`). Empty for orphan
   *  imports — the engine has no record of who signed those. */
  issuer_id: string;
  /** Issuer DN parsed from the cert PEM. Always populated; used as
   *  the Emitter cell text. */
  issuer_dn: string;
}

/** Right-pane detail view for a selected cert. Renders the structured
 *  fields the operator needs at a glance (Status / Emitter / Expires /
 *  Source / Key Usages / EKU / SANs) and keeps the full PEM block in a
 *  scrollable section below. Designed to fit a 1/3-width column. */
function CertDetail({
  serial,
  cert,
  summary,
  issuerName,
  onRevoke,
  onDelete,
  onCopyPem,
  onExport,
  onRenew,
  onAssociateKey,
  onClearKey,
}: {
  serial: string;
  cert: PkiCertRecord;
  summary: CertSummary | null;
  issuerName: string;
  onRevoke: () => void;
  onDelete: () => void;
  onCopyPem: () => void;
  onExport: () => void;
  /** Renew re-issues a fresh cert with the same subject/SANs under one of
   *  this mount's roles. Offered for any cert (including orphan imports):
   *  the operator confirms the role and issuer, so an imported cert can be
   *  reissued as a valid cert signed by this mount's CA. */
  onRenew?: () => void;
  /** Open the associate-key modal to bind (or re-point) the managed key
   *  backing this cert. Offered for any cert. */
  onAssociateKey?: () => void;
  /** Clear the current managed-key binding. Only wired when one exists. */
  onClearKey?: () => void;
}) {
  const expired = cert.not_after > 0 && cert.not_after * 1000 < Date.now();
  const emitterText = issuerName
    ? issuerName
    : summary?.issuer_dn
      ? extractCn(summary.issuer_dn) || summary.issuer_dn
      : "external";
  const emitterIcon = issuerName ? "🔒" : "🌐";

  const sanRows: Array<[string, string[]]> = [
    ["DNS", cert.san_dns ?? []],
    ["IP", cert.san_ip ?? []],
    ["Email", cert.san_email ?? []],
    ["URI", cert.san_uri ?? []],
  ].filter(([, v]) => v.length > 0) as Array<[string, string[]]>;

  return (
    <div className="space-y-3 min-w-0">
      <div className="flex items-center gap-2 flex-wrap">
        <code className="text-xs break-all">{serial}</code>
        {cert.revoked_at ? (
          <Badge label={`revoked ${fmtUnix(cert.revoked_at)}`} variant="error" />
        ) : expired ? (
          <Badge label="expired" variant="warning" />
        ) : (
          <Badge label="active" variant="success" />
        )}
      </div>

      <Field
        label="Common Name"
        value={cert.common_name || "—"}
      />
      <div className="space-y-1">
        <div className="text-xs text-[var(--color-text-muted)]">Emitter</div>
        <div className="flex items-center gap-1 min-w-0 text-sm" title={summary?.issuer_dn || ""}>
          <span aria-hidden>{emitterIcon}</span>
          <span className="truncate">{emitterText}</span>
        </div>
      </div>
      <Field label="Issued at" value={fmtUnix(cert.issued_at)} />
      <Field
        label="Expires"
        value={cert.not_after ? fmtUnix(cert.not_after) : "—"}
      />
      {cert.is_orphaned && (
        <Field
          label="Source"
          value={cert.source ? `orphan (${cert.source})` : "orphan"}
        />
      )}

      <div className="space-y-1">
        <div className="text-xs text-[var(--color-text-muted)]">Managed key</div>
        {cert.key_id ? (
          <div
            className="flex items-center gap-1 min-w-0 text-sm"
            title={cert.key_id}
          >
            <span aria-hidden>🔑</span>
            <span className="truncate">
              {cert.key_name || cert.key_id}
            </span>
          </div>
        ) : (
          <div className="text-sm text-[var(--color-text-muted)]">
            none associated
          </div>
        )}
      </div>

      {(cert.key_usages?.length ?? 0) > 0 && (
        <div className="space-y-1">
          <div className="text-xs text-[var(--color-text-muted)]">Key usages</div>
          <div className="flex flex-wrap gap-1">
            {cert.key_usages!.map((u) => (
              <Badge key={`ku-${u}`} label={u} variant="neutral" />
            ))}
          </div>
        </div>
      )}
      {(cert.ext_key_usages?.length ?? 0) > 0 && (
        <div className="space-y-1">
          <div className="text-xs text-[var(--color-text-muted)]">Extended key usages</div>
          <div className="flex flex-wrap gap-1">
            {cert.ext_key_usages!.map((u) => (
              <Badge key={`eku-${u}`} label={u} variant="neutral" />
            ))}
          </div>
        </div>
      )}

      {sanRows.length > 0 && (
        <div className="space-y-1">
          <div className="text-xs text-[var(--color-text-muted)]">
            Subject alternative names
          </div>
          <div className="space-y-1">
            {sanRows.map(([kind, values]) => (
              <div key={`san-${kind}`} className="text-xs flex gap-2 min-w-0">
                <span className="text-[var(--color-text-muted)] w-12 shrink-0">{kind}</span>
                <div className="flex flex-wrap gap-1 min-w-0">
                  {values.map((v) => (
                    <code
                      key={`${kind}-${v}`}
                      className="font-mono text-[11px] break-all"
                      title={v}
                    >
                      {v}
                    </code>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <PemBlock
        label="Certificate (PEM)"
        value={cert.certificate}
        onCopy={onCopyPem}
      />
      <div className="flex items-center gap-2 flex-wrap">
        {onRenew && (
          <Button variant="ghost" onClick={onRenew}>
            Renew
          </Button>
        )}
        {onAssociateKey && (
          <Button variant="ghost" onClick={onAssociateKey}>
            {cert.key_id ? "Change key" : "Associate key"}
          </Button>
        )}
        {cert.key_id && onClearKey && (
          <Button variant="ghost" onClick={onClearKey}>
            Clear key
          </Button>
        )}
        <Button variant="ghost" onClick={onExport}>
          Export
        </Button>
        {!cert.revoked_at && (
          <Button variant="ghost" onClick={onRevoke}>
            Revoke
          </Button>
        )}
        <Button variant="ghost" onClick={onDelete}>
          Delete
        </Button>
      </div>
    </div>
  );
}

/**
 * Certificates fetched per request by {@link loadCertSummaries}.
 *
 * The engine caps a page at 500. Asking for the maximum means a 2,000-cert
 * mount costs 4 requests where the old one-read-per-serial shape cost 2,001
 * — enough, on a mount that size, to cross the server's 200-per-10s abuse
 * ceiling and ban the operator for five minutes.
 */
const CERT_FETCH_PAGE = 500;

/**
 * Ceiling on rows loaded into the table.
 *
 * The filter and the table's own paging both run client-side over the loaded
 * set, so the list is loaded whole rather than page-by-page — otherwise
 * filtering would silently only search the visible page. This bound keeps
 * that affordable: beyond it the table says so and reports the real total
 * rather than quietly showing a subset.
 */
const CERT_MAX_ROWS = 5000;

/**
 * Load certificate summaries for a mount, walking `pki/certs/info` pages.
 *
 * Falls back to the pre-bulk shape (`pki/certs` + one `pki/cert/<serial>`
 * read each) when the connected server predates the endpoint, so a newer GUI
 * against an older vault degrades in speed rather than breaking. The
 * fallback is the shape this endpoint exists to replace; it stays only for
 * version skew.
 */
async function loadCertSummaries(
  mount: string,
): Promise<{ rows: CertSummary[]; total: number }> {
  const rows: CertSummary[] = [];
  let after: string | undefined;
  let total = 0;
  try {
    for (;;) {
      const page = await api.pkiListCertsInfo(mount, after, CERT_FETCH_PAGE);
      total = page.total;
      for (const r of page.records) {
        rows.push({
          serial: r.serial_number,
          common_name: r.common_name || "",
          not_after: r.not_after || 0,
          revoked_at: r.revoked_at ?? null,
          is_orphaned: r.is_orphaned ?? false,
          source: r.source ?? "",
          issuer_id: r.issuer_id ?? "",
          issuer_dn: r.issuer_dn ?? "",
        });
      }
      if (!page.next || rows.length >= CERT_MAX_ROWS) break;
      after = page.next;
    }
    return { rows, total };
  } catch (e) {
    if (!isRouteUnsupported(e)) throw e;
  }

  // ── Version-skew fallback: server has no `pki/certs/info` ──────────
  const list = await api.pkiListCerts(mount);
  const sorted = [...list].sort().slice(0, CERT_MAX_ROWS);
  const legacy = await Promise.all(
    sorted.map(async (s) => {
      try {
        const c = await api.pkiReadCert(mount, s);
        return {
          serial: s,
          common_name: c.common_name || "",
          not_after: c.not_after || 0,
          revoked_at: c.revoked_at ?? null,
          is_orphaned: c.is_orphaned ?? false,
          source: c.source ?? "",
          issuer_id: c.issuer_id ?? "",
          issuer_dn: c.issuer_dn ?? "",
        } satisfies CertSummary;
      } catch {
        // A single read failure shouldn't blank the whole list — surface
        // the serial with empty meta so the operator can still drill in.
        return {
          serial: s,
          common_name: "",
          not_after: 0,
          revoked_at: null,
          is_orphaned: false,
          source: "",
          issuer_id: "",
          issuer_dn: "",
        } satisfies CertSummary;
      }
    }),
  );
  return { rows: legacy, total: list.length };
}

function CertsTab({ mount }: { mount: string }) {
  const { toast } = useToast();
  const [summaries, setSummaries] = useState<CertSummary[]>([]);
  /** Certificates on the mount, which exceeds `summaries.length` when the
   *  inventory is larger than `CERT_MAX_ROWS`. */
  const [inventoryTotal, setInventoryTotal] = useState(0);
  /** issuer UUID → human-readable name, used for the Emitter column.
   *  Loaded once per refresh alongside the cert list so the column
   *  can render names instead of UUIDs (and so an unknown issuer_id
   *  signals "external" — i.e. an orphan-imported cert). */
  const [issuerNames, setIssuerNames] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(false);
  const [filter, setFilter] = useState("");
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<string | null>(null);
  const [cert, setCert] = useState<PkiCertRecord | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<string | null>(null);
  const [renewTarget, setRenewTarget] = useState<string | null>(null);
  const [associateTarget, setAssociateTarget] = useState<string | null>(null);
  const [clearKeyTarget, setClearKeyTarget] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<{
    serial: string;
    active: boolean;
  } | null>(null);
  const [exportTarget, setExportTarget] = useState<{
    kind: "cert";
    id: string;
  } | null>(null);
  const [showImport, setShowImport] = useState(false);

  /**
   * Reload the table.
   *
   * `cached` is for the mount effect: navigating back to this tab, or a
   * remount from a parent re-render, should not re-walk the whole inventory
   * seconds after the last walk. Every other caller — the Refresh button and
   * each write handler — wants the current truth, so it drops the topic
   * first. That ordering matters: invalidating *before* the load is what
   * stops the reload after a write from being served the pre-write answer.
   */
  const refresh = useCallback(async (opts?: { cached?: boolean }) => {
    if (!opts?.cached) invalidateTopic(topicFor("pki-certs", mount));
    setLoading(true);
    try {
      // Load issuers + the cert summaries in parallel. The issuers map
      // labels engine-owned emitters in the table.
      const [issuers, firstPage] = await Promise.all([
        api.pkiListIssuers(mount).catch(() => null),
        cachedRead(topicFor("pki-certs", mount), "certs-info", () => loadCertSummaries(mount)),
      ]);
      const nameMap: Record<string, string> = {};
      if (issuers) {
        for (const it of issuers.issuers ?? []) {
          nameMap[it.id] = it.name || it.id;
        }
      }
      setIssuerNames(nameMap);
      setSummaries(firstPage.rows);
      setInventoryTotal(firstPage.total);
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mount]);

  useEffect(() => {
    // The mount effect may serve from cache; every explicit reload does not.
    refresh({ cached: true });
  }, [refresh]);

  useEffect(() => {
    // Someone else — another operator, or this operator's CLI — issuing or
    // revoking a certificate on this mount now refreshes the table instead of
    // leaving it stale until the cache TTL expires. `watchTopic` invalidates
    // the topic before calling back, so the reload cannot be served the
    // pre-change answer.
    if (!mount) return;
    return watchTopic(mount, topicFor("pki-certs", mount), () => {
      void refresh({ cached: true });
    });
  }, [mount, refresh]);

  async function selectSerial(serial: string) {
    try {
      const c = await api.pkiReadCert(mount, serial);
      setSelected(serial);
      setCert(c);
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function handleRevoke() {
    if (!revokeTarget) return;
    try {
      await api.pkiRevokeCert(mount, revokeTarget);
      toast("success", `Certificate ${revokeTarget} revoked`);
      setRevokeTarget(null);
      if (selected === revokeTarget) await selectSerial(revokeTarget);
      await refresh();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function handleClearKey() {
    if (!clearKeyTarget) return;
    try {
      await api.pkiClearCertKey(mount, clearKeyTarget);
      toast("success", `Key binding cleared for ${clearKeyTarget}`);
      setClearKeyTarget(null);
      if (selected === clearKeyTarget) await selectSerial(clearKeyTarget);
      await refresh();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function handleDeleteCert() {
    if (!deleteTarget) return;
    const { serial, active } = deleteTarget;
    try {
      await api.pkiDeleteCert(mount, serial, active);
      toast("success", `Certificate ${serial} deleted`);
      setDeleteTarget(null);
      if (selected === serial) {
        setSelected(null);
        setCert(null);
      }
      await refresh();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function rotateCrl() {
    try {
      const r = await api.pkiRotateCrl(mount);
      toast("success", `CRL rotated (number ${r.crl_number})`);
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  const filtered = useMemo(
    () =>
      filter
        ? summaries.filter((s) => {
            const f = filter.toLowerCase();
            return (
              s.serial.toLowerCase().includes(f) ||
              s.common_name.toLowerCase().includes(f)
            );
          })
        : summaries,
    [summaries, filter],
  );

  const CERTS_PAGE_SIZE = 50;
  const totalPages = Math.max(1, Math.ceil(filtered.length / CERTS_PAGE_SIZE));
  const currentPage = Math.min(page, totalPages);
  const pageStart = (currentPage - 1) * CERTS_PAGE_SIZE;
  const pageRows = filtered.slice(pageStart, pageStart + CERTS_PAGE_SIZE);

  // Only split into a list + detail grid once a cert is actually
  // selected. Otherwise the detail column renders nothing and the
  // list is needlessly squeezed into 2/3 width, leaving a large empty
  // gap on the right. With no selection, the list fills the full width.
  const showDetail = !!(cert && selected);

  useEffect(() => {
    setPage(1);
  }, [filter, mount]);

  return (
    <Card
      title="Issued certificates"
      actions={
        <>
          <Input
            label=""
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter…"
            className="w-48"
          />
          <Button variant="ghost" onClick={() => setShowImport(true)}>
            Import
          </Button>
          <Button variant="ghost" onClick={() => void refresh()}>
            Refresh
          </Button>
          <Button variant="ghost" onClick={rotateCrl}>
            Rotate CRL
          </Button>
        </>
      }
    >
      <ImportCertModal
        open={showImport}
        mount={mount}
        onClose={() => setShowImport(false)}
        onImported={() => {
          setShowImport(false);
          void refresh();
        }}
      />
      {summaries.length === 0 && !loading ? (
        <EmptyState
          title="No certificates issued yet"
          description="Issued certificates appear here. Roles with `no_store = true` skip persistence."
        />
      ) : (
        <div className={showDetail ? "grid grid-cols-1 lg:grid-cols-3 gap-4" : ""}>
          {inventoryTotal > summaries.length && (
            /* The filter and the row pager both work over the loaded set,
               so a mount larger than the load ceiling would otherwise look
               complete while hiding certificates. Say so, with the real
               total. */
            <div className="lg:col-span-3 mb-3 text-xs text-[var(--color-text-muted)]">
              Showing the first {summaries.length.toLocaleString()} of{" "}
              {inventoryTotal.toLocaleString()} certificates on this mount.
              Narrow the inventory with Tidy, or use the CLI to work with the
              full set.
            </div>
          )}
          {/* `min-h-[20rem]` keeps the list usable in a small window;
              `max-h-[calc(100vh-22rem)]` lets it expand to fill the
              available vertical space when the window is tall. The
              ~22rem reservation accounts for the layout sidebar
              padding, page header, Mount card, Tabs card, and this
              Card's own title row + paddings. */}
          <div
            className={`${showDetail ? "lg:col-span-2" : ""} min-h-[20rem] max-h-[calc(100vh-22rem)] overflow-auto min-w-0`}
          >
            <Table<CertSummary>
              tableClassName="table-fixed"
              columns={[
                {
                  key: "serial",
                  header: "Serial",
                  className: "w-[35%]",
                  render: (s) => (
                    <button
                      onClick={() => selectSerial(s.serial)}
                      className={`text-left w-full block min-w-0 ${
                        selected === s.serial
                          ? "font-semibold text-[var(--color-primary)]"
                          : ""
                      }`}
                      title={s.serial}
                    >
                      <div className="font-mono text-xs truncate">{s.serial}</div>
                    </button>
                  ),
                },
                {
                  key: "common_name",
                  header: "Common Name",
                  className: "w-[25%]",
                  render: (s) => (
                    <button
                      onClick={() => selectSerial(s.serial)}
                      className={`text-left w-full block min-w-0 ${
                        selected === s.serial
                          ? "font-semibold text-[var(--color-primary)]"
                          : ""
                      }`}
                      title={
                        s.is_orphaned
                          ? `${s.common_name || "—"}\nOrphan cert${s.source ? ` (source: ${s.source})` : ""}`
                          : s.common_name
                      }
                    >
                      <div className="text-xs truncate flex items-center gap-1 min-w-0">
                        <span className="truncate min-w-0">{s.common_name || "—"}</span>
                        {s.is_orphaned && (
                          <Badge variant="warning" label="orphan" />
                        )}
                      </div>
                    </button>
                  ),
                },
                {
                  key: "emitter",
                  header: "Emitter",
                  className: "w-[25%]",
                  render: (s) => {
                    // Engine-owned emitter: cert's `issuer_id` resolves
                    // to a known issuer on this mount → render the
                    // issuer name and a green "owned" badge with a
                    // lock glyph. Anything else (orphan import,
                    // unknown issuer_id, no issuer recorded) is
                    // surfaced as "external" with the cert's Issuer
                    // DN as the label.
                    const ownedName =
                      s.issuer_id && issuerNames[s.issuer_id];
                    if (ownedName) {
                      return (
                        <div
                          className="flex items-center gap-1 min-w-0"
                          title={`Owned issuer (id ${s.issuer_id})\n${s.issuer_dn || ""}`}
                        >
                          <span aria-label="owned" title="Owned by this PKI mount">🔒</span>
                          <span className="text-xs truncate">{ownedName}</span>
                        </div>
                      );
                    }
                    return (
                      <div
                        className="flex items-center gap-1 min-w-0"
                        title={s.issuer_dn || "External CA"}
                      >
                        <span aria-label="external" title="External CA — not on this mount">🌐</span>
                        <span className="text-xs truncate text-[var(--color-text-muted)]">
                          {s.issuer_dn
                            ? extractCn(s.issuer_dn) || s.issuer_dn
                            : "external"}
                        </span>
                      </div>
                    );
                  },
                },
                {
                  key: "expires",
                  header: "Expires",
                  className: "w-[15%]",
                  render: (s) => {
                    if (s.revoked_at) {
                      return (
                        <span className="text-xs text-[var(--color-danger)]">
                          revoked
                        </span>
                      );
                    }
                    if (!s.not_after) return <span className="text-xs">—</span>;
                    const expired = s.not_after * 1000 < Date.now();
                    return (
                      <span
                        className={`text-xs ${
                          expired ? "text-[var(--color-danger)]" : ""
                        }`}
                        title={fmtUnix(s.not_after)}
                      >
                        {fmtUnix(s.not_after).slice(0, 10)}
                        {expired ? " (expired)" : ""}
                      </span>
                    );
                  },
                },
              ]}
              data={pageRows}
              rowKey={(r) => r.serial}
              emptyMessage={loading ? "Loading…" : "No matching serials"}
            />
            {filtered.length > CERTS_PAGE_SIZE && (
              <div className="flex justify-between items-center mt-3 text-sm">
                <div className="text-[var(--color-text-muted)]">
                  Showing {pageStart + 1}–
                  {Math.min(pageStart + CERTS_PAGE_SIZE, filtered.length)} of{" "}
                  {filtered.length}
                </div>
                <div className="flex items-center gap-2">
                  <Button
                    variant="ghost"
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    disabled={currentPage <= 1}
                  >
                    Previous
                  </Button>
                  <span className="text-[var(--color-text-muted)]">
                    Page {currentPage} of {totalPages}
                  </span>
                  <Button
                    variant="ghost"
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    disabled={currentPage >= totalPages}
                  >
                    Next
                  </Button>
                </div>
              </div>
            )}
          </div>
          {cert && selected && (
            <CertDetail
              serial={selected}
              cert={cert}
              summary={summaries.find((s) => s.serial === selected) ?? null}
              issuerName={(() => {
                const summary = summaries.find((s) => s.serial === selected);
                if (!summary) return "";
                return summary.issuer_id && issuerNames[summary.issuer_id]
                  ? issuerNames[summary.issuer_id]
                  : "";
              })()}
              onRevoke={() => setRevokeTarget(selected)}
              onRenew={() => setRenewTarget(selected)}
              onAssociateKey={() => setAssociateTarget(selected)}
              onClearKey={() => setClearKeyTarget(selected)}
              onDelete={() =>
                setDeleteTarget({
                  serial: selected,
                  active: !cert.revoked_at,
                })
              }
              onCopyPem={() =>
                navigator.clipboard.writeText(cert.certificate).then(
                  () => toast("success", "certificate copied"),
                  () => toast("error", "Failed to copy"),
                )
              }
              onExport={() => setExportTarget({ kind: "cert", id: selected })}
            />
          )}
        </div>
      )}

      <ConfirmModal
        open={!!revokeTarget}
        onClose={() => setRevokeTarget(null)}
        onConfirm={handleRevoke}
        title="Revoke certificate?"
        message={`Revoke ${revokeTarget}? The CRL will rebuild immediately.`}
        confirmLabel="Revoke"
        variant="danger"
      />
      <ConfirmModal
        open={!!deleteTarget}
        onClose={() => setDeleteTarget(null)}
        onConfirm={handleDeleteCert}
        title={
          deleteTarget?.active ? "Force-delete active certificate?" : "Delete certificate?"
        }
        message={
          deleteTarget
            ? deleteTarget.active
              ? `Serial ${deleteTarget.serial} is still active (not revoked, not expired). ` +
                `Deleting drops the cert record from this mount but does NOT revoke it — relying parties may still trust it until it expires. ` +
                `Prefer Revoke unless you know what you're doing.`
              : `Delete the cert record for ${deleteTarget.serial}? Any matching CRL entry will be pulled and the CRL rebuilt.`
            : ""
        }
        confirmLabel={deleteTarget?.active ? "Force delete" : "Delete"}
        variant="danger"
      />
      <ExportModal
        open={exportTarget?.kind === "cert"}
        kind="cert"
        mount={mount}
        target={exportTarget?.id ?? ""}
        onClose={() => setExportTarget(null)}
      />
      <RenewCertModal
        open={!!renewTarget}
        mount={mount}
        serial={renewTarget ?? ""}
        cert={renewTarget && selected === renewTarget ? cert : null}
        onClose={() => setRenewTarget(null)}
        onRenewed={() => void refresh()}
      />
      <AssociateKeyModal
        open={!!associateTarget}
        mount={mount}
        serial={associateTarget ?? ""}
        currentKeyId={
          associateTarget && selected === associateTarget ? cert?.key_id ?? "" : ""
        }
        onClose={() => setAssociateTarget(null)}
        onDone={async () => {
          if (associateTarget && selected === associateTarget)
            await selectSerial(associateTarget);
          await refresh();
        }}
      />
      <ConfirmModal
        open={!!clearKeyTarget}
        onClose={() => setClearKeyTarget(null)}
        onConfirm={handleClearKey}
        title="Clear key association?"
        message={`Unbind the managed key from ${clearKeyTarget}? The key stays in the key store; only the cert→key link is removed.`}
        confirmLabel="Clear"
        variant="danger"
      />
    </Card>
  );
}

// ── Tidy Tab ──────────────────────────────────────────────────────

function TidyTab({ mount }: { mount: string }) {
  const { toast } = useToast();
  const [status, setStatus] = useState<PkiTidyStatus | null>(null);
  const [autoTidy, setAutoTidy] = useState<PkiAutoTidyConfig | null>(null);
  const [busy, setBusy] = useState(false);
  const [safetyBuffer, setSafetyBuffer] = useState("72h");
  const [tidyCertStore, setTidyCertStore] = useState(true);
  const [tidyRevoked, setTidyRevoked] = useState(true);

  const refresh = useCallback(async () => {
    try {
      const [s, a] = await Promise.all([
        api.pkiReadTidyStatus(mount),
        api.pkiReadAutoTidy(mount),
      ]);
      setStatus(s);
      setAutoTidy(a);
    } catch (e) {
      toast("error", extractError(e));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mount]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  async function runTidy() {
    setBusy(true);
    try {
      const r = await api.pkiRunTidy({
        mount,
        tidy_cert_store: tidyCertStore,
        tidy_revoked_certs: tidyRevoked,
        safety_buffer: safetyBuffer,
      });
      toast(
        "success",
        `Tidy: ${r.certs_deleted} certs, ${r.revoked_entries_deleted} revoked entries removed (${r.duration_ms}ms)`,
      );
      await refresh();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  async function saveAutoTidy() {
    if (!autoTidy) return;
    try {
      await api.pkiWriteAutoTidy(mount, autoTidy);
      toast("success", "Auto-tidy configuration saved");
      await refresh();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  return (
    <div className="space-y-4">
      <Card title="Run tidy on demand">
        <div className="grid grid-cols-2 gap-3 mb-3">
          <Input
            label="Safety buffer"
            value={safetyBuffer}
            onChange={(e) => setSafetyBuffer(e.target.value)}
            placeholder="72h"
          />
          <div className="flex items-end gap-3">
            <Toggle label="cert_store" checked={tidyCertStore} onChange={setTidyCertStore} />
            <Toggle label="revoked_certs" checked={tidyRevoked} onChange={setTidyRevoked} />
          </div>
        </div>
        <Button onClick={runTidy} disabled={busy}>
          {busy ? "Running…" : "Run tidy"}
        </Button>
      </Card>

      <Card title="Last tidy run">
        {status && status.last_run_at_unix > 0 ? (
          <div className="grid grid-cols-2 gap-3">
            <Field label="Last run at" value={fmtUnix(status.last_run_at_unix)} />
            <Field label="Source" value={status.source} />
            <Field label="Certs deleted" value={String(status.certs_deleted)} />
            <Field
              label="Revoked entries deleted"
              value={String(status.revoked_entries_deleted)}
            />
            <Field label="Duration (ms)" value={String(status.last_run_duration_ms)} />
            <Field label="Safety buffer (s)" value={String(status.safety_buffer_seconds)} />
          </div>
        ) : (
          <p className="text-sm text-[var(--color-text-muted)]">
            Tidy has not run yet on this mount.
          </p>
        )}
      </Card>

      <Card
        title="Auto-tidy"
        actions={autoTidy ? <Button onClick={saveAutoTidy}>Save</Button> : null}
      >
        {autoTidy && (
          <>
            <div className="grid grid-cols-2 gap-3">
              <Input
                label="Interval"
                value={autoTidy.interval}
                onChange={(e) => setAutoTidy({ ...autoTidy, interval: e.target.value })}
                placeholder="12h"
              />
              <Input
                label="Safety buffer"
                value={autoTidy.safety_buffer}
                onChange={(e) =>
                  setAutoTidy({ ...autoTidy, safety_buffer: e.target.value })
                }
                placeholder="72h"
              />
            </div>
            <div className="grid grid-cols-2 gap-2 mt-3">
              <Toggle
                label="enabled"
                checked={autoTidy.enabled}
                onChange={(b) => setAutoTidy({ ...autoTidy, enabled: b })}
              />
              <Toggle
                label="tidy_cert_store"
                checked={autoTidy.tidy_cert_store}
                onChange={(b) => setAutoTidy({ ...autoTidy, tidy_cert_store: b })}
              />
              <Toggle
                label="tidy_revoked_certs"
                checked={autoTidy.tidy_revoked_certs}
                onChange={(b) => setAutoTidy({ ...autoTidy, tidy_revoked_certs: b })}
              />
            </div>
          </>
        )}
      </Card>
    </div>
  );
}

// ── Shared atom ───────────────────────────────────────────────────

// ── Import XCA Tab (gated on the `xca-import` plugin being registered) ──

interface XcaPreviewItem {
  meta: {
    id: number;
    item_type:
      | "private_key"
      | "cert"
      | "request"
      | "crl"
      | "template"
      | "public_key"
      | "authority"
      | "other";
    parent: number;
    name: string;
    comment: string;
  };
  pem: string | null;
  subject?: string;
  serial_hex?: string;
  not_after_unix?: number | null;
  decrypt:
    | "not_encrypted"
    | "ok"
    | "missing_password"
    | "wrong_password"
    | "unsupported";
  has_own_pass: boolean;
  /** `items.id` of the cert/key counterpart matched by the plugin
   * via public-key fingerprint. Plugin v0.1.5+. */
  paired_item_id?: number | null;
  /** Cert only: BasicConstraints `cA=true` (or XCA's `certs.ca` flag).
   * Plugin v0.1.7+; absent on older plugins, in which case the GUI
   * treats the cert as a CA candidate to preserve old behavior. */
  is_ca?: boolean;
  /** Cert only (plugin v0.1.9+): true when the cert signed at least
   *  one *other* cert in the same import set, OR when this is a
   *  self-signed CA (a stand-alone trust anchor). The GUI's Apply
   *  step routes by this rather than `is_ca` so CA-flagged certs
   *  that never actually signed anything in the file land on the
   *  certificates tab instead of the issuers tab. */
  signs_others?: boolean;
  /** Cert only (plugin v0.1.9+): when the cert's parent is also in
   *  the import set, the parent's `items.id`. Lets the GUI tag the
   *  cert's emitter as "owned" (parent we're importing) vs
   *  "external". */
  signer_item_id?: number | null;
  /** Cert only (plugin v0.1.9+): the cert's Issuer DN as text.
   *  Always populated, even when the issuer isn't on the XCA file. */
  signer_subject?: string;
}

interface XcaPreview {
  summary: {
    format_version: string;
    issuer_count: number;
    leaf_count: number;
    csr_count: number;
    crl_count: number;
    template_count: number;
    key_count: number;
    skipped: string[];
  };
  items: XcaPreviewItem[];
  decryption_failures: Array<{ name: string; reason: string }>;
  ownpass_keys: string[];
}

/** DOM id of the per-key password field. Keyed by the xdb item id
 *  rather than the key name: names carry spaces and punctuation and are
 *  operator-supplied, so they make poor element ids. */
function keyPasswordInputId(key: XcaPreviewItem): string {
  return `xca-key-pw-${key.meta.id}`;
}

function XcaImportTab({
  mount,
  pluginVersion,
}: {
  mount: string;
  pluginVersion: string | null;
}) {
  const { toast } = useToast();
  const [filePath, setFilePath] = useState<string>("");
  const [password, setPassword] = useState<string>("");
  const [preview, setPreview] = useState<XcaPreview | null>(null);
  const [busy, setBusy] = useState(false);
  const [selected, setSelected] = useState<Record<number, boolean>>({});
  // Per-key passwords for XCA rows marked `ptPrivate` (`has_own_pass`):
  // those are encrypted under a password of their own and the database
  // password will not open them. Keyed by item name, which is what the
  // plugin's `per_key_passwords` map expects.
  //
  // SECURITY: component state only. Never persisted, never logged, never
  // sent anywhere but the `preview` invocation. Cleared when the preview
  // is dropped, the file changes, or the import completes.
  const [keyPasswords, setKeyPasswords] = useState<Record<string, string>>({});
  const [bulkKeyPassword, setBulkKeyPassword] = useState<string>("");
  // Result of the last re-preview: which locked keys opened, and how many
  // are still locked. Shown so the operator can iterate password by
  // password without diffing the table by eye.
  const [unlockDiff, setUnlockDiff] = useState<{
    unlocked: string[];
    stillLocked: number;
  } | null>(null);

  function decode(b64: string): string {
    // base64 → utf-8 string
    return new TextDecoder().decode(
      Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)),
    );
  }
  function encode(s: string): string {
    // utf-8 string → base64
    const bytes = new TextEncoder().encode(s);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  async function pickFile() {
    try {
      const { open } = await import("@tauri-apps/plugin-dialog");
      const picked = await open({
        title: "Select XCA database",
        multiple: false,
        directory: false,
        filters: [
          { name: "XCA database", extensions: ["xdb"] },
          { name: "All files", extensions: ["*"] },
        ],
      });
      if (typeof picked === "string" && picked.length > 0) {
        setFilePath(picked);
        setPreview(null);
        clearKeyPasswords();
      }
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function invokeXca(input: object): Promise<unknown> {
    const inputB64 = encode(JSON.stringify(input));
    const result = await api.pluginsInvoke("xca-import", inputB64);
    let parsed: unknown = null;
    if (result.response_b64) {
      try {
        parsed = JSON.parse(decode(result.response_b64));
      } catch {
        // fall through — we'll surface the raw status below
      }
    }
    if (parsed && typeof parsed === "object" && "error" in parsed) {
      throw new Error(String((parsed as { error: unknown }).error));
    }
    if (result.status !== "success") {
      throw new Error(
        `xca-import plugin returned status ${result.status} (code ${result.plugin_status_code})`,
      );
    }
    return parsed;
  }

  /** A private-key row the plugin could not open. `unsupported` is not
   *  a password problem (unknown container / algorithm), so it is
   *  reported but never offered a password field. */
  function isLockedKey(it: XcaPreviewItem): boolean {
    return (
      it.meta.item_type === "private_key" &&
      it.pem === null &&
      (it.decrypt === "missing_password" || it.decrypt === "wrong_password")
    );
  }

  /** Names of the keys still needing a password in a given preview. */
  function lockedKeyNames(p: XcaPreview | null): string[] {
    if (!p) return [];
    return p.items.filter(isLockedKey).map((it) => it.meta.name);
  }

  async function runPreview(perKey: Record<string, string>) {
    if (!filePath) {
      toast("error", "Pick an XCA file first.");
      return;
    }
    const wasLocked = new Set(lockedKeyNames(preview));
    setBusy(true);
    try {
      // The XCA file lives on the user's machine, but the plugin runs
      // on the vault server — which, in remote mode, can't see the
      // local path. Read the bytes here and ship them inline as
      // `file_b64` so the same flow works embedded and remote.
      const fileB64 = await api.readLocalFileB64(filePath);
      // Drop blank entries so the plugin does not try an empty password
      // for a key the operator left alone.
      const perKeyClean: Record<string, string> = {};
      for (const [name, pw] of Object.entries(perKey)) {
        if (pw !== "") perKeyClean[name] = pw;
      }
      const out = (await invokeXca({
        op: "preview",
        file_b64: fileB64,
        master_password: password || undefined,
        ...(Object.keys(perKeyClean).length > 0
          ? { per_key_passwords: perKeyClean }
          : {}),
      })) as XcaPreview;
      setPreview(out);
      // Default-select every item that has usable content. CA certs
      // get imported as issuers (with their paired key); leaf certs
      // get indexed via `pki/certs/import` as orphan certs. A re-preview
      // recomputes this from scratch — newly unlocked keys come in
      // selected, and any row the operator had unchecked returns to its
      // default, which is why the table is the last thing to review
      // before Apply.
      const next: Record<number, boolean> = {};
      for (const it of out.items) {
        next[it.meta.id] =
          it.pem !== null &&
          (it.meta.item_type === "cert" ||
            it.meta.item_type === "private_key");
      }
      setSelected(next);
      const stillLocked = lockedKeyNames(out);
      const stillLockedSet = new Set(stillLocked);
      const unlocked = [...wasLocked].filter((n) => !stillLockedSet.has(n));
      if (wasLocked.size > 0) {
        setUnlockDiff({ unlocked, stillLocked: stillLocked.length });
        toast(
          unlocked.length > 0 ? "success" : "info",
          `${unlocked.length} key(s) unlocked; ${stillLocked.length} still locked.`,
        );
      } else {
        setUnlockDiff(null);
        if (stillLocked.length > 0) {
          toast(
            "info",
            `${stillLocked.length} key(s) couldn't be decrypted — supply a password per key below and re-preview.`,
          );
        }
      }
    } catch (e) {
      toast("error", extractError(e));
      setPreview(null);
      setUnlockDiff(null);
    } finally {
      setBusy(false);
    }
  }

  async function handlePreview() {
    await runPreview(keyPasswords);
  }

  /** Forget every typed password. Called whenever the preview is
   *  dropped, the file changes, or an import finishes — the passwords
   *  must not outlive the wizard step that needed them. */
  function clearKeyPasswords() {
    setKeyPasswords({});
    setBulkKeyPassword("");
    setUnlockDiff(null);
  }

  /** "Apply to all remaining": assign the bulk password to every key
   *  that is still locked. The common real-world case is a batch of
   *  keys delivered as PFX files that all share one password. */
  function applyBulkPassword() {
    const locked = lockedKeyNames(preview);
    if (locked.length === 0 || bulkKeyPassword === "") return;
    setKeyPasswords((prev) => {
      const next = { ...prev };
      for (const name of locked) next[name] = bulkKeyPassword;
      return next;
    });
    setBulkKeyPassword("");
  }

  /** Decide whether a cert preview row should land on the issuers
   *  tab (returns true) or the certificates tab (returns false).
   *
   *  Plugin v0.1.9+ exposes `signs_others`: true iff the cert signed
   *  at least one other cert in the import set OR is a self-signed
   *  CA. That's the authoritative routing signal.
   *
   *  On older plugins (`signs_others === undefined`) we fall back
   *  to the v0.1.7+ `is_ca` flag; on plugins older still
   *  (`is_ca === undefined`) we treat the cert as a CA candidate to
   *  preserve pre-v0.1.7 behaviour and avoid hard-failing an import
   *  that worked on the old GUI build.
   */
  function isEmitter(item: XcaPreviewItem): boolean {
    if (item.signs_others === true) return true;
    if (item.signs_others === false) return false;
    if (item.is_ca === false) return false;
    return true;
  }

  /** Pair every selected CA cert with its `parent` private key and
   * import as a CA bundle. Leaf certs / CSRs / CRLs / templates are
   * v2 work — for now they're listed but skipped on Apply. */
  async function handleApply() {
    if (!preview) return;
    if (!mount) {
      toast("error", "No PKI mount selected.");
      return;
    }
    setBusy(true);
    let imported = 0;
    let skipped = 0;
    const errors: string[] = [];
    try {
      const byId = new Map(preview.items.map((it) => [it.meta.id, it]));
      // Plugin v0.1.5+ does the authoritative cert↔key pairing by
      // public-key fingerprint and returns it as `paired_item_id`.
      // We trust ONLY that signal: name-stem heuristics produced wrong
      // pairs (the host's PKI engine then rejected them with
      // "public key of certificate does not match private key").
      // If the plugin couldn't fingerprint a key (decryption failed,
      // unsupported algorithm), we'd rather skip the row with a clear
      // message than guess wrong.
      const findCertForKey = (key: XcaPreviewItem): XcaPreviewItem | null => {
        if (key.paired_item_id == null) return null;
        const paired = byId.get(key.paired_item_id);
        if (paired && paired.meta.item_type === "cert" && paired.pem) return paired;
        return null;
      };
      const findKeyForCert = (cert: XcaPreviewItem): XcaPreviewItem | null => {
        if (cert.paired_item_id == null) return null;
        const paired = byId.get(cert.paired_item_id);
        if (paired && paired.meta.item_type === "private_key" && paired.pem) return paired;
        return null;
      };
      // Track imported pairs so a selected cert + its selected key only
      // result in a single import.
      const importedPairs = new Set<string>();
      const importBundle = async (
        cert: XcaPreviewItem,
        key: XcaPreviewItem,
      ) => {
        const pairKey = `${cert.meta.id}:${key.meta.id}`;
        if (importedPairs.has(pairKey)) return;
        importedPairs.add(pairKey);
        const bundle = `${key.pem!.trim()}\n${cert.pem!.trim()}\n`;
        const baseName = cert.meta.name || "imported-ca";
        // .xdb files often contain the same logical CA across renewals
        // (same name, different cert), and re-running Apply attempts
        // the same names again. Auto-suffix `_2`, `_3`, … on name
        // collision so the operator gets every cert imported and can
        // sort out which to keep afterward.
        const MAX_ATTEMPTS = 50;
        let lastErr: unknown = null;
        for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
          const name = attempt === 0 ? baseName : `${baseName}_${attempt + 1}`;
          try {
            await api.pkiImportCaBundle({
              mount,
              pem_bundle: bundle,
              issuer_name: name,
            });
            imported++;
            return;
          } catch (e) {
            lastErr = e;
            if (!/already exists/i.test(extractError(e))) break;
          }
        }
        errors.push(`${cert.meta.name}: ${extractError(lastErr)}`);
        skipped++;
      };
      // Leaf certs land in the orphan-cert index via `pki/certs/import`
      // — they get listed in the Certificates tab without being treated
      // as issuers (no key, no CRL participation). Track the imported
      // serials so a leaf that's also reachable via its paired key
      // doesn't get imported twice.
      const importedLeafSerials = new Set<string>();
      const importLeaf = async (cert: XcaPreviewItem) => {
        try {
          const result = await api.pkiImportCert({
            mount,
            certificate: cert.pem!,
            source: "xca-import",
          });
          importedLeafSerials.add(result.serial_number);
          imported++;
        } catch (e) {
          const msg = extractError(e);
          // A second import attempt for a serial we already wrote in
          // this same Apply pass shouldn't surface as a failure.
          if (/already indexed/i.test(msg)) {
            return;
          }
          errors.push(`${cert.meta.name}: ${msg}`);
          skipped++;
        }
      };

      // Managed-key imports (Phase L8). Standalone private keys and
      // leaf-cert paired keys both land in `pki/keys/*` so the
      // operator can pin them via `key_ref` on later issuance.
      // Tracks already-imported xdb item ids so a leaf and its
      // paired key — both selected — only result in one key import.
      const importedKeyIds = new Set<number>();
      const importStandaloneKey = async (
        key: XcaPreviewItem,
        nameHint: string,
      ): Promise<string | null> => {
        if (importedKeyIds.has(key.meta.id)) return null;
        importedKeyIds.add(key.meta.id);
        const baseName = (nameHint || key.meta.name || "imported-key")
          .replace(/[^\w-]/g, "-")
          .slice(0, 60) || "imported-key";
        const MAX_ATTEMPTS = 50;
        let lastErr: unknown = null;
        for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
          const name = attempt === 0 ? baseName : `${baseName}-${attempt + 1}`;
          try {
            const r = await api.pkiImportKey({
              mount,
              private_key: key.pem!,
              name,
            });
            imported++;
            return r.key_id;
          } catch (e) {
            lastErr = e;
            if (!/already (exist|registered)/i.test(extractError(e))) break;
          }
        }
        errors.push(`${key.meta.name}: ${extractError(lastErr)}`);
        skipped++;
        return null;
      };

      for (const item of preview.items) {
        if (!selected[item.meta.id]) continue;
        if (item.meta.item_type === "cert") {
          if (!item.pem) {
            skipped++;
            continue;
          }
          // Leaf cert → orphan-cert index + paired key (if any) into
          // the managed key store. Phase L8: leaves with keys no
          // longer drop the key on the floor — the operator can pin
          // it later via `key_ref`. Plugin v0.1.9+ uses chain-driven
          // `signs_others`; older plugins fall back via `isEmitter`.
          if (!isEmitter(item)) {
            const key = findKeyForCert(item);
            if (key && key.pem) {
              const cn = (item.subject || "").split(",").find((p) => p.trim().toUpperCase().startsWith("CN="))?.slice(3).trim();
              await importStandaloneKey(key, cn || item.meta.name);
            }
            await importLeaf(item);
            continue;
          }
          const key = findKeyForCert(item);
          if (!key) {
            skipped++;
            continue;
          }
          await importBundle(item, key);
        } else if (item.meta.item_type === "private_key") {
          if (!item.pem) {
            skipped++;
            continue;
          }
          const cert = findCertForKey(item);
          if (!cert) {
            // Phase L8: standalone keys are no longer skipped. They
            // land in `pki/keys/*` directly so the operator can use
            // them as `key_ref` on a later issuance call.
            await importStandaloneKey(item, item.meta.name);
            continue;
          }
          // Paired cert: route by emitter classification. Leaves
          // get the key into the managed store + the cert as orphan;
          // CAs go through `pki/config/ca`.
          if (!isEmitter(cert)) {
            const cn = (cert.subject || "").split(",").find((p) => p.trim().toUpperCase().startsWith("CN="))?.slice(3).trim();
            await importStandaloneKey(item, cn || cert.meta.name);
            await importLeaf(cert);
            continue;
          }
          await importBundle(cert, item);
        } else {
          // CSRs / CRLs / templates land in v2; selecting them today is
          // informational only.
          skipped++;
        }
      }
      if (errors.length > 0) {
        toast(
          "error",
          `Imported ${imported} cert(s); ${errors.length} failed:\n` +
            errors.join("\n"),
        );
      } else {
        toast(
          "success",
          `Imported ${imported} cert(s). ${skipped} item(s) skipped (out of v1 scope or no matching key).`,
        );
      }
      setPreview(null);
      setSelected({});
      clearKeyPasswords();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  // Rows the operator may have to act on: every key XCA marked
  // `ptPrivate` (`has_own_pass`) plus anything else that failed on a
  // password. Locked ones sort first so a 443-key database still opens
  // on the work that is left.
  const passwordKeyRows = (preview?.items ?? [])
    .filter(
      (it) =>
        it.meta.item_type === "private_key" &&
        (it.has_own_pass || isLockedKey(it)),
    )
    .sort((a, b) => {
      const la = isLockedKey(a) ? 0 : 1;
      const lb = isLockedKey(b) ? 0 : 1;
      if (la !== lb) return la - lb;
      return a.meta.name.localeCompare(b.meta.name);
    });
  const lockedCount = passwordKeyRows.filter(isLockedKey).length;
  const itemsById = new Map((preview?.items ?? []).map((it) => [it.meta.id, it]));
  /** The paired private key of a cert row, when the plugin matched one. */
  const pairedKey = (it: XcaPreviewItem): XcaPreviewItem | null => {
    if (it.meta.item_type !== "cert" || it.paired_item_id == null) return null;
    const k = itemsById.get(it.paired_item_id);
    return k && k.meta.item_type === "private_key" ? k : null;
  };
  /** Move the focus to a key's password field in the section above —
   *  the table row only signals the problem, it does not duplicate the
   *  input. */
  const focusKeyPassword = (key: XcaPreviewItem) => {
    const el = document.getElementById(
      keyPasswordInputId(key),
    ) as HTMLInputElement | null;
    el?.scrollIntoView({ block: "center" });
    el?.focus();
  };

  return (
    <div className="space-y-3">
      <Card
        title="Import XCA database"
        actions={
          pluginVersion ? (
            <Badge label={`xca-import v${pluginVersion}`} variant="info" />
          ) : null
        }
      >
        <p className="text-sm text-[var(--color-text-muted)] mb-3">
          Reads an XCA <code className="font-mono">.xdb</code> file via the{" "}
          <code className="font-mono">xca-import</code> plugin and imports
          selected CA + key pairs as PKI issuers on{" "}
          <code className="font-mono">{mount || "(no mount)"}</code>. Leaf
          certs, CSRs, CRLs, and templates are listed but not yet imported in
          v1.
        </p>

        <div className="grid grid-cols-2 gap-3">
          <div className="col-span-2 flex items-end gap-2">
            <Input
              label="XCA file"
              value={filePath}
              onChange={(e) => setFilePath(e.target.value)}
              placeholder="Click Browse…"
              readOnly
            />
            <Button onClick={pickFile} variant="secondary" disabled={busy}>
              Browse…
            </Button>
          </div>
          <Input
            label="Master password (optional)"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            hint="Leave blank for unencrypted databases."
          />
        </div>

        <div className="flex gap-2 mt-3">
          <Button onClick={handlePreview} loading={busy && !preview} disabled={!filePath}>
            Preview
          </Button>
          {preview && (
            <Button
              onClick={() => {
                setPreview(null);
                setSelected({});
                clearKeyPasswords();
              }}
              variant="secondary"
              disabled={busy}
            >
              Cancel preview
            </Button>
          )}
        </div>
      </Card>

      {preview && passwordKeyRows.length > 0 && (
        <Card
          title="Keys with their own password"
          actions={
            <Badge
              label={
                lockedCount === 0
                  ? `${passwordKeyRows.length} unlocked`
                  : `${lockedCount} of ${passwordKeyRows.length} locked`
              }
              variant={lockedCount === 0 ? "success" : "warning"}
            />
          }
        >
          <p className="text-sm text-[var(--color-text-muted)] mb-3">
            XCA marked these keys <code className="font-mono">ptPrivate</code>:
            each is encrypted under a password of its own, and the database
            password will not open it. Supply the passwords you have and
            re-preview — keys that stay locked are simply left out of the
            import, and their certificates still import without a key.
            Passwords are held in this window only: never written to disk,
            never logged, and dropped when you leave the preview.
          </p>

          {unlockDiff && (
            <div
              className="rounded-md border border-[var(--color-border)] bg-[var(--color-surface-hover)] p-2 text-xs mb-3"
              data-testid="xca-unlock-diff"
            >
              <strong>{unlockDiff.unlocked.length} key(s) unlocked</strong> on
              the last preview; {unlockDiff.stillLocked} still locked.
              {unlockDiff.unlocked.length > 0 && (
                <ul className="mt-1 ml-4 list-disc">
                  {unlockDiff.unlocked.slice(0, 20).map((n) => (
                    <li key={n} className="min-w-0 truncate">
                      {n}
                    </li>
                  ))}
                  {unlockDiff.unlocked.length > 20 && (
                    <li>and {unlockDiff.unlocked.length - 20} more…</li>
                  )}
                </ul>
              )}
            </div>
          )}

          <div className="grid grid-cols-2 gap-3">
            <Input
              id="xca-bulk-key-password"
              label="Password for all remaining locked keys"
              type="password"
              value={bulkKeyPassword}
              onChange={(e) => setBulkKeyPassword(e.target.value)}
              hint="Keys delivered together (one PFX batch) usually share one password."
              disabled={busy || lockedCount === 0}
            />
            <div className="flex items-end">
              <Button
                onClick={applyBulkPassword}
                variant="secondary"
                disabled={busy || lockedCount === 0 || bulkKeyPassword === ""}
              >
                Apply to {lockedCount} remaining
              </Button>
            </div>
          </div>

          <div className="mt-3 max-h-96 overflow-y-auto divide-y divide-[var(--color-border)]">
            {passwordKeyRows.map((it) => {
              const locked = isLockedKey(it);
              return (
                <div
                  key={it.meta.id}
                  className="grid grid-cols-2 gap-3 items-center py-2"
                >
                  <div className="min-w-0">
                    <div className="min-w-0 truncate text-sm" title={it.meta.name}>
                      {it.meta.name}
                    </div>
                    <div className="mt-1">
                      <Badge
                        label={locked ? `locked — ${it.decrypt}` : "unlocked"}
                        variant={locked ? "error" : "success"}
                        dot
                      />
                    </div>
                  </div>
                  <Input
                    id={keyPasswordInputId(it)}
                    aria-label={`Password for ${it.meta.name}`}
                    type="password"
                    value={keyPasswords[it.meta.name] ?? ""}
                    onChange={(e) =>
                      setKeyPasswords((prev) => ({
                        ...prev,
                        [it.meta.name]: e.target.value,
                      }))
                    }
                    placeholder={locked ? "Key password" : "Unlocked"}
                    disabled={busy}
                  />
                </div>
              );
            })}
          </div>

          <div className="flex justify-end gap-2 mt-3">
            <Button
              onClick={clearKeyPasswords}
              variant="secondary"
              disabled={busy || Object.keys(keyPasswords).length === 0}
            >
              Clear passwords
            </Button>
            <Button
              onClick={() => runPreview(keyPasswords)}
              loading={busy}
              disabled={busy}
            >
              Re-preview with passwords
            </Button>
          </div>
        </Card>
      )}

      {preview && (
        <Card title="Preview">
          <div className="text-sm mb-3">
            <strong>Format:</strong> {preview.summary.format_version} —{" "}
            <span className="text-emerald-500">
              {preview.summary.issuer_count} CA(s)
            </span>{" "}
            /{" "}
            <span className="text-[var(--color-text-muted)]">
              {preview.summary.leaf_count} leaf
            </span>{" "}
            / {preview.summary.csr_count} CSR / {preview.summary.crl_count} CRL
            / {preview.summary.template_count} template /{" "}
            {preview.summary.key_count} key
          </div>

          {preview.decryption_failures.length > 0 && (
            <div className="rounded-md border border-amber-500/30 bg-amber-500/10 p-2 text-xs mb-3">
              <strong>
                Decryption failures ({preview.decryption_failures.length}):
              </strong>
              <ul className="mt-1 ml-4 list-disc">
                {/* Real databases fail on hundreds of `ptPrivate` keys at
                    once; the full list would bury the table. */}
                {preview.decryption_failures.slice(0, 20).map((f, i) => (
                  <li key={i} className="min-w-0 truncate">
                    {f.name}: {f.reason}
                  </li>
                ))}
                {preview.decryption_failures.length > 20 && (
                  <li>
                    and {preview.decryption_failures.length - 20} more — see the
                    key list above.
                  </li>
                )}
              </ul>
            </div>
          )}

          {lockedCount > 0 && (
            <p
              className="text-xs text-[var(--color-text-muted)] mb-3"
              data-testid="xca-locked-note"
            >
              {lockedCount} key(s) are locked and unchecked: leave them
              unchecked to skip, or supply a password above and re-preview.
              Certificates whose key is locked still import — as certificates
              only, without the key.
            </p>
          )}

          <Table
            columns={[
              {
                key: "select",
                header: "Import",
                render: (it: XcaPreviewItem) => (
                  <input
                    type="checkbox"
                    checked={!!selected[it.meta.id]}
                    onChange={(e) =>
                      setSelected((s) => ({
                        ...s,
                        [it.meta.id]: e.target.checked,
                      }))
                    }
                  />
                ),
              },
              {
                key: "name",
                header: "Name",
                render: (it) => (
                  <span className="block min-w-0 truncate" title={it.meta.name}>
                    {it.meta.name}
                  </span>
                ),
              },
              {
                key: "type",
                header: "Type",
                render: (it) =>
                  it.meta.item_type === "cert"
                    ? isEmitter(it)
                      ? "cert (issuer)"
                      : "cert (leaf)"
                    : it.meta.item_type,
              },
              {
                key: "subject",
                header: "Subject / detail",
                render: (it) => (
                  <span
                    className="block min-w-0 truncate"
                    title={it.subject || it.meta.comment || ""}
                  >
                    {it.subject || it.meta.comment || "—"}
                  </span>
                ),
              },
              {
                key: "decrypt",
                header: "Key / decrypt",
                render: (it) => {
                  // A key we can't open: say so, say what happens on
                  // Apply, and offer the one repair that exists.
                  if (isLockedKey(it)) {
                    return (
                      <div className="flex items-center gap-2">
                        <Badge label={`locked — ${it.decrypt}`} variant="error" dot />
                        <button
                          type="button"
                          className="text-xs underline text-[var(--color-primary)]"
                          onClick={() => focusKeyPassword(it)}
                        >
                          Enter password
                        </button>
                      </div>
                    );
                  }
                  // A cert whose key is locked still imports, but as a
                  // cert only — and a CA without its key can't become an
                  // issuer at all, so it gets skipped outright.
                  const key = pairedKey(it);
                  if (key && isLockedKey(key)) {
                    return (
                      <div className="flex items-center gap-2">
                        <Badge
                          label={
                            isEmitter(it)
                              ? "key locked — will be skipped"
                              : "key locked — cert only"
                          }
                          variant="warning"
                          dot
                        />
                        <button
                          type="button"
                          className="text-xs underline text-[var(--color-primary)]"
                          onClick={() => focusKeyPassword(key)}
                        >
                          Enter password
                        </button>
                      </div>
                    );
                  }
                  if (it.meta.item_type === "private_key" && it.pem === null) {
                    return <Badge label={it.decrypt} variant="warning" dot />;
                  }
                  return it.decrypt;
                },
              },
            ]}
            data={preview.items}
            rowKey={(it) => String(it.meta.id)}
          />

          <div className="flex justify-end mt-3">
            <Button
              onClick={handleApply}
              loading={busy}
              disabled={!Object.values(selected).some(Boolean)}
            >
              Import selected
            </Button>
          </div>
        </Card>
      )}
    </div>
  );
}

// ── External CSR tab — outgoing CSR for upstream signing ─────────────
//
// Mirrors `pki/csr/*`. Three responsibilities:
//   1. Generate a CSR against a role; show the PEM so the operator can
//      copy it to the upstream CA out-of-band.
//   2. List pending CSRs awaiting the upstream signature.
//   3. Submit the upstream-signed cert to install it under the
//      orphan-cert index, bound to the backing managed key.

/**
 * Every pending outgoing CSR, walking `pki/csr-info` pages.
 *
 * The rows carry no CSR body: only the "Copy CSR" action needs it, and it
 * reads the single record on demand. Falls back to the pre-bulk shape
 * against a server that predates the endpoint.
 */
async function loadPendingCsrs(mount: string): Promise<api.PkiCsrPending[]> {
  const rows: api.PkiCsrPending[] = [];
  let after: string | undefined;
  try {
    for (;;) {
      const page = await api.pkiCsrListInfo(mount, after, CERT_FETCH_PAGE);
      for (const r of page.records) {
        // `csr` is filled in on demand by the copy action; an empty string
        // keeps the row's type honest without a second request per row.
        rows.push({ ...r, csr: "" });
      }
      if (!page.next) break;
      after = page.next;
    }
    return rows;
  } catch (e) {
    if (!isRouteUnsupported(e)) throw e;
  }

  // ── Version-skew fallback: server has no `pki/csr-info` ────────────
  const ids = await api.pkiCsrList(mount);
  const records = await Promise.all(
    ids.map((id) => api.pkiCsrRead(mount, id).catch(() => null)),
  );
  return records.filter((r): r is api.PkiCsrPending => !!r);
}

function ExternalCsrTab({ mount }: { mount: string }) {
  const { toast } = useToast();
  const [roles, setRoles] = useState<string[]>([]);
  const [pending, setPending] = useState<api.PkiCsrPending[]>([]);
  const [busy, setBusy] = useState(false);
  // Generate-form state
  const [genRole, setGenRole] = useState("");
  const [genCn, setGenCn] = useState("");
  const [genAltNames, setGenAltNames] = useState("");
  const [genIpSans, setGenIpSans] = useState("");
  const [genEmailSans, setGenEmailSans] = useState("");
  const [genKeyRef, setGenKeyRef] = useState("");
  const [genOrganization, setGenOrganization] = useState("");
  const genAsksOrganization = useRoleAsksForOrganization(mount, genRole);
  const [genExported, setGenExported] = useState(false);
  const [generated, setGenerated] = useState<api.PkiCsrGenerateResult | null>(null);
  // Set-signed state, keyed by csr_id
  const [signedPaste, setSignedPaste] = useState<Record<string, string>>({});
  const [openPanel, setOpenPanel] = useState<string | null>(null);
  // Pending-delete confirmation
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);

  const loadRoles = useCallback(async () => {
    if (!mount) return;
    try {
      const list = await api.pkiListRoles(mount);
      setRoles(list);
    } catch (e) {
      toast("error", extractError(e));
    }
  }, [mount, toast]);

  /**
   * Reload the queue.
   *
   * `cached` is for the mount effect — switching back to this tab should not
   * re-walk the queue seconds after the last walk. Every other caller has
   * just written, so it drops the topic first: invalidating *before* the load
   * is what stops the reload from being served the pre-write answer.
   */
  const loadPending = useCallback(
    async (opts?: { cached?: boolean }) => {
      if (!mount) return;
      const topic = topicFor("pki-csr", mount);
      if (!opts?.cached) invalidateTopic(topic);
      try {
        // One request per page instead of one read per pending CSR. The rows
        // carry no CSR body — the copy action fetches that on demand — which
        // is most of the payload gone as well.
        setPending(await cachedRead(topic, "csr-info", () => loadPendingCsrs(mount)));
      } catch (e) {
        toast("error", extractError(e));
      }
    },
    [mount, toast],
  );

  useEffect(() => {
    // Someone else generating or installing a CSR on this mount now refreshes
    // the queue instead of leaving it stale until the cache TTL expires.
    if (!mount) return;
    return watchTopic(mount, topicFor("pki-csr", mount), () => {
      void loadPending({ cached: true });
    });
  }, [mount, loadPending]);

  useEffect(() => {
    loadRoles();
    loadPending({ cached: true });
  }, [loadRoles, loadPending]);

  async function handleGenerate() {
    if (!genRole) {
      toast("error", "Pick a role first.");
      return;
    }
    if (!genCn.trim()) {
      toast("error", "Common Name is required.");
      return;
    }
    setBusy(true);
    try {
      const result = await api.pkiCsrGenerate({
        mount,
        role: genRole,
        common_name: genCn.trim(),
        alt_names: genAltNames.trim() || undefined,
        ip_sans: genIpSans.trim() || undefined,
        email_sans: genEmailSans.trim() || undefined,
        organization: genAsksOrganization ? genOrganization.trim() || undefined : undefined,
        key_ref: genKeyRef.trim() || undefined,
        exported: genExported,
      });
      setGenerated(result);
      toast("success", `CSR generated (${result.csr_id.slice(0, 8)}…)`);
      // Reset form except role; refresh pending list.
      setGenCn("");
      setGenAltNames("");
      setGenIpSans("");
      setGenEmailSans("");
      setGenOrganization("");
      setGenKeyRef("");
      setGenExported(false);
      await loadPending();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleSetSigned(csrId: string) {
    const cert = (signedPaste[csrId] || "").trim();
    if (!cert) {
      toast("error", "Paste the signed certificate PEM first.");
      return;
    }
    setBusy(true);
    try {
      const result = await api.pkiCsrSetSigned({
        mount,
        csr_id: csrId,
        certificate: cert,
      });
      toast(
        "success",
        `Cert installed (serial ${result.serial_number.slice(0, 16)}…)`,
      );
      setSignedPaste((s) => {
        const next = { ...s };
        delete next[csrId];
        return next;
      });
      setOpenPanel(null);
      await loadPending();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete(csrId: string) {
    setBusy(true);
    try {
      await api.pkiCsrDelete(mount, csrId);
      toast("success", "Pending CSR removed.");
      await loadPending();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
      setConfirmDelete(null);
    }
  }

  async function copyToClipboard(text: string, label: string) {
    try {
      await navigator.clipboard.writeText(text);
      toast("success", `${label} copied to clipboard.`);
    } catch (e) {
      toast("error", `Copy failed: ${extractError(e)}`);
    }
  }

  /**
   * Copy one row's CSR, fetching the PEM if the row does not carry it.
   *
   * The listing endpoint omits CSR bodies precisely because only this action
   * wants one — a PEM per row was most of the page's payload for a column
   * nobody reads. One request when the operator clicks beats N on every load.
   */
  async function copyCsr(p: api.PkiCsrPending) {
    if (p.csr) {
      await copyToClipboard(p.csr, "CSR");
      return;
    }
    try {
      const full = await api.pkiCsrRead(mount, p.csr_id);
      if (!full?.csr) {
        toast("error", "This CSR is no longer available.");
        return;
      }
      await copyToClipboard(full.csr, "CSR");
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  return (
    <div className="space-y-4">
      <Card>
        <div className="space-y-3">
          <div>
            <h3 className="text-base font-semibold">Generate CSR</h3>
            <p className="text-xs text-[var(--color-text-muted)] mt-1">
              Builds a PKCS#10 CSR using the role's <code>key_type</code> /
              <code> key_bits</code> and locked DN fields. The private key
              lands in the managed-key store; you take the CSR to an
              external CA, then come back to install the signed cert.
            </p>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <Select
              label="Role"
              value={genRole}
              onChange={(e) => setGenRole(e.target.value)}
              required
              options={[
                { value: "", label: "— pick a role —" },
                ...roles.map((r) => ({ value: r, label: r })),
              ]}
            />
            <Input
              label="Common Name"
              value={genCn}
              onChange={(e) => setGenCn(e.target.value)}
              placeholder="example.com"
              required
            />
            <Input
              label="DNS / IP SANs"
              value={genAltNames}
              onChange={(e) => setGenAltNames(e.target.value)}
              placeholder="www.example.com,api.example.com"
            />
            <Input
              label="IP SANs (extra)"
              value={genIpSans}
              onChange={(e) => setGenIpSans(e.target.value)}
              placeholder="10.0.0.1,10.0.0.2"
            />
            <Input
              label="Email SANs / rfc822Name"
              value={genEmailSans}
              onChange={(e) => setGenEmailSans(e.target.value)}
              placeholder="user@example.com — needs allow_email_sans"
            />
            {genAsksOrganization && (
              <Input
                label="Organization (optional)"
                value={genOrganization}
                onChange={(e) => setGenOrganization(e.target.value)}
                placeholder="This role does not fix an organization"
              />
            )}
            <Input
              label="Reuse managed key (optional)"
              value={genKeyRef}
              onChange={(e) => setGenKeyRef(e.target.value)}
              placeholder="key UUID or name"
            />
            <div className="flex items-end">
              <label className="inline-flex items-center gap-2 text-sm pb-2">
                <input
                  type="checkbox"
                  checked={genExported}
                  onChange={(e) => setGenExported(e.target.checked)}
                />
                Return private key in response (one-shot)
              </label>
            </div>
          </div>

          <div>
            <Button onClick={handleGenerate} disabled={busy || !mount}>
              {busy ? "Generating…" : "Generate CSR"}
            </Button>
          </div>

          {generated && (
            <div className="border border-[var(--color-border)] rounded-lg p-3 space-y-2 bg-[var(--color-bg)]">
              <div className="flex items-center justify-between">
                <div className="text-sm">
                  <span className="font-medium">CSR </span>
                  <span className="font-mono text-xs text-[var(--color-text-muted)]">
                    {generated.csr_id}
                  </span>
                </div>
                <div className="flex gap-2">
                  <Button
                    variant="ghost"
                    onClick={() => copyToClipboard(generated.csr, "CSR")}
                  >
                    Copy CSR
                  </Button>
                  {generated.private_key && (
                    <Button
                      variant="ghost"
                      onClick={() =>
                        copyToClipboard(generated.private_key!, "Private key")
                      }
                    >
                      Copy private key
                    </Button>
                  )}
                </div>
              </div>
              <pre className="bg-[var(--color-bg-elevated)] border border-[var(--color-border)] rounded p-2 text-xs font-mono whitespace-pre-wrap break-all max-h-64 overflow-y-auto">
                {generated.csr}
              </pre>
              {generated.private_key && (
                <>
                  <p className="text-xs text-[var(--color-text-muted)]">
                    Private key (returned only this once — copy it now;
                    it's also kept under managed key{" "}
                    <code>{generated.key_id.slice(0, 8)}…</code>):
                  </p>
                  <pre className="bg-[var(--color-bg-elevated)] border border-[var(--color-border)] rounded p-2 text-xs font-mono whitespace-pre-wrap break-all max-h-48 overflow-y-auto">
                    {generated.private_key}
                  </pre>
                </>
              )}
            </div>
          )}
        </div>
      </Card>

      <Card>
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-base font-semibold">Pending CSRs</h3>
            <Button variant="ghost" onClick={() => void loadPending()} disabled={busy}>
              Refresh
            </Button>
          </div>
          {pending.length === 0 ? (
            <EmptyState
              title="No pending CSRs"
              description="CSRs you generate above land here until you install the upstream-signed certificate."
            />
          ) : (
            <Table
              columns={[
                {
                  key: "common_name",
                  header: "Common Name",
                  render: (p) => <span className="truncate">{p.common_name}</span>,
                },
                {
                  key: "role",
                  header: "Role",
                  render: (p) => p.role || "—",
                },
                {
                  key: "csr_id",
                  header: "CSR ID",
                  render: (p) => (
                    <span className="font-mono text-xs">
                      {p.csr_id.slice(0, 8)}…
                    </span>
                  ),
                },
                {
                  key: "key_id",
                  header: "Key",
                  render: (p) => (
                    <span className="font-mono text-xs">
                      {p.key_id.slice(0, 8)}…
                    </span>
                  ),
                },
                {
                  key: "created",
                  header: "Created",
                  render: (p) => fmtUnix(p.created_at),
                },
                {
                  key: "actions",
                  header: "",
                  render: (p) => (
                    <div className="flex gap-2 justify-end">
                      <Button
                        variant="ghost"
                        onClick={() => copyCsr(p)}
                      >
                        Copy CSR
                      </Button>
                      <Button
                        variant="ghost"
                        onClick={() =>
                          setOpenPanel(openPanel === p.csr_id ? null : p.csr_id)
                        }
                      >
                        {openPanel === p.csr_id ? "Cancel" : "Install signed cert"}
                      </Button>
                      <Button
                        variant="ghost"
                        onClick={() => setConfirmDelete(p.csr_id)}
                      >
                        Drop
                      </Button>
                    </div>
                  ),
                },
              ]}
              data={pending}
              rowKey={(p) => p.csr_id}
            />
          )}

          {openPanel && (
            <div className="border border-[var(--color-border)] rounded-lg p-3 space-y-2 bg-[var(--color-bg)]">
              <p className="text-sm">
                Install signed certificate for{" "}
                <span className="font-mono text-xs">{openPanel.slice(0, 8)}…</span>
              </p>
              <Textarea
                label="Signed certificate (PEM)"
                value={signedPaste[openPanel] || ""}
                onChange={(e) =>
                  setSignedPaste((s) => ({
                    ...s,
                    [openPanel]: e.target.value,
                  }))
                }
                rows={10}
                placeholder={`-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----`}
              />
              <div className="flex gap-2">
                <Button
                  onClick={() => handleSetSigned(openPanel)}
                  disabled={busy}
                >
                  {busy ? "Installing…" : "Install"}
                </Button>
                <Button variant="ghost" onClick={() => setOpenPanel(null)}>
                  Close
                </Button>
              </div>
              <p className="text-xs text-[var(--color-text-muted)]">
                The cert lands under <strong>Certificates</strong> with the{" "}
                <code>csr-external</code> source label and is bound to the
                backing managed key. The pending CSR record is removed on
                success.
              </p>
            </div>
          )}
        </div>
      </Card>

      <ConfirmModal
        open={!!confirmDelete}
        title="Drop pending CSR?"
        message="This removes the pending request only. The backing managed key is preserved — you can re-use it on a new CSR by referencing it in 'Reuse managed key'."
        confirmLabel="Drop"
        onConfirm={() => confirmDelete && handleDelete(confirmDelete)}
        onClose={() => setConfirmDelete(null)}
      />
    </div>
  );
}

// ── Export modal — used by both Certificates and Issuers tabs ────────
//
// Calls the host's `pki/cert/<serial>/export` or
// `pki/issuer/<ref>/export` route, surfaces the encoded body as a
// preview block + Save-As button. The host enforces:
//   * `KeyEntry.exportable=false` refuses `include_private_key` even
//     for root (read-only flag pinned at create time).
//   * `pki/issuer/<ref>/export` never emits private keys.
//   * `mode=backup` bypasses the exportable flag but requires an
//     encrypted format (PKCS#12).
//
// PEM / PKCS#7 come back as text and get a preview + Copy + Download.
// PKCS#12 does not: it is raw DER and may carry the private key, so the
// modal asks for a destination up front and `pki_export_*_to_path` has
// the host write the file. That also keeps the bag out of this window.

type ExportFormatId = "pem" | "pkcs7" | "pkcs12";

function ExportModal({
  open,
  kind,
  mount,
  target,
  onClose,
}: {
  open: boolean;
  kind: "cert" | "issuer";
  mount: string;
  target: string;
  onClose: () => void;
}) {
  const { toast } = useToast();
  const [format, setFormat] = useState<ExportFormatId>("pem");
  const [includeKey, setIncludeKey] = useState(false);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<api.PkiExportResult | null>(null);
  const [fileResult, setFileResult] = useState<api.PkiExportFileResult | null>(
    null,
  );

  // PKCS#12 is raw DER and may carry the private key, so it is written
  // straight to a file the operator picks — never previewed, never
  // copied, never held in this window's state.
  const isBinary = format === "pkcs12";

  // Reset on open so a previous export doesn't bleed across sessions.
  useEffect(() => {
    if (open) {
      setFormat("pem");
      setIncludeKey(false);
      setPassword("");
      setResult(null);
      setFileResult(null);
    }
  }, [open]);

  // PKCS#7 has no key slot; clamp the checkbox so the operator
  // can't ask for an impossible combination. PKCS#12 *does* carry
  // keys, so we leave the checkbox alone there.
  useEffect(() => {
    if (format === "pkcs7" && includeKey) setIncludeKey(false);
  }, [format, includeKey]);

  // A previous export's output describes the format it was made with —
  // drop it when the operator picks a different one.
  useEffect(() => {
    setResult(null);
    setFileResult(null);
  }, [format]);

  async function handleExport() {
    if (!mount || !target) {
      toast("error", "Missing mount or target.");
      return;
    }
    if (format === "pkcs12" && !password.trim()) {
      toast("error", "PKCS#12 requires a password.");
      return;
    }
    setBusy(true);
    try {
      const res =
        kind === "cert"
          ? await api.pkiExportCert({
              mount,
              serial: target,
              format,
              include_private_key: includeKey,
              password: format === "pkcs12" ? password : undefined,
            })
          : await api.pkiExportIssuer({
              mount,
              issuer_ref: target,
              format,
              include_chain: true,
              password: format === "pkcs12" ? password : undefined,
            });
      setResult(res);
      toast("success", `Exported (${res.format}).`);
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  // PKCS#12 path: pick the destination first, then let the host write
  // the decoded DER to it. Nothing comes back but a byte count, so the
  // bag (and any private key in it) never lands in the webview.
  async function handleExportToFile() {
    if (!mount || !target) {
      toast("error", "Missing mount or target.");
      return;
    }
    if (!password.trim()) {
      toast("error", "PKCS#12 requires a password.");
      return;
    }
    setBusy(true);
    try {
      const { save } = await import("@tauri-apps/plugin-dialog");
      const suggested =
        kind === "cert"
          ? `cert-${target.slice(0, 12)}.p12`
          : `${target}.p12`;
      const targetPath = await save({
        title:
          kind === "cert"
            ? "Save certificate as PKCS#12"
            : "Save issuer certificate as PKCS#12",
        defaultPath: suggested,
        filters: [
          { name: "PKCS#12", extensions: ["p12", "pfx"] },
          { name: "All files", extensions: ["*"] },
        ],
      });
      // Operator cancelled the dialog — no export, no error.
      if (typeof targetPath !== "string" || targetPath.length === 0) {
        return;
      }
      const res =
        kind === "cert"
          ? await api.pkiExportCertToPath(
              {
                mount,
                serial: target,
                format,
                include_private_key: includeKey,
                password,
              },
              targetPath,
            )
          : await api.pkiExportIssuerToPath(
              {
                mount,
                issuer_ref: target,
                format,
                include_chain: true,
                password,
              },
              targetPath,
            );
      setFileResult(res);
      toast(
        "success",
        `Saved ${res.bytes_written.toLocaleString()} bytes to ${res.path}`,
      );
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleCopy() {
    if (!result) return;
    try {
      await navigator.clipboard.writeText(result.body);
      toast("success", "Copied to clipboard.");
    } catch (e) {
      toast("error", `Copy failed: ${extractError(e)}`);
    }
  }

  function handleDownload() {
    if (!result) return;
    try {
      const filename =
        kind === "cert"
          ? `cert-${target.slice(0, 12)}.${result.filename_extension}`
          : `${target}.${result.filename_extension}`;
      // Body comes back as `utf8` for PEM / PKCS#7 and `base64` for
      // PKCS#12 raw DER. Decode the base64 case before stuffing it
      // into the Blob so the .p12 file lands on disk byte-correct.
      let bytes: Uint8Array;
      if (result.body_encoding === "base64") {
        const bin = atob(result.body);
        bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      } else {
        bytes = new TextEncoder().encode(result.body);
      }
      // Browser-style blob download — works inside Tauri's WebView
      // on every platform without needing the @tauri-apps/plugin-fs
      // dep. The webview hands the user the standard "save to…"
      // dialog from the OS shell.
      // `Blob` typings on TS 5.x complain about `Uint8Array<ArrayBufferLike>`
      // — feed the underlying buffer slice directly to dodge the
      // SharedArrayBuffer-vs-ArrayBuffer type-narrowing issue.
      const blob = new Blob([bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer], {
        type: "application/octet-stream",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      a.style.display = "none";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      // Revoke async so the browser has a chance to start the
      // download stream first.
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast("success", `Saved as ${filename}`);
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title={kind === "cert" ? "Export certificate" : "Export issuer certificate"}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
          {result ? (
            <>
              <Button variant="ghost" onClick={handleCopy}>
                Copy
              </Button>
              <Button onClick={handleDownload}>Download</Button>
            </>
          ) : isBinary ? (
            <Button onClick={handleExportToFile} disabled={busy || !target}>
              {busy
                ? "Exporting…"
                : fileResult
                  ? "Save again…"
                  : "Choose file & export…"}
            </Button>
          ) : (
            <Button onClick={handleExport} disabled={busy || !target}>
              {busy ? "Exporting…" : "Export"}
            </Button>
          )}
        </>
      }
    >
      <div className="space-y-3">
        <Select
          label="Format"
          value={format}
          onChange={(e) => setFormat(e.target.value as ExportFormatId)}
          options={[
            { value: "pem", label: "PEM (cert + chain, optionally + key)" },
            { value: "pkcs7", label: "PKCS#7 (.p7b, certs only)" },
            { value: "pkcs12", label: "PKCS#12 (.p12, password-encrypted)" },
          ]}
        />
        {kind === "cert" && (
          <label className="inline-flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={includeKey}
              disabled={format === "pkcs7"}
              onChange={(e) => setIncludeKey(e.target.checked)}
            />
            Include private key (only when the bound managed key was minted{" "}
            <code>exportable=true</code>)
          </label>
        )}
        {kind === "issuer" && (
          <p className="text-xs text-[var(--color-text-muted)]">
            Issuer exports never include the private key. The chain is
            included automatically.
          </p>
        )}
        {format === "pkcs12" && (
          <>
            <Input
              label="PKCS#12 password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Required — encrypts the .p12 file"
            />
            <p className="text-xs text-[var(--color-text-muted)]">
              PKCS#12 is a binary file — <strong>Choose file &amp; export</strong>{" "}
              asks where to save it and the vault writes the bytes straight
              there. There is no preview: the bag is DER, and it may carry the
              private key.
            </p>
          </>
        )}
        {fileResult && (
          <div className="rounded border border-[var(--color-border)] bg-[var(--color-bg-elevated)] p-2 space-y-1">
            <p className="text-xs text-[var(--color-text-muted)]">
              Wrote <code>{fileResult.format}</code> ·{" "}
              {fileResult.bytes_written.toLocaleString()} bytes
              {fileResult.includes_private_key ? (
                <>
                  {" "}· includes <strong>private key</strong>
                </>
              ) : null}
              {fileResult.backup_mode ? <> · backup mode</> : null}
            </p>
            <p className="text-xs font-mono break-all min-w-0">
              {fileResult.path}
            </p>
          </div>
        )}
        {result && (
          <div className="space-y-2">
            <p className="text-xs text-[var(--color-text-muted)]">
              Format: <code>{result.format}</code> · Suggested extension:{" "}
              <code>.{result.filename_extension}</code>
              {result.includes_private_key ? (
                <>
                  {" "}· Includes <strong>private key</strong>
                </>
              ) : null}
            </p>
            {result.body_encoding === "base64" ? (
              <p className="text-xs text-[var(--color-text-muted)]">
                Binary payload ({result.body.length.toLocaleString()} base64
                chars). Use <strong>Download</strong> — Copy would paste the
                base64 envelope, not the bytes.
              </p>
            ) : (
              <pre className="bg-[var(--color-bg-elevated)] border border-[var(--color-border)] rounded p-2 text-xs font-mono whitespace-pre-wrap break-all max-h-80 overflow-y-auto">
                {result.body}
              </pre>
            )}
          </div>
        )}
      </div>
    </Modal>
  );
}

function Field({
  label,
  value,
  mono,
}: {
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div className="min-w-0">
      <label className="block text-xs font-medium text-[var(--color-text-muted)] mb-1">
        {label}
      </label>
      <div
        className={`bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3 py-2 text-sm truncate ${
          mono ? "font-mono text-xs" : ""
        }`}
      >
        {value || "—"}
      </div>
    </div>
  );
}

// ── Sign Requests tab — inbound CSRs awaiting a decision ─────────────
//
// The mirror of ExternalCsrTab above. There, we generate a CSR and an
// upstream CA signs it. Here, someone else generated the CSR and we are
// the CA: import it, see what it actually asks for, dry-run it against
// every role, then sign it (under a role, or verbatim) or refuse it with
// a reason that stays on the record.
//
// Mirrors `pki/sign-request/*`. See features/pki-inbound-sign-requests.md.

const SIGN_REQUEST_STATUS_VARIANTS: Record<string, "warning" | "success" | "error"> = {
  pending: "warning",
  signed: "success",
  rejected: "error",
};

function unixLabel(seconds: number): string {
  if (!seconds) return "—";
  return new Date(seconds * 1000).toLocaleString();
}

function ttlLabel(seconds: number): string {
  if (!seconds) return "—";
  const hours = Math.round(seconds / 3600);
  if (hours < 48) return `${hours}h`;
  return `${Math.round(hours / 24)}d (${hours}h)`;
}

/**
 * Every queued sign request, walking `pki/sign-request-info` pages.
 *
 * The rows carry every field the single read returns except the CSR and
 * certificate bodies, which the review panel fetches when a request is
 * opened. Falls back to the pre-bulk shape against a server that predates
 * the endpoint.
 */
async function loadSignRequests(mount: string): Promise<api.PkiSignRequest[]> {
  const rows: api.PkiSignRequest[] = [];
  let after: string | undefined;
  try {
    for (;;) {
      const page = await api.pkiSignRequestListInfo(mount, after, CERT_FETCH_PAGE);
      rows.push(...page.records);
      if (!page.next) break;
      after = page.next;
    }
    return rows;
  } catch (e) {
    if (!isRouteUnsupported(e)) throw e;
  }

  // ── Version-skew fallback: server has no `pki/sign-request-info` ───
  const ids = await api.pkiSignRequestList(mount);
  const records = await Promise.all(
    ids.map((id) => api.pkiSignRequestRead(mount, id).catch(() => null)),
  );
  return records.filter((r): r is api.PkiSignRequest => !!r);
}

function SignRequestsTab({ mount }: { mount: string }) {
  const { toast } = useToast();
  const [roles, setRoles] = useState<string[]>([]);
  const [requests, setRequests] = useState<api.PkiSignRequest[]>([]);
  const [statusFilter, setStatusFilter] = useState("pending");
  const [busy, setBusy] = useState(false);

  // Import form
  const [csrText, setCsrText] = useState("");
  const [csrFileName, setCsrFileName] = useState("");
  const [requester, setRequester] = useState("");
  const [notes, setNotes] = useState("");
  const [suggestedRole, setSuggestedRole] = useState("");
  const [allowDuplicate, setAllowDuplicate] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Review panel
  const [selected, setSelected] = useState<api.PkiSignRequest | null>(null);
  const [verdicts, setVerdicts] = useState<api.PkiSignVerdict[] | null>(null);
  const [showCsr, setShowCsr] = useState(false);
  const [mode, setMode] = useState("role");
  const [role, setRole] = useState("");
  const [overrideCn, setOverrideCn] = useState("");
  const [overrideSans, setOverrideSans] = useState("");
  const [ttl, setTtl] = useState("");
  const [issuerRef, setIssuerRef] = useState("");
  const [keyRef, setKeyRef] = useState("");
  const [rejectReason, setRejectReason] = useState("");
  const [approval, setApproval] = useState<api.PkiSignRequestApproval | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);

  const loadRoles = useCallback(async () => {
    if (!mount) return;
    try {
      setRoles(await api.pkiListRoles(mount));
    } catch (e) {
      toast("error", extractError(e));
    }
  }, [mount, toast]);

  /** See `loadPending` in the outgoing-CSR tab for the `cached` contract. */
  const loadRequests = useCallback(
    async (opts?: { cached?: boolean }) => {
      if (!mount) return;
      const topic = topicFor("pki-sign-requests", mount);
      if (!opts?.cached) invalidateTopic(topic);
      try {
        // One request per page instead of one read per queued request.
        const rows = await cachedRead(topic, "sign-request-info", () =>
          loadSignRequests(mount),
        );
        setRequests([...rows].sort((a, b) => b.created_at - a.created_at));
      } catch (e) {
        toast("error", extractError(e));
      }
    },
    [mount, toast],
  );

  useEffect(() => {
    // A queue is shared work: another approver importing, approving or
    // rejecting a request must show up here without a manual refresh.
    if (!mount) return;
    return watchTopic(mount, topicFor("pki-sign-requests", mount), () => {
      void loadRequests({ cached: true });
    });
  }, [mount, loadRequests]);

  useEffect(() => {
    loadRoles();
    loadRequests({ cached: true });
  }, [loadRoles, loadRequests]);

  const visible = useMemo(
    () =>
      statusFilter === "all"
        ? requests
        : requests.filter((r) => r.status === statusFilter),
    [requests, statusFilter],
  );

  const pendingCount = useMemo(
    () => requests.filter((r) => r.status === "pending").length,
    [requests],
  );

  /** Read a chosen CSR file as text. DER would arrive as mojibake, so we
   *  only accept the armoured form here — the engine takes either, but a
   *  paste box cannot carry binary. */
  function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result || "");
      if (!text.includes("BEGIN CERTIFICATE REQUEST") && !text.includes("BEGIN NEW CERTIFICATE REQUEST")) {
        toast(
          "error",
          "That file has no PEM certificate-request block. Convert a DER CSR first: openssl req -inform DER -in req.der -out req.pem",
        );
        return;
      }
      setCsrText(text);
      setCsrFileName(file.name);
    };
    reader.onerror = () => toast("error", "Could not read that file.");
    reader.readAsText(file);
  }

  async function handleImport() {
    if (!csrText.trim()) {
      toast("error", "Paste a CSR, or choose a .pem/.csr file.");
      return;
    }
    setBusy(true);
    try {
      const record = await api.pkiSignRequestImport({
        mount,
        csr: csrText.trim(),
        requester: requester.trim() || undefined,
        notes: notes.trim() || undefined,
        suggested_role: suggestedRole || undefined,
        allow_duplicate: allowDuplicate || undefined,
      });
      toast("success", `Imported request for ${record.common_name || "(no CN)"}.`);
      setCsrText("");
      setCsrFileName("");
      setRequester("");
      setNotes("");
      setSuggestedRole("");
      setAllowDuplicate(false);
      if (fileInputRef.current) fileInputRef.current.value = "";
      await loadRequests();
      openReview(record);
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  function openReview(record: api.PkiSignRequest) {
    setSelected(record);
    setVerdicts(null);
    setApproval(null);
    setShowCsr(false);
    setMode("role");
    setRole(record.suggested_role || "");
    setOverrideCn("");
    setOverrideSans("");
    setTtl("");
    setIssuerRef("");
    setKeyRef("");
    setRejectReason("");
    // Fetch the full record: the list rows carry no CSR PEM.
    api
      .pkiSignRequestRead(mount, record.request_id)
      .then((full) => full && setSelected(full))
      .catch((e) => toast("error", extractError(e)));
  }

  function decideBody() {
    if (!selected) return null;
    return {
      mount,
      request_id: selected.request_id,
      mode,
      role: mode === "role" ? role : undefined,
      common_name: overrideCn.trim() || undefined,
      alt_names: overrideSans.trim() || undefined,
      ttl: ttl.trim() || undefined,
      issuer_ref: issuerRef.trim() || undefined,
      key_ref: keyRef.trim() || undefined,
    };
  }

  /** Dry run. With no mode/role, the engine evaluates verbatim plus every
   *  role, which is what an operator wants the first time they look. */
  async function handlePreflight(allModes: boolean) {
    if (!selected) return;
    setBusy(true);
    try {
      const body = allModes
        ? { mount, request_id: selected.request_id }
        : decideBody()!;
      const result = await api.pkiSignRequestPreflight(body);
      setVerdicts(result.verdicts);
      if (result.verdicts.length === 0) {
        toast("error", "No roles are defined on this mount, and verbatim was not evaluated.");
      }
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleApprove() {
    if (!selected) return;
    if (mode === "role" && !role) {
      toast("error", "Pick the role to sign under.");
      return;
    }
    setBusy(true);
    try {
      const result = await api.pkiSignRequestApprove(decideBody()!);
      setApproval(result);
      setSelected(result.request);
      toast("success", `Signed — serial ${result.request.serial_number.slice(0, 16)}…`);
      await loadRequests();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleReject() {
    if (!selected) return;
    if (!rejectReason.trim()) {
      toast("error", "A reason is required — it is what the record is for.");
      return;
    }
    setBusy(true);
    try {
      const updated = await api.pkiSignRequestReject({
        mount,
        request_id: selected.request_id,
        reason: rejectReason.trim(),
      });
      setSelected(updated);
      setRejectReason("");
      toast("success", "Request rejected.");
      await loadRequests();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete(requestId: string) {
    setBusy(true);
    try {
      await api.pkiSignRequestDelete(mount, requestId);
      toast("success", "Request deleted.");
      if (selected?.request_id === requestId) setSelected(null);
      await loadRequests();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
      setConfirmDelete(null);
    }
  }

  async function copyToClipboard(text: string, label: string) {
    try {
      await navigator.clipboard.writeText(text);
      toast("success", `${label} copied to clipboard.`);
    } catch (e) {
      toast("error", `Copy failed: ${extractError(e)}`);
    }
  }

  return (
    <div className="space-y-4">
      <Card>
        <div className="space-y-3">
          <div>
            <h3 className="text-base font-semibold">Import a CSR</h3>
            <p className="text-xs text-[var(--color-text-muted)] mt-1">
              For a PKCS#10 request generated somewhere else. The engine
              verifies the CSR's self-signature before accepting it, then
              parks it here until you decide. Nothing is signed at import.
            </p>
          </div>

          <Textarea
            label="CSR (PEM)"
            value={csrText}
            onChange={(e) => setCsrText(e.target.value)}
            rows={6}
            placeholder="-----BEGIN CERTIFICATE REQUEST-----"
            className="font-mono text-xs"
          />

          <div className="flex items-center gap-3">
            <input
              ref={fileInputRef}
              type="file"
              accept=".csr,.pem,.req,.p10,application/pkcs10"
              onChange={onFile}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="px-3 py-1.5 rounded-lg border border-[var(--color-border)] text-sm hover:border-[var(--color-primary)] hover:text-[var(--color-primary)]"
            >
              {csrFileName ? "Choose a different file" : "Choose file…"}
            </button>
            {csrFileName ? (
              <code className="text-xs text-[var(--color-text-muted)] truncate min-w-0">
                {csrFileName}
              </code>
            ) : (
              <span className="text-xs text-[var(--color-text-muted)]">
                or paste above
              </span>
            )}
          </div>

          <div className="grid grid-cols-2 gap-3">
            <Input
              label="Requester"
              value={requester}
              onChange={(e) => setRequester(e.target.value)}
              placeholder="who asked for this certificate"
            />
            <Select
              label="Suggested role (optional)"
              value={suggestedRole}
              onChange={(e) => setSuggestedRole(e.target.value)}
              options={[
                { value: "", label: "— none —" },
                ...roles.map((r) => ({ value: r, label: r })),
              ]}
            />
            <div className="col-span-2">
              <Input
                label="Notes"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="ticket reference, context for the approver"
              />
            </div>
          </div>

          <div className="flex items-center justify-between">
            <label className="inline-flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={allowDuplicate}
                onChange={(e) => setAllowDuplicate(e.target.checked)}
              />
              <span className="text-[var(--color-text-muted)]">
                Allow a duplicate of a pending request for the same key
              </span>
            </label>
            <Button onClick={handleImport} disabled={busy || !mount}>
              {busy ? "Importing…" : "Import CSR"}
            </Button>
          </div>
        </div>
      </Card>

      <Card>
        <div className="space-y-3">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <h3 className="text-base font-semibold">Sign requests</h3>
              {pendingCount > 0 && (
                <Badge variant="warning" label={`${pendingCount} pending`} />
              )}
            </div>
            <div className="flex items-center gap-2">
              <Select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                options={[
                  { value: "pending", label: "Pending" },
                  { value: "signed", label: "Signed" },
                  { value: "rejected", label: "Rejected" },
                  { value: "all", label: "All" },
                ]}
              />
              <Button variant="ghost" onClick={() => void loadRequests()} disabled={busy}>
                Refresh
              </Button>
            </div>
          </div>

          {visible.length === 0 ? (
            <EmptyState
              title={
                statusFilter === "pending"
                  ? "Nothing waiting on a decision"
                  : "No requests with that status"
              }
              description="CSRs you import above land here until you approve or reject them."
            />
          ) : (
            <Table
              tableClassName="table-fixed"
              columns={[
                {
                  key: "common_name",
                  header: "Common Name",
                  className: "w-1/4",
                  render: (r) => (
                    <span className="truncate block min-w-0">
                      {r.common_name || "—"}
                    </span>
                  ),
                },
                {
                  key: "key_description",
                  header: "Key",
                  className: "w-28",
                  render: (r) => (
                    <code className="text-xs">{r.key_description || "—"}</code>
                  ),
                },
                {
                  key: "status",
                  header: "Status",
                  className: "w-28",
                  render: (r) => (
                    <Badge
                      variant={SIGN_REQUEST_STATUS_VARIANTS[r.status] || "neutral"}
                      label={r.status}
                    />
                  ),
                },
                {
                  key: "requester",
                  header: "Requester",
                  className: "w-1/5",
                  render: (r) => (
                    <span className="truncate block min-w-0">
                      {r.requester || "—"}
                    </span>
                  ),
                },
                {
                  key: "created_at",
                  header: "Imported",
                  className: "w-40",
                  render: (r) => (
                    <span className="text-xs text-[var(--color-text-muted)]">
                      {unixLabel(r.created_at)}
                    </span>
                  ),
                },
                {
                  key: "actions",
                  header: "",
                  className: "w-40",
                  render: (r) => (
                    <div className="flex gap-2 justify-end">
                      <Button variant="ghost" onClick={() => openReview(r)}>
                        {r.status === "pending" ? "Review" : "Open"}
                      </Button>
                      <Button
                        variant="ghost"
                        onClick={() => setConfirmDelete(r.request_id)}
                      >
                        Delete
                      </Button>
                    </div>
                  ),
                },
              ]}
              data={visible}
              rowKey={(r) => r.request_id}
              onRowClick={(r) => openReview(r)}
            />
          )}
        </div>
      </Card>

      {selected && (
        <Card>
          <div className="space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <h3 className="text-base font-semibold flex items-center gap-2">
                  <span className="truncate">
                    {selected.common_name || "(no common name)"}
                  </span>
                  <Badge
                    variant={SIGN_REQUEST_STATUS_VARIANTS[selected.status] || "neutral"}
                    label={selected.status}
                  />
                </h3>
                <p className="text-xs text-[var(--color-text-muted)] mt-1 font-mono truncate">
                  {selected.request_id}
                </p>
              </div>
              <Button variant="ghost" onClick={() => setSelected(null)}>
                Close
              </Button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
              <Field label="Subject DN" value={selected.subject_dn} mono />
              <Field label="Key" value={selected.key_description} />
              <Field label="Public key SHA-256" value={selected.spki_sha256} mono />
              <Field label="DNS SANs" value={selected.dns_sans.join(", ")} />
              <Field label="IP SANs" value={selected.ip_sans.join(", ")} />
              <Field label="Email SANs" value={(selected.email_sans ?? []).join(", ")} />
              <Field label="Suggested role" value={selected.suggested_role} />
              <Field label="Requester" value={selected.requester} />
              <Field label="Imported by" value={selected.imported_by} />
              <Field label="Imported" value={unixLabel(selected.created_at)} />
              {selected.notes ? (
                <div className="sm:col-span-2 lg:col-span-3">
                  <Field label="Notes" value={selected.notes} />
                </div>
              ) : null}
            </div>

            <div>
              <Button variant="ghost" onClick={() => setShowCsr((v) => !v)}>
                {showCsr ? "Hide CSR" : "Show CSR"}
              </Button>
              {selected.csr ? (
                <Button
                  variant="ghost"
                  onClick={() => copyToClipboard(selected.csr, "CSR")}
                >
                  Copy CSR
                </Button>
              ) : null}
              {showCsr && (
                <pre className="mt-2 bg-[var(--color-bg-elevated)] border border-[var(--color-border)] rounded p-2 text-xs font-mono whitespace-pre-wrap break-all max-h-64 overflow-y-auto">
                  {selected.csr || "(not loaded)"}
                </pre>
              )}
            </div>

            {selected.status === "pending" ? (
              <>
                <div className="border-t border-[var(--color-border)] pt-4 space-y-3">
                  <div className="flex items-center justify-between gap-3">
                    <h4 className="text-sm font-semibold">Decide</h4>
                    <Button
                      variant="ghost"
                      onClick={() => handlePreflight(true)}
                      disabled={busy}
                    >
                      {busy ? "Checking…" : "Check every role"}
                    </Button>
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <Select
                      label="Mode"
                      value={mode}
                      onChange={(e) => setMode(e.target.value)}
                      options={[
                        { value: "role", label: "Sign against a role (policy applies)" },
                        { value: "verbatim", label: "Verbatim — bypass role policy" },
                      ]}
                    />
                    {mode === "role" ? (
                      <Select
                        label="Role"
                        value={role}
                        onChange={(e) => setRole(e.target.value)}
                        options={[
                          { value: "", label: "— pick a role —" },
                          ...roles.map((r) => ({ value: r, label: r })),
                        ]}
                      />
                    ) : (
                      <div className="flex items-end">
                        <p className="text-xs text-[var(--color-warning,#eab308)] pb-2">
                          The subject and SANs are taken from the CSR with no
                          allowed_domains or IP-SAN check.
                        </p>
                      </div>
                    )}
                    {mode === "role" ? (
                      <>
                        <Input
                          label="Common Name override"
                          value={overrideCn}
                          onChange={(e) => setOverrideCn(e.target.value)}
                          placeholder="only for roles with use_csr_common_name = false"
                        />
                        <Input
                          label="SAN override"
                          value={overrideSans}
                          onChange={(e) => setOverrideSans(e.target.value)}
                          placeholder="only for roles with use_csr_sans = false"
                        />
                        <Input
                          label="Pin managed key (optional)"
                          value={keyRef}
                          onChange={(e) => setKeyRef(e.target.value)}
                          placeholder="key-name | uuid — requires role.allow_key_reuse"
                        />
                      </>
                    ) : null}
                    <Input
                      label="TTL (optional)"
                      value={ttl}
                      onChange={(e) => setTtl(e.target.value)}
                      placeholder={mode === "verbatim" ? "720h (30d ceiling)" : "720h"}
                    />
                    <Input
                      label="Issuer override (optional)"
                      value={issuerRef}
                      onChange={(e) => setIssuerRef(e.target.value)}
                      placeholder="default | uuid"
                    />
                  </div>

                  <div className="flex flex-wrap gap-2">
                    <Button
                      variant="ghost"
                      onClick={() => handlePreflight(false)}
                      disabled={busy}
                    >
                      Dry run these settings
                    </Button>
                    <Button onClick={handleApprove} disabled={busy}>
                      {busy ? "Signing…" : "Approve & sign"}
                    </Button>
                  </div>
                </div>

                {verdicts && verdicts.length > 0 && (
                  <div className="space-y-2">
                    <h4 className="text-sm font-semibold">Dry run</h4>
                    <p className="text-xs text-[var(--color-text-muted)]">
                      Nothing has been issued. Each row is what that mode
                      would produce, checked against the same policy the
                      signing call applies.
                    </p>
                    <Table
                      columns={[
                        {
                          key: "target",
                          header: "Mode / role",
                          render: (v) => (
                            <span className="truncate block min-w-0">
                              {v.mode === "verbatim" ? "verbatim" : v.role || "(role)"}
                            </span>
                          ),
                        },
                        {
                          key: "allowed",
                          header: "Verdict",
                          render: (v) => (
                            <Badge
                              variant={v.allowed ? "success" : "error"}
                              label={v.allowed ? "would sign" : "refused"}
                            />
                          ),
                        },
                        {
                          key: "common_name",
                          header: "Effective CN",
                          render: (v) => (
                            <span className="truncate block min-w-0">
                              {v.allowed ? v.common_name || "—" : "—"}
                            </span>
                          ),
                        },
                        {
                          key: "sans",
                          header: "Effective SANs",
                          render: (v) => (
                            <span className="truncate block min-w-0 text-xs">
                              {v.allowed
                                ? [...v.dns_sans, ...v.ip_sans].join(", ") || "—"
                                : "—"}
                            </span>
                          ),
                        },
                        {
                          key: "ttl",
                          header: "TTL",
                          render: (v) => (
                            <span className="text-xs">
                              {v.allowed ? ttlLabel(v.ttl_seconds) : "—"}
                              {v.ttl_clamped ? " (clamped)" : ""}
                            </span>
                          ),
                        },
                        {
                          key: "issuer",
                          header: "Issuer",
                          render: (v) => (
                            <span className="truncate block min-w-0 text-xs">
                              {v.allowed ? v.issuer_name || "—" : "—"}
                            </span>
                          ),
                        },
                        {
                          key: "why",
                          header: "Notes",
                          render: (v) => (
                            <div className="space-y-1 min-w-0">
                              {!v.allowed && (
                                <p className="text-xs text-red-400">{v.reason}</p>
                              )}
                              {v.hints.map((h, i) => (
                                <p
                                  key={`h-${i}`}
                                  className="text-xs text-[var(--color-text-muted)]"
                                >
                                  {h}
                                </p>
                              ))}
                              {v.warnings.map((w, i) => (
                                <p key={`w-${i}`} className="text-xs text-yellow-400">
                                  ⚠ {w}
                                </p>
                              ))}
                            </div>
                          ),
                        },
                        {
                          key: "use",
                          header: "",
                          render: (v) =>
                            v.allowed ? (
                              <Button
                                variant="ghost"
                                onClick={() => {
                                  setMode(v.mode);
                                  setRole(v.role);
                                }}
                              >
                                Use
                              </Button>
                            ) : null,
                        },
                      ]}
                      data={verdicts}
                      rowKey={(v) => `${v.mode}:${v.role}`}
                    />
                  </div>
                )}

                <div className="border-t border-[var(--color-border)] pt-4 space-y-2">
                  <h4 className="text-sm font-semibold">Or refuse it</h4>
                  <p className="text-xs text-[var(--color-text-muted)]">
                    The reason is required and stays on the record — that is
                    what makes a refusal auditable.
                  </p>
                  <div className="flex items-end gap-3">
                    <div className="flex-1 min-w-0">
                      <Input
                        label="Reason"
                        value={rejectReason}
                        onChange={(e) => setRejectReason(e.target.value)}
                        placeholder="e.g. requester unverified, no change ticket"
                      />
                    </div>
                    <Button variant="danger" onClick={handleReject} disabled={busy}>
                      Reject
                    </Button>
                  </div>
                </div>
              </>
            ) : (
              <div className="border-t border-[var(--color-border)] pt-4 space-y-3">
                <h4 className="text-sm font-semibold">Decision</h4>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                  <Field label="Decided" value={unixLabel(selected.decided_at)} />
                  <Field label="Decided by" value={selected.decided_by} />
                  {selected.status === "signed" ? (
                    <>
                      <Field
                        label="Mode"
                        value={
                          selected.sign_mode === "verbatim"
                            ? "verbatim (role policy bypassed)"
                            : `role: ${selected.role}`
                        }
                      />
                      <Field label="Serial" value={selected.serial_number} mono />
                      <Field label="Issuer" value={selected.issuer_id} mono />
                    </>
                  ) : (
                    <div className="sm:col-span-2">
                      <Field label="Reason" value={selected.reject_reason} />
                    </div>
                  )}
                </div>
                {selected.certificate ? (
                  <div>
                    <Button
                      variant="ghost"
                      onClick={() =>
                        copyToClipboard(selected.certificate, "Certificate")
                      }
                    >
                      Copy certificate
                    </Button>
                    <pre className="mt-2 bg-[var(--color-bg-elevated)] border border-[var(--color-border)] rounded p-2 text-xs font-mono whitespace-pre-wrap break-all max-h-64 overflow-y-auto">
                      {selected.certificate}
                    </pre>
                  </div>
                ) : null}
                {approval && approval.warnings.length > 0 && (
                  <div className="space-y-1">
                    {approval.warnings.map((w, i) => (
                      <p key={i} className="text-xs text-yellow-400">
                        ⚠ {w}
                      </p>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </Card>
      )}

      <ConfirmModal
        open={!!confirmDelete}
        onClose={() => setConfirmDelete(null)}
        onConfirm={() => {
          if (confirmDelete) void handleDelete(confirmDelete);
        }}
        title="Delete sign request"
        message="The record and its decision are removed. A signed certificate is not revoked by this — revoke it from the Certificates tab if that is what you want."
        confirmLabel="Delete"
        variant="danger"
        loading={busy}
      />
    </div>
  );
}

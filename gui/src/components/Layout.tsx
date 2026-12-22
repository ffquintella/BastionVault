import { useEffect, useState, type ReactNode } from "react";
import { Link, useLocation, useNavigate } from "react-router";
import { useVaultStore } from "../stores/vaultStore";
import { useAuthStore } from "../stores/authStore";
import { useNamespaceStore } from "../stores/namespaceStore";
import { StatusBadge } from "./StatusBadge";
import { BackupModal } from "./BackupModal";
import { NamespaceSwitcher } from "./NamespaceSwitcher";
import { NamespaceGuardBanner } from "./NamespaceGuardBanner";
import { TitleBar } from "./TitleBar";
import { AboutModal } from "./AboutModal";
import * as api from "../lib/api";
import { PluginMenuSlot } from "./PluginMenuSlot";
import { usePluginSurfacesStore } from "../stores/pluginSurfacesStore";
import { NotificationBell } from "./NotificationBell";
import { useNotificationsStore } from "../stores/notificationsStore";
import { listen } from "@tauri-apps/api/event";
import { useToast } from "./ui/Toast";
import { SUPER_ADMIN, isAdminUser, modulePolicies } from "../lib/access";
import { revalidateConnectAccess } from "../lib/connectValidation";
import {
  WEB_SESSION_OUTCOME_EVENT,
  describeWebSessionOutcome,
  parseWebSessionOutcome,
} from "../lib/webSessionOutcome";

// localStorage key for the persisted expanded/collapsed state of the
// Admin section in the sidebar. Default (no key set) is expanded so
// new sessions see admin links immediately.
const ADMIN_OPEN_KEY = "bv.nav.adminOpen";

type NavItem = {
  path: string;
  label: string;
  /**
   * Policy names that grant access to this item. If unset (or empty)
   * the item is visible to every authenticated user. The token's
   * effective policy list is intersected with this set; a single
   * match is enough.
   */
  requires?: string[];
  /**
   * Logical mount-type that must be present on the vault for this
   * item to make sense. If set and no enabled mount has this
   * `logical_type`, the link is hidden. Use this for engine-driven
   * features (PKI, files, KV) so operators who haven't enabled the
   * corresponding mount don't see broken menu items.
   */
  requiresMountType?: string;
  /**
   * Show the item whenever `requiresMountType` is satisfied by a mount the
   * server listed for this token, even when none of `requires` matches.
   * `sys/internal/ui/mounts` only lists a mount the token's ACL reaches, so
   * for engines whose mount is invisible without a rule of its own (PKI) it
   * is a better signal than a policy *name*: an operator-authored policy
   * such as `esi-pki-issue` grants the paths without carrying a name in
   * `requires`. Not applied to the permissive fallback used when the mount
   * list could not be read, so a failed lookup never widens the nav.
   */
  visibleWhenMountVisible?: boolean;
  /**
   * Hide this item unless the active namespace is root (the empty
   * string). Use for features whose backend is global / not
   * namespace-aware and whose admin paths are registered as root
   * paths — FerroGate is the canonical case. Attempting to reach
   * them from a child namespace attaches that namespace header to a
   * root-path request, which the server rejects ("cannot access root
   * path…"), so surfacing the link there is misleading.
   */
  rootOnly?: boolean;
  /**
   * Hide this item from sessions holding the `root` policy. For features
   * that act *as* the signed-in user and which the vault refuses to run
   * from a root token (AI-assistant pairing).
   */
  hideForRoot?: boolean;
  /**
   * The inverse: show this item only inside a child namespace. For
   * per-namespace config whose root-namespace editor lives in Settings
   * (root-only), so each namespace still has a way to reach its own.
   */
  nsOnly?: boolean;
};

// `SUPER_ADMIN` and the admin-policy set now live in `lib/access` so the
// sidebar and the dashboard share one definition of "who is an admin".

// Workspace items — visible to every authenticated user, subject to
// `requires` and `requiresMountType` per item. PKI lives here (not
// under Admin) because regular users with `pki-user` need to issue
// certificates; gating is by policy, not by membership in the admin
// group.
const userNav: NavItem[] = [
  { path: "/dashboard", label: "Dashboard" },
  { path: "/resources", label: "Resources", requiresMountType: "resource" },
  { path: "/secrets", label: "Secrets", requiresMountType: "kv-v2" },
  { path: "/files", label: "Files", requiresMountType: "files" },
  { path: "/sharing", label: "Sharing" },
  // T614: third-party grants live in the root namespace's third-party/ mount.
  { path: "/third-party-shares", label: "External shares", rootOnly: true, requiresMountType: "third-party" },
  {
    path: "/pki",
    label: "PKI",
    requires: [...SUPER_ADMIN, "pki-admin", "pki-user", ...modulePolicies("pki")],
    requiresMountType: "pki",
    visibleWhenMountVisible: true,
  },
  // SSH engine. Same gating shape as PKI: hidden when no `ssh/` mount
  // exists or when the token has no SSH-relevant policy.
  {
    path: "/ssh",
    label: "SSH",
    requires: [...SUPER_ADMIN, ...modulePolicies("ssh")],
    requiresMountType: "ssh",
  },
  // TOTP engine. Gated by the dedicated `totp-admin` / `totp-user`
  // baseline policies (registered server-side in `policy_store.rs`)
  // plus the conventional admin escalation paths. Same mount-type
  // gate as PKI / SSH — the link auto-hides when no `totp/` mount
  // exists, so an operator who hasn't mounted the engine doesn't see
  // a dead-end nav entry.
  {
    path: "/totp",
    label: "TOTP",
    requires: [...SUPER_ADMIN, "totp-admin", "totp-user", ...modulePolicies("totp")],
    requiresMountType: "totp",
  },
  // OpenLDAP / AD password-rotation engine. Same gating shape as
  // TOTP / PKI: hidden when no `openldap/` mount exists or when the
  // token has no LDAP-relevant policy.
  {
    path: "/ldap",
    label: "OpenLDAP / AD",
    requires: [...SUPER_ADMIN, "ldap-admin", "ldap-user", ...modulePolicies("ad")],
    requiresMountType: "openldap",
  },
  // Cert-Lifecycle module (Phases L5–L7). Surface alongside PKI when
  // the operator has mounted the engine. Same policy gate as PKI —
  // the lifecycle module is just a workflow layer over PKI issuance.
  {
    path: "/cert-lifecycle",
    label: "Cert Lifecycle",
    requires: [...SUPER_ADMIN, "pki-admin", "pki-user", ...modulePolicies("pki")],
    requiresMountType: "cert-lifecycle",
    visibleWhenMountVisible: true,
  },
  // AI assistants (MCP) act with the user's own permissions, so any
  // non-root user may pair one. Desktop-hosted: the page itself explains
  // when the in-app server is unavailable.
  { path: "/ai-assistants", label: "AI Assistants", hideForRoot: true },
];

// Admin features. The whole section collapses when none of the items
// pass their per-item visibility check, or when the token carries no
// admin policy at all.
const adminNav: NavItem[] = [
  { path: "/users", label: "Users" },
  { path: "/approle", label: "AppID" },
  { path: "/ferrogate", label: "Machines (FerroGate)", rootOnly: true },
  // T52: the idp engine is root-namespace only and not a default mount, so
  // the link is not mount-gated: the page itself offers to enable it.
  { path: "/identity-provider", label: "Identity Provider", rootOnly: true },
  // T614: like idp, root-only and not mount-gated: the page offers to enable it.
  { path: "/third-party-viewers", label: "Share viewers", rootOnly: true },
  { path: "/mcp-apps", label: "MCP Apps" },
  { path: "/groups", label: "Identity Groups" },
  { path: "/asset-groups", label: "Asset Groups" },
  { path: "/policies", label: "Policies" },
  // T573: read-only report of a user's (and machine's) effective permissions.
  // T591: path-based rules that allow, deny or restrict sharing of the data they match.
  { path: "/sharing-rules", label: "Sharing rules" },
  { path: "/permission-validator", label: "Permission Validator" },
  { path: "/namespaces", label: "Namespaces" },
  { path: "/mounts", label: "Mounts" },
  // T62: lease paths are deployment-wide; the page sends them root-scoped.
  { path: "/leases", label: "Leases" },
  { path: "/hsm", label: "HSM / Seal", requires: [...SUPER_ADMIN] },
  { path: "/audit", label: "Audit" },
  { path: "/recordings", label: "Recordings" },
  { path: "/rustion-sessions", label: "Live Sessions" },
  { path: "/plugins", label: "Plugins" },
  { path: "/notifications", label: "Notifications" },
  { path: "/exchange", label: "Import / Export" },
  // Settings is entirely global / server-level config (FIDO2, SSO,
  // password policy, resource types, Rustion bastions + master cert,
  // seal/unseal). None of it is namespace-aware, and the Rustion /
  // cloud-storage panels call root-registered routes that reject a
  // child-namespace header ("Router mount not found" 404 storm). Same
  // rationale as FerroGate — hide the link outside the root namespace.
  { path: "/settings", label: "Settings", rootOnly: true },
  // A child namespace's own `resources/config/types` (Settings → Resources
  // edits the root's). Until a namespace saves one it inherits the root's.
  { path: "/resource-types", label: "Resource Types", nsOnly: true },
];

// Match a NavItem's `requiresMountType` against the live mount table.
// Treat the kv family as interchangeable (kv ↔ kv-v2) so an operator
// running KV-v1 still sees the Secrets link.
function mountTypeMatches(required: string, available: Set<string>): boolean {
  if (available.has(required)) return true;
  if (required === "kv-v2" && available.has("kv")) return true;
  if (required === "kv" && available.has("kv-v2")) return true;
  return false;
}

interface LayoutProps {
  children: ReactNode;
}

export function Layout({ children }: LayoutProps) {
  const location = useLocation();
  const navigate = useNavigate();
  const status = useVaultStore((s) => s.status);
  const mode = useVaultStore((s) => s.mode);
  const remoteProfile = useVaultStore((s) => s.remoteProfile);
  const selectedNode = useVaultStore((s) => s.selectedNode);
  const policies = useAuthStore((s) => s.policies);
  // Login name of the signed-in operator; labels the profile link in the
  // footer. Empty until `loadEntity` resolves (or for tokens with no alias),
  // in which case the link falls back to a generic label.
  const principal = useAuthStore((s) => s.principal);
  const isAuthenticated = useAuthStore((s) => s.isAuthenticated);
  const clearAuth = useAuthStore((s) => s.clearAuth);
  const clearSessions = useAuthStore((s) => s.clearSessions);
  const reset = useVaultStore((s) => s.reset);
  const resetNamespaces = useNamespaceStore((s) => s.reset);
  const isAdmin = isAdminUser(policies);
  const policySet = new Set(policies);
  // Active namespace ("" = root). Drives the `rootOnly` nav gate below.
  const activeNamespace = useNamespaceStore((s) => s.active);

  // Plugin Extensibility v1: pull the active-surface bundle once
  // per authenticated session so plugin-contributed menus appear
  // alongside the static nav. Failures are non-fatal — if the
  // server has nothing to serve (no plugins, no surface support),
  // the store stays empty and the sidebar slots render nothing.
  const refreshPluginSurfaces = usePluginSurfacesStore((s) => s.refresh);
  const startWatchPluginSurfaces = usePluginSurfacesStore((s) => s.startWatch);
  const stopWatchPluginSurfaces = usePluginSurfacesStore((s) => s.stopWatch);
  const clearPluginSurfaces = usePluginSurfacesStore((s) => s.clear);
  useEffect(() => {
    stopWatchPluginSurfaces();
    if (!isAuthenticated) {
      clearPluginSurfaces();
      return;
    }
    void refreshPluginSurfaces().then(() => {
      // Phase 5: kick off the long-poll watcher so a server-side
      // activate / delete propagates without a manual reload. The
      // watcher is idempotent — repeated `startWatch` calls (e.g.
      // a re-render) do not stack loops.
      startWatchPluginSurfaces();
    });
  }, [
    isAuthenticated,
    refreshPluginSurfaces,
    startWatchPluginSurfaces,
    stopWatchPluginSurfaces,
    clearPluginSurfaces,
    activeNamespace,
  ]);

  // Plugin App Extensions v2 (Phase 2): the Tauri backend pushes the
  // union of every app module's dynamic menus on `plugin-menus-updated`
  // (after init, a menu click, a tick, or teardown). Mirror it into the
  // store so `PluginMenuSlot` renders dynamic menus alongside static
  // ones. Mount-once with the standard promise-unlisten cleanup.
  const setDynamicMenus = usePluginSurfacesStore((s) => s.setDynamicMenus);
  useEffect(() => {
    let cancelled = false;
    const unlisten = listen<api.DynamicMenu[]>("plugin-menus-updated", (ev) => {
      if (cancelled) return;
      setDynamicMenus(ev.payload ?? []);
    });
    return () => {
      cancelled = true;
      void unlisten.then((u) => u());
    };
  }, [setDynamicMenus]);

  // Phase 5: surface a non-modal toast whenever the watcher picks up
  // a new plugin-surface version. The store flips `lastUpdate` to
  // `null` after we read it, so the toast fires once per change.
  const lastUpdate = usePluginSurfacesStore((s) => s.lastUpdate);
  const clearLastUpdate = usePluginSurfacesStore((s) => s.clearLastUpdate);
  const { toast } = useToast();
  useEffect(() => {
    if (!lastUpdate || lastUpdate.length === 0) return;
    const summary = lastUpdate
      .map(({ plugin, version }) => `${plugin} → ${version}`)
      .join(", ");
    toast(
      "info",
      `Plugin surface updated: ${summary}. Open a new page to see changes.`,
    );
    clearLastUpdate();
  }, [lastUpdate, clearLastUpdate, toast]);

  // Notifications: clear the store on sign-out (stops the poll loop).
  const clearNotifications = useNotificationsStore((s) => s.clear);
  useEffect(() => {
    if (!isAuthenticated) clearNotifications();
  }, [isAuthenticated, clearNotifications]);

  // Notifications: plugin app modules can push a `notification-received`
  // nudge (refresh the badge) or `notification-center-open` (focus the
  // bell dropdown). The bell itself owns the poll loop + first load.
  const refreshUnread = useNotificationsStore((s) => s.refreshUnread);
  const setCenterOpen = useNotificationsStore((s) => s.setCenterOpen);
  useEffect(() => {
    let cancelled = false;
    const unlistenRecv = listen("notification-received", () => {
      if (!cancelled) void refreshUnread();
    });
    const unlistenOpen = listen("notification-center-open", () => {
      if (!cancelled) setCenterOpen(true);
    });
    return () => {
      cancelled = true;
      void unlistenRecv.then((u) => u());
      void unlistenOpen.then((u) => u());
    };
  }, [refreshUnread, setCenterOpen]);

  // Web Application Connect: the host reports how a form session's sign-in
  // ended (it shows in the session window's title too).
  useEffect(() => {
    let cancelled = false;
    const unlisten = listen(WEB_SESSION_OUTCOME_EVENT, (e) => {
      if (cancelled) return;
      const outcome = parseWebSessionOutcome(e.payload);
      if (!outcome) return;
      const { type, message } = describeWebSessionOutcome(outcome);
      toast(type, message);
    });
    return () => {
      cancelled = true;
      void unlisten.then((u) => u());
    };
  }, [toast]);

  // Notifications: toast once when a newly-arrived notification is seen
  // by the poll loop (the store flips `lastArrival` back to null).
  const lastArrival = useNotificationsStore((s) => s.lastArrival);
  const clearLastArrival = useNotificationsStore((s) => s.clearLastArrival);
  useEffect(() => {
    if (!lastArrival) return;
    toast("info", lastArrival.title);
    clearLastArrival();
  }, [lastArrival, clearLastArrival, toast]);

  // Load the live mount-type set so per-item `requiresMountType`
  // gates work. We only ever need the set of types, not the full
  // mount records, so collapse to a Set on receive.
  const [mountTypes, setMountTypes] = useState<Set<string>>(new Set());
  // True only when `mountTypes` came from the server's ACL-filtered list,
  // not from the permissive fallback below.
  const [mountsFromServer, setMountsFromServer] = useState(false);
  useEffect(() => {
    if (!isAuthenticated) {
      setMountTypes(new Set());
      setMountsFromServer(false);
      return;
    }
    let cancelled = false;
    api
      .listMounts()
      .then((mounts) => {
        if (cancelled) return;
        setMountTypes(new Set(mounts.map((m) => m.mount_type)));
        setMountsFromServer(true);
      })
      .catch(() => {
        // Non-fatal: a token without `sys/mounts` read access falls
        // back to "show everything that doesn't require a mount."
        // The route itself will still 403 if the user truly cannot
        // use it. Clearing the set means *only* mount-gated items
        // hide; items without a mount requirement remain visible.
        if (cancelled) return;
        // Permissive fallback: pretend all known engine types are
        // enabled so the user sees the links and gets a meaningful
        // error from the route handler instead of a silent hide.
        setMountsFromServer(false);
        setMountTypes(
          new Set(["kv-v2", "kv", "resource", "files", "pki"]),
        );
      });
    return () => {
      cancelled = true;
    };
  }, [isAuthenticated]);

  // Per-item visibility filter: passes both the policy gate and the
  // mount-type gate. An item with no `requires` is visible to all
  // authenticated users; an item with no `requiresMountType` is
  // unaffected by the mount table.
  function itemVisible(item: NavItem): boolean {
    const mountListedByServer =
      !!item.visibleWhenMountVisible &&
      mountsFromServer &&
      !!item.requiresMountType &&
      mountTypeMatches(item.requiresMountType, mountTypes);
    if (item.requires && item.requires.length > 0 && !mountListedByServer) {
      const ok = item.requires.some((p) => policySet.has(p));
      if (!ok) return false;
    }
    if (item.requiresMountType) {
      if (!mountTypeMatches(item.requiresMountType, mountTypes)) return false;
    }
    // Root-only items (global, non-namespace-aware backends) hide in any
    // child namespace — their root paths can't be reached with a
    // child-namespace header attached.
    if (item.rootOnly && activeNamespace !== "") return false;
    if (item.nsOnly && activeNamespace === "") return false;
    if (item.hideForRoot && policySet.has("root")) return false;
    return true;
  }

  const visibleUserNav = userNav.filter(itemVisible);
  const visibleAdminNav = adminNav.filter(itemVisible);

  // Persist admin section open/closed across reloads. Auto-expand when
  // the active route is under the admin section so navigating directly
  // to an admin URL doesn't leave the user looking at a collapsed menu
  // that hides the selected item.
  const [adminOpen, setAdminOpen] = useState<boolean>(() => {
    try {
      const stored = localStorage.getItem(ADMIN_OPEN_KEY);
      if (stored === "0") return false;
      return true;
    } catch {
      return true;
    }
  });
  useEffect(() => {
    try {
      localStorage.setItem(ADMIN_OPEN_KEY, adminOpen ? "1" : "0");
    } catch {
      /* storage unavailable — fall back to in-memory state */
    }
  }, [adminOpen]);
  const activeInAdmin = adminNav.some((item) =>
    location.pathname.startsWith(item.path),
  );
  const effectiveAdminOpen = adminOpen || activeInAdmin;

  async function handleSignOut() {
    // Revoke the token server-side and clear it from the Rust AppState
    // BEFORE dropping local state. Best-effort: a failed revoke (token
    // already gone, backend briefly unreachable) must never trap the
    // user in a logged-in UI. Without this the old token lingers in the
    // backend and `restoreSession`/`SessionMonitor` resurrect or trip
    // over the dead session on the next login.
    try {
      await api.logout();
    } catch {
      /* best-effort: clear local state regardless */
    }
    clearAuth();
    // Forget cached per-vault sessions so re-opening this vault can't
    // silently log back in as the user who just signed out.
    clearSessions();
    reset();
    // Drop the active-namespace context so the next login starts at root
    // instead of inheriting the namespace this session was signed out from.
    resetNamespaces();
    navigate("/connect");
  }

  // Backup modal mode + About modal flag are owned by Layout so the
  // hamburger menu (top-left of the sidebar) and any other future
  // trigger can drive them through the same state.
  const [backupMode, setBackupMode] = useState<"export" | "restore" | null>(
    null,
  );
  const [aboutOpen, setAboutOpen] = useState(false);

  // Full-vault backup/restore is root-only: the Tauri commands run a
  // `lookup-self` and refuse any token without the literal `root`
  // policy (`commands/backup.rs::require_root`). Auth backends can
  // never mint a root token ("auth methods cannot create root tokens"),
  // so for every userpass/AppRole/FIDO2 session the menu items are
  // dead ends that only fail after the operator has typed a 16-char
  // password twice. Omit the handlers so AppMenu hides the whole
  // Backup submenu instead. The command-side check stays as the
  // authority — this is UX, not the security boundary.
  const canBackup = policySet.has("root");

  /**
   * Jump to the vault chooser on the Connect page.
   *
   * Does NOT clear the auth store or the vault-mode store — those
   * are the "remembered session" for the current vault. The
   * ConnectPage chooser's `openProfile` path detects whether the
   * target equals the currently-open vault (no-op round-trip) or
   * a different one (disconnect → open → try `restoreSession` → skip
   * to /dashboard if the cached token is still valid).
   *
   * Earlier revisions cleared state here and then `navigate("/connect")`
   * — but the eager-clear triggered a route-guard redirect to
   * /login against the old URL before the navigate landed, so the
   * user ended up at the login screen for the same vault. Leaving
   * the state intact and letting ConnectPage + openProfile handle
   * the transition is both the correct UX and race-free.
   */
  /**
   * Drop every cached connect-access verdict and re-probe whatever is on
   * screen. The verdicts behind the resource cards' Connect buttons are held
   * for 10 minutes (`lib/connectValidation.ts`) because their inputs — a
   * share, a Rustion transport tier — change rarely; this is the operator's
   * escape hatch for the moment one of them just changed.
   */
  function handleRevalidateConnectivity() {
    revalidateConnectAccess();
    toast("info", "Re-checking which resources you can connect to…");
  }

  function handleSwitchVault() {
    navigate("/connect?choose=1");
  }

  const subtitle =
    mode === "Remote" && remoteProfile
      ? remoteProfile.name || remoteProfile.address
      : "Desktop";

  return (
    <div className="flex flex-col h-screen">
      {/* Custom title bar (replaces the OS chrome). Hamburger menu
          lives at the far left of it. */}
      <TitleBar
        onSignOut={handleSignOut}
        onBackupExport={canBackup ? () => setBackupMode("export") : undefined}
        onBackupRestore={canBackup ? () => setBackupMode("restore") : undefined}
        onRevalidateConnectivity={handleRevalidateConnectivity}
        onAbout={() => setAboutOpen(true)}
        title={`BastionVault — ${subtitle}`}
      />

      <NamespaceGuardBanner />

      <div className="flex flex-1 min-h-0">
      {/* Sidebar */}
      <aside className="w-56 bg-[var(--color-surface)] border-r border-[var(--color-border)] flex flex-col">
        <div className="p-4 border-b border-[var(--color-border)]">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <h1 className="text-lg font-bold">BastionVault</h1>
              <p className="text-xs text-[var(--color-text-muted)]">{subtitle}</p>
            </div>
            <NotificationBell />
          </div>
          <NamespaceSwitcher />
        </div>

        <nav className="flex-1 p-2 space-y-0.5 overflow-y-auto">
          {visibleUserNav.map((item) => (
            <NavLink
              key={item.path}
              item={item}
              active={location.pathname.startsWith(item.path)}
            />
          ))}

          {/* Plugin Extensibility v1: dynamic menus contributed
              by registered plugins. `secrets` and `sharing` belong
              in the user nav; `admin` slots in below the static
              admin items. `settings` is reserved for the Settings
              sub-nav (Phase 6). */}
          <PluginMenuSlot section="secrets" />
          <PluginMenuSlot section="sharing" />

          {isAdmin && visibleAdminNav.length > 0 && (
            <div className="mt-4 pt-3 border-t border-[var(--color-border)]">
              <button
                type="button"
                onClick={() => setAdminOpen((v) => !v)}
                className="w-full flex items-center justify-between px-2 py-1.5 rounded-md text-[11px] font-semibold uppercase tracking-wider text-[var(--color-text-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-surface-hover)] transition-colors"
                aria-expanded={effectiveAdminOpen}
                aria-controls="nav-admin-section"
              >
                <span className="flex items-center gap-1.5">
                  <svg
                    className="w-3 h-3 shrink-0"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    aria-hidden="true"
                  >
                    <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                    <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                  </svg>
                  Admin
                </span>
                <span
                  className={`transition-transform text-[14px] leading-none ${
                    effectiveAdminOpen ? "rotate-90" : ""
                  }`}
                  aria-hidden="true"
                >
                  ›
                </span>
              </button>
              {effectiveAdminOpen && (
                <div
                  id="nav-admin-section"
                  className="mt-1 ml-2 pl-2 border-l border-[var(--color-border)] space-y-0.5"
                >
                  {/* Plugin-contributed admin entries live next to
                      the static admin links. Filtered by `min_policy`
                      so non-admin users never see them. */}
                  <PluginMenuSlot section="admin" />
                  {visibleAdminNav.map((item) => (
                    <NavLink
                      key={item.path}
                      item={item}
                      active={location.pathname.startsWith(item.path)}
                    />
                  ))}
                </div>
              )}
            </div>
          )}
        </nav>

        <div className="p-3 border-t border-[var(--color-border)] space-y-2">
          {/* Mode indicator + Switch-vault trigger. The mode dot is
              clickable so the operator can jump back to the vault
              chooser without going through Sign Out → re-land-on-
              Connect. Clicking the row reads as "I'm done with this
              vault, show me the others." */}
          <button
            type="button"
            onClick={handleSwitchVault}
            // Tooltip surfaces the discovered node when cluster
            // discovery picked one — operators sanity-check which
            // HA node they landed on without leaving the page.
            title={
              mode === "Remote" && selectedNode
                ? `Switch vault — connected via ${selectedNode.target}:${selectedNode.port} (${selectedNode.state}, ${selectedNode.rtt_ms} ms)`
                : "Switch vault"
            }
            aria-label="Switch vault"
            className="w-full flex items-center justify-between gap-2 rounded-md px-1.5 py-1 text-left hover:bg-[var(--color-surface-hover)] transition-colors group"
          >
            <span className="flex items-center gap-1.5 min-w-0">
              <span
                className={`w-2 h-2 rounded-full shrink-0 ${
                  mode === "Remote" ? "bg-blue-400" : "bg-green-400"
                }`}
              />
              <span className="text-[10px] text-[var(--color-text-muted)] uppercase tracking-wider truncate">
                {mode === "Remote"
                  ? remoteProfile?.name || "Remote"
                  : "Local"}
              </span>
            </span>
            <span
              className="text-[10px] text-[var(--color-text-muted)] opacity-0 group-hover:opacity-100 transition-opacity shrink-0"
              aria-hidden
            >
              switch
            </span>
          </button>

          {status && (
            <StatusBadge
              status={status.sealed ? "error" : "ok"}
              label={status.sealed ? "Sealed" : "Unsealed"}
            />
          )}
          {/* Self-service profile. Lives in the footer next to Sign Out
              rather than in the nav lists: it is about the person, not
              about the vault's contents, and that is where operators look
              for "my account". Visible to every authenticated user — the
              endpoints behind it are caller-scoped, so there is nothing to
              gate on policy. */}
          <Link
            to="/profile"
            title={principal ? `Signed in as ${principal}` : "My profile"}
            className={`w-full flex items-center gap-1.5 rounded-md px-1.5 py-1 text-xs transition-colors min-w-0 ${
              location.pathname.startsWith("/profile")
                ? "bg-[var(--color-primary)] text-white"
                : "text-[var(--color-text-muted)] hover:bg-[var(--color-surface-hover)] hover:text-[var(--color-text)]"
            }`}
          >
            <svg
              className="w-3.5 h-3.5 shrink-0"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" />
              <circle cx="12" cy="7" r="4" />
            </svg>
            <span className="truncate">{principal || "My profile"}</span>
          </Link>
          <button
            onClick={handleSignOut}
            className="w-full text-xs text-[var(--color-text-muted)] hover:text-[var(--color-danger)] transition-colors text-left px-1"
          >
            Sign Out
          </button>
        </div>
      </aside>

      {/* Main content */}
      <main className="flex-1 overflow-auto p-6">{children}</main>
      </div>

      {/* Backup modal — driven by the hamburger menu's Backup items */}
      <BackupModal mode={backupMode} onClose={() => setBackupMode(null)} />

      {/* About modal — driven by the hamburger menu's About entry */}
      <AboutModal open={aboutOpen} onClose={() => setAboutOpen(false)} />
    </div>
  );
}

function NavLink({ item, active }: { item: NavItem; active: boolean }) {
  return (
    <Link
      to={item.path}
      className={`block px-3 py-2 rounded-lg text-sm transition-colors ${
        active
          ? "bg-[var(--color-primary)] text-white"
          : "text-[var(--color-text-muted)] hover:bg-[var(--color-surface-hover)] hover:text-[var(--color-text)]"
      }`}
    >
      {item.label}
    </Link>
  );
}

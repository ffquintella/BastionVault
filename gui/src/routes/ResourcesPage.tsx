import { useState, useEffect, useMemo, useRef, useCallback, type MouseEvent as ReactMouseEvent } from "react";
import { Link } from "react-router";
import { Layout } from "../components/Layout";
import { ObjectSharingCard } from "../components/ObjectSharingCard";
import { SqlProfilesCard } from "../components/SqlProfilesCard";
import { McpAccessSummary, McpAccessToggle } from "../components/McpAccessToggle";
import { withMcpEnabled } from "../lib/mcpAccess";
import { isSqlProfileEntry, sqlOfferedByType } from "../lib/sqlProfile";
import { defaultSqlProfile, launchableSqlProfiles, openSqlBrowser, type SqlLaunchProfile } from "../lib/sqlLaunch";
import {
  Button,
  Card,
  Input,
  MaskedValue,
  Select,
  Textarea,
  Badge,
  Breadcrumb,
  CopyablePath,
  Tabs,
  Table,
  Modal,
  ConfirmModal,
  EmptyState,
  GroupsSection,
  SecretPairsEditor,
  SecretHistoryPanel,
  ResourceHistoryPanel,
  ResourceTypeIcon,
  ContextMenu,
  type ContextMenuItem,
  pairsFromData,
  dataFromPairs,
  type SecretPair,
  type SecretHistoryVersion,
  useToast,
} from "../components/ui";
import { ArrowRightLeft, Copy, Database, ExternalLink, Pencil, Plug, Share2, Trash2 } from "lucide-react";
import type {
  ResourceMetadata,
  ResourceTypeConfig,
  ResourceTypeDef,
  ResourceFieldDef,
  ResourceHistoryEntry,
  FileMeta,
  ConnectionProfile,
  CredentialSource,
  RdpClipboardDirection,
  SessionProtocol,
  RecentSession,
} from "../lib/types";
import {
  DEFAULT_RESOURCE_TYPES,
  connectProtocols,
  mergeTypeConfig,
  getTypeDef,
  inferOsType,
  typeSupportsConnect,
} from "../lib/resourceTypes";
import {
  blankCredentialSource,
  blankProfile,
  blankWebProfile,
  defaultPort,
  detectSecretShape,
  isLaunchableForCaller,
  isLaunchableProfile,
  isSshTransport,
  loginClassGate,
  needsOperatorPrompt,
  SMB_CREDENTIAL_SOURCES,
  pickDefaultProfile,
  profileConnectHints,
  protocolForOsType,
  profilesForWrite,
  readProfiles,
  readUnknownProfiles,
  setWebLoginMode,
  validateProfile,
  validateProfileForLoginClass,
} from "../lib/connectionProfiles";
import {
  resourceLoginClass,
  loginClassChipLabel,
  findStaticSshSecrets,
} from "../lib/sshBroker";
import type { ConnectProtocol, EffectiveLoginClass } from "../lib/types";
import * as api from "../lib/api";
import { connectProfile } from "../lib/connectFlow";
import { parseProviderOption } from "../lib/credentialProviders";
import { WebProfileFields } from "../components/WebProfileFields";
import { useConnectMfa } from "../components/ConnectMfaPrompt";
import { useProviderAccountPicker } from "../components/ProviderAccountPicker";
import {
  ProviderSourceNotice,
  credentialSourceSelectValue,
  providerSourceOptions,
} from "../components/ProviderSourceFields";
import { useCredentialProviders, useProviderAccountsLink } from "../hooks/useCredentialProviders";
import { extractError } from "../lib/error";
import { useNamespaceStore } from "../stores/namespaceStore";
import { useAssetGroupMap } from "../hooks/useAssetGroupMap";
import { useCanWriteResource } from "../hooks/useCanWriteResource";
import { useEffectivePolicy } from "../hooks/useEffectivePolicy";
import { useConnectAccess } from "../hooks/useConnectAccess";
import {
  invalidateConnectAccess,
  staticVerdict,
  type ConnectCandidate,
  type ConnectVerdict,
} from "../lib/connectValidation";
import { brokersThroughBastion, rustionPolicyEffective } from "../lib/rustion";
import { RustionPolicyTierEditor } from "../components/RustionPolicyTierEditor";
import { RustionDispatcherPreview } from "../components/RustionDispatcherPreview";
import { TransferToNamespaceModal } from "../components/TransferToNamespaceModal";

function parseTags(tags: unknown): string[] {
  if (Array.isArray(tags)) return tags.filter(Boolean);
  if (typeof tags === "string" && tags) return tags.split(",").map((t) => t.trim()).filter(Boolean);
  return [];
}

// Persisted MRU list of resource names the operator has opened from
// this page. Capped to RECENT_STORE_CAP; the surface shows the top
// RECENT_DISPLAY_CAP that still exist in the loaded set.
const RECENT_LS_KEY = "bv:resources:recent";
const RECENT_STORE_CAP = 24;
const RECENT_DISPLAY_CAP = 6;
const PAGE_SIZE = 30;

function loadRecent(): string[] {
  try {
    const raw = localStorage.getItem(RECENT_LS_KEY);
    if (!raw) return [];
    const arr = JSON.parse(raw);
    if (!Array.isArray(arr)) return [];
    return arr.filter((x): x is string => typeof x === "string").slice(0, RECENT_STORE_CAP);
  } catch {
    return [];
  }
}

// The filled counterpart of the type icon's tint (`ResourceTypeIcon`), so a
// card's action button matches its icon: Connect is the primary blue of the
// SSH/RDP icon, Open is the Database icon's rose.
const SOLID_BY_TYPE_COLOR: Record<string, string> = {
  info: "bg-[var(--color-primary)]",
  success: "bg-emerald-600",
  warning: "bg-amber-600",
  error: "bg-rose-500",
  neutral: "bg-slate-500",
};

function ResourceCard({
  meta,
  typeConfig,
  assetGroups,
  verdict,
  connecting,
  onSelect,
  onConnect,
  onOpenSql,
  onPickGroup,
  onContextMenu,
}: {
  meta: api.ResourceCardEntry;
  typeConfig: ResourceTypeConfig;
  assetGroups: string[];
  /**
   * Connect-access verdict for this card, or `undefined` while the
   * validation pass is still in flight — see `lib/connectValidation.ts`.
   * Absent and indeterminate verdicts both leave Connect live.
   */
  verdict: ConnectVerdict | undefined;
  /** True while this card's own Connect click is still resolving. */
  connecting: boolean;
  onSelect: (name: string) => void;
  onConnect: (name: string) => void;
  /** Open the SQL browser on a database card (features/sql-browser.md §10). */
  onOpenSql: (name: string) => void;
  onPickGroup: (group: string) => void;
  onContextMenu: (ev: ReactMouseEvent, meta: api.ResourceCardEntry) => void;
}) {
  // The card-shaped projection from the search endpoint omits `os_type`
  // and `connection_profiles`, so the Connect click reads the resource
  // first (`connectResource`) and then dispatches the session itself.
  // Keeps the list payload small without costing the operator a detour
  // through the detail view: the Connection tab is opened only when
  // there is a choice one click cannot make.
  const td = getTypeDef(typeConfig, meta.type);
  // Connect appears when the type offers any Connect protocol
  // (`connect.protocols`, with the per-type toggle folded in) — the same
  // gate as the detail view's Connection tab.
  const canConnect = typeSupportsConnect(td);
  // …and agrees with the Connection tab on whether one click could launch
  // anything. Two sources, in order:
  //
  //  * `staticVerdict` — the part decidable from the card alone (no profiles
  //    at all, Connect disabled for the type). Computed inline so the first
  //    paint is already right instead of flashing an enabled chip.
  //  * the async verdict from the validator, which additionally resolves the
  //    caller's connect-only status and the resource's effective transport
  //    tier — the two inputs the card projection can't carry. A connect-only
  //    caller on a `rustion-required` resource CAN launch profiles that
  //    aren't tagged `kind: "rustion"`, so deciding this off the hints alone
  //    used to refuse exactly the callers brokered transport exists for.
  //
  // Either source may answer "don't know", and both then leave the chip live:
  // `connectResource` re-checks authoritatively on click and never fires a
  // dial the server would refuse.
  const local = staticVerdict({
    name: meta.name,
    type: String(meta.type || ""),
    connectEnabled: canConnect,
    hints: meta.connect_profiles,
    assetGroupIds: assetGroups,
  });
  const effectiveVerdict =
    verdict ?? (local && !local.indeterminate ? local : undefined);
  const blocked = effectiveVerdict?.allowed === false;
  const blockedTitle =
    effectiveVerdict?.reason ??
    "None of this resource's profiles can be launched by this client yet.";
  return (
    <button
      onClick={() => onSelect(meta.name)}
      onContextMenu={(ev) => onContextMenu(ev, meta)}
      className="p-4 bg-[var(--color-surface)] border border-[var(--color-border)] rounded-xl text-left hover:border-[var(--color-primary)] transition-colors"
    >
      <div className="flex items-center gap-2 mb-2">
        <span className="font-medium truncate flex-1 min-w-0">{meta.name}</span>
        {canConnect && (blocked ? (
          // Muted and inert. The click isn't swallowed, so it falls through
          // to the card and opens the resource — where the Connection tab
          // spells out why nothing here is launchable.
          <span
            aria-disabled="true"
            className="px-2 py-0.5 bg-[var(--color-surface-hover)] text-[var(--color-text-muted)] border border-[var(--color-border)] rounded text-xs shrink-0"
            title={blockedTitle}
          >
            Connect
          </span>
        ) : (
          <span
            role="button"
            aria-disabled={connecting ? "true" : undefined}
            tabIndex={connecting ? -1 : 0}
            onClick={(ev) => {
              ev.stopPropagation();
              if (connecting) return;
              onConnect(meta.name);
            }}
            onKeyDown={(ev) => {
              if (connecting) return;
              if (ev.key === "Enter" || ev.key === " ") {
                ev.stopPropagation();
                ev.preventDefault();
                onConnect(meta.name);
              }
            }}
            className={
              "px-2 py-0.5 bg-[var(--color-primary)] text-white rounded text-xs shrink-0 inline-flex items-center gap-1.5" +
              (connecting
                ? " opacity-70 cursor-wait"
                : " cursor-pointer hover:opacity-80")
            }
            title={connecting ? "Connecting…" : "Connect"}
          >
            {connecting && (
              <span className="w-2.5 h-2.5 border-2 border-current border-t-transparent rounded-full animate-spin" />
            )}
            {connecting ? "Connecting…" : "Connect"}
          </span>
        ))}
        {String(meta.type || "") === "database" && (
          // Same shape as Connect, in the type icon's own colour: a database
          // opens in the SQL browser, not through a Connect protocol.
          <span
            role="button"
            aria-disabled={connecting ? "true" : undefined}
            tabIndex={connecting ? -1 : 0}
            onClick={(ev) => {
              ev.stopPropagation();
              if (connecting) return;
              onOpenSql(meta.name);
            }}
            onKeyDown={(ev) => {
              if (connecting) return;
              if (ev.key === "Enter" || ev.key === " ") {
                ev.stopPropagation();
                ev.preventDefault();
                onOpenSql(meta.name);
              }
            }}
            className={
              `px-2 py-0.5 ${SOLID_BY_TYPE_COLOR[td.color ?? "neutral"] ?? SOLID_BY_TYPE_COLOR.neutral} text-white rounded text-xs shrink-0 inline-flex items-center gap-1.5` +
              (connecting ? " opacity-70 cursor-wait" : " cursor-pointer hover:opacity-80")
            }
            title={connecting ? "Opening…" : "Open the SQL browser"}
          >
            {connecting && (
              <span className="w-2.5 h-2.5 border-2 border-current border-t-transparent rounded-full animate-spin" />
            )}
            {connecting ? "Opening…" : "Open"}
          </span>
        )}
        <ResourceTypeIcon typeDef={td} />
      </div>
      {meta.hostname ? (
        <p className="text-xs text-[var(--color-text-muted)] truncate">
          {meta.hostname}
          {meta.ip_address ? ` (${meta.ip_address})` : ""}
        </p>
      ) : null}
      {assetGroups.length > 0 && (
        <div className="flex flex-wrap gap-1 mt-2">
          {assetGroups.map((g) => (
            <span
              key={g}
              onClick={(ev) => {
                ev.stopPropagation();
                onPickGroup(g);
              }}
              className="px-1.5 py-0.5 bg-[var(--color-primary)] text-white rounded text-[10px] cursor-pointer hover:opacity-80"
              title={`Filter by group "${g}"`}
            >
              {g}
            </span>
          ))}
        </div>
      )}
      {parseTags(meta.tags).length > 0 && (
        <div className="flex flex-wrap gap-1 mt-2">
          {parseTags(meta.tags).slice(0, 4).map((t) => (
            <span
              key={t}
              className="px-1.5 py-0.5 bg-[var(--color-bg)] rounded text-[10px] text-[var(--color-text-muted)]"
            >
              {t}
            </span>
          ))}
        </div>
      )}
    </button>
  );
}

function pushRecent(name: string): string[] {
  const next = [name, ...loadRecent().filter((n) => n !== name)].slice(0, RECENT_STORE_CAP);
  try {
    localStorage.setItem(RECENT_LS_KEY, JSON.stringify(next));
  } catch {
    // localStorage may be unavailable (private mode, quota); ignore —
    // the MRU is a nice-to-have, not load-bearing.
  }
  return next;
}

/**
 * Does this profile need an interactive credential typed before the session
 * can open? Async because one case can't be decided from the profile alone:
 * an RDP `default-account` connect logs in as the operator's Windows default
 * account, and the host uses that account's *stored* password when there is
 * one — so it needs a prompt only when there isn't. `needsOperatorPrompt`
 * is pure and has to answer "yes" for the whole combination; this is the
 * server-informed refinement of it.
 *
 * The single source of truth for "would one click be enough?", shared by the
 * resource-card quick-Connect and the Connection-tab launcher — they used to
 * disagree here, and the card sent an already-configured RDP default-account
 * profile to the detail view that the tab would have launched outright.
 *
 * A failed probe answers "prompt": typing a password the host then ignores
 * is recoverable, silently dialling without one is a failed session.
 */
async function operatorPromptRequired(
  profile: ConnectionProfile,
): Promise<boolean> {
  if (
    profile.credential_source.kind === "default-account" &&
    profile.protocol === "rdp"
  ) {
    const self = await api.getDefaultAccountSelf().catch(() => null);
    return !self?.has_windows_password;
  }
  return needsOperatorPrompt(profile);
}

export function ResourcesPage() {
  const { toast } = useToast();
  // Connect-time MFA gate for the card-level quick-Connect.
  const { gateConnect, mfaPrompt } = useConnectMfa(api.fido2SubmitPin);
  // The credential-provider account picker (features/self-accounts.md §6),
  // shown before the MFA gate for a `provider` profile.
  const { pickProviderAccount, providerPicker } = useProviderAccountPicker(useProviderAccountsLink());
  const activeNamespace = useNamespaceStore((s) => s.active);
  // Copy / Move needs another namespace to go to; the list is the session
  // token's operable namespaces, so an empty or single-entry list (older
  // server, single-tenant vault) leaves the action disabled with a reason.
  const namespaceCount = useNamespaceStore((s) => s.namespaces.length);
  const canTransfer = namespaceCount >= 2;
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const [resourceInfo, setResourceInfo] = useState<ResourceMetadata | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [renameTarget, setRenameTarget] = useState<string | null>(null);
  // Resource being copied or moved to another namespace. Held here, not in
  // the Info card, so the result stays visible after a move removes the card.
  const [transferTarget, setTransferTarget] = useState<string | null>(null);
  const transferMoved = useRef(false);
  // Right-click context menu anchor. Null when closed.
  const [cardMenu, setCardMenu] = useState<
    { x: number; y: number; entry: api.ResourceCardEntry } | null
  >(null);
  // Name of the resource currently being cloned (drives a toast + guards
  // against a double-fire while the read/write round-trip is in flight).
  const [cloning, setCloning] = useState<string | null>(null);
  // Names of resources whose card-level Connect is currently resolving
  // (capability checks, profile pick, session open). Drives the chip's
  // spinner so a multi-second dial doesn't look unresponsive or
  // double-clickable. A set, not a single name, so connecting to one
  // card doesn't clear the spinner on another already in flight.
  const [connectingCards, setConnectingCards] = useState<ReadonlySet<string>>(
    () => new Set(),
  );
  // Credential prompt for a card-level Connect whose profile needs one
  // typed (LDAP operator bind, RDP default account without a stored
  // password). Set instead of opening the detail view, so the shortcut
  // stays one modal deep.
  const [cardPrompt, setCardPrompt] = useState<
    { resource: string; profile: ConnectionProfile } | null
  >(null);
  const [detailTab, setDetailTab] = useState<
    "info" | "secrets" | "files" | "connection" | "sharing" | "history"
  >("info");
  // Set by the detail header's Share button; the Sharing card consumes
  // it once (and owns the permission check) then clears the request, so
  // tabbing back into Sharing later doesn't re-open the Grant modal.
  const [shareRequested, setShareRequested] = useState(false);
  const [filterType, setFilterType] = useState("");
  const [filterGroup, setFilterGroup] = useState("");
  const [search, setSearch] = useState("");
  // Debounced echo of `search` so we only fire a server query when the
  // operator pauses typing — typing fast through "production" would
  // otherwise burn ~10 round trips.
  const [searchDebounced, setSearchDebounced] = useState("");
  const [cards, setCards] = useState<api.ResourceCardEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const [typeConfig, setTypeConfig] = useState<ResourceTypeConfig>(DEFAULT_RESOURCE_TYPES);
  const [recent, setRecent] = useState<string[]>(() => loadRecent());
  const [recentCards, setRecentCards] = useState<api.ResourceCardEntry[]>([]);
  const assetGroups = useAssetGroupMap();

  // Connect-access validation for every card on screen: one batched
  // capabilities call plus a parallel transport resolution per connect-only
  // resource, cached for 10 minutes and force-refreshable from the app menu.
  // Feeds the card-level Connect gate so the list agrees with what the
  // Connection tab will actually let the caller launch, before the click.
  const connectCandidates = useMemo<ConnectCandidate[]>(() => {
    const seen = new Set<string>();
    const out: ConnectCandidate[] = [];
    for (const c of [...cards, ...recentCards]) {
      if (seen.has(c.name)) continue;
      seen.add(c.name);
      const td = getTypeDef(typeConfig, c.type);
      out.push({
        name: c.name,
        type: String(c.type || ""),
        connectEnabled: typeSupportsConnect(td),
        hints: c.connect_profiles,
        assetGroupIds: assetGroups.map.byResource[c.name] || [],
      });
    }
    out.sort((a, b) => a.name.localeCompare(b.name));
    return out;
  }, [cards, recentCards, typeConfig, assetGroups.map.byResource]);

  const showRecent = recentCards.length >= 2 && !search && !filterType && !filterGroup;
  const connectAccess = useConnectAccess(connectCandidates);

  // Each fetch run is tagged with a token. When the user changes a
  // filter while a fetch is in flight, we bump the token; the stale
  // response is then dropped on arrival instead of clobbering the
  // newer fetch's results.
  const fetchTokenRef = useRef(0);

  // Non-admin fallback: when `resources/search` is denied (403) the
  // caller has no blanket search capability but may still have access
  // to a handful of resources via shares. We cache the share-pointer
  // resource list per session and page over it client-side.
  const sharedResourcesRef = useRef<string[] | null>(null);
  const [sharedFallback, setSharedFallback] = useState(false);
  // True when the resource engine isn't mounted in the active namespace
  // (child namespaces start empty). Not an error — render a "not enabled
  // here" empty state instead of a scary toast.
  const [engineMissing, setEngineMissing] = useState(false);

  useEffect(() => {
    loadTypeConfig();
  }, []);

  useEffect(() => {
    const t = setTimeout(() => setSearchDebounced(search), 250);
    return () => clearTimeout(t);
  }, [search]);

  async function loadTypeConfig() {
    try {
      // Effective: a namespace that saved none inherits the root's types.
      const { types: saved } = await api.resourceTypesReadEffective();
      setTypeConfig(mergeTypeConfig(saved as ResourceTypeConfig | null));
    } catch {
      setTypeConfig(DEFAULT_RESOURCE_TYPES);
    }
  }

  // Inverse asset-group lookup: group name -> list of member names.
  // Built from the byResource map (which is fetched once independently
  // of the resources page). Used both for the group-filter chip count
  // and as the source of truth when the operator picks a group filter
  // (we paginate over its members directly, since the server-side
  // search endpoint doesn't know about resource-groups).
  const groupMembers = useMemo(() => {
    const out: Record<string, string[]> = {};
    for (const [name, gs] of Object.entries(assetGroups.map.byResource)) {
      for (const g of gs) {
        (out[g] ||= []).push(name);
      }
    }
    for (const g of Object.keys(out)) out[g].sort();
    return out;
  }, [assetGroups.map.byResource]);

  // Share-fallback paging: client-side filter + slice over the cached
  // share-pointer list. Used when the server-side search endpoint is
  // denied (non-admin caller without `resources/search`).
  async function runSharedFallback(
    reset: boolean,
    offset: number,
    token: number,
  ) {
    if (sharedResourcesRef.current === null) {
      const me = await api.listSharesForMe();
      const names = Array.from(
        new Set(
          me.entries
            .filter((p) => p.target_kind === "resource")
            .map((p) => p.target_path),
        ),
      ).sort();
      sharedResourcesRef.current = names;
    }
    const all = sharedResourcesRef.current;
    const q = searchDebounced.trim().toLowerCase();

    // Read metadata for the slice we're about to render. We over-read
    // a bit when filters are active so the page still fills; a more
    // principled fix would build a cached card-index, but the share
    // set is bounded and this keeps the code linear.
    const scanLimit = q || filterType ? all.length : offset + PAGE_SIZE;
    const slice = all.slice(0, scanLimit);
    const metas = await Promise.all(
      slice.map((n) => api.readResource(n).catch(() => null)),
    );
    if (fetchTokenRef.current !== token) return;

    const filtered: api.ResourceCardEntry[] = [];
    slice.forEach((name, i) => {
      const m = metas[i];
      if (!m) return;
      const type = String(m.type || "");
      if (filterType && type !== filterType) return;
      const hostname = m.hostname ? String(m.hostname) : undefined;
      const ip_address = m.ip_address ? String(m.ip_address) : undefined;
      const tags = m.tags ? String(m.tags) : undefined;
      if (q) {
        const hay = [name, type, hostname, ip_address, tags]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return;
      }
      filtered.push({
        name,
        type,
        hostname,
        ip_address,
        tags,
        connect_profiles: profileConnectHints(
          readProfiles(m as Record<string, unknown>),
        ),
      });
    });

    const page = filtered.slice(offset, offset + PAGE_SIZE);
    setCards(reset ? page : (prev) => [...prev, ...page]);
    setTotal(filtered.length);
    setHasMore(offset + PAGE_SIZE < filtered.length);
  }

  // Fetch one page. `reset` true means "filter changed — replace the
  // list"; false means "scrolled to bottom — append".
  const fetchPage = useCallback(
    async (reset: boolean) => {
      const token = ++fetchTokenRef.current;
      if (reset) {
        setLoading(true);
        setEngineMissing(false);
      } else {
        setLoadingMore(true);
      }
      try {
        const offset = reset ? 0 : cards.length;
        if (filterGroup) {
          // Group-filter path: server-side search doesn't model groups,
          // so we enumerate the group's members (small set, usually
          // dozens) and batch-read their metadata for just the visible
          // window.
          const members = groupMembers[filterGroup] ?? [];
          const window = members.slice(offset, offset + PAGE_SIZE);
          const metas = await Promise.all(
            window.map((n) =>
              api.readResource(n).catch(() => null),
            ),
          );
          if (fetchTokenRef.current !== token) return;
          const items: api.ResourceCardEntry[] = [];
          window.forEach((name, i) => {
            const m = metas[i];
            if (!m) return;
            items.push({
              name,
              type: String(m.type || ""),
              hostname: m.hostname ? String(m.hostname) : undefined,
              ip_address: m.ip_address ? String(m.ip_address) : undefined,
              tags: m.tags ? String(m.tags) : undefined,
              connect_profiles: profileConnectHints(
                readProfiles(m as Record<string, unknown>),
              ),
            });
          });
          setCards(reset ? items : (prev) => [...prev, ...items]);
          setTotal(members.length);
          setHasMore(offset + PAGE_SIZE < members.length);
        } else if (sharedFallback) {
          // Already in fallback mode: page over the cached share list.
          await runSharedFallback(reset, offset, token);
        } else {
          try {
            const res = await api.searchResources({
              q: searchDebounced || undefined,
              type: filterType || undefined,
              offset,
              limit: PAGE_SIZE,
            });
            if (fetchTokenRef.current !== token) return;
            setCards(reset ? res.items : (prev) => [...prev, ...res.items]);
            setTotal(res.total);
            setHasMore(res.has_more);
          } catch (e: unknown) {
            // Non-admin users without the `resources/search` capability
            // hit 403 here. Fall back to the share-pointer list so the
            // page still shows what they actually have access to.
            if (fetchTokenRef.current !== token) return;
            if (extractError(e).includes("403")) {
              setSharedFallback(true);
              await runSharedFallback(reset, offset, token);
            } else {
              throw e;
            }
          }
        }
      } catch (e: unknown) {
        if (fetchTokenRef.current !== token) return;
        if (reset) {
          setCards([]);
          setTotal(0);
          setHasMore(false);
        }
        // The resource engine isn't mounted in the active namespace (child
        // namespaces start empty). That's an expected state, not a failure —
        // show a "not enabled here" empty state instead of an error toast.
        if (extractError(e).includes("Router mount not found")) {
          setEngineMissing(true);
        } else {
          toast("error", `Resource search failed: ${extractError(e)}`);
        }
      } finally {
        if (fetchTokenRef.current === token) {
          setLoading(false);
          setLoadingMore(false);
        }
      }
    },
    [cards.length, filterGroup, filterType, groupMembers, searchDebounced, sharedFallback],
  );

  // Refetch (reset) whenever any filter changes. Note: this depends on
  // `groupMembers` only when `filterGroup` is set, but listing it in
  // the deps is fine — `groupMembers` is memoized and stable when the
  // group map doesn't change.
  useEffect(() => {
    void fetchPage(true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchDebounced, filterType, filterGroup, groupMembers]);

  // Recently accessed: fetch metadata for the top-N names in the MRU
  // list directly (cheap — bounded to 6 reads). Refreshes when the
  // operator opens a new resource (the recent[] state changes).
  useEffect(() => {
    let cancelled = false;
    const wanted = recent.slice(0, RECENT_DISPLAY_CAP);
    if (wanted.length === 0) {
      setRecentCards([]);
      return;
    }
    (async () => {
      const metas = await Promise.all(
        wanted.map((n) => api.readResource(n).catch(() => null)),
      );
      if (cancelled) return;
      const items: api.ResourceCardEntry[] = [];
      wanted.forEach((name, i) => {
        const m = metas[i];
        if (!m) return;
        items.push({
          name,
          type: String(m.type || ""),
          hostname: m.hostname ? String(m.hostname) : undefined,
          ip_address: m.ip_address ? String(m.ip_address) : undefined,
          tags: m.tags ? String(m.tags) : undefined,
          connect_profiles: profileConnectHints(
            readProfiles(m as Record<string, unknown>),
          ),
        });
      });
      setRecentCards(items);
    })();
    return () => {
      cancelled = true;
    };
  }, [recent]);

  async function selectResource(name: string, tab: typeof detailTab = "info") {
    try {
      const info = await api.readResource(name);
      setSelected(name);
      setResourceInfo(info);
      setDetailTab(tab);
      setRecent(pushRecent(name));
    } catch (e: unknown) {
      toast("error", extractError(e));
    }
  }

  // Card-level Connect: read the resource, pick its default profile, and
  // launch it — a shortcut past the detail view, not a link to it. A
  // profile that needs a credential typed prompts here (see `cardPrompt`);
  // the Connection tab is opened only when there is no launchable default
  // (zero profiles, or 2+ with none flagged default — genuine ambiguity),
  // because that is a choice one click cannot make.
  async function connectResource(name: string) {
    setConnectingCards((cur) => new Set(cur).add(name));
    try {
      await connectResourceInner(name);
    } finally {
      setConnectingCards((cur) => {
        if (!cur.has(name)) return cur;
        const next = new Set(cur);
        next.delete(name);
        return next;
      });
    }
  }

  async function connectResourceInner(name: string) {
    let info: ResourceMetadata;
    try {
      info = await api.readResource(name);
    } catch (e: unknown) {
      toast("error", extractError(e));
      return;
    }
    // Only the protocols this resource's type offers are one-click
    // launchable — the same gate as the chip and the Connection tab.
    const offered = connectProtocols(getTypeDef(typeConfig, String(info.type ?? "")));
    const profiles = readProfiles(info as Record<string, unknown>).filter((p) =>
      offered.includes(p.protocol),
    );
    // Authoritative connect-only check before we pick anything: the card's
    // batched probe may be stale, in flight, or have failed. A connect-only
    // caller must not one-click a `direct` profile — that would resolve the
    // credential into this process. Fails closed: on a probe error we treat
    // the caller as connect-only and route to the Connection tab.
    const secretPath = `resources/secrets/${name}/`;
    const caps = await api
      .capabilitiesSelf([secretPath])
      .then((r) => r.paths[secretPath] ?? [])
      .catch(() => [] as string[]);
    const connectOnly = !(caps.includes("read") || caps.includes("root"));
    // A connect-only caller can still one-click a profile whose session the
    // transport tier brokers through a bastion — the credential is resolved
    // server-side and never reaches this process. Resolve it here so the
    // quick-Connect agrees with the Connection tab's launcher; a failure
    // resolves to "not brokered", which only ever routes to that tab.
    const brokeredByPolicy = connectOnly
      ? await rustionPolicyEffective({
          resourceId: name,
          resourceType: String(info.type ?? ""),
          assetGroupIds: assetGroups.map.byResource[name] || [],
        })
          .then(brokersThroughBastion)
          .catch(() => false)
      : false;
    const target = pickDefaultProfile(profiles, connectOnly, brokeredByPolicy);
    // Ambiguous or nothing launchable → hand off to the Connection tab,
    // where the picker and the profile editor live. This is the only
    // reason the card opens the detail view: there is a decision here
    // that one click cannot make.
    if (!target) {
      setSelected(name);
      setResourceInfo(info);
      setDetailTab("connection");
      setRecent(pushRecent(name));
      if (profiles.length > 1) {
        toast(
          "info",
          "Multiple connection profiles — pick one, or mark a default.",
        );
      }
      return;
    }
    setRecent(pushRecent(name));
    // A profile that needs a typed credential (LDAP operator bind, or an
    // RDP default account with no stored password) gets the same inline
    // prompt the Connection tab shows — one modal, not a detour through
    // the detail view to click Connect a second time.
    if (await operatorPromptRequired(target)) {
      setCardPrompt({ resource: name, profile: target });
      return;
    }
    await launchProfile(name, target, undefined);
  }

  /**
   * Fire the session for one (resource, profile) pair. Mirrors the
   * Connection tab's `runConnect` — same MFA gate, same two commands, same
   * `operator_credential` slot — so the card-level shortcut and the tab
   * launch identically.
   */
  async function launchProfile(
    name: string,
    profile: ConnectionProfile,
    operatorCredential: { username: string; password: string } | undefined,
  ) {
    try {
      // The shared sequence (`lib/connectFlow.ts`): a `provider` profile's
      // account picker, then the server-side MFA gate (on a profile marked
      // `require_mfa` nothing opens until the operator re-proves a factor),
      // then the strict dispatch — an unknown protocol throws instead of
      // being opened as RDP. A cancel at either prompt simply stops.
      await connectProfile({ pickProviderAccount, gateConnect }, profile, {
        resource_name: name,
        profile_id: profile.id,
        operator_credential: operatorCredential,
      });
    } catch (e: unknown) {
      toast("error", extractError(e));
    }
  }

  /**
   * Open the SQL browser on a database resource (features/sql-browser.md
   * §10). `undefined`: the only valid `sql` profile, else the plugin picks;
   * `null`: the plugin picks; a profile: that one, MFA gate first.
   */
  async function openSql(name: string, profile?: SqlLaunchProfile | null) {
    setConnectingCards((cur) => new Set(cur).add(name));
    try {
      let chosen = profile ?? null;
      if (profile === undefined) {
        const info = await api.readResource(name);
        const launchable = launchableSqlProfiles(info as Record<string, unknown>);
        // Nothing to open with: the Connection tab is where a SQL profile
        // is added, as Connect does for a resource with no profile.
        if (launchable.length === 0) {
          setSelected(name);
          setResourceInfo(info);
          setDetailTab("connection");
          toast("info", "This database has no SQL profile yet — add one to open the SQL browser.");
          return;
        }
        chosen = defaultSqlProfile(launchable);
      }
      setRecent(pushRecent(name));
      await openSqlBrowser(gateConnect, name, chosen);
    } catch (e: unknown) {
      toast("error", extractError(e));
    } finally {
      setConnectingCards((cur) => {
        if (!cur.has(name)) return cur;
        const next = new Set(cur);
        next.delete(name);
        return next;
      });
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    try {
      await api.deleteResource(deleteTarget);
      toast("success", `Resource ${deleteTarget} deleted`);
      if (selected === deleteTarget) { setSelected(null); setResourceInfo(null); }
      setDeleteTarget(null);
      void fetchPage(true);
    } catch (e: unknown) {
      toast("error", extractError(e));
    }
  }

  // Probe candidate names until one is free. `write_resource` is an
  // upsert (it silently overwrites an existing name), so a clone must
  // never target a name that already exists — a successful `readResource`
  // means "taken", a throw means "free". Server-side names are trimmed +
  // lowercased, so we generate lowercase candidates to compare like-for-like.
  async function findFreeCloneName(base: string): Promise<string> {
    for (let i = 1; i <= 100; i++) {
      const candidate = i === 1 ? base : `${base} ${i}`;
      const taken = await api
        .readResource(candidate)
        .then(() => true)
        .catch(() => false);
      if (!taken) return candidate;
    }
    // 100 copies deep — vanishingly unlikely; fall back to a distinct name
    // rather than risk overwriting.
    return `${base} ${Date.now()}`;
  }

  // Clone: read the source's full metadata (the card projection omits most
  // fields), rename to "<name> copy" (deduped), reset lifecycle/session
  // fields, and write it as a new resource. Secrets and files live in
  // separate stores and are NOT copied — only the resource record itself.
  async function cloneResource(name: string) {
    setCloning(name);
    try {
      const src = await api.readResource(name);
      const srcName = String(src.name ?? name).trim().toLowerCase();
      const newName = await findFreeCloneName(`${srcName} copy`);
      const clone: ResourceMetadata = {
        ...(src as ResourceMetadata),
        name: newName,
        // Server stamps these on write; don't inherit the source's.
        created_at: "",
        updated_at: "",
      };
      // Session history belongs to the original, not the copy.
      delete (clone as Record<string, unknown>).recent_sessions;
      await api.writeResource(newName, clone);
      toast("success", `Cloned "${name}" → "${newName}"`);
      void fetchPage(true);
    } catch (e: unknown) {
      toast("error", `Clone failed: ${extractError(e)}`);
    } finally {
      setCloning(null);
    }
  }

  function openCardMenu(ev: ReactMouseEvent, entry: api.ResourceCardEntry) {
    ev.preventDefault();
    setCardMenu({ x: ev.clientX, y: ev.clientY, entry });
  }

  // IntersectionObserver-driven pagination: when the sentinel at the
  // end of the grid scrolls into view, request the next page.
  const sentinelRef = useRef<HTMLDivElement | null>(null);
  const setSentinel = useCallback((el: HTMLDivElement | null) => {
    sentinelRef.current = el;
  }, []);
  useEffect(() => {
    if (loading) return;
    if (!hasMore) return;
    if (loadingMore) return;
    const el = sentinelRef.current;
    if (!el) return;
    const io = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            void fetchPage(false);
          }
        }
      },
      { root: null, rootMargin: "200px" },
    );
    io.observe(el);
    return () => io.disconnect();
  }, [loading, loadingMore, hasMore, fetchPage]);

  const groupOptions = Object.keys(groupMembers).sort();

  const typeOptions = Object.values(typeConfig).map((t) => ({ value: t.id, label: t.label }));
  const filterOptions = [{ value: "", label: "All types" }, ...typeOptions];

  // ── Detail view ──────────────────────────────────────────────────
  // Rendered by both the detail and the list view, so it works from either.
  // A move deselects the moved resource only when the dialog closes: doing it
  // earlier would switch views and remount the dialog, losing its result.
  const transferModal =
    transferTarget !== null ? (
      <TransferToNamespaceModal
        kind="resource"
        namespace={activeNamespace}
        mount="resources"
        path={transferTarget}
        onClose={() => {
          if (transferMoved.current && selected === transferTarget) {
            setSelected(null);
            setResourceInfo(null);
          }
          transferMoved.current = false;
          setTransferTarget(null);
        }}
        onTransferred={(_result, op) => {
          transferMoved.current = op === "move";
          void fetchPage(true);
        }}
      />
    ) : null;

  if (selected && resourceInfo) {
    const typeDef = getTypeDef(typeConfig, String(resourceInfo.type || ""));
    const isDatabase = String(resourceInfo.type || "") === "database";
    return (
      <Layout>
        <div className="space-y-4">
          <div className="flex items-center gap-3">
            <button onClick={() => { setSelected(null); setResourceInfo(null); }}
              className="text-[var(--color-text-muted)] hover:text-[var(--color-text)]">&larr; Back</button>
            <h1 className="min-w-0 truncate text-2xl font-bold">{String(resourceInfo.name)}</h1>
            <ResourceTypeIcon typeDef={typeDef} withLabel size={18} />
            <div className="ml-auto shrink-0">
              <Button
                size="sm"
                variant="secondary"
                onClick={() => {
                  setDetailTab("sharing");
                  setShareRequested(true);
                }}
              >
                <Share2 size={14} className="mr-1.5 inline" />
                Share
              </Button>
            </div>
          </div>

          <CopyablePath
            path={(() => {
              const acl = `resources/resources/${String(resourceInfo.name)}`;
              const ns = activeNamespace.replace(/^\/+|\/+$/g, "");
              return ns ? `${ns}/${acl}` : acl;
            })()}
            hint="Full namespace-qualified path — paste into a policy path stanza."
          />

          <Card>
            <Tabs
              tabs={[
                { id: "info", label: "Info" },
                { id: "secrets", label: "Secrets" },
                { id: "files", label: "Files" },
                // Connection tab appears when the type offers any
                // Connect protocol (`connect.protocols`; absent means
                // SSH/RDP on `server` only, as before). Also hidden
                // when the operator disabled Connect for this type via
                // Settings (Phase 7 per-type policy).
                // A database resource gets it for the SQL browser's
                // profiles even where the type offers no launchable protocol.
                ...(typeSupportsConnect(typeDef) || isDatabase
                  ? [{ id: "connection", label: "Connection" }]
                  : []),
                { id: "sharing", label: "Sharing" },
                { id: "history", label: "History" },
              ]}
              active={detailTab}
              onChange={(t) =>
                setDetailTab(
                  t as "info" | "secrets" | "files" | "connection" | "sharing" | "history",
                )
              }
            />
          </Card>

          {detailTab === "info" && (
            <ResourceInfoCard
              resource={resourceInfo}
              typeDef={typeDef}
              onUpdate={() => selectResource(selected)}
              onDelete={() => setDeleteTarget(selected)}
              onTransfer={() => setTransferTarget(selected)}
              canTransfer={canTransfer}
              onRenamed={(newName) => {
                setRecent(pushRecent(newName));
                void fetchPage(true);
                void selectResource(newName);
              }}
              toast={toast}
            />
          )}

          {detailTab === "secrets" && (
            <ResourceSecretsPanel resourceName={String(resourceInfo.name)} toast={toast} />
          )}

          {detailTab === "files" && (
            <ResourceFilesPanel resourceName={String(resourceInfo.name)} toast={toast} />
          )}

          {detailTab === "connection" && (
            <>
              {typeSupportsConnect(typeDef) && (
                <ConnectionProfilesPanel
                  resource={resourceInfo}
                  protocols={connectProtocols(typeDef)}
                  assetGroupIds={
                    assetGroups.map.byResource[String(resourceInfo.name)] || []
                  }
                  onUpdated={() => {
                    // The resource's profile set just changed, so its cached
                    // connect verdict is stale in a way the TTL shouldn't
                    // outlive.
                    invalidateConnectAccess(selected);
                    void selectResource(selected);
                  }}
                  toast={toast}
                />
              )}
              {isDatabase && (
                <SqlProfilesCard
                  resource={resourceInfo}
                  typeDef={typeDef}
                  onOpenSql={(p) => void openSql(String(resourceInfo.name), p)}
                  onUpdated={() => void selectResource(selected)}
                  onTypeUpdated={() => void loadTypeConfig()}
                  toast={toast}
                />
              )}
              {/* A database resource has no launchable Connect protocol, but the
                  SQL browser resolves its transport from the same four Rustion
                  policy tiers (`sql_resource.rs::effective_transport`), so it
                  gets the same per-resource override as every other type. A
                  profile's `sql.rustion` flag can only raise it. */}
              {(typeSupportsConnect(typeDef) || isDatabase) && (
                <>
                  {/* Phase 7.3 — per-resource Rustion policy override.
                      Gated to the resource owner on the API side. */}
                  <RustionPolicyTierEditor
                    tier="resource"
                    id={String(resourceInfo.name)}
                  />
                  {/* Phase 9.3 — live preview of the dispatcher's bastion
                      candidate ordering for this resource. */}
                  <RustionDispatcherPreview
                    resourceId={String(resourceInfo.name)}
                    resourceType={String(resourceInfo.type || "")}
                    assetGroupIds={
                      assetGroups.map.byResource[String(resourceInfo.name)] || []
                    }
                  />
                </>
              )}
            </>
          )}

          {detailTab === "sharing" && (
            <ResourceSharingCard
              resourceName={String(resourceInfo.name)}
              sqlPrivileges={String(resourceInfo.type || "") === "database"}
              toast={toast}
              openGrant={shareRequested}
              onGrantHandled={() => setShareRequested(false)}
            />
          )}

          {detailTab === "history" && (
            <ResourceMetadataHistoryCard resourceName={String(resourceInfo.name)} toast={toast} />
          )}

          <ConfirmModal open={deleteTarget !== null} onClose={() => setDeleteTarget(null)}
            onConfirm={handleDelete} title="Delete Resource"
            message={`Delete "${deleteTarget}" and all its secrets? This cannot be undone.`}
            confirmLabel="Delete" />
          {transferModal}
          {providerPicker}
          {mfaPrompt}
        </div>
      </Layout>
    );
  }

  // ── List view ────────────────────────────────────────────────────
  return (
    <Layout>
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h1 className="text-2xl font-bold">Resources</h1>
          <div className="flex items-center gap-2">
            <PmpImportLink />
            <Button size="sm" onClick={() => setShowCreate(true)}>Add Resource</Button>
          </div>
        </div>

        {/* Breadcrumb-style path indicator. Shows the active filter as
            a drill-down path ("All resources / <group>") so the user
            always knows where in the group hierarchy they are. The
            "All resources" segment clears the filter. */}
        <Breadcrumb
          segments={
            filterGroup
              ? [
                  { label: "All resources", onClick: () => setFilterGroup("") },
                  { label: filterGroup },
                ]
              : [{ label: "All resources" }]
          }
        />

        <div className="flex gap-3">
          <Input placeholder="Search by name, hostname, IP, or tag" value={search}
            onChange={(e) => setSearch(e.target.value)} />
          <Select value={filterType} onChange={(e) => setFilterType(e.target.value)}
            options={filterOptions} />
        </div>

        <GroupsSection
          groups={groupOptions.map((name) => ({
            name,
            count: (groupMembers[name] ?? []).length,
          }))}
          selected={filterGroup || null}
          onSelect={(name) => setFilterGroup(name ?? "")}
          itemKindPlural="resources"
        />

        {loading ? (
          <p className="text-sm text-[var(--color-text-muted)]">Loading...</p>
        ) : engineMissing ? (
          <EmptyState
            title="Resource engine not enabled here"
            description="This namespace has no resource engine mounted, so there's nothing to manage yet. An administrator can enable it from Admin → Mounts (mount type “resource” at resources/)."
          />
        ) : cards.length === 0 ? (
          <EmptyState title="No resources"
            description={
              search || filterType || filterGroup
                ? "No matches for the current filter."
                : "Add your first resource to start organizing secrets by infrastructure"
            }
            action={<Button size="sm" onClick={() => setShowCreate(true)}>Add Resource</Button>} />
        ) : (
          <>
            {/* Recent strip: only shown when nothing is filtered, so
                it doesn't fight the user's current intent. Hidden
                until at least 2 entries would render — a single tile
                in its own section is just noise. */}
            {showRecent && (
              <div>
                <div className="text-sm text-[var(--color-text-muted)] mb-2">Recently accessed</div>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 mb-4">
                  {recentCards.map((meta) => (
                    <ResourceCard
                      key={`recent-${meta.name}`}
                      meta={meta}
                      typeConfig={typeConfig}
                      assetGroups={assetGroups.map.byResource[meta.name] || []}
                      verdict={connectAccess.byName[meta.name]}
                      connecting={connectingCards.has(meta.name)}
                      onSelect={selectResource}
                      onConnect={connectResource}
                      onOpenSql={(n) => void openSql(n)}
                      onPickGroup={(g) => setFilterGroup((cur) => (cur === g ? "" : g))}
                      onContextMenu={openCardMenu}
                    />
                  ))}
                </div>
              </div>
            )}

            {/* When the recent strip is shown, separate it from the full
                list so the duplicated tiles read as two distinct sections. */}
            {showRecent && (
              <div className="border-t border-[var(--color-border)] pt-4 text-sm text-[var(--color-text-muted)]">
                All resources
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {cards.map((meta) => (
                <ResourceCard
                  key={meta.name}
                  meta={meta}
                  typeConfig={typeConfig}
                  assetGroups={assetGroups.map.byResource[meta.name] || []}
                  verdict={connectAccess.byName[meta.name]}
                  connecting={connectingCards.has(meta.name)}
                  onSelect={selectResource}
                  onConnect={connectResource}
                  onOpenSql={(n) => void openSql(n)}
                  onPickGroup={(g) => setFilterGroup((cur) => (cur === g ? "" : g))}
                  onContextMenu={openCardMenu}
                />
              ))}
            </div>

            {hasMore && (
              <div
                ref={setSentinel}
                className="py-4 text-center text-xs text-[var(--color-text-muted)]"
              >
                {loadingMore
                  ? `Loading more… (${cards.length} of ${total})`
                  : `Scroll for more (${cards.length} of ${total})`}
              </div>
            )}
          </>
        )}

        {cardMenu && (() => {
          const entry = cardMenu.entry;
          const td = getTypeDef(typeConfig, entry.type);
          // Same gate as the card's own Connect chip — the validator's
          // verdict, so the menu and the chip can't disagree. Hide the item
          // rather than offer a launch that resolves to "you can't"; an
          // unresolved verdict keeps it, for the same fail-open reason.
          const canConnect =
            typeSupportsConnect(td) &&
            connectAccess.byName[entry.name]?.allowed !== false;
          const items: ContextMenuItem[] = [
            {
              label: "Open",
              icon: <ExternalLink size={14} />,
              onSelect: () => void selectResource(entry.name),
            },
            // No "Connecting…" state here: ContextMenu closes synchronously
            // on click, before this item could ever re-render — the card
            // chip's own spinner is the feedback for this launch.
            ...(canConnect
              ? [{
                  label: "Connect",
                  icon: <Plug size={14} />,
                  onSelect: () => void connectResource(entry.name),
                }]
              : []),
            // The SQL browser (T125): database resources whose type offers
            // `sql`. The vault decides each statement; this is an entry point.
            ...(entry.type === "database" && sqlOfferedByType(td).offered
              ? [{
                  label: "Open SQL browser",
                  icon: <Database size={14} />,
                  onSelect: () => void openSql(entry.name),
                }]
              : []),
            {
              label: "Rename",
              icon: <Pencil size={14} />,
              onSelect: () => setRenameTarget(entry.name),
            },
            ...(canTransfer
              ? [{
                  label: "Copy / Move to namespace",
                  icon: <ArrowRightLeft size={14} />,
                  onSelect: () => setTransferTarget(entry.name),
                }]
              : []),
            {
              label: cloning === entry.name ? "Cloning…" : "Clone",
              icon: <Copy size={14} />,
              disabled: cloning !== null,
              onSelect: () => void cloneResource(entry.name),
            },
            {
              label: "Delete",
              icon: <Trash2 size={14} />,
              variant: "danger",
              onSelect: () => setDeleteTarget(entry.name),
            },
          ];
          return (
            <ContextMenu
              x={cardMenu.x}
              y={cardMenu.y}
              items={items}
              onClose={() => setCardMenu(null)}
            />
          );
        })()}

        <CreateResourceModal open={showCreate} onClose={() => setShowCreate(false)}
          typeConfig={typeConfig}
          onCreated={() => { setShowCreate(false); void fetchPage(true); }}
          toast={toast} />

        <ConfirmModal open={deleteTarget !== null} onClose={() => setDeleteTarget(null)}
          onConfirm={handleDelete} title="Delete Resource"
          message={`Delete "${deleteTarget}" and all its secrets?`} confirmLabel="Delete" />

        {renameTarget !== null && (
          <RenameResourceModal
            currentName={renameTarget}
            onClose={() => setRenameTarget(null)}
            onRenamed={(newName) => {
              setRenameTarget(null);
              setRecent(pushRecent(newName));
              void fetchPage(true);
              if (selected === renameTarget) void selectResource(newName);
            }}
            toast={toast}
          />
        )}

        {transferModal}

        {/* Credential prompt for the card-level Connect. Same modal the
            Connection tab uses, so the shortcut asks for exactly what the
            tab would have asked for and nothing more. */}
        {cardPrompt && (
          <OperatorBindPrompt
            profile={cardPrompt.profile}
            onCancel={() => setCardPrompt(null)}
            onSubmit={async (oc) => {
              const pending = cardPrompt;
              setCardPrompt(null);
              await launchProfile(pending.resource, pending.profile, oc);
            }}
          />
        )}
        {providerPicker}
        {mfaPrompt}
      </div>
    </Layout>
  );
}

// ── Resource Info Card ─────────────────────────────────────────────

function ResourceInfoCard({ resource, typeDef, onUpdate, onDelete, onRenamed, onTransfer, canTransfer, toast }: {
  resource: ResourceMetadata;
  typeDef: ResourceTypeDef;
  onUpdate: () => void;
  onDelete: () => void;
  onRenamed: (newName: string) => void;
  onTransfer: () => void;
  canTransfer: boolean;
  toast: (type: "success" | "error" | "info", msg: string) => void;
}) {
  const [editing, setEditing] = useState(false);
  const [renaming, setRenaming] = useState(false);
  const [form, setForm] = useState<Record<string, unknown>>({ ...resource });
  // Gate Edit/Delete on the caller's write access so a read-only viewer
  // (e.g. shared read) sees them disabled rather than clicking through
  // to a 403. `null` (loading) leaves them enabled to avoid a flicker.
  const canWrite = useCanWriteResource(String(resource.name ?? ""));
  const readOnly = canWrite === false;
  const readOnlyTitle = "You don't have permission to modify this resource.";

  function updateField(key: string, value: unknown) {
    setForm((prev) => {
      const next = { ...prev, [key]: value };
      // Same migration heuristic as the create modal — when editing
      // a server resource that pre-dates the os_type field, typing
      // into the free-form `os` field auto-fills os_type if the
      // operator hasn't already picked one.
      if (
        String(prev["type"] ?? "") === "server" &&
        key === "os" &&
        typeof value === "string" &&
        !String(prev["os_type"] ?? "").trim()
      ) {
        const inferred = inferOsType(value);
        if (inferred) next["os_type"] = inferred;
      }
      return next;
    });
  }

  async function handleSave() {
    try {
      await api.writeResource(String(resource.name), form as ResourceMetadata);
      toast("success", "Resource updated");
      setEditing(false);
      onUpdate();
    } catch (e: unknown) {
      toast("error", extractError(e));
    }
  }

  if (!editing) {
    return (
      <Card actions={
        <div className="flex flex-wrap justify-end gap-2">
          <Button size="sm" variant="ghost" disabled={readOnly} title={readOnly ? readOnlyTitle : undefined} onClick={() => { setForm({ ...resource }); setEditing(true); }}>Edit</Button>
          <Button size="sm" variant="ghost" disabled={readOnly} title={readOnly ? readOnlyTitle : undefined} onClick={() => setRenaming(true)}>Rename</Button>
          <Button size="sm" variant="ghost" disabled={!canTransfer} title={canTransfer ? (readOnly ? "Copy needs read access only. Moving also deletes the source, which needs delete rights you may not have." : undefined) : "No other namespace is available to this session."} onClick={onTransfer}>Copy / Move to namespace</Button>
          <Button size="sm" variant="danger" disabled={readOnly} title={readOnly ? readOnlyTitle : undefined} onClick={onDelete}>Delete</Button>
        </div>
      }>
        {renaming && (
          <RenameResourceModal
            currentName={String(resource.name ?? "")}
            onClose={() => setRenaming(false)}
            onRenamed={(newName) => { setRenaming(false); onRenamed(newName); }}
            toast={toast}
          />
        )}
        <div className="grid grid-cols-2 gap-4 text-sm">
          {typeDef.fields.map((f) => (
            <div key={f.key}>
              <span className="text-[var(--color-text-muted)] text-xs">{f.label}</span>
              <p className="font-mono text-sm">{String(resource[f.key] ?? "-")}</p>
            </div>
          ))}
          <div className="col-span-2">
            <span className="text-[var(--color-text-muted)] text-xs">Tags</span>
            <div className="flex flex-wrap gap-1 mt-1">
              {parseTags(resource.tags).length > 0
                ? parseTags(resource.tags).map((t) => <Badge key={t} label={t} variant="neutral" />)
                : <span className="text-[var(--color-text-muted)]">-</span>}
            </div>
          </div>
          {resource.notes && (
            <div className="col-span-2">
              <span className="text-[var(--color-text-muted)] text-xs">Notes</span>
              <p className="whitespace-pre-wrap text-sm">{String(resource.notes)}</p>
            </div>
          )}
          <McpAccessSummary meta={resource} />
          <div>
            <span className="text-[var(--color-text-muted)] text-xs">Created</span>
            <p className="text-xs">{resource.created_at ? new Date(String(resource.created_at)).toLocaleString() : "-"}</p>
          </div>
          <div>
            <span className="text-[var(--color-text-muted)] text-xs">Updated</span>
            <p className="text-xs">{resource.updated_at ? new Date(String(resource.updated_at)).toLocaleString() : "-"}</p>
          </div>
        </div>
      </Card>
    );
  }

  return (
    <Card actions={
      <div className="flex gap-2">
        <Button size="sm" variant="ghost" onClick={() => setEditing(false)}>Cancel</Button>
        <Button size="sm" onClick={handleSave}>Save</Button>
      </div>
    }>
      <DynamicFieldsForm fields={typeDef.fields} values={form} onChange={updateField} showErrors />
      <div className="mt-3 space-y-3">
        <Input label="Tags" value={String(form.tags ?? "")} onChange={(e) => updateField("tags", e.target.value)}
          placeholder="production, web" hint="Comma-separated" />
        <Textarea label="Notes" value={String(form.notes ?? "")} onChange={(e) => updateField("notes", e.target.value)} />
        <McpAccessToggle meta={form} onChange={(on) => setForm((prev) => withMcpEnabled(prev, on))} />
      </div>
    </Card>
  );
}

// ── Rename Resource Modal ──────────────────────────────────────────

function RenameResourceModal({ currentName, onClose, onRenamed, toast }: {
  currentName: string;
  onClose: () => void;
  onRenamed: (newName: string) => void;
  toast: (type: "success" | "error" | "info", msg: string) => void;
}) {
  // Names are canonicalized server-side (trimmed + lowercased), so
  // compare against that form to decide whether the input is a real
  // change and to probe for collisions.
  const canonical = (s: string) => s.trim().toLowerCase();
  const [value, setValue] = useState(currentName);
  const [busy, setBusy] = useState(false);

  const next = canonical(value);
  const unchanged = next === canonical(currentName);
  const invalid = next.length === 0 || next.includes("/") || next.includes("..");

  async function handleRename() {
    if (invalid || unchanged) return;
    setBusy(true);
    try {
      // Guard against clobbering an existing resource. `write_resource`
      // upserts, so the rename must target a free name — a successful
      // read means "taken". Mirrors `findFreeCloneName`'s probe.
      const taken = await api
        .readResource(next)
        .then(() => true)
        .catch(() => false);
      if (taken) {
        toast("error", `A resource named "${next}" already exists.`);
        setBusy(false);
        return;
      }
      const newName = await api.renameResource(currentName, value);
      toast("success", `Renamed to "${newName}".`);
      toast(
        "info",
        "The resource's policy path changed. Update any policy stanzas " +
          "that reference the old path.",
      );
      onRenamed(newName);
    } catch (e: unknown) {
      toast("error", `Rename failed: ${extractError(e)}`);
      setBusy(false);
    }
  }

  return (
    <Modal open onClose={onClose} title={`Rename "${currentName}"`} size="sm"
      actions={<>
        <Button variant="ghost" onClick={onClose} disabled={busy}>Cancel</Button>
        <Button onClick={handleRename} loading={busy} disabled={busy || invalid || unchanged}>Rename</Button>
      </>}>
      <div className="space-y-2">
        <Input
          label="New name"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder="web-server-01"
          hint="Lowercased on save. No '/' or '..'."
        />
        {invalid && value.trim().length > 0 && (
          <p className="text-xs text-[var(--color-danger)]">Name can't contain '/' or '..'.</p>
        )}
        <p className="text-xs text-[var(--color-text-muted)]">
          Renaming moves the resource's metadata, secrets, files, shares,
          group membership, and history to the new name. The policy path
          changes — update any policies that reference it.
        </p>
      </div>
    </Modal>
  );
}

// ── Validation ─────────────────────────────────────────────────────

const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/;
const IPV6_RE = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/;
const FQDN_RE = /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.?$/;

function validateField(type: string, value: string): string | null {
  if (!value) return null; // empty is OK (not required)
  switch (type) {
    case "ip":
      if (!IPV4_RE.test(value) && !IPV6_RE.test(value))
        return "Invalid IP address (IPv4 or IPv6)";
      return null;
    case "fqdn":
      if (!FQDN_RE.test(value) || value.length > 253)
        return "Invalid hostname (FQDN)";
      return null;
    case "url":
      try { new URL(value); return null; }
      catch { return "Invalid URL"; }
    default:
      return null;
  }
}

// ── Dynamic Fields Form ────────────────────────────────────────────

function DynamicFieldsForm({ fields, values, onChange, showErrors }: {
  fields: ResourceFieldDef[];
  values: Record<string, unknown>;
  onChange: (key: string, value: unknown) => void;
  showErrors?: boolean;
}) {
  return (
    <div className="grid grid-cols-2 gap-3">
      {fields.map((f) => {
        const val = String(values[f.key] ?? "");
        const error = showErrors ? validateField(f.type, val) : null;
        return (
          <div key={f.key}>
            {f.type === "select" ? (
              <Select
                label={f.label}
                value={val}
                onChange={(e) => onChange(f.key, e.target.value)}
                options={f.options ?? []}
              />
            ) : (
              <Input
                label={f.label}
                type={f.type === "number" ? "number" : "text"}
                value={val}
                onChange={(e) => onChange(f.key, f.type === "number" ? (parseInt(e.target.value) || 0) : e.target.value)}
                placeholder={f.placeholder}
                hint={f.type === "ip" ? "IPv4 or IPv6" : f.type === "fqdn" ? "Fully qualified domain name" : undefined}
              />
            )}
            {error && <p className="text-xs text-[var(--color-danger)] mt-0.5">{error}</p>}
          </div>
        );
      })}
    </div>
  );
}

/** Check if all validated fields pass. */
function hasValidationErrors(fields: ResourceFieldDef[], values: Record<string, unknown>): boolean {
  return fields.some((f) => validateField(f.type, String(values[f.key] ?? "")) !== null);
}

// ── Create Resource Modal ──────────────────────────────────────────

function CreateResourceModal({ open, onClose, typeConfig, onCreated, toast }: {
  open: boolean;
  onClose: () => void;
  typeConfig: ResourceTypeConfig;
  onCreated: () => void;
  toast: (type: "success" | "error" | "info", msg: string) => void;
}) {
  const [name, setName] = useState("");
  const [typeId, setTypeId] = useState(Object.keys(typeConfig)[0] || "server");
  const [customType, setCustomType] = useState("");
  const [fields, setFields] = useState<Record<string, unknown>>({});
  const [tags, setTags] = useState("");
  const [notes, setNotes] = useState("");

  const typeOptions = [
    ...Object.values(typeConfig).map((t) => ({ value: t.id, label: t.label })),
    { value: "_custom", label: "Custom..." },
  ];
  const typeDef = typeId === "_custom" ? null : getTypeDef(typeConfig, typeId);

  function updateField(key: string, value: unknown) {
    setFields((prev) => {
      const next = { ...prev, [key]: value };
      // Migration heuristic: when the operator types into the
      // free-form `os` field on a server resource and `os_type`
      // is still unset, infer it. Operator can override via the
      // dropdown; we never overwrite a user-set value.
      if (
        typeId === "server" &&
        key === "os" &&
        typeof value === "string" &&
        !String(prev["os_type"] ?? "").trim()
      ) {
        const inferred = inferOsType(value);
        if (inferred) next["os_type"] = inferred;
      }
      return next;
    });
  }

  async function handleCreate() {
    if (!name) return;
    const resolvedType = typeId === "_custom" ? customType : typeId;
    const meta: ResourceMetadata = {
      name,
      type: resolvedType,
      tags,
      notes,
      created_at: "",
      updated_at: "",
      ...fields,
    };
    try {
      await api.writeResource(name, meta);
      toast("success", `Resource ${name} created`);
      setName(""); setTypeId(Object.keys(typeConfig)[0] || "server");
      setCustomType(""); setFields({}); setTags(""); setNotes("");
      onCreated();
    } catch (e: unknown) {
      toast("error", extractError(e));
    }
  }

  return (
    <Modal open={open} onClose={onClose} title="Add Resource" size="lg"
      actions={<>
        <Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button onClick={handleCreate} disabled={!name || (typeId === "_custom" && !customType) || (typeDef ? hasValidationErrors(typeDef.fields, fields) : false)}>Create</Button>
      </>}>
      <div className="space-y-3">
        <div className="grid grid-cols-2 gap-3">
          <Input label="Name" value={name} onChange={(e) => setName(e.target.value)} placeholder="web-server-01" />
          <div className="space-y-1">
            <Select label="Type" value={typeId} onChange={(e) => { setTypeId(e.target.value); setFields({}); }} options={typeOptions} />
            {typeId === "_custom" && (
              <Input placeholder="Custom type name" value={customType} onChange={(e) => setCustomType(e.target.value)} />
            )}
          </div>
        </div>
        {typeDef && <DynamicFieldsForm fields={typeDef.fields} values={fields} onChange={updateField} showErrors />}
        <Input label="Tags" value={tags} onChange={(e) => setTags(e.target.value)}
          placeholder="production, web, linux" hint="Comma-separated" />
        <Textarea label="Notes" value={notes} onChange={(e) => setNotes(e.target.value)}
          placeholder="Additional information..." />
      </div>
    </Modal>
  );
}

// ── Connection Profiles (Phase 2 — Secret source) ─────────────────

/**
 * Lists every ConnectionProfile on the resource, lets the operator
 * add / edit / delete them. Profiles persist as a key inside the
 * resource's flexible metadata bag — no backend schema change.
 *
 * Phase 2 ships the **Secret** credential source (a credential-shaped
 * resource secret with username + password / private_key). The
 * other three sources (LDAP, SSH-engine, PKI) are stubbed in the
 * editor and surface a "ships in Phase N" hint until those phases
 * land.
 */
/**
 * Report whether the caller may read a resource's stored credentials, by
 * querying their effective capabilities on `resources/secrets/<name>/`.
 * Returns `null` while loading. A connect-only caller (capability `connect`
 * but not `read`) resolves to `false` — the UI then hides credential values
 * and restricts connections to Rustion-brokered profiles. Fails closed on
 * error so credentials are never exposed by accident; the server enforces
 * the real boundary regardless.
 */
function useCanReadSecrets(resourceName: string): boolean | null {
  const [canRead, setCanRead] = useState<boolean | null>(null);
  useEffect(() => {
    let cancelled = false;
    setCanRead(null);
    const path = `resources/secrets/${resourceName}/`;
    api
      .capabilitiesSelf([path])
      .then((res) => {
        if (cancelled) return;
        const caps = res.paths[path] ?? [];
        setCanRead(caps.includes("read") || caps.includes("root"));
      })
      .catch(() => {
        if (!cancelled) setCanRead(false);
      });
    return () => {
      cancelled = true;
    };
  }, [resourceName]);
  return canRead;
}

function ConnectionProfilesPanel({
  resource,
  protocols,
  assetGroupIds,
  onUpdated,
  toast,
}: {
  resource: ResourceMetadata;
  /** Connect protocols the resource's type offers (`connectProtocols`). */
  protocols: ConnectProtocol[];
  /** Asset groups this resource belongs to — a contributor to the
   *  effective transport tier, so the resolver needs them. */
  assetGroupIds: string[];
  onUpdated: () => void;
  toast: (type: "success" | "error" | "info", msg: string) => void;
}) {
  const profiles = readProfiles(resource as Record<string, unknown>);
  // Entries from a newer client (unknown protocol): never shown or launched
  // here, but written back untouched so editing a known profile can't
  // delete them.
  const unknownProfiles = readUnknownProfiles(resource as Record<string, unknown>);
  // `sql` profiles are this build's own (the SQL browser card lists them), so
  // they are not "from a newer version"; they are still kept on every save.
  const unsupportedProfiles = unknownProfiles.filter((p) => !isSqlProfileEntry(p));
  const osType = String(resource["os_type"] ?? "");
  const osTypeProtocol = protocolForOsType(osType);
  // The OS-type hints only concern SSH/RDP; a web-only type has no os_type.
  const offersShellProtocols =
    protocols.includes("ssh") || protocols.includes("sftp") || protocols.includes("smb") || protocols.includes("rdp");
  const [editTarget, setEditTarget] = useState<ConnectionProfile | null>(null);
  const [creating, setCreating] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<ConnectionProfile | null>(null);
  const [connecting, setConnecting] = useState<string | null>(null);

  // What ships today by (protocol, source) combo:
  //   - SSH+Secret: Phase 3
  //   - RDP+Secret: Phase 4 (Standard Security; no NLA)
  //   - SSH+LDAP / RDP+LDAP: Phase 5 (operator / static / library)
  //   - SSH+PKI: Phase 6 (issued cert's private_key as a russh
  //     publickey credential)
  //   - RDP+PKI: pending CredSSP smartcard wiring
  //   - SSH-engine: pending
  //
  // Connect-only callers (no `read` on the resource's secrets) may only
  // launch brokered profiles: a `direct` dial would resolve the credential
  // into the local GUI process, defeating the boundary. The server resolves
  // the credential when the session goes through a bastion, so those are safe.
  const canReadSecrets = useCanReadSecrets(String(resource.name ?? ""));
  const connectOnly = canReadSecrets === false;

  // …and "goes through a bastion" is decided by the *effective transport*
  // across all four policy tiers, not by the profile's own `kind` field. A
  // resource pinned to `rustion-required` brokers every session on it, even
  // for a profile minted before `kind` existed — so the launcher has to ask
  // the resolver rather than read the profile. See `isLaunchableForCaller`.
  const effective = useEffectivePolicy(
    String(resource.name ?? ""),
    String(resource.type ?? ""),
    assetGroupIds,
  );
  const brokeredByPolicy = brokersThroughBastion(effective.policy);

  // Effective SSH login class across the four broker tiers. Only meaningful
  // for a resource that offers SSH; a failed resolve leaves it null and the
  // chip is simply not shown (the profile editor gates on its own copy).
  const offersSsh = protocols.includes("ssh") || protocols.includes("sftp");
  const [loginClass, setLoginClass] = useState<EffectiveLoginClass | null>(null);
  useEffect(() => {
    if (!offersSsh) return;
    let cancel = false;
    setLoginClass(null);
    resourceLoginClass(String(resource.name ?? ""))
      .then((lc) => {
        if (!cancel) setLoginClass(lc);
      })
      .catch(() => {
        if (!cancel) setLoginClass(null);
      });
    return () => {
      cancel = true;
    };
  }, [offersSsh, resource.name]);
  const loginBrokered = loginClass?.login_class === "brokered";

  // A secret stored before the resource became brokered stays on disk (the
  // server only refuses *new* writes). The dialler never uses it on a
  // brokered resource, but it is still a shareable credential, so tell the
  // operator to remove it. Needs `read`; a connect-only caller can't see it.
  const [staleStatic, setStaleStatic] = useState<string[]>([]);
  useEffect(() => {
    setStaleStatic([]);
    if (!loginBrokered || canReadSecrets !== true) return;
    let cancel = false;
    const name = String(resource.name ?? "");
    (async () => {
      try {
        const { keys } = await api.listResourceSecrets(name);
        const found = await findStaticSshSecrets(keys ?? [], async (k) => {
          const r = await api.readResourceSecret(name, k);
          return r.data as Record<string, unknown>;
        });
        if (!cancel) setStaleStatic(found);
      } catch {
        if (!cancel) setStaleStatic([]);
      }
    })();
    return () => {
      cancel = true;
    };
  }, [loginBrokered, canReadSecrets, resource.name]);

  // Whether the caller may add/edit/delete profiles. While the check is
  // in flight (`null`) we leave controls enabled to avoid a flicker; the
  // server enforces the boundary regardless. Read-only callers see the
  // mutation controls disabled instead of clicking through to a 403.
  const canWrite = useCanWriteResource(String(resource.name ?? ""));
  const readOnly = canWrite === false;
  const readOnlyTitle = "You don't have permission to modify this resource.";
  const launchableProfiles = profiles.filter(
    (p) =>
      protocols.includes(p.protocol) &&
      isLaunchableForCaller(p, connectOnly, brokeredByPolicy),
  );

  // LDAP operator-bind mode requires a credential prompt before
  // the open call. We surface it as a tiny inline modal; on
  // submit it forwards the typed user/password through the open
  // request's `operator_credential` field.
  const [operatorPrompt, setOperatorPrompt] = useState<ConnectionProfile | null>(null);

  // Connect-time MFA gate for the Connection-tab launcher, and the
  // credential-provider account picker that runs before it.
  const { gateConnect, mfaPrompt } = useConnectMfa(api.fido2SubmitPin);
  const { pickProviderAccount, providerPicker } = useProviderAccountPicker(useProviderAccountsLink());

  async function handleConnect(profile: ConnectionProfile) {
    // LDAP operator-bind, and an RDP default account with no stored Windows
    // password, need an interactive credential before opening. Shared with
    // the card-level quick-Connect so both ask for the same thing.
    if (await operatorPromptRequired(profile)) {
      setOperatorPrompt(profile);
      return;
    }
    await runConnect(profile, undefined);
  }

  async function runConnect(
    profile: ConnectionProfile,
    operatorCredential: { username: string; password: string } | undefined,
  ) {
    setConnecting(profile.id);
    try {
      // See the note on the card-level launcher: picker (provider profiles),
      // then the server-decided MFA gate, then the open.
      await connectProfile({ pickProviderAccount, gateConnect }, profile, {
        resource_name: String(resource.name),
        profile_id: profile.id,
        operator_credential: operatorCredential,
      });
    } catch (e: unknown) {
      toast("error", extractError(e));
    } finally {
      setConnecting(null);
    }
  }

  async function persist(next: ConnectionProfile[]) {
    try {
      // Enforce the at-most-one-default invariant on every write so a
      // resource with profiles always has exactly one default (the
      // first, if the operator never set one explicitly), and re-append
      // the entries this build can't read.
      const toWrite = profilesForWrite(next, unknownProfiles);
      const updated: ResourceMetadata = {
        ...(resource as ResourceMetadata),
        connection_profiles: toWrite as unknown as ResourceMetadata["connection_profiles"],
      };
      await api.writeResource(String(resource.name), updated);
      onUpdated();
      toast("success", "Connection profiles saved");
    } catch (e: unknown) {
      toast("error", extractError(e));
    }
  }

  async function handleSaveProfile(p: ConnectionProfile) {
    const idx = profiles.findIndex((x) => x.id === p.id);
    const next = idx >= 0 ? [...profiles] : [...profiles, p];
    if (idx >= 0) next[idx] = p;
    await persist(next);
    setEditTarget(null);
    setCreating(false);
  }

  async function handleDeleteProfile(p: ConnectionProfile) {
    const next = profiles.filter((x) => x.id !== p.id);
    await persist(next);
    setConfirmDelete(null);
  }

  // Flag `p` as the default and clear the rest. persist() normalizes,
  // but we set the flag here so normalize keeps the operator's choice
  // rather than defaulting to the first profile.
  async function handleSetDefault(p: ConnectionProfile) {
    const next = profiles.map((x) => ({ ...x, is_default: x.id === p.id }));
    await persist(next);
  }

  return (
    <Card>
      <div className="space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div>
            <h2 className="text-lg font-medium">Connection profiles</h2>
            <p className="text-xs text-[var(--color-text-muted)]">
              Bind a (protocol, target, credential) combination so the
              Connect button can launch a session in one click.
            </p>
          </div>
          <Button
            onClick={() => setCreating(true)}
            disabled={readOnly}
            title={readOnly ? readOnlyTitle : undefined}
          >
            + Add profile
          </Button>
        </div>

        {/* Effective transport across all four policy tiers. Stated
            unconditionally: it is the single fact that decides whether a
            session on this resource touches the operator's machine at all,
            and it used to be readable only from the per-resource tier — which
            is blank whenever an upstream tier supplied it. */}
        {!effective.loading && (
          <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--color-text-muted)]">
            <span className="text-[var(--color-text)]">Transport</span>
            {effective.denied ? (
              <Badge variant="warning" label="unknown — resolver denied" />
            ) : brokeredByPolicy ? (
              <>
                <Badge
                  variant="info"
                  label={`brokered · ${effective.policy?.transport}`}
                />
                <span>
                  every session routes through a bastion, so BastionVault
                  resolves the credential server-side
                  {effective.policy?.transportSource
                    ? ` (from the ${effective.policy.transportSource} tier)`
                    : ""}
                  .
                </span>
              </>
            ) : (
              <>
                <Badge variant="neutral" label="direct" />
                <span>
                  sessions dial the target from this machine, which resolves
                  the credential here.
                </span>
              </>
            )}
          </div>
        )}

        {/* Effective SSH login class — the other half of "what does a
            session on this resource do with a credential": brokered means
            every login is minted per connect and no static one may exist. */}
        {offersSsh && loginClass && (
          <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--color-text-muted)]">
            <span className="text-[var(--color-text)]">Login class</span>
            <Badge
              variant={loginBrokered ? "info" : "neutral"}
              label={loginClassChipLabel(loginClass)}
            />
            <span>
              {loginBrokered
                ? "every SSH login is minted per connect from the SSH engine; no stored credential is used."
                : "SSH logins may use a stored credential."}
            </span>
          </div>
        )}
        {staleStatic.length > 0 && (
          <div className="rounded border border-yellow-700 bg-yellow-950/40 text-yellow-200 px-3 py-2 text-sm">
            <strong>Remove — brokered.</strong> This resource is brokered, so
            these stored SSH credentials are never used for login:{" "}
            {staleStatic.map((k, i) => (
              <span key={k}>
                {i > 0 && ", "}
                <code>{k}</code>
              </span>
            ))}
            . Delete them on the Secrets tab; they remain a shareable
            credential until you do.
          </div>
        )}

        {/* Profiles this build cannot read (an unknown protocol or credential
            source, written by a newer client): never listed or launched, but
            kept on every save (`profilesForWrite`). Said once, so their
            absence from the list is not a mystery. */}
        {unsupportedProfiles.length > 0 && (
          <div
            className="rounded border border-[var(--color-border)] bg-[var(--color-surface-hover)] text-[var(--color-text-muted)] px-3 py-2 text-sm"
            role="note"
          >
            <strong className="text-[var(--color-text)]">
              {unsupportedProfiles.length === 1
                ? "1 profile uses an unsupported protocol or credential source."
                : `${unsupportedProfiles.length} profiles use an unsupported protocol or credential source.`}
            </strong>{" "}
            {unsupportedProfiles.length === 1 ? "It was" : "They were"} saved by a newer
            version of this app. {unsupportedProfiles.length === 1 ? "It is" : "They are"} kept
            unchanged when you edit this list, but cannot be shown or launched here
            — update the desktop app to use {unsupportedProfiles.length === 1 ? "it" : "them"}.
          </div>
        )}

        {/* One notice for both access gates — they very often apply
            together (a share that grants connect but not write), and two
            stacked boxes saying what you can't do buried the profile list
            they were describing. */}
        {(readOnly || connectOnly) && (
          <div className="rounded border border-[var(--color-border)] bg-[var(--color-surface-hover)] text-[var(--color-text-muted)] px-3 py-2 text-sm">
            <strong className="text-[var(--color-text)]">
              {readOnly && connectOnly
                ? "Limited access."
                : readOnly
                  ? "Read-only access."
                  : "Connect-only access."}
            </strong>{" "}
            {readOnly && (
              <>You can't add, edit, or delete profiles here.{connectOnly ? " " : ""}</>
            )}
            {connectOnly && !brokeredByPolicy && (
              <>
                This resource's stored credentials aren't visible to you, and
                its transport doesn't route through a bastion, so nothing here
                can be launched — a direct dial would resolve the credential
                onto this machine.
              </>
            )}
            {connectOnly && brokeredByPolicy && (
              <>
                This resource's stored credentials aren't visible to you, but
                its transport brokers every session through a bastion, so
                BastionVault resolves the credential server-side and you can
                still connect.
              </>
            )}
          </div>
        )}

        {offersShellProtocols && !osType && (
          <div className="rounded border border-yellow-700 bg-yellow-950/40 text-yellow-200 px-3 py-2 text-sm">
            Set <strong>OS Type</strong> on this resource (Info tab) so
            the Connect button knows which protocol to dispatch.
          </div>
        )}
        {offersShellProtocols && osType && !osTypeProtocol && (
          <div className="rounded border border-yellow-700 bg-yellow-950/40 text-yellow-200 px-3 py-2 text-sm">
            <code>os_type = {osType}</code> — Connect is disabled for
            this OS type. Profiles can still be saved for future use.
          </div>
        )}

        {profiles.length === 0 && (
          <p className="text-sm text-[var(--color-text-muted)]">
            No profiles configured yet.
          </p>
        )}

        <div className="space-y-2">
          {profiles.map((p) => (
            <div
              key={p.id}
              className="flex items-start justify-between gap-3 rounded border border-[var(--color-border)] bg-[var(--color-surface-2)] px-3 py-2"
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <strong className="truncate">{p.name}</strong>
                  <Badge label={p.protocol.toUpperCase()} />
                  {p.is_default && (
                    <Badge label="DEFAULT" variant="success" />
                  )}
                </div>
                {p.protocol === "web" ? (
                  <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-0.5 text-xs text-[var(--color-text-muted)] mt-1">
                    <dt>start</dt>
                    <dd className="font-mono break-all min-w-0">{p.web?.start_url || "—"}</dd>
                    <dt>login</dt>
                    <dd className="font-mono">{p.web?.login_mode ?? "—"}</dd>
                    {p.web?.login_mode === "http-auth" && (
                      <>
                        <dt>cred</dt>
                        <dd className="font-mono min-w-0 truncate">
                          {describeCredentialSource(p.credential_source)}
                        </dd>
                      </>
                    )}
                    {p.web?.login_mode === "form" && (
                      <>
                        <dt>cred</dt>
                        <dd className="font-mono min-w-0 truncate">
                          {describeCredentialSource(p.credential_source)}
                        </dd>
                        <dt>recipe</dt>
                        <dd className="font-mono">
                          {p.web.recipe
                            ? p.web.recipe.steps === "auto"
                              ? "heuristic"
                              : `${p.web.recipe.steps.length} step${p.web.recipe.steps.length === 1 ? "" : "s"}${p.web.recipe.vendor ? ` (${p.web.recipe.vendor})` : ""}`
                            : "—"}
                        </dd>
                      </>
                    )}
                    {(p.web?.allowed_origins?.length ?? 0) > 0 && (
                      <>
                        <dt>also</dt>
                        <dd className="font-mono break-all min-w-0">
                          {p.web?.allowed_origins.join(", ")}
                        </dd>
                      </>
                    )}
                  </dl>
                ) : (
                  <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-0.5 text-xs text-[var(--color-text-muted)] mt-1">
                    <dt>target</dt>
                    <dd className="font-mono break-all">
                      {p.target_host || (resource["hostname"] as string) || (resource["ip_address"] as string) || "—"}
                      :
                      {p.target_port ?? defaultPort(p.protocol)}
                    </dd>
                    <dt>user</dt>
                    <dd className="font-mono">
                      {p.credential_source.kind === "provider" ? "(the picked account's)" : p.username || "(default)"}
                    </dd>
                    <dt>cred</dt>
                    <dd className="font-mono">{describeCredentialSource(p.credential_source)}</dd>
                  </dl>
                )}
              </div>
              <div className="flex flex-col gap-1 shrink-0">
                {launchableProfiles.some((lp) => lp.id === p.id) ? (
                  <Button
                    size="sm"
                    onClick={() => handleConnect(p)}
                    disabled={connecting !== null}
                    loading={connecting === p.id}
                    title={
                      p.credential_source.kind === "pki" && p.protocol === "rdp"
                        ? "PKI + RDP: vault-issued cert wraps as a synthetic PIV smartcard for CredSSP / NLA negotiation."
                        : p.credential_source.kind === "pki"
                          ? "PKI + SSH: fresh leaf cert issued per session; SSH uses the private_key as a russh credential."
                          : p.protocol === "rdp"
                            ? "RDP: Standard Security with password, or NLA / CredSSP smartcard with PKI."
                            : p.protocol === "sftp"
                              ? "SFTP: opens a dual-pane file transfer window (this computer \u2194 the resource). Direct connections only."
                              : p.protocol === "smb"
                                ? "SMB: opens the dual-pane file transfer window on a Windows / Samba share (signed SMB2/3). Direct connections only."
                                : undefined
                    }
                  >
                    {connecting === p.id ? "Connecting…" : "Connect"}
                  </Button>
                ) : (
                  <Button
                    size="sm"
                    disabled
                    title={
                      // Distinguish "this client can't drive that combination
                      // yet" from "your access won't allow this dial" — the
                      // old blanket phase message misattributed the latter.
                      !protocols.includes(p.protocol)
                        ? `This resource type doesn't offer ${p.protocol.toUpperCase()} Connect (Settings → Resource Types).`
                        : connectOnly && isLaunchableProfile(p)
                        ? brokeredByPolicy
                          ? "This resource brokers through a bastion, but BastionVault can't resolve this credential source server-side (only stored secrets and SSH-engine mints, over SSH). Launching it would resolve the credential onto this machine, which your connect-only access doesn't allow."
                          : "Direct-dial profile: launching it would resolve the credential onto this machine, which your connect-only access doesn't allow."
                        : "Connect for this combination ships in a later phase"
                    }
                  >
                    Connect
                  </Button>
                )}
                {!p.is_default && (
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => handleSetDefault(p)}
                    disabled={readOnly}
                    title={
                      readOnly
                        ? readOnlyTitle
                        : "Make this the profile the one-click Connect launches"
                    }
                  >
                    Set default
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => setEditTarget(p)}
                  disabled={readOnly}
                  title={readOnly ? readOnlyTitle : undefined}
                >
                  Edit
                </Button>
                <Button
                  size="sm"
                  variant="danger"
                  onClick={() => setConfirmDelete(p)}
                  disabled={readOnly}
                  title={readOnly ? readOnlyTitle : undefined}
                >
                  Delete
                </Button>
              </div>
            </div>
          ))}
        </div>

        {offersShellProtocols &&
          launchableProfiles.length === 0 &&
          profiles.length > 0 &&
          // When connect-only is what's blocking every profile, the notice
          // above already said so — repeating the phase roadmap here reads
          // as the reason, and it isn't.
          !(connectOnly && profiles.some(isLaunchableProfile)) && (
            <p className="text-xs text-[var(--color-text-muted)]">
              Connect launches today for SSH+Secret and RDP+Secret
              profiles. LDAP / SSH-engine / PKI credential sources
              land in Phases 5–6.
            </p>
          )}

        <RecentSessionsList resource={resource} />

        {offersShellProtocols && (
          <p className="text-xs text-[var(--color-text-muted)]">
            Connect launches an in-app session window for SSH × {"{"}
            Secret, LDAP, PKI{"}"} (xterm.js + russh) and RDP × {"{"}
            Secret, LDAP, PKI{"}"} (canvas + ironrdp). RDP+PKI
            negotiates CredSSP smartcard auth via sspi-rs's PIV
            emulator using the vault-issued cert + key. The SSH
            secret-engine source remains pending its own follow-up.
          </p>
        )}
        {protocols.includes("web") && (
          <p className="text-xs text-[var(--color-text-muted)]">
            Web profiles open the application in a separate, isolated
            BastionVault window: a private browsing store discarded when the
            window closes, navigation limited to the profile&rsquo;s origins,
            and no access to the vault. The <strong>open</strong> login mode
            releases no credential &mdash; you, or the application&rsquo;s
            own single sign-on, log in. The <strong>form</strong> login mode
            signs in for you from a recipe, once the resource&rsquo;s type has
            been opted in under Settings &rarr; Resource Types.
          </p>
        )}
      </div>

      {(creating || editTarget) && (
        <ConnectionProfileEditor
          open
          resource={resource}
          protocols={protocols}
          existing={editTarget}
          onClose={() => {
            setCreating(false);
            setEditTarget(null);
          }}
          onSave={handleSaveProfile}
          toast={toast}
        />
      )}

      <ConfirmModal
        open={confirmDelete !== null}
        onClose={() => setConfirmDelete(null)}
        onConfirm={() => confirmDelete && handleDeleteProfile(confirmDelete)}
        title="Delete connection profile"
        message={`Delete profile "${confirmDelete?.name}"? Resource secrets and the resource itself stay intact.`}
        variant="danger"
      />

      {operatorPrompt && (
        <OperatorBindPrompt
          profile={operatorPrompt}
          onCancel={() => setOperatorPrompt(null)}
          onSubmit={async (oc) => {
            const p = operatorPrompt;
            setOperatorPrompt(null);
            await runConnect(p, oc);
          }}
        />
      )}

      {providerPicker}
      {mfaPrompt}
    </Card>
  );
}

/**
 * Inline modal for the LDAP operator-bind credential source. The
 * operator types user + password; we forward both to the host's
 * session-open command. Credentials never persist anywhere — the
 * modal closes on submit and the typed password lives only as
 * long as the request to the host.
 */
function OperatorBindPrompt({
  profile,
  onCancel,
  onSubmit,
}: {
  profile: ConnectionProfile;
  onCancel: () => void;
  onSubmit: (oc: { username: string; password: string }) => Promise<void>;
}) {
  // For the RDP default-account source the login user is the connecting
  // operator's Windows default account, resolved server-side; only the
  // password is collected here (a username field would be ignored).
  const isDefaultAccount = profile.credential_source.kind === "default-account";
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const canSubmit =
    !submitting && password.length > 0 && (isDefaultAccount || username.length > 0);

  async function handleSubmit() {
    if (!canSubmit) return;
    setSubmitting(true);
    try {
      await onSubmit({ username, password });
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Modal
      open
      onClose={onCancel}
      title={
        isDefaultAccount
          ? `Account password · ${profile.name}`
          : `LDAP credentials · ${profile.name}`
      }
      size="sm"
      actions={
        <>
          <Button variant="ghost" onClick={onCancel} disabled={submitting}>
            Cancel
          </Button>
          <Button onClick={handleSubmit} disabled={!canSubmit}>
            {submitting ? "Connecting…" : "Connect"}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        {isDefaultAccount ? (
          <p className="text-xs text-[var(--color-text-muted)]">
            This session logs in as your <strong>Windows default account</strong>{" "}
            (set under Users → Edit User → Default Resource Account). Enter its
            password — it is not persisted on this profile.
          </p>
        ) : (
          <p className="text-xs text-[var(--color-text-muted)]">
            Enter the LDAP / Active Directory credentials to bind with
            for this session. Accepts plain <code>user</code>,{" "}
            <code>DOMAIN\\user</code>, or <code>user@realm</code> — the
            host parses the domain part for the RDP CredSSP slot.
            Credentials are not persisted on this profile.
          </p>
        )}
        {!isDefaultAccount && (
          <Input
            label="Username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="DOMAIN\\alice"
            autoFocus
          />
        )}
        <Input
          label="Password"
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoFocus={isDefaultAccount}
        />
      </div>
    </Modal>
  );
}

/**
 * Last 10 sessions on this resource. Persisted in the resource's
 * `recent_sessions` field by the host's `record_recent_session`
 * helper after every successful `session_open_*`. Read-only here
 * — the operator's primary use case is "connect to the same one
 * again" via the profile button list above.
 */
function RecentSessionsList({ resource }: { resource: ResourceMetadata }) {
  const raw = (resource as Record<string, unknown>)["recent_sessions"];
  if (!Array.isArray(raw) || raw.length === 0) {
    return null;
  }
  const entries: RecentSession[] = (raw as unknown[])
    .filter(
      (e): e is RecentSession =>
        typeof e === "object" &&
        e !== null &&
        typeof (e as RecentSession).ts === "string" &&
        typeof (e as RecentSession).profile_name === "string",
    );
  if (entries.length === 0) return null;
  return (
    <details className="text-xs">
      <summary className="cursor-pointer text-[var(--color-text-muted)] select-none">
        Recently connected ({entries.length})
      </summary>
      <ul className="mt-2 space-y-1">
        {entries.map((e, i) => (
          <li
            key={`${e.ts}-${i}`}
            className="flex items-center gap-2 text-[var(--color-text-muted)]"
          >
            <span className="font-mono">{e.ts.replace("T", " ").replace("Z", "")}</span>
            <Badge label={e.protocol.toUpperCase()} />
            <span>via</span>
            <strong className="text-[var(--color-text)]">{e.profile_name}</strong>
            <span>by</span>
            {e.user && e.user !== e.actor && (
              <strong className="text-[var(--color-text)]">{e.user}</strong>
            )}
            <span className="font-mono min-w-0 truncate" title={e.actor}>
              {e.user && e.user !== e.actor ? `(${e.actor})` : e.actor}
            </span>
          </li>
        ))}
      </ul>
    </details>
  );
}

function describeCredentialSource(c: CredentialSource): string {
  switch (c.kind) {
    case "secret":
      return c.secret_id ? `secret • ${c.secret_id}` : "secret • (not set)";
    case "ldap":
      return `ldap • ${c.ldap_mount} (${c.bind_mode})`;
    case "ssh-engine":
      return `ssh-engine • ${c.ssh_mount}role=${c.ssh_role} (${c.mode})`;
    case "pki":
      return `pki • ${c.pki_mount} role=${c.pki_role}`;
    case "default-account":
      return c.ssh_mount
        ? `default-account • ${c.ssh_mount}role=${c.ssh_role ?? ""} (${c.mode ?? "ca"})`
        : "default-account • connecting user";
    case "fido2":
      return "fido2 • connecting user's security key";
    case "none":
      return "none • no credential released";
    case "provider":
      return c.provider ? `provider • ${c.provider} (picked at connect)` : "provider • (not set)";
  }
}

/**
 * Profile editor modal. Phase 2 implements the **Secret** source
 * fully; the other three sources show a stub panel pointing at the
 * spec until their phases ship.
 */
export function ConnectionProfileEditor({
  open,
  resource,
  protocols,
  existing,
  onClose,
  onSave,
  toast,
}: {
  open: boolean;
  resource: ResourceMetadata;
  /** Protocols the resource's type offers; the Protocol select is limited
   *  to these (plus the edited profile's own, so editing never silently
   *  rewrites it). */
  protocols: ConnectProtocol[];
  existing: ConnectionProfile | null;
  onClose: () => void;
  onSave: (p: ConnectionProfile) => Promise<void>;
  toast: (type: "success" | "error" | "info", msg: string) => void;
}) {
  const osType = String(resource["os_type"] ?? "");
  const fallbackProtocol = protocolForOsType(osType) ?? "ssh";
  const resourceUrl = typeof resource["url"] === "string" ? (resource["url"] as string) : "";
  const [profile, setProfile] = useState<ConnectionProfile>(() => {
    if (existing) return existing;
    // A new profile starts on the protocol the OS type maps to when the
    // type offers it, else on the first protocol the type offers.
    if (protocols.includes(fallbackProtocol)) return blankProfile(osType);
    if (protocols[0] === "web") return blankWebProfile(resourceUrl);
    if (protocols[0]) return { ...blankProfile(osType), protocol: protocols[0] };
    return blankProfile(osType);
  });
  const [secretCandidates, setSecretCandidates] = useState<Array<{
    value: string;
    label: string;
  }>>([]);
  const [loadingSecrets, setLoadingSecrets] = useState(false);
  // Approved credential providers (features/self-accounts.md §6), offered
  // as `provider` sources for the protocols each one declares.
  const {
    providers: credentialProviders,
    loaded: providersLoaded,
    error: providersError,
  } = useCredentialProviders(open);
  // Resolved effective SSH login class for this resource. When
  // `brokered`, the editor forces the SSH-engine source and disables the
  // static/secret options (the host enforces the same on connect +
  // attach). Defaults to `shared-credential` if the broker policy is
  // unset or unavailable.
  const [loginClass, setLoginClass] = useState<EffectiveLoginClass | null>(null);

  useEffect(() => {
    if (!open) return;
    let cancel = false;
    (async () => {
      try {
        const lc = await resourceLoginClass(String(resource.name));
        if (cancel) return;
        setLoginClass(lc);
        // Pre-select the SSH-engine source for a brokered SSH profile that
        // still carries a static-capable source (e.g. a freshly-blanked
        // profile or one migrated from shared-credential).
        if (lc.login_class === "brokered") {
          setProfile((p) =>
            isSshTransport(p.protocol) && p.credential_source.kind !== "ssh-engine"
              ? {
                  ...p,
                  credential_source: {
                    kind: "ssh-engine",
                    ssh_mount: "",
                    ssh_role: "",
                    mode: "ca",
                  },
                }
              : p,
          );
        }
      } catch {
        // Non-fatal: default to unrestricted. The host still enforces
        // brokered rules on connect / attach.
        if (!cancel) setLoginClass(null);
      }
    })();
    return () => {
      cancel = true;
    };
  }, [open, resource.name]);

  const brokeredSsh =
    loginClass?.login_class === "brokered" && isSshTransport(profile.protocol);
  const credGate = loginClassGate(
    isSshTransport(profile.protocol) ? loginClass?.login_class : undefined,
  );

  // Reload the candidate list of credential-shaped resource secrets
  // every time the editor opens. We don't try to filter to "only
  // credential-shaped" client-side — the read+detect would require
  // a fetch per secret. Instead the dropdown lists every secret;
  // the operator picks one and the runtime path validates the
  // shape on the actual connect.
  useEffect(() => {
    if (!open) return;
    let cancel = false;
    setLoadingSecrets(true);
    (async () => {
      try {
        const out = await api.listResourceSecrets(String(resource.name));
        if (cancel) return;
        const cands = (out.keys ?? []).map((k) => ({ value: k, label: k }));
        setSecretCandidates(cands);
      } catch (e: unknown) {
        if (!cancel) toast("error", extractError(e));
      } finally {
        if (!cancel) setLoadingSecrets(false);
      }
    })();
    return () => {
      cancel = true;
    };
  }, [open, resource.name, toast]);

  function update<K extends keyof ConnectionProfile>(k: K, v: ConnectionProfile[K]) {
    setProfile((p) => ({ ...p, [k]: v }));
  }

  function updateCredentialSource(s: CredentialSource) {
    setProfile((p) => ({ ...p, credential_source: s }));
  }

  function handleCredKindChange(kind: CredentialSource["kind"]) {
    // `blankCredentialSource` is exhaustive over the union, so a new kind
    // can't reach the dropdown without a state shape to switch to.
    updateCredentialSource(blankCredentialSource(kind));
  }

  // The source select's value is the kind, or `provider:<name>` for a
  // credential provider (one option per approved provider).
  function handleCredSelect(value: string) {
    const provider = parseProviderOption(value);
    if (provider !== null) {
      // The released account's login name is authoritative, so a provider
      // profile carries no username of its own.
      setProfile((p) => {
        const next: ConnectionProfile = { ...p, credential_source: { kind: "provider", provider } };
        delete next.username;
        return next;
      });
      return;
    }
    handleCredKindChange(value as CredentialSource["kind"]);
  }

  // Switching to or from `web` swaps the whole shape (a web profile has no
  // target, user or credential, an SSH/RDP one has no `web` block); only
  // the identity and the MFA flag carry over. SSH ↔ RDP keeps today's
  // behaviour of changing the protocol alone.
  function handleProtocolChange(next: SessionProtocol) {
    setProfile((p) => {
      if (p.protocol === next) return p;
      const keep = {
        id: p.id,
        name: p.name,
        is_default: p.is_default,
        require_mfa: p.require_mfa,
      };
      if (next === "web") return { ...blankWebProfile(resourceUrl), ...keep };
      const base: ConnectionProfile = p.protocol === "web" ? { ...blankProfile(osType), ...keep } : { ...p };
      if (next === "smb") {
        // NTLM needs a username and a password: keep a source that gives
        // both, else start from an empty resource secret. No host key.
        const credential_source = SMB_CREDENTIAL_SOURCES.includes(base.credential_source.kind)
          ? base.credential_source
          : blankCredentialSource("secret");
        const next_: ConnectionProfile = { ...base, protocol: "smb", credential_source, share: base.share ?? "" };
        delete next_.host_key_pin;
        return next_;
      }
      // The SMB-only fields do not travel to another protocol.
      const out: ConnectionProfile = { ...base, protocol: next };
      delete out.share;
      delete out.domain;
      return out;
    });
  }

  const protocolOptions = (["ssh", "sftp", "smb", "rdp", "web"] as const)
    .filter((p) => protocols.includes(p) || p === profile.protocol || p === existing?.protocol)
    .map((p) => ({
      value: p,
      label:
        p === "web"
          ? "Web"
          : p === "sftp"
            ? "SFTP (file transfer)"
            : p === "smb"
              ? "SMB (file share)"
              : p.toUpperCase(),
    }));

  // Unparseable text in the recipe's JSON view holds Save: the profile
  // keeps the last valid recipe meanwhile, which would silently save the
  // wrong thing.
  const [recipeTextError, setRecipeTextError] = useState<string | null>(null);

  // Trust-on-first-use host-key fetch: probes the target from this machine
  // and fills the pin field; the operator reviews it before saving.
  const [pinProbe, setPinProbe] = useState<
    | { kind: "idle" }
    | { kind: "loading" }
    | { kind: "error"; message: string }
    | { kind: "done"; target: string }
  >({ kind: "idle" });
  const probeHost = (
    profile.target_host?.trim() ||
    (resource["hostname"] as string) ||
    (resource["ip_address"] as string) ||
    ""
  ).trim();
  const probePort = profile.target_port ?? defaultPort(profile.protocol);
  async function fetchHostKeyPin() {
    setPinProbe({ kind: "loading" });
    try {
      const fp = await api.sshProbeHostKey(probeHost, probePort);
      setProfile((p) => ({ ...p, host_key_pin: fp }));
      setPinProbe({ kind: "done", target: `${probeHost}:${probePort}` });
    } catch (e: unknown) {
      setPinProbe({ kind: "error", message: extractError(e) });
    }
  }
  const validationError =
    (profile.protocol === "web" ? recipeTextError : null) ??
    validateProfile(profile) ??
    validateProfileForLoginClass(
      profile,
      // SMB is refused on a brokered resource (features/smb-connect.md).
      isSshTransport(profile.protocol) || profile.protocol === "smb" ? loginClass?.login_class : undefined,
    );
  const canSave = validationError === null;

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={existing ? `Edit profile · ${existing.name}` : "Add connection profile"}
      size="lg"
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button disabled={!canSave} onClick={() => onSave(profile)}>
            Save
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="grid grid-cols-2 gap-3">
          <Input
            label="Profile name"
            value={profile.name}
            onChange={(e) => update("name", e.target.value)}
            placeholder="Default"
          />
          <Select
            label="Protocol"
            value={profile.protocol}
            onChange={(e) =>
              handleProtocolChange(e.target.value as SessionProtocol)
            }
            options={protocolOptions}
          />
        </div>
        {profile.protocol === "web" && (
          <>
            <WebProfileFields
              web={
                profile.web ?? {
                  start_url: resourceUrl,
                  allowed_origins: [],
                  login_mode: "open",
                }
              }
              onChange={(web) => update("web", web)}
              resource={resource as Record<string, unknown>}
              onLoginModeChange={(mode) => setProfile((p) => setWebLoginMode(p, mode))}
              onRecipeTextError={setRecipeTextError}
              credentialSlot={
                profile.web?.login_mode === "form" || profile.web?.login_mode === "http-auth" ? (
                  <WebFormCredentialEditor
                    cs={profile.credential_source}
                    onChange={updateCredentialSource}
                    secretCandidates={secretCandidates}
                    loadingSecrets={loadingSecrets}
                    mode={profile.web.login_mode}
                    providers={credentialProviders}
                    injectsHeaders={(profile.web.recipe?.inject_headers?.length ?? 0) > 0}
                  />
                ) : undefined
              }
            />
            {profile.credential_source.kind === "provider" && (
              <ProviderSourceNotice
                profile={profile}
                providers={credentialProviders}
                loaded={providersLoaded}
                error={providersError}
              />
            )}
            {validationError && (
              <p className="text-xs text-[var(--color-danger)]">{validationError}</p>
            )}
          </>
        )}
        {profile.protocol !== "web" && (
        <>
        {osType && profile.protocol !== fallbackProtocol && (
          <p className="text-xs text-[var(--color-text-muted)]">
            os_type = {osType} normally maps to{" "}
            {fallbackProtocol.toUpperCase()}.
          </p>
        )}

        <div className="grid grid-cols-2 gap-3">
          <Input
            label="Target host (override)"
            value={profile.target_host ?? ""}
            onChange={(e) =>
              update("target_host", e.target.value || undefined)
            }
            placeholder={
              (resource["hostname"] as string) ||
              (resource["ip_address"] as string) ||
              "from resource"
            }
          />
          <Input
            label="Target port (override)"
            type="number"
            value={profile.target_port?.toString() ?? ""}
            onChange={(e) => {
              const n = parseInt(e.target.value, 10);
              update(
                "target_port",
                Number.isFinite(n) && n > 0 ? n : undefined,
              );
            }}
            placeholder={defaultPort(profile.protocol).toString()}
          />
        </div>

        {profile.protocol === "smb" && (
          <div className="grid grid-cols-2 gap-3">
            <Input
              label="Share"
              value={profile.share ?? ""}
              onChange={(e) => update("share", e.target.value)}
              placeholder="files"
              hint="The share name alone (for \\host\files, type files). Required."
            />
            <Input
              label="Domain (optional)"
              value={profile.domain ?? ""}
              onChange={(e) => update("domain", e.target.value || undefined)}
              placeholder="CORP"
              hint="NTLM domain for a bare username. A login that carries its own (CORP\user, user@corp.example) wins."
            />
          </div>
        )}

        {/* A provider profile has no username: the account the operator
            picks at connect supplies it (spec §6 step 6). */}
        {profile.credential_source.kind !== "provider" && (
          <Input
            label="Username"
            value={profile.username ?? ""}
            onChange={(e) => update("username", e.target.value || undefined)}
            placeholder={
              profile.protocol === "rdp" || profile.protocol === "smb" ? "Administrator" : "root"
            }
            hint={
              profile.credential_source.kind === "secret"
                ? "Optional — used only as a fallback if the chosen secret has no `username` field. When the secret carries a username it wins."
                : profile.credential_source.kind === "ldap"
                  ? "Ignored for LDAP — the credential source supplies the username (operator-typed, static-role, or checked-out account)."
                  : "Used as the SSH/RDP login user. PKI client certs don't carry the OS user, so this field is required."
            }
          />
        )}

        <hr className="border-[var(--color-border)]" />

        {brokeredSsh && (
          <div className="rounded-md border border-[var(--color-warning-border,var(--color-border))] bg-[var(--color-warning-bg,transparent)] p-2 text-xs">
            <strong>Brokered resource</strong> — {loginClass && loginClassChipLabel(loginClass)}.
            Every SSH login is minted per-connect from the SSH engine; a static
            credential cannot be attached. The credential source is locked to
            the SSH secret engine.
          </div>
        )}

        <Select
          label="Credential source"
          value={credentialSourceSelectValue(profile.credential_source)}
          disabled={brokeredSsh}
          onChange={(e) => handleCredSelect(e.target.value)}
          options={[
            ...(
              [
                { value: "secret", label: "Resource secret" },
                { value: "ldap", label: "LDAP / Active Directory" },
                { value: "ssh-engine", label: "SSH secret engine (CA-signed cert / OTP)" },
                { value: "pki", label: "PKI client cert (SSH publickey / RDP CredSSP smartcard)" },
                { value: "default-account", label: "Connecting user's default account" },
                { value: "fido2", label: "Connecting user's FIDO2 security key" },
              ] as { value: CredentialSource["kind"]; label: string }[]
            )
              .filter((o) => credGate.allowedKinds.includes(o.value))
              // FIDO2 authenticates SSH only; RDP has no equivalent method.
              .filter((o) => o.value !== "fido2" || isSshTransport(profile.protocol))
              // SMB (NTLM) takes a username and a password only.
              .filter((o) => profile.protocol !== "smb" || SMB_CREDENTIAL_SOURCES.includes(o.value)),
            // Approved credential providers for this protocol, by their
            // display name; a brokered SSH resource allows none.
            ...(credGate.allowedKinds.includes("provider")
              ? providerSourceOptions(credentialProviders, profile.protocol, profile.credential_source)
              : []),
          ]}
        />

        {profile.credential_source.kind === "secret" ? (
          <div className="space-y-2">
            <Select
              label="Resource secret"
              value={profile.credential_source.secret_id}
              onChange={(e) =>
                updateCredentialSource({
                  kind: "secret",
                  secret_id: e.target.value,
                })
              }
              options={[
                { value: "", label: loadingSecrets ? "Loading…" : "(pick a secret)" },
                ...secretCandidates,
              ]}
            />
            <p className="text-xs text-[var(--color-text-muted)]">
              Pick a credential-shaped secret (<code>username</code> +{" "}
              <code>password</code> and/or <code>private_key</code>). Plain
              key/value secrets work too — extra fields are ignored at
              connect time.
            </p>
            {profile.credential_source.secret_id ? (
              <CredentialSecretInspector
                resourceName={String(resource.name)}
                secretId={profile.credential_source.secret_id}
              />
            ) : null}
          </div>
        ) : profile.credential_source.kind === "ldap" ? (
          <LdapCredentialEditor
            cs={profile.credential_source}
            onChange={updateCredentialSource}
          />
        ) : profile.credential_source.kind === "pki" ? (
          <PkiCredentialEditor
            cs={profile.credential_source}
            onChange={updateCredentialSource}
            protocol={profile.protocol}
          />
        ) : profile.credential_source.kind === "default-account" ? (
          <DefaultAccountCredentialEditor
            cs={profile.credential_source}
            onChange={updateCredentialSource}
            protocol={profile.protocol}
          />
        ) : profile.credential_source.kind === "fido2" ? (
          <SecurityKeyCredentialEditor />
        ) : profile.credential_source.kind === "ssh-engine" ? (
          <SshEngineCredentialEditor
            cs={profile.credential_source}
            onChange={updateCredentialSource}
          />
        ) : profile.credential_source.kind === "provider" ? (
          <ProviderSourceNotice
            profile={profile}
            providers={credentialProviders}
            loaded={providersLoaded}
            error={providersError}
          />
        ) : null}

        {validationError && (
          <p className="text-xs text-[var(--color-danger)]">{validationError}</p>
        )}

        <hr className="border-[var(--color-border)]" />

        {profile.protocol === "smb" ? (
          <p className="text-xs text-[var(--color-text-muted)]">
            SMB has no host key to pin. The connection requires SMB message signing (SMB2/3, NTLM), and a guest or
            anonymous login is refused, so a server that cannot verify this account&rsquo;s password is never used.
          </p>
        ) : (
          <Input
            label="Host-key pin (optional)"
            value={profile.host_key_pin ?? ""}
            onChange={(e) =>
              update("host_key_pin", e.target.value || undefined)
            }
            placeholder={
              isSshTransport(profile.protocol)
                ? "SHA256:abc123…"
                : "RDP cert thumbprint"
            }
            hint="Leave empty for TOFU on first connect. The session window will surface the observed fingerprint so you can pin it on the next save."
          />
        )}
        {isSshTransport(profile.protocol) && (
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => void fetchHostKeyPin()}
              disabled={!probeHost || pinProbe.kind === "loading"}
              loading={pinProbe.kind === "loading"}
            >
              Fetch host key from target
            </Button>
            {!probeHost && (
              <span className="text-xs text-[var(--color-text-muted)]">Needs a target host.</span>
            )}
            {pinProbe.kind === "error" && (
              <span role="alert" className="text-xs text-[var(--color-danger)] min-w-0 break-words">
                {pinProbe.message}
              </span>
            )}
            {pinProbe.kind === "done" && (
              <span className="text-xs text-[var(--color-text-muted)] min-w-0 break-words">
                Trust on first use: this is the key that answered at{" "}
                <span className="font-mono">{pinProbe.target}</span> from this computer just now. Compare it with
                the server&rsquo;s own fingerprint before saving.
              </span>
            )}
          </div>
        )}
        </>
        )}

        <hr className="border-[var(--color-border)]" />

        {(isSshTransport(profile.protocol) || profile.protocol === "web") && (
          <label className="flex items-start gap-2 text-sm" data-testid="agent-access">
            <input
              type="checkbox"
              className="mt-0.5"
              checked={profile.agent_access === "allow"}
              onChange={(e) =>
                update("agent_access", e.target.checked ? "allow" : undefined)
              }
            />
            <span>
              <span className="font-medium">Allow MCP agent sessions</span>
              <span className="block text-xs text-[var(--color-text-muted)]">
                Lets a paired AI assistant run commands through this profile.
                Also needs the resource type&rsquo;s <em>MCP agent sessions</em>{" "}
                set to Allow and the assistant paired with brokered sessions.
                {isSshTransport(profile.protocol) &&
                  " An SSH profile also needs a host-key pin above and a stored-secret or SSH-CA credential; the server refuses the save otherwise."}
              </span>
            </span>
          </label>
        )}

        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-0.5"
            checked={profile.require_mfa ?? false}
            onChange={(e) =>
              update("require_mfa", e.target.checked ? true : undefined)
            }
          />
          <span>
            <span className="font-medium">Require MFA re-validation</span>
            <span className="block text-xs text-[var(--color-text-muted)]">
              Before this session opens, the connecting operator must re-prove
              a second factor &mdash; a TOTP code or their security key,
              whichever they have enrolled. The check runs server-side against
              their own account, so a modified client can&rsquo;t skip it.
              Operators with no second factor on file are refused.
            </span>
            {(profile.require_mfa ?? false) && (
              <span className="mt-1 block text-xs text-[var(--color-text-muted)]">
                <strong className="text-[var(--color-text)]">Scope:</strong>{" "}
                on a bastion-brokered profile this is a hard control &mdash; no
                factor, no session. On a direct profile it is a prompt and an
                audit record: an operator who can <em>read</em> this
                resource&rsquo;s secret can always bypass BastionVault and dial
                the target themselves. Pair it with connect-only access or the
                Rustion transport when you need it enforced.
              </span>
            )}
          </span>
        </label>

        {profile.protocol === "rdp" && (
          <label className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-0.5"
              checked={profile.rdp_aggressive_performance ?? false}
              onChange={(e) =>
                update(
                  "rdp_aggressive_performance",
                  e.target.checked ? true : undefined,
                )
              }
            />
            <span>
              <span className="font-medium">Aggressive performance flags</span>
              <span className="block text-xs text-[var(--color-text-muted)]">
                Tells the server to disable wallpaper, theming, cursor shadow,
                and animated cursors. Cuts repaint bandwidth substantially on
                slow links; the remote desktop looks blander. Off by default.
              </span>
            </span>
          </label>
        )}

        {profile.protocol === "rdp" && (
          <label className="flex flex-col gap-1 text-sm">
            <span className="font-medium">Clipboard redirection</span>
            <select
              className="rounded border border-[var(--color-border)] bg-[var(--color-surface)] px-2 py-1 text-sm"
              value={profile.rdp_clipboard ?? "bidirectional"}
              onChange={(e) =>
                update(
                  "rdp_clipboard",
                  e.target.value === "bidirectional"
                    ? undefined
                    : (e.target.value as RdpClipboardDirection),
                )
              }
            >
              <option value="bidirectional">Both directions (default)</option>
              <option value="host-to-session">
                Host → session only (paste into the target)
              </option>
              <option value="session-to-host">
                Session → host only (copy out of the target)
              </option>
              <option value="off">Off (no clipboard channel)</option>
            </select>
            <span className="text-xs text-[var(--color-text-muted)]">
              Ctrl+C on one side, paste on the other. On in both directions
              unless this resource says otherwise, because an operator who
              cannot paste a command or carry an error message back out
              routes around the bastion. Narrow it where the target warrants
              it: &ldquo;session → host&rdquo; is an egress path for anything
              the operator can see on the target, &ldquo;host → session&rdquo;
              an ingress path into it, and &ldquo;off&rdquo; attaches no
              channel at all. Carries text (capped at 1&nbsp;MiB) and images
              (capped at 32&nbsp;MiB); every transfer is audited by
              direction, kind and size, and content is never logged. An
              administrator&rsquo;s Rustion policy tier can narrow this
              further; nothing here can widen past it.
            </span>
            {(profile.rdp_clipboard ?? "bidirectional") !== "off" && (
              <span className="text-xs text-[var(--color-text-muted)]">
                <strong className="text-[var(--color-text)]">
                  Bastion-brokered sessions:
                </strong>{" "}
                the channel has to survive the bastion hop, which is not yet
                verified. If the counters never report the channel as ready,
                the bastion is not forwarding it.
              </span>
            )}
          </label>
        )}

        {profile.protocol === "rdp" &&
          (profile.rdp_clipboard ?? "bidirectional") !== "off" && (
            <label className="flex flex-col gap-1 text-sm">
              <span className="font-medium">File copy</span>
              <select
                className="rounded border border-[var(--color-border)] bg-[var(--color-surface)] px-2 py-1 text-sm"
                value={profile.rdp_clipboard_files ?? "off"}
                onChange={(e) =>
                  update(
                    "rdp_clipboard_files",
                    e.target.value === "off"
                      ? undefined
                      : (e.target.value as RdpClipboardDirection),
                  )
                }
              >
                <option value="off">Off (default)</option>
                <option value="host-to-session">
                  Host → session only (copy files into the target)
                </option>
                <option value="session-to-host">
                  Session → host only (copy files out of the target)
                </option>
                <option value="bidirectional">Both directions</option>
              </select>
              <span className="text-xs text-[var(--color-text-muted)]">
                Copy files in Explorer or Finder and paste them on the other
                side. Its own switch, off unless this resource needs it: a
                file channel is a far larger egress and ingress path than
                text, so &ldquo;Both directions&rdquo; above does not imply
                it. It only works where the clipboard direction above also
                allows. Files only, no folders; at most 128 files, 256&nbsp;MiB
                each and 1&nbsp;GiB per copy, refused whole when over. Files
                copied out land in a private folder that is deleted when the
                session closes &mdash; paste them before you disconnect.
                File names and contents are never logged; transfers are
                audited by size.
              </span>
            </label>
          )}
      </div>
    </Modal>
  );
}

/**
 * Inspector that reads the chosen secret and reports whether it
 * looks credential-shaped. Surfaces a friendly "this secret looks
 * like a credential" / "this secret doesn't look like a credential"
 * line so the operator gets immediate feedback before saving.
 */
function CredentialSecretInspector({
  resourceName,
  secretId,
}: {
  resourceName: string;
  secretId: string;
}) {
  const [shape, setShape] = useState<"loading" | "credential" | "kv" | "error">(
    "loading",
  );
  const [detail, setDetail] = useState<string>("");

  useEffect(() => {
    let cancel = false;
    setShape("loading");
    (async () => {
      try {
        const out = await api.readResourceSecret(resourceName, secretId);
        if (cancel) return;
        const s = detectSecretShape(
          (out.data ?? {}) as Record<string, unknown>,
        );
        if (s.kind === "credential") {
          setShape("credential");
          setDetail(
            `username = ${s.username || "(empty)"}; ` +
              [
                s.has_password ? "password" : null,
                s.has_private_key ? "private_key" : null,
              ]
                .filter((x) => x !== null)
                .join(" + "),
          );
        } else {
          setShape("kv");
          setDetail(
            s.keys.length
              ? `keys: ${s.keys.join(", ")}`
              : "(no keys)",
          );
        }
      } catch (e: unknown) {
        if (!cancel) {
          setShape("error");
          setDetail(extractError(e));
        }
      }
    })();
    return () => {
      cancel = true;
    };
  }, [resourceName, secretId]);

  if (shape === "loading") {
    return <p className="text-xs text-[var(--color-text-muted)]">Inspecting secret…</p>;
  }
  if (shape === "error") {
    return (
      <p className="text-xs text-[var(--color-danger)]">
        Couldn't read the secret: {detail}
      </p>
    );
  }
  if (shape === "credential") {
    return (
      <div className="rounded border border-green-700 bg-green-950/40 px-3 py-2 text-xs text-green-200">
        Credential-shaped. <span className="font-mono">{detail}</span>
      </div>
    );
  }
  return (
    <div className="rounded border border-yellow-700 bg-yellow-950/40 px-3 py-2 text-xs text-yellow-200">
      Generic key/value secret — Connect will look for{" "}
      <code>username</code> + <code>password</code> /{" "}
      <code>private_key</code> at runtime. {detail}
    </div>
  );
}

/**
 * Editor for LDAP credential sources. Three sub-modes:
 *   - operator: operator types user+password into a small prompt
 *     at connect time. Profile only stores the mount path.
 *   - static_role: profile points at an LDAP static-role; host
 *     pulls username + password from `ldap/static-cred/<role>` at
 *     connect time.
 *   - library_set: profile points at an LDAP library set; host
 *     calls `library/<set>/check-out` and registers a session-
 *     close hook that runs `library/<set>/check-in`.
 */
function LdapCredentialEditor({
  cs,
  onChange,
  allowOperator = true,
}: {
  cs: Extract<CredentialSource, { kind: "ldap" }>;
  onChange: (s: CredentialSource) => void;
  /** Operator-supplied bind means the operator types the credential, so a
   *  web form login (which releases one) can't use it. */
  allowOperator?: boolean;
}) {
  return (
    <div className="space-y-2">
      <div className="grid grid-cols-2 gap-3">
        <Input
          label="LDAP mount path"
          value={cs.ldap_mount}
          onChange={(e) =>
            onChange({ ...cs, ldap_mount: e.target.value })
          }
          placeholder="openldap/"
          hint="Mount path of the OpenLDAP / AD secret engine on this vault (e.g. `openldap/`)."
        />
        <Select
          label="Bind mode"
          value={cs.bind_mode}
          onChange={(e) =>
            onChange({
              ...cs,
              bind_mode: e.target.value as
                | "operator"
                | "static_role"
                | "library_set",
            })
          }
          options={[
            ...(allowOperator
              ? [{ value: "operator", label: "Operator-supplied (prompt at connect)" }]
              : []),
            { value: "static_role", label: "Vault-managed (static role)" },
            { value: "library_set", label: "Vault-managed (library check-out)" },
          ]}
        />
      </div>
      {cs.bind_mode === "static_role" && (
        <Input
          label="Static role name"
          value={cs.static_role ?? ""}
          onChange={(e) =>
            onChange({ ...cs, static_role: e.target.value || undefined })
          }
          placeholder="db-admin"
          hint="Name of the LDAP static role configured on the bound mount. Connect reads `<mount>/static-cred/<role>` at session-open time."
        />
      )}
      {cs.bind_mode === "library_set" && (
        <Input
          label="Library set name"
          value={cs.library_set ?? ""}
          onChange={(e) =>
            onChange({ ...cs, library_set: e.target.value || undefined })
          }
          placeholder="db-admins"
          hint="Name of the LDAP library set on the bound mount. Connect calls `library/<set>/check-out`; session close runs the matching `check-in`."
        />
      )}
      {cs.bind_mode === "operator" && (
        <p className="text-xs text-[var(--color-text-muted)]">
          The session window will prompt for username + password
          before opening. Credentials are passed straight to the
          SSH/RDP transport — never persisted on this resource.
        </p>
      )}
    </div>
  );
}

/**
 * Editor for the PKI credential source. Issues a fresh client
 * cert from the bound PKI mount at connect time. SSH uses the
 * issued private_key directly; RDP requires the CredSSP smartcard
 * wiring which is still pending — we surface a banner so the
 * operator can pre-stage the profile but not be surprised at
 * connect time.
 */
function PkiCredentialEditor({
  cs,
  onChange,
  protocol,
}: {
  cs: Extract<CredentialSource, { kind: "pki" }>;
  onChange: (s: CredentialSource) => void;
  protocol: SessionProtocol;
}) {
  return (
    <div className="space-y-2">
      <div className="grid grid-cols-2 gap-3">
        <Input
          label="PKI mount path"
          value={cs.pki_mount}
          onChange={(e) =>
            onChange({ ...cs, pki_mount: e.target.value })
          }
          placeholder="pki/"
          hint="Mount path of the PKI engine on this vault (e.g. `pki/`). Connect issues a fresh leaf cert per session via `<mount>/issue/<role>`."
        />
        <Input
          label="PKI role"
          value={cs.pki_role}
          onChange={(e) =>
            onChange({ ...cs, pki_role: e.target.value })
          }
          placeholder="server-auth"
          hint="Role configured on the bound PKI mount. Role TTL caps the per-session cert lifetime."
        />
      </div>
      <Input
        label="Cert TTL (seconds, optional)"
        type="number"
        value={cs.cert_ttl_secs?.toString() ?? ""}
        onChange={(e) => {
          const n = parseInt(e.target.value, 10);
          onChange({
            ...cs,
            cert_ttl_secs: Number.isFinite(n) && n > 0 ? n : undefined,
          });
        }}
        placeholder="(role default)"
        hint="Optional override; clamped to the role's max_ttl by the engine."
      />
      {protocol === "rdp" && (
        <p className="text-xs text-[var(--color-text-muted)]">
          RDP wraps the issued cert as a synthetic PIV smartcard
          via sspi-rs's emulated scard backend, then negotiates
          CredSSP / NLA. The Windows server must have the cert's
          issuing CA enrolled (typically via AD smartcard logon
          policy). The PKI role's <code>max_ttl</code> caps how
          long the per-session cert is valid.
        </p>
      )}
      {isSshTransport(protocol) && (
        <p className="text-xs text-[var(--color-text-muted)]">
          SSH uses the issued <code>private_key</code> directly.
          The cert is delivered alongside (operators using
          x509-cert-auth servers like Tectia drop it on the host;
          everyone else relies on the public key being in
          <code> authorized_keys</code>). Operators get the
          short-lived-cert lifecycle benefit either way.
        </p>
      )}
    </div>
  );
}

/**
 * Editor for the SSH secret-engine credential source. Connect mints a
 * fresh credential per session from the bound SSH engine mount:
 *   - ca:  signs an ephemeral Ed25519 key into a short-lived OpenSSH
 *          user cert via `<mount>/sign/<role>`.
 *   - otp: issues a one-time password via `<mount>/creds/<role>` (the
 *          host must run the Vault SSH OTP helper).
 *   - pqc: signs an ML-DSA-65 cert (requires the server `ssh_pqc`
 *          build). Not launchable from the in-app client yet — russh
 *          can't present a PQC cert — so the profile can be pre-staged
 *          but Connect rejects it with a clear message.
 *
 * Mount + role are populated from the live engine (`ssh_list_mounts` /
 * `ssh_list_roles`); if either call fails (e.g. missing capability) the
 * field falls back to free text so the operator is never blocked.
 */
function SshEngineCredentialEditor({
  cs,
  onChange,
}: {
  cs: Extract<CredentialSource, { kind: "ssh-engine" }>;
  onChange: (s: CredentialSource) => void;
}) {
  // null = not yet loaded or load failed → render a free-text fallback.
  const [mounts, setMounts] = useState<string[] | null>(null);
  const [roles, setRoles] = useState<string[] | null>(null);
  const [rolesLoading, setRolesLoading] = useState(false);

  useEffect(() => {
    let cancelled = false;
    api
      .sshListMounts()
      .then((list) => {
        if (!cancelled) setMounts(list.map((m) => m.path));
      })
      .catch(() => {
        if (!cancelled) setMounts(null);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const mount = cs.ssh_mount.trim();
    if (!mount) {
      setRoles(null);
      return;
    }
    let cancelled = false;
    setRolesLoading(true);
    api
      .sshListRoles(mount)
      .then((list) => {
        if (!cancelled) setRoles(list);
      })
      .catch(() => {
        if (!cancelled) setRoles(null);
      })
      .finally(() => {
        if (!cancelled) setRolesLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [cs.ssh_mount]);

  // Build a Select option list from a loaded list, keeping the current
  // value selectable even when it isn't in the list (stale role, or the
  // operator typed it before the engine had it).
  const optionsWith = (list: string[], current: string) => {
    const values = current && !list.includes(current) ? [current, ...list] : list;
    return values.map((v) => ({ value: v, label: v }));
  };

  return (
    <div className="space-y-2">
      <div className="grid grid-cols-2 gap-3">
        {mounts === null ? (
          <Input
            label="SSH engine mount path"
            value={cs.ssh_mount}
            onChange={(e) => onChange({ ...cs, ssh_mount: e.target.value })}
            placeholder="ssh/"
            hint="Mount path of the SSH secret engine on this vault (e.g. `ssh/`). Connect mints a fresh credential per session."
          />
        ) : (
          <Select
            label="SSH engine mount path"
            value={cs.ssh_mount}
            onChange={(e) =>
              onChange({ ...cs, ssh_mount: e.target.value, ssh_role: "" })
            }
            options={[
              { value: "", label: "(pick a mount)" },
              ...optionsWith(mounts, cs.ssh_mount),
            ]}
          />
        )}
        <Select
          label="Credential mode"
          value={cs.mode}
          onChange={(e) =>
            onChange({ ...cs, mode: e.target.value as "ca" | "otp" | "pqc" })
          }
          options={[
            { value: "ca", label: "CA-signed cert (Ed25519)" },
            { value: "otp", label: "One-time password (OTP)" },
            { value: "pqc", label: "PQC cert (ML-DSA-65)" },
          ]}
        />
      </div>
      {roles === null ? (
        <Input
          label="SSH role"
          value={cs.ssh_role}
          onChange={(e) => onChange({ ...cs, ssh_role: e.target.value })}
          placeholder="default"
          hint={
            cs.ssh_mount.trim()
              ? "Role on the bound SSH mount. Couldn't list roles for this mount — type the role name. Connect uses `<mount>/sign/<role>` (cert) or `<mount>/creds/<role>` (OTP)."
              : "Pick a mount first, then choose the role configured on it."
          }
        />
      ) : (
        <Select
          label="SSH role"
          value={cs.ssh_role}
          onChange={(e) => onChange({ ...cs, ssh_role: e.target.value })}
          options={[
            {
              value: "",
              label: rolesLoading ? "Loading…" : "(pick a role)",
            },
            ...optionsWith(roles, cs.ssh_role),
          ]}
        />
      )}
      {cs.mode === "otp" && (
        <p className="text-xs text-[var(--color-text-muted)]">
          OTP mode issues a one-time password per session via{" "}
          <code>&lt;mount&gt;/creds/&lt;role&gt;</code>. The target host must
          run the Vault SSH OTP helper (PAM) for the password to be accepted.
        </p>
      )}
      {cs.mode === "pqc" && (
        <p className="text-xs text-[var(--color-danger)]">
          PQC certs (ML-DSA-65) require the server <code>ssh_pqc</code> build
          and can't be presented by the in-app client yet — Connect will
          reject this mode. Use it only to pre-stage a profile.
        </p>
      )}
      {cs.mode === "ca" && (
        <p className="text-xs text-[var(--color-text-muted)]">
          Connect generates an ephemeral Ed25519 key and signs it into a
          short-lived OpenSSH user cert via{" "}
          <code>&lt;mount&gt;/sign/&lt;role&gt;</code>. The role's{" "}
          <code>ttl</code> caps the per-session cert lifetime; no static
          credential is stored on this resource.
        </p>
      )}
    </div>
  );
}

/**
 * Editor for the `default-account` credential source. The login name is the
 * *connecting operator's* per-OS default account (set under Users → Edit User
 * → Default Resource Account), so there is no profile username field.
 *
 * SSH reuses the SSH-engine editor (mount/role/mode): the credential is
 * brokered per-connect, only the cert principal differs. RDP shows an
 * explanatory note — the account supplies the Windows login user and the
 * password is prompted at connect (a username-only account can't carry one).
 */
function SecurityKeyCredentialEditor() {
  return (
    <div className="space-y-2 rounded-md border border-[var(--color-border)] p-3 text-xs text-[var(--color-text-muted)]">
      <p>
        The session authenticates with the{" "}
        <strong className="text-[var(--color-text)]">
          connecting operator&rsquo;s own FIDO2 security key
        </strong>{" "}
        &mdash; an OpenSSH <code>sk-</code> credential whose private half never
        leaves the authenticator. Every connect needs a physical touch.
      </p>
      <p>
        Each operator enrols their own key under{" "}
        <strong className="text-[var(--color-text)]">
          My Profile &rarr; SSH security key
        </strong>{" "}
        (the account link at the bottom of the sidebar), then adds the
        generated public key to this host&rsquo;s{" "}
        <code>~/.ssh/authorized_keys</code>. Connecting without an enrolment
        fails with a clear error rather than falling back to another
        credential.
      </p>
      <p>
        The login name still comes from{" "}
        <strong className="text-[var(--color-text)]">Username</strong> above.
        This source can&rsquo;t be brokered through a Rustion bastion &mdash;
        the key is on the operator&rsquo;s desk, not the bastion&rsquo;s.
      </p>
    </div>
  );
}

/**
 * Credential source for a `form` web login: the sources the server can
 * release a credential from at `v2/connect/web/launch` (`secret`, `ldap`
 * static role / library check-out, `default-account`), plus the `secret`
 * source's key names and TOTP parameters.
 */
/** The credential source of a `form` or `http-auth` web profile. `http-auth`
 *  offers no default account (it supplies a username only) and no TOTP (a
 *  challenge takes a username and a password). */
function WebFormCredentialEditor({
  cs,
  onChange,
  secretCandidates,
  loadingSecrets,
  mode = "form",
  providers = [],
  injectsHeaders = false,
}: {
  cs: CredentialSource;
  onChange: (s: CredentialSource) => void;
  secretCandidates: Array<{ value: string; label: string }>;
  loadingSecrets: boolean;
  mode?: "form" | "http-auth";
  /** Approved credential providers; offered in `form` mode only. */
  providers?: api.CredentialProviderInfo[];
  /** The recipe injects headers (proxy mode, recipe version 3): offer the
   *  header secret's key name too. */
  injectsHeaders?: boolean;
}) {
  const httpAuth = mode === "http-auth";
  const value =
    cs.kind === "ldap" || (!httpAuth && (cs.kind === "default-account" || cs.kind === "provider"))
      ? credentialSourceSelectValue(cs)
      : "secret";
  return (
    <div className="space-y-2 min-w-0">
      <Select
        label="Credential source"
        value={value}
        onChange={(e) => {
          // Web form blanks: no `ssh_*` leftovers, and an LDAP source that
          // releases something (operator-supplied bind releases nothing).
          const next = e.target.value;
          const provider = parseProviderOption(next);
          if (provider !== null) onChange({ kind: "provider", provider });
          else if (next === "ldap") onChange({ kind: "ldap", ldap_mount: "", bind_mode: "static_role" });
          else if (next === "default-account") onChange({ kind: "default-account" });
          else onChange(blankCredentialSource("secret"));
        }}
        options={
          httpAuth
            ? [
                { value: "secret", label: "Resource secret (username and password)" },
                { value: "ldap", label: "LDAP / Active Directory (static role or library check-out)" },
              ]
            : [
                { value: "secret", label: "Resource secret (username, password, optional TOTP seed)" },
                { value: "ldap", label: "LDAP / Active Directory (static role or library check-out)" },
                { value: "default-account", label: "Connecting user's default account (username only)" },
                // The operator's own account, picked at connect.
                ...providerSourceOptions(providers, "web", cs),
              ]
        }
      />
      <p className="text-xs text-[var(--color-text-muted)]">
        {httpAuth
          ? "The server reads the username and password when the session opens and hands them to the desktop app's authentication handler. The operator never sees them, and the page never receives them."
          : "The server reads the credential when the session opens and hands the host only what the recipe fills. The operator never sees it."}
      </p>
      {cs.kind === "secret" && (
        <div className="space-y-2">
          <Select
            label="Resource secret"
            value={cs.secret_id}
            onChange={(e) => onChange({ ...cs, secret_id: e.target.value })}
            options={[
              { value: "", label: loadingSecrets ? "Loading…" : "(pick a secret)" },
              ...secretCandidates,
            ]}
          />
          <details open={cs.fields !== undefined || (!httpAuth && cs.totp !== undefined)}>
            <summary className="cursor-pointer text-xs font-medium text-[var(--color-text-muted)]">
              {httpAuth ? "Secret key names" : "Secret key names and TOTP"}
            </summary>
            <div className="mt-2 grid grid-cols-2 gap-3">
              {(httpAuth
                ? (["username", "password"] as const)
                : injectsHeaders
                  ? (["username", "password", "totp_seed", "header_secret"] as const)
                  : (["username", "password", "totp_seed"] as const)
              ).map((key) => (
                <Input
                  key={key}
                  label={`${
                    key === "totp_seed"
                      ? "TOTP seed"
                      : key === "header_secret"
                        ? "Header secret"
                        : key === "username"
                          ? "Username"
                          : "Password"
                  } key`}
                  value={cs.fields?.[key] ?? ""}
                  onChange={(e) => {
                    const fields = { ...cs.fields, [key]: e.target.value };
                    if (e.target.value === "") delete fields[key];
                    const { fields: _f, ...rest } = cs;
                    void _f;
                    onChange(Object.keys(fields).length > 0 ? { ...rest, fields } : rest);
                  }}
                  placeholder={key}
                />
              ))}
              <p className="col-span-2 text-xs text-[var(--color-text-muted)]">
                {httpAuth
                  ? "Names of the keys inside the secret, when they differ from the defaults shown. HTTP authentication uses no TOTP."
                  : `Names of the keys inside the secret, when they differ from the defaults shown. The TOTP seed is base32 and never leaves the server: the host receives only the current code.${
                      injectsHeaders
                        ? " The header secret goes to the session proxy, which sets it on the requests the recipe's header injection names; the page never receives it."
                        : ""
                    }`}
              </p>
              {!httpAuth && (
                <>
                  <Select
                    label="TOTP algorithm"
                    value={cs.totp?.algorithm ?? "SHA1"}
                    onChange={(e) =>
                      onChange({ ...cs, totp: { ...cs.totp, algorithm: e.target.value as "SHA1" | "SHA256" | "SHA512" } })
                    }
                    options={[
                      { value: "SHA1", label: "SHA1 (default)" },
                      { value: "SHA256", label: "SHA256" },
                      { value: "SHA512", label: "SHA512" },
                    ]}
                  />
                  <div className="grid grid-cols-2 gap-3">
                    <Select
                      label="Digits"
                      value={String(cs.totp?.digits ?? 6)}
                      onChange={(e) =>
                        onChange({ ...cs, totp: { ...cs.totp, digits: Number(e.target.value) as 6 | 8 } })
                      }
                      options={[
                        { value: "6", label: "6" },
                        { value: "8", label: "8" },
                      ]}
                    />
                    <Select
                      label="Period (s)"
                      value={String(cs.totp?.period ?? 30)}
                      onChange={(e) =>
                        onChange({ ...cs, totp: { ...cs.totp, period: Number(e.target.value) as 30 | 60 } })
                      }
                      options={[
                        { value: "30", label: "30" },
                        { value: "60", label: "60" },
                      ]}
                    />
                  </div>
                </>
              )}
            </div>
          </details>
        </div>
      )}
      {cs.kind === "ldap" && <LdapCredentialEditor cs={cs} onChange={onChange} allowOperator={false} />}
      {cs.kind === "default-account" && (
        <DefaultAccountCredentialEditor cs={cs} onChange={onChange} protocol="web" />
      )}
      {cs.kind === "provider" && !httpAuth && (
        <details open={cs.totp !== undefined}>
          <summary className="cursor-pointer text-xs font-medium text-[var(--color-text-muted)]">TOTP</summary>
          <div className="mt-2 grid grid-cols-2 gap-3">
            <p className="col-span-2 text-xs text-[var(--color-text-muted)]">
              When the picked account carries a TOTP seed, how this application computes a code from it.
              The seed never leaves the server: the host receives only the current code.
            </p>
            <Select
              label="TOTP algorithm"
              value={cs.totp?.algorithm ?? "SHA1"}
              onChange={(e) =>
                onChange({ ...cs, totp: { ...cs.totp, algorithm: e.target.value as "SHA1" | "SHA256" | "SHA512" } })
              }
              options={[
                { value: "SHA1", label: "SHA1 (default)" },
                { value: "SHA256", label: "SHA256" },
                { value: "SHA512", label: "SHA512" },
              ]}
            />
            <div className="grid grid-cols-2 gap-3">
              <Select
                label="Digits"
                value={String(cs.totp?.digits ?? 6)}
                onChange={(e) => onChange({ ...cs, totp: { ...cs.totp, digits: Number(e.target.value) as 6 | 8 } })}
                options={[
                  { value: "6", label: "6" },
                  { value: "8", label: "8" },
                ]}
              />
              <Select
                label="Period (s)"
                value={String(cs.totp?.period ?? 30)}
                onChange={(e) => onChange({ ...cs, totp: { ...cs.totp, period: Number(e.target.value) as 30 | 60 } })}
                options={[
                  { value: "30", label: "30" },
                  { value: "60", label: "60" },
                ]}
              />
            </div>
          </div>
        </details>
      )}
    </div>
  );
}

function DefaultAccountCredentialEditor({
  cs,
  onChange,
  protocol,
}: {
  cs: Extract<CredentialSource, { kind: "default-account" }>;
  onChange: (s: CredentialSource) => void;
  protocol: SessionProtocol;
}) {
  if (protocol === "web") {
    return (
      <p className="text-xs text-[var(--color-text-muted)]">
        The login user is the connecting operator's default resource account
        (set per user under <em>Users → Edit User → Default Resource
        Account</em>). It supplies a username only: the recipe may fill{" "}
        <code>username</code> but not <code>password</code> or{" "}
        <code>totp</code>, and the operator types the rest in the session
        window.
      </p>
    );
  }
  // SMB (features/smb-connect.md) logs in exactly as RDP does.
  if (protocol === "rdp" || protocol === "smb") {
    return (
      <p className="text-xs text-[var(--color-text-muted)]">
        The login user is the connecting operator's <strong>Windows</strong>{" "}
        default account (set per user under <em>Users → Edit User → Default
        Resource Account</em>). The session window prompts for the password
        before opening — a username-only account can't carry one. Connect fails
        with a clear error if the connecting user has no Windows default account
        configured.
      </p>
    );
  }
  return (
    <div className="space-y-2">
      <p className="text-xs text-[var(--color-text-muted)]">
        Brokers a per-connect credential from the SSH engine, exactly like the
        SSH secret engine source — but the certificate principal is the{" "}
        <strong>connecting operator's default account</strong> for the target's
        OS (Linux/macOS), set per user under <em>Users → Edit User → Default
        Resource Account</em>. No profile username is used; Connect fails closed
        if the connecting user has no default account for the resource's OS.
      </p>
      <SshEngineCredentialEditor
        cs={{
          kind: "ssh-engine",
          ssh_mount: cs.ssh_mount ?? "",
          ssh_role: cs.ssh_role ?? "",
          mode: cs.mode ?? "ca",
        }}
        onChange={(s) => {
          if (s.kind !== "ssh-engine") return;
          onChange({
            kind: "default-account",
            ssh_mount: s.ssh_mount,
            ssh_role: s.ssh_role,
            mode: s.mode,
          });
        }}
      />
    </div>
  );
}

// ── Resource Metadata History ──────────────────────────────────────

function ResourceMetadataHistoryCard({
  resourceName,
  toast,
}: {
  resourceName: string;
  toast: (type: "success" | "error" | "info", msg: string) => void;
}) {
  const [entries, setEntries] = useState<ResourceHistoryEntry[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      try {
        const result = await api.listResourceHistory(resourceName);
        if (!cancelled) setEntries(result.entries);
      } catch (e: unknown) {
        if (!cancelled) {
          toast("error", extractError(e));
          setEntries([]);
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => {
      cancelled = true;
    };
  }, [resourceName, toast]);

  return (
    <Card title="Change and connection history">
      <p className="text-xs text-[var(--color-text-muted)] mb-3">
        Records who made each change (and which metadata fields were modified) and who connected to this resource, with date and time.
        Before/after values are not retained here -- use the Secrets tab for
        per-secret version history with values.
      </p>
      <ResourceHistoryPanel entries={entries} loading={loading} />
    </Card>
  );
}

// ── Resource Secrets Panel ─────────────────────────────────────────

function ResourceSecretsPanel({ resourceName, toast }: {
  resourceName: string;
  toast: (type: "success" | "error" | "info", msg: string) => void;
}) {
  const [keys, setKeys] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [secretData, setSecretData] = useState<Record<string, unknown>>({});
  const [showCreate, setShowCreate] = useState(false);
  const [newKey, setNewKey] = useState("");
  const [createPairs, setCreatePairs] = useState<SecretPair[]>([{ key: "", value: "" }]);
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);

  // In-place edit of the currently-selected secret.
  const [editingSecret, setEditingSecret] = useState(false);
  const [editPairs, setEditPairs] = useState<SecretPair[]>([]);
  const [savingEdit, setSavingEdit] = useState(false);

  // Version history panel for the selected secret.
  const [showHistory, setShowHistory] = useState(false);
  const [versions, setVersions] = useState<SecretHistoryVersion[]>([]);
  const [loadingVersions, setLoadingVersions] = useState(false);

  const canReadSecrets = useCanReadSecrets(resourceName);

  useEffect(() => {
    // Don't attempt to list/read secrets for a connect-only caller — the
    // request would 403. Wait until the capability check resolves.
    if (canReadSecrets === null) return;
    if (canReadSecrets) {
      loadSecrets();
    } else {
      setKeys([]);
      setLoading(false);
    }
  }, [resourceName, canReadSecrets]);

  async function loadSecrets() {
    setLoading(true);
    try {
      const result = await api.listResourceSecrets(resourceName);
      setKeys(result.keys);
    } catch {
      setKeys([]);
    } finally {
      setLoading(false);
    }
  }

  async function handleSelectKey(key: string) {
    try {
      const result = await api.readResourceSecret(resourceName, key);
      setSelectedKey(key);
      setSecretData(result.data);
      setEditingSecret(false);
      setShowHistory(false);
    } catch (e: unknown) {
      toast("error", extractError(e));
    }
  }

  async function openHistory() {
    if (!selectedKey) return;
    setShowHistory(true);
    setLoadingVersions(true);
    try {
      const result = await api.listResourceSecretVersions(resourceName, selectedKey);
      setVersions(result.versions);
    } catch (e: unknown) {
      toast("error", extractError(e));
      setVersions([]);
    } finally {
      setLoadingVersions(false);
    }
  }

  async function loadSecretVersion(version: number) {
    if (!selectedKey) throw new Error("No secret selected");
    const result = await api.readResourceSecretVersion(resourceName, selectedKey, version);
    return result.data;
  }

  async function handleRestoreSecretVersion(
    version: number,
    data: Record<string, unknown>,
  ) {
    if (!selectedKey) return;
    const stringData: Record<string, string> = {};
    for (const [k, v] of Object.entries(data)) stringData[k] = String(v ?? "");
    try {
      await api.writeResourceSecret(resourceName, selectedKey, stringData);
      toast("success", `Restored "${selectedKey}" from version ${version}`);
      const refreshed = await api.readResourceSecret(resourceName, selectedKey);
      setSecretData(refreshed.data);
      await openHistory();
    } catch (e: unknown) {
      toast("error", extractError(e));
    }
  }

  async function handleCreate() {
    if (!newKey) return;
    try {
      await api.writeResourceSecret(resourceName, newKey, dataFromPairs(createPairs));
      toast("success", `Secret "${newKey}" created`);
      setShowCreate(false);
      setNewKey("");
      setCreatePairs([{ key: "", value: "" }]);
      loadSecrets();
    } catch (e: unknown) {
      toast("error", extractError(e));
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    try {
      await api.deleteResourceSecret(resourceName, deleteTarget);
      toast("success", `Secret "${deleteTarget}" deleted`);
      if (selectedKey === deleteTarget) {
        setSelectedKey(null);
        setSecretData({});
        setEditingSecret(false);
      }
      setDeleteTarget(null);
      loadSecrets();
    } catch (e: unknown) {
      toast("error", extractError(e));
    }
  }

  function startEdit() {
    setEditPairs(pairsFromData(secretData));
    setEditingSecret(true);
  }

  async function handleSaveEdit() {
    if (!selectedKey) return;
    const data = dataFromPairs(editPairs);
    if (Object.keys(data).length === 0) {
      toast("error", "At least one key-value pair is required.");
      return;
    }
    setSavingEdit(true);
    try {
      await api.writeResourceSecret(resourceName, selectedKey, data);
      toast("success", `Secret "${selectedKey}" updated`);
      const refreshed = await api.readResourceSecret(resourceName, selectedKey);
      setSecretData(refreshed.data);
      setEditingSecret(false);
    } catch (e: unknown) {
      toast("error", extractError(e));
    } finally {
      setSavingEdit(false);
    }
  }

  if (canReadSecrets === false) {
    return (
      <Card>
        <EmptyState
          title="Credentials hidden"
          description="You have connect-only access to this resource. You can open Rustion-brokered sessions from the Connection tab, but its stored credentials are not visible to you."
        />
      </Card>
    );
  }

  return (
    <>
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-medium text-[var(--color-text-muted)]">Secrets</h2>
        <Button size="sm" onClick={() => setShowCreate(true)}>Add Secret</Button>
      </div>

      {loading ? (
        <Card>
          <p className="text-sm text-[var(--color-text-muted)]">Loading...</p>
        </Card>
      ) : keys.length === 0 ? (
        <Card>
          <EmptyState
            title="No secrets"
            description="Add credentials, API keys, or other secrets for this resource."
          />
        </Card>
      ) : (
        <div className="flex gap-4">
          {/* Key list */}
          <Card className="w-72 shrink-0" title="Keys">
            <div className="space-y-0.5 -mx-1">
              {keys.map((key) => (
                <div
                  key={key}
                  className={`group flex items-center justify-between gap-2 rounded px-3 py-1.5 transition-colors ${
                    selectedKey === key
                      ? "bg-[var(--color-primary)] text-white"
                      : "text-[var(--color-text-muted)] hover:bg-[var(--color-surface-hover)] hover:text-[var(--color-text)]"
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => handleSelectKey(key)}
                    className="flex-1 text-left text-sm font-mono truncate"
                  >
                    {key}
                  </button>
                  <button
                    type="button"
                    onClick={() => setDeleteTarget(key)}
                    aria-label={`Delete ${key}`}
                    className={`text-xs shrink-0 opacity-0 group-hover:opacity-100 focus:opacity-100 transition-opacity ${
                      selectedKey === key
                        ? "text-white/80 hover:text-white"
                        : "text-[var(--color-danger)] hover:underline"
                    }`}
                  >
                    Delete
                  </button>
                </div>
              ))}
            </div>
          </Card>

          {/* Secret detail */}
          <Card className="flex-1" title={selectedKey ? `Secret: ${selectedKey}` : "Select a secret"}>
            {selectedKey ? (
              showHistory ? (
                <SecretHistoryPanel
                  versions={versions}
                  loading={loadingVersions}
                  loadVersion={loadSecretVersion}
                  onRestore={handleRestoreSecretVersion}
                  onClose={() => setShowHistory(false)}
                />
              ) : editingSecret ? (
                <div className="space-y-3">
                  <SecretPairsEditor pairs={editPairs} onChange={setEditPairs} />
                  <div className="flex gap-2 pt-2">
                    <Button
                      size="sm"
                      onClick={handleSaveEdit}
                      loading={savingEdit}
                      disabled={savingEdit}
                    >
                      Save
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => setEditingSecret(false)}
                      disabled={savingEdit}
                    >
                      Cancel
                    </Button>
                  </div>
                </div>
              ) : (
                <div className="space-y-3">
                  {Object.keys(secretData).length === 0 ? (
                    <p className="text-sm text-[var(--color-text-muted)]">Empty secret.</p>
                  ) : (
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="text-[var(--color-text-muted)] text-left">
                          <th className="pb-2 font-medium">Key</th>
                          <th className="pb-2 font-medium">Value</th>
                        </tr>
                      </thead>
                      <tbody>
                        {Object.entries(secretData).map(([k, v]) => (
                          <tr key={k} className="border-t border-[var(--color-border)]">
                            <td className="py-2 font-mono text-[var(--color-primary)]">{k}</td>
                            <td className="py-2 font-mono">
                              <MaskedValue value={String(v)} />
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                  <div className="flex gap-2 pt-2">
                    <Button size="sm" onClick={startEdit}>Edit</Button>
                    <Button size="sm" variant="secondary" onClick={openHistory}>
                      History
                    </Button>
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => setDeleteTarget(selectedKey)}
                    >
                      Delete
                    </Button>
                  </div>
                </div>
              )
            ) : (
              <EmptyState
                title="No secret selected"
                description="Select a key from the list to view its contents"
              />
            )}
          </Card>
        </div>
      )}

      {/* Create secret modal */}
      <Modal
        open={showCreate}
        onClose={() => setShowCreate(false)}
        title="Add Secret"
        size="md"
        actions={
          <>
            <Button variant="ghost" onClick={() => setShowCreate(false)}>Cancel</Button>
            <Button onClick={handleCreate} disabled={!newKey}>Create</Button>
          </>
        }
      >
        <div className="space-y-4">
          <Input
            label="Key Name"
            value={newKey}
            onChange={(e) => setNewKey(e.target.value)}
            placeholder="ssh_key, api_token, password"
          />
          <SecretPairsEditor pairs={createPairs} onChange={setCreatePairs} />
        </div>
      </Modal>

      <ConfirmModal
        open={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        onConfirm={handleDelete}
        title="Delete Secret"
        message={`Delete secret "${deleteTarget}"? This cannot be undone.`}
        confirmLabel="Delete"
      />
    </>
  );
}

// ── Resource Files Panel ───────────────────────────────────────────
//
// Lists files whose `resource` field names this resource. Filtering
// is done client-side over `listFiles` + `readFileMeta` — the same
// enumeration FilesPage already uses — because the file module does
// not yet expose a `by-resource` reverse index. For deployments with
// many files this is O(n), which we accept today; a server-side
// index is a reasonable future optimization if it becomes a hot path.

function ResourceFilesPanel({
  resourceName,
  toast,
}: {
  resourceName: string;
  toast: (kind: "success" | "error" | "info", msg: string) => void;
}) {
  const [files, setFiles] = useState<FileMeta[]>([]);
  const [loading, setLoading] = useState(true);
  // Listing files needs the `list` capability on `files/files`. A
  // read-only caller (no file access) would otherwise get a raw
  // "HTTP 403" toast; instead we render a quiet permission notice.
  const [denied, setDenied] = useState(false);

  function fmtBytes(n: number): string {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  }

  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      setDenied(false);
      try {
        const list = await api.listFiles();
        const matched: FileMeta[] = [];
        for (const id of list.ids) {
          try {
            const m = await api.readFileMeta(id);
            if (m.resource === resourceName) matched.push(m);
          } catch {
            /* skip individual read failures */
          }
        }
        matched.sort((a, b) => (a.updated_at < b.updated_at ? 1 : -1));
        if (!cancelled) setFiles(matched);
      } catch (e) {
        if (cancelled) return;
        // A blanket 403 on the listing means the caller has no file
        // access at all — show a quiet notice rather than an error
        // toast. Anything else is a real failure worth surfacing.
        if (extractError(e).includes("403")) {
          setDenied(true);
        } else {
          toast("error", extractError(e));
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => {
      cancelled = true;
    };
  }, [resourceName, toast]);

  async function download(m: FileMeta) {
    try {
      const c = await api.readFileContent(m.id);
      const binary = atob(c.content_base64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
      const blob = new Blob([bytes.buffer], {
        type: c.mime_type || "application/octet-stream",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = m.name || m.id;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  return (
    <Card>
      <div className="mb-3 text-sm text-[var(--color-text-muted)]">
        Files whose <span className="font-mono">resource</span> field is{" "}
        <span className="font-mono">{resourceName}</span>. Manage them on the
        Files page.
      </div>
      {loading ? (
        <div className="text-sm text-[var(--color-text-muted)]">Loading…</div>
      ) : denied ? (
        <EmptyState
          title="No access to files"
          description="You don't have permission to view files. Ask an administrator if you need access."
        />
      ) : files.length === 0 ? (
        <EmptyState
          title="No files"
          description="Upload a file on the Files page and set its Resource field to this resource's name."
        />
      ) : (
        <Table<FileMeta>
          columns={[
            {
              key: "name",
              header: "Name",
              render: (m) =>
                m.name ? m.name : <span className="opacity-60">{m.id}</span>,
            },
            {
              key: "mime_type",
              header: "Type",
              render: (m) => m.mime_type || "—",
            },
            {
              key: "size_bytes",
              header: "Size",
              render: (m) => fmtBytes(m.size_bytes),
            },
            {
              key: "updated_at",
              header: "Updated",
              render: (m) =>
                m.updated_at ? new Date(m.updated_at).toLocaleString() : "—",
            },
            {
              key: "actions",
              header: "",
              render: (m) => (
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => download(m)}
                >
                  Download
                </Button>
              ),
            },
          ]}
          data={files}
          rowKey={(m) => m.id}
          emptyMessage=""
        />
      )}
    </Card>
  );
}
// ── Resource Sharing Card ──────────────────────────────────────────
//
// Displays the resource's owner record plus every active share and
// offers Grant / Revoke controls. When the caller's token carries an
// admin policy, also offers Claim-ownership (transfer to self) and a
// Transfer-ownership form.
//
// Everything but the resource-specific bindings below lives in
// `ObjectSharingCard`, shared with file resources and KV secrets.
export function ResourceSharingCard({
  resourceName,
  toast,
  openGrant = false,
  onGrantHandled,
  sqlPrivileges = false,
}: {
  resourceName: string;
  toast: (type: "success" | "error" | "info", msg: string) => void;
  openGrant?: boolean;
  onGrantHandled?: () => void;
  /** A database resource: offer the SQL chips and presets (features/sql-browser.md §3.3). */
  sqlPrivileges?: boolean;
}) {
  return (
    <ObjectSharingCard
      kind="resource"
      target={resourceName}
      noun="resource"
      // No `sys/resource-owner/claim` endpoint (unlike KV), so Claim
      // rides the admin transfer endpoint — see `OwnerAdapter`.
      owner={{
        read: api.getResourceOwner,
        transfer: api.transferResourceOwner,
      }}
      // `connect` is a resource-only capability and is never implied by
      // `read` — a grantee who should open sessions gets it explicitly.
      // Granting `connect` without `read` is the useful shape: they can
      // dial the target, but the credential itself stays hidden.
      capabilities={["read", "list", "update", "delete", "create", "connect"]}
      capabilityHint={
        <>
          <code className="font-mono">connect</code> lets the grantee open a
          session against this resource. It is not implied by{" "}
          <code className="font-mono">read</code> — grant it on its own to let
          them connect without exposing the credential.
        </>
      }
      sqlPrivileges={sqlPrivileges}
      // A database resource's share starts on the Read only SQL preset, not on
      // `read`: that would reveal the resource's stored secrets.
      defaultCapabilities={sqlPrivileges ? ["sql_select"] : ["read"]}
      toast={toast}
      openGrant={openGrant}
      onGrantHandled={onGrantHandled}
    />
  );
}


// ── PMP import entry-point ───────────────────────────────────────
// Renders a "Import from PMP" link in the Resources page header,
// but only when the `pmp-import` plugin is registered. Mirrors the
// gating documented in features/pmp-import.md (no broken link, no
// stub page when the plugin isn't installed).
function PmpImportLink() {
  const [present, setPresent] = useState(false);
  useEffect(() => {
    let live = true;
    (async () => {
      try {
        const list = await api.pluginsList();
        if (live) setPresent(list.some((p) => p.name === "pmp-import"));
      } catch {
        if (live) setPresent(false);
      }
    })();
    return () => {
      live = false;
    };
  }, []);
  if (!present) return null;
  return (
    <Link to="/resources/import-pmp">
      <Button size="sm" variant="secondary">Import from PMP</Button>
    </Link>
  );
}

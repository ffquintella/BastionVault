import { useState, useEffect, useCallback, useMemo, useRef } from "react";
import { Search, X } from "lucide-react";
import { Layout } from "../components/Layout";
import { useIsCallerEntity } from "../hooks/useIsCallerEntity";
import { ObjectSharingCard } from "../components/ObjectSharingCard";
import {
  Badge,
  Button,
  Card,
  Input,
  MaskedValue,
  Breadcrumb,
  CopyablePath,
  EmptyState,
  GroupsSection,
  Modal,
  Select,
  SecretPairsEditor,
  SecretHistoryPanel,
  Tabs,
  pairsFromData,
  dataFromPairs,
  type SecretPair,
  type SecretHistoryVersion,
  useToast,
} from "../components/ui";
import { SecretsTree, TagEditor, OwnerIcon, ShareIcon, type LeafMeta } from "../components/SecretsTree";
import { DynamicSecretsSection } from "../components/DynamicSecretsSection";
import { ShareExternallyModal, type ShareTarget } from "../components/ShareExternallyModal";
import { TransferToNamespaceModal } from "../components/TransferToNamespaceModal";
import * as api from "../lib/api";
import { extractError } from "../lib/error";

import { useNamespaceStore } from "../stores/namespaceStore";
import { useAssetGroupMap } from "../hooks/useAssetGroupMap";

type KvMount = { path: string; mount_type: string };

export function SecretsPage() {
  const { toast } = useToast();
  // T62: dynamic-secret mounts get their own tab; nothing loads until opened.
  const [section, setSection] = useState<"kv" | "dynamic">("kv");
  const [currentPath, setCurrentPath] = useState("");
  const [mountBase, setMountBase] = useState(""); // e.g. "secret/"
  const [mountType, setMountType] = useState(""); // "kv" or "kv-v2"
  // Tree of the mount: `currentPath` is its root (the mount path); `nodes`
  // holds each loaded folder's listing, `expanded` the folders that are open.
  const [nodes, setNodes] = useState<Record<string, string[]>>({});
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [loadingFolders, setLoadingFolders] = useState<Set<string>>(new Set());
  // Folder a new secret is created in: the last folder the user touched.
  const [activeFolder, setActiveFolder] = useState("");
  const [meta, setMeta] = useState<Record<string, LeafMeta>>({});
  const [query, setQuery] = useState("");
  const [searchLoading, setSearchLoading] = useState(false);
  // Full path (mount included) of the selected secret.
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [savingTags, setSavingTags] = useState(false);
  const [newTags, setNewTags] = useState<string[]>([]);
  const [secretData, setSecretData] = useState<Record<string, unknown>>({});
  const [showCreate, setShowCreate] = useState(false);
  const [newKey, setNewKey] = useState("");
  const [createPairs, setCreatePairs] = useState<SecretPair[]>([
    { key: "", value: "" },
  ]);

  // In-place edit of the currently-selected secret.
  const [editingSecret, setEditingSecret] = useState(false);
  const [editPairs, setEditPairs] = useState<SecretPair[]>([]);
  const [savingEdit, setSavingEdit] = useState(false);

  // Per-environment view (KV v2). `selectedEnv === null` means the base
  // (shared) set; otherwise the merged base+overrides for that environment.
  // `availableEnvs` comes from the read response, `engineEnvs` from the mount's
  // config registry, and `baseData` lets us flag inherited vs overridden keys.
  const [selectedEnv, setSelectedEnv] = useState<string | null>(null);
  const [availableEnvs, setAvailableEnvs] = useState<string[]>([]);
  const [engineEnvs, setEngineEnvs] = useState<string[]>([]);
  const [baseData, setBaseData] = useState<Record<string, unknown>>({});
  // Optional environment for a brand-new secret (blank = base/shared).
  const [newEnv, setNewEnv] = useState("");

  // Sharing: modal and target key for the currently-selected secret.
  // `shareTarget` is the leaf key name (same as `selectedKey`) — we
  // hold a separate piece of state so closing the modal doesn't reset
  // the rest of the detail view, and so the shares-subsection can
  // show a stable target even if the user navigates away.
  const [shareTarget, setShareTarget] = useState<string | null>(null);
  // T614: a third-party share of the selected secret (root namespace only).
  const [externalShare, setExternalShare] = useState<ShareTarget | null>(null);

  // Copy / Move to another namespace. The target keeps the mount and the
  // secret's own name exactly as the transfer API takes them (the mount path
  // without a namespace, the name without any KV v2 `data/` plumbing); it is
  // fixed when the dialog opens. `listKey` is the leaf in the key list, so a
  // move can deselect it once the dialog closes.
  const [transferTarget, setTransferTarget] = useState<
    { mount: string; name: string; listKey: string; listPath: string } | null
  >(null);
  const transferMoved = useRef(false);

  // History view (KV-v2 version timeline) of the currently-selected secret.
  const [showHistory, setShowHistory] = useState(false);
  const [versions, setVersions] = useState<SecretHistoryVersion[]>([]);
  const [loadingVersions, setLoadingVersions] = useState(false);

  // null = still loading, [] = no KV engines, non-empty = available KV mounts
  const [kvMounts, setKvMounts] = useState<KvMount[] | null>(null);

  const assetGroups = useAssetGroupMap();
  // Active namespace ("" at root) — prepended to the ACL path so the copied
  // value is directly usable in a namespace-scoped policy (namespace policies
  // must reference namespace-prefixed paths; see policy_scope.rs).
  const activeNamespace = useNamespaceStore((s) => s.active);
  // The transfer needs another namespace to go to; the list is the session
  // token's operable namespaces, so an empty or single-entry list leaves the
  // action disabled with a reason, as on the Resources page.
  const namespaceCount = useNamespaceStore((s) => s.namespaces.length);

  // Full namespace-qualified ACL path for the selected secret, in the form a
  // policy `path "..."` stanza expects. KV-v2 inserts the `data/` infix after
  // the mount; KV-v1 has no infix. Returns "" when nothing usable is selected.
  const policyPath = useMemo(() => {
    if (!selectedKey || selectedKey.endsWith("/")) return "";
    const mount = mountBase.replace(/\/+$/, "");
    if (!mount) return "";
    const logical = (selectedKey).replace(/^\/+/, "");
    const rel = logical.startsWith(mount + "/")
      ? logical.slice(mount.length + 1)
      : logical === mount
        ? ""
        : logical;
    const infix = mountType === "kv-v2" ? "data/" : "";
    const acl = `${mount}/${infix}${rel}`;
    const ns = activeNamespace.replace(/^\/+|\/+$/g, "");
    return ns ? `${ns}/${acl}` : acl;
  }, [selectedKey, mountBase, currentPath, mountType, activeNamespace]);

  // The selected secret's own name under its mount (`secret/data/x` is the
  // secret `data/x`): the page's list path minus the mount prefix, nothing else.
  const transferName = (() => {
    if (!selectedKey || selectedKey.endsWith("/") || !mountBase) return null;
    const prefix = mountBase.endsWith("/") ? mountBase : `${mountBase}/`;
    const full = selectedKey;
    return full.startsWith(prefix) && full.length > prefix.length ? full.slice(prefix.length) : null;
  })();
  const transferBlockedReason =
    namespaceCount < 2
      ? "No other namespace is available to this session."
      : mountType !== "kv-v2"
        ? "Only KV v2 secrets can be copied or moved to another namespace."
        : transferName === null
          ? "This secret's name could not be derived from its mount."
          : undefined;

  // Stack of group filters applied as an AND chain. Empty means "no
  // filter, show every group with secrets under the current prefix".
  // Each entry deeper drills further into the faceted intersection.
  const [groupFilters, setGroupFilters] = useState<string[]>([]);

  // The asset groups a leaf key belongs to, looked up by the secret's own
  // `<mount>/<name>`, as the server keys group members (T507).
  function groupsForKey(fullPath: string): string[] {
    if (fullPath.endsWith("/")) return [];
    return [...(assetGroups.map.bySecret[secretOwnPath(fullPath)] || [])].sort();
  }

  // Set of canonical secret paths under the current path prefix that
  // belong to ALL currently-active group filters. This is the working
  // set used to (a) decide which sibling groups still have material to
  // offer as a next drill-down step and (b) filter the keys list.
  const currentPrefix = secretOwnPath(currentPath);
  const matchingSecrets = new Set<string>();
  for (const [secretPath, groups] of Object.entries(assetGroups.map.bySecret)) {
    const underPrefix =
      !currentPrefix ||
      secretPath === currentPrefix ||
      secretPath.startsWith(currentPrefix + "/");
    if (!underPrefix) continue;
    if (groupFilters.every((g) => groups.includes(g))) {
      matchingSecrets.add(secretPath);
    }
  }

  // Group cards above the key list: at the root level (no filter)
  // every group with secrets under the prefix; once one or more
  // filters are active, every OTHER group whose secrets intersect the
  // current working set, so the user can drill further into the
  // facet. Counts are intersection sizes against the working set.
  const groupCounts = new Map<string, number>();
  for (const secretPath of matchingSecrets) {
    for (const g of assetGroups.map.bySecret[secretPath] || []) {
      if (groupFilters.includes(g)) continue;
      groupCounts.set(g, (groupCounts.get(g) || 0) + 1);
    }
  }
  const groupOptions = Array.from(groupCounts.entries())
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => a.name.localeCompare(b.name));

  // Search: a secret matches when the query is part of its path (mount
  // excluded, so folder names count too) or of any of its tags. Case-insensitive.
  const needle = query.trim().toLowerCase();
  const searching = needle !== "";
  const filtering = searching || groupFilters.length > 0;

  function leafVisible(fullPath: string): boolean {
    if (groupFilters.length > 0 && !matchingSecrets.has(secretOwnPath(fullPath))) return false;
    if (!searching) return true;
    const rel = fullPath.startsWith(currentPath) ? fullPath.slice(currentPath.length) : fullPath;
    if (rel.toLowerCase().includes(needle)) return true;
    return (meta[fullPath]?.tags ?? []).some((t) => t.includes(needle));
  }

  // Every tag seen so far, offered as autocompletion in the tag editors.
  const knownTags = useMemo(() => {
    const all = new Set<string>();
    for (const m of Object.values(meta)) for (const t of m.tags ?? []) all.add(t);
    return [...all].sort();
  }, [meta]);

  const rootKeys = nodes[currentPath];
  // Whether any loaded secret passes the filters (drives the "no match" note).
  const treeHasVisible = Object.entries(nodes).some(([folder, keys]) =>
    keys.some((k) => !k.endsWith("/") && leafVisible(folder + k)),
  );

  // Load the list of KV mounts once. Used both for auto-selecting a single
  // mount (skipping the picker) and for rendering the picker when there is
  // more than one.
  useEffect(() => {
    api
      .listMounts()
      .then((ms) =>
        setKvMounts(
          ms.filter((m) => m.mount_type === "kv" || m.mount_type === "kv-v2"),
        ),
      )
      .catch(() => setKvMounts([]));
  }, []);

  // Auto-select when there is exactly one KV mount: jump straight into it
  // instead of showing a single-card picker.
  useEffect(() => {
    if (kvMounts && kvMounts.length === 1 && !mountBase) {
      const only = kvMounts[0];
      setMountBase(only.path);
      setMountType(only.mount_type);
      setCurrentPath(only.path);
    }
  }, [kvMounts, mountBase]);

  const hasMultipleMounts = (kvMounts?.length ?? 0) > 1;

  const isCaller = useIsCallerEntity();

  // Bumped whenever the tree is rebuilt, so a lookup that answers after the
  // user switched mount cannot write into the new tree.
  const epoch = useRef(0);
  const asked = useRef<Set<string>>(new Set());
  const nodesRef = useRef(nodes);
  nodesRef.current = nodes;

  /** Run `fn` over `items`, `limit` at a time: a large folder must not fire
   *  hundreds of requests at once (the server rate-limits per client). */
  async function mapLimit<T>(items: T[], limit: number, fn: (item: T) => Promise<void>) {
    let next = 0;
    const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length) await fn(items[next++]);
    });
    await Promise.all(workers);
  }

  type MetaField = "owner" | "shared" | "tags";

  /** Fetch owner / share count / tags for secrets, each at most once per
   *  tree unless `force`. Best-effort: a failed lookup leaves that icon off
   *  rather than blocking the listing. */
  const fetchMeta = useCallback(
    async (paths: string[], fields: MetaField[], force = false) => {
      const ep = epoch.current;
      const jobs: { path: string; fields: MetaField[] }[] = [];
      for (const path of paths) {
        const todo = fields.filter((f) => {
          const k = `${f}:${path}`;
          if (!force && asked.current.has(k)) return false;
          asked.current.add(k);
          return f !== "tags" || mountType === "kv-v2";
        });
        if (todo.length) jobs.push({ path, fields: todo });
      }
      await mapLimit(jobs, 6, async ({ path, fields: fs }) => {
        // The secret's own `<mount>/<name>`, never stripped: `secret/data/x`
        // is the secret `data/x` (T508).
        const own = secretOwnPath(path);
        const patch: LeafMeta = {};
        await Promise.all(
          fs.map(async (f) => {
            try {
              if (f === "owner") {
                const o = await api.getKvOwner(own);
                patch.owner = o?.owned ? o.entity_id : "";
              } else if (f === "shared") {
                const r = await api.listSharesForTarget("kv-secret", own);
                if (Array.isArray(r)) patch.shared = r.length;
              } else {
                const t = await api.readSecretTags(path, mountBase, mountType);
                patch.tags = Array.isArray(t) ? t : [];
              }
            } catch {
              /* leave the field unknown */
            }
          }),
        );
        if (ep !== epoch.current) return;
        setMeta((m) => ({ ...m, [path]: { ...m[path], ...patch } }));
      });
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [mountBase, mountType],
  );

  /** List one folder into the tree and look up its secrets' indicators. */
  const loadFolder = useCallback(
    async (folder: string, fields: MetaField[] = ["owner", "shared", "tags"], force = false) => {
      const ep = epoch.current;
      setLoadingFolders((s) => new Set(s).add(folder));
      let keys: string[] = [];
      try {
        keys = (await api.listSecrets(folder, mountBase, mountType)).keys;
      } catch {
        keys = [];
      }
      if (ep !== epoch.current) return keys;
      nodesRef.current = { ...nodesRef.current, [folder]: keys };
      setNodes((n) => ({ ...n, [folder]: keys }));
      setLoadingFolders((s) => {
        const next = new Set(s);
        next.delete(folder);
        return next;
      });
      void fetchMeta(
        keys.filter((k) => !k.endsWith("/")).map((k) => folder + k),
        fields,
        force,
      );
      return keys;
    },
    [mountBase, mountType, fetchMeta],
  );

  // A new mount (or leaving one) rebuilds the tree from its root.
  useEffect(() => {
    epoch.current += 1;
    asked.current = new Set();
    nodesRef.current = {};
    setNodes({});
    setMeta({});
    setExpanded(new Set());
    setLoadingFolders(new Set());
    setActiveFolder(currentPath);
    setQuery("");
    setSelectedKey(null);
    setSecretData({});
    setEditingSecret(false);
    if (currentPath) void loadFolder(currentPath);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [currentPath, loadFolder]);

  // Search needs every folder and every secret's tags, not just what is open.
  // Walk the whole tree once (capped) when a query starts, debounced so typing
  // does not restart it per keystroke.
  useEffect(() => {
    if (!query.trim() || !currentPath) {
      setSearchLoading(false);
      return;
    }
    const ep = epoch.current;
    let cancelled = false;
    setSearchLoading(true);
    const timer = setTimeout(async () => {
      const queue = [currentPath];
      const leaves: string[] = [];
      let seen = 0;
      while (queue.length > 0 && seen < 500) {
        if (cancelled || ep !== epoch.current) return;
        const folder = queue.shift()!;
        seen += 1;
        const keys =
          nodesRef.current[folder] ?? (await loadFolder(folder, ["tags"]));
        for (const k of keys) {
          if (k.endsWith("/")) queue.push(folder + k);
          else leaves.push(folder + k);
        }
      }
      await fetchMeta(leaves, ["tags"]);
      if (!cancelled && ep === epoch.current) setSearchLoading(false);
    }, 250);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [query, currentPath, loadFolder, fetchMeta]);

  // While searching, show owner/sharing icons for the secrets that matched
  // (tags are already known for all of them).
  useEffect(() => {
    if (!searching) return;
    const hits: string[] = [];
    for (const [folder, keys] of Object.entries(nodes)) {
      for (const k of keys) if (!k.endsWith("/") && leafVisible(folder + k)) hits.push(folder + k);
    }
    if (hits.length > 0) void fetchMeta(hits.slice(0, 200), ["owner", "shared"]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searching, nodes, meta, needle]);

  // Load the mount's advisory environment list (KV v2 only) so the env
  // selector can offer it as a dropdown. Failures are non-fatal — the
  // selector still surfaces any envs a secret already declares.
  useEffect(() => {
    if (mountType !== "kv-v2" || !mountBase) {
      setEngineEnvs([]);
      return;
    }
    api
      .readKvV2EngineConfig(mountBase)
      .then((cfg) => setEngineEnvs(cfg.environments ?? []))
      .catch(() => setEngineEnvs([]));
  }, [mountBase, mountType]);

  // Base (shared) + the union of registry and secret-declared environments.
  const envOptions = useMemo(() => {
    const set = new Set<string>([...engineEnvs, ...availableEnvs]);
    return [
      { value: "__base__", label: "Base (shared)" },
      ...Array.from(set).sort().map((e) => ({ value: e, label: e })),
    ];
  }, [engineEnvs, availableEnvs]);

  function toggleFolder(folder: string) {
    setActiveFolder(folder);
    const opening = !expanded.has(folder);
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(folder)) next.delete(folder);
      else next.add(folder);
      return next;
    });
    if (opening && nodes[folder] === undefined) void loadFolder(folder);
  }

  async function handleSelectKey(key: string) {
    try {
      const result = await api.readSecret(key, mountBase, mountType);
      setSelectedKey(key);
      setActiveFolder(key.slice(0, key.lastIndexOf("/") + 1) || currentPath);
      setSecretData(result.data);
      setBaseData(result.data);
      setAvailableEnvs(result.available_envs ?? []);
      setSelectedEnv(null);
      setEditingSecret(false);
      setShowHistory(false);
    } catch (e: unknown) {
      toast("error", extractError(e));
    }
  }

  /** Persist the selected secret's tags and mirror them in the tree. */
  async function saveTags(next: string[]) {
    if (!selectedKey) return;
    const target = selectedKey;
    setSavingTags(true);
    try {
      await api.writeSecretTags(target, next, mountBase, mountType);
      // Re-read, not assume: the server canonicalises (trim, lower-case, dedupe).
      const saved = await api.readSecretTags(target, mountBase, mountType);
      setMeta((m) => ({ ...m, [target]: { ...m[target], tags: Array.isArray(saved) ? saved : next } }));
    } catch (e: unknown) {
      toast("error", extractError(e));
    } finally {
      setSavingTags(false);
    }
  }

  /** Re-list the folder holding `fullPath` (and every folder above it, opened)
   *  so a secret just created, moved or deleted shows up right away. */
  async function revealPath(fullPath: string) {
    const rel = fullPath.startsWith(currentPath) ? fullPath.slice(currentPath.length) : fullPath;
    const parts = rel.split("/").filter(Boolean);
    let folder = currentPath;
    const opened: string[] = [];
    for (let i = 0; i < parts.length - 1; i++) {
      await loadFolder(folder);
      folder += parts[i] + "/";
      opened.push(folder);
    }
    if (opened.length) setExpanded((prev) => new Set([...prev, ...opened]));
    await loadFolder(folder, ["owner", "shared", "tags"], true);
  }

  /** Switch the detail view to a different environment (or `null` for the
   *  shared base) by re-reading the secret with the env selector. */
  async function selectEnv(env: string | null) {
    if (!selectedKey) return;
    try {
      const result = await api.readSecret(
        selectedKey,
        mountBase,
        mountType,
        env ?? undefined,
      );
      setSelectedEnv(env);
      setSecretData(result.data);
      if (env === null) setBaseData(result.data);
      if (result.available_envs) setAvailableEnvs(result.available_envs);
      setEditingSecret(false);
    } catch (e: unknown) {
      toast("error", extractError(e));
    }
  }

  async function openHistory() {
    if (!selectedKey) return;
    setShowHistory(true);
    setLoadingVersions(true);
    try {
      const result = await api.listSecretVersions(
        selectedKey,
        mountBase,
        mountType,
      );
      setVersions(result.versions);
    } catch (e: unknown) {
      toast("error", extractError(e));
      setVersions([]);
    } finally {
      setLoadingVersions(false);
    }
  }

  async function loadSecretVersionData(version: number) {
    if (!selectedKey) throw new Error("No secret selected");
    const result = await api.readSecretVersion(
      selectedKey,
      version,
      mountBase,
      mountType,
    );
    return result.data;
  }

  async function handleRestoreVersion(version: number, data: Record<string, unknown>) {
    if (!selectedKey) return;
    // Vault writes require string values; stringify non-string values rather
    // than crashing on e.g. numbers that slipped into a legacy entry.
    const stringData: Record<string, string> = {};
    for (const [k, v] of Object.entries(data)) stringData[k] = String(v ?? "");
    try {
      await api.writeSecret(selectedKey, stringData, mountBase, mountType);
      toast("success", `Restored ${selectedKey} from version ${version}`);
      // Reload the current value and the history after restore.
      const refreshed = await api.readSecret(
        selectedKey,
        mountBase,
        mountType,
      );
      setSecretData(refreshed.data);
      await openHistory();
    } catch (e: unknown) {
      toast("error", extractError(e));
    }
  }

  /** Soft-delete a single version. The data stays in storage so the
   *  operator can recover it via `undelete`. */
  async function handleSoftDeleteVersion(version: number) {
    if (!selectedKey) return;
    await api.softDeleteSecretVersions(
      selectedKey,
      [version],
      mountBase,
      mountType,
    );
    toast("success", `Soft-deleted v${version} of ${selectedKey}`);
    await openHistory();
  }

  /** Recover a soft-deleted version (clears its `deletion_time`). No-op
   *  on a destroyed version — the underlying data is already gone. */
  async function handleUndeleteVersion(version: number) {
    if (!selectedKey) return;
    await api.undeleteSecretVersions(
      selectedKey,
      [version],
      mountBase,
      mountType,
    );
    toast("success", `Undeleted v${version} of ${selectedKey}`);
    await openHistory();
  }

  /** Irreversible — wipes the version's data from storage and flips its
   *  `destroyed` flag on metadata. Once destroyed, the version cannot be
   *  recovered even via `undelete`. */
  async function handleDestroyVersion(version: number) {
    if (!selectedKey) return;
    await api.destroySecretVersions(
      selectedKey,
      [version],
      mountBase,
      mountType,
    );
    toast("success", `Destroyed v${version} of ${selectedKey}`);
    await openHistory();
  }

  async function handleDelete(key: string) {
    try {
      await api.deleteSecret(key, mountBase, mountType);
      toast("success", `Deleted ${key.slice(currentPath.length)}`);
      setSelectedKey(null);
      setSecretData({});
      setEditingSecret(false);
      void revealPath(key);
    } catch (e: unknown) {
      toast("error", extractError(e));
    }
  }

  async function handleCreate() {
    if (!newKey) return;
    try {
      const env = newEnv.trim();
      // Created inside the folder the user last touched in the tree; a name
      // with slashes nests further.
      const target = activeFolder + newKey.replace(/^\/+/, "");
      if (env && mountType === "kv-v2") {
        await api.writeSecretEnv(
          target,
          env,
          dataFromPairs(createPairs),
          mountBase,
          mountType,
        );
      } else {
        await api.writeSecret(
          target,
          dataFromPairs(createPairs),
          mountBase,
          mountType,
        );
      }
      if (newTags.length > 0 && mountType === "kv-v2") {
        try {
          await api.writeSecretTags(target, newTags, mountBase, mountType);
        } catch (e: unknown) {
          toast("error", `Secret created, but its tags were not saved: ${extractError(e)}`);
        }
      }
      toast("success", `Created ${newKey}${env ? ` (${env})` : ""}`);
      setShowCreate(false);
      setNewKey("");
      setNewEnv("");
      setNewTags([]);
      setCreatePairs([{ key: "", value: "" }]);
      void revealPath(target);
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
      if (selectedEnv) {
        // Env view: persist the edited pairs as this environment's overrides.
        await api.writeSecretEnv(selectedKey, selectedEnv, data, mountBase, mountType);
      } else {
        await api.writeSecret(selectedKey, data, mountBase, mountType);
      }
      toast("success", `Updated ${selectedKey}${selectedEnv ? ` (${selectedEnv})` : ""}`);
      const refreshed = await api.readSecret(
        selectedKey,
        mountBase,
        mountType,
        selectedEnv ?? undefined,
      );
      setSecretData(refreshed.data);
      if (!selectedEnv) setBaseData(refreshed.data);
      if (refreshed.available_envs) setAvailableEnvs(refreshed.available_envs);
      setEditingSecret(false);
    } catch (e: unknown) {
      toast("error", extractError(e));
    } finally {
      setSavingEdit(false);
    }
  }

  // Build breadcrumb segments. The "Mounts" root is only clickable/shown
  // when there are multiple KV mounts — with a single mount it is a dead
  // link (clicking it would just auto-select that same mount again).
  const pathParts = currentPath.split("/").filter(Boolean);
  const breadcrumbs = [
    ...(hasMultipleMounts
      ? [
          {
            label: "Mounts",
            onClick: () => {
              setCurrentPath("");
              setMountBase("");
              setMountType("");
            },
          },
        ]
      : []),
    ...pathParts.map((part, i) => ({
      label: part,
      // The tree is rooted at the mount, so a segment above it can only mean
      // "leave this mount".
      onClick:
        i < pathParts.length - 1
          ? () => {
              setCurrentPath("");
              setMountBase("");
              setMountType("");
            }
          : undefined,
    })),
  ];

  return (
    <Layout>
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h1 className="text-2xl font-bold">Secrets</h1>
          {section === "kv" && currentPath && (
            <Button size="sm" onClick={() => setShowCreate(true)}>
              New Secret
            </Button>
          )}
        </div>

        <Tabs
          tabs={[
            { id: "kv", label: "Key/value" },
            { id: "dynamic", label: "Dynamic" },
          ]}
          active={section}
          onChange={(id) => setSection(id === "dynamic" ? "dynamic" : "kv")}
        />

        {section === "dynamic" ? (
          <DynamicSecretsSection />
        ) : (
        <>
        <Breadcrumb segments={breadcrumbs} />

        {!currentPath ? (
          kvMounts === null ? (
            <p className="text-sm text-[var(--color-text-muted)]">Loading mounts...</p>
          ) : kvMounts.length === 0 ? (
            <EmptyState
              title="No KV engines mounted"
              description="Mount a KV secret engine from the Mounts page to start managing secrets"
            />
          ) : (
            <MountSelector
              mounts={kvMounts}
              onSelect={(path, type_) => {
                setMountBase(path);
                setMountType(type_);
                setCurrentPath(path);
              }}
            />
          )
        ) : (
          <div className="flex flex-col gap-4">
            {groupFilters.length > 0 && (
              <div className="flex flex-wrap items-center gap-1 text-sm">
                <button
                  type="button"
                  onClick={() => setGroupFilters([])}
                  className="text-[var(--color-text-muted)] hover:text-[var(--color-text)] transition-colors"
                >
                  All groups
                </button>
                {groupFilters.map((g, i) => (
                  <span key={g} className="flex items-center gap-1">
                    <span className="text-[var(--color-text-muted)]">/</span>
                    <button
                      type="button"
                      onClick={() => setGroupFilters(groupFilters.slice(0, i + 1))}
                      className={
                        i === groupFilters.length - 1
                          ? "text-[var(--color-text)] font-medium"
                          : "text-[var(--color-text-muted)] hover:text-[var(--color-text)] transition-colors"
                      }
                    >
                      {g}
                    </button>
                  </span>
                ))}
              </div>
            )}
            <div className="relative">
              <Search
                size={16}
                className="absolute left-3 top-1/2 -translate-y-1/2 text-[var(--color-text-muted)] pointer-events-none"
              />
              <input
                type="search"
                aria-label="Search secrets"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search secrets by name or tag…"
                className="w-full pl-9 pr-9 py-2 text-sm rounded-lg bg-[var(--color-surface)] border border-[var(--color-border)]
                  placeholder:text-[var(--color-text-muted)] focus:outline-none focus:border-[var(--color-primary)]"
              />
              {query && (
                <button
                  type="button"
                  aria-label="Clear search"
                  onClick={() => setQuery("")}
                  className="absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded text-[var(--color-text-muted)] hover:text-[var(--color-text)]"
                >
                  <X size={14} />
                </button>
              )}
            </div>
            <GroupsSection
              groups={groupOptions}
              selected={null}
              onSelect={(name) => {
                if (name) setGroupFilters([...groupFilters, name]);
              }}
              itemKindPlural="secrets"
            />

            <div className="flex gap-4">
            {/* Secret tree */}
            <Card className="w-96 shrink-0" title="Secrets">
              {rootKeys === undefined ? (
                <p className="text-sm text-[var(--color-text-muted)]">Loading...</p>
              ) : rootKeys.length === 0 ? (
                <EmptyState title="No secrets" description="Create your first secret" />
              ) : (
                <>
                  <SecretsTree
                    root={currentPath}
                    nodes={nodes}
                    expanded={expanded}
                    loadingFolders={loadingFolders}
                    meta={meta}
                    selected={selectedKey}
                    activeFolder={activeFolder}
                    searching={searching}
                    filtering={filtering}
                    leafVisible={leafVisible}
                    isCaller={isCaller}
                    groupsFor={groupsForKey}
                    onToggleFolder={toggleFolder}
                    onSelect={handleSelectKey}
                    onTagClick={setQuery}
                  />
                  {searchLoading && (
                    <p className="mt-2 text-xs text-[var(--color-text-muted)]">Searching all folders…</p>
                  )}
                  {filtering && !searchLoading && !treeHasVisible && (
                    <EmptyState
                      title={searching ? "No matching secrets" : "No secrets in this group"}
                      description={
                        searching ? "Try a different name or tag" : "Clear the group filter to see all secrets"
                      }
                    />
                  )}
                </>
              )}
            </Card>

            {/* Secret detail */}
            <Card className="flex-1 min-w-0" title={selectedKey ? selectedKey.slice(selectedKey.lastIndexOf("/") + 1) : "Select a secret"}>
              {selectedKey ? (
                showHistory ? (
                  <SecretHistoryPanel
                    versions={versions}
                    loading={loadingVersions}
                    loadVersion={loadSecretVersionData}
                    onRestore={
                      mountType === "kv-v2" ? handleRestoreVersion : undefined
                    }
                    onSoftDelete={
                      mountType === "kv-v2" ? handleSoftDeleteVersion : undefined
                    }
                    onUndelete={
                      mountType === "kv-v2" ? handleUndeleteVersion : undefined
                    }
                    onDestroy={
                      mountType === "kv-v2" ? handleDestroyVersion : undefined
                    }
                    onClose={() => setShowHistory(false)}
                  />
                ) : editingSecret ? (
                  <div className="space-y-3">
                    {mountType === "kv-v2" && (
                      <p className="text-sm text-[var(--color-text-muted)]">
                        Editing{" "}
                        <span className="font-medium text-[var(--color-text)]">
                          {selectedEnv ? `environment "${selectedEnv}"` : "base (shared)"}
                        </span>
                        {selectedEnv &&
                          " — saved keys become overrides for this environment."}
                      </p>
                    )}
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
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-[var(--color-text-muted)]">
                      <span className="inline-flex items-center gap-1.5">
                        <OwnerIcon
                          owner={meta[selectedKey]?.owner}
                          isSelf={isCaller(meta[selectedKey]?.owner)}
                          size={16}
                        />
                        {meta[selectedKey]?.owner === undefined
                          ? "Owner unknown"
                          : meta[selectedKey]?.owner === ""
                            ? "Unowned"
                            : isCaller(meta[selectedKey]?.owner)
                              ? "Owned by you"
                              : "Owned by another user"}
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <ShareIcon shared={meta[selectedKey]?.shared} size={16} />
                        {meta[selectedKey]?.shared === undefined
                          ? "Sharing unknown"
                          : meta[selectedKey]?.shared
                            ? `Shared with ${meta[selectedKey]?.shared}`
                            : "Not shared"}
                      </span>
                    </div>
                    {mountType === "kv-v2" ? (
                      <div>
                        <div className="text-xs font-medium text-[var(--color-text-muted)] mb-1">Tags</div>
                        <TagEditor
                          tags={meta[selectedKey]?.tags ?? []}
                          onChange={saveTags}
                          disabled={savingTags}
                          suggestions={knownTags}
                        />
                      </div>
                    ) : (
                      <p className="text-xs text-[var(--color-text-muted)]">
                        Tags need a KV v2 mount; this mount is KV v1.
                      </p>
                    )}
                    {mountType === "kv-v2" && envOptions.length > 1 && (
                      <div className="flex items-end gap-2">
                        <Select
                          label="Environment"
                          className="max-w-[14rem]"
                          options={envOptions}
                          value={selectedEnv ?? "__base__"}
                          onChange={(e) =>
                            selectEnv(e.target.value === "__base__" ? null : e.target.value)
                          }
                        />
                        {selectedEnv && (
                          <span className="pb-2">
                            <Badge variant="info" label={`base + ${selectedEnv} overrides`} />
                          </span>
                        )}
                      </div>
                    )}
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="text-[var(--color-text-muted)] text-left">
                          <th className="pb-2 font-medium">Key</th>
                          <th className="pb-2 font-medium">Value</th>
                        </tr>
                      </thead>
                      <tbody>
                        {Object.entries(secretData).map(([k, v]) => {
                          const overridden =
                            selectedEnv != null &&
                            (!(k in baseData) || String(baseData[k]) !== String(v));
                          return (
                            <tr key={k} className="border-t border-[var(--color-border)]">
                              <td className="py-2 font-mono text-[var(--color-primary)]">
                                <span className="min-w-0 truncate">{k}</span>
                                {selectedEnv && (
                                  <span
                                    className={`ml-2 text-[10px] uppercase tracking-wide ${
                                      overridden
                                        ? "text-[var(--color-primary)]"
                                        : "text-[var(--color-text-muted)]"
                                    }`}
                                  >
                                    {overridden ? "override" : "inherited"}
                                  </span>
                                )}
                              </td>
                              <td className="py-2 font-mono">
                                <MaskedValue value={String(v)} />
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                    {policyPath && (
                      <CopyablePath
                        path={policyPath}
                        hint="Full namespace-qualified path — paste into a policy path stanza."
                      />
                    )}
                    <div className="flex flex-wrap gap-2 pt-2">
                      <Button size="sm" onClick={startEdit}>
                        Edit
                      </Button>
                      {mountType === "kv-v2" && (
                        <Button size="sm" variant="secondary" onClick={openHistory}>
                          History
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => setShareTarget(selectedKey)}
                      >
                        Share
                      </Button>
                      {activeNamespace === "" && selectedKey && (
                        <Button
                          size="sm"
                          variant="secondary"
                          title="Publish this secret to someone outside the vault through a Share Viewer"
                          onClick={() =>
                            setExternalShare({
                              kind: "kv",
                              path: secretOwnPath(selectedKey),
                              fields: Object.keys(secretData).sort(),
                              versioned: mountType === "kv-v2",
                            })
                          }
                        >
                          Share externally
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={transferBlockedReason !== undefined}
                        title={transferBlockedReason}
                        onClick={() => {
                          if (transferName === null) return;
                          setTransferTarget({
                            mount: mountBase.replace(/\/+$/, ""),
                            name: transferName,
                            listKey: selectedKey,
                            listPath: currentPath,
                          });
                        }}
                      >
                        Copy / Move to namespace
                      </Button>
                      <Button
                        variant="danger"
                        size="sm"
                        onClick={() => handleDelete(selectedKey)}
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
          </div>
        )}
        </>
        )}

        {/* Create secret modal */}
        <Modal
          open={showCreate}
          onClose={() => setShowCreate(false)}
          title="Create Secret"
          actions={
            <>
              <Button variant="ghost" onClick={() => setShowCreate(false)}>
                Cancel
              </Button>
              <Button onClick={handleCreate} disabled={!newKey}>
                Create
              </Button>
            </>
          }
        >
          <div className="space-y-4">
            <p className="text-xs text-[var(--color-text-muted)]">
              Location: <span className="font-mono">{activeFolder || currentPath}</span>
              {" "}— pick another folder in the tree first to create it elsewhere.
            </p>
            <Input
              label="Key Name"
              value={newKey}
              onChange={(e) => setNewKey(e.target.value)}
              placeholder="my-secret"
            />
            {mountType === "kv-v2" && (
              <Input
                label="Environment (optional)"
                value={newEnv}
                onChange={(e) => setNewEnv(e.target.value)}
                placeholder="leave blank for base / shared"
              />
            )}
            {mountType === "kv-v2" && (
              <div>
                <div className="text-xs font-medium text-[var(--color-text-muted)] mb-1">Tags (optional)</div>
                <TagEditor tags={newTags} onChange={setNewTags} suggestions={knownTags} />
              </div>
            )}
            <SecretPairsEditor pairs={createPairs} onChange={setCreatePairs} />
          </div>
        </Modal>

        {/* Copy / move to another namespace. Held at page level so its result
            stays visible after a move removes the secret from the list. */}
        {transferTarget && (
          <TransferToNamespaceModal
            kind="kv-secret"
            namespace={activeNamespace}
            mount={transferTarget.mount}
            path={transferTarget.name}
            onClose={() => {
              if (
                transferMoved.current &&
                selectedKey === transferTarget.listKey &&
                currentPath === transferTarget.listPath
              ) {
                setSelectedKey(null);
                setSecretData({});
                setEditingSecret(false);
              }
              transferMoved.current = false;
              setTransferTarget(null);
            }}
            onTransferred={(_result, op) => {
              transferMoved.current = op === "move";
              if (selectedKey) void revealPath(selectedKey);
            }}
          />
        )}

        {/* Share secret modal */}
        <Modal
          open={shareTarget !== null}
          onClose={() => setShareTarget(null)}
          title={`Share ${shareTarget ?? ""}`}
          size="lg"
          actions={
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setShareTarget(null)}
            >
              Close
            </Button>
          }
        >
          {shareTarget && (
            <SecretSharingPanel
              fullPath={secretOwnPath(shareTarget)}
              displayPath={(() => {
                // Display-only: prepend the active namespace so it's clear
                // which tenant this owner/share record lives under. The API
                // still receives the mount-relative `fullPath`; the server
                // keys the record on `<ns>/<mount>/<name>` (T499).
                const rel = shareTarget;
                const ns = activeNamespace.replace(/^\/+|\/+$/g, "");
                return ns ? `${ns}/${rel}` : rel;
              })()}
            />
          )}
        </Modal>
        {externalShare && (
          <ShareExternallyModal target={externalShare} onClose={() => setExternalShare(null)} />
        )}
      </div>
    </Layout>
  );
}

/**
 * Owner card + shares table + grant/revoke + admin transfer, all scoped to
 * one KV secret. `fullPath` is its own `<mount>/<name>` (`secretOwnPath`),
 * which the server keys verbatim (T499): `secret/data/x` is the secret
 * `data/x`, never `x` (T508). Everything else lives in `ObjectSharingCard`,
 * shared with resources and file resources.
 */
/** A KV secret's own `<mount>/<name>` for the owner and share endpoints
 *  (T508) and the asset-group map (T507): outer slashes trimmed, nothing
 *  stripped, so `secret/data/x` is the secret `data/x`, never `x`. */
function secretOwnPath(raw: string): string {
  return raw.replace(/^\/+|\/+$/g, "");
}

export function SecretSharingPanel({
  fullPath,
  displayPath,
}: {
  fullPath: string;
  displayPath: string;
}) {
  const { toast } = useToast();
  return (
    <div className="space-y-4">
      <div>
        <label className="block text-xs font-medium text-[var(--color-text-muted)] mb-1">
          Secret path
        </label>
        <code className="font-mono text-xs break-all">{displayPath}</code>
      </div>
      <ObjectSharingCard
        kind="kv-secret"
        target={fullPath}
        label={displayPath}
        noun="KV path"
        // KV is the one kind with a real claim endpoint, so any caller
        // may claim an unowned path — the server decides. See
        // `OwnerAdapter`.
        owner={{
          read: api.getKvOwner,
          transfer: api.transferKvOwner,
          claim: api.claimKvOwner,
        }}
        capabilities={["read", "list", "update", "delete", "create"]}
        toast={toast}
        // The default delegated-admin set (`root`, `admin`,
        // `administrator`, `super-admin`, ...) so an administrator is not
        // locked out of granting. GUI gating only; the API authorizes.
        transferInput="entity-picker"
      />
    </div>
  );
}

function MountSelector({
  mounts,
  onSelect,
}: {
  mounts: KvMount[];
  onSelect: (path: string, mountType: string) => void;
}) {
  return (
    <div className="grid grid-cols-3 gap-3">
      {mounts.map((m) => (
        <button
          key={m.path}
          onClick={() => onSelect(m.path, m.mount_type)}
          className="p-4 bg-[var(--color-surface)] border border-[var(--color-border)] rounded-xl text-left
            hover:border-[var(--color-primary)] hover:bg-[var(--color-surface-hover)] transition-colors"
        >
          <div className="font-mono text-[var(--color-primary)] font-medium">{m.path}</div>
          <div className="text-xs text-[var(--color-text-muted)] mt-1">{m.mount_type}</div>
        </button>
      ))}
    </div>
  );
}

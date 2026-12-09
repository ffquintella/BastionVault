import { useState, type ReactNode } from "react";
import {
  ChevronDown,
  ChevronRight,
  Folder,
  FolderOpen,
  KeyRound,
  Lock,
  Share2,
  Tag,
  User,
  UserCheck,
  UserX,
  X,
} from "lucide-react";

/** What the tree knows about one secret beyond its name. Every field is
 *  `undefined` until its lookup answers, so a row never claims "private" or
 *  "unowned" before the server has said so. */
export interface LeafMeta {
  /** Owner entity id; `""` when the secret has no owner record. */
  owner?: string;
  /** Number of shares granted on the secret. */
  shared?: number;
  tags?: string[];
}

/** Owner indicator: who holds the secret, as an icon (the text is the tooltip). */
export function OwnerIcon({
  owner,
  isSelf,
  size = 14,
}: {
  owner: string | undefined;
  isSelf: boolean;
  size?: number;
}) {
  if (owner === undefined) return null;
  if (owner === "") {
    return (
      <span title="Unowned — the next write captures ownership" aria-label="Unowned" className="text-[var(--color-warning)]">
        <UserX size={size} />
      </span>
    );
  }
  if (isSelf) {
    return (
      <span title="Owned by you" aria-label="Owned by you" className="text-[var(--color-success)]">
        <UserCheck size={size} />
      </span>
    );
  }
  return (
    <span title={`Owned by ${owner}`} aria-label="Owned by another user" className="text-[var(--color-text-muted)]">
      <User size={size} />
    </span>
  );
}

/** Sharing indicator: shared with others, or private to its owner. */
export function ShareIcon({ shared, size = 14 }: { shared: number | undefined; size?: number }) {
  if (shared === undefined) return null;
  if (shared > 0) {
    return (
      <span
        title={`Shared with ${shared} ${shared === 1 ? "grantee" : "grantees"}`}
        aria-label="Shared"
        className="text-[var(--color-primary)]"
      >
        <Share2 size={size} />
      </span>
    );
  }
  return (
    <span title="Not shared" aria-label="Not shared" className="text-[var(--color-text-muted)] opacity-60">
      <Lock size={size} />
    </span>
  );
}

const MAX_ROW_TAGS = 3;

interface SecretsTreeProps {
  /** The mount's own path, e.g. `secret/` — the tree's root folder. */
  root: string;
  /** Listing of every folder loaded so far, by folder path (trailing `/`). */
  nodes: Record<string, string[]>;
  expanded: Set<string>;
  loadingFolders: Set<string>;
  meta: Record<string, LeafMeta>;
  selected: string | null;
  /** Folder a new secret would land in; drawn with a subtle accent. */
  activeFolder: string;
  /** True while a search is active: matching branches open by themselves. */
  searching: boolean;
  /** True when a search or group filter narrows the tree. */
  filtering: boolean;
  /** Whether a secret (full path) passes the active search and group filters. */
  leafVisible: (fullPath: string) => boolean;
  isCaller: (entityId: string | undefined) => boolean;
  groupsFor: (fullPath: string) => string[];
  onToggleFolder: (folder: string) => void;
  onSelect: (fullPath: string) => void;
  onTagClick: (tag: string) => void;
}

/**
 * Collapsible folder tree of one KV mount. Folders open and close in place
 * (children load on first open); secrets carry owner, sharing and tag
 * indicators. Rendering is pure — all fetching lives in the page.
 */
export function SecretsTree(props: SecretsTreeProps) {
  const { root, nodes, expanded, loadingFolders, meta, selected, activeFolder, searching, filtering } = props;

  /** Rows for one folder's children, and how many secrets under it are visible. */
  function branch(folder: string, depth: number): { rows: ReactNode[]; count: number } {
    const rows: ReactNode[] = [];
    let count = 0;
    for (const key of nodes[folder] ?? []) {
      const full = folder + key;
      if (key.endsWith("/")) {
        const sub = branch(full, depth + 1);
        const loaded = nodes[full] !== undefined;
        // A search or group filter keeps only folders that lead to a match.
        // A folder not loaded yet cannot be judged, so it stays unless a
        // search (which loads everything first) is running.
        if (filtering && (loaded || searching) && sub.count === 0) continue;
        const open = searching ? sub.count > 0 : expanded.has(full);
        count += sub.count;
        rows.push(
          <FolderRow
            key={full}
            name={key.slice(0, -1)}
            path={full}
            depth={depth}
            open={open}
            loading={loadingFolders.has(full)}
            active={activeFolder === full}
            childCount={loaded ? (searching ? sub.count : (nodes[full] ?? []).length) : undefined}
            onToggle={() => props.onToggleFolder(full)}
          />,
        );
        if (open) {
          if (sub.rows.length === 0 && loaded && !loadingFolders.has(full)) {
            rows.push(
              <div
                key={`${full}__empty`}
                className="text-xs italic text-[var(--color-text-muted)] py-1"
                style={{ paddingLeft: 12 + (depth + 1) * 16 + 20 }}
              >
                Empty folder
              </div>,
            );
          }
          rows.push(...sub.rows);
        }
      } else {
        if (!props.leafVisible(full)) continue;
        count += 1;
        rows.push(
          <LeafRow
            key={full}
            name={key}
            path={full}
            depth={depth}
            selected={selected === full}
            meta={meta[full]}
            isSelf={props.isCaller(meta[full]?.owner)}
            groups={props.groupsFor(full)}
            onSelect={() => props.onSelect(full)}
            onTagClick={props.onTagClick}
          />,
        );
      }
    }
    return { rows, count };
  }

  const { rows } = branch(root, 0);
  return (
    <div role="tree" aria-label="Secrets" className="space-y-0.5 -mx-1">
      {rows}
    </div>
  );
}

function FolderRow({
  name,
  path,
  depth,
  open,
  loading,
  active,
  childCount,
  onToggle,
}: {
  name: string;
  path: string;
  depth: number;
  open: boolean;
  loading: boolean;
  active: boolean;
  childCount: number | undefined;
  onToggle: () => void;
}) {
  const Chevron = open ? ChevronDown : ChevronRight;
  const FolderIcon = open ? FolderOpen : Folder;
  return (
    <button
      type="button"
      role="treeitem"
      aria-expanded={open}
      data-folder-path={path}
      onClick={onToggle}
      className={`w-full flex items-center gap-1.5 pr-2 py-1.5 rounded text-sm text-left transition-colors
        hover:bg-[var(--color-surface-hover)] ${
          active ? "text-[var(--color-text)]" : "text-[var(--color-text-muted)] hover:text-[var(--color-text)]"
        }`}
      style={{ paddingLeft: 8 + depth * 16 }}
    >
      <Chevron size={14} className={`shrink-0 ${loading ? "animate-pulse" : ""}`} />
      <FolderIcon size={16} className="shrink-0 text-amber-400" />
      <span className="truncate font-medium">{name}</span>
      {childCount !== undefined && (
        <span className="ml-auto shrink-0 text-[10px] text-[var(--color-text-muted)]">{childCount}</span>
      )}
    </button>
  );
}

function LeafRow({
  name,
  path,
  depth,
  selected,
  meta,
  isSelf,
  groups,
  onSelect,
  onTagClick,
}: {
  name: string;
  path: string;
  depth: number;
  selected: boolean;
  meta: LeafMeta | undefined;
  isSelf: boolean;
  groups: string[];
  onSelect: () => void;
  onTagClick: (tag: string) => void;
}) {
  const tags = meta?.tags ?? [];
  const muted = selected ? "text-white/80" : "text-[var(--color-text-muted)]";
  return (
    <div data-secret-path={path}>
      <button
        type="button"
        role="treeitem"
        aria-selected={selected}
        onClick={onSelect}
        className={`w-full text-left pr-2 py-1.5 rounded text-sm transition-colors ${
          selected
            ? "bg-[var(--color-primary)] text-white"
            : "text-[var(--color-text-muted)] hover:bg-[var(--color-surface-hover)] hover:text-[var(--color-text)]"
        }`}
        style={{ paddingLeft: 8 + depth * 16 + 20 }}
      >
        <div className="flex items-center gap-2 min-w-0">
          <KeyRound size={14} className={`shrink-0 ${selected ? "text-white" : "text-[var(--color-primary)]"}`} />
          <span className="truncate">{name}</span>
          <span className={`ml-auto flex shrink-0 items-center gap-1.5 ${selected ? "[&_*]:!text-white" : ""}`}>
            <ShareIcon shared={meta?.shared} />
            <OwnerIcon owner={meta?.owner} isSelf={isSelf} />
          </span>
        </div>
        {(tags.length > 0 || groups.length > 0) && (
          <div className="flex flex-wrap gap-1 mt-1 pl-[22px]">
            {tags.slice(0, MAX_ROW_TAGS).map((t) => (
              <span
                key={t}
                role="button"
                tabIndex={0}
                title={`Filter by tag "${t}"`}
                onClick={(e) => {
                  e.stopPropagation();
                  onTagClick(t);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.stopPropagation();
                    onTagClick(t);
                  }
                }}
                className={`inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded-full text-[10px] border ${
                  selected
                    ? "border-white/40 text-white"
                    : "border-[var(--color-border)] text-[var(--color-text-muted)] hover:text-[var(--color-text)]"
                }`}
              >
                <Tag size={9} />
                {t}
              </span>
            ))}
            {tags.length > MAX_ROW_TAGS && (
              <span className={`text-[10px] self-center ${muted}`} title={tags.slice(MAX_ROW_TAGS).join(", ")}>
                +{tags.length - MAX_ROW_TAGS}
              </span>
            )}
            {groups.map((g) => (
              <span
                key={g}
                className="px-1.5 py-0.5 bg-[var(--color-primary)] text-white rounded text-[10px] ring-1 ring-white/20"
                title={`Member of asset group "${g}"`}
              >
                {g}
              </span>
            ))}
          </div>
        )}
      </button>
    </div>
  );
}

/**
 * Tag chips with an inline "add" box. Controlled: every add or remove calls
 * `onChange` with the whole new list and the owner persists it (or, in the
 * create dialog, just holds it). The server trims, lower-cases and dedupes, so
 * the same normalisation is applied here to keep the two lists identical.
 */
export function TagEditor({
  tags,
  onChange,
  disabled,
  suggestions = [],
  max = 32,
}: {
  tags: string[];
  onChange: (next: string[]) => void;
  disabled?: boolean;
  suggestions?: string[];
  max?: number;
}) {
  const [draft, setDraft] = useState("");
  const listId = "secret-tag-suggestions";

  function commit(raw: string) {
    const parts = raw
      .split(",")
      .map((t) => t.trim().toLowerCase())
      .filter(Boolean);
    if (parts.length === 0) return;
    const next = [...tags];
    for (const t of parts) if (!next.includes(t) && next.length < max) next.push(t);
    setDraft("");
    if (next.length !== tags.length) onChange(next);
  }

  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {tags.map((t) => (
        <span
          key={t}
          className="inline-flex items-center gap-1 pl-2 pr-1 py-0.5 rounded-full text-xs border border-[var(--color-border)] bg-[var(--color-surface-hover)]"
        >
          <Tag size={11} className="text-[var(--color-primary)]" />
          {t}
          {!disabled && (
            <button
              type="button"
              aria-label={`Remove tag ${t}`}
              onClick={() => onChange(tags.filter((x) => x !== t))}
              className="rounded-full p-0.5 hover:bg-[var(--color-border)]"
            >
              <X size={11} />
            </button>
          )}
        </span>
      ))}
      {!disabled && tags.length < max && (
        <>
          <input
            aria-label="Add tag"
            list={listId}
            value={draft}
            maxLength={48}
            placeholder={tags.length === 0 ? "Add a tag…" : "+ tag"}
            onChange={(e) => {
              // A typed comma commits what came before it.
              if (e.target.value.includes(",")) commit(e.target.value);
              else setDraft(e.target.value);
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                commit(draft);
              } else if (e.key === "Backspace" && draft === "" && tags.length > 0) {
                onChange(tags.slice(0, -1));
              }
            }}
            onBlur={() => commit(draft)}
            className="min-w-[6rem] w-28 px-2 py-0.5 text-xs rounded-full bg-transparent border border-dashed border-[var(--color-border)]
              focus:outline-none focus:border-[var(--color-primary)]"
          />
          <datalist id={listId}>
            {suggestions
              .filter((s) => !tags.includes(s))
              .map((s) => (
                <option key={s} value={s} />
              ))}
          </datalist>
        </>
      )}
      {disabled && tags.length === 0 && (
        <span className="text-xs text-[var(--color-text-muted)]">No tags</span>
      )}
    </div>
  );
}

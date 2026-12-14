import { useMemo, useState } from "react";

/** MIME-ish drag type carrying a file id from a table row onto a folder. */
export const FILE_DRAG_TYPE = "application/x-bv-file-id";

/** `a/b/c` -> [`a`, `a/b`, `a/b/c`]. */
export function folderAncestors(path: string): string[] {
  const out: string[] = [];
  let acc = "";
  for (const seg of path.split("/").filter(Boolean)) {
    acc = acc ? `${acc}/${seg}` : seg;
    out.push(acc);
  }
  return out;
}

/** True when `candidate` is `folder` or lives underneath it. */
export function inFolderSubtree(candidate: string, folder: string): boolean {
  return candidate === folder || candidate.startsWith(`${folder}/`);
}

/** Last path segment, for display. */
export function folderLeaf(path: string): string {
  const i = path.lastIndexOf("/");
  return i < 0 ? path : path.slice(i + 1);
}

interface Props {
  /** Every known folder path (ancestors need not be listed). */
  folders: string[];
  /** Files per folder path (direct children only); "" is the root. */
  counts: Record<string, number>;
  total: number;
  /** `null` = all files, `""` = root, otherwise a folder path. */
  current: string | null;
  onSelect: (folder: string | null) => void;
  /** Called when a file row is dropped on a folder (`""` = root). */
  onDropFile: (fileId: string, folder: string) => void;
}

export function FileFolderTree({ folders, counts, total, current, onSelect, onDropFile }: Props) {
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const [dropTarget, setDropTarget] = useState<string | null>(null);

  const all = useMemo(() => {
    const set = new Set<string>();
    for (const f of folders) folderAncestors(f).forEach((p) => set.add(p));
    return Array.from(set).sort((a, b) => a.localeCompare(b));
  }, [folders]);

  // Files in the whole subtree, so a collapsed parent still shows its weight.
  const subtreeCount = (path: string) =>
    Object.entries(counts).reduce((n, [p, c]) => (p && inFolderSubtree(p, path) ? n + c : n), 0);

  const visible = all.filter((p) => {
    const parts = folderAncestors(p);
    return !parts.slice(0, -1).some((a) => collapsed.has(a));
  });

  function toggle(path: string) {
    setCollapsed((s) => {
      const n = new Set(s);
      if (n.has(path)) n.delete(path);
      else n.add(path);
      return n;
    });
  }

  function dropProps(folder: string) {
    return {
      onDragOver: (e: React.DragEvent) => {
        if (Array.from(e.dataTransfer.types).includes(FILE_DRAG_TYPE)) {
          e.preventDefault();
          setDropTarget(folder);
        }
      },
      onDragLeave: () => setDropTarget((t) => (t === folder ? null : t)),
      onDrop: (e: React.DragEvent) => {
        const id = e.dataTransfer.getData(FILE_DRAG_TYPE);
        setDropTarget(null);
        if (id) {
          e.preventDefault();
          onDropFile(id, folder);
        }
      },
    };
  }

  const rowCls = (active: boolean, over: boolean) =>
    `flex items-center gap-1 rounded px-2 py-1 text-sm cursor-pointer select-none min-w-0 ${
      over
        ? "bg-[var(--color-primary)]/20 ring-1 ring-[var(--color-primary)]"
        : active
          ? "bg-[var(--color-primary)]/15 font-medium"
          : "hover:bg-[var(--color-bg)]"
    }`;

  return (
    <nav aria-label="Folders" className="flex flex-col gap-0.5">
      <div className={rowCls(current === null, false)} onClick={() => onSelect(null)}>
        <span className="w-4" />
        <span className="min-w-0 flex-1 truncate">All files</span>
        <span className="text-xs text-[var(--color-text-muted)]">{total}</span>
      </div>
      <div
        className={rowCls(current === "", dropTarget === "")}
        onClick={() => onSelect("")}
        {...dropProps("")}
      >
        <span className="w-4" />
        <span className="min-w-0 flex-1 truncate">Root (no folder)</span>
        <span className="text-xs text-[var(--color-text-muted)]">{counts[""] ?? 0}</span>
      </div>
      {visible.map((p) => {
        const depth = folderAncestors(p).length - 1;
        const hasChildren = all.some((o) => o !== p && o.startsWith(`${p}/`));
        return (
          <div
            key={p}
            className={rowCls(current === p, dropTarget === p)}
            style={{ paddingLeft: `${0.5 + depth * 1}rem` }}
            onClick={() => onSelect(p)}
            title={p}
            {...dropProps(p)}
          >
            {hasChildren ? (
              <button
                type="button"
                aria-label={collapsed.has(p) ? `Expand ${p}` : `Collapse ${p}`}
                className="w-4 text-xs text-[var(--color-text-muted)]"
                onClick={(e) => {
                  e.stopPropagation();
                  toggle(p);
                }}
              >
                {collapsed.has(p) ? "▸" : "▾"}
              </button>
            ) : (
              <span className="w-4" />
            )}
            <span className="min-w-0 flex-1 truncate">{folderLeaf(p)}</span>
            <span className="text-xs text-[var(--color-text-muted)]">{subtreeCount(p)}</span>
          </div>
        );
      })}
    </nav>
  );
}

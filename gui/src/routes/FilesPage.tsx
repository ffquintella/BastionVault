import { useState, useEffect, useRef, useMemo } from "react";
import { Layout } from "../components/Layout";
import {
  Button,
  Card,
  Input,
  Table,
  Modal,
  ConfirmModal,
  CopyablePath,
  Tabs,
  useToast,
} from "../components/ui";
import type { FileMeta, FileSyncTarget, FileVersionInfo } from "../lib/types";
import { FileSharingCard } from "../components/FileSharingCard";
import * as api from "../lib/api";
import { extractError } from "../lib/error";
import { useNamespaceStore } from "../stores/namespaceStore";
import { TargetPicker } from "../components/ui/TargetPicker";
import {
  FileFolderTree,
  FILE_DRAG_TYPE,
  folderAncestors,
  folderLeaf,
  inFolderSubtree,
} from "../components/FileFolderTree";

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary);
}

export function FilesPage() {
  const { toast } = useToast();
  const [metas, setMetas] = useState<FileMeta[]>([]);
  const [selected, setSelected] = useState<FileMeta | null>(null);
  // Which tab the detail modal opens on. The row's Share button routes
  // through the same modal so the ownership/permission model lives in
  // one place (FileSharingCard) rather than being duplicated per entry.
  const [detailTab, setDetailTab] = useState("info");
  // True when the list below came from the caller's share pointers
  // rather than a full enumeration — worth saying so, otherwise the
  // page looks like the vault only holds the shared files.
  const [sharedOnly, setSharedOnly] = useState(false);
  const [editing, setEditing] = useState<FileMeta | null>(null);
  const [showUpload, setShowUpload] = useState(false);
  const [initialDropFile, setInitialDropFile] = useState<File | null>(null);
  const [pageDragOver, setPageDragOver] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<FileMeta | null>(null);
  // Folder view. `null` = every file, `""` = files with no folder.
  const [serverFolders, setServerFolders] = useState<string[]>([]);
  const [currentFolder, setCurrentFolder] = useState<string | null>(null);
  const [moving, setMoving] = useState<FileMeta | null>(null);
  const [folderDialog, setFolderDialog] = useState<
    "new" | "rename" | "delete" | null
  >(null);
  // Folder the "new folder" dialog creates under ("" = top level).
  const [newParent, setNewParent] = useState("");

  // Union of the server's list and what the loaded files imply, so the
  // tree still works for a caller who may not list folders.
  const folders = useMemo(() => {
    const set = new Set<string>();
    for (const f of serverFolders) folderAncestors(f).forEach((p) => set.add(p));
    for (const m of metas)
      folderAncestors(m.folder ?? "").forEach((p) => set.add(p));
    return Array.from(set).sort((a, b) => a.localeCompare(b));
  }, [serverFolders, metas]);

  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const m of metas) c[m.folder ?? ""] = (c[m.folder ?? ""] ?? 0) + 1;
    return c;
  }, [metas]);

  const shownMetas = useMemo(
    () =>
      currentFolder === null
        ? metas
        : metas.filter((m) => (m.folder ?? "") === currentFolder),
    [metas, currentFolder],
  );

  async function refreshFolders() {
    try {
      setServerFolders(await api.listFileFolders());
    } catch {
      /* not permitted: the tree falls back to the folders the files imply */
    }
  }

  async function doMove(id: string, folder: string) {
    try {
      await api.moveFile(id, folder);
      toast("success", folder ? `Moved to ${folder}` : "Moved to root");
      await refresh();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function loadMetas(ids: string[]): Promise<FileMeta[]> {
    const loaded: FileMeta[] = [];
    for (const id of ids) {
      try {
        loaded.push(await api.readFileMeta(id));
      } catch {
        /* ignore individual read failures so the list still renders */
      }
    }
    loaded.sort((a, b) => (a.updated_at < b.updated_at ? 1 : -1));
    return loaded;
  }

  async function refresh() {
    void refreshFolders();
    try {
      const result = await api.listFiles();
      setMetas(await loadMetas(result.ids));
      setSharedOnly(false);
    } catch (e) {
      // A grantee holds capabilities on `files/files/<id>` only — the
      // list path itself is not covered by a file share, so enumeration
      // 403s for anyone who is not the owner or an admin. Fall back to
      // the caller's own share pointers so a shared file is still
      // reachable in the GUI. Mirrors the resource list fallback.
      try {
        const mine = await api.listSharesForMe();
        const ids = mine.entries
          .filter((p) => p.target_kind === "file")
          .map((p) => p.target_path);
        if (ids.length === 0) throw e;
        setMetas(await loadMetas(ids));
        setSharedOnly(true);
      } catch {
        toast("error", extractError(e));
      }
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  async function doDelete(m: FileMeta) {
    try {
      await api.deleteFile(m.id);
      toast("success", `Deleted ${m.name || m.id}`);
      if (selected?.id === m.id) setSelected(null);
      await refresh();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setConfirmDelete(null);
    }
  }

  async function doDownload(m: FileMeta) {
    try {
      const { save } = await import("@tauri-apps/plugin-dialog");
      const target = await save({
        title: "Save file",
        defaultPath: m.name || m.id,
      });
      if (!target) return;
      const n = await api.exportFileToPath({ id: m.id, targetPath: target });
      toast("success", `Saved ${n} bytes → ${target}`);
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  return (
    <Layout>
      <div
        className="flex flex-col gap-4 relative"
        onDragOver={(e) => {
          // Only react to drags that carry a file payload — avoids
          // hijacking drag-reorders or text selection inside the page.
          if (Array.from(e.dataTransfer.types || []).includes("Files")) {
            e.preventDefault();
            setPageDragOver(true);
          }
        }}
        onDragLeave={(e) => {
          // Fires for every child too; only dismiss when the pointer
          // actually leaves the container.
          if (e.currentTarget === e.target) setPageDragOver(false);
        }}
        onDrop={(e) => {
          if (Array.from(e.dataTransfer.types || []).includes("Files")) {
            e.preventDefault();
            setPageDragOver(false);
            const f = e.dataTransfer.files?.[0];
            if (f) {
              setInitialDropFile(f);
              setShowUpload(true);
            }
          }
        }}
      >
        <div className="flex items-center justify-between">
          <h1 className="text-2xl font-semibold">Files</h1>
          <div className="flex gap-2">
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                setNewParent(currentFolder ?? "");
                setFolderDialog("new");
              }}
            >
              New Folder
            </Button>
            <Button
              size="sm"
              onClick={() => {
                setInitialDropFile(null);
                setShowUpload(true);
              }}
            >
              Upload File
            </Button>
          </div>
        </div>

        {pageDragOver && (
          <div className="pointer-events-none absolute inset-0 z-10 flex items-center justify-center rounded-lg border-2 border-dashed border-[var(--color-primary)] bg-[var(--color-primary)]/10">
            <div className="rounded bg-[var(--color-surface)] px-4 py-2 text-sm font-medium">
              Drop to upload
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-[16rem_minmax(0,1fr)]">
        <Card title="Folders">
          <FileFolderTree
            onCreateChild={(parent) => {
              setNewParent(parent);
              setFolderDialog("new");
            }}
            folders={folders}
            counts={counts}
            total={metas.length}
            current={currentFolder}
            onSelect={setCurrentFolder}
            onDropFile={(id, folder) => {
              const m = metas.find((x) => x.id === id);
              if (m && (m.folder ?? "") !== folder) void doMove(id, folder);
            }}
          />
          {currentFolder && (
            <div className="mt-3 flex gap-2 border-t border-[var(--color-border)] pt-3">
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setFolderDialog("rename")}
              >
                Rename
              </Button>
              <Button
                size="sm"
                variant="danger"
                onClick={() => setFolderDialog("delete")}
              >
                Delete
              </Button>
            </div>
          )}
        </Card>
        <Card
          title={
            sharedOnly
              ? "Shared with me"
              : currentFolder === null
                ? "All Files"
                : currentFolder === ""
                  ? "Root"
                  : currentFolder
          }
        >
          {sharedOnly && (
            <p className="mb-3 text-xs text-[var(--color-text-muted)]">
              Listing every file did not succeed for this token — usually
              because a file share covers the file itself and not the list
              path. Only the files explicitly shared with you are shown.
            </p>
          )}
          <Table<FileMeta>
            columns={[
              {
                key: "name",
                header: "Name",
                render: (m) => (
                  <span
                    draggable
                    onDragStart={(e) => {
                      e.dataTransfer.setData(FILE_DRAG_TYPE, m.id);
                      e.dataTransfer.effectAllowed = "move";
                    }}
                    title="Drag onto a folder to move"
                    className="cursor-grab"
                  >
                    {m.name ? m.name : <span className="opacity-60">{m.id}</span>}
                    {currentFolder === null && m.folder && (
                      <span className="ml-2 text-xs text-[var(--color-text-muted)]">
                        {m.folder}
                      </span>
                    )}
                  </span>
                ),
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
                  <div className="flex gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => {
                        setDetailTab("info");
                        setSelected(m);
                      }}
                    >
                      Details
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => setEditing(m)}
                    >
                      Edit
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => setMoving(m)}
                    >
                      Move
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => {
                        setDetailTab("sharing");
                        setSelected(m);
                      }}
                    >
                      Share
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => doDownload(m)}
                    >
                      Download
                    </Button>
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => setConfirmDelete(m)}
                    >
                      Delete
                    </Button>
                  </div>
                ),
              },
            ]}
            data={shownMetas}
            rowKey={(m) => m.id}
            emptyMessage={
              currentFolder === null
                ? "No files yet. Upload one to get started."
                : "This folder is empty."
            }
          />
        </Card>
        </div>
      </div>

      <UploadModal
        open={showUpload}
        onClose={() => {
          setShowUpload(false);
          setInitialDropFile(null);
        }}
        onCreated={async () => {
          setShowUpload(false);
          setInitialDropFile(null);
          await refresh();
        }}
        initialFile={initialDropFile}
        folders={folders}
        defaultFolder={currentFolder ?? ""}
      />

      {moving && (
        <MoveFileModal
          meta={moving}
          folders={folders}
          onClose={() => setMoving(null)}
          onMove={async (folder) => {
            const m = moving;
            setMoving(null);
            await doMove(m.id, folder);
          }}
        />
      )}

      {(folderDialog === "new" || folderDialog === "rename") && (
        <FolderNameModal
          mode={folderDialog}
          parent={folderDialog === "new" ? newParent : (currentFolder ?? "")}
          onClose={() => setFolderDialog(null)}
          onSubmit={async (path) => {
            try {
              if (folderDialog === "new") {
                await api.createFileFolder(path);
                toast("success", `Created ${path}`);
              } else if (currentFolder) {
                const n = await api.renameFileFolder(currentFolder, path);
                toast("success", `Renamed (${n} file${n === 1 ? "" : "s"} moved)`);
              }
              setFolderDialog(null);
              setCurrentFolder(path);
              await refresh();
            } catch (e) {
              toast("error", extractError(e));
            }
          }}
        />
      )}

      <ConfirmModal
        open={folderDialog === "delete" && !!currentFolder}
        onClose={() => setFolderDialog(null)}
        title="Delete folder?"
        message={`Folder "${currentFolder ?? ""}" will be removed. Only an empty folder can be deleted; its files are never deleted.`}
        confirmLabel="Delete"
        onConfirm={async () => {
          if (!currentFolder) return;
          try {
            await api.deleteFileFolder(currentFolder);
            toast("success", `Deleted ${currentFolder}`);
            const parent = folderAncestors(currentFolder).slice(-2, -1)[0];
            setCurrentFolder(parent ?? null);
            await refresh();
          } catch (e) {
            toast("error", extractError(e));
          } finally {
            setFolderDialog(null);
          }
        }}
      />

      {selected && (
        <FileDetailModal
          meta={selected}
          initialTab={detailTab}
          onClose={() => setSelected(null)}
          onEdit={() => setEditing(selected)}
          onChanged={async () => {
            await refresh();
            if (selected) {
              try {
                setSelected(await api.readFileMeta(selected.id));
              } catch {
                setSelected(null);
              }
            }
          }}
        />
      )}

      {editing && (
        <EditMetaModal
          meta={editing}
          folders={folders}
          onClose={() => setEditing(null)}
          onSaved={async () => {
            const id = editing.id;
            setEditing(null);
            await refresh();
            if (selected?.id === id) {
              try {
                setSelected(await api.readFileMeta(id));
              } catch {
                /* detail modal stays open with stale meta */
              }
            }
          }}
        />
      )}

      <ConfirmModal
        open={!!confirmDelete}
        onClose={() => setConfirmDelete(null)}
        title="Delete file?"
        message={
          confirmDelete
            ? `This will permanently remove "${
                confirmDelete.name || confirmDelete.id
              }", its content, and all sync-target configurations. Already-synced copies on remote hosts are not touched.`
            : ""
        }
        confirmLabel="Delete"
        onConfirm={() => confirmDelete && doDelete(confirmDelete)}
      />
    </Layout>
  );
}

// ── Upload modal ──────────────────────────────────────────────────

function UploadModal({
  open,
  onClose,
  onCreated,
  initialFile,
  folders,
  defaultFolder,
}: {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
  initialFile?: File | null;
  folders: string[];
  defaultFolder: string;
}) {
  const { toast } = useToast();
  const [folder, setFolder] = useState(defaultFolder);
  const [name, setName] = useState("");
  const [resource, setResource] = useState("");
  const [mimeType, setMimeType] = useState("");
  const [notes, setNotes] = useState("");
  const [bytes, setBytes] = useState<Uint8Array | null>(null);
  const [busy, setBusy] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);

  async function handleFileChoose(f: File | undefined) {
    if (!f) return;
    if (!name) setName(f.name);
    if (!mimeType && f.type) setMimeType(f.type);
    const buf = new Uint8Array(await f.arrayBuffer());
    setBytes(buf);
  }

  // Prefill from a drag-and-drop initiated outside the modal.
  useEffect(() => {
    if (open) setFolder(defaultFolder);
    if (open && initialFile) {
      handleFileChoose(initialFile);
    } else if (!open) {
      // Reset on close so the next open starts fresh.
      setName("");
      setResource("");
      setMimeType("");
      setNotes("");
      setBytes(null);
      setDragOver(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, initialFile]);

  function onDropZone(e: React.DragEvent<HTMLDivElement>) {
    e.preventDefault();
    e.stopPropagation();
    setDragOver(false);
    const f = e.dataTransfer.files?.[0];
    if (f) handleFileChoose(f);
  }

  async function submit() {
    if (!bytes) {
      toast("error", "Choose a file first");
      return;
    }
    if (!name.trim()) {
      toast("error", "Name is required");
      return;
    }
    setBusy(true);
    try {
      await api.createFile({
        name,
        contentBase64: toBase64(bytes),
        resource: resource || undefined,
        folder: folder.trim() || undefined,
        mimeType: mimeType || undefined,
        notes: notes || undefined,
      });
      toast("success", "File uploaded");
      onCreated();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Upload File"
      size="md"
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={busy}>
            {busy ? "Uploading…" : "Upload"}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <div>
          <label className="text-xs text-[var(--color-text-muted)]">File</label>
          <div
            onDragOver={(e) => {
              e.preventDefault();
              e.stopPropagation();
              setDragOver(true);
            }}
            onDragLeave={(e) => {
              e.preventDefault();
              e.stopPropagation();
              setDragOver(false);
            }}
            onDrop={onDropZone}
            className={`mt-1 flex flex-col items-center justify-center gap-2 rounded border-2 border-dashed px-4 py-6 text-sm transition-colors ${
              dragOver
                ? "border-[var(--color-primary)] bg-[var(--color-primary)]/10"
                : "border-[var(--color-border)]"
            }`}
          >
            <div className="text-[var(--color-text-muted)]">
              Drag &amp; drop a file here, or
            </div>
            <div className="flex items-center gap-2">
              <Button
                size="sm"
                variant="secondary"
                onClick={() => fileInput.current?.click()}
              >
                Choose file…
              </Button>
              <span>
                {bytes
                  ? `${fmtBytes(bytes.length)} selected`
                  : "no file selected"}
              </span>
            </div>
            <input
              ref={fileInput}
              type="file"
              style={{ display: "none" }}
              onChange={(e) => handleFileChoose(e.target.files?.[0])}
            />
          </div>
        </div>
        <Input label="Name" value={name} onChange={(e) => setName(e.target.value)} />
        <Input
          label="Folder (optional)"
          list="files-folder-options"
          placeholder="e.g. infra/prod"
          value={folder}
          onChange={(e) => setFolder(e.target.value)}
        />
        <datalist id="files-folder-options">
          {folders.map((f) => (
            <option key={f} value={f} />
          ))}
        </datalist>
        <div className="grid grid-cols-2 gap-3">
          <TargetPicker
            kind="resource"
            label="Resource (optional)"
            value={resource}
            onChange={setResource}
          />
          <Input
            label="MIME type (optional)"
            value={mimeType}
            onChange={(e) => setMimeType(e.target.value)}
          />
        </div>
        <Input
          label="Notes (optional)"
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
        />
      </div>
    </Modal>
  );
}

// ── Detail modal (Info + Sync tabs) ───────────────────────────────

function FileDetailModal({
  meta,
  onClose,
  onEdit,
  onChanged,
  initialTab = "info",
}: {
  meta: FileMeta;
  onClose: () => void;
  onEdit: () => void;
  onChanged: () => void;
  /** Tab to open on — "sharing" when the row's Share button opened us. */
  initialTab?: string;
}) {
  const { toast } = useToast();
  const [active, setActive] = useState(initialTab);
  return (
    <Modal open={true} onClose={onClose} title={meta.name || meta.id} size="lg">
      <Tabs
        tabs={[
          { id: "info", label: "Info" },
          { id: "sharing", label: "Sharing" },
          { id: "sync", label: "Sync" },
          { id: "versions", label: "Versions" },
        ]}
        active={active}
        onChange={setActive}
      />
      <div className="mt-4">
        {active === "info" && <InfoTab meta={meta} onEdit={onEdit} />}
        {active === "sharing" && (
          <FileSharingCard
            fileId={meta.id}
            fileName={meta.name}
            toast={toast}
          />
        )}
        {active === "sync" && <SyncTab meta={meta} onChanged={onChanged} />}
        {active === "versions" && (
          <VersionsTab meta={meta} onChanged={onChanged} />
        )}
      </div>
    </Modal>
  );
}

function VersionsTab({
  meta,
  onChanged,
}: {
  meta: FileMeta;
  onChanged: () => void;
}) {
  const { toast } = useToast();
  const [currentVersion, setCurrentVersion] = useState(0);
  const [versions, setVersions] = useState<FileVersionInfo[]>([]);
  const [confirmRestore, setConfirmRestore] = useState<FileVersionInfo | null>(
    null,
  );

  async function refresh() {
    try {
      const r = await api.listFileVersions(meta.id);
      setCurrentVersion(r.current_version);
      setVersions(r.versions);
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  useEffect(() => {
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [meta.id]);

  async function downloadVersion(v: FileVersionInfo) {
    try {
      const { save } = await import("@tauri-apps/plugin-dialog");
      const target = await save({
        title: "Save file version",
        defaultPath: `${v.name || meta.name || meta.id}.v${v.version}`,
      });
      if (!target) return;
      const n = await api.exportFileToPath({
        id: meta.id,
        targetPath: target,
        version: v.version,
      });
      toast("success", `Saved ${n} bytes → ${target}`);
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function restore(v: FileVersionInfo) {
    try {
      await api.restoreFileVersion(meta.id, v.version);
      toast("success", `Restored v${v.version}`);
      await refresh();
      onChanged();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setConfirmRestore(null);
    }
  }

  return (
    <div className="flex flex-col gap-3">
      <div className="text-sm text-[var(--color-text-muted)]">
        Historical content versions (most recent first). The live content is
        version {currentVersion || "—"}; retention keeps the most recent 5
        prior versions.
      </div>
      <Table<FileVersionInfo>
        columns={[
          { key: "version", header: "Version", render: (v) => `v${v.version}` },
          {
            key: "size_bytes",
            header: "Size",
            render: (v) => fmtBytes(v.size_bytes),
          },
          {
            key: "sha256",
            header: "SHA-256",
            render: (v) => (
              <span className="font-mono text-xs break-all">
                {v.sha256.slice(0, 16)}…
              </span>
            ),
          },
          { key: "user", header: "By", render: (v) => v.user || "—" },
          {
            key: "created_at",
            header: "Displaced at",
            render: (v) =>
              v.created_at ? new Date(v.created_at).toLocaleString() : "—",
          },
          {
            key: "actions",
            header: "",
            render: (v) => (
              <div className="flex gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => downloadVersion(v)}
                >
                  Download
                </Button>
                <Button size="sm" onClick={() => setConfirmRestore(v)}>
                  Restore
                </Button>
              </div>
            ),
          },
        ]}
        data={[...versions].reverse()}
        rowKey={(v) => String(v.version)}
        emptyMessage="No historical versions yet. They accumulate as the file's content is updated."
      />

      <ConfirmModal
        open={!!confirmRestore}
        onClose={() => setConfirmRestore(null)}
        title="Restore version?"
        message={
          confirmRestore
            ? `Replace the current content with version ${confirmRestore.version}. The displaced content is snapshotted as a new version, so restore is reversible.`
            : ""
        }
        confirmLabel="Restore"
        variant="primary"
        onConfirm={() => confirmRestore && restore(confirmRestore)}
      />
    </div>
  );
}

function InfoTab({ meta, onEdit }: { meta: FileMeta; onEdit: () => void }) {
  const activeNamespace = useNamespaceStore((s) => s.active);
  const Row = ({ k, v }: { k: string; v: string }) => (
    <div className="flex gap-4 text-sm py-1">
      <span className="w-32 text-[var(--color-text-muted)]">{k}</span>
      <span className="font-mono break-all">{v || "—"}</span>
    </div>
  );
  const policyPath = (() => {
    const acl = `files/files/${meta.id}`;
    const ns = activeNamespace.replace(/^\/+|\/+$/g, "");
    return ns ? `${ns}/${acl}` : acl;
  })();
  return (
    <div className="flex flex-col gap-1">
      <div className="flex justify-end">
        <Button size="sm" variant="secondary" onClick={onEdit}>
          Edit details
        </Button>
      </div>
      <Row k="id" v={meta.id} />
      <Row k="folder" v={meta.folder} />
      <Row k="resource" v={meta.resource} />
      <Row k="mime_type" v={meta.mime_type} />
      <Row k="size" v={fmtBytes(meta.size_bytes)} />
      <Row k="sha256" v={meta.sha256} />
      <Row k="tags" v={meta.tags.join(", ")} />
      <Row k="notes" v={meta.notes} />
      <Row
        k="created_at"
        v={meta.created_at ? new Date(meta.created_at).toLocaleString() : ""}
      />
      <Row
        k="updated_at"
        v={meta.updated_at ? new Date(meta.updated_at).toLocaleString() : ""}
      />
      <div className="pt-2">
        <CopyablePath
          path={policyPath}
          hint="Full namespace-qualified path — paste into a policy path stanza."
        />
      </div>
    </div>
  );
}

function SyncTab({
  meta,
  onChanged,
}: {
  meta: FileMeta;
  onChanged: () => void;
}) {
  const { toast } = useToast();
  const [targets, setTargets] = useState<FileSyncTarget[]>([]);
  const [showAdd, setShowAdd] = useState(false);

  async function refresh() {
    try {
      const r = await api.listFileSyncTargets(meta.id);
      setTargets(r.targets);
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  useEffect(() => {
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [meta.id]);

  async function push(t: FileSyncTarget) {
    try {
      await api.pushFileSyncTarget(meta.id, t.name);
      toast("success", `Pushed to ${t.name}`);
      await refresh();
      onChanged();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function remove(t: FileSyncTarget) {
    try {
      await api.deleteFileSyncTarget(meta.id, t.name);
      await refresh();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  return (
    <div className="flex flex-col gap-3">
      <div className="flex justify-between items-center">
        <div className="text-sm text-[var(--color-text-muted)]">
          Sync targets push this file's content to another location. Only
          <code className="mx-1">local-fs</code>is supported in Phase 3; SMB /
          SFTP / SCP land in later phases.
        </div>
        <Button size="sm" onClick={() => setShowAdd(true)}>
          Add target
        </Button>
      </div>
      <Table<FileSyncTarget>
        columns={[
          { key: "name", header: "Name", render: (t) => t.name },
          { key: "kind", header: "Kind", render: (t) => t.kind },
          {
            key: "target_path",
            header: "Target",
            render: (t) => (
              <span className="font-mono text-xs">{t.target_path}</span>
            ),
          },
          {
            key: "last",
            header: "Last push",
            render: (t) =>
              t.state.last_error
                ? `⚠ ${t.state.last_failure_at || ""}`
                : t.state.last_success_at
                  ? new Date(t.state.last_success_at).toLocaleString()
                  : "never",
          },
          {
            key: "actions",
            header: "",
            render: (t) => (
              <div className="flex gap-2">
                <Button size="sm" onClick={() => push(t)}>
                  Push
                </Button>
                <Button size="sm" variant="danger" onClick={() => remove(t)}>
                  Remove
                </Button>
              </div>
            ),
          },
        ]}
        data={targets}
        rowKey={(t) => t.name}
        emptyMessage="No sync targets configured."
      />

      <AddSyncTargetModal
        open={showAdd}
        fileId={meta.id}
        onClose={() => setShowAdd(false)}
        onCreated={async () => {
          setShowAdd(false);
          await refresh();
        }}
      />
    </div>
  );
}

function AddSyncTargetModal({
  open,
  fileId,
  onClose,
  onCreated,
}: {
  open: boolean;
  fileId: string;
  onClose: () => void;
  onCreated: () => void;
}) {
  const { toast } = useToast();
  const [name, setName] = useState("primary");
  const [targetPath, setTargetPath] = useState("");
  const [mode, setMode] = useState("0600");
  const [busy, setBusy] = useState(false);

  async function submit() {
    if (!name || !targetPath) {
      toast("error", "Name and target path are required");
      return;
    }
    setBusy(true);
    try {
      await api.writeFileSyncTarget({
        id: fileId,
        name,
        kind: "local-fs",
        targetPath: targetPath,
        mode: mode || undefined,
      });
      toast("success", "Sync target configured");
      onCreated();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Add local-fs sync target"
      size="sm"
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={busy}>
            {busy ? "Saving…" : "Save"}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <div className="text-sm text-[var(--color-text-muted)]">
          The target host is trusted with the plaintext content.
        </div>
        <Input label="Name" value={name} onChange={(e) => setName(e.target.value)} />
        <Input
          label="Target path"
          placeholder="/etc/ssl/private/gateway.pem"
          value={targetPath}
          onChange={(e) => setTargetPath(e.target.value)}
        />
        <Input label="Mode (octal)" value={mode} onChange={(e) => setMode(e.target.value)} />
      </div>
    </Modal>
  );
}

// ── Edit metadata modal ───────────────────────────────────────────
//
// The backend has no metadata-only endpoint (`handle_write` always
// takes `content_base64`), so "edit details" is implemented by
// reading the current blob and re-POSTing it with the new metadata.
// `write_entry_and_blob` already skips the version snapshot when the
// SHA-256 matches the previous blob and records only the changed
// metadata fields in history — so this round-trip is clean: no
// extra versions, truthful history entry.

function EditMetaModal({
  meta,
  folders,
  onClose,
  onSaved,
}: {
  meta: FileMeta;
  folders: string[];
  onClose: () => void;
  onSaved: () => void;
}) {
  const { toast } = useToast();
  const [folder, setFolder] = useState(meta.folder ?? "");
  const [name, setName] = useState(meta.name);
  const [resource, setResource] = useState(meta.resource);
  const [mimeType, setMimeType] = useState(meta.mime_type);
  const [notes, setNotes] = useState(meta.notes);
  const [tagsText, setTagsText] = useState(meta.tags.join(", "));
  const [busy, setBusy] = useState(false);

  async function submit() {
    if (!name.trim()) {
      toast("error", "Name is required");
      return;
    }
    setBusy(true);
    try {
      // Fetch current content so we can re-POST unchanged bytes with
      // new metadata. The backend re-verifies the SHA-256 on read, so
      // if storage were corrupt this would surface now rather than
      // silently persisting metadata over a bad blob.
      const c = await api.readFileContent(meta.id);
      const tags = tagsText
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean);
      await api.updateFileContent({
        id: meta.id,
        contentBase64: c.content_base64,
        name,
        resource,
        mimeType: mimeType || undefined,
        tags,
        notes: notes || undefined,
      });
      // `update` keeps the folder when it is omitted, so a folder change
      // (including back to the root) goes through the metadata-only move.
      if (folder.trim() !== (meta.folder ?? "")) {
        await api.moveFile(meta.id, folder.trim());
      }
      toast("success", "Details updated");
      onSaved();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={true}
      onClose={onClose}
      title={`Edit ${meta.name || meta.id}`}
      size="md"
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={busy}>
            {busy ? "Saving…" : "Save"}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <Input
          label="Name"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <Input
          label="Folder (optional)"
          list="files-folder-options-edit"
          placeholder="e.g. infra/prod"
          value={folder}
          onChange={(e) => setFolder(e.target.value)}
        />
        <datalist id="files-folder-options-edit">
          {folders.map((f) => (
            <option key={f} value={f} />
          ))}
        </datalist>
        <div className="grid grid-cols-2 gap-3">
          <TargetPicker
            kind="resource"
            label="Resource (optional)"
            value={resource}
            onChange={setResource}
          />
          <Input
            label="MIME type (optional)"
            value={mimeType}
            onChange={(e) => setMimeType(e.target.value)}
          />
        </div>
        <Input
          label="Tags (comma-separated)"
          value={tagsText}
          onChange={(e) => setTagsText(e.target.value)}
        />
        <Input
          label="Notes (optional)"
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
        />
      </div>
    </Modal>
  );
}

// ── Folder dialogs ────────────────────────────────────────────────

function MoveFileModal({
  meta,
  folders,
  onClose,
  onMove,
}: {
  meta: FileMeta;
  folders: string[];
  onClose: () => void;
  onMove: (folder: string) => void;
}) {
  const [dest, setDest] = useState(meta.folder ?? "");
  return (
    <Modal
      open={true}
      onClose={onClose}
      title={`Move ${meta.name || meta.id}`}
      size="sm"
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            onClick={() => onMove(dest)}
            disabled={dest === (meta.folder ?? "")}
          >
            Move
          </Button>
        </>
      }
    >
      <label className="block text-sm font-medium text-[var(--color-text-muted)]">
        Destination folder
        <select
          className="mt-1 w-full rounded-lg border border-[var(--color-border)] bg-[var(--color-bg)] px-3 py-2 text-sm"
          value={dest}
          onChange={(e) => setDest(e.target.value)}
        >
          <option value="">Root (no folder)</option>
          {folders.map((f) => (
            <option key={f} value={f}>
              {f}
            </option>
          ))}
        </select>
      </label>
    </Modal>
  );
}

function FolderNameModal({
  mode,
  parent,
  onClose,
  onSubmit,
}: {
  mode: "new" | "rename";
  /** Currently selected folder; "" when none / root. */
  parent: string;
  onClose: () => void;
  onSubmit: (path: string) => void | Promise<void>;
}) {
  // New: a name (or a/b path) created under the selected folder.
  // Rename: the full new path of the selected folder.
  const [text, setText] = useState(mode === "rename" ? parent : "");
  const [busy, setBusy] = useState(false);
  const full =
    mode === "new"
      ? [parent, text.trim().replace(/^\/+|\/+$/g, "")].filter(Boolean).join("/")
      : text.trim().replace(/^\/+|\/+$/g, "");
  // A folder cannot be renamed onto itself or into its own subtree.
  const invalid =
    !full || (mode === "rename" && inFolderSubtree(full, parent));

  async function go() {
    setBusy(true);
    try {
      await onSubmit(full);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={true}
      onClose={onClose}
      title={mode === "new" ? "New folder" : `Rename ${folderLeaf(parent)}`}
      size="sm"
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={go} disabled={busy || invalid}>
            {mode === "new" ? "Create" : "Rename"}
          </Button>
        </>
      }
    >
      <Input
        label={mode === "new" ? "Folder name" : "New path"}
        value={text}
        placeholder={mode === "new" ? "e.g. certificates" : undefined}
        onChange={(e) => setText(e.target.value)}
        hint={
          mode === "new"
            ? parent
              ? `Created inside ${parent}. Use a/b to create nested folders.`
              : "Created at the top level. Use a/b to create nested folders."
            : "Changing the path moves the folder with its subfolders and files."
        }
      />
    </Modal>
  );
}

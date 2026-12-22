import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { useLocation } from "react-router";
import { Layout } from "../components/Layout";
import { Badge, Button, Card, ConfirmModal, EmptyState, Modal, Select, Table, useToast } from "../components/ui";
import * as tp from "../lib/thirdParty";
import { extractError, isPermissionDenied } from "../lib/error";
import { useAuthStore } from "../stores/authStore";
import { useNamespaceStore } from "../stores/namespaceStore";

type Load = { kind: "loading" } | { kind: "missing" } | { kind: "error"; message: string } | { kind: "ready" };

/**
 * External shares (T614): the third-party grants, by owner and state, with
 * revoke and detail. A sender notification links here with `?grant=<id>`,
 * which opens that grant's detail.
 */
export function ThirdPartySharesPage() {
  const { toast } = useToast();
  const location = useLocation();
  const entityId = useAuthStore((s) => s.entityId);
  const activeNamespace = useNamespaceStore((s) => s.active);
  const isRoot = activeNamespace === "";
  const [load, setLoad] = useState<Load>({ kind: "loading" });
  const [rows, setRows] = useState<tp.GrantRow[]>([]);
  const [owner, setOwner] = useState<tp.OwnerFilter>(entityId ? "mine" : "all");
  const [ownerTouched, setOwnerTouched] = useState(false);
  const [stateFilter, setStateFilter] = useState<tp.StateFilter>("live");
  const [detailId, setDetailId] = useState<string | null>(() => tp.grantIdFromSearch(location.search));
  const [revoking, setRevoking] = useState<tp.GrantRow | null>(null);
  const [revokeBusy, setRevokeBusy] = useState(false);

  const refresh = useCallback(async () => {
    setLoad({ kind: "loading" });
    try {
      setRows(tp.grantRows(await tp.tpListGrants()));
      setLoad({ kind: "ready" });
    } catch (e) {
      if (tp.isThirdPartyNotMounted(e)) setLoad({ kind: "missing" });
      else if (isPermissionDenied(e)) {
        setLoad({ kind: "error", message: "Your token cannot list third-party shares (third-party/grants)." });
      } else setLoad({ kind: "error", message: extractError(e) });
    }
  }, []);

  useEffect(() => {
    if (!isRoot) return;
    void refresh();
  }, [isRoot, refresh]);

  // The entity id can arrive after the first render; default to "mine" then.
  useEffect(() => {
    if (!ownerTouched) setOwner(entityId ? "mine" : "all");
  }, [entityId, ownerTouched]);

  useEffect(() => {
    const id = tp.grantIdFromSearch(location.search);
    if (id) setDetailId(id);
  }, [location.search]);

  const shown = useMemo(
    () => tp.filterGrants(rows, owner, stateFilter, entityId),
    [rows, owner, stateFilter, entityId],
  );

  async function revoke() {
    if (!revoking) return;
    setRevokeBusy(true);
    try {
      const res = await tp.tpRevokeGrant(revoking.id);
      toast("success", `Share ${revoking.label || revoking.id} revoked`);
      for (const w of res.warnings ?? []) toast("info", w);
      setRevoking(null);
      await refresh();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setRevokeBusy(false);
    }
  }

  const columns = [
    {
      key: "item",
      header: "Share",
      render: (r: tp.GrantRow) => (
        <div className="min-w-0">
          <p className="truncate" title={r.label || undefined}>
            {r.label || <span className="text-[var(--color-text-muted)]">(no label)</span>}
          </p>
          {r.item_path && (
            <p className="font-mono text-xs text-[var(--color-text-muted)] truncate" title={r.item_path}>
              {r.item_path}
            </p>
          )}
        </div>
      ),
    },
    { key: "viewer", header: "Viewer", render: (r: tp.GrantRow) => <span className="font-mono">{r.viewer}</span> },
    {
      key: "kind",
      header: "Kind",
      render: (r: tp.GrantRow) => (
        <span className="flex flex-wrap items-center gap-1">
          {r.kind}
          {r.mode === "offline" && <Badge label="offline" variant="warning" />}
        </span>
      ),
    },
    {
      key: "state",
      header: "State",
      render: (r: tp.GrantRow) => <Badge label={r.state} variant={tp.stateVariant(r.state)} />,
    },
    {
      key: "uses",
      header: "Uses left",
      render: (r: tp.GrantRow) =>
        r.uses === null ? (
          <span title="Offline: only the viewer counts its uses">{`counted by the viewer (max ${r.max_uses})`}</span>
        ) : (
          `${Math.max(r.max_uses - r.uses, 0)} of ${r.max_uses}`
        ),
    },
    {
      key: "expiry",
      header: "Expires",
      render: (r: tp.GrantRow) => (
        <span title={tp.formatUnix(r.not_after)}>
          {tp.isTerminal(r.state) ? tp.formatUnix(r.not_after) : tp.formatRemaining(r.not_after)}
        </span>
      ),
    },
    {
      key: "actions",
      header: "",
      render: (r: tp.GrantRow) => (
        <div className="flex gap-2 justify-end">
          <Button size="sm" variant="secondary" onClick={() => setDetailId(r.id)}>
            Details
          </Button>
          {!tp.isTerminal(r.state) && (
            <Button size="sm" variant="danger" onClick={() => setRevoking(r)}>
              Revoke
            </Button>
          )}
        </div>
      ),
    },
  ];

  return (
    <Layout>
      <div className="space-y-4">
        <div className="flex items-center justify-between gap-3">
          <div className="min-w-0">
            <h1 className="text-xl font-semibold">External shares</h1>
            <p className="text-sm text-[var(--color-text-muted)]">
              Items published to people outside the vault through a Share Viewer. Create one from a secret&apos;s
              &quot;Share externally&quot; action; revoking a share ends it at once.
            </p>
          </div>
          {isRoot && load.kind !== "missing" && (
            <Button variant="secondary" size="sm" onClick={() => void refresh()} disabled={load.kind === "loading"}>
              Refresh
            </Button>
          )}
        </div>

        {!isRoot ? (
          <Card>
            <EmptyState
              title="External shares live in the root namespace"
              description={`Switch to the root namespace to see them (currently in "${activeNamespace}").`}
            />
          </Card>
        ) : load.kind === "missing" ? (
          <Card>
            <EmptyState
              title="Third-party sharing is not enabled"
              description="An administrator enables it and registers a Share Viewer on the Share viewers page."
            />
          </Card>
        ) : load.kind === "error" ? (
          <Card>
            <p className="text-sm text-[var(--color-danger)] break-words" role="alert">
              {load.message}
            </p>
          </Card>
        ) : (
          <Card>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
              <Select
                label="Owner"
                value={owner}
                onChange={(e) => {
                  setOwnerTouched(true);
                  setOwner(e.target.value as tp.OwnerFilter);
                }}
                options={[
                  { value: "mine", label: "Created by me" },
                  { value: "all", label: "Everyone's" },
                ]}
              />
              <Select
                label="State"
                value={stateFilter}
                onChange={(e) => setStateFilter(e.target.value as tp.StateFilter)}
                options={[
                  { value: "live", label: "Live" },
                  { value: "ended", label: "Ended" },
                  { value: "all", label: "All" },
                ]}
              />
            </div>
            {load.kind === "loading" ? (
              <p className="text-sm text-[var(--color-text-muted)]">Loading…</p>
            ) : (
              <Table
                columns={columns}
                data={shown}
                rowKey={(r) => r.id}
                emptyMessage={
                  owner === "mine" && !entityId
                    ? "Your login has no identity entity, so no share is recorded as yours. Show everyone's."
                    : "No shares match."
                }
              />
            )}
          </Card>
        )}
      </div>

      {detailId && <GrantDetail id={detailId} onClose={() => setDetailId(null)} />}
      <ConfirmModal
        open={revoking !== null}
        onClose={() => setRevoking(null)}
        onConfirm={() => void revoke()}
        loading={revokeBusy}
        title="Revoke share"
        message={
          revoking?.mode === "offline"
            ? "This offline share carries the secret in its token. The viewer drops it at its next revocation sync; " +
              "until then, and on a compromised or cloned viewer, it may still open. Rotate the password."
            : revoking?.kind === "static"
              ? "The recipient can no longer open this share. A password already revealed stays valid until you rotate it."
              : "The recipient can no longer open this share, and the credentials created for it are revoked."
        }
        confirmLabel="Revoke"
      />
    </Layout>
  );
}

function GrantDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const [grant, setGrant] = useState<tp.Grant | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    tp.tpReadGrant(id)
      .then((r) => !cancelled && setGrant(r.data))
      .catch((e) => !cancelled && setError(extractError(e)));
    return () => {
      cancelled = true;
    };
  }, [id]);

  const rows: [string, ReactNode][] = grant
    ? [
        ["State", <Badge key="s" label={grant.state} variant={tp.stateVariant(grant.state)} />],
        ["Label", grant.label || "—"],
        ["Item", <code key="i" className="font-mono break-all">{grant.item.path}</code>],
        ["Field", grant.item.field ?? "all"],
        ["Version", grant.item.version ?? (grant.item.type === "kv" ? "current" : "—")],
        ["Kind", grant.kind],
        ["Mode", grant.mode === "offline" ? "offline (sealed in the token)" : "online"],
        ["Viewer", `${grant.viewer} (epoch ${grant.viewer_epoch})`],
        ["Uses", grant.uses === null ? `counted by the viewer (max ${grant.max_uses})` : `${grant.uses} of ${grant.max_uses}`],
        [
          "Failed PIN or code attempts",
          grant.failures === null ? "counted by the viewer" : `${grant.failures} of ${grant.max_failures}`,
        ],
        ["Claim code", grant.claim_code_required ? "required" : "none"],
        ["Created", tp.formatUnix(grant.created_at)],
        ["Created by", <span key="c" className="break-all">{grant.created_by || "—"}</span>],
        ["Expires", tp.formatUnix(grant.not_after)],
        ["Activated", tp.formatUnix(grant.activated_at)],
        ["Last reveal", tp.formatUnix(grant.last_reveal_at)],
        ["Ended", tp.formatUnix(grant.ended_at)],
      ]
    : [];

  return (
    <Modal open onClose={onClose} title="Share details" size="lg" actions={<Button onClick={onClose}>Close</Button>}>
      {error ? (
        <p className="text-sm text-[var(--color-danger)] break-words" role="alert">
          {error}
        </p>
      ) : !grant ? (
        <p className="text-sm text-[var(--color-text-muted)]">Loading…</p>
      ) : (
        <div className="space-y-4">
          <p className="text-xs text-[var(--color-text-muted)] break-all">Grant {grant.id}</p>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
            {rows.map(([k, v]) => (
              <div key={k} className="contents">
                <dt className="text-[var(--color-text-muted)]">{k}</dt>
                <dd className="min-w-0">{v}</dd>
              </div>
            ))}
          </dl>
          {grant.kind === "static" && (
            <p className="text-sm rounded-lg border border-yellow-500/40 bg-yellow-500/10 p-3">
              Static share: rotate the password once the recipient no longer needs it.
            </p>
          )}
          {grant.mode === "offline" && (
            <p className="text-sm rounded-lg border border-red-500/40 bg-red-500/10 p-3" role="note">
              Offline share: the secret left the vault in the token when it was created. The viewer alone enforces its
              uses, PIN and expiry, and a revocation reaches it only at its next sync: best effort on a compromised or
              cloned viewer.
            </p>
          )}
          {grant.leases && grant.leases.length > 0 && (
            <div className="space-y-2">
              <h3 className="text-sm font-semibold">Credentials created for this share</h3>
              <Table
                columns={[
                  { key: "use", header: "Reveal", render: (l: tp.GrantLease) => l.use },
                  {
                    key: "lease",
                    header: "Lease",
                    render: (l: tp.GrantLease) => (
                      <span className="font-mono text-xs truncate block min-w-0" title={l.lease_id}>
                        {l.lease_id}
                      </span>
                    ),
                  },
                  { key: "state", header: "State", render: (l: tp.GrantLease) => l.state },
                  { key: "issued", header: "Issued", render: (l: tp.GrantLease) => tp.formatUnix(l.issued_at) },
                  { key: "ended", header: "Ended", render: (l: tp.GrantLease) => tp.formatUnix(l.ended_at) },
                ]}
                data={grant.leases}
                rowKey={(l) => l.lease_id}
                tableClassName="table-fixed"
              />
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}

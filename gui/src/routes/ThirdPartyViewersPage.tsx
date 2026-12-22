import { useCallback, useEffect, useState } from "react";
import { Layout } from "../components/Layout";
import {
  Badge,
  Button,
  Card,
  ConfirmModal,
  EmptyState,
  Input,
  Modal,
  Table,
  Textarea,
  useToast,
} from "../components/ui";
import * as tp from "../lib/thirdParty";
import { extractError } from "../lib/error";
import { useNamespaceStore } from "../stores/namespaceStore";

type Probe = { kind: "loading" } | { kind: "missing" } | { kind: "error"; message: string } | { kind: "ready" };
type ViewerRow = tp.ViewerInfo & { name: string };
type KeysDialog = { mode: "register" } | { mode: "rotate"; name: string };

/**
 * Share viewers (T614): the registry of Share Viewer deployments the vault
 * seals tokens to, and the vault's signing key the viewers verify them with.
 * Root namespace only; the page offers to mount the engine when it is absent.
 */
export function ThirdPartyViewersPage() {
  const { toast } = useToast();
  const activeNamespace = useNamespaceStore((s) => s.active);
  const isRoot = activeNamespace === "";
  const [probe, setProbe] = useState<Probe>({ kind: "loading" });
  const [viewers, setViewers] = useState<ViewerRow[]>([]);
  const [signingKey, setSigningKey] = useState<tp.SigningKey | null>(null);
  const [enabling, setEnabling] = useState(false);
  const [keysDialog, setKeysDialog] = useState<KeysDialog | null>(null);
  const [viewing, setViewing] = useState<string | null>(null);
  const [disabling, setDisabling] = useState<string | null>(null);
  const [disableBusy, setDisableBusy] = useState(false);
  const [offlineChange, setOfflineChange] = useState<{ name: string; allowed: boolean } | null>(null);
  const [offlineBusy, setOfflineBusy] = useState(false);

  const load = useCallback(async () => {
    setProbe({ kind: "loading" });
    try {
      const list = await tp.tpListViewers();
      setViewers(
        list.keys
          .filter((k) => list.key_info[k] !== undefined)
          .map((name) => ({ name, ...list.key_info[name] }))
          .sort((a, b) => a.name.localeCompare(b.name)),
      );
    } catch (e) {
      setProbe(tp.isThirdPartyNotMounted(e) ? { kind: "missing" } : { kind: "error", message: extractError(e) });
      return;
    }
    try {
      setSigningKey((await tp.tpSigningKey()).data);
    } catch {
      // Readable to some operators only; the registry works without it.
      setSigningKey(null);
    }
    setProbe({ kind: "ready" });
  }, []);

  useEffect(() => {
    if (!isRoot) return;
    void load();
  }, [isRoot, load]);

  async function enable() {
    setEnabling(true);
    try {
      await tp.tpEnableMount();
      toast("success", "Third-party sharing enabled at third-party/");
      await load();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setEnabling(false);
    }
  }

  async function disable() {
    if (!disabling) return;
    setDisableBusy(true);
    try {
      const res = await tp.tpDisableViewer(disabling);
      toast("success", `Viewer ${disabling} disabled`);
      for (const w of res.warnings ?? []) toast("info", w);
      setDisabling(null);
      await load();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setDisableBusy(false);
    }
  }

  async function changeOffline() {
    if (!offlineChange) return;
    setOfflineBusy(true);
    try {
      const res = await tp.tpSetViewerOffline(offlineChange.name, offlineChange.allowed);
      toast(
        "success",
        offlineChange.allowed
          ? `Viewer ${offlineChange.name} accepts offline shares`
          : `Viewer ${offlineChange.name} no longer accepts offline shares`,
      );
      for (const w of res.warnings ?? []) toast("info", w);
      setOfflineChange(null);
      await load();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setOfflineBusy(false);
    }
  }

  const columns = [
    { key: "name", header: "Name", render: (v: ViewerRow) => <span className="font-mono">{v.name}</span> },
    {
      key: "fingerprint",
      header: "Fingerprint",
      render: (v: ViewerRow) => (
        <span className="font-mono text-xs truncate block min-w-0" title={v.fingerprint}>
          {v.fingerprint}
        </span>
      ),
    },
    { key: "epoch", header: "Key epoch", render: (v: ViewerRow) => v.epoch },
    {
      key: "status",
      header: "Status",
      render: (v: ViewerRow) =>
        v.disabled ? <Badge label="disabled" variant="neutral" /> : <Badge label="enabled" variant="success" />,
    },
    {
      key: "offline",
      header: "Offline shares",
      render: (v: ViewerRow) =>
        v.offline_allowed ? <Badge label="allowed" variant="warning" /> : <Badge label="off" variant="neutral" />,
    },
    {
      key: "actions",
      header: "",
      render: (v: ViewerRow) => (
        <div className="flex gap-2 justify-end">
          <Button size="sm" variant="secondary" onClick={() => setViewing(v.name)}>
            View
          </Button>
          {!v.disabled && (
            <>
              <Button size="sm" variant="secondary" onClick={() => setKeysDialog({ mode: "rotate", name: v.name })}>
                Rotate keys
              </Button>
              {v.offline_allowed !== undefined && (
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => setOfflineChange({ name: v.name, allowed: !v.offline_allowed })}
                >
                  {v.offline_allowed ? "Forbid offline" : "Allow offline"}
                </Button>
              )}
              <Button size="sm" variant="danger" onClick={() => setDisabling(v.name)}>
                Disable
              </Button>
            </>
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
            <h1 className="text-xl font-semibold">Share viewers</h1>
            <p className="text-sm text-[var(--color-text-muted)]">
              The Share Viewer deployments that open external shares. Each share token is sealed to one viewer&apos;s
              keys and signed with the vault key below.
            </p>
          </div>
          {isRoot && probe.kind === "ready" && (
            <div className="flex gap-2">
              <Button variant="secondary" size="sm" onClick={() => void load()}>
                Refresh
              </Button>
              <Button size="sm" onClick={() => setKeysDialog({ mode: "register" })}>
                Register viewer
              </Button>
            </div>
          )}
        </div>

        {!isRoot ? (
          <Card>
            <EmptyState
              title="Share viewers are managed at the root namespace"
              description={`Switch to the root namespace to administer them (currently in "${activeNamespace}").`}
            />
          </Card>
        ) : probe.kind === "loading" ? (
          <Card>
            <p className="text-sm text-[var(--color-text-muted)]">Loading…</p>
          </Card>
        ) : probe.kind === "missing" ? (
          <Card>
            <EmptyState
              title="Third-party sharing not enabled"
              description="The third-party engine is not mounted. Enabling it mounts third-party/ in the root namespace (sys/mounts/third-party, type third-party) and creates the vault's signing key; nothing is shared until a viewer is registered."
              action={
                <Button onClick={() => void enable()} loading={enabling}>
                  Enable third-party sharing
                </Button>
              }
            />
          </Card>
        ) : probe.kind === "error" ? (
          <Card>
            <p className="text-sm text-[var(--color-danger)] break-words" role="alert">
              {probe.message}
            </p>
          </Card>
        ) : (
          <>
            {signingKey && <SigningKeyCard signingKey={signingKey} />}
            <Card>
              <Table
                columns={columns}
                data={viewers}
                rowKey={(v) => v.name}
                emptyMessage="No viewer registered. Deploy the Share Viewer, then register its public keys here."
                tableClassName="table-fixed"
              />
            </Card>
          </>
        )}
      </div>

      {keysDialog && (
        <ViewerKeysModal
          dialog={keysDialog}
          onClose={() => setKeysDialog(null)}
          onDone={async (message, warnings) => {
            setKeysDialog(null);
            toast("success", message);
            for (const w of warnings) toast("info", w);
            await load();
          }}
        />
      )}
      {viewing && <ViewerDetail name={viewing} onClose={() => setViewing(null)} />}
      <ConfirmModal
        open={disabling !== null}
        onClose={() => setDisabling(null)}
        onConfirm={() => void disable()}
        loading={disableBusy}
        title="Disable viewer"
        message="No new share can name this viewer, and every live share sealed to it is revoked. This cannot be undone; register the viewer again under a new name to use it later."
        confirmLabel="Disable"
        confirmPhrase={disabling ?? undefined}
      />
      <ConfirmModal
        open={offlineChange !== null}
        onClose={() => setOfflineChange(null)}
        onConfirm={() => void changeOffline()}
        loading={offlineBusy}
        title={offlineChange?.allowed ? "Allow offline shares" : "Forbid offline shares"}
        message={
          offlineChange?.allowed
            ? `${tp.OFFLINE_RISK_WARNING} The viewer must also be started with --allow-offline. Rotating its keys turns this off again.`
            : "No new offline share can name this viewer, and its live offline shares are revoked. The viewer learns of that at its next revocation sync."
        }
        confirmLabel={offlineChange?.allowed ? "Allow offline" : "Forbid offline"}
      />
    </Layout>
  );
}

function SigningKeyCard({ signingKey }: { signingKey: tp.SigningKey }) {
  const { toast } = useToast();
  async function copy(text: string, what: string) {
    try {
      await navigator.clipboard.writeText(text);
      toast("success", `${what} copied`);
    } catch (e) {
      toast("error", extractError(e));
    }
  }
  return (
    <Card>
      <div className="space-y-2 min-w-0">
        <h2 className="text-sm font-semibold">Vault signing key ({signingKey.algorithm})</h2>
        <p className="text-xs text-[var(--color-text-muted)]">
          Configure each viewer with it: BV_SHARE_VIEWER_VAULT_SIGNING_KEY (the public key) and
          BV_SHARE_VIEWER_VAULT_SIGNING_FINGERPRINT (the fingerprint).
        </p>
        <div className="flex items-center gap-2 min-w-0">
          <code className="flex-1 min-w-0 truncate font-mono text-xs" title={signingKey.fingerprint}>
            {signingKey.fingerprint}
          </code>
          <Button size="sm" variant="secondary" onClick={() => void copy(signingKey.fingerprint, "Fingerprint")}>
            Copy fingerprint
          </Button>
          <Button size="sm" variant="secondary" onClick={() => void copy(signingKey.public_key, "Public key")}>
            Copy public key
          </Button>
        </div>
      </div>
    </Card>
  );
}

function ViewerDetail({ name, onClose }: { name: string; onClose: () => void }) {
  const [viewer, setViewer] = useState<tp.Viewer | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    tp.tpReadViewer(name)
      .then((r) => !cancelled && setViewer(r.data))
      .catch((e) => !cancelled && setError(extractError(e)));
    return () => {
      cancelled = true;
    };
  }, [name]);
  return (
    <Modal open onClose={onClose} title={`Viewer ${name}`} size="lg" actions={<Button onClick={onClose}>Close</Button>}>
      {error ? (
        <p className="text-sm text-[var(--color-danger)] break-words" role="alert">
          {error}
        </p>
      ) : !viewer ? (
        <p className="text-sm text-[var(--color-text-muted)]">Loading…</p>
      ) : (
        <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
          <dt className="text-[var(--color-text-muted)]">Status</dt>
          <dd>{viewer.disabled ? "disabled" : "enabled"}</dd>
          <dt className="text-[var(--color-text-muted)]">Key epoch</dt>
          <dd>{viewer.epoch}</dd>
          <dt className="text-[var(--color-text-muted)]">Fingerprint</dt>
          <dd className="font-mono text-xs break-all min-w-0">{viewer.fingerprint}</dd>
          <dt className="text-[var(--color-text-muted)]">Registered</dt>
          <dd>{tp.formatUnix(viewer.created_at)}</dd>
          <dt className="text-[var(--color-text-muted)]">Updated</dt>
          <dd>{tp.formatUnix(viewer.updated_at)}</dd>
          <dt className="text-[var(--color-text-muted)]">ML-KEM-768 public key</dt>
          <dd className="font-mono text-xs break-all min-w-0 max-h-24 overflow-auto">{viewer.kem_public_key}</dd>
          <dt className="text-[var(--color-text-muted)]">ML-DSA-65 public key</dt>
          <dd className="font-mono text-xs break-all min-w-0 max-h-24 overflow-auto">{viewer.dsa_public_key}</dd>
        </dl>
      )}
    </Modal>
  );
}

/** The engine's rule (`model.rs`, valid_viewer_name). */
const VIEWER_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

/** Register a viewer, or rotate one's keys: paste its `viewer-public.json` or fill the three fields. */
function ViewerKeysModal({
  dialog,
  onClose,
  onDone,
}: {
  dialog: KeysDialog;
  onClose: () => void;
  onDone: (message: string, warnings: string[]) => Promise<void>;
}) {
  const [name, setName] = useState(dialog.mode === "rotate" ? dialog.name : "");
  const [pasted, setPasted] = useState("");
  const [keys, setKeys] = useState<tp.ViewerKeys>({ kem_public_key: "", dsa_public_key: "", fingerprint: "" });
  const [confirmed, setConfirmed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  function onPaste(text: string) {
    setPasted(text);
    const parsed = tp.parseViewerPublicJson(text);
    if (parsed) setKeys(parsed);
  }

  const complete =
    keys.kem_public_key.trim() !== "" && keys.dsa_public_key.trim() !== "" && keys.fingerprint.trim() !== "";
  const nameOk = dialog.mode === "rotate" || VIEWER_NAME.test(name);

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      const res =
        dialog.mode === "register" ? await tp.tpRegisterViewer(name, keys) : await tp.tpRotateViewer(name, keys);
      await onDone(
        dialog.mode === "register" ? `Viewer ${name} registered` : `Viewer ${name} keys rotated`,
        res.warnings ?? [],
      );
    } catch (e) {
      setError(extractError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open
      onClose={onClose}
      title={dialog.mode === "register" ? "Register viewer" : `Rotate keys of ${dialog.name}`}
      size="lg"
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant={dialog.mode === "rotate" ? "danger" : "primary"}
            onClick={() => void submit()}
            loading={busy}
            disabled={!complete || !nameOk || !confirmed}
          >
            {dialog.mode === "register" ? "Register" : "Rotate keys"}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {dialog.mode === "rotate" && (
          <p className="text-sm rounded-lg border border-yellow-500/40 bg-yellow-500/10 p-3">
            Rotating revokes every live share sealed to this viewer&apos;s current keys. Their recipients can no longer
            open them; create new shares afterwards.
          </p>
        )}
        <div className="grid grid-cols-2 gap-3">
          {dialog.mode === "register" && (
            <div className="col-span-2">
              <Input
                label="Name"
                value={name}
                onChange={(e) => setName(e.target.value.trim())}
                placeholder="partners"
                error={name && !nameOk ? "Letters, digits, '.', '-' and '_', starting with a letter or digit; up to 64." : undefined}
              />
            </div>
          )}
          <div className="col-span-2">
            <Textarea
              label="viewer-public.json"
              rows={4}
              value={pasted}
              onChange={(e) => onPaste(e.target.value)}
              placeholder='Paste the file the viewer wrote at first start: {"fingerprint": …, "kem_public_key": …, "dsa_public_key": …}'
            />
          </div>
          <div className="col-span-2">
            <Input
              label="Fingerprint"
              value={keys.fingerprint}
              onChange={(e) => setKeys({ ...keys, fingerprint: e.target.value })}
            />
          </div>
          <div className="col-span-2">
            <Textarea
              label="ML-KEM-768 public key"
              rows={3}
              value={keys.kem_public_key}
              onChange={(e) => setKeys({ ...keys, kem_public_key: e.target.value })}
            />
          </div>
          <div className="col-span-2">
            <Textarea
              label="ML-DSA-65 public key"
              rows={3}
              value={keys.dsa_public_key}
              onChange={(e) => setKeys({ ...keys, dsa_public_key: e.target.value })}
            />
          </div>
        </div>
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
          <span>
            I compared this fingerprint with the one the viewer prints at start, over a channel other than the one
            these keys came through.
          </span>
        </label>
        {error && (
          <p className="text-sm text-[var(--color-danger)] break-words" role="alert">
            {error}
          </p>
        )}
      </div>
    </Modal>
  );
}

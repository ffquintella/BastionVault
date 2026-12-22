import { useEffect, useMemo, useState } from "react";
import { Button, Input, Modal, SecretInput, Select } from "./ui";
import * as api from "../lib/api";
import * as tp from "../lib/thirdParty";
import { extractError } from "../lib/error";

/** Mount type prefix of a plugin mount (`src/plugins/mod.rs`, PLUGIN_MOUNT_PREFIX). */
const PLUGIN_MOUNT_PREFIX = "plugin:";

/** What the dialog shares: a KV secret (static) or a dynamic-secrets role. */
export type ShareTarget =
  | { kind: "kv"; path: string; fields: string[]; versioned: boolean }
  | { kind: "dynamic"; path: string };

type Created = { grant: tp.CreatedGrant; warnings: string[] };

/**
 * "Share externally" (T614): create a third-party grant for one item and hand
 * its token over once, as a link and a `.bvshare` file. The token lives in
 * this component's state only and is gone when the dialog closes.
 */
export function ShareExternallyModal({ target, onClose }: { target: ShareTarget; onClose: () => void }) {
  const [viewers, setViewers] = useState<string[] | null>(null);
  const [viewerInfo, setViewerInfo] = useState<Record<string, tp.ViewerInfo>>({});
  const [loadError, setLoadError] = useState<string | null>(null);
  const [viewer, setViewer] = useState("");
  const [address, setAddress] = useState("");
  const [kind, setKind] = useState<tp.GrantKind>(target.kind === "dynamic" ? "dynamic" : "static");
  const [rolePath, setRolePath] = useState(target.kind === "dynamic" ? target.path : "");
  const [field, setField] = useState("");
  const [version, setVersion] = useState("");
  const [maxUses, setMaxUses] = useState(String(tp.DEFAULT_USES));
  const [ttlAmount, setTtlAmount] = useState("1");
  const [ttlUnit, setTtlUnit] = useState<tp.TtlUnit>("days");
  const [acknowledged, setAcknowledged] = useState(false);
  const [label, setLabel] = useState("");
  const [claimCode, setClaimCode] = useState("");
  const [offline, setOffline] = useState(false);
  const [acknowledgedOffline, setAcknowledgedOffline] = useState(false);
  const [problems, setProblems] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [created, setCreated] = useState<Created | null>(null);
  const [claimCodeSet, setClaimCodeSet] = useState(false);
  const [handedOver, setHandedOver] = useState(false);
  const [confirmClose, setConfirmClose] = useState(false);

  useEffect(() => {
    let cancelled = false;
    tp.tpListViewers()
      .then((list) => {
        if (cancelled) return;
        const usable = list.keys.filter((k) => list.key_info[k] && !list.key_info[k].disabled).sort();
        setViewerInfo(list.key_info);
        setViewers(usable);
        if (usable.length === 1) pickViewer(usable[0]);
      })
      .catch((e) => {
        if (cancelled) return;
        setViewers([]);
        setLoadError(
          tp.isThirdPartyNotMounted(e)
            ? "Third-party sharing is not enabled on this vault. An administrator enables it on the Share viewers page."
            : extractError(e),
        );
      });
    return () => {
      cancelled = true;
    };
  }, []);

  function pickViewer(name: string) {
    setViewer(name);
    setAddress(tp.recallViewerAddress(name));
  }

  const itemPath = kind === "static" ? (target.kind === "kv" ? target.path : "") : rolePath;
  const versionNumber = version.trim() === "" ? null : Number(version);
  const addressCheck = tp.normalizeViewerAddress(address);
  // Offline (T615) only for a static secret and a viewer the vault lets take it.
  const offlineAvailable = kind === "static" && target.kind === "kv" && viewerInfo[viewer]?.offline_allowed === true;
  const mode: tp.GrantMode = offline && offlineAvailable ? "offline" : "online";

  function chooseOffline(on: boolean) {
    setOffline(on);
    setAcknowledgedOffline(false);
    if (on) setClaimCode("");
  }

  async function create() {
    const form: tp.ShareFormInput = {
      viewer,
      itemPath,
      kind,
      maxUses: Number(maxUses),
      ttlSecs: tp.ttlSeconds(Number(ttlAmount), ttlUnit),
      acknowledged,
      label,
      claimCode,
      version: kind === "static" ? versionNumber : null,
      mode,
      acknowledgedOffline,
    };
    const found = tp.shareFormProblems(form);
    setProblems(found);
    if (found.length > 0) return;
    setBusy(true);
    setError(null);
    try {
      const res = await tp.tpCreateGrant({
        viewer,
        item_path: itemPath,
        kind,
        field: kind === "static" ? field || null : null,
        version: kind === "static" ? versionNumber : null,
        max_uses: form.maxUses,
        ttl: form.ttlSecs,
        acknowledge_static_risk: kind === "static" && acknowledged,
        label,
        claim_code: mode === "offline" ? null : claimCode || null,
        mode,
        acknowledge_offline_risk: mode === "offline" && acknowledgedOffline,
      });
      if (addressCheck.ok) tp.rememberViewerAddress(viewer, address);
      setClaimCodeSet(claimCode !== "");
      setClaimCode("");
      setCreated({ grant: res.data, warnings: res.warnings ?? [] });
    } catch (e) {
      setError(extractError(e));
    } finally {
      setBusy(false);
    }
  }

  function requestClose() {
    if (created && !handedOver) {
      setConfirmClose(true);
      return;
    }
    onClose();
  }

  const title = created ? "Share created" : "Share externally";
  const actions = created ? (
    <>
      {confirmClose && (
        <Button variant="danger" onClick={onClose}>
          Close anyway
        </Button>
      )}
      <Button onClick={requestClose}>Done</Button>
    </>
  ) : (
    <>
      <Button variant="ghost" onClick={onClose}>
        Cancel
      </Button>
      <Button onClick={() => void create()} loading={busy} disabled={viewers === null || viewers.length === 0}>
        Create share
      </Button>
    </>
  );

  return (
    <Modal open onClose={requestClose} title={title} size="lg" actions={actions}>
      {created ? (
        <CreatedView
          created={created}
          address={address}
          onAddress={setAddress}
          claimCodeSet={claimCodeSet}
          confirmClose={confirmClose}
          onHandedOver={() => {
            setHandedOver(true);
            setConfirmClose(false);
          }}
        />
      ) : (
        <div className="space-y-5">
          <p className="text-sm text-[var(--color-text-muted)]">
            Publish one item to a person outside the vault through a registered Share Viewer. The recipient sets an
            8-digit PIN on first use; every reveal counts against the limits below, and you are notified of the
            activation, each reveal and the end.
          </p>

          <section className="space-y-3" aria-label="Recipient access">
            <h3 className="text-sm font-semibold">Viewer</h3>
            {viewers === null ? (
              <p className="text-sm text-[var(--color-text-muted)]">Loading viewers…</p>
            ) : loadError ? (
              <p className="text-sm text-[var(--color-danger)] break-words" role="alert">
                {loadError}
              </p>
            ) : viewers.length === 0 ? (
              <p className="text-sm text-[var(--color-text-muted)]" role="alert">
                No Share Viewer is registered or enabled. An administrator registers one on the Share viewers page.
              </p>
            ) : (
              <div className="grid grid-cols-2 gap-3">
                <Select
                  label="Share Viewer"
                  value={viewer}
                  onChange={(e) => pickViewer(e.target.value)}
                  options={[{ value: "", label: "Choose a viewer…" }, ...viewers.map((v) => ({ value: v, label: v }))]}
                />
                <Input
                  label="Viewer address (for the link)"
                  value={address}
                  onChange={(e) => setAddress(e.target.value)}
                  placeholder="https://share.example.com"
                  error={address && !addressCheck.ok ? addressCheck.reason : undefined}
                  hint="Optional. Builds the link; remembered on this computer for this viewer."
                />
              </div>
            )}
          </section>

          <section className="space-y-3" aria-label="What is shared">
            <h3 className="text-sm font-semibold">What is shared</h3>
            <div className="flex flex-wrap gap-4 text-sm" role="radiogroup" aria-label="Password kind">
              <label className="flex items-center gap-2">
                <input
                  type="radio"
                  name="share-kind"
                  checked={kind === "dynamic"}
                  onChange={() => setKind("dynamic")}
                />
                Dynamic credential (recommended)
              </label>
              <label
                className="flex items-center gap-2"
                title={target.kind === "dynamic" ? "A dynamic-secrets role has no stored value to share." : undefined}
              >
                <input
                  type="radio"
                  name="share-kind"
                  checked={kind === "static"}
                  disabled={target.kind === "dynamic"}
                  onChange={() => setKind("static")}
                />
                Static password (this secret&apos;s stored value)
              </label>
            </div>

            {kind === "dynamic" ? (
              target.kind === "dynamic" ? (
                <p className="text-sm">
                  A fresh credential from <code className="font-mono break-all">{target.path}</code> is created at each
                  reveal and revoked when the share ends.
                </p>
              ) : (
                <DynamicRolePicker value={rolePath} onChange={setRolePath} />
              )
            ) : (
              target.kind === "kv" && (
                <>
                  <p className="text-sm">
                    Secret: <code className="font-mono break-all">{target.path}</code>
                  </p>
                  <div className="grid grid-cols-2 gap-3">
                    <Select
                      label="Field"
                      value={field}
                      onChange={(e) => setField(e.target.value)}
                      options={[
                        { value: "", label: "All fields" },
                        ...target.fields.map((f) => ({ value: f, label: f })),
                      ]}
                    />
                    {target.versioned && (
                      <Input
                        label="Version"
                        type="number"
                        min={1}
                        value={version}
                        onChange={(e) => setVersion(e.target.value)}
                        placeholder="current"
                        hint={
                          mode === "offline"
                            ? "Empty: the version current now, sealed into the token."
                            : "Empty: the version current at each reveal."
                        }
                      />
                    )}
                  </div>
                  <div
                    className="rounded-lg border border-yellow-500/40 bg-yellow-500/10 p-3 text-sm space-y-2"
                    role="note"
                  >
                    <p>{tp.STATIC_RISK_WARNING}</p>
                    <label className="flex items-start gap-2">
                      <input
                        type="checkbox"
                        checked={acknowledged}
                        onChange={(e) => setAcknowledged(e.target.checked)}
                      />
                      <span>I understand: this password stays valid after the share ends until someone rotates it.</span>
                    </label>
                  </div>
                  {offlineAvailable && (
                    <OfflineChoice
                      offline={offline}
                      onOffline={chooseOffline}
                      acknowledged={acknowledgedOffline}
                      onAcknowledged={setAcknowledgedOffline}
                    />
                  )}
                </>
              )
            )}
          </section>

          <section className="space-y-3" aria-label="Limits">
            <h3 className="text-sm font-semibold">Limits</h3>
            <div className="grid grid-cols-2 gap-3">
              <Input
                label="Reveals allowed"
                type="number"
                min={tp.MIN_USES}
                max={tp.MAX_USES}
                value={maxUses}
                onChange={(e) => setMaxUses(e.target.value)}
                hint={`${tp.MIN_USES} to ${tp.MAX_USES}. Whichever limit is reached first ends the share.`}
              />
              <div className="grid grid-cols-2 gap-2">
                <Input
                  label="Expires after"
                  type="number"
                  min={1}
                  value={ttlAmount}
                  onChange={(e) => setTtlAmount(e.target.value)}
                  hint="Up to 30 days."
                />
                <Select
                  label="Unit"
                  value={ttlUnit}
                  onChange={(e) => setTtlUnit(e.target.value as tp.TtlUnit)}
                  options={[
                    { value: "minutes", label: "minutes" },
                    { value: "hours", label: "hours" },
                    { value: "days", label: "days" },
                  ]}
                />
              </div>
            </div>
          </section>

          {/* Delivery (e-mail access message, second factor by SMS/WhatsApp, T617/T618)
              becomes its own section here; this dialog only hands the token over. */}
          <section className="space-y-3" aria-label="Recipient">
            <h3 className="text-sm font-semibold">For the recipient</h3>
            <div className="grid grid-cols-2 gap-3">
              <Input
                label="Label"
                value={label}
                maxLength={tp.MAX_LABEL_LEN}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="Database password for ACME"
                hint="Shown to the recipient and in your notifications."
              />
              <SecretInput
                label="Claim code (optional)"
                value={claimCode}
                onChange={(e) => setClaimCode(e.target.value)}
                disabled={mode === "offline"}
                hint={
                  mode === "offline"
                    ? "Not for an offline share: the vault never sees it activated."
                    : `${tp.MIN_CLAIM_CODE_LEN}+ characters. Tell it to the recipient over another channel than the link.`
                }
              />
            </div>
            {!claimCode && (
              <p className="text-xs text-[var(--color-text-muted)]">
                Without a claim code the link alone is a bearer: whoever opens it first can set the PIN. You are
                notified when that happens.
              </p>
            )}
          </section>

          {problems.length > 0 && (
            <ul className="list-disc pl-5 text-sm text-[var(--color-danger)]" role="alert" aria-label="Problems">
              {problems.map((p) => (
                <li key={p}>{p}</li>
              ))}
            </ul>
          )}
          {error && (
            <p className="text-sm text-[var(--color-danger)] break-words" role="alert">
              {error}
            </p>
          )}
        </div>
      )}
    </Modal>
  );
}

/** The token, shown once, as a link and a `.bvshare` file. */
function CreatedView({
  created,
  address,
  onAddress,
  claimCodeSet,
  confirmClose,
  onHandedOver,
}: {
  created: Created;
  address: string;
  onAddress: (v: string) => void;
  claimCodeSet: boolean;
  confirmClose: boolean;
  onHandedOver: () => void;
}) {
  const { grant, warnings } = created;
  const [copied, setCopied] = useState<"link" | "token" | null>(null);
  const [copyError, setCopyError] = useState<string | null>(null);
  const link = useMemo(() => tp.buildShareLink(address, grant.token), [address, grant.token]);
  const addressCheck = tp.normalizeViewerAddress(address);

  async function copy(what: "link" | "token", text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(what);
      setCopyError(null);
      onHandedOver();
    } catch (e) {
      setCopyError(`Could not copy to the clipboard: ${extractError(e)}. Download the .bvshare file instead.`);
    }
  }

  function download() {
    try {
      tp.downloadShareFile(grant.token, grant.id);
      onHandedOver();
    } catch (e) {
      setCopyError(`Could not start the download: ${extractError(e)}. Copy the token instead.`);
    }
  }

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-[var(--color-border)] p-3 text-sm space-y-1">
        <p>
          Share for viewer <span className="font-mono">{grant.viewer}</span>: {grant.max_uses}{" "}
          {grant.max_uses === 1 ? "reveal" : "reveals"}, until {tp.formatUnix(grant.not_after)}.
        </p>
        <p className="text-xs text-[var(--color-text-muted)] break-all">Grant {grant.id}</p>
      </div>

      <p className="text-sm font-medium" role="status">
        This token is shown once: the vault does not keep it. Send it to the recipient now, as the link or the file.
      </p>
      {grant.mode === "offline" && (
        <p className="text-sm font-medium text-[var(--color-danger)]" role="note">
          Offline share: this token carries the secret itself. Anyone holding it and the viewer&apos;s keys can read
          it, so handle it as the secret.
        </p>
      )}

      {warnings.length > 0 && (
        <ul className="rounded-lg border border-yellow-500/40 bg-yellow-500/10 p-3 text-sm list-disc pl-6 space-y-1">
          {warnings.map((w) => (
            <li key={w}>{w}</li>
          ))}
        </ul>
      )}
      {claimCodeSet && (
        <p className="text-sm">
          The recipient also needs the claim code you chose. Tell it to them over another channel than the link.
        </p>
      )}

      <div className="space-y-2">
        <Input
          label="Viewer address"
          value={address}
          onChange={(e) => onAddress(e.target.value)}
          placeholder="https://share.example.com"
          error={address && !addressCheck.ok ? addressCheck.reason : undefined}
        />
        {link ? (
          <div className="flex items-center gap-2 min-w-0">
            <code className="flex-1 min-w-0 truncate font-mono text-xs" title="Share link" data-testid="share-link">
              {link}
            </code>
            <Button size="sm" variant="secondary" onClick={() => void copy("link", link)}>
              {copied === "link" ? "Link copied" : "Copy link"}
            </Button>
          </div>
        ) : (
          <p className="text-xs text-[var(--color-text-muted)]">
            Enter the viewer&apos;s https address to get a link, or send the token or the file; the recipient can paste
            either into the viewer.
          </p>
        )}
      </div>

      <div className="space-y-2">
        <label htmlFor="share-token" className="block text-sm font-medium text-[var(--color-text-muted)]">
          Token
        </label>
        <textarea
          id="share-token"
          readOnly
          rows={4}
          value={grant.token}
          spellCheck={false}
          autoComplete="off"
          className="w-full bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3 py-2 font-mono text-xs break-all"
        />
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="secondary" onClick={() => void copy("token", grant.token)}>
            {copied === "token" ? "Token copied" : "Copy token"}
          </Button>
          <Button size="sm" variant="secondary" onClick={download}>
            Download .bvshare
          </Button>
        </div>
      </div>

      {copyError && (
        <p className="text-sm text-[var(--color-danger)]" role="alert">
          {copyError}
        </p>
      )}
      {confirmClose && (
        <p className="text-sm text-[var(--color-danger)]" role="alert">
          You have not copied or downloaded the token. Once this dialog closes it cannot be shown again; you would have
          to revoke this share and create a new one.
        </p>
      )}
    </div>
  );
}

/** The offline toggle, its warning and the acknowledgement it needs (T615). */
function OfflineChoice({
  offline,
  onOffline,
  acknowledged,
  onAcknowledged,
}: {
  offline: boolean;
  onOffline: (on: boolean) => void;
  acknowledged: boolean;
  onAcknowledged: (on: boolean) => void;
}) {
  return (
    <div className="rounded-lg border border-[var(--color-border)] p-3 text-sm space-y-2">
      <label className="flex items-start gap-2">
        <input type="checkbox" checked={offline} onChange={(e) => onOffline(e.target.checked)} />
        <span>Offline share: seal the secret into the token, for a viewer that cannot reach the vault.</span>
      </label>
      {offline && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 space-y-2" role="note">
          <p>{tp.OFFLINE_RISK_WARNING}</p>
          <p>
            The vault does not see the activation or the reveals, so you are not notified of them. Revoking reaches the
            viewer only at its next revocation sync.
          </p>
          <label className="flex items-start gap-2">
            <input type="checkbox" checked={acknowledged} onChange={(e) => onAcknowledged(e.target.checked)} />
            <span>I understand: the viewer alone enforces this share&apos;s uses, expiry and revocation.</span>
          </label>
        </div>
      )}
    </div>
  );
}

type RoleOption = { value: string; label: string };

/** Dynamic-secrets roles across every `secret/dynamic` plugin mount, as `<mount>/creds/<role>`. */
function DynamicRolePicker({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const [options, setOptions] = useState<RoleOption[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const [mounts, plugins] = await Promise.all([api.listMounts(), api.pluginsListByKind(api.PLUGIN_TYPE_DYNAMIC)]);
        const dynamic = new Set(plugins.map((p) => p.name));
        const paths = mounts
          .filter((m) => m.mount_type.startsWith(PLUGIN_MOUNT_PREFIX))
          .filter((m) => dynamic.has(m.mount_type.slice(PLUGIN_MOUNT_PREFIX.length)))
          .map((m) => m.path);
        const out: RoleOption[] = [];
        for (const path of paths) {
          const roles = await api.dynamicListRoles(path).catch(() => [] as string[]);
          for (const role of roles) {
            const creds = tp.roleCredsPath(path, role);
            out.push({ value: creds, label: creds });
          }
        }
        if (!cancelled) setOptions(out);
      } catch (e) {
        if (!cancelled) {
          setOptions([]);
          setError(extractError(e));
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  if (options === null) return <p className="text-sm text-[var(--color-text-muted)]">Loading dynamic roles…</p>;
  if (error) {
    return (
      <p className="text-sm text-[var(--color-danger)] break-words" role="alert">
        {error}
      </p>
    );
  }
  if (options.length === 0) {
    return (
      <p className="text-sm text-[var(--color-text-muted)]">
        No dynamic-secrets role is available to you. Share this secret&apos;s static value instead, or define a role on
        a dynamic-secrets mount.
      </p>
    );
  }
  return (
    <Select
      label="Dynamic-secrets role"
      value={value}
      onChange={(e) => onChange(e.target.value)}
      options={[{ value: "", label: "Choose a role…" }, ...options]}
    />
  );
}

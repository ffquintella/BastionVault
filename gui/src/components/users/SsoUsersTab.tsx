import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  Badge,
  Button,
  Card,
  ConfirmModal,
  EmptyState,
  Input,
  Modal,
  PolicyPicker,
  Table,
  useToast,
} from "../ui";
import * as api from "../../lib/api";
import type { SsoUserInfo } from "../../lib/types";
import { extractError, isRouteUnsupported } from "../../lib/error";
import { NamespaceAccessSelector } from "./NamespaceAccessSelector";

/** `oidc/alice` — the directory's own key for a record. */
const rowKey = (u: SsoUserInfo) => `${u.mount}${u.username}`;

/** A login timestamp in the viewer's locale, or a dash when there is none. */
export function formatLoginTime(ts: string): string {
  if (!ts) return "—";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString();
}

/** `OIDC · default`: how the user signs in and through which role. */
export function providerLabel(u: SsoUserInfo): string {
  const method = (u.auth_method || u.mount.replace(/\/$/, "")).toUpperCase();
  return u.role ? `${method} · ${u.role}` : method;
}

function sameSet(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((x) => b.includes(x));
}

type LoadState =
  | { kind: "loading" }
  | { kind: "ok" }
  | { kind: "unsupported" }
  | { kind: "error"; message: string };

/** A record's assigned policies; a server that predates them sends none. */
const assignedPolicies = (u: SsoUserInfo) => u.policies ?? [];

/** `totp/` and `totp` name the same mount; compare without the slash. */
const bareMount = (m: string) => m.trim().replace(/\/+$/, "");

/**
 * The second-factor part of an edit (T590), or an error to show instead of
 * saving. Only what changed is sent; the TOTP binding travels as a pair.
 */
export function mfaChanges(
  u: SsoUserInfo,
  form: { mfaRequired: boolean; totpMount: string; totpKey: string; revoked: string[] },
): { changes: api.SsoUserChanges; error: string | null } {
  const changes: api.SsoUserChanges = {};
  const mount = form.totpMount.trim();
  const key = form.totpKey.trim();
  if ((mount === "") !== (key === "")) {
    return { changes, error: "Set both the TOTP mount and the key name, or clear both." };
  }
  if (form.mfaRequired !== (u.mfa_required ?? false)) changes.mfaRequired = form.mfaRequired;
  if (bareMount(mount) !== bareMount(u.totp_mount ?? "") || key !== (u.totp_key ?? "")) {
    changes.totpMount = mount;
    changes.totpKey = key;
  }
  if (form.revoked.length > 0) changes.revokeFido2 = form.revoked;
  return { changes, error: null };
}

/**
 * The Users page's "SSO Users" tab: people who signed in through an OIDC or
 * SAML provider (`v2/sys/sso/users`). Records are created by the sign-in
 * itself; here an admin sets the namespaces each may reach, an e-mail, and
 * policies added to the SSO role's at the next sign-in (T571).
 */
export function SsoUsersTab({ availableNamespaces }: { availableNamespaces: string[] }) {
  const { toast } = useToast();
  const [users, setUsers] = useState<SsoUserInfo[]>([]);
  const [state, setState] = useState<LoadState>({ kind: "loading" });
  const [editing, setEditing] = useState<SsoUserInfo | null>(null);
  const [email, setEmail] = useState("");
  const [policies, setPolicies] = useState<string[]>([]);
  const [policiesValid, setPoliciesValid] = useState(true);
  const [namespaces, setNamespaces] = useState<string[]>([]);
  // `null`: the assignment could not be read, so saving must not write one
  // (an empty write clears it, which would widen where the user may log in).
  const [loadedNamespaces, setLoadedNamespaces] = useState<string[] | null>(null);
  const [saving, setSaving] = useState(false);
  const [removing, setRemoving] = useState<SsoUserInfo | null>(null);
  // T590: the second factor.
  const [mfaRequired, setMfaRequired] = useState(false);
  const [totpMount, setTotpMount] = useState("");
  const [totpKey, setTotpKey] = useState("");
  const [revoked, setRevoked] = useState<string[]>([]);
  const [keyLabel, setKeyLabel] = useState("");
  /** The mount's relying party: undefined while loading, null when none is set. */
  const [rp, setRp] = useState<api.SsoMfaRp | null | undefined>(undefined);
  const [rpForm, setRpForm] = useState({ id: "", origin: "", name: "" });
  const [savingRp, setSavingRp] = useState(false);
  const [registering, setRegistering] = useState(false);
  const [keyStatus, setKeyStatus] = useState<string | null>(null);

  // Progress of the key ceremony. The PIN prompt is the Users page's own.
  useEffect(() => {
    if (!registering) {
      setKeyStatus(null);
      return;
    }
    const unlisten = listen<string>("fido2-status", (event) => {
      const s = event.payload;
      if (s === "insert-key") setKeyStatus("Insert the security key...");
      else if (s === "os-prompt") setKeyStatus("Follow the Windows security prompt...");
      else if (s === "tap-key") setKeyStatus("Tap the security key now...");
      else if (s === "pin-required") setKeyStatus("PIN required...");
      else if (s.startsWith("invalid-pin")) setKeyStatus("Wrong PIN...");
      else if (s === "processing") setKeyStatus("Processing...");
      else setKeyStatus(null);
    });
    return () => {
      void unlisten.then((fn) => fn());
    };
  }, [registering]);

  async function load() {
    setState({ kind: "loading" });
    try {
      setUsers(await api.listSsoUsers());
      setState({ kind: "ok" });
    } catch (e) {
      setUsers([]);
      setState(isRouteUnsupported(e) ? { kind: "unsupported" } : { kind: "error", message: extractError(e) });
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function openEdit(u: SsoUserInfo) {
    let assigned: string[] | null = null;
    try {
      assigned = (await api.getNsAssignment(u.mount, u.username)).namespaces;
    } catch (e) {
      toast("error", `Could not read namespace access: ${extractError(e)}`);
    }
    setEmail(u.email);
    setPolicies(assignedPolicies(u));
    setPoliciesValid(true);
    setNamespaces(assigned ?? []);
    setLoadedNamespaces(assigned);
    setMfaRequired(u.mfa_required ?? false);
    setTotpMount(u.totp_mount ?? "");
    setTotpKey(u.totp_key ?? "");
    setRevoked([]);
    setKeyLabel("");
    setRp(undefined);
    setRpForm({ id: "", origin: "", name: "" });
    setEditing(u);
    try {
      const cfg = await api.ssoMfaRpRead(u.mount);
      setRp(cfg);
      if (cfg) setRpForm({ id: cfg.rp_id, origin: cfg.rp_origin, name: cfg.rp_name });
    } catch (e) {
      setRp(null);
      toast("error", `Could not read the FIDO2 relying party: ${extractError(e)}`);
    }
  }

  /** Save the mount's relying party; registering keys needs one. */
  async function handleSaveRp() {
    if (!editing) return;
    setSavingRp(true);
    try {
      await api.ssoMfaRpWrite(editing.mount, rpForm.id, rpForm.origin, rpForm.name);
      setRp(await api.ssoMfaRpRead(editing.mount));
      toast("success", "FIDO2 relying party saved");
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setSavingRp(false);
    }
  }

  /** Register a key for the user now; it takes effect immediately, not on Save. */
  async function handleRegisterKey() {
    if (!editing) return;
    setRegistering(true);
    try {
      await api.ssoUserRegisterKey(editing.mount, editing.username, keyLabel.trim());
      toast("success", `Security key registered for ${editing.username}`);
      setKeyLabel("");
      const all = await api.listSsoUsers();
      setUsers(all);
      const fresh = all.find((x) => rowKey(x) === rowKey(editing));
      if (fresh) setEditing(fresh);
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setRegistering(false);
    }
  }

  const rpMissing = rp === null;

  function toggleRevoked(id: string) {
    setRevoked((prev) => (prev.includes(id) ? prev.filter((p) => p !== id) : [...prev, id]));
  }

  const mfaEdit = editing ? mfaChanges(editing, { mfaRequired, totpMount, totpKey, revoked }) : null;

  function toggleNamespace(ns: string) {
    setNamespaces((prev) => (prev.includes(ns) ? prev.filter((p) => p !== ns) : [...prev, ns]));
  }

  async function handleSave() {
    if (!editing || !policiesValid || !mfaEdit || mfaEdit.error) return;
    setSaving(true);
    try {
      // Only what changed, so a policies-only edit never rewrites the e-mail.
      const changes: api.SsoUserChanges = { ...mfaEdit.changes };
      if (email.trim() !== editing.email) changes.email = email.trim();
      if (!sameSet(policies, assignedPolicies(editing))) changes.policies = policies;
      if (Object.keys(changes).length > 0) {
        await api.updateSsoUser(editing.mount, editing.username, changes);
      }
      if (loadedNamespaces !== null && !sameSet(namespaces, loadedNamespaces)) {
        await api.setNsAssignment(editing.mount, editing.username, namespaces);
      }
      toast("success", `SSO user ${editing.username} updated`);
      setEditing(null);
      await load();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setSaving(false);
    }
  }

  async function handleRemove() {
    if (!removing) return;
    try {
      await api.deleteSsoUser(removing.mount, removing.username);
      toast("success", `SSO user ${removing.username} removed from the directory`);
      setRemoving(null);
      await load();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  const columns = [
    {
      key: "username",
      header: "User",
      className: "w-1/3",
      render: (u: SsoUserInfo) => (
        <span className="flex items-center gap-2 min-w-0">
          <span className="truncate font-mono text-[var(--color-primary)]" title={u.username}>
            {u.username}
          </span>
          <Badge label="SSO" variant="info" />
        </span>
      ),
    },
    {
      key: "provider",
      header: "Provider",
      render: (u: SsoUserInfo) => <span className="truncate">{providerLabel(u)}</span>,
    },
    {
      key: "email",
      header: "Email",
      render: (u: SsoUserInfo) => (
        <span className="block truncate text-[var(--color-text-muted)]" title={u.email}>
          {u.email || "—"}
        </span>
      ),
    },
    {
      key: "policies",
      header: "Extra policies",
      render: (u: SsoUserInfo) => {
        const extra = assignedPolicies(u).join(", ");
        return (
          <span className="block truncate text-[var(--color-text-muted)]" title={extra}>
            {extra || "—"}
          </span>
        );
      },
    },
    {
      key: "last_login",
      header: "Last login",
      render: (u: SsoUserInfo) => (
        <span className="whitespace-nowrap" title={`${u.login_count} sign-in(s)`}>
          {formatLoginTime(u.last_login)}
        </span>
      ),
    },
    {
      key: "actions",
      header: "",
      className: "text-right w-32",
      render: (u: SsoUserInfo) => (
        <div className="flex gap-1 justify-end">
          <Button variant="ghost" size="sm" onClick={() => openEdit(u)}>
            Edit
          </Button>
          <Button variant="danger" size="sm" onClick={() => setRemoving(u)}>
            Remove
          </Button>
        </div>
      ),
    },
  ];

  return (
    <>
      <Card>
        <div className="flex items-center justify-between gap-3 mb-3">
          <p className="text-sm text-[var(--color-text-muted)] min-w-0">
            People who signed in through an SSO provider (OIDC or SAML). A record is
            created by the first successful sign-in; it holds no password, and access
            still comes from the provider and the SSO role, plus any extra policies set here.
          </p>
          <Button size="sm" variant="ghost" onClick={() => void load()}>
            Refresh
          </Button>
        </div>
        {state.kind === "loading" ? (
          <p className="text-sm text-[var(--color-text-muted)] py-4">Loading...</p>
        ) : state.kind === "unsupported" ? (
          <p className="text-sm text-[var(--color-text-muted)] py-4">
            This server has no SSO user directory yet. Upgrade it to list SSO users here.
          </p>
        ) : state.kind === "error" ? (
          <p className="text-sm text-[var(--color-danger)] py-4">
            Could not load SSO users: {state.message}
          </p>
        ) : users.length === 0 ? (
          <EmptyState
            title="No SSO users yet"
            description="Users appear here after their first successful OIDC or SAML sign-in."
          />
        ) : (
          <Table columns={columns} data={users} rowKey={rowKey} tableClassName="table-fixed" />
        )}
      </Card>

      <Modal
        open={editing !== null}
        onClose={() => setEditing(null)}
        title={`Edit SSO User: ${editing?.username ?? ""}`}
        size="lg"
        actions={
          <>
            <Button variant="ghost" onClick={() => setEditing(null)}>
              Cancel
            </Button>
            <Button onClick={handleSave} loading={saving} disabled={!policiesValid || !!mfaEdit?.error}>
              Save
            </Button>
          </>
        }
      >
        {editing && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3 text-sm">
              <div className="min-w-0">
                <p className="text-[var(--color-text-muted)]">Provider</p>
                <p className="truncate">{providerLabel(editing)}</p>
              </div>
              <div className="min-w-0">
                <p className="text-[var(--color-text-muted)]">Subject</p>
                <p className="truncate font-mono" title={editing.subject}>
                  {editing.subject || "—"}
                </p>
              </div>
              <div className="min-w-0">
                <p className="text-[var(--color-text-muted)]">First login</p>
                <p className="truncate">{formatLoginTime(editing.first_login)}</p>
              </div>
              <div className="min-w-0">
                <p className="text-[var(--color-text-muted)]">Last login</p>
                <p className="truncate">
                  {formatLoginTime(editing.last_login)} ({editing.login_count} sign-in
                  {editing.login_count === 1 ? "" : "s"})
                </p>
              </div>
            </div>

            <p className="text-xs text-[var(--color-text-muted)]">
              SSO users have no password here. Their policies come from the SSO role
              ({editing.role || "unknown"}) plus any extra policies set below; this dialog
              also sets where they may sign in, their second factor and how to reach them.
            </p>

            <PolicyPicker
              label="Extra policies"
              selected={policies}
              saved={assignedPolicies(editing)}
              onChange={setPolicies}
              onValidityChange={setPoliciesValid}
              helpText="Added to the SSO role's policies at this user's next sign-in. Tokens already issued keep their policies, and stop renewing once these change."
            />

            {loadedNamespaces === null ? (
              <p className="text-xs text-[var(--color-danger)]">
                Namespace access could not be read, so it is left unchanged.
              </p>
            ) : availableNamespaces.length === 0 ? (
              <p className="text-xs text-[var(--color-text-muted)]">
                No child namespaces exist, so there is no namespace access to restrict.
              </p>
            ) : (
              <NamespaceAccessSelector
                label="Namespace access"
                available={availableNamespaces}
                selected={namespaces}
                onToggle={toggleNamespace}
              />
            )}

            <section className="space-y-3" aria-label="Multi-factor">
              <h3 className="text-sm font-medium">Multi-factor</h3>
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  role="switch"
                  aria-checked={mfaRequired}
                  checked={mfaRequired}
                  onChange={(e) => setMfaRequired(e.target.checked)}
                />
                Require MFA
              </label>
              <p className="text-xs text-[var(--color-text-muted)]">
                With MFA required, a sign-in gets no token until the user passes a TOTP code
                or a security key after the identity provider. It applies from the next sign-in.
              </p>
              <div className="grid grid-cols-2 gap-3">
                <Input
                  label="TOTP mount"
                  value={totpMount}
                  onChange={(e) => setTotpMount(e.target.value)}
                  placeholder="e.g. totp"
                />
                <Input
                  label="TOTP key"
                  value={totpKey}
                  onChange={(e) => setTotpKey(e.target.value)}
                  placeholder="e.g. alice"
                />
                {mfaEdit?.error && (
                  <p className="col-span-2 text-xs text-[var(--color-danger)]">{mfaEdit.error}</p>
                )}
              </div>
              <div className="space-y-2">
                <p className="text-sm">Security keys</p>
                {(editing.fido2_credentials ?? []).length === 0 ? (
                  <p className="text-xs text-[var(--color-text-muted)]">
                    None registered. Register one here with the key in hand, or the user can
                    register their own: with MFA required and no TOTP key bound, the next
                    sign-in asks them to register one and then use it.
                  </p>
                ) : (
                  <ul className="space-y-1">
                    {(editing.fido2_credentials ?? []).map((c) => {
                      const marked = revoked.includes(c.id);
                      return (
                        <li
                          key={c.id}
                          className="flex items-center justify-between gap-3 text-sm"
                          data-testid={`sso-fido2-${c.id}`}
                        >
                          <span className={`min-w-0 truncate ${marked ? "line-through" : ""}`} title={c.id}>
                            {c.label || "Security key"} · added {formatLoginTime(c.created)} · last used{" "}
                            {formatLoginTime(c.last_used)}
                          </span>
                          <Button variant="ghost" size="sm" onClick={() => toggleRevoked(c.id)}>
                            {marked ? "Keep" : "Revoke"}
                          </Button>
                        </li>
                      );
                    })}
                  </ul>
                )}
                {rpMissing && (
                  <div className="space-y-2 rounded border border-[var(--color-border)] p-3" data-testid="sso-rp-form">
                    <p className="text-xs text-[var(--color-text-muted)]">
                      This mount has no FIDO2 relying party yet, so no security key can be registered.
                      Set it once for the mount: the ID is the domain users reach the vault on, and the
                      origin is its full address (its host must be the ID or a subdomain of it).
                    </p>
                    <div className="grid grid-cols-2 gap-3">
                      <Input
                        label="Relying party ID"
                        value={rpForm.id}
                        onChange={(e) => setRpForm({ ...rpForm, id: e.target.value })}
                        placeholder="e.g. vault.example.com"
                      />
                      <Input
                        label="Origin"
                        value={rpForm.origin}
                        onChange={(e) => setRpForm({ ...rpForm, origin: e.target.value })}
                        placeholder="e.g. https://vault.example.com"
                      />
                      <div className="col-span-2">
                        <Input
                          label="Display name (optional)"
                          value={rpForm.name}
                          onChange={(e) => setRpForm({ ...rpForm, name: e.target.value })}
                          placeholder="BastionVault"
                        />
                      </div>
                    </div>
                    <Button
                      size="sm"
                      onClick={handleSaveRp}
                      loading={savingRp}
                      disabled={!rpForm.id.trim() || !rpForm.origin.trim()}
                      data-testid="sso-rp-save"
                    >
                      Save relying party
                    </Button>
                  </div>
                )}
                <div className="flex items-end gap-2">
                  <div className="min-w-0 flex-1">
                    <Input
                      label="New key name (optional)"
                      value={keyLabel}
                      onChange={(e) => setKeyLabel(e.target.value)}
                      placeholder="e.g. YubiKey"
                      maxLength={64}
                    />
                  </div>
                  <Button
                    size="sm"
                    onClick={handleRegisterKey}
                    loading={registering}
                    disabled={rpMissing}
                    data-testid="sso-register-key"
                  >
                    {(editing.fido2_credentials ?? []).length === 0 ? "Register Security Key" : "Register Another Key"}
                  </Button>
                </div>
                {registering && keyStatus && (
                  <div className="flex items-center gap-2 text-sm text-[var(--color-text-muted)]">
                    <span className="w-4 h-4 border-2 border-[var(--color-primary)] border-t-transparent rounded-full animate-spin" />
                    {keyStatus}
                  </div>
                )}
                {revoked.length > 0 && (
                  <p className="text-xs text-[var(--color-danger)]">
                    {revoked.length} key{revoked.length === 1 ? "" : "s"} will be revoked when you save.
                  </p>
                )}
              </div>
            </section>

            <div className="grid grid-cols-2 gap-3">
              <div className="col-span-2">
                <Input
                  label="Email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="e.g. user@example.com"
                />
                <p className="text-xs text-[var(--color-text-muted)] mt-1">
                  {editing.email_source === "admin"
                    ? "Set by an administrator and kept across sign-ins. Clear it to let the provider supply one."
                    : "Supplied by the identity provider at sign-in. Editing it keeps your value from then on."}
                </p>
              </div>
            </div>
          </div>
        )}
      </Modal>

      <ConfirmModal
        open={removing !== null}
        onClose={() => setRemoving(null)}
        onConfirm={handleRemove}
        title="Remove SSO User"
        message={`Remove "${removing?.username ?? ""}" from the SSO user directory? They can still sign in through the identity provider, which recreates the record. Their namespace access and shares are kept.`}
        confirmLabel="Remove"
      />
    </>
  );
}

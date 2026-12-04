import { useState, useEffect, useCallback } from "react";

import { Layout } from "../components/Layout";
import {
  Button,
  Card,
  Input,
  Textarea,
  Select,
  Badge,
  Tabs,
  Table,
  Modal,
  ConfirmModal,
  EmptyState,
  PolicySelect,
  unknownPolicies,
  useToast,
} from "../components/ui";
import type { FerroGateConfig, FerroGateMachine, FerroGateLoginResult } from "../lib/types";
import * as api from "../lib/api";
import { extractError } from "../lib/error";
import { useMiaEnvStore } from "../stores/miaEnvStore";
import { useNamespaceStore } from "../stores/namespaceStore";

const MOUNT = "ferrogate/";

function fmtTime(unix: number): string {
  if (!unix) return "—";
  try {
    return new Date(unix * 1000).toLocaleString();
  } catch {
    return String(unix);
  }
}

function shortId(spiffe: string): string {
  // Show the trailing host segment of a SPIFFE id when present.
  const tail = spiffe.split("/").pop() || spiffe;
  return tail.length > 20 ? `${tail.slice(0, 20)}…` : tail;
}

function statusBadge(status: string) {
  const variant: "success" | "warning" | "error" | "neutral" =
    status === "approved" ? "success" : status === "pending" ? "warning" : status === "revoked" ? "error" : "neutral";
  return <Badge variant={variant} label={status} />;
}

/** Normalise a newline/comma-separated list into a trimmed CSV string. */
function toCsv(raw: string): string {
  return raw
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .join(",");
}

/**
 * Build the option list for the MIA-environment combobox: a blank
 * `(default)` entry (the default `mia.toml`), every `mia-<env>.toml`
 * selector discovered on this host, and — when the saved/selected env
 * isn't among them — the current value itself, flagged, so a deployment
 * configured for an environment whose selector isn't installed locally
 * is still shown and selectable rather than silently dropped.
 */
function miaEnvOptions(environments: string[], current: string) {
  const opts = [{ value: "", label: "(default)" }];
  for (const e of environments) opts.push({ value: e, label: e });
  if (current && !environments.includes(current)) {
    opts.push({ value: current, label: `${current} (not installed locally)` });
  }
  return opts;
}

export function FerroGatePage() {
  const [machines, setMachines] = useState<FerroGateMachine[]>([]);
  const [config, setConfig] = useState<FerroGateConfig | null>(null);
  const [tab, setTab] = useState("pending");
  const [loading, setLoading] = useState(true);
  const [mountEnabled, setMountEnabled] = useState(true);
  const { toast } = useToast();
  // FerroGate is a global, non-namespace-aware backend and its admin paths
  // are root paths. In a child namespace the request carries that namespace
  // header, which the server rejects with "cannot access root path…" — the
  // sidebar hides the link there (see `rootOnly` in Layout), but a deep link
  // or a stale route can still land here, so short-circuit with an
  // explanatory panel instead of firing the request and popping a raw error.
  const activeNamespace = useNamespaceStore((s) => s.active);
  const isRootNamespace = activeNamespace === "";

  const [approveTarget, setApproveTarget] = useState<FerroGateMachine | null>(null);
  const [approveEditing, setApproveEditing] = useState(false);
  // Selected policies as an array (joined to a comma string on submit). A
  // multi-select over the vault's existing policies — not free text — so a
  // mistyped name (e.g. `adminitrator`) can't silently grant nothing.
  const [approveSelectedPolicies, setApproveSelectedPolicies] = useState<string[]>([]);
  // Named ACL policies that exist on the vault, for the selector. Excludes
  // `root` (never grantable to a machine) and `default` (baseline, always on).
  const [availablePolicies, setAvailablePolicies] = useState<string[]>([]);
  // Which namespaces each grantable policy name exists in (`""` = root). A
  // machine is registered at root but its policy ceiling may name
  // tenant-namespace policies: a session's policy names resolve in the
  // namespace it is bound to (the machine's assigned namespace, or the user's
  // for a combined login), so the picker lists every namespace the caller can
  // read and stores the plain policy name.
  const [policyNamespaces, setPolicyNamespaces] = useState<Record<string, string[]>>({});
  // Every namespace below root, for the machine's namespace assignment. Empty
  // on a single-tenant vault (or when listing is refused): the control hides.
  const [allNamespaces, setAllNamespaces] = useState<string[]>([]);
  // The machine's namespace assignment (empty ⇒ unrestricted), keyed
  // `(ferrogate/, machine id)`. Saved only once the current record was read
  // (`ok`), so a failed or pending read never saves over (and clears) it.
  const [approveNamespaces, setApproveNamespaces] = useState<string[]>([]);
  const [approveNsState, setApproveNsState] = useState<"loading" | "ok" | "error">("loading");
  const approveNsLoaded = approveNsState === "ok";
  // False when listing policies failed (no admin on the policies path) — the
  // selectors then fall back to free-text so the editor still works.
  const [policiesListable, setPoliciesListable] = useState(true);
  // MIA environment selectors installed on this host (`mia-<env>.toml`), for
  // the autofill/socket environment autocomplete.
  const [environments, setEnvironments] = useState<string[]>([]);
  // The MIA environment selected in the GUI, held in a global store so a pick
  // on any screen (here or the connect gate) becomes the default everywhere.
  // Seeded from the saved mount config; an explicit pick wins over the seed.
  const selectedEnv = useMiaEnvStore((s) => s.environment) ?? "";
  const setSelectedEnv = useMiaEnvStore((s) => s.setEnvironment);
  const seedSelectedEnv = useMiaEnvStore((s) => s.seedEnvironment);
  const [approveTtl, setApproveTtl] = useState("3600");
  const [approveComment, setApproveComment] = useState("");

  /** `name` for a root policy, `name · ns` when it exists only in tenant namespaces. */
  function policyLabel(policy: string): string {
    const where = policyNamespaces[policy];
    if (!where || where.includes("")) return policy;
    return `${policy} · ${where.join(", ")}`;
  }

  function toggleApprovePolicy(policy: string) {
    setApproveSelectedPolicies((prev) =>
      prev.includes(policy) ? prev.filter((p) => p !== policy) : [...prev, policy],
    );
  }

  /**
   * Open the approve/edit modal. For a still-pending machine (`editing=false`)
   * the fields default to a fresh grant; for an already-approved machine
   * (`editing=true`) they are prefilled from the machine so the operator can
   * adjust the policies/TTL in place — re-approving updates the policy ceiling
   * used by combined machine+user auth. `default` is dropped from the selection
   * since it's the always-on baseline, not a selectable grant.
   */
  function openApprove(m: FerroGateMachine, editing: boolean) {
    setApproveEditing(editing);
    setApproveSelectedPolicies(
      editing ? m.policies.filter((p) => p !== "default") : [],
    );
    setApproveTtl(String(m.ttl_seconds || 3600));
    setApproveComment(m.comment || "");
    setApproveNamespaces([]);
    setApproveNsState("loading");
    setApproveTarget(m);
    api
      .getNsAssignment(MOUNT, m.id)
      .then((r) => {
        if (!Array.isArray(r?.namespaces)) {
          setApproveNsState("error");
          return;
        }
        setApproveNamespaces(r.namespaces);
        setApproveNsState("ok");
      })
      .catch(() => setApproveNsState("error"));
  }

  function toggleApproveNamespace(ns: string) {
    setApproveNamespaces((prev) => (prev.includes(ns) ? prev.filter((p) => p !== ns) : [...prev, ns]));
  }

  // "Add machine" — manual inclusion by SPIFFE id. Registers a pending record,
  // then hands off to the approve modal so policies/TTL use the same editor.
  const [addOpen, setAddOpen] = useState(false);
  const [addSpiffe, setAddSpiffe] = useState("");
  const [addBusy, setAddBusy] = useState(false);

  async function doAddMachine() {
    const spiffe = addSpiffe.trim();
    if (!spiffe.startsWith("spiffe://")) {
      toast("error", "Machine id must be a spiffe:// URI");
      return;
    }
    setAddBusy(true);
    try {
      const reg = await api.ferrogateRegister(spiffe, "");
      setAddOpen(false);
      setAddSpiffe("");
      const list = await api.ferrogateListMachines();
      setMachines(list);
      const found = list.find((m) => m.id === reg.id);
      if (found) openApprove(found, found.status === "approved");
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setAddBusy(false);
    }
  }

  const [rejectTarget, setRejectTarget] = useState<FerroGateMachine | null>(null);
  const [rejectReason, setRejectReason] = useState("");

  const [revokeTarget, setRevokeTarget] = useState<FerroGateMachine | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const list = await api.ferrogateListMachines();
      setMachines(list);
      setMountEnabled(true);
      // The config, policy, and environment reads are independent of one
      // another and each handles its own failure, so fetch them
      // concurrently. On a remote cluster every request is a full
      // round-trip; running them in parallel pays that latency once
      // instead of three times in series.
      await Promise.all([
        (async () => {
          try {
            const cfg = await api.ferrogateReadConfig();
            setConfig(cfg);
            seedSelectedEnv(cfg.mia_environment || "");
          } catch {
            /* config read may fail independently; leave as-is */
          }
        })(),
        (async () => {
          try {
            const grantable = (names: string[]) => names.filter((p) => p !== "root" && p !== "default");
            // Root is mandatory: if it cannot be listed the selectors fall back
            // to free text. Tenant namespaces are best-effort — one the token
            // may not operate in is simply left out.
            const rootPol = await api.listPoliciesIn("");
            const byName: Record<string, string[]> = {};
            for (const p of grantable(rootPol.policies)) byName[p] = [""];
            const tenants = useNamespaceStore.getState().namespaces.filter((n) => n !== "");
            await Promise.all(
              tenants.map(async (ns) => {
                try {
                  const r = await api.listPoliciesIn(ns);
                  for (const p of grantable(r.policies)) (byName[p] ??= []).push(ns);
                } catch {
                  /* not operable / not readable there */
                }
              }),
            );
            setPolicyNamespaces(byName);
            setAvailablePolicies(Object.keys(byName).sort());
            setPoliciesListable(true);
          } catch {
            // Listing policies needs admin; if it fails the selectors fall back to a
            // free-text field so the editor still works.
            setAvailablePolicies([]);
            setPolicyNamespaces({});
            setPoliciesListable(false);
          }
        })(),
        (async () => {
          try {
            const envs = await api.ferrogateListEnvironments();
            setEnvironments(Array.isArray(envs) ? envs : []);
          } catch {
            setEnvironments([]);
          }
        })(),
        (async () => {
          try {
            const r = await api.listNamespaces();
            setAllNamespaces((r?.namespaces ?? []).filter((n) => n !== ""));
          } catch {
            setAllNamespaces([]);
          }
        })(),
      ]);
    } catch (e) {
      // A missing mount surfaces as an error here.
      setMountEnabled(false);
      setMachines([]);
      void extractError(e);
    } finally {
      setLoading(false);
    }
  }, [seedSelectedEnv]);

  useEffect(() => {
    // Skip the load (and its inevitable root-path error) outside root.
    if (!isRootNamespace) {
      setLoading(false);
      return;
    }
    void load();
  }, [load, isRootNamespace]);

  async function enableMount() {
    try {
      await api.enableAuthMethod(MOUNT, "ferrogate", "FerroGate machine identity");
      toast("success", "FerroGate auth method enabled");
      await load();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function doApprove() {
    if (!approveTarget) return;
    try {
      // Namespaces first: if the restriction cannot be saved the machine is
      // not approved (or re-approved) without it.
      if (allNamespaces.length > 0 && approveNsLoaded) {
        await api.setNsAssignment(MOUNT, approveTarget.id, approveNamespaces);
      }
      await api.ferrogateApprove(
        approveTarget.id,
        approveSelectedPolicies.join(","),
        parseInt(approveTtl || "0", 10) || 0,
        approveComment,
      );
      toast(
        "success",
        `${approveEditing ? "Updated" : "Approved"} ${shortId(approveTarget.spiffe_id)}`,
      );
      setApproveTarget(null);
      setApproveComment("");
      await load();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function doReject() {
    if (!rejectTarget) return;
    try {
      await api.ferrogateReject(rejectTarget.id, rejectReason);
      toast("success", `Rejected ${shortId(rejectTarget.spiffe_id)}`);
      setRejectTarget(null);
      setRejectReason("");
      await load();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  async function doRevoke() {
    if (!revokeTarget) return;
    try {
      await api.ferrogateRevoke(revokeTarget.id);
      toast("success", `Revoked ${shortId(revokeTarget.spiffe_id)}`);
      setRevokeTarget(null);
      await load();
    } catch (e) {
      toast("error", extractError(e));
    }
  }

  const pending = machines.filter((m) => m.status === "pending");
  const approved = machines.filter((m) => m.status === "approved");
  const history = machines.filter((m) => m.status === "rejected" || m.status === "revoked");

  const spiffeCol = {
    key: "spiffe",
    header: "Machine (SPIFFE ID)",
    render: (m: FerroGateMachine) => (
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          <span className="truncate font-medium" title={m.spiffe_id}>
            {m.spiffe_id || "(unknown)"}
          </span>
          {m.self_enrolled ? (
            <span title="Requested via the unauthenticated self-enrolment endpoint">
              <Badge variant="info" label="self-enrolled" />
            </span>
          ) : null}
        </div>
        <div className="truncate font-mono text-xs text-[var(--color-text-muted)]" title={m.id}>
          {m.id.slice(0, 16)}…
        </div>
      </div>
    ),
  };

  const attestCol = {
    key: "attest",
    header: "Attestation",
    render: (m: FerroGateMachine) => (
      <div className="min-w-0 font-mono text-xs text-[var(--color-text-muted)]">
        {m.ek_cert_sha384 ? (
          <span title={m.ek_cert_sha384}>ek:{m.ek_cert_sha384.slice(0, 12)}…</span>
        ) : m.parent_svid ? (
          <span title={m.parent_svid}>svid:{m.parent_svid.slice(0, 12)}…</span>
        ) : (
          "—"
        )}
        {m.policy_id ? <span className="ml-2">pol:{m.policy_id}</span> : null}
      </div>
    ),
  };

  return (
    <Layout>
      <div className="space-y-4">
        <div className="flex items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-semibold">Machines (FerroGate)</h1>
            <p className="text-sm text-[var(--color-text-muted)]">
              Admit only FerroGate-attested machines, gated by your approval.
            </p>
          </div>
          <Button variant="secondary" size="sm" onClick={() => void load()} disabled={loading}>
            Refresh
          </Button>
        </div>

        {!isRootNamespace ? (
          <Card>
            <EmptyState
              title="FerroGate is managed at the root namespace"
              description={`Machine identities are global and not scoped to a namespace. Switch to the root namespace to administer FerroGate (currently in "${activeNamespace}").`}
            />
          </Card>
        ) : !mountEnabled ? (
          <Card>
            <EmptyState
              title="FerroGate auth method not enabled"
              description="Enable the ferrogate auth method to start admitting attested machines."
              action={<Button onClick={() => void enableMount()}>Enable FerroGate</Button>}
            />
          </Card>
        ) : (
          <>
            <Tabs
              tabs={[
                { id: "pending", label: `Pending${pending.length ? ` (${pending.length})` : ""}` },
                { id: "approved", label: `Approved${approved.length ? ` (${approved.length})` : ""}` },
                { id: "history", label: "History" },
                { id: "self", label: "Machine Login" },
                { id: "config", label: "Config" },
              ]}
              active={tab}
              onChange={setTab}
            />

            {tab === "pending" && (
              <Card>
                <Table
                  columns={[
                    spiffeCol,
                    attestCol,
                    { key: "seen", header: "First seen", render: (m: FerroGateMachine) => fmtTime(m.first_seen_at) },
                    {
                      key: "actions",
                      header: "",
                      render: (m: FerroGateMachine) => (
                        <div className="flex justify-end gap-2">
                          <Button size="sm" onClick={() => openApprove(m, false)}>
                            Approve
                          </Button>
                          <Button size="sm" variant="danger" onClick={() => setRejectTarget(m)}>
                            Reject
                          </Button>
                        </div>
                      ),
                    },
                  ]}
                  data={pending}
                  rowKey={(m: FerroGateMachine) => m.id}
                  emptyMessage="No machines awaiting approval"
                />
              </Card>
            )}

            {tab === "approved" && (
              <Card>
                <div className="flex justify-end mb-3">
                  <Button size="sm" onClick={() => setAddOpen(true)}>
                    Add machine
                  </Button>
                </div>
                <Table
                  columns={[
                    spiffeCol,
                    {
                      key: "policies",
                      header: "Policies",
                      render: (m: FerroGateMachine) => (
                        <div className="flex flex-wrap gap-1">
                          {m.policies.map((p) => (
                            <Badge key={p} variant="info" label={policyLabel(p)} />
                          ))}
                        </div>
                      ),
                    },
                    { key: "login", header: "Last login", render: (m: FerroGateMachine) => fmtTime(m.last_login_at) },
                    {
                      key: "ip",
                      header: "Source IP",
                      render: (m: FerroGateMachine) => (
                        <span className="font-mono text-xs">{m.last_login_ip || "—"}</span>
                      ),
                    },
                    {
                      key: "actions",
                      header: "",
                      render: (m: FerroGateMachine) => (
                        <div className="flex justify-end gap-2">
                          <Button size="sm" variant="secondary" onClick={() => openApprove(m, true)}>
                            Edit
                          </Button>
                          <Button size="sm" variant="danger" onClick={() => setRevokeTarget(m)}>
                            Revoke
                          </Button>
                        </div>
                      ),
                    },
                  ]}
                  data={approved}
                  rowKey={(m: FerroGateMachine) => m.id}
                  emptyMessage="No approved machines"
                />
              </Card>
            )}

            {tab === "history" && (
              <Card>
                <Table
                  columns={[
                    spiffeCol,
                    { key: "status", header: "Status", render: (m: FerroGateMachine) => statusBadge(m.status) },
                    {
                      key: "reason",
                      header: "Reason",
                      render: (m: FerroGateMachine) => (
                        <span className="text-sm text-[var(--color-text-muted)]">{m.reject_reason || "—"}</span>
                      ),
                    },
                    { key: "when", header: "Approved at", render: (m: FerroGateMachine) => fmtTime(m.approved_at) },
                  ]}
                  data={history}
                  rowKey={(m: FerroGateMachine) => m.id}
                  emptyMessage="No rejected or revoked machines"
                />
              </Card>
            )}

            {tab === "self" && (
              <MachineLoginPanel
                expectedAudience={config?.expected_audience || ""}
                environment={selectedEnv}
                setEnvironment={setSelectedEnv}
                environments={environments}
                toast={toast}
              />
            )}

            {tab === "config" && config && (
              <ConfigPanel
                config={config}
                availablePolicies={availablePolicies}
                policiesListable={policiesListable}
                environments={environments}
                environment={selectedEnv}
                setEnvironment={setSelectedEnv}
                onSaved={load}
                toast={toast}
              />
            )}
          </>
        )}
      </div>

      {/* Add machine modal */}
      <Modal open={addOpen} onClose={() => setAddOpen(false)} title="Add machine" size="md">
        <div className="space-y-3">
          <Input
            label="Machine (SPIFFE ID)"
            value={addSpiffe}
            onChange={(e) => setAddSpiffe(e.target.value)}
            placeholder="spiffe://ferrogate/host/<uuid>"
          />
          <p className="text-xs text-[var(--color-text-muted)]">
            Registers the machine, then lets you choose its policies and approve it. The machine must still
            authenticate through the attested FerroGate login.
          </p>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setAddOpen(false)}>
              Cancel
            </Button>
            <Button disabled={addBusy || !addSpiffe.trim()} onClick={() => void doAddMachine()}>
              Continue
            </Button>
          </div>
        </div>
      </Modal>

      {/* Approve modal */}
      <Modal
        open={!!approveTarget}
        onClose={() => setApproveTarget(null)}
        title={approveEditing ? "Edit machine" : "Approve machine"}
        size="md"
      >
        {approveTarget && (
          <div className="space-y-3">
            <p className="break-all text-sm text-[var(--color-text-muted)]">{approveTarget.spiffe_id}</p>
            <div className="grid grid-cols-2 gap-3">
              <div className="col-span-2">
                <label className="block text-sm text-[var(--color-text-muted)] mb-1">Policies</label>
                {availablePolicies.length === 0 ? (
                  // Couldn't list policies (e.g. no admin on the policies path) —
                  // fall back to free text so the editor still works.
                  <Input
                    value={approveSelectedPolicies.join(",")}
                    onChange={(e) =>
                      setApproveSelectedPolicies(
                        e.target.value.split(",").map((s) => s.trim()).filter(Boolean),
                      )
                    }
                    placeholder="reader,administrator"
                  />
                ) : (
                  <>
                    {[
                      ...Array.from(new Set(Object.values(policyNamespaces).flat())).sort(
                        (a, b) => (a === "" ? -1 : b === "" ? 1 : a.localeCompare(b)),
                      ).map((ns) => ({
                        ns,
                        names: availablePolicies.filter((p) => policyNamespaces[p]?.includes(ns)),
                      })),
                      {
                        ns: null as string | null,
                        names: approveSelectedPolicies.filter((p) => !availablePolicies.includes(p)),
                      },
                    ]
                      .filter((g) => g.names.length > 0)
                      .map((g) => (
                        <div key={g.ns ?? "__unknown"} className="mb-2">
                          <div className="text-xs text-[var(--color-text-muted)] mb-1">
                            {g.ns === null ? "Not found in any namespace" : g.ns === "" ? "Root" : `Namespace ${g.ns}`}
                          </div>
                          <div className="flex flex-wrap gap-2">
                            {g.names.map((policy) => {
                              const selected = approveSelectedPolicies.includes(policy);
                              const unknown = g.ns === null;
                              return (
                                <button
                                  key={policy}
                                  type="button"
                                  onClick={() => toggleApprovePolicy(policy)}
                                  title={unknown ? "Not a known policy — click to remove" : undefined}
                                  className={`px-3 py-1.5 rounded-lg text-sm border transition-colors ${
                                    selected
                                      ? unknown
                                        ? "bg-amber-500 border-amber-500 text-white"
                                        : "bg-[var(--color-primary)] border-[var(--color-primary)] text-white"
                                      : "bg-[var(--color-bg)] border-[var(--color-border)] text-[var(--color-text-muted)] hover:border-[var(--color-text-muted)]"
                                  }`}
                                >
                                  {unknown ? `${policy} ⚠` : policy}
                                </button>
                              );
                            })}
                          </div>
                        </div>
                      ))}
                    <p className="text-xs text-[var(--color-text-muted)] mt-1.5">
                      {approveSelectedPolicies.length > 0
                        ? `Selected: ${approveSelectedPolicies.map(policyLabel).join(", ")} — default is always included. A name resolves in the namespace the session is bound to: the machine's namespace below, or the user's for a combined login.`
                        : "No named policies selected — the machine gets only the default baseline."}
                    </p>
                  </>
                )}
              </div>
              <Input
                label="Token TTL (seconds)"
                type="number"
                value={approveTtl}
                onChange={(e) => setApproveTtl(e.target.value)}
              />
              <div className="col-span-2">
                <Input
                  label="Comment (optional)"
                  value={approveComment}
                  onChange={(e) => setApproveComment(e.target.value)}
                />
              </div>
              {allNamespaces.length > 0 && (
                <div className="col-span-2 min-w-0">
                  <label className="block text-sm text-[var(--color-text-muted)] mb-1">Allowed namespaces</label>
                  <div className="flex flex-wrap gap-2">
                    {["", ...allNamespaces].map((ns) => {
                      const selected = approveNamespaces.includes(ns);
                      return (
                        <button
                          key={ns || "__root__"}
                          type="button"
                          disabled={!approveNsLoaded}
                          aria-pressed={selected}
                          onClick={() => toggleApproveNamespace(ns)}
                          className={`max-w-full truncate px-3 py-1.5 rounded-lg text-sm border transition-colors disabled:opacity-50 ${
                            selected
                              ? "bg-[var(--color-primary)] border-[var(--color-primary)] text-white"
                              : "bg-[var(--color-bg)] border-[var(--color-border)] text-[var(--color-text-muted)] hover:border-[var(--color-text-muted)]"
                          }`}
                        >
                          {ns === "" ? "root" : ns}
                        </button>
                      );
                    })}
                  </div>
                  <p className="text-xs text-[var(--color-text-muted)] mt-1.5">
                    {approveNsState === "loading"
                      ? "Reading the machine's namespace assignment…"
                      : approveNsState === "error"
                        ? "The machine's current namespace assignment could not be read; it is left unchanged."
                        : approveNamespaces.length === 0
                          ? "No restriction — the machine may log in to any namespace; a login that names none lands at root."
                          : `Login restricted to: ${approveNamespaces.map((n) => n || "root").join(", ")} (and descendants). A login that names no namespace lands in ${approveNamespaces.includes("") ? "root" : approveNamespaces[0]}; a combined machine+user login stays in the user's namespace and is refused outside these.`}
                  </p>
                </div>
              )}
            </div>
            <div className="flex justify-end gap-2">
              <Button variant="secondary" onClick={() => setApproveTarget(null)}>
                Cancel
              </Button>
              <Button onClick={() => void doApprove()}>{approveEditing ? "Save" : "Approve"}</Button>
            </div>
          </div>
        )}
      </Modal>

      {/* Reject modal */}
      <Modal open={!!rejectTarget} onClose={() => setRejectTarget(null)} title="Reject machine" size="md">
        {rejectTarget && (
          <div className="space-y-3">
            <p className="break-all text-sm text-[var(--color-text-muted)]">{rejectTarget.spiffe_id}</p>
            <Textarea
              label="Reason"
              value={rejectReason}
              onChange={(e) => setRejectReason(e.target.value)}
              placeholder="unknown host"
            />
            <div className="flex justify-end gap-2">
              <Button variant="secondary" onClick={() => setRejectTarget(null)}>
                Cancel
              </Button>
              <Button variant="danger" onClick={() => void doReject()}>
                Reject
              </Button>
            </div>
          </div>
        )}
      </Modal>

      {/* Revoke confirm */}
      <ConfirmModal
        open={!!revokeTarget}
        onClose={() => setRevokeTarget(null)}
        onConfirm={() => void doRevoke()}
        title="Revoke machine"
        message={`Revoke ${revokeTarget ? shortId(revokeTarget.spiffe_id) : ""}? Active tokens for it will be invalidated.`}
        confirmLabel="Revoke"
        variant="danger"
      />
    </Layout>
  );
}

function MachineLoginPanel({
  expectedAudience,
  environment,
  setEnvironment,
  environments,
  toast,
}: {
  expectedAudience: string;
  // Shared with the Config panel: selecting an environment in either place
  // re-targets the other (and the socket below) to the matching mia-<env>.toml.
  environment: string;
  setEnvironment: (env: string) => void;
  environments: string[];
  toast: (type: "success" | "error" | "info", message: string) => void;
}) {
  const [socket, setSocket] = useState("");
  const [audience, setAudience] = useState(expectedAudience);
  const [mount, setMount] = useState("ferrogate");
  const [ttl, setTtl] = useState("300");
  const [busy, setBusy] = useState<"" | "whoami" | "status" | "login" | "register">("");
  const [spiffe, setSpiffe] = useState("");
  const [statusJson, setStatusJson] = useState("");
  const [result, setResult] = useState<FerroGateLoginResult | null>(null);
  // The MIA refused with "not on the local allowlist": offer to file a
  // registration request with it (the MIA's RegisterSelf) instead of just
  // showing the error. Filing only queues an admin approval; it never grants.
  const [notAllowlisted, setNotAllowlisted] = useState(false);
  const [regNote, setRegNote] = useState("");
  const [regOutcome, setRegOutcome] = useState<api.FerroGateRegistrationOutcome | null>(null);

  // Prefill the socket field with the MIA path for the selected environment
  // (blank ⇒ the default `mia.toml`), so the operator does not have to know the
  // per-OS path and switching environments re-points the socket automatically.
  useEffect(() => {
    void api.ferrogateDefaultSocket(environment).then(setSocket).catch(() => {});
  }, [environment]);
  // Keep the audience in sync with the mount's configured expected_audience
  // until the operator edits it.
  useEffect(() => {
    setAudience((a) => (a ? a : expectedAudience));
  }, [expectedAudience]);

  const ttlNum = parseInt(ttl || "0", 10) || 300;

  // Show a MIA/login error; when it is the allowlist refusal, also open the
  // "request registration?" prompt.
  function reportMiaError(e: unknown) {
    const msg = extractError(e);
    setNotAllowlisted(api.isMiaNotAllowlisted(msg));
    setRegOutcome(null);
    toast("error", msg);
  }

  async function doRegister() {
    setBusy("register");
    try {
      const o = await api.ferrogateRegisterSelf(socket, environment, regNote);
      setRegOutcome(o);
      toast(o.state === "denied" || o.state === "refused" ? "error" : "success", o.message);
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setBusy("");
    }
  }

  async function doWhoami() {
    setBusy("whoami");
    setNotAllowlisted(false);
    try {
      const id = await api.ferrogateWhoami(socket);
      setSpiffe(id);
      toast("success", "MIA reachable");
    } catch (e) {
      reportMiaError(e);
    } finally {
      setBusy("");
    }
  }

  async function doStatus() {
    setBusy("status");
    setNotAllowlisted(false);
    try {
      const s = await api.ferrogateMachineStatus(audience, socket, mount, ttlNum);
      setStatusJson(JSON.stringify(s, null, 2));
    } catch (e) {
      setStatusJson("");
      reportMiaError(e);
    } finally {
      setBusy("");
    }
  }

  async function doLogin() {
    setBusy("login");
    setNotAllowlisted(false);
    setRegOutcome(null);
    try {
      const r = await api.ferrogateMachineLogin(audience, socket, mount, ttlNum);
      setResult(r);
      setSpiffe(r.spiffe_id || spiffe);
      if (r.authenticated) {
        toast("success", "Machine authenticated — token issued");
      } else if (r.enrolment === "rejected" || r.enrolment === "revoked") {
        toast("error", r.message || `Machine ${r.enrolment}`);
      } else {
        toast("info", r.message || "Awaiting operator approval");
      }
    } catch (e) {
      setResult(null);
      reportMiaError(e);
    } finally {
      setBusy("");
    }
  }

  async function copyToken() {
    if (!result?.client_token) return;
    try {
      await navigator.clipboard.writeText(result.client_token);
      toast("success", "Token copied");
    } catch {
      toast("error", "Could not copy token");
    }
  }

  return (
    <Card>
      <div className="space-y-4">
        <div>
          <h2 className="text-base font-semibold">Self-enroll this host via the MIA</h2>
          <p className="text-sm text-[var(--color-text-muted)]">
            Dials the local FerroGate Machine Identity Agent over its helper socket, mints a
            short-lived DPoP-bound child token, and exchanges it at <code className="font-mono">auth/{mount.trim() || "ferrogate"}/login</code>.
            A running MIA on this machine is required. This does not change your current admin session.
          </p>
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <Select
              label="MIA environment"
              value={environment}
              onChange={(e) => setEnvironment(e.target.value)}
              options={miaEnvOptions(environments, environment)}
            />
            <p className="mt-1 text-xs text-[var(--color-text-muted)]">
              reads mia-&lt;env&gt;.toml; (default) uses the default mia.toml
            </p>
          </div>
          <Input
            label="MIA helper socket"
            value={socket}
            onChange={(e) => setSocket(e.target.value)}
            placeholder="resolved from the installed MIA's config…"
          />
          <Input
            label="Audience"
            value={audience}
            onChange={(e) => setAudience(e.target.value)}
            placeholder="https://vault.example.com"
          />
          <Input label="Mount" value={mount} onChange={(e) => setMount(e.target.value)} placeholder="ferrogate" />
          <Input
            label="Child-token TTL (seconds)"
            type="number"
            value={ttl}
            onChange={(e) => setTtl(e.target.value)}
          />
        </div>

        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" onClick={() => void doWhoami()} disabled={!!busy}>
            {busy === "whoami" ? "Checking…" : "Whoami"}
          </Button>
          <Button variant="secondary" onClick={() => void doStatus()} disabled={!!busy || !audience}>
            {busy === "status" ? "Checking…" : "Check status"}
          </Button>
          <Button onClick={() => void doLogin()} disabled={!!busy || !audience}>
            {busy === "login" ? "Logging in…" : "Log in"}
          </Button>
        </div>

        {spiffe && (
          <div className="text-sm">
            <span className="text-[var(--color-text-muted)]">This host&apos;s SPIFFE ID: </span>
            <span className="break-all font-mono">{spiffe}</span>
          </div>
        )}

        {statusJson && (
          <div>
            <div className="mb-1 text-sm text-[var(--color-text-muted)]">Enrolment status</div>
            <pre className="overflow-x-auto rounded bg-[var(--color-bg-subtle)] p-3 text-xs">{statusJson}</pre>
          </div>
        )}

        {notAllowlisted && (
          <Card>
            <div className="space-y-3">
              <div className="flex items-center gap-2">
                <Badge variant="warning" label="not registered" />
                <span className="text-sm font-medium">This application is not registered with the MIA</span>
              </div>
              {regOutcome ? (
                <p className="text-sm text-[var(--color-text-muted)]">{regOutcome.message}</p>
              ) : (
                <>
                  <p className="text-sm text-[var(--color-text-muted)]">
                    The local MIA refused because this application is not on its allowlist. Do you want to ask
                    the MIA to register it? The request is sent to CMIS for an administrator to approve; nothing
                    is allowed until then, and you can log in again once it is approved.
                  </p>
                  <Input
                    label="Note for the approver (optional)"
                    value={regNote}
                    onChange={(e) => setRegNote(e.target.value)}
                    maxLength={200}
                    placeholder="e.g. BastionVault desktop on my workstation"
                  />
                  <div className="flex flex-wrap justify-end gap-2">
                    <Button variant="secondary" onClick={() => setNotAllowlisted(false)} disabled={!!busy}>
                      Not now
                    </Button>
                    <Button onClick={() => void doRegister()} disabled={!!busy}>
                      {busy === "register" ? "Requesting…" : "Request registration"}
                    </Button>
                  </div>
                </>
              )}
            </div>
          </Card>
        )}

        {result?.authenticated && (
          <Card>
            <div className="space-y-2">
              <div className="flex items-center gap-2">
                <Badge variant="success" label="authenticated" />
                {result.policies.map((p) => (
                  <Badge key={p} variant="info" label={p} />
                ))}
                {result.lease_duration ? (
                  <span className="text-xs text-[var(--color-text-muted)]">lease {result.lease_duration}s</span>
                ) : null}
              </div>
              <Input label="Vault token" value={result.client_token} readOnly className="font-mono" />
              <div className="flex justify-end">
                <Button variant="secondary" size="sm" onClick={() => void copyToken()}>
                  Copy token
                </Button>
              </div>
            </div>
          </Card>
        )}

        {result && !result.authenticated && (
          <Card>
            <div className="flex items-center gap-2">
              {statusBadge(result.enrolment)}
              <span className="text-sm text-[var(--color-text-muted)]">
                {result.message ||
                  (result.enrolment === "pending"
                    ? "Awaiting operator approval."
                    : "This machine is not authorized.")}
              </span>
            </div>
          </Card>
        )}
      </div>
    </Card>
  );
}

function ConfigPanel({
  config,
  availablePolicies,
  policiesListable,
  environments,
  environment,
  setEnvironment,
  onSaved,
  toast,
}: {
  config: FerroGateConfig;
  availablePolicies: string[];
  policiesListable: boolean;
  environments: string[];
  // Shared with the page (and the Machine Login panel): the selected MIA
  // environment. Picking one here re-targets the other screens immediately;
  // it's persisted to the mount config on Save.
  environment: string;
  setEnvironment: (env: string) => void;
  onSaved: () => Promise<void>;
  toast: (type: "success" | "error" | "info", message: string) => void;
}) {
  const [trustDomain, setTrustDomain] = useState(config.trust_domain);
  const [expectedAudience, setExpectedAudience] = useState(config.expected_audience);
  const [jwksSource, setJwksSource] = useState(config.jwks_source || "static_jwks");
  const [cmisEndpoint, setCmisEndpoint] = useState(config.cmis_endpoint);
  const [cmisSrv, setCmisSrv] = useState(config.cmis_srv);
  const [cmisSpkiPins, setCmisSpkiPins] = useState((config.cmis_spki_pins || []).join(","));
  const [staticJwks, setStaticJwks] = useState(config.static_jwks);
  const [acceptSvid, setAcceptSvid] = useState(config.accept_svid);
  const [cmisTlsEnable, setCmisTlsEnable] = useState(config.cmis_tls_enable);
  const [cmisSameHost, setCmisSameHost] = useState(config.cmis_same_host);
  const [bootstrap, setBootstrap] = useState(config.bootstrap_root_auto_approve);
  const [bootstrapPolicies, setBootstrapPolicies] = useState<string[]>(config.bootstrap_policies || []);
  const [requireUserToken, setRequireUserToken] = useState(config.require_user_token);
  const [requireMachineIdentity, setRequireMachineIdentity] = useState(config.require_machine_identity);
  // Unauthenticated machine self-enrolment. Lists are edited as free text (one
  // entry per line or comma-separated) and normalised to CSV on save.
  const [selfEnrollEnabled, setSelfEnrollEnabled] = useState(config.self_enroll_enabled);
  const [selfEnrollAllowlist, setSelfEnrollAllowlist] = useState((config.self_enroll_allowlist || []).join("\n"));
  const [selfEnrollBlocklist, setSelfEnrollBlocklist] = useState((config.self_enroll_blocklist || []).join("\n"));
  const [selfEnrollRateLimit, setSelfEnrollRateLimit] = useState(
    String(config.self_enroll_rate_limit_per_min ?? 5),
  );
  // MIA environment this deployment belongs to (blank ⇒ the default mia.toml)
  // is page-level shared state (`environment`/`setEnvironment` props): picking
  // it picks which mia-<env>.toml the autofill reads AND is advertised to
  // clients (via the requirement endpoint) so machine logins dial the matching
  // local MIA. Persisted with the config on Save.
  const [saving, setSaving] = useState(false);
  const [autofilling, setAutofilling] = useState(false);

  // Bootstrap policies are seeded into the first machine's grant, so `default`
  // (the always-on baseline) is a legitimate choice here — unlike the approve
  // modal, where it's stripped. Offer it alongside the named policies; `root`
  // stays out of routine bootstrap config via the GUI.
  const bootstrapPolicyOptions = ["default", ...availablePolicies];

  // Prefill trust domain + CMIS coordinates from the FerroGate MIA installed on
  // this host (mia.toml + signed allowlist) and verify CMIS is reachable by
  // fetching its live JWKS. Fills the form only — the operator reviews and Saves.
  async function autofill() {
    setAutofilling(true);
    try {
      const r = await api.ferrogateAutoconfig(expectedAudience.trim(), environment.trim() || undefined);
      if (r.trust_domain) setTrustDomain(r.trust_domain);
      setJwksSource(r.jwks_source || "cmis_grpc");
      // The MIA advertises CMIS either as a literal endpoint or a DNS SRV
      // record (an HA cluster). Carry through whichever it is; storing the SRV
      // lets the mount fail over across nodes the way the MIA does, instead of
      // pinning a single resolved node.
      setCmisEndpoint(r.cmis_endpoint);
      setCmisSrv(r.cmis_srv);
      setCmisSpkiPins((r.cmis_spki_pins || []).join(","));
      setCmisTlsEnable(r.cmis_tls_enable);
      if (r.fetched_jwks) setStaticJwks(r.fetched_jwks);
      (r.warnings || []).forEach((w) => toast("info", w));
      const cmis = r.cmis_srv ? `CMIS SRV ${r.cmis_srv}` : `CMIS ${r.cmis_endpoint}`;
      toast(
        "success",
        `Filled from local MIA: ${cmis}, ${(r.jwks_kids || []).length} key(s). Review and Save.`,
      );
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setAutofilling(false);
    }
  }

  async function save() {
    // Validator: refuse to save bootstrap policies that don't exist on the
    // vault — a typo'd name would silently grant nothing to the first machine.
    // Skipped when policies couldn't be listed (free-text fallback).
    if (policiesListable) {
      const unknown = unknownPolicies(bootstrapPolicies, bootstrapPolicyOptions);
      if (unknown.length > 0) {
        toast(
          "error",
          `Unknown ${unknown.length > 1 ? "policies" : "policy"}: ${unknown.join(", ")}. Remove or create them first.`,
        );
        return;
      }
    }
    setSaving(true);
    try {
      await api.ferrogateWriteConfig({
        trustDomain,
        expectedAudience,
        jwksSource,
        cmisEndpoint,
        cmisSrv,
        cmisSpkiPins,
        staticJwks,
        acceptSvid,
        cmisTlsEnable,
        cmisSameHost,
        bootstrapRootAutoApprove: bootstrap,
        bootstrapPolicies: bootstrapPolicies.join(","),
        requireUserToken,
        requireMachineIdentity,
        miaEnvironment: environment.trim(),
        selfEnrollEnabled,
        selfEnrollAllowlist: toCsv(selfEnrollAllowlist),
        selfEnrollBlocklist: toCsv(selfEnrollBlocklist),
        selfEnrollRateLimitPerMin: Math.max(0, parseInt(selfEnrollRateLimit, 10) || 0),
      });
      toast("success", "Configuration saved");
      await onSaved();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card>
      <div className="grid grid-cols-2 gap-3">
        <Input label="Trust domain" value={trustDomain} onChange={(e) => setTrustDomain(e.target.value)} placeholder="ferrogate.prod" />
        <Input label="Expected audience" value={expectedAudience} onChange={(e) => setExpectedAudience(e.target.value)} placeholder="https://vault.example.com" />
        <Select
          label="JWKS source"
          value={jwksSource}
          onChange={(e) => setJwksSource(e.target.value)}
          options={[
            { value: "static_jwks", label: "static_jwks" },
            { value: "cmis_grpc", label: "cmis_grpc" },
          ]}
        />
        <Input label="CMIS endpoint" value={cmisEndpoint} onChange={(e) => setCmisEndpoint(e.target.value)} placeholder="cmis.example.com:8443" />
        <Input
          label="CMIS SRV record"
          value={cmisSrv}
          onChange={(e) => setCmisSrv(e.target.value)}
          placeholder="_ferrogate-prod._tcp.example.com"
          title="DNS SRV name for a CMIS HA cluster. When set, the mount resolves it on each fetch and fails over across all advertised nodes (mirrors the MIA); takes precedence over the endpoint above. Leave blank to dial a single endpoint."
        />
        <div className="col-span-2">
          <Input label="CMIS SPKI pins (comma-separated SHA-384 hex)" value={cmisSpkiPins} onChange={(e) => setCmisSpkiPins(e.target.value)} />
        </div>
        <div className="col-span-2">
          <Textarea label="Static JWKS (JSON)" value={staticJwks} onChange={(e) => setStaticJwks(e.target.value)} rows={4} />
        </div>
        <PolicySelect
          label="Bootstrap policies"
          selected={bootstrapPolicies}
          options={bootstrapPolicyOptions}
          onChange={setBootstrapPolicies}
          fallbackFreeText={!policiesListable}
          placeholder="default"
          helpText="Granted to the first machine on bootstrap. Only existing policies; default is the baseline."
        />
        <div className="flex flex-col justify-end gap-2 text-sm">
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={cmisTlsEnable} onChange={(e) => setCmisTlsEnable(e.target.checked)} />
            Use PQ-TLS to reach CMIS
          </label>
          <label className="flex items-center gap-2" title="The endpoint above may not be reachable from the server's own vantage point (e.g. a containerised server). Tries host.containers.internal and loopback first, then the configured endpoint. The SPKI pin still authenticates the peer.">
            <input type="checkbox" checked={cmisSameHost} onChange={(e) => setCmisSameHost(e.target.checked)} />
            CMIS is on the same host as the server
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={bootstrap} onChange={(e) => setBootstrap(e.target.checked)} />
            First-machine root bootstrap
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={acceptSvid} onChange={(e) => setAcceptSvid(e.target.checked)} />
            Accept direct SVID (weaker)
          </label>
          <label className="flex items-center gap-2" title="Require a user token on every machine login and mint a token whose policies are the intersection of the machine's and the user's. Enforces combined machine+user auth server-side.">
            <input type="checkbox" checked={requireUserToken} onChange={(e) => setRequireUserToken(e.target.checked)} />
            Require user token (machine + user)
          </label>
          <label className="flex items-center gap-2" title="Server-enforced: every authenticated request to this server must present a FerroGate machine-bound token (or a root token). Clients discover this on connect and cannot bypass it.">
            <input type="checkbox" checked={requireMachineIdentity} onChange={(e) => setRequireMachineIdentity(e.target.checked)} />
            Require machine identity (all sessions)
          </label>
        </div>
      </div>

      <div className="mt-4 rounded-md border border-[var(--color-border)] p-3">
        <label className="flex items-center gap-2 text-sm font-medium" title="Exposes an unauthenticated endpoint (auth/<mount>/enroll) where a machine can request to register its own SPIFFE id. It only creates a pending record for you to approve — it never mints a token. The machine still authenticates through the normal attested login flow.">
          <input type="checkbox" checked={selfEnrollEnabled} onChange={(e) => setSelfEnrollEnabled(e.target.checked)} />
          Allow machine self-enrolment requests (unauthenticated)
        </label>
        <p className="mt-1 text-xs text-[var(--color-text-muted)]">
          A machine can request registration of its own machine id; it stays pending until you approve it here.
          Self-enrolment never grants access on its own.
        </p>
        <div className="mt-3 grid grid-cols-2 gap-3">
          <div className="col-span-2">
            <Textarea
              label="Allow-list (one per line or comma-separated)"
              value={selfEnrollAllowlist}
              onChange={(e) => setSelfEnrollAllowlist(e.target.value)}
              rows={3}
              disabled={!selfEnrollEnabled}
              placeholder={"10.0.0.0/24\nspiffe://ferrogate.prod/host/*"}
            />
            <p className="mt-1 text-xs text-[var(--color-text-muted)]">
              Source IP/CIDR or claimed spiffe_id (exact, or prefix ending in *). Empty = allow any caller.
            </p>
          </div>
          <div className="col-span-2">
            <Textarea
              label="Block-list (one per line or comma-separated)"
              value={selfEnrollBlocklist}
              onChange={(e) => setSelfEnrollBlocklist(e.target.value)}
              rows={3}
              disabled={!selfEnrollEnabled}
              placeholder={"203.0.113.66\nspiffe://ferrogate.prod/host/retired-*"}
            />
            <p className="mt-1 text-xs text-[var(--color-text-muted)]">
              A block-list match always wins over the allow-list.
            </p>
          </div>
          <Input
            label="Rate limit (requests/min per source IP, 0 = unlimited)"
            type="number"
            min={0}
            value={selfEnrollRateLimit}
            onChange={(e) => setSelfEnrollRateLimit(e.target.value)}
            disabled={!selfEnrollEnabled}
          />
        </div>
      </div>

      <div className="mt-4 flex flex-wrap items-end justify-between gap-3">
        <div className="flex items-end gap-2">
          <div className="w-56">
            <Select
              label="MIA environment"
              value={environment}
              onChange={(e) => setEnvironment(e.target.value)}
              options={miaEnvOptions(environments, environment)}
            />
            <p className="mt-1 text-xs text-[var(--color-text-muted)]">
              saved with the config; clients dial mia-&lt;env&gt;.toml
            </p>
          </div>
          <Button variant="secondary" onClick={() => void autofill()} disabled={autofilling || saving}>
            {autofilling ? "Reading MIA…" : "Autofill from local MIA"}
          </Button>
        </div>
        <Button onClick={() => void save()} disabled={saving || autofilling}>
          {saving ? "Saving…" : "Save configuration"}
        </Button>
      </div>
    </Card>
  );
}

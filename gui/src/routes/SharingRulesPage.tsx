// Sharing rules (T591, features/sharing-rules.md): admin page for `v2/sys/sharing-rules`.
// Rules describe data by path and bind everyone who shares it, root included. The server
// validates and enforces; this page edits rules and shows its errors verbatim.
import { useCallback, useEffect, useState } from "react";
import { Layout } from "../components/Layout";
import { Badge, Button, Card, ConfirmModal, EmptyState, Input, Modal, Select, Table, Textarea, useToast } from "../components/ui";
import * as api from "../lib/api";
import { extractError } from "../lib/error";
import type { SharingEffect, SharingRule, SharingRuleFields, SharingRuleList } from "../lib/types";

/** Share capabilities a `restrict` rule can cap (the server also accepts `sql_*`, edited as HCL). */
const RULE_CAPABILITIES = ["read", "list", "update", "delete", "create", "connect"] as const;

/** Grantee prefixes the server accepts in `allowed_grantees`. */
const GRANTEE_PREFIXES = ["entity:", "group:", "group_user:", "group_app:"] as const;

const EFFECT_OPTIONS: { value: SharingEffect; label: string }[] = [
  { value: "deny", label: "deny: nobody may share this data" },
  { value: "allow", label: "allow: documents intent, never overrides a deny" },
  { value: "restrict", label: "restrict: limit grantees, capabilities and lifetime" },
];

const EFFECT_VARIANT: Record<SharingEffect, "error" | "info" | "warning"> = {
  deny: "error",
  allow: "info",
  restrict: "warning",
};

interface FormState {
  name: string;
  path: string;
  share: SharingEffect;
  grantees: string[];
  caps: string[];
  requireExpiry: boolean;
  maxTtl: string;
  description: string;
}

const EMPTY_FORM: FormState = {
  name: "",
  path: "",
  share: "deny",
  grantees: [],
  caps: [],
  requireExpiry: false,
  maxTtl: "",
  description: "",
};

function formFromRule(r: SharingRule): FormState {
  return {
    name: r.name,
    path: r.path,
    share: r.share,
    grantees: [...(r.allowed_grantees ?? [])],
    caps: [...(r.max_capabilities ?? [])],
    requireExpiry: r.require_expiry === true,
    maxTtl: r.max_ttl ?? "",
    description: r.description ?? "",
  };
}

/** The fields the server takes: restrict-only fields are left out for `deny` / `allow`. */
function fieldsFromForm(f: FormState): SharingRuleFields {
  const out: SharingRuleFields = { path: f.path.trim(), share: f.share };
  if (f.description.trim()) out.description = f.description.trim();
  if (f.share === "restrict") {
    if (f.grantees.length) out.allowed_grantees = f.grantees;
    if (f.caps.length) out.max_capabilities = f.caps;
    if (f.requireExpiry) out.require_expiry = true;
    if (f.maxTtl.trim()) out.max_ttl = f.maxTtl.trim();
  }
  return out;
}

/** The rule as an HCL `sharing_rule` block, for the HCL view of a rule not yet saved. */
function hclFromForm(f: FormState): string {
  const q = (s: string) => JSON.stringify(s);
  const list = (xs: string[]) => `[${xs.map(q).join(", ")}]`;
  const fields = fieldsFromForm(f);
  const lines = [`sharing_rule ${q(f.name.trim())} {`, "  match {", `    path = ${q(fields.path)}`, "  }", `  share = ${q(fields.share)}`];
  if (fields.allowed_grantees) lines.push(`  allowed_grantees = ${list(fields.allowed_grantees)}`);
  if (fields.max_capabilities) lines.push(`  max_capabilities = ${list(fields.max_capabilities)}`);
  if (fields.require_expiry) lines.push("  require_expiry = true");
  if (fields.max_ttl) lines.push(`  max_ttl = ${q(fields.max_ttl)}`);
  if (fields.description) lines.push(`  description = ${q(fields.description)}`);
  lines.push("}");
  return `${lines.join("\n")}\n`;
}

function nsLabel(ns: string): string {
  return ns === "" ? "(root)" : ns;
}

/** One-line summary of a rule's restrict constraints. */
function restrictionSummary(r: SharingRule): string {
  if (r.share !== "restrict") return "";
  const parts: string[] = [];
  if (r.allowed_grantees?.length) parts.push(`grantees: ${r.allowed_grantees.join(", ")}`);
  if (r.max_capabilities?.length) parts.push(`capabilities: ${r.max_capabilities.join(", ")}`);
  if (r.max_ttl) parts.push(`max ttl ${r.max_ttl}`);
  else if (r.require_expiry) parts.push("expiry required");
  return parts.join("; ");
}

function RuleCells({ rule }: { rule: SharingRule }) {
  return (
    <div className="min-w-0">
      <div className="font-medium truncate" title={rule.name}>
        {rule.name}
      </div>
      {rule.description && (
        <div className="text-xs text-[var(--color-text-muted)] truncate" title={rule.description}>
          {rule.description}
        </div>
      )}
    </div>
  );
}

function PathCell({ rule }: { rule: SharingRule }) {
  return (
    <span className="block font-mono text-xs truncate" title={rule.path}>
      {rule.path}
    </span>
  );
}

function LimitsCell({ rule }: { rule: SharingRule }) {
  const text = restrictionSummary(rule);
  return (
    <span className="block text-xs text-[var(--color-text-muted)] truncate" title={text}>
      {text || "-"}
    </span>
  );
}

export function SharingRulesPage() {
  const { toast } = useToast();
  const [list, setList] = useState<SharingRuleList | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [showForm, setShowForm] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [form, setForm] = useState<FormState>(EMPTY_FORM);
  const [dirty, setDirty] = useState(false);
  const [hclMode, setHclMode] = useState(false);
  const [hclText, setHclText] = useState("");
  const [storedHcl, setStoredHcl] = useState<string | null>(null);
  const [granteeDraft, setGranteeDraft] = useState("");
  const [granteeError, setGranteeError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const [deleting, setDeleting] = useState<SharingRule | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const r = await api.listSharingRules();
      setList({ keys: r?.keys ?? [], rules: r?.rules ?? [], inherited: r?.inherited ?? [] });
    } catch (e) {
      setList(null);
      setLoadError(extractError(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  function openForm(rule: SharingRule | null) {
    const initial = rule ? formFromRule(rule) : EMPTY_FORM;
    setEditing(rule ? rule.name : null);
    setForm(initial);
    setDirty(false);
    setHclMode(false);
    setStoredHcl(rule?.hcl ?? null);
    setHclText(rule ? (rule.hcl ?? hclFromForm(initial)) : "");
    setGranteeDraft("");
    setGranteeError(null);
    setFormError(null);
    setShowForm(true);
  }

  function patch(p: Partial<FormState>) {
    setForm((f) => ({ ...f, ...p }));
    setDirty(true);
  }

  function toggleCap(c: string) {
    patch({ caps: form.caps.includes(c) ? form.caps.filter((x) => x !== c) : [...form.caps, c] });
  }

  function addGrantee() {
    const g = granteeDraft.trim();
    if (!g) return;
    if (!GRANTEE_PREFIXES.some((p) => g.startsWith(p) && g.length > p.length)) {
      setGranteeError(`A grantee starts with ${GRANTEE_PREFIXES.join(", ")} followed by a name or id.`);
      return;
    }
    setGranteeError(null);
    if (!form.grantees.includes(g)) patch({ grantees: [...form.grantees, g] });
    setGranteeDraft("");
  }

  function switchHcl(on: boolean) {
    if (on) {
      // The server's own text while the form is untouched, a regenerated block once it changed.
      setHclText(!dirty && storedHcl ? storedHcl : hclFromForm(form));
    }
    setHclMode(on);
  }

  async function save() {
    setSaving(true);
    setFormError(null);
    try {
      const name = form.name.trim();
      const res = await api.writeSharingRule(name, hclMode ? { rule: hclText } : { fields: fieldsFromForm(form) });
      for (const w of res?.warnings ?? []) toast("info", w);
      toast("success", `Sharing rule ${name} saved`);
      setShowForm(false);
      void load();
    } catch (e) {
      // Verbatim: the server's message says which rule, field or sudo requirement failed.
      setFormError(extractError(e));
    } finally {
      setSaving(false);
    }
  }

  async function confirmDelete() {
    if (!deleting) return;
    const name = deleting.name;
    try {
      await api.deleteSharingRule(name);
      toast("success", `Sharing rule ${name} deleted`);
      void load();
    } catch (e) {
      toast("error", extractError(e));
    } finally {
      setDeleting(null);
    }
  }

  const restrict = form.share === "restrict";
  const canSave = form.name.trim() !== "" && (hclMode ? hclText.trim() !== "" : form.path.trim() !== "");

  return (
    <Layout>
      <div className="space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h1 className="text-2xl font-bold">Sharing rules</h1>
            <p className="text-sm text-[var(--color-text-muted)]">
              Rules bind everyone who shares the matching data, root, owners and administrators included, and need sudo to
              edit. Existing shares are never deleted; the Permission Validator lists those a rule would now refuse.
            </p>
          </div>
          <Button onClick={() => openForm(null)}>New rule</Button>
        </div>

        {loadError && (
          <div role="alert" className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-400 break-words">
            {loadError}
          </div>
        )}

        {loading && !list && <p className="text-sm text-[var(--color-text-muted)]">Loading sharing rules...</p>}

        {list && (
          <>
            <Card title="Rules in this namespace">
              {list.rules.length === 0 ? (
                <EmptyState
                  title="No sharing rules"
                  description="Without a rule every item can be shared by whoever the ACL lets share it."
                />
              ) : (
                <Table
                  tableClassName="table-fixed"
                  columns={[
                    { key: "name", header: "Rule", className: "w-1/4", render: (r: SharingRule) => <RuleCells rule={r} /> },
                    { key: "path", header: "Path", className: "w-1/4", render: (r: SharingRule) => <PathCell rule={r} /> },
                    {
                      key: "share",
                      header: "Effect",
                      className: "w-24",
                      render: (r: SharingRule) => <Badge variant={EFFECT_VARIANT[r.share]} label={r.share} />,
                    },
                    { key: "limits", header: "Limits", render: (r: SharingRule) => <LimitsCell rule={r} /> },
                    {
                      key: "actions",
                      header: "",
                      className: "w-40 text-right",
                      render: (r: SharingRule) => (
                        <div className="flex justify-end gap-2">
                          <Button size="sm" variant="secondary" onClick={() => openForm(r)}>
                            Edit
                          </Button>
                          <Button size="sm" variant="danger" onClick={() => setDeleting(r)}>
                            Delete
                          </Button>
                        </div>
                      ),
                    },
                  ]}
                  data={list.rules}
                  rowKey={(r: SharingRule) => r.name}
                />
              )}
            </Card>

            {list.inherited.length > 0 && (
              <Card title="Inherited from ancestor namespaces (read-only)">
                <div data-testid="inherited-rules">
                  <Table
                    tableClassName="table-fixed"
                    columns={[
                      {
                        key: "ns",
                        header: "Namespace",
                        className: "w-1/6",
                        render: (r: SharingRule) => (
                          <span className="block truncate" title={nsLabel(r.namespace)}>
                            {nsLabel(r.namespace)}
                          </span>
                        ),
                      },
                      { key: "name", header: "Rule", className: "w-1/4", render: (r: SharingRule) => <RuleCells rule={r} /> },
                      { key: "path", header: "Path", className: "w-1/4", render: (r: SharingRule) => <PathCell rule={r} /> },
                      {
                        key: "share",
                        header: "Effect",
                        className: "w-24",
                        render: (r: SharingRule) => <Badge variant={EFFECT_VARIANT[r.share]} label={r.share} />,
                      },
                      { key: "limits", header: "Limits", render: (r: SharingRule) => <LimitsCell rule={r} /> },
                    ]}
                    data={list.inherited}
                    rowKey={(r: SharingRule) => `${r.namespace}|${r.name}`}
                  />
                </div>
              </Card>
            )}
          </>
        )}
      </div>

      <Modal
        open={showForm}
        onClose={() => setShowForm(false)}
        title={editing ? `Edit sharing rule ${editing}` : "New sharing rule"}
        size="lg"
        actions={
          <>
            <Button variant="ghost" onClick={() => setShowForm(false)}>
              Cancel
            </Button>
            <Button onClick={() => void save()} loading={saving} disabled={!canSave}>
              Save
            </Button>
          </>
        }
      >
        <div className="grid grid-cols-2 gap-3">
          <div className="col-span-2">
            <Input
              label="Name"
              value={form.name}
              disabled={editing !== null}
              onChange={(e) => patch({ name: e.target.value })}
              placeholder="prod-restricted"
            />
          </div>
          <div className="col-span-2 flex items-center gap-2">
            <input id="sharing-rule-hcl" type="checkbox" checked={hclMode} onChange={(e) => switchHcl(e.target.checked)} />
            <label htmlFor="sharing-rule-hcl" className="text-sm text-[var(--color-text-muted)]">
              HCL view (edit the rule as text)
            </label>
          </div>

          {hclMode ? (
            <div className="col-span-2 space-y-1">
              <Textarea
                label="Rule (HCL or JSON)"
                rows={14}
                value={hclText}
                onChange={(e) => setHclText(e.target.value)}
                spellCheck={false}
              />
              <p className="text-xs text-[var(--color-text-muted)]">
                The block label must equal the rule name. Saving sends this text as is; the form fields are not read back
                from it.
              </p>
            </div>
          ) : (
            <>
              <div className="col-span-2">
                <Input
                  label="Path"
                  value={form.path}
                  onChange={(e) => patch({ path: e.target.value })}
                  placeholder="secret/data/prod/*"
                  hint="Policy-style glob, namespace-qualified like policy paths. A trailing * is a prefix match, + one segment."
                />
              </div>
              <div className="col-span-2">
                <Select
                  label="Effect"
                  value={form.share}
                  onChange={(e) => patch({ share: e.target.value as SharingEffect })}
                  options={EFFECT_OPTIONS}
                />
              </div>

              {restrict && (
                <>
                  <div className="col-span-2 space-y-2" data-testid="restrict-fields">
                    <label htmlFor="sharing-rule-grantee" className="block text-sm font-medium text-[var(--color-text-muted)]">
                      Allowed grantees
                    </label>
                    <div className="flex gap-2">
                      <div className="min-w-0 flex-1">
                        <Input
                          id="sharing-rule-grantee"
                          value={granteeDraft}
                          onChange={(e) => setGranteeDraft(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter") {
                              e.preventDefault();
                              addGrantee();
                            }
                          }}
                          placeholder="group:sre, entity:<id>, group_app:ci-bots"
                          error={granteeError ?? undefined}
                        />
                      </div>
                      <Button type="button" variant="secondary" onClick={addGrantee}>
                        Add
                      </Button>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {form.grantees.map((g) => (
                        <button
                          key={g}
                          type="button"
                          title="Remove"
                          aria-label={`Remove grantee ${g}`}
                          onClick={() => patch({ grantees: form.grantees.filter((x) => x !== g) })}
                          className="max-w-full truncate px-2.5 py-1 rounded-full text-xs border border-[var(--color-border)] font-mono hover:border-[var(--color-danger)]"
                        >
                          {g} ×
                        </button>
                      ))}
                    </div>
                    <p className="text-xs text-[var(--color-text-muted)]">
                      <code>entity:&lt;id&gt;</code>, <code>group:&lt;name&gt;</code> (user group),{" "}
                      <code>group_user:&lt;name&gt;</code> or <code>group_app:&lt;name&gt;</code>. Empty: any grantee.
                    </p>
                  </div>

                  <div className="col-span-2">
                    <label className="block text-sm font-medium text-[var(--color-text-muted)] mb-1">Max capabilities</label>
                    <div className="flex flex-wrap gap-2">
                      {RULE_CAPABILITIES.map((c) => {
                        const selected = form.caps.includes(c);
                        return (
                          <button
                            key={c}
                            type="button"
                            aria-pressed={selected}
                            onClick={() => toggleCap(c)}
                            className={`px-2.5 py-1 rounded-full text-xs border transition-colors ${
                              selected
                                ? "bg-[var(--color-primary)] border-[var(--color-primary)] text-white"
                                : "bg-[var(--color-bg)] border-[var(--color-border)] text-[var(--color-text-muted)] hover:border-[var(--color-text-muted)]"
                            }`}
                          >
                            {c}
                          </button>
                        );
                      })}
                    </div>
                    <p className="text-xs text-[var(--color-text-muted)] mt-1">None selected: no capability limit.</p>
                  </div>

                  <div className="flex items-center gap-2">
                    <input
                      id="sharing-rule-require-expiry"
                      type="checkbox"
                      checked={form.requireExpiry}
                      onChange={(e) => patch({ requireExpiry: e.target.checked })}
                    />
                    <label htmlFor="sharing-rule-require-expiry" className="text-sm text-[var(--color-text-muted)]">
                      Require expiry
                    </label>
                  </div>
                  <Input
                    label="Max TTL"
                    value={form.maxTtl}
                    onChange={(e) => patch({ maxTtl: e.target.value })}
                    placeholder="72h"
                    hint="72h, 3d, 90m. Implies an expiry."
                  />
                </>
              )}

              <div className="col-span-2">
                <Input label="Description" value={form.description} onChange={(e) => patch({ description: e.target.value })} />
              </div>
            </>
          )}

          {formError && (
            <div
              role="alert"
              className="col-span-2 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-400 break-words"
            >
              {formError}
            </div>
          )}
        </div>
      </Modal>

      <ConfirmModal
        open={deleting !== null}
        onClose={() => setDeleting(null)}
        onConfirm={() => void confirmDelete()}
        title="Delete sharing rule"
        message={`Delete sharing rule ${deleting?.name ?? ""}? Matching items become shareable again as far as the other rules and the ACL allow. Existing shares are not touched.`}
        confirmLabel="Delete"
      />
    </Layout>
  );
}

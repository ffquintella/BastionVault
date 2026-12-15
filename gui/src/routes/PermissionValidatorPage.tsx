/**
 * Permission validator (T573, features/permission-validator.md): pick a
 * userpass user and, when FerroGate is enabled, a machine (or an AppRole role);
 * the server reports what the user's session, the machine alone and the
 * combined machine+user session (or the role's session) may do on every mount
 * of every namespace in scope. Read-only. Every
 * verdict comes from the server's own evaluator; this page only renders it.
 */
import { useCallback, useEffect, useMemo, useState } from "react";
import { Layout } from "../components/Layout";
import { Badge, Button, Card, EmptyState, Input, Select, Textarea } from "../components/ui";
import * as api from "../lib/api";
import { extractError } from "../lib/error";
import type {
  FerroGateMachine,
  PermissionMountResult,
  PermissionMountRow,
  PermissionNamespaceRow,
  PermissionProfileName,
  PermissionReport,
  PermissionReportOptions,
  PermissionShareCheck,
  PermissionShareViolation,
  SsoUserInfo,
} from "../lib/types";

/** Select value for "let the server pick where the login lands". */
const AUTO_NS = "__auto__";
/** Select value for the root namespace (`""` is not a usable option value). */
const ROOT_NS = "__root__";

const PROFILE_LABELS: Record<PermissionProfileName, string> = {
  user: "User only",
  machine: "Machine only",
  effective: "Effective (with machine)",
  approle: "AppRole session",
  sso: "SSO session",
};

type SubjectType = "userpass" | "approle" | "sso";

const VIA_LABELS: Record<string, string> = {
  binding: "session namespace",
  child_visible: "child-visible session",
  assignment: "namespace assignment",
  root_policy: "root policy",
  not_operable: "not reachable",
  login_refused: "login refused",
};

type View = PermissionProfileName | "compare";

function nsLabel(path: string): string {
  return path === "" ? "(root)" : path;
}

function capVariant(cap: string): "success" | "warning" | "error" | "info" | "neutral" {
  switch (cap) {
    case "read":
    case "list":
      return "info";
    case "create":
    case "update":
    case "patch":
      return "warning";
    case "delete":
    case "sudo":
    case "root":
      return "error";
    case "deny":
      return "neutral";
    case "share":
      return "warning";
    default:
      return "success";
  }
}

/** The `sharing` verdict (T588), as a badge; nothing for the plain owner-only case. */
const SHARING_BADGES: Record<string, { variant: "success" | "warning" | "error" | "info" | "neutral"; label: string; title: string }> = {
  unrestricted: { variant: "info", label: "shares any object", title: "Root, or an administrator: may share any object here" },
  delegated: {
    variant: "warning",
    label: "may share others' objects",
    title: "`share` holds here: may share objects it does not own, limited to what it holds",
  },
  refused: {
    variant: "neutral",
    label: "sharing refused",
    title: "A `deny` sharing rule covers this whole mount: no new or changed share, owners and administrators included",
  },
};

function CapBadges({ caps }: { caps: string[] }) {
  if (caps.length === 0) return <span className="text-xs text-[var(--color-text-muted)]">none</span>;
  return (
    <span className="inline-flex flex-wrap gap-1">
      {caps.map((c) => (
        <Badge key={c} variant={capVariant(c)} label={c === "deny" ? "no access" : c} />
      ))}
    </span>
  );
}

/** Does this mount grant the profile anything at all? */
function hasAccess(r: PermissionMountResult | undefined): boolean {
  if (!r || !r.reachable) return false;
  return r.visible || r.granted_below.length > 0 || !r.capabilities.every((c) => c === "deny");
}

function ResultCell({ result }: { result: PermissionMountResult | undefined }) {
  if (!result) return <span className="text-xs text-[var(--color-text-muted)]">—</span>;
  if (!result.reachable) return <Badge variant="neutral" label="unreachable" />;
  const below = result.granted_below.filter((c) => !result.capabilities.includes(c));
  const scoped = result.conditional_capabilities ?? [];
  return (
    <div className="space-y-1 min-w-0">
      <CapBadges caps={result.capabilities} />
      {below.length > 0 && (
        <div className="text-xs text-[var(--color-text-muted)] truncate" title={`granted below: ${below.join(", ")}`}>
          below: {below.join(", ")}
        </div>
      )}
      {scoped.length > 0 && (
        <div
          className="text-xs text-[var(--color-text-muted)] truncate"
          title="Granted only on a target the session holds a share on (or in a listed asset group), not on the whole mount"
        >
          only via share/group: {scoped.join(", ")}
        </div>
      )}
      {result.conditional && <Badge variant="warning" label="conditional" />}
      {result.sharing && SHARING_BADGES[result.sharing] && (
        <span title={SHARING_BADGES[result.sharing].title}>
          <Badge variant={SHARING_BADGES[result.sharing].variant} label={SHARING_BADGES[result.sharing].label} />
        </span>
      )}
      {result.unsharable_below && result.sharing !== "refused" && (
        <div
          className="text-xs text-[var(--color-text-muted)] truncate"
          title="A deny sharing rule applies under this mount (Admin → Sharing rules)"
        >
          a deny sharing rule applies under this mount
        </div>
      )}
      {(result.sharing_rules ?? []).length > 0 && (
        <div
          className="text-xs text-[var(--color-text-muted)] truncate"
          data-testid="mount-sharing-rules"
          title={(result.sharing_rules ?? [])
            .map((r) => `${r.namespace ? `${r.namespace}/` : ""}${r.name} (${r.share}): ${r.path}`)
            .join("\n")}
        >
          sharing rules:{" "}
          {(result.sharing_rules ?? []).map((r) => `${r.namespace ? `${r.namespace}/` : ""}${r.name} (${r.share})`).join(", ")}
        </div>
      )}
    </div>
  );
}

function RulesTable({ result }: { result: PermissionMountResult }) {
  if (result.rules.length === 0) {
    return <p className="text-xs text-[var(--color-text-muted)]">No policy rule applies under this mount.</p>;
  }
  return (
    <table className="w-full text-xs table-fixed">
      <thead>
        <tr className="text-left text-[var(--color-text-muted)]">
          <th className="py-1 pr-2 w-2/5">Rule path</th>
          <th className="py-1 pr-2 w-1/4">Capabilities</th>
          <th className="py-1 pr-2 w-1/5">Policies</th>
          <th className="py-1">Condition</th>
        </tr>
      </thead>
      <tbody>
        {result.rules.map((r) => (
          <tr key={`${r.path}|${r.qualifier ?? ""}`} className="border-t border-[var(--color-border)] align-top">
            <td className="py-1 pr-2 min-w-0">
              <span className="block font-mono truncate" title={r.path}>
                {r.path}
              </span>
            </td>
            <td className="py-1 pr-2">
              <CapBadges caps={r.capabilities} />
            </td>
            <td className="py-1 pr-2 min-w-0">
              <span className="block truncate" title={r.policies.join(", ")}>
                {r.policies.join(", ")}
              </span>
            </td>
            <td className="py-1 min-w-0">
              <span className="block truncate" title={r.qualifier ?? ""}>
                {r.qualifier ?? "—"}
              </span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

const SHAREABLE_BADGES: Record<string, { variant: "success" | "warning" | "neutral"; label: string }> = {
  yes: { variant: "success", label: "shareable" },
  restricted: { variant: "warning", label: "restricted" },
  no: { variant: "neutral", label: "not shareable" },
};

function refusedByLabel(c: PermissionShareCheck): string | null {
  const r = c.refused_by;
  if (!r) return null;
  if (r.kind === "lock") return "item lock";
  return `rule ${r.namespace ? `${r.namespace}/` : ""}${r.rule ?? "?"}${r.path ? ` (${r.path})` : ""}`;
}

function ceilingLabel(c: PermissionShareCheck): string | null {
  const k = c.ceiling;
  if (!k) return null;
  const parts: string[] = [];
  if (k.allowed_grantees) parts.push(`grantees: ${k.allowed_grantees.join(", ") || "none"}`);
  if (k.max_capabilities) parts.push(`capabilities: ${k.max_capabilities.join(", ") || "none"}`);
  if (k.max_ttl) parts.push(`max ttl ${k.max_ttl}`);
  else if (k.require_expiry) parts.push("expiry required");
  return parts.length ? parts.join("; ") : "no constraint";
}

/** `share_checks` (T591): per requested path, whether it can be shared and who may share it. */
function ShareChecksCard({ checks }: { checks: PermissionShareCheck[] }) {
  return (
    <Card title="Sharing checks">
      <div className="space-y-3" data-testid="share-checks">
        {checks.map((c) => {
          const badge = SHAREABLE_BADGES[c.shareable] ?? { variant: "neutral" as const, label: c.shareable };
          const refused = refusedByLabel(c);
          const ceiling = ceilingLabel(c);
          const profiles = Object.entries(c.profiles ?? {});
          return (
            <div key={c.path} className="min-w-0 space-y-1 border-t border-[var(--color-border)] pt-2 first:border-t-0 first:pt-0">
              <div className="flex items-center gap-2 min-w-0">
                <span className="font-mono text-sm truncate" title={c.path}>
                  {c.path}
                </span>
                <Badge variant={badge.variant} label={badge.label} />
                {c.locked && <Badge variant="neutral" label="locked" />}
              </div>
              {refused && <div className="text-xs text-[var(--color-text-muted)] truncate">refused by {refused}</div>}
              {ceiling && (
                <div className="text-xs text-[var(--color-text-muted)] truncate" title={ceiling}>
                  ceiling ({c.ceiling?.rules.join(", ")}): {ceiling}
                </div>
              )}
              {profiles.length > 0 && (
                <div className="flex flex-wrap gap-2 text-xs">
                  {profiles.map(([name, v]) => (
                    <span key={name} className="text-[var(--color-text-muted)]">
                      {PROFILE_LABELS[name as PermissionProfileName] ?? name}:{" "}
                      <span className={v.may_share ? "text-green-400" : "text-[var(--color-text-muted)]"}>
                        {v.may_share ? "may share" : "may not share"}
                      </span>{" "}
                      (via {v.via})
                    </span>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </Card>
  );
}

/** `share_violations` (T591): existing shares a lock or rule would refuse now. */
function ShareViolationsCard({ rows, truncated }: { rows: PermissionShareViolation[]; truncated: boolean }) {
  return (
    <Card title={`Shares that violate a rule or lock (${rows.length}${truncated ? "+" : ""})`}>
      <p className="text-xs text-[var(--color-text-muted)] mb-2">
        Existing shares are never deleted and keep working; revoke them from the item&apos;s Sharing tab.
      </p>
      <div className="overflow-x-auto">
        <table className="w-full text-xs table-fixed" data-testid="share-violations">
          <thead>
            <tr className="text-left text-[var(--color-text-muted)]">
              <th className="py-1 pr-2 w-1/4">Target</th>
              <th className="py-1 pr-2 w-1/5">Grantee</th>
              <th className="py-1 pr-2 w-24">Violation</th>
              <th className="py-1 pr-2 w-1/6">Rule</th>
              <th className="py-1">Detail</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((v, i) => (
              <tr key={`${v.target_kind}|${v.target_path}|${v.grantee}|${i}`} className="border-t border-[var(--color-border)] align-top">
                <td className="py-1 pr-2 min-w-0">
                  <span className="block font-mono truncate" title={`${v.target_kind}: ${v.target_path}`}>
                    {v.target_path}
                  </span>
                </td>
                <td className="py-1 pr-2 min-w-0">
                  <span className="block font-mono truncate" title={v.grantee}>
                    {v.grantee}
                  </span>
                </td>
                <td className="py-1 pr-2">
                  <Badge variant="warning" label={v.violation} />
                </td>
                <td className="py-1 pr-2 min-w-0">
                  <span className="block truncate" title={v.rule ?? ""}>
                    {v.rule ?? "—"}
                  </span>
                </td>
                <td className="py-1 min-w-0">
                  <span className="block truncate" title={v.detail ?? ""}>
                    {v.detail ?? ""}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {truncated && (
        <p className="mt-2 text-xs text-yellow-400" role="note">
          The list was cut at the server&apos;s row limit; more existing shares violate a rule or lock than are shown.
        </p>
      )}
    </Card>
  );
}

function MountRowView({
  ns,
  mount,
  profiles,
  view,
}: {
  ns: string;
  mount: PermissionMountRow;
  profiles: PermissionProfileName[];
  view: View;
}) {
  const [open, setOpen] = useState(false);
  const shown: PermissionProfileName[] = view === "compare" ? profiles : [view];
  const ruleCount = shown.reduce((n, p) => n + (mount.results[p]?.rules.length ?? 0), 0);
  return (
    <>
      <tr className="border-t border-[var(--color-border)] align-top" data-testid={`mount-${ns}-${mount.path}`}>
        <td className="py-2 pr-3 min-w-0">
          <div className="font-mono text-sm truncate" title={mount.qualified_path}>
            {mount.kind === "auth" ? `auth/${mount.path}` : mount.path}
          </div>
          <div className="text-xs text-[var(--color-text-muted)] truncate">
            {mount.type}
            {mount.global ? " · global" : ""}
          </div>
        </td>
        {shown.map((p) => (
          <td key={p} className="py-2 pr-3 min-w-0">
            <ResultCell result={mount.results[p]} />
          </td>
        ))}
        <td className="py-2 text-right">
          <Button variant="ghost" size="sm" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
            {open ? "Hide rules" : `Rules (${ruleCount})`}
          </Button>
        </td>
      </tr>
      {open && (
        <tr>
          <td colSpan={shown.length + 2} className="pb-3">
            <div className="space-y-3 rounded-lg bg-[var(--color-bg)] p-3">
              {shown.map((p) => {
                const r = mount.results[p];
                return (
                  <div key={p} className="space-y-1">
                    {shown.length > 1 && <div className="text-xs font-medium">{PROFILE_LABELS[p]}</div>}
                    {r && r.reachable ? (
                      <RulesTable result={r} />
                    ) : (
                      <p className="text-xs text-[var(--color-text-muted)]">
                        This session cannot reach the mount.
                      </p>
                    )}
                  </div>
                );
              })}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

function NamespaceCard({
  row,
  profiles,
  view,
}: {
  row: PermissionNamespaceRow;
  profiles: PermissionProfileName[];
  view: View;
}) {
  const shown: PermissionProfileName[] = view === "compare" ? profiles : [view];
  return (
    <Card title={`Namespace ${nsLabel(row.path)}`}>
      <div className="flex flex-wrap gap-2 mb-3">
        {shown.map((p) => {
          const s = row.profiles[p];
          if (!s) return null;
          const label = `${view === "compare" ? `${PROFILE_LABELS[p]}: ` : ""}${VIA_LABELS[s.via] ?? s.via}`;
          return <Badge key={p} variant={s.operable ? "success" : "neutral"} dot label={label} />;
        })}
      </div>
      {shown.map((p) => {
        const missing = row.profiles[p]?.missing_policies ?? [];
        return missing.length > 0 ? (
          <p key={p} className="text-xs text-yellow-400 mb-2">
            {view === "compare" ? `${PROFILE_LABELS[p]}: ` : ""}
            policies not found where they resolve: {missing.join(", ")}
          </p>
        ) : null;
      })}
      {row.mounts.length === 0 ? (
        <p className="text-sm text-[var(--color-text-muted)]">No mount matches the filter.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm table-fixed">
            <thead>
              <tr className="text-left text-xs text-[var(--color-text-muted)]">
                <th className="py-1 pr-3 w-1/4">Mount</th>
                {shown.map((p) => (
                  <th key={p} className="py-1 pr-3">
                    {PROFILE_LABELS[p]}
                  </th>
                ))}
                <th className="py-1 w-28" />
              </tr>
            </thead>
            <tbody>
              {row.mounts.map((m) => (
                <MountRowView key={`${m.kind}:${m.path}`} ns={row.path} mount={m} profiles={profiles} view={view} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

export function PermissionValidatorPage() {
  const [options, setOptions] = useState<PermissionReportOptions | null>(null);
  const [optionsError, setOptionsError] = useState<string | null>(null);
  const [subjectType, setSubjectType] = useState<SubjectType>("userpass");
  const [approleMount, setApproleMount] = useState("");
  const [roles, setRoles] = useState<string[]>([]);
  const [roleName, setRoleName] = useState("");
  const [ssoMount, setSsoMount] = useState("");
  const [ssoUsers, setSsoUsers] = useState<SsoUserInfo[]>([]);
  const [ssoUsername, setSsoUsername] = useState("");
  const [ssoRole, setSsoRole] = useState("");
  const [userMount, setUserMount] = useState("");
  const [users, setUsers] = useState<string[]>([]);
  const [username, setUsername] = useState("");
  const [namespaces, setNamespaces] = useState<string[]>([]);
  const [loginNs, setLoginNs] = useState(AUTO_NS);
  const [machines, setMachines] = useState<FerroGateMachine[]>([]);
  const [machineId, setMachineId] = useState("");
  const [report, setReport] = useState<PermissionReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [view, setView] = useState<View>("user");
  const [filter, setFilter] = useState("");
  const [onlyWithAccess, setOnlyWithAccess] = useState(false);
  // T591: one namespace-qualified policy path per line, sharing-checked by the server.
  const [sharePathsText, setSharePathsText] = useState("");

  useEffect(() => {
    let cancelled = false;
    api
      .permissionReportOptions()
      .then((o) => {
        if (cancelled) return;
        setOptions(o);
        setUserMount(o.user_mounts[0] ?? "");
        setApproleMount(o.approle_mounts?.[0] ?? "");
        setSsoMount(o.sso_mounts?.[0]?.path ?? "");
        if (o.machine_auth_available) {
          api
            .ferrogateListMachines()
            .then((m) => !cancelled && setMachines(m ?? []))
            .catch(() => !cancelled && setMachines([]));
        }
      })
      .catch((e) => !cancelled && setOptionsError(extractError(e)));
    // Best-effort: the picker still offers "Automatic" and "(root)" without it.
    api
      .listNamespaces()
      .then((r) => !cancelled && setNamespaces(r?.namespaces ?? []))
      .catch(() => !cancelled && setNamespaces([]));
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!userMount) return;
    let cancelled = false;
    api
      .listUsers(userMount)
      .then((r) => {
        if (cancelled) return;
        const list = r?.users ?? [];
        setUsers(list);
        setUsername((u) => (u && list.includes(u) ? u : (list[0] ?? "")));
      })
      .catch(() => !cancelled && setUsers([]));
    return () => {
      cancelled = true;
    };
  }, [userMount]);

  // `listAppRoles` reads the deployment's configured AppRole mount.
  useEffect(() => {
    if (subjectType !== "approle" || !approleMount) return;
    let cancelled = false;
    api
      .listAppRoles()
      .then((r) => {
        if (cancelled) return;
        const list = r?.roles ?? [];
        setRoles(list);
        setRoleName((n) => (n && list.includes(n) ? n : (list[0] ?? "")));
      })
      .catch(() => !cancelled && setRoles([]));
    return () => {
      cancelled = true;
    };
  }, [subjectType, approleMount]);

  // The directory lists principals that have logged in; it is only a picker
  // (a principal that never logged in can still be typed), so a failure leaves
  // the free-text field.
  useEffect(() => {
    if (subjectType !== "sso") return;
    let cancelled = false;
    api
      .listSsoUsers()
      .then((u) => !cancelled && setSsoUsers(u ?? []))
      .catch(() => !cancelled && setSsoUsers([]));
    return () => {
      cancelled = true;
    };
  }, [subjectType]);

  const validate = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const machine = machines.find((m) => m.id === machineId);
      // The machine list comes from `auth/ferrogate/`, so prefer that mount.
      const machineMount = machine
        ? options?.machine_mounts.includes("ferrogate/")
          ? "ferrogate/"
          : (options?.machine_mounts[0] ?? null)
        : null;
      const loginNamespace = loginNs === AUTO_NS ? null : loginNs === ROOT_NS ? "" : loginNs;
      const sharePaths = sharePathsText
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean);
      if (subjectType === "sso") {
        const r = await api.permissionReport({
          subjectType,
          ssoMount,
          username: ssoUsername.trim(),
          roleName: ssoRole.trim(),
          loginNamespace,
          machineMount,
          machineId: machine ? machine.id : null,
          sharePaths,
        });
        setReport(r);
        setView(r.profiles.some((p) => p.name === "effective") ? "effective" : "sso");
        return;
      }
      if (subjectType === "approle") {
        const r = await api.permissionReport({
          subjectType,
          approleMount,
          roleName: roleName.trim(),
          loginNamespace,
          machineMount,
          machineId: machine ? machine.id : null,
          sharePaths,
        });
        setReport(r);
        setView(r.profiles.some((p) => p.name === "effective") ? "effective" : "approle");
        return;
      }
      const r = await api.permissionReport({
        subjectType,
        userMount,
        username: username.trim(),
        loginNamespace,
        machineMount,
        machineId: machine ? machine.id : null,
        sharePaths,
      });
      setReport(r);
      setView(r.profiles.some((p) => p.name === "effective") ? "effective" : "user");
    } catch (e) {
      setReport(null);
      setError(extractError(e));
    } finally {
      setLoading(false);
    }
  }, [
    subjectType,
    approleMount,
    roleName,
    ssoMount,
    ssoUsername,
    ssoRole,
    machines,
    machineId,
    userMount,
    username,
    loginNs,
    options,
    sharePathsText,
  ]);

  const profileNames: PermissionProfileName[] = useMemo(
    () => (report?.profiles ?? []).map((p) => p.name),
    [report],
  );

  const visibleNamespaces = useMemo(() => {
    if (!report) return [];
    const q = filter.trim().toLowerCase();
    const shown: PermissionProfileName[] = view === "compare" ? profileNames : [view];
    return report.namespaces.map((ns) => ({
      ...ns,
      mounts: ns.mounts.filter((m) => {
        if (onlyWithAccess && !shown.some((p) => hasAccess(m.results[p]))) return false;
        if (!q) return true;
        const haystack = [
          ns.path,
          m.path,
          m.qualified_path,
          m.type,
          ...shown.flatMap((p) => m.results[p]?.rules.flatMap((r) => [r.path, ...r.policies]) ?? []),
        ];
        return haystack.some((h) => h.toLowerCase().includes(q));
      }),
    }));
  }, [report, filter, onlyWithAccess, view, profileNames]);

  const approleMountOptions = (options?.approle_mounts ?? []).map((m) => ({ value: m, label: `auth/${m}` }));
  const ssoMountOptions = (options?.sso_mounts ?? []).map((m) => ({
    value: m.path,
    label: `auth/${m.path} (${m.type.toUpperCase()})`,
  }));
  // A directory record keys on the login method's name (`oidc/`, `saml/`), not
  // on where the mount is enabled.
  const ssoMethod = options?.sso_mounts?.find((m) => m.path === ssoMount)?.type;
  const ssoCandidates = ssoUsers.filter((u) => u.mount === `${ssoMethod}/`);
  const subjectOptions: { value: SubjectType; label: string }[] = [
    { value: "userpass", label: "User (userpass)" },
    ...(approleMountOptions.length > 0 ? [{ value: "approle" as SubjectType, label: "AppRole" }] : []),
    ...(ssoMountOptions.length > 0 ? [{ value: "sso" as SubjectType, label: "SSO user (OIDC / SAML)" }] : []),
  ];
  const userMountOptions = (options?.user_mounts ?? []).map((m) => ({ value: m, label: `auth/${m}` }));
  const nsOptions = [
    { value: AUTO_NS, label: "Automatic (where the login lands)" },
    { value: ROOT_NS, label: "(root)" },
    ...namespaces.map((n) => ({ value: n, label: n })),
  ];
  const machineOptions = [
    { value: "", label: subjectType === "approle" ? "None (role only)" : subjectType === "sso" ? "None (SSO user only)" : "None (user only)" },
    ...machines.map((m) => ({ value: m.id, label: `${m.spiffe_id || m.id} (${m.status})` })),
  ];
  const viewTabs: { id: View; label: string }[] = [
    ...profileNames.map((p) => ({ id: p as View, label: PROFILE_LABELS[p] })),
    ...(profileNames.length > 1 ? [{ id: "compare" as View, label: "Compare" }] : []),
  ];

  return (
    <Layout>
      <div className="space-y-4">
        <div>
          <h1 className="text-2xl font-bold">Permission Validator</h1>
          <p className="text-sm text-[var(--color-text-muted)]">
            What a user, an SSO user or an AppRole can do on every mount of every namespace — a user alone, on a FerroGate machine,
            or the machine by itself. Read-only; computed by the server&apos;s own policy evaluator.
          </p>
        </div>

        {optionsError && (
          <div role="alert" className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-400">
            {optionsError}
          </div>
        )}

        <Card title="Subject">
          <form
            className="grid grid-cols-2 gap-3"
            onSubmit={(e) => {
              e.preventDefault();
              void validate();
            }}
          >
            {subjectOptions.length > 1 && (
              <Select
                label="Subject type"
                value={subjectType}
                onChange={(e) => setSubjectType(e.target.value as SubjectType)}
                options={subjectOptions}
              />
            )}
            {subjectType === "userpass" && (
              <>
                {userMountOptions.length > 1 && (
                  <Select
                    label="User auth mount"
                    value={userMount}
                    onChange={(e) => setUserMount(e.target.value)}
                    options={userMountOptions}
                  />
                )}
                {users.length > 0 ? (
                  <Select
                    label="User"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    options={users.map((u) => ({ value: u, label: u }))}
                  />
                ) : (
                  <Input label="User" value={username} onChange={(e) => setUsername(e.target.value)} />
                )}
              </>
            )}
            {subjectType === "sso" && (
              <>
                {ssoMountOptions.length > 1 && (
                  <Select
                    label="SSO auth mount"
                    value={ssoMount}
                    onChange={(e) => setSsoMount(e.target.value)}
                    options={ssoMountOptions}
                  />
                )}
                {ssoCandidates.length > 0 ? (
                  <Select
                    label="SSO user"
                    value={ssoUsername}
                    onChange={(e) => {
                      const picked = ssoCandidates.find((u) => u.username === e.target.value);
                      setSsoUsername(e.target.value);
                      setSsoRole(picked?.role ?? "");
                    }}
                    options={[
                      { value: "", label: "Select a user" },
                      ...ssoCandidates.map((u) => ({ value: u.username, label: u.email || u.username })),
                    ]}
                  />
                ) : (
                  <Input label="SSO user" value={ssoUsername} onChange={(e) => setSsoUsername(e.target.value)} />
                )}
                <Input
                  label="Login role"
                  value={ssoRole}
                  placeholder="Role of the user's last login"
                  onChange={(e) => setSsoRole(e.target.value)}
                />
                <p className="col-span-2 text-xs text-[var(--color-text-muted)]">
                  The session is the login role&apos;s policies plus any assigned to the user in Admin → Users. An SSO
                  login does not expand identity groups, and the identity provider&apos;s claims are not evaluated.
                </p>
              </>
            )}
            {subjectType === "approle" && (
              <>
                {approleMountOptions.length > 1 && (
                  <Select
                    label="AppRole auth mount"
                    value={approleMount}
                    onChange={(e) => setApproleMount(e.target.value)}
                    options={approleMountOptions}
                  />
                )}
                {roles.length > 0 ? (
                  <Select
                    label="Role"
                    value={roleName}
                    onChange={(e) => setRoleName(e.target.value)}
                    options={roles.map((r) => ({ value: r, label: r }))}
                  />
                ) : (
                  <Input label="Role" value={roleName} onChange={(e) => setRoleName(e.target.value)} />
                )}
              </>
            )}
            <Select
              label="Login namespace"
              value={loginNs}
              onChange={(e) => setLoginNs(e.target.value)}
              options={nsOptions}
            />
            {options?.machine_auth_available && (
              <Select
                label="Machine (FerroGate)"
                value={machineId}
                onChange={(e) => setMachineId(e.target.value)}
                options={machineOptions}
              />
            )}
            {options?.machine_auth_available && machineId && (
              <p className="col-span-2 text-xs text-[var(--color-text-muted)]">
                {subjectType === "approle"
                  ? "The machine alone lands where its namespace assignment sends a login (root without one). The effective session is the role's own policies on that machine; it is refused when the machine is not approved or not bound to the role."
                  : subjectType === "sso"
                    ? "The machine alone lands where its namespace assignment sends a login (root without one). The combined session is the machine's approved policies intersected with the SSO session's, in the login namespace, and is refused when the machine is not approved or not assigned there."
                    : "The machine alone lands where its namespace assignment sends a login (root without one); the combined session stays in the user's login namespace, and is refused when the machine is not assigned there."}
              </p>
            )}
            <div className="col-span-2">
              <Textarea
                label="Sharing checks (optional)"
                rows={3}
                value={sharePathsText}
                onChange={(e) => setSharePathsText(e.target.value)}
                placeholder={"secret/data/prod/db\nresources/resources/web-01"}
              />
              <p className="mt-1 text-xs text-[var(--color-text-muted)]">
                One namespace-qualified policy path per line (at most 50): the report says whether each item may be
                shared, under which sharing rule or lock, and who may share it.
              </p>
            </div>
            <div className="col-span-2 flex justify-end">
              <Button
                type="submit"
                loading={loading}
                disabled={
                  subjectType === "sso"
                    ? !ssoMount || !ssoUsername.trim()
                    : subjectType === "approle"
                      ? !approleMount || !roleName.trim()
                      : !userMount || !username.trim()
                }
              >
                Validate
              </Button>
            </div>
          </form>
        </Card>

        {error && (
          <div role="alert" className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-400">
            {error}
          </div>
        )}

        {!report && !error && (
          <EmptyState
            title="No report yet"
            description="Pick a user (and optionally a machine), an SSO user or an AppRole role, then press Validate."
          />
        )}

        {report && (
          <>
            <Card title="Sessions">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                {report.profiles.map((p) => (
                  <div key={p.name} className="min-w-0 space-y-1" data-testid={`profile-${p.name}`}>
                    <div className="text-sm font-medium">{PROFILE_LABELS[p.name]}</div>
                    <div className="text-xs text-[var(--color-text-muted)] truncate">
                      bound to {nsLabel(p.binding_namespace)}
                      {p.child_visible ? " (child-visible)" : ""}
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {p.policies.map((name) => (
                        <Badge key={name} label={name} />
                      ))}
                    </div>
                    {p.refused && <p className="text-xs text-red-400">Login refused: {p.refused}</p>}
                  </div>
                ))}
              </div>
              {(report.subject.user ?? report.subject.approle)?.group_policies.length ? (
                <p className="mt-3 text-xs text-[var(--color-text-muted)]">
                  From identity groups: {(report.subject.user ?? report.subject.approle)?.group_policies.join(", ")}
                </p>
              ) : null}
              {report.warnings.length > 0 && (
                <ul className="mt-3 space-y-1 text-xs text-yellow-400">
                  {report.warnings.map((w) => (
                    <li key={w}>{w}</li>
                  ))}
                </ul>
              )}
            </Card>

            {(report.share_checks ?? []).length > 0 && <ShareChecksCard checks={report.share_checks ?? []} />}
            {(report.share_violations ?? []).length > 0 && (
              <ShareViolationsCard
                rows={report.share_violations ?? []}
                truncated={report.share_violations_truncated === true}
              />
            )}

            <div className="flex flex-wrap items-end gap-3">
              <div className="min-w-0 flex-1">
                <TabsLike tabs={viewTabs} active={view} onChange={setView} />
              </div>
              <div className="w-64">
                <Input
                  label="Filter"
                  placeholder="mount, type, rule or policy"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                />
              </div>
              <label className="flex items-center gap-2 text-sm text-[var(--color-text-muted)] pb-2">
                <input
                  type="checkbox"
                  checked={onlyWithAccess}
                  onChange={(e) => setOnlyWithAccess(e.target.checked)}
                />
                Only mounts with access
              </label>
            </div>

            {visibleNamespaces.length === 0 ? (
              <EmptyState title="No namespace in scope" />
            ) : (
              visibleNamespaces.map((ns) => (
                <NamespaceCard key={ns.path} row={ns} profiles={profileNames} view={view} />
              ))
            )}
          </>
        )}
      </div>
    </Layout>
  );
}

/** The `Tabs` look with a typed value. */
function TabsLike({
  tabs,
  active,
  onChange,
}: {
  tabs: { id: View; label: string }[];
  active: View;
  onChange: (v: View) => void;
}) {
  return (
    <div className="flex flex-wrap border-b border-[var(--color-border)]" role="tablist">
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          aria-selected={active === t.id}
          onClick={() => onChange(t.id)}
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-colors ${
            active === t.id
              ? "border-[var(--color-primary)] text-[var(--color-primary)]"
              : "border-transparent text-[var(--color-text-muted)] hover:text-[var(--color-text)]"
          }`}
        >
          {t.label}
        </button>
      ))}
    </div>
  );
}

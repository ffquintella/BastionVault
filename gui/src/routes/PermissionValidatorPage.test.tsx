/**
 * Permission validator page (T573, features/permission-validator.md): the
 * pickers follow the server's options (no machine picker without FerroGate),
 * Validate sends the selection to `permission_report`, and the report renders
 * per namespace and mount with the user / machine / effective views.
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor, within, fireEvent } from "@testing-library/react";
import { MemoryRouter } from "react-router";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: () => Promise.resolve(() => {}),
  emit: () => Promise.resolve(),
}));

import { PermissionValidatorPage } from "./PermissionValidatorPage";

const MACHINE_ID = "a".repeat(64);

const result = (capabilities: string[], extra: Record<string, unknown> = {}) => ({
  reachable: true,
  capabilities,
  visible: !capabilities.includes("deny"),
  granted_below: capabilities.filter((c) => c !== "deny"),
  conditional: false,
  rules: [],
  ...extra,
});

const UNREACHABLE = {
  reachable: false,
  capabilities: [],
  visible: false,
  granted_below: [],
  conditional: false,
  rules: [],
};

const REPORT = {
  scope_namespace: "",
  machine_auth_available: true,
  subject: {
    user: {
      mount: "userpass/",
      username: "alice",
      login_namespace: "",
      entity_id: "e-1",
      disabled: false,
      locked: false,
      direct_policies: ["p-user"],
      group_policies: ["p-group"],
      token_policies: ["p-user", "p-group", "default"],
    },
    machine: {
      mount: "ferrogate/",
      id: MACHINE_ID,
      spiffe_id: "spiffe://test/host/1",
      status: "approved",
      require_user_token: false,
      approved_policies: ["p-user", "p-machine"],
    },
  },
  profiles: [
    { name: "user", policies: ["p-user", "p-group", "default"], binding_namespace: "", child_visible: false, refused: null },
    { name: "machine", policies: ["p-user", "p-machine", "default"], binding_namespace: "", child_visible: false, refused: null },
    { name: "effective", policies: ["p-user", "default"], binding_namespace: "", child_visible: false, refused: null },
  ],
  warnings: ["user \"alice\" is locked out after failed logins; the lock expires on its own"],
  namespaces: [
    {
      path: "",
      profiles: {
        user: { operable: true, via: "binding", evaluated_policies: ["p-user"], missing_policies: [] },
        machine: { operable: true, via: "binding", evaluated_policies: ["p-machine"], missing_policies: [] },
        effective: { operable: true, via: "binding", evaluated_policies: ["p-user"], missing_policies: [] },
      },
      mounts: [
        {
          path: "secret/",
          qualified_path: "secret/",
          kind: "secret",
          type: "kv-v2",
          global: false,
          results: {
            user: result(["read", "list"], {
              rules: [{ path: "secret/*", kind: "prefix", capabilities: ["read", "list"], policies: ["p-user"], qualifier: null }],
            }),
            machine: result(["read", "list"]),
            effective: result(["read", "list"]),
          },
        },
        {
          path: "mkv/",
          qualified_path: "mkv/",
          kind: "secret",
          type: "kv",
          global: false,
          results: { user: result(["deny"]), machine: result(["read"]), effective: result(["deny"]) },
        },
      ],
    },
    {
      path: "tenant",
      profiles: {
        user: { operable: false, via: "not_operable", evaluated_policies: [], missing_policies: [] },
        machine: { operable: false, via: "not_operable", evaluated_policies: [], missing_policies: [] },
        effective: { operable: false, via: "not_operable", evaluated_policies: [], missing_policies: [] },
      },
      mounts: [
        {
          path: "secret/",
          qualified_path: "tenant/secret/",
          kind: "secret",
          type: "kv-v2",
          global: false,
          results: { user: UNREACHABLE, machine: UNREACHABLE, effective: UNREACHABLE },
        },
      ],
    },
  ],
};

const APPROLE_REPORT = {
  scope_namespace: "",
  machine_auth_available: false,
  subject: {
    approle: {
      mount: "approle/",
      role_name: "payments",
      login_namespace: "",
      entity_id: null,
      direct_policies: ["p-user"],
      group_policies: ["p-group"],
      token_policies: ["p-user", "p-group", "default"],
      bypass_machine_binding: true,
      bound_machines: 0,
    },
  },
  profiles: [
    { name: "approle", policies: ["p-user", "p-group", "default"], binding_namespace: "", child_visible: false, refused: null },
  ],
  warnings: [],
  namespaces: [
    {
      path: "",
      profiles: { approle: { operable: true, via: "binding", evaluated_policies: ["p-user"], missing_policies: [] } },
      mounts: [
        {
          path: "secret/",
          qualified_path: "secret/",
          kind: "secret",
          type: "kv-v2",
          global: false,
          results: { approle: result(["read", "list"]) },
        },
      ],
    },
  ],
};

const SSO_REPORT = {
  ...APPROLE_REPORT,
  subject: {
    sso: {
      mount: "oidc/",
      auth_method: "oidc",
      username: "felipe@fgv.br",
      role_name: "staff",
      login_namespace: "",
      entity_id: null,
      has_directory_record: true,
      role_policies: ["p-user"],
      assigned_policies: ["p-group"],
      token_policies: ["p-user", "p-group", "default"],
    },
  },
  profiles: [
    { name: "sso", policies: ["p-user", "p-group", "default"], binding_namespace: "", child_visible: false, refused: null },
  ],
  namespaces: [
    {
      path: "",
      profiles: { sso: { operable: true, via: "binding", evaluated_policies: ["p-user"], missing_policies: [] } },
      mounts: [
        {
          path: "secret/",
          qualified_path: "secret/",
          kind: "secret",
          type: "kv-v2",
          global: false,
          results: { sso: result(["read", "list"]) },
        },
      ],
    },
  ],
};

function serve(opts: {
  machineAuth: boolean;
  report?: unknown;
  reportError?: string;
  approle?: boolean;
  sso?: boolean;
}) {
  mockInvoke.mockImplementation((cmd: string) => {
    switch (cmd) {
      case "permission_report_options":
        return Promise.resolve({
          user_mounts: ["userpass/"],
          approle_mounts: opts.approle ? ["approle/"] : [],
          sso_mounts: opts.sso ? [{ path: "oidc/", type: "oidc" }] : [],
          machine_mounts: opts.machineAuth ? ["ferrogate/"] : [],
          machine_auth_available: opts.machineAuth,
        });
      case "list_users":
        return Promise.resolve({ users: ["alice", "bob"] });
      case "list_namespaces":
        return Promise.resolve({ namespaces: ["tenant"] });
      case "list_sso_users":
        return Promise.resolve([
          { username: "felipe@fgv.br", mount: "oidc/", auth_method: "oidc", role: "staff", email: "felipe@fgv.br", policies: [] },
          { username: "bob", mount: "saml/", auth_method: "saml", role: "ops", email: "", policies: [] },
        ]);
      case "list_approles":
        return Promise.resolve({ roles: ["payments", "billing"] });
      case "ferrogate_list_machines":
        return Promise.resolve([{ id: MACHINE_ID, spiffe_id: "spiffe://test/host/1", status: "approved", policies: [] }]);
      case "permission_report":
        return opts.reportError ? Promise.reject(opts.reportError) : Promise.resolve(opts.report ?? REPORT);
      default:
        return Promise.resolve(null);
    }
  });
}

function renderPage() {
  return render(
    <MemoryRouter>
      <PermissionValidatorPage />
    </MemoryRouter>,
  );
}

function reportCalls() {
  return mockInvoke.mock.calls.filter(([cmd]) => cmd === "permission_report");
}

beforeEach(() => {
  mockInvoke.mockReset();
});

describe("PermissionValidatorPage", () => {
  it("hides the machine picker when FerroGate is not enabled", async () => {
    serve({ machineAuth: false });
    renderPage();
    await screen.findByLabelText("User");
    await waitFor(() => expect(screen.getByLabelText("User")).toHaveValue("alice"));
    expect(screen.queryByLabelText("Machine (FerroGate)")).not.toBeInTheDocument();
    expect(mockInvoke.mock.calls.some(([cmd]) => cmd === "ferrogate_list_machines")).toBe(false);
  });

  it("sends the user, login namespace and machine, and renders the effective view", async () => {
    serve({ machineAuth: true });
    renderPage();
    const machine = await screen.findByLabelText("Machine (FerroGate)");
    await waitFor(() => expect(within(machine).getByText(/spiffe:\/\/test\/host\/1/)).toBeInTheDocument());
    await waitFor(() => expect(screen.getByLabelText("User")).toHaveValue("alice"));
    fireEvent.change(machine, { target: { value: MACHINE_ID } });
    fireEvent.change(screen.getByLabelText("Login namespace"), { target: { value: "__root__" } });
    fireEvent.click(screen.getByRole("button", { name: "Validate" }));

    await screen.findByText("Namespace (root)");
    expect(reportCalls()).toHaveLength(1);
    expect(reportCalls()[0][1]).toMatchObject({
      userMount: "userpass/",
      username: "alice",
      loginNamespace: "",
      machineMount: "ferrogate/",
      machineId: MACHINE_ID,
    });

    // The effective view is selected when a machine was reported.
    expect(screen.getByRole("tab", { name: "Effective (with machine)" })).toHaveAttribute("aria-selected", "true");
    const mkv = screen.getByTestId("mount--mkv/");
    expect(within(mkv).getByText("no access")).toBeInTheDocument();

    // Machine-only view: the machine alone reads mkv/.
    fireEvent.click(screen.getByRole("tab", { name: "Machine only" }));
    expect(within(screen.getByTestId("mount--mkv/")).getByText("read")).toBeInTheDocument();

    // Compare: one column per session.
    fireEvent.click(screen.getByRole("tab", { name: "Compare" }));
    const row = within(screen.getByTestId("mount--mkv/"));
    expect(row.getAllByText("no access")).toHaveLength(2);
    expect(row.getByText("read")).toBeInTheDocument();

    // Unreachable namespace and the warning are shown.
    expect(within(screen.getByTestId("mount-tenant-secret/")).getAllByText("unreachable").length).toBeGreaterThan(0);
    expect(screen.getByText(/locked out after failed logins/)).toBeInTheDocument();
    expect(screen.getByText("From identity groups: p-group")).toBeInTheDocument();
  });

  it("shows the sharing verdict: delegated, refused, a deny rule below and the mount's rules (T588, T591)", async () => {
    const profiles = { user: { operable: true, via: "binding", evaluated_policies: ["p-user"], missing_policies: [] } };
    const mount = (path: string, user: unknown) => ({
      path,
      qualified_path: path,
      kind: "secret",
      type: "kv-v2",
      global: false,
      results: { user },
    });
    serve({
      machineAuth: false,
      report: {
        ...REPORT,
        subject: { user: REPORT.subject.user },
        profiles: [REPORT.profiles[0]],
        warnings: [],
        namespaces: [
          {
            path: "",
            profiles,
            mounts: [
              mount("secret/", result(["read", "share"], { sharing: "delegated" })),
              mount("mkv/", result(["read"], { sharing: "refused" })),
              mount(
                "grp/",
                result(["read"], {
                  sharing: "owner_only",
                  unsharable_below: true,
                  sharing_rules: [
                    { name: "prod-deny", namespace: "", path: "grp/prod/*", share: "deny" },
                    { name: "sre-only", namespace: "dti", path: "dti/grp/*", share: "restrict" },
                  ],
                }),
              ),
            ],
          },
        ],
      },
    });
    renderPage();
    await waitFor(() => expect(screen.getByLabelText("User")).toHaveValue("alice"));
    fireEvent.click(screen.getByRole("button", { name: "Validate" }));
    await screen.findByText("Namespace (root)");

    const secret = within(screen.getByTestId("mount--secret/"));
    expect(secret.getByText("share")).toBeInTheDocument();
    expect(secret.getByText("may share others' objects")).toBeInTheDocument();
    const mkv = within(screen.getByTestId("mount--mkv/"));
    expect(mkv.queryByText("unsharable")).not.toBeInTheDocument();
    expect(mkv.getByText("sharing refused")).toBeInTheDocument();
    expect(mkv.queryByText("a deny sharing rule applies under this mount")).not.toBeInTheDocument();
    const grp = within(screen.getByTestId("mount--grp/"));
    expect(grp.getByText("a deny sharing rule applies under this mount")).toBeInTheDocument();
    expect(grp.getByTestId("mount-sharing-rules")).toHaveTextContent("sharing rules: prod-deny (deny), dti/sre-only (restrict)");
    expect(grp.queryByText("may share others' objects")).not.toBeInTheDocument();
  });

  it("sends the sharing-check paths and renders share_checks and share_violations (T591)", async () => {
    serve({
      machineAuth: false,
      report: {
        ...REPORT,
        subject: { user: REPORT.subject.user },
        profiles: [REPORT.profiles[0]],
        warnings: [],
        share_checks: [
          {
            path: "secret/data/prod/db",
            shareable: "no",
            locked: false,
            refused_by: { kind: "rule", rule: "prod-deny", namespace: "", path: "secret/*" },
            rules: [{ name: "prod-deny", namespace: "", path: "secret/*", share: "deny" }],
            ceiling: null,
            profiles: { user: { may_share: false, via: "none" } },
          },
          {
            path: "secret/data/team/x",
            shareable: "restricted",
            locked: false,
            refused_by: null,
            rules: [],
            ceiling: {
              rules: ["sre-only"],
              allowed_grantees: ["group_user:sre"],
              max_capabilities: ["read"],
              require_expiry: true,
              max_ttl: "72h",
              max_ttl_seconds: 259200,
            },
            profiles: { user: { may_share: true, via: "share" } },
          },
        ],
        share_violations: [
          {
            target_kind: "kv-secret",
            target_path: "secret/prod/db",
            grantee: "group_user:ops",
            violation: "rule-deny",
            rule: "prod-deny",
            detail: "denied by rule prod-deny",
          },
        ],
        share_violations_truncated: true,
        namespaces: [],
      },
    });
    renderPage();
    await waitFor(() => expect(screen.getByLabelText("User")).toHaveValue("alice"));
    fireEvent.change(screen.getByLabelText("Sharing checks (optional)"), {
      target: { value: "secret/data/prod/db\n\n  secret/data/team/x  \n" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Validate" }));
    await screen.findByTestId("share-checks");
    expect(reportCalls()[0][1]).toMatchObject({ sharePaths: ["secret/data/prod/db", "secret/data/team/x"] });

    const checks = within(screen.getByTestId("share-checks"));
    expect(checks.getByText("not shareable")).toBeInTheDocument();
    expect(checks.getByText("refused by rule prod-deny (secret/*)")).toBeInTheDocument();
    expect(checks.getByText("restricted")).toBeInTheDocument();
    expect(checks.getByText(/grantees: group_user:sre; capabilities: read; max ttl 72h/)).toBeInTheDocument();
    expect(checks.getByText("may share")).toBeInTheDocument();
    expect(checks.getByText("may not share")).toBeInTheDocument();

    const violations = within(screen.getByTestId("share-violations"));
    expect(violations.getByText("secret/prod/db")).toBeInTheDocument();
    expect(violations.getByText("group_user:ops")).toBeInTheDocument();
    expect(violations.getByText("rule-deny")).toBeInTheDocument();
    expect(violations.getByText("denied by rule prod-deny")).toBeInTheDocument();
    expect(screen.getByRole("note")).toHaveTextContent(/cut at the server's row limit/);
  });

  it("sends no share paths when the field is empty", async () => {
    serve({ machineAuth: false });
    renderPage();
    await waitFor(() => expect(screen.getByLabelText("User")).toHaveValue("alice"));
    fireEvent.click(screen.getByRole("button", { name: "Validate" }));
    await screen.findByText("Namespace (root)");
    expect(reportCalls()[0][1]).toMatchObject({ sharePaths: null });
    expect(screen.queryByTestId("share-checks")).not.toBeInTheDocument();
  });

  it("offers the AppRole subject only when an approle mount exists", async () => {
    serve({ machineAuth: false });
    renderPage();
    await waitFor(() => expect(screen.getByLabelText("User")).toHaveValue("alice"));
    expect(screen.queryByLabelText("Subject type")).not.toBeInTheDocument();
  });

  it("reports an AppRole role without a user or machine", async () => {
    serve({ machineAuth: true, approle: true, report: APPROLE_REPORT });
    renderPage();
    const subject = await screen.findByLabelText("Subject type");
    fireEvent.change(subject, { target: { value: "approle" } });
    // The field is a text input until the role list arrives, then a select.
    await waitFor(() => expect(screen.getByLabelText("Role")).toHaveValue("payments"));
    expect(screen.queryByLabelText("User")).not.toBeInTheDocument();
    // The machine picker is offered for a role too.
    const machine = await screen.findByLabelText("Machine (FerroGate)");
    await waitFor(() => expect(within(machine).getByText(/spiffe:\/\/test\/host\/1/)).toBeInTheDocument());
    fireEvent.change(machine, { target: { value: MACHINE_ID } });
    fireEvent.click(screen.getByRole("button", { name: "Validate" }));

    await screen.findByText("Namespace (root)");
    expect(reportCalls()[0][1]).toMatchObject({
      subjectType: "approle",
      approleMount: "approle/",
      roleName: "payments",
      loginNamespace: null,
      machineMount: "ferrogate/",
      machineId: MACHINE_ID,
    });
    expect(screen.getByRole("tab", { name: "AppRole session" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText("From identity groups: p-group")).toBeInTheDocument();
    expect(within(screen.getByTestId("mount--secret/")).getByText("read")).toBeInTheDocument();
  });

  it("reports an SSO user from the directory, with the role of its last login", async () => {
    serve({ machineAuth: true, sso: true, report: SSO_REPORT });
    renderPage();
    const subject = await screen.findByLabelText("Subject type");
    fireEvent.change(subject, { target: { value: "sso" } });
    // Only principals of the mount's method (oidc) are offered.
    // A text input until the directory list arrives, then a select.
    await waitFor(() => expect(within(screen.getByLabelText("SSO user")).getByText("felipe@fgv.br")).toBeInTheDocument());
    const user = screen.getByLabelText("SSO user");
    expect(within(user).queryByText("bob")).not.toBeInTheDocument();
    fireEvent.change(user, { target: { value: "felipe@fgv.br" } });
    expect(screen.getByLabelText("Login role")).toHaveValue("staff");
    // A machine is optional for an SSO login and defaults to none.
    expect(screen.getByLabelText("Machine (FerroGate)")).toHaveValue("");
    fireEvent.click(screen.getByRole("button", { name: "Validate" }));

    await screen.findByText("Namespace (root)");
    expect(reportCalls()[0][1]).toMatchObject({
      subjectType: "sso",
      ssoMount: "oidc/",
      username: "felipe@fgv.br",
      roleName: "staff",
      loginNamespace: null,
      machineId: null,
    });
    expect(screen.getByRole("tab", { name: "SSO session" })).toHaveAttribute("aria-selected", "true");
    expect(within(screen.getByTestId("mount--secret/")).getByText("read")).toBeInTheDocument();
  });

  it("expands a mount's rules with the granting policy", async () => {
    serve({ machineAuth: false, report: { ...REPORT, profiles: [REPORT.profiles[0]] } });
    renderPage();
    await waitFor(() => expect(screen.getByLabelText("User")).toHaveValue("alice"));
    fireEvent.click(screen.getByRole("button", { name: "Validate" }));
    const secret = await screen.findByTestId("mount--secret/");
    expect(screen.queryByRole("tab", { name: "Compare" })).not.toBeInTheDocument();
    fireEvent.click(within(secret).getByRole("button", { name: "Rules (1)" }));
    const rule = screen.getByText("secret/*").closest("tr") as HTMLElement;
    expect(within(rule).getByText("p-user")).toBeInTheDocument();
    expect(within(rule).getByText("read")).toBeInTheDocument();
    expect(reportCalls()[0][1]).toMatchObject({ loginNamespace: null, machineId: null });
  });

  it("filters mounts and narrows to mounts with access", async () => {
    serve({ machineAuth: false, report: { ...REPORT, profiles: [REPORT.profiles[0]] } });
    renderPage();
    await waitFor(() => expect(screen.getByLabelText("User")).toHaveValue("alice"));
    fireEvent.click(screen.getByRole("button", { name: "Validate" }));
    await screen.findByTestId("mount--mkv/");

    fireEvent.change(screen.getByLabelText("Filter"), { target: { value: "kv-v2" } });
    expect(screen.queryByTestId("mount--mkv/")).not.toBeInTheDocument();
    expect(screen.getByTestId("mount--secret/")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Filter"), { target: { value: "" } });
    fireEvent.click(screen.getByLabelText("Only mounts with access"));
    expect(screen.queryByTestId("mount--mkv/")).not.toBeInTheDocument();
    expect(screen.queryByTestId("mount-tenant-secret/")).not.toBeInTheDocument();
    expect(screen.getByTestId("mount--secret/")).toBeInTheDocument();
  });

  it("shows the server's refusal as an error", async () => {
    serve({ machineAuth: false, reportError: "permission denied: the caller has no `read` capability" });
    renderPage();
    await waitFor(() => expect(screen.getByLabelText("User")).toHaveValue("alice"));
    fireEvent.click(screen.getByRole("button", { name: "Validate" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("permission denied: the caller has no `read` capability");
    expect(screen.queryByText("Namespace (root)")).not.toBeInTheDocument();
  });
});

// Sharing rules page (T591): own and inherited rules render, the form sends the
// server's field shape, restrict-only fields follow the effect, errors are verbatim.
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

import { SharingRulesPage } from "./SharingRulesPage";

const OWN_DENY = {
  name: "prod-deny",
  namespace: "dti",
  path: "dti/secret/prod/*",
  share: "deny",
  description: "nothing in prod is shared",
  hcl: 'sharing_rule "prod-deny" {\n  match {\n    path = "dti/secret/prod/*"\n  }\n  share = "deny"\n}\n',
};
const OWN_RESTRICT = {
  name: "sre-only",
  namespace: "dti",
  path: "dti/secret/data/team/*",
  share: "restrict",
  allowed_grantees: ["group_user:sre"],
  max_capabilities: ["list", "read"],
  require_expiry: true,
  max_ttl: "72h",
};
const INHERITED = {
  name: "corp-restrict",
  namespace: "",
  path: "secret/data/corp/*",
  share: "restrict",
  max_capabilities: ["read"],
};

function serve(opts: { rules?: unknown[]; inherited?: unknown[]; listError?: string; writeError?: string } = {}) {
  mockInvoke.mockImplementation((cmd: string) => {
    switch (cmd) {
      case "list_sharing_rules":
        return opts.listError
          ? Promise.reject(opts.listError)
          : Promise.resolve({
              keys: (opts.rules ?? [OWN_DENY, OWN_RESTRICT]).map((r) => (r as { name: string }).name),
              rules: opts.rules ?? [OWN_DENY, OWN_RESTRICT],
              inherited: opts.inherited ?? [INHERITED],
            });
      case "write_sharing_rule":
        return opts.writeError ? Promise.reject({ message: opts.writeError }) : Promise.resolve({ rule: null, warnings: [] });
      case "delete_sharing_rule":
        return Promise.resolve(null);
      default:
        return Promise.resolve(null);
    }
  });
}

function renderPage() {
  return render(
    <MemoryRouter>
      <SharingRulesPage />
    </MemoryRouter>,
  );
}

const callsOf = (cmd: string) => mockInvoke.mock.calls.filter(([c]) => c === cmd);

beforeEach(() => {
  mockInvoke.mockReset();
});

describe("SharingRulesPage", () => {
  it("lists own rules and inherited rules with their namespace", async () => {
    serve();
    renderPage();
    await screen.findByText("prod-deny");
    expect(screen.getByText("sre-only")).toBeInTheDocument();
    expect(screen.getByText("nothing in prod is shared")).toBeInTheDocument();
    expect(screen.getByText(/grantees: group_user:sre; capabilities: list, read; max ttl 72h/)).toBeInTheDocument();
    expect(screen.getByText(/Rules bind everyone .* root, owners and administrators included, and need sudo/)).toBeInTheDocument();

    const inherited = within(screen.getByTestId("inherited-rules"));
    expect(inherited.getByText("corp-restrict")).toBeInTheDocument();
    expect(inherited.getByText("(root)")).toBeInTheDocument();
    // Inherited rules are read-only.
    expect(inherited.queryByRole("button", { name: "Edit" })).not.toBeInTheDocument();
    expect(inherited.queryByRole("button", { name: "Delete" })).not.toBeInTheDocument();
  });

  it("shows the server error verbatim when the list cannot be read", async () => {
    serve({ listError: "permission denied: sudo required" });
    renderPage();
    expect(await screen.findByRole("alert")).toHaveTextContent("permission denied: sudo required");
  });

  it("hides the restrict-only fields for deny and allow, and sends a deny rule's fields", async () => {
    serve({ rules: [], inherited: [] });
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "New rule" }));

    expect(screen.queryByTestId("restrict-fields")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Max TTL")).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Effect"), { target: { value: "allow" } });
    expect(screen.queryByTestId("restrict-fields")).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Effect"), { target: { value: "restrict" } });
    expect(screen.getByTestId("restrict-fields")).toBeInTheDocument();
    expect(screen.getByLabelText("Max TTL")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Effect"), { target: { value: "deny" } });
    expect(screen.queryByTestId("restrict-fields")).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "no-prod" } });
    fireEvent.change(screen.getByLabelText("Path"), { target: { value: "secret/data/prod/*" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(callsOf("write_sharing_rule")).toHaveLength(1));
    expect(callsOf("write_sharing_rule")[0][1]).toEqual({
      name: "no-prod",
      rule: null,
      fields: { path: "secret/data/prod/*", share: "deny" },
    });
  });

  it("sends a restrict rule with grantees, capabilities, expiry and TTL", async () => {
    serve({ rules: [], inherited: [] });
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "New rule" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "prod-restricted" } });
    fireEvent.change(screen.getByLabelText("Path"), { target: { value: "secret/data/prod/*" } });
    fireEvent.change(screen.getByLabelText("Effect"), { target: { value: "restrict" } });

    // A grantee without a known prefix is refused client-side.
    fireEvent.change(screen.getByLabelText("Allowed grantees"), { target: { value: "sre" } });
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    expect(screen.getByText(/A grantee starts with entity:, group:, group_user:, group_app:/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Allowed grantees"), { target: { value: "group:sre" } });
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    expect(screen.getByRole("button", { name: "Remove grantee group:sre" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "read" }));
    fireEvent.click(screen.getByRole("button", { name: "list" }));
    fireEvent.click(screen.getByLabelText("Require expiry"));
    fireEvent.change(screen.getByLabelText("Max TTL"), { target: { value: "72h" } });
    fireEvent.change(screen.getByLabelText("Description"), { target: { value: "SRE only" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() => expect(callsOf("write_sharing_rule")).toHaveLength(1));
    expect(callsOf("write_sharing_rule")[0][1]).toEqual({
      name: "prod-restricted",
      rule: null,
      fields: {
        path: "secret/data/prod/*",
        share: "restrict",
        description: "SRE only",
        allowed_grantees: ["group:sre"],
        max_capabilities: ["read", "list"],
        require_expiry: true,
        max_ttl: "72h",
      },
    });
  });

  it("edits as raw HCL starting from the server's text and sends it as `rule`", async () => {
    serve();
    renderPage();
    await screen.findByText("prod-deny");
    const row = screen.getByText("prod-deny").closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: "Edit" }));
    expect(screen.getByLabelText("Name")).toBeDisabled();

    fireEvent.click(screen.getByLabelText("HCL view (edit the rule as text)"));
    const text = screen.getByLabelText("Rule (HCL or JSON)") as HTMLTextAreaElement;
    expect(text.value).toBe(OWN_DENY.hcl);
    fireEvent.change(text, { target: { value: OWN_DENY.hcl.replace("deny", "allow") } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() => expect(callsOf("write_sharing_rule")).toHaveLength(1));
    expect(callsOf("write_sharing_rule")[0][1]).toEqual({
      name: "prod-deny",
      rule: OWN_DENY.hcl.replace("deny", "allow"),
      fields: null,
    });
  });

  it("shows a write error verbatim and keeps the form open", async () => {
    serve({ rules: [], inherited: [], writeError: "a restrict rule needs at least one constraint (400)" });
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "New rule" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "empty" } });
    fireEvent.change(screen.getByLabelText("Path"), { target: { value: "secret/*" } });
    fireEvent.change(screen.getByLabelText("Effect"), { target: { value: "restrict" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("a restrict rule needs at least one constraint (400)");
    expect(screen.getByLabelText("Name")).toHaveValue("empty");
  });

  it("deletes a rule after confirmation", async () => {
    serve();
    renderPage();
    await screen.findByText("prod-deny");
    const row = screen.getByText("prod-deny").closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: "Delete" }));
    expect(callsOf("delete_sharing_rule")).toHaveLength(0);
    fireEvent.click(screen.getAllByRole("button", { name: "Delete" }).slice(-1)[0]);
    await waitFor(() => expect(callsOf("delete_sharing_rule")).toHaveLength(1));
    expect(callsOf("delete_sharing_rule")[0][1]).toEqual({ name: "prod-deny" });
  });
});

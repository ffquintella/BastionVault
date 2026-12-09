import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ToastProvider } from "../components/ui/Toast";
import { useAuthStore } from "../stores/authStore";

// `ObjectSharingCard` is the single implementation behind the three
// per-kind wrappers. These tests cover what the wrappers actually
// parameterize — the owner/claim adapters and the admin gate — since
// the shared body is already exercised by resourceSharing.test.tsx and
// fileSharing.test.tsx.
const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: () => Promise.resolve(() => {}),
  emit: () => Promise.resolve(),
}));
vi.mock("@tauri-apps/plugin-shell", () => ({
  open: () => Promise.resolve(),
}));

const KV_PATH = "secret/team/db";

function mountUnowned() {
  mockInvoke.mockImplementation((cmd: string) => {
    if (cmd === "get_kv_owner") return Promise.resolve({ owned: false });
    if (cmd === "list_shares_for_target") return Promise.resolve([]);
    if (cmd === "claim_kv_owner") return Promise.resolve(null);
    if (cmd === "put_share") return Promise.resolve({});
    if (cmd === "list_entity_aliases") return Promise.resolve([]);
    return Promise.reject(new Error(`unmocked: ${cmd}`));
  });
}

async function renderPanel() {
  const { SecretSharingPanel } = await import("../routes/SecretsPage");
  const view = render(
    <ToastProvider>
      <SecretSharingPanel fullPath={KV_PATH} displayPath={`ns/${KV_PATH}`} />
    </ToastProvider>,
  );
  await waitFor(() =>
    expect(screen.queryByText(/loading sharing info/i)).not.toBeInTheDocument(),
  );
  return view;
}

describe("SecretSharingPanel ownership controls", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
    mountUnowned();
    useAuthStore.setState({
      token: "t",
      isAuthenticated: true,
      policies: ["default"],
      entityId: "entity-1",
    });
  });

  it("looks up the owner and shares against the KV kind, keyed by the canonical path", async () => {
    await renderPanel();
    expect(mockInvoke).toHaveBeenCalledWith("get_kv_owner", { path: KV_PATH });
    expect(mockInvoke).toHaveBeenCalledWith("list_shares_for_target", {
      kind: "kv-secret",
      targetPath: KV_PATH,
    });
  });

  it("offers Claim ownership to a non-admin caller, because KV has a real claim endpoint", async () => {
    const user = userEvent.setup();
    await renderPanel();
    await user.click(screen.getByRole("button", { name: /claim ownership/i }));
    await waitFor(() =>
      expect(mockInvoke).toHaveBeenCalledWith("claim_kv_owner", {
        path: KV_PATH,
      }),
    );
    // Never via the admin transfer endpoint, unlike resources and files.
    expect(mockInvoke).not.toHaveBeenCalledWith(
      "transfer_kv_owner",
      expect.anything(),
    );
  });

  it("keeps the transfer control admin-only", async () => {
    await renderPanel();
    expect(
      screen.queryByRole("button", { name: /assign owner/i }),
    ).not.toBeInTheDocument();
  });

  it("offers the transfer control to the delegated admin set, and not to a plain user", async () => {
    // An `administrator` was locked out of granting while KV used the
    // literal root/admin check; KV now takes the same set as the rest of
    // the GUI. GUI gating only — the API authorizes every request.
    useAuthStore.setState({ policies: ["administrator"], entityId: "entity-1" });
    await renderPanel();
    expect(
      screen.getAllByRole("button", { name: /assign owner/i }).length,
    ).toBeGreaterThan(0);
  });

  it("recognises the owner across namespaces by login alias when the entity ids differ", async () => {
    // Entity ids are namespace-scoped: the secret was stamped with the
    // `dti/esi` entity while the session carries the root one.
    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === "get_kv_owner")
        return Promise.resolve({ owned: true, entity_id: "ns-entity", created_at: "" });
      if (cmd === "list_shares_for_target") return Promise.resolve([]);
      if (cmd === "list_entity_aliases")
        return Promise.resolve([
          { mount: "userpass/", name: "felipe", entity_id: "ns-entity", namespace: "dti/esi" },
        ]);
      return Promise.reject(new Error(`unmocked: ${cmd}`));
    });
    const { useEntityDirectoryStore } = await import("../stores/entityDirectoryStore");
    useEntityDirectoryStore.setState({ loaded: false, loading: null, aliases: [], byEntity: new Map() });
    useAuthStore.setState({
      policies: ["default"],
      entityId: "root-entity",
      primaryMount: "userpass/",
      primaryName: "felipe",
    });
    await renderPanel();
    expect(await screen.findByText("You")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /grant access/i })).toBeInTheDocument();

    // A different login with the same name on another mount is not the owner.
    useAuthStore.setState({ primaryMount: "ldap/" });
    useEntityDirectoryStore.setState({ loaded: false, loading: null, aliases: [], byEntity: new Map() });
    document.body.innerHTML = "";
    await renderPanel();
    expect(screen.queryByText("You")).not.toBeInTheDocument();
  });

  it("does not offer connect, which is resource-only", async () => {
    useAuthStore.setState({ policies: ["admin"], entityId: "entity-1" });
    const user = userEvent.setup();
    await renderPanel();
    await user.click(screen.getByRole("button", { name: /grant access/i }));
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "read" })).toBeInTheDocument(),
    );
    expect(
      screen.queryByRole("button", { name: "connect" }),
    ).not.toBeInTheDocument();
  });

  it("grants on the canonical path, not the namespaced display path", async () => {
    useAuthStore.setState({ policies: ["admin"], entityId: "entity-1" });
    const user = userEvent.setup();
    await renderPanel();
    await user.click(screen.getByRole("button", { name: /grant access/i }));
    // EntityPicker only propagates free text that parses as a UUID.
    await user.type(
      screen.getByPlaceholderText(/paste entity_id/i),
      "33333333-3333-3333-3333-333333333333",
    );
    await user.click(screen.getByRole("button", { name: /^grant$/i }));
    await waitFor(() =>
      expect(mockInvoke).toHaveBeenCalledWith("put_share", {
        kind: "kv-secret",
        targetPath: KV_PATH,
        grantee: "33333333-3333-3333-3333-333333333333",
        granteeKind: "entity",
        capabilities: ["read"],
        expiresAt: "",
      }),
    );
  });
});

describe("SecretSharingPanel group grantees", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === "get_kv_owner")
        return Promise.resolve({ owned: true, entity_id: "entity-1" });
      if (cmd === "list_shares_for_target") return Promise.resolve([]);
      if (cmd === "list_entity_aliases") return Promise.resolve([]);
      if (cmd === "list_groups")
        return Promise.resolve({ groups: ["engineering"] });
      if (cmd === "put_share") return Promise.resolve({});
      return Promise.reject(new Error(`unmocked: ${cmd}`));
    });
    useAuthStore.setState({
      token: "t",
      isAuthenticated: true,
      policies: ["default"],
      entityId: "entity-1",
    });
  });

  it("lets the owner grant a KV path to a user identity group", async () => {
    const user = userEvent.setup();
    await renderPanel();
    await user.click(screen.getByRole("button", { name: /grant access/i }));
    await user.selectOptions(
      screen.getByLabelText(/grantee kind/i),
      "group_user",
    );
    // The opt-in policy tag is the operator's half of the contract;
    // without it the share is stored but grants nothing.
    expect(screen.getByText(/group_shared_resources/)).toBeInTheDocument();
    await user.type(screen.getByPlaceholderText("engineering"), "engineering");
    await user.click(screen.getByRole("button", { name: /^grant$/i }));
    await waitFor(() =>
      expect(mockInvoke).toHaveBeenCalledWith("put_share", {
        kind: "kv-secret",
        targetPath: KV_PATH,
        grantee: "engineering",
        granteeKind: "group_user",
        capabilities: ["read"],
        expiresAt: "",
      }),
    );
  });
});

// A group share can land on any kind — through the grant form or the
// API/CLI. Before this, revoke
// sent a hardcoded `entity` kind and silently mis-targeted the record —
// the row stayed after a "Share revoked" toast.
describe("ObjectSharingCard revoke honours the record's grantee_kind", () => {
  const GROUP_SHARE = {
    target_kind: "kv-secret",
    target_path: KV_PATH,
    grantee_kind: "group_user" as const,
    grantee_entity_id: "engineering",
    granted_by_entity_id: "entity-1",
    capabilities: ["read"],
    granted_at: "2026-09-01T10:00:00Z",
    expires_at: "",
    expired: false,
  };

  beforeEach(() => {
    mockInvoke.mockReset();
    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === "get_kv_owner")
        return Promise.resolve({ owned: true, entity_id: "entity-1" });
      if (cmd === "list_shares_for_target")
        return Promise.resolve([GROUP_SHARE]);
      if (cmd === "delete_share") return Promise.resolve(null);
      if (cmd === "list_entity_aliases") return Promise.resolve([]);
      return Promise.reject(new Error(`unmocked: ${cmd}`));
    });
    useAuthStore.setState({
      token: "t",
      isAuthenticated: true,
      policies: ["admin"],
      entityId: "entity-1",
    });
  });

  it("sends group_user, not the entity default, when revoking a group share", async () => {
    const user = userEvent.setup();
    await renderPanel();
    await user.click(screen.getByRole("button", { name: /revoke/i }));
    await waitFor(() =>
      expect(mockInvoke).toHaveBeenCalledWith("delete_share", {
        kind: "kv-secret",
        targetPath: KV_PATH,
        grantee: "engineering",
        granteeKind: "group_user",
      }),
    );
  });

  it("labels a group grantee as a group instead of resolving it as an entity", async () => {
    await renderPanel();
    expect(screen.getByText("user group")).toBeInTheDocument();
    expect(screen.getByText("engineering")).toBeInTheDocument();
  });
});

describe("SecretSharingPanel lock and sharing-rule status (T591)", () => {
  const OPEN = {
    target_kind: "kv-secret",
    target_path: KV_PATH,
    locked: false,
    shareable: "yes",
    refused_by: null,
    rules: [],
    ceiling: null,
  };

  function mountWithStatus(status: unknown | Error) {
    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === "get_kv_owner") return Promise.resolve({ owned: false });
      if (cmd === "list_shares_for_target") return Promise.resolve([]);
      if (cmd === "list_entity_aliases") return Promise.resolve([]);
      if (cmd === "get_sharing_lock")
        return status instanceof Error ? Promise.reject(status) : Promise.resolve(status);
      if (cmd === "set_sharing_lock")
        return Promise.resolve({ ...OPEN, locked: true, shareable: "no", refused_by: { kind: "lock" } });
      if (cmd === "clear_sharing_lock") return Promise.resolve(OPEN);
      return Promise.reject(new Error(`unmocked: ${cmd}`));
    });
  }

  beforeEach(() => {
    mockInvoke.mockReset();
    useAuthStore.setState({ token: "t", isAuthenticated: true, policies: ["admin"], entityId: "entity-1" });
  });

  it("reads the status of the target by kind and canonical path", async () => {
    mountWithStatus(OPEN);
    await renderPanel();
    expect(mockInvoke).toHaveBeenCalledWith("get_sharing_lock", { kind: "kv-secret", targetPath: KV_PATH });
  });

  it("explains a lock, disables the grant button and lets an administrator unlock", async () => {
    mountWithStatus({
      ...OPEN,
      locked: true,
      locked_by: "entity-9",
      reason: "audit freeze",
      shareable: "no",
      refused_by: { kind: "lock" },
    });
    const user = userEvent.setup();
    await renderPanel();
    const status = screen.getByTestId("sharing-status");
    expect(status).toHaveTextContent(/Locked/);
    expect(status).toHaveTextContent(/nobody can share this KV path/);
    expect(status).toHaveTextContent("Reason: audit freeze");
    expect(screen.getByRole("button", { name: /grant access/i })).toBeDisabled();

    await user.click(screen.getByRole("button", { name: /unlock sharing/i }));
    await waitFor(() =>
      expect(mockInvoke).toHaveBeenCalledWith("clear_sharing_lock", { kind: "kv-secret", targetPath: KV_PATH }),
    );
    // The answer replaces the status: the form is usable again.
    await waitFor(() => expect(screen.getByRole("button", { name: /grant access/i })).toBeEnabled());
  });

  it("locks with an optional reason", async () => {
    mountWithStatus(OPEN);
    const user = userEvent.setup();
    await renderPanel();
    await user.click(screen.getByRole("button", { name: /lock sharing/i }));
    await user.type(screen.getByLabelText(/reason/i), "release freeze");
    await user.click(screen.getByRole("button", { name: /^lock$/i }));
    await waitFor(() =>
      expect(mockInvoke).toHaveBeenCalledWith("set_sharing_lock", {
        kind: "kv-secret",
        targetPath: KV_PATH,
        reason: "release freeze",
      }),
    );
    await waitFor(() => expect(screen.getByRole("button", { name: /unlock sharing/i })).toBeInTheDocument());
  });

  it("names the rule that refuses sharing and disables the grant button", async () => {
    mountWithStatus({
      ...OPEN,
      shareable: "no",
      refused_by: { kind: "rule", rule: "prod-deny", namespace: "dti", path: "secret/*" },
      rules: [{ name: "prod-deny", namespace: "dti", path: "secret/*", share: "deny" }],
    });
    await renderPanel();
    expect(screen.getByTestId("sharing-status")).toHaveTextContent("Sharing refused by rule dti/prod-deny");
    expect(screen.getByRole("button", { name: /grant access/i })).toBeDisabled();
    // Rules are edited on their own page, not from the item.
    expect(screen.getByTestId("sharing-status")).toHaveTextContent(/Admin → Sharing rules/);
  });

  it("describes a restrict ceiling and keeps the grant form available", async () => {
    mountWithStatus({
      ...OPEN,
      shareable: "restricted",
      rules: [{ name: "sre-only", namespace: "", path: "secret/*", share: "restrict" }],
      ceiling: {
        rules: ["sre-only"],
        allowed_grantees: ["group_user:sre"],
        max_capabilities: ["list", "read"],
        require_expiry: true,
        max_ttl: "72h",
        max_ttl_seconds: 259200,
      },
    });
    const user = userEvent.setup();
    await renderPanel();
    expect(screen.getByTestId("sharing-status")).toHaveTextContent(
      "Restricted by sre-only: grantees group_user:sre, capabilities list, read, expiry required, max TTL 72h",
    );
    await user.click(screen.getByRole("button", { name: /grant access/i }));
    expect(screen.getByTestId("grant-ceiling")).toHaveTextContent(/Sharing rules limit this share/);
  });

  it("shows no status and keeps the card usable when the status cannot be read", async () => {
    mountWithStatus(new Error("404 not found"));
    await renderPanel();
    expect(screen.queryByTestId("sharing-status")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /grant access/i })).toBeEnabled();
  });

  it("shows a lock to a caller who cannot manage, without the toggle", async () => {
    useAuthStore.setState({ policies: ["default"], entityId: "entity-1" });
    mountWithStatus({ ...OPEN, locked: true, shareable: "no", refused_by: { kind: "lock" } });
    await renderPanel();
    expect(screen.getByTestId("sharing-status")).toHaveTextContent(/nobody can share this KV path/);
    expect(screen.queryByRole("button", { name: /unlock sharing/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /lock sharing/i })).not.toBeInTheDocument();
  });
});

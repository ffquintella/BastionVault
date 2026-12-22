/**
 * External shares page (T614): owner/state filters over `LIST grants`, revoke
 * by id, and the detail a sender notification's `?grant=<id>` link opens.
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { ToastProvider } from "../components/ui/Toast";
import { useAuthStore } from "../stores/authStore";
import { useNamespaceStore } from "../stores/namespaceStore";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));
vi.mock("../components/Layout", () => ({
  Layout: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}));

import { ThirdPartySharesPage } from "./ThirdPartySharesPage";

const MINE = "11111111-1111-4111-8111-111111111111";
const THEIRS = "22222222-2222-4222-8222-222222222222";
const ENDED = "33333333-3333-4333-8333-333333333333";
const FAR = Math.floor(Date.now() / 1000) + 86_400;

const LIST = {
  keys: [MINE, THEIRS, ENDED],
  key_info: {
    [MINE]: { viewer: "partners", kind: "dynamic", state: "active", uses: 1, max_uses: 3, not_after: FAR, label: "DB for ACME", created_by: "e-me", created_at: 3, item_path: "db/creds/ro" },
    [THEIRS]: { viewer: "partners", kind: "static", state: "issued", uses: 0, max_uses: 1, not_after: FAR, label: "Someone else's", created_by: "e-other", created_at: 2, item_path: "secret/x" },
    [ENDED]: { viewer: "partners", kind: "static", state: "exhausted", uses: 1, max_uses: 1, not_after: FAR, label: "Old one", created_by: "e-me", created_at: 1, item_path: "secret/y" },
  },
};

function grant(id: string) {
  return {
    data: {
      id,
      viewer: "partners",
      viewer_epoch: 1,
      kind: "dynamic",
      item: { type: "dynamic_role", path: "db/creds/ro", field: null, version: null },
      label: "DB for ACME",
      state: "active",
      uses: 1,
      max_uses: 3,
      failures: 2,
      max_failures: 10,
      created_at: 3,
      not_after: FAR,
      claim_code_required: true,
      acknowledged_static_risk: false,
      created_by: "e-me",
      activated_at: 4,
      last_reveal_at: 5,
      ended_at: null,
      leases: [{ lease_id: "db/creds/ro/abc", use: 1, issued_at: 5, expires_at: FAR, state: "live", ended_at: null, failed_attempts: 0 }],
    },
    warnings: [],
  };
}

function backend(cmd: string, args?: Record<string, unknown>) {
  switch (cmd) {
    case "third_party_list_grants":
      return Promise.resolve(LIST);
    case "third_party_read_grant":
      return Promise.resolve(grant(args?.id as string));
    case "third_party_revoke_grant":
      return Promise.resolve({ ...grant(args?.id as string), warnings: [] });
    default:
      return Promise.reject(new Error(`unexpected ${cmd}`));
  }
}

function renderPage(entry = "/third-party-shares") {
  return render(
    <MemoryRouter initialEntries={[entry]}>
      <ToastProvider>
        <ThirdPartySharesPage />
      </ToastProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  mockInvoke.mockReset();
  mockInvoke.mockImplementation(backend);
  useAuthStore.setState({ token: "t", policies: ["default"], isAuthenticated: true, entityId: "e-me" });
  useNamespaceStore.setState({ active: "", namespaces: [""], loaded: true });
});

describe("ThirdPartySharesPage", () => {
  it("shows my live shares first, and everyone's or ended ones on request", async () => {
    const user = userEvent.setup();
    renderPage();
    expect(await screen.findByText("DB for ACME")).toBeInTheDocument();
    expect(screen.getByText("2 of 3")).toBeInTheDocument();
    expect(screen.queryByText("Someone else's")).not.toBeInTheDocument();
    expect(screen.queryByText("Old one")).not.toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("Owner"), "all");
    expect(await screen.findByText("Someone else's")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("State"), "ended");
    expect(await screen.findByText("Old one")).toBeInTheDocument();
    expect(screen.queryByText("DB for ACME")).not.toBeInTheDocument();
  });

  it("revokes a share by its id after confirmation", async () => {
    const user = userEvent.setup();
    renderPage();
    await screen.findByText("DB for ACME");
    await user.click(screen.getByRole("button", { name: "Revoke" }));
    expect(screen.getByText(/credentials created for it are revoked/i)).toBeInTheDocument();
    const buttons = screen.getAllByRole("button", { name: "Revoke" });
    await user.click(buttons[buttons.length - 1]);
    await waitFor(() => expect(mockInvoke).toHaveBeenCalledWith("third_party_revoke_grant", { id: MINE }));
  });

  it("opens the grant a notification links to", async () => {
    renderPage(`/third-party-shares?grant=${MINE}`);
    expect(await screen.findByText("Share details")).toBeInTheDocument();
    await waitFor(() => expect(mockInvoke).toHaveBeenCalledWith("third_party_read_grant", { id: MINE }));
    expect(await screen.findByText("db/creds/ro/abc")).toBeInTheDocument();
    expect(screen.getByText("2 of 10")).toBeInTheDocument();
    expect(screen.getByText("required")).toBeInTheDocument();
  });

  it("ignores a link parameter that is not a grant id", async () => {
    renderPage("/third-party-shares?grant=../../sys/raw");
    await screen.findByText("DB for ACME");
    expect(screen.queryByText("Share details")).not.toBeInTheDocument();
    expect(mockInvoke).not.toHaveBeenCalledWith("third_party_read_grant", expect.anything());
  });

  it("says when the engine is not mounted", async () => {
    mockInvoke.mockRejectedValue({ message: "Router mount not found." });
    renderPage();
    expect(await screen.findByText(/third-party sharing is not enabled/i)).toBeInTheDocument();
  });

  it("shows an offline share as counted by its viewer, and says what revoking it is worth", async () => {
    const user = userEvent.setup();
    const OFFLINE = "44444444-4444-4444-8444-444444444444";
    mockInvoke.mockImplementation((cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "third_party_list_grants") {
        return Promise.resolve({
          keys: [OFFLINE],
          key_info: {
            [OFFLINE]: { viewer: "partners", kind: "static", mode: "offline", state: "released", uses: null, max_uses: 2, not_after: FAR, label: "Sealed", created_by: "e-me", created_at: 9, item_path: "secret/z" },
          },
        });
      }
      if (cmd === "third_party_read_grant") {
        const g = grant(args?.id as string);
        return Promise.resolve({
          ...g,
          data: { ...g.data, kind: "static", mode: "offline", state: "released", uses: null, failures: null, leases: undefined },
        });
      }
      return backend(cmd, args);
    });
    renderPage();
    expect(await screen.findByText("Sealed")).toBeInTheDocument();
    expect(screen.getByText("offline")).toBeInTheDocument();
    expect(screen.getByText("counted by the viewer (max 2)")).toBeInTheDocument();
    expect(screen.getByText("released")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Details" }));
    expect(await screen.findByText(/secret left the vault in the token/i)).toBeInTheDocument();
    expect(screen.getByText("offline (sealed in the token)")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Close" }));

    await user.click(screen.getByRole("button", { name: "Revoke" }));
    expect(screen.getByText(/next revocation sync/i)).toBeInTheDocument();
  });
});

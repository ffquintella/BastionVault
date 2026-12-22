/**
 * Share viewers page (T614): enable a missing mount, register a viewer from
 * its `viewer-public.json` only after the out-of-band fingerprint check, and
 * disable one only by typing its name.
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

import { ThirdPartyViewersPage } from "./ThirdPartyViewersPage";

const VIEWERS = {
  keys: ["partners"],
  key_info: { partners: { fingerprint: "ab:cd", epoch: 2, disabled: false } },
};

function mounted(cmd: string) {
  switch (cmd) {
    case "third_party_list_viewers":
      return Promise.resolve(VIEWERS);
    case "third_party_signing_key":
      return Promise.resolve({
        data: { algorithm: "ml-dsa-65", public_key: "UFVC", fingerprint: "f1:f2", created_at: 1 },
        warnings: [],
      });
    case "third_party_register_viewer":
    case "third_party_disable_viewer":
    case "third_party_set_viewer_offline":
      return Promise.resolve({ data: {}, warnings: [] });
    default:
      return Promise.reject(new Error(`unexpected ${cmd}`));
  }
}

function renderPage() {
  return render(
    <MemoryRouter initialEntries={["/third-party-viewers"]}>
      <ToastProvider>
        <ThirdPartyViewersPage />
      </ToastProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  mockInvoke.mockReset();
  useAuthStore.setState({ token: "t", policies: ["root"], isAuthenticated: true });
  useNamespaceStore.setState({ active: "", namespaces: [""], loaded: true });
});

describe("ThirdPartyViewersPage", () => {
  it("offers to enable a missing mount, then lists viewers and the signing key", async () => {
    const user = userEvent.setup();
    let mountedYet = false;
    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === "third_party_enable_mount") {
        mountedYet = true;
        return Promise.resolve(undefined);
      }
      if (!mountedYet) return Promise.reject({ message: "Router mount not found." });
      return mounted(cmd);
    });
    renderPage();

    expect(await screen.findByText(/third-party sharing not enabled/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /enable third-party sharing/i }));
    expect(mockInvoke).toHaveBeenCalledWith("third_party_enable_mount", undefined);
    expect(await screen.findByText("partners")).toBeInTheDocument();
    expect(screen.getByText("f1:f2")).toBeInTheDocument();
  });

  it("registers a pasted viewer-public.json only after the fingerprint check", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation(mounted);
    renderPage();
    await screen.findByText("partners");

    await user.click(screen.getByRole("button", { name: "Register viewer" }));
    await user.type(screen.getByLabelText("Name"), "acme");
    const json = '{"fingerprint":" 01:02 ","kem_public_key":"S0VN","dsa_public_key":"RFNB"}';
    await user.click(screen.getByLabelText("viewer-public.json"));
    await user.paste(json);
    expect(screen.getByLabelText("Fingerprint")).toHaveValue(" 01:02 ");

    const register = screen.getByRole("button", { name: "Register" });
    expect(register).toBeDisabled();
    await user.click(screen.getByRole("checkbox"));
    expect(register).toBeEnabled();
    await user.click(register);

    await waitFor(() =>
      expect(mockInvoke).toHaveBeenCalledWith("third_party_register_viewer", {
        name: "acme",
        keys: { kem_public_key: "S0VN", dsa_public_key: "RFNB", fingerprint: "01:02" },
      }),
    );
  });

  it("disables a viewer only once its name is typed", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation(mounted);
    renderPage();
    await screen.findByText("partners");

    await user.click(screen.getByRole("button", { name: "Disable" }));
    expect(screen.getByText(/every live share sealed to it is revoked/i)).toBeInTheDocument();
    const buttons = screen.getAllByRole("button", { name: "Disable" });
    const confirm = buttons[buttons.length - 1];
    expect(confirm).toBeDisabled();
    await user.type(screen.getByPlaceholderText("partners"), "partners");
    expect(confirm).toBeEnabled();
    await user.click(confirm);
    await waitFor(() => expect(mockInvoke).toHaveBeenCalledWith("third_party_disable_viewer", { name: "partners" }));
  });

  it("stays out of child namespaces", () => {
    useNamespaceStore.setState({ active: "team", namespaces: ["", "team"], loaded: true });
    renderPage();
    expect(screen.getByText(/managed at the root namespace/i)).toBeInTheDocument();
    expect(mockInvoke).not.toHaveBeenCalled();
  });

  it("allows offline shares for a viewer only after the risk is shown", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation((cmd: string) =>
      cmd === "third_party_list_viewers"
        ? Promise.resolve({
            keys: ["partners"],
            key_info: { partners: { fingerprint: "ab:cd", epoch: 2, disabled: false, offline_allowed: false } },
          })
        : mounted(cmd),
    );
    renderPage();
    expect(await screen.findByText("off")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Allow offline" }));
    expect(screen.getByText(/carries the secret inside the token/)).toBeInTheDocument();
    expect(screen.getByText(/--allow-offline/)).toBeInTheDocument();
    expect(mockInvoke).not.toHaveBeenCalledWith("third_party_set_viewer_offline", expect.anything());
    const buttons = screen.getAllByRole("button", { name: "Allow offline" });
    await user.click(buttons[buttons.length - 1]);
    await waitFor(() =>
      expect(mockInvoke).toHaveBeenCalledWith("third_party_set_viewer_offline", { name: "partners", allowed: true }),
    );
  });
});

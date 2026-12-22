/**
 * "Share externally" dialog (T614): the static-risk acknowledgement gates a
 * static share, the request carries exactly the chosen limits, and the token
 * is shown once and kept nowhere but the dialog.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ShareExternallyModal } from "./ShareExternallyModal";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

const TOKEN = "bvs1.SEALED-TOKEN-VALUE";
const GRANT_ID = "0b6f6a1e-1111-4222-8333-944444444444";

function created(kind: "static" | "dynamic", path: string) {
  return {
    data: {
      id: GRANT_ID,
      viewer: "partners",
      viewer_epoch: 1,
      kind,
      item: { type: kind === "static" ? "kv" : "dynamic_role", path, field: null, version: null },
      label: "",
      state: "issued",
      uses: 0,
      max_uses: 3,
      failures: 0,
      max_failures: 10,
      created_at: 1,
      not_after: 2,
      claim_code_required: false,
      acknowledged_static_risk: kind === "static",
      created_by: "e-1",
      activated_at: null,
      last_reveal_at: null,
      ended_at: null,
      token: TOKEN,
    },
    warnings: kind === "static" ? ["Static passwords stay valid after this share ends."] : [],
  };
}

function backend(cmd: string, args?: Record<string, unknown>) {
  switch (cmd) {
    case "third_party_list_viewers":
      return Promise.resolve({
        keys: ["old", "partners"],
        key_info: {
          old: { fingerprint: "aa", epoch: 1, disabled: true },
          partners: { fingerprint: "bb", epoch: 1, disabled: false },
        },
      });
    case "third_party_create_grant": {
      const req = (args as { request: { kind: "static" | "dynamic"; item_path: string } }).request;
      return Promise.resolve(created(req.kind, req.item_path));
    }
    default:
      return Promise.reject(new Error(`unexpected ${cmd}`));
  }
}

const logSpies: ReturnType<typeof vi.spyOn>[] = [];

beforeEach(() => {
  mockInvoke.mockReset();
  mockInvoke.mockImplementation(backend);
  localStorage.clear();
  for (const m of ["log", "info", "warn", "error", "debug"] as const) {
    logSpies.push(vi.spyOn(console, m).mockImplementation(() => {}));
  }
});

afterEach(() => {
  for (const spy of logSpies) {
    for (const call of spy.mock.calls) expect(JSON.stringify(call)).not.toContain(TOKEN);
    spy.mockRestore();
  }
  logSpies.length = 0;
});

describe("ShareExternallyModal", () => {
  it("refuses a static share until the risk is acknowledged, then sends the chosen limits", async () => {
    const user = userEvent.setup();
    render(
      <ShareExternallyModal
        target={{ kind: "kv", path: "secret/team/db", fields: ["password", "user"], versioned: true }}
        onClose={() => {}}
      />,
    );

    // The only enabled viewer is preselected; the disabled one is not offered.
    await waitFor(() => expect(screen.getByLabelText("Share Viewer")).toHaveValue("partners"));
    expect(screen.queryByRole("option", { name: "old" })).not.toBeInTheDocument();
    await user.click(screen.getByLabelText(/static password/i));
    expect(screen.getByText(/Static passwords stay valid after this share ends/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Create share" }));
    expect(await screen.findByRole("alert", { name: "Problems" })).toHaveTextContent(/acknowledge/i);
    expect(mockInvoke).not.toHaveBeenCalledWith("third_party_create_grant", expect.anything());

    await user.selectOptions(screen.getByLabelText("Field"), "password");
    await user.clear(screen.getByLabelText("Reveals allowed"));
    await user.type(screen.getByLabelText("Reveals allowed"), "3");
    await user.clear(screen.getByLabelText("Expires after"));
    await user.type(screen.getByLabelText("Expires after"), "2");
    await user.selectOptions(screen.getByLabelText("Unit"), "hours");
    await user.type(screen.getByLabelText("Label"), "DB for ACME");
    await user.click(screen.getByRole("checkbox"));
    await user.click(screen.getByRole("button", { name: "Create share" }));

    await waitFor(() =>
      expect(mockInvoke).toHaveBeenCalledWith("third_party_create_grant", {
        request: {
          viewer: "partners",
          item_path: "secret/team/db",
          kind: "static",
          field: "password",
          version: null,
          max_uses: 3,
          ttl: 7_200,
          acknowledge_static_risk: true,
          label: "DB for ACME",
          claim_code: null,
          mode: "online",
          acknowledge_offline_risk: false,
        },
      }),
    );
    expect(await screen.findByDisplayValue(TOKEN)).toBeInTheDocument();
    expect(screen.getByText(/shown once/i)).toBeInTheDocument();
  });

  it("builds the link from the viewer address and keeps the token out of storage", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const onClose = vi.fn();
    render(<ShareExternallyModal target={{ kind: "dynamic", path: "db/creds/ro" }} onClose={onClose} />);

    await waitFor(() => expect(screen.getByLabelText("Share Viewer")).toHaveValue("partners"));
    expect(screen.getByLabelText(/static password/i)).toBeDisabled();
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
    await user.type(screen.getByLabelText(/viewer address/i), "https://share.example.com/");
    await user.click(screen.getByRole("button", { name: "Create share" }));

    await waitFor(() =>
      expect(mockInvoke).toHaveBeenCalledWith(
        "third_party_create_grant",
        expect.objectContaining({
          request: expect.objectContaining({ kind: "dynamic", item_path: "db/creds/ro", acknowledge_static_risk: false }),
        }),
      ),
    );
    expect(await screen.findByTestId("share-link")).toHaveTextContent(`https://share.example.com/s#${TOKEN}`);

    // Closing before the token was handed over asks first.
    await user.click(screen.getByRole("button", { name: "Done" }));
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByText(/cannot be shown again/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Copy link" }));
    expect(writeText).toHaveBeenCalledWith(`https://share.example.com/s#${TOKEN}`);
    await user.click(screen.getByRole("button", { name: "Done" }));
    expect(onClose).toHaveBeenCalled();

    // Only the (non-secret) viewer address was remembered.
    expect(localStorage.length).toBe(1);
    expect(localStorage.getItem("bv.thirdParty.viewerAddress.partners")).toBe("https://share.example.com");
    for (let i = 0; i < localStorage.length; i++) {
      expect(localStorage.getItem(localStorage.key(i)!)).not.toContain(TOKEN);
    }
    expect(sessionStorage.length).toBe(0);
  });

  it("offers offline only for a viewer that allows it, and only with its own acknowledgement", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation((cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "third_party_list_viewers") {
        return Promise.resolve({
          keys: ["partners"],
          key_info: { partners: { fingerprint: "bb", epoch: 1, disabled: false, offline_allowed: true } },
        });
      }
      if (cmd === "third_party_create_grant") {
        const req = (args as { request: { item_path: string; mode: string } }).request;
        const res = created("static", req.item_path);
        return Promise.resolve({ ...res, data: { ...res.data, mode: req.mode, state: "released", uses: null } });
      }
      return Promise.reject(new Error(`unexpected ${cmd}`));
    });
    render(
      <ShareExternallyModal
        target={{ kind: "kv", path: "secret/team/db", fields: ["password"], versioned: false }}
        onClose={() => {}}
      />,
    );
    await waitFor(() => expect(screen.getByLabelText("Share Viewer")).toHaveValue("partners"));
    expect(screen.getByLabelText(/offline share/i)).toBeInTheDocument();
    // A dynamic share is always online.
    await user.click(screen.getByLabelText(/dynamic credential/i));
    expect(screen.queryByLabelText(/offline share/i)).not.toBeInTheDocument();
    await user.click(screen.getByLabelText(/static password/i));
    await user.click(screen.getByLabelText(/this password stays valid/i));
    await user.type(screen.getByLabelText(/claim code/i), "orange-falcon-42");
    await user.click(screen.getByLabelText(/offline share/i));

    expect(screen.getByText(/carries the secret inside the token/)).toBeInTheDocument();
    expect(screen.getByLabelText(/claim code/i)).toBeDisabled();
    expect(screen.getByLabelText(/claim code/i)).toHaveValue("");
    await user.click(screen.getByRole("button", { name: "Create share" }));
    expect(await screen.findByRole("alert", { name: "Problems" })).toHaveTextContent(/alone enforces/i);
    expect(mockInvoke).not.toHaveBeenCalledWith("third_party_create_grant", expect.anything());

    await user.click(screen.getByLabelText(/the viewer alone enforces/i));
    await user.click(screen.getByRole("button", { name: "Create share" }));
    await waitFor(() =>
      expect(mockInvoke).toHaveBeenCalledWith(
        "third_party_create_grant",
        expect.objectContaining({
          request: expect.objectContaining({
            kind: "static",
            mode: "offline",
            acknowledge_offline_risk: true,
            acknowledge_static_risk: true,
            claim_code: null,
          }),
        }),
      ),
    );
    expect(await screen.findByText(/this token carries the secret itself/i)).toBeInTheDocument();
  });

  it("says when third-party sharing is not enabled", async () => {
    mockInvoke.mockRejectedValue({ message: "Router mount not found." });
    render(<ShareExternallyModal target={{ kind: "dynamic", path: "db/creds/ro" }} onClose={() => {}} />);
    expect(await screen.findByText(/not enabled on this vault/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create share" })).toBeDisabled();
  });
});

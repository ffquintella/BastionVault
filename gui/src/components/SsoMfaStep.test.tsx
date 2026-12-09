/**
 * The second step of an SSO sign-in the vault held for its second factor
 * (T590): TOTP, security key, and first-key enrollment.
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

import { SsoMfaStep } from "./SsoMfaStep";
import type { SsoMfaChallenge } from "../lib/api";

const CHALLENGE: SsoMfaChallenge = {
  mount: "oidc",
  mfaToken: "bvmfa_0123",
  factors: ["totp"],
  needsEnrollment: false,
  username: "felipe.quintella@fgv.br",
  expiresIn: 300,
};

function calls(cmd: string) {
  return mockInvoke.mock.calls.filter((c) => c[0] === cmd);
}

beforeEach(() => {
  mockInvoke.mockReset();
});

describe("SsoMfaStep", () => {
  it("finishes with a TOTP code and hands the token over", async () => {
    mockInvoke.mockResolvedValue({ token: "hvs.session", policies: ["default"] });
    const onDone = vi.fn();
    render(<SsoMfaStep challenge={CHALLENGE} onDone={onDone} onCancel={() => {}} />);

    expect(screen.getByText(/as felipe.quintella@fgv.br/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Use security key" })).toBeNull();
    await userEvent.type(screen.getByLabelText("Authenticator code"), "123456");
    await userEvent.click(screen.getByRole("button", { name: "Verify code" }));

    await waitFor(() => expect(onDone).toHaveBeenCalledWith("hvs.session", ["default"]));
    expect(calls("sso_mfa_totp")[0][1]).toEqual({ mount: "oidc", mfaToken: "bvmfa_0123", code: "123456" });
  });

  it("shows a refused code and stays on the step", async () => {
    mockInvoke.mockRejectedValue(new Error("invalid TOTP code"));
    const onDone = vi.fn();
    render(<SsoMfaStep challenge={CHALLENGE} onDone={onDone} onCancel={() => {}} />);
    await userEvent.type(screen.getByLabelText("Authenticator code"), "000000");
    await userEvent.click(screen.getByRole("button", { name: "Verify code" }));

    expect(await screen.findByText(/invalid TOTP code/)).toBeInTheDocument();
    expect(onDone).not.toHaveBeenCalled();
  });

  it("offers the security key first when both factors are available", async () => {
    mockInvoke.mockResolvedValue({ token: "hvs.key", policies: [] });
    const onDone = vi.fn();
    render(<SsoMfaStep challenge={{ ...CHALLENGE, factors: ["fido2", "totp"] }} onDone={onDone} onCancel={() => {}} />);

    await userEvent.click(screen.getByRole("button", { name: "Use security key" }));
    await waitFor(() => expect(onDone).toHaveBeenCalledWith("hvs.key", []));
    expect(calls("sso_mfa_fido2")[0][1]).toEqual({ mount: "oidc", mfaToken: "bvmfa_0123" });
    expect(screen.getByLabelText("Authenticator code")).toBeInTheDocument();
  });

  it("enrolls a first key, issues no token for it, then signs with it", async () => {
    mockInvoke.mockImplementation((cmd: string) =>
      Promise.resolve(
        cmd === "sso_mfa_enroll"
          ? { factors: ["fido2"], needsEnrollment: false }
          : { token: "hvs.enrolled", policies: ["default"] },
      ),
    );
    const onDone = vi.fn();
    render(
      <SsoMfaStep challenge={{ ...CHALLENGE, factors: [], needsEnrollment: true }} onDone={onDone} onCancel={() => {}} />,
    );

    expect(screen.queryByLabelText("Authenticator code")).toBeNull();
    await userEvent.type(screen.getByLabelText("Key name"), "YubiKey");
    await userEvent.click(screen.getByRole("button", { name: "Register security key" }));
    expect(await screen.findByRole("button", { name: "Use security key" })).toBeInTheDocument();
    expect(calls("sso_mfa_enroll")[0][1]).toEqual({ mount: "oidc", mfaToken: "bvmfa_0123", label: "YubiKey" });
    expect(onDone).not.toHaveBeenCalled();

    await userEvent.click(screen.getByRole("button", { name: "Use security key" }));
    await waitFor(() => expect(onDone).toHaveBeenCalledWith("hvs.enrolled", ["default"]));
  });

  it("cancels without calling the vault", async () => {
    const onCancel = vi.fn();
    render(<SsoMfaStep challenge={CHALLENGE} onDone={() => {}} onCancel={onCancel} />);
    await userEvent.click(screen.getByRole("button", { name: "Cancel sign-in" }));
    expect(onCancel).toHaveBeenCalled();
    expect(mockInvoke).not.toHaveBeenCalled();
  });
});

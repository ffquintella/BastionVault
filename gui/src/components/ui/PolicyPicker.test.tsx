/**
 * PolicyPicker (T571): the policy multi-select shared by the Edit SSO User
 * and Edit SSO Provider dialogs.
 */
import { useState } from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

import { PolicyPicker, policyPickerProblems, policyPickerValid } from "./PolicyPicker";

const POLICIES = ["default", "dev-read", "dev-write", "ops", "root"];

/** A host that owns the selection and shows validity, as the dialogs do. */
function Host({
  initial,
  saved,
  required,
}: {
  initial: string[];
  saved?: string[];
  required?: boolean;
}) {
  const [selected, setSelected] = useState(initial);
  const [valid, setValid] = useState(true);
  return (
    <>
      <PolicyPicker
        label="Policies"
        selected={selected}
        saved={saved}
        required={required}
        onChange={setSelected}
        onValidityChange={setValid}
      />
      <output data-testid="selected">{selected.join(",")}</output>
      <button type="button" disabled={!valid}>
        Save
      </button>
    </>
  );
}

function listed(policies: string[] = POLICIES) {
  mockInvoke.mockImplementation((cmd: string) =>
    cmd === "list_policies" ? Promise.resolve({ policies }) : Promise.resolve(null),
  );
}

const input = () => screen.getByRole("combobox");
const selectedText = () => screen.getByTestId("selected").textContent;
const save = () => screen.getByRole("button", { name: "Save" });

beforeEach(() => {
  mockInvoke.mockReset();
});

describe("PolicyPicker", () => {
  it("filters existing policies as you type, never offers root, and adds the clicked one", async () => {
    listed();
    render(<Host initial={[]} />);
    await waitFor(() => expect(input()).toBeEnabled());
    expect(mockInvoke.mock.calls.map((c) => c[0])).toEqual(["list_policies"]);

    await userEvent.type(input(), "dev");
    const options = screen.getAllByRole("option").map((o) => o.textContent);
    expect(options).toEqual(["dev-read", "dev-write"]);
    await userEvent.clear(input());
    await userEvent.type(input(), "r");
    expect(screen.getAllByRole("option").map((o) => o.textContent)).not.toContain("root");

    await userEvent.clear(input());
    await userEvent.type(input(), "dev");
    await userEvent.click(screen.getByRole("option", { name: "dev-write" }));
    expect(selectedText()).toBe("dev-write");
    expect(input()).toHaveValue("");
    expect(save()).toBeEnabled();
  });

  it("supports arrows, Enter on an exact name, and Backspace to remove the last chip", async () => {
    listed();
    render(<Host initial={["default"]} />);
    await waitFor(() => expect(input()).toBeEnabled());

    await userEvent.type(input(), "dev");
    await userEvent.keyboard("{ArrowDown}{ArrowDown}");
    expect(screen.getByRole("option", { name: "dev-write" })).toHaveAttribute("aria-selected", "true");
    await userEvent.keyboard("{ArrowUp}");
    expect(screen.getByRole("option", { name: "dev-read" })).toHaveAttribute("aria-selected", "true");
    await userEvent.keyboard("{Enter}");
    expect(selectedText()).toBe("default,dev-read");

    await userEvent.type(input(), "OPS{Enter}");
    expect(selectedText()).toBe("default,dev-read,ops");

    await userEvent.keyboard("{Backspace}");
    expect(selectedText()).toBe("default,dev-read");
    await userEvent.click(screen.getByRole("button", { name: "Remove default" }));
    expect(selectedText()).toBe("dev-read");
  });

  it("flags a typed name that is not a policy, adds nothing on Enter, and blocks saving", async () => {
    listed();
    render(<Host initial={["ops"]} />);
    await waitFor(() => expect(input()).toBeEnabled());

    // A prefix with suggestions is not added by Enter without a choice.
    await userEvent.type(input(), "dev{Enter}");
    expect(selectedText()).toBe("ops");
    expect(save()).toBeDisabled();

    await userEvent.clear(input());
    await userEvent.type(input(), "typo-policy{Enter}");
    expect(selectedText()).toBe("ops");
    expect(screen.getByText("“typo-policy” is not an existing policy.")).toBeInTheDocument();
    expect(input()).toHaveAttribute("aria-invalid", "true");
    expect(save()).toBeDisabled();

    await userEvent.clear(input());
    await waitFor(() => expect(save()).toBeEnabled());
  });

  it("keeps a saved policy that no longer exists, flagged, without blocking saving", async () => {
    listed(["default", "ops"]);
    render(<Host initial={["ops", "deleted-since"]} saved={["ops", "deleted-since"]} />);
    await waitFor(() => expect(input()).toBeEnabled());

    expect(screen.getByTestId("policy-chip-deleted-since")).toHaveAttribute("data-status", "stale");
    expect(screen.getByTestId("policy-chip-ops")).toHaveAttribute("data-status", "ok");
    expect(screen.getByText(/No longer an existing policy: deleted-since/)).toBeInTheDocument();
    expect(save()).toBeEnabled();
  });

  it("blocks saving on an unknown name that was never saved", async () => {
    listed(["default"]);
    render(<Host initial={["made-up"]} saved={[]} />);
    await waitFor(() => expect(input()).toBeEnabled());
    expect(screen.getByTestId("policy-chip-made-up")).toHaveAttribute("data-status", "invalid");
    expect(screen.getByText(/Not an existing policy: made-up/)).toBeInTheDocument();
    // Validity reaches the host through an effect, one commit after the chip
    // is flagged, so wait for it instead of asserting in the same tick.
    await waitFor(() => expect(save()).toBeDisabled());
    await userEvent.click(screen.getByRole("button", { name: "Remove made-up" }));
    await waitFor(() => expect(save()).toBeEnabled());
  });

  it("says so when the list cannot be loaded and accepts no free text", async () => {
    mockInvoke.mockImplementation((cmd: string) =>
      cmd === "list_policies"
        ? Promise.reject(new Error("HTTP 403: permission denied"))
        : Promise.resolve(null),
    );
    render(<Host initial={["ops"]} saved={["ops"]} />);
    expect(await screen.findByText(/Could not load the policy list: HTTP 403: permission denied/)).toBeInTheDocument();
    expect(input()).toBeDisabled();
    // The saved selection stays, unflagged: nothing can be judged unknown.
    expect(screen.getByTestId("policy-chip-ops")).toHaveAttribute("data-status", "ok");
    expect(save()).toBeEnabled();

    listed();
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(input()).toBeEnabled());
    expect(screen.queryByText(/Could not load the policy list/)).toBeNull();
  });

  it("enforces at least one policy when required", async () => {
    listed();
    render(<Host initial={["ops"]} required />);
    await waitFor(() => expect(input()).toBeEnabled());
    await userEvent.click(screen.getByRole("button", { name: "Remove ops" }));
    expect(screen.getByText("At least one policy is required.")).toBeInTheDocument();
    expect(save()).toBeDisabled();
  });

  it("Escape closes the suggestions without bubbling to a dialog", async () => {
    listed();
    const onDocEscape = vi.fn();
    document.addEventListener("keydown", onDocEscape);
    render(<Host initial={[]} />);
    await waitFor(() => expect(input()).toBeEnabled());
    await userEvent.type(input(), "dev");
    expect(screen.getAllByRole("option")).toHaveLength(2);
    await userEvent.keyboard("{Escape}");
    expect(screen.queryAllByRole("option")).toHaveLength(0);
    expect(onDocEscape.mock.calls.filter((c) => (c[0] as KeyboardEvent).key === "Escape")).toHaveLength(0);
    document.removeEventListener("keydown", onDocEscape);
  });
});

describe("policyPickerProblems", () => {
  it("judges nothing unknown while the list is not loaded", () => {
    const p = policyPickerProblems(["x"], [], null, "", false);
    expect(p.invalid).toEqual([]);
    expect(policyPickerValid(p)).toBe(true);
  });

  it("treats any text left in the field as blocking", () => {
    expect(policyPickerProblems([], [], ["ops"], "ops", false).pending).toMatch(/Press Enter/);
    expect(policyPickerProblems(["ops"], [], ["ops"], "OPS", false).pending).toMatch(/already added/);
    expect(policyPickerValid(policyPickerProblems([], [], ["ops"], "  ", false))).toBe(true);
  });
});

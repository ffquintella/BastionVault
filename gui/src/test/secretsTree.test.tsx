/**
 * Secrets page: collapsible folder tree, owner/sharing indicators, tags and
 * the search box that matches names and tags.
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { ToastProvider } from "../components/ui/Toast";
import { useNamespaceStore } from "../stores/namespaceStore";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...a: unknown[]) => mockInvoke(...a) }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: () => Promise.resolve(() => {}),
  emit: () => Promise.resolve(),
}));

import { SecretsPage } from "../routes/SecretsPage";

const TREE: Record<string, string[]> = {
  "secret/": ["docker/", "jira/", "solo"],
  "secret/docker/": ["registry", "hub"],
  "secret/jira/": ["token"],
};
const TAGS: Record<string, string[]> = { "secret/jira/token": ["ci", "atlassian"], "secret/solo": [] };
const SHARES: Record<string, number> = { "secret/solo": 2 };
let writtenTags: string[] | null = null;

function mockVault() {
  writtenTags = null;
  mockInvoke.mockImplementation((cmd: string, args?: { path?: string; tags?: string[]; targetPath?: string }) => {
    switch (cmd) {
      case "list_mounts":
        return Promise.resolve([{ path: "secret/", mount_type: "kv-v2", description: "" }]);
      case "list_secrets":
        return Promise.resolve({ keys: TREE[args?.path ?? ""] ?? [] });
      case "read_secret":
        return Promise.resolve({ data: { f: "v" }, available_envs: [] });
      case "read_kv_v2_engine_config":
        return Promise.resolve({ environments: [] });
      case "get_kv_owner":
        return Promise.resolve({ owned: args?.path === "secret/solo", entity_id: "other" });
      case "list_shares_for_target":
        return Promise.resolve(new Array(SHARES[args?.targetPath ?? ""] ?? 0).fill({}));
      case "read_secret_tags":
        return Promise.resolve(writtenTags ?? TAGS[args?.path ?? ""] ?? []);
      case "write_secret_tags":
        writtenTags = args?.tags ?? [];
        return Promise.resolve(null);
      case "list_asset_groups":
        return Promise.resolve({ groups: [] });
      default:
        return Promise.resolve(null);
    }
  });
}

function renderPage() {
  render(
    <MemoryRouter>
      <ToastProvider>
        <SecretsPage />
      </ToastProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  mockInvoke.mockReset();
  useNamespaceStore.setState({ namespaces: [""], active: "", loaded: true });
  mockVault();
});

describe("Secrets page: tree", () => {
  it("opens and closes folders in place, loading children on first open", async () => {
    renderPage();
    const docker = await screen.findByRole("treeitem", { name: /docker/ });
    expect(docker).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByText("registry")).toBeNull();

    await userEvent.click(docker);
    expect(await screen.findByText("registry")).toBeInTheDocument();
    expect(docker).toHaveAttribute("aria-expanded", "true");

    await userEvent.click(docker);
    expect(screen.queryByText("registry")).toBeNull();
    // Re-opening does not list the folder again.
    await userEvent.click(docker);
    const listed = mockInvoke.mock.calls.filter((c) => c[0] === "list_secrets" && c[1].path === "secret/docker/");
    expect(listed).toHaveLength(1);
  });

  it("shows share and owner indicators on secrets", async () => {
    renderPage();
    await screen.findByText("solo");
    await waitFor(() => expect(screen.getByLabelText("Shared")).toBeInTheDocument());
    expect(screen.getByLabelText("Owned by another user")).toBeInTheDocument();
  });
});

describe("Secrets page: search and tags", () => {
  it("finds a secret inside a closed folder by name", async () => {
    renderPage();
    await screen.findByText("docker");
    await userEvent.type(screen.getByLabelText("Search secrets"), "regis");
    expect(await screen.findByText("registry")).toBeInTheDocument();
    expect(screen.queryByText("hub")).toBeNull();
    expect(screen.queryByText("solo")).toBeNull();
  });

  it("finds a secret by tag", async () => {
    renderPage();
    await screen.findByText("docker");
    await userEvent.type(screen.getByLabelText("Search secrets"), "atlass");
    expect(await screen.findByText("token")).toBeInTheDocument();
    expect(screen.queryByText("registry")).toBeNull();
  });

  it("says so when nothing matches", async () => {
    renderPage();
    await screen.findByText("docker");
    await userEvent.type(screen.getByLabelText("Search secrets"), "zzzz");
    expect(await screen.findByText("No matching secrets")).toBeInTheDocument();
  });

  it("adds a tag to the selected secret and writes the whole list", async () => {
    renderPage();
    await userEvent.click(await screen.findByText("solo"));
    const box = await screen.findByLabelText("Add tag");
    await userEvent.type(box, " Prod {enter}");
    await waitFor(() => expect(writtenTags).toEqual(["prod"]));
    expect((await screen.findAllByText("prod")).length).toBeGreaterThanOrEqual(2); // detail chip + tree row
  });
});

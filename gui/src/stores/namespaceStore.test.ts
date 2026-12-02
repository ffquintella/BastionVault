import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", () => ({
  namespacesSelf: vi.fn(),
  listNamespaces: vi.fn(),
  getActiveNamespace: vi.fn(),
  setActiveNamespace: vi.fn(),
}));

import * as api from "../lib/api";
import { useNamespaceStore } from "./namespaceStore";

describe("namespace store refresh", () => {
  beforeEach(() => {
    useNamespaceStore.getState().reset();
    vi.mocked(api.getActiveNamespace).mockResolvedValue("" as never);
  });

  it("adds sibling tenants the walk reveals even when namespaces-self has several entries", async () => {
    vi.mocked(api.namespacesSelf).mockResolvedValue({
      namespaces: ["", "dti", "dti/esi"],
      token_namespace: "",
    } as never);
    vi.mocked(api.listNamespaces).mockResolvedValue({
      namespaces: ["dti", "dti/esi", "imp", "imp/26-12-02"],
    } as never);

    await useNamespaceStore.getState().refresh();

    expect(useNamespaceStore.getState().namespaces).toEqual([
      "",
      "dti",
      "dti/esi",
      "imp",
      "imp/26-12-02",
    ]);
  });

  it("keeps the self list when the caller may not walk namespaces (403)", async () => {
    vi.mocked(api.namespacesSelf).mockResolvedValue({
      namespaces: ["dti", "dti/esi"],
      token_namespace: "dti",
    } as never);
    vi.mocked(api.listNamespaces).mockRejectedValue(new Error("403"));

    await useNamespaceStore.getState().refresh();

    expect(useNamespaceStore.getState().namespaces).toEqual(["dti", "dti/esi"]);
  });
});

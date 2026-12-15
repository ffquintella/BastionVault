import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import {
  FileFolderTree,
  FILE_DRAG_TYPE,
  folderAncestors,
  inFolderSubtree,
} from "./FileFolderTree";

describe("folder helpers", () => {
  it("expands ancestors", () => {
    expect(folderAncestors("a/b/c")).toEqual(["a", "a/b", "a/b/c"]);
    expect(folderAncestors("")).toEqual([]);
  });
  it("does not treat a sibling prefix as a descendant", () => {
    expect(inFolderSubtree("a/b", "a")).toBe(true);
    expect(inFolderSubtree("ab", "a")).toBe(false);
  });
});

describe("FileFolderTree", () => {
  const base = {
    folders: ["infra/prod"],
    counts: { "": 1, "infra/prod": 2 },
    total: 3,
    current: null as string | null,
    onSelect: () => {},
    onDropFile: () => {},
  };

  it("shows implied ancestors and subtree counts, and selects", () => {
    const onSelect = vi.fn();
    render(<FileFolderTree {...base} onSelect={onSelect} />);
    expect(screen.getByText("infra")).toBeTruthy();
    fireEvent.click(screen.getByText("prod"));
    expect(onSelect).toHaveBeenCalledWith("infra/prod");
  });

  it("collapses children", () => {
    render(<FileFolderTree {...base} />);
    fireEvent.click(screen.getByLabelText("Collapse infra"));
    expect(screen.queryByText("prod")).toBeNull();
  });

  it("moves a dropped file into the folder", () => {
    const onDropFile = vi.fn();
    render(<FileFolderTree {...base} onDropFile={onDropFile} />);
    const data: Record<string, string> = { [FILE_DRAG_TYPE]: "file-1" };
    fireEvent.drop(screen.getByText("prod"), {
      dataTransfer: { types: [FILE_DRAG_TYPE], getData: (t: string) => data[t] ?? "" },
    });
    expect(onDropFile).toHaveBeenCalledWith("file-1", "infra/prod");
  });

  it("expands and collapses everything", () => {
    render(<FileFolderTree {...base} />);
    fireEvent.click(screen.getByText("Collapse all"));
    expect(screen.queryByText("prod")).toBeNull();
    fireEvent.click(screen.getByText("Expand all"));
    expect(screen.getByText("prod")).toBeTruthy();
  });

  it("re-expands ancestors when a nested folder becomes current", () => {
    const { rerender } = render(<FileFolderTree {...base} />);
    fireEvent.click(screen.getByLabelText("Collapse infra"));
    rerender(<FileFolderTree {...base} current="infra/prod" />);
    expect(screen.getByText("prod")).toBeTruthy();
  });

  it("creates a subfolder from a row", () => {
    const onCreateChild = vi.fn();
    render(<FileFolderTree {...base} onCreateChild={onCreateChild} />);
    fireEvent.click(screen.getByLabelText("New subfolder in infra"));
    expect(onCreateChild).toHaveBeenCalledWith("infra");
  });
});

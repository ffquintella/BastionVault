import { describe, it, expect, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { MCP_ENABLED_KEY, readMcpEnabled, withMcpEnabled } from "../lib/mcpAccess";
import { McpAccessSummary, McpAccessToggle } from "../components/McpAccessToggle";
import { blankSqlProfile, readSqlProfile, serializeSqlProfile } from "../lib/sqlProfile";

// features/mcp-sql.md §3: the resource tier is a strict boolean, absent = deny.
describe("mcp_enabled on the resource form", () => {
  it("reads absent, null and false as not allowed, and only true as allowed", () => {
    expect(readMcpEnabled({})).toEqual({ enabled: false });
    expect(readMcpEnabled({ mcp_enabled: null })).toEqual({ enabled: false });
    expect(readMcpEnabled({ mcp_enabled: false })).toEqual({ enabled: false });
    expect(readMcpEnabled({ mcp_enabled: true })).toEqual({ enabled: true });
  });

  it("reports a stored value that is not a boolean instead of guessing", () => {
    for (const bad of ["true", "yes", 1, {}]) {
      const state = readMcpEnabled({ mcp_enabled: bad });
      expect(state.enabled).toBe(false);
      expect(state.problem).toMatch(/not true or false/);
    }
  });

  it("writes the boolean true when on and removes the key when off", () => {
    const record: Record<string, unknown> = { name: "orders-db", type: "database" };
    const on = withMcpEnabled(record, true);
    expect(on[MCP_ENABLED_KEY]).toBe(true);
    expect(typeof on[MCP_ENABLED_KEY]).toBe("boolean");
    const off = withMcpEnabled(on, false);
    expect(MCP_ENABLED_KEY in off).toBe(false);
    expect(off).toEqual({ name: "orders-db", type: "database" });
    // A malformed stored value is replaced, never kept.
    expect(withMcpEnabled({ mcp_enabled: "true" }, true)).toEqual({ mcp_enabled: true });
  });

  it("renders the switch off by default and reports each toggle", () => {
    const onChange = vi.fn();
    const { rerender } = render(<McpAccessToggle meta={{ type: "database" }} onChange={onChange} />);
    const box = screen.getByRole("checkbox", { name: /Allow AI assistants \(MCP\)/ });
    expect((box as HTMLInputElement).checked).toBe(false);
    fireEvent.click(box);
    expect(onChange).toHaveBeenLastCalledWith(true);
    rerender(<McpAccessToggle meta={{ type: "database", mcp_enabled: true }} onChange={onChange} />);
    expect((screen.getByRole("checkbox") as HTMLInputElement).checked).toBe(true);
    fireEvent.click(screen.getByRole("checkbox"));
    expect(onChange).toHaveBeenLastCalledWith(false);
  });

  it("shows a malformed value as a problem, and the summary as refused", () => {
    render(
      <>
        <McpAccessToggle meta={{ mcp_enabled: "true" }} onChange={() => {}} />
        <McpAccessSummary meta={{ mcp_enabled: "true" }} />
      </>,
    );
    expect(screen.getByTestId("resource-mcp-enabled-problem").textContent).toMatch(/refuses every AI-assistant call/);
    expect(screen.getByTestId("resource-mcp-summary").textContent).toMatch(/Invalid value/);
  });

  it("summarizes the stored value outside edit mode", () => {
    const { rerender } = render(<McpAccessSummary meta={{}} />);
    expect(screen.getByTestId("resource-mcp-summary").textContent).toMatch(/Not allowed/);
    rerender(<McpAccessSummary meta={{ mcp_enabled: true }} />);
    expect(screen.getByTestId("resource-mcp-summary").textContent).toMatch(/Allowed/);
  });
});

describe("agent_access on an sql profile", () => {
  it("is written only when on, as the string allow", () => {
    const off = serializeSqlProfile({ ...blankSqlProfile("ro-login"), id: "ro" });
    expect("agent_access" in off).toBe(false);
    const on = serializeSqlProfile({ ...blankSqlProfile("ro-login"), id: "ro", agentAccess: true });
    expect(on["agent_access"]).toBe("allow");
  });

  it("is read strictly, like the server's parser", () => {
    const stored = serializeSqlProfile({ ...blankSqlProfile("ro-login"), id: "ro", agentAccess: true });
    const read = readSqlProfile(stored, "postgresql");
    expect(read.problems).toEqual([]);
    expect(read.form.agentAccess).toBe(true);
    const denied = readSqlProfile({ ...stored, agent_access: "deny" }, "postgresql");
    expect(denied.problems).toEqual([]);
    expect(denied.form.agentAccess).toBe(false);
    const bad = readSqlProfile({ ...stored, agent_access: "ALLOW" }, "postgresql");
    expect(bad.problems.join(" ")).toMatch(/agent_access/);
    expect(bad.form.agentAccess).toBe(false);
  });
});

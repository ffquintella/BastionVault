/**
 * The resource tier of the MCP opt-ins (features/mcp-sql.md §3): a record's
 * `mcp_enabled`, a strict JSON boolean read for every brokered-session
 * protocol. Absent means "not allowed"; the server stores nothing else.
 */

export const MCP_ENABLED_KEY = "mcp_enabled";

export interface McpEnabledState {
  /** What the switch shows. */
  enabled: boolean;
  /** Set when the stored value is not a boolean: shown, never repaired. */
  problem?: string;
}

/** Read `mcp_enabled` off a stored resource record. */
export function readMcpEnabled(meta: Record<string, unknown>): McpEnabledState {
  const v = meta[MCP_ENABLED_KEY];
  if (v === undefined || v === null || v === false) return { enabled: false };
  if (v === true) return { enabled: true };
  return {
    enabled: false,
    problem: `the stored value ${JSON.stringify(v)} is not true or false, so the server refuses every AI-assistant call on this resource`,
  };
}

/** The record with the switch applied: `true` when on, the key removed
 *  (absent = not allowed) when off. Never writes a string. */
export function withMcpEnabled<T extends Record<string, unknown>>(meta: T, enabled: boolean): T {
  const next: Record<string, unknown> = { ...meta };
  if (enabled) next[MCP_ENABLED_KEY] = true;
  else delete next[MCP_ENABLED_KEY];
  return next as T;
}

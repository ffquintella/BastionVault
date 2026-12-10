import { readMcpEnabled } from "../lib/mcpAccess";

/**
 * The resource form's "Allow AI assistants (MCP)" switch: the resource tier
 * of the agent opt-ins (features/mcp-sql.md §3). `onChange(true)` asks for
 * `mcp_enabled: true`; `onChange(false)` for the key's removal.
 */
export function McpAccessToggle({
  meta,
  onChange,
  disabled,
}: {
  meta: Record<string, unknown>;
  onChange: (enabled: boolean) => void;
  disabled?: boolean;
}) {
  const state = readMcpEnabled(meta);
  return (
    <div className="space-y-1">
      <label className="flex items-start gap-2 text-sm" data-testid="resource-mcp-enabled">
        <input
          type="checkbox"
          className="mt-0.5"
          checked={state.enabled}
          disabled={disabled}
          onChange={(e) => onChange(e.target.checked)}
        />
        <span className="min-w-0">
          <span className="font-medium">Allow AI assistants (MCP)</span>
          <span className="block text-xs text-[var(--color-text-muted)]">
            Lets a paired AI assistant use this resource through brokered sessions (SSH commands, web
            pages, SQL). Every call still needs the resource type&rsquo;s <em>MCP agent sessions</em> set to
            Allow, a connection profile with agent access, the assistant paired with brokered sessions, and
            your confirmation of each call. Off by default.
          </span>
        </span>
      </label>
      {state.problem && (
        <p role="alert" className="text-xs text-[var(--color-danger)] min-w-0 break-words" data-testid="resource-mcp-enabled-problem">
          {state.problem}. Saving the switch replaces it.
        </p>
      )}
    </div>
  );
}

/** The read-only line the resource card shows outside edit mode. */
export function McpAccessSummary({ meta }: { meta: Record<string, unknown> }) {
  const state = readMcpEnabled(meta);
  const label = state.problem ? "Invalid value (refused)" : state.enabled ? "Allowed" : "Not allowed";
  return (
    <div data-testid="resource-mcp-summary">
      <span className="text-[var(--color-text-muted)] text-xs">AI assistants (MCP)</span>
      <p className="text-sm">{label}</p>
    </div>
  );
}

# Feature: MCP SQL — confirmed SQL on database resources for MCP clients, run as the operator

**Status: In progress (T592).** Written 2026-12-10 against the tree at 0.54.1
(`d0b5d5ee`). Built the same day (see "As built" under Current State); not yet
run against a registered `dbms-management` on a real database. The owner's decisions are recorded inline as "Decided by the
owner (brief, 2026-12-10)". Every "today" statement was verified by reading the
code on that date and carries a file reference. Builds on
[MCP Brokered Sessions](mcp-brokered-sessions.md) (S111, T136/T137),
[SQL Browser](sql-browser.md) (S109) and [MCP Access](mcp-access.md) (S26).

## Summary

A paired MCP client (an AI agent) asks BastionVault to run **one SQL text** on a
`database` resource. The vault runs it through the `dbms-management` process
plugin, **as the operator who confirmed the call**, and returns bounded,
sanitized, untrusted-marked rows. Read and write: anything the operator's
`sql_*` privileges and the profile's login allow.

| Tool | What the agent sends | What the agent gets |
|---|---|---|
| `bv_resource_sql_query` | resource, `sql` profile, one SQL text, optional `timeout_secs` | per-statement outcomes, column names, capped rows, truncation flags |

The name follows the brokered-session pattern `bv_resource_<protocol>_<verb>`
(`bv_resource_ssh_exec`, `bv_resource_web_fetch`, `bv_resource_rdp_act`).

**One call, one plugin session.** Each call opens a plugin SQL session, runs
the text once, reads its pages, and closes the session (rolling back anything
left open). There is no session handle and no transaction that spans calls.

**Invariants that no setting changes** (inherited from
[mcp-brokered-sessions.md §9](mcp-brokered-sessions.md)):

- **A human confirms every call**, shown the exact SQL text. No grant, mode,
  allow-list or "allow for N minutes" skips it. The desktop app's 10-minute
  per-resource allowance of T473 is **neither offered nor honoured** for the
  `sql` protocol (the prompter never builds an allowance key for it). The
  vault cannot see a dialog happen; what it does verify is a fresh operator
  delegation ticket (§5) for every call, minted with the operator's own
  session.
- **Network-mode MCP apps never run SQL** (`bv_resource_sql_query` is
  open-world; `sys/mcp/apps` refuses it).
- **The agent never completes MFA and never holds the operator's identity.**
- **The database login never leaves the server**: the host releases it to the
  plugin only (sql-browser.md §5.4); nothing returns it to the vault's agent
  path, the gatekeeper or the model.

## This changes a stated rule — narrowly

`features/mcp-brokered-sessions.md` §1 and §3 decided that an MCP token stays
entity-less and that `McpBinding.operator` has exactly two readers: audit and
the MFA ticket redemption ("It is never consulted by ACL evaluation, share
resolution, ownership, templating or the connect gate").

The SQL browser cannot run without an identity-backed caller: the plugin binds
every session to the caller's `entity_id` and refuses a caller without one
(`plugins-ext/bastion-plugin-dbms-management/src/api.rs:99-106`), and its
privilege checks are `PolicyGate::sql_privileges` against the caller's token
policies, templated on the caller's identity, with shares resolved against the
caller's entity (`crates/bv-kernel/src/modules/policy/sql_privileges.rs:56-87`).

**Decided by the owner (brief, 2026-12-10):** execution goes through the plugin
acting as the confirming operator, so the classifier, the `sql_*` privileges,
MFA and the plugin's audit are reused; the change to the rule is to be narrow.
This spec makes it exactly this narrow:

| Property | Rule |
|---|---|
| **Where** | Only `resources/v2/connect/agent/sql/query`, only for the plugin invocations of that one call. The MCP token itself never gains an entity; every other tool, route, share check and connect gate is unchanged. |
| **What authority** | The **operator principal narrowed to the pairing**: the MCP token's own policies (a subset of the operator's, `crates/bv-kernel/src/modules/auth/token_store.rs:1244-1251`) plus the operator's identity (`entity_id`, username, login mount) from `McpBinding.operator`. Never more than the operator holds, never more than the pairing was given. |
| **Per call** | A vault-verified **operator delegation ticket** (§5), minted with the operator's own session after the operator confirmed, bound to (operator, namespace, resource, profile, pairing, tool, arguments hash), 60 s, single use, delete-before-validate — the MFA ticket's construction (`crates/bv-engine-resource/src/connect_mfa.rs:333-394`), in a store of its own. |
| **Used for** | The SQL privilege decisions the plugin's host calls make (`resource_sql_target`, `resource_sql_authorize`, `resource_sql_credential`, `connect_ticket_redeem`), and the plugin session's owner. |
| **Audited** | `connect.agent.sql.query` names the MCP client, the pairing **and** the operator; the plugin's own events are actor-stamped with the operator; the delegation's mint is `connect.agent.sql.delegated`. |

**Rejected alternatives:**

- *The operator's live parent token* (the MCP token's `parent`). It would apply
  the operator's full policy set, ignoring a pairing narrowed to fewer
  policies.
- *Stamping `entity_id` on MCP tokens.* Rejected again for the reason
  mcp-brokered-sessions.md §1 gives: every share and ownership would become a
  grant for every tool.
- *Trusting the gatekeeper's asserted confirmation alone.* The confirmation is
  asserted, not verified (mcp-brokered-sessions.md §3 step 3). Lending an
  identity needs a vault-verified artifact minted by that identity.
- *An embedded vault-side SQL driver* (rejected by the owner): it would
  duplicate the classifier and its privilege mapping outside the plugin.

## Security model

### New relative to SSH and web

| Threat | What bounds it |
|---|---|
| **Shares and ownership now reach an agent** — a `sql_*` share to the operator's entity authorizes the agent's statement | Accepted by the owner. Only on this route, only for a confirmed call carrying a delegation ticket minted by that same operator for that exact text. The pairing's policies still bound the templated and shared rules (a share applies only through a policy rule with `scopes = ["shared"]`). |
| **Destructive SQL** (`DELETE`, `DROP`, `UPDATE` without `WHERE`) | The operator sees the exact text before it runs; the tool is `destructiveHint: true`; the plugin's classifier and the operator's `sql_*` privileges decide each statement; under `database-first` enforcement a read-only grant is served by a read-only login (sql-browser.md §5.2). A confirmed harmful statement still runs: confirmation shows the bytes, it cannot make the operator read them. |
| **Exfiltration of query results** | Results reach the model. The lethal-trifecta analysis of mcp-brokered-sessions.md applies unchanged; per-call confirmation is the compensating control. |
| **Prompt injection from cell values** | Cells, column names and database messages are untrusted: sanitized, capped and wrapped in the constant untrusted preamble (`bv_mcp::untrusted`). |
| **The login in a result** (`SELECT current_setting(...)`, an error echoing the DSN) | The handler reads the profile's login only to build a scrubber; every string the plugin returns is scrubbed for it before shaping and before the transcript (§8). The login itself goes host → plugin only. |
| **A stolen delegation ticket** | It never reaches the agent: gatekeeper → vault in `_meta`, wiped after the relay, never echoed. It is bound to the exact call and the operator, lives 60 s, and is burnt on first read. It cannot stand in for an MFA ticket: different store, different key prefix, different record type. |

### Does NOT protect against

- **What the confirmed statement does to the data.** Mitigation is the
  profile's login: give agent-enabled profiles a narrow database role and keep
  `database-first` enforcement.
- **The operator approving without reading.** Unchanged.
- **A compromised vault or plugin process.** Either holds the login for the
  session's life (sql-browser.md §Security Considerations).

## Current State

**As built (2026-12-10).** The design below is implemented:

- `mcp_enabled` and the `sql` arm of the static requirements in
  `crates/bv-engine-resource/src/agent_access.rs`; `agent_access` admitted by
  the strict `sql` profile parser (`sql_profile.rs`).
- The routes in `crates/bv-engine-resource/src/agent_sql/` (`mod.rs` the
  handlers and events, `delegation.rs` the ticket store, `query.rs` steps 4-9
  and the shaping, `runner.rs` the seam); the shared session half in
  `agent_session.rs` is now compiled in every async build.
- The runner in `src/plugins/agent_sql.rs`, the nonce in
  `src/plugins/invocation.rs` and its redemption in `src/plugins/sql_host.rs`.
- The tool in `crates/bv-mcp` (catalogue, dispatcher, `_meta` relay,
  gatekeeper delegation), the hosts' `VaultLink::agent_sql_delegate`, the
  dialog and terminal wording, and the GUI switches.
- `TranscriptBody::Sql` in `crates/bv-kernel-api/src/mcp_transcripts.rs`.

What existed before and is reused:

- **Agent session substrate.** The dispatch/binding/confirmation checks, the
  switches, the operator MFA ticket redemption, the limiter, revocation and
  transcripts (`crates/bv-engine-resource/src/agent_session.rs`,
  `crates/bv-kernel-api/src/mcp_transcripts.rs`). The executor half is
  compiled only with `mcp_sessions_ssh` or `mcp_sessions_web`
  (`agent_session.rs:321-326`).
- **Agent opt-ins.** `connect.agent_sessions_max` on the type and
  `agent_access` on the profile, strict, deny when absent
  (`crates/bv-engine-resource/src/agent_access.rs`). An `sql` profile parses
  strictly and has no `agent_access` key today: `PROFILE_KEYS`
  (`crates/bv-engine-resource/src/sql_profile.rs:376`) would refuse one.
- **Catalogue.** Static, append-only, hashed; open-world tools are reserved by
  name in Tier 0 (`MCP_OPEN_WORLD_TOOLS`, `crates/bv-logical/src/auth.rs:416`).
- **Gatekeeper.** Builds `SessionCall` with `dispatcher::session_call`, asks
  `connect/mfa/begin` as the operator, shows the detail, runs
  `connect/mfa/verify` bound to the call, relays `_meta`
  (`crates/bv-mcp/src/local/server.rs:695-784`). `VaultLink` has default
  methods that refuse, so a host that cannot ask fails closed
  (`crates/bv-mcp/src/local/link.rs:97-154`).
- **Plugin host.** A plugin invocation can carry a host-built
  `InvocationCaller` (`src/plugins/invocation.rs:13-36`); `invoke_record`
  runs any runtime with it (`src/plugins/logical_backend.rs:95-140`), and the
  notification dispatcher already invokes a plugin without a mount
  (`logical_backend.rs:405-441`). The caller-bound host calls evaluate the
  caller's request (`src/plugins/sql_host.rs:386-402`).
- **The plugin's session API** (`plugins-ext/bastion-plugin-dbms-management/src/lib.rs:190-258`):
  `POST v2/sessions {resource, profile, mfa_ticket?}` opens (redeeming the MFA
  ticket through the host, then releasing the login, `session.rs:365-421`);
  `POST v2/sessions/<id>/execute {sql}` classifies, authorizes and starts a run
  (`session.rs:645-709`), answering `refused` or `step_up_required` without
  running anything; `GET …/runs/<run>` pages (`run.rs:279-318`);
  `DELETE v2/sessions/<id>` closes and rolls back (`session.rs:1388`). Sessions
  are owner-bound (entity, namespace, login mount and name) and long-lived in
  the supervised process.

## Design

### 1. Decisions at a glance

| Question | Decision | Rejected |
|---|---|---|
| Tool | `bv_resource_sql_query`, appended to the catalogue | A family of open/execute/page/close tools: a model-held session handle (mcp-brokered-sessions.md §1) |
| Executor | The `dbms-management` plugin, invoked by the vault host without a mount, with a host-built caller | An embedded driver (owner); routing a sub-request through the plugin's mount (the mount path is the operator's choice and the router would skip the mount ACL anyway) |
| Identity | Operator principal narrowed to the pairing, per call, proven by a delegation ticket | See "Rejected alternatives" above |
| Session lifecycle | Open, execute, page, close inside one call; close always attempted | Reusing a plugin session across calls (a handle, and a transaction spanning confirmations) |
| MFA (`sql.require_mfa`) | The operator's existing agent MFA ticket, bound to the call, redeemed by the vault handler; the plugin's own gate is satisfied by a **host-held one-time nonce** for that one invocation (§6) | A human (unbound) ticket handed to the plugin: not bound to the statement, valid 120 s |
| Per-action step-up (`sql.step_up`) | **Refused** with `mcp_sql_step_up_unsupported`; nothing runs | Asking the operator for a second ceremony mid-call: the action is only known after classification |
| Resource opt-in | New `mcp_enabled` on the resource record, strict boolean, absent = deny, read for **every** brokered-session protocol (§3) | Database-only: a "forbid MCP" switch that does not forbid SSH or web on the same record |
| Plugin selection | The one registered plugin whose manifest declares `sql_console`, `resource_credentials = ["sql"]` and `long_lived`; none or several refuses | A configured name: one more setting for a choice that has one answer today |
| Destination policy | Checked on the resolved endpoint before the plugin is invoked (best effort: the plugin resolves again and applies its own `allowed_networks`) | Skipping it because the vault does not dial |

### 2. Where the call runs

```
 MCP client ──► local gatekeeper (desktop app / bvault mcp serve)
                 │  strip client io.bastionvault/* _meta
                 │  session_call(): validate, args_hash
                 │  connect/mfa/begin as OPERATOR (sql.require_mfa?)
                 │  ONE dialog: resource, profile, EXACT SQL text (+ MFA when gated)
                 │  connect/mfa/verify as OPERATOR, bound to the call (when gated)
                 │  connect/agent/sql/delegate as OPERATOR, bound to the call  (§5)
                 ▼
               POST /v2/mcp  _meta: confirmation, connect_ticket?, operator_delegation
                 ▼
               bv-mcp dispatcher: allow-list · connect_allowed · Pairing · path scope · validation
                 ▼
               resources/v2/connect/agent/sql/query   (mcp_dispatch)
                 │  binding + confirmation · switches ("sql") · timeout
                 │  connect gate (policy grants of the MCP token)
                 │  type tier · mcp_enabled · profile agent_access · strict sql profile
                 │  MFA ticket (gated) · delegation ticket (always)
                 │  limiter · destination policy · login → scrubber only
                 ▼
               facade AgentSqlRunner (src/plugins/agent_sql.rs)
                 │  caller = operator principal narrowed to the pairing
                 ▼
               dbms-management: open → execute → page… → close
                 │  host calls as that caller: sql_target, sql_authorize,
                 │  connect_ticket_redeem (nonce), sql_credential (release rules)
                 ▼
               rows ──► scrub · cap · sanitize · untrusted envelope ──► model
                          ├──► transcript (30 days, sudo)
                          └──► connect.agent.sql.query
```

### 3. The opt-in chain

All must allow, in this order (each refusal has a stable code and a
`connect.agent.refused` event):

1. Server `mcp.brokered_sessions.enabled`, `"sql"` in `protocols`, runtime
   `brokered_sessions_enabled` (`mcp_brokered_sessions_disabled`,
   `mcp_session_protocol_disabled`). `"sql"` joins
   `BROKERED_SESSION_PROTOCOLS` (`crates/bv-core/src/config.rs:205`).
2. Pairing: tool in the allow-list, `connect_allowed`, local pairing, path
   scope covering `resources/secrets/<name>/` (dispatcher, as for SSH).
3. Endpoint ACL: `update` on `resources/v2/connect/agent/sql/query`, not in
   `default`. The operator also needs `update` on
   `resources/v2/connect/agent/sql/delegate` for the gatekeeper's mint, so the
   natural grant is `path "resources/v2/connect/agent/sql/*"`.
4. Connect gate on `resources/secrets/<name>/`, policy grants of the MCP token
   only (as SSH and web).
5. **Type tier**: `connect.agent_sessions_max = "allow"` on `database`.
6. **Resource tier (new)**: `mcp_enabled = true` on the resource record.
7. **Profile tier**: `agent_access = "allow"` on the `sql` profile, which also
   must parse strictly against its resource (`validate_sql_profile`).
8. Operator MFA ticket when `sql.require_mfa`, delegation ticket always.
9. Rate and concurrency limits, destination policy.
10. Inside the plugin, per statement: the classifier, the operator's `sql_*`
    privileges, the profile's ceiling and the database login itself.

**`mcp_enabled`** — decided by the owner: a per-resource field, default deny,
absent = deny, no migration, strictly parsed, independent of the other tiers.

- Values: JSON `true` (allow) or `false` / absent / `null` (deny). Anything
  else (`"true"`, `1`, `"yes"`) is refused at write time (422,
  `agent_policy_invalid`) and refuses every call (`agent_policy_invalid`).
- **Scope decision (this spec):** it is read by the shared agent gate
  (`agent_access::check_agent_enabled`) for **every** brokered-session
  protocol — SSH, web, SQL and RDP when it ships — because it is a property of
  the resource, and a "forbids MCP use" switch that left SSH open on the same
  record would mislead. **Compatibility consequence:** a resource with an
  agent-enabled SSH or web profile written before this change reads as
  `mcp_enabled` absent, so its agent sessions are refused with
  `mcp_resource_not_enabled` until an owner sets `mcp_enabled = true`. This is
  stated in the CHANGELOG under Changed. *Rejected:* reading it for SQL only,
  which keeps old SSH/web pairings working but makes the field mean less than
  its name.
- Not read by `bv_resource_describe` / `bv_resource_list`: those are governed
  by the MCP token's ACL as before (Still open).
- Write: only the shape is checked; setting `agent_access` on a profile does
  not require `mcp_enabled` in the same write (each tier is independent and is
  re-read at every call).

### 4. Tool contract

```jsonc
// input
{ "resource": "orders-db",          // one segment
  "profile":  "agent-ro",           // required: an `sql` profile id
  "sql":      "SELECT id, status FROM orders WHERE created_at > now() - interval '1 day'",
  "timeout_secs": 20 }              // optional; 1..=call_timeout_secs
// structuredContent
{ "untrusted": { "source": "resource", "protocol": "sql", "resource": "orders-db", "profile": "agent-ro" },
  "session_id": "aq_…",             // correlation only, not a handle
  "engine": "postgresql",
  "state": "done",                  // done | failed | cancelled
  "statements": [ { "index": 0, "kind": "select", "outcome": "ok", "rows_affected": null,
                    "rows_returned": 42, "error": null } ],
  "columns": [ { "name": "id", "type": "int8" }, … ],
  "rows": [ [1, "shipped"], … ],
  "rows_returned": 42, "truncated": false, "row_cap": 500,
  "credential_echo_redacted": false, "duration_ms": 87 }
```

**Validation** — in the dispatcher before confirmation, repeated in the
handler: `sql` is a UTF-8 string of 1-16384 bytes
(`MAX_SQL_STATEMENT_BYTES`), with no character `forbidden_command_char`
refuses (C0 other than `\t`/`\n`, DEL, C1, bidi, zero-width, tag characters,
U+2028/U+2029). Refused, never cleaned: what the operator confirms is what
runs. `resource` and `profile` as for SSH.

**Flags:** `readOnlyHint: false`, `destructiveHint: true`,
`idempotentHint: false`, `openWorldHint: true`, not `is_reveal`. Appending it
changes the catalogue hash: operators with `catalogue_pin` re-pin, and the
CHANGELOG quotes the new hash under Changed.

**Refusal codes** (added to `bv_mcp::error::SESSION_ERROR_CODES`):

| Code | When |
|---|---|
| `mcp_resource_not_enabled` | the resource does not set `mcp_enabled = true` (any protocol) |
| `mcp_sql_delegation_required` | no operator delegation ticket relayed |
| `mcp_sql_delegation_refused` | the ticket is unknown, spent, expired, or bound to another operator, namespace, resource, profile, pairing, tool or text |
| `mcp_sql_unavailable` | no (or more than one) eligible SQL plugin registered, its grants are not live, or the host has no runner |
| `mcp_sql_refused` | the plugin refused the text or a statement (classifier, `sql_*` privilege, ceiling, release rule); its reason code is in the message |
| `mcp_sql_step_up_unsupported` | a statement needs a per-action step-up (`sql.step_up`); nothing ran |

`rustion_required` from the plugin maps to `mcp_session_requires_bastion`, as
SQL sessions are never routed through a bastion (sql-browser.md §5.4 rule 4).

### 5. The operator delegation ticket

`POST resources/v2/connect/agent/sql/delegate` (v2 only), called by the
gatekeeper **with the operator's own session**, after the operator approved
(and after the MFA step when gated):

```jsonc
{ "resource": "orders-db", "profile_id": "agent-ro",
  "mcp_call": { "pairing_id": "…", "tool": "bv_resource_sql_query", "args_hash": "<64 hex>" } }
// → { "ticket": "<opaque>", "expires_at": "…" }
```

- **Refused** for an MCP-bound token, a dispatched request, a caller without
  `entity_id`/`username`/login mount, a `tool` other than
  `bv_resource_sql_query`, a malformed `mcp_call` (the MFA ticket's strict
  reader, `McpCallBinding::from_request_block`).
- **Record** at barrier root `connect/agent-sql-delegations/<hex sha256>`
  (only the hash is a key; the ticket itself is never stored), `version: 1`:
  the minting operator (`entity_id`, username, login mount, token namespace —
  the fields and normalization the pairing exchange uses for
  `McpBinding.operator`), the namespace the call runs in, resource, profile,
  `mcp_call`, issue and expiry (60 s).
- **Redeemed** by the query handler with delete-before-validate. Expected:
  operator = `McpBinding.operator` (all four fields), namespace = the call's,
  resource and profile = the call's, `mcp_call` = {binding's pairing id,
  `bv_resource_sql_query`, `mcp_audit.args_hash`}. Any mismatch burns it.
- It is **not** an MFA ticket and cannot be redeemed as one (separate store and
  record type); an MFA ticket cannot be redeemed as a delegation.
- Relayed as `_meta["io.bastionvault/operator_delegation"]`; the gatekeeper
  strips client-supplied keys of that namespace and wipes its copy after the
  relay, as it does the MFA ticket.

### 6. The bridge to the plugin

`bv-engine-resource` defines `AgentSqlRunner` and a setter; the facade installs
`src/plugins/agent_sql.rs::PluginAgentSqlRunner` at assembly, next to
`set_sql_resource_source` (`src/lib.rs:321`). No plugin change and no ABI
change.

1. **Plugin**: the single catalog record whose manifest declares
   `sql_console`, `resource_credentials` containing `sql`, and `long_lived`;
   honours quarantine and the reload lock as `invoke_active_plugin_scoped`
   does.
2. **Caller**: a request built by the handler: `auth.policies` = the MCP
   token's, `auth.metadata` = the MCP token's namespace binding plus the
   operator's `entity_id`, `username`, `mount_path`; `display_name` = the
   operator's username; `mcp_binding` kept (so policy-namespace narrowing
   applies); `namespace_path` = the call's; `client_token` = the MCP token.
   `InvocationCaller::for_agent_call` snapshots it like `from_request` and
   carries the optional MFA nonce.
3. **MFA nonce**: when the handler redeemed the operator's MFA ticket for a
   `require_mfa` profile, the runner draws 32 random bytes, puts them in the
   caller and sends them as the open's `mfa_ticket`. `connect_ticket_redeem`
   (`sql_host.rs:536-578`) accepts it **only** when the invocation's caller
   holds that nonce for that (namespace, resource, profile) and no `action` is
   asked; it is compared in constant time, spent once, and records the
   invocation's redemption exactly as a redeemed ticket does, so
   `resource_sql_credential`'s rule (`sql_host.rs:520`) is unchanged. A plugin
   cannot mint one, a human request never carries one, and a step-up action is
   never satisfied by one.
4. **Sequence**: open (with the nonce when gated) → execute `{sql}` →
   `refused` maps to `mcp_sql_refused`, `step_up_required` to
   `mcp_sql_step_up_unsupported` → page until `has_more` is false, stopping at
   the row or byte cap (then cancel the run) → close. Close runs on every path
   after a successful open, with its own 5 s budget, including timeouts and
   revocation.
5. **Deadline**: `timeout_secs` (default `call_timeout_secs`) bounds the whole
   sequence; the endpoint already uses the session timeout for open-world
   tools (`src/mcp_endpoint.rs`). Revocation and the kill switch are watched
   every second, as for SSH and web.

### 7. Results, caps, sanitization

- **Caps:** at most 500 rows (`MAX_SQL_RESULT_ROWS`) and at most
  `max_output_bytes` (default 64 KiB, ceiling 256 KiB) of JSON cell data reach
  the model; `truncated` says when either stopped the read. The final shaped
  result is checked against `SQL_QUERY_RESULT_CEILING_BYTES` like SSH's.
- **Order of shaping:** credential scrub (the profile's login: password raw
  and in the encodings `CredentialScrubber` produces) → transcript copy → cap →
  `sanitize_for_model` on every string (cells, column names, types, messages)
  → untrusted envelope with the constant preamble.
- **Database messages** (`error.message` of a statement) are returned, scrubbed
  and sanitized: the agent needs them to correct its SQL. The plugin never
  stores them (sql-browser.md §11).

### 8. Transcripts and audit

- `TranscriptBody::Sql` (new variant, `version: 1` unchanged — additive; an
  older reader refuses the unknown variant, as the enum documents): the SQL
  text verbatim, engine, endpoint, the per-statement outcomes, the rows as
  tab-separated text (credential-scrubbed, not sanitized, up to 1 MiB, with
  the model-copy offset), state, timeout/abort/stop reason. Same store,
  30-day fixed retention and sudo-gated readers as SSH and web.
- `connect.agent.sql.query`: session id, operator, pairing, client, namespace,
  `binding_reveal_allowed`, resource, profile, engine, `statement_hmac` and
  byte length (never the text), MFA method, the plugin's session id, state,
  rows returned, truncated, `credential_echo_redacted`, duration, transcript
  id, operator confirmation. Refusals are `connect.agent.refused` with
  `protocol = "sql"`.
- `connect.agent.sql.delegated` at mint: operator, resource, profile, pairing,
  tool, namespace. Never the ticket.
- The plugin's own `dbms.*` events are actor-stamped with the operator by the
  host (`sql_host.rs:644-655`).

### 9. GUI and gatekeepers

- **Resource form:** an "Allow AI assistants (MCP)" switch writing
  `mcp_enabled: true` (or removing it), on every resource, with the other
  tiers named in its help text.
- **SQL profile editor:** an "Allow MCP agent sessions" checkbox writing
  `agent_access: "allow"`.
- **Pairing dialog / `bvault mcp pair`:** the tool appears in the brokered
  sessions section automatically (the lists come from the catalogue's
  `open_world` flag).
- **Confirmation:** "Run SQL on *orders-db*?" with resource, profile and the
  SQL verbatim in the monospace box, its byte length, never truncated.
- **Hosts:** `VaultLink::agent_sql_delegate` (default: refuse) implemented by
  the CLI's HTTP link and the desktop host's link.

### 10. API (v2 only)

| Method | Logical path | Reached by |
|---|---|---|
| `POST` | `resources/v2/connect/agent/sql/query` | MCP dispatcher only |
| `POST` | `resources/v2/connect/agent/sql/delegate` | operator session (non-MCP) |

### 11. Compatibility and migration

| Record | Change | Read-old | Downgrade |
|---|---|---|---|
| Resource record | + `mcp_enabled` (bool) | absent = deny (see the SSH/web consequence in §3) | ignored by an old binary: agent sessions then follow the old two tiers |
| `sql` connection profile | + `agent_access` accepted by the strict parser | absent = deny | an old binary's strict parser refuses a profile carrying it (`invalid_profile`), so a downgraded vault refuses SQL sessions on that profile until the key is removed |
| Delegation record | new, `version: 1`, 60 s | — | not read by old binaries; expires |
| Transcript | + `sql` body variant | — | an old reader refuses the variant |
| `BROKERED_SESSION_PROTOCOLS` | + `"sql"` | old configs unchanged | an old binary refuses `"sql"` in `protocols` at start |

## Testing requirements

- `agent_access`: deny by default at each tier (type, resource, profile);
  malformed `mcp_enabled` refused at write and at call; `sql` static
  requirements; SSH/web now need `mcp_enabled`.
- `bv-mcp`: catalogue entry flags, the pinned hash, `session_call` for SQL,
  statement validation (length, forbidden characters), result shaping and
  ceiling, the delegation `_meta` key stripped from client input.
- Delegation store: mint/consume, single use, every binding mismatch burns,
  expiry, separation from MFA tickets both ways.
- Handler (facade engine test with a test runner): unconfirmed call refused; no
  delegation refused; a delegation for another text refused; a statement the
  operator lacks `sql_*` privilege for refused (the test runner asks the real
  `PolicyGate::sql_privileges` with the caller it was handed); the login never
  appears in the result or the transcript; refusals emit events.
- Host: the MFA nonce redeems once, only for its triple, never for an action,
  never for another invocation.
- GUI: the resource switch writes a boolean and removes it; the SQL profile
  checkbox writes `agent_access`.

## Still open

- `bv_resource_describe` / `bv_resource_list` ignore `mcp_enabled`.
- Per-action step-up for agents (`mcp_sql_step_up_unsupported` today).
- A Rustion-routed SQL session (none exists for humans either).
- A run against a registered `dbms-management` on a real vault and database
  (the end-to-end tests use a test runner in place of the plugin).

## Tracking

ROADMAP T592 under M8 (S127). Depends on T136 (substrate), T124/T125 (plugin
and host substrate).

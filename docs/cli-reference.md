# CLI Reference

BastionVault provides the `bvault` command-line tool for interacting with a running server. The CLI is compatible with HashiCorp Vault's command structure.

## Global Options

These options apply to all commands that connect to a server:

| Option | Env Variable | Description |
|--------|-------------|-------------|
| `--address` | `VAULT_ADDR` | Server address (default: `https://127.0.0.1:8200`) |
| `--token` | `VAULT_TOKEN` | Authentication token |
| `--ca-cert` | `VAULT_CACERT` | Path to CA certificate for server verification |
| `--client-cert` | `VAULT_CLIENT_CERT` | Path to client certificate for mTLS |
| `--client-key` | `VAULT_CLIENT_KEY` | Path to client private key |
| `--tls-skip-verify` | `VAULT_SKIP_VERIFY` | Skip TLS verification (not recommended) |
| `--tls-server-name` | `VAULT_TLS_SERVER_NAME` | TLS SNI hostname |
| `--header` | | Custom HTTP header as `key=value` (repeatable, once per name), sent on every request the CLI sends to the BastionVault server, `mcp revoke`'s DELETE and `mcp serve`'s calls included. Not sent: the cluster-discovery `/sys/health` probes (a bare `--address` name and `bvault cluster discover`), and requests to other services (the OAuth provider of `operator cloud-target-connect`). Refused, failing the command: an entry that is not `key=value`; a name given twice (in any case); `X-BastionVault-Token`, `Authorization`, `Proxy-Authorization`, `Cookie`; names starting with `X-Vault-`; and the headers the client sets itself (`Accept`, `Content-Type`, `Content-Length`, `Host`, `Transfer-Encoding`, `Connection`, `Upgrade`, `TE`, `Trailer`). The error names the header or the entry's position, never its value. A header a command sets itself (`transfer --namespace`, the namespace `mcp serve` targets) replaces a `--header` of the same name in any case: the command's value is the one sent |
| `--format` | `VAULT_FORMAT` | Output format: `table`, `json`, `yaml`, `raw` |
| `--log-level` | `VAULT_LOG_LEVEL` | Log level: `trace`, `debug`, `info`, `warn`, `error` |

## server

Start a BastionVault server.

~~~bash
bvault server --config /path/to/config.hcl
~~~

| Option | Description |
|--------|-------------|
| `--config` | Path to configuration file or directory (required) |
| `--log-file` | Path to log file |
| `--log-level` | Log verbosity (default: `warn`) |

## hsm-gateway

Run the HSM pool gateway on a host with a YubiHSM 2 (see
[features/hsm-pool-ha.md](../features/hsm-pool-ha.md)). It is not a vault: it has no
storage and no tokens. It listens with mutual TLS and forwards `POST /connector/api`
and `GET /connector/status` bodies verbatim to the `yubihsm-connector` on loopback,
which must never be exposed itself.

~~~bash
bvault hsm-gateway --config /etc/bastionvault/hsm-gateway.hcl
~~~

| Option | Env Variable | Description |
|--------|-------------|-------------|
| `--config` | | Path to the gateway's HCL file (required) |
| `--log-level` | `BVAULT_HSM_GATEWAY_LOG_LEVEL` | Log filter, e.g. `info` (default) or `info,bv_hsm_link=debug`; logs go to stderr |

~~~hcl
hsm_gateway {
  listen             = "0.0.0.0:8250"
  connector          = "http://127.0.0.1:12345"   # loopback IP literal only
  tls_cert_file      = "/etc/bastionvault/hsm-link/hsm-a.pem"
  tls_key_file       = "/etc/bastionvault/hsm-link/hsm-a.key"
  client_ca_file     = "/etc/bastionvault/hsm-link/ca.pem"
  allowed_clients    = ["vault-1", "vault-2", "vault-3"]   # node ids, DNS SAN match, exact
  max_rps_per_client = 50                                    # optional, 1-10000, default 50
}
~~~

| Field | Rule |
|-------|------|
| `listen` | `ip:port` to bind. |
| `connector` | `http://` on `127.0.0.1` (or another `127.x` / `[::1]`) with a port. Names, including `localhost`, are refused. |
| `tls_cert_file`, `tls_key_file` | The gateway's server certificate (chain) and key, PEM. Nodes verify it against their link CA and the gateway URL's host. |
| `client_ca_file` | CA that node link certificates must chain to. |
| `allowed_clients` | Non-empty, unique node ids (1–128 of `[A-Za-z0-9._-]`). A client certificate must carry exactly one of them as a DNS SAN; a certificate naming two is refused. |
| `max_rps_per_client` | Token bucket per client, burst of one second. |

Unknown fields, missing fields and a second `hsm_gateway` block are errors; the
command exits with the configuration-failure code before listening. Fixed limits: TLS
1.3 only, one request in flight per client (a second gets `429`), request body
3–3139 bytes, 5 s per connector exchange (`504`; other connector failures are `502`),
60 s idle connections, 128 open connections. It stops on Ctrl-C or SIGTERM. To revoke
a node, remove it from `allowed_clients` and restart the gateway.

## status

Print the seal status of the vault.

~~~bash
bvault status
bvault status --format=json
~~~

Returns the sealed state, number of key shares, threshold, and unseal
progress, plus the storage cluster mode (`single` vs `clustered`), the
storage backend kind and -- when clustered -- this node's Raft id, whether
it is the leader, and cluster health.

Servers up to and including 0.41.18 reported `Cluster Mode single` /
`Storage Type file` even on a healthy hiqlite cluster, and
`bvault cluster leader` reported `Is Leader: true` on every node: the
cluster fields were compiled out of the shipped binary. Read those fields
from 0.41.19 onward, or from the storage engine's own logs.

## health

Check one node: initialized, unsealed and able to serve.

~~~bash
bvault health
bvault health --address https://vault-2.example:8200 --format=json
~~~

Asks the node at `--address` for `sys/health` (no token is sent), prints the
address, `status`, `healthy`, `initialized`, `sealed`, `standby`,
`cluster_healthy` and `http_status`, and exits non-zero unless the node is
healthy. The status is `active`, `standby` (both healthy), `degraded` (the
cluster reports it is not healthy), `sealed`, `uninitialized` or `unknown` (the
answer was not a health body). A bare cluster name goes through cluster
discovery first and the node it picks is checked.

It also verifies the node's Raft state from `sys/cluster-status`, asked with
your token (`--token`, `VAULT_TOKEN` or `bvault login`) unless the request comes
from a cluster node. The `raft` field is `ok`, `failed` (no leader known, the
node is a Candidate or shut down, it is not in its own membership, or its
`is_leader` disagrees with its Raft state), `not clustered` or `unverified`; the
report also carries `raft_state`, `raft_term`, `raft_leader`,
`raft_last_log_index` and `raft_last_applied`. Problems are listed on stderr
and `failed` exits non-zero. `unverified` (HTTP 403 without a token, a
transport error, no `raft_metrics`) is shown with its reason on stderr and does
not fail the command, so a tokenless container or load-balancer check works
from `sys/health` alone.

## cluster status

Show the cluster summary and a table of the Raft members.

~~~bash
bvault cluster status
bvault cluster status --format=json
~~~

The table format prints the storage type, whether clustering is active, this
node's id, whether it is the leader, cluster health and the leader id, then one
row per member: `Node ID`, `API Address`, `Raft Address`, `Role` (`voter` or
`learner`), `State` (`leader`, `follower` or `learner`) and `This Node` (`*` for
the node that answered). `API Address` is the storage engine's internal port,
not the vault HTTP port. A cluster whose Raft metrics cannot be read prints the
summary and a note on stderr saying why the member table is absent; a
non-clustered backend prints the summary and `Clustering is not active.`.
`json`, `yaml` and `raw` print the server's payload unchanged. The command
exits non-zero when the server cannot be reached or answers with an error
(earlier versions exited 0).

## cluster health

Probe `sys/health` on every node of the cluster and print one row per node.

~~~bash
bvault cluster health --address https://vault-1.example:8200
bvault cluster health --node https://vault-1.example:8200 --node https://vault-2.example:8200
bvault cluster health --address vault.corp.example --max-raft-lag 50
bvault cluster health --address https://vault-1.example:8200 --no-raft
~~~

| Option | Description |
|--------|-------------|
| `--node <url>` | A node to probe, repeatable. When given, the list replaces discovery and the membership lookup |
| `--no-raft` | Skip the Raft verification: only the anonymous `sys/health` probes are made and the token is sent to no node |
| `--max-raft-lag <entries>` | The most log entries a node's last applied index may trail the highest one (default 100) |

The nodes are, in order: the `--node` URLs; the SRV records of a bare cluster
`--address` (unless discovery is off); or, for a URL `--address`, the members
that node reports in `sys/cluster-status`. A member's URL is the host of its
storage API address with the scheme and port of `--address`, so every node is
assumed to serve the vault API on the same port; use `--node` where that does
not hold. A node that is not clustered is checked alone; if the membership
cannot be read (HTTP 403, a transport error) a warning on stderr names the
reason and only `--address` is checked.

Columns: `Node ID` (`-` when not known), `Address`, `Status` (the `bvault health`
statuses, or `unreachable`), `Initialized`, `Sealed`, `Standby`,
`Cluster Healthy`, `RTT(ms)`, then `Raft`, `State`, `Term`, `Leader` and
`Applied`. The last line is `N/M nodes healthy`; an unreachable node's error is
printed on stderr. `json` and `yaml` print an array of objects with the same
fields plus `healthy`, `http_status`, `error`, `raft_problems` and `raft_reason`.

Raft verification asks each node for `sys/cluster-status` after its health probe
and checks each node (a leader known, not a Candidate or shut down, a member of
its own membership, `is_leader` consistent) and the nodes against each other:
exactly one reports Leader, all name the same leader, term and voter set, every
member of the membership was reached, and no node is more than `--max-raft-lag`
entries behind. Problems are printed as `Raft: <problem>` lines, or
`Raft: verified (leader <id>, term <n>, <k> voters)` when clean. A node whose
Raft view cannot be read is `unverified`, reported with its reason on stderr and
left out of the cross-checks; if no node can be verified the output says so.
That alone does not fail the command.

The `sys/health` probes never carry the token. **The Raft request does: it
sends your token to every node checked, including hosts derived from the
membership.** Use `--no-raft` to send it nowhere. The command exits non-zero
when any node is unhealthy or unreachable, or any Raft problem is found.

## operator init

Initialize a new vault. With the default Shamir seal, generates the root key and splits it
using Shamir's Secret Sharing; both flags are required. With an HSM seal (auto-unseal), run
it bare — the root key is wrapped under the HSM and no unseal keys are produced.

~~~bash
bvault operator init                                  # HSM (auto-unseal) vault
bvault operator init --key-shares=5 --key-threshold=3 # Shamir-sealed vault
~~~

| Option | Description |
|--------|-------------|
| `--key-shares` | Number of key shares to generate (required for Shamir; omit for HSM) |
| `--key-threshold` | Number of shares required to unseal (required for Shamir; omit for HSM) |
| `--recovery-shares` | HSM pool with `recovery = "shamir-ceremony"` only: recovery shares to generate (default 5). Any other seal refuses it |
| `--recovery-threshold` | Recovery shares the recovery ceremony needs (default 3); give it with `--recovery-shares` |

Returns a list of unseal keys (empty for an HSM seal) and a root token. Store these securely.
The command calls `/v2/sys/init` whatever `--api-version` says (`v1/sys/init` is frozen and
cannot return recovery shares). An HSM pool with `recovery = "shamir-ceremony"` also returns `recovery_keys`: the recovery
shares, printed once and stored nowhere. They are not unseal keys; hand one to each holder
(see `operator hsm recover`).

## operator unseal

Provide an unseal key share. Must be called enough times to meet the threshold.

~~~bash
bvault operator unseal
bvault operator unseal 7df5ff90cd9417e04cbb9f6db65e0b16ce265d5108fd07e45bdae1a35bf5da6a
~~~

If the key is not provided as an argument, you will be prompted for it.

## operator seal

Seal the vault. All secrets become inaccessible until it is unsealed again.

~~~bash
bvault operator seal
~~~

## operator hsm

Inspect the HSM seal and run the HSM pool ceremonies (see
[docs/hsm.md](hsm.md) and [features/hsm-pool-ha.md](../features/hsm-pool-ha.md)).
Every verb but `status`, `provision` (local) and `bootstrap` (loopback, before init) needs a `sudo` token; they call the `v2/sys/hsm/*` routes.

~~~bash
bvault operator hsm status
bvault operator hsm members
bvault operator hsm member add <name> --bundle <file> [--gateway https://…] --admin <name>
bvault operator hsm member retire <name> [--reason replaced|lost|compromised] [--allow-below-min-copies]
bvault operator hsm member reenter <name> --bundle <file> [--gateway https://…] --admin <name>
bvault operator hsm node add <node_id> --fingerprint <fp> --admin <member> [--admin <member>…]
bvault operator hsm node revoke <node_id> --admin <member> [--admin <member>…]
bvault operator hsm node list
bvault operator hsm repair [--run [--admin <member>…]]
# Pool setup: provision runs on the HSM host against the device; bootstrap runs
# on the init node (loopback) before `operator init`.
bvault operator hsm provision (--mock-state-path <file> --serial <s> | --connector <url>) --out <bundle.json> [--adopt] [--admin-password env:VAR] [--factory-password env:VAR]
bvault operator hsm bootstrap --bundle <member>=<file> [--bundle …] --admin <member> [--admin <member>…]
bvault operator hsm rotate-epoch --admin <member> [--admin <member>…]
bvault operator hsm migrate-to-pool   # loopback, with `migrate_from` configured, after bootstrap
# Both devices lost (sealed node, no token): shares, then the two new devices.
bvault operator hsm recover --member <name>=<bundle.json> [--member …] [--gateway <name>=https://…] --admin <name> [--admin …] [--share env:VAR …]
bvault operator hsm recover --reset   # discard the shares submitted so far
~~~

A pool may start with one device (a *pool of one*: one `member` block, one
`--bundle` to `bootstrap`) and gain the second with `member add`; `status`
then moves from `redundancy: "none"` to `"full"` after the repair that
promotes it. `member add` refuses a third device (a cluster has at most two):
`member retire` a failed one first. `member retire` refuses the last active
member. With `recovery = "none"`, `bootstrap`, `init` and a retire down to one
member are refused unless the node's `hsm` block sets
`acknowledge_single_member_without_recovery = true`
([docs/hsm.md](hsm.md#starting-with-one-hsm-a-pool-of-one)).

`recover` submits each share on its own (`--share env:VAR`, repeatable, or a
hidden TTY prompt per share until the threshold is reached; a literal share is
refused), then the new members and their admin credentials. It needs no token:
the server accepts it only on a sealed node while every pool member is
unreachable.

| Option | Description |
|--------|-------------|
| `--admin <member>` | Prompt on the TTY (no echo) for that member's `bv-admin` credential; repeat per member |
| `--admin <member>=env:VAR` | Read it from the environment variable `VAR` instead. Any other `=value` is refused: an argument would sit in the process list and the shell history |
| `--fingerprint` | The node's transport key fingerprint, as its log shows it; confirm it out of band |
| `--bundle` | The attestation bundle (JSON) that provisioning the device produced |
| `--run` | Run the repair job now instead of showing the last run. With `--admin`, it also applies pending revocations, promotes joining members and installs the `bv-auditor` key the device-log drain needs on each named member (`auditors_installed` in the report), after a read-only check of each member's `bv-admin` (`admin_capabilities`: what it holds and delegates, and whether it can install `bv-auditor` and set the forced-audit option; a device provisioned before 2026-11-09 cannot, see `docs/hsm.md`) |
| `--member <name>=<file>` | `recover`: a new device and its attestation bundle |
| `--share env:VAR` | `recover`: read one recovery share (hex) from `VAR`; repeat per share |
| `--reset` | `recover`: discard the shares this node holds for a running ceremony |

## read

Read data from a path.

~~~bash
bvault read secret/my-secret
bvault read --field=password secret/my-secret
bvault read --format=json secret/my-secret
bvault read --env prod secret/apps/netrisk/db
~~~

| Option | Description |
|--------|-------------|
| `--field` | Print only the specified field value |
| `--env` | KV v2 environment selector — returns the base values merged with this environment's overrides. Required when the secret's policy lists `env` under `required_parameters`. See [Per-environment KV v2](kv-environments.md). |

## write

Write data to a path.

~~~bash
bvault write secret/my-secret foo=bar
bvault write secret/my-secret password=@/path/to/file
bvault write secret/my-secret data=-
bvault write --env prod secret/apps/netrisk/db host=db.prod.internal
~~~

Values can be specified as:
- `key=value` — literal value
- `key=@/path/to/file` — read value from a file
- `key=-` — read value from stdin

| Option | Description |
|--------|-------------|
| `--env` | KV v2 — write these `key=value` pairs as overrides for this environment only; the base values and other environments are preserved. See [Per-environment KV v2](kv-environments.md). |

## delete

Delete data at a path.

~~~bash
bvault delete secret/my-secret
~~~

## list

List keys at a path.

~~~bash
bvault list secret/
bvault list --format=json auth/
~~~

## login

Authenticate to BastionVault and obtain a token.

~~~bash
# Token auth (default)
bvault login s.my-token-value

# Username/password
bvault login --method=userpass username=admin password=secret

# Certificate
bvault login --method=cert --client-cert=client.crt --client-key=client.key
~~~

| Option | Description |
|--------|-------------|
| `--method` | Auth method: `token` (default), `userpass`, `cert` |
| `--path` | Mount path of the auth method (defaults to method name) |
| `--no-print` | Do not display the token after login |

## auth enable

Enable an authentication method.

~~~bash
bvault auth enable userpass
bvault auth enable --path=my-approle --description="App authentication" approle
~~~

| Option | Description |
|--------|-------------|
| `--path` | Mount path (defaults to the method type) |
| `--description` | Human-readable description |

## auth disable

Disable an authentication method. All tokens from this method are revoked.

~~~bash
bvault auth disable userpass/
~~~

For a `userpass` or `approle` mount the server also forgets its users' or
roles' identity aliases in every namespace (T522). When it could not forget
some, the command still prints `Success!` (the mount is disabled) and then
one `warning: ...` line per warning on stderr; see "Disable an auth method"
in `docs/api.md` for the retry.

## auth list

List all enabled authentication methods.

~~~bash
bvault auth list
bvault auth list --format=json
~~~

## auth move

Move an authentication method to a different path.

~~~bash
bvault auth move approle/ new-approle/
~~~

## policy write

Create or update a policy from a file.

~~~bash
bvault policy write my-policy policy.hcl
bvault policy write my-policy -    # read from stdin
~~~

## policy read

Read a policy by name.

~~~bash
bvault policy read my-policy
~~~

## policy delete

Delete a policy by name. The `default` and `root` policies cannot be deleted.

~~~bash
bvault policy delete my-policy
~~~

## policy list

List all policies.

~~~bash
bvault policy list
~~~

## secrets enable

Enable a secrets engine.

~~~bash
bvault secrets enable kv
bvault secrets enable --path=kv-v2 --version=2 kv
bvault secrets enable --max-lease-ttl=30m --path=short-lived kv
~~~

| Option | Description |
|--------|-------------|
| `--path` | Mount path (defaults to the engine type) |
| `--description` | Human-readable description |
| `--default-lease-ttl` | Default lease duration |
| `--max-lease-ttl` | Maximum lease duration |
| `--version` | Engine version |

## secrets disable

Disable a secrets engine. All secrets and configuration for this engine are removed.

~~~bash
bvault secrets disable kv/
~~~

## secrets list

List all enabled secrets engines.

~~~bash
bvault secrets list
bvault secrets list --format=json
~~~

## secrets move

Move a secrets engine to a different path.

~~~bash
bvault secrets move secret/ generic/
~~~

## transfer copy / transfer move

Copy or move one resource or KV v2 secret to another namespace, with its
versions, shares, asset-group membership and (for a resource) its change
history. It calls `POST /v2/sys/namespace-transfer/{copy|move}`
([API](api.md#namespace-transfer-copy-and-move-v2-only)); the server runs
every step with your token, so you need the rights listed there.

~~~bash
bvault transfer copy|move --kind resource|kv-secret \
    [--source-namespace NS] [--destination-namespace NS] [--namespace NS] \
    [--on-conflict refuse|rename|overwrite] [--dry-run] \
    <MOUNT>/<PATH> <MOUNT>/<PATH>

# A resource: the mount is "resources", the path is the resource name.
bvault transfer copy --kind resource \
    --source-namespace team-a --destination-namespace team-b \
    resources/db1 resources/db1

# A KV v2 secret, renamed if the destination path is taken.
bvault transfer move --kind kv-secret --on-conflict rename \
    --source-namespace team-a --destination-namespace team-b \
    secret/app/db secret/app/db
~~~

`SOURCE` and `DESTINATION` are `<mount>/<path>`: the text before the first
slash is the mount and the rest is the item's path. Mounts and namespaces are
both slash paths, so the namespace is never part of the positional; name it
with the flags. For a slash-named mount use `--source-mount` /
`--destination-mount`: the positional on that side is then the whole path.

~~~bash
# Mount "team/kv", secret path app/db.
bvault transfer copy --kind kv-secret --source-mount team/kv \
    --source-namespace team-a --destination-namespace team-b \
    app/db secret/app/db
~~~

| Option | Description |
|--------|-------------|
| `--kind` | Required: `resource` or `kv-secret` |
| `--source-namespace` | Namespace of the source (default: the root namespace) |
| `--destination-namespace` | Namespace of the destination (default: the root namespace) |
| `--namespace` | Namespace the request itself runs in (default: the root namespace); sets the `X-BastionVault-Namespace` header |
| `--source-mount` / `--destination-mount` | Mount of that side, for a slash-named mount; its positional is then the path |
| `--on-conflict` | When the destination exists: `refuse` (default), `rename` or `overwrite` |
| `--dry-run` | Run every read and check, write nothing, and print the plan and warnings |

Output: a short summary with the counts (secrets, versions, history, shares)
on stdout. Every warning goes to stderr as
`warning[<code>]: <subject>: <message>`; the codes are listed in the API
reference. A dry run says `Dry run: nothing was written.` first. The exit code
is 0 when the transfer succeeded, even with warnings, and 1 with the server's
error message when it failed. `--on-conflict overwrite` tries the import first;
if the name is taken it deletes the destination and imports again. It is not
atomic: if that import fails, the destination stays deleted. The command prints
`warning[overwrite-not-atomic]: <destination>: ...` to stderr before it sends the
request. Secret values are never printed.

The request itself runs in the root namespace unless you pass `--namespace`,
which sets the `X-BastionVault-Namespace` header: the route is then evaluated
in that namespace, as the API does with the header. `--namespace` is the
namespace of the request, not of the source or the destination, which
`--source-namespace` and `--destination-namespace` name in the body. The
flag serves two callers:

- **A token born in the namespace** (logged in there, or assigned to that
  namespace only), whose policy in that namespace names
  `sys/namespace-transfer/copy` and/or `sys/namespace-transfer/move`
  exactly (T513; a glob is refused). The grant counts only with
  `--namespace` set to the token's own namespace. It copies or moves
  between that namespace's mounts and, for a `child_visible` token, between
  any two of that namespace and its descendants; a sibling or an ancestor
  answers as a namespace the caller cannot see (a namespace policy cannot
  name them: a partial-segment glob such as `a*` is refused, T519).
- **A root sign-in assigned to the namespace**, whose root-namespace policy
  grants `update` on `sys/namespace-transfer/*` (a namespace's own policy
  does not grant it the route).

Either way every read, write and delete is the token's own request, decided
by its rights where it lands. A token bound to CIDRs cannot run a transfer.

~~~bash
# A token born in team-a whose team-a policy names the route: copy a KV
# secret between two of team-a's mounts.
bvault transfer copy --kind kv-secret --namespace team-a \
    --source-namespace team-a --destination-namespace team-a \
    secret/app/db archive/app/db

# A root sign-in assigned to team-a: the request runs in team-a (the header),
# moving a resource out of it to team-b.
bvault transfer move --kind resource --namespace team-a \
    --source-namespace team-a --destination-namespace team-b \
    resources/db1 resources/db1
~~~

## mcp

Give AI assistants scoped, audited access to BastionVault over the Model Context
Protocol. The operator guide is [`mcp.md`](mcp.md).

```bash
bvault mcp pair --client-name <name> [--transport stdio|uds|loopback-http]
bvault mcp serve [--stdio | --socket <path> | --listen 127.0.0.1:<port>] [--namespace <ns>]
bvault mcp pairings list
bvault mcp pairings rebind <id>
bvault mcp pairings revoke <id>
bvault mcp token --app <name> [--ttl-secs N] [--policies a,b]
bvault mcp catalogue
```

- `pair` needs an interactive terminal (a non-interactive environment cannot
  pair) and a vault sign-in (`VAULT_ADDR` and a token): the pairing is bound to
  that vault and `serve` uses it only against it. It asks for the path scope,
  tools, and whether the client may reveal values or make changes. For
  `--transport loopback-http` it prints a pairing token once.
- `serve` runs the local MCP server. The three transports are mutually
  exclusive; stdio is the default. `--listen` accepts only a loopback address
  (`0.0.0.0:…` is a usage error), and `--socket` creates an owner-only socket.
  A client that is not paired, or a call that needs confirmation, is refused when
  there is no terminal to ask. `--allowed-origin` (repeatable) admits a browser
  origin on the loopback HTTP transport; the default admits none. On stdio and
  `--socket` it also accepts the `initialize` handshake of clients on MCP
  2025-03-26 to 2025-11-25, such as Claude Code; see
  [Clients on earlier MCP revisions](mcp.md#clients-on-earlier-mcp-revisions).
  Tokens are bound to your session's namespace; `--namespace <ns>` asks the
  vault to bind every token it mints to `<ns>` instead, which it accepts only
  for your own namespace, one beneath it from a child-visible sign-in, or one
  assigned to you (`mcp_namespace_not_permitted` otherwise). A malformed path is a usage
  error. See [Namespaces](mcp.md#namespaces).
- `pairings list` shows the vault each pairing is bound to (the first 8
  characters of its identity), or `unassigned` for one approved before
  pairings were bound to a vault: such a pairing is never used.
- `pairings rebind <id>` binds an `unassigned` pairing, scope, expiry and
  bearer unchanged, to the vault you are signed in to. A pairing already bound
  to a vault cannot be moved.
- `pairings revoke` removes the pairing locally and revokes its tokens on the
  vault; it exits non-zero if the vault could not be reached.
- `token --app` exchanges the current login for an MCP-bound token for a
  registered MCP app and prints it (`--format json`, `--field client_token`). The
  token is never persisted.
- `catalogue` prints every tool and the catalogue hash used by
  `sys/mcp/config`'s `catalogue_pin`. No vault is contacted.
- `--pairings-file` (env `BVAULT_MCP_PAIRINGS_FILE`) overrides the pairing store
  location, `$XDG_CONFIG_HOME/bvault/mcp-pairings.json` by default.

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Error |
| 2 | Insufficient data or parameters |

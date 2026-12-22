# API Reference

BastionVault exposes a RESTful HTTP API compatible with HashiCorp Vault. All API routes are under the `/v1/` prefix.

Authentication is provided via the `X-Vault-Token` header or a `token` cookie.

## System Endpoints

### Initialization

**Check initialization status**

~~~
GET /v1/sys/init
~~~

~~~json
{ "initialized": true }
~~~

**Initialize the vault**

~~~
PUT /v1/sys/init
~~~

Request body:

~~~json
{
  "secret_shares": 5,
  "secret_threshold": 3
}
~~~

Response:

~~~json
{
  "keys": ["abcd1234...", "efgh5678...", "..."],
  "root_token": "s.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
}
~~~

**`PUT /v2/sys/init` only:** with an HSM pool seal configured `recovery =
"shamir-ceremony"` ([HSM pool HA](../features/hsm-pool-ha.md#recovery-shamir-ceremony),
T454), the request may also carry `recovery_shares` / `recovery_threshold`
(both or neither; default 5 / 3, `2 <= threshold <= shares <= 254`). The
response then has `keys: []` and `recovery_keys` (hex): the recovery shares,
shown once and stored nowhere, never usable as unseal keys. Any other seal, or
a pool with `recovery = "none"`, refuses the two fields rather than ignoring
them; `recovery_keys` is absent from every other response. `v1/sys/init` is
frozen and behaves as it did before T454 phase 5: the two fields are not part
of its request and are ignored, and it refuses (`400`, naming `/v2/sys/init`)
to initialize a pool that would return recovery shares, since its response
has no field for them.

### Seal Status

~~~
GET /v1/sys/seal-status
~~~

~~~json
{
  "sealed": false,
  "t": 3,
  "n": 5,
  "progress": 0
}
~~~

### Seal

~~~
PUT /v1/sys/seal
~~~

Requires a valid token with root privileges.

### Unseal

~~~
PUT /v1/sys/unseal
~~~

Request body:

~~~json
{
  "key": "7df5ff90cd9417e04cbb9f6db65e0b16ce265d5108fd07e45bdae1a35bf5da6a"
}
~~~

Response:

~~~json
{
  "sealed": false,
  "t": 1,
  "n": 1,
  "progress": 0
}
~~~

### HSM Seal Status

Reports the active seal provider. With no `hsm "…"` block configured the vault
uses the classic Shamir operator-unseal; configuring an HSM seal enables
hardware-backed auto-unseal. Read-only; never returns secret material. See
`features/hsm-support.md`.

~~~
GET /v2/sys/hsm/status
~~~

Shamir (default) response:

~~~json
{
  "type": "shamir",
  "auto_unseal": false,
  "sealed": false,
  "initialized": true
}
~~~

HSM seal response:

~~~json
{
  "type": "hsm",
  "auto_unseal": true,
  "backend": "yubihsm2",
  "device_serial": "0012345678",
  "hsm_id": "yubihsm2:0012345678",
  "node_id": "node-a",
  "cluster_uuid": "…",
  "epoch": 0,
  "topology": "per-node",
  "enrolled_nodes": 3,
  "this_node_enrolled": true,
  "recovery": "none",
  "recovery_requested": "none",
  "recovery_configured": false,
  "seal_record_version": 2,
  "pqc_key_cache_ttl_secs": 60,
  "sealed": false,
  "initialized": true
}
~~~

- `topology` — `per-node` (one device per node) or `pool` (two shared devices,
  [HSM pool HA](../features/hsm-pool-ha.md)).
- `recovery_requested` — the `recovery` value in config (`recovery` is the same
  value, kept for older clients). `recovery_configured` is `true` only when the
  seal record holds a recovery key; it is never inferred from config.
- `seal_record_version` — `1` for a record written before T454 and not yet
  rewritten, `2` otherwise; `null` before init.

HSM pool response (`topology = "pool"`; T454 phase 2). There is no single
`device_serial` / `hsm_id`; each member reports its own:

~~~json
{
  "type": "hsm",
  "auto_unseal": true,
  "backend": "mock",
  "node_id": "vault-3",
  "topology": "pool",
  "min_wrap_copies": 1,
  "redundancy": "full",
  "members_active": 2,
  "members_expected": 2,
  "redundancy_warning": null,
  "members": [
    {
      "name": "hsm-a",
      "hsm_id": "mock:MOCK-A",
      "serial": "MOCK-A",
      "state": "active",
      "up": true,
      "faulted": false,
      "prefer": false,
      "holds_kek_copy": true,
      "last_error": null,
      "latency_ms": 12,
      "pending_revocations": []
    },
    {
      "name": "hsm-b",
      "hsm_id": "mock:MOCK-B",
      "serial": "MOCK-B",
      "state": "active",
      "up": false,
      "faulted": false,
      "prefer": false,
      "holds_kek_copy": true,
      "last_error": "probe: HSM transport or session failure: mock HSM MOCK-B is unreachable",
      "latency_ms": 9,
      "pending_revocations": ["vault-4"]
    }
  ],
  "under_replicated_sets": 0,
  "kek_under_replicated": false,
  "pending_revocations": [{ "member": "hsm-b", "node": "vault-4" }],
  "repair": { "repair_rate": 2, "interval_secs": 300, "last_run": { "copies_added": 0, "…": "…" } },
  "device_audit": {
    "mode": "drain",
    "interval_secs": 5,
    "members": [
      { "name": "hsm-a", "hsm_id": "mock:MOCK-A", "enrolled": true, "last_index": 412,
        "last_drain_at": 1790000100, "drained_by": "vault-1", "entries_drained": 377,
        "gaps": 0, "last_error": null },
      { "name": "hsm-b", "hsm_id": "mock:MOCK-B", "enrolled": false, "last_index": null,
        "last_drain_at": null, "drained_by": null, "entries_drained": 0, "gaps": 0, "last_error": null }
    ]
  },
  "cluster_uuid": "…",
  "epoch": 0,
  "seal_record_version": 2,
  "seal_record_topology": "pool",
  "recovery": "none",
  "recovery_requested": "none",
  "recovery_configured": false,
  "pqc_key_cache_ttl_secs": 60,
  "sealed": false,
  "initialized": true
}
~~~

- Members come from the seal record once one exists (`state` is its member
  state); before init they are the config's bootstrap list (`state:
  "bootstrap"`). `up` is `false` while the member's circuit breaker is open or
  it is `faulted` (the device behind its path is not the recorded one).
- `under_replicated_sets` counts the KEK set only; custody sets are counted by
  the custody store and exported as `bv_hsm_under_replicated_sets`.
- `redundancy` (pool of one, T454): `"full"` when the seal record has two
  active members, `"none"` for a pool of one. `members_active` counts the
  record's active members (before init: the members this node's config would
  initialize); `members_expected` is the most a pool holds (2).
  `redundancy_warning` is `null` with full redundancy, otherwise a sentence
  naming the single device and whether a recovery key exists. In a pool of one
  every set has one copy and is **not** under-replicated; the missing
  redundancy is reported here, by `hsm.pool_not_redundant` events and by
  `bv_hsm_pool_redundancy{level="none"}`.
- `last_error` is the member's last failure (operation and error class); it
  never carries key material.
- `latency_ms` is the wall time of the member's last successful command from
  this node; `pending_revocations` lists the revoked nodes whose key is still
  on that member (every node treats it as down until an admin repair applies
  them), and the top-level `pending_revocations` flattens them.
- `repair` is `GET /v2/sys/hsm/repair` (the last run on this node).
- `device_audit` (T454 phase 6): the drain `mode` (`drain`, `forced`, `off`)
  and, per member that is not retired, what this node's drains last saw:
  `enrolled` (a `bv-auditor` credential exists; `null` before this node's first
  drain), the last drained `last_index`, `last_drain_at` / `drained_by` (the
  node that wrote the cursor), `entries_drained` and `gaps` since this node
  started, and `last_error`. The credential itself never appears.
- With a recovery key (T454 phase 5) the status adds `recovery_fingerprint`,
  `recovery_threshold`, `recovery_shares` (the split), `kek_recovery_copy` and
  `recovery_progress` (shares a running recovery ceremony holds on this node;
  never the shares themselves).

CLI equivalent: `bvault operator hsm status`.

### HSM pool ceremonies (`v2` only, sudo)

Node enrollment, member replacement and repair for a `topology = "pool"` HSM
seal ([HSM pool HA](../features/hsm-pool-ha.md), T454 phase 4). Every route
needs `sudo` on its path; a vault whose seal is not an HSM seal answers `400`.
`admin_credentials` maps member names to `bv-admin` credentials for that one
request; they are never stored, logged by the server or returned.

| Method | Path | Body | Purpose |
|---|---|---|---|
| POST | `/v2/sys/hsm/bootstrap` | `bundles` (`{member: bundle JSON}`), `admin_credentials` (every configured member) | Before init, **loopback peer only, no token**: attest the configured members (one or two) and enroll this node; refused once initialized, and for a pool of one with `recovery = "none"` unless the config acknowledges it |
| GET | `/v2/sys/hsm/members` | — | Members from the seal record: `state` (`joining`/`active`/`retired`/`faulted`), `incarnation`, `retire_reason`, `previous` (earlier incarnations: fingerprints only), `pending_revocations`, `attestation_fps`, `holds_kek_copy`, this node's `up` / `last_error`; plus `max_live_members` (2), `members_active`, `members_expected` and `redundancy` |
| POST | `/v2/sys/hsm/members/{name}` | `bundle` (the JSON `provision` wrote), `gateway`, `admin_credentials` (for `{name}`) | Attest the device and add it as `joining`; every enrolled node gets a key on it. Refused when two members are not retired: a cluster has at most two HSMs (retire a failed one first) |
| POST | `/v2/sys/hsm/members/{name}/retire` | `reason` (`replaced` default, `lost`, `compromised`; recorded, informational), `allow_below_min_copies` (bool, audited) | Retire a member; refused for the last active member, below `min_wrap_copies` active members (unless `allow_below_min_copies`), when a set has no copy elsewhere, and, without a recovery key, down to one member unless the config sets `acknowledge_single_member_without_recovery` |
| POST | `/v2/sys/hsm/members/{name}/reenter` | `bundle` (from `provision` on the reset device), `gateway`, `admin_credentials` (for `{name}`) | Sudo. Rejoin a **retired** member's device after a physical reset and a fresh `provision`, as a new incarnation (`joining`). Re-attests through the pinned Yubico chain; refused when the device presents any key or attestation an earlier incarnation held, when the member is not retired or was retired before reasons were recorded, when a set still holds a copy for it (run repair first), or without an unsealed barrier. Old node credentials are replaced, never reused; raises `hsm.member_reentered` |
| GET | `/v2/sys/hsm/nodes` | — | `enrolled` (auth key per member, `signatures_valid`, `revoked`, `credentials_waiting`), `pending` (transport fingerprints), `enrolled_count`, `max_nodes` (12) |
| POST | `/v2/sys/hsm/nodes/{node_id}` | `transport_fp`, `admin_credentials` (every live member) | Enroll a node |
| DELETE | `/v2/sys/hsm/nodes/{node_id}` | `admin_credentials` | Revoke a node; unreachable members get a pending revocation |
| GET | `/v2/sys/hsm/repair` | — | `repair_rate`, `interval_secs`, `last_run` (the report below) |
| POST | `/v2/sys/hsm/repair` | `admin_credentials` (optional) | Run repair now; with credentials it also applies pending revocations, promotes joining members and installs a `bv-auditor` key on each member it has a credential for (T454 phase 6) |
| POST | `/v2/sys/hsm/rotate-epoch` | `admin_credentials` (every active member) | New wrap keys and every set re-wrapped to the next epoch; resumes an interrupted rotation |
| POST | `/v2/sys/hsm/migrate-to-pool` | — | **Loopback peer only, node sealed, no token**: move the per-node seal record onto the pool (needs `migrate_from` and a bootstrap), then auto-unseal |

~~~json
POST /v2/sys/hsm/nodes/vault-2
{ "transport_fp": "9f2c…", "admin_credentials": { "hsm-a": "…", "hsm-b": "…" } }

{ "data": { "node_id": "vault-2", "auth_key_id": "0x0101", "members": ["hsm-a", "hsm-b"],
            "transport_fp": "9f2c…", "revocations_applied": [],
            "next": "the node installs its credentials on its next unseal or membership refresh (30 s)" } }
~~~

A repair report: `sets_scanned`, `copies_added`, `copies_removed`,
`recovery_copies_added` (sets that lacked a recovery copy under a recovery key),
`under_replicated` (still missing a copy), `failures`, `invalid_custody_entries`,
`ready_to_promote`, `promoted`, `revocations_applied`, `revocations_pending`,
`auditors_installed` (members given a new `bv-auditor` credential),
`admin_capabilities` (one per member an admin-credentialed run reached, read
before any write: `member`, `hsm_id`, bv-admin's `capabilities` and
`delegated` as the device reports them, `can_install_auditor`,
`can_set_forced_audit`, `auditor_missing`, `forced_audit_missing`; empty
without `admin_credentials` or with `device_audit = "off"`),
`custody_scanned`, `started_at`, `finished_at`. A revoke response adds
`revoked_on`, `revocation_pending` (`member`, `reason`), `operator_steps` and,
when a revocation is pending, `residual_risk`.

CLI equivalents: `bvault operator hsm members | member add|retire | node
add|revoke|list | repair [--run]`.

### HSM pool recovery (`v2` only, no token)

`POST /v2/sys/hsm/recover` runs the recovery ceremony after **both** pool
devices are lost (T454 phase 5). Like `sys/unseal`, the recovery shares are
the credential: no token is checked. It is accepted only on an initialized,
**sealed** node whose seal record holds a recovery key, and only while every
member that is not retired is unreachable from this node (a transport
failure; any other answer refuses). Each request carries one of:

| Body | Effect |
|---|---|
| `share` (hex, as `init` printed it) | Add one share to this node's in-memory ceremony. Malformed, duplicated or surplus shares are refused and never echoed |
| `members` (`{name: {bundle, gateway}}`), `admin_credentials` (each new member) | Once `threshold` shares are in: recombine them (accepted only if they yield the recorded recovery key's fingerprint; every attempt consumes the shares), open the KEK and every custody set from their recovery copies, attest the new devices, enroll every enrolled node on them, wrap and verify the KEK on each, commit the record (old members `retired`, new ones `active`), bump the epoch (`rotate-epoch` on the new members), then auto-unseal through them |
| `reset: true` | Discard the shares submitted so far |

~~~json
POST /v2/sys/hsm/recover
{ "share": "5f1c…01" }
{ "data": { "progress": 1, "threshold": 3, "ready": false, "complete": false, "recovery_fingerprint": "8b0e…" } }

POST /v2/sys/hsm/recover
{ "members": { "hsm-a2": { "bundle": "{…}", "gateway": "" }, "hsm-b2": { "bundle": "{…}", "gateway": "" } },
  "admin_credentials": { "hsm-a2": "…", "hsm-b2": "…" } }
{ "data": { "complete": true, "share_indexes": [1, 4, 5], "new_members": ["hsm-a2", "hsm-b2"],
            "retired_members": ["hsm-a", "hsm-b"], "epoch": 1, "epoch_rotated": true, "rotation_error": null,
            "custody_recovered": 2, "custody_unrecovered": [], "invalid_custody_entries": [],
            "nodes_enrolled": ["vault-1", "vault-2"], "operator_steps": ["…"], "unsealed": true } }
~~~

A custody set whose recovery copy is missing, does not open or does not derive
its recorded public key is listed in `custody_unrecovered` and raised as
`hsm.crypto_failure`; it does not stop the others. A failure before the
record is committed deletes every node key the ceremony created. The event
`hsm.recovery_ceremony` records the share indexes used. CLI equivalent:
`bvault operator hsm recover`.

### Policy Schema (`sql_*` write gate)

Reports the rolling-upgrade gate for the `sql_*` policy capabilities
(features/sql-browser.md §13; behaviour under *SQL privileges* below).
Read-only, governed by the ACL on `sys/policy-schema` (not in the `default`
baseline), never returns secret material, and never opens the gate itself.

~~~
GET /v2/sys/policy-schema
~~~

~~~json
{
  "sql_capabilities_writable": false,
  "latched": false,
  "evidence_ready": false,
  "reason": "node 3: no version record: it runs a build older than the SQL write gate, or has not unsealed since it was upgraded",
  "this_node": { "node": "1", "policy_schema": 2, "host_abi_minor": 5 },
  "required": { "policy_schema": 2, "host_abi_minor": 4, "record_ttl_seconds": 180 },
  "membership": "raft",
  "nodes": [
    { "node": "1", "member": true, "policy_schema": 2, "host_abi_minor": 5,
      "updated_at": "2026-10-26T12:00:00+00:00", "qualifies": true, "problem": null },
    { "node": "3", "member": true, "policy_schema": null, "host_abi_minor": null,
      "updated_at": null, "qualifies": false, "problem": "no version record: …" }
  ],
  "baselines": { "default": "without-sql", "shared-access": "without-sql" }
}
~~~

- `membership` — `standalone` (not a Raft cluster: this node alone),
  `raft`, or `unreadable` (with `membership_error`; the gate stays closed).
- Once open: `latched: true`, `opened_at`, `opened_by`, and no `reason`. A
  latch record that does not parse is reported as `latch_error` and not
  trusted.
- `nodes` also lists records of former members (`member: false`); they are
  not required.
- `baselines` — `with-sql`, `without-sql`, `missing` or `unreadable`, per
  stored baseline that carries a gated SQL rule.

### Mounts (Secrets Engines)

**List all mounts**

~~~
GET /v1/sys/mounts
~~~

**Mount a secrets engine**

~~~
POST /v1/sys/mounts/{path}
~~~

Request body:

~~~json
{
  "type": "kv",
  "description": "Key-value store",
  "config": {
    "default_lease_ttl": "1h",
    "max_lease_ttl": "24h"
  }
}
~~~

**Unmount a secrets engine**

~~~
DELETE /v1/sys/mounts/{path}
~~~

**Remount a secrets engine**

~~~
POST /v1/sys/remount
~~~

Request body:

~~~json
{
  "from": "secret/",
  "to": "generic/"
}
~~~

### Auth Methods

**List enabled auth methods**

~~~
GET /v1/sys/auth
~~~

**Enable an auth method**

~~~
POST /v1/sys/auth/{path}
~~~

Request body:

~~~json
{
  "type": "userpass",
  "description": "Username/password authentication"
}
~~~

**Disable an auth method**

~~~
DELETE /v1/sys/auth/{path}
~~~

Disabling a `userpass` or `approle` mount also forgets the identity aliases of
the users or roles it held, at root and in every namespace (T522), as deleting
each of them would: a name later created on another mount is a new entity
everywhere. A name another mount of the same type still holds keeps its
aliases, because that mount's principal logs in as the same entities; when
the other mounts cannot be read, the aliases are kept too and reported. The
old entities keep their owner records and shares (see "Delete a user"), but
the plugin data of every entity no alias names any more is purged, which
cannot be undone: read `GET /v2/sys/plugins/{name}/entity-data` and move what
must be kept before disabling. The mount is disabled even when this step fails
partway: the response is then a `200` whose body carries a `warnings` list
naming the principals whose aliases remain (also logged at WARN on the
`security` target, and printed by `bvault auth disable` as `warning: ...`
lines); delete each of those names on a mount of the same type that does not
hold it to retry. If the mount's principals cannot be listed at all, the
warning says so: compare `GET identity/entity/aliases` (at root and in each
namespace) with the principals of the remaining mounts and delete each
leftover name the same way. OIDC, SAML, FIDO2, certificate and FerroGate
mounts keep no principals to enumerate, so nothing is forgotten when they are
disabled.

### Leases

Vault's lease paths on the system backend. The `/v1/sys` and `/v2/sys` HTTP
scopes do not route them, so a plain `PUT /v1/sys/revoke/{lease_id}` answers
`404`. They are served in-process (embedded vault mode, the in-process API) and
through `POST /v2/sys/batch`, one `write` operation per call. Vault's newer
`sys/leases/*` paths, which `vault lease revoke` uses, are not implemented; the
one `sys/leases/` path that exists, `revoke-failed`, is BastionVault's own and is
served under `/v2/sys` only.

~~~json
POST /v2/sys/batch
{
  "operations": [
    { "operation": "write", "path": "sys/revoke/kv/app/db/0f3c2a6e-…" }
  ]
}
~~~

A successful revocation is `204` in the operation's result. Inside a batch, a
refusal currently reports `500` with the reason in `errors`; the statuses below
are the ones the handlers raise.

Lease ids share one deployment-wide keyspace, so these endpoints are not
namespace-scoped yet. A request whose `X-BastionVault-Namespace` names a child
namespace is refused with `400`, and a token bound to a child namespace with
`403`. A namespaced secret's lease id starts with its namespace path, so a
root-namespace operator revokes it by its full id.

**Revoke a lease**

~~~
sys/revoke/{lease_id}            (write)
~~~

Needs `update` on `sys/revoke/{lease_id}`. Revokes the lease and deletes its
record. Revoking a token's lease revokes the token and its children. `400` when
no lease has that id (nothing was revoked), or when the id is empty, absolute or
contains `..`. `409` while another renew or revoke of the same lease is running
(nothing changed; retry). `502` when the secret backend that issued the lease
fails to revoke it, including when its mount has been removed: the lease is
**kept** in the `revoke_failed` state, retried in the background with
exponential backoff (10 s, doubling, at most 6 attempts) and then left for an
operator — see *Leases whose revoke failed* below. Expiry and token revocation
handle a failed revoke the same way, without failing the token's revocation.

**Revoke every lease under a prefix**

~~~
sys/revoke-prefix/{prefix}       (write)
~~~

Needs `update` **and `sudo`** on `sys/revoke-prefix/{prefix}`. Revokes every
lease under `{prefix}/`, matched on whole path segments: `kv/team-a` does not
touch `kv/team-ab/…`. As in Vault, a prefix with no leases under it is not an
error. Every lease under the prefix is attempted; then `409` reports how many
were busy with another request, or `502` how many failed in their backend and
were kept as `revoke_failed`.

**Renew a lease**

~~~
sys/renew/{lease_id}             (write)   {"increment": 3600}
~~~

Needs `update` on `sys/renew/{lease_id}`. Renews a secret lease whose backend
really renews it — today the KV v1 `leased_passthrough` lease. `increment` is
the requested TTL in seconds (absent or `0`: the backend's own TTL), and the
result is clamped so the lease never outlives its max_ttl from issue (the
backend's max_ttl at issue, or 30 days). The answer is the lease id,
`lease_duration` and `renewable`, never the secret's data. Refusals change
nothing: `400` for an unknown, expired, non-renewable or past-max_ttl lease;
`409` for a lease in `revoke_failed` or one another request is renewing or
revoking; `501` for a token's lease (renew it with `auth/token/renew-self` or
`auth/token/renew`) and for a backend with no renew hook, or one that answers
without a lease — no renewal is reported that did not happen.

**Leases whose revoke failed** (v2 only)

~~~
LIST|GET /v2/sys/leases/revoke-failed                 sys/leases/revoke-failed
DELETE   /v2/sys/leases/revoke-failed/{lease_id}      sys/leases/revoke-failed/{lease_id}
~~~

Both need `sudo` (the system backend's `root_paths`) plus `list` or `delete`,
and refuse a child-namespace header and a namespace-bound token like the
endpoints above. The listing's `keys` are the lease ids; `key_info` has, per
lease, `path`, `issue_time`, `expire_time`, `attempts`, `max_attempts`,
`exhausted`, `first_failed_at`, `last_failed_at`, `next_attempt_at` (absent
once exhausted), `last_error` (cut to 256 characters) and `origin` (`expiry`,
`operator`, `prefix`, `token`, `owner`, `retry`, `registration`) — never the lease's data.
`registration` marks a dynamic credential whose lease could not be registered
and whose immediate revoke failed (see *Dynamic-secret plugin mounts*).

`DELETE` force-clears one: it drops the lease record **without** asking its
backend, for an operator who has cleaned the target system up by hand. `400`
for an unknown lease or one that is not `revoke_failed` (revoke that one
instead). The `lease.revoke_failed_cleared` audit event is written first, and
if an enabled audit device cannot take it the clear is refused.

Audit events (one `security` log line each, plus an `event` entry on every
enabled audit device; lease id, counts, origin and the bounded error only):
`lease.revoke_failed` for every failed attempt, `lease.revoked` when a
`revoke_failed` lease is finally revoked or a mount ends its own lease early,
and `lease.revoke_failed_cleared`.

### Policies

**List all policies**

~~~
GET /v1/sys/policy
~~~

~~~
GET /v1/sys/policies/acl
~~~

**Read a policy**

~~~
GET /v1/sys/policy/{name}
~~~

**Write a policy**

~~~
POST /v1/sys/policy/{name}
~~~

Request body:

~~~json
{
  "policy": "path \"secret/*\" { capabilities = [\"read\", \"list\"] }"
}
~~~

**`unsharable` is refused (T591).** A policy naming the retired `unsharable`
capability is refused with **`400`** (`... names \`unsharable\` on <paths>: it
is no longer a policy capability (T591) ...`); `POST /v2/sys/policies/acl/test`
reports the same as a parse error. A stored policy that still names it loads,
the word has no effect, and a read of it carries a warning.

**A policy written in a namespace** (`X-BastionVault-Namespace: a`) may name
only paths confined to `a`: each rule's path starts with `a/` (`a/*`,
`a/secret/*`, `a/se*`, `a/+/x`) or is exactly `a`, plus the exact routes
`sys/namespace-transfer/copy` and `sys/namespace-transfer/move` (T513).
Root-namespace policies are unrestricted. Anything else is refused with
**`403`** and nothing is stored:

- a root-owned or another namespace's path (`secret/*`, `sys/*`, `auth/*`,
  `*`, `+/x`, `ab/*`, or `a/b/x` where `a/b` is a namespace):
  `policy in namespace "a" may not reference path "sys/" (belongs to namespace
  root); namespace policies must use "a"-prefixed paths, except the exact
  paths [...]` (the path as parsed, without a trailing `*`);
- a glob that ends inside the namespace's own name, which would also match
  the sibling `ab/...` and a root mount `apps/...` (T519):
  `policy in namespace "a" may not reference path "a*": it also matches paths
  outside the namespace (...); use "a"-prefixed paths such as "a/*", ending a
  glob only after a full segment`;
- every rule of a policy in a namespace whose path has a bare `+` segment (a
  rule would read the segment as a wildcard); such a namespace's stored
  policies grant nothing either, so recreate it under another path (T523,
  [namespaces-multitenancy.md](../features/namespaces-multitenancy.md)).

The same rule is applied to a namespace bundle's policies on a `.bvx` / JSON
exchange import (`sys/exchange/import`, the desktop app, a scheduled-export
restore): a policy that would be refused here, or whose text does not parse,
is skipped with its saved tests and never written, and the import (and its
preview) answers with a warning `policy "<name>" in namespace "<ns>" skipped:
<reason>`. A BVBK restore (`sys/restore`) writes policies as they are in the
backup. A policy stored in a namespace however it got there (an import before
this check, a restore, an older build) keeps, when a token's ACL is built,
only its confined rules, the exact transfer routes and its deny rules; the
others grant nothing and are logged at WARN on the `security` target with the
policy, namespace and rule patterns (T520,
[namespaces-multitenancy.md](../features/namespaces-multitenancy.md)).

**Delete a policy**

~~~
DELETE /v1/sys/policy/{name}
~~~

**Dry-run a draft policy** (graphical builder / validator)

Parse a *draft* policy and evaluate `(path, capability)` cases against it
using the production parser and ACL matcher, **without persisting**.
Requires the same capability as a policy write (`sys/policies/acl/*`).
`test` is a reserved policy name because of this route.

~~~
POST /v2/sys/policies/acl/test
~~~

Request body:

~~~json
{
  "policy": "path \"secret/data/*\" { capabilities = [\"read\", \"list\"] }",
  "name": "team-reader",
  "cases": [
    { "path": "secret/data/x", "capability": "read" },
    { "path": "secret/data/x", "capability": "delete", "policies": ["default", "totp-admin"] }
  ]
}
~~~

`name` is the name the draft would be saved under. It is optional but
recommended: it is what `granting_policies` reports for the draft's own
rules, and it is how an attached policy that *is* the draft is recognized
and skipped (so editing `default` does not merge the stored copy back in
underneath).

Per case, `policies` names the policies a real token would carry alongside
the draft; all of them are built into one ACL and evaluated together, so
the verdict matches what a token actually gets. It is tri-state:

| `policies` | meaning |
|---|---|
| absent / `null` | `["default"]` — what a normal token carries |
| `[]` | the draft alone |
| `["a", "b"]` | the draft plus exactly those |

Naming `root` is rejected with `400`: root is a synthetic superuser policy
that allows every path, so the dry-run would be meaningless. Naming a policy
the caller cannot `read` on `sys/policies/acl/<name>` is rejected with `403`
— attaching a policy reads it, and the endpoint must not become a read
oracle for one the caller could not fetch directly. It fails rather than
evaluating a narrower ACL, since an optimistically-wide verdict is the
failure this field exists to prevent.

Response (`parse_ok = false` with `errors` when the draft fails to parse):

~~~json
{
  "parse_ok": true,
  "errors": [],
  "results": [
    {
      "path": "secret/data/x",
      "capability": "read",
      "allowed": true,
      "matched_path": "secret/data/*",
      "match_kind": "prefix",
      "denied_by_deny": false,
      "granting_policies": ["team-reader"],
      "evaluated_policies": ["team-reader", "default"],
      "missing_policies": [],
      "draft_only_allowed": true
    }
  ]
}
~~~

`match_kind` is one of `exact` | `prefix` | `segment_wildcard` | `none`.
`matched_path`, `match_kind` and `granting_policies` are advisory;
`allowed` / `denied_by_deny` are authoritative (produced by the real
matcher). A case on a kv-v2 secret also applies the path-form deny that
enforcement applies (T509, through the same function): when a deny on the
secret's other data form refuses it, the row reports `allowed: false`,
`denied_by_deny: true`, no `granting_policies`, and `denied_by_alias`, the
other form's path (`null` otherwise); `draft_only_allowed` follows the same
rule. Group-gated and scoped denies are not resolved by this stateless test.

`granting_policies` names the policies that contributed the rule at
`matched_path`. It is a list because capabilities are unioned **only**
between rules whose path string is identical; across different path strings
precedence picks exactly one winning rule. That is why a narrow rule in an
attached policy *replaces* a broad rule in the draft rather than adding to
it — and `draft_only_allowed` (the verdict the draft alone would give)
disagreeing with `allowed` is precisely that narrowing. `missing_policies`
lists named policies that do not exist in the namespace, so a caller is
never misled by an ACL narrower than the token it models.

`binding_namespace` (optional) is the namespace the modelled token is bound
to: the namespace under test (the default, the `X-BastionVault-Namespace`
header) or an ancestor of it, such as `""` for a root sign-in working in the
namespace through an assignment. Any other value is rejected with `400`. With
an ancestor, the case is evaluated the way the request pipeline evaluates such
a token: attached names resolve in the binding namespace first, names missing
there resolve in the namespace under test with every rule confined to that
namespace's paths, and the draft is treated as stored in the namespace under
test, so it is confined too. A draft whose name exists in the binding
namespace never reaches such a token, and its rows decline
(`verdict_available: false`). Each row reports `binding_namespace` and
`request_namespace_policies`, the attached names taken from the namespace
under test.

~~~json
{ "policy": "...", "name": "test-sql", "binding_namespace": "",
  "cases": [ { "path": "resources/resources/db1/sql/server", "capability": "sql_select" } ] }
~~~

**Read / write saved test cases**

Effectivity test cases attached to a policy (documentation of intent + a
save-time regression gate). Stored alongside, not inside, the policy HCL.

~~~
GET  /v2/sys/policy-tests/{name}
POST /v2/sys/policy-tests/{name}
~~~

Write body (an empty `cases` array clears them):

~~~json
{
  "cases": [
    { "path": "secret/data/x", "capability": "read", "expect": "allow", "note": "sre reads" },
    { "path": "secret/data/x", "capability": "delete", "expect": "deny", "policies": ["default"] }
  ]
}
~~~

A case may carry the same optional `env` and `policies` fields the dry-run
accepts; the save-time regression gate replays them, so a saved case gates
on the same multi-policy verdict it was authored against. `policies` keeps
its tri-state on the round trip — a case saved without it reads back
without it, which is not the same as reading back `[]`.

### Permission validator

`v2` only, sudo (`root_paths`). Read-only. Reports what a userpass user's
session, a FerroGate machine alone, and the combined machine+user session may
do on every mount of every namespace in scope: the active namespace
(`X-BastionVault-Namespace`) and its descendants. Spec:
[features/permission-validator.md](../features/permission-validator.md).
A paired MCP client reaches the same route through the opt-in tools
`bv_permission_report` (`POST`, with dispatcher-side filters and caps) and
`bv_permission_report_options` (`GET`), on its token's policies and in its
token's namespace (T604; see [docs/mcp.md](mcp.md#validating-a-users-permissions)).

```
GET  /v2/sys/permission-report
POST /v2/sys/permission-report
```

`GET` returns the picker inputs:

~~~json
{ "user_mounts": ["userpass/"], "approle_mounts": ["approle/"], "sso_mounts": [{ "path": "oidc/", "type": "oidc" }], "machine_mounts": ["ferrogate/"], "machine_auth_available": true }
~~~

`POST` body:

| Field | Required | Meaning |
|---|---|---|
| `subject_type` | no | `userpass` (default), `approle` or `sso`; anything else is a 400 |
| `sso_mount` | with `sso` | OIDC or SAML auth mount whose roles the principal logs in through; any other auth type is a 400. `username` is the principal's exact SSO name (not lowercased; no `/`). Reports the `sso` profile: the role's `policies` plus those assigned in the SSO user directory, plus `default`; identity groups are not expanded, as at an SSO login. The caller needs `read` on `sys/sso/users/<oidc|saml>/<name>` and on `auth/<mount>role/<role>`. `machine_id` is ignored |
| `role_name` | with `approle`; optional with `sso` | For `sso`, the OIDC/SAML role the principal logs in through (default: the role of its last login; a principal that never signed in must name one). For `approle`, the AppRole role; the caller needs `read` on `auth/<mount>role/<name>`. Reports the `approle` profile; with `machine_id`, also `machine` and `effective` (the role's policies on that machine; refused when the machine is not approved or not bound to the role) |
| `approle_mount` | no | AppRole mount, default `approle/`; any other auth type is a 400 |
| `username` | with `userpass` | userpass user |
| `user_mount` | no | userpass mount, default `userpass/`; any other auth type is a 400 |
| `login_namespace` | no | namespace the modelled login lands in (`""` = root); omitted: the user's default (first assigned namespace, else root). One the user's namespace assignment excludes is a 400 |
| `machine_id` | no | 64-hex FerroGate machine handle; adds the `machine` and `effective` profiles (for `approle`, `subject.machine` also reports `bound_to_role` and `environments`). Without a FerroGate mount it is a 400 (`machine_auth_available: false`) |
| `machine_mount` | no | FerroGate mount, default `ferrogate/` |
| `share_paths` | no | Up to 50 namespace-qualified policy paths (`secret/data/prod/db`, `resources/resources/db1`, ...) to check against sharing rules and locks (T591); answered in `share_checks` |

Response (abridged):

~~~json
{
  "scope_namespace": "",
  "machine_auth_available": true,
  "subject": {
    "user": { "mount": "userpass/", "username": "alice", "login_namespace": "", "entity_id": "…",
              "disabled": false, "locked": false, "direct_policies": ["p-user"],
              "group_policies": ["p-group"], "token_policies": ["p-user", "p-group", "default"] },
    "machine": { "mount": "ferrogate/", "id": "…", "spiffe_id": "spiffe://…", "status": "approved",
                 "require_user_token": false, "approved_policies": ["p-user", "p-machine"] }
  },
  "profiles": [
    { "name": "user", "policies": ["p-user", "p-group", "default"], "binding_namespace": "", "child_visible": false, "refused": null },
    { "name": "machine", "policies": ["p-user", "p-machine", "default"], "binding_namespace": "", "child_visible": false, "refused": null },
    { "name": "effective", "policies": ["p-user", "default"], "binding_namespace": "", "child_visible": false, "refused": null }
  ],
  "warnings": [],
  "namespaces": [
    { "path": "",
      "profiles": { "user": { "operable": true, "via": "binding", "evaluated_policies": ["p-user", "p-group", "default"], "missing_policies": [] } },
      "mounts": [
        { "path": "secret/", "qualified_path": "secret/", "kind": "secret", "type": "kv-v2", "global": false,
          "results": { "user": { "reachable": true, "capabilities": ["read", "list"], "visible": true,
                                 "granted_below": ["read", "list"], "conditional": false,
                                 "rules": [ { "path": "secret/*", "kind": "prefix", "capabilities": ["read", "list"],
                                              "policies": ["p-user"], "qualifier": null } ] } } }
      ] }
  ]
}
~~~

- `capabilities` is the verdict on the mount path itself (`ACL::capabilities`;
  `["deny"]` when nothing grants there) over ungated rules only;
  `conditional_capabilities` are those held solely through a share- or
  group-scoped rule. `visible` is whether the mount is
  listed for the session. `rules` are the ACL's rules that can govern a path
  under the mount; `granted_below` summarises their ungated grants and is not a
  verdict. `conditional` marks a `groups`/`scopes` rule, which applies per
  object. `sharing` (T588) is the mount path's sharing verdict:
  `refused` when a `deny` sharing rule covers the whole mount (T591; it binds
  root too), else `unrestricted`, `delegated` (`share`), `owner_only`, or
  `none` when unreachable. `sharing_rules` lists the sharing rules that can
  match an item under the mount (`name`, `namespace`, `path`, `share`).
  `unsharable_below` is kept for compatibility and since T591 means "a `deny`
  sharing rule reaches under the mount" (it no longer reads ACLs).
- `share_checks` (one per `share_paths` entry): `path`, `namespace`,
  `target_kind` / `target` (the item the path names, or null), `shareable`
  (`yes` / `no` / `restricted`), `locked`, `locked_by`, `locked_at`,
  `reason`, `refused_by` (`{kind: "lock"|"rule", rule, namespace, path,
  member}` or null), `rules`, `ceiling`, and `profiles.<name>` =
  `{may_share, via}` with `via` `root`, `admin`, `share`, `owner_only` (only
  if the session owns the item) or `none`.
- `share_violations`: existing, unexpired shares in the namespaces in scope
  that a lock or rule would refuse now: `target_kind`, `target_path`,
  `namespace`, `grantee_kind`, `grantee`, `capabilities`, `expires_at`,
  `violation` (`locked`, `rule-deny`, `rule-restrict`), `rule`, `detail`. At
  most 500, then `share_violations_truncated: true`. Nothing is deleted.
- `warnings` also names every evaluated policy that still stores the retired
  `unsharable` (T591).
- `via` is why the session may operate in the namespace (`binding`,
  `child_visible`, `assignment`, `root_policy`) or why not (`not_operable`,
  `login_refused`). `global` mounts (`sys/`, `auth/`, `identity/`, ...) are
  reachable from any binding.
- An `approle` report returns `subject.approle` (`mount`, `role_name`,
  `login_namespace`, `entity_id`, `direct_policies`, `group_policies`,
  `token_policies`, `bypass_machine_binding`, `bound_machines`) in place of
  `subject.user` / `subject.machine`, and a single `approle` profile. Secret-id
  environment scopes, source-address bindings and the FerroGate machine token
  restrict a login, not the policies it carries, and are not modelled;
  `warnings` says so, and also flags a role the server's machine gate would
  refuse for lack of a bound machine.
- `refused` names why no login would mint the session (disabled user, machine
  not approved, `require_user_token`, a `root` policy, or a namespace the
  machine's assignment excludes); it then reaches nothing.
- `binding_namespace` of `machine` is where a login naming no namespace lands
  (the machine's first assigned namespace, else root); `effective` is always
  the user's login namespace (see FerroGate below). `effective` reaches another
  namespace `via: "assignment"` only where the user's and the machine's
  assignments both cover it.
- Errors: 400 (bad field, wrong mount type, FerroGate not enabled, login
  namespace not allowed), 403 (no sudo; no `read` on
  `auth/<mount>users/<name>`; no sudo on the machine preview), 404 (unknown
  user, machine or namespace), 500 (identity group expansion or namespace
  assignment unreadable).

The machine part comes from FerroGate's own read-only route, called as the
caller (sudo, `root_paths: v2/machines/*`):

```
POST /v2/auth/ferrogate/v2/machines/{id}/login-preview
```

Body: `username`, `user_policies`, `user_namespace`, `user_child_visible`,
`user_entity_id`, `user_mount` (all optional; without `username` only the
machine-only session is returned). `user_mount` is the `mount_path` the user's
session carries (`sys/permission-report` sends `userpass/`); it is stamped on
the combined session as `combined_user_mount`, and without it no assignment
widens the combined session. Returns `id`, `spiffe_id`, `status`, `approved`,
`require_user_token`, `machine_policies`, `machine_session` and, with a user,
`combined_session`, each `{ policies, metadata, namespace, refused }`:
`metadata` carries the namespace binding the login would stamp, `namespace` is
that namespace (`null` when refused) and `refused` the reason a login would be
refused for namespace reasons (else `null`). The machine session is modelled as
a login naming no namespace. It verifies no token, mints nothing and records no
login.

#### FerroGate logins and namespaces

A FerroGate machine is a namespace-assignment principal keyed by its machine
id under `ferrogate/` (`sys/identity/ns-assignment/ferrogate/{id}`, the same
root/sudo route as users and AppRoles):

- **Machine-only login** (`POST auth/ferrogate/login`): bound to the namespace
  the `X-BastionVault-Namespace` header names, else the machine's first
  assigned namespace, else root. No assignment record: unrestricted, so a
  login naming no namespace stays root-bound as before. The token carries
  `machine_id`, and the machine's assignment widens it at request time like a
  user's.
- **Combined login** (`user_token`): bound to the user session's namespace
  (and never more child-visible than it). A header naming another namespace
  is a 403 `namespace_mismatch`. The token carries the user's `username`,
  `combined_user_mount` (the user session's `mount_path`) and
  `combined_machine_id`, and no `machine_id`. At request time it reaches
  another namespace through assignment only where the user's record
  (`<combined_user_mount><username>`) **and** the machine's record
  (`ferrogate/<id>`) both cover it; a missing record for either keeps the
  strict binding. Combined tokens minted before T575 carry neither key and
  stay strict until the next login. Both keys are reserved: `auth/token/create`
  and IdP claim mappings refuse them.
- Either way the machine's assignment must permit the namespace: otherwise a
  403 `namespace_not_assigned`, an unknown namespace a 404. A refused combined
  login leaves the user token valid.

### Server Info

Returns identity + lifecycle facts the GUI's *Server Info* dialog
also reads. Useful for monitoring tooling that wants a single
endpoint covering version, uptime, and storage flavour.

~~~
GET /v1/sys/info
~~~

The endpoint answers without a token, but the payload has two
disclosure tiers. `initialized` and `sealed` are always returned —
callers need them before a token can exist (`bvault status` against a
fresh vault, the GUI connect screen). The build-fingerprinting fields
are returned **only** to a caller presenting a live token, because an
exact version maps straight onto known CVEs and `started_at` /
`uptime_seconds` leak patch cadence. Any valid token unlocks them; no
particular policy is required.

Unauthenticated response:

~~~json
{
  "initialized": true,
  "sealed": false
}
~~~

Authenticated response:

~~~json
{
  "initialized": true,
  "sealed": false,
  "version": "0.5.20",
  "started_at": "2026-05-14T18:00:00Z",
  "uptime_seconds": 3712,
  "storage_type": "hiqlite"
}
~~~

The restricted fields are **omitted**, not nulled, so the anonymous
body is a strict subset of the authenticated one. Clients should read
them defensively. For unauthenticated liveness/seal probing (load
balancers, readiness checks), `GET /v1/sys/health` remains the
purpose-built endpoint.

### Cluster Status

~~~
GET /v1/sys/cluster-status
~~~

~~~json
{
  "storage_type": "hiqlite",
  "cluster": true,
  "node_id": 2,
  "is_leader": false,
  "cluster_healthy": true,
  "raft_metrics": { }
}
~~~

Gated. The payload names the Raft leader and enumerates cluster
membership, which for a secrets manager is target selection — it points
at the single highest-value node to attack or disrupt — so it is not an
anonymous route. A caller qualifies either by presenting a live token
(any valid token; no particular policy required) or by connecting *from
one of the cluster's own machines*: the request's TCP source address is
loopback, or it appears in the storage backend's configured `nodes`
list. That exception is what keeps `bvault status` working when an
operator runs it on the server itself with no token in the environment.
Everyone else gets `403`.

The check uses the socket peer address, never an `X-Forwarded-For`
value, so it cannot be claimed with a header. Peer hostnames from
`nodes` are re-resolved periodically (30s), so a peer that restarts on a
new address keeps qualifying.

Note that unlike `sys/info`, no field here is tiered for anonymous
callers — `storage_type` is precisely what `sys/info` withholds, so
returning it here would reopen that disclosure.

`storage_type` is reported by the backend itself and is one of `file`,
`mysql`, `hiqlite` or `mock`; `unknown` means a backend that does not name
itself, never a guess. `cluster` is `true` only when the physical backend
really is a Raft cluster, and `node_id` / `is_leader` / `cluster_healthy` /
`raft_metrics` are **omitted** rather than defaulted when it is not.
`raft_metrics` is openraft's `RaftMetrics` serialised as-is (openraft 0.10
since hiqlite 0.17): clients should read the fields they need
(`current_leader`, `state`, `current_term`, `last_applied`, `last_log_index`,
`membership_config`) and ignore the rest, which can grow with an upgrade. Up to
and including 0.41.18 these fields were inferred from the reporting
crate's own compile-time features, and a clustered node answered
`{"storage_type": "file", "cluster": false}`; do not treat that response
from an older server as ground truth about the storage layer.

### Identity Groups

User-group and AppID-group records that fan policies out to every
member at login time.

~~~
LIST   /v1/identity/group/user
GET    /v1/identity/group/user/{name}
PUT    /v1/identity/group/user/{name}
DELETE /v1/identity/group/user/{name}
GET    /v1/identity/group/user/{name}/history

LIST   /v1/identity/group/app
GET    /v1/identity/group/app/{name}
PUT    /v1/identity/group/app/{name}
DELETE /v1/identity/group/app/{name}
GET    /v1/identity/group/app/{name}/history
~~~

Write body:

~~~json
{
  "description": "Platform engineering",
  "members": ["alice", "bob", "felipe2"],
  "policies": ["engineering-shared"]
}
~~~

### Sharing

Per-target CRUD plus a caller-introspecting feed. `target` is
`base64url(no-pad)` of the canonical target path so KV paths
containing slashes fit a single URL segment.

For `kv-secret` the target is the secret's logical path `<mount>/<name>`,
taken verbatim (T499): `secret/data/x` names a secret called `data/x`,
not `x`. `sys/kv-owner/transfer`, `sys/kv-owner/claim`,
`identity/owner/kv/<b64>` and `sys/owner/backfill`'s `kv_paths` read
paths the same way. A KV request whose name has an empty or `..` segment,
surrounding whitespace, or a trailing `/` on anything but a list is
refused with a 400 once the ACL allowed it (a 403 otherwise), root
included; a secret an earlier release stored under such a name is
reachable only with storage tools. If the T499 key-switch marker
(`sys/owner/meta/`) cannot be read, KV requests and every share endpoint
(`identity/sharing/...`, whatever the share's kind) get a 500, root
included; rewrite the marker as `1`, never delete it
(`features/per-user-scoping.md`).
While that marker is unset, writes, deletes, owner changes and shares on
the secrets whose key moves at the switch answer 503: see "KV key-split
datafix pending" below for which ones and what to do.

A KV path that names no secret has no owner, share or asset group
(T506): a kv-v2 mount's `config`, `data/`, `destroy/` or `undelete/`
without a name, a path no kv-v2 route serves (`configs/x`) and the mount
root. `scopes = ["owner"]`, `scopes = ["shared"]` and group-gated rules
refuse them with a 403 (no first-write carve-out), and a write there
records no owner, so `secret/config` is no longer reached through the
secret named `config`. Rules without a scope or group gate are unchanged;
on a kv (v1) mount `kv/config` is an ordinary secret.

A deny rule on a KV v2 secret applies in either path form (T504):
`secret/data/<p>` and `secret/<p>` both refuse every route to the secret,
`metadata/`, `destroy/` and `undelete/` included, unless the plain rule
that governs the request is more specific on the secret's name and no
group-gated or scoped rule on the other form denies (`deny secret/*` with
`allow secret/data/team/*` still reads `team/`). Specificity is measured
from the name, so the `data/` or `metadata/` segment weighs nothing and a
tie goes to the deny: `deny secret/*` with `allow secret/data/*` refuses
every read, and with `allow secret/metadata/*` every list (Vault allows
both). Allows still match only the form the request uses. A deny on
`secret/data/x` also refuses a secret literally named `data/x`, whose
short form is that path.

~~~
GET    /v1/identity/sharing/by-target/{kind}/{target}/{grantee}
PUT    /v1/identity/sharing/by-target/{kind}/{target}/{grantee}
DELETE /v1/identity/sharing/by-target/{kind}/{target}/{grantee}
LIST   /v1/identity/sharing/by-target/{kind}/{target}
LIST   /v1/identity/sharing/by-grantee/{grantee}
LIST   /v1/identity/sharing/for-me
~~~

Put body:

~~~json
{
  "target_kind": "kv-secret",
  "target_path": "secret/app/db",
  "grantee_kind": "group_user",
  "capabilities": ["read", "list"],
  "expires_at": "2027-01-01T00:00:00Z"
}
~~~

- `grantee_kind`: `entity` (default) | `group_user` | `group_app`.
- `target_kind`: `kv-secret` | `resource` | `asset-group` | `file`.

Who may call these (`by-target` routes), besides the route's own ACL check
(T588, `features/per-user-scoping.md` §5):

- **Root** — always.
- **The target's owner, or a token carrying the `admin` policy** — list, read,
  revoke and grant any capability.
- **A caller whose policy grants `share` on the target's policy path**
  (`<mount>data/<name>` for a kv-v2 secret, `resources/resources/<name>`,
  `files/files/<id>`, `resource-group/groups/<name>`, `<ns>/`-prefixed in a
  namespace) — list, read and revoke, and grant only capabilities it holds on
  the target itself (403 `not held on <path>: <caps>` otherwise). Never a grant
  on an `asset-group`.
- **Sharing rules and locks** (T591, below) refuse a grant first, for every
  caller, root included: 403 `sharing is locked on <path> ...` or `sharing is
  refused on <path> by sharing rule <name> (namespace <ns>, path <glob>) ...`.
  A `restrict` rule's ceiling then bounds the grant: 403 `sharing rule(s)
  <names> allow sharing this target with <grantees> only ...`, `... grant
  <caps> only; refused: <caps>`, `... require an expiry ...` or `... cap a
  share of this target at <ttl> ...`. Listing, reading and revoking are never
  refused by them, and existing shares keep working. A grant on an asset
  group meets the rules and locks of its current members (`... through its
  member <member>`).
- The policy capability `unsharable` (T588) is retired (T591): a stored policy
  naming it loads and the word has no effect.

Anyone else gets 403 `only the target's owner, an administrator, or a caller
whose policy grants \`share\` on <path> can manage its shares`.

#### Sharing rules (T591)

`v2` only. Whether an item may be shared, by path; binds every caller, root
included. Spec: [features/sharing-rules.md](../features/sharing-rules.md).
Every route needs `sudo` on it (the sys backend's `root_paths`); the namespace
header selects the namespace, as for policies.

```
LIST|GET /v2/sys/sharing-rules
GET      /v2/sys/sharing-rules/{name}
POST|PUT /v2/sys/sharing-rules/{name}
DELETE   /v2/sys/sharing-rules/{name}
```

Write body: `{"rule": "<HCL or JSON>"}`, or the fields themselves:

~~~json
{ "path": "secret/data/prod/*", "share": "restrict",
  "allowed_grantees": ["group:sre", "entity:3f1c..."], "max_capabilities": ["read", "list"],
  "require_expiry": true, "max_ttl": "72h", "description": "prod to SRE only" }
~~~

~~~hcl
sharing_rule "prod-restricted" {
  match {
    path = "secret/data/prod/*"
  }
  share            = "restrict"
  allowed_grantees = ["group:sre"]
  max_capabilities = ["read", "list"]
  max_ttl          = "72h"
}
~~~

- `share`: `deny` (refuse), `allow` (neutral; never overrides a `deny`) or
  `restrict` (needs at least one of the six ceilings; they are refused on the
  other two). `max_ttl` implies `require_expiry`. Two ceilings bind only
  third-party shares (T613): `deny_external_static` (`true`: a share to a
  person outside the vault must be a dynamic credential) and
  `max_external_uses` (1–100, the most reveals such a share may allow). A
  rule using either is stored as version 2, which a build older than T613
  refuses (so it refuses grants under it rather than ignore it): write such
  rules once every node runs this release. Grantees are stored as
  `entity:<id>`, `group_user:<name>`, `group_app:<name>` (`group:` is a user
  group). Unknown fields, and any key in `match` but `path`, are a 400.
- `path`: a policy-style glob (trailing `*` prefix, `+` one segment), matched
  against every policy path of the target (all kv-v2 forms of a secret,
  `resources/resources/<n>` and `resources/secrets/<n>/`, `files/files/<id>`,
  `resource-group/groups/<n>`). Inside namespace `a` it must start with `a/`
  (400 otherwise). Rules of every ancestor namespace apply too.
- A rule as read: `name`, `namespace`, `version`, `match`, `path`, `share`,
  `allowed_grantees`, `max_capabilities`, `require_expiry`, `max_ttl`,
  `max_ttl_seconds`, `deny_external_static`, `max_external_uses`,
  `description`, `hcl`, `updated_at`, `updated_by`. The
  list returns `keys`, `rules` (this namespace) and `inherited` (ancestors').
- Writes and deletes are recorded in the share history (`rule-write`,
  `rule-delete`, target kind `sharing-rule`).

#### Item locks (T591)

`v2` only (`/v1/...` is a 400). `{kind}` and `{target}` as in
`identity/sharing/by-target/...`.

```
GET          /v2/identity/sharing/locks/{kind}/{target}
PUT|POST     /v2/identity/sharing/locks/{kind}/{target}     { "reason": "..." }
DELETE       /v2/identity/sharing/locks/{kind}/{target}
```

`GET` is open to whoever may list the target's shares; `PUT` / `DELETE` to
root, an `admin` token or the owner (a `share` holder gets 403). All three
answer the target's sharing status:

~~~json
{ "target_kind": "kv-secret", "target_path": "secret/prod/db",
  "locked": true, "locked_by": "<entity id>", "locked_at": "2026-12-09T10:00:00Z", "reason": "audit hold",
  "shareable": "no", "refused_by": { "kind": "lock", "member": null },
  "rules": [ { "name": "prod-restricted", "namespace": "", "path": "secret/data/prod/*", "share": "restrict" } ],
  "ceiling": null }
~~~

Lock changes are recorded in the share history (`lock`, `unlock`). Deleting
the item clears its lock; renaming it moves the lock; a namespace transfer
locks the copy before carrying its shares (which are then refused there,
warning `sharing-lock-carried`).

`identity/sharing/for-me` returns the caller's direct entity shares
plus group shares the caller is entitled to (group shares only
surface when at least one of the caller's policies carries
`metadata.group_shared_resources = "true"`):

~~~json
{
  "entity_id": "08c9c6d3-...",
  "group_shared_resources": true,
  "entries": [
    { "target_kind": "resource",   "target_path": "server-01",   "grantee_kind": "entity" },
    { "target_kind": "kv-secret",  "target_path": "secret/app/db", "grantee_kind": "group_user" }
  ]
}
~~~

### KV key-split datafix pending

The T499 datafix gives every KV secret an owner and share key of its own.
Until its marker (`sys/owner/meta/kv-key-split-version`) is set, every node
keeps the pre-T499 keys; after a failed unseal pass it is retried in the
background (five times, 5 to 80 s apart) and again at every unseal (T511).
While it is pending, a request that would record an owner or a share under a
key the switch moves is refused with a 503, for every caller, root included:

- KV writes and deletes (through `data/`, `metadata/`, `destroy/`,
  `undelete/` or the version 2 short form) of:
  - every secret, through any route (the version 2 short form included), on
    a mount whose path has `data` or `metadata` as its second segment
    (`apps/data/`, in any namespace), on a mount whose path starts with one
    of them inside a one-segment namespace (`data/` in `team`), and on every
    mount of a namespace whose path has one of them as its second segment
    (`team/data`);
  - on a kv or kv-v2 mount whose path is one segment (`secret/`, `kv/`) in
    the root namespace, a secret named `data` or `metadata` or whose name
    starts with `data/` or `metadata/`;
  - on a kv (version 1) mount whose path is one segment, in any namespace,
    the same names;
  - on any other kv-v2 mount whose path has more than one segment
    (`team/kv/`), in any namespace, every secret through `data/`,
    `metadata/`, `destroy/` or `undelete/`; the version 2 short form
    `team/kv/<name>` is not refused on such a mount.
- Owner claims and transfers (`sys/kv-owner/*`), `sys/owner/backfill` stamps
  (not a dry run) and share grants and revokes naming `<mount>/<name>` whose
  second segment is `data` or `metadata` (a one-segment mount and a name that
  is or starts with `data` or `metadata`, or a mount like `apps/data/`), in
  any namespace, and any name whose namespace path followed by `<mount>/<name>`
  has one of them as its second segment (any name in `team/data`, or on the
  mount `data/` in `team`).
- A namespace-transfer `move` whose source is such a secret, refused before
  anything is written, dry run included; a copy is unaffected.

Reads are never refused, and every other secret and engine is unaffected.
After an unseal whose pass completes there is no such window.

When the background retry gives up, the `security` log says `kv key split
datafix gave up` and the names above stay read-only for everyone until a
pass completes. Find the cause in the `migration` warnings (`kv key split
datafix retry N of 5 failed: ...`, or the unseal's `owner/share ns-scope
datafix failed`), fix it (an unreadable namespace mount table, a storage
fault), then seal and unseal a node: the pass runs at unseal and every node
follows the replicated marker. To stop writes elsewhere meanwhile, a deny
policy works as usual. Never set an unset marker by hand: it would switch
every node to the new keys without moving any record, leaving the moved
secrets unowned, so any owner-scoped user could take one with a first write.
(Rewriting an unreadable marker as `1`, under "Sharing", is a different case:
there the datafix had completed.)

### Namespace transfer (copy and move, `v2` only)

Copy or move one resource or KV secret to another namespace with its
versions, its shares, its asset-group membership and, for a resource, its
change history
([features/cross-namespace-copy-move.md](../features/cross-namespace-copy-move.md),
T494). Attached files stay in the source namespace's files engine unless
the move stays inside one namespace.

~~~
POST /v2/sys/namespace-transfer/copy
POST /v2/sys/namespace-transfer/move
~~~

~~~json
{
  "kind": "resource",
  "source":      { "namespace": "team-a", "mount": "resources", "path": "db1" },
  "destination": { "namespace": "team-b", "mount": "resources", "path": "db1" },
  "on_conflict": "refuse",
  "dry_run": false
}
~~~

- `kind`: `resource` | `kv-secret` (a KV v2 mount; `path` is the secret path).
  `namespace` `""` is the root namespace. `mount` must be a mount of that
  kind's engine (`resource` or `kv-v2`) in that namespace that the caller
  can see, and must not carry a namespace prefix: name the namespace in
  `namespace`, never as `{ "namespace": "", "mount": "team-a/secret" }`
  (400). A mount that starts with its own namespace's path
  (`{ "namespace": "team-a", "mount": "team-a/secret" }`) is refused too
  (400), because the router reads such a path as already qualified. A
  mount that lives only in the root table (`sys/`, `identity/`, ...) is no
  mount inside a namespace and is refused (400). Two spellings of the same
  item are refused as one (400). A namespace that does not exist, one the
  token may not operate in, and a mount the caller cannot see there all get
  the same 400 (`<field>: namespace '<ns>' has no <engine> mount '<mount>/'
  the caller can see ...`), so the answer tells nothing about a namespace
  the caller may not use; a child namespace a mount's path starts with is
  named only to a caller who may operate in it.
- The route itself is evaluated in the request's **active namespace** (the
  `X-Vault-Namespace` header, root when absent), so the caller's policy must
  grant `update` on the route (`sys/namespace-transfer/copy` or `.../move`)
  and on `sys/capabilities-self` there. A root-namespace policy names it like
  any `sys/` path (`sys/namespace-transfer/*` works). A **token born in a
  namespace** gets it from a policy of its own namespace that names
  `sys/namespace-transfer/copy` and/or `sys/namespace-transfer/move`
  **exactly** (T513). These two exact paths are the only root-owned paths a
  namespace policy may name: a glob (`sys/namespace-transfer/*`), another
  operation or any other `sys/` path is still refused at write time (403).
  The rule counts only when the active namespace is the token's own: in a
  descendant (even with `child_visible`), at root or anywhere else it is
  ignored, and a namespace's policy reached by a root sign-in working there
  never grants the route (T471 confines it to that namespace's paths). A
  caller without the grant gets the same `403 permission denied` whatever
  namespace the header or the body names, existing or not.
  `sys/capabilities-self` is granted to every namespace token (implicit
  `namespace-self`) and reports the route as this rule decides it. A token
  bound to CIDRs (`token_bound_cidrs`) is refused before any
  step (403, `tokens bound to CIDRs cannot run namespace transfers`): the
  steps are internal sub-requests that carry no client address, so the
  binding could not be checked on them. A use-limited token (`num_uses`)
  spends one use per step (every read, rights check, import, share write
  and delete), so a transfer can run out partway. That is data-safe: what
  was copied stands, and a move deletes the source only once the copy is complete.
  The exception is an overwrite whose token runs out between its delete and
  its import, which leaves the destination deleted like any failed overwrite.
- Every step is an ordinary request made with the **caller's token** in the
  namespace it touches. The caller needs:
  - `update` on the route (no built-in policy grants it; see above for a
    token born in a namespace) and on `sys/capabilities-self` (granted by
    `default`, and implicitly to a namespace token);
  - read (and list on `resources/secrets/<name>`) on everything read at the
    source;
  - write on the destination item and, for a resource, on each
    `resources/secrets/<name>/<key>`;
  - `delete` on the source item for `move` and on the destination item for
    `overwrite`.

  The token must be valid in both namespaces. For a token born in namespace
  `a` that is `a` and, with `child_visible`, its descendants: it can copy or
  move between any two of them (`a`'s own mounts, `a` and `a/b`, `a/b` and
  `a/c`), never to or from a sibling or an ancestor (the 400 above), even
  when an operator's namespace assignment lets the principal in there: a
  policy of `a` names only `a/` paths (a partial-segment glob such as
  `path "a*"` is refused, and grants nothing if stored, T519). A plain copy relies on the
  destination import's own ACL check. A `move`, an `overwrite` or a
  `dry_run` first checks the rights it needs through `sys/capabilities-self`,
  before anything is written. A missing right is a 403 naming it; the first
  denied read refuses the whole transfer.
- `on_conflict`: `refuse` (default, 409 naming the path), `rename` (the
  path if free, else the first free `<path>-2` … `<path>-100`, each tried as
  a refused-on-conflict import so the ACL checks every name; it stops at the
  first other refusal), `overwrite` (the import is tried first and, if the name is free, that is
  all; if the name is taken, an ordinary DELETE of the destination item
  runs, which also revokes its owner, shares and asset-group membership,
  and then the import; not atomic: if the import then fails, the error
  says the destination was deleted). Before that delete a resource
  overwrite asks the destination, writing nothing, whether it would refuse
  the import as a new item under that name (the bundle, a connection
  profile's `agent_access` consent, the brokered-resource gate with no
  asset-group tier, since the delete prunes the name from every group); if
  it would, that refusal is returned with `nothing was deleted: <destination>
  is untouched`. Only a change between that check and the import (a tier or
  type configuration edited meanwhile, a failed group prune) can still fail
  after the delete. A destination content refusal (a brokered resource
  receiving a static SSH credential) is returned as is and never treated as
  a taken name.
- `dry_run`: every read, rights check and collision check, nothing written;
  a resource `overwrite` also asks the destination whether it would refuse
  the import.
- `move` re-reads the source after the copy and deletes it only if nothing
  changed; otherwise it answers 409 and keeps both, saying what was written.
- The caller owns the copy; a resource's `transfer-in` history entry records
  the origin and the origin owner. At most 1000 secrets per resource (400).
- A soft-deleted KV version cannot be read, so it arrives destroyed with a
  `deleted-version-not-recoverable` warning; the source is never undeleted.
  On a `move` the warning says that the move deletes the only recoverable
  copy of that version: once the source is deleted, it cannot be undeleted.
- **Shares.** The source's shares are read through
  `identity/sharing/by-target/...` (only the item's owner or an
  administrator may list them; otherwise `shares-unreadable`). Each is
  checked against the destination: an entity grantee is kept when it lives
  in the destination or root namespace, a group grantee when a group of
  that name exists in the destination. A share is written only when the
  caller holds create or update on its `identity/sharing/by-target/...`
  route in the destination, and it goes through that route, so the owner
  check, capability normalisation and root-entity re-pointing apply.
  Capabilities are carried unchanged (`connect` included) and the share
  history records `copy` or `move`. Every share left behind is a warning;
  if none is written, `all-shares-dropped` too. `transferred.shares` counts
  the shares written (on a dry run, those that would be).
- **Asset groups.** The item is added to the destination's own asset group
  of the same name, through `resource-group/groups/<name>` as the caller,
  only when that group exists there (not merely inherited), the caller can
  see all of its members, and may modify it. A group is never created;
  otherwise `group-membership-dropped` (subject: the group name). A KV
  secret carries the groups that list it by its own `<mount>/<name>` and
  joins the destination's as its own name, so `data/x` never carries `x`'s
  (T507); a group listing it only through a kept pre-T507 member
  (`secrets_legacy_kept`) is not carried. While the asset-group key switch is pending (see "Asset-group key
  switch pending") a KV secret carries no membership at all, with one
  `group-membership-not-carried` warning (subject: the source item).
- **Files** (resources): each namespace has its own files engine and blobs
  are not copied, so attached files are re-pointed (`files/files/repoint-resource`)
  only by a move within one namespace, after the source is deleted.
  Otherwise `files-not-transferred` (subject: the resource name) says how
  many stay where they are.
- A server error while carrying shares or groups (after the import, before
  a move deletes anything) answers with the error, says that the copy was
  written and the source is untouched, and counts the shares written before
  the one that failed. Checking attached files never fails a transfer: a
  fault there is a `files-not-transferred` warning with its status.

Response (counts and warnings only, never a value):

~~~json
{
  "transferred": { "secrets": 2, "versions": 5, "history": 4, "shares": 0 },
  "warnings": [{ "code": "policies-not-carried", "subject": "team-a/resources/db1", "message": "…" }],
  "dry_run": false,
  "destination": { "namespace": "team-b", "mount": "resources", "path": "db1" }
}
~~~

Warning codes: `deleted-version-not-recoverable`, `unversioned-secret`,
`origin-owner-unreadable`, `collision-not-checked` (dry run without read on
the destination), `destination-replaced`, `renamed`, `policies-not-carried`,
`kv-environment-overrides-normalized`. That last one appears when KV
versions carry environments. Overrides are rebuilt from per-environment
reads, so every environment reads the same in the destination, but an
override equal to its base value is not carried.

Relation warning codes. Share warnings name the grantee (entity id or
group name) as `subject` and list the capability names:
`grantee-not-in-destination`, `group-not-in-destination`, `cannot-grant`,
`share-expired`, `unknown-grantee-kind`, `share-not-written` (the
destination refused a planned share), `all-shares-dropped` and
`shares-unreadable` (subject: the source item). Groups and files:
`group-membership-dropped`, `group-membership-unreadable`,
`group-membership-not-carried` (a KV secret while the asset-group key
switch is pending), `files-not-transferred`. A dry run reports the same warnings without
writing; it cannot check the share route's owner rule, which the import
satisfies by making the caller the owner.

`bvault transfer` prints its own `overwrite-not-atomic` notice before it sends
an overwrite; the server does not return that code.

**Internal import routes.** The transfer writes through two building-block
routes, `resources/v2/transfer/import/<name>` and
`<kv-mount>/v2/transfer/import/<path>`. They are **internal-only**: the
transfer marks its own import sub-requests in-process, and any other request
to either path, over HTTP (`/v1` or `/v2`) or in-process, is answered exactly
as an unknown route at that place: 403 when the token's policies or its
namespace binding do not let it write the literal path, otherwise 404. Its
body is never read and the item never looked up, so the answer does not
reveal whether the mount or the item exists. One difference remains: the
namespace request-rate (429) and storage (507) quotas run before a real
unknown route is dispatched but not before this 404, so a token over its
namespace's quota gets the 404 here and the 429 or 507 there. A client therefore cannot write
an item with a history, origin or version author of its choosing. The marker
is trusted in-process: any Rust code linked into the server can set it, no
client (HTTP, MCP, WASM or process plugin) can. An import the route refuses
as an unknown route fails the transfer with a 500 internal error, never a
404. The transfer's own imports take the item as the transfer read
it (versions with their numbers and timestamps, history, settings), refuse
a name that is taken (`on_conflict` accepts `refuse` only; rename and
overwrite are the transfer's own doing, see above) and carry at most 1000
secrets per resource (400). A resource import with `check_only: true`
writes nothing: it answers `checked`, or the refusal the import would meet
(the overwrite's pre-check above). An import whose answer names another
item than the one checked fails with a 500 naming the item, which was
written without an owner record (logged on the `security` target). As
defence in depth they are also authorised as a write of the **real** item (`<mount><path>` for KV,
`resources/resources/<name>` for a resource, and each
`resources/secrets/<name>/<key>`), so deny rules, owner and share scopes and
per-secret paths apply as for a normal write. `sys/capabilities-self` on an
import path reports the real item's capabilities, which is how the transfer
checks its rights before a move, an overwrite or a dry run.

### Caller introspection

~~~
GET /v1/identity/entity/self
~~~

Returns the caller's `entity_id`, `username`, `mount_path`,
`role_name`, and (when the entity record exists) `primary_mount`,
`primary_name`, `created_at`, and `aliases[]`. Lazily resolves the
entity from the caller's alias if the token's metadata has no
`entity_id` yet.

### Self-Service Profile

Everything a signed-in operator may change about their own account
without an administrator. Every route resolves the principal from the
request token — none of them take a username, and none can reach another
operator's record. **v2-only.** Granted to every authenticated token by
the built-in `default` policy (see `features/self-service-profile.md`).

~~~
GET  /v2/sys/identity/profile/self
POST /v2/sys/identity/profile/self/password
POST /v2/sys/identity/profile/self/contact
GET  /v2/sys/identity/default-account/self
POST /v2/sys/identity/default-account/self
~~~

**Read the profile.** Never 404s: a token with no userpass login behind
it (root, `auth/token/create` child, AppRole, OIDC) still gets a
well-formed document with the `can_*` flags false.

~~~json
{
  "username": "alice",
  "auth_mount": "auth/pass/",
  "auth_method": "userpass",
  "entity_id": "…",
  "policies": ["standard-user", "default"],
  "email": "alice@example.com",
  "phone": "+55 21 1234-5678",
  "disabled": false,
  "fido2_enabled": false,
  "totp_mfa_enabled": false,
  "can_change_password": true,
  "can_edit_contact": true,
  "can_edit_default_account": true,
  "default_account": {
    "mount": "userpass/", "name": "alice",
    "linux": "alice-svc", "macos": "", "windows": "CORP\\alice",
    "has_windows_password": true,
    "updated_at": "2026-07-01T00:00:00Z"
  }
}
~~~

The auth mount is recovered from the token's own login path, so it names
the mount that actually issued the token (`auth/pass/`) rather than the
`userpass/` literal every userpass mount stamps into token metadata.

**Change your own password.** Both fields required; the current password
is verified before anything is written. Refused (400) when the token did
not come from a userpass login, when the account is FIDO2-only, and when
the new password is shorter than 8 characters or equal to the current
one; 403 when the account is disabled or the current password is wrong.
A wrong current password is recorded on the user-audit trail but does
**not** feed the account-lockout counter — otherwise anyone holding a
live token could lock its owner out. Sessions issued before the change
are not revoked.

Both writes re-read the account when they write (T531): `404` when it was
deleted meanwhile (nothing is written back), `403` when it was disabled
meanwhile, and for a password change `409` when an administrator reset the
password meanwhile (sign in again). Fields the write does not change keep
their current stored values.

~~~json
{ "current_password": "…", "new_password": "…" }
~~~

**Contact details.** Write-preserve: a field absent from the body keeps
its stored value, an empty string clears it. Informational only — never
used for authentication, notification, or account recovery.

~~~json
{ "email": "alice@fgv.br", "phone": "+55 21 9999-0000" }
~~~

**Your own default resource accounts.** The caller-scoped sibling of the
admin `/{mount}/{name}` route below. Every field is write-preserve, so a
partial update is safe and re-saving without retyping the stored Windows
RDP password does not wipe it; clearing every field deletes the record.
The write response masks the password (`has_windows_password` only). The
`GET` is the one place the stored password is returned, and only ever to
its own owner — the connect host injects it into the RDP session.

~~~json
{ "linux": "alice-svc", "windows": "CORP\\alice", "windows_password": "…" }
~~~

### Connect-Only Access

The `connect` capability lets a policy grant the ability to open a
Rustion-brokered session to a resource **without** read access to its
stored credentials:

~~~hcl
path "resources/secrets/db-prod/*" {
  capabilities = ["connect"]
}
~~~

`read` and `root` imply `connect`. The credential is resolved server-side
and injected by the bastion; the connect-only caller never reads it.

**Effective capabilities (v2-only):**

~~~
POST /v2/sys/capabilities-self
~~~

Body `{ "paths": ["resources/secrets/db-prod/"] }`. Returns the caller's
capability strings per path (Vault-compatible): a top-level `capabilities`
map plus per-path keys. The GUI uses this to hide credential values when a
caller has `connect` but not `read`.

**Connect-only session open (v2-only):**

~~~
POST /v2/rustion/session/open
~~~

Enforces `connect`/`read`/`root` on `resources/secrets/<resource_name>/`
before resolving credentials. When given a credential reference instead of
raw `credential_material`, BastionVault resolves the secret server-side:

~~~json
{
  "resource_name": "db-prod",
  "credential_source": { "kind": "secret", "secret_id": "ssh" },
  "target_host": "10.0.0.5",
  "target_port": 22,
  "target_protocol": "ssh"
}
~~~

The `secret` (ssh-password shape), `ssh-engine` and `provider` credential
kinds are resolved server-side; `provider` takes `provider_account_id` (see
*Credential providers at Connect* below). v1 `POST /v1/rustion/session/open`
(raw `credential_material`) is unchanged.

**Exec form (T483, [rustion-agent-exec](../features/rustion-agent-exec.md)).**
`"kind": "exec"` with `"command": "<1-4096 bytes, no NUL>"` asks for a ticket
that runs exactly that command once. It needs `"target_protocol": "ssh"` and a
`target_hostkey_pin`; the command is sealed into the BVRG-v1 envelope next to
the credential, recording is forced to `always` and `max_renewals` to `0`, and
the ticket is not bound to the caller's address (the vault, not the caller's
machine, redeems it). An `ssh-engine` (`ca`) source is minted with
`force-command=<command>`, at most 60 s, and must carry no extension.
Only bastions that list `ssh_exec` in `capabilities` on
`GET /v1/authorities/self` and carry an SSH listener pin are tried; a bastion
that answers the open without `"kind": "exec"` has its session ended with a
`kill` envelope. Refusals: `400 exec_kind_invalid`, `400 exec_command_invalid`
(`command_empty`, `command_too_long`, `command_contains_nul`,
`command_without_exec_kind`, `command_not_text`), `400
exec_protocol_unsupported`, `400 exec_hostkey_pin_required`, `400
envelope_too_large` (the sealed envelope would pass the bastion's 16384-byte
cap; nothing is posted), `409 exec_unsupported` (no candidate advertises
`ssh_exec`, has a listener pin, or answered the capability read), `502
exec_kind_not_echoed`, `422 exec_certificate_refused`. The `201` adds:

~~~json
{ "kind": "exec", "ssh_dial_host": "bastion-1.internal", "ssh_dial_port": 2222,
  "ssh_host_key_pin": "SHA256:…", "credential_kind": "ssh-password" }
~~~

**Agent RDP form (T138, [mcp-brokered-sessions](../features/mcp-brokered-sessions.md) §7.7).**
`"kind": "rdp-agent"` with `"agent_session_id": "ar_…"` asks for a ticket for
one MCP agent RDP call. It needs `"target_protocol": "rdp"`,
`"credential_kind": "rdp-password"` and `profile_id`; the envelope seals
`kind = "rdp-agent"` and, in its `command` slot, the call's identity
`{"v":1,"session_id":…,"resource":…,"profile":…}`. Recording is forced to
`always`, `max_renewals` to `0`, and the ticket is not bound to the caller's
address. Only bastions that list `rdp_agent` in `capabilities` and whose
record has an RDP listener port and a SHA-256 TLS pin are tried; one that
answers without `"kind": "rdp-agent"` has its session ended with a `kill`
envelope. Refusals: `400 rdp_agent_binding_invalid` (`agent_session_id`
missing or malformed, or sent with another kind; `profile_id` missing),
`400 rdp_agent_credential_unsupported`, `400 rdp_agent_protocol_unsupported`,
`409 rdp_agent_listener_unpinned` (every candidate lacks the listener or its
pin), `409 rdp_agent_unsupported`, `502 rdp_agent_kind_not_echoed`. The
`201` adds `kind`, `rdp_dial_host`, `rdp_dial_port`, `rdp_tls_pin_sha256` (64
lower-case hex) and `credential_kind`. No released Rustion advertises
`rdp_agent` yet, so this form refuses with `409 rdp_agent_unsupported` until
one does.

`kind` is not accepted on v1, which is frozen.

### SQL privileges (policy and share vocabulary)

Eleven capabilities grant SQL privileges on a database resource for the SQL
browser ([features/sql-browser.md](../features/sql-browser.md) §3, T124):
`sql_select`, `sql_insert`, `sql_update`, `sql_delete`, `sql_alter`,
`sql_create`, `sql_drop`, `sql_execute`, `sql_admin`, `sql_export` and
`sql_script`. They are probe-only, like `connect`: no request operation needs
one, no other capability implies one (`read`, `update`, `sudo` and `connect`
grant none), none implies another, and an applying `deny` revokes them. Only
the root token holds them all implicitly.

They are evaluated on synthetic paths under the resource, which are never
routed. The resource name is the trimmed, lower-case canonical name, as owner,
share and asset-group records key it:

~~~
resources/resources/<resource>/sql/server
resources/resources/<resource>/sql/objects/<catalog>/<schema>/<object>
~~~

~~~hcl
path "resources/resources/netrisk-db/sql/*" {
  capabilities = ["sql_select"]
}
~~~

A rule that lists a SQL capability cannot also set `allowed_parameters`,
`denied_parameters` or `required_parameters`; the policy is refused. An
object whose name contains `/`, `*`, `+` or a control character, or is empty,
`.` or `..`, is checked on `…/sql/objects/` instead, so no rule naming a
catalog, schema or object applies to it, and only a grant covering every
object does.

Shares on `resource` and `asset-group` targets accept the same eleven names
(`identity/sharing/…`, `capabilities`). On `kv-secret` and `file` targets a
SQL capability is refused with a `400`; it is not dropped. A share takes
effect through the share-scoped rule on `resources/resources/+/sql/*` in the
`default`, `namespace-shared` and `shared-access` baselines, which conveys
exactly the `sql_*` entries the share names. Owning the resource record grants
no SQL privilege.

A refused check made for a plugin (the SQL browser's host calls, below) is
recorded on the Audit page's denied view with `reason=sql-privilege`, the
capability, the namespace and the plugin name.

#### The caller's SQL privileges (v2)

~~~
GET /v2/resources/v2/sql/privileges/{resource}[?objects=c/s/o,…]
~~~

The caller's own effective SQL capabilities on a database resource, for the
SQL browser's chips (features/sql-browser.md §3.4). A display read: nothing is
recorded in the denial store and nothing is enforced from the answer. The
resource record is not read, so a resource that does not exist answers with
empty lists rather than `404`.

~~~json
{
  "resource": "netrisk-db",
  "server": ["sql_select"],
  "resource_wide": ["sql_select"],
  "objects": [
    { "catalog": "netrisk", "schema": "public", "object": "users",
      "addressable": true, "capabilities": ["sql_select", "sql_update"] }
  ]
}
~~~

- `server` — capabilities on `…/sql/server` (opening a session needs at
  least one).
- `resource_wide` — capabilities on every object: a grant on `…/sql/*` or
  `…/sql/objects/*`. An object-scoped grant does not appear here.
- `objects` — one entry per triple in `objects`, at most 64. Triples are
  comma-separated `catalog/schema/object`; a segment percent-encodes `/`, `,`
  or `%` (`%2F`, `%2C`, `%25`) on top of the URL's own encoding. An entry with
  `addressable: false` is evaluated on `…/sql/objects/` (§3.2), so only a
  resource-wide grant reaches it.

`read` on `resources/v2/sql/privileges/+` is in the `default`,
`shared-access` and (templated) `namespace-shared` baselines, outside their
gated SQL block: it names no `sql_*` capability. A malformed `objects` is a
`400`.

#### SQL connection profiles (`sql` protocol)

A `database` resource whose `engine` is `postgresql`, `mysql`, `mariadb`,
`mssql` or `oracle` may carry `sql` profiles in `connection_profiles`
(features/sql-browser.md §5.1). The type's built-in Connect block offers `sql`
with default ports 5432, 3306, 3306, 1433 and 1521; a saved type configuration
turns it off with `connect.enabled = false` or a `connect.protocols` list
without `sql`.

~~~json
{
  "id": "netrisk-ro",
  "name": "Read-only (svc_netrisk_ro)",
  "protocol": "sql",
  "target": { "host": "db1.example.net", "port": 3306 },
  "sql": {
    "catalog": "netrisk",
    "instance": null,
    "tls": { "mode": "verify-full", "server_name": null, "ca_pem": null },
    "ceiling": ["sql_select"],
    "require_mfa": false,
    "step_up": ["sql_drop", "sql_admin", "sql_export", "sql_script"],
    "rustion": { "required": false, "record": false }
  },
  "credential_source": { "kind": "secret", "secret_id": "svc_netrisk_ro" }
}
~~~

- Parsed strictly: an unknown key (top level, `target`, `sql`, `sql.tls`,
  `credential_source`) or a wrongly typed value makes the profile unusable
  (`invalid_profile`); nothing is defaulted from a value that does not parse.
  Top-level keys are `id`, `name` or `label`, `is_default`, `protocol`,
  `target`, `sql` and `credential_source`; `require_mfa` lives in `sql`.
- `sql.rustion` (T598) is optional: exactly `required` and `record`, both
  booleans; absent is both `false`. `required: true` with `record: false` is
  `422 invalid_profile`; `record: true` alone is valid and also routes through
  Rustion. Either flag raises the profile's effective transport to
  `rustion-required` with `transport_source: "profile"`, which can only
  tighten the four Rustion policy tiers. See *SQL sessions through Rustion*
  below. An older server's strict parser rejects the key, so clients write it
  only when a flag is set.
- The endpoint is `target.host`, else the resource's `hostname`, else its
  `ip_address`; `target.port`, else the resource's `port`, else the engine's
  default. `tls.mode` defaults to `verify-full`. `ceiling` is required and
  non-empty. `instance` is SQL Server only.
- `credential_source.kind` is `secret`, or `dynamic`
  (`{mount, role}`), which parses but is never released until dynamic
  database credentials ship (T130).
- The resource record's own `sql` block takes `enforcement`:
  `database-first` (default) or `classifier-only`.
- A resource secret's `sql_endpoint` is reserved: `"host:port"` (`"[v6]:port"`)
  or a list of them, naming the endpoints its login may be sent to. A
  malformed value is refused on write with `400`; `null` or `[]` unbinds. A
  profile's credential is released only to an endpoint its secret names.
- Profiles of other protocols are not read by the `sql` code, so a record an
  older GUI saved is unaffected.

`resources/v2/connect/mfa/begin` and `…/verify` accept `sql` profiles: the
gate is `sql.require_mfa` (anything but absent or `false` gates it), a caller
holding any `sql_*` capability on `…/sql/server` may call them without
`connect` on the resource, and a profile that does not parse is refused with
`422 invalid_profile` before any factor is asked for. The SQL browser redeems
the ticket itself; `resources/v2/connect/authorize` refuses an `sql` profile
with `400 sql_profile_not_direct` and does not touch its ticket.

**Per-action step-up (T126, features/sql-browser.md §8.3).** Both calls take
an optional `action`: one or more `sql_*` names, comma-separated or as a list
(`"sql_drop,sql_script"`, `["sql_script", "sql_drop"]`). It applies to an
`sql` profile only (`400` otherwise) and every name must be in the profile's
`sql.step_up` (`400 step_up_not_required: …` otherwise, before any factor);
with an action the gate is `step_up`, whatever `require_mfa` says. `verify`
then mints a ticket bound to the canonical action (names in policy-language
order), which it echoes as `action`; it cannot be combined with `mcp_call`.
Such a ticket is redeemed only by the SQL browser for exactly that action; a
ticket without an action (a connect ticket, or one minted before this
release) is refused for an action, and an action ticket is refused at every
connect. Single use, 120 s, bound to principal, namespace, resource and
profile as before.

#### Rolling upgrades: the `sql_*` write gate

A node built before T124 cannot parse a policy that names a `sql_*`
capability. It refuses the whole policy, and it cannot unseal while the stored
`default` names one. So `sql_*` is written only after every cluster node runs
a build that parses it (features/sql-browser.md §13, decision D4):

- Each node records its policy schema (`2` parses `sql_*`) and its plugin host
  ABI minor (`4`) in barrier storage at unseal, and every 60 s until the gate
  opens. A record older than 180 s, or dated more than 30 s ahead, does not
  count.
- The gate opens when every Raft member (voters and learners) has a
  qualifying record. A deployment that is not a Raft cluster is one node and
  opens at its first unseal. Once open, the gate is latched: it does not
  close again by itself, and a stored `sql_*` policy is never removed.
- While it is closed:
  - any policy write naming a `sql_*` capability (`sys/policy/{name}`,
    `sys/policies/acl/{name}`, root or namespace) is refused with **`409`**;
  - a share whose `capabilities` names one is refused with **`409`**;
  - `default` and `shared-access` are stored without their SQL rule, and
    upgraded to the full text when the gate opens;
  - a `.bvx` / JSON exchange import (`sys/exchange/import`, the desktop app)
    carrying a policy that names `sql_*`, in the root or any namespace bundle,
    is refused with **`409`** before anything is written; a dry run (preview)
    reports it as a warning. An export from an upgraded vault always carries
    one: its stored `default` names `sql_*`;
  - a BVBK restore into a running vault (`sys/restore`, the desktop app) that
    carries any policy document is refused with **`409`** before anything is
    written: its policies are ciphertext, so whether one names `sql_*` cannot
    be checked first. `bvault operator restore` writes into a stopped
    backend and cannot consult the gate.

  The `409` message names the first node that keeps the gate closed and why
  (no record, old schema or ABI, stale, malformed, membership unreadable).
  Policies and shares without `sql_*` are not affected. Reading policies that
  already name `sql_*` keeps working on every node of this build.

`GET /v2/sys/policy-schema` (below) reports the gate.

### Web Connect (`form` and `http-auth` modes)

Server half of [Web Application Connect](../features/web-application-connect.md)
§3 and §7: four `POST` endpoints on the resource mount (v2 only). The desktop
host calls `launch` **instead of** `connect/authorize` for a `web` profile
whose `login_mode` is `form` or `http-auth` — `launch` burns the MFA ticket
itself. Every refusal
is an HTTP error whose message starts with a stable code (`<code>: …`); the
codes are listed per endpoint.

A profile's `web.tls_pin_sha256` (TLS SPKI pins, Phase 4) is a desktop-host
setting: the server stores it with the profile but neither reads nor
validates it, and `launch` does not return it. New `aborted:<check>` values
the host may send to `result`: `tls_handler` (the pin handler could not be
attached; nothing was loaded), and `tls_pin_mismatch`, `tls_pin_issuer`,
`tls_pin_malformed` or `tls_pin_no_certificate` when the session ends before
its sign-in outcome after a certificate was refused.

**Re-run login (Phase 5, desktop build feature `web_session_chrome`).** The
web session toolbar's **Re-run login** on a `form` session makes a **new**
`launch` (new `launch_id`, the same authorisation, a fresh credential) with the
recipe hash the session was opened with — no endpoint is added and nothing is
replayed. It sends no `connect_ticket` (the ticket is single-use and the
toolbar runs no MFA ceremony), so on a profile gated on connect MFA the server
refuses it and the session keeps its current launch. Once the new launch is
accepted, the previous one is `result`-ed `aborted:relogin` if its recipe had
not reported, then `close`d (an LDAP account is checked back in). The toolbar
reaches the host through three Tauri commands that take no arguments and act
only on the session whose window hosts the calling toolbar:
`web_chrome_state`, `web_chrome_disconnect` and `web_chrome_relogin`.

The caller needs `update` on the endpoint paths **and** `connect` (or `read`
/ `root`) on `resources/secrets/<resource>/`. The built-in baseline policies
(`default`, `shared-access` and the namespace baselines) grant `update` on
`connect/web/{launch,totp,result,close}` alongside `connect/mfa/*` and
`connect/authorize`, so only the per-resource `connect` grant is needed. A
custom policy that wants the endpoint grant without the baseline can state it
explicitly:

~~~hcl
path "resources/v2/connect/web/*" { capabilities = ["update"] }
path "resources/secrets/fw01/*"   { capabilities = ["connect"] }
~~~

**`POST /v2/resources/v2/connect/web/launch`**

~~~json
{ "resource": "fw01", "profile_id": "p_web",
  "recipe_hash": "sha256:9f2c…", "connect_ticket": "…" }
~~~

- `recipe_hash` (required for `form`) is `sha256:` + lowercase hex SHA-256 of
  the RFC 8785 (JCS) canonical JSON of the profile's `web.recipe` exactly as
  stored. Reuse `bastion_vault::modules::resource::connect_web::recipe::recipe_hash`.
  A mismatch means the profile changed since the host loaded it. An
  `http-auth` profile has no recipe: its launch must **not** carry
  `recipe_hash` (`recipe_hash_unexpected`, 400).
- `connect_ticket` is required only when the profile has `require_mfa`.

Response:

~~~json
{
  "launch_id": "<43-char base64url>",
  "expires_at": "2026-10-05T12:01:00Z",
  "resource": "fw01", "profile_id": "p_web",
  "login_mode": "form", "exposure": "dom", "exposure_cap": "dom",
  "recipe_hash": "sha256:9f2c…", "heuristic": false,
  "fill_scope": { "start_url": "https://fw01.example.com/login",
                  "origins": ["https://fw01.example.com"],
                  "allow_insecure_http": false },
  "credential_source": "secret",
  "credential": { "username": "admin", "password": "…",
                  "totp": "123456", "totp_valid_until": "2026-10-05T12:00:30Z" },
  "totp_refresh_steps": [1],
  "mfa_method": "totp"
}
~~~

- `http-auth` response: the same shape **without `recipe_hash`**, with
  `login_mode: "http-auth"`, `exposure: "handler"` (`"dom"` when the profile
  sets `allow_insecure_http`, see below), `heuristic: false`,
  `totp_refresh_steps: []` and `credential: { "username", "password" }` —
  never a TOTP code. `fill_scope` is the set of origins whose HTTP
  authentication challenges the host may answer; the host answers Basic,
  Digest and NTLM challenges natively (never through the page), once per
  (origin, realm), and refuses Kerberos/Negotiate, client certificates and
  proxy challenges. The launch record has no recipe step, so `result` takes
  no `step` (`invalid_step`, 400) and `totp` always refuses
  (`totp_not_configured`, 409).
- **Proxy mode** (T106, `features/web-application-connect.md` §10): a `form`
  profile whose recipe is **version 2** and carries
  `"submit_target": { "origin": "https://host[:port]", "path": "/exact/path",
  "body": "form" | "json" }`. The response is the `form` shape with
  `exposure: "proxy"` (`proxy` or `dom` caps admit it; a `proxy` cap refuses a
  plain DOM fill). The desktop host fills the page with a per-launch
  placeholder and its host-local proxy puts the password into the one `POST`
  to that origin and path, with that body type. Validation, all `422`:
  `submit_target` on a version-1 recipe (`invalid_recipe`, at
  `submit_target`); an origin that is not https, not a bare origin, or not
  the start URL's origin or one of `allowed_origins` (`invalid_recipe`); a
  path that is not an absolute, printable-ASCII path without query,
  fragment, `*` or `\` (`invalid_recipe`); a recipe that never fills
  `password` (`invalid_recipe`); and `allow_insecure_http: true`
  (`invalid_profile` — refused for proxy mode, never launched at `dom`).
  Version-1 recipes are read exactly as before and keep their
  `recipe_hash`; a server that predates version 2 refuses a version-2
  recipe (`invalid_recipe`, at `version`), so a proxy recipe is never run as
  a DOM fill. Writers use version 1 unless the recipe has a `submit_target`.
- **Proxy mode header injection** (T106 step 7, §10): a recipe of **version
  3** — version 2 plus an optional
  `"inject_headers": [ { "name": "Authorization", "format": "bearer" |
  "literal", "origin": "https://host[:port]", "path_prefix": "/api" } ]`
  (1–8 entries, every key required). The host's session proxy sets each
  header on the requests it terminates for that origin whose path is the
  prefix or continues it on a `/` boundary (`/api` covers `/api/v1`, never
  `/apix`; a path with a `.`/`..` segment is never covered), replacing a value
  the page sent; the value is `Bearer <header secret>` or the header secret
  as stored, and the page never receives it. The header secret comes from a
  **`secret` source only**: key `header_secret` in the resource secret,
  remappable with `credential_source.fields.header_secret`; it must be
  8–8192 printable-ASCII bytes with no surrounding space. The response
  carries it as `credential.header_secret`, at `exposure: "proxy"` only.
  Validation, all `422`: `inject_headers` on a version-1 or version-2 recipe
  or without a `submit_target` (`invalid_recipe`, at `inject_headers`); a
  name that is not an HTTP token, longer than 64 bytes, or a hop-by-hop
  header, `Host`, `Content-Length` or `Transfer-Encoding`; a format other than
  `bearer`/`literal`; an origin that is not a bare https origin of the
  profile's set; a path prefix that breaks the `submit_target.path` rules or
  holds a dot segment; two entries setting one header on one origin for
  overlapping prefixes (all `invalid_recipe`); a source other than `secret`,
  a secret without the key, or a value outside the rules
  (`credential_unavailable` — the message names the secret and key, never
  the value). Versions 1 and 2 are read as before and keep their
  `recipe_hash`; a server that predates version 3 refuses a version-3 recipe
  at `version`.
- `credential` carries **only what the login uses** (`form`: what the recipe
  fills — `username`, `password`, `totp`, heuristic mode taking whichever the
  source has — plus `header_secret` when a version-3 recipe injects headers;
  `http-auth`: `username` and `password`, both required). It
  travels in plaintext in this response body over the API's TLS channel —
  the host holds it in `Zeroizing` buffers and drops it after
  success / failure / timeout. The TOTP seed never leaves the server. The
  audit pipeline records the response HMAC-redacted.
- `fill_scope` is the **authoritative fill scope**, bound to the launch:
  the profile's start URL and its normalised origin set (`scheme://host[:port]`,
  start origin first) as the server checked them. `recipe_hash` does not
  cover these profile fields, and in heuristic mode they are the only
  constraint on where a fill happens, so the host **must** start at
  `fill_scope.start_url` and fill **only** on a top-frame origin in
  `fill_scope.origins` (`http` only when `allow_insecure_http`) — never on
  origins from its own copy of the profile.
- `launch_id` is single-use per operation, stored server-side as its
  SHA-256 only, and bound to (principal, namespace, resource, profile,
  `recipe_hash`, `fill_scope`). The principal is the first of: `username`
  on a known auth mount; `entity:<entity_id>`; `token:<sha256 of the client
  token>` (this token store has no accessor); `name:<display_name>` on a
  known auth mount. A display name with no mount never binds.
  `expires_at` ends the **login window** (60 s): TOTP refreshes are issued
  only inside it. `result` and `close` are accepted until the session
  closes. Follow-up calls on one launch are serialised per server process;
  on a multi-node deployment serving requests from more than one node,
  concurrent calls on different nodes are not excluded.
- Credential sources: `secret` (keys `username`, `password`, optional
  `totp_seed` — base32 — and `header_secret` (read only for a recipe with
  `inject_headers`), remappable with
  `credential_source.fields = {username?, password?, totp_seed?, header_secret?}`; TOTP
  parameters in `credential_source.totp = {algorithm: SHA1|SHA256|SHA512,
  digits: 6|8, period: 30|60}`, default SHA1/6/30) is read under the
  server's authority, so a connect-only caller never needs `read`.
  `ldap` (`bind_mode` `static_role` or `library_set`) and `default-account`
  (username only, chosen by the resource's `os_type` like SSH) are resolved
  **as the caller**, through the caller's own grants on those paths.
  `http-auth` takes `secret` or `ldap` only: a `default-account` supplies no
  password and is refused (`credential_unavailable`, 422); TOTP settings on a
  `secret` source are validated but release nothing.
- Exposure policy — **deny unless opted in**: `web_exposure_max` (`none <
  isolated < handler < proxy < dom`) on the resource type
  (`config/types[<type>].connect`) and on the resource record (top-level
  key). The resource's `type` must name a type in the **saved**
  `config/types` that sets `web_exposure_max`; form mode needs `dom`, form
  in proxy mode `proxy`, http-auth `handler` (so `handler`, `proxy` or `dom`
  admit it). An
  unset cap, a type missing from the saved configuration, or a
  configuration never saved leaves the cap at `none` and refuses with
  `exposure_not_permitted`. "Saved" means the resource mount's own
  `config/types`, or — for a child namespace whose mount has saved none —
  the root namespace's `resources/config/types`. A namespace that has saved
  any configuration is authoritative: there is no per-type fallback, so a
  tenant can deny where the root allows. `GET
  resources/v2/config/types/effective` returns what applies:
  `{ "source": "mount" | "root" | "none", "types": <saved object> | null }`. The resource tier can only lower the type's cap
  (`exposure_cap_exceeded`), never opt in by itself. An unreadable or
  unparseable `config/types`, or a value outside the enum, refuses with
  `exposure_policy_invalid`. `allow_heuristic_fill` on the same two tiers:
  an explicit `false` at either beats `true` at the other, and unset at both
  means no heuristics. `allow_insecure_http` is refused below a `dom` cap
  (`insecure_http_not_allowed`), in either mode — a credential sent over
  plain http is not `handler` exposure — and a launch that allows it is
  recorded and reported as `exposure: "dom"`. The GUI's built-in `web_application` and `website`
  types carry `web_exposure_max: "dom"`, so a type configuration saved by a
  current GUI opts them in; a configuration saved earlier keeps its types as
  saved and is denied until an administrator sets the cap.
- Rustion transport policy: the resource's effective policy (Rustion's own
  resolver over the global, type, asset-group and resource tiers — the
  `rustion/policy/effective` verdict) is checked before the MFA ticket is
  redeemed and before any credential is read. `rustion-required`, or any
  policy lock violation, refuses with `transport_policy` (403): a form or
  http-auth launch is always local, and there is no brokered web transport yet.
  `direct` and `rustion-preferred` are allowed; a resource with no policy at
  any tier resolves to `direct`. Rustion keeps its tiers in the system view,
  not in the mount, and they survive an unmount, so when the `rustion/`
  mount is unavailable (unmounted, or tainted mid-unmount or remount) the
  launch is allowed only if no Rustion policy record exists at all. A
  policy that cannot be resolved (records present without the mount,
  unreadable store, undecodable tier record, asset-group lookup failure,
  unknown verdict) refuses with `transport_policy_unavailable` (503) —
  never "allowed".
- Order, and what costs the MFA ticket. Every check above runs before the
  ticket is redeemed, and so do the credential pre-checks: a `secret`
  source is read and checked (the secret exists, carries what the recipe
  fills, and a decodable `totp_seed` when the recipe fills `totp`), a
  `default-account` is resolved, and an `ldap` source's mount must exist,
  be untainted and be an LDAP engine. Nothing is released before the
  ticket. What still fails after it, and so spends it: the LDAP
  static-credential read or library check-out (permission, an exhausted
  library, the directory), and persisting the launch. A check-out that
  returns an account but no password or lease is checked straight back in.
- Refusal codes: `wrong_protocol`, `wrong_login_mode`,
  `transport_unavailable`, `invalid_profile`, `invalid_recipe`,
  `credential_source_unsupported`, `recipe_hash_required`,
  `recipe_hash_mismatch`, `recipe_hash_unexpected`, `exposure_not_permitted`, `exposure_cap_exceeded`,
  `exposure_policy_invalid`, `heuristic_not_allowed`,
  `insecure_http_not_allowed`, `transport_policy`,
  `transport_policy_unavailable`, `mfa_required` (plus the ticket store's
  refusals), `credential_unavailable`, `totp_not_configured`,
  `resource_not_found`, `profile_not_found`; a missing connect grant is a
  plain `permission denied`.

**`POST /v2/resources/v2/connect/web/totp`** — `{ "launch_id": "…", "step": 1 }`

One fresh code per step listed in `totp_refresh_steps`, inside the login
window. Call it after `totp_valid_until` has passed. Response:
`{ "totp", "totp_valid_until", "step", "totp_refresh_steps" }` (the steps
still refreshable). Refusals: `launch_unknown` (404),
`launch_binding_mismatch` (403), `launch_expired` (410), `launch_closed`,
`totp_not_configured`, `totp_step_used`, `launch_busy` (409),
`totp_step_invalid` (400).

**`POST /v2/resources/v2/connect/web/result`** — `{ "launch_id": "…", "outcome": "success", "step": 1 }`

`outcome` is `success` | `failure` | `timeout` | `aborted:<check>` (check =
1–32 of `[a-z0-9_]`, e.g. `aborted:origin`, `aborted:form_action`); `step`
(optional) is the last step reached. Recorded once: repeating it returns
`already_recorded: true`, a different outcome is `result_conflict` (409).
Response: `{ "recorded": true, "already_recorded", "outcome" }`.

**`POST /v2/resources/v2/connect/web/close`** — `{ "launch_id": "…" }`

Idempotent. Records the session end and, when `launch` checked an LDAP
library account out, checks it back in **as the caller**. Response:
`{ "closed": true, "already_closed", "duration_ms",
"ldap_checkin": "not_applicable" | "done" }`. A failed check-in returns
`ldap_checkin_failed` (502); the close itself stands, and calling `close`
again retries the check-in.

Audit (`target: "audit"`): `connect.web.launch`, `connect.web.totp`,
`connect.web.result`, `connect.web.close`, `connect.web.refused`
(`op`, `reason`), `connect.web.reaped`, `connect.web.launch_rollback`. They
carry names, enum values, origins (`fill_origins`) and `launch_id_hash` (hex
SHA-256 of the `launch_id`) — never a credential, a TOTP code, a raw
`launch_id`, a full token hash, or a URL path or query. Expired records are
reaped from `launch`, at most once a minute per server process.

### Credential providers at Connect (v2)

A connection profile can take its credential from an approved
credential-provider plugin ([features/self-accounts.md](../features/self-accounts.md)
§6), the first being `bastion-plugin-self-accounts`:

~~~json
{ "credential_source": { "kind": "provider", "provider": "self-accounts" } }
~~~

The operator picks one of **their own** accounts in that provider, and the
server releases it on the Connect route. Every call needs the `connect` grant
on the resource (the baseline policies grant `update` on
`connect/provider/candidates` wherever they grant `connect/authorize`), an
identity-backed login (a token with no identity entity gets `403 no_entity`),
and a provider that is registered, active, not quarantined, admin-approved
(`v2/sys/plugins/{name}/grants/credential-provider`) and declares the
profile's protocol. Nothing falls back to another credential source.

**What the provider is told comes from the stored record, never the request.**
The resource `type` and `os_type`, and the target: for SSH / RDP the profile's
`target_host`, else the resource's `ip_address`, else its `hostname` — one
lower-case ASCII host, refused (`invalid_profile`) with a trailing dot, `*`,
`%`, brackets, whitespace or a `:` other than a bare IPv6 address — with the
profile's `target_port` or the protocol default (22 / 3389); for web every
origin the profile's recipe may fill (the start URL's origin and
`allowed_origins`). Accounts bound to other targets are neither offered nor
released, so a resource edited to point at another host gets nothing.

Every refusal on these paths is an HTTP error whose message starts with a
stable reason code: `no_entity`, `not_granted`, `unsupported_protocol`,
`no_match` (404: no account of yours matches, also a forged or stale id),
`mfa_required` (403: the provider releases only after connect-time MFA — set
`require_mfa` on the profile, or relax the provider's `require_connect_mfa`),
`bad_request` (400), `bad_provider_output` (502), `provider_error` (500),
`invalid_profile`, `invalid_request`, `transport_policy`,
`brokered_requires_ssh_engine` (403: the resource's SSH login class is
`brokered`, so every SSH login to it is minted by the SSH engine and no
provider account is listed or released for SSH; RDP and web are unaffected —
refused on `candidates`, `authorize` and `rustion/v2/session/open` before any
MFA ticket is redeemed).

**`POST /v2/resources/v2/connect/provider/candidates`** —
`{ "resource": "dc01", "profile_id": "p_rdp" }`. Any other body field is
ignored. Metadata only:

~~~json
{
  "resource": "dc01", "profile_id": "p_rdp",
  "provider": "self-accounts", "display_name": "Self-account",
  "protocol": "rdp", "resource_type": "server", "os_type": "windows",
  "target": { "host": "dc01.corp.example.com", "port": 3389 },
  "candidates": [
    { "id": "sa_…", "label": "Domain admin", "username": "felipe.adm",
      "domain": "CORP", "secret_kind": "password", "has_totp": false,
      "last_used_at": "2026-10-01T09:12:00Z",
      "first_use_on_target": false,
      "last_used_on_target": "2026-10-01T09:12:00Z" }
  ]
}
~~~

For a web profile `target` is `{ "origins": ["https://…", …] }`.

`first_use_on_target` is `true` when the provider has no record of releasing
that account for this target (the picker shows a caution), and
`last_used_on_target` is when it last did (the picker preselects the most
recent). Both are hints, never protections, and are `false` / absent when a
provider does not report them. The self-accounts plugin keeps only
domain-separated SHA-256 digests of targets (the canonical dial host for SSH /
RDP, the origin set for web), never the target text, and records a target only
on a successful release.

**`GET /v2/resources/v2/connect/providers`** — the providers a connection
profile can name, for the profile editor: every registered, active, not
quarantined and admin-approved provider, sorted by name. Declarations only; no
account, config or grant data:

~~~json
{
  "providers": [
    { "name": "self-accounts", "display_name": "Self-account",
      "protocols": ["ssh", "rdp", "web"], "secret_kinds": ["password", "ssh-key"] }
  ]
}
~~~

A server with no approved provider (or no plugin runtime) answers
`{ "providers": [] }`. The baseline policies (`default`, `shared-access`, the
namespace baseline, `administrator`) grant `read` on it; it takes no write.

**`POST /v2/resources/v2/connect/authorize`** gains `provider_account_id`
(direct SSH / RDP). It is required for a `provider` profile and refused
(`400 invalid_request`) for any other. Order: every check that can fail without
the provider runs first; then the MFA ticket is redeemed (and spent, whatever
happens next); then the provider releases. The release is refused with
`403 transport_policy` when the resource's Rustion transport policy is
`rustion-required` or carries a lock violation — such a credential is released
only through `rustion/v2/session/open`. For a `provider` profile the response
adds:

~~~json
{
  "credential_source": "provider", "provider": "self-accounts",
  "provider_account_id": "sa_…",
  "target": { "host": "dc01.corp.example.com", "port": 3389 },
  "credential": { "username": "felipe.adm", "domain": "CORP",
                  "secret": { "kind": "password", "password": "…" } }
}
~~~

`secret` is `{ "kind": "ssh-key", "private_key": "…" }` for a key account, and
never carries a TOTP seed. The released `username` is authoritative (the
profile's own `username` is ignored). The client must dial **exactly**
`target` with this credential, never another host candidate. No other profile's
response carries `credential` or `target`.

**`POST /v2/resources/v2/connect/web/launch`** gains `provider_account_id` for
a `form` profile with a `provider` source (`http-auth` refuses the source with
`credential_source_unsupported`). The bundle's `credential` carries the
released `username` and `password` and, when the recipe fills `totp` and the
account holds a seed, the current code; `credential_source` is `"provider"`.
`credential_source.totp` sets the TOTP parameters as for `secret`. A provider
seed is not kept server-side, so `totp_refresh_steps` is always `[]` and
`connect/web/totp` refuses. A heuristic recipe never asks the provider for a
TOTP.

**`POST /v2/rustion/session/open`** accepts
`credential_source = {"kind": "provider", "provider": "<plugin>"}` with
`provider_account_id` and `profile_id`. The source must equal the stored
profile's, `credential_material` must be absent, and `target_host` /
`target_port` / `target_protocol` must equal the stored target or be omitted —
they are overwritten with it. The server releases the account, seals it into
the envelope as `ssh-password`, `ssh-key` (unencrypted OpenSSH keys only; a
passphrase-protected key is refused) or `rdp-password` (a domain travels as
`DOMAIN\user`), and returns the usual ticket bundle; the caller never holds the
credential.

Audit (`target: "audit"`): `connect.provider.release` per release attempt and
`connect.provider.candidates` per listing, with `outcome` (`success` /
`denied`), `reason`, `principal`, `entity_id`, `resource`, `profile_id`,
`protocol`, `transport` (`direct` / `web` / `rustion`), `provider`,
`account_id`, `login_name` (successful releases) and `candidates` (count) —
never a secret or a TOTP code. `connect.web.launch` carries
`credential_source=provider provider="…"`, and Rustion's `session.open` line
names the credential source. The audit devices record the `authorize` and
`web/launch` responses HMAC-redacted, like every response. Metric:
`bvault_plugin_provider_requests_total{plugin, op, protocol, outcome}`
(`op` = `candidates` / `release`, `outcome` = `success` or a reason code).

**Desktop app (Tauri commands).** `connect_credential_providers()` wraps
`connect/providers`; `connect_provider_candidates(resource_name, profile_id)`
wraps `connect/provider/candidates` and returns metadata only, after the host
checked every string for plain-text display (a candidate whose label, login or
domain carries control or invisible formatting characters is withheld and
counted in `hidden`). `session_open_ssh`, `session_open_rdp` and
`session_open_web` take an optional `provider_account_id`: required for a
`provider` profile, refused for any other. On the direct path the host calls
`connect/authorize`, keeps the released secret in `Zeroizing` buffers inside
the host, and dials exactly the returned `target` (no fallback to another host
candidate, not even on a network error); no command returns the secret to the
webview; the released login and domain are held to the same plain-text rule
as the candidates, since they appear in the session's label. The host's
direct-path `session.open` audit line then adds
`credential_source=provider provider="…" account_id="…" login_name="…"`. A web
`form` session signed in with a provider account offers no toolbar sign-in
re-run: the provider releases again only after a new connect-time MFA check.

### Session Recordings + Keystroke Transcripts

~~~
GET  /v1/rustion/recordings
GET  /v1/rustion/recordings/{rid}
GET  /v1/rustion/recordings/{rid}/blob
GET  /v1/rustion/recordings/{rid}/blob/chunk/{n}
GET  /v1/rustion/recordings/{rid}/keystrokes
POST /v1/rustion/recordings/pull
POST /v1/rustion/recordings/reconcile
POST /v1/rustion/recordings/replay-log
POST /v1/rustion/recordings/keystrokes/index
POST /v1/rustion/recordings/keystroke-search
~~~

`{rid}` is always `rec_<hex>`.

**Authorization tiers matter here, and they are path-shaped.** The bare
`recordings/{rid}` route returns sidecar metadata; the recording's *bytes*
(`/blob`) and its *keystroke transcript* (`/keystrokes`) sit one segment
deeper. A policy granting `rustion/recordings/+` therefore reads metadata
only, while `rustion/recordings/*` grants the bytes and the transcript
together — which is the intended coupling, because a transcript is a record
of everything the operator typed and belongs with playback rather than with
"list sessions".

**`GET .../blob/chunk/{n}`** is the size-independent way to read a
recording's bytes, and the one the GUI player uses. It returns chunk `n`
of the artifact (4 MiB each) plus the geometry needed to keep going:
`size_bytes`, `chunk_index`, `chunk_count`, `chunk_size`, `offset`,
`chunk_len`, `eof`, and `bytes_b64` for that chunk only. `sha256` is the
digest of the **whole** artifact and repeats on every chunk, so a caller
verifies the assembled bytes exactly as it would from `/blob`. Read chunk
0, then read until `eof`; an index past the end is a `416`, and the error
states the real `chunk_count`. An empty artifact is one empty chunk, not
zero chunks.

**Both artifact routes verify the artifact before returning any of it.**
BastionVault hashes the bytes the bastion returned and compares them with
the digest on record for that recording — the sidecar's `sha256`, which
arrived over the signed `recording.ready` webhook, in preference to the
response's own `x-recording-sha256` header, which is supplied by the same
party as the bytes and so cannot vouch for them. A mismatch is a **`409`**
naming both digests; nothing is served and nothing is cached, so a chunked
read cannot be answered from a corrupted cache entry one slice at a time.
The `409` is deliberately not the `502` an unreachable or erroring bastion
produces: a digest mismatch is deterministic, a retry is not the remedy,
and the two need different operator responses. Refusals emit
`recording.artifact.rejected`, which is *not* `recording.replayed` — no
artifact reached a caller.

**`digest_verified`** (boolean, on `/blob` and every chunk) says whether
there was a digest to check against. `false` means the recording's sidecar
carries no `sha256`, so the bytes are served unverified and say so; it
never means "checked and failed", which is the `409` above. Recordings
whose sidecar landed without a digest therefore keep playing — the hard
failure is limited to recordings where a digest is known and the bytes
contradict it. A client is still expected to verify the artifact it
assembled against `sha256`: that check covers the vault-to-client leg,
which the server-side gate cannot.

`GET .../blob` (the whole artifact in one response) is unchanged and
still supported, but it cannot serve a recording larger than the
client's response-size limit — 4 MiB of artifact base64-expands to ~5.6
MB of body, and a 17.8 MB recording to ~23.7 MB, past the 10 MB default
of a stock ureq client. Prefer the chunk route for anything operator-
facing. Both routes sit under `rustion/recordings/*` and are granted by
the same policies; the chunk route is not a new capability surface for
the same data.

A GUI newer than its server falls back to `/blob` when the chunk route
is missing (the router reports `Logical backend path not supported.`),
so replay keeps working against an un-upgraded vault; it logs that it
did so, and a recording past the response limit still needs the server
upgrade.

Chunk reads of one recording are served from a bounded in-memory cache
in the engine (4 artifacts / 512 MiB, 180 s idle), because the bastion's
own blob endpoint serves whole files and honours no `Range` — without it
each chunk would re-download the artifact. The cache holds recording
plaintext, so it is dropped on seal and never written to disk.

**`GET .../keystrokes`** returns the `.rdp-rec` version-4 keystroke
transcript from BastionVault's index. Redacted runs come back withheld —
`text: null` plus their `reason` and `n` character count — and nothing in the
stack reconstructs one. The response's `state` distinguishes `not-indexed`,
`indexed`, `not-enabled` (keystroke recording was off for that session),
`digest-mismatch` and `failed`; **`not-enabled` is not a statement that
nothing was typed.** Emits `recording.transcript.accessed`, a separate audit
event from `recording.replayed`.

**`POST .../keystrokes/index`** — `{"recording_id": "rec_…", "force": false}`.
An empty `recording_id` sweeps every `rdp-rec` recording with no current
transcript, batched: each one costs a full artifact fetch from its bastion,
because the bastion's blob endpoint serves whole files and honours no
`Range`. The artifact digest is verified against the sidecar's `sha256`
before anything is persisted. Also runs automatically on the recordings
poller's hourly tick.

**`POST .../keystroke-search`** — `{"query": "net user /add", "limit": 200}`.
A `Write` with the query in the **body**, deliberately: a keystroke query is
user-supplied text describing a secret-bearing corpus, and putting it in a
URL would place it in access logs, proxy logs and browser history. It is not
logged server-side either — `recording.transcript.searched` records the
query's *length* and the hit/scanned/unindexed counts, never its content.

Matching is per keystroke run over non-redacted text, so a hit can never come
from a withheld run. The response reports `scanned` and `unindexed` alongside
`hits`: an empty result over a partly-unindexed corpus is not a negative
finding. Each hit carries `t_ms`, the run's first-keystroke offset, so a
player can seek there.

Namespace scoping matches the recordings list: in a non-root namespace only
recordings whose `target_host` matches a resource that namespace owns are
searchable, applied before any transcript is opened.

Format reference: [docs/rustion-integration.md](rustion-integration.md) §5.2.

### Asset Groups (resource bundles)

Asset groups bundle resources and KV secrets under a single name so
operators can share, scope, or filter on the bundle.

~~~
LIST   /v1/resource-group/groups
GET    /v1/resource-group/groups/{name}
PUT    /v1/resource-group/groups/{name}
DELETE /v1/resource-group/groups/{name}
GET    /v1/resource-group/groups/{name}/history
GET    /v1/resource-group/by-resource/{name}
GET    /v1/resource-group/by-secret/{b64url_path}
PUT    /v1/resource-group/reindex
~~~

`PUT /v1/resource-group/reindex` rebuilds the reverse indexes
from primary records — recovery path for torn writes. It rewrites an entry
only when it differs and deletes stale entries last, so a lookup never finds
an index empty mid-rebuild. It also converts a group record still in the
pre-T507 member form (one a `.bvx` import wrote raw) as the migration below
would have, so run it after such an import.

**KV-secret members are each secret's own name (T507).** `secrets` lists
`<mount>/<name>`, namespace-relative, stored as given (outer whitespace and
`/` trimmed, a `..` segment dropped): on a KV v2 mount `secret/data/x` is the
secret named `data/x`, and `secret/x` the secret `x`, reached through every
route (`data/`, `metadata/`, `destroy/`, `undelete/`, the version 2 short
form); on a kv (version 1) mount `kv/data/x` is the secret `data/x`. The
Vault API forms are no longer stripped, so a script that sent
`secret/data/x` for `x` now names `data/x`. `by-secret/{b64url_path}` takes
the same own name. A member's read probe for redaction uses the routes whose
key is that member. Before T507 a member and a request lost a `data` or
`metadata` second segment whatever the mount, so on a kv mount `kv/x`,
`kv/data/x` and `kv/metadata/x` were one member, and editing a group
re-keyed a KV v2 member such as `secret/data/x` (from `secret/data/data/x`)
to `secret/x`.

A one-shot migration at unseal converts every stored member, through the
mount tables the shared router uses (a scope reaches its descendants'
mounts by path, as a request does), so that no group gains or loses access
to any route of any secret:

- A member whose every route the own-name form expresses exactly becomes each
  own name a pre-T507 lookup reached it by. On a one-segment KV v2 mount
  (`secret/x`) the name is unchanged. Every kv (version 1) member reached
  several secrets: `kv/x` becomes `kv/x`, `kv/data/x` and `kv/metadata/x`, each
  logged on the `migration` target (`member "kv/x" of group "g" in the root
  namespace reached [...] before T507; ...`, key names only) and counted, so
  operators can remove the ones a group should not list.
- A member that matched a KV v2 secret through some of its routes only is
  **kept** with the pre-T507 rule: every member of a KV v2 mount whose path,
  seen from the group's namespace, has two or more segments (`team/kv/`,
  `apps/data/`, or another namespace's mount reached by path, such as root's
  view of `team/secret/`), in its `data/`, `metadata/` or short form. So is a
  member no mount serves (it matches a mount created later at that path, as
  it did before T507), and one whose path two stored mounts share a router
  key for (a root mount `a/secret/` beside namespace `a`'s `secret/`). A
  kept member is listed in `secrets_legacy_kept`,
  matched against a request's pre-T507 key exactly as before (allows, group-
  gated denies and the group-gated `LIST` filter), logged at warn and counted
  (`members_kept_legacy`); it keeps the old collision (`data/x` matching `x`)
  until an operator regroups it. Regroup with one write: add the secret by its
  own name to `secrets` and drop the kept entry from `secrets_legacy_kept` (a
  write may only remove kept entries, never add one); the member then follows
  the own-name rule and covers every route of its secret. `by-secret` and a
  namespace transfer see own-name members only, so a kept member is not
  reported or carried. Finishing this for those mounts is tracked as T518.

Each converted record keeps its old list (`legacy_secrets`, never read for
access) for rollback. Downgrading after the migration is unsupported: an
older release decides by the frozen pre-T507 index and its edits would
corrupt the converted records, so restore the backup taken before the
upgrade instead.

`GET /v1/resource-group/groups/{name}` shows `secrets` as own names and
`secrets_legacy_kept` once the migration has completed, and the pre-T507
list (with `secrets_legacy_kept` empty) while it is pending; the old list is
never shown. Display only: while it is pending the GUI's group chips and the
"shared with me" feed show those pre-T507 strings, which may name another
secret than they read as.

#### Asset-group key switch pending

Until the migration's marker (`resource-group/meta/secret-names`) is set,
every node looks members up by their pre-T507 keys. A failed pass is retried
in the background with the KV key-split datafix (five times, 5 to 80 s
apart) and again at every unseal. While it is pending, every caller, root
included, gets a 503 for:

- a group write whose `secrets` list differs from the one the group shows,
  or with a non-empty `secrets_legacy_kept` (a write that resends the list
  unchanged, or changes only `description`, `members` or `files`, works), and
  a new group with secrets;
- deleting a group that lists secrets;
- deleting a KV secret (or any path the `secrets` lookup reaches) that a
  group of the request's namespace lists;
- a namespace-transfer `move` whose source is such a secret, refused before
  anything is written, dry run included.

A namespace transfer of a KV secret carries no group membership then (a
`group-membership-not-carried` warning). Reads, `by-secret` (by own name)
and every other request work as before. The 503 points here. When the retry
gives up, the `security` log says `kv key datafixes gave up`; find the cause
in the `migration` warnings (an unreadable namespace mount table, a storage
fault), fix it, then seal and unseal a node. An unreadable marker refuses
KV requests with a 500, root included, rather than guess which keys decide.
Never set the marker by hand: records not yet converted would be read as own
names.

Before it marks, the pass sets the own-name and kept indexes exactly from the
converted records (entries written first, stale ones deleted after; nothing
reads them yet), which removes what a conversion cut short between its index
writes and its record left. Index entries are updated read-modify-write, and
the storage has no compare-and-set, so two nodes converting at the same moment,
or two writers changing groups that list one secret at the same moment (as
before T507), can leave an index entry missing a group or naming one that no
longer lists the secret. Such an entry mis-decides that group's gated rules
(an allow or a group-gated deny) for that secret until it is repaired:
`PUT /v1/resource-group/reindex` (with `X-BastionVault-Namespace` for a
namespace's groups), or `bvault write resource-group/reindex` (add
`--header X-BastionVault-Namespace=<ns>`), rebuilds the request namespace's
indexes from the records without emptying any of them.

Asset groups are namespace-scoped. A group created in a namespace is
listed and readable there and in its descendants; root's groups are
visible everywhere. `GET …/groups/{name}` returns `namespace` (the
group's home namespace, `""` for root) and `inherited`. An inherited
group is read-only: `DELETE` returns 403, and `PUT` creates the
namespace's own group of that name (shadowing the inherited one, with a
response warning). `by-resource`, `by-secret` and `reindex` act on the
request's namespace only. Address a namespace with the
`X-BastionVault-Namespace` header; the path-prefix form is refused with
400. See [features/resource-groups.md](../features/resource-groups.md#namespace-scoping).

`GET /v2/resource-group/v2/groups/batch[?shape=full|slim][&since=<version>]`
returns, in one request and one audit entry, every group the caller may both
list (the `LIST` rule above) and read on its own (the decision
`GET …/groups/{name}` gets). `shape=full` (default) returns `groups`, each
exactly as `GET …/groups/{name}` returns it, member redaction included;
`shape=slim` returns `groups` (names) plus `by_resource`, `by_secret` and
`by_file` maps (member → group names) over the namespace's own groups, with
hidden members left out. Every answer carries `version`, a token over the
change counters of the request's namespace and its ancestors; send it back as
`since` and, if nothing those namespaces hold was written since, the answer is
`{"unchanged": true, "version": …}` with no group data. `version` is `null`
when the server cannot read a counter, and never matches then. `read` on the
path is in the `default`, `namespace-shared` and `shared-access` baselines
(ungated, like the list); a malformed `shape` or `since` is a `400`. See
[features/resource-groups.md](../features/resource-groups.md#batch-read-change-version-and-caches).

### SSH Login Brokering Policy

Four-tier `login_class` policy (`shared-credential` | `brokered`) on the
`ssh-broker/` logical mount. Pinning a resource / type / asset-group to
`brokered` forbids storing a static SSH credential on it and forces every
SSH login through the SSH engine. Resolution is most-restrictive-wins; a
locked upstream tier returns `403 login_class_locked`. See
[`docs/ssh-login-brokering.md`](ssh-login-brokering.md).

~~~
GET    /v2/ssh-broker/policy/global                 # login_class_default + login_class_lock (root-gated)
PUT    /v2/ssh-broker/policy/global
GET    /v2/ssh-broker/policy/type/{type}            # login_class + lock
PUT    /v2/ssh-broker/policy/type/{type}
DELETE /v2/ssh-broker/policy/type/{type}
GET    /v2/ssh-broker/policy/asset-group/{id}       # login_class + priority + lock
PUT    /v2/ssh-broker/policy/asset-group/{id}
DELETE /v2/ssh-broker/policy/asset-group/{id}
GET    /v2/ssh-broker/policy/resource/{id}          # login_class (writable when no upstream tier is locked)
PUT    /v2/ssh-broker/policy/resource/{id}
DELETE /v2/ssh-broker/policy/resource/{id}
POST   /v2/ssh-broker/policy/effective              # resolve effective class for {resource_id, resource_type, asset_group_ids}
~~~

Attaching a static SSH credential (`private_key` / `password`) to a
brokered resource returns `409 brokered_resource_no_static_credential`.
CLI: `bvault ssh-broker policy {get,set}`.

### RDP Clipboard Policy and Audit

Server half of [RDP clipboard redirection](../features/rdp-clipboard-redirection.md)
§6 and §8 (T35).

**Clipboard ceilings on the Rustion policy tiers.** Two optional knobs on
every tier document of the four-tier transport policy, alongside
`transport` / `recording` / `lock`:

~~~
GET|PUT /v2/rustion/policy/global                 # + clipboard, clipboard_files
GET|PUT /v2/rustion/policy/type/{type}
GET|PUT /v2/rustion/policy/asset-group/{id}
GET|PUT /v2/rustion/policy/resource/{id}          # 403 when it would widen a locked upstream ceiling
POST    /v2/rustion/policy/effective              # + clipboard, clipboard_source, clipboard_files,
                                                  #   clipboard_files_source, clipboard_locked_by,
                                                  #   clipboard_lock_conflict
~~~

Values are exactly `off` | `host-to-session` | `session-to-host` |
`bidirectional`; anything else is `400`. On a write, a key that is **absent
leaves the stored value unchanged** (so a client that predates the knob
cannot erase a pin by omission) and `""` clears it. Tiers combine by
intersection — the most restrictive wins — and an unset knob constrains
nothing, so `policy/effective` reports `bidirectional` with source
`default` when no tier sets one. The desktop host intersects the connection
profile's `rdp_clipboard` / `rdp_clipboard_files` with the result; no
profile value widens past it. A clipboard conflict with a locked tier is
reported as `clipboard_lock_conflict`, never as `lock_violation`, and does
not refuse a session. These are BastionVault-only fields on existing
BastionVault-only paths — no route or operation was added to `v1`.

**`POST /v2/resources/v2/connect/clipboard/audit`** — the vault-side audit
row for a batch of clipboard transfers; the request pipeline writes it to
every audit device.

~~~json
{
  "resource": "srv1",
  "profile_id": "p_rdp",
  "session": "rdp_0123abcd",
  "seq": 3,
  "final": false,
  "transfers": { "session-to-host.text.ok": [120, 33], "host-to-session.file.oversize": [268435457] },
  "overflow":  { "session-to-host.image.ok": { "count": 40, "bytes": 9000000 } }
}
~~~

Keys are `<direction>.<kind>.<outcome>` from a closed vocabulary —
direction `host-to-session` | `session-to-host`, kind `text` | `image` |
`file`, outcome `ok` | `oversize` | `refused` | `malformed` | `error` — and
every value is a byte count (`transfers`: one per transfer) or a
`{count, bytes}` pair (`overflow`: transfers folded in by the host's rate
limit). There is no field for content or file names, and a body that tries
to carry one is refused. At most 256 entries per batch; only a `final`
batch may be empty; `session` is `[A-Za-z0-9_-]{1,64}`. The caller needs
`connect` (or `read` / `root`, ownership, or a share) on the resource and
the profile must be an RDP profile (`400` otherwise, `404` for an unknown
profile). The endpoint is granted by every baseline policy (`default`,
`shared-access` and the namespace baselines); the host withdraws the
session's clipboard if a batch is refused. Response:
`{ "accepted": <transfers>, "seq": <seq> }`.

### Audit Trail, Retention and Dashboard Statistics

See [`features/audit-retention-and-dashboard-stats.md`](../features/audit-retention-and-dashboard-stats.md).

**Unified audit trail** — `GET /v2/sys/audit/events` (also `/v1`), sudo-gated.
Newest-first rows from every replicated audit store and change history.

~~~
GET /v2/sys/audit/events?from=<RFC3339>&to=<RFC3339>&limit=<n>
~~~

| Parameter | Default | Meaning |
|---|---|---|
| `from` | 24 hours before `to` (or before now) | Lower bound. Without it the read is the last 24 hours, never the whole history. |
| `to` | none | Upper bound. |
| `limit` | `500` | Maximum rows returned. |

A bound that is not RFC3339, or a `limit` that is not a positive integer, is a
400. The parameters may also travel in the request body (body wins). The
response carries the bound that was applied, and names any source that could
not be read (its events are missing, so the trail is incomplete):

~~~json
{ "events": [ { "ts": "...", "user": "...", "op": "read", "category": "access", "target": "secret/data/x", "changed_fields": [], "summary": "" } ],
  "from": "2026-10-13T10:00:00+00:00",
  "failed_sources": [] }
~~~

**Retention** — `v2` only, sudo-gated (`sys/audit-retention` is in the system
backend's `root_paths`). Deployment-wide; replicated.

~~~
GET       /v2/sys/audit-retention    # effective setting, schedule, last run
POST|PUT  /v2/sys/audit-retention    # { "retention_days": 90 } and/or { "enabled": false }
~~~

- `retention_days`: integer, 1–36500 (default 365). `0`, negatives, fractions and
  larger values are refused with 400 — `0` is never "delete everything".
- `enabled`: `false` keeps every record forever.
- A write may carry either field; the other keeps its value. Changes apply from
  the next run.

Response:

~~~json
{
  "retention_days": 365, "enabled": true, "source": "default",
  "updated_at": "", "updated_by": "",
  "min_retention_days": 1, "max_retention_days": 36500,
  "schedule": "daily at 00:00 UTC", "next_run_at": "2026-10-15T00:00:00+00:00",
  "armed_at": "2026-10-14T09:12:03+00:00",
  "last_run": {
    "started_at": "...", "finished_at": "...", "cutoff": "...", "retention_days": 365,
    "outcome": "completed", "node_id": 1,
    "stores": [ { "store": "access-audit", "deleted": 1200, "remaining": 183132, "unrecognised": 0, "batches": 3,
                  "rule": "configured", "retention_days": 365, "cutoff": "..." } ]
  },
  "status_error": null,
  "stores": ["access-audit", "denial-audit", "login-audit", "user-audit", "share-history", "files-audit", "ssh-sign-audit", "ssh-ca-audit", "mcp-session-transcripts"],
  "store_rules": [ { "store": "access-audit", "rule": "configured", "retention_days": 365 },
                   { "store": "mcp-session-transcripts", "rule": "fixed", "retention_days": 30 } ]
}
~~~

Each store has its own rule (`store_rules`). Every audit store is
`configured`: it follows `retention_days` and is not pruned while `enabled` is
`false` (`retention_days` is then `null` in `store_rules`). The MCP session
transcripts (`mcp-session-transcripts`, see
[MCP Endpoints](#get-v2sysmcptranscripts)) are `fixed` at 30 days: pruned at
the first permitted daily run after 30 days whatever `retention_days` says —
including `enabled: false` and an unreadable setting — and never kept longer.

`source` is `default` until a value has been written. `outcome` is one of
`completed`, `partial` (a store failed; its `error` says why), `disabled` (no
audit record deleted; the `fixed` stores were still pruned and are the only
entries in `stores`), `failed` (no audit record deleted — e.g. the setting
could not be read; the `fixed` stores were still pruned), `refused` (nothing
deleted in any store — this node's clock is more than 2 days past the newest
record in the deployment, see below) or `interrupted` (the vault sealed
mid-run). Each `stores` entry carries its `rule`, `retention_days` and
`cutoff`; reports written by an older build lack them. The run happens once a day at 00:00 UTC on the cluster's Raft leader
(or the single node); a node that was down at midnight runs once when it comes
back. After an install or upgrade the first run is the first 00:00 UTC at least
24 hours after the leader first starts the new version (`next_run_at` shows
it) — on the default that run is destructive, see
[configuration](configuration.md#audit-retention-runtime-setting).

**Clock check.** The cutoff is the runner's clock minus the retention, so a
clock that jumped ahead would delete records early. Before deleting, the run
compares its clock with the newest record in any pruned store; if it is more
than 2 days ahead, it deletes nothing and reports `refused`. In a live
deployment the access, denial and login stores are written continuously, so
the gap is minutes; a deployment idle for more than 2 days simply waits for
new records (nothing is growing meanwhile).

**Dashboard summary** — `GET /v2/sys/dashboard/summary` (also `/v1`), readable
by every authenticated token. Mount, policy and entity counts are live and
scoped to the caller's ACL and namespace. The deployment-wide audit statistics
come from a record the cluster leader recomputes every 10 minutes, in two
tiers:

- `audit_24h`, `attention` and the `audit_stats` freshness fields: a caller
  holding `read`, `sudo` or root on `sys/audit/events` (unchanged).
- `audit_stats.recent` and `audit_stats.histogram_24h`: exactly what
  `sys/audit/events` itself requires — `read` **and** `sudo`, or root. They
  are omitted otherwise.

~~~json
{
  "version": "1", "namespace": "",
  "seal": { "sealed": false, "initialized": true },
  "counts": { "secret_mounts": 3, "auth_mounts": 2, "policies": 7, "entities": 11 },
  "audit_24h": { "total": 5120, "denied": 14, "write_failures": 0 },
  "attention": { "failed_logins_1h": 2 },
  "audit_stats": {
    "state": "ready", "version": 1,
    "computed_at": "2026-10-14T10:00:00+00:00", "age_secs": 140, "stale": false,
    "window_start": "2026-10-13T10:00:00+00:00",
    "histogram_24h": [210, 198, 175, 160, 150, 149, 180, 260, 340, 410, 420, 395,
                      380, 400, 415, 390, 350, 300, 260, 230, 220, 215, 205, 190],
    "histogram_bucket_secs": 3600,
    "recent": [ { "ts": "...", "user": "alice", "op": "read", "category": "access", "target": "secret/data/x", "changed_fields": [], "summary": "" } ],
    "partial": false, "failed_sources": [],
    "refresh_interval_secs": 600
  }
}
~~~

Until the first computation (or when the stored record has an unknown version
or cannot be read) `audit_stats` is `{ "state": "pending", "reason":
"not_computed" | "unsupported_version" | "unreadable" | "storage_error" }` and
`audit_24h` / `attention` are omitted, not zeroed. `stale` is `true` when the
record is 30 minutes old or more. `partial` is `true` when an audit source
could not be read during the computation (`failed_sources` names them); the
numbers are then a lower bound. `recent` holds the newest 20 rows of the last
24 hours, looking back up to 7 days when the day has fewer. `write_failures` is
the serving node's live counter. A caller without audit visibility gets none of
`audit_24h`, `attention` or `audit_stats`.

### DoS / Abuse Protection

IP-based request-abuse guard. Requests are counted per client IP over a sliding
window; an IP that exceeds `max_requests` (or the stricter `auth_max_requests`
on login paths) is temporarily banned for `ban_secs` and receives
`429 Too Many Requests` with a `Retry-After` header. Health, seal-status, and
metrics endpoints are exempt. The client IP honors `BASTIONVAULT_TRUSTED_PROXIES`
/ `X-Forwarded-For`. Thresholds and manual bans persist (HA-replicated);
enforcement is in-memory per node. All routes are root-gated. Any threshold set
to `0` disables that rule. See
[`features/dos-abuse-protection.md`](../features/dos-abuse-protection.md).

~~~
GET       /v2/sys/dos/config          # read thresholds
POST|PUT  /v2/sys/dos/config          # update thresholds (partial; only supplied keys change)
GET       /v2/sys/dos/stats           # live per-IP stats + active bans (this node)
POST|PUT  /v2/sys/dos/bans/{ip}       # manually ban an IP  { "ttl_secs": 3600, "reason": "..." }
DELETE    /v2/sys/dos/bans/{ip}       # unban an IP
~~~

Config fields: `enabled` (bool), `window_secs`, `max_requests`,
`auth_max_requests`, `ban_secs`, `refresh_secs`. An optional startup
`dos { ... }` config block seeds the initial values.

### Bulk metadata listings (`<list>-info`)

Every list-heavy view needs one summary per listed object. Reading them one at
a time is `1 + N` requests per page load — enough, on a mount holding a few
hundred objects, to cross the abuse guard's own ceiling above and ban the
caller. These endpoints return a **page of summaries** instead.

~~~
GET /v2/{mount}/certs-info                 # PKI: issued certificates
GET /v2/{mount}/csr-info                   # PKI: pending outgoing CSRs
GET /v2/{mount}/sign-request-info          # PKI: inbound sign-request queue
GET /v2/{mount}/roles-info                 # SSH: role configurations
GET /v2/{mount}/targets-info               # cert-lifecycle: targets + renewer state
GET /v2/auth/{mount}/users-info            # userpass: user records + FIDO2 key counts
GET /v2/sys/namespaces-info                # child namespaces + their records
~~~

All seven share one contract:

| Parameter | Meaning |
|---|---|
| `after` | Cursor: the `next` value from the previous page. Omit for the first. |
| `limit` | Page size. Default 100, capped at 500. |

~~~json
{
  "keys":      ["<name>", "..."],
  "records":   [ { /* one summary per key, same order */ } ],
  "total":     1200,
  "next":      "<cursor>",
  "truncated": true
}
~~~

- **`after` is a key, not an offset.** The next page starts strictly after the
  named key in lexicographic order, so creating or deleting an object between
  two requests can neither re-serve a row nor skip one. A cursor naming a
  since-deleted key still resumes in the right place.
- **`next` is empty on the last page**, and `truncated` mirrors that. A cursor
  past the end is an empty, non-truncated page — not an error.
- **These are reads**, so paging a listing stays available to a read-only
  policy, and each page is authorized exactly like the listing path it
  replaces. A summary is a projection of records the caller can already read
  individually; these endpoints grant nothing new.
- **Records are the same projection the single read returns**, minus large
  bodies: `certs-info` and `csr-info` omit PEMs, `sign-request-info` omits the
  CSR and certificate. Fetch the single object when you need those.
- `targets-info` nests the renewer state under `state` (both halves carry a
  `name`); `users-info` rows add `registered_keys` and `fido2_enabled`. A user
  record carries `username` in both the single read and the listing — the name
  is the storage key rather than a stored field, so the projection has to
  restate it or a bulk row could not name its principal.

Against a server that predates one of these routes the response is
`404 … path not supported`; clients fall back to the per-object reads. See
[`features/client-request-efficiency.md`](../features/client-request-efficiency.md).

### Cache coherence (`sys/cache/version`)

Change epochs for the mounts a client names, so it can drop stale cached
listings when *another* client writes instead of waiting out a local TTL.

~~~
GET /v2/sys/cache/version?topics=pki/,auth/userpass/
GET /v2/sys/cache/version?topics=pki/&watch=1      # long-poll (~25 s)
~~~

~~~json
{ "version": 412, "topics": { "pki/": 17, "auth/userpass/": 3 }, "coarse": false }
~~~

- `version` is a monotonic aggregate bumped by **any** change on the node, and
  is also the response `ETag`. Send it back as `If-None-Match` and a quiet
  vault answers `304` — a poll costs a header exchange, not a body.
- `topics` maps mount path → epoch. An epoch that has **increased** since the
  client's last observation means that mount was written to.
- `watch=1` blocks until the aggregate changes or ~25 s elapses, then answers
  normally (or `304` on timeout).
- `coarse: true` means the server has more live topics than it will itemize.
  Treat a `version` bump as global and drop the whole cache.

Authorization and disclosure:

- **The caller must name its topics.** There is no enumeration — the endpoint
  will not list what mounts exist.
- **Each named topic is authorized** against the caller's own capabilities for
  that mount. A topic the caller may not read is **omitted** from `topics`,
  not reported as zero: an epoch is an activity signal, and an absent key
  makes no claim about the mount. At most 64 topics per request.
- Epochs are scoped to the namespace the request is made in (the
  `X-BastionVault-Namespace` header), so a snapshot never reveals activity in
  another tenant.

Operational notes:

- Epochs are **in-memory and per node**, like the abuse guard's counters:
  persisting a counter on every write would double the vault's write cost.
  In an HA cluster two clients pinned to different nodes will not invalidate
  each other, so a client cache must keep a TTL as its backstop.
- Counters **reset on restart**, so treat only an *increase* as evidence of a
  write. Acting on a decrease would clear caches on every failover.
- A **login does not bump** its auth mount, even though it touches the stored
  user record: waking every watcher on every sign-in would cost more than the
  staleness it prevents. A `failed_login_count` in an admin listing can
  therefore lag by one cache TTL.

See [`features/client-request-efficiency.md`](../features/client-request-efficiency.md).

### Metrics

~~~
GET /metrics                # Prometheus text exposition (not /v1-prefixed)
~~~

Authorization-gated. Served when the socket peer is cluster-local (loopback or
a configured cluster node — the same predicate as `sys/cluster-status`), when
the client IP is in `metrics { allow_unauthenticated_cidrs = [...] }`, or when
the request carries a token with `read` on the ACL path `sys/metrics`.
Otherwise `403`. A sealed node cannot validate tokens, so only the IP
allowances work across a seal (`503` is returned to a token-bearing scrape in
that state). See
[Metrics Access](configuration.md#metrics-access-optional).

~~~bash
curl -H "X-Vault-Token: $TOKEN" https://127.0.0.1:8200/metrics
~~~

## Secret Operations

All secret operations go through logical paths mounted by secrets engines.

### Read a Secret

~~~
GET /v1/{mount}/{path}
~~~

Example:

~~~bash
curl -H "X-Vault-Token: $TOKEN" https://127.0.0.1:8200/v1/secret/my-app
~~~

Response:

~~~json
{
  "renewable": false,
  "lease_id": "",
  "lease_duration": 3600,
  "auth": null,
  "data": {
    "username": "admin",
    "password": "s3cret"
  }
}
~~~

### Write a Secret

~~~
POST /v1/{mount}/{path}
~~~

Example:

~~~bash
curl -H "X-Vault-Token: $TOKEN" \
  --request POST \
  --data '{"username": "admin", "password": "s3cret"}' \
  https://127.0.0.1:8200/v1/secret/my-app
~~~

### Delete a Secret

~~~
DELETE /v1/{mount}/{path}
~~~

### List Secrets

~~~
LIST /v1/{mount}/{path}
~~~

Or with `GET` and a query parameter:

~~~
GET /v1/{mount}/{path}?list=true
~~~

### PKI role: managed private keys

A PKI role can keep the private key of every certificate `issue` generates.
The role path is served on both `/v1` and `/v2`; use `/v2` for new
integrations.

~~~
POST /v2/{mount}/roles/{name}      {"manage_private_key": true, ...}
POST /v2/{mount}/issue/{name}      {"common_name": "..."}
POST /v2/{mount}/cert/{serial}/export  {"format": "pem", "include_private_key": true}
~~~

- `manage_private_key` (bool, default `false`): every key `issue/{name}`
  generates is stored in the mount's managed key store (`LIST
  {mount}/keys`), barrier-sealed, `exportable = true`, named
  `<role>-<serial>`, and bound to the certificate (`key_id` on the
  certificate record). The issue response carries `key_id` and still
  returns `private_key` as before.
- Refused with `400` when combined with `no_store = true`: the key is bound
  to the stored certificate record, which `no_store` never writes.
- A `key_ref`-pinned issuance is unaffected (that key is already managed).
  `sign/{name}`, `sign-verbatim` and ACME are CSR-based — the caller holds
  the key — so the option does not apply there.
- The kept key can be exported with the certificate (PEM or PKCS#12, POST
  only) and cannot be deleted while the certificate is bound; revoking the
  certificate drops the binding.

### PKI issuer renewal

Re-issue an issuer's CA certificate for the **same key and subject** with a
fresh validity, e.g. a root that is about to expire or already has. `v2` only.

~~~
POST /v2/{mount}/issuer/{ref}/renew     {"ttl": "87600h"}
GET  /v2/{mount}/issuer/{ref}/history
~~~

- `ttl` (optional): validity from now. Empty keeps the current certificate's
  `notAfter - notBefore`. `notBefore` is backdated 30 s, as on generation.
- Kept byte for byte: subject, public key and every extension (BasicConstraints,
  KeyUsage, SKI, name constraints, policies, ...). New: serial, validity,
  signature. Certificates the issuer already signed chain to the new one.
- Unchanged: issuer id, name, default pointer, usages, managed key
  (`key_id`), `ca_kind`. The key never leaves the managed-key store.
- A **self-signed** issuer is re-signed with its own key. Any other issuer is
  re-signed by its parent when that parent is a key-holding issuer on the same
  mount: issuer and AKI follow the parent, the validity is clamped to the
  parent's `notAfter` (`ttl_clamped: true`), and the parent needs the
  `issuing-certificates` usage and a `pathLenConstraint` other than 0.
- Refused, with the reason: a key-less (trust/chain-only) issuer (`400`); a
  parent that is not on this mount or is key-less here (`409`, renew at that
  CA); an expired parent (`400`).
- Response: `issuer_id`, `issuer_name`, `certificate`, `serial_number`,
  `not_before`, `not_after`, `previous_serial_number`, `previous_not_after`,
  `signed_by` (`"self"` or the parent issuer's name), `signed_by_issuer_id`,
  `ttl_clamped`.
- `history` lists the replaced certificates, oldest first:
  `{"certificates": [{"serial_number", "not_after", "replaced_at",
  "replaced_by_serial_number", "certificate"}]}`. Re-importing a replaced
  certificate through `config/ca` matches the existing issuer instead of
  adding a second one.
- ACL: renewal is its own path, so `update` on `{mount}/issuer/+` (rename,
  usages) does not grant it. The built-in `pki-full` template covers it
  through `pki/*`; `pki-read` grants neither path.

### Identity Provider: workforce identities (`v2` only, root namespace)

Phase 1 of [`features/identity-provider.md`](../features/identity-provider.md):
one canonical workforce identity per identity-store entity, with an immutable
POSIX `(login, uid, primary_gid)` that is allocated once and never reused.
Not mounted by default; enable it once in the root namespace:

~~~
POST /v1/sys/mounts/idp          {"type": "idp"}
~~~

Every `idp` mount shares one root-namespace store, so there is a single
uid/gid space. Requests under `/v1/idp/...` are refused (`400`), and so is
any request from a child namespace or through an `idp` mount a child
namespace created (`403`).

~~~
GET    /v2/idp/config                                # ranges, high-water marks, used/retired counts
POST   /v2/idp/config                                # uid_min, uid_max, gid_min, gid_max
LIST   /v2/idp/identities                            # keys + key_info {login, uid, primary_gid, state}
POST   /v2/idp/identities/{entity_id}                # allocate, import or update
GET    /v2/idp/identities/{entity_id}
DELETE /v2/idp/identities/{entity_id}                # = state "removed" (needs a disabled identity)
POST   /v2/idp/identities/{entity_id}/state          # {"state": "active"|"disabled"|"removed", "reason"}
~~~

- **Allocate** (`uid_source` `vault`, the default): `login` is required and
  must match `^[a-z_][a-z0-9_-]*$` (at most 32 characters; shared names such
  as `root` and `admin` are refused). The uid is the next free id above the
  uid high-water mark inside the uid range (default `80000`–`999999`); the
  primary gid equals the uid when that gid is free, else the next free gid.
  Optional `display_name` (no `:` or control characters) and `gids`
  (supplementary groups, an array, at most 64). The first allocation pins
  the default ranges into `idp/config`. The entity must exist (`404`).
- **Import** (`uid_source: "imported"`): `uid` is required, `primary_gid`
  defaults to it. Both must lie in `1000`–`2147483647`, are not reserved
  (`65534`, `65535`) and may be outside the configured range; a seed that
  collides with an allocated, imported, retired or shared-group id is
  refused (`409`). Imports do not move the high-water mark.
- **Update**: only `display_name` and `gids` change. A different `login`,
  `uid`, `primary_gid` or `uid_source` is refused (`400`); restating the
  current value is accepted. A removed identity is frozen (`409`).
- **Supplementary groups**: a gid that is another identity's primary group,
  current or removed, is refused (`409`); every accepted gid is reserved so
  the allocator never hands it out as a primary group.
- **Lifecycle**: `active -> disabled -> removed`, `disabled -> active`
  reinstates. Removing an active identity, or changing a removed one, is
  refused (`409`). Removal retires the uid and primary gid for good; the
  login is never reused either. Restating the current state is a no-op.
- **Ranges**: `1000`–`2147483647`, `min <= max`. Allocation never goes at
  or below the high-water mark, so moving a range below it exhausts the
  allocator (`409`, "exhausted") rather than reusing space.
- Errors: `400` malformed input, `404` unknown identity or entity, `409`
  collision or illegal transition, `500` a stored record that fails to
  decode (never silently repaired).

### Identity Provider: environments and entitlements (`v2` only, root namespace)

Phase 2 of [`features/identity-provider.md`](../features/identity-provider.md).
Same mount, guard and error mapping as the identity routes above.

~~~
LIST   /v2/idp/environments                          # keys + key_info {namespace, state, roles}
POST   /v2/idp/environments/{name}                   # {"namespace", "roles": {role: [policy, ...]}, "description"}
GET    /v2/idp/environments/{name}
DELETE /v2/idp/environments/{name}                   # retire (terminal; the name is never reused)
POST   /v2/idp/entitlements/{entity_id}/{environment}  # {"roles": [...], "not_after", "source"}
GET    /v2/idp/entitlements/{entity_id}/{environment}
DELETE /v2/idp/entitlements/{entity_id}/{environment}  # revoke
GET    /v2/idp/entitlements/{entity_id}              # {"entity_id", "entitlements": {environment: grant}}
~~~

- **Environment**: `name` matches `^[a-z0-9][a-z0-9_-]*$` (at most 64).
  `namespace` is required to create one and names an existing namespace
  (`""` is root; unknown is `404`); the environment is pinned to that
  namespace's uuid and can never be re-bound (`400`). At most one active
  environment per namespace (`409`). `roles` maps role names (same syntax)
  to ACL policy names in that namespace and replaces the whole map on every
  write; `root`, `response-wrapping` and `control-group` are refused
  (`400`); whether a policy exists is not checked. A retired environment is
  frozen (`409`).
- **Entitlement**: needs a workforce identity that is not removed (`404` /
  `409`) and an active environment (`404` / `409`). `roles` (required,
  non-empty array) must each be defined on the environment (`400`).
  `not_after` (RFC 3339) must be in the future. `source` is `manual`
  (default) or `external`; `group` is refused until group-derived
  entitlements exist. `granted_by` and `granted_at` are stamped by the
  server. A write replaces the whole grant (`created` says whether it was
  new).
- **Issue gate.** The entitlement check is the issue gate every provider
  (SSH since Phase 3, below; RADIUS, SAML, OIDC and LDAP later) calls before
  issuing anything. It allows only an active identity with an unexpired
  entitlement to an active environment whose namespace still resolves to the
  pinned uuid, for entitled roles the environment still defines, and only
  when the request comes from the root namespace or that environment's own
  namespace. Anything else is a deny, including unreadable or malformed
  records. Each decision is an audit `event` entry named `idp.issue` or
  `idp.issue-denied` (`decision`, `reason`, `provider`, `entity_id`,
  `environment`, `caller_namespace`, `requested_roles`, `login`, `uid`,
  `namespace`, `roles`, `policies`, `not_after`); if the audit device
  refuses an `idp.issue` event, the issue is denied (`audit_failed`).

### Identity Provider: SSH certificates and revocation (`v2` only, root namespace)

Phase 3 of [`features/identity-provider.md`](../features/identity-provider.md).
Same mount, guard and error mapping as above.

~~~
GET  /v2/idp/ssh/config                       # {"enabled": false} until written
POST /v2/idp/ssh/config                       # {"mount", "role", "default_ttl", "max_ttl"}
POST /v2/idp/ssh/sign/{environment}           # {"public_key", "ttl", "roles"}  (self-service)
GET  /v2/idp/ssh/krl                          # {"krl" (base64 OpenSSH KRL), "krl_version", "generated_at", "revoked_serials"}
GET  /v2/idp/deny-feed                        # {"feed", "signature", "algorithm", "key_id", "feed_version"}
GET  /v2/idp/deny-feed/key                    # {"algorithm", "key_id", "ed25519", "mldsa65"}  (base64)
~~~

- **Config**: the provider is off (sign refused, `400`) until the first
  write, which fills unset fields with `mount: "ssh"`, `role: "idp"`,
  `default_ttl` 30m and `max_ttl` 1h. Durations are seconds or strings such
  as `"30m"`; `max_ttl` lies within 60 s–8 h and `default_ttl` within
  60 s–`max_ttl`.
- **Sign** signs the caller's own key: the entity is the calling token's
  (`entity_id` token metadata, set only by auth backends); a token without
  one, such as the root token, is refused (`403`). The public key, the TTL
  (above `max_ttl` is `400`, not clamped) and `roles` (a subset of the
  entitled roles; default all) are checked first, then the issue gate, then
  the SSH engine at `{mount}/sign/{role}` **inside the environment's
  namespace** signs router-direct (no ACL on the SSH path is needed or
  should be granted). The certificate is a user certificate with
  `valid principals = [login]`, key id
  `bv:<entity_id>:<login>:uid=<uid>:env=<environment>` and extensions
  `uid@bastionvault`, `gid@bastionvault` (primary gid),
  `env@bastionvault` and `roles@bastionvault` (comma-separated). The
  engine's role must allow those four extensions (or `*`) and any principal
  (`allowed_users: "*"`), and use an Ed25519 CA. The IdP reads the
  certificate back and discards it (`502`, nothing recorded or returned)
  unless the principals, key id, extensions, public key, `user` type and
  validity window are exactly as requested; extensions and critical options
  the role adds by default are kept. It is recorded for the KRL before it
  is returned. Response: `signed_key`, `serial_number` (16 hex digits),
  `key_id`, `principals`, `login`, `uid`, `gid`, `environment`,
  `namespace`, `roles`, `valid_after`, `valid_before`.
- **Revocation**: moving an identity out of `active` (state write or
  `DELETE`) marks every outstanding certificate of it revoked
  (`revoked_certificates` in the response) and advances the deny feed
  (`deny_feed_version`). A certificate is also listed while its owner is
  not active, and reinstating marks whatever was issued before the disable
  first, so a reinstated identity never revives an old certificate.
  Expired certificates leave the lists.
- **KRL**: an OpenSSH KRL (load it with sshd `RevokedKeys`) with one
  certificate section per signing CA; `krl_version` equals the deny feed
  version it was built with.
- **Deny feed**: `feed` is the base64 of a JSON payload
  `{format: "bv-idp-deny-feed", format_version: 1, feed_version,
  generated_at, identities: [{entity_id, login, uid, state, since}],
  revoked_serials: [hex]}`; `signature` is the base64 of an Ed25519 +
  ML-DSA-65 composite signature over `"bv-idp-deny-feed/v1\0" || payload`
  (both halves must verify). `feed_version` moves up by one whenever the
  content changes and never moves down; a verifier refuses a version below
  the highest it has accepted. The signing key is created on first use,
  stored behind the barrier, and not rotated yet; hosts pin
  `deny-feed/key`.
- Hosts need a token with `read` on `idp/ssh/krl` and `idp/deny-feed`. The
  reference host helper is described in the feature file.

### Identity Provider: RADIUS (`v2` only, root namespace)

Phase 4 of [`features/identity-provider.md`](../features/identity-provider.md).
Same mount, guard and error mapping as above. The RADIUS protocol itself is
served on its own sockets (RadSec TCP, opt-in UDP), not the HTTP API.

~~~
GET    /v2/idp/radius/config                  # {"enabled": false, "listening": {...}} until written
POST   /v2/idp/radius/config                  # see below
LIST   /v2/idp/radius/clients                 # keys + key_info {transport, environment, profile}
POST   /v2/idp/radius/clients/{name}          # {"transport", "environment", "profile", "address", "secret", "cert_sha256", "description"}
GET    /v2/idp/radius/clients/{name}          # never returns the secret ("secret_set": true)
DELETE /v2/idp/radius/clients/{name}
LIST   /v2/idp/radius/profiles                # keys + key_info {environment, roles}
POST   /v2/idp/radius/profiles/{name}         # {"environment", "roles": {role: [attribute, ...]}, "description"}
GET    /v2/idp/radius/profiles/{name}
DELETE /v2/idp/radius/profiles/{name}         # 409 while a client uses it
POST   /v2/idp/radius/passcode/{environment}  # {"roles", "ttl"}  (self-service)
~~~

- **Config** fields: `enabled` (default false), `radsec_listen`
  (`IP:port`), `tls_cert_pem`, `tls_key_pem` (write-only; reads show
  `tls_key_set`), `client_ca_pem` (NAS certificates must chain to it),
  `udp_enabled` (default **false**) and `udp_listen`, `allow_unspecified_bind`
  (default false: `0.0.0.0` / `::` are refused), `rate_limit_per_minute`
  (per source address, default 120), `passcode_default_ttl` (2m) and
  `passcode_max_ttl` (5m, at most 15m). An empty string clears a listen
  address. RadSec needs all three PEMs; they are checked by building the TLS
  configuration at write time (TLS 1.2 and 1.3, client certificate
  required). `udp_listen` without `udp_enabled: true` is refused. **Classic
  UDP RADIUS protects the password only with an MD5 construction keyed by
  the shared secret: enable it on a trusted segment only.** Reads add
  `listening: {radsec, udp, last_error}`, the addresses actually bound; the
  listeners follow a write within moments.
- **Clients** (one NAS each, bound to one environment and one profile of
  it; `transport` and `environment` fixed at creation): `udp` clients are
  identified by their source `address` and need a `secret` (16–128
  printable characters, write-only); `radsec` clients by `cert_sha256`, the
  lower-case hex SHA-256 of the NAS certificate (DER), and use the RFC 6614
  shared secret `radsec`. An address or certificate maps to one client.
- **Profiles** map environment roles to the vendor attributes an
  Access-Accept carries: `{"attribute": "fortinet-group-name", "value":
  "..."}` (also `fortinet-vdom-name`, `fortinet-access-profile`,
  `cisco-avpair`) or `{"attribute": "vsa", "vendor_id": n, "vendor_type": n,
  "value": "..."}`. Values are 1–247 bytes without control characters; each
  role must exist on the environment; 1–8 attributes per role.
- **Passcode**: the caller's own entity (a token without one is `403`),
  gated as provider `radius-passcode` (`roles`: a subset of the entitled
  roles, default all). Response: `passcode` (32 hex characters, returned
  once, stored only as a SHA-256), `login`, `environment`, `roles`,
  `expires_at`, `ttl`. At most 8 unexpired passcodes per identity (`429`).
  `400` while the provider is not enabled.
- **On the wire** the NAS sends `User-Name` = the login and `User-Password`
  = the passcode (PAP), with a Message-Authenticator. An Access-Accept
  needs a registered NAS, a valid Message-Authenticator, the login's
  unexpired passcode for the NAS's environment (consumed on first
  presentation), an allow from the issue gate (provider `radius`), and at
  least one profile attribute for the granted roles. Unknown NAS, a
  missing or wrong Message-Authenticator and a malformed packet are
  discarded silently (RFC 2865 §3, RFC 3579 §3.2); every other refusal is
  an Access-Reject carrying only a Message-Authenticator. CHAP, EAP and
  Access-Challenge are not supported (Access-Reject). A retransmission
  (same NAS, source, identifier and authenticator, within 30 s) gets the
  cached reply. Each outcome is an `idp.radius.accept` or
  `idp.radius.reject` audit event (`decision`, `reason`, `gate_reason`,
  `client`, `environment`, `transport`, `peer`, `user_name`, `entity_id`;
  never a password, passcode or secret). Drops before a NAS record is read
  (unknown source, `rate_limited`, `busy`) are audited at most 30 times a
  minute in all.

### Identity Provider: OIDC OP and SAML IdP (`v2` only, root namespace)

Phase 5 of [`features/identity-provider.md`](../features/identity-provider.md).
Same mount, guard and error mapping as above. The paths marked *no token*
are the mount's unauthenticated paths; everything else needs a token.
Responses use the normal `data` envelope and request bodies are JSON, except
on the endpoints a standard relying party calls: the browser authorization
endpoint `GET /v2/idp/oidc/authorize` (a `302` or a plain-text page), and
the back channel (T546) — `GET` of discovery and the JWKS (bare JSON) and a
form-encoded `POST /v2/idp/oidc/token` (RFC 6749 JSON answers). These
HTTP adapters exist only on the mount path `idp/`.

~~~
GET    /v2/idp/oidc/config                       # {"enabled": false} until written
POST   /v2/idp/oidc/config                       # {"enabled", "issuer", "authorization_endpoint", "id_token_ttl", "code_ttl"}
GET    /v2/idp/oidc/keys                         # kid, current, published, certificate; never the private key
POST   /v2/idp/oidc/keys/rotate                  # {"overlap"} (default 24h, 1h-30d)
LIST   /v2/idp/oidc/clients                      # keys + key_info {environment, redirect_uris}
POST   /v2/idp/oidc/clients/{client_id}          # {"environment", "redirect_uris", "initiate_login_uri", "description", "rotate_secret"}
GET    /v2/idp/oidc/clients/{client_id}          # never returns the secret
DELETE /v2/idp/oidc/clients/{client_id}
POST   /v2/idp/oidc/authorize                    # self-service, see below
POST   /v2/idp/oidc/launch-session               # self-service: {"client_id", "launch_id", "roles", "ttl"}
GET    /v2/idp/oidc/authorize                    # no token: the browser, with the launch-session cookie; 302 or a plain page
POST   /v2/idp/oidc/launch-session/authorize     # no token: what the GET relays to (JSON, "launch_session" in the body)
POST   /v2/idp/oidc/token                        # no token; a form body is RFC 6749 (raw JSON answer), a JSON body the vault API
GET    /v2/idp/oidc/jwks                         # no token; the bare JWK Set
GET    /v2/idp/oidc/.well-known/openid-configuration   # no token; the bare discovery document
GET    /v2/idp/saml/config                       # {"enabled": false} until written
POST   /v2/idp/saml/config                       # {"enabled", "entity_id", "sso_url", "assertion_ttl", "request_max_age"}
GET    /v2/idp/saml/keys
POST   /v2/idp/saml/keys/rotate                  # {"overlap"}
LIST   /v2/idp/saml/sps                          # keys + key_info {entity_id, environment}
POST   /v2/idp/saml/sps/{name}                   # {"entity_id", "acs_urls", "environment", "allow_idp_initiated", "description"}
GET    /v2/idp/saml/sps/{name}
DELETE /v2/idp/saml/sps/{name}
POST   /v2/idp/saml/sso                          # self-service: {"saml_request", "binding", "relay_state", "roles"}
POST   /v2/idp/saml/initiate/{name}              # self-service: {"relay_state", "roles"}
GET    /v2/idp/saml/metadata                     # no token
~~~

- **Mapping.** An OIDC client and a SAML service provider are each bound at
  creation, for life, to exactly one environment (an active one); its
  entitlements decide who may sign in to it. Registered URLs
  (`redirect_uris`, `acs_urls`, `sso_url`, `initiate_login_uri`) must be
  `https`, printable ASCII without fragment or user info, and are matched
  byte for byte, never normalised. An SP `entity_id` maps to one SP.
- **OIDC config**: `issuer` is an `https` URL without trailing slash or
  query, the `iss` of every token; the discovery document lists
  `<issuer>/token` and `<issuer>/jwks`, so the issuer to configure is
  `https://<vault>/v2/idp/oidc`. `authorization_endpoint` is what discovery
  publishes for browsers (default `<issuer>/authorize`, which with that
  issuer is the vault's own `GET /v2/idp/oidc/authorize`; set it only to
  front the vault with another page). `id_token_ttl` 5m (1m–1h), `code_ttl`
  60s (10s–10m). Off until `enabled: true` (discovery and JWKS answer `404`).
- **Clients**: creating one, or `rotate_secret: true`, returns
  `client_secret` once (256 random bits); only its SHA-256 is stored.
- **Authorize** (the caller's own entity; a token without one is `403`):
  `client_id`, `redirect_uri` (exactly one registered for that client),
  `response_type` `code` (nothing else), `scope` containing `openid`
  (unknown scopes dropped), `code_challenge` + `code_challenge_method`
  `S256` (required; `plain` refused), optional `state`, `nonce` and `roles`
  (subset of the entitled roles). Gated as provider `oidc-authorize`.
  Returns `code` (single use), `redirect_to` (the registered URI plus
  `code` and `state`), `expires_at`. A refusal is an error to the caller,
  never a redirect: `invalid_client` `401`, others `400`, a gate denial
  `403` (`access_denied`).
- **Launch session** (the caller's own entity; T545): a single-use OP login
  a host plants as a cookie in a browser it controls, so the browser can
  follow a relying party's redirect to the authorization endpoint without a
  vault token. Body: `client_id` (registered), `launch_id` (the host's
  launch id, base64url, 22–128 characters; only its SHA-256 is kept),
  optional `roles` (subset of the entitled roles) and `ttl` (default 2m,
  10s–5m). Gated as provider `oidc-launch-session`. Returns, once,
  `launch_session` (the cookie value: 256 random bits, stored only as a
  SHA-256), `cookie` (`name` `__Host-bv-idp-launch`, `path` `/`, `secure`,
  `http_only`, `same_site` `Lax`, `max_age`), `cookie_origin` (the origin
  of `authorization_endpoint`, where the host plants it, host-only, no
  `Domain`), `authorization_endpoint`, `session_id`, `client_id`,
  `environment`, `roles`, `launch_id_sha256`, `expires_at`. Refusals as for
  authorize, plus `invalid_request` `400` for a malformed `launch_id` or
  `ttl`.
- **Browser authorization** (`GET /v2/idp/oidc/authorize`, no token): the
  standard query parameters (`client_id`, `redirect_uri`, `response_type`,
  `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`;
  others ignored, a repeated one refused) and the `__Host-bv-idp-launch`
  cookie (more than one refused). No vault token is read, from a header or
  the `token` cookie. The session is consumed first, so it works once
  whatever follows; then it must be unexpired and minted for this
  `client_id` and the client's current environment, the request passes the
  same checks as authorize (exact `redirect_uri`, `code`, `openid`, PKCE
  `S256`, bounded `state`/`nonce`), and the gate is asked again (provider
  `oidc-authorize`, the session's roles). Success is `302 Found` to the
  registered `redirect_uri` with `code` and `state`, `Cache-Control:
  no-store`, `Referrer-Policy: no-referrer`. A refusal is never a redirect:
  a `text/plain` page (`nosniff`, `default-src 'none'`) with the error code
  and reason, `login_required` `401` for a missing, unknown, used, expired
  or other-client session, otherwise as for authorize. Every answer expires
  the cookie. `POST /v2/idp/oidc/launch-session/authorize` is the same
  decision as a JSON call (`launch_session` in the body), returning
  `redirect_to` instead of redirecting. Only the mount path `idp/` has the
  `GET` endpoint; other methods on `/v2/idp/oidc/authorize` are the
  token-authenticated `POST` above.
- **Token** (no token): `grant_type` `authorization_code`, `code`,
  `redirect_uri`, `client_id`, `client_secret`, `code_verifier`, as the
  RFC 6749 form below or, with `Content-Type: application/json`, as a JSON
  body answered in the `data` envelope (`client_secret` in the body only;
  `invalid_client` `401`). The client authenticates first; the code
  is then consumed whatever happens. The gate is asked again (provider
  `oidc`) with the roles granted at authorization, so a disable, removal or
  revoked role in between denies. Returns `id_token` (RS256, `kid` = RFC
  7638 thumbprint; claims `iss`, `sub` = entity id, `aud` = `azp` =
  client id, `iat`, `exp`, `jti`, `nonce`, `preferred_username` = login,
  `name`, `uid`, `gid`, `roles`, `groups`, `environment`), `access_token`
  (an `at+jwt` no endpoint here accepts), `token_type` `Bearer`,
  `expires_in`, `scope`. No refresh token, no userinfo endpoint.
- **Token, as a standard relying party sends it** (T546; any `Content-Type`
  but `application/json` is this endpoint): an RFC 6749 §4.1.3
  `application/x-www-form-urlencoded` body (UTF-8; another charset or
  content type is `invalid_request` `400`), at most 16 KiB (`413`). Client
  authentication is `client_secret_basic` (`Authorization: Basic`, id and
  secret form-encoded first, RFC 6749 §2.3.1) or `client_secret_post`
  (`client_id` and `client_secret` in the body), never both
  (`invalid_request`); a `client_id` in the body must equal the Basic one,
  and another `Authorization` scheme is `invalid_client`. A known
  parameter sent twice is `invalid_request`, an empty one counts as absent,
  unknown ones are ignored; a missing `grant_type`, `code` or
  `redirect_uri` is `invalid_request` before the code is touched, a missing
  verifier `invalid_grant` (RFC 7636 §4.6). Success is `200`
  `{"access_token", "token_type": "Bearer", "expires_in", "id_token",
  "scope"}`; a refusal is RFC 6749 §5.2 `{"error", "error_description"}`
  where the description is only the refusal's fixed reason:
  `invalid_client` is `401` with `WWW-Authenticate: Basic
  realm="oidc-token", charset="UTF-8"` when Basic was used and `400`
  otherwise (an unknown client and a wrong secret read the same),
  `invalid_grant` `400` (unknown, used or expired code, another client's
  code, `redirect_uri` mismatch, PKCE failure, and a gate denial at
  redemption), `unsupported_grant_type` `400`, `server_error` `404` while
  OIDC is disabled and `500` on an internal failure. Every answer is
  `application/json` with `Cache-Control: no-store` and `Pragma:
  no-cache`. No vault token is read.
- **Discovery** (`GET <issuer>/.well-known/openid-configuration`, T546):
  the bare document (`application/json`, `Cache-Control: public,
  max-age=3600`); `token_endpoint_auth_methods_supported` is
  `client_secret_basic`, `client_secret_post`. A `404`
  `{"error": "server_error", "error_description": "not enabled"}` while
  OIDC is disabled, never cached. Other methods on the path are the
  logical API's.
- **JWKS** (`GET <issuer>/jwks`, bare, `Cache-Control: public,
  max-age=300`): the current RSA-3072 key, plus retired keys until their
  rotation overlap ends. `keys/rotate` signs with the new key at once, so a
  relying party that does not refetch on an unknown `kid` fails for at most
  those 5 minutes.
- **SAML config**: `entity_id` (absolute URI, the `Issuer`), `sso_url` (the
  browser-facing page that relays to `sso`; an AuthnRequest `Destination`,
  if present, must equal it), `assertion_ttl` 5m (1m–10m),
  `request_max_age` 5m (1m–15m).
- **SSO**: `saml_request` as the SP sent it, `binding` `redirect` (DEFLATE +
  base64, default) or `post` (base64), `relay_state` (at most 80 bytes,
  echoed). The request must be a SAML 2.0 `AuthnRequest` from a registered
  SP `Issuer`, issued within `request_max_age` (60 s skew), naming one of
  its ACS URLs or none (the first is used); `AssertionConsumerServiceIndex`,
  a binding other than HTTP-POST, `ForceAuthn`, a DTD and custom entities
  are refused; a request ID is answered once. Request signatures are not
  checked (metadata says `WantAuthnRequestsSigned="false"`). Gated as
  provider `saml`. Returns `saml_response` (base64 Response, POST it with
  `RelayState` to `acs_url`), `acs_url`, `binding`, `relay_state`,
  `response_id`, `assertion_id`, `not_on_or_after`.
- **Initiate**: an unsolicited response (no `InResponseTo`) to the SP's
  first ACS URL, only when the SP has `allow_idp_initiated: true` (`403`
  otherwise).
- **Assertions**: one per response, signed (enveloped XML-DSig, exclusive
  C14N, SHA-256, RSA-SHA256, `KeyInfo` with the certificate); the Response
  itself is not signed and nothing is encrypted. `NameID` (format
  `unspecified`) = login; `Audience` = SP entity ID; bearer
  `SubjectConfirmationData` with `Recipient` and, SP-initiated,
  `InResponseTo`; attributes `login`, `uid`, `gid`, `roles`, `groups`,
  `environment`, `display_name`.
- **Metadata** (no token): `metadata` (the EntityDescriptor XML, unsigned;
  every published signing certificate, Redirect and POST SSO services on
  `sso_url`), `entity_id`, `sso_url`, `certificate` (current, PEM).
- **Keys** are created on first use, behind the barrier; an unreadable key
  ring is an error, never replaced. `rotate` makes a new key current and
  keeps the old one published (JWKS, metadata) for `overlap`.
- **Audit**: besides the gate's `idp.issue` / `idp.issue-denied`, a token is
  `idp.oidc.token` (`client_id`, `entity_id`, `login`, `uid`,
  `environment`, `roles`, `kid`, `jti`, `expires_at`), a response
  `idp.saml.response` (`service_provider`, `acs_url`, `initiated_by`,
  `response_id`, `assertion_id`, `in_response_to`, `kid`, ...), and every
  refusal `idp.oidc.refused` / `idp.saml.refused` (`stage`, `reason`,
  `gate_reason`). A launch session is `idp.oidc.launch-session` when minted
  and `idp.oidc.launch-session-consumed` when a code is minted for it
  (`session_id`, `launch_id_sha256`, `client_id`, `entity_id`,
  `environment`, `roles`, expiries); its refusals are `idp.oidc.refused`
  with `stage` `launch-session` or `launch-session-authorize`. No event
  carries a code, session, launch id, secret, token or assertion. A token,
  launch session, browser code or response whose event cannot be recorded
  is not returned.
- **Caveat**: SAML metadata is still served only in the JSON envelope.
  Over HTTP, `GET` of discovery and the JWKS returns the bare document
  since T546 (the envelope form remains the logical API's, for in-process
  callers). Nothing has been run against a real SP, RP or browser.

### Identity Provider: LDAP directory (`v2` only, root namespace)

Phase 6 of [`features/identity-provider.md`](../features/identity-provider.md).
Same mount, guard and error mapping as above. The directory itself is a
read-only LDAPv3 server on its own sockets (LDAPS, and a cleartext port for
StartTLS), not the HTTP API.

~~~
GET    /v2/idp/ldap/config                    # {"enabled": false, "listening": {...}} until written
POST   /v2/idp/ldap/config                    # see below
LIST   /v2/idp/ldap/clients                   # keys + key_info {transport, environment}
POST   /v2/idp/ldap/clients/{name}            # {"transport", "environment", "cert_sha256", "address", "description"}
GET    /v2/idp/ldap/clients/{name}
DELETE /v2/idp/ldap/clients/{name}
POST   /v2/idp/ldap/passcode/{environment}    # {"ttl"}  (self-service)
~~~

- **Config** fields: `enabled` (default false), `ldaps_listen` (`IP:port`,
  implicit TLS), `ldap_listen` (`IP:port`, cleartext port offering StartTLS),
  `tls_cert_pem`, `tls_key_pem` (write-only; reads show `tls_key_set`),
  `client_ca_pem` (client certificates must chain to it; a certificate is
  always required), `plaintext_enabled` (default **false**),
  `allow_unspecified_bind` (default false), `base_dn` (default
  `dc=bastionvault`, stored normalised to lower case), `home_directory_base`
  (`/home`), `login_shell` (`/bin/bash`), `size_limit` (entries per search,
  default 1000, at most 10000), `time_limit` (default 10s, at most 60s),
  `rate_limit_per_minute` (connections and operations per source address,
  default 600), `passcode_default_ttl` (2m) and `passcode_max_ttl` (5m, at
  most 15m). `ldaps_listen` needs the three PEMs; `ldap_listen` needs them
  (StartTLS) or `plaintext_enabled`. **Cleartext LDAP sends directory data
  and bind passcodes unencrypted: enable it on a trusted segment only** (the
  write returns a warning). Reads add `listening: {ldaps, ldap,
  last_error}`.
- **Clients** (one host or service each, bound to one environment;
  `transport` and `environment` fixed at creation): `tls` clients are
  identified by `cert_sha256`, the lower-case hex SHA-256 of their
  certificate (DER), on LDAPS or after StartTLS; `plain` clients by their
  source `address`, over cleartext only while `plaintext_enabled` holds. A
  client sees only identities the issue gate would issue to in its
  environment (active, unexpired entitlement, environment and namespace
  intact); a retired environment serves nothing (`insufficientAccessRights`).
  The client record, its pin and the config are re-read on every operation.
- **Passcode**: the caller's own entity (a token without one is `403`),
  gated as provider `ldap-passcode`. Response: `passcode` (32 hex
  characters, returned once, stored only as a SHA-256), `login`, `bind_dn`,
  `environment`, `expires_at`, `ttl`. At most 8 unexpired passcodes per
  identity (`429`). `400` while the directory is not enabled.
- **Entries**: `uid=<login>,ou=people,<base_dn>` (`top`, `account`,
  `posixAccount`: `uid`, `cn` = display name or login, `uidNumber`,
  `gidNumber`, `homeDirectory`, `loginShell`, `gecos` when a display name
  is set); `cn=<login>,ou=groups,<base_dn>` (`posixGroup`, the user-private
  group, no members); `cn=gid.<n>,ou=groups,<base_dn>` (`posixGroup`, one
  per supplementary gid, `memberUid` = the visible holders). No password or
  credential attribute exists. The root DSE names the base DN.
- **On the wire**: Bind, Search, Unbind, Abandon and StartTLS only. A
  simple bind as `uid=<login>,ou=people,<base_dn>` with a passcode succeeds
  only when the passcode is the login's, unexpired, minted for the client's
  environment (consumed on first presentation) and the issue gate (provider
  `ldap`) allows now. SASL `EXTERNAL` binds a TLS client as itself. An
  anonymous bind is `inappropriateAuthentication`, a bind with a DN and no
  password `unwillingToPerform`, every other refused bind
  `invalidCredentials`. Searches need no bind: what a session sees is
  decided by its client. Add, Modify, Delete, ModifyDN and Compare are
  `unwillingToPerform`; other extended operations `protocolError`; critical
  controls `unavailableCriticalExtension`. Cleartext operations without the
  opt-in are `confidentialityRequired`. PDUs above 64 KiB, indefinite
  lengths, filters deeper than 16 or with more than 128 elements and other
  malformed input get a notice of disconnection; 128 connections at most,
  idle ones closed after 5 minutes.
- **Audit**: `idp.ldap.bind` (`decision`, `reason`, `gate_reason`,
  `method`, `login`, `entity_id`, `uid`), `idp.ldap.search` (`decision`,
  `result`, `base`, `scope`, `entries`, `hidden`) and `idp.ldap.refused`
  (`reason`, e.g. `write_refused`, `unknown_client`, `tls_required`,
  `malformed_pdu:*`, `rate_limited`), each with `client`, `environment`,
  `transport` and `peer`; never a password or passcode. A bind or a search
  whose event cannot be recorded is refused. Refusals before a client is
  known are audited at most 30 times a minute in all.
- **Hosts** (sssd, nslcd) must not cache credentials (sssd
  `cache_credentials = false`): with the directory unreachable, an offline
  cache would accept an already-used passcode outside the live check.

### Third Party Sharing (`v2` only, root namespace)

Phases 1, 3, 4 and 5 of [`features/third-party-sharing.md`](../features/third-party-sharing.md)
(T611, T613, T614, T615): publish one KV secret, or a credential minted per reveal from a
dynamic-secrets role, to a person outside the vault through a registered
Share Viewer, under a grant with a use limit and an expiry. Not mounted by
default; enable it once in the root namespace:

~~~
POST /v1/sys/mounts/third-party      {"type": "third-party"}
~~~

Requests under `/v1/third-party/...` are refused (`400`), and so is any
request from a child namespace or through a `third-party` mount a child
namespace created (`403`). Records live in the mount's barrier-encrypted
storage, versioned (`"version": 1`; a dynamic grant is `"version": 2`, which
a build older than T613 refuses rather than reads as a static share; an
offline grant is `"version": 3` and a viewer that accepts offline grants is
viewer `"version": 2`, both refused by a build older than T615); a record of
any other version is an error, never guessed at.

~~~
LIST   /v2/third-party/viewers                       # keys + key_info {fingerprint, epoch, disabled, offline_allowed}
POST   /v2/third-party/viewers/{name}                # register: kem_public_key, dsa_public_key, fingerprint
GET    /v2/third-party/viewers/{name}
POST   /v2/third-party/viewers/{name}/rotate         # new keys + fingerprint; epoch + 1
POST   /v2/third-party/viewers/{name}/disable
POST   /v2/third-party/viewers/{name}/offline        # allowed: true|false (T615)
GET    /v2/third-party/signing-key                   # the vault's ML-DSA-65 grant-signing public key
LIST   /v2/third-party/grants                        # keys + key_info {viewer, kind, mode, state, uses, max_uses, not_after, label, created_by, created_at, item_path}
POST   /v2/third-party/grants                        # create; returns the token once
GET    /v2/third-party/grants/{id}
DELETE /v2/third-party/grants/{id}                   # revoke
POST   /v2/third-party/redeem                        # viewer only, no vault token
POST   /v2/third-party/revocations                   # viewer only, no vault token
~~~

- **Viewers**: `kem_public_key` (ML-KEM-768, 1184 bytes) and
  `dsa_public_key` (ML-DSA-65), both standard base64. `fingerprint` is the
  value the viewer printed, confirmed with its operator out of band: hex
  SHA-256 over `"bv-third-party/viewer-fingerprint/v1\0"` and both keys,
  each prefixed with its 4-byte big-endian length; `:`, `-` and spaces are
  ignored, case too. A mismatch is refused (`400`), an existing name too
  (`409`; use `rotate`). Rotating moves `epoch` on; disabling refuses the
  viewer's requests and any new grant for it. Either one, under the same
  lock, revokes every live grant of the viewer: each becomes `revoked`, is
  listed on the viewer's revocations and is audited as `grant.revoke` with
  `cause` `viewer_rotated` or `viewer_disabled` (one already past its
  expiry is written down as `expired` instead). Disabling again finishes a
  run that was cut short.
- **Create a grant**: `viewer`, `item_path` (the KV secret as
  `<mount>/<name>`, e.g. `secret/team/db` for kv-v2 or kv), optional
  `field` (one field; all fields when absent), `version` (kv-v2 only; the
  current version when absent), `max_uses` (1–100, default 1), `ttl`
  (seconds or a duration such as `24h`; 60 s to 30 days, default 1 day),
  `kind` (`static`, the default, or `dynamic`, below),
  `acknowledge_static_risk` (must be `true` for a static share; a refusal
  carries the warning "Static passwords stay valid after this share ends
  and cannot be taken back. Dynamic credentials are safer: they are created
  for this share and revoked when it ends.", and the acknowledgement is
  audited on `grant.create`), `label`
  (at most 128 characters, shown to the recipient) and `claim_code` (6–128
  characters, stored only as an Argon2id hash; the viewer must present it
  to activate). Out-of-range values are refused (`400`), never clamped. The
  caller needs `share-external` **and** `read` on the secret, checked before
  the item is read, so a refusal (`403`) says nothing about whether it
  exists; owning the secret or holding `share` is not enough. An item lock
  or a `deny` sharing rule refuses everyone, root included; a `restrict`
  rule refuses when it names its grantees or caps shares below `read`, its
  `max_ttl` caps `ttl`, its `max_external_uses` caps `max_uses`, and its
  `deny_external_static` refuses a static share naming the rule (`403`,
  never clamped). The response carries the grant and `token`, which is
  returned once and never stored, and the static-risk warning for a static
  share.
- **Dynamic grants** (T613): `kind: "dynamic"` with `item_path` the role's
  credential path, `<mount>/creds/<role>` on a dynamic-secrets plugin mount
  (`field` and `version` are refused). The caller needs `share-external`
  and `read` on that path, and the role must exist (`400`); nothing is
  minted at creation. Each `reveal` mints a fresh credential through the
  lease manager (as `GET <mount>/creds/<role>` would, without the
  credential cache) and returns it as `payload`, with
  `credential_expires_at`. Its lease TTL is the role's TTL cut to the
  grant's remaining time, and its max_ttl too, so no renewal outlives the
  grant; the recipient cannot renew it. The lease belongs to this mount,
  by its UUID, not to any token: it is ended early by this mount (still
  after a `sys/remount`), by the plugin mount that issued it, by an
  operator (`sys/revoke`, `sys/revoke-prefix`), and by disabling this
  mount, which revokes every lease minted for it (`DELETE sys/mounts/<path>`
  answers with a warning for any it could not end now; those stay
  `revoke_failed` and are retried, or end at their TTL). A grant has at most one live
  credential: each reveal revokes the previous reveal's lease. The last
  one is revoked when the grant is revoked (an operator revoke of an
  `exhausted` grant included), locked, expires (its TTL already ends there)
  or its viewer is rotated or disabled. A failed mint is `409` and
  consumes nothing. The mint runs with no lock held: the reveal reserves
  one use first, so another `reveal` of the same grant meanwhile is `409`
  ("already in progress", nothing consumed), and a grant revoked, locked or
  rotated away meanwhile answers `410` and its fresh credential is revoked;
  a reservation lapses after 120 s. The credential is never stored or audited; the grant
  keeps `leases` (`lease_id`, `use`, `issued_at`, `expires_at`, `state`
  `live`|`revoked`|`gone`|`revoke_deferred`|`revoke_failed`, `ended_at`,
  `failed_attempts`). A lease revoke that fails never stops the grant from
  ending: `revoke_deferred` means the lease manager keeps retrying it
  (`sys/leases/revoke-failed`), `revoke_failed` that it could not be
  handed over (revoking the grant again retries it); both are logged,
  audited as `grant.lease_revoke_failed` and returned as warnings by
  `DELETE`. Lease revokes run under the mount's write lock, so a slow
  plugin's revoke delays this mount's other writes. A Share Viewer older than T613
  cannot open a dynamic grant's token (`410`).
- **Offline grants** (T615, opt-in per viewer and per grant): the static
  value is sealed into the token, and the viewer alone enforces the PIN,
  the use count, the expiry and the revocation list. On a compromised or
  cloned viewer, use counts and revocation are best effort; online stays
  the default and keeps the vault as the authority.
  - Opt in per viewer with `POST viewers/{name}/offline` and `allowed`
    (required, `true` or `false`; audited as `viewer.offline`). It is off
    at registration, off again after `rotate`, and refused (`400`) for a
    disabled viewer. Turning it off revokes the viewer's live offline
    grants (`cause` `viewer_offline_disabled`, on its revocation list). The
    response to `true` carries the offline warning. The viewer must also be
    started with `--allow-offline` (below).
  - Create with `mode: "offline"` (default `online`) and
    `acknowledge_offline_risk: true`, besides `acknowledge_static_risk`.
    Refused (`400`) for a `dynamic` kind, with a `claim_code` (the vault
    never sees the grant activated, so it cannot check one), without the
    acknowledgement (the refusal carries the warning "An offline share
    carries the secret inside the token. The viewer alone counts its uses,
    checks its PIN and expiry, and learns of a revocation only when it next
    reaches the vault: on a compromised or cloned viewer, use counts and
    revocation are best effort. Online shares keep the vault as the
    authority."), for a viewer that has not opted in, or when the value
    takes more than 16 KiB of CBOR. `share-external` and `read` are still
    required. A `deny_external_static` rule refuses an offline share like
    any static one (`403`), and `max_ttl` and `max_external_uses` cap it.
    The value (the field, or every field, at the version named or current
    now) is read once, at creation: later changes to the secret do not
    reach the token.
  - The grant is stored as `mode` `offline`, `state` `released`, with
    `acknowledged_offline_risk`; it then moves only to `revoked` or
    `expired`. `GET` and `LIST` report its `uses` and `failures` as `null`:
    only the viewer counts them. `redeem` for an offline grant is `410` for
    every action and counts nothing. `DELETE` revokes it onto the viewer's
    revocation list and answers with a warning that the viewer learns of it
    only at its next sync, and may ignore it if compromised.
  - The response to create carries the offline warning and a reminder that
    the token holds the secret. `grant.create` adds `mode` and
    `acknowledged_offline_risk`, and `grant.offline_release` (`item_path`,
    `item_field`, `item_version`, `payload_fields`, never the value) records
    that the secret left the vault; if either cannot be recorded, no token
    is returned. No sender notification follows: the vault sees no
    activation, reveal or lock.
- **Token**: base64url (no padding) of `BVSH` | format `1` | a clear header
  (`v`, `grant_id`, `viewer_id`, `viewer_epoch`, CBOR) | an ML-KEM-768 +
  ChaCha20-Poly1305 envelope with the header as associated data. Inside: the
  CBOR grant body (`v`, `grant_id`, `viewer_id`, `viewer_epoch`, `kind`,
  `max_uses`, `not_after`, `created_at`, `nonce`, `item` — a reference
  `{type, path, field, version}`, never the value — `label`) and its ML-DSA-65
  signature under the vault's grant-signing key (context
  `bv-third-party/token/v1`). An offline token (T615) is format `2`: the
  same frame, header `v` 2, a body with `v` 2 that adds `offline`
  (`{fields: {name: value}}`, the static value) and is signed under context
  `bv-third-party/token/v2`. Format, header and body versions must agree; a
  format-1 token never carries `offline`, a format-2 token always does and
  is static, and any other format is refused. Old tokens still open; a
  viewer older than T615 refuses format 2.
- **Viewer requests** (`redeem`, `revocations`): `{"request", "signature"}`,
  both base64url. `request` is a CBOR map (`v` = 1, `audience`,
  `viewer_id`, `viewer_epoch`, `action`, `grant_id`, `token_nonce`,
  `claim_code`, `since`, `client_addr`, `request_nonce` = 64 hex
  characters, `issued_at` in Unix seconds); `signature` is ML-DSA-65 over
  those exact bytes with the viewer's registered key (context
  `bv-third-party/viewer-request/v1`). `audience` names the mount: its
  grant-signing key `fingerprint` from `signing-key`, 64 lowercase hex, the
  value the viewer pins, so a request captured on its way to one mount or
  vault is refused by any other where the same viewer is registered. A
  request more than 300 s off the vault's clock, for an unknown, disabled or
  rotated-away viewer, for another audience, that does not verify, or that
  repeats a nonce is refused (`403`); the checks run in that order, so the
  signature is verified only for a request that passed the cheap ones. This
  signature is what authenticates the viewer. The Share Viewer (T612)
  always connects with a client certificate, but the vault checks one only
  listener-wide (`tls_require_and_verify_client_cert`, for every client of
  that listener) and does not bind it to the viewer record.
- **Redeem** `action`: `activate` (an `issued` grant; checks the claim code),
  `reveal` (an activated grant with uses left; returns `payload`, the field
  or the whole map read at that moment, and counts one use; an item that
  can no longer be read is `409` and consumes nothing) and `report_failure`
  (a PIN failure the viewer saw). A wrong claim code is `403` with the
  attempts left; the tenth claim-code or PIN failure locks the grant for
  good. A grant that is unknown, for another viewer or epoch, expired,
  exhausted, revoked or locked gets the same `410`. The use counter is
  updated under the mount's write lock, and the engine reads its records
  past the per-node secret read cache (`cache.secret_cache_ttl_secs`), so
  concurrent reveals never exceed `max_uses`, and a revoke or a failure
  count is never undone by a stale copy: on one node always, and across the
  nodes of a hiqlite cluster, whose lock is cluster-wide.
- **Revocations**: `action` `revocations` with `since` (a sequence number);
  answers the calling viewer's own `revocations` (`seq`, `grant_id`,
  `reason` `revoked`|`locked`, `at`), `cursor` and `more`, at most 1000 per
  page.
- **Revoke** is never refused by an item lock or a sharing rule; revoking a
  grant that already ended returns it unchanged.
- **Listing** (T614): `key_info` also carries `created_by` (the creator's
  entity id, else its display name), `created_at` and `item_path`, so a
  client can filter by owner and state; older servers omit them. A policy
  that grants `list` on `third-party/grants` without `read` now sees every
  grant's `item_path` and creator entity id.
- **Sender notifications** (T614): the grant's creator is told in the
  in-app notifications inbox (`v2/notifications/inbox`) when the share is
  activated, at each reveal, when it is used up (the last reveal, one
  notice instead of two) and when it is locked. They come from the server
  (`source` `system`), carry `action_url` `/third-party-shares?grant=<id>`
  and `metadata` (`origin` `third-party`, `event`
  `activated`|`revealed`|`exhausted`|`locked`, `grant_id`, `viewer`,
  `kind`, `item_path`, `uses`, `max_uses`, `not_after`); the body names
  the recipient's address as the viewer reported it, when it is a plain IP
  address. Never the secret, the token, a PIN or a claim code. Only a creator with an identity entity is
  notified (root and other entity-less tokens are not). A reveal that is
  taken back (its audit failed) sends nothing; delivery is best-effort and
  a failure is logged, never fails the redeem.
- **Claim code** hashing (Argon2id, 19 MiB) runs only after the caller is
  authorized, so a caller without `share-external` cannot make the vault
  spend it.
- **Audit**: `grant.create`, `grant.activate`, `grant.reveal`,
  `grant.pin_failure` (`factor` `pin`|`claim_code`), `grant.lock`,
  `grant.revoke` (`cause` `operator`|`viewer_rotated`|`viewer_disabled`|`viewer_offline_disabled`),
  `grant.expire` and `grant.offline_release` (T615), each with `grant_id`, `viewer`,
  `viewer_epoch`, `kind`, `mode`, `state`, `uses`, `max_uses` and `not_after`;
  `viewer.offline` (`viewer`, `viewer_epoch`, `offline_allowed`, `changed`);
  never the secret, the token, its nonce, a PIN or a claim code. Dynamic
  grants add `grant.lease_mint` (`lease_id`, `use`, `ttl`),
  `grant.lease_revoke` and `grant.lease_revoke_failed` (`lease_id`, `use`,
  `cause` `superseded`|`operator`|`expired`|`locked`|`viewer_rotated`|`viewer_disabled`,
  `outcome` `revoked`|`already_ended`|`deferred`|`failed`), never the
  credential. An event that cannot be recorded fails the request; a reveal
  whose events cannot be recorded counts no use and hands nothing out, and
  a minted credential it cannot record is revoked.

#### Share Viewer (recipient-facing, T612)

Not a vault route: the separate `bv-share-viewer` binary
([`deploy/share-viewer/README.md`](../deploy/share-viewer/README.md)) serves
these over TLS only and calls `redeem` and `revocations` above. No route
reads anything from the URL; the share link carries the token in the
fragment (`/s#<token>`), which the browser never sends.

~~~
GET    /s              # start page: paste the token, or receive it from the fragment
POST   /s/open         # token -> the set-PIN or enter-PIN form; consumes nothing
POST   /s/pin          # token, pin [, pin_confirm, claim_code] -> reveal page with a single-use nonce
POST   /s/reveal       # token, nonce -> the secret, once; uses one access at the vault
GET    /healthz        # "ok", unreported_failures N, revocation_sync_age_secs S|never
~~~

`/healthz` is public: it is served on the recipient-facing listener without
authentication and tells nothing about any grant.

- Forms are `application/x-www-form-urlencoded`, at most 128 KiB, with no
  unknown or repeated field (`400`, `415` for another type); a cross-site
  `Sec-Fetch-Site` is `403`; more than 30 POSTs a minute from one IPv4
  address or IPv6 /64 is `429`. Another method on a known path is `405` with `Allow`, so `GET
  /s/reveal` consumes nothing; an unknown path is `404`.
- A share that cannot be opened, for any reason, answers the same `410` page
  with the same headers. A PIN delay answers `429` with `Retry-After`; the
  vault or the local store being unusable answers `503` and consumes nothing.
- **Offline shares** (T615): served only when the viewer runs with
  `--allow-offline` (`BV_SHARE_VIEWER_ALLOW_OFFLINE`, off by default; a
  warning is logged at start). Without it, an offline token gets the same
  `410`. With it, the PIN is set and checked, the use counted, the expiry
  checked and the payload shown here, with no call to the vault; a claim
  code typed at enrollment is ignored. Each use is written durably to the
  local store before the payload is shown, and a store that cannot be
  written shows nothing (`503`). Ten wrong PINs lock the share here; they
  are not reported to the vault. Revocations arrive with the periodic
  revocation sync. The local store (format 2; a format-1 store is read and
  rewritten as format 2 at its first change, and a viewer older than T615
  refuses format 2) keeps each offline share's counter, the time it was
  created (an offline token sealed before then is refused, so a deleted or
  replaced store cannot reset a count) and the latest clock reading it
  wrote down (offline expiry holds against a clock turned back; the
  reading is also written when a revocation sync fails). A store rolled
  back to an older copy across a restart is not detected: offline counts
  are best effort.
- Every response: `Cache-Control: no-store, max-age=0`, `Referrer-Policy:
  no-referrer`, `X-Robots-Tag: noindex, nofollow, noarchive`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, HSTS,
  `Cross-Origin-Opener-Policy` and `-Resource-Policy: same-origin`, and a CSP
  of `default-src 'none'` with the page's one inline script and style
  allowed by hash, `form-action 'self'` and `frame-ancestors 'none'`.

## Authentication Endpoints

### Token Login

Tokens are passed via the `X-Vault-Token` header or a `token` cookie on every request.

### Userpass Login

~~~
POST /v1/auth/{mount}/login/{username}
~~~

Request body:

~~~json
{
  "password": "my-password",
  "totp_code": "123456"
}
~~~

`totp_code` is required only when TOTP MFA is enabled globally
(`config/mfa`) **and** for this user (`totp_mfa_enabled`). A disabled account,
a locked-out account, or a missing/invalid TOTP code is rejected with a
generic error and no `auth` block. A failed TOTP code counts toward the
lockout threshold just like a bad password.

The counter and lockout are written on the account as stored at that moment,
under a per-username lock (T544): concurrent failed attempts are all counted,
and an administrator's delete, disable or password reset made while a login
runs is never undone. A login whose counter it would reset is refused when the
account was deleted, disabled, locked or given a new password meanwhile. The
userpass passkey login (`fido2/login/complete`) and the step-up
(`v2/step-up/verify`) refuse a disabled account, a key removed meanwhile, and
a signature counter that does not move past the stored one.

Response includes an `auth` block with the client token:

~~~json
{
  "auth": {
    "client_token": "s.xxxxxxxx",
    "policies": ["default"],
    "lease_duration": 3600,
    "renewable": true
  }
}
~~~

### Userpass User Management

**Create/update a user**

~~~
POST /v1/auth/{mount}/users/{username}
~~~

~~~json
{
  "password": "new-password",
  "policies": "default,admin",
  "disabled": false,
  "totp_mfa_enabled": true,
  "totp_key": "alice-mfa",
  "totp_mount": "totp/"
}
~~~

Account-security fields (all optional; a field omitted from the request is
left unchanged):

- `disabled` — when `true`, all authentication for this user is refused.
- `totp_mfa_enabled` — require a TOTP second factor (a `totp_key` must be set).
- `totp_key` — TOTP key name to validate against.
- `totp_mount` — TOTP engine mount (default: the global `config/mfa`
  `default_mount`, i.e. `totp/`).

**A username belongs to one userpass mount** (T500). A userpass login names
its identity entity by username alone, whatever mount it came through, so two
mounts holding one username would be one principal sharing ownership and
shares. Creating a user whose name another userpass mount already holds is
refused with `409` and nothing is written or provisioned:

~~~json
{ "error": "user 'carol' already exists in another userpass mount; a username may be held by only one userpass mount" }
~~~

- Usernames are stored lower-cased, so `Carol` and `carol` are the same name.
- The response does not say which mount holds the name; the server log does
  (WARN on the `security` target). Updating a user the mount already holds is
  unchanged.
- The `409` is an existence check: a caller who may create users on one
  userpass mount learns whether a username exists on another. That right is
  an administrator's; before T500 the same caller silently created a second
  user that logged in as the other one's entity.
- Two creations of one name on two mounts at the same moment admit one; the
  other gets the `409` (T530). Every write of a userpass user record (create,
  update, delete, password reset, unlock, the self-service writes, the
  failed-login counter and the passkey writes) holds that username's lock
  across every userpass mount and HA node (the storage backend's lock:
  cluster-wide on hiqlite and MySQL); writes of different usernames do not
  wait for each other (T544). On MySQL a write that waits more than a second
  for another node's lock fails with a storage lock error; retry it.
- Duplicates created before this check are not changed. On every unseal a
  background scan logs one WARN line on the `security` target per username
  held by more than one userpass mount (`userpass username 'carol' is held by
  2 userpass mounts (auth/corp/, auth/partners/) ...`), then a count. To
  resolve one, delete the user from all but one mount. The remaining user
  keeps everything the shared entity owns and everything shared with it,
  including what the other user created. When the two were different people,
  create the other person under a new name (creation provisions their entity),
  then review the shared entity: what is shared with it
  (`LIST identity/sharing/by-grantee/{entity_id}`) and the owner of each of
  their objects (`identity/owner/kv/...`, `identity/owner/resource/...`,
  `identity/owner/file/...`). Move what belongs to the other person with
  `sys/kv-owner/transfer`, `sys/resource-owner/transfer`,
  `sys/file-owner/transfer` and `sys/asset-group-owner/transfer`
  (`new_owner_entity_id`), and revoke and re-grant shares through
  `identity/sharing/by-target/{kind}/{target}/{grantee}`.

**Set a user's password**

~~~
POST /v1/auth/{mount}/users/{username}/password
~~~

`{"password": "..."}`. Creates the user when it does not exist, so the same
`409` applies. The username is lower-cased like on every other user route
(before T500, a name with capitals wrote a second, unusable record and left
the user's password unchanged). Such a stray record (`user/Carol` next to
`user/carol`) logs no one in, but it shows in `LIST .../users` and the user
routes cannot delete it, because they lower-case the name. A root token
removes it: read the mount's `uuid` from the auth table
(`GET /v1/sys/raw/core/auth`, under `entries` and the mount path), then
`DELETE /v1/sys/raw/auth/{uuid}/user/{Name}` with the exact case.

**Read a user**

~~~
GET /v1/auth/{mount}/users/{username}
~~~

The response includes `disabled`, `totp_mfa_enabled`, `totp_mount`,
`totp_key`, `failed_login_count`, and a computed `locked` boolean.
`password_hash` and FIDO2 credential material are never returned.

**Unlock a user** (clear a lockout + reset the failed-attempt counter)

~~~
POST /v1/auth/{mount}/users/{username}/unlock
~~~

**Delete a user**

~~~
DELETE /v1/auth/{mount}/users/{username}
~~~

A login names its identity entity by username in the namespace it logs in to,
so a user who signed in at root and in `tenant-a` has one entity in each.
Deleting the user forgets its alias at root and in every namespace (T522), so
a user created later under that name is a new principal everywhere and sees
none of the old entities' ownership or shares. While another userpass mount
still holds the same username (a duplicate from before T500) every alias is
kept, because that mount's user logs in as the same entities.

The old entities are not deleted. Their owner records and shares stay,
reachable by no one, until an administrator moves them: with
`sys/kv-owner/transfer`, `sys/resource-owner/transfer`,
`sys/file-owner/transfer` and `sys/asset-group-owner/transfer`
(`new_owner_entity_id`), and by revoking and re-granting shares through
`identity/sharing/by-target/{kind}/{target}/{grantee}`. Note the entity ids
before deleting: `GET identity/entity/aliases` (with the namespace header for a
namespace) lists each alias with its `entity_id`, and
`LIST identity/sharing/by-grantee/{entity_id}` lists what is shared with one.
No endpoint lists the objects an entity owns; each object's owner is read with
`identity/owner/{kv,resource,file}/...` (T526). Entity-scoped plugin data
(`GET v2/sys/plugins/{name}/entity-data`) is purged once no alias in any
namespace names the entity. Since T522 that includes the user's namespace
entities, whose plugin data a delete used to leave, and the purge cannot be
undone: read `GET /v2/sys/plugins/{name}/entity-data` (records per entity id)
and move what must be kept before deleting. Identity group membership and namespace
assignments name a user by username, so they are not changed: a re-created
user is back in the groups and namespaces its name was in.

Forgetting never fails the delete. If an alias could not be removed, or the
other userpass mounts could not be read (the aliases are then kept, never
forgotten on a guess), the response is a `200` with a `data.warnings` list
(and a WARN on the `security` target): delete the user again to retry.
Deleting a username the mount does not hold still forgets its aliases, which
also clears an alias a delete made before T522 left in a namespace; it purges
the plugin data of the entities those aliases named too, so check
`GET /v2/sys/plugins/{name}/entity-data` for their ids first. Find those by comparing
`GET identity/entity/aliases` in each namespace with the users that exist; a
name that has since been re-created already logs in to that namespace as the
old entity there: move its objects, or delete and re-create the user.

**List users**

~~~
LIST /v1/auth/{mount}/users
~~~

### Userpass Account Security Configuration

**Account lockout** (temporary lock after repeated failed passwords):

~~~
GET  /v1/auth/{mount}/config/lockout
POST /v1/auth/{mount}/config/lockout
~~~

~~~json
{
  "enabled": true,
  "max_failed_attempts": 5,
  "lockout_duration_secs": 900
}
~~~

Enabled by default. `max_failed_attempts: 0` disables locking even when
`enabled`.

**TOTP MFA** (global master switch + default engine mount):

~~~
GET  /v1/auth/{mount}/config/mfa
POST /v1/auth/{mount}/config/mfa
~~~

~~~json
{
  "enabled": false,
  "default_mount": "totp/"
}
~~~

Opt-in (`enabled: false` by default). When off, per-user `totp_mfa_enabled`
flags are not enforced.

### AppID Login

~~~
POST /v1/auth/{mount}/login
~~~

~~~json
{
  "role_id": "xxxx-xxxx",
  "secret_id": "yyyy-yyyy"
}
~~~

### AppID Management

**Create/update a role**

~~~
POST /v1/auth/{mount}/role/{role_name}
~~~

**A role name belongs to one AppRole mount** (T533). Every AppRole mount logs
in as `approle/<role>`, so two mounts holding one role name would be one
identity entity. Creating a role whose name (in any letter case) another
AppRole mount holds is refused with `409`, before anything is written or
provisioned; the response does not name the mount (the `security` log does):

~~~json
{ "error": "role 'web' already exists in another approle mount; a role name may be held by only one approle mount" }
~~~

Updating a role the mount holds is unchanged. Two creations racing on two
mounts admit one (the same kind of cross-node lock as userpass, T530).
Same-named roles created before this check are kept; every unseal logs one
WARN line on the `security` target per such name with its mount paths
(`approle role 'web' is held by 2 approle mounts (auth/ci/, auth/ops/) ...`).
Delete the role from all but one mount to resolve it.

**Read a role**

~~~
GET /v1/auth/{mount}/role/{role_name}
~~~

**Get role ID**

~~~
GET /v1/auth/{mount}/role/{role_name}/role-id
~~~

**Generate secret ID**

~~~
POST /v1/auth/{mount}/role/{role_name}/secret-id
~~~

**Delete a role**

~~~
DELETE /v1/auth/{mount}/role/{role_name}
~~~

Deletes the role and its secret IDs, and forgets the role's identity alias at
root and in every namespace (T522), so a role created later under that name
is a new entity everywhere. As for a userpass user (see "Delete a user"), the
old entities keep their owner records and shares for an administrator to
move, a name another AppRole mount still holds keeps its aliases, a partial
failure is a `data.warnings` list, and deleting a role name the mount does not
hold still forgets its aliases (the retry, and the way to clear an alias an
earlier delete left).

### OIDC Provider Configuration

~~~
GET  /v1/auth/{mount}/config
POST /v1/auth/{mount}/config
~~~

| Field | Notes |
|---|---|
| `oidc_discovery_url` | Issuer URL; required (on the first write, or already stored) |
| `oidc_client_id` | Required, like `oidc_discovery_url` |
| `oidc_client_secret` | Write-only; a read returns `oidc_client_secret_set` instead |
| `default_role` | Role used when `auth_url` names none |
| `allowed_redirect_uris` | Comma list or array |
| `oidc_scopes` | Defaults to `openid,profile,email` |
| `oidc_discovery_ca_pem` | Extra CA certificate(s), PEM, trusted **in addition to** the built-in roots for discovery, JWKS and the token exchange |
| `oidc_discovery_legacy_tls` | Boolean, default `false`. `true` sends this mount's discovery, JWKS and token-exchange calls through the legacy TLS 1.2 client with AES-CBC suites (T551) — only for an IdP that offers nothing else. Needs a vault built with the `oidc_legacy_tls` feature |
| `oidc_legacy_tls_available` | Read only: whether this vault was built with that client |

A write merges onto the stored config: an omitted field keeps its value.
`oidc_discovery_ca_pem` takes 1 to 8 `CERTIFICATE` blocks (at most 64 KiB),
each a parseable X.509 certificate; a private key or any other PEM block is
refused and nothing is stored. It is stored as the certificate blocks alone
(text around them dropped) and returned as stored on read. An empty string
clears it. Use it when discovery fails with `invalid peer certificate:
UnknownIssuer` because the IdP does not send its intermediate, or chains to a
private CA — see `features/oidc-auth.md`.

`oidc_discovery_legacy_tls` is for an IdP whose TLS offers only
`TLS_ECDHE_RSA_WITH_AES_{128,256}_CBC_SHA{,256,384}`, which the default client
(rustls) refuses by design (discovery then fails with `received fatal alert:
HandshakeFailure`). It takes a JSON boolean or the strings `"true"` /
`"false"`; anything else is refused. Omitted keeps the stored value; `false`
clears it. `true` is refused — and nothing is stored — by a vault built without
the `oidc_legacy_tls` feature (`... built without the legacy TLS 1.2 CBC
client ...`), and a stored `true` read by such a build fails the login with the
same message rather than falling back to rustls. It also requires an `https`
`oidc_discovery_url`. The client is TLS 1.2 only, ECDHE-RSA on P-256, verifies
the certificate chain, host name and key-exchange signature against the
built-in roots plus `oidc_discovery_ca_pem`, and every use is logged as a
`security` warning naming the issuer. Spec and threat model:
`features/legacy-tls-cbc.md`.

~~~bash
bvault write auth/oidc/config oidc_discovery_legacy_tls=true   # opt in
bvault write auth/oidc/config oidc_discovery_legacy_tls=false  # back to rustls
~~~

~~~json
{
  "oidc_discovery_ca_pem": "-----BEGIN CERTIFICATE-----\nMIIE...\n-----END CERTIFICATE-----\n"
}
~~~

### SSO User Directory (`v2` only, root namespace)

Every successful OIDC or SAML login upserts one passwordless record for the
principal it was decided for (T555, `features/sso-user-directory.md`), so the
GUI's **Users → SSO Users** tab can list the people who have signed in through
an identity provider. The record is not a credential: no password, no IdP
token, and it never decides whether a login succeeds. A userpass login under
the same name does not authenticate. Since T571 it can carry extra policies
that each OIDC/SAML login adds to the role's (see **Assigned policies**).

~~~
LIST|GET  /v2/sys/sso/users                    # { keys, records, total }
GET       /v2/sys/sso/users/{mount}/{name}     # one record; 404 if none
POST|PUT  /v2/sys/sso/users/{mount}/{name}     # { "email"?, "policies"?, "mfa_required"?, "totp_mount"?, "totp_key"?, "revoke_fido2"? }
DELETE    /v2/sys/sso/users/{mount}/{name}     # remove the record; 404 if none
~~~

`{mount}` is `oidc` or `saml` — the `mount_path` the login stamps on the token
and the key its namespace assignment is stored under. `{name}` is the
principal name as the login recorded it (OIDC: the role's `user_claim`, `sub`
by default; SAML: the NameID or the role's `username` mapping), e.g.
`/v2/sys/sso/users/oidc/felipe.quintella@fgv.br`.

A record carries `username`, `mount`, `auth_method`, `role` and `subject` of
the latest login, `email` with `email_source` (`idp`: refreshed by each login
that carries an `email` claim or attribute; `admin`: set here and kept across
logins; `none`), `first_login`, `last_login` (RFC 3339), `login_count` and
`policies` (assigned policies; `[]` when none). A write takes `email`,
`policies` or both — at least one, each optional — validates every field
before writing any, and edits only a record that exists (`404` otherwise).
`DELETE` removes the directory record, and with it the assigned policies: the
principal's namespace assignment (removing it would widen where it may log
in) and identity entity (shares stay attached) are kept, and its next login
recreates the record without extra policies.

**Assigned policies (T571).** `policies` is a JSON array of names or one
comma-separated string; `[]` or `""` clears them. Names are trimmed,
lowercased, sorted and deduplicated; the write is refused with `400`, and
nothing is written, for an empty entry, a name outside `[a-z0-9_.-]` or longer
than 128 bytes, more than 64 names, a non-string entry, or `root` (an SSO user
can never be granted `root` this way). Whether a policy exists is not checked:
like a role's policies, a name resolves in the namespace the token is bound
to, and an unknown name grants nothing (the ACL resolution logs it).

At each OIDC/SAML login the token gets the role's policies plus the assigned
ones (`role ∪ assigned`, deduplicated). Changes take effect at the next
login: tokens already issued keep the policies they were minted with, and
their renewal is refused once the role's or the user's assigned policies no
longer match them, so the holder signs in again. If the record cannot be read
(storage error, undecodable record) the login and the renewal are refused
rather than issued without the assignment; removing the record with `DELETE`
clears that state.

**Gating.** Plain ACL, like `auth/<mount>/users-info`: `read`/`list` on
`sys/sso/users`, `update` and `delete` on `sys/sso/users/*`. Because `update`
now also assigns policies, treat it like `update` on an auth role:
whoever holds it can grant any non-root policy to an SSO user, themselves
included. The directory spans every tenant, so a request carrying an
`X-BastionVault-Namespace` other than root is refused with `400`. Which
namespaces an SSO user may sign in to is set with the existing
`sys/identity/ns-assignment/{oidc|saml}/{name}` route. Edits are written to
the user-audit trail (`sso user: email`, `sso user: policies=a,b`; the e-mail
value is not recorded).

**Login side effects.** Besides the record, a successful OIDC or SAML login now
resolves the principal's identity entity and stamps its `entity_id` on the
token (as userpass and AppRole do), so shares and `scopes = ["owner"]` rules
apply to SSO users. Neither step can refuse the login: a storage failure is
logged at `ERROR` (target `sso`, mount and error only) and an exhausted
namespace `max_entities` quota issues the token without `entity_id`. Reading
the assigned policies is the one directory step that can refuse a login, as
described above.

**Second factor (T590, `features/sso-mfa.md`).** The write also takes
`mfa_required` (bool), `totp_mount` + `totp_key` (a TOTP engine mount and a
key name in it, sent together; both `""` clear the binding; a half binding, a
mount with `..` or empty segments, or a key outside word characters and `-`
is a `400`) and `revoke_fido2` (credential ids, array or comma-separated; an
id the record does not hold is a `400`). A read returns `mfa_required`,
`totp_mount` (stored with a trailing slash), `totp_key` and
`fido2_credentials` (`id`, `label`, `created`, `last_used` per key) — never a
key's public key or signature counter, nor the TOTP replay digests. With
`mfa_required`, a login gets no token from its callback; instead:

~~~
POST /v1/auth/{mount}/callback   (OIDC or SAML, unchanged request)
→ 200 { "data": { "mfa_required": true, "mfa_token": "bvmfa_<64 hex>",
                  "factors": ["fido2", "totp"], "needs_enrollment": false,
                  "expires_in": 300, "username": "<principal>" } }
~~~

The login is released by one of these unauthenticated paths on the same
mount (`/v1/` or `/v2/` prefix; the logical paths are `v2/` only):

~~~
POST auth/{mount}/v2/mfa/totp                     { "mfa_token", "code" }          → auth
POST auth/{mount}/v2/mfa/fido2/begin              { "mfa_token" }                  → { publicKey, rp_id, rp_origin, rp_name }
POST auth/{mount}/v2/mfa/fido2/complete           { "mfa_token", "credential" }    → auth
POST auth/{mount}/v2/mfa/fido2/register/begin     { "mfa_token" }                  → { publicKey, rp_id, rp_origin, rp_name }
POST auth/{mount}/v2/mfa/fido2/register/complete  { "mfa_token", "credential", "label"? } → { registered, factors: ["fido2"], needs_enrollment: false }
GET|POST|DELETE auth/{mount}/v2/mfa/config        { "rp_id", "rp_origin", "rp_name"? }  (ACL-gated; the mount's FIDO2 relying party)
~~~

`credential` is the JSON-encoded `PublicKeyCredential` (assertion or
attestation). `register/*` is open only while `needs_enrollment` holds (MFA
required, no TOTP key, no security key); it issues no token, and the new key
must then sign through `fido2/*`. The `mfa_token` is single use, expires after
300 s and is not a vault token (it is stored only as a hash); five failed
factors, or a security-key counter regression, delete it. A TOTP code accepted
once is refused for 15 minutes. Errors are `400` (`403` for a closed
enrollment); a factor that is configured but cannot be checked here (TOTP
engine not loaded, no relying party) refuses the callback itself. The token a
factor path issues renews through the mount like a callback's.

## MCP Endpoints

MCP Access (see [`mcp.md`](mcp.md)). All of these are `v2` only and require the
`mcp { enabled = true }` server block. TLS is required (plaintext only on a
loopback-only listener with `allow_plaintext_loopback`).

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/v2/mcp` | MCP-bound bearer | The MCP JSON-RPC endpoint (`server/discover`, `tools/list`, `tools/call`) |
| `GET` | `/.well-known/oauth-protected-resource/v2/mcp` | none | RFC 9728 metadata (minimal) |
| `POST` | `/v2/mcp/token` | login token | Exchange for an MCP-bound token |
| `GET`/`POST` | `/v2/sys/mcp/config` | `sudo` | Runtime limits, `catalogue_pin`, and the brokered-session runtime switch and destination allow-list |
| `LIST` | `/v2/sys/mcp/apps` | ACL | List MCP apps |
| `GET`/`POST`/`DELETE` | `/v2/sys/mcp/apps/{name}` | ACL | App record; `DELETE` revokes its tokens. A brokered-session tool in `tool_allowlist` is refused, permanently |
| `POST`/`DELETE` | `/v2/sys/mcp/apps/{name}/machine-waiver` | `sudo` | Grant (`reason`, `expires_in_days` 1-90) or revoke a machine-identity waiver; revoking also revokes the tokens minted under it |
| `LIST` | `/v2/sys/mcp/tokens` | ACL | Active MCP-bound tokens (`kind` is `app` or `pairing`; `namespace` is where each is bound, `null` for one minted before tokens carried a binding, i.e. root) |
| `DELETE` | `/v2/sys/mcp/tokens/{accessor}` | ACL | Revoke one token |
| `DELETE` | `/v2/sys/mcp/pairings/{id}` | ACL | Revoke every token minted for one local pairing |
| `LIST` (or `GET`) | `/v2/sys/mcp/transcripts` | `list` + `sudo` | Brokered-session transcript ids, newest first |
| `GET` | `/v2/sys/mcp/transcripts/{id}` | `read` + `sudo` | One brokered-session transcript |

### `POST /v2/mcp/token`

Send the login token in `X-BastionVault-Token`, `X-Vault-Token` or
`Authorization: Bearer`. Exactly one of `app`, `pairing` and `vault_identity`
is required.

```json
{ "app": "ci-secrets-reader", "policies": "ai-reader", "ttl_secs": 3600, "catalogue_hash": "<hash>" }
```

```json
{ "pairing": { "id": "<[a-z0-9-]{1,64}>", "client_name": "claude-desktop", "client_version": "1.0",
               "tool_allowlist": ["bv_kv_read_metadata"], "path_scope": ["secret/metadata/ai/*"],
               "reveal_allowed": false, "destructive_allowed": false, "ttl_secs": 28800,
               "connect_allowed": false, "confirm_connect": true,
               "vault_id": "<this vault's identity>" },
  "namespace": "dti/esi" }
```

```json
{ "vault_identity": true }
→ 200 { "data": { "vault_id": "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0" } }
```

- **`vault_identity: true`** (T548) answers this vault's MCP identity and mints
  nothing: a random, non-secret UUID generated on first use, stored in the
  vault (shared by every HA node) and never changed. It needs the same
  `update` grant as the exchange; root may ask too. It cannot be combined with
  `app` or `pairing` (`400`), and anything but a boolean is refused (`400`).
  A local MCP server asks for it before it matches or records a pairing.

- **App mode** requires the caller to be the app's AppID login, carrying a
  machine identity or an active waiver (`403 mcp_machine_identity_required`).
  An app record whose `tool_allowlist` names a brokered-session tool (one
  written before `sys/mcp/apps` refused them) cannot be exchanged
  (`400 mcp_connect_requires_local_operator`): network-mode apps never open
  sessions.
- **Pairing mode** requires an operator session: an entity- or
  username-bound login, never AppRole, machine, root or MCP-bound
  (`403 mcp_pairing_requires_operator_session`).
- **`pairing.vault_id`** (T548, required in pairing mode) names the vault the
  pairing was approved for. The vault compares it with its own stored identity
  before anything is resolved or written: absent is `403
  mcp_pairing_vault_unbound` (a pairing approved before pairings were bound to
  a vault: re-bind it or pair again), a different one, or any one while this
  vault has no identity yet, is `403 mcp_pairing_vault_mismatch`, and one that
  is not `[a-z0-9-]{1,64}` is `400`. The success answer's
  `auth.metadata.vault_id` names the minting vault.
- **Brokered sessions** ([spec](../features/mcp-brokered-sessions.md) §9),
  pairing mode only. `connect_allowed` and `confirm_connect` are optional
  booleans, refused when present with any other type.
  - `confirm_connect` can never be `false`: an explicit `false` is refused,
    with or without `connect_allowed`. Every pairing token minted carries
    `confirm_connect = true`.
  - `connect_allowed: true` requires `confirm_connect: true` in the body;
    absent is refused, not defaulted.
  - A session tool (`bv_resource_ssh_exec`, `bv_resource_web_fetch`,
    `bv_resource_rdp_act`) in `tool_allowlist` requires `connect_allowed`.
  - `connect_allowed` may be granted together with `reveal_allowed`. Such a
    token can read secret values **and** open sessions to servers; the
    per-call operator confirmation is the control for that combination.
  - The token records the operator (entity id, username, login mount and
    namespace) from the caller's own login, for audit and for binding an
    operator's MFA step-up to one call. It is never used for authorization.
- The token's policies are the caller's, narrowed by `policies`, never wider.
- **Namespace** ([spec](../features/mcp-namespace-selection.md)). The token is
  bound to the namespace of the caller's own login (its stored binding, never
  a header) and is never child-visible; every tool call runs there. An app
  token is bound to its AppID login's namespace. Since T520 only a
  root-namespace login can hold `update` on this route (a namespace policy's
  `sys/` rule grants nothing), so a login in a tenant, an AppRole's included,
  gets a 403; a token reaches a tenant through `namespace` below (T524). `X-BastionVault-Namespace`
  on this request asks for nothing. A namespace that was deleted or cannot be
  resolved is refused, `403 mcp_namespace_unavailable`, never replaced by root.
- **`namespace`** (optional string, pairing mode only; T457 Phase 2) asks to
  bind the token to that namespace instead. It is accepted only when the
  caller's binding may operate there: the caller's own namespace, or a
  descendant of it when the caller's login is child-visible, or a namespace
  (or descendant) assigned to the caller by an explicit assignment record,
  read live; an unreadable record is `403 mcp_namespace_unavailable`. Anything else — a parent, a sibling, an unrelated
  or malformed path — is refused with `403 mcp_namespace_not_permitted`; a
  permitted descendant that does not exist with `403 mcp_namespace_unavailable`.
  Nothing is minted in another namespace instead. The token's policies
  (`policies`, or the caller's own when absent, always a subset of the
  caller's) resolve where the caller's own do, not in the target (T470): it
  can do in the target at most what the caller's session can there, and the
  target needs no policy of its own. Before T470 a missing name was `400
  mcp_policy_not_in_namespace`; that refusal is gone. Sent with `app`, it is
  refused (`400`). When narrowed, the recorded operator namespace is the
  target's, so the operator's MFA step-up binds where the calls run.
- A pairing whose token lands in another namespace than its previous
  exchange's — a different sign-in, or a narrowing — emits
  `mcp.pairing.namespace_changed` before the token is minted (fail closed on
  an audit device error).

Response: `{ "auth": { "client_token", "accessor", "policies", "lease_duration",
"metadata": { "mcp_kind", "mcp_name", "namespace" } } }`; `namespace` is where
the token is bound (`""` = root). The token is refused by every endpoint except
`POST /v2/mcp`.

### `POST /v2/mcp`

Bearer token in `Authorization`. The body is one JSON-RPC request (no batches).
Refusals: `401` missing or unknown token, `403` a token that is not MCP-bound,
expired, or whose waiver ended, `413` over `max_request_bytes`, `503`
`mcp_requires_tls` or `mcp_hybrid_kex_unverifiable`. Tool errors are JSON-RPC
errors whose `data.code` is one of `mcp_tool_not_allowed`,
`mcp_path_out_of_scope`, `mcp_reveal_denied`, `mcp_destructive_denied`,
`mcp_invalid_argument`, `mcp_tool_timeout`, `mcp_namespace_unavailable` (the
token's namespace was deleted or its binding does not normalize; the call is
never run at root), `mcp_connect_not_allowed` (a
session tool on a token without `connect_allowed` and `confirm_connect`) and
`mcp_connect_requires_local_operator` (a session tool on an app token,
always), plus the session handlers' codes listed under
[`resources/v2/connect/agent/ssh/exec`](#post-resourcesv2connectagentsshexec-mcp-only),
[`resources/v2/connect/agent/web/fetch`](#post-resourcesv2connectagentwebfetch-mcp-only),
[`resources/v2/connect/agent/sql/query`](#post-resourcesv2connectagentsqlquery-mcp-only)
and [`resources/v2/connect/agent/rdp/act`](#post-resourcesv2connectagentrdpact-mcp-only).
Every session route also refuses a resource without `mcp_enabled = true`
(`mcp_resource_not_enabled`, `features/mcp-sql.md` §3).

`params._meta` may carry, besides `io.modelcontextprotocol/*`, the local
gatekeeper's `io.bastionvault/confirmation` (the operator approved this call)
and `io.bastionvault/connect_ticket` (the operator's MFA ticket for this
session call, handed only to the session handler). The gatekeeper removes
both from whatever the client sent before adding its own.

The catalogue has two session tools, `bv_resource_ssh_exec` and
`bv_resource_web_fetch`, which report `openWorldHint: true`; every other tool
reports `false`. **This retracts the earlier statement that no tool opens a
network connection.** A session tool needs the token's `connect_allowed`, is
never gated on `destructive_allowed` (its `destructiveHint` is advice to the
client), is never in a pairing's default tool list (the web fetch, read-only
by HTTP semantics, included), and its call timeout is
`mcp.brokered_sessions.call_timeout_secs` (plus 10 s for the handler to
answer) instead of `mcp.tool_timeout_secs`. Arguments other than a tool's own
are refused (`mcp_invalid_argument`):

- `bv_resource_ssh_exec`: `resource`, `profile` (required), `command` and an
  optional `timeout_secs`. A command with a control, bidi, zero-width, tag,
  line-separator or other invisible character is refused, never cleaned.
- `bv_resource_web_fetch`: `resource`, `profile`, `path` (required), `method`
  (`GET`, the default, or `HEAD`) and an optional `timeout_secs`. The path is
  origin-relative: it starts with `/` but not `//`, is at most 2048 bytes of
  RFC 3986 characters (every `%` a valid escape), has no fragment, no `..`
  segment after percent-decoding (repeatedly, and split on `/` and `\`; `..;`
  counts), and nothing a URL parser would rewrite (a `.` segment, a `'` in the
  query). Refused, never cleaned or normalized.

A session result is wrapped: `structuredContent.untrusted` names the source
(`{"source": "resource", "protocol": "ssh" | "web", "resource", "profile"}`)
and `content[0].text` starts with a constant preamble saying the output is data
from a remote system. A shaped result over 1 MiB + 64 KiB is refused
(`mcp_result_too_large`).

The catalogue hash is
`91a409ccd6608ae8e7cb0c4026c48ceae4b4de5535f659b8b76f2465b438c8b9`
(`bv_permission_report` and `bv_permission_report_options` appended, T604, to
the catalogue whose hash was `9fc1e2d8…8c4cff`, which had appended
`bv_resource_sql_query` (`c3c65b00…8de734`) and `bv_resource_rdp_act` to
`cd1f12af…f32f5`; `bv_audit_read` appended to the catalogue whose hash was
`248f5409…011ffc`; `bv_policy_read` appended to the catalogue whose hash was
`2ef9b814…bf5262`, then reworded twice to search the namespaces the issuer
could operate in; the earlier forms were `968c50ae…47221a` and
`449ebd4a…321c79`); a `catalogue_pin` set to an earlier value must be updated.

**Audit.** Every request a `tools/call` routes is recorded with an `mcp`
block beside `request.data` (`request.mcp`), in the clear:

```json
"mcp": { "kind": "pairing", "name": "<pairing id or app name>", "client_name": "claude-code",
         "client_version": "2.1", "transport": "http", "tool": "bv_kv_list",
         "catalogue_hash": "<hash>", "args_hash": "<BLAKE3 hex of the call's arguments>",
         "reveal_requested": false, "reveal_granted": false, "destructive": false,
         "confirmed_by_operator": true, "operator_confirmation": "asserted-by-local-host",
         "decision": "allowed", "tls_kx_group": null, "waived": false, "peer_uid": null,
         "peer_pid": null, "otel_traceparent": null, "otel_tracestate": null }
```

`transport` is what the vault sees: `http` (`bv-server`'s route) or
`in-process` (an embedded vault). `decision` is `allowed` because the block is
written only on a routed request; the ACL outcome underneath is the entry's
own. `confirmed_by_operator` is the local gatekeeper's assertion, sent as
`_meta["io.bastionvault/confirmation"] = {"by": "operator", "at": <unix>,
"mfa": <bool>}`; the vault cannot observe the confirmation, so it records
`operator_confirmation: "asserted-by-local-host"` beside it. The arguments
appear only as `args_hash` (and HMAC'd in the body). A session tool the
dispatcher refuses is recorded as a `connect.agent.refused` event (below).

**Brokered-session events** ([spec](../features/mcp-brokered-sessions.md)
§10). Written as audit entries with `"type": "event"`, the event name in
`request.path`, `request.operation` `"event"` and the fields in the clear in
`request.data` (and as one line on the security log, with or without an audit
device). No event carries credential material, certificates, tickets, command
text, URL paths, page text or images; a command appears only as
`command_hmac` (`hmac:<hex>` under the audit HMAC key).

| Event | Fields |
|---|---|
| `connect.agent.refused` | `reason` (the `data.code`), `tool`, `protocol`, `resource`, `profile_id` (the call's arguments, cut at 128 characters), `operator`, `pairing_id`, `client_name` |
| `connect.agent.ssh.exec` | `session_id`, `operator`, `pairing_id`, `client_name`, `binding_reveal_allowed`, `resource`, `profile_id`, `target`, `host_key_fingerprint`, `login`, `cert_serial`, `mfa_method`, `command_hmac`, `command_bytes`, `exit_status`, `exit_signal`, `timed_out`, `stdout_bytes`, `stderr_bytes`, `truncated`, `credential_echo_redacted`, `duration_ms`, `transcript_id`, `operator_confirmation` |
| `connect.agent.aborted` | `session_id`, `cause` (`token_revoked`, `kill_switch`, `timeout`, `executor_error`), `protocol`, `resource`, `profile_id`, `operator`, `pairing_id` |
| `mcp.transcript.accessed` | `operation` (`read` or `list`), `transcript_id`, `listed`, `found` |

`connect.agent.refused` comes from the dispatcher (refused before routing)
or from the session handler (refused after routing, before anything is
dialed, and on a host-key mismatch); the handler's `reason` is its error code,
or `permission_denied` when the `connect` gate refused. A session that dialed
writes one `connect.agent.ssh.exec`, and also `connect.agent.aborted` when it
was cut short (`timeout`, `token_revoked`, `kill_switch`) or failed after
dialing (`executor_error`: connection refused, login rejected).

Every string a tool returns has C0/C1 controls (except newline and tab),
ANSI CSI/OSC sequences, Unicode bidi controls (including LRM, RLM and ALM),
zero-width characters, tag characters (U+E0000–U+E007F) and interlinear
annotation characters removed; U+2028 and U+2029 become newlines.

### `GET`/`POST /v2/sys/mcp/config`

Besides `default_ttl_secs`, `max_ttl_secs`, `waiver_max_days` and
`catalogue_pin`, two keys govern brokered sessions
([spec](../features/mcp-brokered-sessions.md) §11-12). Both read as off / not
set on a record written before they existed.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `brokered_sessions_enabled` | bool (`"true"`/`"false"` accepted) | `false` | The runtime switch. Every session call also needs the server config's `mcp.brokered_sessions.enabled` and its protocol in `protocols` |
| `brokered_sessions_allowed_target_cidrs` | list of CIDRs, a comma-separated string, or `null` | `null` | The destination allow-list. `null` means the server config's `mcp.brokered_sessions.allowed_target_cidrs` applies, or the built-in `["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]` when that sets none. A list **replaces** it; `[]` (or `""`) allows no destination |

Every entry must be `address/prefix` with no host bits set; otherwise the
write is refused (`400`) naming the entry, and nothing is stored. Loopback,
link-local (including `169.254.169.254`), multicast, unspecified, broadcast,
the vault's own listener addresses and the cluster node addresses are denied
whatever is listed: an entry overlapping one is accepted, has no effect there,
and earns a response `warnings` line. A change is logged to the security log
as `mcp.config.updated` with the old and new values. It applies to the next
dial on every node.

Reads (and the response to a write) also report what is in force, read-only —
a write ignores these keys:

| Key | Meaning |
|---|---|
| `brokered_sessions_effective_target_cidrs` | The destination allow-list in force |
| `brokered_sessions_target_cidrs_source` | Where it comes from: `runtime` (`brokered_sessions_allowed_target_cidrs` is set), `hcl` (the server config's `mcp.brokered_sessions.allowed_target_cidrs`, whether the file is HCL or JSON) or `default` |
| `brokered_sessions_server_enabled` | The server config's `mcp.brokered_sessions.enabled` |
| `brokered_sessions_server_protocols` | The server config's `mcp.brokered_sessions.protocols` |
| `brokered_sessions_rdp_call_timeout_secs`, `brokered_sessions_rdp_max_png_bytes` | The server config's RDP call limits (T138); not runtime-writable |
| `brokered_sessions_always_denied` | The classes no list can re-allow: `loopback`, `link-local`, `multicast`, `unspecified`, `broadcast`, `vault-listener`, `cluster-node` |

### `GET /v2/sys/mcp/transcripts`

`LIST` (or `GET`) needs `list` **and** `sudo` on `sys/mcp/transcripts`; `GET
/v2/sys/mcp/transcripts/{id}` needs `read` **and** `sudo` on
`sys/mcp/transcripts/*` ([spec](../features/mcp-brokered-sessions.md) §10). No
baseline policy grants them, and no MCP tool can reach them. There is no `v1`
form.

A transcript is what one brokered session ran and what came back: the command
verbatim and its output after the session's own credential was scrubbed (the
writer scrubs every text field again) and before model sanitization, so ANSI
bytes are kept. It may hold **other** secrets a command printed (`cat .env`):
treat it as sensitive as any secret on the hosts agents reach. Transcripts
are stored under the system view, barrier-encrypted, and deleted after a fixed
30 days by the audit-retention run (see
[Retention](#audit-trail-retention-and-dashboard-statistics)).

Every list and every read — found or not — emits `mcp.transcript.accessed`
before anything is returned; when an audit device is enabled and that entry
cannot be written, the request is refused.

~~~json
// LIST /v2/sys/mcp/transcripts — keys only, newest first; no record is decrypted
{ "keys": ["01760531123456789000-as_6f0c01"],
  "key_info": { "01760531123456789000-as_6f0c01": { "recorded_at": "2026-10-15T12:25:23.456789+00:00", "session_id": "as_6f0c01" } } }

// GET /v2/sys/mcp/transcripts/01760531123456789000-as_6f0c01
{ "id": "01760531123456789000-as_6f0c01", "recorded_at": "...", "version": 1, "protocol": "ssh",
  "summary": { "session_id": "as_6f0c01", "tool": "bv_resource_ssh_exec", "resource": "web-01",
               "profile_id": "p_agent", "operator": { "entity_id": "", "username": "felipe", "mount_path": "userpass/", "namespace": "" },
               "pairing_id": "pair-1", "client_name": "claude-code", "binding_reveal_allowed": false,
               "operator_confirmation": "asserted-by-local-host", "mfa_method": null,
               "started_at_ms": 1760531123000, "finished_at_ms": 1760531123812, "credential_echo_redacted": true },
  "body": { "protocol": "ssh", "command": "…", "target": "10.0.0.9:22", "host_key_fingerprint": "SHA256:…",
            "login": "password", "cert_serial": null, "exit_status": 0, "exit_signal": null,
            "timed_out": false, "aborted": null,
            "stdout": { "text": "…", "seen_bytes": 18234, "stored_truncated": false, "model_truncated_at": 65536, "binary": false },
            "stderr": { "text": "", "seen_bytes": 0, "stored_truncated": false, "model_truncated_at": null, "binary": false } } }
~~~

An id is `<20-digit nanoseconds>-<session id>` (`[a-z0-9_-]`, at most 64
characters); anything else is a `400`. An unknown id is a `404`. A stored
record that does not decode — an unknown `version`, a missing body chunk, a
length mismatch, malformed JSON — is a `500` naming why, never a partial
answer. The session handlers write them: `bv_resource_ssh_exec` (`protocol:
"ssh"`, above) and `bv_resource_web_fetch` (`protocol: "web"`): `method`,
`path` (with its query), `origin`, `target` (the first `ip:port` dialed),
`login`, `tls` (`platform`, `pinned-leaf`, `pinned-issuer`), `hops` (every
request: `origin`, `path` with its query, `status`, `answered_challenge`),
`status`, `content_type`, `body_bytes`, `body_truncated`, `text` (the
extracted page text, credential- and cookie-scrubbed, up to 1 MiB, with
`model_truncated_at`), `timed_out`, `aborted`, and `stopped` (the refusal
code that ended a fetch after it had dialed). A web transcript is written
for every fetch that sent a request.

### Resource opt-ins for brokered sessions

An agent session can reach a connection profile only when both levels opt in;
absent means deny at both, so existing types and profiles are unaffected.

- **Resource type:** `config/types[<type>].connect.agent_sessions_max`,
  `"allow"` or `"deny"`. `POST resources/config/types` refuses any other value
  (`422 agent_policy_invalid`).
- **Connection profile:** `agent_access`, `"allow"` or `"deny"`, on an entry of
  the resource record's `connection_profiles`. `POST resources/resources/{name}`
  vets every new or changed profile that carries the key: any other value is
  refused (`422 agent_policy_invalid`), and `"allow"` is refused unless the
  resource's type (in the effective saved type configuration) allows it
  (`403 mcp_session_profile_not_agent_enabled`) and the profile meets its
  protocol's static requirements:
  - **SSH:** an `ssh-engine` source in `ca` mode or a `secret` source
    (`403 mcp_session_login_class_unsupported` otherwise), and a
    `host_key_pin` in OpenSSH `SHA256:<base64>` form
    (`403 mcp_session_host_key_unpinned`);
  - **web:** `login_mode` `open` or `http-auth`
    (`403 mcp_web_login_mode_unsupported`), an `https://` `start_url` and no
    `allow_insecure_http` (`403 mcp_web_origin_refused`), and a `secret`
    source for `http-auth`;
  - **RDP:** a `secret` source.

  A profile that did not change is not re-vetted on write, so turning a type
  back to `deny` does not block unrelated edits to its resources; the
  session handler re-checks both levels at every call.

### `POST resources/v2/connect/agent/ssh/exec` (MCP only)

The route behind `bv_resource_ssh_exec`
([spec](../features/mcp-brokered-sessions.md) §5, §13). It is **internal to
MCP**: a request that the MCP dispatcher did not route for an MCP-bound token
is refused (`403 mcp_connect_not_allowed`), so it is not a general remote-exec
API. It is not in the `default` policy; the operator who pairs the assistant
must hold:

```hcl
path "resources/v2/connect/agent/ssh/exec" { capabilities = ["update"] }
path "resources/secrets/<resource>/*"      { capabilities = ["connect"] }
```

The second line is the connect gate on the resource. An MCP token carries no
entity, so only a policy grant passes it: ownership and shares never
authorize an agent.

Body (the dispatcher builds it from the tool's arguments): `resource`,
`profile_id`, `command`, optional `timeout_secs` (1 to
`mcp.brokered_sessions.call_timeout_secs`), and `connect_ticket` — the
operator's MFA ticket the local gatekeeper relayed in
`_meta["io.bastionvault/connect_ticket"]`, never taken from the tool's
arguments.

Checks, in order, each refusal a stable code and a `connect.agent.refused`
event; nothing is dialed and no credential is touched before the last one
passes:

| Step | Refusal |
|---|---|
| MCP-dispatched, binding with `connect_allowed` + `confirm_connect` | `mcp_connect_not_allowed` |
| The binding is a local pairing | `mcp_connect_requires_local_operator` |
| The gatekeeper's confirmation record (`_meta["io.bastionvault/confirmation"]`, `by: "operator"`) | `mcp_confirmation_required` |
| The command is valid (as the dispatcher checks it) | `mcp_invalid_argument` |
| Server config `mcp.brokered_sessions.enabled`, the runtime `brokered_sessions_enabled` | `mcp_brokered_sessions_disabled` |
| `ssh` in `mcp.brokered_sessions.protocols`; the build has the executor (cargo feature `mcp_sessions_ssh`) | `mcp_session_protocol_disabled` |
| The connect gate on `resources/secrets/<resource>/` | `403 permission denied` (`reason: permission_denied`) |
| Type `agent_sessions_max` and profile `agent_access` both `"allow"`; an SSH profile with a supported source and a host-key pin | `mcp_session_profile_not_agent_enabled`, `mcp_session_login_class_unsupported`, `mcp_session_host_key_unpinned` |
| An MFA-gated profile (`require_mfa`) carries the operator's ticket for this exact call, redeemed once | `mcp_session_mfa_required` (no ticket); `mcp_session_mfa_ticket_refused` (unknown, spent, expired, a human ticket, or bound to another operator, resource, profile, pairing, tool or arguments hash — the ticket is burnt); `mcp_session_mfa_unavailable` (the pairing's operator is not a userpass user, or signed in to another namespace than the call runs in) |
| The route (checked before MFA, so it never costs a ticket): a `rustion` profile, a `rustion-required` policy, or `rustion-preferred` with a bastion go **through Rustion** (below), never direct; an unresolvable policy is refused | `mcp_session_requires_bastion` |
| Rate (per pairing per minute) and concurrency (one per pairing, `max_concurrent` per node) | `mcp_rate_limited`, `mcp_session_busy` |
| Destination policy on every resolved address of the target | `mcp_session_destination_refused` |

The confirmation record and the ticket come from the local gatekeeper
(`bvault mcp serve`, the desktop app), which strips any `io.bastionvault/*`
key the MCP client sent and adds its own only after the operator approved the
call ([spec](../features/mcp-brokered-sessions.md) §3.1, §9). The vault audits
the confirmation as `operator_confirmation: "asserted-by-local-host"`. The
ticket it verifies itself: it must have been minted by
[`connect/mfa/verify` with `mcp_call`](#post-resourcesv2connectmfaverify-with-mcp_call)
for the binding's operator (`mount`, `principal` and `namespace` from the
token's operator record), this resource and profile, and
`{pairing_id, tool, args_hash}` of this pairing, this tool and the hash of
this call's `arguments` (`args_hash` in the `mcp` audit block). It is
redeemed before any credential is touched, and a successful redemption is
logged as `connect.mfa.authorized … mcp_call=true pairing_id=… tool=…`; the
`connect.agent.ssh.exec` event and the transcript carry `mfa_method`.

The target is the profile's `target_host`, else the resource's `ip_address`,
else its `hostname`, on the profile's `target_port` (default 22) — never a
value from the call. The name is resolved once; every address must pass the
policy and only checked addresses are dialed. The host key is checked against
`host_key_pin` before any authentication (`mcp_session_host_key_mismatch`,
audited as a refusal).

The credential is resolved or minted under the server's authority and used
only in the vault process:

- **`ssh-engine` (`ca` mode)**, preferred: an ephemeral Ed25519 key is
  signed per call by `<ssh_mount>/sign/<ssh_role>` for the profile's
  `username`, requesting `force-command=<the command>`, `source-address`
  when `mcp.brokered_sessions.ssh.cert_source_addresses` is set, and a 60 s
  validity. The signed certificate is checked before use; a role that drops
  `force-command` or `source-address`, adds any extension (its
  `default_extensions` must be empty), or signs for longer than 60 s is
  refused naming the role (`422 mcp_session_login_class_unsupported`).
- **`secret`**: the resource secret's `private_key` (with `passphrase`) or,
  failing that, its `password`; the login is the secret's `username`, else
  the profile's.

The vault's client opens one `session` channel, sends one `exec` with the
command and `EOF`, and never a PTY, shell, environment, X11, agent, subsystem
or forwarding request; it refuses every channel the target opens towards it.

Response `data` (wrapped by the dispatcher in the untrusted envelope):

```json
{ "session_id": "as_6f0c…", "exit_status": 0, "exit_signal": null, "timed_out": false,
  "stdout": "…", "stdout_bytes": 18234, "stdout_truncated": false,
  "stderr": "", "stderr_bytes": 0, "stderr_truncated": false,
  "binary_output": false, "credential_echo_redacted": false, "duration_ms": 812,
  "host_key_fingerprint": "SHA256:…", "login": "password" }
```

- stdout and stderr share `mcp.brokered_sessions.max_output_bytes`; past it up
  to 1 MiB more is read and discarded, then the channel is closed. The byte
  counts are what the target sent.
- `binary_output: true` omits both strings.
- The session's own password, passphrase and private-key body lines are
  replaced with `<redacted:credential>` in every encoding the vault produces;
  `credential_echo_redacted` says so.
- At the call timeout the command is sent `KILL` and `timed_out: true` is
  returned. A connection that cannot be set up within 10 s fails with
  `mcp_session_timeout`; a refused connection or login with
  `mcp_session_failed`.
- The session's token and the runtime switch are re-checked every second:
  revoking the pairing or its token, signing out, or turning
  `brokered_sessions_enabled` off ends a running session within two seconds
  (`409 mcp_session_aborted`).

Every session that ran is recorded in a transcript
([`v2/sys/mcp/transcripts`](#get-v2sysmcptranscripts)): the command, both
streams as captured (up to 1 MiB each, credential-scrubbed, not sanitized),
the exit status and the host key.

**Through a Rustion bastion (T483).** When the route is a bastion, the vault
resolves (or mints) the credential as above, without `source-address`, and
asks `rustion/v2/session/open` for an exec ticket with the confirmed command
(see *Connect-only session open*). It then dials the bastion's SSH listener,
pinned by the host key discovered at enrolment, with the operator's name and
the ticket as the password, and sends one `exec` with the same bytes. The
destination policy still applies to the target. There is no fallback to a
direct dial, including for `rustion-preferred`. Results follow Rustion's
contract: a refused `exec` means nothing ran (`502 mcp_session_failed`, the
bastion's reason code in the message); after the bastion accepted it, an exit
status or a signal is returned, and **no exit status is a failure**
(`502 mcp_session_failed`: the command may have run, it is not retried). A
bastion without `ssh_exec` (Rustion older than 0.20.0, or exec switched off)
refuses with `mcp_session_requires_bastion`; an envelope too large for the
bastion with `mcp_invalid_argument` (`envelope_too_large`). On a timeout, an
abort or a missing result the bastion session is ended through
`rustion/session/kill`. The response adds `"route": "bastion"` (`"direct"`
otherwise), `"outcome"` (`exit status N` / `killed by SIG<name>`) and
`"bastion": { "name", "session_id", "recording_id",
"listener_host_key_fingerprint" }`; `host_key_fingerprint` is the profile's
pin, which the bastion enforced on the target. The call's one
`connect.agent.ssh.exec` event carries a `bastion` block (`bastion_id`,
`bastion_name`, `session_id`, `correlation_id`, `recording_id`, `route`,
`listener`, `listener_host_key_fingerprint`, `outcome`, `reason`).

### `POST resources/v2/connect/agent/web/fetch` (MCP only)

The route behind `bv_resource_web_fetch`
([spec](../features/mcp-brokered-sessions.md) §6, §13): one `GET` or `HEAD` of
a web-application resource, fetched by the vault process with the profile's
credential, which never leaves it. Like the SSH route it is **internal to
MCP** (`403 mcp_connect_not_allowed` for any request the dispatcher did not
route) and not in the `default` policy:

```hcl
path "resources/v2/connect/agent/web/fetch" { capabilities = ["update"] }
path "resources/secrets/<resource>/*"       { capabilities = ["connect"] }
```

It is compiled only with the cargo feature `mcp_sessions_web` (off by
default); `web` must be in `mcp.brokered_sessions.protocols`.

Body (built by the dispatcher): `resource`, `profile_id`, `method` (`GET` |
`HEAD`), `path`, optional `timeout_secs`, and the relayed `connect_ticket`.
The checks are the SSH route's, in the same order and with the same codes,
with these differences:

| Step | Refusal |
|---|---|
| `method` and `path`, re-checked with the dispatcher's rules | `mcp_invalid_argument` |
| `web` listed; the build has the executor (`mcp_sessions_web`) | `mcp_session_protocol_disabled` |
| A web profile, opted in, `login_mode` `open` or `http-auth` (`form` and `sso` need a browser, which waits on proxy mode or Rustion browser isolation) | `mcp_session_profile_not_agent_enabled`, `mcp_web_login_mode_unsupported` |
| https only: an `https://` `start_url` and `allowed_origins`, no `allow_insecure_http` | `mcp_web_origin_refused` |
| `http-auth` uses a stored `secret` (username and password, through `credential_source.fields`) | `mcp_session_login_class_unsupported` |
| No bastion route: a `rustion` profile, `web.transport: rustion-isolated`, a Rustion policy | `mcp_session_requires_bastion` |
| Destination policy on every address of the start origin's host | `mcp_session_destination_refused` |

**What is fetched.** The URL is the origin of the profile's `web.start_url`
plus the confirmed path, byte for byte. Its host is resolved once, every
address is checked against the destination policy, and only checked addresses
are dialed (a name gets them as its only DNS answer; no proxy, the
environment's included).

**Redirects** (`301`, `302`, `303`, `307`, `308`) are followed by the vault,
at most 5, only to https origins the profile lists (`web.start_url`'s and
`web.allowed_origins`), each hop resolved once and checked against the
destination policy before anything is sent to it. A redirect elsewhere stops
the fetch with `mcp_web_origin_refused` (and a refused hop address with
`mcp_session_destination_refused`); the redirect target is never returned or
logged. More than 5 redirects stop with `mcp_session_failed`.

**TLS.** The platform's trust anchors (the operating system's store, read once
at the first fetch), then the profile's `web.tls_pin_sha256` with the desktop
app's Phase 4 rules — the same code, `bv_utils::tls_pin`: a pin only admits a
certificate the platform rejected; a leaf pin is accepted as is; an issuer pin
only for a presented CA the leaf verifies under for the host. There is no
trust on first use and no "accept anyway": a certificate the platform rejects
is refused with `mcp_web_tls_unpinned` when the profile pins nothing, and with
`mcp_web_tls_pin_mismatch` when no pin admits it. No request is sent over a
refused connection.

**The credential** (`http-auth`) is HTTP Basic, sent only in answer to a `401`
`Basic` challenge from the origin being fetched, at most once per (origin,
realm) in a call — never pre-emptively, never to Digest, NTLM or Negotiate.
A second `401` after an answer is the result (the target refused the
credential, or challenged again after a redirect); the vault does not
retry.

**Request headers** are fixed: `User-Agent: BastionVault-Agent/<major.minor>`,
`Accept`, `Accept-Encoding: identity`, and the call's own cookies — a cookie
the target sets during the call goes back to that same origin on the call's
next request, and the jar is dropped with the call. The agent supplies no
header.

Response `data` (wrapped by the dispatcher in the untrusted envelope):

```json
{ "session_id": "aw_6f0c…", "method": "GET", "status": 200, "content_type": "text/html; charset=utf-8",
  "final_origin": "https://grafana.internal", "final_path": "/api/health", "redirected": false,
  "body_text": "…", "body_bytes": 312, "truncated": false, "binary_output": false,
  "credential_echo_redacted": false, "duration_ms": 140, "login": "http-auth" }
```

- At most 2 MiB of the final response's body is read; past it the
  connection is dropped and `truncated` is set. `HEAD` reads none.
- `text/html` and `application/xhtml+xml` are reduced to text (html5ever's
  tokenizer): `script`, `style`, `noscript`, `template`, `svg`, `iframe` and
  comments are dropped, links kept as `text <href>`. JSON, XML and every
  `text/*` are returned as text. Anything else, no `Content-Type`, or a body
  that is mostly NUL or not UTF-8 is `binary_output: true` with no
  `body_text`.
- `body_text` is cut at `mcp.brokered_sessions.max_output_bytes` (default
  64 KiB, ceiling 256 KiB) and then ends with `[… truncated by the vault]`;
  `truncated` says so.
- The profile's password is replaced with `<redacted:credential>` in every
  encoding the vault produces (raw, percent- and form-encoded, JSON-escaped,
  HTML-escaped, and the Basic `user:password` base64), and so is every cookie
  value of 8 or more characters the target set during the call.
- Only `content_type` is returned of the response headers: never a cookie,
  `Set-Cookie`, `Authorization` or `Location`. `final_path` carries neither
  the query nor `;` path parameters.
- A fetch past the call timeout ends with `504 mcp_session_timeout`; one
  that cannot connect, or fails mid-response, with `502 mcp_session_failed`.
  Revocation and the runtime switch end a running fetch within two seconds
  (`409 mcp_session_aborted`), as for SSH.

Events: `connect.agent.web.fetch` for a fetch that answered (`method`,
`path_hmac` and `path_bytes` — never the path —, `origin`, `target`, `login`,
`tls`, `status`, `redirects`, `credential_sent`, `body_bytes`, `truncated`,
`binary_output`, `credential_echo_redacted`, `mfa_method`, `transcript_id`,
and the pairing, operator and confirmation fields the SSH event carries);
`connect.agent.refused` (protocol `web`) for every refusal, including the ones
after dialing (an off-list redirect, a refused hop, a refused certificate);
`connect.agent.aborted` for a timeout, a revocation or a failure. Every fetch
that sent a request is recorded in a transcript.

### `POST resources/v2/connect/agent/sql/query` (MCP only)

The route behind `bv_resource_sql_query` ([spec](../features/mcp-sql.md)):
one SQL text run on a `database` resource through the SQL browser plugin, as
the operator who confirmed it. Internal to MCP like the SSH route (`403
mcp_connect_not_allowed` for a request the dispatcher did not route), not in
the `default` policy, and v2 only:

```hcl
path "resources/v2/connect/agent/sql/*"      { capabilities = ["update"] }   # query + delegate
path "resources/secrets/<resource>/*"        { capabilities = ["connect"] }
path "resources/resources/<resource>/sql/*"  { capabilities = ["sql_select"] } # what the statements need
```

`sql` must be in `mcp.brokered_sessions.protocols`; no cargo feature is
needed (the plugin runs the session). Body (built by the dispatcher):
`resource`, `profile_id`, `sql` (1-16384 bytes, no control, bidi, zero-width
or tag character), optional `timeout_secs`, the relayed `connect_ticket` (an
`sql.require_mfa` profile) and `operator_delegation` (always).

| Step | Refusal |
|---|---|
| Dispatched, pairing, `connect_allowed`, gatekeeper confirmation | `mcp_connect_not_allowed`, `mcp_connect_requires_local_operator`, `mcp_confirmation_required` |
| `sql` re-checked with the dispatcher's rule | `mcp_invalid_argument` |
| `sql` listed, switches on | `mcp_brokered_sessions_disabled`, `mcp_session_protocol_disabled` |
| `connect` on `resources/secrets/<resource>/` (policy grants of the MCP token) | the vault's permission denial |
| The type's `agent_sessions_max`, the resource's `mcp_enabled`, the profile's `agent_access`, a strict `sql` profile with a stored secret, `sql` offered by the `database` type | `mcp_session_profile_not_agent_enabled`, `mcp_resource_not_enabled`, `agent_policy_invalid`, `mcp_session_login_class_unsupported` |
| The operator's delegation for this exact call (below), single use | `mcp_sql_delegation_required`, `mcp_sql_delegation_refused` |
| The operator's MFA ticket for this call, when `sql.require_mfa` | `mcp_session_mfa_required`, `mcp_session_mfa_unavailable`, `mcp_session_mfa_ticket_refused` |
| Rate and concurrency | `mcp_rate_limited`, `mcp_session_busy` |
| The endpoint's addresses against the destination policy (the plugin resolves again and applies its own `allowed_networks`) | `mcp_session_destination_refused` |
| The plugin: classifier, the operator's `sql_*` privileges, ceiling, release rules | `mcp_sql_refused`, `mcp_session_requires_bastion` (`rustion-required`), `mcp_sql_step_up_unsupported`, `mcp_sql_unavailable` |

**As the operator.** The plugin's invocations carry a caller built from the
MCP token's policies and the operator's identity (`McpBinding.operator`), and
from nothing in the body. One plugin session per call: open, execute, read the
pages, close (rolling back anything uncommitted).

Response `data` (wrapped by the dispatcher in the untrusted envelope):
`session_id`, `engine`, `state` (`done` | `failed` | `cancelled`),
`statements` (the plugin's per-statement outcomes), `columns`, `rows` (arrays
of cells, at most 500 rows and `max_output_bytes`), `rows_returned`,
`truncated`, `row_cap`, `credential_echo_redacted`, `duration_ms`. Every
string is scrubbed of the profile's login and sanitized.

### `POST resources/v2/connect/agent/sql/delegate`

Called by the local gatekeeper **with the operator's own session** after the
operator approved one SQL call ([spec](../features/mcp-sql.md) §5). Refused
for an MCP-bound token and for a login without an identity entity.

```jsonc
{ "resource": "orders-db", "profile_id": "agent-rw",
  "mcp_call": { "pairing_id": "…", "tool": "bv_resource_sql_query", "args_hash": "<64 hex>" } }
// data: { "ticket": "<opaque>", "expires_at": "<RFC 3339>" }
```

The ticket is bound to the operator, the namespace the call runs in, the
resource, the profile and the call; it expires after 60 seconds and is
redeemed once, deleted before it is compared. Only its SHA-256 is stored
(barrier root, `connect/agent-sql-delegations/`). It is not an MFA ticket and
is never accepted as one. Audited as `connect.agent.sql.delegated`.

### `POST resources/v2/connect/mfa/verify` with `mcp_call`

The connect-time MFA verify (`resources/v2/connect/mfa/begin` reports whether
a profile is gated and which factors the caller holds; `verify` takes
`resource`, `profile_id`, `method` = `totp` | `fido2`, and `totp_code` or
`credential`) accepts one more, optional body field for the MCP gatekeeper
([spec](../features/mcp-brokered-sessions.md) §3.1):

```json
{ "resource": "web-01", "profile_id": "p_agent", "method": "totp", "totp_code": "123456",
  "mcp_call": { "pairing_id": "0f3c…", "tool": "bv_resource_ssh_exec", "args_hash": "<64 hex>" } }
```

(`tool` is `bv_resource_ssh_exec` or `bv_resource_web_fetch`.)

- With `mcp_call`, the ticket is bound to that one agent call, expires after
  **60 s** (a human ticket: 120 s), and is redeemable **only** on the agent
  route above. Without it, the ticket is a human one, redeemable only on the
  human Connect paths (`connect/authorize`, `connect/web/launch`, the
  Rustion open). Each side refuses — and burns — the other's ticket.
- `mcp_call` is read strictly, before the factor is checked: exactly
  `pairing_id` (`[a-z0-9-]{1,64}`), `tool` (a brokered-session tool) and
  `args_hash` (64 lowercase hex, `bv_mcp::dispatcher::args_hash` of the
  call's `arguments`); anything else is `400`. A non-object `mcp_call` is
  refused, never read as absent.
- Only the operator's own session can ask for one: an MCP-bound token never
  reaches this path (the MCP-origin gate) and is refused here too (`403`).
- The step-up is userpass-only. `begin` and `verify` refuse any other caller
  on a gated profile with a reason that starts `mfa_unavailable:` (as they do
  a userpass caller with no factor enrolled); the gatekeeper turns that into
  `mcp_session_mfa_unavailable` before it prompts anyone.
- The ceremony runs on the userpass mount the token logged in through, read
  from the token's login path (T532), so a user of a second mount such as
  `auth/corp/` proves their own factors. The ticket stays bound to the
  principal as `userpass/<name>`. `auth/<mount>/v2/step-up/{begin,verify}`
  refuse (`403`) a token that did not log in through that mount.
- The response is the same as without `mcp_call`: `connect_ticket`,
  `expires_at`, `method`, `resource`, `profile_id`. The gatekeeper keeps the
  ticket in memory and relays it with the call; it is never shown to the MCP
  client or the desktop window.

### `POST resources/v2/connect/agent/rdp/act` (MCP only)

The route behind `bv_resource_rdp_act`
([spec](../features/mcp-brokered-sessions.md) §7, §13, T138): up to 16 input
actions applied to a desktop resource through a vault-side RDP worker
plugin, then one PNG screenshot. Internal to MCP like the SSH route (`403
mcp_connect_requires_local_operator` / `mcp_connect_not_allowed` for any
request the dispatcher did not route), not in the `default` policy, v2 only:

```hcl
path "resources/v2/connect/agent/rdp/act" { capabilities = ["update"] }
path "resources/secrets/<resource>/*"     { capabilities = ["connect"] }
```

The vault half is compiled only with the cargo feature `mcp_sessions_rdp`
(off by default); `rdp` must be in `mcp.brokered_sessions.protocols`. The RDP
client itself is a separate long-lived worker plugin (`resource_credentials =
["rdp"]`, under an approved `resource-credentials` grant); with none
registered a call is refused with `503 mcp_rdp_unavailable` before the
operator's MFA ticket is spent. The worker is the `rdp-agent` plugin, built
from `plugins-ext/bastion-plugin-rdp-agent` (`make plugins-process`); register
it, then approve its grant at `v2/sys/plugins/rdp-agent/grants/resource-credentials`.
**Status:** built and tested end to end against an in-process IronRDP NLA
server; not yet run against a Windows host.

Body (built by the dispatcher): `resource`, `profile_id`, `actions` (the
confirmed actions in canonical form), optional `timeout_secs` (1 to
`rdp_call_timeout_secs`, which is also the default), and the relayed
`connect_ticket`.

**Actions** (validated by the dispatcher before the operator is asked, and
again by the handler; anything else is `mcp_invalid_argument`, naming the
action):

| `type` | Fields | Bounds |
|---|---|---|
| `click` | `x`, `y`, optional `button` (`left` \| `right` \| `middle`, default `left`), optional `double` (default `false`) | `x` 0–1279, `y` 0–799 (a fixed 1280×800 desktop) |
| `type` | `text` | 1–256 characters, 1024 per call; no control, bidi, zero-width, tag or line-separator character (send `enter`/`tab` as keys) |
| `key` | `keys`: `[ctrl+][alt+][shift+][win+]<key>`, lower-case | key `a`–`z`, `0`–`9`, `f1`–`f12`, `enter`, `tab`, `escape`, `backspace`, `delete`, `insert`, `home`, `end`, `pageup`, `pagedown`, `up`, `down`, `left`, `right`, `space`; `ctrl+alt+delete` and `ctrl+alt+end` (the Secure Attention Sequence) are refused |
| `scroll` | `x`, `y`, `notches` | `notches` −10–10 |
| `wait` | `ms` | 0–5000, 10000 per call |

0 to 16 actions; `[]` takes a screenshot only. No other key is accepted in
an action or in the call.

The checks are the SSH route's, in the same order and with the same codes,
with these differences:

| Step | Refusal |
|---|---|
| `actions` re-checked with the dispatcher's rule | `mcp_invalid_argument` |
| `rdp` listed; the build has `mcp_sessions_rdp` | `mcp_session_protocol_disabled` |
| An RDP profile, opted in at type, resource (`mcp_enabled`) and profile; the type's `connect.protocols` (when set) lists `rdp` | `mcp_session_profile_not_agent_enabled` |
| A `secret` credential source with a password; the profile's `host_key_pin`, when set, a SHA-256 certificate thumbprint | `mcp_session_login_class_unsupported`, `mcp_session_profile_not_agent_enabled` |
| The route (checked before MFA, so it never costs a ticket): a `rustion` profile, `rustion-required`, or `rustion-preferred` with a bastion go **through Rustion** (below), never direct; an unresolvable policy is refused | `mcp_session_requires_bastion` |
| An RDP worker is registered and granted | `mcp_rdp_unavailable` |
| Destination policy on every address of the target host (through a bastion too) | `mcp_session_destination_refused` |

**The credential.** After every check, the vault reads the profile's stored
secret under its own authority and wraps it in a single-use grant bound to
this call: resource, profile, a random handle, the **one address the
destination policy checked**, and the call's deadline. The worker gets the
handle (never the secret) in its invocation and redeems the grant with the
caller-bound host call `resource_rdp_credential`; any presentation, right or
wrong, spends it. The password is released for an NLA (CredSSP) logon only,
and a worker that reports any other security protocol has its screenshot
discarded (`mcp_rdp_refused`). Each release is audited as
`resource-credential-release` (`kind: "rdp"`), never with the value or the
handle.

**Through a Rustion bastion** (§7.7, T138). The vault resolves the same
password and passes it to `rustion/v2/session/open` with `kind: "rdp-agent"`,
`agent_session_id` (the call's `ar_…` id), `target_protocol: "rdp"`,
`credential_kind: "rdp-password"`, `max_renewals: 0` and `recording:
"always"`. The envelope seals the call's identity (`{"v":1, "session_id",
"resource", "profile"}`), never the actions or typed text. Only a bastion
that advertises `rdp_agent` on `GET /v1/authorities/self` and whose target
record has an RDP listener port and a SHA-256 TLS pin is posted to, and its
`201` must echo `kind: "rdp-agent"` (otherwise the session is killed and the
call refused). The worker then gets the listener (`rdp_dial_host` resolved
by the vault, `rdp_dial_port`), its pin and the single-use ticket, and **no
credential grant**: its invocation carries no handle, and
`resource_rdp_credential` refuses it (`no_rdp_grant`). It offers TLS only,
writes the ticket into the X.224 `Cookie: mstshash=` line (where Rustion's
listener reads it), checks the pin inside the TLS handshake and sends
nothing else on a mismatch; the bastion logs on to the target. A call that
ends without a screenshot has its bastion session killed through
`rustion/session/kill`. Refusals: `403 mcp_session_bastion_pin_missing` (no
listener, or no well-formed pin, on record or in the answer),
`403 mcp_session_requires_bastion` (no bastion advertises `rdp_agent`, the
kind was not echoed, or the policy cannot be resolved), and the worker's
`ticket_refused` as `mcp_rdp_refused`. **Unverified against a real Rustion:**
no released Rustion advertises `rdp_agent` or accepts `kind: "rdp-agent"`
today (its open refuses an unknown kind), so this leg refuses with
`mcp_session_requires_bastion` until one does.

**The screenshot.** The worker returns raw RGB pixels of the 1280×800 desktop;
the vault encodes the PNG itself (`IHDR`, `IDAT`, `IEND` only — no text,
time, gamma or colour-profile chunk) and downscales it until it fits
`mcp.brokered_sessions.rdp_max_png_bytes` (default 1 MiB, ceiling 2 MiB).
Pixels cannot be sanitized: what the desktop shows reaches the model.

Response `data`: `session_id` (`ar_…`), `width`, `height` (the image, after
any downscaling), `desktop_width`, `desktop_height` (always 1280×800, the
coordinate space), `action_count`, `actions_applied`, `png_bytes`,
`duration_ms`, and `png_base64`, which the dispatcher moves into the MCP
result's image block (`content[1]`, after the constant preamble in
`content[0]`); it is never in `structuredContent`.

Errors after the worker was asked: `403 mcp_rdp_refused` (the worker's own
code leads the message: `bad_request`, `credential_refused`,
`credential_unsupported`, `connect_failed`, `tls_failed`, `nla_required`,
`ticket_refused`, `logon_failed`, `redirected`, `desktop_size_refused`,
`protocol_error`, `session_ended`, `timed_out`, `cancelled`,
`frame_too_large`), `403 mcp_session_host_key_mismatch` (the target's, or
the bastion listener's, certificate does not match the pin), `504
mcp_session_timeout`, `409 mcp_session_aborted`
(revocation or the runtime switch, within two seconds), `502
mcp_session_failed`. Worker messages are scrubbed of the session's password
and sanitized.

Events: `connect.agent.rdp.act` (`action_count`, `actions_applied`,
`typed_chars`, `actions_hmac` — never the typed text or key names —,
`png_bytes`, `width`, `height`, `target`, `route`, `login`, `security`,
`mfa_method`, `transcript_id`, and the pairing, operator and confirmation
fields), `connect.agent.refused` (protocol `rdp`), `connect.agent.aborted`.
Through a bastion, `route` is `bastion`, `login` `rustion-ticket`, `security`
`rustion-tls`, and each of these records once the bastion session is open
carries a `bastion` block (`bastion_id`, `bastion_name`, `session_id`,
`correlation_id`, `recording_id`, `route`, `listener`,
`listener_tls_pin_sha256`, `outcome`, `reason`); never the ticket.
Every call that reached the worker is transcribed: the confirmed actions
(typed text verbatim, scrubbed of the session's password) and the PNG exactly
as sent to the model.

## Response Format

All API responses follow a consistent structure:

~~~json
{
  "request_id": "uuid",
  "lease_id": "",
  "renewable": false,
  "lease_duration": 0,
  "data": { },
  "auth": null,
  "warnings": null
}
~~~

## Authentication

Include a token with every request using one of:

- **Header**: `X-Vault-Token: s.my-token`
- **Cookie**: `Cookie: token=s.my-token`

A small, deliberate set of system endpoints answers without a token, because a
caller needs them before a token can exist: `/v1/sys/init`,
`/v1/sys/seal-status`, `/v1/sys/unseal`, `/v1/sys/health`, and the anonymous
tier of `/v1/sys/info`. `/v1/sys/cluster-status` additionally accepts a request
originating from a cluster machine — see [Cluster Status](#cluster-status).
Under `v2` only, `/v2/sys/hsm/recover` (the shares are the credential, sealed
node, every pool member unreachable) and the loopback-only
`/v2/sys/hsm/bootstrap` and `/v2/sys/hsm/migrate-to-pool` join them — see
[HSM pool recovery](#hsm-pool-recovery-v2-only-no-token).

**Everything else under `/v1/sys` requires a token and is ACL-checked**, at the
mount-relative path a policy author writes. The routes below do their work
inline rather than through the logical router, so their policy paths are worth
spelling out:

| Route | Policy path | Capability |
|-------|-------------|------------|
| `POST /v1/sys/backup` | `sys/backup` | `create`/`update` |
| `POST /v1/sys/restore` | `sys/restore` | `create`/`update` |
| `GET /v1/sys/export/{path}` | `sys/export/{path}` | `read` |
| `POST /v1/sys/import/{mount}` | `sys/import/{mount}` | `create`/`update` |
| `POST /v1/sys/exchange/export` | `sys/exchange/export` | `create`/`update` |
| `POST /v1/sys/exchange/import` | `sys/exchange/import` | `create`/`update` |
| `POST /v1/sys/cluster/remove-node` | `sys/cluster/remove-node` | `create`/`update` |
| `POST /v1/sys/cluster/leave` | `sys/cluster/leave` | `create`/`update` |
| `POST /v1/sys/cluster/failover` | `sys/cluster/failover` | `create`/`update` |
| `POST /v2/sys/cluster/transfer-leader` | `sys/cluster/transfer-leader` | `create`/`update` |
| `GET`/`POST` `/v1/sys/plugins…` | `sys/plugins…` | per method |
| `GET`/`PUT`/`DELETE` `/v2/sys/plugins/{name}/grants/credential-provider` | `sys/plugins/{name}/grants/credential-provider` | `read` / `update` / `delete` |
| `GET`/`PUT`/`DELETE` `/v2/sys/plugins/{name}/grants/sql-gate` | `sys/plugins/{name}/grants/sql-gate` | `read` / `update` / `delete` |
| `GET`/`PUT`/`DELETE` `/v2/sys/plugins/{name}/grants/resource-credentials` | `sys/plugins/{name}/grants/resource-credentials` | `read` / `update` / `delete` |
| `GET /v2/sys/plugins/{name}/entity-data` | `sys/plugins/{name}/entity-data` | `read` |
| `DELETE /v2/sys/plugins/{name}/entity-data/{entity_id}` | `sys/plugins/{name}/entity-data/{entity_id}` | `delete` |
| `GET`/`POST` `/v1/sys/scheduled-exports…` | `sys/scheduled-exports…` | per method |

`PUT /v1/sys/seal` is sudo-gated: `seal` is a `root_paths` entry, so it needs a
root token or a policy granting `sudo` on that path.

`POST /v{1,2}/sys/exchange/export` with a `full` scope, or a `selective` scope
that names no `namespaces`, exports the namespace named by
`X-BastionVault-Namespace` (root when the header is absent). The token must
also be allowed to operate in that namespace, under the same rule as any
namespaced request: a `root` token, the token's own namespace, a descendant
when the token is child-visible, or an explicit namespace assignment. Otherwise
the answer is `403`, also when the namespace does not exist. A malformed header
is a `400` and an unknown namespace a `404`, and neither falls back to root. A
child namespace's data is written as that namespace's one
`items.namespaces[]` bundle, so importing the file restores it there.
`all_namespaces` and namespace-selected exports ignore the header, as before.

`POST /v{1,2}/sys/exchange/import`, `.../import/preview` and `.../import/apply`
read the same header, with the same `400`/`403`/`404` rules. From a root
session nothing changes: top-level items go to root and each
`items.namespaces[]` bundle to the namespace it names. From a session in
namespace `T`, top-level items go to `T`. Bundles must name `T` or one of its
descendants; any other bundle is a `400`, and so is a file that carries both
top-level items and a `T` bundle (choose one with `namespaces`, which still
names the file's own namespaces, `""` being its top level). The token must be
allowed to operate in every namespace the import writes to, otherwise `403`
before anything is classified or written. Preview places the items, and apply
writes exactly what the preview classified. Apply checks the placement again
against its own token and session, so a preview made at root cannot be applied
from a namespace session.

### Credential-provider grant (v2)

A plugin that declares `[capabilities.credential_provider]` (ABI 1.3) can supply
credentials to Connect only after an administrator approves it. The approval is
pinned to the SHA-256 of the manifest's `credential_provider` block, so any later
change to that block voids it until it is approved again. See
[features/self-accounts.md](../features/self-accounts.md) §4.

~~~
GET    /v2/sys/plugins/{name}/grants/credential-provider
PUT    /v2/sys/plugins/{name}/grants/credential-provider
DELETE /v2/sys/plugins/{name}/grants/credential-provider
~~~

`GET` returns the manifest's requested block, whether the plugin also requests
network access, the stored grant and whether it is `live` against the active
version. `PUT` takes no body: it approves exactly what the active manifest
declares, and answers `400` for a plugin that declares nothing. `DELETE` is
idempotent.

~~~
DELETE /v2/sys/plugins/{name}/entity-data/{entity_id}
~~~

Deletes one identity entity's data under one entity-scoped plugin, for
offboarding. The same data is removed automatically when an entity loses its
last alias. Each automatic purge is audited at
`sys/plugins/entity-data/{entity_id}` (`delete`, with `trigger` and `outcome`);
one that fails leaves a pending-purge marker, which the next automatic purge
and every call to this route retry.

~~~
GET /v2/sys/plugins/{name}/entity-data
~~~

How many records each entity holds under an entity-scoped plugin — **counts
only** (features/self-accounts.md Phase 5). The server lists keys, reads no
value and does not invoke the plugin, so no label, login name, target or
secret is returned. A record is an `accounts/<id>/meta` key; an entity holding
other data is listed with `0`. `display_name` is the entity's name from the
identity store, when known. `pending_purges` counts failed automatic purges
across every plugin. `404` for a plugin that is not registered or does not
declare `storage_scope = "entity"`. No user baseline policy grants it; the
built-in `administrator` policy reaches it through `path "*"`.

~~~json
{
  "entities": [ { "entity_id": "4f0c…", "display_name": "felipe", "accounts": 3 } ],
  "total_accounts": 3,
  "total_entities": 1,
  "pending_purges": 0
}
~~~

### SQL browser grants (v2, plugin ABI 1.4)

A plugin targeting `abi_version = "1.4"` or later that declares `sql_gate = true` or
`resource_credentials = ["sql"]` may call the matching caller-bound host
calls only after an administrator approves them (features/sql-browser.md
§9.2). Each approval is pinned to the SHA-256 of the manifest's whole
`[capabilities]` block, so any change to that block voids it until it is
approved again.

~~~
GET    /v2/sys/plugins/{name}/grants/sql-gate
PUT    /v2/sys/plugins/{name}/grants/sql-gate
DELETE /v2/sys/plugins/{name}/grants/sql-gate
GET    /v2/sys/plugins/{name}/grants/resource-credentials
PUT    /v2/sys/plugins/{name}/grants/resource-credentials
DELETE /v2/sys/plugins/{name}/grants/resource-credentials
~~~

`GET` returns whether the active manifest `requested` the capability, its
current `capability_sha256`, the stored `grant` and whether it is `live`.
`PUT` takes no body: it approves what the active manifest requests and answers
`400` for a plugin that requests nothing. `DELETE` is idempotent. Records live
under `core/plugins/engine/sql-gate-grants/<name>` and
`core/plugins/engine/resource-credential-grants/<name>` (versioned, `v: 1`; a
record that does not parse or has another version is read as absent).

The host calls these grants unlock run only inside an invocation that reached
the plugin's mount, against that caller's token, which the plugin never sees:

| Host call | Needs | Does |
|---|---|---|
| `resource_sql_target {resource}` | `sql_gate` + grant `sql-gate` | the resource's SQL view, if the caller holds any `sql_*` capability on it |
| `resource_sql_authorize {resource, checks[]}` | same | `PolicyGate::sql_privileges` with `SqlPurpose::Enforce`; refusals go to the denial store |
| `resource_sql_credential {resource, profile, session_ref, catalog?}` | `resource_credentials = ["sql"]` + grant `resource-credentials` | releases the profile's login under the §5.4 rules (endpoint binding, `sql` profile, not `rustion-required` unless the plugin declares ABI 1.6 and the engine can be relayed, see *SQL sessions through Rustion*) and, for a `sql.require_mfa` profile, only after this invocation redeemed a ticket for it (one ticket, one release); audited as `resource-credential-release`, never with the value. `catalog` (T598, string, at most 512 bytes, no control characters) names the database a relayed session opens and is ignored on a direct release |
| `connect_ticket_redeem {resource, profile, ticket, action?}` | `sql_gate` + grant `sql-gate` | without `action`: burns a connect-MFA ticket for a `require_mfa` profile and records the redemption the release needs (`{redeemed: false}` when the profile is not gated). With `action` (T126): always demands and burns a ticket minted for exactly that canonical action (`bad_request` for a malformed one, `refused` for any other ticket), answers `{redeemed: true, method, action}`, and records nothing a release could use |

Errors are `code` or `code: detail`, checked in this order: `forbidden` (the
manifest does not declare the capability), `no_invocation` (no caller-bound
invocation in flight), `not_granted`, `bad_request`, `no_sql_privilege`, then
`refused`, `not_found`, `not_available` or `internal`. A `refused` or
`not_found` detail starts with a stable reason, which the release audit
records:

| Reason | Meaning |
|---|---|
| `resource_not_found`, `profile_not_found` (`not_found`) | no such resource in the caller's namespace, or no such profile on it |
| `not_a_database`, `engine_unsupported` | not a `database` resource, or not one of the five engines |
| `sql_disabled_for_type` | the saved type configuration does not offer `sql` |
| `invalid_profile`, `invalid_resource_settings`, `endpoint_unresolvable` | the profile, the record's `sql` block or the endpoint does not parse |
| `profile_not_sql` | the named profile is not an `sql` profile |
| `dynamic_not_available` | a `dynamic` credential source (Phase 9) |
| `credential_missing`, `credential_invalid` | the secret is absent, or lacks a string `username` / `password` |
| `endpoint_unbound`, `endpoint_invalid`, `endpoint_mismatch` | the secret's `sql_endpoint` is absent, malformed, or does not name the profile's endpoint |
| `rustion_required`, `transport_policy` | the effective transport is `rustion-required` (naming the tier) for a plugin below ABI 1.6, or a Rustion lock violation |
| `rustion_sql_unavailable`, `rustion_sql_rejected`, `rustion_sql_failed` | the Rustion SQL relay route (ABI 1.6, T598): no enrolled bastion advertises the relay for the engine, or the engine is unsupported; a bastion refused or did not echo the engine; a vault-side envelope or master-key failure |
| `mfa_required` | a `sql.require_mfa` profile without a ticket redeemed in this invocation |

`resource_sql_target` returns the engine, its default port, `hostname`,
`ip_address`, `database_name`, `enforcement`, the effective `transport` and
`transport_source`, every `sql` profile strictly parsed (`profiles`, with the
resolved `endpoint`, the secret's id never a value, its own `transport` and
`transport_source` and its `rustion` block) and the ones that do
not parse (`invalid_profiles`, with `reason` and `error`).

With ABI 1.4 or later and `caller_identity = true`, `audit_emit` inside a caller-bound
invocation is stamped by the host with the caller's entity, principal,
namespace and token HMAC, and written to that namespace's chain.

The SDK's `connect_ticket_redeem_action` sends `action`. A host older than
T126 answers it with `bad_request` (it refused every `action`), so a plugin
needing step-up fails closed there; the ABI minor is unchanged.

### SQL sessions through Rustion (v2, plugin ABI 1.6)

T598; design in features/sql-browser.md §6.6. **The vault side is tested
against a mock bastion and mock relay openers; no Rustion database relay
exists yet, so no session has been relayed end to end.** Plugin ABI minor 6
adds no host call: it changes what `resource_sql_credential` may answer for a
plugin that declares `abi_version = "1.6"`.

For a profile whose effective transport is `rustion-required`:

| Plugin ABI | Engine | Result |
|---|---|---|
| below 1.6 | any | `rustion_required`, as before |
| 1.6 or later | Oracle or anything but `postgresql`, `mysql`, `mariadb`, `mssql` | `rustion_sql_unavailable` |
| 1.6 or later | `postgresql`, `mysql`, `mariadb`, `mssql` | the host opens a Rustion SQL relay session and answers with a ticket |

`rustion-preferred` and `direct` release directly, as before; a 1.6 plugin's
direct reply carries `transport: "direct"` in addition. The host checks the
endpoint binding and, for `require_mfa`, spends the MFA redemption before it
asks the bastion. It posts a BVRG-v1 `open` envelope (the database password
sealed in `material`, `session.recording = "always"`, `max_renewals = 0`) only
to a bastion whose `GET /v1/authorities/self` carries
`"sql_relay": {"v": 1, "engines": [...]}` naming the engine, and kills and
refuses (`rustion_sql_rejected`) a `201` whose `protocol` does not echo it.
There is no fallback to a direct dial. The relayed reply is:

~~~json
{
  "resource": "db1", "profile": "netrisk-ro", "secret_id": "svc_netrisk_ro",
  "endpoint": "db1.example.net:3306",
  "username": "bv-ticket", "password": "<single-use ticket>",
  "transport": "rustion",
  "relay": {
    "host": "...", "port": 0,
    "tls": {"mode": "pinned", "cert_pem": "..."},
    "session_id": "...", "bastion_id": "...", "bastion_name": "...",
    "recording_id": "...", "expires_at": "..."
  }
}
~~~

`endpoint` is the upstream the credential was released for; the database
password is not in the reply. `relay.tls` is `{"mode": "pinned", "cert_pem"}`
when the target record has `tls_pinned_cert_pem`, else `{"mode":
"verify-full", "server_name"}` with the dial host. The plugin dials the relay
over mandatory TLS as `bv-ticket` with the ticket as the password.

Audit: `resource-credential-release` gains `transport` (`direct` or
`rustion`) once the route is decided and, on the relay route, `bastion_id`,
`rustion_session_id` and `recording_id`, never the ticket or the password.
Rustion's `session.open` line carries `transport=rustion protocol=<engine>`
and the session is registered as a pending recording, so it is linked by the
existing `recording.ready` webhook and poller (`recording.linked`). The
plugin's `dbms.session.open` and `dbms.session.close` carry `transport`,
`bastion_id`, `rustion_session_id` and `recording_id` for a relayed session.

**`GET /v2/rustion/sql-relay/status`** (`read` on `rustion/v2/sql-relay/status`;
the standard path ACL) reports which enrolled bastions advertise the relay.
Informational only: an open re-reads the capability.

~~~json
{
  "engines": ["postgresql", "mysql", "mariadb", "mssql"],
  "bastions": [
    {"bastion_id": "...", "bastion_name": "...", "enabled": true,
     "routable": true, "sql_relay": true,
     "engines": ["postgresql", "mysql"], "reason": null}
  ]
}
~~~

Each enabled target's `/v1/authorities/self` is probed with a 5 s timeout;
`reason` is a string or `null`.
The desktop app wraps it as the Tauri command `rustion_sql_relay_status`.
Nothing was added to `v1`.

### SQL browser plugin (`dbms-management`, v2)

The `bastion-plugin-dbms-management` process plugin, mounted at `dbms/` by
convention; paths are mount-relative, and every request needs an
identity-backed token (features/sql-browser.md, API surface). Errors are the
plugin's `code: message` (the host answers them as `500` with that text).

| Path | Op | Purpose |
|---|---|---|
| `v2/config` | read, update | limits, networks, journal settings (admin) |
| `v2/sessions` | create, list | open a session `{resource, profile?, catalog?, mfa_ticket?}`; the caller's own sessions |
| `v2/sessions/{id}` | read, delete | status (incl. `step_up`, `active_export`); close |
| `v2/sessions/{id}/execute` | create | `{sql, step_up_ticket?}`: one statement plus transaction control; more is `use_script` |
| `v2/sessions/{id}/script` | create | `{sql, on_error?, transaction?, step_up_ticket?}` (T126) |
| `v2/sessions/{id}/runs/{run}`, `…/cancel` | read, create | next page and per-statement messages; cancel |
| `v2/sessions/{id}/objects[/{schema}[/{object}]]` | list, read | object browser and describe |
| `v2/sessions/{id}/rows` | create | structured grid edit `{object, op, key, values, original, step_up_ticket?}` |
| `v2/sessions/{id}/export` | create | `{sql, format, max_rows?, formula_guard?, table?, step_up_ticket?}` (T126) |
| `v2/sessions/{id}/exports/{job}` | read | the job's state, rows, bytes and (when ended) SHA-256 |
| `v2/sessions/{id}/exports/{job}/{offset}` | read | the next chunk, from byte `offset` (T126) |
| `v2/sessions/{id}/exports/{job}/cancel` | create | stop the export (T126) |
| `v2/journal/self/…`, `v2/journal/all/…` | list, read | the caller's / everyone's statement journal |

**Scripts** (§8.2). Need `sql_script` on `…/sql/server` plus every
statement's own privileges, decided in one batch before the first statement
runs: one refusal runs nothing and the reply is `{state: "refused", message,
statements, request, refused_statement}`. `on_error` is `stop` (default) or
`continue`; `transaction` is `none` (default) or `single`, which wraps the
script in the plugin's own `BEGIN` … `COMMIT` (or `ROLLBACK` on any failure)
and refuses transaction control in the script (`script_tx_control`), an open
transaction (`transaction_open`) and `on_error: continue`. Limits:
`script_statements` (default 1,000, max 10,000) and `script_bytes` (default
and max 4 MiB, the classifier's cap; §12's 32 MiB is not reachable yet).
After a statement that may move the search path, later unqualified names are
checked as unaddressable (only a resource-wide grant allows them). The reply
is `{run_id, state: "running", statements, request, digest, warnings,
on_error, transaction}`; `runs/{run}` reports each statement's outcome, rows
and timing, counts result rows without returning them, and carries `script
{statements, completed, tx_outcome}`. Audited as `dbms.script` (started,
refused, and ended with outcome counts and `skipped`) plus `dbms.statement`
per statement.

**Exports** (§8.1). Exactly one `SELECT`, `VALUES`, `SHOW` or plan-only
`EXPLAIN` that needs nothing but `sql_select`; each `sql_select` check also
needs `sql_export` on the same target (on `sql/server` when it reads no
object). `RETURNING`, data-modifying CTEs, `FOR UPDATE`, sequence writes and
unclassifiable statements are refused before the host is asked
(`export_not_select`, `export_one_statement`). `format`: `csv` (RFC 4180,
CRLF, text quoted, `NULL` an empty field, formula guard on unless
`formula_guard: false`), `jsonl` (one object per row in column order;
`bigint` and `numeric` stay strings) or `sql-insert` (needs `table {schema?,
name}`; identifiers and literals quoted, `bytea` as `decode(…, 'base64')`).
The reply is `{job, state: "running", chunk_bytes, max_rows, max_bytes,
statements, digest}`. Pull `exports/{job}/{offset}` from `0`: each reply has
`offset`, `length` (at most 1 MiB), base64 `chunk`, `next_offset`, `eof`,
`state`, `rows`, `bytes` and, at the end, `sha256` of the whole stream. Pull
again at `next_offset`; the previous offset returns the same chunk again;
any other is `bad_request offset_mismatch`. A pull waits up to 2 s for data.
The offset is a path segment, not `?offset=`: a GET's query never reaches a
process plugin. Limits: `export_rows` (default 1,000,000, max 10,000,000;
`max_rows` may lower it), `export_bytes` (512 MiB, max 4 GiB) end the job as
`limit_reached` with `limit: row_limit | byte_limit`; a job not pulled for
`export_idle_secs` (5 min) is `expired` and dropped (`export_expired`). While
an export reads, the session is busy. Audited as `dbms.export` (started,
refused, and the outcome with rows, bytes, SHA-256 and the statement
digest; never row data).

**Step-up** (§8.3). When an allowed request uses a capability in the
session profile's `step_up` list (read at open), it answers `{state:
"step_up_required", action, actions}` and runs nothing. Verify a factor with
`resources/v2/connect/mfa/verify` and that `action`, then resend with
`step_up_ticket`; a ticket that is not redeemed for exactly that action is
`step_up_failed`. Audited as `dbms.step_up`.

### Dynamic-secret plugin mounts (ABI 1.5)

A plugin registered with `plugin_type = "secret/dynamic"`, an `engine_type`
(`database`, `aws`, `gcp`, `azure` or `ssh`) and `abi_version = "1.5"` is
mounted like any plugin (`type = "plugin:<name>"`), but the host serves the
mount itself and calls the plugin only for target-side work. See
[features/dynamic-secrets.md](../features/dynamic-secrets.md). Minor 4 is the
SQL browser substrate above, which a 0.45.9 host implements without knowing
this plugin kind; a dynamic manifest declaring `1.4` is refused. The dynamic
host never runs the plugin on a caller's behalf, so a dynamic manifest may not
declare `sql_gate`, `resource_credentials` or `sql_console`.

**List only dynamic plugins** (v2 only; `/v1` ignores the parameter)

~~~
GET /v2/sys/plugins?kind=secret/dynamic
~~~

The same catalog listing, narrowed to one `plugin_type`.

**Paths of a dynamic mount** (relative to the mount, e.g. `database/`)

| Path | Operation | What happens |
|------|-----------|--------------|
| `creds/{role}` | `read` | Generate a credential, or serve a cached one (below). `507` when the request's namespace is at its `max_leases` quota, checked before the plugin is called; `404` for an unknown role, `400` for a role whose statements use a token outside the allowlist (or `{{password}}` outside its creation statements), `502` when the plugin fails |
| `config/{connection}` | any | A `read` also shows a pending rotation (`rotation_pending`, with a warning when it may be stranded), and a `delete` is `409` while one stands. Proxied to the plugin, except `insecure_skip_tls_verify`, `tls_ca_pem` and `root_rotation_statements` (a list of templates naming only `{{name}}` and `{{password}}`; `null` clears it), which the host keeps and strips from what the plugin receives; a `read` adds them and `root_credential_version`. On an accepted write the host also pins `connection_url` and `username` (the endpoint its connector may dial), drains the connection's pool on every node and drops cached credentials of the mount (also on a delete) |
| `roles/…` | any | Proxied to the plugin; a write or delete of `roles/{role}` drops cached credentials of the mount on every node |
| `rotate-root/{connection}` | `write` | The host generates a new root credential (same generator as `creds/`). With the endpoint pinned and a plugin that asks for host execution, the host sets it on the target (`root_rotation_statements`, or the connector's own statement), verifies it with a fresh login and puts the old one back if that login fails; the plugin stores it. The host undoes its change only when the plugin says it did not store it (`502`, "was undone"); any other failure after the change answers `502` saying a new root secret may be on the target and not stored (logged at ERROR, audited) and leaves a marker. Otherwise the plugin sets and stores it itself. `409` while another rotation of the connection is in progress or a previous one may be stranded. On success the host bumps `root_credential_version` and drains the connection's pool. Answers only `connection` and `root_credential_version`, never the credential |
| `rotate-root/{connection}` | `delete` | Clears the connection's rotation marker after an operator checked the target (`400` when there is none); audited. The only way a stranded marker goes |

Any other path is `404`. A proxied answer never creates a lease.

A generated credential answers `data.username` (`v-<display>-<role>-<unix>-<8 hex>`)
and `data.password` (24 bytes from the OS random source, URL-safe base64, 32
characters), both made by the host, plus a lease: it is registered on every
dynamic mount, whatever the mount's `leased_passthrough` option says, and is
renewed (`sys/renew/{lease_id}`) and revoked (`sys/revoke/{lease_id}`, expiry,
token revocation) through the plugin. A failed revoke keeps the lease as
`revoke_failed` (see *Leases whose revoke failed*), including when the plugin
is quarantined or deleted; once the plugin is registered again a retry reaches
it. A generate that does not end with a lease (the plugin failed, timed out or
registered none) is followed at once by a revoke of the generated identity,
and the request answers `502` or the plugin's error. The same holds when the
kernel then cannot register the lease (the namespace filled its quota in the
meantime, a storage write failed): the identity is revoked through the plugin
and the request fails; if that revoke fails, the lease is kept as
`revoke_failed` with origin `registration` and retried. When the plugin is
quarantined during `generate` (an undeclared host call) it is not called again:
the identity it may have created is logged at ERROR and audited as
`revoke_failed` (role, connection, target identity) for an operator to remove.

The lease row of a dynamic credential does not store `data.password` (renew and
revoke never read it); a row written before this change loses it on its next
write. A plugin's own storage (`storage_*` host calls, i.e. its `config/` and
`roles/`) is per mount: two mounts of one plugin never see each other's. That
storage lives under `core/plugins/<name>/data/mounts/<mount id>/`; data a
dynamic plugin wrote before this layout (unreleased slice 2) is not migrated.

**Credential cache** (opt-in per role): a role whose recipe sets
`cache_ttl_secs` (`cache_ttl` on the role write, e.g. `30s`; default `0`, off)
may answer a repeated `creds/{role}` read of the **same identity entity** with
the credential and lease of its earlier read. The window is clamped to 300 s,
and an entry is served only while its lease has more than `max(2 x window,
60 s)` left. A hit calls no plugin, creates nothing on the target and
registers no lease: it carries no top-level lease, names the shared lease in
`data.lease_id`, `data.lease_duration` (seconds left as of issue) and
`data.renewable`, adds a warning, and is audited as a `cache_hit` event (lease
id, role, connection, target identity, actor; never the credential). Callers
without an identity entity (the root token, for one) are never served from the
cache, and two entities never share an entry. Entries are dropped on any revoke
or renew of their lease, on a role or connection write or delete and on
`rotate-root` of the mount, when the plugin is deleted, re-activated or
quarantined, and on expiry; at most 4096 live per node, oldest dropped first.
Entries live per node, but every hit re-checks records in the mount's
replicated storage, so these hold on every node; storage that cannot be read
is a miss. During a rolling upgrade from a version without those records keep
`cache_ttl_secs` at 0 (see `features/dynamic-secrets.md`).

Every step is audited as a `dynamic_secret` event (`generate`, `renew`,
`revoke`, `revoke_failed`, `rotate_root`, and the host-only `cache_hit`, which
`dynamic_audit_emit` refuses from a plugin) carrying the lease id where known,
engine, `plugin@version`, role, connection, target identity, expiry and actor —
never the credential. A plugin that calls a `dynamic_*` host capability its
manifest does not declare is refused, audited as `plugin.capability_refused`
and quarantined: the request fails with `502` and the mount refuses every
request until the plugin is registered again.

## Error Responses

Errors return an appropriate HTTP status code with a JSON body:

~~~json
{
  "errors": ["permission denied"]
}
~~~

| Status | Meaning |
|--------|---------|
| 400 | Invalid request |
| 403 | Permission denied |
| 404 | Not found |
| 500 | Internal server error |
| 503 | Vault is sealed |

# Feature: Hiqlite High-Availability Storage

## Summary

Make an embedded Raft-based SQLite engine (hiqlite) the default storage backend for BastionVault, so that high availability, automatic replication, leader-aware writes, distributed locking, and self-healing are built into the vault process itself with no external database dependencies.

## Motivation

BastionVault's previous storage model offered:

- `file` -- single-node, no replication, no failover.
- `mysql` -- requires an external database, operator-managed HA, and network-accessible credentials.
- `sqlx` -- same as mysql but with Postgres/SQLite support (now removed due to dependency conflict).

None of these provide built-in high availability. Operators who want a resilient vault must provision and manage a separate database cluster, configure replication, handle failover, and monitor quorum -- all outside BastionVault's control.

With hiqlite, a BastionVault cluster **is** the Raft cluster. Each vault node embeds a SQLite database replicated via Raft consensus. Writes are automatically routed to the leader. Reads are locally consistent. Failover happens automatically when a leader node goes down. No external database infrastructure is required.

## Current State (All Phases Complete)

### What Is Implemented

**Phase 1 -- Backend** (`crates/bv-storage/src/hiqlite/mod.rs`):
- `HiqliteBackend` struct implementing the `Backend` trait.
- CRUD operations via hiqlite's SQL interface:
  - `list()` / `scan()` -- keyset-paginated consistent reads over the key range of the prefix (escaped `LIKE` kept as a second filter, `strip_prefix` authoritative). Each page holds at most 10,000 keys and 8 MiB (or one larger row) so no response approaches the 64 MiB WebSocket message limit between a follower and the leader; `list` reads keys only and skips the rest of each child directory. Results are in key order; a multi-page read is not a snapshot. See `crates/bv-storage/src/hiqlite/paging.rs`.
  - `get()` -- `SELECT ... WHERE vault_key = ?` via `query_consistent_map()` (strong consistency).
  - `put()` -- `INSERT OR REPLACE` via `client.execute()` (Raft-replicated write).
  - `delete()` -- `DELETE ... WHERE vault_key = ?` via `client.execute()`.
- Distributed locking via `client.lock()` using hiqlite's `dlock` feature.
- Automatic table creation on startup (`CREATE TABLE IF NOT EXISTS`).
- Graceful shutdown on drop.
- Runtime management: Tokio runtime kept alive to prevent cancellation of hiqlite background tasks.

**Phase 1 -- Configuration** (`src/cli/config.rs`):
- `"hiqlite"` recognized in `STORAGE_TYPE_KEYWORDS`.
- Config keys: `data_dir`, `node_id`, `secret_raft`, `secret_api`, `table`, `listen_addr_api`, `listen_addr_raft`, `nodes`.
- Supports both single-node (default) and multi-node cluster configurations.

**Phase 1 -- Build integration**:
- `storage_hiqlite` feature flag, enabled by default in `Cargo.toml`.
- `hiqlite = { version = "0.13", optional = true, features = ["sqlite", "dlock"] }`.
- `sqlx` removed from the project (libsqlite3-sys link conflict).

**Phase 1 -- Tests**:
- Unit tests using existing `test_backend_curd` and `test_backend_list_prefix` generic test functions.
- Cucumber BDD scenarios in `tests/features/hiqlite_storage.feature` (8 scenarios).
- Config parsing test `test_load_config_hiqlite`.
- CI jobs for Linux, macOS, and Windows.

**Phase 2 -- Raft Error Mapping** (`crates/bv-storage/src/hiqlite/mod.rs`, `crates/bv-errors/src/lib.rs`):
- `CheckIsLeaderError` / `LeaderChange` → `ErrClusterNoLeader`.
- `ClientWriteError` with forward_to_leader hint → `ErrClusterNoLeader`.
- `Connect` / `Timeout` errors → `ErrClusterUnhealthy`.
- `RaftError` / `RaftErrorFatal` → `ErrCluster(String)`.
- All cluster errors map to HTTP 503 Service Unavailable.

**Phase 2 -- Health & Status Endpoints** (`src/http/sys.rs`):
- `GET /v1/sys/health` -- returns initialized, sealed, standby, cluster_healthy; status codes 200/429/503/501.
- `GET /v1/sys/cluster-status` -- returns storage_type, node_id, is_leader, cluster_healthy, raft_metrics.
  Gated: needs a live token, or a request from a cluster machine (loopback, or an IP in the
  configured `nodes` list -- judged on the socket peer, never `X-Forwarded-For`). The second case
  is what keeps `bvault status` working on the server itself with no token. Otherwise 403.
  `bv_storage::cluster::peer_addrs()` supplies the peer list, re-resolved on a 30s cache so a
  peer that restarts on a new address keeps qualifying.

**Post-0.41.18 -- how the reporting surfaces reach the cluster**:
- Every surface that reports cluster state (`sys/health`, `sys/info`,
  `sys/cluster-status`, the three `sys/cluster/*` control routes, the GUI's embedded-mode
  storage chip, the scheduled-export node stamp) goes through `bv_storage::cluster`, which is
  compiled unconditionally. No crate above `bv-storage` names `HiqliteBackend` or downcasts to
  it any more.
- That is a correctness requirement, not tidiness. Each of those sites used to carry its own
  `#[cfg(feature = "storage_hiqlite")]`, and `bvault-cli` forwarded the feature to
  `bastion_vault` but not to `bv-server` -- so every shipped `bvault` binary through 0.41.18
  reported a replicating two-node cluster as `storage_type: "file"`, `cluster: false`,
  `standby: false`, and refused all three control routes. Asking through the crate that owns
  the backend makes the answer independent of the asking crate's feature set.
- `storage_type` comes from `Backend::backend_kind()` -- the backend names itself. The old
  inference reported `"file"` for "not a successful hiqlite downcast", which is what made the
  failure look like a real answer.
- Cluster probes peel storage decorators first (`bv_storage::physical_root`): with
  `cache.secret_cache_ttl_secs > 0`, `Core::physical` is the `CachingBackend`, and a bare
  downcast answered "not clustered" for that reason alone.
- `POST /v1/sys/cluster/remove-node` -- remove a node from the Raft topology. ACL-gated on
  `sys/cluster/remove-node`.
- `POST /v1/sys/cluster/leave` -- graceful cluster exit. ACL-gated on `sys/cluster/leave`.
- `POST /v1/sys/cluster/failover` -- force an election. ACL-gated on `sys/cluster/failover`.
- `POST /v2/sys/cluster/transfer-leader` -- hand leadership to the voter named in the body (`{"node_id": N}`); v2 only. Must run on the leader; the target must be another voter. ACL-gated on `sys/cluster/transfer-leader`. CLI: `bvault cluster transfer-leader --node-id N` (T607).

**Phase 2 -- Client SDK** (`src/api/sys.rs`):
- `cluster_status()` method for SDK-based cluster queries.

**Phase 3 -- Documentation & Config Examples**:
- `config/ha-cluster.hcl` with documented TLS defaults and configuration options.
- `docs/docs/configuration.md` with comprehensive TLS option documentation.

**Phase 4A -- Cluster CLI Commands** (`src/cli/command/cluster_*.rs`):
- `bvault cluster status` -- display cluster status including Raft health.
- `bvault cluster leader` -- show current leader.
- `bvault cluster members` -- list cluster members and Raft roles.
- `bvault cluster leave` -- gracefully leave cluster.
- `bvault cluster remove-node` -- remove topology members (leader operation).

**Post-Quantum TLS for Inter-Node Communication** (`crates/bv-storage/src/hiqlite/mod.rs`):
- Switched rustls crypto provider from `ring` to `aws_lc_rs` for both hiqlite and server TLS.
- X25519MLKEM768 hybrid post-quantum key exchange enabled by default in TLS 1.3 handshakes.
- Configurable TLS for Raft channel: `tls_raft_disable`, `tls_raft_cert`, `tls_raft_key`.
- Configurable TLS for API channel: `tls_api_disable`, `tls_api_cert`, `tls_api_key`.
- Auto-generated self-signed certificates when no custom certs provided.
- Key-exchange policy `tls_kx_policy` (T576, `crates/bv-storage/src/hiqlite/tls_kx.rs`):
  `hybrid_preferred` (default) keeps classical groups as a fallback and warns at startup
  when an endpoint can only negotiate classical; `pq_only` installs a process-wide
  provider offering `X25519MLKEM768` only and refuses to start when TLS is disabled, a
  classical provider was installed first, or a channel's client would offer a classical
  group. Startup logs the groups each endpoint offers. Proven by in-memory rustls
  handshakes (both policies negotiate `X25519MLKEM768`; `pq_only` refuses a
  classical-only peer in both directions).
- Certificate-verified channels (custom certs, `tls_*_no_verify = false`) build their
  client from the process-wide provider too (fork fix T577, in the hiqlite 0.17 build), so
  `pq_only` covers them; `tls_kx` tests pin that every channel's client offers exactly the
  process provider's groups.

**Phase 5 -- Backup/Restore/Export/Import** (`src/backup/`):
- Backup format: `BVBK` binary format with HMAC-SHA256 integrity (`src/backup/format.rs`).
- `create_backup()`: iterates all backend keys, writes encrypted blobs + trailing HMAC.
- `restore_backup()`: verifies HMAC before writing, supports zstd decompression.
- `export_secrets()`: reads through barrier (decrypted), produces JSON with mount/prefix.
- `import_secrets()`: writes JSON entries through barrier, supports `--force` overwrite.
- CLI commands: `bvault operator backup`, `restore`, `export`, `import`.
- HTTP endpoints: `POST /v1/sys/backup`, `POST /v1/sys/restore`, `GET /v1/sys/export/{path}`, `POST /v1/sys/import/{mount}`.
- `bvault operator migrate` for direct backend-to-backend encrypted migration (file/mysql to hiqlite).

**Phase 6 -- HA Fault-Injection Validation** (`tests/hiqlite_ha_fault_injection.rs`):
- Multi-node `TestCluster` helper: creates 3 in-process hiqlite nodes with shared Raft config.
- 8 test scenarios:
  1. Three-node cluster formation (leader + 2 followers, all healthy).
  2. Write on leader, read on follower (strong consistency).
  3. Leader failover via leadership transfer (leadership moves, writes succeed).
  4. Follower restart without data loss.
  5. Leader restart with re-election (data survives, old leader rejoins as follower).
  6. Write during leader election (transient errors then recovery).
  7. Quorum loss and recovery (2 of 3 down, writes fail, restore 1, quorum restored).
  8. Graceful leave (follower departs, cluster continues with 2 nodes).

### Upgrading to hiqlite 0.17.0 (from 0.16)

BastionVault embeds hiqlite **0.17.0** (openraft 0.10, T578) through the fork
`github.com/ffquintella/hiqlite`, branch `main-local`: upstream v0.17.0 plus
these fork deltas — the WAL re-map after a full purge (T569), the
certificate-verified client on the process rustls provider (T577), error-level
logs for read errors on the client API stream, the API server and `/listen`, and
`bincode-next` >= 3.2.0 (on 3.1.1 the Raft wire DTOs do not match openraft's
layout), and `From<DtoVote>` on the concrete vote type (the projection made
`bv-server`'s blanket `From` impl fail coherence, E0119). Upstream replaced what the fork used to carry: the Raft stream pool
(T480, now one pipelined socket per peer), the `/cluster/step_down` route (now
leadership transfer), the cache-marker fixes (the marker is gone) and the
shutdown-notify fix.

- **No rolling upgrade.** The Raft wire format changed. Stop every node,
  upgrade all, start them. A 0.17 node refuses to start while a peer on an older
  hiqlite answers on its API port, before it touches its data; a peer whose API
  port is unreachable is not detected.
- **No downgrade.** New WAL files carry a v2 header that 0.16 skips; going back
  means an empty log directory and a resync, or a restore.
- **Data is kept.** `logs/` and `state_machine/` are read as they are. On its
  first start each node drops `logs_cache/` and `state_machine_cache/` once
  (distributed-lock state only).
- **Failover** (`bvault cluster failover`) uses hiqlite's leadership transfer,
  moves the data and lock groups together, and fails when leadership did not
  move. **Raft timing** defaults stay 500 ms / 1500–3000 ms (BastionVault's own
  now; hiqlite 0.17 lowered its defaults). Consistent reads stay `ReadIndex`.
- Verified on a three-node set of 0.16 data directories with a snapshot and a
  purged log, and against running 0.16 peers. Not verified on real hosts.

### Upgrading to hiqlite 0.15.3 (from 0.14)

BastionVault now embeds hiqlite **0.15.3**, through the fork
`github.com/ffquintella/hiqlite` on branch **`main-local`** (upstream
0.15.3 plus the fork deltas listed at the `[patch.crates-io]` entry in the root
`Cargo.toml`). hiqlite 0.15 changed
the Raft wire format and the cache WAL, so:

- **No rolling upgrade.** Stop every node; a 0.15 node cannot join 0.14 peers.
- **Clear the cache, not the database**, on every node before the first 0.15
  start: delete `<data_dir>/logs_cache/` and `<data_dir>/state_machine_cache/`,
  or start once with `HQL_CACHE_WAL_AUTO_MIGRATE=true` (hiqlite then checks that
  no configured peer still runs 0.14 and clears the cache itself), then remove
  the variable. `<data_dir>/logs/` and `<data_dir>/state_machine/` hold the vault
  data and stay as they are. BastionVault enables the cache through `dlock`.
- A 0.15 node over an uncleared 0.14 cache refuses to start ("The Cache cleanup
  must be done …"). `HQL_CACHE_WAL_FORCE_MIGRATE=true` exists for recovery only
  and must be removed right after use.
- Take a backup (`sys/backup`) first.

Operator procedure: `docs/configuration.md` → Hiqlite (HA) → *Upgrading from
hiqlite 0.14*; changelog: Changed → Upgrade notes.

## Design

### Architecture

```
┌────────────────────────────────────────────────┐
│           BastionVault Node 1 (Leader)         │
│                                                │
│  HTTP API ─→ Core ─→ Barrier ─→ HiqliteBackend│
│                                     │          │
│                               ┌─────┴─────┐   │
│                               │  hiqlite   │   │
│                               │  (SQLite   │   │
│                               │  + Raft)   │   │
│                               └─────┬─────┘   │
└─────────────────────────────────────┼──────────┘
                                      │ Raft
                    ┌─────────────────┼─────────────────┐
                    │                 │                  │
┌───────────────────┴──┐   ┌─────────┴────────┐  ┌─────┴──────────────┐
│  BastionVault Node 2 │   │ BastionVault     │  │ BastionVault       │
│  (Follower)          │   │ Node 3 (Follower)│  │ Node N (Follower)  │
│                      │   │                  │  │                    │
│  HiqliteBackend      │   │ HiqliteBackend   │  │ HiqliteBackend     │
│  (local SQLite       │   │ (local SQLite    │  │ (local SQLite      │
│   replica)           │   │  replica)        │  │  replica)          │
└──────────────────────┘   └──────────────────┘  └────────────────────┘
```

Each node runs:
- A full BastionVault HTTP API server.
- An embedded hiqlite instance with its own SQLite database.
- A Raft participant (voter or non-voter).

Writes on any node are forwarded to the Raft leader. Reads on the leader are local. Reads on followers use `query_consistent_map()` which forwards to the leader for strong consistency.

### Data Model

Single SQLite table per vault:

```sql
CREATE TABLE IF NOT EXISTS vault (
    vault_key   TEXT NOT NULL PRIMARY KEY,
    vault_value BLOB NOT NULL
);
```

- `vault_key`: hierarchical path (e.g., `logical/<mount_uuid>/secret/myapp/db`).
- `vault_value`: encrypted bytes from the barrier layer.

All data is encrypted by the barrier before reaching hiqlite. Hiqlite stores only opaque encrypted blobs.

### Consistency Model

| Operation | Consistency | Mechanism |
|---|---|---|
| `put()` | Linearizable | `client.execute()` -- Raft-replicated write through leader |
| `delete()` | Linearizable | `client.execute()` -- Raft-replicated write through leader |
| `get()` | Strong | `client.query_consistent_map()` -- forwarded to leader |
| `list()` | Strong | `client.query_consistent_map()` -- forwarded to leader |
| `lock()` | Linearizable | `client.lock()` -- Raft-replicated distributed lock |

Strong consistency is the default for all operations. This is appropriate for a secrets manager where stale reads could cause authentication failures or expose revoked credentials.

### Distributed Locking

The `lock()` method uses hiqlite's `dlock` feature, which provides Raft-replicated distributed locks. This replaces:
- File backend: `lockfile` crate (process-local file locks).
- MySQL backend: `GET_LOCK()` / `RELEASE_LOCK()` (database-level advisory locks).

Hiqlite locks are cluster-wide and survive leader failover. A lock acquired on node A is visible and respected on all nodes.

### Node Configuration

**Single-node** (development):
```hcl
storage "hiqlite" {
  data_dir    = "/var/lib/bvault/data"
  node_id     = 1
  secret_raft = "your_raft_secret_16ch"
  secret_api  = "your_api_secret_16chr"
}
```

When `nodes` is omitted, the backend creates a single-node cluster using `listen_addr_raft` and `listen_addr_api` as its own address.

**Multi-node** (production):
```hcl
storage "hiqlite" {
  data_dir         = "/var/lib/bvault/data"
  node_id          = 1
  secret_raft      = "shared_raft_secret_1"
  secret_api       = "shared_api_secret_12"
  listen_addr_api  = "0.0.0.0:8100"
  listen_addr_raft = "0.0.0.0:8200"
  nodes            = [
    "1:10.0.0.11:8200:10.0.0.11:8100",
    "2:10.0.0.12:8200:10.0.0.12:8100",
    "3:10.0.0.13:8200:10.0.0.13:8100",
  ]
}
```

Each node entry follows the format `"id:raft_host:raft_port:api_host:api_port"`.

**Config keys:**

| Key | Required | Default | Description |
|-----|----------|---------|-------------|
| `data_dir` | Yes | -- | Directory for Raft logs, SQLite DB, and snapshots |
| `node_id` | Yes | -- | Unique node ID in the cluster (u64) |
| `secret_raft` | Yes | -- | Shared secret for Raft inter-node messages (>=16 chars) |
| `secret_api` | Yes | -- | Shared secret for hiqlite API communication (>=16 chars) |
| `table` | No | `"vault"` | SQLite table name |
| `listen_addr_api` | No | `"0.0.0.0:8100"` | Hiqlite API listen address |
| `listen_addr_raft` | No | `"0.0.0.0:8200"` | Raft consensus listen address |
| `nodes` | No | single-node self | Cluster member list |

### Replication Error Handling (Phase 2)

Hiqlite errors must be mapped to BastionVault errors that operators can act on:

| Hiqlite Condition | BastionVault Error | Operator Action |
|---|---|---|
| No leader elected | `ErrClusterNoLeader` | Wait for election, check quorum |
| Leader changed mid-request | Automatic retry by hiqlite | Transparent to caller |
| Quorum lost | `ErrClusterQuorumLost` | Restore failed nodes |
| Node not part of cluster | `ErrClusterNodeUnknown` | Check node config and rejoin |
| Raft log replication timeout | `ErrClusterReplicationTimeout` | Check network between nodes |

### Health Endpoints (Phase 2)

Expose cluster state through the existing `/v1/sys/health` and new `/v1/sys/cluster` endpoints:

**`GET /v1/sys/health`** (extended):
```json
{
  "initialized": true,
  "sealed": false,
  "cluster_name": "bvault-prod",
  "cluster_id": "uuid-here",
  "is_leader": true,
  "is_healthy_db": true,
  "raft_leader_id": 1
}
```

**`GET /v1/sys/cluster/status`** (new):
```json
{
  "leader_id": 1,
  "node_id": 1,
  "is_leader": true,
  "voters": [
    { "id": 1, "addr_raft": "10.0.0.11:8200", "addr_api": "10.0.0.11:8100" },
    { "id": 2, "addr_raft": "10.0.0.12:8200", "addr_api": "10.0.0.12:8100" },
    { "id": 3, "addr_raft": "10.0.0.13:8200", "addr_api": "10.0.0.13:8100" }
  ],
  "healthy": true
}
```

### Cluster Management CLI (Phase 4A)

| Command | Description | Hiqlite API |
|---|---|---|
| `bvault cluster status` | Show cluster health and leader | `client.metrics_db()`, `client.is_healthy_db()` |
| `bvault cluster leader` | Show current leader node | `client.is_leader_db()` |
| `bvault cluster members` | List all cluster members | `NodeConfig.nodes` + `client.metrics_db()` |
| `bvault cluster init` | Bootstrap a new cluster | First node startup with `nodes` config |
| `bvault cluster join` | Join an existing cluster | Add node to `nodes` config and restart |
| `bvault cluster leave` | Gracefully remove this node | `client.shutdown()` + config update |
| `bvault cluster remove-node <id>` | Remove a failed node | Raft membership change via openraft |
| `bvault cluster failover` | Trigger leader step-down | Raft leadership transfer |
| `bvault cluster transfer-leader --node-id N` | Hand leadership to a named voter | `Client::transfer_leadership(N)` after checking N is another voter |
| `bvault cluster recover` | Recover from quorum loss | Force new cluster from surviving nodes |

### Migration from Existing Backends (Phase 5)

Offline migration path:

```bash
# 1. Seal the old vault
bvault operator seal

# 2. Export all data (requires unseal keys)
bvault operator backup -output=vault-backup.bvbk

# 3. Configure new vault with hiqlite storage
# 4. Initialize new vault (new encryption keys)
bvault operator init

# 5. Import data (requires old unseal keys for reading backup)
bvault operator restore -input=vault-backup.bvbk
```

For same-key migration (keeping unseal keys), the backup format stores encrypted data as-is, so it can be restored directly into a hiqlite backend.

### Deployment Tiers

| Tier | Storage | Nodes | Use Case |
|---|---|---|---|
| Development | `file` or `hiqlite` (single-node) | 1 | Local development, testing |
| Standard | `hiqlite` | 3 | Default production deployment |
| Large | `hiqlite` | 5 | High-throughput or geo-distributed |
| Legacy | `mysql` | 1+ (external DB) | Existing deployments not yet migrated |

## Implementation Scope

### Phase 1: Backend Implementation (Complete)

| File | Status |
|---|---|
| `crates/bv-storage/src/hiqlite/mod.rs` | Done |
| `crates/bv-storage/src/lib.rs` (module + factory) | Done |
| `src/cli/config.rs` (keyword + test) | Done |
| `Cargo.toml` (dependency + feature + default) | Done |
| `tests/features/hiqlite_storage.feature` | Done |
| `tests/cucumber_hiqlite.rs` | Done |
| `.github/workflows/rust.yml` (CI jobs) | Done |

### Phase 2: Replication Semantics (Complete)

| File | Status |
|---|---|
| `crates/bv-storage/src/hiqlite/mod.rs` (Raft error mapping) | Done |
| `crates/bv-errors/src/lib.rs` (cluster error variants) | Done |
| `src/http/sys.rs` (health/status/cluster endpoints) | Done |
| `src/api/sys.rs` (SDK cluster_status method) | Done |
| Post-quantum TLS for Raft and API channels | Done |

### Phase 3: Default Server Recommendation (Complete)

| File | Status |
|---|---|
| `config/ha-cluster.hcl` (config examples) | Done |
| `docs/docs/configuration.md` (TLS documentation) | Done |

### Phase 4 + 4A: Cluster Management (Complete)

| File | Status |
|---|---|
| `src/cli/command/cluster_status.rs` | Done |
| `src/cli/command/cluster_leader.rs` | Done |
| `src/cli/command/cluster_members.rs` | Done |
| `src/cli/command/cluster_leave.rs` | Done |
| `src/cli/command/cluster_remove_node.rs` | Done |
| `src/http/sys.rs` (cluster management API) | Done |

### Phase 5: Backup/Restore/Export/Import + Migration (Complete)

| File | Status |
|---|---|
| `src/backup/mod.rs` (module root) | Done |
| `src/backup/format.rs` (BVBK format, HMAC) | Done |
| `src/backup/create.rs` (backup creation) | Done |
| `src/backup/restore.rs` (backup restore) | Done |
| `src/backup/export.rs` (decrypted JSON export) | Done |
| `src/backup/import.rs` (JSON import) | Done |
| `src/cli/command/operator_backup.rs` | Done |
| `src/cli/command/operator_restore.rs` | Done |
| `src/cli/command/operator_export.rs` | Done |
| `src/cli/command/operator_import.rs` | Done |
| `src/http/sys.rs` (backup/restore/export/import endpoints) | Done |
| `src/api/sys.rs` (client methods) | Done |

### Phase 6: HA Fault-Injection Validation (Complete)

| File | Status |
|---|---|
| `tests/hiqlite_ha_fault_injection.rs` (8 multi-node test scenarios) | Done |

Fixed 2026-07: the suite had been broken since inception — `trigger_failover()`
POSTed to a `/cluster/step_down/db` route hiqlite never served (HTTP 404;
openraft 0.9 has no leader-side step-down), and all tests shared fixed ports
that a dropped cluster releases only asynchronously ("Address already in use"
on every test after the first). Step-down is now implemented as a follower
election takeover via a fork-added `POST /cluster/step_down/{raft_type}`
route, each `TestCluster` allocates a disjoint port block, and restarts wait
for the old instance's ports to be released.
Since hiqlite 0.17 (T578) failover uses upstream's leadership transfer and
the fork route is gone; the test asserts that leadership actually moved.

## Testing Requirements

### Unit Tests (Phase 1 -- Done)
- Backend CRUD via `test_backend_curd()`.
- Prefix listing via `test_backend_list_prefix()`.
- Config parsing via `test_load_config_hiqlite`.

### Cucumber BDD Scenarios (Phase 1 -- Done)
- Store and retrieve an entry.
- Get returns empty for missing key.
- Delete an entry.
- Delete a nonexistent key succeeds.
- List entries at root.
- List entries with prefix.
- List returns empty for unmatched prefix.
- Overwrite an existing entry.

### Integration Tests (Phase 2)
- Three-node cluster formation.
- Write on leader, read on follower.
- Leader failure and automatic failover.
- Write during leader election (expect transient error then success).
- Quorum loss behavior (2 of 3 nodes down).

### HA Validation (Phase 6)
- Single leader steady-state throughput.
- Follower restart without data loss.
- Leader restart with automatic re-election.
- Leader failover under write load.
- Quorum loss and recovery.
- Network partition simulation.
- Slow follower catching up.
- Auto-heal after ungraceful shutdown.
- Cluster management CLI end-to-end workflows.

## Security Considerations

- **Raft secrets**: `secret_raft` and `secret_api` protect inter-node communication. They must be at least 16 characters and shared identically across all cluster nodes. Compromising these secrets allows a rogue node to join the cluster.
- **Data at rest**: hiqlite stores data in a SQLite file on disk. The data is encrypted by the barrier layer before reaching hiqlite, so the SQLite file contains only encrypted blobs. However, Raft logs may contain plaintext SQL statements with encrypted parameter values -- verify that parameter binding does not leak key paths in Raft logs.
- **Data in transit**: inter-node Raft communication is authenticated via the shared secrets. TLS for inter-node traffic is supported via hiqlite's `tls_raft` and `tls_api` config options (not yet exposed through BastionVault config -- future work).
- **Split-brain**: Raft consensus prevents split-brain by requiring a majority quorum for writes. In a 3-node cluster, at most one partition can have quorum. The minority partition becomes read-only (and eventually times out).
- **`libsqlite3-sys` conflict**: hiqlite's dependency on `rusqlite` 0.39 conflicts with sqlx's dependency on `libsqlite3-sys` 0.28. Both claim the native `sqlite3` link. This forced removal of the sqlx backend. Projects needing both would require sqlx to upgrade its sqlite dependency, or use a separate process for one backend.
- **Dependency surface**: hiqlite pulls in openraft, rusqlite, axum, reqwest, and their transitive dependencies. This is a significant increase in the trusted dependency set. The trade-off is accepted because hiqlite replaces an entire external database tier.

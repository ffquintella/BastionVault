# Feature: Sharing Rules and Item Locks

## Summary

Whether an item (a KV secret, a resource, a file, an asset group) may be shared
is a property of the **item**, not of whoever is acting. T591 moves that
decision out of user policies:

- **Sharing rules** (`v2/sys/sharing-rules/<name>`, sudo) describe data by path
  and say `deny`, `allow` or `restrict` (who may receive, what may be granted,
  for how long). They are never attached to a token, user, group or app; they
  are evaluated against the **target being shared**.
- **Item locks** (`v2/identity/sharing/locks/<kind>/<target>`) make one item
  unsharable for everyone. The item's owner or an administrator sets and clears
  a lock; every change is recorded in the share history.
- The ACL capability **`share`** (T588) is unchanged: it decides *which
  principals* may perform shares on items that are shareable.
- The ACL capability **`unsharable`** (T588, shipped in 0.53.0) leaves user
  policies: stored policies naming it still load and it has no effect; new
  policy writes naming it are refused.

## Motivation

`unsharable` was a per-principal ACL capability, but ACL policies are bound to
users and apps. "Nobody may share `secret/prod/*`" meant putting the rule in a
policy every principal carries, and a principal without that policy was not
bound. The decision belongs to the data.

## Design

### Evaluation (any refusal wins, strongest first)

For a **grant** (the share API's create or update, and a namespace transfer's
copy or move, which writes shares through the same API):

1. **Item lock** on the target: refused, `403`.
2. **Sharing rules** matching any of the target's policy paths, from the
   target's namespace and every ancestor namespace: any `deny` refuses (`403`
   naming the rule); `restrict` rules **accumulate** (below); `allow` is
   neutral.
3. **ACL** (`policy::share_authority`, T588): root, an `admin` token or the
   owner pass; a `share` holder passes bounded to what it holds; anyone else is
   refused.
4. The `restrict` ceiling is applied to the requested share (grantee,
   capabilities, expiry).

Layers 1 and 2 bind **everyone, root, owners, `admin` and `sudo` holders
included**: the rule describes the data. Break-glass is a sudo holder editing
or deleting the rule, which is audited. Listing, reading and revoking shares
are never refused by a lock or a rule (`ShareAction::Manage`), so nothing
becomes unremovable. **Existing shares are never deleted** and keep working;
the Permission Validator reports those that violate a rule or lock.

All of it runs in one chokepoint: `IdentityBackend::require_share_admin` →
`policy::share_authority::decide_share` (with the
`policy::sharing_rules::SharingVerdict` of the target) → the ceiling check in
`handle_share_put`.

**Precedence decision: deny always wins; `allow` never overrides a `deny`**,
whatever the rule's namespace or specificity. `allow` documents intent and is
listed by the validator; it has no effect on the decision. A child namespace
therefore can only add stricter rules: it cannot weaken a `deny` or a
`restrict` written above it.

**Asset groups.** A grant on an asset group is also checked against the lock and
the rules of every current member (resources, KV secrets, files): one refused
member refuses the group share. A member added after the share is not
re-checked (see "What Is Not Yet Implemented").

### Rule shape

HCL (one `sharing_rule` block per document):

```hcl
sharing_rule "prod-restricted" {
  match {
    path = "secret/data/prod/*"
  }
  share            = "restrict"          # deny | allow | restrict
  allowed_grantees = ["group:sre", "entity:3f1c..."]
  max_capabilities = ["read", "list"]
  require_expiry   = true
  max_ttl          = "72h"
  description      = "production secrets go to SRE only, for at most 3 days"
}
```

JSON, the same fields:

```json
{ "match": { "path": "secret/data/prod/*" }, "share": "restrict",
  "allowed_grantees": ["group:sre"], "max_capabilities": ["read", "list"],
  "require_expiry": true, "max_ttl": "72h", "description": "..." }
```

- `match` is a block so other selectors can be added. **Only `path` exists in
  this version.** Tag matching is deferred: an unknown key in `match` (or
  anywhere in the rule) is refused, never ignored, so a rule never silently
  matches something other than what it says.
- `path` is a policy-style glob, namespace-qualified like policy paths: a
  trailing `*` is a prefix match, `+` matches one non-empty segment
  (`bv_policy_core::path::segments_match`, the policy matcher); `*` elsewhere,
  `+*`, `..`, empty segments and a leading `/` are refused. A rule written
  inside namespace `dti` must start with `dti/` (as policies must).
- The target's policy paths are the ones T588 reads (`share_authority::share_paths`):

  | Target kind | Paths a rule is matched against |
  |---|---|
  | `kv-secret` (kv-v2) | `<mount><name>`, `<mount>data/<name>`, `<mount>metadata/<name>` |
  | `kv-secret` (kv) | `<mount><name>` |
  | `resource` | `resources/resources/<name>`, `resources/secrets/<name>/` |
  | `file` | `files/files/<id>` |
  | `asset-group` | `resource-group/groups/<name>` (plus each member's paths) |

  each `<ns>/`-prefixed in a namespace. So `secret/prod/*`,
  `secret/data/prod/*` and `secret/metadata/prod/*` all match a kv-v2 secret
  `prod/db` on `secret/`.
- `restrict` only: `allowed_grantees` (`entity:<id>`, `group:<name>` or
  `group_user:<name>` for a user group, `group_app:<name>` for an app group;
  stored as `entity:` / `group_user:` / `group_app:`, group names lowercased),
  `max_capabilities` (share capability names: `read`, `list`, `update`,
  `delete`, `create`, `connect`, `sql_*`), `require_expiry`, `max_ttl`
  (a duration: `72h`, `3d`, `90m`). An empty list means "no constraint on this
  dimension". `max_ttl` implies `require_expiry`. A `restrict` rule with no
  constraint, or a constraint on a `deny` / `allow` rule, is refused (`400`).
- **Accumulation** of the `restrict` rules that match: `allowed_grantees` and
  `max_capabilities` are intersected (an empty intersection means no grantee /
  no capability can be granted, refused with the rules named), the smallest
  `max_ttl` wins, `require_expiry` if any rule says so.
- **Third-party shares** (T613, [third-party-sharing.md](third-party-sharing.md)):
  two more `restrict` constraints bind only shares to a person outside the
  vault. `deny_external_static = true` lets such a share be a dynamic
  credential only (a static one is refused, naming the rules), and
  `max_external_uses` (1–100) caps its `max_uses` (refused above, never
  clamped); the smallest wins and any `deny_external_static` applies. In-vault
  shares ignore both. A rule with either is stored as `version` 2 (others stay
  1); a build older than T613 refuses a version-2 rule, so during a rolling
  upgrade it refuses grants under that rule instead of ignoring it: write
  such rules once every node runs T613.
- The grantee check accepts the grantee as requested or as the share API
  re-points it to the namespace's own entity (same login).

### Admin API (v2 only)

| Method | Path | Notes |
|---|---|---|
| `LIST`/`GET` | `/v2/sys/sharing-rules` | `keys` (this namespace's rule names), `rules` (this namespace's rules) and `inherited` (ancestor namespaces' rules, read-only here) |
| `GET` | `/v2/sys/sharing-rules/{name}` | one rule |
| `POST`/`PUT` | `/v2/sys/sharing-rules/{name}` | body `{"rule": "<HCL or JSON>"}` or the JSON fields directly; the HCL label must equal `{name}` |
| `DELETE` | `/v2/sys/sharing-rules/{name}` | |

`sudo` on the route is required (the sys backend's `root_paths`): owners cannot
edit rules. The namespace header selects the namespace, as for policies. Every
write and delete is recorded in the share history (`op` `rule-write` /
`rule-delete`, `target_kind` `sharing-rule`) besides the request audit.

A rule as returned:

```json
{ "name": "prod-restricted", "namespace": "", "version": 1,
  "match": { "path": "secret/data/prod/*" }, "path": "secret/data/prod/*",
  "share": "restrict", "allowed_grantees": ["group_user:sre"],
  "max_capabilities": ["list", "read"], "require_expiry": true,
  "max_ttl": "72h", "max_ttl_seconds": 259200, "description": "...",
  "hcl": "sharing_rule \"prod-restricted\" { ... }",
  "updated_at": "2026-12-09T10:00:00Z", "updated_by": "<entity id or display name>" }
```

### Item lock API (v2 only)

`/v2/identity/sharing/locks/{kind}/{target}` — `{kind}` and `{target}`
(base64url of the target path) as in `identity/sharing/by-target/...`:

| Method | Who | Effect |
|---|---|---|
| `GET` | owner, `admin`, root, a `share` holder on the target | the target's sharing status (below) |
| `PUT`/`POST` | owner, `admin`, root | lock; body `{"reason": "..."}` optional |
| `DELETE` | owner, `admin`, root | unlock |

The route-level ACL applies as for the share routes (a policy granting
`identity/sharing/*`). `/v1/...` answers `400`.

Sharing status (`GET`, and the answer of `PUT` / `DELETE`):

```json
{ "target_kind": "kv-secret", "target_path": "secret/prod/db",
  "locked": true, "locked_by": "<entity id>", "locked_at": "...", "reason": "...",
  "shareable": "no",                        // yes | no | restricted
  "refused_by": { "kind": "lock", "member": null },  // or { "kind": "rule", "rule": "prod-deny", "namespace": "", "path": "secret/*", "member": null }; null
  "rules": [ { "name": "prod-restricted", "namespace": "", "path": "secret/data/prod/*", "share": "restrict" } ],
  "ceiling": { "rules": ["prod-restricted"], "allowed_grantees": ["group_user:sre"],
               "max_capabilities": ["list", "read"], "require_expiry": true,
               "max_ttl": "72h", "max_ttl_seconds": 259200 } }   // null when no restrict rule applies
```

`allowed_grantees` / `max_capabilities` are `null` when unconstrained.

### Storage (persisted formats)

All under the system barrier view, next to the share store:

- Rules: `sharing/rules/root/<name>` and `sharing/rules/ns/<base64url(ns)>/<name>`,
  JSON with `"v": 1` (`SHARING_RULE_VERSION`). A record with another `v` or
  that does not parse is an explicit error on read and refuses grants on
  targets in that namespace chain (fail closed), never skipped.
- Locks: `sharing/locks/<target_hash>` (`ShareStore::target_hash`, the share
  store's key), JSON with `"v": 1`. A target delete (`cascade_delete_target`)
  clears its lock; a rename (`rename_target`) moves it. A namespace transfer
  of a locked item locks the destination before its shares are carried, so
  the carried shares are refused there (warning `sharing-lock-carried`); when
  the source's lock cannot be read, no share is carried
  (`sharing-lock-not-carried`). For an asset group, `member` in `refused_by`
  names the member whose lock or rule refuses.
- No existing record changes format. The kv/file/resource engines' records are
  untouched.

### `unsharable` leaves user policies (migration from 0.53.0)

- **Read old.** A stored policy naming `unsharable` still loads: the parser
  drops the word from the rule's capabilities and records it on the policy
  (`Policy::retired_capabilities`). It grants and refuses nothing.
  `sys/policy/<name>` and `sys/policies/acl/<name>` reads return a deprecation
  warning; the Permission Validator lists it in `warnings`.
- **Write new.** `sys/policy/<name>` / `sys/policies/acl/<name>` writes naming
  `unsharable` are refused with `400` pointing at sharing rules. The GUI policy
  editor no longer offers it and its lint marks it as an error. A BVBK restore
  or `.bvx` import keeps the stored text (read-old).
- **Bit 22** (`CAP_UNSHARABLE`) is released as **reserved**
  (`bv_policy_core::CAP_RESERVED_22`): no capability may use it again.
  `CAP_PROBE_ONLY` is now bits 9–21.
- To keep the old intent, an operator writes a `deny` sharing rule for each
  path an `unsharable` rule named.

### Rolling upgrade

There is **no write gate** for sharing rules or locks (the `sql_*` gate is
specific to `sql_*` capabilities). While a cluster runs this release beside
0.53.x:

- a 0.53.x node does not read rules or locks, so a share written through it is
  not checked against them, and it still enforces `unsharable` in policies
  this release ignores;
- nothing this release writes is unreadable to a 0.53.x node (rules and locks
  live in keyspaces it never reads; policies with `unsharable` cannot be
  written any more).

Write sharing rules and locks once every node runs this release
(`GET v2/sys/policy-schema` lists the nodes).

### Permission Validator

`POST v2/sys/permission-report`:

- Per mount: `sharing_rules` (rules reaching under the mount: `name`,
  `namespace`, `path`, `share`); `unsharable_below` is kept for the GUI type
  and now means "a `deny` sharing rule reaches under the mount" (it no longer
  reads ACLs); `sharing` is `refused` when a `deny` rule covers the whole mount,
  else the session's ACL verdict as before (`unrestricted`, `delegated`,
  `owner_only`, `none`).
- Request field `share_paths` (namespace-qualified policy paths, at most 50):
  response `share_checks`, one per path: `shareable` (`yes` / `no` /
  `restricted`), `refused_by`, `rules`, `ceiling`, `locked`, and per profile
  `may_share` with `via` (`root`, `admin`, `share`, `owner_only`, `none`). A
  path naming an item (a kv secret, `resources/resources/<n>`, `files/files/<id>`,
  `resource-group/groups/<n>`) is evaluated with that item's paths and lock;
  any other path against itself.
- `share_violations`: existing, unexpired shares in the namespaces in scope
  that a lock or rule would refuse now (`violation`: `locked`, `rule-deny`,
  `rule-restrict`, with the rule and the reason; a `max_ttl` is measured from
  the share's `granted_at`); at most 500 rows, then
  `share_violations_truncated: true`. A share-store key is attributed to the
  deepest namespace in scope whose path prefixes it.
- `may_share` reads the profile's ungated `share` on the item's policy path;
  a `groups` / `scopes` qualified `share` rule is not resolved per item.
- `warnings` names every evaluated policy still carrying `unsharable`.

### GUI

- Admin → **Sharing rules**: list (own and inherited), create / edit / delete
  with a form (path, effect, restrict fields) and an HCL view.
- The per-object Sharing card (`ObjectSharingCard`) shows the target's status
  (locked, refused by a rule, restricted with its ceiling) and, for owners
  and administrators, a Lock / Unlock toggle.
- Policy editor: `unsharable` removed from the capability chips; lint reports
  it as an error.
- Permission Validator: per-mount sharing rules, sharing checks for typed paths,
  and the violations table.
- Validate & test (policy builder) does not test sharing rules: rules are not
  policies; the per-item verdict is the validator's sharing check.

## Current State

| Phase | Scope | Status |
|---|---|---|
| 1 | Rule model, parser, matcher, store, lock store, evaluation in `decide_share`, restrict ceilings | Complete |
| 2 | `v2/sys/sharing-rules`, `v2/identity/sharing/locks/...`, audit rows | Complete |
| 3 | `unsharable` retired from user policies (read-old / write-new), bit 22 reserved | Complete |
| 4 | Permission Validator: per-mount rules, `share_checks`, `share_violations` | Complete |
| 5 | GUI: Sharing rules page, lock toggle, editor vocabulary, validator | Complete |
| 6 | Third-party constraints `deny_external_static`, `max_external_uses` (rule version 2) | Complete (T613); API and HCL only, not yet in the GUI editor |

### What Is Not Yet Implemented

- Matching by tags (the `match` block is ready for it).
- A rolling-upgrade write gate for rules and locks.
- An asset-group member added after the group was shared is not checked
  against rules or locks.
- Renaming a namespace leaves its rules' paths under the old prefix.
- The policy builder's Validate & test tab cannot test sharing rules.

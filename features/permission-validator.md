# Feature: Permission Validator

## Summary

A read-only GUI tool (Admin → **Permission Validator**) and a v2 route behind it
(`GET|POST /v2/sys/permission-report`) that answer one question: *what can this
user do, on which mounts, in which namespaces?* The operator picks a userpass
user and, when machine authentication (FerroGate) is enabled, a machine — or,
since T580, an AppRole role (see "AppRole subject" below) or, since T584, an
OIDC/SAML (SSO) user (see "SSO subject" below). The
server reports, for every namespace in scope and every mount in it (secret
engines and auth methods), what three sessions may do:

| Profile | Session modelled |
|---|---|
| `user` | the token a userpass (or FIDO2) login of the user would get |
| `machine` | the token a machine-only FerroGate login would get |
| `effective` | the combined machine+user FerroGate login: the intersection |

Showing the three side by side is the point: a request the combined session is
refused can be traced to the user, to the machine, or to the intersection.

## Motivation

- `sys/capabilities-self` reports only the caller's own token. There was no way
  to ask "what would *this* user get" without logging in as them.
- The combined FerroGate login keeps only policies present in both the
  machine's approved set and the user's effective set (`default` excluded and
  re-added). Operators could not see why a user lost access on a machine
  (T572 was one such case).
- A namespace adds two more silent factors: where the login lands and whether
  the session may operate in a namespace at all (binding, child-visible flag,
  namespace assignment).

## Design

### Sessions are modelled, verdicts are not re-implemented

- **User session.** The userpass record is read from storage (after checking
  the caller may read `auth/<mount>users/<name>`). Group policies come from the
  identity service's `expand_group_policies` in the login namespace, the token
  policies from `login_token_policies` (now shared with the password and FIDO2
  logins), and `default` is added by the token store's `sanitize_policies`. The
  binding (namespace, uuid, `child_visible`) is stamped exactly as at login. The
  entity id is looked up, never created.
- **Login namespace.** As requested (`login_namespace`), else where a login with
  no namespace lands: the first assigned namespace, or root. A namespace the
  user's assignment excludes is a 400.
- **Machine and combined sessions.** FerroGate answers through a new read-only
  route on its own mount, `v2/machines/{id}/login-preview`, called in-process
  *as the caller* (sudo on the machine routes applies, and the call is audited).
  It returns the machine's status, `require_user_token`, and the policies and
  metadata of both sessions, computed by `combined_login_policies`
  (= `user_effective_policies` + `intersect_policies`) and `session_metadata`,
  the same functions `login` now uses. Since T574 both sessions are
  namespace-stamped by `machine_session_binding` / `combined_session_binding`,
  also shared with `login`: the machine session lands where a login naming no
  namespace would (the machine's first assigned namespace, else root), the
  combined session in the user's login namespace with a `child_visible` no
  wider than the user's. A namespace the machine's assignment excludes makes
  that session `refused`. The machine session carries `machine_id`, so its
  assignment widens it (`via: assignment`). Since T575 the report sends
  `user_mount: "userpass/"` to the preview, so the combined session carries
  `combined_user_mount` + `combined_machine_id` exactly as a real login does
  and is widened (`via: assignment`) only where the user's and the machine's
  assignments both cover the namespace.
- **Reachability.** Per namespace, `token_operable` / `token_operable_checked`
  decide whether the session may operate there (`via`: `binding`,
  `child_visible`, `assignment`, `root_policy`, `not_operable`). A store error
  is an explicit 500, never "not operable".
- **ACL.** `PolicyStore::new_acl_in_namespace` (the policy dry-run's builder,
  one function with the pipeline's `build_acl`) builds the ACL for a request
  addressed to that namespace: keyspace resolution, implicit
  `namespace-self` / `namespace-shared`, the T471 cross-namespace step and the
  T519/T520 confinement of namespace documents all apply.
- **Verdicts.** Per mount: `ACL::capabilities` on the mount path (the
  `sys/capabilities` answer) and `ACL::has_mount_access` (`visible`, what the
  GUI uses to list a mount). Header-scoped mounts (`sys/`, `auth/`,
  `identity/`, `rustion/`, `notifications/`, `ssh-broker/`) are `global`: the
  pipeline skips the binding check for them and builds their ACL with no
  request namespace, so the report does the same.
- **Rules.** `ACL::rules_under_mount` lists the rules of the built ACL that can
  govern a path under the mount (inside it, on it, or a glob covering it), with
  merged capabilities, the policies that wrote them, and the `groups` / `scopes`
  qualifier. `granted_below` is a summary of those rules, not a verdict. The
  mount verdict (`capabilities`) counts ungated rules only (`ACL::capabilities_ungated`):
  a probe is a LIST, which skips a scoped rule's gate, so what only a share or
  group grants is reported as `conditional_capabilities` (T582).
- **Sharing (T588, T591).** `share` is listed with the other capabilities.
  `sharing` is the mount path's verdict: `refused` when a `deny` sharing rule
  covers the whole mount (rules bind root too), else `unrestricted` (root, or
  `admin`), `delegated` (`share`: objects the session does not own too) or
  `owner_only`; `none` when unreachable. `sharing_rules` lists the sharing
  rules (own namespace and ancestors) that can match an item under the mount.
  `unsharable_below` is kept for the GUI type and since T591 means "a `deny`
  sharing rule reaches under the mount"; it no longer reads ACLs. A stored
  policy still naming the retired `unsharable` is named in `warnings`.
- **Sharing checks (T591).** `share_paths` (namespace-qualified, at most 50)
  returns `share_checks`: per path, the lock and rule verdict of the item it
  names (`shareable` `yes` / `no` / `restricted`, `refused_by`, `rules`,
  `ceiling`) and per profile `may_share` with `via` (`root`, `admin`, `share`,
  `owner_only` = only if it owns the item, `none`). `share_violations` lists
  existing shares in the namespaces in scope that a lock or rule would refuse
  now (at most 500, then `share_violations_truncated`); they are never deleted.
- **Refusals.** A session no login would mint (disabled user, machine not
  approved, `require_user_token` for the machine-only login, a policy set holding
  `root`, a namespace the machine's assignment excludes) is reported with
  `refused` and reaches nothing.

### AppRole subject (T580)

`subject_type: "approle"` with `role_name` (and `approle_mount`, default
`approle/`) models the session an AppRole login of that role would get, as one
`approle` profile. It reuses the same reachability, ACL and verdict code as the
userpass path (`finish_report`).

- **Role.** Read from the mount's storage (`role/<name>`) after checking the
  caller may `read` `auth/<mount>role/<name>`. It is read as JSON because
  `bv-kernel` does not depend on `bv-auth-approle`; the fields used are
  `token_policies`, `token_no_default_policy`, `bypass_machine_binding` and
  `bound_machines`. A change to the login's composition in
  `bv-auth-approle/src/path_login.rs` (`login_inner`) must be mirrored in
  `approle_report`.
- **Session.** `token_policies` unioned with the identity app-groups listing the
  role (`GroupKind::App`, in the login namespace; a failure is a 500, not a
  silent fall back as at login), `default` added unless withheld, a `root`
  policy refused. Bound to `login_namespace`, else the role's first assigned
  namespace, else root; the assignment is keyed by `approle/`, as at login.
- **Not modelled.** The credentials decide whether a login succeeds, not what
  its token holds: secret-id environment scopes (`approle_env_*`), source
  address bindings and the FerroGate machine token are not evaluated. A role
  with no bound machine, no bypass, and the server's machine gate on is
  reported as a warning, since no login against it would succeed.
- **Machine.** With `machine_id` the report adds `machine` (FerroGate's own
  machine-only session, as for a user) and `effective`: the role's own policies
  on that machine. An AppRole login does not intersect policies with the machine;
  the token keeps the role's policies and gains `machine_id` / `spiffe_id`, which
  is what lets the machine's namespace assignment widen it. `effective` is
  refused when the machine is not approved, is not in the role's
  `bound_machines`, or the role bypasses machine binding (a machine token is
  then ignored). The machine's environment scope for the role is reported in
  `subject.machine.environments`, not applied.

### SSO subject (T584)

`subject_type: "sso"` with `sso_mount` (an `oidc` or `saml` auth mount),
`username` and optionally `role_name` models the session an OIDC or SAML login
of that principal would get, as one `sso` profile, through the same reachability,
ACL and verdict code (`finish_report`).

- **Principal.** The IdP's own string (an e-mail address, a `sub`), kept exactly:
  not lowercased, since the callbacks key the entity and the namespace assignment
  on the exact name. Padding, control characters and `/` are a 400; `/` would let
  the name address another `sys/sso/users/<method>/<name>` path than the one the
  `read` gate is checked on.
- **Role.** `role_name`, else the role of the principal's most recent login from
  the SSO user directory; with neither (never signed in) a 400. Read as JSON from
  the mount's `role/<name>` because `bv-kernel` depends on neither
  `bv-auth-oidc` nor `bv-auth-saml`; the field used is `policies`.
- **Session.** `merge_sso_policies(role.policies, assigned)` from
  `bv_auth_audit::sso_users` (the function the callbacks use), `default` added by
  `sanitize_policies`, a `root` policy refused. An assigned-policies record that
  cannot be read is a 500, as it refuses the login. Bound to `login_namespace`,
  else the principal's first assigned namespace, else root; the assignment, the
  entity alias and the directory record are keyed by the method's own name
  (`oidc/`, `saml/`), wherever the mount is enabled.
- **No group expansion.** Unlike userpass, FIDO2 and AppRole, the OIDC and SAML
  callbacks do not call `expand_group_policies`; a policy reachable only through
  an identity group is not part of the token, and the report says so as a warning.
- **Not modelled.** The IdP's claims (`bound_claims`, `bound_audiences`) decide
  whether a login succeeds, not what its token holds.
- **Machine (T603).** An optional `machine_id` (and `machine_mount`) adds the
  `machine` and `effective` profiles, as for userpass: FerroGate's
  `login-preview` is called with the SSO principal, its token policies and
  `user_mount` set to the method's own mount (`oidc/`, `saml/`).
- **Authorization.** The caller needs `read` on `sys/sso/users/<method>/<name>`
  (the directory record, which holds the assigned policies) and on
  `auth/<mount>role/<role>`.

### Security

- Sudo-gated (`root_paths: "permission-report"`) for both GET and POST.
- The caller must hold `read` on the user record; the machine preview runs as
  the caller, so it needs sudo on `auth/<mount>v2/machines/*`. A CIDR-bound
  token cannot pass that in-process step (it has no client address) and gets a
  403.
- Scope: the caller's active namespace and its descendants, and only when the
  caller may operate there.
- Read-only. Nothing is written: no entity is created, no login is recorded.
  Listing a namespace's mounts goes through the same registry call
  `sys/internal/ui/mounts` uses.
- The response holds policy names, rule paths and capabilities, namespace and
  mount paths, the user's entity id and the machine's SPIFFE id. No secret
  value, token or credential.
- A holder of `sudo` on this route can read the rules of every policy applied to
  a user they can read. That is deliberate and is why the route is sudo-gated.

### API

See [docs/api.md](../docs/api.md#permission-validator) for the request and
response shapes.

## Current State

| Phase | Scope | Status |
|---|---|---|
| 1 | `sys/permission-report` (GET options, POST report), FerroGate `v2/machines/{id}/login-preview`, shared login composition | Complete |
| 2 | GUI page, Tauri commands `permission_report_options` / `permission_report` | Complete |
| 3 | AppRole subject (T580): `subject_type: "approle"`, `approle_mounts`, optional `machine_id`, GUI subject selector | Complete |
| 4 | SSO subject (T584): `subject_type: "sso"`, `sso_mounts`, directory picker in the GUI | Complete |
| 5 | Sharing verdict (T588): `sharing`, `unsharable_below`, the `share` / `unsharable` capabilities | Complete; `unsharable` retired by phase 6 |
| 6 | Sharing rules and locks (T591): `sharing_rules`, rule-derived `refused` / `unsharable_below`, `share_paths` → `share_checks`, `share_violations`, retired-capability warnings | Complete |
| 7 | MCP tools (T604): opt-in `bv_permission_report` (POST) and `bv_permission_report_options` (GET) for paired assistants, see below | Complete |

**MCP (T604).** A paired assistant reaches the route through two opt-in,
read-only tools ([docs/mcp.md](../docs/mcp.md#validating-a-users-permissions)).
The grant's `path_scope` must cover `sys/permission-report`; the route's own
gates (sudo, `read` on the subject's record) then decide on the MCP token,
which carries the issuing user's policies, in the token's namespace. Only the
subject fields are routed; `share_paths` is not offered. The dispatcher
narrows the answer (`namespace_filter`, `mount_filter`, `profile`), caps it
(`max_mounts` ≤ 200, `max_rules` ≤ 50, 50 warnings, 512 KiB), keeps only the
known top-level keys, reduces `share_violations` to a count, and sanitizes
every string.

- Rust tests: `bv-kernel` `modules::system::permission_report::tests` (user,
  group policies, deny precedence, user+machine intersection, pending and
  unknown machine, FerroGate disabled, namespace policy and binding, machine
  namespace assignment and the combined session's binding (T574), the
  combined session widened only by both assignments (T575), unknown
  user, sudo and read gates; AppRole role and app-group policies, deny
  precedence, machine-gate warning, explicit errors, the role `read` gate, the
  machine and effective sessions with bound, unbound and pending machines (T580);
  SSO role plus assigned policies, no group expansion, a principal without a
  directory record, explicit errors and the directory and role `read` gates (T584);
  the sharing verdict, sharing rules per mount, per-path checks, violations and
  the retired `unsharable` warning (T588, T591))
  and `policy::acl::rules_under_mount_tests`;
  `bv-auth-userpass` `login_token_policies_tests`.
- MCP tests (T604): `bv-mcp` `dispatch_tests::permission_report_*` (routing,
  filters, caps, refusals, scope, ceiling) and
  `catalogue::tests::permission_report_tools_*`; end to end through the MCP
  endpoint, `bastion_vault`
  `test_mcp_permission_report_follows_the_issuers_policies`.
- GUI test: `gui/src/routes/PermissionValidatorPage.test.tsx`.

### What Is Not Yet Implemented

- Only userpass users (password or FIDO2 logins), AppRole roles and OIDC/SAML
  principals. Certificate principals derive policies differently and are refused
  with a 400.
- Group- and scope-qualified rules are listed with their qualifier and marked
  `conditional`; their outcome depends on the target object (asset-group
  membership, owner, shares) and is not resolved per object.
- Sentinel/EGP policies, token TTLs, CIDR bindings and per-request parameter
  constraints are not modelled.
- Header-scoped (`global`) mounts are evaluated as a request with no namespace
  header, so a rule templated on `{{request.namespace}}` is dropped there, as
  the pipeline drops it for such a request; a client that sends the header
  would see it resolve.
- The machine picker uses the GUI's existing FerroGate machine list, which reads
  `auth/ferrogate/` only.
- The machine-only session is modelled as a login naming no namespace; a
  machine login that names one explicitly is not modelled.
- Not exercised against a live server or a real FerroGate deployment.

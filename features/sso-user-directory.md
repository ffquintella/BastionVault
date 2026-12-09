# Feature: SSO User Directory

## Summary

Every successful OIDC or SAML login upserts one passwordless record for the
principal the login was decided for. The GUI's **Users** page lists those
records on an **SSO Users** tab, beside the userpass accounts, so an operator
can see who has signed in through an identity provider, set the namespaces
each may sign in to, set a contact e-mail, add policies on top of the SSO
role's, and share resources with them.

## Current State

**Phase 1 (T555) — done with caveats.** Store, login wiring, `v2/sys/sso/users`
routes, GUI tab and tests landed together. Not yet exercised against a live
IdP: the login side is proven by unit tests of the record each callback builds
and by whole-vault route tests that seed the record the callback writes.
Remaining gaps are listed under "Not implemented".

**Phase 2 (T571) — done with caveats.** Admin-assigned per-user policies:
stored on the record (format version 2), set through the same
`v2/sys/sso/users/{mount}/{name}` write, merged with the role's at each OIDC
and SAML login and re-checked at renewal. GUI: a policy picker in the Edit SSO
User dialog and an "Extra policies" column; the same picker replaces the
comma-separated Policies field of the Edit SSO Provider dialog. Proven by
store, route and whole-vault renewal tests (the renew handlers run through the
router); the login half is the shared `sso_token_policies` the callbacks call,
tested through the real barrier, not through a live IdP.

**Phase 3 (T590) — done with caveats.** The record (format version 3) also
carries the user's second factor: `mfa_required`, an admin-bound TOTP key and
the security keys the user enrolled. A login of a user who must use MFA gets
no token until one is verified. Design, API and caveats: features/sso-mfa.md.

| Phase | Scope | Status |
|---|---|---|
| 1 (T555) | Directory record, login wiring, `v2/sys/sso/users`, Users → SSO Users tab | Done with caveats |
| 2 (T571) | Admin-assigned per-user policies, login merge, renewal check, policy picker | Done with caveats |
| 3 (T590) | Per-user second factor (TOTP, FIDO2) after the IdP login — spec in features/sso-mfa.md | Done with caveats |

## Motivation

An OIDC or SAML user had no presence in BastionVault until an admin knew their
exact principal name: they did not appear on the Users page, and — because the
SSO callbacks issued tokens without an `entity_id` — a share granted to them
never applied. An operator who saw `felipe.quintella@fgv.br` sign in had no way
to find that user, restrict their namespaces or share a resource with them.

## Design

### Record and storage

`crates/bv-auth-audit/src/sso_users.rs` (the crate both SSO backends and the
kernel already depend on, so no new dependency edge):

| Key | Value |
|---|---|
| `sys/sso-users/<hex(mount)>-<hex(username)>` | `SsoUserRecord` JSON, barrier-encrypted |

Hex keys map any principal name an IdP can produce (an e-mail address, a NameID
URI, a name containing `/`) to one flat storage key; hex digits never contain
`-`, so the separator cannot be forged. Fields: `version`, `username`, `mount`
(`oidc/` or `saml/`, the same key `NsAssignmentStore` and the entity alias
use), `auth_method`, `role`, `subject`, `email`, `email_source`
(`none`/`idp`/`admin`), `first_login`, `last_login`, `login_count`,
`policies` (T571), `mfa_required`, `totp_mount`, `totp_key`,
`fido2_credentials`, `totp_used` (T590, features/sso-mfa.md).

Persisted format: `version` 3 (1 was T555; 2 added `policies`; 3 added the
second factor). Every field after `username` and `mount` is
`#[serde(default)]`, so an older record reads with no policies and no second
factor and is rewritten as version 3 by the next login or edit. A record whose `version` is newer than the running build is read but
never overwritten (an older binary would drop fields it does not know); the
login still succeeds and the refusal is logged. That is also what protects an
assignment during a rolling upgrade: a T555 build refuses to rewrite a
version-2 record instead of dropping its `policies`.

### Login path

After `enforce_login_assignment` has accepted the login, each callback:

1. resolves or creates the principal's identity entity
   (`ensure_sso_entity`: `IdentityService::entity_id_for_alias`, then the
   namespace `max_entities` check, then `ensure_entity_id`) and stamps
   `entity_id` on the token — the key shares and owner-scoped rules use;
2. upserts the directory record (`record_sso_login`).

Before both, and before building the token, the callback reads the
principal's assigned policies (`sso_token_policies`, T571; see Policies).
That read can refuse the login; the two steps above cannot. Whether the login
succeeds is otherwise unchanged: the IdP's signed answer, the role, `bound_*`
checks and the namespace assignment decide it, as before. A storage failure is logged at `ERROR` (target `sso`, mount and error
only — no principal name, no claim, no token). An exhausted `max_entities`
quota issues the token without `entity_id` (a `WARN`) instead of refusing, so
the quota cannot become an authentication decision for SSO principals.

E-mail: OIDC takes the standard `email` claim unless `email_verified` is
false; SAML takes the role's `email` mapping, then a well-known attribute
(`email`, `mail`, `emailaddress`, the `urn:oid:0.9.2342.19200300.100.1.3` and
WS-Federation URIs), then an `emailAddress`-format NameID. An address an admin
set is never overwritten by a login.

An empty name, the `(unknown)` placeholder, a name with surrounding whitespace
or control characters, or one longer than 512 bytes never becomes a record.
When an existing record's `subject` differs from the login's, a `security`
`WARN` names the mount only: the IdP re-keyed the user or the role's
`user_claim` is not unique.

### API

`v2` only, root namespace only (a namespace header is refused with `400`),
plain ACL like `auth/<mount>/users-info`. See `docs/api.md` § SSO User
Directory.

| Path | Ops |
|---|---|
| `sys/sso/users` | `list`, `read`: `{ keys, records, total }` |
| `sys/sso/users/{oidc\|saml}/{name}` | `read`; `update` (`email` and/or `policies`, existing records only); `delete` |

Namespace access reuses `sys/identity/ns-assignment/{mount}/{name}`; no second
mechanism. `DELETE` removes the record and its assigned policies: the
assignment (removing it would widen where the principal may sign in) and the
entity (shares stay attached) are kept. Admin edits and removals are written
to the user-audit trail (`sso user: email`, `sso user: policies=a,b`; never the
e-mail value).

### GUI

`gui/src/routes/UsersPage.tsx` gains two tabs: **Users** (the userpass list and
Account Security card, unchanged) and **SSO Users**
(`gui/src/components/users/SsoUsersTab.tsx`, loaded only when opened). Rows
show an `SSO` badge, provider and role, e-mail and last login; there is no
password or FIDO2 control; an "Extra policies" column shows the assigned
policies. The edit dialog shows provider, subject and login times, the shared
namespace chips (`NamespaceAccessSelector`, also used by the userpass
dialogs), the extra policies and the e-mail. If the current assignment cannot
be read the dialog says so and does not write one — an empty write would clear
it. Save sends only the fields that changed.

Policies are picked with `gui/src/components/ui/PolicyPicker.tsx`, shared with
the Edit SSO Provider dialog's role Policies field: chips, suggestions from
`list_policies` (never `root`), arrow/Enter/Escape/Backspace keys. A typed
name that is not an existing policy is flagged and disables Save; a saved name
whose policy has since been deleted stays, flagged, until removed. If the
policy list cannot be loaded the picker says so and accepts nothing (no
free-text fallback); the selection already there is kept. The provider dialog
keeps its at-least-one-policy rule.

### Policies

A token issued by an OIDC or SAML login carries the role's policies plus the
policies an admin assigned to that principal's record (T571):
`merge_sso_policies(role, assigned)` — the role's in order, then each assigned
name the role does not already list. The token store then lowercases,
deduplicates and adds `default` as for any login.

- **Validation.** `normalize_sso_policies`: trimmed, ASCII-lowercased, sorted,
  deduplicated; refused (never dropped) for an empty entry, a name outside
  `[a-z0-9_.-]` or over 128 bytes, more than 64 names, and `root`. The token
  store refuses `root` from any auth method anyway; this refuses it at write
  time instead of at the user's next login. Existence is not checked, as for
  role policies: names resolve in the token's namespace, and an unresolvable
  one grants nothing and is logged by ACL resolution.
- **Failure.** The read happens right after the namespace assignment is
  enforced and before the entity or record is touched. A record that cannot
  be read, does not decode, or carries a name that no longer validates refuses
  the login with an error naming the mount only (and an `ERROR` on target
  `sso`), instead of issuing a token without the assignment. `DELETE` on the
  record (it works on an undecodable record) clears that state.
- **Existing tokens.** Not changed retroactively. Renewal recomputes the
  expected set (role's plus currently assigned, keyed by the token's
  `username` metadata) and refuses a token whose policies differ — the same
  rule that already refused renewal after a role's policies changed. So an
  assignment change, including removing it or deleting the record, takes
  effect at the next login and ends renewal of tokens that carried the old set.
- **Authorization.** `update` on `sys/sso/users/*` now grants policies, like
  `update` on an auth role or a userpass user. The route had not shipped in a
  release when this was added, so no existing grant silently widened.
- **Key.** The assignment is keyed like the namespace assignment and the
  entity alias: `(oidc/|saml/, principal name)`. A role whose `user_claim` (or
  SAML `username` mapping) is not unique would hand one principal's policies
  to another — the existing subject-mismatch `security` WARN is the signal.

Identity-group policy expansion is still not applied on OIDC/SAML logins (it
is on userpass); adding it changes the authorization of every SSO token, so it
is a separate decision.

## Not implemented

- Group-derived policies for SSO users (see Policies).
- A grant ceiling for assigned policies (refusing names the caller does not
  hold, as `auth/token/create` does); `update` on `sys/sso/users/*` can assign
  any non-root policy.
- Assigning policies before a principal's first login (no record yet).
- The GUI picker lists the policies visible to the GUI's current namespace; a
  policy that exists only in a child namespace cannot be picked there.
- Pre-registering an SSO user before their first login; writes edit existing
  records only.
- Pagination of `sys/sso/users`; the listing is one bulk read.
- Per-mount keys: both backends stamp the literal `oidc/` / `saml/` as
  `mount_path`, so two OIDC mounts share one key space, exactly as their
  namespace assignments already do.
- Since T590 every read-modify-write of a record holds a per-record storage
  lock, so concurrent logins no longer undercount `login_count`.

## Key Reference Files

- `crates/bv-auth-audit/src/sso_users.rs` — store, `SsoLogin`, `ensure_sso_entity`, `normalize_sso_policies`, `sso_token_policies`
- `crates/bv-auth-oidc/src/path_callback.rs`, `crates/bv-auth-saml/src/path_callback.rs` — login wiring
- `crates/bv-kernel/src/modules/system/sso_users.rs` — `sys/sso/users` handlers and route tests
- `crates/bv-server/src/sys.rs`, `crates/bv-server/src/sys/routes.rs` — `/v2/sys/sso/users` shims
- `gui/src/components/users/SsoUsersTab.tsx`, `gui/src-tauri/src/commands/users.rs` — GUI
- `gui/src/components/ui/PolicyPicker.tsx` — the policy picker (also in `SsoProviderModal`, `gui/src/routes/SettingsPage.tsx`)

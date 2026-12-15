# Feature: SSO Second Factor (TOTP and FIDO2 after an OIDC/SAML login)

## Summary

An administrator can require a second factor for an individual SSO user
(Users → SSO Users → Edit → Multi-factor). An OIDC or SAML login of that user
then gets no vault token when the identity provider accepts it: the vault
parks the fully prepared login and answers with a short-lived, single-use
`mfa_token`. Only a verified TOTP code (an admin-bound key in a TOTP engine)
or a FIDO2 assertion (a security key the user enrolled) releases it, and the
token is then issued through the normal login path. A user who must use MFA
and has no factor may only enroll a security key, and must then still sign
with it.

## Current State

**Phase 1 (T590) — done with caveats.** Record v3, the shared
`bv-auth-sso-mfa` crate, the OIDC and SAML wiring, the `v2/mfa/*` paths on
every SSO mount, the admin fields on `v2/sys/sso/users/{mount}/{name}`, the
GUI dialog section and login second step, and a CLI hint landed together.
Proven by store tests, flow tests on in-memory storage with a stub TOTP
engine and an Ed25519 software authenticator, router-driven route tests and
an end-to-end test that parks a login the way the OIDC callback does and
releases it through the real router with a code from a real TOTP engine (then
renews the token). Not exercised against a live IdP or a hardware key, and
`make test-release` (authn change) was not run.

| Phase | Scope | Status |
|---|---|---|
| 1 (T590) | Pending login, TOTP + FIDO2 + first-key enrollment, admin fields, GUI, CLI hint | Done with caveats |

## Design

### Where the gate sits

Both callbacks run every existing check (ID-token / assertion verification,
role bindings, namespace binding and assignment, assigned policies, identity
entity) and build the final `Auth` exactly as before, then hand it to
`bv_auth_sso_mfa::hold_or_issue`. That reads the principal's settings from the
SSO user directory (`SsoUserStore::mfa_settings`):

* not required (no record, an old record, or the switch off) → the `Auth` is
  returned and the token issued as before; the directory login is recorded
  here, as before;
* required → the `Auth` is stored as a pending login and the reply is
  `{mfa_required: true, mfa_token, factors, needs_enrollment, expires_in, username}`.

The directory login (`record_sso_login`) is recorded only when a token is
issued. The callback's login-audit entry is skipped for a held login; the
`v2/mfa/*` step that ends it records success or failure (`method=totp|fido2`,
`stage=mfa`), never the code, assertion or `mfa_token`.

### Factors offered

| Settings | `factors` | `needs_enrollment` |
|---|---|---|
| TOTP bound, engine loaded | `totp` | false |
| keys enrolled, mount has a relying party | `fido2` | false |
| both | `fido2`, `totp` | false |
| nothing bound or enrolled, relying party set | `[]` | true |
| nothing bound or enrolled, no relying party | login refused | — |
| something configured, none verifiable (engine missing, no relying party) | login refused | — |

Something configured that cannot be verified is never skipped. Enrollment is
open only while the user has no factor at all, so a missing TOTP engine can
never turn into "enroll your own key instead".

### Pending login

Stored in the SSO mount's own view under `mfa/pending/<sha256(domain ‖ id)>`;
the id (`bvmfa_` + 64 hex digits, 256 bits from the thread CSPRNG) is returned
once and stored nowhere. It is not a vault token: the token store never sees
it and only the `v2/mfa/*` handlers read the prefix. Format version 1,
`#[serde(default)]` fields, a newer version is refused. Contents: mount label,
principal, created/expires (300 s), failed-attempt count, the prepared `Auth`
fields (display name, policies, metadata incl. the namespace binding and
`entity_id`, TTL, max TTL, renewable, period, explicit max TTL, bound CIDRs —
not `Auth` itself, whose `Lease` does not serialize `max_ttl`), the directory
login to record, and the outstanding FIDO2 assertion / enrollment challenge.

Every step holds a per-pending-login storage lock (cluster-wide on hiqlite
and MySQL), so parallel guesses see one attempt count. A wrong factor is
counted; the fifth deletes the pending login. A FIDO2 counter regression
deletes it at once. An expired one is deleted when touched; expired ones are
also swept (up to 256) whenever a new one is created. Success deletes it
before the `Auth` is returned (single use).

### Paths (each SSO mount, `auth/<mount>/…`; v2 only)

| Path | Body | Auth |
|---|---|---|
| `v2/mfa/totp` | `mfa_token`, `code` | unauth |
| `v2/mfa/fido2/begin` | `mfa_token` → `{publicKey, rp_id, rp_origin, rp_name}` | unauth |
| `v2/mfa/fido2/complete` | `mfa_token`, `credential` (assertion JSON) | unauth |
| `v2/mfa/fido2/register/begin` | `mfa_token`, only when `needs_enrollment` | unauth |
| `v2/mfa/fido2/register/complete` | `mfa_token`, `credential` (attestation JSON), `label` | unauth |
| `v2/mfa/admin/register/begin` | `username` → `{publicKey, rp_id, rp_origin, rp_name}`; an existing user, any MFA state (T601) | ACL (admin) |
| `v2/mfa/admin/register/complete` | `username`, `credential` (attestation JSON), `label` | ACL (admin) |
| `v2/mfa/config` | `rp_id`, `rp_origin`, `rp_name` (read/write/delete) | ACL (admin) |

A token issued by a factor path is minted by the token store like the
callback's (display name `oidc-<name>` / `saml-<name>`) and renews through
the backend's own renew handler, which re-checks the policies as before.

### Verification

* TOTP: `VaultCtx::totp_mfa()` (the TOTP engine's shared, constant-time
  verifier, as userpass uses). The binding is a root-relative mount path and
  key name. Replay: an accepted code's salted digest is remembered on the
  directory record for 15 minutes under the record lock, so the same code
  cannot release a second login (across mounts too). A misconfiguration
  (no mount, no key) refuses without counting.
* FIDO2: `bv_auth_fido2::rp` (the in-tree relying party). Challenges are
  single use (cleared before the response is examined); the new signature
  counter is written against the key as stored now, under the record lock,
  and never goes back. The relying party is per mount (`v2/mfa/config`,
  stored at `mfa/config`), validated like the userpass one. The challenge
  reply names `rp_id` / `rp_origin` so a native client hashes the right
  origin.

### Record v3 (`sys/sso-users/…`, `bv-auth-audit`)

New `#[serde(default)]` fields: `mfa_required`, `totp_mount`, `totp_key`,
`fido2_credentials` (`id`, `label`, `created`, `last_used`, and `passkey`: the
relying party's own `Passkey` JSON, opaque to this crate, which sits below
the FIDO2 crate), `totp_used` (replay digests). Read-old/write-new: a v1/v2
record reads as "MFA not required" (unchanged logins) and is rewritten as v3
by the next login or edit; a v2 build refuses to overwrite a v3 record.
Every read-modify-write of a record (login refresh, admin edit, enrollment,
counter update, replay mark) now holds a per-record storage lock, so a
login's refresh can no longer drop an admin's edit. An unreadable record, or
a stored binding that no longer validates, refuses the login.

Keys are stored in the record rather than a separate store so that removing
the directory record removes them with the requirement, and so the counter,
the replay guard and the admin edit share one lock.

### Admin API (`v2/sys/sso/users/{mount}/{name}`)

The existing write takes `mfa_required` (bool), `totp_mount` + `totp_key`
(a pair; both `""` clear; validated) and `revoke_fido2` (ids; an unknown id
is a 400). Same `update` capability and root-namespace rule as before. A read
or list returns `mfa_required`, `totp_mount`, `totp_key` and, per key, `id`,
`label`, `created`, `last_used` — never the public key, counter or replay
digests. Like the rest of the record, settings apply from the next login and
only to principals that have logged in once.

### GUI and CLI

* Edit SSO User dialog: a Multi-factor section — "Require MFA" switch, TOTP
  mount/key (refused unless both or neither), the enrolled keys with Revoke
  (applied on Save).
* Login page: when `oidc_login_complete` returns an MFA challenge, a second
  step offers "Use security key" and/or an authenticator code, or "Register
  security key" first when `needs_enrollment`. The Tauri commands
  `sso_mfa_totp`, `sso_mfa_fido2` and `sso_mfa_enroll` run the native CTAP
  ceremonies with the relying party from the mount's reply. The SSO test
  sign-in reports a held login as a warning step and mints nothing.
* CLI: `bvault login` explains a held login (factors and the next command)
  instead of reporting a missing token as a bug. The CLI has no OIDC/SAML
  login method; `bvault write auth/<mount>/v2/mfa/totp mfa_token=… code=…`
  finishes a TOTP hold.

## Security notes

* First-key enrollment is trust on first use: whoever completes the IdP login
  of a user who must use MFA and has no factor can enroll their key. Bind a
  TOTP key, or have the user enroll right after the switch is turned on, and
  review the keys listed in the dialog.
* Mixed-version clusters: a node older than this release ignores
  `mfa_required` and issues tokens without a second factor. Turn the switch
  on only once every node is upgraded.
* An attacker who holds the user's IdP session can make unlimited pending
  logins, each allowing five TOTP guesses; the IdP login per attempt is the
  rate limit. There is no per-principal lockout.
* Removing a user's directory record removes the requirement and their keys
  (the next login recreates an empty record), as it already removed their
  assigned policies.

## Not implemented

* Setting MFA before a principal's first login (no record yet), as for
  policies.
* GUI fields for the mount's relying party (`v2/mfa/config`); set it through
  the API or CLI. SAML sign-in from the desktop app (it has none).
* A per-principal failure lockout across pending logins.
* A CLI TOTP prompt for SSO logins (the CLI has no SSO login method).
* Users enrolling or replacing keys outside a login.

## Key Reference Files

| File | Role |
|---|---|
| `crates/bv-auth-sso-mfa/src/{flow,pending,paths,config}.rs` | Gate, pending login, routes, relying party |
| `crates/bv-auth-audit/src/sso_users.rs` | Record v3, settings, record lock, enrollment, counter, replay guard |
| `crates/bv-auth-oidc/src/path_callback.rs`, `crates/bv-auth-saml/src/path_callback.rs` | Callers of `hold_or_issue` |
| `crates/bv-kernel/src/modules/system/sso_users.rs` | Admin fields on `sys/sso/users` |
| `gui/src/components/SsoMfaStep.tsx`, `gui/src/components/users/SsoUsersTab.tsx` | Login second step, dialog section |
| `gui/src-tauri/src/commands/sso_mfa.rs` | GUI factor commands |

# Feature: Third Party Sharing

## Summary

Let an operator hand a **secret** to a person who has no account in the vault
(a contractor, a vendor, a customer) without creating an identity for them and
without sending the secret over e-mail or chat.

Two pieces:

1. **The vault side** (a new Tier 3 engine, `bv-engine-third-party`, mounted at
   `v2/third-party/`): creates a *share grant* for one item, with a use limit
   and an expiry, and emits a **share token**.
2. **The Share Viewer** (`bv-share-viewer`, a separate binary shipped as its own
   container, installed on a machine the operator picks, typically in a DMZ).
   The recipient opens the token in the viewer, registers an 8-digit **PIN**,
   and reveals the secret. The viewer is the only thing the third party ever
   talks to; the vault is never exposed to them.

The share token is **signed by the vault and encrypted to the viewer's public
key**, so only that viewer can read it and only the vault can have issued it.

## Decisions taken from the request

| Rule | Value |
|---|---|
| Max accesses per grant | 1 to **100**, default **1** |
| Max lifetime per grant | up to **30 days**, default **1 day** |
| Which limit wins | Whichever is hit first; both are always set |
| Recipient PIN | exactly **8 digits**, chosen by the recipient at first open, required for every later access |
| Static password | allowed, but the creation UI/API shows a warning that dynamic credentials are safer, and requires an explicit acknowledgement |
| Dynamic password | supported, minted per access through the dynamic-secrets framework |
| Viewer | its own container, its own key pair, pinned by the vault |

"Access" means one **reveal** of the secret, not a page load. Opening the page,
setting the PIN and failing a PIN attempt never consume an access.

## Research: what the field recommends

Done 2026-12-21. The sources are mostly product documentation and secondary
summaries; no standards body publishes a "share a secret with an outsider"
guide, so each row says what we took and what is our own judgement.

| Finding | Source | What we do with it |
|---|---|---|
| Shortest practical expiry; offer burn-before-read | [Onetime Secret security docs](https://docs.onetimesecret.com/en/security-best-practices) | Default 1 day / 1 use; sender can revoke at any time |
| Burn only on an explicit **POST** "Reveal", so link previews and crawlers (GET) cannot consume it | [burnote FAQ](https://osmicro.com.au/burnote/faq.html) | Reveal is POST-only; GET renders no secret and consumes nothing |
| Put the key/token in the URL **fragment** so it never reaches server logs | same family of tools | Token delivered as `https://viewer/s#<token>`; the page posts it in a body |
| Expired, burned and unknown links return the same response (no oracle) | Onetime Secret docs | One uniform `410` for invalid / expired / exhausted / revoked |
| Send link and passphrase over different channels | Onetime Secret docs | PIN is chosen by the recipient and never travels; sender may add an out-of-band claim code (Phase 1) |
| Prefer dynamic, per-session, short-TTL credentials; static ones force a leak window | [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) (via secondary summaries; verify the primary page) | Dynamic is the recommended mode; static needs an acknowledgement |
| For third parties prefer delegated, scoped access over handing over a long-lived key | [AWS Well-Architected SEC02-BP03](https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/sec_identities_secrets.html) | Same: warn on static, mint dynamic |
| Lockout threshold of 5 to 10 failures; escalating delay; an attacker can abuse lockout for denial of service | [OWASP WSTG weak lock-out](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/03-Testing_for_Weak_Lock_Out_Mechanism) | Per-grant lockout (below); the lock is on the grant, not on the recipient's IP alone |
| A low-entropy PIN is only as strong as the attempt counter, and a counter that can be rolled back is a bypass | [Android rate limiting](https://source.android.com/docs/security/features/authentication/rate-limiting); Windows Hello PIN paper on arXiv | The counter is persisted and fsynced **before** the comparison and lives in the viewer's authenticated store; the vault holds a second, authoritative count |
| HPKE-style encryption to a single recipient key, with the header bound as AAD | [IETF HPKE in JWE draft](https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-encrypt-22) (still a draft) | Same shape using `bv_crypto` (ML-KEM-768 + AEAD), grant header bound as AAD. We do not use JOSE. |

Not found, and decided by us: sign-then-encrypt versus encrypt-then-sign for
this token. See "Token format".

## Threat model

| Threat | Answer |
|---|---|
| Token intercepted in transit (e-mail, chat) | Encrypted to the viewer, so useless elsewhere. Still a bearer: the interceptor who reaches the viewer **before** the recipient can set the PIN first. Mitigated by the activation alert to the sender, the short default window and the optional claim code (Phase 1). Stated openly, not hidden. |
| Recipient forwards token | Same as above after activation: the PIN is required. |
| PIN guessing (10^8 values) | Lockout and a hard burn, below. Memory-hard hash. |
| Compromised viewer host | It holds no standing secret: in online mode (default) it gets a payload only at reveal time, for a live grant, and the vault counts. Blast radius is the grants being revealed while it is compromised, plus its own key until revoked. |
| Rogue viewer asks for someone else's grant | The vault releases a payload only to the viewer named inside the signed grant, over mTLS, with a per-reveal proof. |
| Replay of an old token | Grant id, use counter, expiry and nonce, enforced by the vault. |
| Token re-encrypted to another viewer | The viewer id is inside the **signed** body. |
| Secret in logs, browser history, referrers | Fragment delivery, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, no secret in any URL, redaction in the viewer's logger. |
| Crawler or preview bot consumes the grant | Reveal is POST with a per-page nonce. |
| Sender wants to withdraw | `revoke` on the vault; honoured at the next reveal and pushed to the viewer's revocation list. |
| Viewer cannot reach the vault | Fails closed: no reveal. Offline mode is a later, opt-in, weaker phase. |

## Design

### Actors and trust

```
operator (GUI/CLI) --creates grant--> VAULT --emits token--> operator hands token to recipient
recipient --token + PIN--> VIEWER --mTLS redeem (online mode)--> VAULT
```

The recipient never reaches the vault. The viewer reaches the vault outbound
only, over mTLS, so the vault needs no inbound hole toward the DMZ.

### Viewer enrollment

1. First start: the viewer generates its key pair (ML-KEM-768 for receiving
   tokens, ML-DSA-65 for signing its redeem requests) and prints the
   **fingerprint**. The private keys never leave it and are stored encrypted
   under a key supplied by the operator at start (environment secret, file or
   unseal-style prompt).
2. The operator registers it in the vault (`v2/third-party/viewers/<name>`)
   with its public keys and the **fingerprint, which the operator confirms
   out of band**. The vault pins it. A separate enrollment token (single use,
   short TTL) authorises the viewer's first mTLS credential.
3. The viewer pins the vault's grant-signing public key. Rotation of either side
   is explicit and audited; a grant names the viewer key epoch it was sealed to.

### Token format

`sign-then-encrypt`, with the viewer binding inside the signature:

1. **Body** (CBOR, versioned): `v`, `grant_id`, `viewer_id` + key epoch, `kind`
   (`static` | `dynamic`), `max_uses`, `not_after`, `created_at`, `nonce`,
   a **reference** to the item (never the secret in online mode), a display
   label chosen by the sender.
2. **Signature**: ML-DSA-65 by the vault over the body. Because the viewer id is
   inside the signed bytes, a token cannot be re-wrapped for another viewer.
3. **Encryption**: ML-KEM-768 encapsulation to the viewer key, then AEAD from
   `bv_crypto`, with the grant id, version and viewer id as AAD.

Size is several KB (an ML-DSA-65 signature alone is 3,309 bytes), so the token
is offered as a link with the token in the fragment **and** as a downloadable
`.bvshare` file. The format is versioned from day one; the viewer refuses an
unknown version.

Online mode (default, Phase 1) carries **no secret** in the token. That is a
deliberate departure from "the token carries the secret": it is the only way the
vault can be the authority on counts, revocation, and dynamic minting.
**Offline mode** (payload inside the token, viewer-enforced counters, static
only, decided as a second mode on 2026-12-21) is Phase 5. It is opt-in per
viewer **and** per grant, the creation dialog states that counts and revocation
are best-effort on a compromised or cloned viewer, and sharing rules may
forbid it. Online stays the default. Built in T615; see "Phase 5 as built".

### Lifecycle of a grant

| State | Meaning |
|---|---|
| `issued` | token emitted, not yet opened |
| `activated` | recipient set the PIN; sender is notified |
| `active` | at least one reveal done, uses left, not expired |
| `exhausted` / `expired` / `revoked` / `locked` | terminal; the viewer answers `410` for all of them |
| `released` | offline grant only (T615): the secret left in the token; the vault sees no use, only `revoked` or `expired` follow |

Flow at the viewer:

1. Recipient opens the link. The viewer decrypts and verifies the token, and
   checks viewer id, expiry and its local revocation list. Anything wrong: `410`.
2. First time: the recipient chooses an **8-digit PIN** (twice). Weak PINs
   (all one digit, ascending/descending runs, `00000000`) are refused. The viewer
   stores a memory-hard hash (Argon2id, already in the workspace) with a
   per-grant salt and a viewer-side pepper. The vault is told `activated`.
3. Every later visit needs token **and** PIN.
4. "Reveal" (POST) → the viewer redeems at the vault: the vault checks the grant
   is live, increments the use counter **atomically**, and returns the payload
   (or mints a dynamic credential, see below). The viewer shows it once, hides
   it after a timeout, never persists it, and never logs it.
5. Use counter reaches `max_uses` or time runs out: terminal. For a dynamic
   grant the lease is revoked at that point, not only on its own TTL.

### PIN protection

- 5 consecutive failures: exponential delay (30 s doubling, cap 15 min).
- 10 total failures: the grant becomes `locked`, permanently. The sender must
  issue a new one. This is the price of an 8-digit secret; the denial of
  service this allows only affects that one grant.
- The counter is written and synced **before** the hash comparison, and the
  vault keeps its own failure count reported by the viewer, so wiping the
  viewer's disk does not reset the budget.
- A per-IP limit on the viewer comes on top, never in place of the above.
- Identical wrong PINs in a row count once (duplicate-guess detection), so a
  fat-fingered retry is not punished twice.

### Static versus dynamic passwords

| | Static | Dynamic |
|---|---|---|
| What is shared | the stored value (a KV field/version or a resource account's secret) | a fresh credential minted at each reveal through the dynamic-secrets framework ([dynamic-secrets.md](dynamic-secrets.md)) |
| After the grant ends | still valid, forever, until someone rotates it | the lease is revoked; the credential dies with the grant |
| Warning | creation shows: **"Static passwords stay valid after this share ends and cannot be taken back. Dynamic credentials are safer: they are created for this share and revoked when it ends."** The API requires `acknowledge_static_risk=true`, and the acknowledgement is audited. | none |
| TTL of the minted credential | n/a | `min(role TTL, remaining grant time)`; renewals capped at the role max_ttl cut to the same time |

The GUI preselects dynamic whenever the item has a dynamic role available, and
offers a one-click rotation reminder for static shares (rotate the secret after
the grant ends, tracked as a reminder, not done silently). A sharing rule
([sharing-rules.md](sharing-rules.md)) may forbid static sharing for a path, or
cap `max_uses` / TTL below the global limits; those rules bind everyone,
including the owner, as they do today.

### What can be shared in v1

Two kinds of grant (decided 2026-12-21):

- **`reveal`** (Phases 1 to 4): (a) a KV secret field or version, (b) the
  account secret of a resource, (c) a dynamic credential from a dynamic-secrets
  role. The recipient sees the secret.
- **`connect`** (Phase 6): the recipient opens a **brokered session** to a
  resource (SSH, RDP, web) through the viewer. The credential is injected
  server-side and **never reaches the recipient**, the same exposure level as
  the isolated sessions in [mcp-brokered-sessions.md](mcp-brokered-sessions.md)
  and [resource-connect.md](resource-connect.md). The grant's limits then count
  **sessions** (1 to 100) and the expiry also caps session length; revocation
  or expiry terminates a live session. The viewer needs network reach to the
  target, so a connect grant also names the egress the viewer may use. A
  recording is mandatory and stored in the vault. Details are settled in the
  Phase 6 design pass, because they depend on how Rustion and the existing
  session broker are reused.

### Authorization

A new ACL capability `share-external` on the item, separate from `share` (which
shares with identities): an operator able to share with a colleague may not
publish to the outside. Item locks and sharing rules apply first, exactly as in
S126. Revoking and listing are never refused by a lock.

### API (all `v2/`)

| Path | Purpose |
|---|---|
| `v2/third-party/viewers/<name>` | register, read, rotate, disable a viewer |
| `v2/third-party/grants` (POST) | create a grant, returns the token **once**; optional `delivery` plan: recipient e-mail and phone, locale, the second-factor channel |
| `v2/third-party/grants/<id>/resend` | resend the access message or the second factor (capped) |
| `v2/sys/notifications/rest-channels/<name>` | administer REST delivery endpoints (sudo); secrets write-only |
| `v2/third-party/grants/<id>` | read state and use count, revoke |
| `v2/third-party/grants` (LIST) | list by owner / state |
| `v2/third-party/redeem` | viewer-only (mTLS + signed request): activate, reveal, report failure |
| `v2/third-party/revocations` | viewer-only: revocation list since a cursor |

The viewer's own HTTP surface is just: `GET /s` (static page), `POST /s/open`,
`POST /s/pin`, `POST /s/reveal`, `GET /healthz`. Nothing else.

### Storage (persisted formats)

Grant records, viewer records and counters are versioned from the first
version, under the engine's barrier-encrypted mount storage. Only the grant
**metadata** is stored; in online mode no payload is stored at all. The viewer
keeps a small authenticated local store (grant id → PIN hash, failure counter,
state), written with an fsync and a HMAC so truncation is detected and fails
closed.

### Delivery: e-mail for the token, SMS/WhatsApp for the second factor

The vault delivers the share itself, over **two different channels**, so that
one intercepted message is never enough.

| Message | Carries | Channel |
|---|---|---|
| **Access message** | the share link (token in the fragment), the `.bvshare` file, the sender's label, the expiry and use limit, the viewer address | **e-mail** |
| **Second factor** | the **claim code** (6 to 8 digits, generated by the vault, shown to nobody else) | **SMS or WhatsApp**, through a configurable REST call |

The 8-digit PIN stays what it was: chosen by the recipient, never sent by
anyone. The claim code is the *second factor*: the viewer asks for it before it
accepts a PIN, so someone who intercepts only the e-mail cannot activate the
grant. The two messages must go through **different channels**; the vault
refuses a delivery plan that sends both over e-mail. When the second factor is
not used, the creation dialog says that the e-mail alone is a bearer.

**Reuse.** E-mail goes through the existing notifications delivery engine and
the reference `bastion-plugin-email` channel (SMTP or Office 365), see
[notifications.md](notifications.md). No new mail client. The new piece in that
engine is a **generic REST channel**.

#### Generic REST channel (configured in the GUI)

The vault ships no SMS or WhatsApp client. An administrator configures one or
more **REST delivery endpoints** (Settings → Notification channels), and the
vault makes an outbound call to them with the parameters the provider needs.

| Field | Notes |
|---|---|
| Name, kind (`sms`, `whatsapp`, `other`) | what a share picks from a list |
| URL | HTTPS only; no redirects followed |
| Method | `POST` (default), `PUT`, `GET` |
| Headers | values may reference a **barrier-encrypted secret** (API key, bearer token); never shown again after saving |
| Body template | JSON or form; placeholders below |
| Success rule | accepted status codes; optional JSON-pointer check on the response |
| Timeout, retry | short timeout; a bounded retry that sends an **idempotency key**, so a retry cannot double-send a code |
| Allowed hosts | the administrator's allow-list; the call is refused outside it |

Placeholders: `{{recipient.phone}}`, `{{recipient.email}}`, `{{message}}`
(already rendered in the recipient's language), `{{code}}`, `{{locale}}`,
`{{sender.name}}`, `{{grant.label}}`, `{{grant.expires_at}}`, `{{grant.id}}`,
`{{idempotency_key}}`. A *Send test* button calls the endpoint with a dummy
code and shows the provider's status, with secrets and the recipient's number
masked.

Rules for this channel (it is an outbound call made by the vault, so it is also
an SSRF and a leak surface):

- Destinations are checked after DNS resolution; loopback, link-local and
  private ranges are refused unless the administrator listed the exact host.
- The claim code and the headers' secrets are **redacted** from audit, logs and
  error messages. The audit records "second factor sent through channel X to a
  number ending in 21", never the code.
- A response body is read up to a small cap and never echoed to the sender.
- Resends: the sender may resend up to 3 times per grant; a resend sends the
  same code, and counts against a per-sender rate limit.
- Delivery failure never silently downgrades: if the second factor cannot be
  sent, the grant is created in `issued` state with the failure visible, or not
  created, as the sender chose; the access e-mail is not sent alone unless the
  sender explicitly accepts "e-mail only".
- The provider sees the code and the phone number, never the token, and the
  GUI says so.

#### Multi-language, well-formed messages

- Templates per **locale** with fallback: the sender picks the recipient's
  language when creating the share; initial set `pt-BR`, `en`, `es`, and a
  grant records the locale it was sent in. Missing keys fall back to `en`, then
  fail the render loudly in tests rather than send a half-translated message.
- The e-mail is `multipart/alternative`: plain text and HTML, UTF-8, correct
  `Content-Language`, accessible HTML (semantic structure, real button plus the
  link in text, sufficient contrast, no images required).
- All sender-supplied text (label, name, note) is **escaped**; the label cannot
  inject markup or a second link. A subject never contains the secret, the
  token or the code. No tracking pixel, no click-tracking redirect.
- The link is the only active element; the message states the expiry, the use
  limit and what to do if the recipient did not expect it, and carries the
  viewer address in text so it can be verified.
- Operators may override the stock templates per locale (stored in the vault,
  validated against the placeholder list); the SMS/WhatsApp text is a short
  template of the same kind with the code and sender only.

### Audit and notification

Vault audit events: `grant.create`, `grant.activate`, `grant.reveal` (with use
number, viewer, source IP as seen by the viewer), `grant.pin_failure`,
`grant.lock`, `grant.revoke`, `grant.expire`. No secret, token or PIN is ever
logged. The viewer queues its events in a durable outbox and delivers them over
the redeem channel; undelivered events are visible on the viewer's health page.
The sender is notified (existing notifications engine) on activation, every
reveal, lock and exhaustion. Delivery events are audited too:
`grant.deliver` (channel, masked destination, locale, result) and
`grant.deliver_failed`.

### Viewer container

Follows the pattern of the downloads website: `crates/bv-share-viewer` (under
`crates/`, not `cmd/`, because it links the engine's token and request
formats), [`deploy/share-viewer/`](../deploy/share-viewer), Wolfi base, non-root, no shell,
no outbound connection except to the configured vault. TLS is mandatory (the
viewer refuses to start without it). Response headers: `Cache-Control: no-store`,
`Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex`, strict CSP, no third-party
assets. The page works without JavaScript except for the fragment handoff and
the hide-after-timeout.

### GUI

A **Share externally** action on KV secrets and resources, a *Third-party shares*
page (state, uses left, expiry, revoke) and a viewer registry page. The create
dialog: limits with the bounds above, the static/dynamic switch with the warning,
the token as link and file, shown once, the recipient's e-mail, phone and
language, the second-factor channel picker, and a preview of both messages. The
REST delivery endpoints are managed under Settings → Notification channels,
with the *Send test* button.

## Current State

| Phase | Scope | Status |
|---|---|---|
| 0 | This spec, research, roadmap rows | Done |
| 1 | `bv-engine-third-party`: viewer registry, grant model, token seal/open, redeem with atomic counters, audit, `share-external` capability, API tests (old/malformed tokens, replay, wrong viewer, limits at 1/100 and 1 day/30 days) | Done (T611) |
| 2 | `bv-share-viewer` binary + container: enrollment, PIN, lockout, reveal page, hardening headers | Done (T612); image not yet built in CI |
| 3 | Dynamic credentials per reveal, lease revocation at grant end, static-risk warning and acknowledgement, sharing-rule integration | Done (T613) |
| 4 | GUI: share dialog, shares page, viewer registry; sender notifications | Done (T614) |
| 5 | Offline (sealed) mode, opt-in per viewer and per grant | Done (T615) |
| 7 | Delivery: e-mail access message (multi-language templates) and the generic REST channel for the second factor, GUI-configured | Planned (T617, T618) |
| 6 | `connect` grants: brokered, recorded sessions for outsiders | Planned (T616) |

The optional out-of-band **claim code** ships in Phase 1 (T611): the sender
chooses it, tells the recipient by another channel, and the viewer requires it
before it accepts a PIN.

### Phase 1 as built (T611)

The surface is in `docs/api.md` ("Third Party Sharing"). Choices made where
this spec left room, each the stricter reading:

- **Mount:** the `third-party` type is not mounted by default; an operator
  enables it in the root namespace. `v2` only, root namespace only, as `idp`.
- **Items:** KV secrets (kv and kv-v2: one field or all, current or pinned
  version). Resource secrets and files come with the phases that need them.
- **`share-external`** is a probe-only policy capability (bit 23), separate
  from `share`, never stored on or conveyed by a share record. Creating a
  grant needs `share-external` **and** `read` on the secret; ownership,
  `admin` and `share` are not enough. Locks and `deny` sharing rules refuse
  everyone, root included; a `restrict` rule naming grantees, or capping
  shares below `read`, refuses; its `max_ttl` caps the grant's lifetime.
  Revoke and list are plain path ACLs and are never refused by a lock.
- **Kinds:** `dynamic` was in the format and refused at creation until T613
  (see "Phase 3 as built"); `static` needs `acknowledge_static_risk = true`
  and carries the warning.
- **Viewer authentication:** every `redeem` and `revocations` request is
  CBOR signed with the viewer's pinned ML-DSA-65 key, within 300 s of the
  vault's clock, with a single-use nonce, and addressed to the mount by its
  grant-signing key fingerprint (`audience`), so a captured request cannot
  be replayed against another mount or vault. The clock, viewer and
  audience checks run before the signature is verified. The signature
  remains the authentication after T612; see "Phase 2 as built" for what
  the vault enforces of the viewer's TLS client certificate.
- **Viewer rotation and disabling** revoke the viewer's live grants under
  the same lock: `revoked`, on its revocation list, audited as
  `grant.revoke` with `cause` `viewer_rotated` or `viewer_disabled`.
- **Counters across nodes:** the engine reads its records with
  `Storage::get_uncached`, past the per-node secret read cache, so the use
  counter, revocation and failure budget hold across hiqlite nodes with
  `cache.secret_cache_ttl_secs` set. The shared item itself is still read
  through the cache, so a reveal can show a value up to that TTL old.
- **Failures:** claim-code and PIN failures share the vault-side budget of
  10; the tenth locks the grant and lists it on the viewer's revocations.
- **Not yet:** the vault grant-signing key has no rotation endpoint (it is
  created on first use and kept, and it is also the request audience);
  rotating a viewer ends its open grants rather than re-sealing them.

### Phase 3 as built (T613)

Dynamic grants and the sharing-rule constraints are in `docs/api.md` ("Third
Party Sharing", "Sharing rules"). Choices made where this spec left room,
each the stricter reading:

- **What is shared:** `kind = "dynamic"` names a role by its credential path,
  `<mount>/creds/<role>`, on a dynamic-secrets plugin mount. Authorization is
  `share-external` + `read` on that path; the role must exist at creation;
  nothing is minted until a reveal.
- **Minting:** a new kernel contract, `DelegatedLeases` in `bv-kernel-api`,
  implemented by the lease manager: it reads `creds/<role>` under the
  vault's authority, accepts only a dynamic-secrets (host-managed) answer,
  and registers the lease for the third-party mount, indexed under no token.
  The lease row (version 3) records the mount's UUID (`delegate_mount_uuid`,
  with its path then in `delegate_mount`), so a `sys/remount` keeps the
  leases its own and a mount enabled later at the old path gets none of
  them. Early ends: that mount (`revoke_delegated` refuses any other), the
  issuing plugin mount (`OwnedLeaseRevoker`), an operator (`sys/revoke`,
  `sys/revoke-prefix`), and disabling the third-party mount, which revokes
  every lease minted for it (a failed revoke stays `revoke_failed`, retried,
  and is returned as a warning on the unmount).
- **TTL:** `min(role TTL, remaining grant time)` for the lease and the role
  max_ttl cut to the remaining time for renewals, so no credential outlives
  its grant (the table above). The role TTL, not its max_ttl: the recipient
  cannot renew, and a reveal past the TTL mints a fresh one.
- **One live credential per grant:** each reveal revokes the previous
  reveal's lease. The final reveal's credential lives until its TTL, the
  grant's expiry, a revoke (an operator revoke of an `exhausted` grant
  included), a lock, or a viewer rotation or disable. Revoking it at the
  final reveal itself would make a one-use dynamic grant useless.
- **Minting outside the lock:** a reveal reserves one use under the
  mount's write lock (`pending_mint` on the grant), mints with no lock held,
  and records the credential under the lock only if its reservation still
  stands. One reveal at a time per grant: another meanwhile is `409`,
  nothing consumed. An operator's revoke, a lock or a rotation never waits
  for a mint; a credential minted for a grant that ended meanwhile is
  revoked and nothing is handed out. A reservation lapses after 120 s, so a
  node that stopped mid-mint blocks the grant no longer than that.
- **Failures:** a failed mint is `409` and consumes nothing; a minted
  credential that cannot be audited or recorded is revoked at once. A reveal
  whose `grant.reveal` (or superseded-lease) event cannot be written gives
  its use back and its credential is revoked; a static reveal likewise
  gives its use back and returns no payload. A lease
  revoke that fails never blocks the grant from ending: it is kept on the
  grant (`revoke_deferred`, retried by the lease manager, or
  `revoke_failed`, retried by the next revoke of the grant), logged, audited
  as `grant.lease_revoke_failed` and returned as a warning.
- **Records:** a dynamic grant is stored as version 2 with its `leases`
  (lease id, use, times, state; never the credential); a static grant stays
  version 1. An older build refuses a version-2 grant rather than read it as
  static.
- **Static warning:** returned in full on a refused static create and on
  every static create; `acknowledged_static_risk` is audited on
  `grant.create` and recorded only for static grants.
- **Sharing rules:** `deny_external_static` and `max_external_uses`
  (`sharing-rules.md`), rule version 2.
- **Not yet:** no sweeper ends a grant at its expiry, so
  until a request touches the grant its last credential ends by its own TTL,
  which is cut to the same moment. Lease revokes (the superseded
  credential's at a reveal, every outstanding one at a revoke) still run
  under the mount's write lock, so a slow plugin's revoke delays the
  mount's other writes; a mint no longer does. A credential minted by a
  node that stopped before recording it is not on the grant: it ends at its
  TTL, or when the third-party mount is disabled.

### Phase 4 as built (T614)

The GUI and the sender notifications; the notification shape is in
`docs/api.md` ("Third Party Sharing", "Sender notifications"). Choices made
where this spec left room:

- **Notifications** come from the engine through the existing
  `NotificationSink` contract (no `bv-kernel-api` change), with an empty
  author, which the notifications engine now records as `source`
  `system` (no plugin rate limit). The plugin runtime refuses an empty
  plugin name, so no plugin can send as the server.

- **Who is told:** the creator, in the in-app inbox only, and only when
  `created_by` is an identity entity: the root token's or another
  entity-less token's display name is an inbox other operators share.
  Delivery runs after the redeem's lock is released, best-effort, and a
  failure is logged (grant id and event only).

- **When:** activation, each reveal, the last reveal as one "used up"
  notice (it reminds a static sender to rotate), and a lock, including the
  lock a wrong claim code causes on a request that fails. A reveal given
  back because its audit failed sends nothing. Expiry, revoke and an
  ordinary wrong PIN send nothing.

- **List:** `LIST grants` adds `created_by`, `created_at` and `item_path`
  to `key_info` (additive), so the shares page filters by owner and state
  in the client. Records are unchanged.

- **Share dialog:** on a KV secret (Secrets, root namespace) and on each
  dynamic-secrets role (Secrets → Dynamic). Uses 1–100 (default 1),
  lifetime in minutes, hours or days up to 30 days (default 1 day), field
  and kv-v2 version, label, optional claim code. A static share shows the
  engine's warning and needs the acknowledgement; a KV secret may instead
  be shared as a dynamic credential from any role the caller can list.

- **Token hand-over:** shown once, as `https://<viewer>/s#<token>`, as
  text to copy and as a `.bvshare` file; kept only in the dialog's state,
  never in storage or logs. The dialog asks before closing while the
  token was neither copied nor downloaded. The vault does not store a
  viewer's public address, so the dialog asks for it and remembers it per
  viewer in the browser's local storage (not a secret).

- **Pages:** *External shares* (`/third-party-shares`, Workspace, shown
  when the `third-party` mount is visible to the caller): owner and state
  filters, uses left, expiry, revoke, detail with the dynamic leases; a
  notification opens it at `?grant=<id>`. *Share viewers*
  (`/third-party-viewers`, Admin): enable the mount, the signing key for
  the viewers' configuration, register (paste `viewer-public.json`, an
  out-of-band fingerprint confirmation is required), view, rotate, and
  disable by typing the name. Both are root-namespace only.

- **Not yet:** resources and files have no "Share externally": the engine
  shares KV secrets and dynamic roles only, and resource secrets need a new
  item type and token field. No e-mail or second-factor delivery (T617,
  T618): the dialog only hands the token over, with a place reserved for
  a delivery section. External notification channels for these notices
  are not offered.

### Phase 2 as built (T612)

The operator's guide is [`deploy/share-viewer/README.md`](../deploy/share-viewer/README.md);
the routes are also in `docs/api.md` ("Share Viewer"). Choices made where this
spec left room:

- **Crate:** `crates/bv-share-viewer`, Tier 4, `publish = false`. It reuses
  the engine's `token::open`, `viewer_request::sign` and fingerprints rather
  than a second copy of either format. HTTP is plain `hyper` (no router, no
  client that reads proxy settings or follows redirects).
- **Operator key:** a file or `BV_SHARE_VIEWER_KEY` (removed from the
  process environment at start), at least 32 bytes; Argon2id (64 MiB, t=3)
  derives the ChaCha20-Poly1305 key of `keystore.bin`, which holds both
  seeds, the PIN pepper and the local store's MAC key. A keystore asking for
  weaker KDF parameters is refused. The unseal-style prompt is not built.
- **Local store:** `store.bin`, CBOR with a format version (1) and a
  generation counter, HMAC-SHA256 over all of it, written to a temporary
  file, fsynced, renamed and the directory fsynced. Truncation, tampering,
  another viewer's store, an unknown version, or the generation going
  backwards under a running viewer fail closed. A store restored across a
  restart is accepted; the vault's count bounds what that gains, because the
  viewer adopts the vault's higher failure count at the first failure. A
  missing store where one existed refuses to start without
  `--accept-empty-store`; with it, every share already enrolled there
  answers `410` for good (its PIN is lost and the vault activates a grant
  only once).
- **PIN:** Argon2id 19 MiB, t=2, per-grant 16-byte salt, the pepper as
  Argon2's secret input. The duplicate-guess check keeps the last wrong
  PIN's hash, as strong as the PIN hash itself, and never applies to the
  right PIN: an attempt cut short between the provisional write and its
  reversal leaves the right PIN's hash there, and that PIN still unlocks.
- **Lockout:** the failure is written durably before the comparison and
  taken back by a correct PIN (two writes per correct attempt). The delay
  runs on consecutive failures, the lock on the total. A failure the vault
  has not acknowledged is kept and resent; a reveal waits until none is
  pending, and `/healthz` reports how many are.
- **Enrollment** is recorded locally only after the vault confirmed
  `activate`. A wrong claim code is told apart from every other `403` by the
  engine's error text, pinned by a test against the engine.
- **Reveal** needs a single-use, grant-bound nonce issued on a correct PIN
  (5 minutes). An item the vault cannot read (`409`) shows the uniform
  `410` and changes nothing locally.
- **TLS:** both sides TLS 1.3. The listener offers `X25519MLKEM768` only;
  `--allow-classical-tls` adds X25519 and P-256 for older browsers. The
  vault link offers `X25519MLKEM768` only, trusts only the configured CA and
  always presents the viewer's client certificate.
- **mTLS, vault side, as it is:** the vault checks client certificates only
  listener-wide (`tls_require_and_verify_client_cert`, for every client of
  that listener). The third-party engine does not bind the certificate to
  the viewer record, and the single-use enrollment token for the viewer's
  first mTLS credential (step 2 of "Viewer enrollment") is not built. The
  signed request stays the authentication.
- **Abuse limits:** 30 POSTs per minute per IPv4 address or IPv6 /64, 128
  KiB forms, 512 connections, 4 concurrent Argon2id computations, header and
  body timeouts. `/healthz` is public on the recipient listener.
- **Not yet (T619):** the image is not built or published by CI and has no
  make target; there is no binding of the client certificate to the viewer
  and no enrollment token. Rotating the viewer's keys means a new data
  directory.

### Phase 5 as built (T615)

Routes and fields are in `docs/api.md` ("Offline grants", and "Offline
shares" under "Share Viewer"). Where this spec left room, the stricter
reading was taken:

- **Token:** a new format `2` with its own signature context
  (`bv-third-party/token/v2`), so an offline body can never verify as an
  online one or the other way round. The frame byte, the clear header's `v`
  and the signed body's `v` must agree. A format-1 body never carries a
  payload, a format-2 body always carries one and is static; anything else
  is refused, and an unknown format is refused before decryption. Format 1
  is unchanged byte for byte, so every token issued before still opens. The
  payload is `offline: {fields: {name: value}}` (a JSON string as is,
  anything else as its JSON text), at most 16 KiB of CBOR, wiped on drop
  and never in `Debug` output. It is the value at creation: an edit to the
  secret afterwards does not reach the token.
- **Double opt-in:** the vault side is `viewers/<name>/offline` with a
  required `allowed`, off at registration and reset by a key rotation
  (new keys may be a new machine). Turning it off revokes the viewer's live
  offline grants onto its revocation list. The viewer side is
  `--allow-offline`, off by default and warned about at start; without it an
  offline token gets the uniform `410`.
- **Per grant:** `mode: "offline"` needs `acknowledge_offline_risk` and
  `acknowledge_static_risk`. It is refused for a dynamic kind and with a
  claim code: the vault checks a claim code at activation and never sees an
  offline grant activated, so it could only be a false promise.
- **Sharing rules:** `deny_external_static` forbids offline shares, since an
  offline share is static by construction; `max_ttl` and
  `max_external_uses` cap them as any other. *Rejected:* a separate
  `deny_external_offline` flag. It needs a new `ExternalShareLimits` field
  in `bv-kernel-api` (a rebuild of most of the workspace and a breaking
  struct change), a third sharing-rule record version that older nodes
  refuse, and the rule editor, all outside this phase's crates. It is a
  follow-up if a rule must allow static online shares but not offline ones.
- **Vault records:** an offline grant is record version 3 (`mode`
  `offline`, `acknowledged_offline_risk`) and is stored as `released`; it
  moves only to `revoked` or `expired`. A viewer that accepts offline grants
  is viewer version 2. The version must match the content, so neither is
  read as something else, and a build older than T615 refuses both. Records
  written before T615 read as online and are rewritten unchanged.
- **What the vault can no longer see:** `uses` and `failures` are `null` on
  `GET` and `LIST`; `redeem` for an offline grant is `410` for every action
  and counts nothing; no sender notification follows. The release itself
  is audited at creation as `grant.offline_release` (never the value), and
  if it cannot be recorded no token is returned.
- **Viewer counters:** kept in the authenticated local store, now format 2
  (a format-1 store is read and rewritten as format 2 at its first change;
  a viewer older than T615 refuses format 2). A use is written durably
  before the payload is shown; a store that cannot be written or does not
  authenticate shows nothing. The PIN and lockout work as for online
  shares, but failures stay local: ten lock the share here for good.
- **Store reset and clock:** the store records when it was created; an
  offline token sealed before that is refused, so deleting or replacing the
  store does not reset a count (the cost: offline tokens sealed before a
  viewer's store existed never open there). It also keeps the latest clock
  reading it wrote down (on every offline write, every prune and every
  failed revocation sync), and offline expiry is checked against it, so a
  clock turned back does not revive an expired token.
- **Revocation:** best effort, through the viewer's periodic revocation
  sync. `DELETE` on an offline grant says so in a warning.
- **GUI:** the share dialog offers the offline toggle only for a static
  secret and a viewer with `offline_allowed`; it shows the warning, needs
  its own acknowledgement and disables the claim code. The shares page
  marks offline grants, shows their uses as counted by the viewer and
  explains what revoking one is worth; the viewers page shows and changes
  the opt-in after a confirmation that repeats the warning.
- **Not covered, by design:** a viewer whose store is rolled back to an
  older copy across a restart gets its counts back (online grants are
  bounded by the vault's count; offline ones are not), and a compromised
  viewer holds the secret itself. This is the "best effort" the creation
  dialog states.
- **Upgrade order:** enable offline on a viewer and create offline grants
  only once every vault node and the viewer run T615 or later.

## Decisions (2026-12-21)

1. **Redeem:** online by default, offline as an opt-in second mode (Phase 5).
2. **Resource:** both `reveal` (v1) and `connect` (Phase 6).
3. **Claim code:** Phase 1.
4. **Viewers:** several registered per vault; each grant targets exactly one.

## Release notes for the future implementer

New capability, so `make bump minor` when it ships. Crypto, token format and a
new authz capability: `make test-release` before release, and `reviewer` on
Opus. Do not add `[workspace.dependencies]`; declare deps per crate and justify
each in its manifest.

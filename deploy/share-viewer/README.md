# BastionVault Share Viewer

The page a person outside the vault opens a third-party share on
([`features/third-party-sharing.md`](../../features/third-party-sharing.md),
Phase 2, T612). It opens a share token sealed to this viewer, has the
recipient set an 8-digit PIN on first use, asks for it on every later
access, and reveals the secret once per access by redeeming the grant at the
vault. The binary is `crates/bv-share-viewer`; the image is built from
[`Containerfile`](Containerfile).

**Status:** the binary and its tests ship with T612. The image is not built
or published by CI yet; build it locally:

```sh
docker buildx build -f deploy/share-viewer/Containerfile --platform linux/amd64 \
    -t bastionvault-share-viewer:dev --load .
```

## HTTP surface

| Route | Method | What it does |
|---|---|---|
| `/s` | GET | The start page. The token travels in the URL fragment (`/s#<token>`), which the browser never sends; a short inline script moves it into the form and clears it from the address bar. Without JavaScript the recipient pastes it. |
| `/s/open` | POST | Opens the token and answers the PIN form (set or enter). Consumes nothing. |
| `/s/pin` | POST | First use: PIN twice (and the claim code when the grant has one); the vault is asked to activate the grant. Later: checks the PIN. Answers a page with a one-time reveal nonce. |
| `/s/reveal` | POST | With that nonce: redeems one use at the vault and shows the secret once. `GET` is `405` and consumes nothing. |
| `/healthz` | GET | `ok`, the number of PIN failures not yet delivered to the vault, and the age of the last revocation sync. Public: it is on the recipient-facing listener with no authentication (it reveals no grant, PIN or token); block it at the edge if those two numbers should stay internal. |

Every response carries `Cache-Control: no-store`, `Referrer-Policy:
no-referrer`, `X-Robots-Tag: noindex`, `X-Frame-Options: DENY`, HSTS and a
CSP of `default-src 'none'` with the one inline script and style allowed by
hash. No third-party asset, no cookie. Only `application/x-www-form-urlencoded`
bodies up to 128 KiB, no unknown or repeated field, at most 30 POSTs per
minute per IPv4 address or IPv6 /64 (the peer address: behind a layer-7
proxy every client shares one budget); a cross-site `Sec-Fetch-Site` is
refused.

Any share that cannot be opened (malformed, tampered, for another viewer or
key epoch, signed by another key, expired, revoked, locked, used up) gets the
same `410` with the same body: no oracle between them.

## PIN and lockout

- 8 digits, entered twice; `00000000`, one repeated digit and ascending or
  descending runs (wrapping, e.g. `89012345`) are refused before anything is
  sent to the vault.
- Stored as Argon2id (19 MiB, t=2) with a per-grant salt and a viewer-wide
  pepper as Argon2's secret input. The PIN itself is never stored or logged.
- Each attempt is written to disk as a failure and fsynced **before** the
  hashes are compared; a correct PIN takes it back. The same wrong PIN twice
  in a row counts once.
- 5 consecutive failures start a delay of 30 s, doubling to at most 15 min;
  a correct PIN ends the delay, not the count. 10 failures in total lock the
  grant for good. Every failure is reported to the vault (`report_failure`),
  whose count is authoritative: the viewer takes the higher of the two, and
  no secret is revealed while a counted failure has not been delivered.

## Data directory

`/var/lib/bv-share-viewer` (`--data-dir`), mode `0700`, owned by the runtime
UID. Back it up; it is the only state.

| File | Content |
|---|---|
| `keystore.bin` | ML-KEM-768 and ML-DSA-65 seeds, the PIN pepper and the store MAC key, under ChaCha20-Poly1305 with a key Argon2id derives from the operator key (64 MiB, t=3). |
| `viewer-public.json` | The public keys and fingerprint, for registration. Not secret. |
| `store.bin` | Per-grant PIN hash, lockout counters, the revocation list. CBOR with a format version and a generation counter, HMAC-SHA256 over everything, written atomically with fsync. A truncated, altered or foreign file stops the viewer. |
| `store.created` | Marks that a store existed: a missing `store.bin` then refuses to start unless `--accept-empty-store`. With that flag every share already enrolled here answers `410` for good, because its PIN was in the lost store and the vault activates a grant only once; shares not yet opened are unaffected. Restore the backup instead whenever there is one. |

Restoring an older `store.bin` while the viewer runs is detected (the
generation went backwards) and fails closed. Restored across a restart it is
accepted, but the vault's failure count is taken back at the first failure,
so the attempt budget is not refilled.

## Setting up

1. **Operator key.** At least 32 bytes, not one repeated byte; a random
   passphrase works. Give it as a file (`BV_SHARE_VIEWER_KEY_FILE`, mode
   `0600`; recommended, e.g. a mounted secret) or in `BV_SHARE_VIEWER_KEY`,
   which the viewer removes from its environment at start (it stays visible
   in `docker inspect` and the process's initial `/proc/<pid>/environ`,
   which is why the file is preferred). Exactly one.
   Losing it means new keys and a new registration.
2. **Keys.** `bv-share-viewer init` creates the keys (`serve` does too on
   first start), prints the fingerprint and writes the public keys to
   `viewer-public.json` in the data directory:
   ```sh
   docker run --rm -v bv-share-viewer:/var/lib/bv-share-viewer \
       -v ./opkey:/run/secrets/opkey:ro -e BV_SHARE_VIEWER_KEY_FILE=/run/secrets/opkey \
       bastionvault-share-viewer:dev init
   ```
3. **Register** in the vault with the public keys and the fingerprint,
   confirmed out of band: `POST /v2/third-party/viewers/<name>` with
   `kem_public_key`, `dsa_public_key`, `fingerprint` (`docs/api.md`).
4. **Pin the vault's grant-signing key**: `GET /v2/third-party/signing-key`,
   save `public_key` to a file for `BV_SHARE_VIEWER_VAULT_SIGNING_KEY`, and
   confirm `fingerprint` with the vault operator for
   `BV_SHARE_VIEWER_VAULT_SIGNING_FINGERPRINT`. A mismatch refuses to start.
5. **Serve.**

## Configuration (`serve`)

Every flag has an environment variable; files are mounted read-only, for
example under `/etc/bv-share-viewer`.

| Variable | Default | Meaning |
|---|---|---|
| `BV_SHARE_VIEWER_TLS_CERT`, `_TLS_KEY` | required | PEM chain and key of the recipient-facing listener. There is no plain-HTTP mode. |
| `BV_SHARE_VIEWER_LISTEN` | `0.0.0.0:8443` | |
| `BV_SHARE_VIEWER_ALLOW_CLASSICAL_TLS` | off | The listener offers only `X25519MLKEM768` (TLS 1.3), which current Chrome, Edge, Firefox and Safari support. Turn on to also offer X25519 and P-256 to older browsers; logged as a warning. |
| `BV_SHARE_VIEWER_ID`, `_EPOCH` | required, `1` | The name registered in the vault and the key epoch it reports. |
| `BV_SHARE_VIEWER_VAULT_ADDR` | required | `https://host[:port]`, nothing else. No proxy, no redirects. |
| `BV_SHARE_VIEWER_VAULT_MOUNT` | `third-party` | |
| `BV_SHARE_VIEWER_VAULT_CA` | required | The only CA(s) the vault's certificate may chain to. |
| `BV_SHARE_VIEWER_VAULT_CLIENT_CERT`, `_CLIENT_KEY` | required | The certificate the viewer presents to the vault. |
| `BV_SHARE_VIEWER_VAULT_SIGNING_KEY`, `_SIGNING_FINGERPRINT` | required | The pinned grant-signing key (step 4). |
| `BV_SHARE_VIEWER_REVOCATION_POLL_SECS` | `60` | 10–3600. |
| `BV_SHARE_VIEWER_REVEAL_HIDE_SECS` | `60` | 10–600: how long a revealed secret stays on screen. |
| `BV_SHARE_VIEWER_ACCEPT_EMPTY_STORE` | off | See the data directory. |
| `BV_SHARE_VIEWER_LOG` | `info` | Every line is redacted before it is written: long base64url runs (tokens, keys) and standalone 6–8 digit runs (PINs). |

## Talking to the vault

Outbound only, one TLS 1.3 connection per request, `X25519MLKEM768` only,
trusting only `BV_SHARE_VIEWER_VAULT_CA`, presenting the viewer's client
certificate. Every request is the engine's signed viewer request (ML-DSA-65
under the registered key, audience = the pinned signing-key fingerprint, a
fresh nonce, the time); **that signature is what authenticates the viewer**.

What the vault enforces of the TLS client certificate today: only what its
listener does for every client. With `tls_require_and_verify_client_cert =
true` and `tls_client_ca_file`, a connection without a certificate from that
CA is refused, for all clients of that listener. With the default, a
certificate is accepted but not checked, and the third-party engine does not
bind it to the viewer record. Binding the certificate to the registered
viewer is not implemented.

## Rotating the viewer's keys

Stop the viewer, move the data directory aside, start with a new one, register
the new keys with `POST /v2/third-party/viewers/<name>/rotate` and set
`BV_SHARE_VIEWER_EPOCH` to the new epoch. The vault revokes every grant sealed
to the old keys.

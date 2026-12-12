# VaultOTP

Open-source **2FA authenticator and password manager** with a Bitwarden-style
zero-knowledge vault: login **only with a passkey**; 2FA secrets and passwords
encrypted and decrypted **only in the browser** with a master password.

Two ways to run it, same code:

| Mode | Who can sign up | Network | Items | Config |
|---|---|---|---|---|
| **Private** (default) | Only via a one-time token from the server console | VPN only (WireGuard) | up to 1000 codes + 1000 passwords | `REGISTRATION=token`, `ALLOWED_CIDRS=<vpn subnet>` |
| **Public free tier** (e.g. [otp.bbutech.ro](https://otp.bbutech.ro)) | Anyone, with a passkey (no email) | Internet | 5 codes + 20 passwords per account | `REGISTRATION=open`, `ENTRY_LIMIT=5`, `PASSWORD_LIMIT=20`, `ALLOWED_CIDRS=0.0.0.0/0,::/0` |

## User guide

What happens on a new device, what to do if you forget the master password or
lose a passkey, recovery codes, passkey unlock, backups:
**[docs/USER_GUIDE.md](docs/USER_GUIDE.md)** · **[Română](docs/USER_GUIDE.ro.md)**.
The same content is built into the app under **Help** (reachable before sign-in).

The interface is available in **English and Romanian** (browser language by
default; switch in the footer or Settings). Strings live in `client/src/i18n.js`;
`test/i18n.test.js` fails if a key is missing in either language.

## Pages and tools

- `/help` and `/help/en`: the user guide as static pages (no JavaScript, signed with the build).
- `/privacy` and `/terms`: the otp.bbutech.ro operator's legal pages, only with `LEGAL_PAGES=1`.
- In the app: a LastPass-style **password generator** (vault toolbar) and a **master password generator** with live strength and match checks.

## Updates and releases

Updates come from GitHub releases (signed tags). On a server:
`deploy/update.sh latest <private|hosted>`. Full procedure, rollback and release
verification: **[docs/UPDATING.md](docs/UPDATING.md)** · **[Română](docs/UPDATING.ro.md)**.
What changed in each version: **[CHANGELOG.md](CHANGELOG.md)**.

## How security is tested

User-facing overview (no attack details): [docs/SECURITY_TESTING.md](docs/SECURITY_TESTING.md) · [Română](docs/SECURITY_TESTING.ro.md).

## Security review

A white-box review and penetration test (WebAuthn attacks with real signatures,
IDOR, injection, CSRF, XSS, storage, bfcache, clickjacking, DoS) is documented
in **[docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md)**; every attack is a
regression test (`test/pentest.test.js`, `e2e/pentest.js`).

## Security model

```
                         ┌──────────── browser (only place with plaintext) ────────────┐
master password ─Argon2id(64 MiB, t=3, p=4, random salt)─► master key ─HKDF─► KEK
                                                                                 │ AES-256-GCM
                         random 32-byte vault key ◄──────────── unwrap ──────────┘
                                   │ AES-256-GCM, AAD = entry UUID
                                   ▼
                         TOTP entries (issuer, account, secret, params)
                         └──────────────────────────────────────────────────────────────┘
server stores: passkey public keys, KDF params, wrapped vault key, ciphertext blobs
```

| Layer | Control |
|---|---|
| Network | Private mode: WireGuard; Caddy binds only to the wg0 address; nftables allows 443 only on wg0; the app itself rejects any IP outside `ALLOWED_CIDRS` (static files included). |
| Authentication | WebAuthn passkeys only (no passwords sent to the server), user verification **required**, discoverable credentials, single-use challenges (2 min). Phishing-resistant: a passkey only works on the exact domain it was created for. |
| Enrollment | Private mode: a one-time token printed on the server console (`#setup=` URL fragment, never sent to proxies). Public mode: open sign-up, rate limited per IP (`SIGNUPS_PER_IP_PER_HOUR`) and capped (`MAX_USERS`). |
| Accounts | Every query is scoped to the session's user; entry IDs are per user (composite key). Max passkeys per account. Account deletion removes passkeys, entries, sessions and events at once. |
| Recovery | 160-bit recovery code shown once, stored only as SHA-256; rotated on every use; rate limited (5 / 15 min / IP). It registers a new passkey but cannot decrypt the vault. |
| Data minimisation | No email, no name. Security events (with IP) are deleted after `EVENT_RETENTION_DAYS`. No analytics, no third-party scripts. |
| Session | Random 256-bit token in `__Host-` cookie (HttpOnly, Secure, SameSite=Strict); only its SHA-256 is stored. 15 min idle / 12 h absolute. |
| Sensitive actions | Editing or deleting items, adding/removing a passkey, creating the vault, changing the master password, the emergency key, a new recovery code and account deletion need a passkey verification from the last 5 minutes — a stolen session cookie alone cannot change or delete anything. |
| Emergency key (optional) | 256-bit offline key (56 chars, checksummed) that wraps the vault key; resets a forgotten master password without data loss, rotated on use, retired by a normal password change. |
| CSRF / XSS | Exact `Origin` check + JSON-only on writes, `Sec-Fetch-Site` check; strict CSP (no inline script/style, no `eval`; only `wasm-unsafe-eval` for Argon2) with **Trusted Types** enforced (`trusted-types 'none'`); DOM built with `textContent` only; links limited to http(s). |
| Master password | ≥ 12 characters and zxcvbn score 4 (≥ 10¹⁰ estimated guesses) for every new master password. |
| Password manager | Same encryption as 2FA codes; per-item master-password re-prompt; history; local health report; optional HIBP k-anonymity check (`HIBP_ENABLED`). |
| Abuse | Per-IP (IPv6: per /64) rate limits; tight limits on sign-up, recovery and key rotation; per-user caps on items, passkeys and log entries; server timeouts. |
| Encryption | Argon2id → HKDF-SHA256 → AES-256-GCM. Vault key is a **non-extractable** WebCrypto key. Entries bound to their ID via AAD (server cannot swap them). |
| KDF downgrade | The client refuses KDF parameters below 64 MiB / 3 iterations, so a compromised server cannot weaken them. |
| Password change | Generates a **new vault key** and re-encrypts all entries atomically; signs out other sessions; clears passkey-unlock wraps. |
| Auto-lock | Vault key dropped after N minutes of inactivity (default 5); clipboard cleared after 30 s. |

**Optional passkey unlock (WebAuthn PRF)** — like Bitwarden's "log in with
passkey": the authenticator's PRF output (never sent to the server) wraps the
vault key, so that passkey alone unlocks the vault. Off by default; enable per
passkey in Settings. Requires an authenticator/browser with PRF support
(recent Chrome/Edge, Safari 18+, iOS 18+, Android with Google Password
Manager, YubiKey 5 via hmac-secret).

**Rollback protection:** every item has an encrypted version and the vault an
encrypted head that the server cannot forge; writes are compare-and-swapped and
each device remembers the newest state it saw. Replayed, restored, hidden or rolled
back data is detected on unlock and blocks changes until the user decides
([design](docs/design/rollback-protection.md)).

**Verify what you run:** releases are signed (Ed25519, key in `release-key.json`)
and the build is deterministic.

```bash
npm run verify-instance -- https://otp.bbutech.ro            # against the signed release
npm run verify-instance -- https://otp.bbutech.ro --local    # against your own build of the same tag
```

It checks the signature, hashes every file the browser runs itself, and checks the
CSP / security headers; exit code 1 on any difference. The **VaultOTP Verify**
browser extension does the same check automatically on every page load and warns
before you type the master password ([extension/README.md](extension/README.md),
[design](docs/design/code-verification.md)).

**Maximum-security mode** (per account, Settings): only device-bound passkeys, no
passkey unlock, 1-minute auto-lock, lock on tab switch, hidden codes, master
password for every saved password ([design](docs/design/maximum-security-mode.md)).

**What remains (see [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md)):** malware
on an unlocked device; a malicious operator serving modified code to users who
use neither the extension nor `verify-instance` (detection, not prevention); a
whole-vault rollback shown to a device that never saw the newer state. If you lose
the master password **and** have no emergency key, the data is unrecoverable.

## Deploy (Docker + Caddy + WireGuard)

1. **WireGuard** — see `deploy/wireguard/wg0.conf.example`. Server `10.8.0.1/24`,
   one `/32` per device. Load the firewall from `deploy/wireguard/nftables.conf.example`
   (adapt the SSH rule first).
2. **DNS** — make `vault.vpn.example.com` resolve to `10.8.0.1` (public DNS
   A record with a private IP, or a resolver reachable over the VPN).
3. **TLS** — passkeys need a trusted certificate:
   - *Recommended:* real domain + DNS-01 (Caddy built with your DNS plugin, replace `tls internal`).
   - *Or:* keep `tls internal` and install Caddy's root CA on every device.
4. **Configure** — `cp .env.example .env` and edit. `RP_ID` must equal the
   domain; changing it later invalidates all passkeys.
5. **Run**
   ```bash
   docker compose -f deploy/docker-compose.yml up -d --build
   docker compose -f deploy/docker-compose.yml logs app | grep -A2 "first-time setup"
   ```
6. Open the printed `https://…/#setup=…` link from a VPN-connected device
   (valid 30 min), create the passkey, then choose the master password.
7. Add a **second passkey** (e.g. hardware key) in Settings, and export an
   encrypted backup.

### Recovery / new device without an existing passkey
```bash
docker compose -f deploy/docker-compose.yml exec app node scripts/enroll-token.js
```
Prints a single-use, 15-minute enrollment link. The master password is still
required to decrypt the vault.

### Updating
See [docs/UPDATING.md](docs/UPDATING.md): `deploy/update.sh latest private`.

### Backups
- *In-app:* Settings → "Export criptat" (JSON, opens only with the master
  password that was active at export time). Import accepts this file or a text
  file with `otpauth://` / `otpauth-migration://` URIs.
- *Server:* back up the `vaultotp-data` volume (SQLite, ciphertext only).
  Use `sqlite3 vaultotp.db ".backup out.db"` for a consistent copy.

## Public free tier (e.g. otp.bbutech.ro)

Behind Cloudflare (proxied DNS): set `BEHIND_CLOUDFLARE=1` in `.env.hosted`, put a Cloudflare Origin Certificate in `deploy/hosted/origin/`, use `deploy/hosted/nftables-cloudflare.conf`, and turn off every Cloudflare feature that rewrites HTML/JS.

Behind an existing reverse proxy that already terminates TLS (TLS and the public IP stay on that proxy): run only the app with `deploy/proxied/docker-compose.yml` (`deploy/update.sh latest proxied`), set `HOST` to the app host's private address, `PORT`, and `TRUST_PROXY` to the proxy's address (plus the Cloudflare ranges if Cloudflare is in front), allow the port only from the proxy, and add `deploy/proxied/Caddyfile.snippet` (or the equivalent) to the proxy.

```bash
cp .env.hosted.example .env.hosted   # edit domain, links, limits
docker compose -f deploy/hosted/docker-compose.yml up -d --build
```
Caddy gets a Let's Encrypt certificate automatically and serves
`/.well-known/security.txt`. Firewall: open only 80/443 (and SSH from trusted
addresses). Per-account limit overrides: `UPDATE users SET entry_limit = 50 WHERE id = …`.
A draft privacy notice (Romanian) is in `docs/privacy-policy.ro.md`.

## Importing accounts
- Scan a QR with the camera, upload a QR screenshot, paste `otpauth://` URIs,
  or type the secret.
- **Google Authenticator:** "Transfer accounts → Export" produces an
  `otpauth-migration://` QR — scan it directly; all accounts are imported.
- Supported: TOTP, SHA1/SHA256/SHA512, 6–8 digits, 10–300 s period.
  HOTP (counter-based) and Steam Guard are not supported.

## Development
```bash
npm ci
npm run build
ORIGIN=http://localhost:3000 RP_ID=localhost ALLOWED_CIDRS=127.0.0.1/32,::1/128 npm start
npm test                                         # unit + API tests
CHROME_PATH=/usr/bin/google-chrome npm run test:e2e   # (extension test: EXT_CHROME_PATH=<Chrome for Testing>) real Chrome + virtual passkey: private, public free tier, client pentest, extension vs. malicious proxy
npm run screenshots                              # every screen at 320 / 375 / 820 / 1366 px
npm run build:extension                          # VaultOTP Verify -> extension/dist (load unpacked in chrome://extensions)
```

## Layout
```
server/   Fastify API: network gate, WebAuthn, sessions, opaque vault storage (SQLite)
client/   Vanilla JS SPA: Argon2id (hash-wasm), WebCrypto, TOTP, QR (jsQR), bundled by esbuild
shared/   code shared by Node scripts and the extension: release signature, served-code policy
scripts/  build, enrollment token, release key/signing, verify-instance, verify-dist, extension build
extension/ VaultOTP Verify browser extension (Chromium MV3)
release/  where deploy/update.sh puts the release signature for the Docker build
deploy/   docker-compose + Caddyfile (private/VPN and hosted/public), WireGuard + nftables, update.sh
test/     node:test unit/API/pentest tests     e2e/  Playwright end-to-end, pentest, extension, screenshots
docs/     user guide and update guide (EN/RO), security review, design docs, privacy notice draft (RO)
```

## Security & license

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).
MIT licensed ([LICENSE](LICENSE)); bundled third-party code: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

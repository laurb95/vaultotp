# Changelog

All notable changes. Versions follow [semantic versioning](https://semver.org/);
releases are git tags `vX.Y.Z` with a signed GitHub Release (see
[docs/UPDATING.md](docs/UPDATING.md)). **Security** marks changes that fix or reduce
a risk.

## [2.1.1] - 2026-12-02

### Fixed
- The Docker image could not be built in 2.1.0: the `/help` pages are generated from
  `docs/USER_GUIDE*.md`, which the Dockerfile did not copy. Regression checks: a unit
  test that the Dockerfile copies every build input, and a CI job that builds the
  production image and checks that it serves the app, `/help` and the manifest.
- `deploy/update.sh` waits up to 10 minutes for the release signature right after a
  tag is pushed, instead of failing with a 404 while the Release workflow runs.

## [2.1.0] - 2026-12-02

### Added
- **Local pages served by the app**, without JavaScript and part of the signed build:
  `/help` and `/help/en` (the user guides), and, with `LEGAL_PAGES=1`, `/privacy` and
  `/terms` (the otp.bbutech.ro operator's privacy policy and terms; the footer and the
  sign-up form link to them by default). Other operators keep `LEGAL_PAGES=0` and set
  `PRIVACY_URL` / `TERMS_URL`. The manifest marks `legal/` as optional: an instance
  may not serve it, but if it does, it must match the signed hash.
- **Master password generator** ("Generate a master password") when creating the
  vault, changing the master password and resetting it with the emergency key: a
  6-word EFF passphrase with a digit (~80 bits), always meeting the master policy.
- **Live feedback on the confirmation field**: its own strength meter and a live
  "match / no match yet" indicator; show/hide for both fields.
- **Password generator tool** (key button in the vault toolbar), LastPass-style:
  "easy to say", "easy to read", "all characters" presets, length 8–99, character
  sets, passphrases (3–12 words, separator), copy, regenerate, strength, and a
  session-only history of copied/used passwords that is erased on lock. The same
  generator is used in the login form.
- `docs/SECURITY_TESTING.md` / `.ro.md`: a short, non-technical overview of how security is tested, linked from the user guides and `/help`.
- `update.sh` deletes its own database backups after 7 days (`BACKUP_RETENTION_DAYS`),
  matching the privacy policy; the runbook's daily backup keeps 7 rotating files.

### Fixed
- Login details showed the text "null" for empty notes and an empty history (DOM `replaceChildren` with null children). All child replacement now goes through `setChildren()`, which skips empty values like `h()`; E2E regression check.

### Changed
- `PRIVACY_URL` / `TERMS_URL` may be omitted when `LEGAL_PAGES=1`.

### Upgrade notes (otp.bbutech.ro)
- In `.env.hosted`: remove `PRIVACY_URL` and `TERMS_URL`, add `LEGAL_PAGES=1`, then
  `deploy/update.sh v2.1.0 proxied`.

## [2.0.1] - 2026-12-02

### Fixed
- Code verification (`verify-instance` and the VaultOTP Verify extension) failed on
  instances behind Cloudflare's free plan: Bot Fight Mode appends an inline
  "JavaScript Detections" snippet before `</body>` that cannot be turned off per
  hostname. Exactly that snippet (inline, no attributes, `/cdn-cgi/challenge-platform/`,
  right before `</body>`) is now removed before hashing `index.html`, and reported as
  a note. It is inert: the release CSP blocks inline scripts.

### Security
- To keep any tolerated inline script inert, the CSP check is stricter: `script-src`
  must be exactly `'self' 'wasm-unsafe-eval'`; nonces, hashes, `'unsafe-hashes'`,
  `'strict-dynamic'`, `script-src-elem`/`script-src-attr` and multiple policies are
  refused. Any other inline script, a snippet with attributes or elsewhere in the
  page still fails verification.
- The client code is unchanged from 2.0.0.

### Upgrade notes
- `deploy/update.sh v2.0.1 <mode>`; install the 2.0.1 extension (the 2.0.0 extension
  warns on Cloudflare free-plan sites).

## [2.0.0] - 2026-12-01

Removes the three residual risks listed in the 1.x security review as far as a web
application allows. Database schema v3 → v4 (automatic, in place).

### Added
- **Security: rollback and tampering protection.** Every item carries an encrypted
  version, and the vault has an encrypted head (item ids, versions, sequence) that
  the server cannot read or forge. Every write is a compare-and-swap on the head;
  every device remembers the newest state it saw. Replayed old items, restored
  deleted items, hidden items and whole-vault rollbacks are detected on unlock; the
  app then blocks changes and explains the choice (export and report, or accept the
  current state with a passkey confirmation). Design:
  [docs/design/rollback-protection.md](docs/design/rollback-protection.md).
- **Security: signed releases.** Release builds are signed with an Ed25519 key in
  CI (`.github/workflows/release.yml`), with Sigstore build provenance. The Docker
  build refuses to finish if the code it built is not the signed release.
- **Security: VaultOTP Verify browser extension** (Chromium): verifies on every page
  load the signature, the HTML, every script the page ran (also lazily loaded ones),
  the CSP headers and downgrades; full-page warning on any mismatch. Design:
  [docs/design/code-verification.md](docs/design/code-verification.md).
- `verify-instance` checks a live instance against the signed release without a local
  build; `--min-version` refuses downgrades; `--local` keeps the old behaviour.
- **Security: maximum-security mode** (Settings): only device-bound passkeys (no
  synced cloud passkeys) can sign in or confirm, no passkey unlock (PRF), 1-minute
  auto-lock, lock when the tab is hidden, hidden 2FA codes, 10-second clipboard, the
  master password for every saved password. Design:
  [docs/design/maximum-security-mode.md](docs/design/maximum-security-mode.md).
- Update path based on GitHub releases: `deploy/update.sh` (fetch the tag, download
  the signature, back up the database, verified build, restart, live check) and
  [docs/UPDATING.md](docs/UPDATING.md) / [RO](docs/UPDATING.ro.md).
- `STATIC_DIR` to serve a client build from another directory.
- Deployment behind an existing reverse proxy (`deploy/proxied/`, `update.sh … proxied`, Caddy snippet), used for otp.bbutech.ro.
- Deployment behind Cloudflare: `Caddyfile.cloudflare` (Origin Certificate, CF-Connecting-IP trusted only from Cloudflare ranges, non-Cloudflare requests dropped), compose overlay, nftables rules, runbook for otp.bbutech.ro.
- Help sections "The vault data does not match" and "Maximum security" (EN/RO).

### Changed
- API: `POST/PUT/DELETE /api/entries`, `POST /api/vault/init` and
  `PUT /api/vault/key` require `{ head, headSeq }`; a stale sequence returns
  `409 head_conflict`. New `PUT /api/vault/head`, `POST /api/account/strict`.
  `GET /api/vault` returns `head` and `headSeq`; `GET /api/status` returns `strict`;
  `GET /api/credentials` returns `deviceBound`.
- `scripts/verify-instance.js` defaults to signed mode (was: compare with a local build).
- A passkey that ever reports being synced (WebAuthn backup state) stays marked as synced.

### Upgrade notes
- Run `deploy/update.sh v2.0.0 <private|hosted>`. Existing vaults get their
  integrity head on the first unlock after the update (one passkey confirmation).
- A database migrated to v4 cannot be opened by 1.x; keep the backup the update
  script makes if you may need to roll back.

## [1.3.0] - 2026-12-01 (commit 35ae9dc, not tagged)

### Added
- **Security:** passkey confirmation (≤ 5 minutes old) for editing or deleting items,
  passkey changes, the emergency key and account deletion.
- **Emergency key** (offline, 56 characters) to reset a forgotten master password
  without data loss; a new key is issued after every use.
- `scripts/verify-instance.js`: compares a live instance with a local build and checks
  the security headers.
- Residual-risk section in [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md).

## [1.2.0] - 2026-12-01 (commit c82b951, not tagged)

### Added
- **Password manager** (logins: username, password, URLs, notes, history, re-prompt),
  generator (passphrase/random), strength meter (zxcvbn), optional breach check
  (HIBP k-anonymity), CSV import from Chrome, Firefox, Safari, Bitwarden, 1Password.
- Separate free-tier limit for passwords (`PASSWORD_LIMIT`).
- **Security:** fixes from the white-box penetration test (findings 1–9 in the
  security review), master password policy (12+ characters, zxcvbn score 4),
  Trusted Types, per-IPv6-/64 rate limits.
- Database schema v3 (item kinds, per-user event cap).

## [1.1.0] - 2026-12-01 (commit 3535469, not tagged)

### Added
- English and Romanian interface, language detection and switch.
- In-app Help and the user guide (EN/RO): new device, forgotten master password,
  lost passkey, recovery code.

## [1.0.0] - 2026-11-30 (commit a6ab551, not tagged)

### Added
- Zero-knowledge TOTP authenticator: passkey-only sign-in (WebAuthn, user
  verification), Argon2id + AES-256-GCM vault encrypted in the browser, optional
  passkey unlock (PRF), encrypted backup, Google Authenticator import.
- Private mode (VPN + enrollment tokens) and public free tier (open sign-up,
  5 codes), Docker + Caddy + WireGuard deployment.

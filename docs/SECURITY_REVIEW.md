# Security review and penetration test

**Date:** 2026-12-01 · **Version:** VaultOTP with password manager (schema v3)
**Type:** white-box review + automated penetration tests against a running
instance. **Performed by:** the development team (not an independent auditor —
see [Limits](#limits-of-this-review)).

## Summary

All attacks in scope failed after the fixes below. Every attack is kept as an
automated regression test, so a future change that re-opens a hole fails CI:

| Suite | What it attacks | Tests |
|---|---|---|
| `test/pentest.test.js` | Server: WebAuthn, sessions, access control, injection, CSRF/CORS, headers, static files, recovery, abuse/DoS, served-code integrity | 40 |
| `e2e/pentest.js` | Browser (Chrome): DOM XSS, Trusted Types, storage, DOM after lock, bfcache, clickjacking, tab-nabbing | 11 steps |
| `test/*.test.js` (others) | Crypto (RFC test vectors, Argon2id reference), password manager, API, i18n | 69 |
| `e2e/run.js`, `e2e/hosted.js` | Full user flows incl. plaintext checks on the API and on the SQLite file | 46 steps |

Run them: `npm test && npm run test:e2e` (CI runs both on every push).

## Findings

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | Medium | No Trusted Types: a future DOM-XSS bug would have no second line of defence | **Fixed**: CSP `require-trusted-types-for 'script'; trusted-types 'none'` — any string→HTML/script sink throws (verified in Chrome) |
| 2 | Medium | Master password strength was a character-class heuristic (`Parola2024!!` passed) | **Fixed**: zxcvbn-ts estimate, score 4 (≥ 10¹⁰ guesses) and ≥ 12 characters required for new master passwords; app-specific words penalised |
| 3 | Medium | IPv6 rate limiting per address: one client with a /64 could rotate addresses and bypass all limits | **Fixed**: rate-limit key = IPv6 /64 (IPv4 per address) |
| 4 | Medium | Key-rotation endpoint accepted 32 MiB bodies under the general rate limit (bandwidth/CPU DoS by any logged-in user) | **Fixed**: 16 MiB, 5 requests / 15 min |
| 5 | Medium | Security event log unbounded per user: a user could fill the disk by adding/deleting items | **Fixed**: capped at 1000 events per user (plus age-based purge) |
| 6 | Low | HTML shell cacheable; a page restored from the back-forward cache could show a previously unlocked vault | **Fixed**: `Cache-Control: no-store` on HTML; vault locked and DOM cleared on `pagehide` |
| 7 | Low | No server-side timeouts (slowloris) when reached without the reverse proxy | **Fixed**: connection/request timeouts 30 s, keep-alive 10 s |
| 8 | Info | After account deletion, old (encrypted) pages could linger in the SQLite WAL | **Fixed**: WAL checkpoint on deletion; `secure_delete` already on |
| 9 | Info | Pentest test for `eval` cannot be proven from DevTools (Chrome exempts injected code from the CSP eval check) | Covered instead by asserting the CSP has no `'unsafe-eval'` / `'unsafe-inline'` / wildcards |
| 10 | Medium | A stolen session cookie could overwrite or delete items without a fresh passkey verification | **Fixed**: `PUT`/`DELETE /api/entries/:id` require a passkey verification ≤ 5 min (client re-verifies transparently) |
| 11 | Medium (availability) | A forgotten master password meant permanent data loss | **Mitigated**: optional emergency key (256-bit, checksummed, rotated on use) wrapping the vault key; reset re-encrypts everything under a new key |
| 12 | Medium | No practical way for a user to detect a server serving modified JavaScript | **Mitigated**: `npm run verify-instance <url>` hashes every served file itself against a local build of the public source and checks the CSP |
| 13 | Medium | A malicious server/DB could replay old item ciphertexts, restore deleted items, hide items or roll the whole vault back; every replayed item decrypted correctly | **Fixed (2.0.0)**: encrypted vault head with per-item versions and a monotonic sequence, server compare-and-swap, per-device high-water mark, writes blocked on mismatch ([design](design/rollback-protection.md)); 6 DB-level attacks in `e2e/run.js` (incl. a stripped head) |
| 14 | Medium | Code verification was manual and needed a local build | **Fixed (2.0.0)**: Ed25519-signed releases, Docker build verification, VaultOTP Verify extension checking every page load; 8 attacks through a malicious proxy in `e2e/extension.js` ([design](design/code-verification.md)) |
| 15 | Low | Synced passkeys make the cloud account (iCloud/Google) part of the trust base; PRF unlock skips the master password | **Mitigated (2.0.0)**: optional maximum-security mode, server-enforced device-bound passkeys and no PRF ([design](design/maximum-security-mode.md)) |

## What was tested (all attacks fail)

**Authentication (WebAuthn), with a software authenticator producing real signatures**
replay of a captured assertion · assertion for a different challenge · phishing
(other origin, look-alike subdomain, http, other RP ID) · missing user
verification (login and registration) · cloned authenticator (counter going
backwards) · registration response used as login · victim credential ID with
attacker signature · mismatching user handle · PRF secrets pushed by a client
(discarded, never stored) · re-auth assertion from another user or redeemed by
another session.

**Sessions** cookie flags (`__Host-`, HttpOnly, Secure, SameSite=Strict, no
Domain) · 256-bit token, only SHA-256 stored · session fixation · forged/oversized
tokens · logout invalidates server-side · stale session cannot perform sensitive
actions (account deletion, recovery code, key rotation, adding a passkey).

**Access control** user B cannot read, update, delete, rotate or attach passkeys
to user A's data · free-tier limits hold under 12 concurrent requests and with
spoofed item kinds.

**Input** SQL injection in every path/body parameter · prototype pollution ·
malformed/oversized JSON without stack traces · non-ciphertext rejected (server
cannot store plaintext secrets by mistake) · KDF downgrade at vault creation.

**Web** CSRF (foreign Origin, `null` Origin, `Sec-Fetch-Site`, form content
types) · no CORS · security headers on every response type · path traversal
(8 encodings) and dotfiles/source maps/listings over a real socket ·
unknown methods/routes.

**Abuse** recovery-code brute force (rate limited; 160-bit code) · old recovery
code dead after use · sign-up flooding · rotation flooding · event-log flooding ·
IPv6 address rotation.

**Browser** XSS through malicious otpauth QR codes, search, every login field,
CSV import, passkey name and activity log · Trusted Types blocks
`innerHTML`/`insertAdjacentHTML`/script injection · only http(s) links rendered,
`javascript:` refused · external links `noopener noreferrer` · no secrets in
cookies readable by JS, localStorage, sessionStorage, IndexedDB, Cache Storage or
service workers · no secret in the DOM after locking · back-forward cache does
not restore the vault · the app refuses to render in a foreign frame.

**Crypto review** Argon2id 64 MiB/t=3/p=4 checked against the reference
implementation · client refuses KDF parameters below that floor · HKDF-separated
keys for password and PRF unlock · AES-256-GCM with random 96-bit IVs; entries
bound to their ID (AAD) and the encrypted type checked against the server's
plaintext kind (tampering → entry shown as unreadable) · vault key is a
non-extractable WebCrypto key · new vault key and full re-encryption on every
master-password change · recovery code 160-bit, stored hashed, rotated on use ·
EFF wordlist verified against its published SHA-256 · generator uses rejection
sampling (no modulo bias) · HIBP sends only a 5-character SHA-1 prefix with
response padding.

## Residual risks

No system has zero risk. These are the risks that remain after the fixes, why
they cannot be removed completely, and what limits them.

| Risk | Status | Why it remains / what limits it |
|---|---|---|
| Stolen session deletes or overwrites data | **Closed** (finding 10) | Every destructive action needs a fresh passkey verification. |
| Forgotten master password = data loss | **Mitigated** (finding 11) | With an emergency key: no loss. Without one: still permanent — that is what makes the vault unreadable to the server. Users are warned at vault creation and in Settings. |
| A malicious **server operator** serves modified JavaScript | **Mitigated, detected** (findings 12, 14) | Releases are signed (Ed25519) and the Docker build refuses unsigned or different code. The **VaultOTP Verify** extension checks every page load (signature, every executed script, CSP, downgrade) and blocks the page with a warning; `verify-instance` checks on demand. What remains: users without the extension, and code that acts in the fraction of a second before the warning (the master password is typed later). Prevention would need a native client. |
| **Malware** on an unlocked device | Inherent | Any app that shows secrets can be read by malware on the same device. Auto-lock (default 5 min), clipboard clearing, per-item re-prompt and passkey confirmations limit exposure. |
| Whoever controls the **database** rolls data back | **Closed for known devices** (finding 13) | Encrypted vault head + per-item versions + per-device high-water mark detect replayed, restored, hidden and rolled-back data, and block writes. Remains: a whole-vault rollback shown to a device that never saw the newer state (it still detects inconsistencies within that state). |
| Compromised **cloud account** (iCloud/Google) syncs the passkey to an attacker | **Optional mitigation** (finding 15) | Maximum-security mode accepts only device-bound passkeys and disables PRF unlock. Off by default, because it removes synced passkeys. The master password is still needed to decrypt in every mode. |
| **Brute force of the master password** after a database theft | Low | Only feasible for weak passwords; new master passwords must reach zxcvbn score 4 (≥ 10¹⁰ guesses) and each guess costs a 64 MiB Argon2id derivation. |
| **Emergency key / recovery code theft** | Low | Each alone is not enough: the emergency key also needs account sign-in; the recovery code cannot decrypt. Both are shown once and rotated on use. |
| Passkeys use **attestation "none"** | Accepted | Needed for synced passkeys (iCloud, Google). Any passkey still requires user verification. The device-bound flag used by maximum-security mode is reported by the authenticator itself. |
| **Release signing key** theft | Low | Lives only in a write-only GitHub Actions secret; never printed. A stolen key alone does not change any server; rotation procedure in docs/UPDATING.md. |
| **Enrollment links** in container logs (private mode) | Low | Single use, 15–30 min validity, only for the server administrator. |
| Third-party service (**HIBP**) | Opt-in | Off by default; only a 5-character hash prefix is sent; can be disabled for the whole instance. |
| Infrastructure misconfiguration (TLS, firewall, VPN) | To verify on the server | Not testable in the review environment — see the checklist below. |

## Before going live: infrastructure checklist

- [ ] Deployed with `deploy/update.sh` from a signed release; `npm run verify-instance -- https://<instance>` passes
- [ ] GitHub secret `MANIFEST_SIGNING_KEY` set and matching `release-key.json` (the Release workflow checks it)
- [ ] [SSL Labs](https://www.ssllabs.com/ssltest/) grade A or better (public instance)
- [ ] From outside the VPN: `nmap -p- <server>` shows only the expected ports (SSH, WireGuard; 443 only for the public instance)
- [ ] Private instance: the app is unreachable without the VPN (connection refused / 403)
- [ ] Database volume and backups encrypted at rest on the host; backups tested by restoring
- [ ] Host: automatic security updates, SSH with keys only, no password login
- [ ] Docker images rebuilt when Dependabot/CI reports a vulnerable dependency

## Limits of this review

- Performed by the same team that wrote the code. **Before relying on the public
  instance for many users, commission an independent penetration test /
  cryptographic review.**
- The Docker images and the Caddy configuration were not executed in the review
  environment; TLS, firewall (nftables) and WireGuard must be verified on the
  real server (`nmap` from outside the VPN, SSL Labs for the public instance).
- Browser tests ran on Chromium only (Firefox and Safari not automated); real
  phones and hardware security keys were not tested.
- HIBP requests could not be made from the test environment; the client is
  tested against a stub that checks exactly what would be sent.

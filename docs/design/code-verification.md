# Code verification: signed releases and the VaultOTP Verify extension

Status: implemented in 2.0.0.

## Problem

A web app's code is downloaded from the server on every visit. Encryption in the
browser protects the data from the server only as long as the server sends honest
code. A compromised server (or a malicious operator) could serve a modified
`app.js` that sends the master password away, and the user would not notice. This is
the main residual risk of every web-based password manager.

## Design

Three layers, each usable on its own:

### 1. Signed releases

- The client build is deterministic: the same tag and `package-lock.json` always
  produce the same bytes (`build-manifest.json` lists the SHA-256 of every file the
  browser runs, plus the version and the commit).
- On a `vX.Y.Z` tag, `.github/workflows/release.yml` builds, runs every test, and
  signs the exact bytes of `build-manifest.json` with an **Ed25519 release key**.
  The private key lives only in the GitHub Actions secret `MANIFEST_SIGNING_KEY`
  (write-only); it is never printed, logged or committed, and the file it was
  generated into is deleted after the secret is set.
- The public key is committed in `release-key.json` (keyId `748d9fab8dba391b`) and
  embedded in the extension. The signature file `build-manifest.sig` is
  `{"alg":"Ed25519","keyId":"…","sig":"<base64url>"}`.
- The release also gets a Sigstore build-provenance attestation
  (`actions/attest-build-provenance`), so anyone can check with
  `gh attestation verify <file> --repo laurb95/vaultotp` that a file was built by
  this repository's workflow from that tag.
- Deploy: `deploy/update.sh` downloads the signature of the chosen release; the
  Docker build rebuilds from the tag and **refuses to finish** unless the code it
  built matches the signed manifest byte for byte (`scripts/verify-dist.js`). The
  server then serves `/build-manifest.json` and `/build-manifest.sig`.

### 2. `verify-instance` (command line, on demand)

`node scripts/verify-instance.js https://otp.bbutech.ro [--min-version 2.0.0]`
downloads the manifest and the signature, checks the signature against
`release-key.json`, hashes every served file itself, checks that `index.html` only
loads files of the release, and checks the security headers (CSP with Trusted Types,
nosniff, HSTS). `--local` compares with your own build instead and trusts no signature.

### 3. VaultOTP Verify extension (every page load)

A Chromium MV3 extension (`extension/`, built by `scripts/build-extension.js`) that
runs on `https://otp.bbutech.ro` and on any site the user adds from its popup.
On every page load it:

1. downloads `build-manifest.json` + `.sig` and verifies the Ed25519 signature with
   the embedded public key;
2. refuses a **downgrade**: it remembers the highest version seen per site;
3. hashes a fresh copy of `index.html` and checks the live DOM: every `<script>` and
   stylesheet must be a file of the signed release, no inline scripts;
4. checks the security headers of the real navigation (recorded by the background
   worker through `webRequest`; content scripts cannot see headers);
5. hashes **the exact bytes the page executed**: every script and stylesheet the page
   loaded (Performance Timeline) is read back from the HTTP cache with
   `cache: 'only-if-cached'` (never re-downloaded, so a server cannot show the
   checker a different file than the page ran). Lazily loaded chunks are checked as
   they load (`PerformanceObserver`). If a file cannot be read from the cache (e.g.
   the server disabled caching to dodge the check), verification **fails closed**.

On success the toolbar badge is a green ✓ and the popup shows the verified release.
On any failure a full-page warning (closed shadow root, cannot be restyled or
removed by the page) tells the user not to enter the master password, the badge
turns red, and the popup lists every problem.

## Tested attacks (`e2e/extension.js`, real Chrome + a malicious proxy)

| Attack | Detected as |
|---|---|
| Modified `app.js` | `modified file: /app.js` |
| Modified lazily loaded chunk | `modified file: /chunks/zx-…` when it loads |
| Manifest re-hashed by the attacker (not signed) | `invalid signature` |
| Signature removed | `no signed release manifest` |
| Older, genuinely signed release | `downgrade` |
| CSP weakened (`'unsafe-inline'`) | `CSP script-src allows 'unsafe-inline'` |
| Extra `<script>` injected into the HTML | `not in the signed release` / `modified file: index.html` |
| Caching disabled to avoid the check | `cannot verify … not in the browser cache` |

## Cloudflare free plan (2.0.1)

Cloudflare's Bot Fight Mode (free plan) appends an inline "JavaScript Detections"
`<script>` right before `</body>` and offers no per-hostname switch. Both verifiers
remove exactly that snippet (inline, no attributes, contains
`/cdn-cgi/challenge-platform/`, immediately before `</body>`) before hashing
`index.html`, and the extension accepts only that inline script in the live DOM.
This is safe only because the page's CSP is verified at the same time and must make
every inline script inert: `script-src` exactly `'self' 'wasm-unsafe-eval'`, no
nonces, hashes, `'unsafe-hashes'`, `'strict-dynamic'`, `script-src-elem/attr` or
additional policies. Every other byte of the page must still match the signed
release. Tests: `test/pentest.test.js` (tolerated and refused variants),
`e2e/extension.js` (snippet verified and never executed; same snippet with a nonce
and any other inline script raise the alarm).

## Limits (stated honestly)

- **Detection, not prevention.** The page's own scripts start running before the
  check finishes (typically well under a second). A modified script could act before
  the warning appears; the master password is only typed later by the user, which is
  what the warning protects. Strict CSP + Trusted Types still block injected inline code.
- Users without the extension are protected only by the server operator's honesty
  and by anyone running `verify-instance` from time to time.
- Chromium-based browsers only for now (Chrome, Edge, Brave). A Firefox port is
  possible (same WebExtension APIs) and is not done yet.
- The extension trusts the release key. If that key leaks, a new key and a new
  extension version are needed (rotation: `scripts/release-keygen.js`, update the
  secret and `release-key.json`, publish a release).
- The first check of a site has no previous version to compare with (downgrade
  protection starts from the first verified visit).

## Files

`shared/release-sig.js`, `shared/policy.js`, `scripts/release-keygen.js`,
`scripts/sign-manifest.js`, `scripts/verify-dist.js`, `scripts/verify-instance.js`,
`scripts/build-extension.js`, `extension/`, `.github/workflows/release.yml`,
`deploy/update.sh`, `Dockerfile`; tests in `test/pentest.test.js`
(signed verification, verify-dist) and `e2e/extension.js`.

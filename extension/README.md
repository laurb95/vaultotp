# VaultOTP Verify (browser extension)

Checks **on every page load** that a VaultOTP server runs exactly the code of an
official signed release, and warns you before you type your master password if it
does not. Design and limits: [docs/design/code-verification.md](../docs/design/code-verification.md).

## What it checks

1. the Ed25519 signature of `build-manifest.json` against the release key built into
   the extension (keyId `f45b1f99bf1229b4`);
2. that the version is not older than one this site already served (downgrade);
3. the HTML page and every script/stylesheet the page actually ran (read back from
   the browser cache, hashed, compared with the signed manifest), including files
   loaded later;
4. the security headers (strict CSP with Trusted Types, nosniff, HSTS).

Green ✓ on the toolbar icon = verified. Red ! and a full-page warning = do not enter
your master password; close the tab and contact the server operator.

## Install (Chrome, Edge, Brave)

Until it is published in the Chrome Web Store:

1. Download `vaultotp-verify-extension-<version>.zip` from the
   [latest GitHub Release](https://github.com/laurb95/vaultotp/releases/latest)
   and unzip it (or build it: `npm ci && npm run build:extension` → `extension/dist`).
2. Open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked**
   and choose the unzipped folder.
3. Open https://otp.bbutech.ro: the icon shows ✓.

For a self-hosted server, open it, click the extension icon → **Verify this site**
and allow access to that site. Only servers running official signed releases verify;
a self-built, unsigned server shows the warning by design.

Update: install the zip from the newest release the same way (Chrome keeps your
settings). Firefox is not supported yet.

## Permissions and privacy

- `https://otp.bbutech.ro/*` and sites you add yourself: needed to read the page's
  own files and headers. It never reads other sites.
- `storage`: remembers the highest version seen per site. `webRequest`: reads the
  response headers of VaultOTP pages. `scripting`: verification on sites you add.
- It sends nothing anywhere: all checks talk only to the VaultOTP site itself.

# Maximum-security mode

Status: implemented in 2.0.0 (column `users.strict`, schema v4).

## Problem

The default settings balance safety and convenience. Three residual paths remain for
an attacker who does not have the user's device:

1. **Synced passkeys.** Passkeys stored in iCloud Keychain, Google Password Manager
   or a third-party password manager can be used from any device signed in to that
   cloud account. Taking over the cloud account is enough to sign in.
2. **Unlock without password (PRF).** Convenient, but the vault then opens with the
   passkey alone, so a stolen unlocked device plus a synced passkey is enough.
3. **Exposure on an unlocked screen**: codes visible on screen, long auto-lock,
   clipboard contents, passwords shown without a second check.

## Design

An opt-in account flag, turned on in Settings → Maximum security. It needs a recent
passkey verification (≤ 5 min) **made with a device-bound passkey** (so the user
proves they have one and cannot lock themselves out from the current session).

### Enforced by the server

| Rule | Where |
|---|---|
| Only device-bound passkeys can sign in or re-authenticate. Device-bound = WebAuthn `credentialDeviceType === 'singleDevice'` and backup state (BS flag) not set, both at registration **and** in every assertion. A credential that ever reports being backed up stays marked (`backed_up` only goes up). | `verifyAssertion` → `403 strict_device_bound`, event `strict_passkey_refused` |
| New passkeys (from Settings, an enrollment token or the recovery code) must be device-bound. | `register/verify`, `recovery/verify` |
| PRF unlock: existing wraps are deleted when the mode is turned on; enabling PRF is refused; login never returns a PRF wrap. | `POST /api/account/strict`, `assert/verify` → `409 strict_no_prf`, `login/verify` |
| Sessions opened with synced passkeys are ended when the mode is turned on. | `sessions.removeNotDeviceBound` |

Turning the mode off also needs a recent (device-bound) passkey verification.

### Enforced by the client

| Rule | Value |
|---|---|
| Auto-lock | at most 1 minute, whatever the preference |
| Lock when the tab is hidden | `visibilitychange` → hidden |
| Clipboard | always cleared, after 10 s (instead of optional, 30 s) |
| 2FA codes | shown as `••• •••`; a tap shows the current code for 10 s and copies it |
| Saved passwords | master password asked before every reveal or copy (as if every item had "reprompt") |

The client rules protect against shoulder-surfing and an unattended unlocked screen;
the server rules are the security boundary.

## Trade-offs

- Passkeys synced across the user's own devices stop working for this account. The
  recommended setup is two hardware security keys (one kept safe), or one security
  key plus a platform passkey that is not synced (for example Windows Hello).
- The device-bound property is reported by the authenticator (no attestation is
  requested, to keep VaultOTP free of vendor lists). A deliberately lying
  authenticator could claim to be device-bound; this protects against stolen cloud
  accounts, not against an authenticator the user chose to distrust.
- More master-password prompts. That is the point of the mode.

## Files

`server/app.js` (`isDeviceBound`, `requireDeviceBoundIfStrict`, `POST /api/account/strict`),
`server/db.js` (`users.strict`, `setStrict`, `sessions.removeNotDeviceBound`,
sticky `backed_up`), `client/src/main.js` (`isStrict`, settings section, masking,
locking), `client/src/passwords.js` (`guard`), help section `max-security`.
Tests: `test/pentest.test.js` ("Maximum-security mode", real WebAuthn with a
software authenticator that can report synced credentials), `e2e/run.js`.

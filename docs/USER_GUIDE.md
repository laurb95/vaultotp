# VaultOTP user guide

[Română](USER_GUIDE.ro.md) · The same content is available in the app under **Help**
(also before you sign in). This guide describes what the app does today.

- [How it works](#how-it-works)
- [Signing in on a new device](#signing-in-on-a-new-device)
- [I forgot my master password](#i-forgot-my-master-password)
- [I lost my passkey or phone](#i-lost-my-passkey-or-phone)
- [The recovery code](#the-recovery-code)
- [Passkey unlock](#passkey-unlock)
- [Changing the master password](#changing-the-master-password)
- [Backup and import](#backup-and-import)
- [Free tier limit](#free-tier-limit)
- [Language](#language)
- [Recommendations](#recommendations)

## How it works

You have two keys with different jobs:

| Key | Opens | Where it lives |
|---|---|---|
| **Passkey** (fingerprint, Face ID, Windows Hello, PIN, security key) | your **account** | your device / password manager; the server keeps only the public key |
| **Master password** | your **vault** (the 2FA codes) | only in your head; never sent to the server |

The browser derives a key from the master password (Argon2id), which unlocks a
random vault key, which encrypts every 2FA entry (AES-256-GCM). The server
stores only ciphertext. See the README for the full security model.

## Signing in on a new device

**Step 1: sign in with a passkey.**

| You have | What to do |
|---|---|
| A **synced passkey** (iCloud Keychain, Google Password Manager) | It appears on the new device. Press **Sign in with passkey**. |
| A passkey **on your phone** | On the new device the browser shows a QR code; scan it with the phone and confirm there. Then **Settings → Passkeys → Add passkey** creates a passkey for the new device itself (you confirm once more with a passkey). |
| **No passkey at hand** | **I lost my passkey** + your recovery code. On a private (self-hosted) instance the administrator can also run `npm run enroll-token`. |

There is no approval from another device and no email: the passkey is the
proof. Every sign-in is listed under **Settings → Recent activity**.

**Step 2: unlock the vault.**

- By default **with the master password**.
- **Without the password** only if *passkey unlock* is enabled for the passkey
  you signed in with **and** the device supports the WebAuthn PRF extension. A
  synced passkey is the same passkey, so the setting carries over; a newly added
  passkey starts without it.

Nothing decrypted is stored on the device. After auto-lock, a page refresh or
closing the tab you unlock again.

## I forgot my master password

> **The master password cannot be reset or recovered — not by you, not by the
> server operator.** Without it the vault cannot be decrypted. The recovery
> code does **not** replace it. This is the cost of zero-knowledge encryption.

What you can still do, in order:

1. **Passkey unlock.** If it was enabled and you still have that passkey: sign
   out, then **Sign in with passkey** — the vault opens without the password.
   Move your codes out (**Edit → Copy otpauth URI**, then add them to another
   authenticator or a new account). Changing the master password currently
   requires the old one, so you cannot set a new password from this state.
2. **An encrypted backup** for which you know the password that was active when
   it was exported: create a new account and import it (**Settings → Backup**).
3. **Neither:** the codes are lost. Use the backup codes / recovery process of
   each service (Google, your bank, …), then delete the VaultOTP account and
   start over.

Prevention: write the master password down offline and export an encrypted
backup regularly.

## I lost my passkey or phone

- **You have another passkey** (another device, a hardware key): sign in with
  it and delete the lost passkey in **Settings → Passkeys**.
- **You have no other passkey:** on the sign-in screen choose **I lost my
  passkey**, enter the recovery code and register a new passkey. Then unlock
  with the master password.

A lost passkey alone cannot read your codes — the master password is still
needed — **unless** passkey unlock was enabled on it. In that case delete it
from Settings as soon as possible.

## The recovery code

- Shown **once**, when the account is created: 32 characters in groups of 4.
- Registers a new passkey when you have lost all of them. **It does not decrypt
  the vault.**
- **Rotated automatically** after each use; the new code is shown once.
- Regenerate it any time: **Settings → Account → New recovery code** (the old
  one stops working).
- Stored on the server only as a hash; attempts are rate limited.
- Keep it offline, separate from the master password.

## Passkey unlock

Optional, **off by default**. Enable it in **Settings → Passkeys** for the
passkey you are signed in with (confirm the master password, touch the passkey).

- The vault opens without the password when you sign in with that passkey.
- Needs a device/browser with the WebAuthn **PRF** extension.
- Currently applies **only at sign-in**: after auto-lock the screen asks for the
  master password (or sign out and sign in again with the passkey).
- Turned off for all passkeys when the master password changes.
- Trade-off: whoever has your passkey and can unlock it (fingerprint, PIN) can
  open the vault without the password.

## Changing the master password

**Settings → Master password** (needs the current password):

- a **new vault key** is generated and every entry is re-encrypted;
- other devices are signed out;
- passkey unlock must be enabled again;
- old backups still open only with the old password — export a new one.

## Backup and import

| Action | Where | Notes |
|---|---|---|
| Encrypted export | Settings → Backup | JSON; opens only with the master password active at export time |
| Import | Settings → Backup | VaultOTP backup, a text file of `otpauth://` links, or a Google Authenticator export (`otpauth-migration://`); duplicates are skipped |
| Add one account | **+** | camera, QR image, pasted link, or typing the Base32 secret |

Supported: TOTP with SHA1/SHA256/SHA512, 6–8 digits, 10–300 s period. Not
supported: HOTP (counter-based) and Steam Guard.

## Free tier limit

On the public instance (`REGISTRATION=open`, e.g. otp.bbutech.ro) each account
holds up to `ENTRY_LIMIT` codes (5 by default). The limit is enforced by the
server; on import, entries over the limit are skipped. Self-host for unlimited
codes. Operators can raise the limit for one account:
`UPDATE users SET entry_limit = 50 WHERE id = …`.

## Language

The interface is available in **English** and **Română**. It follows the
browser's preferred language (Romanian for `ro*`, otherwise English); change it
from the footer or **Settings → Preferences → Language**. The choice is
remembered in the browser.

## Recommendations

- At least **two passkeys** (e.g. phone + hardware key).
- Master password: a 4–5 word phrase, used only here, written down offline.
- An encrypted backup after each new account.
- Before deleting a code or the account, disable 2FA on that service or move
  the code elsewhere.

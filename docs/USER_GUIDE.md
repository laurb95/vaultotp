# VaultOTP user guide

[Română](USER_GUIDE.ro.md) · The same content is available in the app under **Help**
(also before you sign in). This guide describes what the app does today.

- [How it works](#how-it-works)
- [Password manager](#password-manager)
- [Master password requirements](#master-password-requirements)
- [Signing in on a new device](#signing-in-on-a-new-device)
- [I forgot my master password](#i-forgot-my-master-password)
- [The emergency key](#the-emergency-key)
- [Passkey confirmations](#passkey-confirmations)
- [Password generator](#password-generator)
- [How security is tested](#how-security-is-tested)
- [Warning: the vault data does not match](#warning-the-vault-data-does-not-match)
- [Maximum security](#maximum-security)
- [Checking that the server runs the official code](#checking-that-the-server-runs-the-official-code)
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
random vault key, which encrypts every 2FA code and every password (AES-256-GCM). The server
stores only ciphertext. See the README for the full security model.

## Password manager

The **Passwords** tab stores logins — name, username, password, links (http/https
only), notes — encrypted in the browser like the 2FA codes. 2FA codes stay in
their own tab and are not attached to logins, on purpose: knowing the master
password alone should not hand over both factors in one place.

| Feature | Details |
|---|---|
| Generator | EFF passphrases (3–10 words; 5 words ≈ 64 bits) or random passwords (8–64 characters, chosen sets, optional look-alike avoidance). Uniform randomness from `crypto.getRandomValues` with rejection sampling. |
| Copy | Username / password / link in one tap; clipboard cleared after 30 s. |
| Ask for master password | Per item: the password is shown or copied only after re-entering the master password. |
| History | Previous passwords (last 10), encrypted with the item. |
| Health report | Weak (zxcvbn score < 3), reused, older than a year — computed in the browser. |
| Breach check (optional, off by default) | Have I Been Pwned range API: only the first 5 hex characters of the SHA-1 hash are sent, with response padding. Enable in Settings → Preferences. Operators can disable it entirely with `HIBP_ENABLED=false` (also removes it from the CSP). |
| Import | CSV exports from Chrome/Edge/Brave, Firefox, Safari, Bitwarden, 1Password (Settings → Backup). Parsed in the browser; delete the unencrypted CSV afterwards. 2FA secrets in the CSV are not attached to logins. |
| Limits | Free tier: `PASSWORD_LIMIT` (20 on otp.bbutech.ro). `PASSWORD_LIMIT=0` disables the password manager on an instance. |

There is no browser autofill extension yet: use copy/paste.

## Master password requirements

If the server database were stolen, the master password is the only thing
protecting the vault against offline guessing. New master passwords must be at
least 12 characters **and** reach zxcvbn score 4 (≥ 10¹⁰ estimated guesses).
Common words, keyboard patterns, dates and app-related words (vaultotp, bbutech,
parola…) are penalised. Easiest: 4–5 unrelated words, e.g. from the passphrase
generator.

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

> **Nobody can reset the master password for you — not the server operator.**
> The vault is encrypted with it. The recovery code does **not** replace it.

What you can do, in order:

1. **Emergency key** (if you created one): on the *Vault locked* screen choose
   **Reset with emergency key**, enter it and choose a new master password.
   Everything is kept, re-encrypted under a new key, and a new emergency key is
   issued (the used one stops working).
2. **Passkey unlock.** If it was enabled and you still have that passkey: sign
   out, then **Sign in with passkey** — the vault opens without the password.
   Move your codes out (**Edit → Copy otpauth URI**, then add them to another
   authenticator or a new account). Changing the master password currently
   requires the old one, so you cannot set a new password from this state.
3. **An encrypted backup** for which you know the password that was active when
   it was exported: create a new account and import it (**Settings → Backup**).
4. **None of these:** the data is lost. Use the backup codes / recovery process of
   each service (Google, your bank, …), then delete the VaultOTP account and
   start over.

Prevention: create an emergency key, write the master password down offline and
export an encrypted backup regularly.

## The emergency key

Optional, recommended. **Settings → Emergency key → Create** (confirm the master
password). The browser generates 256 random bits shown once as 56 characters
(14 groups of 4, with a checksum that catches typos), offered as a `.txt`
download. The server stores only the vault key encrypted under a key derived
from it (HKDF → AES-256-GCM, separate from the password and PRF wraps).

| | |
|---|---|
| Purpose | Set a new master password when you forget it, without losing data |
| After use | Replaced by a new emergency key; the old one no longer opens anything |
| Normal password change | Retires it (it wrapped the old vault key) — create a new one |
| To use it, an attacker would also need | to sign in to your account (a passkey or the recovery code) |
| Keep it | Offline (printed / password-protected drive), separate from passkeys and the recovery code |

## Passkey confirmations

Actions that could destroy or take over data — **editing or deleting an item**,
changing the master password, adding/removing passkeys, the emergency key, a new
recovery code, deleting the account — require a passkey verification no older
than 5 minutes (`REAUTH_WINDOW_SECONDS`). A stolen session cookie alone cannot
change or delete anything.


## How security is tested

A short, non-technical overview of the automated tests, the end-to-end tests and
the penetration test: [How VaultOTP's security is tested](SECURITY_TESTING.md).

## Password generator

The key button in the vault toolbar opens the generator (also available as
"Generator" when you add or edit a password). Everything happens in your browser.

| Option | Result |
|---|---|
| Easy to say | letters only |
| Easy to read | no look-alike characters (l, 1, O, 0) |
| All characters | letters, digits and symbols, as ticked |
| Passphrase | 3–12 random words, separator of your choice |

Length: 8–99 characters. The session history lists only the passwords you copied or
used since the last unlock; it lives only in that tab and is erased on lock.

When you create the vault or change the master password, **Generate a master
password** suggests a 6-word passphrase (about 80 bits) that always meets the
requirements. Both fields show their strength live, and the confirmation says
whether it matches.

## Warning: the vault data does not match

Every item carries a hidden version inside its encrypted data, and the vault has an
encrypted record of all items and their versions. The server can neither read nor
forge them. Each device also remembers the newest vault version it has seen.

If the server (or whoever controls it) returns an old copy of the vault, restores a
deleted item, swaps a password for its old value or hides an item, the app shows a
red warning listing what it found and **blocks all changes**.

- You did nothing unusual: do **not** accept. Export a backup, lock the vault and
  tell the server operator.
- The operator announced a restore from backup (or you restored one): choose
  **Accept the current state** (passkey confirmation). The current server state
  becomes the new reference on this device.

The warning never means your data was read: it stays encrypted.

## Maximum security

Optional, per account: **Settings → Maximum security**. Turn it on while signed in
with a device-bound passkey (a security key, or a passkey that is not synced to
iCloud/Google/a password manager), and add a second one first.

| When it is on | |
|---|---|
| Sign-in and confirmations | only device-bound passkeys; synced passkeys are refused by the server and their sessions are ended |
| Unlock without password (PRF) | off, cannot be turned on |
| Auto-lock | at most 1 minute, and whenever you leave the tab |
| 2FA codes | hidden; a tap shows the code for 10 seconds and copies it |
| Clipboard | cleared after 10 seconds |
| Saved passwords | master password asked before every reveal or copy |

## Checking that the server runs the official code

Install the **VaultOTP Verify** browser extension
([extension/README.md](../extension/README.md)). On every visit it checks that the
page is exactly an official signed release; a green ✓ on its icon means verified.
If it shows a red warning, do not enter your master password.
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
- passkey unlock must be enabled again and the emergency key re-created;
- old backups still open only with the old password — export a new one.

## Backup and import

| Action | Where | Notes |
|---|---|---|
| Encrypted export | Settings → Backup | JSON with 2FA codes and passwords; opens only with the master password active at export time |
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

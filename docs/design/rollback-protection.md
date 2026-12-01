# Rollback and tampering protection

Status: implemented in 2.0.0 (schema v4).

## Problem

All vault data is encrypted and authenticated (AES-256-GCM, AAD bound to the item
id), so a malicious or compromised server cannot read or forge items. Before 2.0.0 it
could still **replay old ciphertext it had seen before**, and every replayed item
decrypted correctly:

| Attack | Effect for the user |
|---|---|
| Replace an item with an older ciphertext | An old password or an old 2FA secret is shown as current |
| Restore a deleted item | A revoked credential reappears |
| Hide (not return) an item | The user believes it is gone, or loses it on the next export |
| Serve a whole old database backup | Everything silently goes back in time |

## Design

### Item version (inside the ciphertext)

Every item's plaintext JSON carries `_v`, a counter starting at 1 and incremented on
every edit. It is encrypted together with the item, so the server cannot change it.
Items created before 2.0.0 have no `_v` and count as version 0.

### Vault head (encrypted)

The vault has one **head** per user:

```json
{ "v": 1, "vaultId": "<uuid>", "seq": 12, "items": { "<itemId>": 3, "<itemId>": 1 } }
```

- Encrypted with the vault key, AAD `vaultotp:head:v1` (an item ciphertext can never
  be passed off as a head, or the reverse).
- `seq` grows by exactly 1 on every change to the item set or the key.
- `items` lists every item that must exist and its current version.

The server stores the head as an opaque blob (`users.head`) plus a plaintext copy of
the sequence (`users.head_seq`) used only for compare-and-swap. The plaintext copy is
not trusted by the client (see `head-mismatch` below).

### Writes are atomic and serialized

Every request that changes items (`POST/PUT/DELETE /api/entries`, `POST /api/vault/init`,
`PUT /api/vault/key`, `PUT /api/vault/head`) carries `{ head, headSeq }`: the new
encrypted head and the sequence it was based on. In one SQLite transaction the server
applies the item change and `UPDATE users SET head = ?, head_seq = head_seq + 1 WHERE
head_seq = ?`. If the sequence is stale (another device wrote first), the whole
transaction rolls back and the API returns `409 head_conflict`. The client reloads the
vault; additions are retried once, edits and deletions ask the user to retry.

### Device high-water mark

Each browser stores the highest verified `seq` per vault in localStorage
(`vaultotp.hw.<vaultId>`, a number, nothing secret). It only moves forward, except
when the user explicitly accepts a server state.

### "This vault had a head" marker

A server could try to strip the head (return none) so that the client creates a new
one from a rolled-back state. Each device therefore also stores
`vaultotp.v4.<markerId> = 1`, where `markerId` is derived from the vault key
(AES-GCM of a fixed label under a fixed IV, so only someone with the key can compute
it). A missing head for a vault whose marker exists is reported as `head-missing`
instead of being re-created. After a key rotation the marker of the new key is
written once the new state verifies.

### Verification on every unlock

After decrypting, the client checks (`client/src/integrity.js`):

| Problem | Meaning |
|---|---|
| `head-invalid` | The head does not decrypt or is malformed |
| `head-mismatch` | Server's plaintext `head_seq` differs from the encrypted `seq` |
| `head-missing` | No head, although this device already saw this vault with one |
| `vault-rollback` | Encrypted `seq` is lower than this device already saw (whole-vault rollback) |
| `item-rollback` | An item's `_v` is lower than the head says (old ciphertext replayed) |
| `item-unknown` | An item not listed in the head (e.g. a deleted item restored) |
| `item-missing` | An item listed in the head was not returned (hidden or deleted) |
| `item-ahead` | An item is newer than the head (inconsistent write) |

If anything fails, the vault shows a warning (`role="alert"`) listing the problems
and **all writes are blocked client-side**, including key rotation, so a tampered
state can never be re-encrypted and "blessed". The user can:

- export a backup and lock (recommended when they did nothing unusual), or
- **accept the current state**: a passkey-confirmed `PUT /api/vault/head` that
  writes a new head from the current items, records the `vault_head_reset` event,
  and force-sets the device high-water mark.

### Migration

Schema v3 → v4 adds `users.head`, `users.head_seq` (and `users.strict` for maximum
security mode) in place. A vault without a head gets one on the first unlock
(trust on first use, passkey-confirmed); from then on it is protected.

## What it does and does not cover

| Covered | Not covered |
|---|---|
| Single-item replay, restored deletions, hidden items, on every device | Whole-vault rollback on a device that has **never** seen the newer state (a brand-new browser has no high-water mark; it still detects any inconsistency inside the served state) |
| Whole-vault rollback on any device that saw a newer state | A server that only ever shows a device the old state from the start |
| Concurrent writes from two devices (no lost updates) | Denial of service (the server can always refuse to serve data) |

Mitigation for the uncovered row: use more than one device; any device that saw the
newer state raises the alarm. Encrypted backups also keep a copy outside the server.

## Files

- `client/src/integrity.js`: pure head/verification logic and the high-water mark
- `client/src/crypto.js`: `encryptHead` / `decryptHead`
- `client/src/vault.js`: `verifyVault`, `writeWithHead`, `acceptCurrentState`
- `client/src/main.js`: warning banner; `client/src/help.js`: help section `rollback`
- `server/db.js`: schema v4, `users.casHead`; `server/app.js`: `readHeadInput`, `applyHead`, `PUT /api/vault/head`
- Tests: `test/integrity.test.js`, `test/server.test.js` (rollback protection), `e2e/run.js` (6 DB-level attack simulations)

// Rollback / tampering detection (see docs/design/rollback-protection.md).
//
// The vault head is a small JSON object encrypted with the vault key:
//   { v: 1, vaultId, seq, items: { <entryId>: <itemVersion> } }
// Every item stores its own version `_v` INSIDE its ciphertext. Each write
// updates the item and the head atomically (server-side compare-and-swap on seq).
// Each device remembers the highest seq it has seen for a vault.
//
// The server cannot forge any of these (no key), so on load the client detects:
//   vault-rollback   head.seq is lower than this device has already seen
//   item-rollback    an item is older than the head says (stale ciphertext replayed)
//   item-unknown     an item the head does not list (e.g. a deleted item replayed)
//   item-missing     an item the head lists is not on the server (hidden / deleted)
//   item-ahead       an item is newer than the head (inconsistent write)
//   head-mismatch    the plaintext seq the server reports differs from the encrypted one
//   head-missing     the server returns no head for a vault this device saw with one
//                    (stripping the head to force a fresh, "trusted" baseline)

export const HEAD_VERSION = 1;

export function newHead() {
  return { v: HEAD_VERSION, vaultId: crypto.randomUUID(), seq: 0, items: {} };
}

/** Returns a new head with the changes applied and seq + 1. Never mutates the input. */
export function nextHead(head, { set = {}, remove = [] } = {}) {
  const items = { ...head.items };
  for (const [id, ver] of Object.entries(set)) items[id] = ver;
  for (const id of remove) delete items[id];
  return { ...head, seq: head.seq + 1, items };
}

/** Validates the decrypted head shape (it is authenticated, but keep parsing strict). */
export function isHead(h) {
  return !!h && h.v === HEAD_VERSION && typeof h.vaultId === 'string' && Number.isInteger(h.seq) && h.seq >= 0
    && h.items && typeof h.items === 'object' && Object.values(h.items).every((x) => Number.isInteger(x) && x >= 0);
}

/**
 * @param {object} head decrypted head
 * @param {{ id: string, ver: number }[]} entries decrypted entries (ver = their `_v`, 0 if absent)
 * @param {{ serverSeq: number, localSeq: number|null }} ctx
 * @returns {{ ok: boolean, problems: { type: string, ids?: string[], detail?: object }[] }}
 */
export function checkIntegrity(head, entries, { serverSeq, localSeq }) {
  const problems = [];
  if (serverSeq !== head.seq) problems.push({ type: 'head-mismatch', detail: { serverSeq, headSeq: head.seq } });
  if (localSeq != null && head.seq < localSeq) problems.push({ type: 'vault-rollback', detail: { seen: localSeq, got: head.seq } });
  const byType = { 'item-rollback': [], 'item-unknown': [], 'item-ahead': [], 'item-missing': [] };
  const present = new Set();
  for (const e of entries) {
    present.add(e.id);
    const expected = head.items[e.id];
    if (expected === undefined) byType['item-unknown'].push(e.id);
    else if (e.ver < expected) byType['item-rollback'].push(e.id);
    else if (e.ver > expected) byType['item-ahead'].push(e.id);
  }
  for (const id of Object.keys(head.items)) if (!present.has(id)) byType['item-missing'].push(id);
  for (const [type, ids] of Object.entries(byType)) if (ids.length) problems.push({ type, ids });
  return { ok: problems.length === 0, problems };
}

// ------------------------------------------------------------------ device high-water mark
const hwKey = (vaultId) => `vaultotp.hw.${vaultId}`;

export function readHighWater(vaultId) {
  try {
    const v = Number(globalThis.localStorage?.getItem(hwKey(vaultId)));
    return Number.isInteger(v) && v > 0 ? v : null;
  } catch { return null; }
}

/** Only ever moves forward, unless `force` (the user accepted a server state). */
export function writeHighWater(vaultId, seq, { force = false } = {}) {
  try {
    const cur = readHighWater(vaultId);
    if (force || cur == null || seq > cur) globalThis.localStorage?.setItem(hwKey(vaultId), String(seq));
  } catch { /* storage blocked: detection then only within a session */ }
}

// ------------------------------------------------------------------ "this vault had a head" marker
// Keyed by a vault-key-derived id (crypto.vaultMarkerId), so the server cannot
// make the device forget it by hiding the vault id.
const mkKey = (markerId) => `vaultotp.v4.${markerId}`;

export function hadHead(markerId) {
  try { return !!globalThis.localStorage?.getItem(mkKey(markerId)); } catch { return false; }
}

export function rememberHead(markerId) {
  try { globalThis.localStorage?.setItem(mkKey(markerId), '1'); } catch { /* storage blocked */ }
}

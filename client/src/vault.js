import { I18nError, t } from './i18n.js';
// In-memory vault state and operations. The decrypted vault key is a
// non-extractable CryptoKey and is dropped on lock.
import * as C from './crypto.js';
import { importHmacKey, normalizeEntry } from './totp.js';
import { get, post, put, del, ApiError } from './api.js';
import * as webauthn from './webauthn.js';
import { normalizeLogin, applyLoginEdit, loginKey } from './logins.js';

export const state = {
  vault: null, // { kdf, wrappedKey, keyVersion }
  vaultKey: null, // CryptoKey | null
  entries: [], // 2FA codes: { id, revision, data, hmacKey, error }
  logins: [], // password manager: { id, revision, data, error }
};

export const isUnlocked = () => !!state.vaultKey;

export function lock() {
  state.vaultKey = null;
  state.entries = [];
  state.logins = [];
  state.vault = null;
}

async function loadEntries(list) {
  const totps = [];
  const logins = [];
  for (const e of list) {
    const kind = e.kind || 'totp';
    const target = kind === 'login' ? logins : totps;
    try {
      const raw = await C.decryptEntry(state.vaultKey, e.id, e.blob);
      // The plaintext `kind` column is only used by the server for limits; the
      // authenticated (encrypted) type is what counts. A mismatch = tampering.
      if ((raw.type || 'totp') !== kind) throw new Error('kind mismatch');
      if (kind === 'login') {
        target.push({ id: e.id, revision: e.revision, data: normalizeLogin(raw) });
      } else {
        const data = normalizeEntry(raw);
        target.push({ id: e.id, revision: e.revision, data, hmacKey: await importHmacKey(data.secret, data.algorithm) });
      }
    } catch {
      target.push({ id: e.id, revision: e.revision, data: null, hmacKey: null, error: true });
    }
  }
  state.entries = totps;
  state.logins = logins;
}

/** Re-prompt: checks the master password without changing any state. */
export async function verifyMasterPassword(password) {
  if (!state.vault) return false;
  try {
    const kek = await C.kekFromPassword(password, state.vault.kdf);
    const raw = await C.unwrapVaultKey(kek, state.vault.wrappedKey);
    raw.fill(0);
    return true;
  } catch (e) {
    if (e instanceof C.DecryptError) return false;
    throw e;
  }
}

export async function fetchVault() {
  const v = await get('/api/vault');
  if (!v.initialized) return null;
  C.assertKdf(v.kdf);
  state.vault = { kdf: v.kdf, wrappedKey: v.wrappedKey, keyVersion: v.keyVersion, emergency: !!v.emergencyWrapped };
  return v;
}

/** @throws {C.DecryptError} on wrong password */
export async function unlockWithPassword(password) {
  const v = await fetchVault();
  if (!v) throw new Error('vault_not_initialized');
  const kek = await C.kekFromPassword(password, v.kdf);
  const raw = await C.unwrapVaultKey(kek, v.wrappedKey);
  try {
    state.vaultKey = await C.importVaultKey(raw);
  } finally {
    raw.fill(0);
  }
  await loadEntries(v.entries);
}

export async function unlockWithPrf(prf, prfWrappedKey) {
  const v = await fetchVault();
  if (!v) throw new Error('vault_not_initialized');
  const kek = await C.kekFromPrf(prf);
  const raw = await C.unwrapVaultKeyPrf(kek, prfWrappedKey);
  try {
    state.vaultKey = await C.importVaultKey(raw);
  } finally {
    raw.fill(0);
  }
  await loadEntries(v.entries);
}

/** Runs fn; if the server wants a fresh user verification, does a passkey assertion and retries once. */
export async function withReauth(fn) {
  try {
    return await fn();
  } catch (e) {
    if (!(e instanceof ApiError) || e.code !== 'reauth_required') throw e;
    await reauth();
    return fn();
  }
}

export async function reauth(prfWrap) {
  const { challengeId, options, prfSalt } = await post('/api/webauthn/assert/options');
  const { response, prf } = await webauthn.authenticate(options, prfWrap ? prfSalt : null);
  const body = { challengeId, response };
  try {
    if (prfWrap) {
      if (!prf) throw new Error('prf_unsupported');
      body.prfWrappedKey = await prfWrap(prf);
    }
  } finally {
    prf?.fill(0);
  }
  await post('/api/webauthn/assert/verify', body);
}

export async function initVault(password) {
  const kdf = C.newKdfParams();
  const kek = await C.kekFromPassword(password, kdf);
  const raw = C.newVaultKeyBytes();
  try {
    const wrappedKey = await C.wrapVaultKey(kek, raw);
    await withReauth(() => post('/api/vault/init', { kdf, wrappedKey }));
    state.vaultKey = await C.importVaultKey(raw);
    state.vault = { kdf, wrappedKey, keyVersion: 1 };
    state.entries = [];
  } finally {
    raw.fill(0);
  }
}

/** Re-derives the raw vault key from the master password (needed to wrap it with PRF). */
async function rawVaultKey(password) {
  const v = await fetchVault();
  const kek = await C.kekFromPassword(password, v.kdf);
  return C.unwrapVaultKey(kek, v.wrappedKey);
}

export async function enablePrfUnlock(password) {
  const raw = await rawVaultKey(password); // throws DecryptError on wrong password
  try {
    await reauth(async (prf) => C.wrapVaultKeyPrf(await C.kekFromPrf(prf), raw));
  } finally {
    raw.fill(0);
  }
}

const sameSecret = (a, b) => a.secret === b.secret && a.issuer === b.issuer && a.label === b.label;

export async function addEntry(data) {
  const clean = normalizeEntry(data);
  if (state.entries.some((e) => e.data && sameSecret(e.data, clean))) return { duplicate: true };
  const id = crypto.randomUUID();
  const blob = await C.encryptEntry(state.vaultKey, id, clean);
  await post('/api/entries', { id, blob, kind: 'totp' });
  state.entries.push({ id, revision: 1, data: clean, hmacKey: await importHmacKey(clean.secret, clean.algorithm) });
  return { id };
}

export async function updateEntry(entry, data) {
  const clean = normalizeEntry(data);
  const blob = await C.encryptEntry(state.vaultKey, entry.id, clean);
  const r = await withReauth(() => put(`/api/entries/${entry.id}`, { blob, revision: entry.revision }));
  entry.revision = r.revision;
  entry.data = clean;
  entry.hmacKey = await importHmacKey(clean.secret, clean.algorithm);
}

export async function deleteEntry(entry) {
  await withReauth(() => del(`/api/entries/${entry.id}`));
  state.entries = state.entries.filter((e) => e !== entry);
  state.logins = state.logins.filter((e) => e !== entry);
}

// ------------------------------------------------------------------ password manager
export async function addLogin(data) {
  const clean = normalizeLogin(data);
  const key = loginKey(clean);
  if (state.logins.some((e) => e.data && loginKey(e.data) === key)) return { duplicate: true };
  const id = crypto.randomUUID();
  const blob = await C.encryptEntry(state.vaultKey, id, clean);
  await post('/api/entries', { id, blob, kind: 'login' });
  const entry = { id, revision: 1, data: clean };
  state.logins.push(entry);
  return { id, entry };
}

export async function updateLogin(entry, changes) {
  const next = applyLoginEdit(entry.data, changes);
  const blob = await C.encryptEntry(state.vaultKey, entry.id, next);
  const r = await withReauth(() => put(`/api/entries/${entry.id}`, { blob, revision: entry.revision }));
  entry.revision = r.revision;
  entry.data = next;
}

/**
 * Change master password AND rotate the vault key: every entry is re-encrypted
 * with a fresh key, so an old password or old wrapped key becomes useless.
 */
/**
 * Re-encrypts every entry under a fresh vault key protected by `newPassword`.
 * `oldKey` decrypts the current server copy (so we rotate exactly what is stored).
 * With `emergencyBytes`, the new vault key is also wrapped for that emergency key.
 */
async function rotate(oldKey, newPassword, { emergencyBytes = null, reason } = {}) {
  const v = await get('/api/vault');
  const plain = [];
  for (const e of v.entries) plain.push({ id: e.id, data: await C.decryptEntry(oldKey, e.id, e.blob) });
  const kdf = C.newKdfParams();
  const kek = await C.kekFromPassword(newPassword, kdf);
  const raw = C.newVaultKeyBytes();
  try {
    const newKey = await C.importVaultKey(raw);
    const wrappedKey = await C.wrapVaultKey(kek, raw);
    const emergencyWrapped = emergencyBytes ? await C.wrapVaultKeyEmergency(await C.kekFromEmergency(emergencyBytes), raw) : undefined;
    const entries = [];
    for (const p of plain) entries.push({ id: p.id, blob: await C.encryptEntry(newKey, p.id, p.data) });
    const r = await withReauth(() => put('/api/vault/key', { kdf, wrappedKey, keyVersion: v.keyVersion, entries, emergencyWrapped, reason }));
    state.vaultKey = newKey;
    state.vault = { kdf, wrappedKey, keyVersion: r.keyVersion, emergency: !!emergencyWrapped };
    await loadEntries((await get('/api/vault')).entries);
  } finally {
    raw.fill(0);
  }
}

/**
 * Change master password AND rotate the vault key. Returns { emergencyCleared }
 * when an emergency key existed (it wrapped the old key and must be re-issued).
 */
export async function changePassword(currentPassword, newPassword) {
  const v = await fetchVault();
  const oldRaw = await C.unwrapVaultKey(await C.kekFromPassword(currentPassword, v.kdf), v.wrappedKey); // verifies current password
  oldRaw.fill(0);
  const hadEmergency = !!v.emergencyWrapped;
  await rotate(state.vaultKey, newPassword);
  return { emergencyCleared: hadEmergency };
}

/** Creates (or replaces) the emergency key for the current vault key. Returns its text, shown once. */
export async function setupEmergencyKey(password) {
  const v = await fetchVault();
  const raw = await rawVaultKey(password); // DecryptError on wrong password
  try {
    const ek = await C.newEmergencyKey();
    const wrapped = await C.wrapVaultKeyEmergency(await C.kekFromEmergency(ek.bytes), raw);
    ek.bytes.fill(0);
    await withReauth(() => put('/api/vault/emergency', { wrappedKey: wrapped, keyVersion: v.keyVersion }));
    state.vault.emergency = true;
    return ek.text;
  } finally {
    raw.fill(0);
  }
}

export async function removeEmergencyKey() {
  await withReauth(() => del('/api/vault/emergency'));
  if (state.vault) state.vault.emergency = false;
}

/**
 * Forgotten master password: open the vault with the emergency key, set a new
 * master password (full key rotation) and issue a NEW emergency key (the used
 * one is retired). Returns the new emergency key text.
 */
export async function resetWithEmergencyKey(emergencyText, newPassword) {
  const bytes = await C.parseEmergencyKey(emergencyText);
  const v = await fetchVault();
  if (!v) throw new Error('vault_not_initialized');
  if (!v.emergencyWrapped) throw new I18nError('ek.notSet');
  let raw;
  try {
    raw = await C.unwrapVaultKeyEmergency(await C.kekFromEmergency(bytes), v.emergencyWrapped);
  } catch (e) {
    if (e instanceof C.DecryptError) throw new I18nError('ek.wrong');
    throw e;
  } finally {
    bytes.fill(0);
  }
  let oldKey;
  try {
    oldKey = await C.importVaultKey(raw);
  } finally {
    raw.fill(0);
  }
  const next = await C.newEmergencyKey();
  try {
    await rotate(oldKey, newPassword, { emergencyBytes: next.bytes, reason: 'emergency' });
  } finally {
    next.bytes.fill(0);
  }
  return next.text;
}

export async function exportBackup() {
  const v = await get('/api/vault');
  return {
    format: 'vaultotp-backup',
    version: 1,
    exportedAt: new Date().toISOString(),
    note: 'Encrypted. Requires the master password that was active at export time.',
    kdf: v.kdf,
    wrappedKey: v.wrappedKey,
    entries: v.entries.map((e) => ({ id: e.id, kind: e.kind || 'totp', blob: e.blob })),
  };
}

/** Decrypt an encrypted backup with its password; returns plaintext entries. */
export async function readBackup(backup, password) {
  if (backup?.format !== 'vaultotp-backup' || backup.version !== 1) throw new I18nError('backup.unknown');
  const kek = await C.kekFromPassword(password, C.assertKdf(backup.kdf));
  const raw = await C.unwrapVaultKey(kek, backup.wrappedKey);
  let key;
  try {
    key = await C.importVaultKey(raw);
  } finally {
    raw.fill(0);
  }
  const entries = [];
  const errors = [];
  for (const e of backup.entries || []) {
    try {
      const raw = await C.decryptEntry(key, e.id, e.blob);
      entries.push(raw.type === 'login' ? normalizeLogin(raw) : normalizeEntry(raw));
    } catch {
      errors.push(t('backup.corrupt', { id: String(e.id).slice(0, 8) }));
    }
  }
  return { entries, errors };
}

/** Imports 2FA codes and/or logins; stops adding a kind once its limit is reached. */
export async function importMany(list) {
  let added = 0;
  let dup = 0;
  let skipped = 0;
  const full = new Set();
  for (const data of list) {
    const kind = data.type === 'login' ? 'login' : 'totp';
    if (full.has(kind)) { skipped++; continue; }
    try {
      const r = kind === 'login' ? await addLogin(data) : await addEntry(data);
      if (r.duplicate) dup++;
      else added++;
    } catch (e) {
      if (!(e instanceof ApiError) || (e.code !== 'entry_limit' && e.code !== 'password_limit')) throw e;
      full.add(kind);
      skipped++;
    }
  }
  return { added, dup, skipped };
}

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
  state.vault = { kdf: v.kdf, wrappedKey: v.wrappedKey, keyVersion: v.keyVersion };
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
  const r = await put(`/api/entries/${entry.id}`, { blob, revision: entry.revision });
  entry.revision = r.revision;
  entry.data = clean;
  entry.hmacKey = await importHmacKey(clean.secret, clean.algorithm);
}

export async function deleteEntry(entry) {
  await del(`/api/entries/${entry.id}`);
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
  const r = await put(`/api/entries/${entry.id}`, { blob, revision: entry.revision });
  entry.revision = r.revision;
  entry.data = next;
}

/**
 * Change master password AND rotate the vault key: every entry is re-encrypted
 * with a fresh key, so an old password or old wrapped key becomes useless.
 */
export async function changePassword(currentPassword, newPassword) {
  const v = await fetchVault();
  const oldKek = await C.kekFromPassword(currentPassword, v.kdf);
  const oldRaw = await C.unwrapVaultKey(oldKek, v.wrappedKey); // verifies current password
  oldRaw.fill(0);
  const oldKey = state.vaultKey;
  // Decrypt from the server copy so we rotate exactly what is stored.
  const plain = [];
  for (const e of (await get('/api/vault')).entries) {
    plain.push({ id: e.id, data: await C.decryptEntry(oldKey, e.id, e.blob) });
  }
  const kdf = C.newKdfParams();
  const kek = await C.kekFromPassword(newPassword, kdf);
  const raw = C.newVaultKeyBytes();
  try {
    const newKey = await C.importVaultKey(raw);
    const wrappedKey = await C.wrapVaultKey(kek, raw);
    const entries = [];
    for (const p of plain) entries.push({ id: p.id, blob: await C.encryptEntry(newKey, p.id, p.data) });
    const r = await withReauth(() => put('/api/vault/key', { kdf, wrappedKey, keyVersion: v.keyVersion, entries }));
    state.vaultKey = newKey;
    state.vault = { kdf, wrappedKey, keyVersion: r.keyVersion };
    const fresh = await get('/api/vault');
    await loadEntries(fresh.entries);
  } finally {
    raw.fill(0);
  }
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

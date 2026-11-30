// Client-side, zero-knowledge key hierarchy (modelled on Bitwarden):
//
//   master password ──Argon2id(salt, m, t, p)──► master key (32 B)
//   master key ──HKDF-SHA256("vaultotp:kek:v1")──► KEK (AES-256-GCM)
//   KEK ──AES-GCM wrap──► vault key (random 32 B)      [stored on server, encrypted]
//   vault key ──AES-GCM(AAD = entry id)──► each TOTP entry [stored on server, encrypted]
//
// Optional passkey unlock: WebAuthn PRF output ──HKDF("vaultotp:prf-kek:v1")──► KEK₂,
// which wraps the same vault key. Nothing derived from the password or PRF ever
// leaves the browser.
import { argon2id } from 'hash-wasm';
import { bytesToB64url, b64urlToBytes } from './b64.js';

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

export const KDF_DEFAULTS = Object.freeze({ alg: 'argon2id', m: 65536, t: 3, p: 4 }); // 64 MiB, Bitwarden defaults
const KDF_BOUNDS = { m: [65536, 1048576], t: [3, 20], p: [1, 16] };

const AAD_VAULT_KEY = enc.encode('vaultotp:vault-key:v1');
const AAD_PRF_KEY = enc.encode('vaultotp:prf-vault-key:v1');
const entryAad = (id) => enc.encode(`vaultotp:entry:v1:${id}`);

export class DecryptError extends Error {}

/**
 * Reject KDF parameters below our floor. The server sends them back to us, so a
 * compromised server could otherwise downgrade the KDF to speed up cracking.
 */
export function assertKdf(k) {
  if (!k || k.alg !== 'argon2id') throw new Error('Unsupported KDF');
  for (const [key, [min, max]] of Object.entries(KDF_BOUNDS)) {
    if (!Number.isInteger(k[key]) || k[key] < min || k[key] > max) throw new Error(`KDF parameter ${key} out of bounds`);
  }
  const salt = b64urlToBytes(k.salt);
  if (salt.length < 16 || salt.length > 64) throw new Error('KDF salt length out of bounds');
  return k;
}

export function newKdfParams() {
  return { ...KDF_DEFAULTS, salt: bytesToB64url(crypto.getRandomValues(new Uint8Array(16))) };
}

export async function deriveMasterKey(password, kdf) {
  assertKdf(kdf);
  if (typeof password !== 'string' || !password.length) throw new Error('empty password');
  const pw = enc.encode(password.normalize('NFKC'));
  try {
    return await argon2id({
      password: pw,
      salt: b64urlToBytes(kdf.salt),
      parallelism: kdf.p,
      iterations: kdf.t,
      memorySize: kdf.m,
      hashLength: 32,
      outputType: 'binary',
    });
  } finally {
    pw.fill(0);
  }
}

async function hkdfAesKey(ikm, info) {
  const base = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode(info) },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function kekFromPassword(password, kdf) {
  const mk = await deriveMasterKey(password, kdf);
  try {
    return await hkdfAesKey(mk, 'vaultotp:kek:v1');
  } finally {
    mk.fill(0);
  }
}

export async function kekFromPrf(prfOutput) {
  if (!(prfOutput instanceof Uint8Array) || prfOutput.length < 32) throw new Error('invalid PRF output');
  return hkdfAesKey(prfOutput, 'vaultotp:prf-kek:v1');
}

async function seal(key, plaintext, aad) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, plaintext));
  return `v1.${bytesToB64url(iv)}.${bytesToB64url(ct)}`;
}

async function open(key, blob, aad) {
  const parts = typeof blob === 'string' ? blob.split('.') : [];
  if (parts.length !== 3 || parts[0] !== 'v1') throw new DecryptError('bad format');
  const iv = b64urlToBytes(parts[1]);
  const ct = b64urlToBytes(parts[2]);
  if (iv.length !== 12) throw new DecryptError('bad iv');
  try {
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, ct));
  } catch {
    throw new DecryptError('authentication failed');
  }
}

export const newVaultKeyBytes = () => crypto.getRandomValues(new Uint8Array(32));

export const wrapVaultKey = (kek, raw) => seal(kek, raw, AAD_VAULT_KEY);
export const unwrapVaultKey = (kek, blob) => open(kek, blob, AAD_VAULT_KEY);
export const wrapVaultKeyPrf = (kek, raw) => seal(kek, raw, AAD_PRF_KEY);
export const unwrapVaultKeyPrf = (kek, blob) => open(kek, blob, AAD_PRF_KEY);

/** Import as a non-extractable key: once unlocked, JS can use but not read it. */
export async function importVaultKey(raw) {
  if (raw.length !== 32) throw new DecryptError('bad vault key length');
  return subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

export async function encryptEntry(vaultKey, id, obj) {
  const pt = enc.encode(JSON.stringify(obj));
  try {
    return await seal(vaultKey, pt, entryAad(id));
  } finally {
    pt.fill(0);
  }
}

export async function decryptEntry(vaultKey, id, blob) {
  const pt = await open(vaultKey, blob, entryAad(id));
  try {
    return JSON.parse(dec.decode(pt));
  } finally {
    pt.fill(0);
  }
}

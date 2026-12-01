// Strict validation of the opaque data the client stores. The server never sees
// plaintext, but it still refuses malformed or oversized input.

const B64URL = /^[A-Za-z0-9_-]+$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export const LIMITS = {
  maxEntries: 1000,        // hard cap per kind, whatever the config says
  maxBlobChars: 8192,      // a 2FA code
  maxLoginBlobChars: 32768, // a login: notes + password history
  maxNameChars: 64,
  maxHeadChars: 262144, // encrypted vault head (ids + versions of up to 2000 items)
};
export const blobLimit = (kind) => (kind === 'login' ? LIMITS.maxLoginBlobChars : LIMITS.maxBlobChars);

/** "v1.<iv b64url (12 bytes)>.<ciphertext+tag b64url>" */
export function isCipherBlob(s, maxChars = LIMITS.maxBlobChars) {
  if (typeof s !== 'string' || s.length > maxChars) return false;
  const parts = s.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return false;
  const [, iv, ct] = parts;
  if (!B64URL.test(iv) || !B64URL.test(ct)) return false;
  if (Buffer.from(iv, 'base64url').length !== 12) return false;
  return Buffer.from(ct, 'base64url').length >= 16 + 1; // GCM tag + at least 1 byte
}

export function isUuid(s) {
  return typeof s === 'string' && UUID.test(s);
}

/**
 * KDF parameters. Minimums mirror Bitwarden's Argon2id defaults
 * (64 MiB, 3 iterations, 4 lanes); the client enforces the same floor so a
 * compromised server cannot silently downgrade the KDF.
 */
export function isKdf(k) {
  if (!k || typeof k !== 'object') return false;
  const keys = Object.keys(k).sort().join(',');
  if (keys !== 'alg,m,p,salt,t') return false;
  if (k.alg !== 'argon2id') return false;
  if (!Number.isInteger(k.m) || k.m < 65536 || k.m > 1048576) return false;
  if (!Number.isInteger(k.t) || k.t < 3 || k.t > 20) return false;
  if (!Number.isInteger(k.p) || k.p < 1 || k.p > 16) return false;
  if (typeof k.salt !== 'string' || !B64URL.test(k.salt)) return false;
  const saltLen = Buffer.from(k.salt, 'base64url').length;
  return saltLen >= 16 && saltLen <= 64;
}

export function cleanName(s) {
  if (typeof s !== 'string') return null;
  // Strip control chars; names are rendered with textContent on the client anyway.
  const t = s.replace(/[\u0000-\u001f\u007f]/g, '').trim();
  if (!t || t.length > LIMITS.maxNameChars) return null;
  return t;
}

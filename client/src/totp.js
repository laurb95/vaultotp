import { I18nError } from './i18n.js';

// RFC 4226 (HOTP) / RFC 6238 (TOTP) using WebCrypto HMAC.
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export const ALGORITHMS = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

export function base32Decode(input) {
  const s = String(input).toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
  if (!s.length) throw new Error('empty secret');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of s) {
    const idx = ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error('invalid base32 character');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

/** Normalise and validate a TOTP entry; throws with a user-facing reason. */
export function normalizeEntry(e) {
  const algorithm = String(e.algorithm || 'SHA1').toUpperCase().replace('-', '');
  if (!ALGORITHMS[algorithm]) throw new I18nError('entry.badAlgorithm');
  const digits = Number(e.digits ?? 6);
  if (![6, 7, 8].includes(digits)) throw new I18nError('entry.badDigits');
  const period = Number(e.period ?? 30);
  if (!Number.isInteger(period) || period < 10 || period > 300) throw new I18nError('entry.badPeriod');
  const secretBytes = base32Decode(e.secret);
  if (secretBytes.length < 8) throw new I18nError('entry.secretShort');
  if (secretBytes.length > 128) throw new I18nError('entry.secretLong');
  const issuer = String(e.issuer || '').trim().slice(0, 100);
  const label = String(e.label || '').trim().slice(0, 200);
  if (!issuer && !label) throw new I18nError('entry.needName');
  return {
    type: 'totp',
    issuer,
    label,
    secret: base32Encode(secretBytes),
    algorithm,
    digits,
    period,
    notes: String(e.notes || '').slice(0, 1000),
  };
}

export async function importHmacKey(secretB32, algorithm) {
  const raw = base32Decode(secretB32);
  try {
    return await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: ALGORITHMS[algorithm] }, false, ['sign']);
  } finally {
    raw.fill(0);
  }
}

export async function hotp(hmacKey, counter, digits) {
  const msg = new Uint8Array(8);
  let c = BigInt(counter);
  for (let i = 7; i >= 0; i--) {
    msg[i] = Number(c & 0xffn);
    c >>= 8n;
  }
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, msg));
  const off = mac[mac.length - 1] & 0x0f;
  const bin = ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

export function counterAt(period, nowMs = Date.now()) {
  return Math.floor(nowMs / 1000 / period);
}

export function secondsLeft(period, nowMs = Date.now()) {
  return period - (Math.floor(nowMs / 1000) % period);
}

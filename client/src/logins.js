// Password-manager items ("login"): validation, URLs, history, generator.
// Everything here runs in the browser on decrypted data; nothing is sent in clear.
import { I18nError } from './i18n.js';
import WORDS from './wordlist-eff.js';

export const LOGIN_LIMITS = { name: 200, username: 500, password: 1000, url: 2000, urls: 5, notes: 10000, history: 10 };

/** Only http(s) links are kept (no javascript:, data:, file: …). A bare host gets https://. */
export function normalizeUrl(raw) {
  let s = String(raw || '').trim();
  if (!s) return null;
  if (!/^[a-z][a-z0-9+.-]*:/i.test(s)) s = `https://${s}`;
  let u;
  try { u = new URL(s); } catch { return null; }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
  if (!u.hostname || u.username || u.password) return null; // no credentials embedded in URLs
  const out = u.href;
  return out.length <= LOGIN_LIMITS.url ? out : null;
}

export function hostOf(url) {
  try { return new URL(url).hostname.replace(/^www\./, ''); } catch { return ''; }
}

const str = (v, max) => String(v ?? '').slice(0, max);

/** Normalise + validate a login item; throws I18nError with a user-facing reason. */
export function normalizeLogin(e) {
  const urls = [];
  for (const raw of Array.isArray(e.urls) ? e.urls : String(e.urls || '').split(/\r?\n/)) {
    if (!String(raw).trim()) continue;
    const u = normalizeUrl(raw);
    if (!u) throw new I18nError('login.badUrl', { url: String(raw).slice(0, 60) });
    if (!urls.includes(u)) urls.push(u);
  }
  if (urls.length > LOGIN_LIMITS.urls) throw new I18nError('login.tooManyUrls', { n: LOGIN_LIMITS.urls });
  const username = str(e.username, LOGIN_LIMITS.username).trim();
  const password = String(e.password ?? '');
  if (password.length > LOGIN_LIMITS.password) throw new I18nError('login.passwordLong');
  const name = (str(e.name, LOGIN_LIMITS.name).trim() || hostOf(urls[0] || '') || username).slice(0, LOGIN_LIMITS.name);
  if (!name) throw new I18nError('login.needName');
  const history = (Array.isArray(e.history) ? e.history : [])
    .filter((x) => x && typeof x.password === 'string' && Number.isFinite(x.changedAt))
    .slice(0, LOGIN_LIMITS.history)
    .map((x) => ({ password: x.password.slice(0, LOGIN_LIMITS.password), changedAt: x.changedAt }));
  const now = Date.now();
  return {
    type: 'login',
    name,
    username,
    password,
    urls,
    notes: str(e.notes, LOGIN_LIMITS.notes),
    reprompt: !!e.reprompt,
    history,
    createdAt: Number.isFinite(e.createdAt) ? e.createdAt : now,
    updatedAt: Number.isFinite(e.updatedAt) ? e.updatedAt : now,
    passwordChangedAt: Number.isFinite(e.passwordChangedAt) ? e.passwordChangedAt : (Number.isFinite(e.createdAt) ? e.createdAt : now),
  };
}

/** Applies an edit; a changed password moves the old one into the history (newest first, max 10). */
export function applyLoginEdit(prev, next) {
  const now = Date.now();
  const merged = normalizeLogin({ ...prev, ...next, createdAt: prev.createdAt, history: prev.history, updatedAt: now });
  if (prev.password && merged.password !== prev.password) {
    merged.history = [{ password: prev.password, changedAt: now }, ...prev.history].slice(0, LOGIN_LIMITS.history);
    merged.passwordChangedAt = now;
  }
  return merged;
}

/** Same account = same normalised host (or name) + username + password. Used to skip import duplicates. */
export function loginKey(l) {
  return [hostOf(l.urls[0] || '') || l.name.toLowerCase(), l.username.toLowerCase(), l.password].join('\u0000');
}

// ------------------------------------------------------------------ generator

/** Uniform random integer in [0, n) using rejection sampling (no modulo bias). */
export function randomInt(n) {
  if (!Number.isInteger(n) || n <= 0 || n > 2 ** 32) throw new RangeError('bad range');
  const limit = Math.floor(2 ** 32 / n) * n;
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % n;
  }
}

function shuffle(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

export const CHARSETS = {
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lower: 'abcdefghijklmnopqrstuvwxyz',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.?/~',
};
const AMBIGUOUS = /[O0oIl1|`'"]/g;

/**
 * Random password with at least one character from every selected set.
 * @returns {{ password: string, bits: number }}
 */
export function generatePassword({ length = 20, upper = true, lower = true, digits = true, symbols = true, avoidAmbiguous = false } = {}) {
  const sets = Object.entries({ upper, lower, digits, symbols })
    .filter(([, on]) => on)
    .map(([k]) => (avoidAmbiguous ? CHARSETS[k].replace(AMBIGUOUS, '') : CHARSETS[k]));
  if (!sets.length) throw new I18nError('gen.noSets');
  const len = Math.max(Math.max(8, sets.length), Math.min(128, Math.floor(length)));
  const all = sets.join('');
  const chars = sets.map((s) => s[randomInt(s.length)]);
  while (chars.length < len) chars.push(all[randomInt(all.length)]);
  return { password: shuffle(chars).join(''), bits: Math.floor(len * Math.log2(all.length)) };
}

/**
 * Diceware passphrase from the EFF large wordlist (log2(7776) ≈ 12.9 bits per word).
 * @returns {{ password: string, bits: number }}
 */
export function generatePassphrase({ words = 5, separator = '-', capitalize = true, number = true } = {}) {
  const n = Math.max(3, Math.min(12, Math.floor(words)));
  const list = Array.from({ length: n }, () => {
    const w = WORDS[randomInt(WORDS.length)];
    return capitalize ? w[0].toUpperCase() + w.slice(1) : w;
  });
  let bits = n * Math.log2(WORDS.length);
  if (number) {
    const i = randomInt(n);
    list[i] += String(randomInt(10));
    bits += Math.log2(10) + Math.log2(n);
  }
  return { password: list.join(String(separator).slice(0, 3)), bits: Math.floor(bits) };
}

export const WORDLIST_SIZE = WORDS.length;

/** Master password suggestion: 6 random EFF words + a number (~80 bits). Always meets the master policy. */
export const generateMasterPassword = () => generatePassphrase({ words: 6, separator: '-', capitalize: true, number: true });

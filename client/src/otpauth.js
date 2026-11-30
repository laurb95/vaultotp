import { normalizeEntry } from './totp.js';
import { decodeMigration } from './migration.js';

/** Parse otpauth://totp/... into a normalised entry. */
export function parseOtpauth(uri) {
  let url;
  try {
    url = new URL(String(uri).trim());
  } catch {
    throw new Error('URI invalid');
  }
  if (url.protocol !== 'otpauth:') throw new Error('Nu este un URI otpauth://');
  const type = url.hostname.toLowerCase();
  if (type === 'hotp') throw new Error('HOTP (bazat pe contor) nu este suportat, doar TOTP');
  if (type !== 'totp') throw new Error(`Tip necunoscut: ${type}`);

  const rawLabel = decodeURIComponent(url.pathname.replace(/^\//, ''));
  let labelIssuer = '';
  let label = rawLabel;
  const colon = rawLabel.indexOf(':');
  if (colon >= 0) {
    labelIssuer = rawLabel.slice(0, colon).trim();
    label = rawLabel.slice(colon + 1).trim();
  }
  const p = url.searchParams;
  const secret = p.get('secret');
  if (!secret) throw new Error('Lipsește parametrul secret');
  return normalizeEntry({
    issuer: p.get('issuer') || labelIssuer,
    label,
    secret,
    algorithm: p.get('algorithm') || 'SHA1',
    digits: p.get('digits') || 6,
    period: p.get('period') || 30,
  });
}

export function toOtpauth(e) {
  const label = e.issuer ? `${e.issuer}:${e.label}` : e.label;
  const p = new URLSearchParams({ secret: e.secret, algorithm: e.algorithm, digits: String(e.digits), period: String(e.period) });
  if (e.issuer) p.set('issuer', e.issuer);
  return `otpauth://totp/${encodeURIComponent(label)}?${p}`;
}

/**
 * Accepts otpauth://, otpauth-migration:// (Google Authenticator export) or
 * several URIs separated by newlines. Returns { entries, errors }.
 */
export function parseAny(text) {
  const entries = [];
  const errors = [];
  for (const line of String(text).split(/\r?\n/).map((l) => l.trim()).filter(Boolean)) {
    try {
      if (line.toLowerCase().startsWith('otpauth-migration:')) {
        const r = decodeMigration(line);
        entries.push(...r.entries);
        errors.push(...r.errors);
      } else {
        entries.push(parseOtpauth(line));
      }
    } catch (e) {
      errors.push(e.message);
    }
  }
  return { entries, errors };
}

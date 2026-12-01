import { I18nError, t } from './i18n.js';
// Minimal protobuf decoder for Google Authenticator's "Transfer accounts" QR
// (otpauth-migration://offline?data=<base64 MigrationPayload>).
//
// message MigrationPayload { repeated OtpParameters otp_parameters = 1; ... }
// message OtpParameters {
//   bytes secret = 1; string name = 2; string issuer = 3;
//   Algorithm algorithm = 4;   // 0 unspec, 1 SHA1, 2 SHA256, 3 SHA512, 4 MD5
//   DigitCount digits = 5;     // 0 unspec, 1 six, 2 eight
//   OtpType type = 6;          // 0 unspec, 1 HOTP, 2 TOTP
//   int64 counter = 7;
// }
import { b64ToBytes } from './b64.js';
import { base32Encode, normalizeEntry } from './totp.js';

function readVarint(buf, pos) {
  let result = 0n;
  let shift = 0n;
  for (let i = 0; i < 10; i++) {
    if (pos.i >= buf.length) throw new Error('truncated varint');
    const b = buf[pos.i++];
    result |= BigInt(b & 0x7f) << shift;
    if (!(b & 0x80)) return result;
    shift += 7n;
  }
  throw new Error('varint too long');
}

function* fields(buf) {
  const pos = { i: 0 };
  while (pos.i < buf.length) {
    const key = Number(readVarint(buf, pos));
    const field = key >>> 3;
    const wire = key & 7;
    if (wire === 0) yield { field, wire, value: readVarint(buf, pos) };
    else if (wire === 2) {
      const len = Number(readVarint(buf, pos));
      if (len < 0 || pos.i + len > buf.length) throw new Error('truncated field');
      yield { field, wire, value: buf.subarray(pos.i, pos.i + len) };
      pos.i += len;
    } else if (wire === 1) pos.i += 8;
    else if (wire === 5) pos.i += 4;
    else throw new Error(`unsupported wire type ${wire}`);
    if (pos.i > buf.length) throw new Error('truncated');
  }
}

const ALG = { 0: 'SHA1', 1: 'SHA1', 2: 'SHA256', 3: 'SHA512' };
const DIG = { 0: 6, 1: 6, 2: 8 };
const td = new TextDecoder();

export function decodeMigration(uri) {
  const url = new URL(uri);
  if (url.protocol !== 'otpauth-migration:') throw new I18nError('otp.notMigration');
  const data = url.searchParams.get('data');
  if (!data) throw new I18nError('otp.noData');
  const payload = b64ToBytes(data);
  const entries = [];
  const errors = [];
  for (const f of fields(payload)) {
    if (f.field !== 1 || f.wire !== 2) continue;
    const p = { secret: null, name: '', issuer: '', algorithm: 0, digits: 0, type: 0 };
    for (const g of fields(f.value)) {
      if (g.field === 1 && g.wire === 2) p.secret = g.value;
      else if (g.field === 2 && g.wire === 2) p.name = td.decode(g.value);
      else if (g.field === 3 && g.wire === 2) p.issuer = td.decode(g.value);
      else if (g.field === 4 && g.wire === 0) p.algorithm = Number(g.value);
      else if (g.field === 5 && g.wire === 0) p.digits = Number(g.value);
      else if (g.field === 6 && g.wire === 0) p.type = Number(g.value);
    }
    const display = p.issuer || p.name || t('otp.noName');
    if (p.type === 1) { errors.push(t('otp.migHotp', { name: display })); continue; }
    if (!(p.algorithm in ALG)) { errors.push(t('otp.migAlg', { name: display })); continue; }
    if (!p.secret) { errors.push(t('otp.migNoSecret', { name: display })); continue; }
    let label = p.name;
    let issuer = p.issuer;
    const colon = label.indexOf(':');
    if (colon >= 0) {
      if (!issuer) issuer = label.slice(0, colon).trim();
      label = label.slice(colon + 1).trim();
    }
    try {
      entries.push(normalizeEntry({
        issuer, label, secret: base32Encode(p.secret), algorithm: ALG[p.algorithm], digits: DIG[p.digits] ?? 6, period: 30,
      }));
    } catch (e) {
      errors.push(`${display}: ${e.message}`);
    }
  }
  return { entries, errors };
}

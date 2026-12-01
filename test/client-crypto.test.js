import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as C from '../client/src/crypto.js';
import { base32Decode, base32Encode, importHmacKey, hotp, counterAt, normalizeEntry } from '../client/src/totp.js';
import { parseOtpauth, parseAny, toOtpauth } from '../client/src/otpauth.js';
import { bytesToB64url } from '../client/src/b64.js';
import { _forceLang } from '../client/src/i18n.js';

_forceLang('en'); // error messages are asserted in English

// --------------------------------------------------------------- RFC 6238 Appendix B
const SEEDS = {
  SHA1: '12345678901234567890',
  SHA256: '12345678901234567890123456789012',
  SHA512: '1234567890123456789012345678901234567890123456789012345678901234',
};
const VECTORS = [
  [59, '94287082', '46119246', '90693936'],
  [1111111109, '07081804', '68084774', '25091201'],
  [1111111111, '14050471', '67062674', '99943326'],
  [1234567890, '89005924', '91819424', '93441116'],
  [2000000000, '69279037', '90698825', '38618901'],
  [20000000000, '65353130', '77737706', '47863826'],
];

test('TOTP matches RFC 6238 test vectors (SHA1/256/512, 8 digits)', async () => {
  for (const [alg, idx] of [['SHA1', 1], ['SHA256', 2], ['SHA512', 3]]) {
    const secret = base32Encode(new TextEncoder().encode(SEEDS[alg]));
    const key = await importHmacKey(secret, alg);
    for (const v of VECTORS) {
      assert.equal(await hotp(key, counterAt(30, v[0] * 1000), 8), v[idx], `${alg} @ ${v[0]}`);
    }
  }
});

test('HOTP matches RFC 4226 Appendix D', async () => {
  const key = await importHmacKey(base32Encode(new TextEncoder().encode(SEEDS.SHA1)), 'SHA1');
  const expected = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
  for (let i = 0; i < expected.length; i++) assert.equal(await hotp(key, i, 6), expected[i]);
});

test('base32 round trip, lowercase, spaces and padding', () => {
  const bytes = crypto.getRandomValues(new Uint8Array(37));
  assert.deepEqual(base32Decode(base32Encode(bytes)), bytes);
  assert.deepEqual(base32Decode('jbsw y3dp ehpk 3pxp'), base32Decode('JBSWY3DPEHPK3PXP'));
  assert.deepEqual(base32Decode('MZXW6==='), new TextEncoder().encode('foo'));
  assert.throws(() => base32Decode('ABC1'), /invalid base32/);
});

test('normalizeEntry rejects bad parameters', () => {
  const ok = { issuer: 'X', label: 'y', secret: 'JBSWY3DPEHPK3PXP' };
  assert.equal(normalizeEntry(ok).digits, 6);
  assert.throws(() => normalizeEntry({ ...ok, digits: 5 }));
  assert.throws(() => normalizeEntry({ ...ok, algorithm: 'MD5' }));
  assert.throws(() => normalizeEntry({ ...ok, period: 1 }));
  assert.throws(() => normalizeEntry({ ...ok, secret: 'AAAA' }), /too short/);
  assert.throws(() => normalizeEntry({ ...ok, issuer: '', label: '' }));
});

// --------------------------------------------------------------- otpauth
test('parseOtpauth handles issuer prefix, params and encoding', () => {
  const e = parseOtpauth('otpauth://totp/ACME%20Co:john.doe%40email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60');
  assert.deepEqual(
    { issuer: e.issuer, label: e.label, algorithm: e.algorithm, digits: e.digits, period: e.period },
    { issuer: 'ACME Co', label: 'john.doe@email.com', algorithm: 'SHA256', digits: 8, period: 60 },
  );
  const back = parseOtpauth(toOtpauth(e));
  assert.deepEqual(back, e);
  assert.throws(() => parseOtpauth('otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1'), /HOTP/);
  assert.throws(() => parseOtpauth('https://evil.example'), /otpauth/);
});

// Build a Google Authenticator migration payload by hand (protobuf).
function pbVarint(n) {
  const out = [];
  do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; out.push(b); } while (n);
  return out;
}
const pbBytes = (field, bytes) => [...pbVarint((field << 3) | 2), ...pbVarint(bytes.length), ...bytes];
const pbInt = (field, v) => [...pbVarint(field << 3), ...pbVarint(v)];

test('parseAny decodes Google Authenticator otpauth-migration export', () => {
  const te = new TextEncoder();
  const secret = te.encode('12345678901234567890');
  const otp1 = [...pbBytes(1, secret), ...pbBytes(2, te.encode('alice@example.com')), ...pbBytes(3, te.encode('Example')), ...pbInt(4, 1), ...pbInt(5, 1), ...pbInt(6, 2)];
  const otp2 = [...pbBytes(1, secret), ...pbBytes(2, te.encode('Svc:bob')), ...pbInt(4, 2), ...pbInt(5, 2), ...pbInt(6, 2)];
  const hotpP = [...pbBytes(1, secret), ...pbBytes(2, te.encode('counter')), ...pbInt(6, 1)];
  const payload = new Uint8Array([...pbBytes(1, otp1), ...pbBytes(1, otp2), ...pbBytes(1, hotpP), ...pbInt(2, 1)]);
  const data = Buffer.from(payload).toString('base64');
  const { entries, errors } = parseAny(`otpauth-migration://offline?data=${encodeURIComponent(data)}`);
  assert.equal(entries.length, 2);
  assert.deepEqual([entries[0].issuer, entries[0].label, entries[0].algorithm, entries[0].digits], ['Example', 'alice@example.com', 'SHA1', 6]);
  assert.deepEqual([entries[1].issuer, entries[1].label, entries[1].algorithm, entries[1].digits], ['Svc', 'bob', 'SHA256', 8]);
  assert.equal(entries[0].secret, base32Encode(secret));
  assert.equal(errors.length, 1);
  assert.match(errors[0], /HOTP/);
});

test('migration decoder rejects truncated payloads without throwing out of parseAny', () => {
  const { entries, errors } = parseAny('otpauth-migration://offline?data=CgUKAw');
  assert.equal(entries.length, 0);
  assert.equal(errors.length, 1);
});

// --------------------------------------------------------------- key hierarchy
const FAST_KDF = (salt) => ({ alg: 'argon2id', m: 65536, t: 3, p: 1, salt });

test('KDF floor: refuses downgraded parameters', () => {
  const salt = bytesToB64url(new Uint8Array(16));
  assert.doesNotThrow(() => C.assertKdf(FAST_KDF(salt)));
  assert.throws(() => C.assertKdf({ ...FAST_KDF(salt), m: 1024 }));
  assert.throws(() => C.assertKdf({ ...FAST_KDF(salt), t: 1 }));
  assert.throws(() => C.assertKdf({ ...FAST_KDF(salt), alg: 'pbkdf2' }));
  assert.throws(() => C.assertKdf({ ...FAST_KDF(bytesToB64url(new Uint8Array(4))) }));
});

test('Argon2id output matches the reference implementation (libargon2 via argon2-cffi)', async () => {
  // Expected value computed with: argon2.low_level.hash_secret_raw(pw, salt, t=3, m=65536, p=1, len=32, Type.ID)
  const kdf = FAST_KDF(bytesToB64url(new TextEncoder().encode('saltsaltsaltsalt')));
  const a = await C.deriveMasterKey('correct horse battery staple', kdf);
  assert.equal(Buffer.from(a).toString('hex'), '6a4ebe4b02cec6bcbad430e30f0d2e0c1059d5cd28e4ea46278a47308fc91210');
  const c = await C.deriveMasterKey('correct horse battery stapl3', kdf);
  assert.notDeepEqual(a, c);
});

test('wrap/unwrap vault key; wrong password fails with DecryptError', async () => {
  const kdf = FAST_KDF(bytesToB64url(crypto.getRandomValues(new Uint8Array(16))));
  const raw = C.newVaultKeyBytes();
  const wrapped = await C.wrapVaultKey(await C.kekFromPassword('pässwörd-long-enough', kdf), raw);
  assert.match(wrapped, /^v1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+$/);
  // NFKC normalisation: composed vs decomposed umlauts derive the same key.
  const unwrapped = await C.unwrapVaultKey(await C.kekFromPassword('pässwörd-long-enough', kdf), wrapped);
  assert.deepEqual(unwrapped, raw);
  await assert.rejects(C.unwrapVaultKey(await C.kekFromPassword('wrong-password-123', kdf), wrapped), C.DecryptError);
  // A PRF-wrapped blob cannot be confused with a password-wrapped one (different AAD).
  const kek = await C.kekFromPassword('pässwörd-long-enough', kdf);
  await assert.rejects(C.unwrapVaultKeyPrf(kek, wrapped), C.DecryptError);
});

test('entries are bound to their id (AAD) and tamper-evident', async () => {
  const key = await C.importVaultKey(C.newVaultKeyBytes());
  const id = crypto.randomUUID();
  const data = { issuer: 'X', label: 'y', secret: 'JBSWY3DPEHPK3PXP' };
  const blob = await C.encryptEntry(key, id, data);
  assert.deepEqual(await C.decryptEntry(key, id, blob), data);
  await assert.rejects(C.decryptEntry(key, crypto.randomUUID(), blob), C.DecryptError);
  const [v, iv, ct] = blob.split('.');
  const flipped = ct.slice(0, -2) + (ct.at(-2) === 'A' ? 'B' : 'A') + ct.at(-1);
  await assert.rejects(C.decryptEntry(key, id, `${v}.${iv}.${flipped}`), C.DecryptError);
  // Same plaintext encrypts differently each time (random IV).
  assert.notEqual(blob, await C.encryptEntry(key, id, data));
});

test('vault key is non-extractable', async () => {
  const key = await C.importVaultKey(C.newVaultKeyBytes());
  assert.equal(key.extractable, false);
  await assert.rejects(crypto.subtle.exportKey('raw', key));
});

test('PRF path: wrap with PRF-derived KEK', async () => {
  const prf = crypto.getRandomValues(new Uint8Array(32));
  const raw = C.newVaultKeyBytes();
  const wrapped = await C.wrapVaultKeyPrf(await C.kekFromPrf(prf), raw);
  assert.deepEqual(await C.unwrapVaultKeyPrf(await C.kekFromPrf(prf), wrapped), raw);
  await assert.rejects(C.unwrapVaultKeyPrf(await C.kekFromPrf(crypto.getRandomValues(new Uint8Array(32))), wrapped), C.DecryptError);
});

// --------------------------------------------------------------- emergency key
test('emergency key: 256-bit, 56 chars in groups of 4, checksum catches typos, tolerant input', async () => {
  const ek = await C.newEmergencyKey();
  assert.match(ek.text, /^([0-9A-HJKMNP-TV-Z]{4}-){13}[0-9A-HJKMNP-TV-Z]{4}$/);
  assert.equal(ek.bytes.length, 32);
  assert.deepEqual(await C.parseEmergencyKey(ek.text), ek.bytes);
  assert.deepEqual(await C.parseEmergencyKey(ek.text.toLowerCase().replace(/-/g, ' ')), ek.bytes);
  // One wrong character → checksum error, not a silent wrong key.
  const chars = ek.text.split('');
  const i = chars.findIndex((c) => c !== '-');
  chars[i] = chars[i] === 'A' ? 'B' : 'A';
  await assert.rejects(C.parseEmergencyKey(chars.join('')), /typo/);
  await assert.rejects(C.parseEmergencyKey('ABCD-EFGH'), /not a valid/);
  const another = await C.newEmergencyKey();
  assert.notEqual(another.text, ek.text);
});

test('emergency key wraps the vault key; other keys and other wrap types cannot open it', async () => {
  const raw = C.newVaultKeyBytes();
  const ek = await C.newEmergencyKey();
  const wrapped = await C.wrapVaultKeyEmergency(await C.kekFromEmergency(ek.bytes), raw);
  assert.deepEqual(await C.unwrapVaultKeyEmergency(await C.kekFromEmergency(await C.parseEmergencyKey(ek.text)), wrapped), raw);
  const other = await C.newEmergencyKey();
  await assert.rejects(C.unwrapVaultKeyEmergency(await C.kekFromEmergency(other.bytes), wrapped), C.DecryptError);
  // Domain separation: the same 32 bytes used as a PRF output cannot open an emergency wrap.
  await assert.rejects(C.unwrapVaultKeyPrf(await C.kekFromPrf(ek.bytes), wrapped), C.DecryptError);
});

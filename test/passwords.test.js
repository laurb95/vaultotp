import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { _forceLang } from '../client/src/i18n.js';
import { normalizeLogin, applyLoginEdit, normalizeUrl, loginKey, generatePassword, generatePassphrase, generateMasterPassword, randomInt, CHARSETS, WORDLIST_SIZE } from '../client/src/logins.js';
import WORDS from '../client/src/wordlist-eff.js';
import { parseCsv, loginsFromCsv } from '../client/src/csv.js';
import { countFromRange, rangeQuery, pwnedCount, _sha1Hex } from '../client/src/hibp.js';
import { estimate, MASTER_MIN_SCORE, MASTER_MIN_LENGTH } from '../client/src/strength.js';

_forceLang('en');

// ------------------------------------------------------------------ wordlist
test('EFF wordlist is the official large list (7776 words, known SHA-256)', () => {
  assert.equal(WORDLIST_SIZE, 7776);
  assert.equal(new Set(WORDS).size, 7776);
  // Rebuild eff_large_wordlist.txt ("11111\tabacus\n…") and compare with the published hash.
  const digits = [];
  for (let i = 0; i < 7776; i++) {
    let n = i;
    let s = '';
    for (let k = 0; k < 5; k++) { s = String((n % 6) + 1) + s; n = Math.floor(n / 6); }
    digits.push(s);
  }
  const file = WORDS.map((w, i) => `${digits[i]}\t${w}\n`).join('');
  assert.equal(crypto.createHash('sha256').update(file).digest('hex'), 'addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e');
});

// ------------------------------------------------------------------ generator
test('randomInt is unbiased enough and in range', () => {
  const counts = new Array(7).fill(0);
  for (let i = 0; i < 70000; i++) counts[randomInt(7)]++;
  for (const c of counts) assert.ok(c > 9000 && c < 11000, `bucket ${c}`);
  assert.throws(() => randomInt(0));
});

test('generatePassword honours length and includes every selected set', () => {
  for (let i = 0; i < 200; i++) {
    const { password, bits } = generatePassword({ length: 16 });
    assert.equal(password.length, 16);
    for (const set of Object.values(CHARSETS)) assert.ok([...password].some((c) => set.includes(c)), password);
    assert.ok(bits >= 100);
  }
  const digitsOnly = generatePassword({ length: 12, upper: false, lower: false, symbols: false });
  assert.match(digitsOnly.password, /^\d{12}$/);
  assert.doesNotMatch(generatePassword({ length: 64, avoidAmbiguous: true }).password, /[O0oIl1|`'"]/);
  assert.equal(generatePassword({ length: 2 }).password.length, 8, 'minimum length 8');
  assert.throws(() => generatePassword({ upper: false, lower: false, digits: false, symbols: false }), /at least one/);
  const set = new Set(Array.from({ length: 1000 }, () => generatePassword().password));
  assert.equal(set.size, 1000, 'no repeats');
});

test('generatePassphrase uses EFF words, separator, capitalisation and a digit', () => {
  const { password, bits } = generatePassphrase({ words: 6 });
  const parts = password.split('-');
  assert.equal(parts.length, 6);
  assert.equal(parts.filter((p) => /\d$/.test(p)).length, 1);
  for (const p of parts) assert.ok(WORDS.includes(p.replace(/\d$/, '').toLowerCase()), p);
  assert.ok(bits >= 77, `bits ${bits}`);
  assert.equal(generatePassphrase({ words: 1 }).password.split('-').length, 3, 'minimum 3 words');
});

// ------------------------------------------------------------------ logins
test('normalizeUrl keeps only http(s), adds https to bare hosts, rejects embedded credentials', () => {
  assert.equal(normalizeUrl('github.com/login'), 'https://github.com/login');
  assert.equal(normalizeUrl('http://intranet.local:8080/'), 'http://intranet.local:8080/');
  for (const bad of ['javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'data:text/html,<b>x', 'file:///etc/passwd', 'https://user:pw@evil.test', 'vbscript:x']) {
    assert.equal(normalizeUrl(bad), null, bad);
  }
});

test('normalizeLogin validates and derives a name', () => {
  const l = normalizeLogin({ username: 'ana@ex.ro', password: 'x', urls: 'https://www.github.com/login\nhttps://www.github.com/login' });
  assert.equal(l.type, 'login');
  assert.equal(l.name, 'github.com');
  assert.deepEqual(l.urls, ['https://www.github.com/login'], 'deduplicated');
  assert.throws(() => normalizeLogin({ name: 'x', urls: ['javascript:alert(1)'] }), /Invalid link/);
  assert.throws(() => normalizeLogin({}), /Fill in a name/);
  assert.throws(() => normalizeLogin({ name: 'x', password: 'p'.repeat(1001) }), /too long/);
  assert.throws(() => normalizeLogin({ name: 'x', urls: ['a.ro', 'b.ro', 'c.ro', 'd.ro', 'e.ro', 'f.ro'] }), /At most 5/);
});

test('editing a password keeps a capped history; other edits do not', () => {
  let l = normalizeLogin({ name: 'Bank', username: 'u', password: 'p0' });
  l = applyLoginEdit(l, { notes: 'n' });
  assert.equal(l.history.length, 0);
  for (let i = 1; i <= 12; i++) l = applyLoginEdit(l, { password: `p${i}` });
  assert.equal(l.password, 'p12');
  assert.equal(l.history.length, 10);
  assert.equal(l.history[0].password, 'p11', 'newest first');
  assert.ok(l.passwordChangedAt >= l.createdAt);
});

test('loginKey identifies duplicates across www / case', () => {
  const a = normalizeLogin({ name: 'A', username: 'Ana', password: 'x', urls: ['https://www.site.ro'] });
  const b = normalizeLogin({ name: 'B', username: 'ana', password: 'x', urls: ['site.ro/login'] });
  assert.equal(loginKey(a), loginKey(b));
});

// ------------------------------------------------------------------ CSV
test('CSV parser handles quotes, commas, newlines and BOM', () => {
  const rows = parseCsv('﻿a,b,c\r\n"x, y","say ""hi""","multi\nline"\n');
  assert.deepEqual(rows, [['a', 'b', 'c'], ['x, y', 'say "hi"', 'multi\nline']]);
});

test('imports Chrome, Firefox and Bitwarden CSV exports', () => {
  const chrome = loginsFromCsv('name,url,username,password,note\nGitHub,https://github.com/,ana,pa$$,\n');
  assert.equal(chrome.logins.length, 1);
  assert.equal(chrome.logins[0].password, 'pa$$');
  const firefox = loginsFromCsv('"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"\n"https://a.ro","u","p",,"https://a.ro","{x}","1","1","1"\n');
  assert.equal(firefox.logins[0].urls[0], 'https://a.ro');
  const bw = loginsFromCsv('folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Mail,,,0,https://mail.ro,u,p,JBSWY3DPEHPK3PXP\n,,note,Secret note,text,,0,,,,\n');
  assert.equal(bw.logins.length, 1);
  assert.equal(bw.skipped, 1, 'non-login items skipped');
  assert.equal(bw.withTotp, 1);
  assert.equal(loginsFromCsv('a,b\n1,2').recognized, false);
});

// ------------------------------------------------------------------ HIBP
test('HIBP: only the 5-char prefix is sent; suffix matched locally; padding ignored', async () => {
  const hash = await _sha1Hex('password');
  assert.equal(hash, '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8');
  const { prefix, suffix } = rangeQuery(hash);
  assert.equal(prefix, '5BAA6');
  assert.equal(countFromRange(`003D68EB55068C33ACE09247EE4C639306B:3\r\n${suffix}:9545824\r\nFFFFF00000000000000000000000000000:0`, suffix), 9545824);
  assert.equal(countFromRange('0000000000000000000000000000000000A:0', suffix), 0);
  const seen = [];
  const fake = async (url, init) => {
    seen.push({ url, init });
    return { ok: true, text: async () => `${suffix}:42` };
  };
  assert.equal(await pwnedCount('password', fake), 42);
  assert.equal(seen[0].url, 'https://api.pwnedpasswords.com/range/5BAA6');
  assert.equal(seen[0].init.credentials, 'omit');
  assert.equal(seen[0].init.headers['Add-Padding'], 'true');
  assert.ok(!seen[0].url.includes(suffix) && !JSON.stringify(seen[0].init).includes(suffix), 'hash suffix never sent');
  assert.ok(!JSON.stringify(seen).includes('"password"'), 'password never sent');
});

// ------------------------------------------------------------------ strength / master password policy
test('master password policy rejects common and app-related passwords', async () => {
  for (const weak of ['password123456', 'Parola2024!!', 'vaultotp2024!', 'qwertyuiop123']) {
    assert.ok((await estimate(weak)).score < MASTER_MIN_SCORE, weak);
  }
  for (const strong of ['correct horse battery staple 42', 'Plumbing-Ascend-Overlying7-Rarity', 'xK9#mQ2$vL7@pR4!zT']) {
    assert.equal((await estimate(strong)).score, MASTER_MIN_SCORE, strong);
  }
});

test('generated master passwords always meet the master policy (length, zxcvbn score 4, ~80 bits), never repeat', async () => {
  const seen = new Set();
  for (let i = 0; i < 40; i++) {
    const { password, bits } = generateMasterPassword();
    assert.ok(password.length >= MASTER_MIN_LENGTH, password);
    assert.ok(bits >= 77, String(bits));
    assert.equal((await estimate(password)).score, MASTER_MIN_SCORE, password);
    assert.ok(!seen.has(password));
    seen.add(password);
  }
});

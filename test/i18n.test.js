import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DICT, t, _forceLang, I18nError } from '../client/src/i18n.js';

const SRC = path.resolve(import.meta.dirname, '../client/src');

test('English and Romanian define exactly the same keys', () => {
  const en = Object.keys(DICT.en).sort();
  const ro = Object.keys(DICT.ro).sort();
  assert.deepEqual(en.filter((k) => !DICT.ro[k]), [], 'missing in ro');
  assert.deepEqual(ro.filter((k) => !DICT.en[k]), [], 'missing in en');
});

test('placeholders match between languages', () => {
  const vars = (s) => [...String(s).matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort().join(',');
  for (const k of Object.keys(DICT.en)) assert.equal(vars(DICT.ro[k]), vars(DICT.en[k]), k);
});

test('every literal t(\'…\') / I18nError(\'…\') key used in client/src exists', () => {
  const missing = [];
  for (const f of fs.readdirSync(SRC).filter((n) => n.endsWith('.js') && n !== 'i18n.js')) {
    const code = fs.readFileSync(path.join(SRC, f), 'utf8');
    for (const m of code.matchAll(/(?:\bt|I18nError)\('([\w.]+)'/g)) if (!(m[1] in DICT.en)) missing.push(`${f}: ${m[1]}`);
  }
  assert.deepEqual(missing, []);
});

test('every server error code and event type has a translation', () => {
  const server = fs.readFileSync(path.resolve(SRC, '../../server/app.js'), 'utf8');
  // Every quoted word inside fail(…) / ev(…) calls, including ternaries.
  const quoted = (re) => new Set([...server.matchAll(re)].flatMap((m) => [...m[1].matchAll(/'(\w+)'/g)].map((q) => q[1])));
  const codes = quoted(/fail\(\d+, ([^)]*)\)/g);
  const internal = new Set(['totp', 'login', 'bad_request', 'bad_webauthn_response', 'bad_entry', 'bad_vault_params', 'bad_wrapped_key', 'not_found', 'exists',
    'credential_exists', 'too_many_entries', 'vault_not_initialized', 'already_initialized', 'setup_required', 'reauth_required']);
  const untranslated = [...codes].filter((c) => !internal.has(c) && !DICT.en[`err.${c}`]);
  assert.deepEqual(untranslated, [], 'user-facing server errors need err.<code>');
  const events = new Set([...quoted(/ev\(req, [^,]+, ([^;]*?)\)(?:;|$)/gm)].filter((w) => w.includes('_') || ['login'].includes(w)));
  const script = fs.readFileSync(path.resolve(SRC, '../../scripts/enroll-token.js'), 'utf8');
  for (const m of script.matchAll(/events\.add\([^,]+, '(\w+)'/g)) events.add(m[1]);
  assert.deepEqual([...events].filter((e) => !DICT.en[`ev.${e}`]), []);
});

test('t() interpolates and falls back; I18nError carries its key', () => {
  _forceLang('ro');
  assert.equal(t('login.pitchFree', { limit: 5 }), 'Gratuit până la 5 coduri 2FA');
  _forceLang('en');
  assert.equal(t('login.pitchFree', { limit: 5 }), 'Free for up to 5 2FA codes');
  assert.equal(t('no.such.key'), 'no.such.key');
  const e = new I18nError('otp.unknownType', { type: 'x' });
  assert.equal(e.key, 'otp.unknownType');
  assert.equal(e.message, 'Unknown type: x');
});

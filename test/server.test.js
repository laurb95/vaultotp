import { withHead } from './helpers/head.js';
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { loadConfig } from '../server/config.js';
import { openDb, sha256 } from '../server/db.js';
import { buildApp } from '../server/app.js';
import { isAllowed, parseCidrList } from '../server/cidr.js';

const ORIGIN = 'https://vault.test';
const env = { ORIGIN, RP_ID: 'vault.test', ALLOWED_CIDRS: '127.0.0.1/32,10.8.0.0/24' };

let app;
let repo;
beforeEach(async () => {
  repo = openDb(':memory:');
  app = await buildApp(loadConfig(env), repo, { logger: false });
});
afterEach(async () => {
  await app.close();
});

const blob = (n = 32) => `v1.${crypto.randomBytes(12).toString('base64url')}.${crypto.randomBytes(n).toString('base64url')}`;
const kdf = () => ({ alg: 'argon2id', m: 65536, t: 3, p: 4, salt: crypto.randomBytes(16).toString('base64url') });

/** Simulates a successful passkey login by inserting a user (optional) + credential + session. */
function login({ authAgoMs = 0, userId } = {}) {
  const uid = userId ?? repo.users.create(repo.newHandle(), null);
  const credId = crypto.randomBytes(16).toString('base64url');
  repo.credentials.insert({ id: credId, user_id: uid, public_key: Buffer.alloc(10), counter: 0, transports: '[]', name: 'test', device_type: 'singleDevice', backed_up: 0 });
  const token = crypto.randomBytes(32).toString('base64url');
  repo.sessions.create(sha256(token), uid, credId);
  if (authAgoMs) repo.db.prepare('UPDATE sessions SET auth_at = ? WHERE token_hash = ?').run(Date.now() - authAgoMs, sha256(token));
  return { cookie: `__Host-vaultotp=${token}`, credId, userId: uid };
}

async function withApp(extraEnv, fn) {
  const r = openDb(':memory:');
  const a = await buildApp(loadConfig({ ...env, ...extraEnv }), r, { logger: false });
  try { return await fn(a, r); } finally { await a.close(); }
}

const rawReq = (method, url, { cookie, body, origin = ORIGIN, ip, headers = {} } = {}) =>
  app.inject({
    method,
    url,
    remoteAddress: ip,
    headers: {
      ...(cookie ? { cookie } : {}),
      ...(origin ? { origin } : {}),
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
      ...headers,
    },
    payload: body !== undefined ? JSON.stringify(body) : undefined,
  });
/** Like rawReq, but fills in the vault head for writes that need it (see helpers/head.js). */
const req = async (method, url, opts = {}) => {
  const fetchVault = () => rawReq('GET', '/api/vault', { cookie: opts.cookie, ip: opts.ip });
  const body = opts.noHead ? opts.body : await withHead(method, url, opts.body, fetchVault);
  return rawReq(method, url, { ...opts, body });
};

// ------------------------------------------------------------------ config & network
test('config fails closed', () => {
  assert.throws(() => loadConfig({ ...env, ALLOWED_CIDRS: '' }), /ALLOWED_CIDRS/);
  assert.throws(() => loadConfig({ ...env, ORIGIN: 'http://vault.test' }), /https/);
  assert.throws(() => loadConfig({ ...env, RP_ID: 'other.test' }), /RP_ID/);
  assert.throws(() => loadConfig({ ...env, ORIGIN: 'https://vault.test/' }), /bare origin/);
  assert.throws(() => loadConfig({ ...env, ALLOWED_CIDRS: '10.0.0.0/33' }), /prefix/);
  assert.doesNotThrow(() => loadConfig({ ...env, ORIGIN: 'http://localhost:3000', RP_ID: 'localhost' }));
});

test('CIDR allowlist incl. IPv4-mapped IPv6', () => {
  const bl = parseCidrList('10.8.0.0/24, fd00:abcd::/64');
  assert.ok(isAllowed(bl, '10.8.0.7'));
  assert.ok(isAllowed(bl, '::ffff:10.8.0.7'));
  assert.ok(isAllowed(bl, 'fd00:abcd::1'));
  assert.ok(!isAllowed(bl, '10.8.1.1'));
  assert.ok(!isAllowed(bl, '8.8.8.8'));
  assert.ok(!isAllowed(bl, 'garbage'));
  assert.ok(!isAllowed(bl, undefined));
});

test('requests from outside the VPN allowlist are rejected, including static files', async () => {
  for (const url of ['/', '/app.js', '/api/status']) {
    const r = await req('GET', url, { ip: '203.0.113.5' });
    assert.equal(r.statusCode, 403, url);
  }
  assert.equal((await req('GET', '/api/status', { ip: '10.8.0.2' })).statusCode, 200);
});

test('X-Forwarded-For is ignored unless TRUST_PROXY is set', async () => {
  const r = await req('GET', '/api/status', { ip: '203.0.113.5', headers: { 'x-forwarded-for': '10.8.0.2' } });
  assert.equal(r.statusCode, 403);
});

test('trusted proxy: X-Forwarded-For from the proxy is honoured, spoofing from others is not', async () => {
  const proxied = await buildApp(loadConfig({ ...env, ALLOWED_CIDRS: '10.8.0.0/24', TRUST_PROXY: '127.0.0.1' }), openDb(':memory:'), { logger: false });
  try {
    const ok = await proxied.inject({ url: '/api/status', remoteAddress: '127.0.0.1', headers: { 'x-forwarded-for': '10.8.0.2' } });
    assert.equal(ok.statusCode, 200);
    const outside = await proxied.inject({ url: '/api/status', remoteAddress: '127.0.0.1', headers: { 'x-forwarded-for': '203.0.113.9' } });
    assert.equal(outside.statusCode, 403);
    const direct = await proxied.inject({ url: '/api/status', remoteAddress: '203.0.113.9', headers: { 'x-forwarded-for': '10.8.0.2' } });
    assert.equal(direct.statusCode, 403);
  } finally {
    await proxied.close();
  }
});

// ------------------------------------------------------------------ headers & CSRF
test('security headers on static and API responses', async () => {
  const r = await req('GET', '/');
  assert.equal(r.statusCode, 200);
  const csp = r.headers['content-security-policy'];
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'self' 'wasm-unsafe-eval'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.doesNotMatch(csp, /unsafe-inline/);
  assert.equal(r.headers['x-frame-options'], 'SAMEORIGIN');
  assert.equal(r.headers['referrer-policy'], 'no-referrer');
  assert.match(r.headers['strict-transport-security'], /max-age=31536000/);
  const a = await req('GET', '/api/status');
  assert.equal(a.headers['cache-control'], 'no-store');
});

test('state-changing API calls require same Origin and JSON', async () => {
  const { cookie } = login();
  assert.equal((await req('POST', '/api/logout', { cookie, origin: 'https://evil.test', body: {} })).statusCode, 403);
  assert.equal((await req('POST', '/api/logout', { cookie, origin: null, body: {} })).statusCode, 403);
  assert.equal((await req('GET', '/api/vault', { cookie, headers: { 'sec-fetch-site': 'cross-site' } })).statusCode, 403);
  const form = await app.inject({ method: 'POST', url: '/api/logout', headers: { cookie, origin: ORIGIN, 'content-type': 'text/plain' }, payload: '{}' });
  assert.equal(form.statusCode, 415);
});

// ------------------------------------------------------------------ auth gates
test('status reports setup required; protected endpoints need a session', async () => {
  const s = (await req('GET', '/api/status')).json();
  assert.equal(s.setupRequired, true);
  assert.equal(s.registration, 'token');
  assert.equal(s.authenticated, false);
  for (const [m, u, body] of [['GET', '/api/vault'], ['GET', '/api/credentials'], ['GET', '/api/events'], ['POST', '/api/entries', {}], ['POST', '/api/vault/init', {}]]) {
    const r = await req(m, u, { body });
    assert.equal(r.statusCode, 401, `${m} ${u}`);
  }
});

test('registration without token or session is refused; invalid token refused', async () => {
  assert.equal((await req('POST', '/api/webauthn/register/options', { body: {} })).statusCode, 401);
  assert.equal((await req('POST', '/api/webauthn/register/options', { body: { token: 'nope' } })).statusCode, 403);
});

test('enrollment token issues registration options and is bound to the challenge', async () => {
  const token = repo.enrollTokens.create(null);
  const r = await req('POST', '/api/webauthn/register/options', { body: { token } });
  assert.equal(r.statusCode, 200);
  const { challengeId, options } = r.json();
  assert.equal(options.rp.id, 'vault.test');
  assert.equal(options.authenticatorSelection.userVerification, 'required');
  assert.equal(options.authenticatorSelection.residentKey, 'required');
  assert.equal(options.attestation, 'none');
  // A bogus response consumes the challenge (single use) and fails verification.
  const bad = await req('POST', '/api/webauthn/register/verify', { body: { challengeId, response: { id: 'x', response: {} } } });
  assert.equal(bad.statusCode, 400);
  const replay = await req('POST', '/api/webauthn/register/verify', { body: { challengeId, response: { id: 'x', response: {} } } });
  assert.equal(replay.json().error, 'invalid_challenge');
});

test('expired token is refused', async () => {
  const token = repo.enrollTokens.create(null, -1);
  assert.equal((await req('POST', '/api/webauthn/register/options', { body: { token } })).statusCode, 403);
});

test('adding a passkey from a session requires recent user verification', async () => {
  const stale = login({ authAgoMs: 10 * 60_000 });
  const r = await req('POST', '/api/webauthn/register/options', { cookie: stale.cookie, body: {} });
  assert.equal(r.statusCode, 403);
  assert.equal(r.json().error, 'reauth_required');
  const fresh = login({ userId: stale.userId });
  const ok = await req('POST', '/api/webauthn/register/options', { cookie: fresh.cookie, body: {} });
  assert.equal(ok.statusCode, 200);
  assert.equal(ok.json().options.excludeCredentials.length, 2, 'only this user\'s passkeys are excluded');
  login(); // another user's passkey must not leak into excludeCredentials
  const again = await req('POST', '/api/webauthn/register/options', { cookie: fresh.cookie, body: {} });
  assert.equal(again.json().options.excludeCredentials.length, 2);
});

test('login options include PRF salt and require UV; login with unknown credential fails', async () => {
  login();
  const r = await req('POST', '/api/webauthn/login/options', { body: {} });
  const { challengeId, options, prfSalt } = r.json();
  assert.equal(options.userVerification, 'required');
  assert.ok(prfSalt.length >= 40);
  const v = await req('POST', '/api/webauthn/login/verify', { body: { challengeId, response: { id: 'unknown', response: {} } } });
  assert.equal(v.statusCode, 401);
});

test('session idle timeout', async () => {
  const { cookie } = login();
  repo.db.prepare('UPDATE sessions SET last_seen_at = ?').run(Date.now() - 16 * 60_000);
  assert.equal((await req('GET', '/api/vault', { cookie })).statusCode, 401);
});

test('logout deletes the server-side session', async () => {
  const { cookie } = login();
  assert.equal((await req('POST', '/api/logout', { cookie, body: {} })).statusCode, 200);
  assert.equal((await req('GET', '/api/vault', { cookie })).statusCode, 401);
});

// ------------------------------------------------------------------ vault
test('vault init validates KDF floor and is one-shot', async () => {
  const { cookie } = login();
  assert.equal((await req('POST', '/api/vault/init', { cookie, body: { kdf: { ...kdf(), m: 1024 }, wrappedKey: blob() } })).statusCode, 400);
  assert.equal((await req('POST', '/api/vault/init', { cookie, body: { kdf: kdf(), wrappedKey: 'plaintext' } })).statusCode, 400);
  assert.equal((await req('POST', '/api/vault/init', { cookie, body: { kdf: { ...kdf(), extra: 1 }, wrappedKey: blob() } })).statusCode, 400);
  assert.equal((await req('POST', '/api/vault/init', { cookie, body: { kdf: kdf(), wrappedKey: blob() } })).statusCode, 200);
  assert.equal((await req('POST', '/api/vault/init', { cookie, body: { kdf: kdf(), wrappedKey: blob() } })).statusCode, 409);
});

test('entries CRUD with optimistic concurrency and validation', async () => {
  const { cookie } = login();
  await req('POST', '/api/vault/init', { cookie, body: { kdf: kdf(), wrappedKey: blob() } });
  const id = crypto.randomUUID();
  assert.equal((await req('POST', '/api/entries', { cookie, body: { id: 'not-a-uuid', blob: blob() } })).statusCode, 400);
  assert.equal((await req('POST', '/api/entries', { cookie, body: { id, blob: 'secret=JBSWY3DP' } })).statusCode, 400);
  assert.equal((await req('POST', '/api/entries', { cookie, body: { id, blob: blob() } })).statusCode, 201);
  assert.equal((await req('POST', '/api/entries', { cookie, body: { id, blob: blob() } })).statusCode, 409);
  assert.equal((await req('PUT', `/api/entries/${id}`, { cookie, body: { blob: blob(), revision: 1 } })).statusCode, 200);
  assert.equal((await req('PUT', `/api/entries/${id}`, { cookie, body: { blob: blob(), revision: 1 } })).statusCode, 409);
  const v = (await req('GET', '/api/vault', { cookie })).json();
  assert.equal(v.entries.length, 1);
  assert.equal(v.entries[0].revision, 2);
  assert.equal((await req('DELETE', `/api/entries/${id}`, { cookie })).statusCode, 200);
  assert.equal((await req('DELETE', `/api/entries/${id}`, { cookie })).statusCode, 404);
});

test('key rotation is atomic and requires the complete entry set', async () => {
  const { cookie } = login();
  await req('POST', '/api/vault/init', { cookie, body: { kdf: kdf(), wrappedKey: blob() } });
  const ids = [crypto.randomUUID(), crypto.randomUUID()];
  for (const id of ids) await req('POST', '/api/entries', { cookie, body: { id, blob: blob() } });
  const other = login({ userId: repo.db.prepare('SELECT user_id FROM sessions LIMIT 1').get().user_id }); // another device, same account

  const partial = await req('PUT', '/api/vault/key', { cookie, body: { kdf: kdf(), wrappedKey: blob(), keyVersion: 1, entries: [{ id: ids[0], blob: blob() }] } });
  assert.equal(partial.statusCode, 409);
  const stale = await req('PUT', '/api/vault/key', { cookie, body: { kdf: kdf(), wrappedKey: blob(), keyVersion: 7, entries: ids.map((id) => ({ id, blob: blob() })) } });
  assert.equal(stale.statusCode, 409);

  repo.credentials.setPrf(other.credId, blob());
  const newBlobs = ids.map((id) => ({ id, blob: blob() }));
  const ok = await req('PUT', '/api/vault/key', { cookie, body: { kdf: kdf(), wrappedKey: blob(), keyVersion: 1, entries: newBlobs } });
  assert.equal(ok.statusCode, 200);
  assert.equal(ok.json().keyVersion, 2);
  const v = (await req('GET', '/api/vault', { cookie })).json();
  assert.deepEqual(v.entries.map((e) => e.blob).sort(), newBlobs.map((e) => e.blob).sort());
  assert.equal(repo.credentials.get(other.credId).prf_wrapped_key, null, 'PRF wraps cleared');
  assert.equal((await req('GET', '/api/vault', { cookie: other.cookie })).statusCode, 401, 'other sessions signed out');
});

test('key rotation requires recent re-auth', async () => {
  const { cookie } = login({ authAgoMs: 10 * 60_000 });
  const r = await req('PUT', '/api/vault/key', { cookie, body: { kdf: kdf(), wrappedKey: blob(), keyVersion: 1, entries: [] } });
  assert.equal(r.json().error, 'reauth_required');
});

test('cannot delete the last passkey; deleting needs recent auth', async () => {
  const a = login();
  const del1 = await req('DELETE', `/api/credentials/${a.credId}`, { cookie: a.cookie });
  assert.equal(del1.json().error, 'last_credential');
  const b = login({ authAgoMs: 10 * 60_000, userId: a.userId });
  assert.equal((await req('DELETE', `/api/credentials/${a.credId}`, { cookie: b.cookie })).json().error, 'reauth_required');
  const c = login({ userId: a.userId });
  assert.equal((await req('DELETE', `/api/credentials/${a.credId}`, { cookie: c.cookie })).statusCode, 200);
  assert.equal((await req('GET', '/api/vault', { cookie: a.cookie })).statusCode, 401, 'sessions of deleted passkey are gone');
});

test('unknown API routes return JSON 404, internals are not leaked', async () => {
  const r = await req('GET', '/api/nope');
  assert.equal(r.statusCode, 404);
  assert.deepEqual(r.json(), { error: 'not_found' });
});

// ------------------------------------------------------------------ multi-user / free tier
async function initVault(cookie) {
  const r = await req('POST', '/api/vault/init', { cookie, body: { kdf: kdf(), wrappedKey: blob() } });
  assert.equal(r.statusCode, 200);
}

test('users are fully isolated from each other', async () => {
  const alice = login();
  const bob = login();
  await initVault(alice.cookie);
  await initVault(bob.cookie);
  const id = crypto.randomUUID();
  assert.equal((await req('POST', '/api/entries', { cookie: alice.cookie, body: { id, blob: blob() } })).statusCode, 201);
  // Bob sees nothing of Alice and cannot touch her entry, even knowing its id.
  assert.equal((await req('GET', '/api/vault', { cookie: bob.cookie })).json().entries.length, 0);
  assert.equal((await req('PUT', `/api/entries/${id}`, { cookie: bob.cookie, body: { blob: blob(), revision: 1 } })).statusCode, 404);
  assert.equal((await req('DELETE', `/api/entries/${id}`, { cookie: bob.cookie })).statusCode, 404);
  // Same UUID in Bob's vault does not collide with Alice's.
  assert.equal((await req('POST', '/api/entries', { cookie: bob.cookie, body: { id, blob: blob() } })).statusCode, 201);
  // Passkeys, events and credential operations are scoped too.
  assert.equal((await req('GET', '/api/credentials', { cookie: bob.cookie })).json().length, 1);
  assert.equal((await req('DELETE', `/api/credentials/${alice.credId}`, { cookie: bob.cookie })).statusCode, 404);
  assert.equal((await req('DELETE', `/api/credentials/${alice.credId}/prf`, { cookie: bob.cookie })).statusCode, 404);
  const aliceEvents = (await req('GET', '/api/events', { cookie: alice.cookie })).json();
  const bobEvents = (await req('GET', '/api/events', { cookie: bob.cookie })).json();
  assert.equal(aliceEvents.filter((e) => e.type === 'entry_added').length, 1);
  assert.equal(bobEvents.filter((e) => e.type === 'entry_added').length, 1);
});

test('free tier: entry limit is enforced per user', async () => {
  await withApp({ REGISTRATION: 'open', ENTRY_LIMIT: '5' }, async (a, r) => {
    const uid = r.users.create(r.newHandle(), null);
    const credId = crypto.randomBytes(16).toString('base64url');
    r.credentials.insert({ id: credId, user_id: uid, public_key: Buffer.alloc(10), counter: 0, transports: '[]', name: 't', device_type: 'x', backed_up: 0 });
    const token = crypto.randomBytes(32).toString('base64url');
    r.sessions.create(sha256(token), uid, credId);
    const cookie = `__Host-vaultotp=${token}`;
    const raw = (method, url, body) => a.inject({ method, url, headers: { cookie, origin: ORIGIN, ...(body ? { 'content-type': 'application/json' } : {}) }, payload: body ? JSON.stringify(body) : undefined });
    const call = async (method, url, body) => raw(method, url, await withHead(method, url, body, () => raw('GET', '/api/vault')));
    await call('POST', '/api/vault/init', { kdf: kdf(), wrappedKey: blob() });
    const status = (await call('GET', '/api/status')).json();
    assert.equal(status.entryLimit, 5);
    assert.equal(status.registration, 'open');
    assert.equal(status.setupRequired, false);
    const ids = [];
    for (let i = 0; i < 5; i++) {
      const id = crypto.randomUUID();
      ids.push(id);
      assert.equal((await call('POST', '/api/entries', { id, blob: blob() })).statusCode, 201);
    }
    const sixth = await call('POST', '/api/entries', { id: crypto.randomUUID(), blob: blob() });
    assert.equal(sixth.statusCode, 409);
    assert.equal(sixth.json().error, 'entry_limit');
    assert.equal((await call('DELETE', `/api/entries/${ids[0]}`)).statusCode, 200);
    assert.equal((await call('POST', '/api/entries', { id: crypto.randomUUID(), blob: blob() })).statusCode, 201, 'slot freed after delete');
    // Per-user override (e.g. a supporter) lifts the limit for that account only.
    r.db.prepare('UPDATE users SET entry_limit = 10 WHERE id = ?').run(uid);
    assert.equal((await call('POST', '/api/entries', { id: crypto.randomUUID(), blob: blob() })).statusCode, 201);
  });
});

test('sign-up is closed in token mode and open (with options) in open mode', async () => {
  assert.equal((await req('POST', '/api/signup/options', { body: {} })).json().error, 'registration_closed');
  assert.equal((await req('POST', '/api/signup/verify', { body: {} })).json().error, 'registration_closed');
  await withApp({ REGISTRATION: 'open' }, async (a) => {
    const r = await a.inject({ method: 'POST', url: '/api/signup/options', headers: { origin: ORIGIN, 'content-type': 'application/json' }, payload: '{}' });
    assert.equal(r.statusCode, 200);
    const { options } = r.json();
    assert.match(options.user.name, /^VaultOTP-/);
    assert.equal(options.excludeCredentials.length, 0);
    const bad = await a.inject({ method: 'POST', url: '/api/signup/verify', headers: { origin: ORIGIN, 'content-type': 'application/json' }, payload: JSON.stringify({ challengeId: r.json().challengeId, response: { id: 'x', response: {} } }) });
    assert.equal(bad.statusCode, 400);
  });
});

test('MAX_USERS caps sign-ups', async () => {
  await withApp({ REGISTRATION: 'open', MAX_USERS: '1' }, async (a, r) => {
    r.users.create(r.newHandle(), null);
    const res = await a.inject({ method: 'POST', url: '/api/signup/options', headers: { origin: ORIGIN, 'content-type': 'application/json' }, payload: '{}' });
    assert.equal(res.statusCode, 503);
    assert.equal(res.json().error, 'signups_full');
  });
});

test('recovery code: wrong code refused, valid code yields options for that account only; brute force is rate limited', async () => {
  const { newRecoveryCode } = await import('../server/db.js');
  const code = newRecoveryCode();
  assert.match(code, /^([0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}$/);
  const owner = login();
  const { createHash } = await import('node:crypto');
  const norm = (c) => c.toUpperCase().replace(/O/g, '0').replace(/[IL]/g, '1').replace(/[^0-9A-Z]/g, '');
  repo.users.setRecovery(owner.userId, createHash('sha256').update(`vaultotp-recovery:${norm(code)}`).digest('hex'));
  const handle = repo.users.get(owner.userId).handle;

  assert.equal((await req('POST', '/api/recovery/options', { body: { code: 'AAAA-BBBB' } })).json().error, 'invalid_recovery_code');
  const ok = await req('POST', '/api/recovery/options', { body: { code: code.toLowerCase().replace(/-/g, ' ') } });
  assert.equal(ok.statusCode, 200, 'tolerant of case and separators');
  assert.equal(ok.json().options.user.id, handle);
  assert.equal(ok.json().options.excludeCredentials.length, 1);
  let limited = false;
  for (let i = 0; i < 6; i++) {
    const r = await req('POST', '/api/recovery/options', { body: { code: `XXXX-${i}` } });
    if (r.statusCode === 429) limited = true;
  }
  assert.ok(limited, 'recovery attempts are rate limited');
});

test('account deletion removes everything and needs recent auth', async () => {
  const stale = login({ authAgoMs: 10 * 60_000 });
  assert.equal((await req('DELETE', '/api/account', { cookie: stale.cookie })).json().error, 'reauth_required');
  const u = login();
  await initVault(u.cookie);
  await req('POST', '/api/entries', { cookie: u.cookie, body: { id: crypto.randomUUID(), blob: blob() } });
  assert.equal((await req('DELETE', '/api/account', { cookie: u.cookie })).statusCode, 200);
  assert.equal(repo.users.get(u.userId), undefined);
  assert.equal(repo.db.prepare('SELECT COUNT(*) n FROM entries WHERE user_id = ?').get(u.userId).n, 0);
  assert.equal(repo.db.prepare('SELECT COUNT(*) n FROM credentials WHERE user_id = ?').get(u.userId).n, 0);
  assert.equal(repo.db.prepare('SELECT COUNT(*) n FROM events WHERE user_id = ?').get(u.userId).n, 0);
  assert.equal((await req('GET', '/api/vault', { cookie: u.cookie })).statusCode, 401);
  assert.ok(repo.users.get(stale.userId), 'other users untouched');
});

test('regenerating the recovery code needs recent auth and invalidates the old one', async () => {
  const u = login();
  const r1 = await req('POST', '/api/account/recovery-code', { cookie: u.cookie, body: {} });
  const code1 = r1.json().recoveryCode;
  const r2 = await req('POST', '/api/account/recovery-code', { cookie: u.cookie, body: {} });
  const code2 = r2.json().recoveryCode;
  assert.notEqual(code1, code2);
  assert.equal((await req('POST', '/api/recovery/options', { body: { code: code1 } })).statusCode, 403);
  assert.equal((await req('POST', '/api/recovery/options', { body: { code: code2 } })).statusCode, 200);
});

test('old schema is refused with a clear message', () => {
  const r = openDb(':memory:');
  r.meta.set('schema_version', '1');
  // Re-open logic is exercised through a file DB.
  return import('node:fs').then(async (fs) => {
    const os = await import('node:os');
    const p = (await import('node:path')).join(fs.mkdtempSync((await import('node:path')).join(os.tmpdir(), 'v-')), 'db');
    const first = openDb(p);
    first.meta.set('schema_version', '1');
    first.db.close();
    assert.throws(() => openDb(p), /schema version 1/);
  });
});

test('numeric config is read from the provided env (regression)', () => {
  const c = loadConfig({ ...env, ENTRY_LIMIT: '5', SESSION_IDLE_MINUTES: '7', MAX_USERS: '3' });
  assert.equal(c.entryLimit, 5);
  assert.equal(c.sessionIdleMinutes, 7);
  assert.equal(c.maxUsers, 3);
  assert.throws(() => loadConfig({ ...env, ENTRY_LIMIT: '0' }), /ENTRY_LIMIT/);
  assert.throws(() => loadConfig({ ...env, REGISTRATION: 'anyone' }), /REGISTRATION/);
  assert.throws(() => loadConfig({ ...env, PRIVACY_URL: 'http://x.test' }), /https/);
});

// ------------------------------------------------------------------ password manager (v3)
test('logins and 2FA codes have separate limits; kind is stored and returned', async () => {
  await withApp({ REGISTRATION: 'open', ENTRY_LIMIT: '2', PASSWORD_LIMIT: '3' }, async (a, r) => {
    const uid = r.users.create(r.newHandle(), null);
    const credId = crypto.randomBytes(16).toString('base64url');
    r.credentials.insert({ id: credId, user_id: uid, public_key: Buffer.alloc(10), counter: 0, transports: '[]', name: 't', device_type: 'x', backed_up: 0 });
    const token = crypto.randomBytes(32).toString('base64url');
    r.sessions.create(sha256(token), uid, credId);
    const cookie = `__Host-vaultotp=${token}`;
    const raw = (method, url, body) => a.inject({ method, url, headers: { cookie, origin: ORIGIN, ...(body ? { 'content-type': 'application/json' } : {}) }, payload: body ? JSON.stringify(body) : undefined });
    const call = async (method, url, body) => raw(method, url, await withHead(method, url, body, () => raw('GET', '/api/vault')));
    await call('POST', '/api/vault/init', { kdf: kdf(), wrappedKey: blob() });
    const st = (await call('GET', '/api/status')).json();
    assert.equal(st.passwordLimit, 3);
    assert.equal(st.hibp, true);
    for (let i = 0; i < 2; i++) assert.equal((await call('POST', '/api/entries', { id: crypto.randomUUID(), blob: blob() })).statusCode, 201);
    assert.equal((await call('POST', '/api/entries', { id: crypto.randomUUID(), blob: blob() })).json().error, 'entry_limit');
    for (let i = 0; i < 3; i++) assert.equal((await call('POST', '/api/entries', { id: crypto.randomUUID(), blob: blob(), kind: 'login' })).statusCode, 201, 'logins unaffected by the 2FA limit');
    assert.equal((await call('POST', '/api/entries', { id: crypto.randomUUID(), blob: blob(), kind: 'login' })).json().error, 'password_limit');
    assert.equal((await call('POST', '/api/entries', { id: crypto.randomUUID(), blob: blob(), kind: 'note' })).statusCode, 400, 'unknown kind');
    const v = (await call('GET', '/api/vault')).json();
    assert.equal(v.passwordLimit, 3);
    assert.deepEqual(v.entries.map((e) => e.kind).sort(), ['login', 'login', 'login', 'totp', 'totp']);
    r.db.prepare('UPDATE users SET password_limit = 4 WHERE id = ?').run(uid);
    assert.equal((await call('POST', '/api/entries', { id: crypto.randomUUID(), blob: blob(), kind: 'login' })).statusCode, 201, 'per-user override');
  });
});

test('login blobs may be larger than 2FA blobs, within their own cap', async () => {
  const { cookie } = login();
  await initVault(cookie);
  const big = blob(20000); // ~26.7k base64url chars
  assert.equal((await req('POST', '/api/entries', { cookie, body: { id: crypto.randomUUID(), blob: big } })).statusCode, 400, 'too big for a 2FA code');
  const id = crypto.randomUUID();
  assert.equal((await req('POST', '/api/entries', { cookie, body: { id, blob: big, kind: 'login' } })).statusCode, 201);
  assert.equal((await req('PUT', `/api/entries/${id}`, { cookie, body: { blob: blob(30000), revision: 1 } })).statusCode, 400, 'over the login cap');
  const totpId = crypto.randomUUID();
  await req('POST', '/api/entries', { cookie, body: { id: totpId, blob: blob() } });
  assert.equal((await req('PUT', `/api/entries/${totpId}`, { cookie, body: { blob: big, revision: 1 } })).statusCode, 400, 'a 2FA code cannot grow into a login-sized blob');
});

test('key rotation re-encrypts logins too and respects per-kind blob caps', async () => {
  const { cookie } = login();
  await initVault(cookie);
  const t1 = crypto.randomUUID();
  const l1 = crypto.randomUUID();
  await req('POST', '/api/entries', { cookie, body: { id: t1, blob: blob() } });
  await req('POST', '/api/entries', { cookie, body: { id: l1, blob: blob(), kind: 'login' } });
  const bad = await req('PUT', '/api/vault/key', { cookie, body: { kdf: kdf(), wrappedKey: blob(), keyVersion: 1, entries: [{ id: t1, blob: blob(20000) }, { id: l1, blob: blob() }] } });
  assert.equal(bad.statusCode, 400);
  const ok = await req('PUT', '/api/vault/key', { cookie, body: { kdf: kdf(), wrappedKey: blob(), keyVersion: 1, entries: [{ id: t1, blob: blob() }, { id: l1, blob: blob(20000) }] } });
  assert.equal(ok.statusCode, 200);
  const kinds = (await req('GET', '/api/vault', { cookie })).json().entries.map((e) => e.kind).sort();
  assert.deepEqual(kinds, ['login', 'totp'], 'kinds preserved');
});

test('PASSWORD_LIMIT=0 disables the password manager; HIBP_ENABLED=false removes it from the CSP', async () => {
  await withApp({ PASSWORD_LIMIT: '0', HIBP_ENABLED: 'false' }, async (a) => {
    const r = await a.inject({ url: '/' });
    assert.doesNotMatch(r.headers['content-security-policy'], /pwnedpasswords/);
    const st = (await a.inject({ url: '/api/status' })).json();
    assert.equal(st.passwordLimit, 0);
    assert.equal(st.hibp, false);
  });
  const r = await req('GET', '/');
  assert.match(r.headers['content-security-policy'], /connect-src 'self' https:\/\/api\.pwnedpasswords\.com/);
});

test('schema v2 databases are migrated to v4 in place, data kept', async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const Database = (await import('better-sqlite3')).default;
  const p = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'v2-')), 'db');
  const old = new Database(p);
  old.exec(`CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    INSERT INTO meta VALUES ('schema_version', '2');
    CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, handle TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, vault TEXT, recovery_hash TEXT UNIQUE, entry_limit INTEGER);
    CREATE TABLE entries (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, id TEXT NOT NULL, blob TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (user_id, id));
    INSERT INTO users (handle, created_at) VALUES ('h', 1);
    INSERT INTO entries VALUES (1, 'e1', 'v1.x.y', 1, 1, 1);`);
  old.close();
  const repo2 = openDb(p);
  assert.equal(repo2.meta.get('schema_version'), '4');
  assert.deepEqual(repo2.entries.list(1).map((e) => [e.id, e.kind]), [['e1', 'totp']]);
  assert.equal(repo2.users.get(1).password_limit, null);
  assert.deepEqual(repo2.users.head(1), { head: null, head_seq: 0 }, 'v4: no head yet (client creates it on first unlock)');
  assert.equal(repo2.users.get(1).strict, 0);
  repo2.db.close();
  assert.doesNotThrow(() => openDb(p).db.close(), 're-open is idempotent');
});

// ------------------------------------------------------------------ emergency key
test('emergency key: stored only as ciphertext, bound to the current key version, cleared by a normal password change, kept by an emergency reset', async () => {
  const { cookie } = login();
  await initVault(cookie);
  assert.equal((await req('GET', '/api/vault', { cookie })).json().emergencyWrapped, null);
  assert.equal((await req('PUT', '/api/vault/emergency', { cookie, body: { wrappedKey: 'not-a-blob', keyVersion: 1 } })).statusCode, 400);
  assert.equal((await req('PUT', '/api/vault/emergency', { cookie, body: { wrappedKey: blob(), keyVersion: 7 } })).statusCode, 409, 'stale key version');
  const ew = blob();
  assert.equal((await req('PUT', '/api/vault/emergency', { cookie, body: { wrappedKey: ew, keyVersion: 1 } })).statusCode, 200);
  assert.equal((await req('GET', '/api/vault', { cookie })).json().emergencyWrapped, ew);
  // normal password change → wrap of the old key is dropped
  await req('PUT', '/api/vault/key', { cookie, body: { kdf: kdf(), wrappedKey: blob(), keyVersion: 1, entries: [] } });
  assert.equal((await req('GET', '/api/vault', { cookie })).json().emergencyWrapped, null);
  // emergency reset → new emergency wrap supplied by the client is stored
  const ew2 = blob();
  const r = await req('PUT', '/api/vault/key', { cookie, body: { kdf: kdf(), wrappedKey: blob(), keyVersion: 2, entries: [], emergencyWrapped: ew2, reason: 'emergency' } });
  assert.equal(r.statusCode, 200);
  assert.equal((await req('GET', '/api/vault', { cookie })).json().emergencyWrapped, ew2);
  const events = (await req('GET', '/api/events', { cookie })).json().map((e) => e.type);
  assert.ok(events.includes('master_password_reset_emergency'));
  assert.equal((await req('DELETE', '/api/vault/emergency', { cookie })).statusCode, 200);
  assert.equal((await req('GET', '/api/vault', { cookie })).json().emergencyWrapped, null);
});

test('editing or deleting items needs a recent passkey verification (stolen-session protection)', async () => {
  const fresh = login();
  await initVault(fresh.cookie);
  const id = crypto.randomUUID();
  await req('POST', '/api/entries', { cookie: fresh.cookie, body: { id, blob: blob() } });
  const stale = login({ authAgoMs: 10 * 60_000, userId: fresh.userId });
  assert.equal((await req('POST', '/api/entries', { cookie: stale.cookie, body: { id: crypto.randomUUID(), blob: blob() } })).statusCode, 201, 'adding is still allowed');
  assert.equal((await req('PUT', `/api/entries/${id}`, { cookie: stale.cookie, body: { blob: blob(), revision: 1 } })).json().error, 'reauth_required');
  assert.equal((await req('DELETE', `/api/entries/${id}`, { cookie: stale.cookie })).json().error, 'reauth_required');
  assert.equal((await req('DELETE', `/api/entries/${id}`, { cookie: fresh.cookie })).statusCode, 200);
});

// ------------------------------------------------------------------ rollback protection (v4)
test('rollback protection: every item write needs the vault head and is compare-and-swapped', async () => {
  const u = login();
  const H = () => blob(64);
  const get = async () => (await rawReq('GET', '/api/vault', { cookie: u.cookie })).json();
  // init without a head is refused; with one, the head is stored and seq = 1
  assert.equal((await rawReq('POST', '/api/vault/init', { cookie: u.cookie, body: { kdf: kdf(), wrappedKey: blob() } })).json().error, 'bad_head');
  const h1 = H();
  assert.equal((await rawReq('POST', '/api/vault/init', { cookie: u.cookie, body: { kdf: kdf(), wrappedKey: blob(), head: h1, headSeq: 0 } })).statusCode, 200);
  let v = await get();
  assert.equal(v.head, h1);
  assert.equal(v.headSeq, 1);

  const id = crypto.randomUUID();
  const e1 = blob();
  // missing / malformed head → 400, nothing stored
  for (const bad of [{}, { head: 'plain', headSeq: 1 }, { head: H(), headSeq: -1 }, { head: H(), headSeq: '1' }, { head: H(), headSeq: 1.5 }]) {
    assert.equal((await rawReq('POST', '/api/entries', { cookie: u.cookie, body: { id, blob: e1, ...bad } })).json().error, 'bad_head', JSON.stringify(bad));
  }
  assert.equal((await get()).entries.length, 0);
  // stale sequence (another device wrote meanwhile) → 409 head_conflict, nothing stored
  assert.equal((await rawReq('POST', '/api/entries', { cookie: u.cookie, body: { id, blob: e1, head: H(), headSeq: 0 } })).json().error, 'head_conflict');
  assert.equal((await get()).entries.length, 0, 'insert rolled back with the failed head swap');
  const h2 = H();
  assert.equal((await rawReq('POST', '/api/entries', { cookie: u.cookie, body: { id, blob: e1, head: h2, headSeq: 1 } })).statusCode, 201);
  v = await get();
  assert.deepEqual([v.head, v.headSeq, v.entries.length], [h2, 2, 1]);

  // update with a stale head: the item must stay untouched (atomic)
  assert.equal((await rawReq('PUT', `/api/entries/${id}`, { cookie: u.cookie, body: { blob: blob(), revision: 1, head: H(), headSeq: 1 } })).json().error, 'head_conflict');
  v = await get();
  assert.deepEqual([v.entries[0].blob, v.entries[0].revision, v.headSeq], [e1, 1, 2]);
  assert.equal((await rawReq('PUT', `/api/entries/${id}`, { cookie: u.cookie, body: { blob: blob(), revision: 1, head: H(), headSeq: 2 } })).statusCode, 200);

  // delete with a stale head keeps the item
  assert.equal((await rawReq('DELETE', `/api/entries/${id}`, { cookie: u.cookie, body: { head: H(), headSeq: 2 } })).json().error, 'head_conflict');
  assert.equal((await get()).entries.length, 1);
  assert.equal((await rawReq('DELETE', `/api/entries/${id}`, { cookie: u.cookie, body: { head: H(), headSeq: 3 } })).statusCode, 200);
  v = await get();
  assert.deepEqual([v.entries.length, v.headSeq], [0, 4]);
});

test('rollback protection: key rotation is compare-and-swapped too, and nothing is rewritten on conflict', async () => {
  const u = login();
  await initVault(u.cookie);
  const id = crypto.randomUUID();
  await req('POST', '/api/entries', { cookie: u.cookie, body: { id, blob: blob() } });
  const before = (await rawReq('GET', '/api/vault', { cookie: u.cookie })).json();
  const body = { kdf: kdf(), wrappedKey: blob(), keyVersion: 1, entries: [{ id, blob: blob() }], head: blob(64) };
  const stale = await rawReq('PUT', '/api/vault/key', { cookie: u.cookie, body: { ...body, headSeq: before.headSeq - 1 } });
  assert.equal(stale.json().error, 'head_conflict');
  const mid = (await rawReq('GET', '/api/vault', { cookie: u.cookie })).json();
  assert.deepEqual([mid.wrappedKey, mid.keyVersion, mid.entries[0].blob, mid.headSeq], [before.wrappedKey, 1, before.entries[0].blob, before.headSeq]);
  assert.equal((await rawReq('PUT', '/api/vault/key', { cookie: u.cookie, body: { ...body, headSeq: before.headSeq } })).statusCode, 200);
  const after = (await rawReq('GET', '/api/vault', { cookie: u.cookie })).json();
  assert.deepEqual([after.head, after.headSeq, after.keyVersion], [body.head, before.headSeq + 1, 2]);
});

test('rollback protection: resetting the baseline needs recent auth and an initialized vault; heads are per user', async () => {
  const fresh = login();
  assert.equal((await rawReq('PUT', '/api/vault/head', { cookie: fresh.cookie, body: { head: blob(64), headSeq: 0 } })).json().error, 'vault_not_initialized');
  await initVault(fresh.cookie);
  const stale = login({ authAgoMs: 10 * 60_000, userId: fresh.userId });
  assert.equal((await rawReq('PUT', '/api/vault/head', { cookie: stale.cookie, body: { head: blob(64), headSeq: 1 } })).json().error, 'reauth_required');
  const h = blob(64);
  const r = await rawReq('PUT', '/api/vault/head', { cookie: fresh.cookie, body: { head: h, headSeq: 1 } });
  assert.deepEqual(r.json(), { ok: true, headSeq: 2 });
  assert.equal((await rawReq('GET', '/api/events', { cookie: fresh.cookie })).json()[0].type, 'vault_head_reset');
  // another user's head is untouched and invisible
  const other = login();
  await initVault(other.cookie);
  const ov = (await rawReq('GET', '/api/vault', { cookie: other.cookie })).json();
  assert.notEqual(ov.head, h);
  assert.equal(ov.headSeq, 1);
  assert.equal((await rawReq('GET', '/api/vault', { cookie: fresh.cookie })).json().head, h);
});

test('a database from a newer version is refused (rollback of the software needs the backup)', async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const p = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'v5-')), 'db');
  const r = openDb(p);
  r.db.prepare("UPDATE meta SET value = '5' WHERE key = 'schema_version'").run();
  r.db.close();
  assert.throws(() => openDb(p), /schema version 5 is not supported/);
});

// ------------------------------------------------------------------ static pages (2.1.0)
test('help pages are served as static HTML without scripts, under the app CSP', async () => {
  await withApp({}, async (a) => {
    for (const [url, lang] of [['/help', 'ro'], ['/help/en', 'en']]) {
      const r = await a.inject({ method: 'GET', url });
      assert.equal(r.statusCode, 200, url);
      assert.match(r.headers['content-type'], /text\/html/);
      assert.match(r.headers['content-security-policy'], /script-src 'self' 'wasm-unsafe-eval'/);
      assert.equal(r.headers['cache-control'], 'no-store');
      assert.match(r.body, new RegExp(`<html lang="${lang}">`));
      assert.doesNotMatch(r.body, /<script/i, 'no JavaScript on static pages');
    }
  });
});

test('legal pages exist only with LEGAL_PAGES=1, and the links follow', async () => {
  await withApp({}, async (a) => {
    for (const url of ['/privacy', '/terms', '/legal/privacy.html', '/legal/terms.html']) assert.equal((await a.inject({ method: 'GET', url })).statusCode, 404, url);
    const links = (await a.inject({ method: 'GET', url: '/api/status' })).json().links;
    assert.equal(links.privacy, null);
    assert.equal(links.terms, null);
  });
  await withApp({ LEGAL_PAGES: '1' }, async (a) => {
    for (const url of ['/privacy', '/terms']) {
      const r = await a.inject({ method: 'GET', url });
      assert.equal(r.statusCode, 200, url);
      assert.match(r.body, /BBU TECH SRL/);
      assert.doesNotMatch(r.body, /<script|DE CONFIRMAT/i);
    }
    const links = (await a.inject({ method: 'GET', url: '/api/status' })).json().links;
    assert.deepEqual([links.privacy, links.terms], ['/privacy', '/terms']);
  });
  await withApp({ LEGAL_PAGES: '1', PRIVACY_URL: 'https://example.com/p' }, async (a) => {
    assert.equal((await a.inject({ method: 'GET', url: '/api/status' })).json().links.privacy, 'https://example.com/p', 'an explicit URL wins');
  });
});

test('regression: the Docker build copies every file the client build reads (2.1.0 failed on docs/)', async () => {
  const fs = await import('node:fs');
  const { PAGE_SOURCES } = await import('../scripts/build-pages.js');
  const docker = fs.readFileSync(new URL('../Dockerfile', import.meta.url), 'utf8');
  const copied = [...docker.matchAll(/^COPY\s+(?!--from)(.+?)\s+(\S+)\s*$/gm)].flatMap((m) => m[1].split(/\s+/)).map((x) => x.replace(/^\.\//, '').replace(/\/$/, ''));
  const covered = (f) => copied.some((c) => f === c || f.startsWith(`${c}/`));
  for (const f of [...PAGE_SOURCES, 'client/src/main.js', 'client/index.html', 'scripts/build-client.js', 'scripts/build-pages.js', 'shared/policy.js', 'release-key.json', 'package.json']) {
    assert.ok(covered(f), `Dockerfile does not copy ${f}`);
  }
});

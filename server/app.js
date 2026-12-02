import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import fastifyStatic from '@fastify/static';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import { isAllowed, rateLimitKey } from './cidr.js';
import { sha256, newRecoveryCode, normalizeRecoveryCode } from './db.js';
import { isCipherBlob, isUuid, isKdf, cleanName, LIMITS, blobLimit } from './validate.js';

const SESSION_COOKIE = '__Host-vaultotp';
const here = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_STATIC = path.resolve(here, '../client/dist');
// Release version (also public in /build-manifest.json); shown in Help so users can
// compare with the GitHub releases.
const VERSION = (() => {
  try { return JSON.parse(fs.readFileSync(path.resolve(here, '../package.json'), 'utf8')).version; } catch { return null; }
})();

class HttpError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.code = code;
  }
}
const fail = (status, code) => { throw new HttpError(status, code); };
const recoveryHash = (code) => sha256(`vaultotp-recovery:${normalizeRecoveryCode(code)}`);

/**
 * @param {ReturnType<import('./config.js').loadConfig>} config
 * @param {ReturnType<import('./db.js').openDb>} repo
 */
export async function buildApp(config, repo, { staticDir = DEFAULT_STATIC, logger = true } = {}) {
  const app = Fastify({
    logger: logger && {
      level: config.logLevel,
      redact: ['req.headers.cookie', 'req.headers.authorization', 'res.headers["set-cookie"]'],
    },
    trustProxy: config.trustProxy,
    bodyLimit: 1024 * 1024,
    // Slow-client protection when the app is reached without the reverse proxy.
    connectionTimeout: 30_000,
    requestTimeout: 30_000,
    keepAliveTimeout: 10_000,
  });

  const idleMs = config.sessionIdleMinutes * 60_000;
  const maxMs = config.sessionMaxHours * 3_600_000;

  // ---------------------------------------------------------------- network gate
  // For a private instance ALLOWED_CIDRS is the VPN subnet; for the public free
  // tier it is explicitly 0.0.0.0/0,::/0. Either way the app enforces it itself.
  app.addHook('onRequest', async (req, reply) => {
    if (!isAllowed(config.allowList, req.ip)) {
      req.log.warn({ ip: req.ip }, 'blocked request from non-allowlisted address');
      return reply.code(403).type('text/plain').send('Forbidden');
    }
  });

  // ---------------------------------------------------------------- CSRF gate
  app.addHook('onRequest', async (req, reply) => {
    if (!req.url.startsWith('/api/')) return;
    const site = req.headers['sec-fetch-site'];
    if (site && site !== 'same-origin' && site !== 'none') {
      return reply.code(403).send({ error: 'cross_site' });
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      if (req.headers.origin !== config.origin) return reply.code(403).send({ error: 'bad_origin' });
      if (!String(req.headers['content-type'] || '').startsWith('application/json') && req.method !== 'DELETE') {
        return reply.code(415).send({ error: 'json_required' });
      }
    }
  });

  await app.register(cookie);
  await app.register(rateLimit, { global: true, max: 300, timeWindow: '1 minute', keyGenerator: (req) => rateLimitKey(req.ip) });
  await app.register(helmet, {
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'none'"],
        // hash-wasm (Argon2id) compiles WebAssembly; nothing else is dynamic.
        scriptSrc: ["'self'", "'wasm-unsafe-eval'"],
        styleSrc: ["'self'"],
        imgSrc: ["'self'", 'data:', 'blob:'],
        connectSrc: config.hibp ? ["'self'", 'https://api.pwnedpasswords.com'] : ["'self'"],
        manifestSrc: ["'self'"],
        mediaSrc: ["'self'", 'blob:'],
        baseUri: ["'none'"],
        formAction: ["'none'"],
        frameAncestors: ["'none'"],
        objectSrc: ["'none'"],
        // DOM-XSS hardening: string-to-script/HTML sinks (innerHTML, eval, …) throw.
        requireTrustedTypesFor: ["'script'"],
        trustedTypes: ["'none'"],
      },
    },
    crossOriginEmbedderPolicy: { policy: 'require-corp' },
    crossOriginOpenerPolicy: { policy: 'same-origin' },
    crossOriginResourcePolicy: { policy: 'same-origin' },
    referrerPolicy: { policy: 'no-referrer' },
    strictTransportSecurity: { maxAge: 31536000, includeSubDomains: false },
  });
  app.addHook('onSend', async (req, reply, payload) => {
    reply.header('Permissions-Policy', 'camera=(self), microphone=(), geolocation=(), payment=(), usb=(), clipboard-write=(self)');
    // API responses and the HTML shell are never stored (also keeps the page out of
    // the back-forward cache); hashed static assets may be revalidated.
    const isHtml = String(reply.getHeader('content-type') || '').startsWith('text/html');
    reply.header('Cache-Control', req.url.startsWith('/api/') || isHtml ? 'no-store' : 'no-cache');
    return payload;
  });

  app.setErrorHandler((err, req, reply) => {
    if (err instanceof HttpError) return reply.code(err.status).send({ error: err.code });
    if (err.statusCode === 429) return reply.code(429).send({ error: 'rate_limited' });
    if (err.statusCode && err.statusCode < 500) return reply.code(err.statusCode).send({ error: 'bad_request' });
    req.log.error(err);
    return reply.code(500).send({ error: 'internal' });
  });

  // ---------------------------------------------------------------- sessions
  function readSession(req) {
    const token = req.cookies[SESSION_COOKIE];
    if (!token || token.length > 128) return null;
    const hash = sha256(token);
    const s = repo.sessions.get(hash);
    if (!s) return null;
    const t = Date.now();
    if (t - s.last_seen_at > idleMs || t - s.created_at > maxMs) {
      repo.sessions.remove(hash);
      return null;
    }
    repo.sessions.touch(hash);
    return { ...s, hash };
  }

  function requireSession(req) {
    const s = readSession(req);
    if (!s) fail(401, 'unauthenticated');
    return s;
  }

  const isRecent = (s) => Date.now() - s.auth_at <= config.reauthWindowSeconds * 1000;
  function requireRecentAuth(req) {
    const s = requireSession(req);
    if (!isRecent(s)) fail(403, 'reauth_required');
    return s;
  }

  function startSession(req, reply, userId, credentialId) {
    const old = req.cookies[SESSION_COOKIE];
    if (old) repo.sessions.remove(sha256(old)); // no session fixation
    const token = crypto.randomBytes(32).toString('base64url');
    repo.sessions.create(sha256(token), userId, credentialId);
    reply.setCookie(SESSION_COOKIE, token, {
      path: '/',
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      maxAge: Math.floor(maxMs / 1000),
    });
  }

  const ev = (req, userId, type, detail) => repo.events.add(userId, type, req.ip, detail ?? null);

  /**
   * Rollback protection: every write that changes the item set carries the new
   * encrypted vault head and the head sequence the client based it on. Applied in
   * the same transaction as the item change; a stale sequence (another device
   * wrote meanwhile) is refused with 409 head_conflict.
   */
  function readHeadInput(body) {
    const { head, headSeq } = body || {};
    if (!isCipherBlob(head, LIMITS.maxHeadChars) || !Number.isInteger(headSeq) || headSeq < 0) fail(400, 'bad_head');
    return { head, headSeq };
  }
  function applyHead(userId, { head, headSeq }) {
    if (!repo.users.casHead(userId, headSeq, head)) fail(409, 'head_conflict');
  }
  const entryLimit = (user) => user?.entry_limit ?? config.entryLimit;
  const passwordLimit = (user) => user?.password_limit ?? config.passwordLimit;
  const limitFor = (user, kind) => (kind === 'login' ? passwordLimit(user) : entryLimit(user));

  // Periodic cleanup.
  const purge = () => {
    repo.sessions.purge(idleMs, maxMs);
    repo.challenges.purge();
    repo.enrollTokens.purge();
    repo.events.purge(config.eventRetentionDays * 86_400_000);
  };
  purge();
  const timer = setInterval(purge, 60_000);
  timer.unref();
  app.addHook('onClose', async () => clearInterval(timer));

  const authLimit = { rateLimit: { max: 20, timeWindow: '1 minute' } };
  const recoveryLimit = { rateLimit: { max: 5, timeWindow: '15 minutes' } };
  const signupLimit = { rateLimit: { max: config.signupsPerIpPerHour, timeWindow: '1 hour' } };

  function expectWebAuthnResponse(r) {
    if (!r || typeof r !== 'object' || typeof r.id !== 'string' || r.id.length > 1024 || typeof r.response !== 'object') {
      fail(400, 'bad_webauthn_response');
    }
    // PRF outputs are secrets and must never reach the server.
    r.clientExtensionResults = {};
    return r;
  }

  const accountLabel = (handle) => `VaultOTP-${handle.slice(0, 6)}`;

  async function registrationOptions(handle, existingCreds) {
    return generateRegistrationOptions({
      rpName: config.rpName,
      rpID: config.rpID,
      userName: config.registration === 'token' ? config.userName : accountLabel(handle),
      userDisplayName: config.registration === 'token' ? config.userName : accountLabel(handle),
      userID: Buffer.from(handle, 'base64url'),
      attestationType: 'none',
      excludeCredentials: existingCreds.map((c) => ({ id: c.id })),
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      supportedAlgorithmIDs: [-7, -8, -257],
      timeout: 120_000,
    });
  }

  async function verifyRegistration(req, ch, response) {
    let v;
    try {
      v = await verifyRegistrationResponse({
        response: expectWebAuthnResponse(response),
        expectedChallenge: ch.challenge,
        expectedOrigin: config.origin,
        expectedRPID: config.rpID,
        requireUserVerification: true,
      });
    } catch (e) {
      req.log.warn({ err: e.message }, 'registration verification failed');
      fail(400, 'verification_failed');
    }
    if (!v.verified) fail(400, 'verification_failed');
    if (repo.credentials.get(v.registrationInfo.credential.id)) fail(409, 'credential_exists');
    return v.registrationInfo;
  }

  /**
   * Maximum-security mode accepts only device-bound passkeys: single-device and not
   * backed up (security keys, platform authenticators without cloud sync), so a
   * compromised cloud account (iCloud, Google, password manager) cannot sign in.
   */
  const isDeviceBound = (deviceType, backedUp) => deviceType === 'singleDevice' && !backedUp;
  function requireDeviceBoundIfStrict(req, userId, info) {
    const user = repo.users.get(userId);
    if (user?.strict && !isDeviceBound(info.credentialDeviceType, info.credentialBackedUp)) {
      ev(req, userId, 'strict_passkey_refused');
      fail(403, 'strict_device_bound');
    }
  }

  function storeCredential(userId, info, name) {
    const { credential, credentialDeviceType, credentialBackedUp } = info;
    repo.credentials.insert({
      id: credential.id,
      user_id: userId,
      public_key: Buffer.from(credential.publicKey),
      counter: credential.counter,
      transports: JSON.stringify(credential.transports || []),
      name,
      device_type: credentialDeviceType,
      backed_up: credentialBackedUp ? 1 : 0,
    });
    return credential.id;
  }

  /** Creates a user + first passkey atomically. Returns { userId, recoveryCode }. */
  function createAccount(handle, info, name) {
    const recoveryCode = newRecoveryCode();
    const userId = repo.transaction(() => {
      if (config.maxUsers && repo.users.count() >= config.maxUsers) fail(503, 'signups_full');
      const id = repo.users.create(handle, recoveryHash(recoveryCode));
      storeCredential(id, info, name);
      return id;
    })();
    return { userId, recoveryCode };
  }

  // ================================================================ public API
  app.get('/api/status', async (req) => {
    const s = readSession(req);
    const user = s ? repo.users.get(s.user_id) : null;
    return {
      registration: config.registration,
      setupRequired: config.registration === 'token' && repo.users.count() === 0,
      authenticated: !!s,
      vaultInitialized: !!user?.vault,
      strict: !!user?.strict,
      version: VERSION,
      entryLimit: entryLimit(user),
      passwordLimit: passwordLimit(user),
      hibp: config.hibp,
      links: { source: config.sourceUrl, privacy: config.privacyUrl, terms: config.termsUrl },
    };
  });

  // ---------------------------------------------------------------- open sign-up (public free tier)
  app.post('/api/signup/options', { config: authLimit }, async () => {
    if (config.registration !== 'open') fail(403, 'registration_closed');
    if (config.maxUsers && repo.users.count() >= config.maxUsers) fail(503, 'signups_full');
    const handle = repo.newHandle();
    const options = await registrationOptions(handle, []);
    const challengeId = repo.challenges.create({ challenge: options.challenge, purpose: 'signup', pendingHandle: handle });
    return { challengeId, options };
  });

  app.post('/api/signup/verify', { config: signupLimit }, async (req, reply) => {
    if (config.registration !== 'open') fail(403, 'registration_closed');
    const { challengeId, response, name } = req.body || {};
    const ch = repo.challenges.consume(challengeId, 'signup');
    if (!ch?.pending_handle) fail(400, 'invalid_challenge');
    const info = await verifyRegistration(req, ch, response);
    const label = cleanName(name) || 'Passkey';
    const { userId, recoveryCode } = createAccount(ch.pending_handle, info, label);
    ev(req, userId, 'account_created', label);
    startSession(req, reply, userId, info.credential.id);
    return { ok: true, recoveryCode };
  });

  // ---------------------------------------------------------------- passkey registration
  // (a) one-time enrollment token issued from the server console: first account
  //     on a private instance, or adding a passkey to a given account;
  // (b) a recently re-authenticated session adding another passkey.
  app.post('/api/webauthn/register/options', { config: authLimit }, async (req) => {
    const { token } = req.body || {};
    const s = readSession(req);
    let tokenHash = null;
    let userId = null;
    let pendingHandle = null;
    if (typeof token === 'string' && token.length > 0 && token.length <= 128) {
      tokenHash = sha256(token);
      const row = repo.enrollTokens.find(tokenHash);
      if (!row) fail(403, 'invalid_token');
      userId = row.user_id;
      if (!userId) pendingHandle = repo.newHandle();
    } else {
      if (!s) fail(401, 'unauthenticated');
      if (!isRecent(s)) fail(403, 'reauth_required');
      userId = s.user_id;
    }
    let handle = pendingHandle;
    let existing = [];
    if (userId) {
      const user = repo.users.get(userId);
      if (!user) fail(403, 'invalid_token');
      handle = user.handle;
      existing = repo.credentials.list(userId);
      if (existing.length >= config.maxPasskeysPerUser) fail(409, 'passkey_limit');
    }
    const options = await registrationOptions(handle, existing);
    const challengeId = repo.challenges.create({
      challenge: options.challenge, purpose: 'register', session: tokenHash ? null : s.hash, userId, pendingHandle, tokenHash,
    });
    return { challengeId, options };
  });

  app.post('/api/webauthn/register/verify', { config: authLimit }, async (req, reply) => {
    const { challengeId, response, name } = req.body || {};
    const ch = repo.challenges.consume(challengeId, 'register');
    if (!ch) fail(400, 'invalid_challenge');
    const s = readSession(req);
    if (ch.token_hash) {
      if (!repo.enrollTokens.consume(ch.token_hash)) fail(403, 'invalid_token');
    } else if (!s || s.hash !== ch.session || s.user_id !== ch.user_id) {
      fail(401, 'unauthenticated');
    }
    const info = await verifyRegistration(req, ch, response);
    const label = cleanName(name) || 'Passkey';

    if (ch.pending_handle) {
      const { userId, recoveryCode } = createAccount(ch.pending_handle, info, label);
      ev(req, userId, 'account_created_with_token', label);
      startSession(req, reply, userId, info.credential.id);
      return { ok: true, recoveryCode };
    }
    requireDeviceBoundIfStrict(req, ch.user_id, info);
    repo.transaction(() => {
      if (repo.credentials.count(ch.user_id) >= config.maxPasskeysPerUser) fail(409, 'passkey_limit');
      storeCredential(ch.user_id, info, label);
    })();
    ev(req, ch.user_id, ch.token_hash ? 'passkey_enrolled_with_token' : 'passkey_added', label);
    if (!s || s.user_id !== ch.user_id) startSession(req, reply, ch.user_id, info.credential.id);
    return { ok: true };
  });

  // ---------------------------------------------------------------- account recovery
  // Lost every passkey: the recovery code (shown once at sign-up) lets you register
  // a new passkey. The vault still needs the master password. The code is rotated.
  app.post('/api/recovery/options', { config: recoveryLimit }, async (req) => {
    const { code } = req.body || {};
    if (typeof code !== 'string' || code.length > 80) fail(400, 'bad_request');
    const hash = recoveryHash(code);
    const user = repo.users.byRecoveryHash(hash);
    if (!user) fail(403, 'invalid_recovery_code');
    const existing = repo.credentials.list(user.id);
    if (existing.length >= config.maxPasskeysPerUser) fail(409, 'passkey_limit');
    const options = await registrationOptions(user.handle, existing);
    const challengeId = repo.challenges.create({ challenge: options.challenge, purpose: 'recover', userId: user.id, tokenHash: hash });
    return { challengeId, options };
  });

  app.post('/api/recovery/verify', { config: recoveryLimit }, async (req, reply) => {
    const { challengeId, response, name } = req.body || {};
    const ch = repo.challenges.consume(challengeId, 'recover');
    if (!ch) fail(400, 'invalid_challenge');
    const info = await verifyRegistration(req, ch, response);
    requireDeviceBoundIfStrict(req, ch.user_id, info);
    const label = cleanName(name) || 'Passkey';
    const recoveryCode = newRecoveryCode();
    repo.transaction(() => {
      const user = repo.users.get(ch.user_id);
      if (!user || user.recovery_hash !== ch.token_hash) fail(403, 'invalid_recovery_code'); // used meanwhile
      if (repo.credentials.count(user.id) >= config.maxPasskeysPerUser) fail(409, 'passkey_limit');
      storeCredential(user.id, info, label);
      repo.users.setRecovery(user.id, recoveryHash(recoveryCode));
    })();
    ev(req, ch.user_id, 'account_recovered', label);
    startSession(req, reply, ch.user_id, info.credential.id);
    return { ok: true, recoveryCode };
  });

  // ---------------------------------------------------------------- login
  app.post('/api/webauthn/login/options', { config: authLimit }, async () => {
    if (repo.users.count() === 0 && config.registration === 'token') fail(409, 'setup_required');
    const options = await generateAuthenticationOptions({
      rpID: config.rpID,
      userVerification: 'required',
      timeout: 120_000,
    });
    const challengeId = repo.challenges.create({ challenge: options.challenge, purpose: 'login' });
    return { challengeId, options, prfSalt: repo.prfSalt() };
  });

  async function verifyAssertion(req, ch, response) {
    const r = expectWebAuthnResponse(response);
    const cred = repo.credentials.get(r.id);
    if (!cred) fail(401, 'unknown_credential');
    const user = repo.users.get(cred.user_id);
    let v;
    try {
      v = await verifyAuthenticationResponse({
        response: r,
        expectedChallenge: ch.challenge,
        expectedOrigin: config.origin,
        expectedRPID: config.rpID,
        requireUserVerification: true,
        credential: {
          id: cred.id,
          publicKey: new Uint8Array(cred.public_key),
          counter: cred.counter,
          transports: JSON.parse(cred.transports || '[]'),
        },
      });
    } catch (e) {
      req.log.warn({ err: e.message }, 'assertion verification failed');
      ev(req, cred.user_id, 'assertion_failed', cred.name);
      fail(401, 'verification_failed');
    }
    if (!v.verified) fail(401, 'verification_failed');
    const uh = r.response?.userHandle;
    if (uh && uh !== user.handle) fail(401, 'verification_failed');
    const { credentialDeviceType, credentialBackedUp } = v.authenticationInfo;
    repo.credentials.touch(cred.id, v.authenticationInfo.newCounter, credentialBackedUp);
    if (user.strict && !(isDeviceBound(cred.device_type, cred.backed_up) && isDeviceBound(credentialDeviceType, credentialBackedUp))) {
      ev(req, user.id, 'strict_passkey_refused', cred.name);
      fail(403, 'strict_device_bound');
    }
    return { cred, user };
  }

  app.post('/api/webauthn/login/verify', { config: authLimit }, async (req, reply) => {
    const { challengeId, response } = req.body || {};
    const ch = repo.challenges.consume(challengeId, 'login');
    if (!ch) fail(400, 'invalid_challenge');
    const { cred, user } = await verifyAssertion(req, ch, response);
    startSession(req, reply, user.id, cred.id);
    ev(req, user.id, 'login', cred.name);
    return { ok: true, prfWrappedKey: user.strict ? null : cred.prf_wrapped_key, vaultInitialized: !!user.vault };
  });

  // ---------------------------------------------------------------- re-auth (+ optional PRF enable)
  app.post('/api/webauthn/assert/options', { config: authLimit }, async (req) => {
    const s = requireSession(req);
    const cred = repo.credentials.get(s.credential_id);
    const options = await generateAuthenticationOptions({
      rpID: config.rpID,
      userVerification: 'required',
      timeout: 120_000,
      allowCredentials: [{ id: cred.id, transports: JSON.parse(cred.transports || '[]') }],
    });
    const challengeId = repo.challenges.create({ challenge: options.challenge, purpose: 'assert', session: s.hash });
    return { challengeId, options, prfSalt: repo.prfSalt() };
  });

  app.post('/api/webauthn/assert/verify', { config: authLimit }, async (req) => {
    const s = requireSession(req);
    const { challengeId, response, prfWrappedKey } = req.body || {};
    const ch = repo.challenges.consume(challengeId, 'assert');
    if (!ch || ch.session !== s.hash) fail(400, 'invalid_challenge');
    const { cred } = await verifyAssertion(req, ch, response);
    if (cred.id !== s.credential_id) fail(401, 'verification_failed');
    repo.sessions.reauth(s.hash);
    if (prfWrappedKey !== undefined) {
      if (repo.users.get(s.user_id).strict) fail(409, 'strict_no_prf');
      if (!repo.users.vault(s.user_id)) fail(409, 'vault_not_initialized');
      if (!isCipherBlob(prfWrappedKey, 512)) fail(400, 'bad_wrapped_key');
      repo.credentials.setPrf(s.user_id, cred.id, prfWrappedKey);
      ev(req, s.user_id, 'prf_unlock_enabled', cred.name);
    }
    return { ok: true };
  });

  app.post('/api/logout', async (req, reply) => {
    const token = req.cookies[SESSION_COOKIE];
    if (token) repo.sessions.remove(sha256(token));
    reply.clearCookie(SESSION_COOKIE, { path: '/', secure: true, httpOnly: true, sameSite: 'strict' });
    return { ok: true };
  });

  // ================================================================ account
  app.post('/api/account/recovery-code', async (req) => {
    const s = requireRecentAuth(req);
    const recoveryCode = newRecoveryCode();
    repo.users.setRecovery(s.user_id, recoveryHash(recoveryCode));
    ev(req, s.user_id, 'recovery_code_regenerated');
    return { recoveryCode };
  });

  // Maximum-security mode (docs/design/maximum-security-mode.md).
  app.post('/api/account/strict', async (req) => {
    const s = requireRecentAuth(req);
    const { enabled } = req.body || {};
    if (typeof enabled !== 'boolean') fail(400, 'bad_request');
    if (enabled) {
      const cur = repo.credentials.get(s.credential_id);
      // Enabling from a synced passkey would lock the session out; it also proves
      // the user really has a device-bound passkey to sign in with.
      if (!isDeviceBound(cur.device_type, cur.backed_up)) fail(409, 'strict_needs_device_bound');
      const ended = repo.transaction(() => {
        repo.users.setStrict(s.user_id, true);
        repo.credentials.clearAllPrf(s.user_id);
        return repo.sessions.removeNotDeviceBound(s.user_id);
      })();
      ev(req, s.user_id, 'strict_enabled', ended ? String(ended) : null);
    } else {
      repo.users.setStrict(s.user_id, false);
      ev(req, s.user_id, 'strict_disabled');
    }
    return { ok: true, strict: enabled };
  });

  app.delete('/api/account', async (req, reply) => {
    const s = requireRecentAuth(req);
    repo.users.remove(s.user_id); // cascades: passkeys, sessions, entries, events
    try { repo.db.pragma('wal_checkpoint(TRUNCATE)'); } catch { /* best effort: old pages leave the WAL */ }
    req.log.info('account deleted');
    reply.clearCookie(SESSION_COOKIE, { path: '/', secure: true, httpOnly: true, sameSite: 'strict' });
    return { ok: true };
  });

  // ================================================================ credentials
  app.get('/api/credentials', async (req) => {
    const s = requireSession(req);
    return repo.credentials.list(s.user_id).map((c) => ({
      id: c.id,
      name: c.name,
      deviceType: c.device_type,
      backedUp: !!c.backed_up,
      deviceBound: isDeviceBound(c.device_type, c.backed_up),
      prf: !!c.prf,
      createdAt: c.created_at,
      lastUsedAt: c.last_used_at,
      current: c.id === s.credential_id,
    }));
  });

  app.delete('/api/credentials/:id', async (req) => {
    const s = requireRecentAuth(req);
    const { id } = req.params;
    if (!repo.credentials.getOwned(s.user_id, id)) fail(404, 'not_found');
    if (repo.credentials.count(s.user_id) <= 1) fail(409, 'last_credential');
    repo.credentials.remove(s.user_id, id); // cascades to that credential's sessions
    ev(req, s.user_id, 'passkey_removed');
    return { ok: true };
  });

  app.delete('/api/credentials/:id/prf', async (req) => {
    const s = requireSession(req);
    const { id } = req.params;
    if (!repo.credentials.getOwned(s.user_id, id)) fail(404, 'not_found');
    repo.credentials.setPrf(s.user_id, id, null);
    ev(req, s.user_id, 'prf_unlock_disabled');
    return { ok: true };
  });

  app.get('/api/events', async (req) => {
    const s = requireSession(req);
    return repo.events.recent(s.user_id, 50);
  });

  // ================================================================ vault
  app.get('/api/vault', async (req) => {
    const s = requireSession(req);
    const user = repo.users.get(s.user_id);
    const v = user.vault ? JSON.parse(user.vault) : null;
    const limits = { entryLimit: entryLimit(user), passwordLimit: passwordLimit(user) };
    if (!v) return { initialized: false, ...limits };
    return {
      initialized: true,
      kdf: v.kdf,
      wrappedKey: v.wrappedKey,
      keyVersion: v.keyVersion,
      emergencyWrapped: v.emergencyWrapped ?? null,
      head: user.head ?? null,
      headSeq: user.head_seq,
      ...limits,
      entries: repo.entries.list(s.user_id).map((e) => ({ id: e.id, kind: e.kind, blob: e.blob, revision: e.revision, updatedAt: e.updated_at })),
    };
  });

  app.post('/api/vault/init', async (req) => {
    const s = requireRecentAuth(req);
    const { kdf, wrappedKey } = req.body || {};
    if (!isKdf(kdf) || !isCipherBlob(wrappedKey, 512)) fail(400, 'bad_vault_params');
    const headIn = readHeadInput(req.body);
    const ok = repo.transaction(() => {
      if (repo.users.vault(s.user_id)) return false;
      repo.users.setVault(s.user_id, { kdf, wrappedKey, keyVersion: 1 });
      applyHead(s.user_id, headIn);
      return true;
    })();
    if (!ok) fail(409, 'already_initialized');
    ev(req, s.user_id, 'vault_initialized');
    return { ok: true, keyVersion: 1 };
  });

  /**
   * Change master password + rotate the vault key in one atomic step.
   * The client re-encrypts every entry with a fresh vault key, so a leaked old
   * wrapped key / old password is useless against the new ciphertexts.
   */
  // Big bodies (every entry re-encrypted) → tight rate limit; rotations are rare.
  app.put('/api/vault/key', { bodyLimit: 16 * 1024 * 1024, config: { rateLimit: { max: 5, timeWindow: '15 minutes' } } }, async (req) => {
    const s = requireRecentAuth(req);
    const { kdf, wrappedKey, keyVersion, entries, emergencyWrapped, reason } = req.body || {};
    if (!isKdf(kdf) || !isCipherBlob(wrappedKey, 512) || !Number.isInteger(keyVersion) || !Array.isArray(entries)) {
      fail(400, 'bad_vault_params');
    }
    if (emergencyWrapped !== undefined && emergencyWrapped !== null && !isCipherBlob(emergencyWrapped, 512)) fail(400, 'bad_vault_params');
    const headIn = readHeadInput(req.body);
    if (entries.length > 2 * LIMITS.maxEntries) fail(400, 'too_many_entries');
    for (const e of entries) {
      if (!e || !isUuid(e.id) || !isCipherBlob(e.blob, LIMITS.maxLoginBlobChars)) fail(400, 'bad_entry');
    }
    const result = repo.transaction(() => {
      const v = repo.users.vault(s.user_id);
      if (!v) return 'not_initialized';
      if (v.keyVersion !== keyVersion) return 'conflict';
      const kinds = repo.entries.kinds(s.user_id);
      if (entries.some((e) => e.blob.length > blobLimit(kinds.get(e.id)))) return 'bad_entry';
      const current = new Set(kinds.keys());
      const incoming = new Set(entries.map((e) => e.id));
      if (current.size !== incoming.size || [...current].some((id) => !incoming.has(id))) return 'conflict';
      if (!repo.users.casHead(s.user_id, headIn.headSeq, headIn.head)) return 'head_conflict';
      for (const e of entries) repo.entries.rewrite(s.user_id, e.id, e.blob);
      // A new vault key: wraps of the old one (PRF, emergency) are dropped unless the
      // client re-wrapped the new key itself (emergency reset issues a new emergency key).
      const next = { kdf, wrappedKey, keyVersion: v.keyVersion + 1 };
      if (emergencyWrapped) next.emergencyWrapped = emergencyWrapped;
      repo.users.setVault(s.user_id, next);
      repo.credentials.clearAllPrf(s.user_id); // old PRF wraps hold the old key
      repo.sessions.removeOthers(s.user_id, s.hash); // sign out other devices
      return 'ok';
    })();
    if (result === 'not_initialized') fail(409, 'vault_not_initialized');
    if (result === 'conflict') fail(409, 'conflict');
    if (result === 'bad_entry') fail(400, 'bad_entry');
    if (result === 'head_conflict') fail(409, 'head_conflict');
    ev(req, s.user_id, reason === 'emergency' ? 'master_password_reset_emergency' : 'master_password_changed');
    return { ok: true, keyVersion: keyVersion + 1 };
  });

  // ---------------------------------------------------------------- vault head
  // Used once to create the head of a vault made before v4, and when the user
  // explicitly accepts the current server state after a rollback warning.
  app.put('/api/vault/head', async (req) => {
    const s = requireRecentAuth(req);
    const headIn = readHeadInput(req.body);
    repo.transaction(() => {
      if (!repo.users.vault(s.user_id)) fail(409, 'vault_not_initialized');
      applyHead(s.user_id, headIn);
    })();
    ev(req, s.user_id, 'vault_head_reset');
    return { ok: true, headSeq: headIn.headSeq + 1 };
  });

  // ---------------------------------------------------------------- emergency key
  // The client wraps the CURRENT vault key with a key derived from an offline
  // emergency key; the server only stores the ciphertext.
  app.put('/api/vault/emergency', async (req) => {
    const s = requireRecentAuth(req);
    const { wrappedKey, keyVersion } = req.body || {};
    if (!isCipherBlob(wrappedKey, 512) || !Number.isInteger(keyVersion)) fail(400, 'bad_vault_params');
    const ok = repo.transaction(() => {
      const v = repo.users.vault(s.user_id);
      if (!v) fail(409, 'vault_not_initialized');
      if (v.keyVersion !== keyVersion) return false;
      repo.users.setVault(s.user_id, { ...v, emergencyWrapped: wrappedKey });
      return true;
    })();
    if (!ok) fail(409, 'conflict');
    ev(req, s.user_id, 'emergency_key_set');
    return { ok: true };
  });

  app.delete('/api/vault/emergency', async (req) => {
    const s = requireRecentAuth(req);
    repo.transaction(() => {
      const v = repo.users.vault(s.user_id);
      if (!v) fail(409, 'vault_not_initialized');
      const { emergencyWrapped, ...rest } = v;
      repo.users.setVault(s.user_id, rest);
    })();
    ev(req, s.user_id, 'emergency_key_removed');
    return { ok: true };
  });

  // ---------------------------------------------------------------- entries
  app.post('/api/entries', async (req, reply) => {
    const s = requireSession(req);
    const { id, blob, kind = 'totp' } = req.body || {};
    if (kind !== 'totp' && kind !== 'login') fail(400, 'bad_entry');
    if (!isUuid(id) || !isCipherBlob(blob, blobLimit(kind))) fail(400, 'bad_entry');
    const user = repo.users.get(s.user_id);
    if (!user.vault) fail(409, 'vault_not_initialized');
    const headIn = readHeadInput(req.body);
    repo.transaction(() => {
      if (repo.entries.count(s.user_id, kind) >= limitFor(user, kind)) fail(409, kind === 'login' ? 'password_limit' : 'entry_limit');
      if (repo.entries.get(s.user_id, id)) fail(409, 'exists');
      applyHead(s.user_id, headIn);
      repo.entries.insert(s.user_id, id, blob, kind);
    })();
    ev(req, s.user_id, kind === 'login' ? 'login_item_added' : 'entry_added');
    reply.code(201);
    return { id, kind, revision: 1 };
  });

  // Overwriting or deleting existing data needs a recent passkey verification, so a
  // stolen session cookie alone cannot destroy a vault.
  app.put('/api/entries/:id', async (req) => {
    const s = requireRecentAuth(req);
    const { id } = req.params;
    const { blob, revision } = req.body || {};
    if (!isUuid(id) || !isCipherBlob(blob, LIMITS.maxLoginBlobChars) || !Number.isInteger(revision)) fail(400, 'bad_entry');
    const existing = repo.entries.get(s.user_id, id);
    if (!existing) fail(404, 'not_found');
    if (blob.length > blobLimit(existing.kind)) fail(400, 'bad_entry');
    const headIn = readHeadInput(req.body);
    repo.transaction(() => {
      if (!repo.entries.update(s.user_id, id, blob, revision)) fail(409, 'conflict');
      applyHead(s.user_id, headIn);
    })();
    return { id, revision: revision + 1 };
  });

  app.delete('/api/entries/:id', async (req) => {
    const s = requireRecentAuth(req);
    const { id } = req.params;
    if (!isUuid(id)) fail(400, 'bad_entry');
    const headIn = readHeadInput(req.body);
    const existing = repo.entries.get(s.user_id, id);
    if (!existing) fail(404, 'not_found');
    repo.transaction(() => {
      if (!repo.entries.remove(s.user_id, id)) fail(404, 'not_found');
      applyHead(s.user_id, headIn);
    })();
    ev(req, s.user_id, existing.kind === 'login' ? 'login_item_deleted' : 'entry_deleted');
    return { ok: true };
  });

  app.all('/api/*', async () => fail(404, 'not_found'));

  // ================================================================ static client
  // Static pages without JavaScript (built from markdown, part of the signed build).
  // Legal pages belong to the otp.bbutech.ro operator: only with LEGAL_PAGES=1.
  app.addHook('onRequest', async (req, reply) => {
    if (!config.legalPages && req.url.split('?')[0].startsWith('/legal/')) reply.code(404).send({ error: 'not_found' });
  });
  await app.register(fastifyStatic, { root: staticDir, index: ['index.html'], wildcard: false });
  app.get('/help', (req, reply) => reply.type('text/html; charset=utf-8').sendFile('help.html'));
  app.get('/help/en', (req, reply) => reply.type('text/html; charset=utf-8').sendFile('help.en.html'));
  if (config.legalPages) {
    app.get('/privacy', (req, reply) => reply.type('text/html; charset=utf-8').sendFile('legal/privacy.html'));
    app.get('/terms', (req, reply) => reply.type('text/html; charset=utf-8').sendFile('legal/terms.html'));
  }

  return app;
}

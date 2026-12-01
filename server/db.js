import Database from 'better-sqlite3';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export const SCHEMA_VERSION = 4;
export const MAX_EVENTS_PER_USER = 1000;
export const KINDS = ['totp', 'login'];

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  handle        TEXT NOT NULL UNIQUE,          -- random WebAuthn user handle (base64url)
  created_at    INTEGER NOT NULL,
  vault         TEXT,                          -- JSON { kdf, wrappedKey, keyVersion } (wrapped key is ciphertext)
  recovery_hash TEXT UNIQUE,                   -- sha256(recovery code); the code itself is shown once
  entry_limit   INTEGER,                       -- per-user override of the 2FA code limit; NULL = server default
  password_limit INTEGER,                      -- per-user override of the password limit; NULL = server default
  head          TEXT,                          -- encrypted vault head (item versions + monotonic seq), opaque to the server
  head_seq      INTEGER NOT NULL DEFAULT 0,    -- plaintext copy of the head sequence, only for compare-and-swap
  strict        INTEGER NOT NULL DEFAULT 0     -- maximum-security mode (device-bound passkeys only, no PRF unlock)
);

-- Passkeys. prf_wrapped_key is the vault key encrypted (client-side) with a key
-- derived from the authenticator's PRF output. The server cannot decrypt it.
CREATE TABLE IF NOT EXISTS credentials (
  id              TEXT PRIMARY KEY,            -- base64url credential id
  user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  public_key      BLOB NOT NULL,
  counter         INTEGER NOT NULL DEFAULT 0,
  transports      TEXT,
  name            TEXT NOT NULL,
  device_type     TEXT,
  backed_up       INTEGER NOT NULL DEFAULT 0,
  prf_wrapped_key TEXT,
  created_at      INTEGER NOT NULL,
  last_used_at    INTEGER
);
CREATE INDEX IF NOT EXISTS credentials_user ON credentials(user_id);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash    TEXT PRIMARY KEY,              -- sha256(token); raw token only lives in the cookie
  user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id TEXT NOT NULL REFERENCES credentials(id) ON DELETE CASCADE,
  created_at    INTEGER NOT NULL,
  last_seen_at  INTEGER NOT NULL,
  auth_at       INTEGER NOT NULL               -- last successful user-verified assertion
);

CREATE TABLE IF NOT EXISTS challenges (
  id             TEXT PRIMARY KEY,
  challenge      TEXT NOT NULL,
  purpose        TEXT NOT NULL,
  session        TEXT,                         -- sha256(session token) the challenge is bound to
  user_id        INTEGER,                      -- existing user the challenge is for
  pending_handle TEXT,                         -- user handle for an account not created yet
  token_hash     TEXT,                         -- enrollment token / recovery code bound to it
  expires_at     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS enroll_tokens (
  token_hash TEXT PRIMARY KEY,
  user_id    INTEGER REFERENCES users(id) ON DELETE CASCADE,  -- NULL = creates a new user
  expires_at INTEGER NOT NULL,
  used_at    INTEGER
);

-- All TOTP data is an opaque AES-GCM ciphertext produced in the browser.
CREATE TABLE IF NOT EXISTS entries (
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  id         TEXT NOT NULL,                    -- client-generated UUID, bound as AAD
  kind       TEXT NOT NULL DEFAULT 'totp' CHECK (kind IN ('totp', 'login')), -- plaintext only for limits/listing; the client trusts the encrypted type
  blob       TEXT NOT NULL,
  revision   INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, id)
);

CREATE TABLE IF NOT EXISTS events (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  at      INTEGER NOT NULL,
  type    TEXT NOT NULL,
  ip      TEXT,
  detail  TEXT
);
CREATE INDEX IF NOT EXISTS events_user ON events(user_id, id);
`;

export function sha256(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}

/** 160-bit recovery code in Crockford base32 (no I/L/O/U), grouped: XXXX-XXXX-… (8 groups). */
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
export function newRecoveryCode() {
  const bytes = crypto.randomBytes(32);
  let out = '';
  for (let i = 0; i < 32; i++) out += CROCKFORD[bytes[i] & 31]; // 32 × 5 bits = 160 bits, unbiased
  return out.match(/.{4}/g).join('-');
}
/** Tolerant of case, spaces, dashes and the usual look-alikes (O→0, I/L→1). */
export const normalizeRecoveryCode = (c) =>
  String(c || '').toUpperCase().replace(/O/g, '0').replace(/[IL]/g, '1').replace(/[^0-9A-Z]/g, '');

export function openDb(dbPath) {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true, mode: 0o700 });
  }
  const db = new Database(dbPath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.pragma('secure_delete = ON');
  const hasMeta = db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").get();
  if (hasMeta) {
    let v = db.prepare("SELECT value FROM meta WHERE key='schema_version'").get()?.value;
    if (v === '2') {
      migrate2to3(db);
      v = '3';
    }
    if (v === '3') {
      migrate3to4(db);
      v = '4';
    }
    if (v !== String(SCHEMA_VERSION)) {
      throw new Error(`Database schema version ${v ?? '1'} is not supported by this build (expects ${SCHEMA_VERSION}). ` +
        'Export an encrypted backup with the old version and import it into a fresh database.');
    }
  }
  db.exec(SCHEMA);
  db.prepare("INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', ?)").run(String(SCHEMA_VERSION));
  if (dbPath !== ':memory:') {
    try { fs.chmodSync(dbPath, 0o600); } catch { /* best effort */ }
  }
  return createRepo(db);
}

/** v2 → v3: item kinds (2FA codes + password manager logins) and a per-user password limit. */
function migrate2to3(db) {
  db.transaction(() => {
    db.exec("ALTER TABLE entries ADD COLUMN kind TEXT NOT NULL DEFAULT 'totp' CHECK (kind IN ('totp', 'login'))");
    db.exec('ALTER TABLE users ADD COLUMN password_limit INTEGER');
    db.prepare("UPDATE meta SET value = '3' WHERE key = 'schema_version'").run();
  })();
}

/** v3 → v4: encrypted vault head (rollback protection) and maximum-security mode. */
function migrate3to4(db) {
  db.transaction(() => {
    db.exec('ALTER TABLE users ADD COLUMN head TEXT');
    db.exec('ALTER TABLE users ADD COLUMN head_seq INTEGER NOT NULL DEFAULT 0');
    db.exec('ALTER TABLE users ADD COLUMN strict INTEGER NOT NULL DEFAULT 0');
    db.prepare("UPDATE meta SET value = '4' WHERE key = 'schema_version'").run();
  })();
}

function createRepo(db) {
  const now = () => Date.now();
  const cache = new Map();
  const stmt = (sql) => {
    let s = cache.get(sql);
    if (!s) cache.set(sql, (s = db.prepare(sql)));
    return s;
  };
  const randomHandle = () => crypto.randomBytes(32).toString('base64url');

  const repo = {
    db,
    transaction: (fn) => db.transaction(fn),
    newHandle: randomHandle,

    meta: {
      get: (k) => stmt('SELECT value FROM meta WHERE key = ?').get(k)?.value ?? null,
      set: (k, v) => stmt('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(k, v),
    },

    /** Global random PRF salt (login is usernameless, so it cannot be per user). */
    prfSalt() {
      let s = repo.meta.get('prf_salt');
      if (!s) {
        s = crypto.randomBytes(32).toString('base64url');
        repo.meta.set('prf_salt', s);
      }
      return s;
    },

    users: {
      count: () => stmt('SELECT COUNT(*) AS n FROM users').get().n,
      only: () => {
        const rows = stmt('SELECT * FROM users LIMIT 2').all();
        return rows.length === 1 ? rows[0] : null;
      },
      get: (id) => stmt('SELECT * FROM users WHERE id = ?').get(id),
      byHandle: (h) => stmt('SELECT * FROM users WHERE handle = ?').get(h),
      byRecoveryHash: (h) => stmt('SELECT * FROM users WHERE recovery_hash = ?').get(h),
      create: (handle, recoveryHash) =>
        Number(stmt('INSERT INTO users (handle, created_at, recovery_hash) VALUES (?, ?, ?)').run(handle, now(), recoveryHash).lastInsertRowid),
      setRecovery: (id, hash) => stmt('UPDATE users SET recovery_hash = ? WHERE id = ?').run(hash, id),
      vault: (id) => {
        const raw = stmt('SELECT vault FROM users WHERE id = ?').get(id)?.vault;
        return raw ? JSON.parse(raw) : null;
      },
      setVault: (id, v) => stmt('UPDATE users SET vault = ? WHERE id = ?').run(JSON.stringify(v), id),
      head: (id) => stmt('SELECT head, head_seq FROM users WHERE id = ?').get(id),
      /** Compare-and-swap of the encrypted head: succeeds only if the stored seq is `expected`. */
      casHead: (id, expected, head) =>
        stmt('UPDATE users SET head = ?, head_seq = head_seq + 1 WHERE id = ? AND head_seq = ?').run(head, id, expected).changes === 1,
      setStrict: (id, on) => stmt('UPDATE users SET strict = ? WHERE id = ?').run(on ? 1 : 0, id),
      remove: (id) => stmt('DELETE FROM users WHERE id = ?').run(id),
    },

    credentials: {
      countAll: () => stmt('SELECT COUNT(*) AS n FROM credentials').get().n,
      count: (userId) => stmt('SELECT COUNT(*) AS n FROM credentials WHERE user_id = ?').get(userId).n,
      list: (userId) => stmt(`SELECT id, name, device_type, backed_up, created_at, last_used_at, prf_wrapped_key IS NOT NULL AS prf
                              FROM credentials WHERE user_id = ? ORDER BY created_at`).all(userId),
      get: (id) => stmt('SELECT * FROM credentials WHERE id = ?').get(id),
      getOwned: (userId, id) => stmt('SELECT * FROM credentials WHERE id = ? AND user_id = ?').get(id, userId),
      insert: (c) => stmt(`INSERT INTO credentials (id, user_id, public_key, counter, transports, name, device_type, backed_up, created_at)
                           VALUES (@id, @user_id, @public_key, @counter, @transports, @name, @device_type, @backed_up, @created_at)`).run({ ...c, created_at: now() }),
      touch: (id, counter, backedUp) => stmt('UPDATE credentials SET counter = ?, last_used_at = ?, backed_up = MAX(backed_up, ?) WHERE id = ?').run(counter, now(), backedUp ? 1 : 0, id),
      remove: (userId, id) => stmt('DELETE FROM credentials WHERE id = ? AND user_id = ?').run(id, userId),
      setPrf: (userId, id, wrapped) => stmt('UPDATE credentials SET prf_wrapped_key = ? WHERE id = ? AND user_id = ?').run(wrapped, id, userId),
      clearAllPrf: (userId) => stmt('UPDATE credentials SET prf_wrapped_key = NULL WHERE user_id = ?').run(userId),
    },

    sessions: {
      create(tokenHash, userId, credentialId) {
        const t = now();
        stmt('INSERT INTO sessions (token_hash, user_id, credential_id, created_at, last_seen_at, auth_at) VALUES (?, ?, ?, ?, ?, ?)')
          .run(tokenHash, userId, credentialId, t, t, t);
      },
      get: (tokenHash) => stmt('SELECT * FROM sessions WHERE token_hash = ?').get(tokenHash),
      touch: (tokenHash) => stmt('UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?').run(now(), tokenHash),
      /** Maximum-security mode: end every session opened with a synced (backed-up) passkey. */
      removeNotDeviceBound: (userId) => stmt(`DELETE FROM sessions WHERE user_id = ? AND credential_id IN
        (SELECT id FROM credentials WHERE user_id = ? AND (device_type != 'singleDevice' OR backed_up = 1))`).run(userId, userId).changes,
      reauth: (tokenHash) => stmt('UPDATE sessions SET auth_at = ?, last_seen_at = ? WHERE token_hash = ?').run(now(), now(), tokenHash),
      remove: (tokenHash) => stmt('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash),
      removeOthers: (userId, tokenHash) => stmt('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').run(userId, tokenHash),
      purge: (idleMs, maxMs) => {
        const t = now();
        stmt('DELETE FROM sessions WHERE last_seen_at < ? OR created_at < ?').run(t - idleMs, t - maxMs);
      },
    },

    challenges: {
      create({ challenge, purpose, session = null, userId = null, pendingHandle = null, tokenHash = null, ttlMs = 120_000 }) {
        const id = crypto.randomBytes(16).toString('base64url');
        stmt('INSERT INTO challenges (id, challenge, purpose, session, user_id, pending_handle, token_hash, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
          .run(id, challenge, purpose, session, userId, pendingHandle, tokenHash, now() + ttlMs);
        return id;
      },
      /** Single use: always deleted, whether or not it is valid. */
      consume(id, purpose) {
        if (typeof id !== 'string' || id.length > 64) return null;
        const row = stmt('SELECT * FROM challenges WHERE id = ?').get(id);
        if (!row) return null;
        stmt('DELETE FROM challenges WHERE id = ?').run(id);
        if (row.purpose !== purpose || row.expires_at < now()) return null;
        return row;
      },
      purge: () => stmt('DELETE FROM challenges WHERE expires_at < ?').run(now()),
    },

    enrollTokens: {
      create(userId = null, ttlMs = 15 * 60_000) {
        const token = crypto.randomBytes(24).toString('base64url');
        stmt('INSERT INTO enroll_tokens (token_hash, user_id, expires_at) VALUES (?, ?, ?)').run(sha256(token), userId, now() + ttlMs);
        return token;
      },
      /** Returns the token row if valid (exists, unused, unexpired). Does not consume. */
      find(tokenHash) {
        const row = stmt('SELECT * FROM enroll_tokens WHERE token_hash = ?').get(tokenHash);
        return row && !row.used_at && row.expires_at > now() ? row : null;
      },
      consume(tokenHash) {
        return stmt('UPDATE enroll_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?')
          .run(now(), tokenHash, now()).changes === 1;
      },
      purge: () => stmt('DELETE FROM enroll_tokens WHERE expires_at < ? OR used_at IS NOT NULL').run(now()),
    },

    entries: {
      list: (u) => stmt('SELECT id, kind, blob, revision, updated_at FROM entries WHERE user_id = ? ORDER BY created_at').all(u),
      count: (u, kind) => stmt('SELECT COUNT(*) AS n FROM entries WHERE user_id = ? AND kind = ?').get(u, kind).n,
      get: (u, id) => stmt('SELECT id, kind, blob, revision FROM entries WHERE user_id = ? AND id = ?').get(u, id),
      insert: (u, id, blob, kind = 'totp') => {
        const t = now();
        stmt('INSERT INTO entries (user_id, id, kind, blob, revision, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)').run(u, id, kind, blob, t, t);
      },
      update: (u, id, blob, revision) =>
        stmt('UPDATE entries SET blob = ?, revision = revision + 1, updated_at = ? WHERE user_id = ? AND id = ? AND revision = ?')
          .run(blob, now(), u, id, revision).changes === 1,
      rewrite: (u, id, blob) =>
        stmt('UPDATE entries SET blob = ?, revision = revision + 1, updated_at = ? WHERE user_id = ? AND id = ?').run(blob, now(), u, id).changes === 1,
      remove: (u, id) => stmt('DELETE FROM entries WHERE user_id = ? AND id = ?').run(u, id).changes === 1,
      ids: (u) => stmt('SELECT id FROM entries WHERE user_id = ?').all(u).map((r) => r.id),
      kinds: (u) => new Map(stmt('SELECT id, kind FROM entries WHERE user_id = ?').all(u).map((r) => [r.id, r.kind])),
    },

    events: {
      add(userId, type, ip, detail = null) {
        stmt('INSERT INTO events (user_id, at, type, ip, detail) VALUES (?, ?, ?, ?, ?)').run(userId ?? null, now(), type, ip ?? null, detail);
        // Cap per user so the log cannot be abused to fill the disk.
        if (userId != null) {
          stmt(`DELETE FROM events WHERE user_id = ? AND id < (
                  SELECT id FROM events WHERE user_id = ? ORDER BY id DESC LIMIT 1 OFFSET ${MAX_EVENTS_PER_USER - 1})`).run(userId, userId);
        }
      },
      recent: (userId, limit = 50) => stmt('SELECT at, type, ip, detail FROM events WHERE user_id = ? ORDER BY id DESC LIMIT ?').all(userId, limit),
      purge: (olderThanMs) => stmt('DELETE FROM events WHERE at < ?').run(now() - olderThanMs),
    },
  };
  return repo;
}

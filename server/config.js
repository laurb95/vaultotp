import { parseCidrList } from './cidr.js';

function intFrom(env, name, def, min, max) {
  const raw = env[name];
  if (raw === undefined || raw === '') return def;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new Error(`${name} must be an integer in [${min}, ${max}]`);
  }
  return n;
}

/**
 * Load and validate configuration. Fails closed: if anything security-relevant
 * is missing or inconsistent, the server refuses to start.
 */
export function loadConfig(env = process.env) {
  const int = (name, def, min, max) => intFrom(env, name, def, min, max);
  const origin = env.ORIGIN;
  const rpID = env.RP_ID;
  if (!origin || !rpID) throw new Error('ORIGIN and RP_ID are required');

  let url;
  try {
    url = new URL(origin);
  } catch {
    throw new Error('ORIGIN must be a valid URL, e.g. https://vault.vpn.lan');
  }
  if (url.origin !== origin) throw new Error(`ORIGIN must be a bare origin (got ${origin}, expected ${url.origin})`);
  const isLocalhost = url.hostname === 'localhost';
  if (url.protocol !== 'https:' && !isLocalhost) throw new Error('ORIGIN must use https (WebAuthn requires a secure context)');
  if (url.hostname !== rpID && !url.hostname.endsWith(`.${rpID}`)) {
    throw new Error('RP_ID must equal the ORIGIN hostname or be a registrable suffix of it');
  }

  const allowedCidrs = env.ALLOWED_CIDRS;
  if (!allowedCidrs) throw new Error('ALLOWED_CIDRS is required (e.g. 10.8.0.0/24). Refusing to start without a network allowlist.');

  const trustProxy = (env.TRUST_PROXY || '').split(',').map((s) => s.trim()).filter(Boolean);

  const registration = env.REGISTRATION || 'token';
  if (!['token', 'open'].includes(registration)) throw new Error('REGISTRATION must be "token" or "open"');

  const optUrl = (name) => {
    const v = env[name];
    if (!v) return null;
    let u;
    try { u = new URL(v); } catch { throw new Error(`${name} must be a URL`); }
    if (u.protocol !== 'https:') throw new Error(`${name} must use https`);
    return u.href;
  };

  // Built-in legal pages (/privacy, /terms) are the otp.bbutech.ro operator's
  // texts; other operators leave LEGAL_PAGES off and link their own pages.
  const legalPages = (env.LEGAL_PAGES || '0') === '1';

  return {
    legalPages,
    // 'token': accounts only via console-issued enrollment tokens (private / self-hosted).
    // 'open' : anyone who can reach the server may create an account (public free tier).
    registration,
    entryLimit: int('ENTRY_LIMIT', 1000, 1, 1000),
    passwordLimit: int('PASSWORD_LIMIT', 1000, 0, 1000), // 0 = password manager disabled on this instance
    // Opt-in (per browser) breach check against api.pwnedpasswords.com (k-anonymity).
    // false = the CSP does not even allow the connection.
    hibp: (env.HIBP_ENABLED ?? 'true') !== 'false',
    maxUsers: int('MAX_USERS', 0, 0, 10_000_000), // 0 = unlimited
    maxPasskeysPerUser: int('MAX_PASSKEYS_PER_USER', 10, 1, 50),
    signupsPerIpPerHour: int('SIGNUPS_PER_IP_PER_HOUR', 5, 1, 1000),
    eventRetentionDays: int('EVENT_RETENTION_DAYS', 90, 1, 3650),
    sourceUrl: optUrl('SOURCE_URL'),
    privacyUrl: optUrl('PRIVACY_URL') || (legalPages ? '/privacy' : null),
    termsUrl: optUrl('TERMS_URL') || (legalPages ? '/terms' : null),
    origin,
    rpID,
    rpName: env.RP_NAME || 'VaultOTP',
    userName: env.WEBAUTHN_USER_NAME || 'owner',
    host: env.HOST || '127.0.0.1',
    port: int('PORT', 3000, 1, 65535),
    dbPath: env.DB_PATH || './data/vaultotp.db',
    allowList: parseCidrList(allowedCidrs),
    allowedCidrsRaw: allowedCidrs,
    // Only addresses listed here may set X-Forwarded-For. Empty = no proxy trusted.
    trustProxy: trustProxy.length ? trustProxy : false,
    sessionIdleMinutes: int('SESSION_IDLE_MINUTES', 15, 1, 1440),
    sessionMaxHours: int('SESSION_MAX_HOURS', 12, 1, 168),
    reauthWindowSeconds: int('REAUTH_WINDOW_SECONDS', 300, 30, 3600),
    logLevel: env.LOG_LEVEL || 'info',
  };
}

// Minimal software WebAuthn authenticator (ES256, "none" attestation) used by the
// pentest suite to produce REAL signed registrations and assertions, so attacks
// on the WebAuthn layer (replay, wrong origin, missing UV, counter rollback,
// foreign credentials…) are exercised against the actual verification code.
import crypto from 'node:crypto';

// ------------------------------------------------------------------ tiny CBOR encoder
function head(major, n) {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  if (n < 65536) { const b = Buffer.alloc(3); b[0] = (major << 5) | 25; b.writeUInt16BE(n, 1); return b; }
  const b = Buffer.alloc(5); b[0] = (major << 5) | 26; b.writeUInt32BE(n, 1); return b;
}
export function cbor(v) {
  if (Buffer.isBuffer(v) || v instanceof Uint8Array) return Buffer.concat([head(2, v.length), Buffer.from(v)]);
  if (typeof v === 'string') { const b = Buffer.from(v, 'utf8'); return Buffer.concat([head(3, b.length), b]); }
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (v instanceof Map) return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, val]) => [cbor(k), cbor(val)])]);
  if (typeof v === 'object') return cbor(new Map(Object.entries(v)));
  throw new Error('unsupported');
}

const b64u = (b) => Buffer.from(b).toString('base64url');
const sha = (b) => crypto.createHash('sha256').update(b).digest();

export class SoftAuthenticator {
  constructor() {
    this.creds = new Map(); // id(b64url) -> { key, userHandle, counter }
  }

  authData({ rpId, flags, counter, attested }) {
    const c = Buffer.alloc(4);
    c.writeUInt32BE(counter >>> 0);
    return Buffer.concat([sha(Buffer.from(rpId)), Buffer.from([flags]), c, attested || Buffer.alloc(0)]);
  }

  /** navigator.credentials.create() equivalent → RegistrationResponseJSON */
  register(options, { origin, uv = true, rpId = options.rp.id, synced = false } = {}) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = publicKey.export({ format: 'jwk' });
    const credId = crypto.randomBytes(16);
    const cose = cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, 'base64url')], [-3, Buffer.from(jwk.y, 'base64url')]]));
    const len = Buffer.alloc(2); len.writeUInt16BE(credId.length);
    const attested = Buffer.concat([Buffer.alloc(16), len, credId, cose]);
    const flags = 0x01 | (uv ? 0x04 : 0) | 0x40 | (synced ? 0x18 : 0); // UP | UV | AT (| BE | BS for a synced passkey)
    const authData = this.authData({ rpId, flags, counter: 0, attested });
    const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: options.challenge, origin, crossOrigin: false }));
    const attObj = cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));
    this.creds.set(b64u(credId), { key: privateKey, userHandle: options.user.id, counter: 0, synced });
    return {
      id: b64u(credId), rawId: b64u(credId), type: 'public-key',
      response: { clientDataJSON: b64u(clientData), attestationObject: b64u(attObj), transports: ['internal'] },
      clientExtensionResults: {},
    };
  }

  /** navigator.credentials.get() equivalent → AuthenticationResponseJSON */
  assert(options, { origin, credId, uv = true, rpId = options.rpId, counter, userHandle, type = 'webauthn.get', synced = false } = {}) {
    const id = credId ?? [...this.creds.keys()][0];
    const c = this.creds.get(id);
    if (!c) throw new Error('no such credential');
    c.counter = counter ?? c.counter + 1;
    const authData = this.authData({ rpId, flags: 0x01 | (uv ? 0x04 : 0) | (synced || c.synced ? 0x18 : 0), counter: c.counter });
    const clientData = Buffer.from(JSON.stringify({ type, challenge: options.challenge, origin, crossOrigin: false }));
    const sig = crypto.sign('sha256', Buffer.concat([authData, sha(clientData)]), c.key);
    return {
      id, rawId: id, type: 'public-key',
      response: { clientDataJSON: b64u(clientData), authenticatorData: b64u(authData), signature: b64u(sig), userHandle: userHandle ?? c.userHandle },
      clientExtensionResults: {},
    };
  }
}

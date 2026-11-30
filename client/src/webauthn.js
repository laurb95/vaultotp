// Thin WebAuthn wrapper (JSON <-> ArrayBuffer) with PRF support.
// PRF outputs are returned to the caller separately and are NEVER included in
// the JSON sent to the server.
import { bytesToB64url, b64urlToBytes } from './b64.js';

export const supported = () => typeof window !== 'undefined' && !!window.PublicKeyCredential;

export async function register(o) {
  const publicKey = {
    ...o,
    challenge: b64urlToBytes(o.challenge),
    user: { ...o.user, id: b64urlToBytes(o.user.id) },
    excludeCredentials: (o.excludeCredentials || []).map((c) => ({ ...c, id: b64urlToBytes(c.id) })),
    // Ask the authenticator to enable PRF (hmac-secret) so passkey unlock can be turned on later.
    extensions: { ...(o.extensions || {}), credProps: true, prf: {} },
  };
  const cred = await navigator.credentials.create({ publicKey });
  const r = cred.response;
  return {
    id: cred.id,
    rawId: bytesToB64url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    response: {
      clientDataJSON: bytesToB64url(r.clientDataJSON),
      attestationObject: bytesToB64url(r.attestationObject),
      transports: typeof r.getTransports === 'function' ? r.getTransports() : [],
    },
    clientExtensionResults: {},
  };
}

/** @returns {Promise<{ response: object, prf: Uint8Array|null }>} */
export async function authenticate(o, prfSaltB64) {
  const publicKey = {
    ...o,
    challenge: b64urlToBytes(o.challenge),
    allowCredentials: (o.allowCredentials || []).map((c) => ({ ...c, id: b64urlToBytes(c.id) })),
  };
  if (prfSaltB64) publicKey.extensions = { ...(o.extensions || {}), prf: { eval: { first: b64urlToBytes(prfSaltB64) } } };
  const cred = await navigator.credentials.get({ publicKey });
  const r = cred.response;
  const ext = cred.getClientExtensionResults?.() || {};
  const first = ext.prf?.results?.first;
  return {
    response: {
      id: cred.id,
      rawId: bytesToB64url(cred.rawId),
      type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
      response: {
        clientDataJSON: bytesToB64url(r.clientDataJSON),
        authenticatorData: bytesToB64url(r.authenticatorData),
        signature: bytesToB64url(r.signature),
        userHandle: r.userHandle ? bytesToB64url(r.userHandle) : undefined,
      },
      clientExtensionResults: {},
    },
    prf: first ? new Uint8Array(first) : null,
  };
}

// Ed25519 signature of build-manifest.json (signed release). WebCrypto only, so the
// same code runs in Node 20+ and in the browser extension.
//
// build-manifest.sig: {"alg":"Ed25519","keyId":"<16 hex>","sig":"<base64url>"}
// The signature covers the exact bytes of build-manifest.json as served.

const b64urlToBytes = (s) => {
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};
const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');

/** keyId = first 16 hex chars of SHA-256(raw public key). */
export async function keyIdOf(publicKeyRaw) {
  return hex(await crypto.subtle.digest('SHA-256', publicKeyRaw)).slice(0, 16);
}

/**
 * @param {Uint8Array} manifestBytes exact bytes of build-manifest.json
 * @param {string} sigText contents of build-manifest.sig
 * @param {{ publicKey: string, keyId: string }} releaseKey from release-key.json
 * @returns {Promise<{ ok: true, manifest: object } | { ok: false, reason: string }>}
 */
export async function verifyRelease(manifestBytes, sigText, releaseKey) {
  let sig;
  try { sig = JSON.parse(sigText); } catch { return { ok: false, reason: 'signature file is not valid JSON' }; }
  if (!sig || sig.alg !== 'Ed25519' || typeof sig.sig !== 'string' || typeof sig.keyId !== 'string') return { ok: false, reason: 'malformed signature file' };
  if (sig.keyId !== releaseKey.keyId) return { ok: false, reason: `signed with an unknown key (${sig.keyId})` };
  let valid = false;
  try {
    const key = await crypto.subtle.importKey('raw', b64urlToBytes(releaseKey.publicKey), { name: 'Ed25519' }, false, ['verify']);
    valid = await crypto.subtle.verify({ name: 'Ed25519' }, key, b64urlToBytes(sig.sig), manifestBytes);
  } catch {
    valid = false;
  }
  if (!valid) return { ok: false, reason: 'invalid signature: the manifest was not published by the release key' };
  let manifest;
  try { manifest = JSON.parse(new TextDecoder().decode(manifestBytes)); } catch { return { ok: false, reason: 'manifest is not valid JSON' }; }
  if (!manifest || manifest.name !== 'vaultotp' || typeof manifest.version !== 'string' || !manifest.files || typeof manifest.files !== 'object') {
    return { ok: false, reason: 'manifest has an unexpected shape' };
  }
  return { ok: true, manifest };
}

export const sha256Hex = async (bytes) => `sha256-${hex(await crypto.subtle.digest('SHA-256', bytes))}`;

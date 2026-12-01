// Signs client/dist/build-manifest.json with the release key (CI, on release tags).
//
//   MANIFEST_SIGNING_KEY=<base64url PKCS#8> node scripts/sign-manifest.js [dist-dir]
//
// Writes build-manifest.sig next to the manifest, then verifies it against the
// committed release-key.json (fails if the secret does not match the public key).
// The key is read from the environment only and is never printed.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { verifyRelease, keyIdOf } from '../shared/release-sig.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export async function signManifest(distDir, pkcs8b64url, releaseKey) {
  const manifestPath = path.join(distDir, 'build-manifest.json');
  const bytes = fs.readFileSync(manifestPath);
  const priv = crypto.createPrivateKey({ key: Buffer.from(pkcs8b64url.trim(), 'base64url'), format: 'der', type: 'pkcs8' });
  if (priv.asymmetricKeyType !== 'ed25519') throw new Error('MANIFEST_SIGNING_KEY is not an Ed25519 key');
  const pubRaw = Buffer.from(crypto.createPublicKey(priv).export({ format: 'jwk' }).x, 'base64url');
  const keyId = await keyIdOf(pubRaw);
  const sigText = `${JSON.stringify({ alg: 'Ed25519', keyId, sig: crypto.sign(null, bytes, priv).toString('base64url') })}\n`;
  const check = await verifyRelease(bytes, sigText, releaseKey);
  if (!check.ok) throw new Error(`signature does not verify against release-key.json: ${check.reason}`);
  fs.writeFileSync(path.join(distDir, 'build-manifest.sig'), sigText);
  return { keyId, version: check.manifest.version };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const key = process.env.MANIFEST_SIGNING_KEY;
  if (!key) {
    console.error('MANIFEST_SIGNING_KEY is not set');
    process.exit(2);
  }
  const dist = process.argv[2] || path.join(root, 'client/dist');
  const releaseKey = JSON.parse(fs.readFileSync(path.join(root, 'release-key.json'), 'utf8'));
  try {
    const r = await signManifest(dist, key, releaseKey);
    console.log(`signed build-manifest.json ${r.version} with key ${r.keyId}`);
  } catch (e) {
    console.error(`signing failed: ${e.message}`);
    process.exit(1);
  }
}

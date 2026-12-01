// Generates the Ed25519 release signing key pair.
//
//   node scripts/release-keygen.js /secure/path/vaultotp-release.key
//
// The PRIVATE key is written only to the given file (mode 0600, refused if it
// exists) and is never printed. Store it as the GitHub Actions secret
// MANIFEST_SIGNING_KEY (`gh secret set MANIFEST_SIGNING_KEY < file`), keep an
// offline copy, then delete the file. The PUBLIC key goes into release-key.json,
// which is committed and embedded in the browser extension.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { keyIdOf } from '../shared/release-sig.js';

const out = process.argv[2];
if (!out) {
  console.error('usage: node scripts/release-keygen.js <private-key-output-file>');
  process.exit(2);
}
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url');
fs.writeFileSync(out, `${pkcs8}\n`, { mode: 0o600, flag: 'wx' });
const raw = publicKey.export({ format: 'jwk' }).x; // base64url raw 32-byte key
const keyId = await keyIdOf(Buffer.from(raw, 'base64url'));
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pub = { alg: 'Ed25519', keyId, publicKey: raw, createdAt: new Date().toISOString().slice(0, 10) };
fs.writeFileSync(path.join(root, 'release-key.json'), `${JSON.stringify(pub, null, 2)}\n`);
console.log(`private key written to ${out} (not printed)`);
console.log(`public key written to release-key.json, keyId ${keyId}`);

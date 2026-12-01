// Builds the VaultOTP Verify browser extension (Chromium MV3) into extension/dist.
//
//   node scripts/build-extension.js [--key release-key.json] [--out dir] [--dev-origin http://localhost/*]...
//
// The release public key (release-key.json) is embedded at build time; the
// extension trusts nothing else. --dev-origin adds origins for local testing only.
import { build } from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const opt = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined; };
const all = (name) => args.flatMap((a, i) => (a === name ? [args[i + 1]] : []));

export async function buildExtension({ keyPath = path.join(root, 'release-key.json'), out = path.join(root, 'extension/dist'), devOrigins = [] } = {}) {
  const key = JSON.parse(fs.readFileSync(keyPath, 'utf8'));
  if (key.alg !== 'Ed25519' || !key.keyId || !key.publicKey) throw new Error('invalid release key file');
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  fs.rmSync(out, { recursive: true, force: true });
  fs.mkdirSync(out, { recursive: true });
  const common = { bundle: true, minify: false, legalComments: 'none', target: ['chrome120'], define: { __RELEASE_KEY__: JSON.stringify({ keyId: key.keyId, publicKey: key.publicKey }) } };
  await build({ ...common, entryPoints: [path.join(root, 'extension/src/content.js')], outfile: path.join(out, 'content.js'), format: 'iife' });
  await build({ ...common, entryPoints: [path.join(root, 'extension/src/background.js')], outfile: path.join(out, 'background.js'), format: 'esm' });
  await build({ ...common, entryPoints: [path.join(root, 'extension/src/popup.js')], outfile: path.join(out, 'popup.js'), format: 'esm' });
  for (const f of ['popup.html', 'popup.css']) fs.copyFileSync(path.join(root, 'extension', f), path.join(out, f));
  const official = ['https://otp.bbutech.ro/*'];
  const matches = [...official, ...devOrigins];
  const manifest = {
    manifest_version: 3,
    name: 'VaultOTP Verify',
    version: pkg.version,
    description: 'Verifies on every page load that a VaultOTP server runs exactly the signed official code.',
    minimum_chrome_version: '120',
    permissions: ['storage', 'webRequest', 'scripting'],
    host_permissions: matches,
    optional_host_permissions: ['https://*/*'],
    background: { service_worker: 'background.js', type: 'module' },
    content_scripts: [{ matches, js: ['content.js'], run_at: 'document_start', all_frames: false }],
    action: { default_title: 'VaultOTP Verify', default_popup: 'popup.html' },
    content_security_policy: { extension_pages: "script-src 'self'; object-src 'none'; base-uri 'none'" },
  };
  fs.writeFileSync(path.join(out, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  return { out, keyId: key.keyId };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const r = await buildExtension({ keyPath: opt('--key') && path.resolve(opt('--key')), out: opt('--out') && path.resolve(opt('--out')), devOrigins: all('--dev-origin') });
  console.log(`extension built -> ${path.relative(root, r.out)} (release key ${r.keyId})`);
}

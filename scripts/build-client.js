import { build } from 'esbuild';
import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildPages } from './build-pages.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const out = path.join(root, 'client/dist');
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });

await build({
  entryPoints: { app: path.join(root, 'client/src/main.js') },
  outdir: out,
  // The password-strength estimator (zxcvbn dictionaries) is a separate chunk,
  // loaded only when a password is being evaluated.
  splitting: true,
  chunkNames: 'chunks/[name]-[hash]',
  bundle: true,
  format: 'esm',
  target: ['chrome116', 'firefox119', 'safari17'],
  minify: true,
  sourcemap: false,
  legalComments: 'none',
});
for (const f of ['index.html', 'styles.css']) fs.copyFileSync(path.join(root, 'client', f), path.join(out, f));

// Static pages without JavaScript (help, legal), part of the signed build.
buildPages(root, out);

// Transparency: SHA-256 of every file the browser runs. Anyone can compare
// https://<instance>/build-manifest.json with a build of the same tag from the
// public repository (the bundle is deterministic for a given package-lock.json).
// Files an instance may choose not to serve (operator-specific legal pages).
// If served, they must still match the signed hash.
const OPTIONAL = ['legal/'];
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
const files = {};
const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((d) => (d.isDirectory() ? walk(path.join(dir, d.name)) : [path.join(dir, d.name)]));
for (const abs of walk(out).sort()) {
  const f = path.relative(out, abs).split(path.sep).join('/');
  if (f === 'build-manifest.json' || f === 'build-manifest.sig') continue;
  files[f] = `sha256-${crypto.createHash('sha256').update(fs.readFileSync(abs)).digest('hex')}`;
}
fs.writeFileSync(path.join(out, 'build-manifest.json'), `${JSON.stringify({ name: pkg.name, version: pkg.version, commit: process.env.GIT_COMMIT || null, files, optional: OPTIONAL }, null, 2)}\n`);
console.log('client built ->', path.relative(root, out));
for (const [f, h] of Object.entries(files)) console.log(`  ${f}  ${(fs.statSync(path.join(out, f)).size / 1024).toFixed(0)} KiB  ${h.slice(0, 23)}…`);

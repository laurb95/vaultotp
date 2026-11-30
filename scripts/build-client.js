import { build } from 'esbuild';
import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const out = path.join(root, 'client/dist');
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });

await build({
  entryPoints: [path.join(root, 'client/src/main.js')],
  outfile: path.join(out, 'app.js'),
  bundle: true,
  format: 'esm',
  target: ['chrome116', 'firefox119', 'safari17'],
  minify: true,
  sourcemap: false,
  legalComments: 'none',
});
for (const f of ['index.html', 'styles.css']) fs.copyFileSync(path.join(root, 'client', f), path.join(out, f));

// Transparency: SHA-256 of every file the browser runs. Anyone can compare
// https://<instance>/build-manifest.json with a build of the same tag from the
// public repository (the bundle is deterministic for a given package-lock.json).
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
const files = {};
for (const f of ['index.html', 'app.js', 'styles.css']) {
  files[f] = `sha256-${crypto.createHash('sha256').update(fs.readFileSync(path.join(out, f))).digest('hex')}`;
}
fs.writeFileSync(path.join(out, 'build-manifest.json'), `${JSON.stringify({ name: pkg.name, version: pkg.version, commit: process.env.GIT_COMMIT || null, files }, null, 2)}\n`);
console.log('client built ->', path.relative(root, out));
console.log(files);

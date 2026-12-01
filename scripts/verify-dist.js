// Verifies a local client build directory against the release signature:
// the signature must be valid for release-key.json AND every file in the
// directory must match the signed manifest. Used by the Docker build and the
// update script, so a server never serves a signature for different code.
//
//   node scripts/verify-dist.js [client/dist]
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { verifyRelease } from '../shared/release-sig.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export async function verifyDist(dir, releaseKey) {
  const bytes = fs.readFileSync(path.join(dir, 'build-manifest.json'));
  const sig = await verifyRelease(new Uint8Array(bytes), fs.readFileSync(path.join(dir, 'build-manifest.sig'), 'utf8'), releaseKey);
  if (!sig.ok) return { ok: false, problems: [sig.reason] };
  const problems = [];
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
  const present = new Set();
  for (const abs of walk(dir)) {
    const f = path.relative(dir, abs).split(path.sep).join('/');
    if (f === 'build-manifest.json' || f === 'build-manifest.sig') continue;
    present.add(f);
    const h = `sha256-${crypto.createHash('sha256').update(fs.readFileSync(abs)).digest('hex')}`;
    if (sig.manifest.files[f] !== h) problems.push(`${f}: ${sig.manifest.files[f] ? 'differs from the signed release' : 'not in the signed release'}`);
  }
  for (const f of Object.keys(sig.manifest.files)) if (!present.has(f)) problems.push(`${f}: missing`);
  return { ok: problems.length === 0, problems, version: sig.manifest.version };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const dir = path.resolve(process.argv[2] || path.join(root, 'client/dist'));
  const key = JSON.parse(fs.readFileSync(path.join(root, 'release-key.json'), 'utf8'));
  const r = await verifyDist(dir, key);
  if (r.ok) console.log(`OK: ${dir} is exactly signed release ${r.version}`);
  else {
    console.error(`NOT the signed release (${dir}):`);
    for (const p of r.problems) console.error(`  - ${p}`);
    process.exit(1);
  }
}

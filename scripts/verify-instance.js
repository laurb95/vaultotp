// Verifies that a running instance serves exactly an official, signed VaultOTP
// release (or exactly your own local build).
//
//   node scripts/verify-instance.js https://otp.bbutech.ro
//       Signed mode (default): downloads build-manifest.json + build-manifest.sig,
//       checks the Ed25519 signature against release-key.json from this repository,
//       then hashes every served file ITSELF and compares with the signed manifest.
//       Options: --min-version 2.0.0   refuse older releases (downgrade protection)
//
//   node scripts/verify-instance.js https://otp.bbutech.ro --local [client/dist/build-manifest.json]
//       Local mode: compares with a build you made yourself from the same tag
//       (`git checkout <tag> && npm ci && npm run build`); trusts nobody's signature.
//
// Both modes also check the security headers. Exit code 0 = OK, 1 = problem.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { cspProblems, htmlProblems, compareVersions, stripCloudflareInjection } from '../shared/policy.js';
import { verifyRelease } from '../shared/release-sig.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sha = (buf) => `sha256-${crypto.createHash('sha256').update(buf).digest('hex')}`;

function fetcher(origin, fetchImpl) {
  return async (p) => {
    const res = await fetchImpl(new URL(p, origin), { redirect: 'error', cache: 'no-store' });
    return { res, body: Buffer.from(await res.arrayBuffer()) };
  };
}

/**
 * Compares the served files with `local` (a manifest you trust) and checks headers.
 * @param {string} origin e.g. https://otp.bbutech.ro
 * @param {{ files: Record<string,string> }} local
 * @returns {Promise<{ ok: boolean, problems: string[], checked: number }>}
 */
export async function verifyInstance(origin, local, fetchImpl = globalThis.fetch) {
  const problems = [];
  const notes = [];
  const get = fetcher(origin, fetchImpl);

  // 1. Every file of the trusted manifest must be served byte-for-byte.
  for (const [file, expected] of Object.entries(local.files)) {
    const urlPath = file === 'index.html' ? '/' : `/${file}`;
    let got;
    try { got = await get(urlPath); } catch (e) { problems.push(`${file}: fetch failed (${e.message})`); continue; }
    if (got.res.status === 404 && (local.optional || []).some((pre) => file.startsWith(pre))) { notes.push(`${file}: not served (optional)`); continue; }
    if (!got.res.ok) { problems.push(`${file}: HTTP ${got.res.status}`); continue; }
    let body = got.body;
    if (file === 'index.html') {
      const s = stripCloudflareInjection(body.toString('utf8'));
      if (s.removed) {
        notes.push(`ignored ${s.removed} Cloudflare JavaScript Detections snippet(s) in index.html (inline, blocked by the CSP)`);
        body = Buffer.from(s.html, 'utf8');
      }
    }
    const actual = sha(body);
    if (actual !== expected) problems.push(`${file}: hash mismatch (live ${actual.slice(0, 19)}… ≠ expected ${expected.slice(0, 19)}…)`);
  }

  // 2. The HTML may only load scripts/styles that are part of the build.
  const { res, body } = await get('/');
  problems.push(...htmlProblems(stripCloudflareInjection(body.toString('utf8')).html, local.files));

  // 3. Security headers.
  problems.push(...cspProblems(res.headers.get('content-security-policy') || ''));
  if (!/max-age=\d{7,}/.test(res.headers.get('strict-transport-security') || '') && origin.startsWith('https:')) problems.push('HSTS missing or too short');
  if (res.headers.get('x-content-type-options') !== 'nosniff') problems.push('X-Content-Type-Options: nosniff missing');

  return { ok: problems.length === 0, problems, notes, checked: Object.keys(local.files).length };
}

/**
 * Signed mode: the instance's own manifest is used only if it carries a valid
 * signature of the release key; the files are then hashed independently.
 * @returns {Promise<{ ok: boolean, problems: string[], checked: number, version?: string, commit?: string }>}
 */
export async function verifySignedInstance(origin, releaseKey, { minVersion = null } = {}, fetchImpl = globalThis.fetch) {
  const get = fetcher(origin, fetchImpl);
  let m;
  let s;
  try {
    [m, s] = await Promise.all([get('/build-manifest.json'), get('/build-manifest.sig')]);
  } catch (e) {
    return { ok: false, problems: [`cannot download the manifest (${e.message})`], checked: 0 };
  }
  if (!m.res.ok) return { ok: false, problems: [`build-manifest.json: HTTP ${m.res.status}`], checked: 0 };
  if (!s.res.ok) return { ok: false, problems: [`build-manifest.sig: HTTP ${s.res.status} (unsigned build)`], checked: 0 };
  const sig = await verifyRelease(new Uint8Array(m.body), s.body.toString('utf8'), releaseKey);
  if (!sig.ok) return { ok: false, problems: [sig.reason], checked: 0 };
  const r = await verifyInstance(origin, sig.manifest, fetchImpl);
  if (minVersion && compareVersions(sig.manifest.version, minVersion) < 0) {
    r.problems.unshift(`downgrade: the instance serves ${sig.manifest.version}, older than ${minVersion}`);
    r.ok = false;
  }
  return { ...r, version: sig.manifest.version, commit: sig.manifest.commit };
}

// ------------------------------------------------------------------ CLI
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const origin = args.find((a) => /^https?:\/\//.test(a));
  if (!origin) {
    console.error('usage: node scripts/verify-instance.js <https://instance> [--min-version x.y.z] [--local [build-manifest.json]]');
    process.exit(2);
  }
  const flag = (name) => {
    const i = args.indexOf(name);
    return i < 0 ? undefined : (args[i + 1] && !args[i + 1].startsWith('--') && !/^https?:/.test(args[i + 1]) ? args[i + 1] : true);
  };
  let r;
  let what;
  if (flag('--local')) {
    const p = flag('--local') === true ? path.join(root, 'client/dist/build-manifest.json') : flag('--local');
    const local = JSON.parse(fs.readFileSync(p, 'utf8'));
    r = await verifyInstance(origin, local);
    what = `the ${r.checked} files of the local build (${local.version}${local.commit ? `, ${local.commit.slice(0, 7)}` : ''})`;
  } else {
    const releaseKey = JSON.parse(fs.readFileSync(path.join(root, 'release-key.json'), 'utf8'));
    const min = flag('--min-version');
    r = await verifySignedInstance(origin, releaseKey, { minVersion: typeof min === 'string' ? min : null });
    what = `the ${r.checked} files of signed release ${r.version}${r.commit ? ` (${r.commit.slice(0, 7)})` : ''}, key ${releaseKey.keyId}`;
  }
  if (r.ok) {
    console.log(`OK: ${origin} serves exactly ${what}; security headers in place.`);
    for (const n of r.notes || []) console.log(`  note: ${n}`);
  } else {
    console.error(`PROBLEM on ${origin}:`);
    for (const p of r.problems) console.error(`  - ${p}`);
    process.exit(1);
  }
}

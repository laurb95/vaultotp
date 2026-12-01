// Verifies that a running instance serves exactly the code built from this
// repository. Build the same tag locally first (`git checkout <tag> && npm ci &&
// npm run build`), then:
//
//   node scripts/verify-instance.js https://otp.bbutech.ro
//
// It downloads every file the browser runs and hashes it ITSELF (the instance's
// own manifest is not trusted), compares with the local build, and checks the
// security headers. Exit code 0 = identical, 1 = mismatch or weak headers.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const REQUIRED_CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "frame-ancestors 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types 'none'",
  "base-uri 'none'",
  "object-src 'none'",
];
// In directives that control code execution / exfiltration, these sources are never acceptable.
const FORBIDDEN_SOURCES = ["'unsafe-inline'", "'unsafe-eval'", '*', 'https:', 'http:', 'data:', 'blob:'];
const CODE_DIRECTIVES = ['default-src', 'script-src', 'connect-src', 'style-src', 'frame-src', 'worker-src'];

function cspProblems(csp) {
  const directives = new Map(csp.split(';').map((d) => d.trim().split(/\s+/)).filter((d) => d[0]).map(([k, ...v]) => [k.toLowerCase(), v]));
  const out = [];
  for (const name of CODE_DIRECTIVES) {
    for (const src of directives.get(name) || []) {
      if (FORBIDDEN_SOURCES.includes(src.toLowerCase())) out.push(`CSP ${name} allows ${src}`);
    }
  }
  return out;
}

const sha = (buf) => `sha256-${crypto.createHash('sha256').update(buf).digest('hex')}`;

/**
 * @param {string} origin e.g. https://otp.bbutech.ro
 * @param {{ files: Record<string,string> }} local manifest from the local build
 * @returns {Promise<{ ok: boolean, problems: string[], checked: number }>}
 */
export async function verifyInstance(origin, local, fetchImpl = globalThis.fetch) {
  const problems = [];
  const get = async (p) => {
    const res = await fetchImpl(new URL(p, origin), { redirect: 'error', cache: 'no-store' });
    return { res, body: Buffer.from(await res.arrayBuffer()) };
  };

  // 1. Every file the local build produced must be served byte-for-byte.
  for (const [file, expected] of Object.entries(local.files)) {
    const urlPath = file === 'index.html' ? '/' : `/${file}`;
    let got;
    try { got = await get(urlPath); } catch (e) { problems.push(`${file}: fetch failed (${e.message})`); continue; }
    if (!got.res.ok) { problems.push(`${file}: HTTP ${got.res.status}`); continue; }
    const actual = sha(got.body);
    if (actual !== expected) problems.push(`${file}: hash mismatch (live ${actual.slice(0, 19)}… ≠ local ${expected.slice(0, 19)}…)`);
  }

  // 2. The HTML may only load scripts/styles that are part of the build.
  const html = (await get('/')).body.toString('utf8');
  for (const m of html.matchAll(/<(?:script|link)\b[^>]*(?:src|href)="([^"]+)"/g)) {
    const ref = m[1].replace(/^\//, '');
    if (ref.startsWith('data:')) continue;
    if (!(ref in local.files)) problems.push(`index.html references a file that is not in the build: ${m[1]}`);
  }
  if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) problems.push('index.html contains an inline <script>');

  // 3. Security headers.
  const { res } = await get('/');
  const csp = res.headers.get('content-security-policy') || '';
  for (const d of REQUIRED_CSP) if (!csp.includes(d)) problems.push(`CSP is missing: ${d}`);
  problems.push(...cspProblems(csp));
  if (!/max-age=\d{7,}/.test(res.headers.get('strict-transport-security') || '') && origin.startsWith('https:')) problems.push('HSTS missing or too short');
  if (res.headers.get('x-content-type-options') !== 'nosniff') problems.push('X-Content-Type-Options: nosniff missing');

  return { ok: problems.length === 0, problems, checked: Object.keys(local.files).length };
}

// ------------------------------------------------------------------ CLI
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const origin = process.argv[2];
  if (!origin) {
    console.error('usage: node scripts/verify-instance.js <https://instance> [path/to/build-manifest.json]');
    process.exit(2);
  }
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const manifestPath = process.argv[3] || path.join(root, 'client/dist/build-manifest.json');
  const local = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const r = await verifyInstance(origin, local);
  if (r.ok) {
    console.log(`OK: ${origin} serves exactly the ${r.checked} files of the local build (${local.version}${local.commit ? `, ${local.commit.slice(0, 7)}` : ''}); security headers in place.`);
  } else {
    console.error(`MISMATCH on ${origin}:`);
    for (const p of r.problems) console.error(`  - ${p}`);
    process.exit(1);
  }
}

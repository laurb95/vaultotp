// VaultOTP Verify: content script. Runs in an isolated world on VaultOTP origins.
// Verifies, on every page load, that the code the browser runs is exactly an
// official signed release. See docs/design/code-verification.md.
import { verifyRelease, sha256Hex } from '../../shared/release-sig.js';
import { htmlProblems, compareVersions, cspProblems, stripCloudflareInjection, isCloudflareInjection } from '../../shared/policy.js';
import { showAlarm } from './overlay.js';

/* global __RELEASE_KEY__ */
const RELEASE_KEY = __RELEASE_KEY__;
const SKIP_INITIATORS = new Set(['fetch', 'xmlhttprequest', 'beacon', 'navigation']);

const problems = [];
const checked = new Set();
let manifest = null;
let finished = false;
let reported = false;

const send = (msg) => chrome.runtime.sendMessage(msg).catch(() => null);
const fail = (p) => {
  problems.push(p);
  if (finished) report();
};

function report() {
  const ok = problems.length === 0;
  if (!ok) showAlarm(problems);
  if (ok && reported) return;
  reported = true;
  send({ type: 'result', ok, problems: [...problems], version: manifest?.version ?? null, files: checked.size });
}

async function bytes(url, init) {
  const r = await fetch(url, init);
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return new Uint8Array(await r.arrayBuffer());
}

/** Hashes the exact bytes the page executed (from the HTTP cache, never re-downloaded). */
async function verifyResource(entry) {
  if (SKIP_INITIATORS.has(entry.initiatorType)) return;
  const u = new URL(entry.name, location.href);
  if (u.protocol === 'data:' || u.protocol === 'blob:') return;
  if (u.origin !== location.origin) return fail(`code loaded from another origin: ${u.origin}`);
  if (u.pathname.startsWith('/api/') || u.pathname === '/' || u.pathname.startsWith('/build-manifest.')) return;
  const file = decodeURIComponent(u.pathname.replace(/^\//, ''));
  if (checked.has(file)) return;
  checked.add(file);
  if (!(file in manifest.files)) return fail(`file not in the signed release: /${file}`);
  let body;
  try {
    body = await bytes(u.href, { cache: 'only-if-cached', mode: 'same-origin', credentials: 'same-origin' });
  } catch {
    return fail(`cannot verify /${file}: not in the browser cache (served with caching disabled?)`);
  }
  if ((await sha256Hex(body)) !== manifest.files[file]) fail(`modified file: /${file}`);
}

function checkDom() {
  for (const s of document.scripts) {
    // Cloudflare's inline JavaScript Detections snippet is inert under the release
    // CSP (checked in step 4); any other inline script fails.
    if (!s.src) { if (!(isCloudflareInjection(s.textContent) && s.attributes.length === 0)) fail('inline script in the page'); continue; }
    const u = new URL(s.src, location.href);
    if (u.origin !== location.origin || !(u.pathname.replace(/^\//, '') in manifest.files)) fail(`script not in the signed release: ${s.src}`);
  }
  for (const l of document.querySelectorAll('link[rel~="stylesheet"], link[rel~="modulepreload"]')) {
    const u = new URL(l.href, location.href);
    if (u.origin !== location.origin || !(u.pathname.replace(/^\//, '') in manifest.files)) fail(`stylesheet not in the signed release: ${l.href}`);
  }
}

async function headers() {
  for (let i = 0; i < 5; i++) {
    const h = await send({ type: 'headers' });
    if (h) return h;
    await new Promise((r) => setTimeout(r, 200));
  }
  return null;
}

async function run() {
  // 1. Signed manifest.
  let mBytes;
  let sigText;
  try {
    [mBytes, sigText] = await Promise.all([
      bytes('/build-manifest.json', { cache: 'no-store' }),
      fetch('/build-manifest.sig', { cache: 'no-store' }).then((r) => (r.ok ? r.text() : Promise.reject(new Error(`HTTP ${r.status}`)))),
    ]);
  } catch (e) {
    fail(`no signed release manifest (${e.message})`);
    finished = true;
    return report();
  }
  const v = await verifyRelease(mBytes, sigText, RELEASE_KEY);
  if (!v.ok) {
    fail(v.reason);
    finished = true;
    return report();
  }
  manifest = v.manifest;

  // 2. Downgrade protection, per origin.
  const key = `hw:${location.origin}`;
  const seen = (await chrome.storage.local.get(key))[key];
  if (seen && compareVersions(manifest.version, seen) < 0) fail(`downgrade: this site served ${seen} before, now ${manifest.version}`);
  else await chrome.storage.local.set({ [key]: manifest.version });

  // 3. The HTML document: freshly fetched copy and the live DOM.
  try {
    const html = stripCloudflareInjection(new TextDecoder().decode(await bytes('/', { cache: 'no-store' }))).html;
    if ((await sha256Hex(new TextEncoder().encode(html))) !== manifest.files['index.html']) fail('modified file: index.html');
    for (const p of htmlProblems(html, manifest.files)) fail(p);
  } catch (e) {
    fail(`cannot download index.html (${e.message})`);
  }
  checkDom();

  // 4. Security headers of this page (recorded by the background worker).
  // The worker records the headers of the real navigation. If it missed them (it
  // can be restarting), fall back to the headers of a fresh request for the page.
  let h = await headers();
  if (!h) {
    try {
      const r = await fetch('/', { cache: 'no-store' });
      const hp = cspProblems(r.headers.get('content-security-policy') || '');
      if (r.headers.get('x-content-type-options') !== 'nosniff') hp.push('X-Content-Type-Options: nosniff missing');
      if (location.protocol === 'https:' && !/max-age=\d{7,}/.test(r.headers.get('strict-transport-security') || '')) hp.push('HSTS missing or too short');
      h = { problems: hp };
    } catch (e) {
      h = { problems: [`cannot check the security headers (${e.message})`] };
    }
  }
  for (const p of h.problems) fail(p);

  // 5. Every script/stylesheet loaded so far, and every one loaded later (lazy chunks).
  const pending = performance.getEntriesByType('resource').map(verifyResource);
  new PerformanceObserver((list) => list.getEntries().forEach((e) => verifyResource(e))).observe({ type: 'resource' });
  await Promise.all(pending);
  finished = true;
  report();
}

const start = () => run().catch((e) => { fail(`verification error: ${e.message}`); finished = true; report(); });
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, { once: true });
else start();

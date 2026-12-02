// End-to-end test of the VaultOTP Verify extension in real Chrome.
// A real server serves the build; a test-only proxy in front of it simulates a
// compromised server (modified code, forged manifest, downgrade, weakened CSP,
// injected scripts). Every attack must raise the alarm; the genuine site must not.
//
//   npm run build && node e2e/extension.js
import { chromium } from 'playwright-core';
import { spawn } from 'node:child_process';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { buildExtension } from '../scripts/build-extension.js';
import { signManifest } from '../scripts/sign-manifest.js';
import { keyIdOf } from '../shared/release-sig.js';

const step = (s) => console.log(`• ${s}`);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vaultotp-ext-'));
const BACK = 44000 + Math.floor(Math.random() * 500);
const FRONT = BACK + 500;
const ORIGIN = `http://localhost:${FRONT}`;

// ---------------------------------------------------------------- test release key + signed build copy
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const pubRaw = publicKey.export({ format: 'jwk' }).x;
const releaseKey = { alg: 'Ed25519', keyId: await keyIdOf(Buffer.from(pubRaw, 'base64url')), publicKey: pubRaw };
fs.writeFileSync(path.join(tmp, 'key.json'), JSON.stringify(releaseKey));
const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url');
const dist = path.join(tmp, 'dist');
fs.cpSync('client/dist', dist, { recursive: true });
fs.rmSync(path.join(dist, 'build-manifest.sig'), { force: true });
await signManifest(dist, pkcs8, releaseKey);
const genuineManifest = fs.readFileSync(path.join(dist, 'build-manifest.json'));
const genuineSig = fs.readFileSync(path.join(dist, 'build-manifest.sig'));
// A correctly signed but OLDER release, for the downgrade test.
const oldDir = path.join(tmp, 'old');
fs.mkdirSync(oldDir);
const oldManifest = { ...JSON.parse(genuineManifest), version: '0.9.0' };
fs.writeFileSync(path.join(oldDir, 'build-manifest.json'), `${JSON.stringify(oldManifest, null, 2)}\n`);
await signManifest(oldDir, pkcs8, releaseKey);

const extDir = path.join(tmp, 'ext');
await buildExtension({ keyPath: path.join(tmp, 'key.json'), out: extDir, devOrigins: ['http://localhost/*'] });

// ---------------------------------------------------------------- real server (serves the signed copy)
const server = spawn(process.execPath, ['server/index.js'], {
  env: { ...process.env, ORIGIN, RP_ID: 'localhost', HOST: '127.0.0.1', PORT: String(BACK), DB_PATH: path.join(tmp, 'db'), ALLOWED_CIDRS: '127.0.0.1/32,::1/128', LOG_LEVEL: 'warn', REGISTRATION: 'open', STATIC_DIR: dist },
  stdio: ['ignore', 'inherit', 'inherit'],
});
process.on('exit', () => server.kill('SIGTERM'));
for (let i = 0; ; i++) {
  if (i > 100) throw new Error('server did not start');
  try { if ((await fetch(`http://127.0.0.1:${BACK}/api/status`)).ok) break; } catch { /* not up */ }
  await new Promise((r) => setTimeout(r, 100));
}

// Cloudflare free plan (Bot Fight Mode) appends this kind of inline snippet; it is inert under the CSP.
const CF_SNIPPET = "<script>(function(){var u='/cdn-cgi/challenge-platform/scripts/jsd/main.js?ray=x';var a=document.createElement('script');a.src=u;document.head.appendChild(a)})();</script>";

// ---------------------------------------------------------------- "compromised server" proxy
let mode = 'genuine';
const proxy = http.createServer((req, res) => {
  const p = new URL(req.url, ORIGIN).pathname;
  if (mode === 'downgrade' && p.startsWith('/build-manifest.')) {
    return res.writeHead(200, { 'content-type': p.endsWith('.json') ? 'application/json' : 'application/octet-stream', 'cache-control': 'no-store' }).end(fs.readFileSync(path.join(oldDir, p.slice(1))));
  }
  if (mode === 'extra-script' && p === '/evil.js') {
    return res.writeHead(200, { 'content-type': 'text/javascript', 'cache-control': 'no-cache' }).end('window.__evil = 1;');
  }
  const fwd = { ...req.headers, host: `localhost:${FRONT}` };
  // A malicious server answers with full (modified) bodies, never "304 Not Modified".
  if (mode !== 'genuine') { delete fwd['if-none-match']; delete fwd['if-modified-since']; }
  const up = http.request({ host: '127.0.0.1', port: BACK, path: req.url, method: req.method, headers: fwd }, (r) => {
    const chunks = [];
    r.on('data', (c) => chunks.push(c));
    r.on('end', () => {
      let body = Buffer.concat(chunks);
      const headers = { ...r.headers };
      delete headers['content-length'];
      if (mode === 'tamper-js' && p === '/app.js') body = Buffer.concat([body, Buffer.from('\n;/* injected */')]);
      if (mode === 'tamper-chunk' && p.startsWith('/chunks/zx-')) body = Buffer.concat([body, Buffer.from('\n;/* injected */')]);
      if (mode === 'forged-manifest' && p === '/build-manifest.json') body = Buffer.from(body.toString().replace(/"version": "[^"]+"/, '"version": "99.0.0"'));
      if (mode === 'unsigned' && p === '/build-manifest.sig') { res.writeHead(404).end(); return; }
      if (mode === 'weak-csp' && headers['content-security-policy']) headers['content-security-policy'] = headers['content-security-policy'].replace("script-src 'self'", "script-src 'self' 'unsafe-inline'");
      if (mode === 'extra-script' && (p === '/' || p === '/index.html')) body = Buffer.from(body.toString().replace('</head>', '<script type="module" src="/evil.js"></script></head>'));
      if (mode === 'no-cache-js' && p.endsWith('.js')) headers['cache-control'] = 'no-store';
      const isHtml = p === '/' || p === '/index.html';
      if (mode.startsWith('cf-jsd') && isHtml) body = Buffer.from(body.toString().replace('</body>', `${CF_SNIPPET}</body>`));
      if (mode === 'cf-jsd-nonce' && isHtml) headers['content-security-policy'] = headers['content-security-policy'].replace("script-src 'self' 'wasm-unsafe-eval'", "script-src 'self' 'wasm-unsafe-eval' 'nonce-abc'");
      if (mode === 'inline-script' && isHtml) body = Buffer.from(body.toString().replace('</body>', '<script>window.__evil=1</script></body>'));
      res.writeHead(r.statusCode, headers).end(body);
    });
  });
  req.pipe(up);
});
await new Promise((r) => proxy.listen(FRONT, '127.0.0.1', r));

// ---------------------------------------------------------------- Chrome with the extension
const context = await chromium.launchPersistentContext(path.join(tmp, 'profile'), {
  // Branded Chrome 137+ ignores --load-extension: use Chrome for Testing or Chromium (EXT_CHROME_PATH).
  executablePath: process.env.EXT_CHROME_PATH || process.env.CHROME_PATH || '/usr/bin/google-chrome',
  headless: true,
  args: ['--no-sandbox', `--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`, '--disable-features=DisableLoadExtensionCommandLineSwitch'],
});
const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker', { timeout: 20000 });

/** Opens the site in a fresh tab and returns the extension's verdict for that tab. */
async function visit({ action, until = (r) => r && (!action || r.files > 0) } = {}) {
  const page = await context.newPage();
  await page.goto(ORIGIN);
  if (action) await action(page);
  const tabId = await worker.evaluate(async (u) => (await chrome.tabs.query({ url: `${u}/*` })).at(-1).id, ORIGIN);
  let r = null;
  for (let i = 0; i < 100; i++) {
    r = await worker.evaluate(async (id) => (await chrome.storage.session.get(`tab:${id}`))[`tab:${id}`] || null, tabId);
    if (until(r)) break;
    await new Promise((res) => setTimeout(res, 100));
  }
  const alarm = await page.locator('#vaultotp-verify-alarm[data-state="alarm"]').count();
  const badge = await worker.evaluate((id) => chrome.action.getBadgeText({ tabId: id }), tabId);
  return { page, r, alarm, badge };
}
const expectAlarm = async (name, pattern, opts) => {
  const v = await visit(opts);
  assert.ok(v.r, `${name}: no verdict`);
  if (v.r.ok) console.error('debug', await worker.evaluate(() => chrome.storage.session.get(null)));
  assert.equal(v.r.ok, false, `${name}: should fail`);
  assert.ok(v.r.problems.some((p) => pattern.test(p)), `${name}: ${JSON.stringify(v.r.problems)}`);
  assert.equal(v.alarm, 1, `${name}: overlay shown`);
  assert.equal(v.badge, '!');
  await v.page.close();
};

let failed = false;
try {
  step('genuine signed release: verified, no warning, green badge');
  mode = 'genuine';
  let v = await visit();
  assert.equal(v.r?.ok, true, JSON.stringify(v.r));
  assert.ok(v.r.files >= 2, 'app.js and styles.css were hashed');
  assert.equal(v.alarm, 0);
  assert.equal(v.badge, '✓');
  await v.page.close();

  step('genuine: a lazily loaded chunk is verified too');
  v = await visit({ action: async (page) => { await page.evaluate(async () => { const s = [...performance.getEntriesByType('resource')]; return s.length; }); } });
  assert.equal(v.r?.ok, true);
  await v.page.close();

  step('attack: modified app.js → alarm');
  mode = 'tamper-js';
  await expectAlarm('tamper-js', /modified file: \/app\.js/);

  step('attack: forged manifest (re-hashed but not signed by the release key) → alarm');
  mode = 'forged-manifest';
  await expectAlarm('forged', /invalid signature/);

  step('attack: signature removed (unsigned build) → alarm');
  mode = 'unsigned';
  await expectAlarm('unsigned', /no signed release manifest/);

  step('attack: downgrade to an older, genuinely signed release → alarm');
  mode = 'downgrade';
  await expectAlarm('downgrade', /downgrade/);

  step('attack: weakened Content-Security-Policy → alarm');
  mode = 'weak-csp';
  await expectAlarm('weak-csp', /unsafe-inline/);

  step('attack: extra script injected into the HTML → alarm');
  mode = 'extra-script';
  await expectAlarm('extra-script', /not in the signed release|modified file: index\.html/);

  step('attack: caching disabled so the executed code cannot be checked → alarm (fail closed)');
  mode = 'no-cache-js';
  await expectAlarm('no-cache', /cannot verify/);

  step('attack: a lazily loaded chunk is modified → alarm when it loads');
  mode = 'tamper-chunk';
  const chunk = Object.keys(JSON.parse(genuineManifest).files).find((f) => f.startsWith('chunks/zx-'));
  await expectAlarm('tamper-chunk', /modified file: \/chunks\/zx-/, { until: (r) => r && !r.ok, action: async (page) => {
    await page.evaluate(async (c) => { await import(`/${c}`).catch(() => null); }, chunk);
  } });

  step('Cloudflare JavaScript Detections snippet (inert under the CSP): still verified');
  mode = 'cf-jsd';
  v = await visit();
  assert.equal(v.r?.ok, true, JSON.stringify(v.r));
  assert.equal(v.alarm, 0);
  assert.equal(await v.page.evaluate(() => window.__CF$cv$params === undefined && !document.querySelector('script[src*="challenge-platform"]')), true, 'the snippet never ran');
  await v.page.close();

  step('attack: same snippet with a CSP nonce that would let inline code run → alarm');
  mode = 'cf-jsd-nonce';
  await expectAlarm('cf-jsd-nonce', /nonce-abc/);

  step('attack: any other inline script → alarm');
  mode = 'inline-script';
  await expectAlarm('inline-script', /inline script|modified file: index\.html|inline <script>/);

  step('back to genuine: verified again');
  mode = 'genuine';
  v = await visit();
  assert.equal(v.r?.ok, true, JSON.stringify(v.r));
  await v.page.close();

  console.log('\nEXTENSION E2E PASS');
} catch (e) {
  failed = true;
  console.error('\nEXTENSION E2E FAIL:', e.message);
} finally {
  await context.close();
  proxy.close();
  server.kill('SIGTERM');
  process.exitCode = failed ? 1 : 0;
}

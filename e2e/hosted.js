// End-to-end test of the public free tier (REGISTRATION=open, ENTRY_LIMIT=5) in real Chrome.
import { chromium } from 'playwright-core';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';

const PORT = 41000 + Math.floor(Math.random() * 1000);
const ORIGIN = `http://localhost:${PORT}`;
const DB = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'vaultotp-hosted-')), 'db.sqlite');
const PW = 'free tier master passphrase 1';
const step = (s) => console.log(`• ${s}`);
const VA = { protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true };

const server = spawn(process.execPath, ['server/index.js'], {
  env: {
    ...process.env, ORIGIN, RP_ID: 'localhost', PORT: String(PORT), DB_PATH: DB, ALLOWED_CIDRS: '0.0.0.0/0,::/0', LOG_LEVEL: 'warn',
    REGISTRATION: 'open', ENTRY_LIMIT: '5', SOURCE_URL: 'https://github.com/example/vaultotp', PRIVACY_URL: 'https://example.com/privacy', TERMS_URL: 'https://example.com/terms',
  },
  stdio: ['ignore', 'pipe', 'inherit'],
});
let out = '';
server.stdout.on('data', (d) => { out += d; });
for (let i = 0; ; i++) {
  if (i > 100) throw new Error('server did not start');
  try { if ((await fetch(`${ORIGIN}/api/status`)).ok) break; } catch { /* not up yet */ }
  await new Promise((r) => setTimeout(r, 100));
}
assert.ok(!/first-time setup/.test(out), 'no setup token printed in open mode');

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH || '/usr/bin/google-chrome', args: ['--no-sandbox'] });
const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, locale: 'ro-RO' });
await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: ORIGIN });
const page = await ctx.newPage();
const errors = [];
page.on('pageerror', (e) => errors.push(e.message));
page.on('console', (m) => { if (m.type() === 'error' && !/status of (401|403|409)/.test(m.text())) errors.push(m.text()); });
const cdp = await ctx.newCDPSession(page);
await cdp.send('WebAuthn.enable');
let { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: VA });
const waitToast = (re) => page.waitForFunction((src) => new RegExp(src).test(document.getElementById('toast')?.textContent || ''), re.source, { timeout: 15000 });
const shots = process.env.E2E_SHOTS;
const shot = async (n) => { if (shots) { await page.evaluate(() => document.getElementById('toast')?.classList.remove('show')); await page.waitForTimeout(300); await page.screenshot({ path: path.join(shots, `hosted-${n}.png`) }); } };

try {
  step('landing shows free-tier pitch, sign-up, footer links');
  await page.goto(ORIGIN);
  await page.getByRole('button', { name: 'Creează cont gratuit' }).waitFor();
  assert.ok(await page.getByText('Gratuit până la 5 coduri 2FA').isVisible());
  assert.ok(await page.getByRole('link', { name: 'Cod sursă (open-source)' }).isVisible());
  await shot('01-landing');

  step('language switch: RO → EN → RO, remembered across reloads');
  assert.equal(await page.evaluate(() => document.documentElement.lang), 'ro');
  await page.getByRole('button', { name: 'English' }).click();
  await page.getByRole('button', { name: 'Create free account' }).waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.lang), 'en');
  await page.reload();
  await page.getByRole('button', { name: 'Create free account' }).waitFor();
  await page.getByRole('button', { name: 'Help', exact: true }).click();
  await page.getByText('Signing in on a new device').waitFor();
  await page.getByRole('button', { name: 'Română' }).click();
  await page.getByText('Conectarea unui dispozitiv nou').waitFor();
  await page.getByRole('button', { name: 'Înapoi' }).click();
  await page.getByRole('button', { name: 'Creează cont gratuit' }).waitFor();

  step('help is reachable before login and adapts to the free tier');
  await page.getByRole('button', { name: 'Ajutor', exact: true }).click();
  await page.getByText('Conectarea unui dispozitiv nou').waitFor();
  assert.ok(await page.getByText('Limita de 5 coduri').isVisible());
  assert.equal(await page.getByText('npm run enroll-token').count(), 0, 'private-mode hint hidden on the public tier');
  await page.getByText('Am uitat parola master').click();
  assert.ok(await page.getByText('Nimeni nu poate reseta parola master').isVisible());
  await shot('08-help');
  await page.getByRole('button', { name: 'Înapoi' }).click();
  await page.getByRole('button', { name: 'Creează cont gratuit' }).waitFor();

  step('sign up with passkey (terms checkbox required)');
  await page.getByRole('button', { name: 'Creează cont gratuit' }).click();
  await shot('02-signup');
  await page.getByRole('button', { name: 'Creează cont cu passkey' }).click();
  assert.equal(await page.locator('output.recovery').count(), 0, 'browser validation blocks submit without accepting terms');
  await page.locator('label.check input').check();
  await page.getByRole('button', { name: 'Creează cont cu passkey' }).click();
  const code = (await page.locator('output.recovery').textContent({ timeout: 15000 })).trim();
  await shot('03-recovery-code');
  await page.getByText('Am salvat codul').click();
  await page.getByRole('button', { name: 'Continuă' }).click();

  step('create vault');
  await page.getByText('Pasul 2 din 2').waitFor();
  await page.locator('input[type=password]').nth(0).fill(PW);
  await page.locator('input[type=password]').nth(1).fill(PW);
  await page.getByRole('button', { name: 'Creează seiful' }).click();
  await page.getByText('Contul gratuit include 5 coduri').waitFor({ timeout: 20000 });
  assert.equal(await page.locator('.quota').textContent(), '0/5');

  step('import 7 codes: 5 accepted, 2 over the limit');
  const uris = Array.from({ length: 7 }, (_, i) => `otpauth://totp/Svc${i}:user${i}?secret=JBSWY3DPEHPK3PX${'ABCDEFG'[i]}&issuer=Svc${i}`).join('\n');
  await page.getByRole('button', { name: 'Adaugă cont' }).click();
  await page.getByText('Lipește URI').click();
  await page.locator('dialog textarea').first().fill(uris);
  await page.getByRole('button', { name: 'Importă' }).click();
  await waitToast(/Adăugate: 5.*peste limită: 2/);
  await page.waitForFunction(() => document.querySelectorAll('.entry').length === 5);
  assert.equal(await page.locator('.quota').textContent(), '5/5');
  await shot('04-vault-full');

  step('adding at the limit shows the limit dialog, not the add form');
  await page.getByRole('button', { name: 'Adaugă cont' }).click();
  await page.getByText('Limită atinsă').waitFor();
  assert.ok(await page.getByRole('link', { name: 'Găzduiește singur (open-source)' }).isVisible());
  await shot('05-limit');
  await page.getByRole('button', { name: 'Am înțeles' }).click();

  step('server enforces the limit even if the UI is bypassed');
  const direct = await page.evaluate(async () => {
    const { headSeq } = await (await fetch('/api/vault')).json();
    const blob = 'v1.AAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAA';
    return (await fetch('/api/entries', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: crypto.randomUUID(), blob, head: blob, headSeq }) })).json();
  });
  assert.equal(direct.error, 'entry_limit');

  step('a second user (English browser) gets the English UI and cannot see the first user\'s data');
  // language is detected from the browser
  const ctx2 = await browser.newContext({ locale: 'en-US' });
  const p2 = await ctx2.newPage();
  const cdp2 = await ctx2.newCDPSession(p2);
  await cdp2.send('WebAuthn.enable');
  await cdp2.send('WebAuthn.addVirtualAuthenticator', { options: VA });
  await p2.goto(ORIGIN);
  await p2.getByRole('button', { name: 'Create free account' }).click();
  await p2.locator('label.check input').check();
  await p2.getByRole('button', { name: 'Create account with passkey' }).click();
  await p2.getByText('I saved the code').click({ timeout: 15000 });
  await p2.getByRole('button', { name: 'Continue' }).click();
  await p2.locator('input[type=password]').nth(0).fill('second user passphrase!!');
  await p2.locator('input[type=password]').nth(1).fill('second user passphrase!!');
  await p2.getByRole('button', { name: 'Create vault' }).click();
  await p2.getByText('The free account includes 5 codes').waitFor({ timeout: 20000 });
  const v2 = await p2.evaluate(async () => (await fetch('/api/vault')).json());
  assert.equal(v2.entries.length, 0);
  await ctx2.close();

  step('lose the passkey: recover with the recovery code on a new authenticator');
  await page.getByRole('button', { name: 'Setări' }).click();
  await page.getByRole('button', { name: 'Deconectare' }).click();
  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
  ({ authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: VA }));
  await page.getByRole('button', { name: 'Am pierdut passkey-ul' }).click();
  await page.getByPlaceholder('XXXX-XXXX-XXXX-…').fill(code.toLowerCase());
  await shot('06-recover');
  await page.getByRole('button', { name: 'Înregistrează passkey nou' }).click();
  const code2 = (await page.locator('output.recovery').textContent({ timeout: 15000 })).trim();
  assert.notEqual(code2, code, 'recovery code rotated');
  await page.getByText('Am salvat codul').click();
  await page.getByRole('button', { name: 'Continuă' }).click();
  await page.locator('input[type=password]').fill(PW);
  await page.getByRole('button', { name: 'Deblochează' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.entry').length === 5, null, { timeout: 20000 });

  step('old recovery code no longer works');
  const reuse = await page.evaluate(async (c) => (await fetch('/api/recovery/options', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: c }) })).status, code);
  assert.equal(reuse, 403);

  step('delete account');
  await page.getByRole('button', { name: 'Setări' }).click();
  await page.getByText('Plan gratuit: 5 din 5').waitFor();
  await shot('07-settings');
  await page.getByRole('button', { name: 'Șterge contul' }).click();
  const confirmBtn = page.getByRole('button', { name: 'Șterge definitiv' });
  assert.ok(await confirmBtn.isDisabled());
  await page.locator('dialog input').fill('ȘTERGE');
  await confirmBtn.click();
  await page.getByRole('button', { name: 'Creează cont gratuit' }).waitFor({ timeout: 15000 });
  const after = await page.evaluate(async () => (await fetch('/api/status')).json());
  assert.equal(after.authenticated, false);

  assert.deepEqual(errors, []);
  console.log('\nHOSTED E2E PASS');
} catch (e) {
  console.error('\nHOSTED E2E FAIL:', e.message);
  console.error('errors:', errors);
  const p = path.join(os.tmpdir(), 'hosted-fail.png');
  await page.screenshot({ path: p, fullPage: true }).catch(() => {});
  console.error('screenshot:', p);
  process.exitCode = 1;
} finally {
  await browser.close();
  server.kill('SIGTERM');
}

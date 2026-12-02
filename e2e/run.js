// End-to-end test in real Chrome with a CDP virtual authenticator (passkey with UV + PRF).
// Usage: npm run build && CHROME_PATH=/usr/bin/google-chrome npm run test:e2e
import { chromium } from 'playwright-core';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { base32Decode } from '../client/src/totp.js';

const PORT = 39000 + Math.floor(Math.random() * 1000);
const ORIGIN = `http://localhost:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vaultotp-e2e-'));
const DB = path.join(tmp, 'e2e.db');
const PW1 = 'correct horse battery staple 42';
const PW2 = 'another long master passphrase!';
const PW3 = 'brand new emergency passphrase seven';
const SECRET = 'JBSWY3DPEHPK3PXP';

const step = (s) => console.log(`• ${s}`);

async function expectedCode(secretB32, t = Date.now()) {
  const key = await crypto.subtle.importKey('raw', base32Decode(secretB32), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const ctr = Math.floor(t / 30000);
  const msg = new Uint8Array(8);
  new DataView(msg.buffer).setUint32(4, ctr);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
  const o = mac[19] & 15;
  return String((((mac[o] & 127) << 24) | (mac[o + 1] << 16) | (mac[o + 2] << 8) | mac[o + 3]) % 1e6).padStart(6, '0');
}

const server = spawn(process.execPath, ['server/index.js'], {
  env: { ...process.env, ORIGIN, RP_ID: 'localhost', HOST: '127.0.0.1', PORT: String(PORT), DB_PATH: DB, ALLOWED_CIDRS: '127.0.0.1/32,::1/128', LOG_LEVEL: 'warn' },
  stdio: ['ignore', 'pipe', 'inherit'],
});
let stdout = '';
const setupUrl = await new Promise((resolve, reject) => {
  const t = setTimeout(() => reject(new Error('server did not print setup URL')), 10000);
  server.stdout.on('data', (d) => {
    stdout += d;
    const m = /(http:\/\/localhost:\d+\/#setup=[A-Za-z0-9_-]+)/.exec(stdout);
    if (m && /Server listening|listening/i.test(stdout + ' listening')) { clearTimeout(t); resolve(m[1]); }
  });
});
await new Promise((r) => setTimeout(r, 500));

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH || '/usr/bin/google-chrome', args: ['--no-sandbox'] });
const context = await browser.newContext({ locale: 'ro-RO' });
await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: ORIGIN });
const page = await context.newPage();
const consoleErrors = [];
page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text()); });
page.on('pageerror', (e) => consoleErrors.push(e.message));

const cdp = await context.newCDPSession(page);
await cdp.send('WebAuthn.enable');
let { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
  options: { protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true },
});

const toastText = async () => (await page.locator('#toast').textContent()) || '';
const waitToast = (re) => page.waitForFunction((src) => new RegExp(src).test(document.getElementById('toast')?.textContent || ''), re.source, { timeout: 15000 });

try {
  step('setup: register passkey with one-time token');
  await page.goto(setupUrl);
  assert.equal(new URL(page.url()).hash, '', 'token removed from URL');
  await page.getByRole('button', { name: 'Creează passkey' }).click();
  step('recovery code is shown once and must be acknowledged');
  const recovery = await page.locator('output.recovery').textContent({ timeout: 15000 });
  assert.match(recovery, /^([0-9A-Z]{4}-){7}[0-9A-Z]{4}$/);
  assert.ok(await page.getByRole('button', { name: 'Continuă' }).isDisabled());
  await page.getByText('Am salvat codul').click();
  await page.getByRole('button', { name: 'Continuă' }).click();
  await page.getByText('Pasul 2 din 2').waitFor();

  step('token is single-use');
  const reuse = await page.evaluate(async (u) => (await fetch('/api/webauthn/register/options', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token: new URL(u).hash.slice(7) }) })).status, setupUrl);
  assert.equal(reuse, 403);

  step('master password: live strength on both fields and a live match indicator');
  const m1 = page.locator('form input').nth(0);
  const m2 = page.locator('form input').nth(1);
  await m1.fill(PW1);
  await m2.fill(PW1.slice(0, -1));
  await page.locator('.match.error').waitFor();
  assert.match(await page.locator('.match').textContent(), /nu coincid încă/);
  await m2.fill(PW1);
  await page.locator('.match.ok').waitFor();
  assert.equal(await page.locator('form .strength').count(), 2, 'a strength meter under each field');
  await page.waitForFunction(() => [...document.querySelectorAll('form .strength small')].every((s) => s.textContent.trim().length > 0));

  step('master password generator fills both fields with a policy-compliant passphrase');
  await page.getByRole('button', { name: 'Generează o parolă master' }).click();
  const genMaster = await m1.inputValue();
  assert.equal(await m2.inputValue(), genMaster);
  assert.equal(await m1.getAttribute('type'), 'text', 'shown so it can be written down');
  assert.match(genMaster, /^([A-Z][a-z]+\d?-){5}[A-Z][a-z]+\d?$/);
  await page.locator('.match.ok').waitFor();
  await page.getByText('Notează această parolă acum').waitFor();

  step('create vault with master password');
  await m1.fill(PW1);
  await m2.fill(PW1);
  await page.getByRole('button', { name: 'Creează seiful' }).click();
  await page.getByText('Niciun cont încă').waitFor({ timeout: 20000 });

  step('add TOTP entry manually; code matches RFC 6238');
  await page.getByRole('button', { name: 'Adaugă', exact: true }).click();
  await page.getByPlaceholder('ex. GitHub').fill('GitHub');
  await page.getByPlaceholder('ex. nume@exemplu.ro').fill('me@example.com');
  await page.getByPlaceholder('Secret Base32').fill(SECRET.toLowerCase());
  await page.getByRole('button', { name: 'Salvează' }).click();
  await page.locator('.entry .code').first().waitFor();
  await page.waitForFunction(() => /\d/.test(document.querySelector('.entry .code')?.dataset.raw || ''));
  const shown = await page.locator('.entry .code').first().getAttribute('data-raw');
  const exp = [await expectedCode(SECRET, Date.now() - 1500), await expectedCode(SECRET), await expectedCode(SECRET, Date.now() + 1500)];
  assert.ok(exp.includes(shown), `code ${shown} not in ${exp}`);

  step('copy to clipboard');
  await page.locator('.entry .code').first().click();
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), shown);

  step('import via otpauth URI (8 digits, SHA256)');
  await page.getByRole('button', { name: 'Adaugă', exact: true }).click();
  await page.getByText('Lipește URI').click();
  await page.locator('dialog textarea').first().fill('otpauth://totp/ACME:bob?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&algorithm=SHA256&digits=8&issuer=ACME');
  await page.getByRole('button', { name: 'Importă' }).click();
  await waitToast(/Adăugate: 1/);
  await page.waitForFunction(() => document.querySelectorAll('.entry').length === 2);
  assert.match(await page.locator('.entry', { hasText: 'ACME' }).locator('.code').getAttribute('data-raw'), /^\d{8}$/);

  step('duplicate is rejected');
  await page.getByRole('button', { name: 'Adaugă', exact: true }).click();
  await page.getByPlaceholder('ex. GitHub').fill('GitHub');
  await page.getByPlaceholder('ex. nume@exemplu.ro').fill('me@example.com');
  await page.getByPlaceholder('Secret Base32').fill(SECRET);
  await page.getByRole('button', { name: 'Salvează' }).click();
  await waitToast(/există deja/);
  await page.keyboard.press('Escape');

  step('server stores only ciphertext');
  const raw = await page.evaluate(async () => (await fetch('/api/vault')).text());
  for (const s of [SECRET, 'GitHub', 'Rollback Probe', 'After Accept', 'ACME', 'me@example.com', 'HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ']) assert.ok(!raw.includes(s), `plaintext ${s} visible in API`);

  // ---------------------------------------------------------------- password manager
  const dlg = () => page.locator('dialog').last();
  const addLogin = async ({ name, username, password, urls, reprompt }) => {
    await page.locator('.add-inline:visible, .fab:visible').first().click();
    await dlg().getByLabel('Nume').fill(name);
    if (username) await dlg().getByLabel('Utilizator / email').fill(username);
    if (password) await dlg().locator('input[autocomplete="new-password"]').fill(password);
    if (urls) await dlg().getByLabel('Linkuri (unul pe linie)').fill(urls);
    if (reprompt) await dlg().getByText('Cere parola master înainte').click();
    await dlg().getByRole('button', { name: 'Salvează' }).click();
  };
  const clip = () => page.evaluate(() => navigator.clipboard.readText());

  step('password generator (toolbar): presets, length, copy, session history');
  await page.getByRole('button', { name: 'Generator de parole' }).first().click();
  const g = dlg();
  const genOut = g.locator('input.genout');
  await g.getByText('Ușor de pronunțat').click();
  const lenNum = g.locator('input.rangenum').first();
  await lenNum.fill('32');
  await lenNum.dispatchEvent('change');
  assert.match(await genOut.inputValue(), /^[A-Za-z]{32}$/, 'easy to say: letters only');
  assert.equal(await g.getByLabel('0–9').isDisabled(), true);
  await g.getByText('Ușor de citit').click();
  const readable = await genOut.inputValue();
  assert.equal(readable.length, 32);
  assert.doesNotMatch(readable, /[O0oIl1|`'"]/, 'easy to read: no look-alikes');
  await g.getByRole('button', { name: 'Copiază parola' }).last().click();
  await waitToast(/Parolă copiată/);
  assert.equal(await clip(), readable);
  await g.locator('details.genhistbox summary').click();
  assert.match(await g.locator('.genhist').textContent(), new RegExp(readable.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  await page.keyboard.press('Escape');

  step('password manager: empty tab, add a login with the passphrase generator');
  await page.getByRole('tab', { name: 'Parole' }).click();
  await page.getByText('Nicio parolă încă').waitFor();
  await page.locator('.add-inline:visible').click();
  await dlg().getByLabel('Nume').fill('Bank');
  await dlg().getByLabel('Utilizator / email').fill('ana@bank.ro');
  await dlg().getByLabel('Linkuri (unul pe linie)').fill('bank.ro/login');
  await dlg().getByRole('button', { name: 'Generator' }).click();
  await dlg().getByRole('button', { name: 'Frază' }).click();
  const generated = (await dlg().locator('input.genout').inputValue()).trim();
  assert.match(generated, /^([A-Z][a-z-]+\d?-){4}[A-Z][a-z-]+\d?$/, `passphrase ${generated}`);
  await dlg().getByRole('button', { name: 'Folosește' }).click();
  assert.equal(await dlg().locator('input[autocomplete="new-password"]').inputValue(), generated);
  await dlg().getByText('Foarte puternică').waitFor({ timeout: 20000 });
  await dlg().getByRole('button', { name: 'Salvează' }).click();
  await page.locator('.pw', { hasText: 'Bank' }).waitFor();

  step('login details: empty notes and no history render nothing (regression: "null" text)');
  await page.locator('.pw', { hasText: 'Bank' }).locator('.pwmain').click();
  await dlg().getByText('ana@bank.ro').waitFor();
  assert.doesNotMatch(await dlg().textContent(), /\bnull\b|\bundefined\b/, 'no null/undefined rendered');
  await page.keyboard.press('Escape');

  step('copy password and username from the list');
  await page.getByRole('button', { name: 'Copiază parola pentru Bank' }).click();
  assert.equal(await clip(), generated);
  await page.getByRole('button', { name: 'Copiază utilizatorul pentru Bank' }).click();
  assert.equal(await clip(), 'ana@bank.ro');
  assert.equal(await page.locator('.pw', { hasText: 'Bank' }).locator('a').getAttribute('href'), 'https://bank.ro/login');

  step('edit the password: the old one goes to history');
  await page.getByRole('button', { name: 'Deschide Bank' }).click();
  await dlg().getByRole('button', { name: 'Editează' }).click();
  await dlg().locator('input[autocomplete="new-password"]').fill('Manual-Changed-Pass-2026!');
  await dlg().getByRole('button', { name: 'Salvează' }).click();
  await dlg().getByText('Istoricul parolei (1)').waitFor();
  await page.keyboard.press('Escape');

  step('reprompt: copying needs the master password; wrong one refused');
  await addLogin({ name: 'Mail', username: 'ana@mail.ro', password: 'Mail-Secret-2026!x', reprompt: true });
  await page.locator('.pw', { hasText: 'Mail' }).waitFor();
  await page.getByRole('button', { name: 'Copiază parola pentru Mail' }).click();
  await dlg().locator('input[type=password]').fill('wrong password 12345');
  await dlg().getByRole('button', { name: 'Continuă' }).click();
  await waitToast(/Parolă master greșită/);
  await page.evaluate(() => navigator.clipboard.writeText('unchanged'));
  assert.equal(await clip(), 'unchanged', 'nothing copied without the master password');
  await page.getByRole('button', { name: 'Copiază parola pentru Mail' }).click();
  await dlg().locator('input[type=password]').fill(PW1);
  await dlg().getByRole('button', { name: 'Continuă' }).click();
  await waitToast(/Parolă copiată/);
  assert.equal(await clip(), 'Mail-Secret-2026!x');

  step('javascript: links are refused');
  await addLogin({ name: 'Evil', password: 'x', urls: 'javascript:alert(document.cookie)' });
  await waitToast(/Link invalid/);
  await page.keyboard.press('Escape');
  assert.equal(await page.locator('.pw', { hasText: 'Evil' }).count(), 0);

  step('health report: weak + reused detected locally');
  await addLogin({ name: 'Forum A', username: 'a', password: 'password123' });
  await page.locator('.pw', { hasText: 'Forum A' }).waitFor();
  await addLogin({ name: 'Forum B', username: 'b', password: 'password123' });
  await page.locator('.pw', { hasText: 'Forum B' }).waitFor();
  await page.getByRole('button', { name: 'Sănătate' }).click();
  await dlg().getByText('Slabe (2)').waitFor({ timeout: 20000 });
  assert.ok(await dlg().getByText('Reutilizate (2)').isVisible());
  await page.keyboard.press('Escape');

  step('CSV import (Chrome export) from Settings');
  await page.getByRole('button', { name: 'Setări' }).click();
  await page.locator('input[type=file][accept*=".csv"]').setInputFiles({ name: 'Chrome Passwords.csv', mimeType: 'text/csv',
    buffer: Buffer.from('name,url,username,password,note\nShop,https://shop.ro/,ana,Shop-Pass-1!,\nCloud,https://cloud.example/,ana@c.ro,"Cl,oud ""Pass"" 2",with note\n') });
  await dlg().getByRole('button', { name: 'Importă' }).click();
  await waitToast(/Importate: 2/);
  await page.getByRole('button', { name: 'Înapoi' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.pw').length === 6);

  step('server and API hold no plaintext of logins');
  const rawPm = await page.evaluate(async () => (await fetch('/api/vault')).text());
  for (const s of ['Bank', 'ana@bank.ro', generated, 'Mail-Secret-2026!x', 'Shop-Pass-1!', 'password123']) assert.ok(!rawPm.includes(s), `plaintext ${s} in API`);
  await page.getByRole('tab', { name: 'Coduri 2FA' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.entry').length === 2);

  step('lock; wrong password rejected; correct password unlocks');
  await page.getByRole('button', { name: 'Blochează' }).click();
  await page.getByRole('button', { name: 'Deblochează' }).waitFor();
  step('help: "forgot master password" opens the right section, back returns to unlock');
  await page.getByRole('button', { name: 'Am uitat parola master' }).click();
  await page.getByText('Nimeni nu poate reseta parola master').waitFor();
  assert.equal(await page.locator('#help-forgot-password').getAttribute('open'), '');
  assert.ok(await page.getByText('npm run enroll-token').count() >= 1, 'private-mode hint shown');
  await page.getByRole('button', { name: 'Înapoi' }).click();
  await page.getByRole('button', { name: 'Deblochează' }).waitFor();
  await page.locator('input[type=password]').fill('wrong password 12345');
  await page.getByRole('button', { name: 'Deblochează' }).click();
  await waitToast(/Parolă master greșită/);
  await page.locator('input[type=password]').fill(PW1);
  await page.getByRole('button', { name: 'Deblochează' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.entry').length === 2, null, { timeout: 20000 });

  step('enable passkey (PRF) unlock');
  await page.getByRole('button', { name: 'Setări' }).click();
  await page.getByRole('button', { name: 'Activează deblocare cu passkey' }).click();
  await page.locator('dialog input[type=password]').fill(PW1);
  await page.getByRole('button', { name: 'Continuă' }).click();
  await page.getByText('deblocare cu passkey', { exact: true }).waitFor({ timeout: 20000 });

  step('logout; passkey login unlocks vault via PRF without password');
  await page.getByRole('button', { name: 'Deconectare' }).click();
  await page.getByRole('button', { name: 'Autentificare cu passkey' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.entry').length === 2, null, { timeout: 20000 });

  step('add a second passkey from a second authenticator and verify list');
  // Same authenticator would be refused via excludeCredentials (tested implicitly), so swap devices.
  // The fresh login above counts as recent user verification, so no re-auth prompt is needed.
  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
  ({ authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true },
  }));
  await page.getByRole('button', { name: 'Setări' }).click();
  await page.getByRole('button', { name: '+ Adaugă passkey' }).click();
  await page.locator('dialog input[type=text]').fill('Backup key');
  await page.getByRole('button', { name: 'Continuă' }).click();
  await page.getByText('Backup key').waitFor({ timeout: 20000 });

  step('sign in again with the new passkey (the first authenticator is gone)');
  await page.getByRole('button', { name: 'Deconectare' }).click();
  await page.getByRole('button', { name: 'Autentificare cu passkey' }).click();
  await page.locator('input[type=password]').fill(PW1);
  await page.getByRole('button', { name: 'Deblochează' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.entry').length === 2, null, { timeout: 20000 });
  await page.getByRole('button', { name: 'Setări' }).click();

  step('master password policy: a guessable new password is refused');
  const fields = page.locator('section', { hasText: 'Parola master' }).locator('input[type=password]');
  await fields.nth(0).fill(PW1);
  await fields.nth(1).fill('Parola2024!!');
  await fields.nth(2).fill('Parola2024!!');
  await page.getByRole('button', { name: 'Schimbă parola și rotește cheia' }).click();
  await waitToast(/prea ușor de ghicit/);

  step('change master password (rotates vault key, clears PRF)');
  await fields.nth(0).fill(PW1);
  await fields.nth(1).fill(PW2);
  await fields.nth(2).fill(PW2);
  await page.getByRole('button', { name: 'Schimbă parola și rotește cheia' }).click();
  await page.locator('dialog').getByRole('button', { name: 'Continuă' }).click();
  await waitToast(/Parola master a fost schimbată/);
  // The passkey list is re-fetched after the toast; wait for it instead of racing it.
  await page.waitForFunction(() => ![...document.querySelectorAll('.tag')].some((t) => t.textContent === 'deblocare cu passkey'), null, { timeout: 10000 })
    .catch(() => { throw new Error('PRF cleared after rotation'); });

  step('export encrypted backup');
  const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Export criptat' }).click()]);
  const backup = JSON.parse(fs.readFileSync(await download.path(), 'utf8'));
  assert.equal(backup.format, 'vaultotp-backup');
  assert.equal(backup.entries.length, 8, '2 codes + 6 logins');
  assert.equal(backup.entries.filter((e) => e.kind === 'login').length, 6);
  assert.ok(!JSON.stringify(backup).includes(SECRET));

  step('old password no longer works; new one does');
  await page.getByRole('button', { name: 'Înapoi' }).click();
  await page.getByRole('button', { name: 'Blochează' }).click();
  await page.locator('input[type=password]').fill(PW1);
  await page.getByRole('button', { name: 'Deblochează' }).click();
  await waitToast(/Parolă master greșită/);
  await page.locator('input[type=password]').fill(PW2);
  await page.getByRole('button', { name: 'Deblochează' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.entry').length === 2, null, { timeout: 20000 });
  const shown2 = await page.locator('.entry', { hasText: 'GitHub' }).locator('.code').getAttribute('data-raw');
  assert.ok([await expectedCode(SECRET, Date.now() - 1500), await expectedCode(SECRET)].includes(shown2));

  step('logins survive the key rotation (re-encrypted with the new key)');
  await page.getByRole('tab', { name: 'Parole' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.pw').length === 6);
  await page.getByRole('button', { name: 'Copiază parola pentru Cloud' }).click();
  assert.equal(await clip(), 'Cl,oud "Pass" 2');
  await page.getByRole('tab', { name: 'Coduri 2FA' }).click();

  step('emergency key: create (needs master password), shown once');
  await page.getByRole('button', { name: 'Setări' }).click();
  await page.getByText('Neconfigurată').waitFor();
  await page.getByRole('button', { name: 'Creează cheia de urgență' }).click();
  await dlg().locator('input[type=password]').fill(PW2);
  await dlg().getByRole('button', { name: 'Continuă' }).click();
  const ek1 = (await page.locator('output.recovery').textContent({ timeout: 20000 })).trim();
  assert.match(ek1, /^([0-9A-Z]{4}-){13}[0-9A-Z]{4}$/);
  await page.getByText('Am salvat codul').click();
  await page.getByRole('button', { name: 'Continuă' }).click();
  await page.getByText('Activă: poți reseta').waitFor();
  const rawEk = await page.evaluate(async () => (await fetch('/api/vault')).text());
  assert.ok(!rawEk.includes(ek1) && !rawEk.includes(ek1.replace(/-/g, '')), 'emergency key never sent');

  step('forgotten master password: reset with the emergency key, data kept, new key issued');
  await page.getByRole('button', { name: 'Înapoi', exact: true }).click();
  await page.getByRole('button', { name: 'Blochează' }).click();
  await page.getByRole('button', { name: 'Resetează cu cheia de urgență' }).click();
  await page.getByLabel('Cheie de urgență').fill(ek1.toLowerCase().replace(/-/g, ' '));
  const npw = page.locator('input[type=password]');
  await npw.nth(0).fill(PW3);
  await npw.nth(1).fill(PW3);
  await page.getByRole('button', { name: 'Setează parola master nouă' }).click();
  const ek2 = (await page.locator('output.recovery').textContent({ timeout: 30000 })).trim();
  assert.notEqual(ek2, ek1, 'a new emergency key replaces the used one');
  await page.getByText('Am salvat codul').click();
  await page.getByRole('button', { name: 'Continuă' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.entry').length === 2, null, { timeout: 20000 });
  await page.getByRole('tab', { name: 'Parole' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.pw').length === 6);
  await page.getByRole('button', { name: 'Copiază parola pentru Cloud' }).click();
  assert.equal(await clip(), 'Cl,oud "Pass" 2', 'logins decrypt after the reset');
  await page.getByRole('tab', { name: 'Coduri 2FA' }).click();

  step('after the reset: old password and old emergency key are dead, new password works');
  await page.getByRole('button', { name: 'Blochează' }).click();
  await page.locator('input[type=password]').fill(PW2);
  await page.getByRole('button', { name: 'Deblochează' }).click();
  await waitToast(/Parolă master greșită/);
  await page.getByRole('button', { name: 'Resetează cu cheia de urgență' }).click();
  await page.getByLabel('Cheie de urgență').fill(ek1);
  await page.locator('input[type=password]').nth(0).fill(PW1);
  await page.locator('input[type=password]').nth(1).fill(PW1);
  await page.getByRole('button', { name: 'Setează parola master nouă' }).click();
  await waitToast(/nu aparține acestui seif/);
  await page.getByRole('button', { name: 'Înapoi', exact: true }).click();
  await page.locator('input[type=password]').fill(PW3);
  await page.getByRole('button', { name: 'Deblochează' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.entry').length === 2, null, { timeout: 20000 });

  step('edit and delete entry');
  await page.locator('.entry', { hasText: 'ACME' }).getByRole('button', { name: 'Editează' }).click();
  await page.getByPlaceholder('ex. GitHub').fill('ACME Corp');
  await page.getByRole('button', { name: 'Salvează' }).click();
  await page.locator('.entry', { hasText: 'ACME Corp' }).waitFor();
  await page.locator('.entry', { hasText: 'ACME Corp' }).getByRole('button', { name: 'Editează' }).click();
  await page.locator('dialog').getByRole('button', { name: 'Șterge' }).click();
  await page.locator('dialog').last().getByRole('button', { name: 'Șterge' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.entry').length === 1);

  // ---------------------------------------------------------------- rollback protection
  // A malicious or restored server is simulated by writing old rows straight into the DB.
  const Database = (await import('better-sqlite3')).default;
  const sql = new Database(DB);
  const relock = async () => {
    await page.reload();
    await page.locator('input[type=password]').fill(PW3);
    await page.getByRole('button', { name: 'Deblochează' }).click();
    await page.waitForFunction(() => document.querySelectorAll('.entry').length >= 1, null, { timeout: 20000 });
  };
  const banner = page.locator('.warn.integrity');

  step('rollback: a server that strips the head is detected on a device that saw it');
  const withHead = sql.prepare('SELECT head, head_seq FROM users').get();
  sql.prepare('UPDATE users SET head = NULL, head_seq = 0').run();
  await relock();
  await banner.waitFor();
  assert.match(await banner.textContent(), /lipsește, deși acest dispozitiv a văzut-o/);
  sql.prepare('UPDATE users SET head = ?, head_seq = ?').run(withHead.head, withHead.head_seq);
  await relock();
  assert.equal(await banner.count(), 0);

  step('rollback: a pre-2.0 vault (no head, device never saw one) gets one on unlock, no warning');
  sql.prepare('UPDATE users SET head = NULL, head_seq = 0').run();
  await page.evaluate(() => Object.keys(localStorage).filter((k) => /^vaultotp\.(v4|hw)\./.test(k)).forEach((k) => localStorage.removeItem(k)));
  await relock();
  assert.equal(await banner.count(), 0);
  assert.ok(sql.prepare('SELECT head FROM users').get().head?.startsWith('v1.'), 'head created');

  step('rollback: an item replaced with its old ciphertext is detected and writes are blocked');
  const snap = () => ({ ...sql.prepare('SELECT id, blob FROM entries WHERE kind = ?').get('totp'), ...sql.prepare('SELECT head, head_seq FROM users').get() });
  const old = snap();
  await page.locator('.entry').first().getByRole('button', { name: 'Editează' }).click();
  await page.getByPlaceholder('ex. GitHub').fill('Rollback Probe');
  await page.getByRole('button', { name: 'Salvează' }).click();
  await page.locator('.entry', { hasText: 'Rollback Probe' }).waitFor();
  const cur = snap();
  assert.ok(cur.head_seq > old.head_seq);
  sql.prepare('UPDATE entries SET blob = ? WHERE id = ?').run(old.blob, old.id);
  await relock();
  await banner.waitFor();
  assert.match(await banner.textContent(), /înlocuite cu o versiune mai veche/);
  await page.locator('.entry').first().getByRole('button', { name: 'Editează' }).click();
  await page.getByPlaceholder('ex. GitHub').fill('Should Not Save');
  await page.getByRole('button', { name: 'Salvează' }).click();
  await waitToast(/Modificările sunt blocate/);
  await page.keyboard.press('Escape');
  assert.equal(sql.prepare('SELECT blob FROM entries WHERE id = ?').get(old.id).blob, old.blob, 'nothing written');

  step('rollback: a whole-vault rollback (old head + old items, consistent) is caught by the device high-water mark');
  sql.prepare('UPDATE users SET head = ?, head_seq = ?').run(old.head, old.head_seq);
  await relock();
  await banner.waitFor();
  assert.match(await banner.textContent(), /mai vechi decât versiunea pe care acest dispozitiv/);

  step('rollback: a hidden (server-deleted) item is detected; restoring the real state clears the warning');
  sql.prepare('UPDATE entries SET blob = ? WHERE id = ?').run(cur.blob, cur.id);
  sql.prepare('UPDATE users SET head = ?, head_seq = ?').run(cur.head, cur.head_seq);
  const hidden = sql.prepare('SELECT * FROM entries WHERE id = ?').get(cur.id);
  sql.prepare('DELETE FROM entries WHERE id = ?').run(cur.id);
  await page.reload();
  await page.locator('input[type=password]').fill(PW3);
  await page.getByRole('button', { name: 'Deblochează' }).click();
  await banner.waitFor({ timeout: 20000 });
  assert.match(await banner.textContent(), /lipsesc/);
  const cols = Object.keys(hidden);
  sql.prepare(`INSERT INTO entries (${cols.join(',')}) VALUES (${cols.map(() => '?').join(',')})`).run(...cols.map((c) => hidden[c]));
  await relock();
  assert.equal(await banner.count(), 0, 'restoring the real state clears the warning');

  step('rollback: the user can explicitly accept the server state (passkey confirmation), then writes work again');
  sql.prepare('UPDATE entries SET blob = ? WHERE id = ?').run(old.blob, old.id);
  await relock();
  await banner.waitFor();
  await banner.getByRole('button', { name: 'Acceptă starea curentă' }).click();
  await page.locator('dialog').last().getByRole('button', { name: 'Acceptă starea curentă' }).click();
  await waitToast(/Starea curentă a fost acceptată/);
  assert.equal(await banner.count(), 0);
  await relock();
  assert.equal(await banner.count(), 0, 'accepted state is the new baseline on this device');
  await page.locator('.entry').first().getByRole('button', { name: 'Editează' }).click();
  await page.getByPlaceholder('ex. GitHub').fill('After Accept');
  await page.getByRole('button', { name: 'Salvează' }).click();
  await page.locator('.entry', { hasText: 'After Accept' }).waitFor();
  sql.close();

  // ---------------------------------------------------------------- maximum-security mode
  step('maximum security: turned on from a device-bound passkey');
  await page.getByRole('button', { name: 'Setări' }).click();
  await page.getByRole('button', { name: 'Activează securitatea maximă' }).click();
  await page.locator('dialog').last().getByRole('button', { name: 'Activează securitatea maximă' }).click();
  await waitToast(/Securitatea maximă este activă/);
  await page.locator('.card.strict.on').waitFor();
  assert.equal(await page.getByRole('button', { name: 'Activează deblocare cu passkey' }).count(), 0, 'PRF cannot be turned on');
  await page.getByRole('button', { name: 'Înapoi', exact: true }).click();

  step('maximum security: 2FA codes hidden until tapped, then copied');
  const codeBtn = page.locator('.entry .code').first();
  await page.waitForFunction(() => document.querySelector('.entry .code')?.textContent === '••• •••');
  await codeBtn.click();
  await page.waitForFunction(() => /^\d{3} \d{3}$/.test(document.querySelector('.entry .code')?.textContent || ''));
  assert.match(await clip(), /^\d{6}$/);

  step('maximum security: every saved password needs the master password');
  await page.getByRole('tab', { name: 'Parole' }).click();
  await page.getByRole('button', { name: 'Copiază parola pentru Cloud' }).click();
  await dlg().locator('input[type=password]').fill(PW3);
  await dlg().getByRole('button', { name: 'Continuă' }).click();
  await waitToast(/Parolă copiată/);
  assert.equal(await clip(), 'Cl,oud "Pass" 2');
  await page.getByRole('tab', { name: 'Coduri 2FA' }).click();

  step('maximum security: the vault locks when the tab is hidden');
  await page.evaluate(() => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' });
    document.dispatchEvent(new Event('visibilitychange'));
    delete document.visibilityState;
  });
  await page.getByRole('button', { name: 'Deblochează' }).waitFor();
  await page.locator('input[type=password]').fill(PW3);
  await page.getByRole('button', { name: 'Deblochează' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.entry').length >= 1, null, { timeout: 20000 });

  step('maximum security: turned off again');
  await page.getByRole('button', { name: 'Setări' }).click();
  await page.getByRole('button', { name: 'Dezactivează securitatea maximă' }).click();
  await page.locator('dialog').last().getByRole('button', { name: 'Dezactivează securitatea maximă' }).click();
  await waitToast(/Securitatea maximă a fost dezactivată/);
  await page.getByRole('button', { name: 'Înapoi', exact: true }).click();

  step('DB file has no plaintext');
  const dbBytes = Buffer.concat([DB, `${DB}-wal`].filter((f) => fs.existsSync(f)).map((f) => fs.readFileSync(f)));
  for (const s of [SECRET, 'GitHub', 'Rollback Probe', 'After Accept', 'me@example.com', PW1, PW2, PW3, ek1.replace(/-/g, ''), ek2.replace(/-/g, ''), 'ana@bank.ro', 'Manual-Changed-Pass-2026!', generated, 'Mail-Secret-2026!x', 'Shop-Pass-1!']) assert.ok(!dbBytes.includes(s), `plaintext ${s} in DB`);

  step('no console errors / CSP violations');
  const relevant = consoleErrors.filter((e) => !/Failed to load resource: the server responded with a status of (401|403|409)/.test(e));
  assert.deepEqual(relevant, []);

  await page.screenshot({ path: path.join(process.env.E2E_SHOTS || tmp, 'vault.png'), fullPage: true });
  console.log('\nE2E PASS');
} catch (e) {
  console.error('\nE2E FAIL:', e.message);
  console.error('toast:', await toastText().catch(() => ''));
  console.error('console errors:', consoleErrors);
  await page.screenshot({ path: path.join(tmp, 'fail.png'), fullPage: true }).catch(() => {});
  console.error('screenshot:', path.join(tmp, 'fail.png'));
  process.exitCode = 1;
} finally {
  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId }).catch(() => {});
  await browser.close();
  server.kill('SIGTERM');
}

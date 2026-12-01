// Captures screenshots of every view at phone / tablet / desktop widths.
// Usage: npm run build && node e2e/screens.js <outDir>
import { chromium } from 'playwright-core';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DICT } from '../client/src/i18n.js';

const L = DICT[(process.env.SCREENS_LOCALE || 'ro-RO').startsWith('en') ? 'en' : 'ro'];

const OUT = path.resolve(process.argv[2] || 'screens');
fs.mkdirSync(OUT, { recursive: true });
const VIEWPORTS = [
  { name: 'small', width: 320, height: 640, scale: 2 },
  { name: 'mobile', width: 375, height: 812, scale: 2 },
  { name: 'tablet', width: 820, height: 1180, scale: 1 },
  { name: 'desktop', width: 1366, height: 860, scale: 1 },
];
const ONLY = process.env.ONLY?.split(',');
const PW = 'correct horse battery staple 42';
const ENTRIES = [
  'otpauth://totp/GitHub:andrei.popescu@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub',
  'otpauth://totp/Google:andrei.popescu.foarte.lung@gmail.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=Google',
  'otpauth://totp/Amazon%20Web%20Services:root-account-production?secret=KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOLQ&issuer=Amazon%20Web%20Services&algorithm=SHA256&digits=8',
  'otpauth://totp/Cloudflare:admin@firma.ro?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Cloudflare',
  'otpauth://totp/Banca%20Transilvania:andrei?secret=MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U&issuer=Banca%20Transilvania&period=60',
  'otpauth://totp/Proton:andrei@proton.me?secret=ONSWG4TFOQQGC3TEEBVWK6JAOZQXK3DU&issuer=Proton',
].join('\n');

async function runFor(vp) {
  const port = 39000 + Math.floor(Math.random() * 1000);
  const origin = `http://localhost:${port}`;
  const db = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'vaultotp-shots-')), 'db.sqlite');
  const server = spawn(process.execPath, ['server/index.js'], {
    env: { ...process.env, ORIGIN: origin, RP_ID: 'localhost', PORT: String(port), DB_PATH: db, ALLOWED_CIDRS: '127.0.0.1/32,::1/128', LOG_LEVEL: 'warn' },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  process.on('exit', () => server.kill('SIGTERM'));
  let out = '';
  const setupUrl = await new Promise((res) => server.stdout.on('data', (d) => { out += d; const m = /(http:\/\/localhost:\d+\/#setup=[\w-]+)/.exec(out); if (m) res(m[1]); }));
  await new Promise((r) => setTimeout(r, 400));

  const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH || '/usr/bin/google-chrome', args: ['--no-sandbox'] });
  const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height }, deviceScaleFactor: vp.scale, isMobile: ['mobile', 'small'].includes(vp.name), hasTouch: vp.name !== 'desktop', colorScheme: process.env.SCHEME || 'light', locale: process.env.SCREENS_LOCALE || 'ro-RO' });
  const page = await ctx.newPage();
  page.setDefaultTimeout(20000);
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true } });
  const shot = async (name) => {
    await page.evaluate(() => document.getElementById('toast')?.classList.remove('show'));
    await page.waitForTimeout(350);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    if (overflow > 0) throw new Error(`${vp.name}/${name}: horizontal overflow ${overflow}px`);
    await page.screenshot({ path: path.join(OUT, `${process.env.SCREENS_LOCALE?.startsWith('en') ? 'en-' : ''}${process.env.SCHEME === 'dark' ? 'dark-' : ''}${vp.name}-${name}.png`) });
  };

  await page.goto(setupUrl);
  await shot('01-enroll');
  await page.getByRole('button', { name: L['enroll.create'] }).click();
  await page.locator('output.recovery').waitFor({ timeout: 15000 });
  await shot('01b-recovery-code');
  await page.getByText(L['rc.saved']).click();
  await page.getByRole('button', { name: L['common.continue'] }).click();
  await page.getByText(L['init.step2'].split(':')[0]).waitFor();
  const pws = page.locator('input[type=password]');
  await pws.nth(0).fill(PW);
  await pws.nth(1).fill(PW);
  await shot('02-create-vault');
  await page.getByRole('button', { name: L['init.create'] }).click();
  await page.getByText(L['vault.empty'].split('.')[0]).waitFor({ timeout: 20000 });
  await shot('03-empty');

  await page.locator('.fab:visible, .add-inline:visible').first().click();
  await shot('04-add-dialog');
  await page.getByText(L['add.paste']).click();
  await page.locator('dialog textarea').first().fill(ENTRIES);
  await page.getByRole('button', { name: L['add.import'] }).click();
  await page.waitForFunction(() => document.querySelectorAll('.entry').length === 6, null, { timeout: 20000 });
  await page.waitForTimeout(1200);
  await shot('05-vault');

  await page.locator('.entry').first().getByRole('button', { name: L['vault.edit'] }).click();
  await shot('06-edit-dialog');
  await page.keyboard.press('Escape');

  // password manager
  await page.getByRole('tab', { name: L['tabs.passwords'] }).click();
  const D = () => page.locator('dialog').last();
  for (const [n, u, pw, url] of [['Banca Transilvania', 'andrei.popescu', 'Ascend-Plumbing-Rarity7-Overlying', 'bancatransilvania.ro'], ['Gmail', 'andrei.popescu@gmail.com', 'password123', 'mail.google.com'], ['eMAG', 'andrei@example.com', 'password123', 'emag.ro'], ['GitHub', 'andrei-dev', 'xK9#mQ2$vL7@pR4!zT', 'github.com/login']]) {
    await page.locator('.fab:visible, .add-inline:visible').first().click();
    await D().getByLabel(L['pm.name'], { exact: true }).fill(n);
    await D().getByLabel(L['pm.username']).fill(u);
    await D().locator('input[autocomplete="new-password"]').fill(pw);
    await D().getByLabel(L['pm.urls']).fill(url);
    await D().getByRole('button', { name: L['common.save'] }).click();
    await page.locator('.pw', { hasText: n }).waitFor();
  }
  await shot('12-passwords');
  await page.locator('.fab:visible, .add-inline:visible').first().click();
  await D().getByRole('button', { name: L['gen.title'] }).click();
  await D().locator('input[autocomplete="new-password"]').fill('Ascend-Plumbing-Rarity7-Overlying');
  await D().getByText(L['pm.str4']).waitFor();
  await shot('13-password-generator');
  await page.keyboard.press('Escape');
  await page.locator('.pwmain', { hasText: 'Banca Transilvania' }).click();
  await shot('14-password-item');
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: L['health.button'] }).click();
  await D().getByText(L['health.reused']).first().waitFor();
  await shot('15-password-health');
  await page.keyboard.press('Escape');
  await page.getByRole('tab', { name: L['tabs.codes'] }).click();

  await page.getByRole('button', { name: L['common.settings'] }).click();
  await page.getByText(L['set.activity']).waitFor();
  await page.waitForTimeout(500);
  await shot('07-settings');
  await page.screenshot({ path: path.join(OUT, `${vp.name}-08-settings-full.png`), fullPage: true });

  await page.getByRole('button', { name: L['common.logout'] }).click();
  await page.getByRole('button', { name: L['login.button'] }).waitFor();
  await shot('09-login');
  await page.getByRole('button', { name: L['login.button'] }).click();
  await page.getByRole('button', { name: L['unlock.button'] }).waitFor();
  await shot('10-unlock');
  await page.getByRole('button', { name: L['unlock.forgot'] }).click();
  await page.locator('#help-forgot-password .warn').waitFor();
  await shot('11-help');

  await browser.close();
  server.kill('SIGTERM');
}

for (const vp of VIEWPORTS) {
  if (ONLY && !ONLY.includes(vp.name)) continue;
  await runFor(vp);
  console.log('done', vp.name);
}

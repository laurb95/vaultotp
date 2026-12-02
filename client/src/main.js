import { h, svg, icon, mount, toast, modal, confirmModal, passwordModal, busy, fmtDate, setChildren } from './dom.js';
import { get, post, del, ApiError, setUnauthenticatedHandler } from './api.js';
import * as webauthn from './webauthn.js';
import * as V from './vault.js';
import { DecryptError } from './crypto.js';
import { hotp, counterAt, secondsLeft, ALGORITHMS } from './totp.js';
import { parseAny, toOtpauth } from './otpauth.js';
import { scanFile, startCamera } from './qr.js';
import { viewHelp } from './help.js';
import { t, LANGS, getLang, setLang, locale } from './i18n.js';
import { passwordsList, newLoginDialog, healthDialog, strengthMeter } from './passwords.js';
import { estimate, MASTER_MIN_LENGTH, MASTER_MIN_SCORE } from './strength.js';
import { loginsFromCsv } from './csv.js';
import { generateMasterPassword } from './logins.js';
import { openGenerator, clearGeneratorHistory } from './generator.js';

// ------------------------------------------------------------------ prefs (non-sensitive)
const prefs = (() => {
  const defaults = { autoLockMin: 5, clearClipboard: true, tab: 'codes', hibp: false };
  try {
    return { ...defaults, ...JSON.parse(localStorage.getItem('vaultotp.prefs') || '{}') };
  } catch {
    return defaults;
  }
})();
const savePrefs = () => {
  try { localStorage.setItem('vaultotp.prefs', JSON.stringify(prefs)); } catch { /* ignore */ }
};

// ------------------------------------------------------------------ helpers
function errMsg(e) {
  if (e instanceof DecryptError) return t('err.wrongPassword');
  if (e instanceof ApiError) {
    const k = `err.${e.code}`;
    return t(k) !== k ? t(k) : t('common.serverError', { code: e.code });
  }
  for (const k of [`err.${e?.name}`, `err.${e?.message}`]) if (t(k) !== k) return t(k);
  return e?.message || t('common.unknownError');
}
const report = (e) => toast(errMsg(e), 'error');

const fmtCode = (c) => (c.length === 6 ? `${c.slice(0, 3)} ${c.slice(3)}` : c.length === 8 ? `${c.slice(0, 4)} ${c.slice(4)}` : `${c.slice(0, 3)} ${c.slice(3)}`);

function shell(...children) {
  return h('main', { class: 'shell' }, ...children);
}
function brand(sub) {
  return h('header', { class: 'brand' }, h('div', { class: 'logo', 'aria-hidden': 'true' }, '◆'), h('h1', {}, t('app.name')), sub ? h('p', { class: 'muted' }, sub) : null);
}

/** Re-renders the current screen (used after a language change). Each view sets it. */
let redraw = () => route();

// ------------------------------------------------------------------ maximum-security mode
// Server-enforced: device-bound passkeys only, no PRF unlock. Client-side here:
// shorter auto-lock, lock when the tab is hidden, clipboard always cleared after
// 10 s, 2FA codes hidden until tapped, master password asked before showing or
// copying any saved password. See docs/design/maximum-security-mode.md.
const isStrict = () => !!status.strict;
const STRICT = { autoLockMin: 1, clipboardMs: 10_000, revealMs: 10_000 };
const autoLockMin = () => (isStrict() ? Math.min(prefs.autoLockMin, STRICT.autoLockMin) : prefs.autoLockMin);

// ------------------------------------------------------------------ auto-lock
let lastActivity = Date.now();
['pointerdown', 'keydown', 'scroll', 'touchstart'].forEach((ev) => addEventListener(ev, () => { lastActivity = Date.now(); }, { passive: true }));
setInterval(() => {
  if (V.isUnlocked() && Date.now() - lastActivity > autoLockMin() * 60_000) {
    lockNow(t('lock.auto'));
  }
}, 5000);
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden' && isStrict() && V.isUnlocked()) lockNow(t('lock.hidden'));
});

let ticker = null;
function stopTicker() {
  if (ticker) clearInterval(ticker);
  ticker = null;
}
function lockNow(msg) {
  stopTicker();
  V.lock();
  clearGeneratorHistory();
  document.querySelectorAll('dialog').forEach((d) => d.remove());
  if (msg) toast(msg);
  route();
}

// Leaving the page (navigation, tab discard, back-forward cache): drop the key and
// the decrypted DOM so a restored page never shows secrets.
addEventListener('pagehide', () => {
  if (!V.isUnlocked()) return;
  stopTicker();
  V.lock();
  clearGeneratorHistory();
  document.querySelectorAll('dialog').forEach((d) => d.remove());
  document.getElementById('app')?.replaceChildren();
});
addEventListener('pageshow', (e) => { if (e.persisted) route(); });

setUnauthenticatedHandler(() => {
  stopTicker();
  V.lock();
  clearGeneratorHistory();
  document.querySelectorAll('dialog').forEach((d) => d.remove());
  viewLogin();
});

// ------------------------------------------------------------------ routing
let setupToken = null;
let status = { registration: 'token', entryLimit: 1000, passwordLimit: 1000, hibp: false, links: {} };
const isFreeTier = () => status.entryLimit < 1000;

async function route() {
  redraw = () => route();
  if (!webauthn.supported() || !window.isSecureContext) {
    mount(shell(brand(), h('p', { class: 'error' }, t('err.noWebauthn')), footer()));
    return;
  }
  try {
    status = await get('/api/status');
  } catch (e) {
    mount(shell(brand(), h('p', { class: 'error' }, t('err.serverDown', { msg: errMsg(e) })), footer()));
    return;
  }
  if (setupToken) return viewEnroll();
  if (status.setupRequired) return viewSetupRequired();
  if (!status.authenticated) return viewLogin();
  if (!status.vaultInitialized) return viewInit();
  if (!V.isUnlocked()) return viewUnlock();
  return viewVault();
}

function openHelp(open, onBack = route) {
  stopTicker();
  redraw = () => openHelp(open, onBack);
  viewHelp({ onBack, open, status, footer: () => footer(onBack) });
}

function langSwitch() {
  return h('span', { class: 'lang', role: 'group', 'aria-label': t('common.language') },
    Object.entries(LANGS).map(([code, name]) => h('button', {
      type: 'button',
      class: 'linkbtn inline',
      lang: code,
      'aria-pressed': String(code === getLang()),
      onclick: () => { if (code !== getLang()) { setLang(code); redraw(); } },
    }, name)));
}

function footer(onBack = route) {
  const { source, privacy, terms } = status.links || {};
  const links = [
    h('button', { type: 'button', class: 'linkbtn inline', onclick: () => openHelp(undefined, onBack) }, t('common.help')),
    source && h('a', { href: source, target: '_blank', rel: 'noopener noreferrer' }, t('foot.source')),
    privacy && h('a', { href: privacy, target: '_blank', rel: 'noopener noreferrer' }, t('foot.privacy')),
    terms && h('a', { href: terms, target: '_blank', rel: 'noopener noreferrer' }, t('foot.terms')),
    langSwitch(),
  ].filter(Boolean);
  return h('footer', { class: 'foot' }, links.flatMap((l, i) => (i ? [h('span', { 'aria-hidden': 'true' }, '·'), l] : [l])));
}

// ------------------------------------------------------------------ views: auth
function viewSetupRequired() {
  redraw = viewSetupRequired;
  mount(shell(brand(t('setup.title')),
    h('div', { class: 'card stack' },
      h('p', {}, t('setup.noAccount')),
      h('p', { class: 'muted' }, t('setup.lostLink')),
    ), footer()));
}

function defaultDeviceName() {
  const ua = navigator.userAgent;
  if (/iPhone|iPad/.test(ua)) return 'iPhone / iPad';
  if (/Android/.test(ua)) return 'Android';
  if (/Mac OS X/.test(ua)) return 'Mac';
  if (/Windows/.test(ua)) return 'Windows';
  if (/Linux/.test(ua)) return 'Linux';
  return 'Passkey';
}

/** Generic "name this passkey, then create it" form. register(name) must return the verify response. */
function passkeyForm({ intro, button, onDone, register, extra }) {
  const name = h('input', { type: 'text', value: defaultDeviceName(), maxlength: 64, required: true, autofocus: true });
  const btn = h('button', { type: 'submit', class: 'primary' }, button);
  return h('form', { class: 'card stack', onsubmit: async (e) => {
    e.preventDefault();
    await busy(btn, t('common.waitingPasskey'), async () => {
      try {
        onDone(await register(name.value));
      } catch (err) {
        report(err);
      }
    });
  } },
    intro ? h('p', {}, intro) : null,
    h('label', {}, t('common.deviceName'), name),
    extra || null,
    btn,
  );
}

async function afterAccountCreated(res) {
  if (res.recoveryCode) await viewRecoveryCode(res.recoveryCode);
  route();
}

function viewEnroll() {
  redraw = viewEnroll;
  mount(shell(brand(t('enroll.title')), passkeyForm({
    intro: status.setupRequired ? t('enroll.step1') : t('enroll.withLink'),
    button: t('enroll.create'),
    register: async (name) => {
      const { challengeId, options } = await post('/api/webauthn/register/options', { token: setupToken });
      const response = await webauthn.register(options);
      const res = await post('/api/webauthn/register/verify', { challengeId, response, name });
      setupToken = null;
      toast(t('enroll.done'));
      return res;
    },
    onDone: afterAccountCreated,
  }), footer()));
}

function viewSignup() {
  redraw = viewSignup;
  const { terms, privacy } = status.links || {};
  const accept = terms || privacy ? h('input', { type: 'checkbox', required: true }) : null;
  const link = (href, text) => h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, text);
  mount(shell(brand(t('signup.title')),
    passkeyForm({
      intro: t('signup.intro', { limit: status.entryLimit }),
      button: t('signup.create'),
      extra: accept ? h('label', { class: 'check' }, accept, h('span', {}, t('signup.accept'), ' ',
        terms ? link(terms, t('signup.terms')) : null,
        terms && privacy ? ` ${t('signup.and')} ` : null,
        privacy ? link(privacy, t('signup.privacy')) : null,
      )) : null,
      register: async (name) => {
        const { challengeId, options } = await post('/api/signup/options');
        const response = await webauthn.register(options);
        return post('/api/signup/verify', { challengeId, response, name });
      },
      onDone: afterAccountCreated,
    }),
    h('button', { type: 'button', class: 'linkbtn', onclick: viewLogin }, t('signup.haveAccount')),
    footer(),
  ));
}

function viewRecover() {
  redraw = viewRecover;
  const code = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'characters', placeholder: 'XXXX-XXXX-XXXX-…', required: true });
  mount(shell(brand(t('recover.title')),
    passkeyForm({
      intro: t('recover.intro'),
      button: t('recover.register'),
      extra: h('label', {}, t('recover.code'), code),
      register: async (name) => {
        const { challengeId, options } = await post('/api/recovery/options', { code: code.value });
        const response = await webauthn.register(options);
        const res = await post('/api/recovery/verify', { challengeId, response, name });
        toast(t('recover.done'));
        return res;
      },
      onDone: afterAccountCreated,
    }),
    h('button', { type: 'button', class: 'linkbtn', onclick: viewLogin }, t('recover.backToLogin')),
    footer(),
  ));
}

/** Shows a recovery code once; resolves when the user confirms they saved it. */
function viewRecoveryCode(code) {
  return showSecretOnce(code, { title: 'rc.title', intro: 'rc.intro', warn: 'rc.warn', file: 'rc.file', fileName: 'rc.fileName', label: 'recover.code' });
}

/** Shows an emergency key once. */
function viewEmergencyKey(code) {
  return showSecretOnce(code, { title: 'ek.title', intro: 'ek.intro', warn: 'ek.warn', file: 'ek.file', fileName: 'ek.fileName', label: 'ek.keyLabel' });
}

function showSecretOnce(code, k) {
  return new Promise((resolve) => {
    const render = () => {
      const saved = h('input', { type: 'checkbox' });
      const cont = h('button', { type: 'button', class: 'primary', disabled: true, onclick: resolve }, t('common.continue'));
      saved.addEventListener('change', () => { cont.disabled = !saved.checked; });
      const download = () => {
        const url = URL.createObjectURL(new Blob([t(k.file, { origin: location.origin, code })], { type: 'text/plain' }));
        const a = h('a', { href: url, download: t(k.fileName) });
        document.body.append(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 10_000);
      };
      mount(shell(brand(t(k.title)),
        h('div', { class: 'card stack' },
          h('p', {}, t(k.intro)),
          h('output', { class: 'recovery', 'aria-label': t(k.label) }, code.split('-').map((g, i, all) => h('span', {}, i < all.length - 1 ? `${g}-` : g))),
          h('div', { class: 'tiles' },
            h('button', { type: 'button', class: 'ghost', onclick: () => copy(code, t('rc.copied')) }, t('common.copy')),
            h('button', { type: 'button', class: 'ghost', onclick: download }, t('rc.download')),
          ),
          h('p', { class: 'warn' }, t(k.warn)),
          h('label', { class: 'check' }, saved, h('span', {}, t('rc.saved'))),
          cont,
        ),
        h('footer', { class: 'foot' }, langSwitch())));
    };
    redraw = render;
    render();
  });
}

async function doLogin(btn) {
  await busy(btn, t('common.waitingPasskey'), async () => {
    let prf = null;
    try {
      const { challengeId, options, prfSalt } = await post('/api/webauthn/login/options');
      const r = await webauthn.authenticate(options, prfSalt);
      prf = r.prf;
      const res = await post('/api/webauthn/login/verify', { challengeId, response: r.response });
      if (res.vaultInitialized && res.prfWrappedKey && prf) {
        try {
          await V.unlockWithPrf(prf, res.prfWrappedKey);
          toast(t('login.unlockedPrf'));
        } catch {
          V.lock();
          toast(t('login.prfFailed'), 'error');
        }
      }
      route();
    } catch (e) {
      report(e);
    } finally {
      prf?.fill(0);
    }
  });
}

function viewLogin() {
  redraw = viewLogin;
  const open = status.registration === 'open';
  const btn = h('button', { type: 'button', class: open ? 'ghost big' : 'primary big', autofocus: !open }, t('login.button'));
  btn.addEventListener('click', () => doLogin(btn));
  const card = h('div', { class: 'card stack center' },
    open ? h('button', { type: 'button', class: 'primary big', autofocus: true, onclick: viewSignup }, t('login.createFree')) : null,
    btn,
    h('button', { type: 'button', class: 'linkbtn', onclick: viewRecover }, t('login.lostPasskey')),
  );
  const pitch = open
    ? h('ul', { class: 'pitch' },
      h('li', {}, t('login.pitchFree', { limit: status.entryLimit })),
      h('li', {}, t('login.pitchCrypto')),
      h('li', {}, t('login.pitchPasskey')),
      status.links?.source ? h('li', {}, t('login.pitchOss')) : null)
    : null;
  mount(shell(brand(open ? t('login.subOpen') : t('login.subPrivate')), pitch, card, footer()));
}

/**
 * New master password + confirmation. Policy: ≥ 12 characters and zxcvbn score 4
 * (≥ 10^10 estimated guesses): if the server's database leaks, the master
 * password is the only thing protecting the vault against offline guessing.
 */
/**
 * New master password + confirmation: live strength for both fields, live
 * "matches / does not match", show/hide, and a generator for a strong passphrase
 * (6 random words from the EFF list + a number, ~80 bits, always "very strong").
 */
function passwordPair(autocomplete = 'new-password') {
  const a = h('input', { type: 'password', autocomplete, minlength: MASTER_MIN_LENGTH, required: true, autofocus: true, spellcheck: 'false', autocapitalize: 'none' });
  const b = h('input', { type: 'password', autocomplete, minlength: MASTER_MIN_LENGTH, required: true, spellcheck: 'false', autocapitalize: 'none' });
  const meter = strengthMeter(a);
  const meterB = strengthMeter(b);
  const label = h('small', { class: 'muted' }, t('pw.hint'));
  const match = h('small', { class: 'match', 'aria-live': 'polite' });
  const updateMatch = () => {
    if (!b.value) { match.textContent = ''; match.className = 'match'; return; }
    const same = a.value === b.value;
    match.textContent = same ? `✓ ${t('pw.matches')}` : `✗ ${t('pw.noMatch')}`;
    match.className = `match ${same ? 'ok' : 'error'}`;
  };
  a.addEventListener('input', updateMatch);
  b.addEventListener('input', updateMatch);
  let shown = false;
  const revealBtn = h('button', { type: 'button', class: 'ghost small', 'aria-pressed': 'false' }, icon('eye'), h('span', {}, t('form.show')));
  const setShown = (on) => {
    shown = on;
    a.type = b.type = on ? 'text' : 'password';
    revealBtn.setAttribute('aria-pressed', String(on));
    revealBtn.lastChild.textContent = on ? t('form.hide') : t('form.show');
  };
  revealBtn.addEventListener('click', () => setShown(!shown));
  const genNote = h('p', { class: 'warn small hidden', role: 'status' }, t('pw.generatedNote'));
  const genBtn = h('button', { type: 'button', class: 'ghost small' }, icon('refresh'), h('span', {}, t('pw.generate')));
  genBtn.addEventListener('click', () => {
    const { password } = generateMasterPassword();
    a.value = password;
    b.value = password;
    setShown(true);
    genNote.classList.remove('hidden');
    a.dispatchEvent(new Event('input'));
    b.dispatchEvent(new Event('input'));
    a.focus();
    a.select();
  });
  /** Form rows in order: field, strength, hint, tools, confirmation, its strength, match. */
  const render = (labelA, labelB) => [
    h('label', {}, labelA, a), meter, label,
    h('div', { class: 'row wrap' }, genBtn, revealBtn), genNote,
    h('label', {}, labelB, b), meterB, match,
  ];
  const check = async () => {
    if (a.value.length < MASTER_MIN_LENGTH) throw new Error(t('pw.tooShort'));
    if (a.value !== b.value) throw new Error(t('pw.mismatch'));
    let r;
    try { r = await estimate(a.value); } catch { throw new Error(t('pw.estimatorFailed')); }
    if (r.score < MASTER_MIN_SCORE) throw new Error(t('pw.tooWeak'));
    return a.value;
  };
  return { a, b, meter, label, check, render };
}

function viewInit() {
  redraw = viewInit;
  const pw = passwordPair();
  const btn = h('button', { type: 'submit', class: 'primary' }, t('init.create'));
  const form = h('form', { class: 'card stack', onsubmit: async (e) => {
    e.preventDefault();
    let value;
    try { value = await pw.check(); } catch (err) { return toast(err.message, 'error'); }
    await busy(btn, t('init.deriving'), async () => {
      try {
        await V.initVault(value);
        toast(t('init.done'));
        route();
      } catch (err) {
        report(err);
      }
    });
  } },
    h('p', {}, t('init.step2')),
    h('p', { class: 'warn' }, t('init.warn')),
    ...pw.render(t('common.masterPassword'), t('init.confirm')),
    btn,
  );
  mount(shell(brand(t('init.title')), form, footer()));
}

function viewUnlock() {
  redraw = viewUnlock;
  const input = h('input', { type: 'password', autocomplete: 'current-password', required: true, autofocus: true });
  const btn = h('button', { type: 'submit', class: 'primary' }, t('unlock.button'));
  const form = h('form', { class: 'card stack', onsubmit: async (e) => {
    e.preventDefault();
    await busy(btn, t('unlock.decrypting'), async () => {
      try {
        await V.unlockWithPassword(input.value);
        input.value = '';
        lastActivity = Date.now();
        route();
      } catch (err) {
        V.lock();
        input.select();
        report(err);
      }
    });
  } },
    h('label', {}, t('common.masterPassword'), input),
    btn,
    h('button', { type: 'button', class: 'ghost', onclick: logout }, t('common.logout')),
    h('button', { type: 'button', class: 'linkbtn', onclick: viewEmergencyReset }, t('ek.useButton')),
    h('button', { type: 'button', class: 'linkbtn', onclick: () => openHelp('forgot-password') }, t('unlock.forgot')),
  );
  mount(shell(brand(t('unlock.title')), form, footer()));
}

/** Forgotten master password + emergency key → new master password, no data lost. */
function viewEmergencyReset() {
  redraw = viewEmergencyReset;
  const key = h('textarea', { rows: 2, autocomplete: 'off', spellcheck: 'false', autocapitalize: 'characters', required: true, placeholder: 'XXXX-XXXX-XXXX-…', 'aria-label': t('ek.keyLabel') });
  const pw = passwordPair();
  pw.a.removeAttribute('autofocus');
  key.setAttribute('autofocus', '');
  const btn = h('button', { type: 'submit', class: 'primary' }, t('ek.resetButton'));
  const form = h('form', { class: 'card stack', onsubmit: async (e) => {
    e.preventDefault();
    let value;
    try { value = await pw.check(); } catch (err) { return toast(err.message, 'error'); }
    await busy(btn, t('ek.resetting'), async () => {
      try {
        const next = await V.resetWithEmergencyKey(key.value, value);
        key.value = '';
        toast(t('ek.resetDone'));
        await viewEmergencyKey(next);
        lastActivity = Date.now();
        route();
      } catch (err) {
        V.lock();
        report(err);
      }
    });
  } },
    h('p', {}, t('ek.resetIntro')),
    h('label', {}, t('ek.keyLabel'), key),
    ...pw.render(t('set.pwNew'), t('set.pwNewConfirm')),
    btn,
    h('button', { type: 'button', class: 'linkbtn', onclick: viewUnlock }, t('common.back')),
  );
  mount(shell(brand(t('ek.resetTitle')), form, footer()));
}

async function logout() {
  stopTicker();
  V.lock();
  clearGeneratorHistory();
  try { await post('/api/logout'); } catch { /* ignore */ }
  route();
}

// ------------------------------------------------------------------ view: vault
let clipboardTimer = null;
async function copy(text, msg = t('vault.copied')) {
  try {
    await navigator.clipboard.writeText(text);
    toast(msg);
    clearTimeout(clipboardTimer);
    if (prefs.clearClipboard || isStrict()) {
      clipboardTimer = setTimeout(() => { navigator.clipboard.writeText('').catch(() => {}); }, isStrict() ? STRICT.clipboardMs : 30_000);
    }
  } catch {
    toast(t('err.clipboard'), 'error');
  }
}

const RING_R = 15;
const RING_C = 2 * Math.PI * RING_R;

function ring() {
  const progress = svg('circle', { cx: 18, cy: 18, r: RING_R, class: 'ring-progress', 'stroke-dasharray': RING_C.toFixed(2) });
  const el = svg('svg', { viewBox: '0 0 36 36', class: 'ring', 'aria-hidden': 'true' },
    svg('circle', { cx: 18, cy: 18, r: RING_R, class: 'ring-track' }), progress);
  return { el, progress };
}

const pmEnabled = () => status.passwordLimit > 0;

/**
 * Rollback / tampering warning (docs/design/rollback-protection.md). While shown,
 * every write is refused client-side; the user can export a backup, lock, or
 * explicitly accept the current server state as the new baseline.
 */
function integrityBanner() {
  const ig = V.state.integrity;
  if (ig.ok) return null;
  const lines = ig.problems.map((p) => h('li', {}, t(`integrity.${p.type}`, { n: p.ids?.length ?? 0 })));
  return h('div', { class: 'warn integrity', role: 'alert' },
    h('strong', {}, t('integrity.title')),
    h('p', {}, t('integrity.text')),
    h('ul', {}, ...lines),
    h('div', { class: 'row' },
      h('button', { type: 'button', class: 'ghost small', onclick: () => openHelp('rollback') }, t('integrity.learn')),
      h('button', { type: 'button', class: 'danger small', onclick: async () => {
        if (!(await confirmModal(t('integrity.acceptTitle'), t('integrity.acceptText'), { danger: true, ok: t('integrity.accept') }))) return;
        try { await V.acceptCurrentState(); toast(t('integrity.accepted')); viewVault(); } catch (err) { report(err); }
      } }, t('integrity.accept'))));
}

function viewVault() {
  redraw = viewVault;
  if (!pmEnabled()) prefs.tab = 'codes';
  const onPasswords = () => prefs.tab === 'passwords';
  const search = h('input', { type: 'search', placeholder: t('common.search'), 'aria-label': t('common.search'), autocomplete: 'off', enterkeyhint: 'search' });
  const list = h('ul', { class: 'entries', 'aria-live': 'off' });
  const quota = h('span', { class: 'quota', title: t('vault.quotaTitle') });
  const ctx = { status, prefs, copy, report, limitDialog };
  const renderPasswords = passwordsList(list, ctx, () => render());
  const openAdd = () => {
    if (onPasswords()) {
      if (V.state.logins.length >= status.passwordLimit) return limitDialog('login');
      return newLoginDialog(ctx).then(render);
    }
    return V.state.entries.length >= status.entryLimit ? limitDialog() : addDialog().then(render);
  };
  const tabBtn = (tab, label) => h('button', { type: 'button', role: 'tab', class: 'tab', 'aria-selected': String(prefs.tab === tab), onclick: () => {
    if (prefs.tab === tab) return;
    prefs.tab = tab; savePrefs(); viewVault();
  } }, label);
  const tabs = pmEnabled() ? h('div', { class: 'tabs', role: 'tablist' },
    tabBtn('codes', t('tabs.codes')), tabBtn('passwords', t('tabs.passwords')),
    onPasswords() ? h('button', { type: 'button', class: 'ghost small health', onclick: () => healthDialog(ctx).then(render) }, icon('shield'), h('span', {}, t('health.button'))) : null) : null;
  const iconBtn = (name, label, onclick) => h('button', { class: 'ghost iconbtn', type: 'button', 'aria-label': label, title: label, onclick }, icon(name), h('span', { class: 'lbl' }, label));
  const header = h('header', { class: 'topbar vault-bar' },
    h('div', { class: 'title' }, h('div', { class: 'logo small', 'aria-hidden': 'true' }, '◆'), h('h1', {}, t('app.name')), quota),
    h('div', { class: 'search' }, icon('search'), search),
    h('div', { class: 'actions' },
      h('button', { class: 'primary add-inline', type: 'button', onclick: openAdd }, icon('plus'), h('span', {}, t('common.add'))),
      iconBtn('key', t('gen.toolTitle'), () => openGenerator(ctx)),
      iconBtn('help', t('common.help'), () => openHelp()),
      iconBtn('settings', t('common.settings'), viewSettings),
      iconBtn('lock', t('common.lock'), () => lockNow()),
    ),
  );
  const fab = h('button', { class: 'fab primary', type: 'button', 'aria-label': onPasswords() ? t('pm.addTitle') : t('vault.addAccount'), onclick: openAdd }, icon('plus'));

  const cards = new Map(); // entry -> { codeEl, ring, secEl, counter }
  const nameOf = (e) => e.data.issuer || e.data.label;

  function render() {
    const used = onPasswords() ? V.state.logins.length : V.state.entries.length;
    const limit = onPasswords() ? status.passwordLimit : status.entryLimit;
    quota.textContent = `${used}/${limit}`;
    quota.classList.toggle('full', used >= limit);
    quota.classList.toggle('hidden', limit >= 1000);
    cards.clear();
    if (onPasswords()) {
      list.classList.add('pwlist');
      renderPasswords(search.value);
      return;
    }
    list.classList.remove('pwlist');
    const q = search.value.trim().toLowerCase();
    const coll = getLang();
    const items = V.state.entries
      .filter((e) => !q || (e.data && `${e.data.issuer} ${e.data.label}`.toLowerCase().includes(q)))
      .sort((a, b) => (a.data?.issuer || '').localeCompare(b.data?.issuer || '', coll) || (a.data?.label || '').localeCompare(b.data?.label || '', coll));
    if (!V.state.entries.length) {
      setChildren(list, h('li', { class: 'empty' }, t('vault.empty'),
        isFreeTier() ? h('br') : null, isFreeTier() ? h('small', {}, t('vault.emptyFree', { limit: status.entryLimit })) : null));
      return;
    }
    setChildren(list, ...items.map((e) => {
      if (e.error) {
        return h('li', { class: 'entry broken' }, h('div', {}, h('strong', {}, t('vault.broken')), h('small', { class: 'muted' }, t('vault.brokenSub'))),
          h('button', { class: 'ghost', type: 'button', onclick: async () => {
            if (await confirmModal(t('vault.deleteBrokenTitle'), t('vault.deleteBrokenText'), { danger: true, ok: t('common.delete') })) {
              try { await V.deleteEntry(e); render(); } catch (err) { report(err); }
            }
          } }, t('common.delete')));
      }
      const codeEl = h('button', { class: 'code', type: 'button', 'aria-label': t('vault.copyFor', { name: `${e.data.issuer} ${e.data.label}`.trim() }) }, '··· ···');
      codeEl.addEventListener('click', () => {
        if (isStrict()) {
          // Codes stay hidden on screen; a tap shows the current one briefly and copies it.
          codeEl.dataset.until = String(Date.now() + STRICT.revealMs);
          codeEl.textContent = fmtCode(codeEl.dataset.raw || '');
        }
        copy(codeEl.dataset.raw || '');
        codeEl.classList.remove('flash');
        void codeEl.offsetWidth; // restart animation
        codeEl.classList.add('flash');
      });
      const r = ring();
      const secEl = h('span', { class: 'secs' });
      cards.set(e, { codeEl, ring: r.progress, secEl, counter: -1 });
      return h('li', { class: 'entry' },
        h('div', { class: 'meta' },
          h('strong', { title: nameOf(e) }, nameOf(e)),
          e.data.issuer ? h('small', { class: 'muted', title: e.data.label }, e.data.label) : null,
        ),
        h('button', { class: 'ghost iconbtn edit', type: 'button', 'aria-label': t('vault.editFor', { name: nameOf(e) }), title: t('vault.edit'), onclick: () => editDialog(e).then(render) }, icon('edit')),
        codeEl,
        h('div', { class: 'timer', title: t('vault.secondsLeft') }, r.el, secEl),
      );
    }));
    tick();
  }

  async function tick() {
    const now = Date.now();
    for (const [e, c] of cards) {
      const { period, digits } = e.data;
      const ctr = counterAt(period, now);
      const left = secondsLeft(period, now);
      if (ctr !== c.counter) {
        c.counter = ctr;
        const code = await hotp(e.hmacKey, ctr, digits);
        c.codeEl.dataset.raw = code;
        c.codeEl.dataset.until = '0';
      }
      const shown = !isStrict() || Number(c.codeEl.dataset.until || 0) > now;
      const text = shown ? fmtCode(c.codeEl.dataset.raw) : '••• •••';
      if (c.codeEl.textContent !== text) c.codeEl.textContent = text;
      c.codeEl.classList.toggle('masked', !shown);
      c.ring.style.strokeDashoffset = String((RING_C * (1 - left / period)).toFixed(2));
      c.secEl.textContent = String(left);
      const expiring = left <= 5;
      c.codeEl.classList.toggle('expiring', expiring);
      c.ring.parentNode.classList.toggle('expiring', expiring);
    }
  }

  search.addEventListener('input', render);
  stopTicker();
  ticker = setInterval(() => { if (V.isUnlocked()) tick(); }, 1000);
  mount(h('div', { class: 'vault' }, header, integrityBanner(), tabs, list, fab));
  render();
}

// ------------------------------------------------------------------ dialogs: add / edit
function entryForm(initial, onSave) {
  const issuer = h('input', { type: 'text', value: initial?.issuer || '', maxlength: 100, placeholder: t('form.issuerPh') });
  const label = h('input', { type: 'text', value: initial?.label || '', maxlength: 200, placeholder: t('form.accountPh') });
  const secret = h('input', { type: 'password', value: initial?.secret || '', autocomplete: 'off', spellcheck: 'false', required: true, placeholder: t('form.secretPh') });
  const reveal = h('button', { type: 'button', class: 'ghost small', onclick: () => { secret.type = secret.type === 'password' ? 'text' : 'password'; } }, t('form.show'));
  const algorithm = h('select', {}, Object.keys(ALGORITHMS).map((a) => h('option', { value: a, selected: (initial?.algorithm || 'SHA1') === a }, a)));
  const digits = h('select', {}, [6, 7, 8].map((d) => h('option', { value: String(d), selected: (initial?.digits || 6) === d }, String(d))));
  const period = h('input', { type: 'number', min: 10, max: 300, value: String(initial?.period || 30) });
  const notes = h('textarea', { rows: 2, maxlength: 1000, value: initial?.notes || '' });
  const btn = h('button', { type: 'submit', class: 'primary' }, t('common.save'));
  return h('form', { class: 'stack', onsubmit: async (e) => {
    e.preventDefault();
    await busy(btn, t('common.saving'), () => onSave({
      issuer: issuer.value, label: label.value, secret: secret.value, algorithm: algorithm.value,
      digits: Number(digits.value), period: Number(period.value), notes: notes.value,
    }));
  } },
    h('label', {}, t('form.issuer'), issuer),
    h('label', {}, t('form.account'), label),
    h('label', {}, t('form.secret'), h('div', { class: 'row' }, secret, reveal)),
    h('details', {}, h('summary', {}, t('form.advanced')),
      h('div', { class: 'grid3' }, h('label', {}, t('form.algorithm'), algorithm), h('label', {}, t('form.digits'), digits), h('label', {}, t('form.period'), period)),
      h('label', {}, t('form.notes'), notes)),
    btn,
  );
}

function limitDialog(kind = 'totp') {
  return modal(t('limit.title'), (close) => h('div', { class: 'stack' },
    h('p', {}, kind === 'login' ? t('limit.textPw', { limit: status.passwordLimit }) : t('limit.text', { limit: status.entryLimit })),
    h('p', { class: 'muted' }, t('limit.hint')),
    h('div', { class: 'row end wrap' },
      status.links?.source ? h('a', { class: 'btnlink ghost', href: status.links.source, target: '_blank', rel: 'noopener noreferrer' }, t('limit.selfHost')) : null,
      h('button', { type: 'button', class: 'primary', autofocus: true, onclick: () => close() }, t('limit.ok')),
    )));
}

function importSummary({ added, dup, skipped }, errors) {
  return t('import.result', { added })
    + (dup ? t('import.dup', { n: dup }) : '')
    + (errors ? t('import.errors', { n: errors }) : '')
    + (skipped ? t('import.over', { n: skipped }) : '');
}

async function importText(text, close) {
  const { entries, errors } = parseAny(text);
  if (!entries.length) {
    toast(errors[0] || t('import.none'), 'error');
    return;
  }
  try {
    const r = await V.importMany(entries);
    toast(importSummary(r, errors.length), r.skipped ? 'error' : 'info');
    close(true);
  } catch (e) {
    report(e);
  }
}

function addDialog() {
  return modal(t('add.title'), (close) => {
    let stopCam = null;
    const video = h('video', { class: 'camera hidden', muted: true });
    const camLbl = h('span', {}, t('add.scan'));
    const camBtn = h('button', { type: 'button', class: 'ghost tile' }, icon('camera'), camLbl);
    camBtn.addEventListener('click', async () => {
      if (stopCam) { stopCam(); stopCam = null; video.classList.add('hidden'); camLbl.textContent = t('add.scan'); return; }
      try {
        video.classList.remove('hidden');
        camLbl.textContent = t('add.stopCam');
        stopCam = await startCamera(video, (text) => { stopCam = null; video.classList.add('hidden'); importText(text, close); });
      } catch (e) {
        video.classList.add('hidden');
        camLbl.textContent = t('add.scan');
        toast(t('add.noCamera', { msg: e.message }), 'error');
      }
    });
    const file = h('input', { type: 'file', accept: 'image/*', class: 'hidden' });
    file.addEventListener('change', async () => {
      const f = file.files?.[0];
      file.value = '';
      if (!f) return;
      try {
        const text = await scanFile(f);
        if (!text) return toast(t('add.noQr'), 'error');
        await importText(text, close);
      } catch (e) { toast(t('add.badImage', { msg: e.message }), 'error'); }
    });
    const uri = h('textarea', { rows: 3, placeholder: t('add.uriPh'), spellcheck: 'false' });

    const dlgClose = (v) => { if (stopCam) stopCam(); close(v); };
    return h('div', { class: 'stack' },
      h('div', { class: 'tiles' }, camBtn, h('button', { type: 'button', class: 'ghost tile', onclick: () => file.click() }, icon('image'), h('span', {}, t('add.image'))), file),
      video,
      h('details', {}, h('summary', {}, t('add.paste')),
        h('div', { class: 'stack' }, uri, h('button', { type: 'button', class: 'ghost', onclick: () => importText(uri.value, dlgClose) }, t('add.import')))),
      h('details', { open: true }, h('summary', {}, t('add.manual')),
        entryForm(null, async (data) => {
          try {
            const r = await V.addEntry(data);
            if (r.duplicate) return toast(t('add.exists'), 'error');
            toast(t('add.added'));
            dlgClose(true);
          } catch (e) { report(e); }
        })),
    );
  });
}

function editDialog(entry) {
  return modal(t('edit.title'), (close) => h('div', { class: 'stack' },
    entryForm(entry.data, async (data) => {
      try {
        await V.updateEntry(entry, data);
        toast(t('common.saved'));
        close(true);
      } catch (e) { report(e); }
    }),
    h('div', { class: 'row between' },
      h('button', { type: 'button', class: 'ghost', onclick: () => copy(toOtpauth(entry.data)) }, t('edit.copyUri')),
      h('button', { type: 'button', class: 'danger', onclick: async () => {
        if (!(await confirmModal(t('edit.deleteTitle'), t('edit.deleteText', { name: entry.data.issuer || entry.data.label }), { danger: true, ok: t('common.delete') }))) return;
        try { await V.deleteEntry(entry); toast(t('common.deleted')); close(true); } catch (e) { report(e); }
      } }, t('common.delete')),
    ),
  ));
}

// ------------------------------------------------------------------ maximum security
function strictSection() {
  const on = isStrict();
  const toggle = async () => {
    if (!on && !(await confirmModal(t('strict.enableTitle'), t('strict.enableText'), { ok: t('strict.enable') }))) return;
    if (on && !(await confirmModal(t('strict.disableTitle'), t('strict.disableText'), { danger: true, ok: t('strict.disable') }))) return;
    try {
      const r = await V.withReauth(() => post('/api/account/strict', { enabled: !on }));
      status.strict = r.strict;
      toast(r.strict ? t('strict.enabled') : t('strict.disabled'));
      viewSettings();
    } catch (e) { report(e); }
  };
  return h('section', { class: `card stack strict${on ? ' on' : ''}` },
    h('h2', {}, t('strict.title'), on ? h('span', { class: 'tag ok' }, t('strict.active')) : null),
    h('p', { class: 'muted small' }, t('strict.intro')),
    h('ul', { class: 'small' }, ...['r1', 'r2', 'r3', 'r4', 'r5', 'r6'].map((k) => h('li', {}, t(`strict.${k}`)))),
    h('div', { class: 'row' }, h('button', { type: 'button', class: on ? 'ghost' : 'primary', onclick: toggle }, on ? t('strict.disable') : t('strict.enable')),
      h('button', { type: 'button', class: 'ghost small', onclick: () => openHelp('max-security', viewSettings) }, t('integrity.learn'))));
}

// ------------------------------------------------------------------ view: settings
async function viewSettings() {
  stopTicker();
  redraw = viewSettings;
  const passkeys = h('ul', { class: 'list' });
  const events = h('ul', { class: 'list small' });

  async function loadPasskeys() {
    try {
      const creds = await get('/api/credentials');
      setChildren(passkeys, ...creds.map((c) => h('li', {},
        h('div', {},
          h('strong', {}, c.name), c.current ? h('span', { class: 'tag' }, t('set.current')) : null,
          c.backedUp ? h('span', { class: 'tag' }, t('set.synced')) : null,
          c.deviceBound ? h('span', { class: 'tag ok' }, t('strict.deviceBound')) : null,
          isStrict() && !c.deviceBound ? h('span', { class: 'tag bad' }, t('strict.blockedTag')) : null,
          c.prf ? h('span', { class: 'tag ok' }, t('set.prfTag')) : null,
          h('br'), h('small', { class: 'muted' }, t('set.created', { date: fmtDate(c.createdAt), used: fmtDate(c.lastUsedAt) })),
        ),
        h('div', { class: 'row' },
          c.current && !c.prf && !isStrict() ? h('button', { type: 'button', class: 'ghost small', onclick: enablePrf }, t('set.enablePrf')) : null,
          c.prf ? h('button', { type: 'button', class: 'ghost small', onclick: async () => {
            try { await del(`/api/credentials/${encodeURIComponent(c.id)}/prf`); toast(t('set.prfDisabled')); loadPasskeys(); } catch (e) { report(e); }
          } }, t('set.disablePrf')) : null,
          !c.current ? h('button', { type: 'button', class: 'danger small', onclick: async () => {
            if (!(await confirmModal(t('set.deletePkTitle'), t('set.deletePkText', { name: c.name }), { danger: true, ok: t('common.delete') }))) return;
            try { await V.withReauth(() => del(`/api/credentials/${encodeURIComponent(c.id)}`)); toast(t('set.pkDeleted')); loadPasskeys(); } catch (e) { report(e); }
          } }, t('common.delete')) : null,
        ),
      )));
    } catch (e) { report(e); }
  }

  async function loadEvents() {
    try {
      const list = await get('/api/events');
      setChildren(events, ...list.map((ev) => h('li', { class: ev.type.includes('fail') || ev.type.includes('unknown') ? 'bad' : null },
        h('span', {}, t(`ev.${ev.type}`) === `ev.${ev.type}` ? ev.type : t(`ev.${ev.type}`), ev.detail ? h('span', { class: 'muted' }, ` · ${ev.detail}`) : null),
        h('small', { class: 'muted' }, `${fmtDate(ev.at)} · ${ev.ip || ''}`))));
    } catch (e) { report(e); }
  }

  async function addPasskey(ev) {
    const name = await modal(t('set.newPk'), (close) => {
      const input = h('input', { type: 'text', value: defaultDeviceName(), maxlength: 64, required: true, autofocus: true });
      return h('form', { class: 'stack', onsubmit: (e) => { e.preventDefault(); close(input.value); } },
        h('label', {}, t('common.deviceName'), input), h('button', { type: 'submit', class: 'primary' }, t('common.continue')));
    });
    if (!name) return;
    await busy(ev.target, t('common.waitingPasskey'), async () => {
      try {
        const { challengeId, options } = await V.withReauth(() => post('/api/webauthn/register/options', {}));
        const response = await webauthn.register(options);
        await post('/api/webauthn/register/verify', { challengeId, response, name });
        toast(t('set.pkAdded'));
        loadPasskeys();
      } catch (e) { report(e); }
    });
  }

  async function enablePrf() {
    const pw = await passwordModal(t('set.prfTitle'), t('set.prfText'));
    if (!pw) return;
    try {
      await V.enablePrfUnlock(pw);
      toast(t('set.prfOn'));
      loadPasskeys();
    } catch (e) { report(e); }
  }

  async function regenRecovery() {
    if (!(await confirmModal(t('set.newRcTitle'), t('set.newRcText'), { ok: t('set.generate') }))) return;
    try {
      const { recoveryCode } = await V.withReauth(() => post('/api/account/recovery-code', {}));
      await viewRecoveryCode(recoveryCode);
      viewSettings();
    } catch (e) { report(e); }
  }

  async function deleteAccount() {
    const word = t('set.delAccWord');
    const ok = await modal(t('set.delAccTitle'), (close) => {
      const input = h('input', { type: 'text', autocomplete: 'off', autofocus: true, 'aria-label': t('set.delAccType') });
      const btn = h('button', { type: 'submit', class: 'danger', disabled: true }, t('set.delAccButton'));
      input.addEventListener('input', () => { btn.disabled = input.value.trim().toLocaleUpperCase(locale()) !== word; });
      return h('form', { class: 'stack', onsubmit: (e) => { e.preventDefault(); close(true); } },
        h('p', {}, t('set.delAccText')),
        h('p', { class: 'warn' }, t('set.delAccWarn')),
        h('label', {}, t('set.delAccType'), input),
        h('div', { class: 'row end' }, h('button', { type: 'button', class: 'ghost', onclick: () => close(false) }, t('common.cancel')), btn));
    });
    if (!ok) return;
    try {
      await V.withReauth(() => del('/api/account'));
      stopTicker();
      V.lock();
      toast(t('set.accDeleted'));
      route();
    } catch (e) { report(e); }
  }

  async function setupEmergency() {
    const pw = await passwordModal(t('ek.section'), t('ek.confirmPwText'));
    if (!pw) return;
    try {
      const text = await V.setupEmergencyKey(pw);
      await viewEmergencyKey(text);
      viewSettings();
    } catch (e) { report(e); }
  }

  async function removeEmergency() {
    if (!(await confirmModal(t('ek.removeTitle'), t('ek.removeText'), { danger: true, ok: t('ek.remove') }))) return;
    try { await V.removeEmergencyKey(); toast(t('ek.removed')); viewSettings(); } catch (e) { report(e); }
  }

  const hasEmergency = !!V.state.vault?.emergency;
  const emergencySection = h('section', { class: 'card stack' }, h('h2', {}, t('ek.section')),
    h('p', { class: hasEmergency ? 'ok small' : 'muted small' }, hasEmergency ? t('ek.statusOn') : t('ek.statusOff')),
    h('p', { class: 'muted small' }, t('ek.hint')),
    h('div', { class: 'row wrap' },
      h('button', { type: 'button', class: 'ghost', onclick: setupEmergency }, hasEmergency ? t('ek.replace') : t('ek.generate')),
      hasEmergency ? h('button', { type: 'button', class: 'danger', onclick: removeEmergency }, t('ek.remove')) : null));

  const pwCur = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const pwNew = passwordPair();
  pwNew.a.removeAttribute('autofocus');
  const pwBtn = h('button', { type: 'submit', class: 'primary' }, t('set.changePw'));
  const pwForm = h('form', { class: 'stack', onsubmit: async (e) => {
    e.preventDefault();
    let value;
    try { value = await pwNew.check(); } catch (err) { return toast(err.message, 'error'); }
    if (!(await confirmModal(t('set.changePwTitle'), t('set.changePwText'), { ok: t('common.continue') }))) return;
    await busy(pwBtn, t('set.reencrypting'), async () => {
      try {
        const r = await V.changePassword(pwCur.value, value);
        pwCur.value = ''; pwNew.a.value = ''; pwNew.b.value = '';
        toast(r.emergencyCleared ? t('ek.clearedAfterChange') : t('set.pwChanged'), r.emergencyCleared ? 'error' : 'info');
        viewSettings();
      } catch (err) { report(err); }
    });
  } },
    h('label', {}, t('set.pwCurrent'), pwCur),
    ...pwNew.render(t('set.pwNew'), t('set.pwNewConfirm')),
    pwBtn,
  );

  const importFile = h('input', { type: 'file', accept: '.json,.txt,.csv,application/json,text/plain,text/csv', class: 'hidden' });
  importFile.addEventListener('change', async () => {
    const f = importFile.files?.[0];
    importFile.value = '';
    if (!f) return;
    try {
      const text = await f.text();
      let parsed = null;
      try { parsed = JSON.parse(text); } catch { /* not JSON */ }
      let result;
      const csv = !parsed && /(^|\n)[^\n]*password/i.test(text.split('\n')[0]) ? loginsFromCsv(text) : null;
      if (parsed?.format === 'vaultotp-backup') {
        const pw = await passwordModal(t('set.importBackupTitle'), t('set.importBackupText'));
        if (!pw) return;
        result = await V.readBackup(parsed, pw);
      } else if (csv?.recognized) {
        if (!pmEnabled()) return toast(t('pm.disabled'), 'error');
        if (!(await confirmModal(t('csv.title'), t('csv.text', { n: csv.logins.length }), { ok: t('add.import') }))) return;
        result = { entries: csv.logins.map((l) => ({ ...l, type: 'login' })), errors: [] };
        if (csv.withTotp) toast(t('csv.totpSkipped', { n: csv.withTotp }));
      } else {
        result = parseAny(text);
      }
      const { added, dup, skipped } = await V.importMany(result.entries);
      toast(t('set.importResult', { added, dup, err: result.errors.length }) + (skipped ? t('set.importOver', { n: skipped }) : ''), skipped ? 'error' : 'info');
    } catch (e) { report(e); }
  });

  const autoLock = h('select', {}, [1, 2, 5, 10, 15].map((m) => h('option', { value: String(m), selected: prefs.autoLockMin === m }, `${m} min`)));
  autoLock.addEventListener('change', () => { prefs.autoLockMin = Number(autoLock.value); savePrefs(); });
  const clearClip = h('input', { type: 'checkbox', checked: prefs.clearClipboard });
  clearClip.addEventListener('change', () => { prefs.clearClipboard = clearClip.checked; savePrefs(); });
  const hibpBox = h('input', { type: 'checkbox', checked: prefs.hibp });
  hibpBox.addEventListener('change', () => { prefs.hibp = hibpBox.checked; savePrefs(); });
  const langSel = h('select', { 'aria-label': t('common.language') }, Object.entries(LANGS).map(([code, name]) => h('option', { value: code, selected: code === getLang() }, name)));
  langSel.addEventListener('change', () => { setLang(langSel.value); viewSettings(); });

  mount(h('div', { class: 'settings' },
    h('header', { class: 'topbar' },
      h('button', { type: 'button', class: 'ghost iconbtn', 'aria-label': t('common.back'), title: t('common.back'), onclick: () => route() }, icon('back'), h('span', { class: 'lbl' }, t('common.back'))),
      h('h1', {}, t('set.title')),
      h('span', { class: 'spacer' }),
      h('button', { type: 'button', class: 'ghost iconbtn', 'aria-label': t('common.logout'), title: t('common.logout'), onclick: logout }, icon('logout'), h('span', { class: 'lbl' }, t('common.logout'))),
    ),
    h('div', { class: 'settings-grid' },
    h('section', { class: 'card stack wide' }, h('h2', {}, t('set.passkeys')), passkeys,
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'ghost', onclick: addPasskey }, t('set.addPk'))),
      h('p', { class: 'muted small' }, status.registration === 'token' ? t('set.pkHintPrivate') : t('set.pkHint'))),
    h('section', { class: 'card stack' }, h('h2', {}, t('set.masterPw')), pwForm),
    emergencySection,
    strictSection(),
    h('section', { class: 'card stack' }, h('h2', {}, t('set.backup')),
      h('p', { class: 'muted small' }, t('set.backupHint')),
      h('div', { class: 'row wrap' },
        h('button', { type: 'button', class: 'ghost', onclick: async () => {
          try {
            const data = await V.exportBackup();
            const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
            const a = h('a', { href: url, download: `vaultotp-backup-${new Date().toISOString().slice(0, 10)}.json` });
            document.body.append(a); a.click(); a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 10_000);
          } catch (e) { report(e); }
        } }, t('set.export')),
        h('button', { type: 'button', class: 'ghost', onclick: () => importFile.click() }, t('set.importBtn')),
        importFile,
      )),
    h('section', { class: 'card stack' }, h('h2', {}, t('set.preferences')),
      h('label', { class: 'setting' }, h('span', {}, t('common.language')), langSel),
      h('label', { class: 'setting' }, h('span', {}, t('set.autoLock'), isStrict() ? h('small', { class: 'muted' }, ` · ${t('strict.autoLockCapped')}`) : null), autoLock),
      h('label', { class: 'setting' }, h('span', {}, t('set.clearClip')), clearClip),
      status.hibp && pmEnabled() ? h('label', { class: 'setting' }, h('span', {}, t('set.hibp'), h('br'), h('small', { class: 'muted' }, t('set.hibpHint'))), hibpBox) : null),
    h('section', { class: 'card stack' }, h('h2', {}, t('set.account')),
      isFreeTier() ? h('p', { class: 'muted small' }, t('set.freePlan', { used: V.state.entries.length, limit: status.entryLimit })) : null,
      pmEnabled() && status.passwordLimit < 1000 ? h('p', { class: 'muted small' }, t('set.freePlanPw', { used: V.state.logins.length, limit: status.passwordLimit })) : null,
      h('div', { class: 'row wrap' },
        h('button', { type: 'button', class: 'ghost', onclick: regenRecovery }, t('set.newRc')),
        h('button', { type: 'button', class: 'danger', onclick: deleteAccount }, t('set.deleteAcc')),
      ),
      h('p', { class: 'muted small' }, t('set.accHint'))),
    h('section', { class: 'card stack wide' }, h('h2', {}, t('set.activity')), events),
    footer(viewSettings),
    ),
  ));
  loadPasskeys();
  loadEvents();
}

// ------------------------------------------------------------------ boot
(function boot() {
  const m = /^#setup=([A-Za-z0-9_-]{16,128})$/.exec(location.hash);
  if (m) {
    setupToken = m[1];
    history.replaceState(null, '', location.pathname); // drop the token from the URL bar/history
  }
  route();
})();

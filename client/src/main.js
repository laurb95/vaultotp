import { h, svg, icon, mount, toast, modal, confirmModal, passwordModal, busy, fmtDate } from './dom.js';
import { get, post, del, ApiError, setUnauthenticatedHandler } from './api.js';
import * as webauthn from './webauthn.js';
import * as V from './vault.js';
import { DecryptError } from './crypto.js';
import { hotp, counterAt, secondsLeft, ALGORITHMS } from './totp.js';
import { parseAny, toOtpauth } from './otpauth.js';
import { scanFile, startCamera } from './qr.js';

// ------------------------------------------------------------------ prefs (non-sensitive)
const prefs = (() => {
  const defaults = { autoLockMin: 5, clearClipboard: true };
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
const ERRORS = {
  unauthenticated: 'Sesiunea a expirat. Autentifică-te din nou.',
  entry_limit: 'Ai atins limita de coduri a contului gratuit.',
  invalid_recovery_code: 'Cod de recuperare invalid.',
  registration_closed: 'Înregistrarea conturilor noi este închisă pe acest server.',
  signups_full: 'Nu mai acceptăm conturi noi momentan. Încearcă mai târziu.',
  passkey_limit: 'Ai atins numărul maxim de passkey-uri pentru cont.',
  invalid_token: 'Link de înrolare invalid sau expirat.',
  verification_failed: 'Verificarea passkey-ului a eșuat.',
  unknown_credential: 'Passkey necunoscut pentru acest server.',
  invalid_challenge: 'Cererea a expirat. Încearcă din nou.',
  last_credential: 'Nu poți șterge ultimul passkey.',
  conflict: 'Datele s-au schimbat pe alt dispozitiv. Reîncarcă.',
  rate_limited: 'Prea multe încercări. Așteaptă un minut.',
  prf_unsupported: 'Acest passkey nu suportă extensia PRF (deblocare fără parolă).',
  NotAllowedError: 'Operațiune anulată sau expirată.',
  InvalidStateError: 'Acest passkey este deja înregistrat.',
};
function errMsg(e) {
  if (e instanceof DecryptError) return 'Parolă master greșită.';
  if (e instanceof ApiError) return ERRORS[e.code] || `Eroare server: ${e.code}`;
  return ERRORS[e?.name] || ERRORS[e?.message] || e?.message || 'Eroare necunoscută';
}
const report = (e) => toast(errMsg(e), 'error');

const fmtCode = (c) => (c.length === 6 ? `${c.slice(0, 3)} ${c.slice(3)}` : c.length === 8 ? `${c.slice(0, 4)} ${c.slice(4)}` : `${c.slice(0, 3)} ${c.slice(3)}`);

function shell(...children) {
  return h('main', { class: 'shell' }, ...children);
}
function brand(sub) {
  return h('header', { class: 'brand' }, h('div', { class: 'logo', 'aria-hidden': 'true' }, '◆'), h('h1', {}, 'VaultOTP'), sub ? h('p', { class: 'muted' }, sub) : null);
}

// ------------------------------------------------------------------ auto-lock
let lastActivity = Date.now();
['pointerdown', 'keydown', 'scroll', 'touchstart'].forEach((ev) => addEventListener(ev, () => { lastActivity = Date.now(); }, { passive: true }));
setInterval(() => {
  if (V.isUnlocked() && Date.now() - lastActivity > prefs.autoLockMin * 60_000) {
    lockNow('Blocat automat după inactivitate.');
  }
}, 5000);

let ticker = null;
function stopTicker() {
  if (ticker) clearInterval(ticker);
  ticker = null;
}
function lockNow(msg) {
  stopTicker();
  V.lock();
  document.querySelectorAll('dialog').forEach((d) => d.remove());
  if (msg) toast(msg);
  route();
}

setUnauthenticatedHandler(() => {
  stopTicker();
  V.lock();
  document.querySelectorAll('dialog').forEach((d) => d.remove());
  viewLogin();
});

// ------------------------------------------------------------------ routing
let setupToken = null;
let status = { registration: 'token', entryLimit: 1000, links: {} };
const isFreeTier = () => status.entryLimit < 1000;

async function route() {
  if (!webauthn.supported() || !window.isSecureContext) {
    mount(shell(brand(), h('p', { class: 'error' }, 'Browserul nu suportă passkey-uri sau conexiunea nu este HTTPS.')));
    return;
  }
  try {
    status = await get('/api/status');
  } catch (e) {
    mount(shell(brand(), h('p', { class: 'error' }, `Server indisponibil: ${errMsg(e)}`)));
    return;
  }
  if (setupToken) return viewEnroll();
  if (status.setupRequired) return viewSetupRequired();
  if (!status.authenticated) return viewLogin();
  if (!status.vaultInitialized) return viewInit();
  if (!V.isUnlocked()) return viewUnlock();
  return viewVault();
}

function footer() {
  const { source, privacy, terms } = status.links || {};
  const links = [
    source && h('a', { href: source, target: '_blank', rel: 'noopener noreferrer' }, 'Cod sursă (open-source)'),
    privacy && h('a', { href: privacy, target: '_blank', rel: 'noopener noreferrer' }, 'Confidențialitate'),
    terms && h('a', { href: terms, target: '_blank', rel: 'noopener noreferrer' }, 'Termeni'),
  ].filter(Boolean);
  if (!links.length) return null;
  return h('footer', { class: 'foot' }, links.flatMap((l, i) => (i ? [h('span', { 'aria-hidden': 'true' }, '·'), l] : [l])));
}

// ------------------------------------------------------------------ views: auth
function viewSetupRequired() {
  mount(shell(brand('Configurare inițială'),
    h('div', { class: 'card stack' },
      h('p', {}, 'Nu există niciun cont. Deschide link-ul de configurare afișat în consola serverului la pornire.'),
      h('p', { class: 'muted' }, 'Ai pierdut link-ul? Repornește serverul sau rulează: npm run enroll-token'),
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
    await busy(btn, 'Se așteaptă passkey-ul…', async () => {
      try {
        onDone(await register(name.value));
      } catch (err) {
        report(err);
      }
    });
  } },
    intro ? h('p', {}, intro) : null,
    h('label', {}, 'Nume dispozitiv', name),
    extra || null,
    btn,
  );
}

async function afterAccountCreated(res) {
  if (res.recoveryCode) await viewRecoveryCode(res.recoveryCode);
  route();
}

function viewEnroll() {
  mount(shell(brand('Înrolare passkey'), passkeyForm({
    intro: status.setupRequired
      ? 'Pasul 1 din 2: înregistrează un passkey (Touch ID, Windows Hello, telefon sau cheie de securitate).'
      : 'Înregistrează un passkey nou folosind link-ul de înrolare.',
    button: 'Creează passkey',
    register: async (name) => {
      const { challengeId, options } = await post('/api/webauthn/register/options', { token: setupToken });
      const response = await webauthn.register(options);
      const res = await post('/api/webauthn/register/verify', { challengeId, response, name });
      setupToken = null;
      toast('Passkey înregistrat.');
      return res;
    },
    onDone: afterAccountCreated,
  }), footer()));
}

function viewSignup() {
  const terms = status.links?.terms || status.links?.privacy;
  const accept = terms ? h('input', { type: 'checkbox', required: true }) : null;
  mount(shell(brand('Cont gratuit'),
    passkeyForm({
      intro: `Fără email, fără parolă trimisă la server. Contul se creează cu un passkey; gratuit până la ${status.entryLimit} coduri.`,
      button: 'Creează cont cu passkey',
      extra: accept ? h('label', { class: 'check' }, accept, h('span', {}, 'Accept ',
        status.links.terms ? h('a', { href: status.links.terms, target: '_blank', rel: 'noopener noreferrer' }, 'termenii') : null,
        status.links.terms && status.links.privacy ? ' și ' : null,
        status.links.privacy ? h('a', { href: status.links.privacy, target: '_blank', rel: 'noopener noreferrer' }, 'politica de confidențialitate') : null,
      )) : null,
      register: async (name) => {
        const { challengeId, options } = await post('/api/signup/options');
        const response = await webauthn.register(options);
        return post('/api/signup/verify', { challengeId, response, name });
      },
      onDone: afterAccountCreated,
    }),
    h('button', { type: 'button', class: 'linkbtn', onclick: viewLogin }, 'Am deja cont'),
    footer(),
  ));
}

function viewRecover() {
  const code = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'characters', placeholder: 'XXXX-XXXX-XXXX-…', required: true });
  mount(shell(brand('Recuperare cont'),
    passkeyForm({
      intro: 'Ai pierdut toate passkey-urile? Introdu codul de recuperare primit la crearea contului și înregistrează un passkey nou. Vei avea nevoie în continuare de parola master.',
      button: 'Înregistrează passkey nou',
      extra: h('label', {}, 'Cod de recuperare', code),
      register: async (name) => {
        const { challengeId, options } = await post('/api/recovery/options', { code: code.value });
        const response = await webauthn.register(options);
        const res = await post('/api/recovery/verify', { challengeId, response, name });
        toast('Passkey nou înregistrat. Codul de recuperare a fost schimbat.');
        return res;
      },
      onDone: afterAccountCreated,
    }),
    h('button', { type: 'button', class: 'linkbtn', onclick: viewLogin }, 'Înapoi la autentificare'),
    footer(),
  ));
}

/** Shows a recovery code once; resolves when the user confirms they saved it. */
function viewRecoveryCode(code) {
  return new Promise((resolve) => {
    const saved = h('input', { type: 'checkbox' });
    const cont = h('button', { type: 'button', class: 'primary', disabled: true, onclick: resolve }, 'Continuă');
    saved.addEventListener('change', () => { cont.disabled = !saved.checked; });
    const download = () => {
      const url = URL.createObjectURL(new Blob([`VaultOTP — cod de recuperare\n${location.origin}\n\n${code}\n\nPăstrează-l offline, separat de parola master.\n`], { type: 'text/plain' }));
      const a = h('a', { href: url, download: 'vaultotp-cod-recuperare.txt' });
      document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
    };
    mount(shell(brand('Codul de recuperare'),
      h('div', { class: 'card stack' },
        h('p', {}, 'Dacă pierzi toate passkey-urile, acest cod îți permite să înregistrezi unul nou. Este afișat o singură dată.'),
        h('output', { class: 'recovery', 'aria-label': 'Cod de recuperare' }, code.split('-').map((g, i, all) => h('span', {}, i < all.length - 1 ? `${g}-` : g))),
        h('div', { class: 'tiles' },
          h('button', { type: 'button', class: 'ghost', onclick: () => copy(code, 'Cod copiat.') }, 'Copiază'),
          h('button', { type: 'button', class: 'ghost', onclick: download }, 'Descarcă .txt'),
        ),
        h('p', { class: 'warn' }, 'Codul NU poate decripta seiful: pentru asta ai nevoie de parola master. Păstrează-le separat.'),
        h('label', { class: 'check' }, saved, h('span', {}, 'Am salvat codul într-un loc sigur')),
        cont,
      )));
  });
}

async function doLogin(btn) {
  await busy(btn, 'Se așteaptă passkey-ul…', async () => {
    let prf = null;
    try {
      const { challengeId, options, prfSalt } = await post('/api/webauthn/login/options');
      const r = await webauthn.authenticate(options, prfSalt);
      prf = r.prf;
      const res = await post('/api/webauthn/login/verify', { challengeId, response: r.response });
      if (res.vaultInitialized && res.prfWrappedKey && prf) {
        try {
          await V.unlockWithPrf(prf, res.prfWrappedKey);
          toast('Deblocat cu passkey.');
        } catch {
          V.lock();
          toast('Deblocarea cu passkey a eșuat; folosește parola master.', 'error');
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
  const open = status.registration === 'open';
  const btn = h('button', { type: 'button', class: open ? 'ghost big' : 'primary big', autofocus: !open }, 'Autentificare cu passkey');
  btn.addEventListener('click', () => doLogin(btn));
  const card = h('div', { class: 'card stack center' },
    open ? h('button', { type: 'button', class: 'primary big', autofocus: true, onclick: viewSignup }, 'Creează cont gratuit') : null,
    btn,
    h('button', { type: 'button', class: 'linkbtn', onclick: viewRecover }, 'Am pierdut passkey-ul'),
  );
  const pitch = open
    ? h('ul', { class: 'pitch' },
      h('li', {}, `Gratuit până la ${status.entryLimit} coduri 2FA`),
      h('li', {}, 'Criptare în browser — serverul nu vede secretele'),
      h('li', {}, 'Fără parole: intri cu passkey (amprentă, Face ID, cheie)'),
      status.links?.source ? h('li', {}, 'Open-source: îl poți găzdui singur, nelimitat') : null)
    : null;
  mount(shell(brand(open ? 'Autentificator 2FA, criptat end-to-end' : 'Acces cu passkey'), pitch, card, footer()));
}

function strength(pw) {
  let score = 0;
  if (pw.length >= 12) score++;
  if (pw.length >= 16) score++;
  if (pw.length >= 20) score++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
  if (/\d/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  return Math.min(4, Math.floor(score * 4 / 6));
}

function passwordPair(autocomplete = 'new-password') {
  const a = h('input', { type: 'password', autocomplete, minlength: 12, required: true, autofocus: true });
  const b = h('input', { type: 'password', autocomplete, minlength: 12, required: true });
  const meter = h('div', { class: 'meter' }, h('span'));
  const label = h('small', { class: 'muted' }, 'Minimum 12 caractere. Recomandat: o frază de 4–5 cuvinte.');
  a.addEventListener('input', () => {
    const s = strength(a.value);
    meter.firstChild.style.width = `${(s / 4) * 100}%`;
    meter.dataset.level = String(s);
  });
  const check = () => {
    if (a.value.length < 12) throw new Error('Parola trebuie să aibă minimum 12 caractere.');
    if (a.value !== b.value) throw new Error('Parolele nu coincid.');
    return a.value;
  };
  return { a, b, meter, label, check };
}

function viewInit() {
  const pw = passwordPair();
  const btn = h('button', { type: 'submit', class: 'primary' }, 'Creează seiful');
  const form = h('form', { class: 'card stack', onsubmit: async (e) => {
    e.preventDefault();
    let value;
    try { value = pw.check(); } catch (err) { return toast(err.message, 'error'); }
    await busy(btn, 'Se derivă cheia (Argon2id)…', async () => {
      try {
        await V.initVault(value);
        toast('Seif creat.');
        route();
      } catch (err) {
        report(err);
      }
    });
  } },
    h('p', {}, 'Pasul 2 din 2: alege parola master. Ea criptează seiful în browser și nu ajunge niciodată pe server.'),
    h('p', { class: 'warn' }, 'Dacă uiți parola master, datele NU pot fi recuperate. Nici de administrator.'),
    h('label', {}, 'Parola master', pw.a), pw.meter, pw.label,
    h('label', {}, 'Confirmă parola', pw.b),
    btn,
  );
  mount(shell(brand('Creare seif'), form));
}

function viewUnlock() {
  const input = h('input', { type: 'password', autocomplete: 'current-password', required: true, autofocus: true });
  const btn = h('button', { type: 'submit', class: 'primary' }, 'Deblochează');
  const form = h('form', { class: 'card stack', onsubmit: async (e) => {
    e.preventDefault();
    await busy(btn, 'Se decriptează…', async () => {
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
    h('label', {}, 'Parola master', input),
    btn,
    h('button', { type: 'button', class: 'ghost', onclick: logout }, 'Deconectare'),
  );
  mount(shell(brand('Seif blocat'), form));
}

async function logout() {
  stopTicker();
  V.lock();
  try { await post('/api/logout'); } catch { /* ignore */ }
  route();
}

// ------------------------------------------------------------------ view: vault
let clipboardTimer = null;
async function copy(text, msg = 'Cod copiat.') {
  try {
    await navigator.clipboard.writeText(text);
    toast(msg);
    clearTimeout(clipboardTimer);
    if (prefs.clearClipboard) {
      clipboardTimer = setTimeout(() => { navigator.clipboard.writeText('').catch(() => {}); }, 30_000);
    }
  } catch {
    toast('Nu am putut copia în clipboard.', 'error');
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

function viewVault() {
  const search = h('input', { type: 'search', placeholder: 'Caută…', 'aria-label': 'Caută', autocomplete: 'off', enterkeyhint: 'search' });
  const list = h('ul', { class: 'entries', 'aria-live': 'off' });
  const quota = h('span', { class: 'quota', title: 'Coduri folosite din limita contului' });
  const openAdd = () => (V.state.entries.length >= status.entryLimit ? limitDialog() : addDialog().then(render));
  const header = h('header', { class: 'topbar vault-bar' },
    h('div', { class: 'title' }, h('div', { class: 'logo small', 'aria-hidden': 'true' }, '◆'), h('h1', {}, 'VaultOTP'), isFreeTier() ? quota : null),
    h('div', { class: 'search' }, icon('search'), search),
    h('div', { class: 'actions' },
      h('button', { class: 'primary add-inline', type: 'button', onclick: openAdd }, icon('plus'), h('span', {}, 'Adaugă')),
      h('button', { class: 'ghost iconbtn', type: 'button', 'aria-label': 'Setări', title: 'Setări', onclick: viewSettings }, icon('settings'), h('span', { class: 'lbl' }, 'Setări')),
      h('button', { class: 'ghost iconbtn', type: 'button', 'aria-label': 'Blochează', title: 'Blochează', onclick: () => lockNow() }, icon('lock'), h('span', { class: 'lbl' }, 'Blochează')),
    ),
  );
  const fab = h('button', { class: 'fab primary', type: 'button', 'aria-label': 'Adaugă cont', onclick: openAdd }, icon('plus'));

  const cards = new Map(); // entry -> { codeEl, barEl, secEl, counter }

  function render() {
    const used = V.state.entries.length;
    quota.textContent = `${used}/${status.entryLimit}`;
    quota.classList.toggle('full', used >= status.entryLimit);
    const q = search.value.trim().toLowerCase();
    cards.clear();
    const items = V.state.entries
      .filter((e) => !q || (e.data && `${e.data.issuer} ${e.data.label}`.toLowerCase().includes(q)))
      .sort((a, b) => (a.data?.issuer || '').localeCompare(b.data?.issuer || '', 'ro') || (a.data?.label || '').localeCompare(b.data?.label || '', 'ro'));
    if (!V.state.entries.length) {
      list.replaceChildren(h('li', { class: 'empty' }, 'Niciun cont încă. Apasă „+” pentru a scana un cod QR sau a introduce un secret.',
        isFreeTier() ? h('br') : null, isFreeTier() ? h('small', {}, `Contul gratuit include ${status.entryLimit} coduri.`) : null));
      return;
    }
    list.replaceChildren(...items.map((e) => {
      if (e.error) {
        return h('li', { class: 'entry broken' }, h('div', {}, h('strong', {}, 'Intrare ilizibilă'), h('small', { class: 'muted' }, ' (nu poate fi decriptată)')),
          h('button', { class: 'ghost', type: 'button', onclick: async () => {
            if (await confirmModal('Șterge intrarea', 'Ștergi definitiv această intrare coruptă?', { danger: true, ok: 'Șterge' })) {
              try { await V.deleteEntry(e); render(); } catch (err) { report(err); }
            }
          } }, 'Șterge'));
      }
      const codeEl = h('button', { class: 'code', type: 'button', 'aria-label': `Copiază codul pentru ${e.data.issuer} ${e.data.label}` }, '··· ···');
      codeEl.addEventListener('click', () => {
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
          h('strong', { title: e.data.issuer || e.data.label }, e.data.issuer || e.data.label),
          e.data.issuer ? h('small', { class: 'muted', title: e.data.label }, e.data.label) : null,
        ),
        h('button', { class: 'ghost iconbtn edit', type: 'button', 'aria-label': `Editează ${e.data.issuer || e.data.label}`, title: 'Editează', onclick: () => editDialog(e).then(render) }, icon('edit')),
        codeEl,
        h('div', { class: 'timer', title: 'Secunde rămase' }, r.el, secEl),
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
        c.codeEl.textContent = fmtCode(code);
      }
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
  mount(h('div', { class: 'vault' }, header, list, fab));
  render();
}

// ------------------------------------------------------------------ dialogs: add / edit
function entryForm(initial, onSave) {
  const issuer = h('input', { type: 'text', value: initial?.issuer || '', maxlength: 100, placeholder: 'ex. GitHub' });
  const label = h('input', { type: 'text', value: initial?.label || '', maxlength: 200, placeholder: 'ex. nume@exemplu.ro' });
  const secret = h('input', { type: 'password', value: initial?.secret || '', autocomplete: 'off', spellcheck: 'false', required: true, placeholder: 'Secret Base32' });
  const reveal = h('button', { type: 'button', class: 'ghost small', onclick: () => { secret.type = secret.type === 'password' ? 'text' : 'password'; } }, 'Arată');
  const algorithm = h('select', {}, Object.keys(ALGORITHMS).map((a) => h('option', { value: a, selected: (initial?.algorithm || 'SHA1') === a }, a)));
  const digits = h('select', {}, [6, 7, 8].map((d) => h('option', { value: String(d), selected: (initial?.digits || 6) === d }, String(d))));
  const period = h('input', { type: 'number', min: 10, max: 300, value: String(initial?.period || 30) });
  const notes = h('textarea', { rows: 2, maxlength: 1000, value: initial?.notes || '' });
  const btn = h('button', { type: 'submit', class: 'primary' }, 'Salvează');
  return h('form', { class: 'stack', onsubmit: async (e) => {
    e.preventDefault();
    await busy(btn, 'Se salvează…', () => onSave({
      issuer: issuer.value, label: label.value, secret: secret.value, algorithm: algorithm.value,
      digits: Number(digits.value), period: Number(period.value), notes: notes.value,
    }));
  } },
    h('label', {}, 'Emitent', issuer),
    h('label', {}, 'Cont', label),
    h('label', {}, 'Secret', h('div', { class: 'row' }, secret, reveal)),
    h('details', {}, h('summary', {}, 'Avansat'),
      h('div', { class: 'grid3' }, h('label', {}, 'Algoritm', algorithm), h('label', {}, 'Cifre', digits), h('label', {}, 'Perioadă (s)', period)),
      h('label', {}, 'Notițe', notes)),
    btn,
  );
}

function limitDialog() {
  return modal('Limită atinsă', (close) => h('div', { class: 'stack' },
    h('p', {}, `Contul gratuit include ${status.entryLimit} coduri 2FA și le folosești pe toate.`),
    h('p', { class: 'muted' }, 'Poți șterge un cod pe care nu-l mai folosești sau poți găzdui aplicația pe serverul tău, fără limită.'),
    h('div', { class: 'row end wrap' },
      status.links?.source ? h('a', { class: 'btnlink ghost', href: status.links.source, target: '_blank', rel: 'noopener noreferrer' }, 'Găzduiește singur (open-source)') : null,
      h('button', { type: 'button', class: 'primary', autofocus: true, onclick: () => close() }, 'Am înțeles'),
    )));
}

async function importText(text, close) {
  const { entries, errors } = parseAny(text);
  if (!entries.length) {
    toast(errors[0] || 'Nu am găsit niciun cont valid.', 'error');
    return;
  }
  try {
    const { added, dup, skipped } = await V.importMany(entries);
    toast(`Adăugate: ${added}${dup ? `, duplicate ignorate: ${dup}` : ''}${errors.length ? `, erori: ${errors.length}` : ''}${skipped ? `, peste limită: ${skipped}` : ''}`, skipped ? 'error' : 'info');
    close(true);
  } catch (e) {
    report(e);
  }
}

function addDialog() {
  return modal('Adaugă cont', (close) => {
    let stopCam = null;
    const video = h('video', { class: 'camera hidden', muted: true });
    const camLbl = h('span', {}, 'Scanează cu camera');
    const camBtn = h('button', { type: 'button', class: 'ghost tile' }, icon('camera'), camLbl);
    camBtn.addEventListener('click', async () => {
      if (stopCam) { stopCam(); stopCam = null; video.classList.add('hidden'); camLbl.textContent = 'Scanează cu camera'; return; }
      try {
        video.classList.remove('hidden');
        camLbl.textContent = 'Oprește camera';
        stopCam = await startCamera(video, (text) => { stopCam = null; video.classList.add('hidden'); importText(text, close); });
      } catch (e) {
        video.classList.add('hidden');
        camLbl.textContent = 'Scanează cu camera';
        toast(`Camera nu este disponibilă: ${e.message}`, 'error');
      }
    });
    const file = h('input', { type: 'file', accept: 'image/*', class: 'hidden' });
    file.addEventListener('change', async () => {
      const f = file.files?.[0];
      file.value = '';
      if (!f) return;
      try {
        const text = await scanFile(f);
        if (!text) return toast('Nu am găsit niciun cod QR în imagine.', 'error');
        await importText(text, close);
      } catch (e) { toast(`Imagine ilizibilă: ${e.message}`, 'error'); }
    });
    const uri = h('textarea', { rows: 3, placeholder: 'otpauth://totp/… sau otpauth-migration://… (export Google Authenticator). Un URI pe linie.', spellcheck: 'false' });

    const dlgClose = (v) => { if (stopCam) stopCam(); close(v); };
    return h('div', { class: 'stack' },
      h('div', { class: 'tiles' }, camBtn, h('button', { type: 'button', class: 'ghost tile', onclick: () => file.click() }, icon('image'), h('span', {}, 'Încarcă imagine QR')), file),
      video,
      h('details', {}, h('summary', {}, 'Lipește URI'),
        h('div', { class: 'stack' }, uri, h('button', { type: 'button', class: 'ghost', onclick: () => importText(uri.value, dlgClose) }, 'Importă'))),
      h('details', { open: true }, h('summary', {}, 'Introducere manuală'),
        entryForm(null, async (data) => {
          try {
            const r = await V.addEntry(data);
            if (r.duplicate) return toast('Contul există deja.', 'error');
            toast('Cont adăugat.');
            dlgClose(true);
          } catch (e) { report(e); }
        })),
    );
  });
}

function editDialog(entry) {
  return modal('Editează cont', (close) => h('div', { class: 'stack' },
    entryForm(entry.data, async (data) => {
      try {
        await V.updateEntry(entry, data);
        toast('Salvat.');
        close(true);
      } catch (e) { report(e); }
    }),
    h('div', { class: 'row between' },
      h('button', { type: 'button', class: 'ghost', onclick: () => copy(toOtpauth(entry.data)) }, 'Copiază URI otpauth'),
      h('button', { type: 'button', class: 'danger', onclick: async () => {
        if (!(await confirmModal('Șterge contul', `Ștergi „${entry.data.issuer || entry.data.label}”? Asigură-te că ai dezactivat 2FA sau ai altă metodă de acces.`, { danger: true, ok: 'Șterge' }))) return;
        try { await V.deleteEntry(entry); toast('Șters.'); close(true); } catch (e) { report(e); }
      } }, 'Șterge'),
    ),
  ));
}

// ------------------------------------------------------------------ view: settings
const EVENT_LABELS = {
  login: 'Autentificare',
  login_unknown_credential: 'Passkey necunoscut',
  assertion_failed: 'Verificare passkey eșuată',
  passkey_added: 'Passkey adăugat',
  passkey_enrolled_with_token: 'Passkey înrolat cu token',
  passkey_register_failed: 'Înregistrare passkey eșuată',
  passkey_removed: 'Passkey șters',
  prf_unlock_enabled: 'Deblocare cu passkey activată',
  prf_unlock_disabled: 'Deblocare cu passkey dezactivată',
  vault_initialized: 'Seif creat',
  master_password_changed: 'Parolă master schimbată',
  entry_added: 'Cont adăugat',
  entry_deleted: 'Cont șters',
  enroll_token_issued: 'Token de înrolare emis',
};

async function viewSettings() {
  stopTicker();
  const passkeys = h('ul', { class: 'list' });
  const events = h('ul', { class: 'list small' });

  async function loadPasskeys() {
    try {
      const creds = await get('/api/credentials');
      passkeys.replaceChildren(...creds.map((c) => h('li', {},
        h('div', {},
          h('strong', {}, c.name), c.current ? h('span', { class: 'tag' }, 'sesiunea curentă') : null,
          c.backedUp ? h('span', { class: 'tag' }, 'sincronizat') : null,
          c.prf ? h('span', { class: 'tag ok' }, 'deblocare cu passkey') : null,
          h('br'), h('small', { class: 'muted' }, `Creat: ${fmtDate(c.createdAt)} · Ultima utilizare: ${fmtDate(c.lastUsedAt)}`),
        ),
        h('div', { class: 'row' },
          c.current && !c.prf ? h('button', { type: 'button', class: 'ghost small', onclick: enablePrf }, 'Activează deblocare cu passkey') : null,
          c.prf ? h('button', { type: 'button', class: 'ghost small', onclick: async () => {
            try { await del(`/api/credentials/${encodeURIComponent(c.id)}/prf`); toast('Deblocarea cu passkey a fost dezactivată.'); loadPasskeys(); } catch (e) { report(e); }
          } }, 'Dezactivează deblocarea') : null,
          !c.current ? h('button', { type: 'button', class: 'danger small', onclick: async () => {
            if (!(await confirmModal('Șterge passkey', `Ștergi passkey-ul „${c.name}”? Sesiunile lui vor fi închise.`, { danger: true, ok: 'Șterge' }))) return;
            try { await V.withReauth(() => del(`/api/credentials/${encodeURIComponent(c.id)}`)); toast('Passkey șters.'); loadPasskeys(); } catch (e) { report(e); }
          } }, 'Șterge') : null,
        ),
      )));
    } catch (e) { report(e); }
  }

  async function loadEvents() {
    try {
      const list = await get('/api/events');
      events.replaceChildren(...list.map((ev) => h('li', { class: ev.type.includes('fail') || ev.type.includes('unknown') ? 'bad' : null },
        h('span', {}, EVENT_LABELS[ev.type] || ev.type, ev.detail ? h('span', { class: 'muted' }, ` · ${ev.detail}`) : null),
        h('small', { class: 'muted' }, `${fmtDate(ev.at)} · ${ev.ip || ''}`))));
    } catch (e) { report(e); }
  }

  async function addPasskey(ev) {
    const name = await modal('Passkey nou', (close) => {
      const input = h('input', { type: 'text', value: defaultDeviceName(), maxlength: 64, required: true, autofocus: true });
      return h('form', { class: 'stack', onsubmit: (e) => { e.preventDefault(); close(input.value); } },
        h('label', {}, 'Nume dispozitiv', input), h('button', { type: 'submit', class: 'primary' }, 'Continuă'));
    });
    if (!name) return;
    await busy(ev.target, 'Se așteaptă passkey-ul…', async () => {
      try {
        const { challengeId, options } = await V.withReauth(() => post('/api/webauthn/register/options', {}));
        const response = await webauthn.register(options);
        await post('/api/webauthn/register/verify', { challengeId, response, name });
        toast('Passkey adăugat.');
        loadPasskeys();
      } catch (e) { report(e); }
    });
  }

  async function enablePrf() {
    const pw = await passwordModal('Deblocare cu passkey', 'Confirmă parola master, apoi atinge passkey-ul. Seiful se va putea debloca doar cu acest passkey, fără parolă.');
    if (!pw) return;
    try {
      await V.enablePrfUnlock(pw);
      toast('Deblocarea cu passkey este activă pe acest passkey.');
      loadPasskeys();
    } catch (e) { report(e); }
  }

  async function regenRecovery() {
    if (!(await confirmModal('Cod de recuperare nou', 'Codul vechi nu va mai funcționa. Continui?', { ok: 'Generează' }))) return;
    try {
      const { recoveryCode } = await V.withReauth(() => post('/api/account/recovery-code', {}));
      await viewRecoveryCode(recoveryCode);
      viewSettings();
    } catch (e) { report(e); }
  }

  async function deleteAccount() {
    const ok = await modal('Șterge contul', (close) => {
      const input = h('input', { type: 'text', autocomplete: 'off', autofocus: true, 'aria-label': 'Scrie ȘTERGE pentru confirmare' });
      const btn = h('button', { type: 'submit', class: 'danger', disabled: true }, 'Șterge definitiv');
      input.addEventListener('input', () => { btn.disabled = input.value.trim().toUpperCase() !== 'ȘTERGE'; });
      return h('form', { class: 'stack', onsubmit: (e) => { e.preventDefault(); close(true); } },
        h('p', {}, 'Toate codurile 2FA, passkey-urile și istoricul vor fi șterse de pe server. Acțiunea nu poate fi anulată.'),
        h('p', { class: 'warn' }, 'Asigură-te că ai mutat sau dezactivat 2FA pe conturile tale înainte, altfel poți pierde accesul la ele.'),
        h('label', {}, 'Scrie ȘTERGE pentru confirmare', input),
        h('div', { class: 'row end' }, h('button', { type: 'button', class: 'ghost', onclick: () => close(false) }, 'Anulează'), btn));
    });
    if (!ok) return;
    try {
      await V.withReauth(() => del('/api/account'));
      stopTicker();
      V.lock();
      toast('Contul a fost șters.');
      route();
    } catch (e) { report(e); }
  }

  const pwCur = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const pwNew = passwordPair();
  pwNew.a.removeAttribute('autofocus');
  const pwBtn = h('button', { type: 'submit', class: 'primary' }, 'Schimbă parola și rotește cheia');
  const pwForm = h('form', { class: 'stack', onsubmit: async (e) => {
    e.preventDefault();
    let value;
    try { value = pwNew.check(); } catch (err) { return toast(err.message, 'error'); }
    if (!(await confirmModal('Schimbă parola master', 'Toate intrările vor fi recriptate cu o cheie nouă. Celelalte sesiuni vor fi deconectate, iar deblocarea cu passkey trebuie reactivată.', { ok: 'Continuă' }))) return;
    await busy(pwBtn, 'Se recriptează…', async () => {
      try {
        await V.changePassword(pwCur.value, value);
        pwCur.value = ''; pwNew.a.value = ''; pwNew.b.value = '';
        toast('Parola master a fost schimbată.');
        loadPasskeys();
      } catch (err) { report(err); }
    });
  } },
    h('label', {}, 'Parola curentă', pwCur),
    h('label', {}, 'Parola nouă', pwNew.a), pwNew.meter, pwNew.label,
    h('label', {}, 'Confirmă parola nouă', pwNew.b),
    pwBtn,
  );

  const importFile = h('input', { type: 'file', accept: '.json,.txt,application/json,text/plain', class: 'hidden' });
  importFile.addEventListener('change', async () => {
    const f = importFile.files?.[0];
    importFile.value = '';
    if (!f) return;
    try {
      const text = await f.text();
      let parsed = null;
      try { parsed = JSON.parse(text); } catch { /* not JSON */ }
      let result;
      if (parsed?.format === 'vaultotp-backup') {
        const pw = await passwordModal('Import backup', 'Introdu parola master care era activă când a fost creat backup-ul.');
        if (!pw) return;
        result = await V.readBackup(parsed, pw);
      } else {
        result = parseAny(text);
      }
      const { added, dup, skipped } = await V.importMany(result.entries);
      toast(`Importate: ${added}, duplicate: ${dup}, erori: ${result.errors.length}${skipped ? `, peste limita contului: ${skipped}` : ''}`, skipped ? 'error' : 'info');
    } catch (e) { report(e); }
  });

  const autoLock = h('select', {}, [1, 2, 5, 10, 15].map((m) => h('option', { value: String(m), selected: prefs.autoLockMin === m }, `${m} min`)));
  autoLock.addEventListener('change', () => { prefs.autoLockMin = Number(autoLock.value); savePrefs(); });
  const clearClip = h('input', { type: 'checkbox', checked: prefs.clearClipboard });
  clearClip.addEventListener('change', () => { prefs.clearClipboard = clearClip.checked; savePrefs(); });

  mount(h('div', { class: 'settings' },
    h('header', { class: 'topbar' },
      h('button', { type: 'button', class: 'ghost iconbtn', 'aria-label': 'Înapoi', title: 'Înapoi', onclick: () => route() }, icon('back'), h('span', { class: 'lbl' }, 'Înapoi')),
      h('h1', {}, 'Setări'),
      h('span', { class: 'spacer' }),
      h('button', { type: 'button', class: 'ghost iconbtn', 'aria-label': 'Deconectare', title: 'Deconectare', onclick: logout }, icon('logout'), h('span', { class: 'lbl' }, 'Deconectare')),
    ),
    h('div', { class: 'settings-grid' },
    h('section', { class: 'card stack wide' }, h('h2', {}, 'Passkey-uri'), passkeys,
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'ghost', onclick: addPasskey }, '+ Adaugă passkey')),
      h('p', { class: 'muted small' }, 'Recomandat: cel puțin două passkey-uri (ex. telefon + cheie hardware). Recuperare: npm run enroll-token pe server.')),
    h('section', { class: 'card stack' }, h('h2', {}, 'Parola master'), pwForm),
    h('section', { class: 'card stack' }, h('h2', {}, 'Backup'),
      h('p', { class: 'muted small' }, 'Backup-ul este criptat și se deschide doar cu parola master de la momentul exportului.'),
      h('div', { class: 'row wrap' },
        h('button', { type: 'button', class: 'ghost', onclick: async () => {
          try {
            const data = await V.exportBackup();
            const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
            const a = h('a', { href: url, download: `vaultotp-backup-${new Date().toISOString().slice(0, 10)}.json` });
            document.body.append(a); a.click(); a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 10_000);
          } catch (e) { report(e); }
        } }, 'Export criptat'),
        h('button', { type: 'button', class: 'ghost', onclick: () => importFile.click() }, 'Importă (backup / listă otpauth)'),
        importFile,
      )),
    h('section', { class: 'card stack' }, h('h2', {}, 'Securitate'),
      h('label', { class: 'setting' }, h('span', {}, 'Blocare automată după'), autoLock),
      h('label', { class: 'setting' }, h('span', {}, 'Golește clipboard-ul după 30 s'), clearClip)),
    h('section', { class: 'card stack' }, h('h2', {}, 'Cont'),
      isFreeTier() ? h('p', { class: 'muted small' }, `Plan gratuit: ${V.state.entries.length} din ${status.entryLimit} coduri folosite.`) : null,
      h('div', { class: 'row wrap' },
        h('button', { type: 'button', class: 'ghost', onclick: regenRecovery }, 'Cod de recuperare nou'),
        h('button', { type: 'button', class: 'danger', onclick: deleteAccount }, 'Șterge contul'),
      ),
      h('p', { class: 'muted small' }, 'Codul nou îl invalidează pe cel vechi. Ștergerea contului elimină definitiv passkey-urile, codurile și istoricul de pe server.')),
    h('section', { class: 'card stack wide' }, h('h2', {}, 'Activitate recentă'), events),
    footer(),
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

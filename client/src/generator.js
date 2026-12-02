// Password generator (LastPass-style): random passwords with "easy to say",
// "easy to read" and "all characters" presets, or EFF passphrases. Used as a
// standalone tool (vault toolbar) and inside the login form. Everything happens
// in the browser with crypto.getRandomValues; nothing is sent anywhere.
import { h, icon, modal, setChildren } from './dom.js';
import { t } from './i18n.js';
import { generatePassword, generatePassphrase } from './logins.js';
import { strengthMeter } from './passwords.js';

// Session-only history of passwords the user copied or used (never stored, cleared on lock).
const HISTORY_MAX = 10;
let history = [];
export const clearGeneratorHistory = () => { history = []; };
const remember = (password) => {
  history = [{ password, at: Date.now() }, ...history.filter((x) => x.password !== password)].slice(0, HISTORY_MAX);
};

const DEFAULTS = {
  mode: 'password',
  length: 20,
  preset: 'all', // 'say' | 'read' | 'all'
  upper: true, lower: true, digits: true, symbols: true,
  words: 5, separator: '-', capitalize: true, number: true,
};
// The last settings are kept for the session, like a real tool would.
let saved = { ...DEFAULTS };

/**
 * @param {{ onUse?: (pw: string) => void, copy: (text: string, msg?: string) => Promise<void> }} opts
 */
export function generatorPanel({ onUse, copy }) {
  const state = { ...saved };
  const out = h('input', { type: 'text', class: 'genout', readonly: true, spellcheck: 'false', autocomplete: 'off', 'aria-label': t('gen.result'), 'data-lpignore': 'true', 'data-1p-ignore': true });
  const bits = h('small', { class: 'muted' });
  const meter = strengthMeter(out);

  const regenerate = () => {
    saved = { ...state };
    try {
      const r = state.mode === 'password'
        ? generatePassword({ ...state, digits: state.preset === 'say' ? false : state.digits, symbols: state.preset === 'say' ? false : state.symbols, avoidAmbiguous: state.preset === 'read' })
        : generatePassphrase(state);
      out.value = r.password;
      bits.textContent = t('gen.bits', { bits: r.bits });
    } catch (e) {
      out.value = '';
      bits.textContent = e.message;
    }
    out.dispatchEvent(new Event('input'));
  };

  // ---- controls
  const checks = {};
  const opt = (key, label) => {
    const c = h('input', { type: 'checkbox', checked: state[key] });
    c.addEventListener('change', () => { state[key] = c.checked; regenerate(); });
    checks[key] = c;
    return h('label', { class: 'check' }, c, h('span', {}, label));
  };
  const range = (key, min, max, label) => {
    const num = h('input', { type: 'number', min, max, value: String(state[key]), class: 'rangenum', 'aria-label': label });
    const r = h('input', { type: 'range', min, max, value: String(state[key]), 'aria-label': label });
    const set = (v) => {
      const n = Math.min(max, Math.max(min, Math.floor(Number(v) || min)));
      state[key] = n;
      r.value = String(n);
      num.value = String(n);
      regenerate();
    };
    r.addEventListener('input', () => set(r.value));
    num.addEventListener('change', () => set(num.value));
    return h('label', { class: 'setting' }, h('span', {}, label), h('span', { class: 'row' }, r, num));
  };
  const syncPreset = () => {
    const say = state.preset === 'say';
    for (const k of ['digits', 'symbols']) {
      checks[k].disabled = say;
      checks[k].checked = say ? false : state[k];
    }
  };
  const preset = (value, label, hint) => {
    const r = h('input', { type: 'radio', name: presetName, value, checked: state.preset === value });
    r.addEventListener('change', () => { if (r.checked) { state.preset = value; syncPreset(); regenerate(); } });
    return h('label', { class: 'check', title: hint }, r, h('span', {}, label, h('small', { class: 'muted' }, ` · ${hint}`)));
  };
  const presetName = `preset-${crypto.randomUUID()}`; // radios share one name per panel
  const presets = h('div', { class: 'stack tight', role: 'radiogroup', 'aria-label': t('gen.presets') });
  const pwOpts = h('div', { class: 'stack' },
    range('length', 8, 99, t('gen.length')),
    presets,
    h('div', { class: 'grid2' }, opt('upper', 'A–Z'), opt('lower', 'a–z'), opt('digits', '0–9'), opt('symbols', '!@#$')));
  presets.append(preset('say', t('gen.say'), t('gen.sayHint')), preset('read', t('gen.read'), t('gen.readHint')), preset('all', t('gen.all'), t('gen.allHint')));
  syncPreset();

  const sep = h('select', { 'aria-label': t('gen.separator') },
    ...[['-', '-'], [' ', t('gen.space')], ['.', '.'], ['_', '_'], ['', t('gen.none')]].map(([v, l]) => h('option', { value: v, selected: v === state.separator }, l)));
  sep.addEventListener('change', () => { state.separator = sep.value; regenerate(); });
  const ppOpts = h('div', { class: 'stack' },
    range('words', 3, 12, t('gen.words')),
    h('label', { class: 'setting' }, h('span', {}, t('gen.separator')), sep),
    h('div', { class: 'grid2' }, opt('capitalize', t('gen.capitalize')), opt('number', t('gen.number'))));

  const modeBtn = (mode, label) => {
    const b = h('button', { type: 'button', class: 'seg', 'aria-pressed': String(state.mode === mode) }, label);
    b.addEventListener('click', () => {
      state.mode = mode;
      for (const x of b.parentNode.children) x.setAttribute('aria-pressed', String(x === b));
      pwOpts.classList.toggle('hidden', mode !== 'password');
      ppOpts.classList.toggle('hidden', mode !== 'passphrase');
      regenerate();
    });
    return b;
  };
  pwOpts.classList.toggle('hidden', state.mode !== 'password');
  ppOpts.classList.toggle('hidden', state.mode !== 'passphrase');

  // ---- history (this session only)
  const histList = h('ul', { class: 'genhist' });
  const histBox = h('details', { class: 'genhistbox' }, h('summary', {}, t('gen.history')), h('p', { class: 'muted small' }, t('gen.historyNote')), histList);
  const renderHistory = () => {
    histBox.classList.toggle('hidden', history.length === 0);
    setChildren(histList, ...history.map((x) => h('li', {},
      h('code', {}, x.password),
      h('button', { type: 'button', class: 'ghost small', 'aria-label': t('gen.copy'), title: t('gen.copy'), onclick: () => copy(x.password, t('gen.copied')) }, icon('copy')))));
  };

  const doCopy = async () => {
    if (!out.value) return;
    await copy(out.value, t('gen.copied'));
    remember(out.value);
    renderHistory();
  };
  regenerate();
  renderHistory();
  return h('div', { class: 'gen stack' },
    h('div', { class: 'segs', role: 'group', 'aria-label': t('gen.type') }, modeBtn('password', t('gen.password')), modeBtn('passphrase', t('gen.passphrase'))),
    h('div', { class: 'genrow' }, out,
      h('button', { type: 'button', class: 'ghost iconbtn', 'aria-label': t('gen.again'), title: t('gen.again'), onclick: regenerate }, icon('refresh')),
      h('button', { type: 'button', class: 'ghost iconbtn', 'aria-label': t('gen.copy'), title: t('gen.copy'), onclick: doCopy }, icon('copy'))),
    meter, bits, pwOpts, ppOpts,
    h('div', { class: 'row wrap' },
      h('button', { type: 'button', class: onUse ? 'ghost' : 'primary', onclick: doCopy }, icon('copy'), h('span', {}, t('gen.copy'))),
      onUse ? h('button', { type: 'button', class: 'primary', onclick: () => { if (!out.value) return; remember(out.value); onUse(out.value); } }, t('gen.use')) : null),
    histBox,
  );
}

/** Standalone generator dialog (vault toolbar). */
export function openGenerator(ctx) {
  return modal(t('gen.toolTitle'), () => generatorPanel({ copy: ctx.copy }));
}

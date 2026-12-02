// Password manager UI (logins). Data model and crypto live in logins.js / vault.js.
import { h, icon, modal, confirmModal, passwordModal, toast, busy, fmtDate, setChildren } from './dom.js';
import { t } from './i18n.js';
import * as V from './vault.js';
import { hostOf, LOGIN_LIMITS } from './logins.js';
import { generatorPanel } from './generator.js';
import { estimate, preload } from './strength.js';
import { pwnedCount } from './hibp.js';

const ONE_YEAR = 365 * 86_400_000;

/**
 * @typedef {{ status: object, prefs: object, copy: (text: string, msg?: string) => Promise<void>,
 *   report: (e: unknown) => void, limitDialog: (kind: string) => void }} Ctx
 */

// ------------------------------------------------------------------ re-prompt
// Items marked "reprompt" need the master password again before their password
// is shown or copied. One confirmation covers one open dialog / one action.
async function confirmMaster(ctx) {
  const pw = await passwordModal(t('pm.repromptTitle'), t('pm.repromptText'));
  if (!pw) return false;
  if (await V.verifyMasterPassword(pw)) return true;
  toast(t('err.wrongPassword'), 'error');
  return false;
}

async function guard(entry, ctx, unlocked) {
  // Maximum-security mode: every saved password needs the master password again.
  if ((!entry.data.reprompt && !ctx?.status?.strict) || unlocked?.value) return true;
  const ok = await confirmMaster(ctx);
  if (ok && unlocked) unlocked.value = true;
  return ok;
}

// ------------------------------------------------------------------ strength / breach UI
const LEVELS = ['pm.str0', 'pm.str1', 'pm.str2', 'pm.str3', 'pm.str4'];

/** Live strength meter for an input (zxcvbn, debounced). */
export function strengthMeter(input, userInputs = () => []) {
  const bar = h('span');
  const meter = h('div', { class: 'meter' }, bar);
  const label = h('small', { class: 'muted' });
  let seq = 0;
  let timer;
  const update = () => {
    clearTimeout(timer);
    timer = setTimeout(async () => {
      const my = ++seq;
      const v = input.value;
      if (!v) { bar.style.width = '0'; meter.dataset.level = '0'; label.textContent = ''; return; }
      try {
        const r = await estimate(v, userInputs());
        if (my !== seq) return;
        bar.style.width = `${((r.score + 1) / 5) * 100}%`;
        meter.dataset.level = String(r.score);
        label.textContent = t(LEVELS[r.score]);
      } catch { /* estimator unavailable: leave empty */ }
    }, 150);
  };
  input.addEventListener('input', update);
  input.addEventListener('focus', preload, { once: true });
  update();
  return h('div', { class: 'strength' }, meter, label);
}

function breachButton(input, ctx) {
  if (!ctx.status.hibp || !ctx.prefs.hibp) return null;
  const out = h('small', { class: 'muted', 'aria-live': 'polite' });
  const btn = h('button', { type: 'button', class: 'ghost small' }, icon('shield'), h('span', {}, t('pm.checkBreach')));
  btn.addEventListener('click', () => busy(btn, t('pm.checking'), async () => {
    if (!input.value) return;
    try {
      const n = await pwnedCount(input.value);
      out.textContent = n ? t('pm.pwned', { n: n.toLocaleString() }) : t('pm.notPwned');
      out.className = n ? 'error small' : 'ok small';
    } catch {
      out.textContent = t('pm.hibpError');
      out.className = 'error small';
    }
  }));
  return h('div', { class: 'row wrap' }, btn, out);
}

// ------------------------------------------------------------------ generator
// ------------------------------------------------------------------ form
function loginForm(initial, onSave, ctx) {
  const name = h('input', { type: 'text', value: initial?.name || '', maxlength: LOGIN_LIMITS.name, placeholder: t('pm.namePh'), autocomplete: 'off' });
  const username = h('input', { type: 'text', value: initial?.username || '', maxlength: LOGIN_LIMITS.username, autocomplete: 'off', spellcheck: 'false', autocapitalize: 'none' });
  const password = h('input', { type: 'password', value: initial?.password || '', maxlength: LOGIN_LIMITS.password, autocomplete: 'new-password', spellcheck: 'false', 'data-1p-ignore': true, 'data-lpignore': 'true' });
  const reveal = h('button', { type: 'button', class: 'ghost small', 'aria-label': t('form.show'), title: t('form.show'), onclick: () => { password.type = password.type === 'password' ? 'text' : 'password'; } }, icon('eye'));
  const urls = h('textarea', { rows: 2, placeholder: 'https://…', spellcheck: 'false', value: (initial?.urls || []).join('\n') });
  const notes = h('textarea', { rows: 3, maxlength: LOGIN_LIMITS.notes, value: initial?.notes || '' });
  const reprompt = h('input', { type: 'checkbox', checked: !!initial?.reprompt });
  const genSlot = h('div');
  const genBtn = h('button', { type: 'button', class: 'ghost small' }, icon('refresh'), h('span', {}, t('gen.title')));
  genBtn.addEventListener('click', () => {
    if (genSlot.firstChild) { genSlot.replaceChildren(); return; }
    setChildren(genSlot, generatorPanel({ copy: ctx.copy, onUse: (pw) => {
      password.value = pw;
      password.type = 'text';
      password.dispatchEvent(new Event('input'));
      genSlot.replaceChildren();
    } }));
  });
  const btn = h('button', { type: 'submit', class: 'primary' }, t('common.save'));
  return h('form', { class: 'stack', autocomplete: 'off', onsubmit: async (e) => {
    e.preventDefault();
    await busy(btn, t('common.saving'), () => onSave({
      name: name.value, username: username.value, password: password.value,
      urls: urls.value, notes: notes.value, reprompt: reprompt.checked,
    }));
  } },
    h('label', {}, t('pm.name'), name),
    h('label', {}, t('pm.username'), username),
    h('label', {}, t('pm.password'), h('div', { class: 'row' }, password, reveal)),
    strengthMeter(password, () => [username.value, name.value]),
    h('div', { class: 'row wrap' }, genBtn, breachButton(password, ctx)),
    genSlot,
    h('label', {}, t('pm.urls'), urls),
    h('label', {}, t('form.notes'), notes),
    h('label', { class: 'check' }, reprompt, h('span', {}, t('pm.reprompt'))),
    btn,
  );
}

// ------------------------------------------------------------------ dialogs
export function newLoginDialog(ctx) {
  return modal(t('pm.addTitle'), (close) => loginForm(null, async (data) => {
    try {
      const r = await V.addLogin(data);
      if (r.duplicate) return toast(t('pm.exists'), 'error');
      toast(t('pm.added'));
      close(true);
    } catch (e) {
      if (e?.code === 'password_limit') { close(false); ctx.limitDialog('login'); return; }
      ctx.report(e);
    }
  }, ctx));
}

function field(label, value, { secret = false, copyText, onReveal, mono = false } = {}) {
  const shown = h('span', { class: `fieldval${mono ? ' mono' : ''}` }, secret ? '••••••••••••' : value || '—');
  let visible = !secret;
  const actions = [];
  if (secret) {
    const eye = h('button', { type: 'button', class: 'ghost iconbtn small', 'aria-label': t('form.show'), title: t('form.show') }, icon('eye'));
    eye.addEventListener('click', async () => {
      if (!visible && onReveal && !(await onReveal())) return;
      visible = !visible;
      shown.textContent = visible ? value : '••••••••••••';
      eye.setAttribute('aria-pressed', String(visible));
    });
    actions.push(eye);
  }
  if (copyText && value) actions.push(h('button', { type: 'button', class: 'ghost iconbtn small', 'aria-label': `${t('common.copy')}: ${label}`, title: t('common.copy'), onclick: copyText }, icon('copy')));
  return h('div', { class: 'field' }, h('div', { class: 'fieldlabel' }, label), h('div', { class: 'fieldrow' }, shown, h('span', { class: 'row' }, actions)));
}

export function loginDialog(entry, ctx) {
  const unlocked = { value: false };
  return modal(entry.data.name, (close) => {
    const body = h('div', { class: 'stack' });
    const show = () => {
      const d = entry.data;
      const copyPw = async () => { if (await guard(entry, ctx, unlocked)) ctx.copy(d.password, t('pm.pwCopied')); };
      setChildren(body, 
        field(t('pm.username'), d.username, { copyText: () => ctx.copy(d.username, t('pm.userCopied')) }),
        field(t('pm.password'), d.password, { secret: true, mono: true, copyText: copyPw, onReveal: () => guard(entry, ctx, unlocked) }),
        ...d.urls.map((u) => h('div', { class: 'field' }, h('div', { class: 'fieldlabel' }, t('pm.url')),
          h('div', { class: 'fieldrow' }, h('a', { href: u, target: '_blank', rel: 'noopener noreferrer', class: 'fieldval' }, u),
            h('button', { type: 'button', class: 'ghost iconbtn small', 'aria-label': t('common.copy'), onclick: () => ctx.copy(u, t('pm.urlCopied')) }, icon('copy'))))),
        d.notes ? h('div', { class: 'field' }, h('div', { class: 'fieldlabel' }, t('form.notes')), h('p', { class: 'notes' }, d.notes)) : null,
        h('p', { class: 'muted small' }, t('pm.meta', { changed: fmtDate(d.passwordChangedAt), updated: fmtDate(d.updatedAt) }), d.reprompt ? h('span', { class: 'tag' }, t('pm.repromptTag')) : null),
        d.history.length ? h('details', {}, h('summary', {}, t('pm.history', { n: d.history.length })),
          h('ul', { class: 'list small' }, d.history.map((x) => h('li', {},
            field(fmtDate(x.changedAt), x.password, { secret: true, mono: true, onReveal: () => guard(entry, ctx, unlocked),
              copyText: async () => { if (await guard(entry, ctx, unlocked)) ctx.copy(x.password, t('pm.pwCopied')); } }))))) : null,
        h('div', { class: 'row between wrap' },
          h('button', { type: 'button', class: 'danger', onclick: async () => {
            if (!(await confirmModal(t('pm.deleteTitle'), t('pm.deleteText', { name: d.name }), { danger: true, ok: t('common.delete') }))) return;
            try { await V.deleteEntry(entry); toast(t('common.deleted')); close(true); } catch (e) { ctx.report(e); }
          } }, t('common.delete')),
          h('button', { type: 'button', class: 'primary', onclick: edit }, icon('edit'), h('span', {}, t('vault.edit'))),
        ),
      );
    };
    const edit = async () => {
      if (!(await guard(entry, ctx, unlocked))) return;
      setChildren(body, loginForm(entry.data, async (data) => {
        try {
          await V.updateLogin(entry, data);
          toast(t('common.saved'));
          show();
        } catch (e) { ctx.report(e); }
      }, ctx));
    };
    show();
    return body;
  });
}

// ------------------------------------------------------------------ list
/**
 * Renders the password list into `list`. Returns render(query).
 */
export function passwordsList(list, ctx, onChange) {
  return function render(query = '') {
    const q = query.trim().toLowerCase();
    const items = V.state.logins
      .filter((e) => !q || (e.data && [e.data.name, e.data.username, ...e.data.urls].join(' ').toLowerCase().includes(q)))
      .sort((a, b) => (a.data?.name || '').localeCompare(b.data?.name || ''));
    if (!V.state.logins.length) {
      setChildren(list, h('li', { class: 'empty' }, t('pm.empty'),
        ctx.status.passwordLimit < 1000 ? h('br') : null,
        ctx.status.passwordLimit < 1000 ? h('small', {}, t('pm.emptyFree', { limit: ctx.status.passwordLimit })) : null));
      return;
    }
    setChildren(list, ...items.map((e) => {
      if (e.error) {
        return h('li', { class: 'entry broken' }, h('div', {}, h('strong', {}, t('vault.broken')), h('small', { class: 'muted' }, t('vault.brokenSub'))),
          h('button', { class: 'ghost', type: 'button', onclick: async () => {
            if (await confirmModal(t('vault.deleteBrokenTitle'), t('vault.deleteBrokenText'), { danger: true, ok: t('common.delete') })) {
              try { await V.deleteEntry(e); onChange(); } catch (err) { ctx.report(err); }
            }
          } }, t('common.delete')));
      }
      const d = e.data;
      const host = hostOf(d.urls[0] || '');
      const open = () => loginDialog(e, ctx).then(onChange);
      return h('li', { class: 'pw' },
        h('button', { type: 'button', class: 'pwmain', onclick: open, 'aria-label': t('pm.openItem', { name: d.name }) },
          h('span', { class: 'avatar', 'aria-hidden': 'true' }, (d.name[0] || '?').toUpperCase()),
          h('span', { class: 'meta' }, h('strong', {}, d.name), h('small', { class: 'muted' }, d.username || host || '—'))),
        h('span', { class: 'pwactions' },
          d.username ? h('button', { type: 'button', class: 'ghost iconbtn', 'aria-label': t('pm.copyUser', { name: d.name }), title: t('pm.copyUserShort'), onclick: () => ctx.copy(d.username, t('pm.userCopied')) }, icon('user')) : null,
          d.password ? h('button', { type: 'button', class: 'ghost iconbtn', 'aria-label': t('pm.copyPw', { name: d.name }), title: t('pm.copyPwShort'), onclick: async () => {
            if (await guard(e, ctx, null)) ctx.copy(d.password, t('pm.pwCopied'));
          } }, icon('key')) : null,
          d.urls[0] ? h('a', { class: 'ghost iconbtn btnicon', href: d.urls[0], target: '_blank', rel: 'noopener noreferrer', 'aria-label': t('pm.openSite', { host }), title: host }, icon('external')) : null,
        ));
    }));
  };
}

// ------------------------------------------------------------------ health report
export function healthDialog(ctx) {
  return modal(t('health.title'), (close) => {
    const body = h('div', { class: 'stack' }, h('p', { class: 'muted' }, t('health.running')));
    (async () => {
      const logins = V.state.logins.filter((e) => e.data && e.data.password);
      const byPw = new Map();
      for (const e of logins) byPw.set(e.data.password, [...(byPw.get(e.data.password) || []), e]);
      const reused = logins.filter((e) => byPw.get(e.data.password).length > 1);
      const weak = [];
      for (const e of logins) {
        try {
          const r = await estimate(e.data.password, [e.data.username, e.data.name]);
          if (r.score < 3) weak.push(e);
        } catch { /* estimator unavailable */ }
      }
      const old = logins.filter((e) => Date.now() - e.data.passwordChangedAt > ONE_YEAR);
      const section = (title, hint, list) => h('section', { class: 'stack' },
        h('h3', {}, `${title} (${list.length})`), h('p', { class: 'muted small' }, hint),
        list.length ? h('ul', { class: 'list small' }, list.map((e) => h('li', {},
          h('button', { type: 'button', class: 'linkbtn inline', onclick: () => { close(); loginDialog(e, ctx); } }, e.data.name),
          h('small', { class: 'muted' }, e.data.username)))) : h('p', { class: 'ok small' }, t('health.none')));
      const breached = h('section', { class: 'stack' });
      if (ctx.status.hibp && ctx.prefs.hibp) {
        const btn = h('button', { type: 'button', class: 'ghost' }, icon('shield'), h('span', {}, t('health.checkAll', { n: logins.length })));
        btn.addEventListener('click', () => busy(btn, t('pm.checking'), async () => {
          const hits = [];
          let failed = 0;
          for (const e of logins) {
            try { if (await pwnedCount(e.data.password)) hits.push(e); } catch { failed++; }
          }
          setChildren(breached, section(t('health.breached'), failed ? t('health.breachedPartial', { n: failed }) : t('health.breachedHint'), hits));
        }));
        breached.append(h('h3', {}, t('health.breached')), h('p', { class: 'muted small' }, t('health.breachedHint')), btn);
      } else {
        breached.append(h('p', { class: 'muted small' }, ctx.status.hibp ? t('health.hibpOff') : t('health.hibpDisabled')));
      }
      setChildren(body, 
        h('p', {}, t('health.summary', { total: logins.length })),
        section(t('health.weak'), t('health.weakHint'), weak),
        section(t('health.reused'), t('health.reusedHint'), reused),
        section(t('health.old'), t('health.oldHint'), old),
        breached,
      );
    })();
    return body;
  });
}

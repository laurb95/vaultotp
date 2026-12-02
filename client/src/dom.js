import { t, locale } from './i18n.js';

// Tiny DOM helper. Text is always inserted as text nodes (never innerHTML),
// so decrypted data and server strings cannot inject markup.
export function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'selected') el[k] = v;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

/**
 * Replaces an element's children with the same rules as h(): null, undefined and
 * false are skipped. (Plain replaceChildren() turns null into the text "null".)
 */
export function setChildren(el, ...children) {
  el.replaceChildren();
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

export const $ = (sel, root = document) => root.querySelector(sel);

const SVG = 'http://www.w3.org/2000/svg';
export function svg(tag, attrs = {}, ...children) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
  el.append(...children);
  return el;
}

const ICONS = {
  plus: ['M12 5v14M5 12h14'],
  lock: ['M6 11h12v9H6z', 'M8.5 11V8a3.5 3.5 0 0 1 7 0v3'],
  settings: ['M4 7h9M17 7h3M4 17h3M11 17h9', 'circle:15,7', 'circle:9,17'],
  edit: ['M4 20h4L19 9l-4-4L4 16z', 'M13.5 6.5l4 4'],
  back: ['M15 5l-7 7 7 7'],
  camera: ['M4 8h3l2-2h6l2 2h3v11H4z', 'circle:12,13.5'],
  image: ['M4 5h16v14H4z', 'M4 16l5-5 4 4 2-2 5 5', 'circle:15.5,9'],
  logout: ['M10 5H5v14h5', 'M14 8l4 4-4 4M18 12H9'],
  search: ['circle:11,11', 'M16 16l4 4'],
  help: ['circle:12,12', 'M9.6 9.4a2.5 2.5 0 1 1 3.4 2.4c-.6.3-1 .8-1 1.5v.4', 'M12 17.2v.1'],
  key: ['circle:8,15', 'M11 12l8-8', 'M16 7l2.5 2.5', 'M18.5 4.5L21 7'],
  user: ['circle:12,8', 'M5 20a7 7 0 0 1 14 0'],
  external: ['M14 4h6v6', 'M20 4l-9 9', 'M18 14v6H4V6h6'],
  shield: ['M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z', 'M9 12l2 2 4-4'],
  refresh: ['M20 11a8 8 0 1 0-2.3 5.7', 'M20 5v6h-6'],
  eye: ['M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z', 'circle:12,12'],
  copy: ['M9 9h11v11H9z', 'M5 15H4V4h11v1'],
};
/** Decorative inline icon (aria-hidden); always pair with visible text or aria-label. */
export function icon(name) {
  const s = svg('svg', { viewBox: '0 0 24 24', class: 'ico', 'aria-hidden': 'true', focusable: 'false' });
  for (const d of ICONS[name]) {
    if (d.startsWith('circle:')) {
      const [cx, cy] = d.slice(7).split(',');
      s.append(svg('circle', { cx, cy, r: { search: 6, camera: 3.5, help: 9, key: 4, user: 4, eye: 3 }[name] ?? 2 }));
    } else s.append(svg('path', { d }));
  }
  return s;
}

export function mount(node) {
  const app = document.getElementById('app');
  app.replaceChildren(node);
  const focus = app.querySelector('[autofocus]');
  if (focus) focus.focus();
}

let toastTimer;
export function toast(msg, kind = 'info') {
  let el = document.getElementById('toast');
  if (!el) {
    el = h('div', { id: 'toast', role: 'status', 'aria-live': 'polite' });
    document.body.append(el);
  }
  el.textContent = msg;
  el.className = `toast show ${kind}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = 'toast'; }, 3500);
}

/** Opens a modal <dialog>; build(close) returns the body. Resolves with close(value). */
export function modal(title, build) {
  return new Promise((resolve) => {
    const dlg = h('dialog', { class: 'modal', 'aria-label': title });
    let done = false;
    const close = (value) => {
      if (done) return;
      done = true;
      dlg.close();
      dlg.remove();
      resolve(value);
    };
    dlg.addEventListener('cancel', (e) => { e.preventDefault(); close(undefined); });
    dlg.append(
      h('div', { class: 'modal-head' }, h('h2', {}, title), h('button', { class: 'icon', type: 'button', 'aria-label': t('common.close'), onclick: () => close(undefined) }, '✕')),
      build(close),
    );
    document.body.append(dlg);
    dlg.showModal();
    const f = dlg.querySelector('[autofocus]');
    if (f) f.focus();
  });
}

export function confirmModal(title, text, { danger = false, ok = t('common.confirm') } = {}) {
  return modal(title, (close) =>
    h('div', { class: 'stack' },
      h('p', {}, text),
      h('div', { class: 'row end' },
        h('button', { type: 'button', class: 'ghost', onclick: () => close(false) }, t('common.cancel')),
        h('button', { type: 'button', class: danger ? 'danger' : 'primary', autofocus: true, onclick: () => close(true) }, ok),
      ),
    ),
  );
}

export function passwordModal(title, text) {
  return modal(title, (close) => {
    const input = h('input', { type: 'password', autocomplete: 'current-password', required: true, autofocus: true, 'aria-label': t('common.masterPassword') });
    return h('form', { class: 'stack', onsubmit: (e) => { e.preventDefault(); close(input.value); } },
      text ? h('p', { class: 'muted' }, text) : null,
      h('label', {}, t('common.masterPassword'), input),
      h('div', { class: 'row end' },
        h('button', { type: 'button', class: 'ghost', onclick: () => close(undefined) }, t('common.cancel')),
        h('button', { type: 'submit', class: 'primary' }, t('common.continue')),
      ),
    );
  });
}

export async function busy(button, label, fn) {
  const old = button.textContent;
  button.disabled = true;
  button.textContent = label;
  try {
    return await fn();
  } finally {
    button.disabled = false;
    button.textContent = old;
  }
}

export function fmtDate(ms) {
  if (!ms) return '—';
  return new Date(ms).toLocaleString(locale(), { dateStyle: 'medium', timeStyle: 'short' });
}

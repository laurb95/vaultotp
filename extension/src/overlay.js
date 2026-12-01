// Full-page warning shown when verification fails. Built with DOM APIs and a
// constructable stylesheet only (no inline styles or HTML strings), inside a
// closed shadow root so the page cannot hide or restyle it.
const TEXT = {
  en: {
    title: 'VaultOTP Verify: this page is NOT the official code',
    lead: 'The code served by this site does not match a signed VaultOTP release. It may have been modified to steal your master password.',
    advice: 'Do not enter your master password or unlock your vault on this page. Close the tab and contact the server operator.',
    details: 'What was found',
    hide: 'Hide this warning (not recommended)',
  },
  ro: {
    title: 'VaultOTP Verify: această pagină NU este codul oficial',
    lead: 'Codul servit de acest site nu corespunde unei versiuni VaultOTP semnate. E posibil să fi fost modificat pentru a-ți fura parola master.',
    advice: 'Nu introduce parola master și nu debloca seiful pe această pagină. Închide tab-ul și anunță operatorul serverului.',
    details: 'Ce s-a găsit',
    hide: 'Ascunde avertismentul (nerecomandat)',
  },
};

const CSS = `
:host { all: initial; }
.backdrop { position: fixed; inset: 0; z-index: 2147483647; background: rgba(60, 0, 0, .92); display: flex; align-items: center; justify-content: center; font: 15px/1.5 system-ui, sans-serif; color: #fff; }
.box { max-width: 560px; margin: 16px; padding: 24px; border-radius: 12px; background: #2a0505; border: 2px solid #ff5a5a; }
h1 { font-size: 20px; margin: 0 0 12px; color: #ffb3b3; }
p { margin: 0 0 12px; }
strong { color: #ffd0d0; }
ul { margin: 0 0 16px; padding-left: 20px; font: 13px/1.4 ui-monospace, monospace; max-height: 30vh; overflow: auto; }
button { font: inherit; font-size: 13px; background: none; border: 0; color: #ffb3b3; text-decoration: underline; cursor: pointer; padding: 0; }
`;

let host = null;
let list = null;

export function showAlarm(problems) {
  const L = TEXT[(navigator.language || 'en').toLowerCase().startsWith('ro') ? 'ro' : 'en'];
  if (!host) {
    host = document.createElement('div');
    host.id = 'vaultotp-verify-alarm';
    const root = host.attachShadow({ mode: 'closed' });
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(CSS);
    root.adoptedStyleSheets = [sheet];
    const el = (tag, text) => { const e = document.createElement(tag); if (text) e.textContent = text; return e; };
    const box = el('div');
    box.className = 'box';
    box.setAttribute('role', 'alertdialog');
    box.setAttribute('aria-label', L.title);
    const advice = el('p');
    advice.append(el('strong', L.advice));
    list = el('ul');
    const hide = el('button', L.hide);
    hide.addEventListener('click', () => { host.dataset.hidden = '1'; backdrop.remove(); });
    box.append(el('h1', L.title), el('p', L.lead), advice, el('p', L.details), list, hide);
    const backdrop = el('div');
    backdrop.className = 'backdrop';
    backdrop.append(box);
    root.append(backdrop);
    (document.body || document.documentElement).append(host);
  }
  host.dataset.state = 'alarm';
  host.dataset.problems = String(problems.length);
  list.replaceChildren(...problems.map((p) => { const li = document.createElement('li'); li.textContent = p; return li; }));
}

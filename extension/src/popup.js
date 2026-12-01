const ro = (navigator.language || '').toLowerCase().startsWith('ro');
const T = ro
  ? { ok: (v, n) => `Verificat: versiunea oficială ${v}, ${n} fișiere identice cu release-ul semnat.`, bad: 'NU este codul oficial. Nu introduce parola master aici.', none: 'Această pagină nu este verificată.', add: 'Verifică acest site', added: 'Adăugat. Reîncarcă pagina.', about: 'Verifică la fiecare încărcare că serverul rulează exact codul semnat al unei versiuni VaultOTP.' }
  : { ok: (v, n) => `Verified: official release ${v}, ${n} files identical to the signed release.`, bad: 'This is NOT the official code. Do not enter your master password here.', none: 'This page is not verified.', add: 'Verify this site', added: 'Added. Reload the page.', about: 'Checks on every page load that the server runs exactly the signed code of a VaultOTP release.' };

const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
const statusEl = document.getElementById('status');
const add = document.getElementById('add');
document.getElementById('about').textContent = T.about;
const r = tab ? await chrome.runtime.sendMessage({ type: 'status', tabId: tab.id }) : null;
if (r?.ok) {
  statusEl.className = 'status ok';
  statusEl.textContent = T.ok(r.version, r.files);
} else if (r) {
  statusEl.className = 'status bad';
  statusEl.textContent = T.bad;
  document.getElementById('problems').replaceChildren(...r.problems.map((p) => Object.assign(document.createElement('li'), { textContent: p })));
} else {
  statusEl.textContent = T.none;
  if (tab?.url && /^https:/.test(tab.url)) {
    add.hidden = false;
    add.textContent = T.add;
    add.addEventListener('click', async () => {
      const origin = new URL(tab.url).origin;
      if (!(await chrome.permissions.request({ origins: [`${origin}/*`] }))) return;
      const res = await chrome.runtime.sendMessage({ type: 'add-origin', origin });
      add.textContent = res?.ok ? T.added : res?.error || 'error';
      add.disabled = true;
    });
  }
}

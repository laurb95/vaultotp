// VaultOTP Verify: service worker. Records the security headers of VaultOTP pages
// (content scripts cannot see response headers), keeps the per-tab result for the
// toolbar badge and popup, and registers verification for user-added origins.
import { cspProblems } from '../../shared/policy.js';

const tabKey = (id) => `tab:${id}`;
const hdrKey = (id) => `hdr:${id}`;

chrome.webRequest.onHeadersReceived.addListener((d) => {
  const h = Object.fromEntries((d.responseHeaders || []).map((x) => [x.name.toLowerCase(), x.value || '']));
  const problems = cspProblems(h['content-security-policy'] || '');
  if (h['x-content-type-options'] !== 'nosniff') problems.push('X-Content-Type-Options: nosniff missing');
  if (d.url.startsWith('https:') && !/max-age=\d{7,}/.test(h['strict-transport-security'] || '')) problems.push('HSTS missing or too short');
  chrome.storage.session.set({ [hdrKey(d.tabId)]: { url: d.url, problems } });
  chrome.storage.session.remove(tabKey(d.tabId));
  chrome.action.setBadgeText({ tabId: d.tabId, text: '…' });
}, { urls: ['<all_urls>'], types: ['main_frame'] }, ['responseHeaders']);

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  const tabId = sender.tab?.id;
  if (msg?.type === 'headers' && tabId != null) {
    chrome.storage.session.get(hdrKey(tabId)).then((r) => {
      const h = r[hdrKey(tabId)];
      reply(h && new URL(h.url).origin === new URL(sender.url).origin ? h : null);
    });
    return true;
  }
  if (msg?.type === 'result' && tabId != null) {
    const result = { ok: !!msg.ok, problems: (msg.problems || []).slice(0, 50).map(String), version: msg.version, files: msg.files, origin: new URL(sender.url).origin, at: Date.now() };
    chrome.storage.session.set({ [tabKey(tabId)]: result });
    chrome.action.setBadgeText({ tabId, text: result.ok ? '✓' : '!' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: result.ok ? '#1a7f37' : '#d1242f' });
    return false;
  }
  if (msg?.type === 'status') {
    chrome.storage.session.get(tabKey(msg.tabId)).then((r) => reply(r[tabKey(msg.tabId)] || null));
    return true;
  }
  if (msg?.type === 'add-origin' && typeof msg.origin === 'string') {
    addOrigin(msg.origin).then(() => reply({ ok: true }), (e) => reply({ ok: false, error: e.message }));
    return true;
  }
  return false;
});

const scriptId = (origin) => `site-${origin.replace(/[^a-z0-9]/gi, '_')}`;

async function addOrigin(origin) {
  const u = new URL(origin);
  if (u.protocol !== 'https:' && u.hostname !== 'localhost') throw new Error('only https origins');
  const id = scriptId(u.origin);
  const existing = await chrome.scripting.getRegisteredContentScripts({ ids: [id] });
  if (existing.length) return;
  await chrome.scripting.registerContentScripts([{ id, matches: [`${u.origin}/*`], js: ['content.js'], runAt: 'document_start', allFrames: false }]);
}

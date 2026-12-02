// Static pages served by the app itself, without JavaScript, part of the signed
// build: /help (user guide, RO + EN), /privacy and /terms (the otp.bbutech.ro
// operator's legal pages, only served when LEGAL_PAGES=1).
import fs from 'node:fs';
import path from 'node:path';
import { Marked } from 'marked';

const REPO = 'https://github.com/laurb95/vaultotp/blob/main';

const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

/** GitHub-style heading ids, so the guides' tables of contents keep working. */
function slugger() {
  const seen = new Map();
  return (text) => {
    const base = text.toLowerCase().trim().replace(/<[^>]+>/g, '').replace(/[^\p{L}\p{N}\s-]/gu, '').replace(/\s/g, '-');
    const n = seen.get(base) || 0;
    seen.set(base, n + 1);
    return n ? `${base}-${n}` : base;
  };
}

/**
 * @param {string} md markdown (trusted: from this repository, part of the signed build)
 * @param {(href: string) => string} rewriteLink maps repository-relative links
 */
export function renderMarkdown(md, rewriteLink = (h) => h) {
  const slug = slugger();
  const marked = new Marked({
    gfm: true,
    renderer: {
      heading({ tokens, depth, text }) {
        return `<h${depth} id="${esc(slug(text))}">${this.parser.parseInline(tokens)}</h${depth}>\n`;
      },
      link({ href, title, tokens }) {
        const target = rewriteLink(href);
        const external = /^https?:/.test(target) && !target.startsWith('https://otp.bbutech.ro');
        return `<a href="${esc(target)}"${title ? ` title="${esc(title)}"` : ''}${external ? ' rel="noopener noreferrer"' : ''}>${this.parser.parseInline(tokens)}</a>`;
      },
      html({ text }) {
        return esc(text); // no raw HTML from markdown
      },
    },
  });
  return marked.parse(md);
}

const NAV = {
  ro: { app: 'Deschide aplicația', help: 'Ajutor', privacy: 'Confidențialitate', terms: 'Termeni', source: 'Cod sursă', other: 'English' },
  en: { app: 'Open the app', help: 'Help', privacy: 'Privacy (RO)', terms: 'Terms (RO)', source: 'Source code', other: 'Română' },
};

function page({ lang, title, body, otherLangHref, legal }) {
  const L = NAV[lang];
  const nav = [
    `<a href="/">${L.app}</a>`,
    `<a href="${lang === 'en' ? '/help/en' : '/help'}">${L.help}</a>`,
    legal ? `<a href="/privacy">${L.privacy}</a>` : '',
    legal ? `<a href="/terms">${L.terms}</a>` : '',
    `<a href="https://github.com/laurb95/vaultotp" rel="noopener noreferrer">${L.source}</a>`,
    otherLangHref ? `<a href="${otherLangHref}" lang="${lang === 'en' ? 'ro' : 'en'}">${L.other}</a>` : '',
  ].filter(Boolean).join(' · ');
  return `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${esc(title)} · VaultOTP</title>
<link rel="stylesheet" href="/pages.css">
</head>
<body>
<header class="top"><a class="brand" href="/">VaultOTP</a><nav>${nav}</nav></header>
<main class="doc">
${body}</main>
<footer class="bottom"><nav>${nav}</nav></footer>
</body>
</html>
`;
}

/** Repository files the pages are built from (the Dockerfile must copy them; a test checks it). */
export const PAGE_SOURCES = ['docs/USER_GUIDE.ro.md', 'docs/USER_GUIDE.md', 'client/pages/legal/privacy.ro.md', 'client/pages/legal/terms.ro.md', 'client/pages/pages.css'];

/** Builds the pages into `out`. Returns the list of written files (relative). */
export function buildPages(root, out) {
  const written = [];
  const write = (rel, html) => {
    const abs = path.join(out, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, html);
    written.push(rel);
  };
  const guideLinks = (lang) => (href) => {
    if (/^(https?:|mailto:|#)/.test(href)) return href;
    const [file, hash = ''] = href.split('#');
    if (/^USER_GUIDE\.ro\.md$/.test(file)) return `/help${hash ? `#${hash}` : ''}`;
    if (/^USER_GUIDE\.md$/.test(file)) return `/help/en${hash ? `#${hash}` : ''}`;
    return `${REPO}/${path.posix.normalize(path.posix.join('docs', file))}${hash ? `#${hash}` : ''}`;
  };
  const md = (p) => fs.readFileSync(path.join(root, p), 'utf8');
  write('help.html', page({ lang: 'ro', title: 'Ajutor', body: renderMarkdown(md('docs/USER_GUIDE.ro.md'), guideLinks('ro')), otherLangHref: '/help/en', legal: true }));
  write('help.en.html', page({ lang: 'en', title: 'Help', body: renderMarkdown(md('docs/USER_GUIDE.md'), guideLinks('en')), otherLangHref: '/help', legal: true }));
  write('legal/privacy.html', page({ lang: 'ro', title: 'Politica de confidențialitate', body: renderMarkdown(md('client/pages/legal/privacy.ro.md')), legal: true }));
  write('legal/terms.html', page({ lang: 'ro', title: 'Termeni și condiții', body: renderMarkdown(md('client/pages/legal/terms.ro.md')), legal: true }));
  fs.copyFileSync(path.join(root, 'client/pages/pages.css'), path.join(out, 'pages.css'));
  written.push('pages.css');
  return written;
}

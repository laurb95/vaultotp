// Security policy for a served VaultOTP instance, shared by scripts/verify-instance.js
// (Node) and the code-verification browser extension. Pure functions, no I/O.

export const REQUIRED_CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "frame-ancestors 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types 'none'",
  "base-uri 'none'",
  "object-src 'none'",
];
// In directives that control code execution / exfiltration, these sources are never acceptable.
export const FORBIDDEN_SOURCES = ["'unsafe-inline'", "'unsafe-eval'", '*', 'https:', 'http:', 'data:', 'blob:'];
export const CODE_DIRECTIVES = ['default-src', 'script-src', 'connect-src', 'style-src', 'frame-src', 'worker-src'];

// Sources that would let an inline script run (and so would make a tolerated,
// otherwise inert inline script dangerous): nonces, hashes, unsafe-hashes, strict-dynamic.
const INLINE_ENABLING = /^'(nonce-|sha256-|sha384-|sha512-|unsafe-hashes|strict-dynamic)/i;

/** @returns {string[]} human-readable problems; empty = policy satisfied */
export function cspProblems(csp) {
  const out = [];
  const value = csp || '';
  for (const d of REQUIRED_CSP) if (!value.includes(d)) out.push(`CSP is missing: ${d}`);
  const directives = new Map(value.split(';').map((d) => d.trim().split(/\s+/)).filter((d) => d[0]).map(([k, ...v]) => [k.toLowerCase(), v]));
  for (const name of CODE_DIRECTIVES) {
    for (const src of directives.get(name) || []) {
      if (FORBIDDEN_SOURCES.includes(src.toLowerCase())) out.push(`CSP ${name} allows ${src}`);
      if (INLINE_ENABLING.test(src)) out.push(`CSP ${name} allows ${src}`);
    }
  }
  // script-src must be exactly the release policy, and nothing may override it for
  // elements or attributes (script-src-elem / script-src-attr take precedence).
  const scriptSrc = (directives.get('script-src') || []).join(' ').toLowerCase();
  if (directives.has('script-src') && scriptSrc !== "'self' 'wasm-unsafe-eval'") out.push(`CSP script-src is not exactly 'self' 'wasm-unsafe-eval': ${scriptSrc}`);
  for (const name of ['script-src-elem', 'script-src-attr']) if (directives.has(name)) out.push(`CSP must not set ${name}`);
  if (value.split(',').length > 1) out.push('CSP header contains several policies');
  return out;
}

/**
 * Cloudflare's free plan (Bot Fight Mode) inserts its "JavaScript Detections"
 * snippet, an inline <script> without attributes, right before </body>; it cannot
 * be turned off per hostname. Under the release CSP (no 'unsafe-inline', no nonce or
 * hash, Trusted Types) the browser never runs it. This removes exactly such
 * snippets so the rest of the page can still be compared byte for byte. Anything
 * else (a script with attributes, elsewhere in the page, or without the
 * Cloudflare challenge-platform path) is left in place and fails verification.
 * Only meaningful together with cspProblems() returning no problems.
 * @returns {{ html: string, removed: number }}
 */
const CF_JSD = /<script>((?:(?!<\/script>)[\s\S])*?\/cdn-cgi\/challenge-platform\/(?:(?!<\/script>)[\s\S])*)<\/script>(?=<\/body>)/;
export function isCloudflareInjection(scriptText) {
  return typeof scriptText === 'string' && scriptText.includes('/cdn-cgi/challenge-platform/') && !/<\/script/i.test(scriptText);
}
export function stripCloudflareInjection(html) {
  let out = html;
  let removed = 0;
  for (let m = CF_JSD.exec(out); m && removed < 3; m = CF_JSD.exec(out)) {
    out = out.slice(0, m.index) + out.slice(m.index + m[0].length);
    removed++;
  }
  return { html: out, removed };
}

/** Script/stylesheet references in an HTML document must all be files of the build. */
export function htmlProblems(html, files) {
  const out = [];
  for (const m of html.matchAll(/<(?:script|link)\b[^>]*(?:src|href)="([^"]+)"/g)) {
    const ref = m[1].replace(/^\//, '');
    if (ref.startsWith('data:')) continue;
    if (!(ref in files)) out.push(`index.html references a file that is not in the build: ${m[1]}`);
  }
  if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) out.push('index.html contains an inline <script>');
  return out;
}

/** Compares x.y.z versions numerically. Returns <0, 0 or >0. Non-numeric parts compare as 0. */
export function compareVersions(a, b) {
  const pa = String(a).split(/[.+-]/).slice(0, 3).map((x) => Number.parseInt(x, 10) || 0);
  const pb = String(b).split(/[.+-]/).slice(0, 3).map((x) => Number.parseInt(x, 10) || 0);
  for (let i = 0; i < 3; i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  return 0;
}

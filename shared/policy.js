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

/** @returns {string[]} human-readable problems; empty = policy satisfied */
export function cspProblems(csp) {
  const out = [];
  const value = csp || '';
  for (const d of REQUIRED_CSP) if (!value.includes(d)) out.push(`CSP is missing: ${d}`);
  const directives = new Map(value.split(';').map((d) => d.trim().split(/\s+/)).filter((d) => d[0]).map(([k, ...v]) => [k.toLowerCase(), v]));
  for (const name of CODE_DIRECTIVES) {
    for (const src of directives.get(name) || []) {
      if (FORBIDDEN_SOURCES.includes(src.toLowerCase())) out.push(`CSP ${name} allows ${src}`);
    }
  }
  return out;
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

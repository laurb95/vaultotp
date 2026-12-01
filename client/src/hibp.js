// Optional breach check against Have I Been Pwned "Pwned Passwords" using
// k-anonymity: only the first 5 hex characters of the password's SHA-1 leave
// the browser; the match is done locally. Off unless the user enables it and
// the server allows it (HIBP_ENABLED, which also gates the CSP).
const API = 'https://api.pwnedpasswords.com/range/';

async function sha1Hex(s) {
  const d = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

/** Parses a range response and returns the count for `suffix` (0 if absent or padding). */
export function countFromRange(body, suffix) {
  for (const line of String(body).split(/\r?\n/)) {
    const [s, n] = line.trim().split(':');
    if (s && s.toUpperCase() === suffix) return Number(n) || 0;
  }
  return 0;
}

export function rangeQuery(hash) {
  return { prefix: hash.slice(0, 5), suffix: hash.slice(5) };
}

/** @returns {Promise<number>} how many times the password appears in known breaches */
export async function pwnedCount(password, fetchImpl = globalThis.fetch) {
  const { prefix, suffix } = rangeQuery(await sha1Hex(password));
  const init = { credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer', mode: 'cors' };
  let res;
  try {
    // Padding hides the real number of matches from anyone observing response sizes.
    res = await fetchImpl(API + prefix, { ...init, headers: { 'Add-Padding': 'true' } });
  } catch {
    res = await fetchImpl(API + prefix, init); // if the padded (preflighted) request is refused
  }
  if (!res.ok) throw new Error(`hibp_${res.status}`);
  return countFromRange(await res.text(), suffix);
}

export { sha1Hex as _sha1Hex };

// Test helper: older API tests predate rollback protection (v4). For requests that
// must carry the encrypted vault head, inject a dummy head (the server treats it as
// opaque) and the current head sequence, unless the test sets `head` itself.
const HEAD_WRITES = [
  ['POST', /^\/api\/vault\/init$/],
  ['PUT', /^\/api\/vault\/key$/],
  ['PUT', /^\/api\/vault\/head$/],
  ['POST', /^\/api\/entries$/],
  ['PUT', /^\/api\/entries\/[^/]+$/],
  ['DELETE', /^\/api\/entries\/[^/]+$/],
];

export const needsHead = (method, url) => HEAD_WRITES.some(([m, re]) => m === method && re.test(url));

export const dummyHead = () => `v1.${Buffer.from(crypto.getRandomValues(new Uint8Array(12))).toString('base64url')}.${Buffer.from(crypto.getRandomValues(new Uint8Array(48))).toString('base64url')}`;

/** @param fetchVault async () => response of GET /api/vault for the same client */
export async function withHead(method, url, body, fetchVault) {
  if (!needsHead(method, url)) return body;
  if (body !== undefined && (typeof body !== 'object' || body === null || Array.isArray(body) || 'head' in body || 'headSeq' in body)) return body;
  let headSeq = 0;
  if (!url.endsWith('/init')) {
    const r = await fetchVault();
    if (r.statusCode === 200 && r.json().initialized) headSeq = r.json().headSeq;
  }
  return { ...(body ?? {}), head: dummyHead(), headSeq };
}

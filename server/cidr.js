import net from 'node:net';

/**
 * Parse "10.8.0.0/24, fd00::/64, 127.0.0.1" into a net.BlockList used as an allowlist.
 */
export function parseCidrList(list) {
  const bl = new net.BlockList();
  const entries = String(list).split(',').map((s) => s.trim()).filter(Boolean);
  if (!entries.length) throw new Error('empty CIDR list');
  for (const entry of entries) {
    const [addr, prefixRaw] = entry.split('/');
    const family = net.isIP(addr);
    if (!family) throw new Error(`invalid IP in CIDR list: ${entry}`);
    const type = family === 4 ? 'ipv4' : 'ipv6';
    const max = family === 4 ? 32 : 128;
    const prefix = prefixRaw === undefined ? max : Number(prefixRaw);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) throw new Error(`invalid prefix in CIDR list: ${entry}`);
    bl.addSubnet(addr, prefix, type);
  }
  return bl;
}

/** Normalise IPv4-mapped IPv6 (::ffff:10.0.0.1) so IPv4 rules match it. */
export function normalizeIp(ip) {
  if (typeof ip !== 'string') return null;
  const m = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  return m ? m[1] : ip;
}

export function isAllowed(blockList, ip) {
  const n = normalizeIp(ip);
  if (!n) return false;
  const family = net.isIP(n);
  if (!family) return false;
  return blockList.check(n, family === 4 ? 'ipv4' : 'ipv6');
}

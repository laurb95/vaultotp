// Import of logins exported (unencrypted) by browsers and other managers.
// Recognised: Chrome/Edge/Brave, Firefox, Safari, Bitwarden, 1Password, generic.
// The file never leaves the browser; it is parsed here and re-encrypted.

/** RFC 4180 CSV parser (quoted fields, escaped quotes, CRLF/LF, newlines inside quotes). */
export function parseCsv(text) {
  const s = String(text).replace(/^﻿/, '');
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quoted) {
      if (c === '"') {
        if (s[i + 1] === '"') { field += '"'; i++; } else quoted = false;
      } else field += c;
    } else if (c === '"' && field === '') quoted = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && s[i + 1] === '\n') i++;
      row.push(field); field = '';
      if (row.some((f) => f !== '')) rows.push(row);
      row = [];
    } else field += c;
  }
  row.push(field);
  if (row.some((f) => f !== '')) rows.push(row);
  return rows;
}

const COLUMNS = {
  name: ['name', 'title'],
  url: ['url', 'login_uri', 'website', 'urls'],
  username: ['username', 'login_username', 'user', 'email', 'login'],
  password: ['password', 'login_password'],
  notes: ['note', 'notes', 'extra', 'comments'],
  type: ['type'],
  totp: ['login_totp', 'otpauth', 'otp', 'one-time password', 'totp'],
};

/**
 * Maps CSV rows (first row = header) to login drafts.
 * @returns {{ logins: object[], skipped: number, withTotp: number, recognized: boolean }}
 */
export function loginsFromCsv(text) {
  const rows = parseCsv(text);
  if (rows.length < 2) return { logins: [], skipped: 0, withTotp: 0, recognized: false };
  const header = rows[0].map((h) => h.trim().toLowerCase());
  const col = {};
  for (const [key, names] of Object.entries(COLUMNS)) {
    const i = header.findIndex((h) => names.includes(h));
    if (i >= 0) col[key] = i;
  }
  if (col.password === undefined) return { logins: [], skipped: 0, withTotp: 0, recognized: false };
  const logins = [];
  let skipped = 0;
  let withTotp = 0;
  for (const r of rows.slice(1)) {
    const get = (k) => (col[k] === undefined ? '' : String(r[col[k]] ?? ''));
    const type = get('type').toLowerCase();
    if (type && type !== 'login') { skipped++; continue; } // Bitwarden notes/cards/identities
    if (!get('password') && !get('username')) { skipped++; continue; }
    if (get('totp')) withTotp++;
    logins.push({
      name: get('name'),
      urls: get('url').split(/[\n,]/).map((u) => u.trim()).filter(Boolean).slice(0, 5),
      username: get('username'),
      password: get('password'),
      notes: get('notes'),
    });
  }
  return { logins, skipped, withTotp, recognized: true };
}

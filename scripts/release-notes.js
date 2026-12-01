// Prints the CHANGELOG.md section of a version (used for the GitHub Release body).
//   node scripts/release-notes.js 2.0.0
import fs from 'node:fs';
const v = process.argv[2];
const text = fs.readFileSync(new URL('../CHANGELOG.md', import.meta.url), 'utf8');
const start = text.indexOf(`## [${v}]`);
if (start < 0) {
  console.error(`CHANGELOG.md has no section for ${v}`);
  process.exit(1);
}
const next = text.indexOf('\n## [', start + 1);
process.stdout.write(`${text.slice(start, next < 0 ? undefined : next).trim()}\n\nVerify this release: see docs/UPDATING.md.\n`);

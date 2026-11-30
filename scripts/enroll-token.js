// Issues a one-time, 15-minute token that allows registering a passkey without
// being logged in. Requires shell access to the server. The master password is
// still needed to decrypt the vault.
//
//   node scripts/enroll-token.js            # private instance with one account: add a passkey to it
//   node scripts/enroll-token.js --new-user # create a new account (private multi-user instance)
import { openDb } from '../server/db.js';

const dbPath = process.env.DB_PATH || './data/vaultotp.db';
const origin = process.env.ORIGIN;
const newUser = process.argv.includes('--new-user');
const repo = openDb(dbPath);

let userId = null;
if (!newUser && repo.users.count() > 0) {
  const only = repo.users.only();
  if (!only) {
    console.error('This server has several accounts. Use --new-user, or let the user recover with their recovery code.');
    process.exit(2);
  }
  userId = only.id;
}
const token = repo.enrollTokens.create(userId, 15 * 60_000);
repo.events.add(userId, 'enroll_token_issued', 'console');
repo.db.close();
console.log(origin ? `${origin}/#setup=${token}` : `Token: ${token}  (open <ORIGIN>/#setup=<token>)`);
console.log(`Valid for 15 minutes, single use. ${userId ? 'Adds a passkey to the existing account.' : 'Creates a new account.'}`);

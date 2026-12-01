import path from 'node:path';
import { loadConfig } from './config.js';
import { openDb } from './db.js';
import { buildApp } from './app.js';

const config = loadConfig();
const repo = openDb(config.dbPath);
// STATIC_DIR: serve the client from another directory (e.g. a downloaded signed release).
const app = await buildApp(config, repo, process.env.STATIC_DIR ? { staticDir: path.resolve(process.env.STATIC_DIR) } : {});

if (config.registration === 'token' && repo.users.count() === 0) {
  const token = repo.enrollTokens.create(null, 30 * 60_000);
  // Printed to the console only (never to the structured request log).
  // The token is in the URL fragment so it is never sent to any proxy.
  process.stdout.write(
    `\n==== VaultOTP first-time setup ====\n` +
      `Open (from the VPN) within 30 minutes:\n  ${config.origin}/#setup=${token}\n` +
      `Restart the server to get a new token.\n==================================\n\n`,
  );
}

const shutdown = async () => {
  await app.close();
  repo.db.close();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

await app.listen({ host: config.host, port: config.port });
app.log.info({ registration: config.registration, entryLimit: config.entryLimit }, 'VaultOTP started');

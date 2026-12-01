# Updating a VaultOTP server

[Română](UPDATING.ro.md)

GitHub is the single source of updates: every release is a tag `vX.Y.Z` on
[github.com/laurb95/vaultotp](https://github.com/laurb95/vaultotp) with a
**GitHub Release** that contains the signed build manifest. A server is updated
only to a signed release, and it verifies the code it builds before serving it.

## 1. Know when there is an update

- On GitHub, open the repository → **Watch → Custom → Releases**. You get an email
  for every new release; security fixes are marked in [CHANGELOG.md](../CHANGELOG.md).
- Or from the server: `git fetch --tags && git tag -l 'v*' --sort=-v:refname | head -n1`
- Dependabot and the CI also report vulnerable dependencies on GitHub.
- Read the release notes (they are the CHANGELOG section): they say whether the
  release migrates the database and whether anything must be done by hand.

## 2. Update (recommended: the update script)

On the server, in the clone of the repository:

```bash
deploy/update.sh latest private    # VPN instance (deploy/docker-compose.yml, .env)
deploy/update.sh latest hosted     # public instance (deploy/hosted/…, .env.hosted)
deploy/update.sh v2.0.0 hosted     # a specific release
```

What it does, stopping at the first error (the running server is only touched at step 5):

1. fetches tags from GitHub and picks the release; **refuses a downgrade**
   (`ALLOW_DOWNGRADE=1` to force, see rollback below);
2. checks out the tag (the working tree must be clean: your settings live in
   `.env` / `.env.hosted`, which are not tracked);
3. downloads `build-manifest.sig` from the GitHub Release into `release/`;
4. makes an online backup of the database in the data volume
   (`/data/backup-<UTC time>.db`);
5. rebuilds the image; **the build fails if the code it produced is not byte-for-byte
   the signed release** (`scripts/verify-dist.js`), so an altered checkout or
   dependency can never go live; then restarts only the `app` container;
6. checks the live site with `scripts/verify-instance.js` (signature, every served
   file, security headers, no older version than the one installed).

Database migrations run automatically when the new version starts (in place,
inside a transaction). Users do not need to do anything; the first time they unlock
after an update that adds a feature (for example rollback protection in 2.0.0), the
app may ask for a passkey confirmation once.

## 3. Update by hand (same steps)

```bash
git fetch --tags origin
git checkout v2.0.0
curl -fsSL https://github.com/laurb95/vaultotp/releases/download/v2.0.0/build-manifest.sig -o release/build-manifest.sig
docker compose -f deploy/hosted/docker-compose.yml exec -T app node --input-type=module \
  -e "import D from 'better-sqlite3'; await new D('/data/vaultotp.db',{readonly:true}).backup('/data/backup-manual.db')"
docker compose -f deploy/hosted/docker-compose.yml build --build-arg GIT_COMMIT="$(git rev-parse HEAD)" app
docker compose -f deploy/hosted/docker-compose.yml up -d app
node scripts/verify-instance.js https://otp.bbutech.ro --min-version 2.0.0
```

`GIT_COMMIT` must be the tag's commit: it is part of the signed manifest.

## 4. Check a release yourself (optional)

```bash
gh release download v2.0.0 --repo laurb95/vaultotp
gh attestation verify vaultotp-client-2.0.0.tar.gz --repo laurb95/vaultotp   # built by this repo's workflow
sha256sum -c SHA256SUMS
```

Anyone (users included) can check a running instance at any time:
`node scripts/verify-instance.js https://otp.bbutech.ro`, or continuously with the
**VaultOTP Verify** browser extension ([extension/README.md](../extension/README.md)).

## 5. Rollback

1. Restore the backup made by the update if the new version migrated the database
   (migrations are forward-only: an older version refuses a newer schema):
   ```bash
   docker compose -f <compose file> stop app
   docker run --rm -v <project>_vaultotp-data:/data alpine sh -c 'cp /data/backup-<time>.db /data/vaultotp.db && rm -f /data/vaultotp.db-wal /data/vaultotp.db-shm'
   ```
2. `ALLOW_DOWNGRADE=1 deploy/update.sh v<previous> <mode>`

Users who already saw the newer version will get the rollback warning in the app
("vault data does not match"), because restoring a backup is exactly a rollback.
Tell them in advance; they then choose "Accept the current state".

## 6. Release key

Releases are signed with the Ed25519 key in `release-key.json` (keyId
`f45b1f99bf1229b4`). The private key exists only as the GitHub secret
`MANIFEST_SIGNING_KEY` (write-only: nobody can read it back, not even the owner).
If it is ever lost or exposed, generate a new pair with
`node scripts/release-keygen.js <file>`, set the secret from that file
(`gh secret set MANIFEST_SIGNING_KEY < <file>`), delete the file, commit
`release-key.json` and publish a release. If it is ever replaced,
the new public key is announced in a release, in `release-key.json` and in a new
version of the extension. A release signed with any other key is not official.

## For maintainers: publishing a release

1. Update `package.json` `version` and add the section to `CHANGELOG.md`.
2. Commit, push to `main`, wait for CI to pass.
3. `git tag v2.0.0 && git push origin v2.0.0`. The **Release** workflow builds,
   runs all tests, signs, attests and publishes the GitHub Release. It fails if the
   tag does not match `package.json` or the secret does not match `release-key.json`.

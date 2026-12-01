#!/usr/bin/env bash
# Updates a VaultOTP server to a signed release from GitHub.
#
#   deploy/update.sh [vX.Y.Z|latest] [private|hosted]
#
# Steps (stops at the first failure, the running server stays untouched until step 5):
#   1. fetch tags from GitHub, pick the release (default: newest), refuse downgrades
#   2. check out that tag (the working tree must be clean)
#   3. download the release signature (build-manifest.sig) from the GitHub Release
#   4. back up the database (online SQLite backup inside the running container)
#   5. build the image (the build refuses to continue if the code it built is not
#      byte-for-byte the signed release) and restart the app container
#   6. verify the live instance against the signed release (needs Node 20+ on the host)
# Rollback: deploy/update.sh <previous tag> after restoring the backup if needed
# (database migrations are forward-only; see docs/UPDATING.md).
set -euo pipefail

REPO="${VAULTOTP_REPO:-laurb95/vaultotp}"
TARGET="${1:-latest}"
MODE="${2:-private}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
case "$MODE" in
  private) COMPOSE=deploy/docker-compose.yml; ENVFILE=.env ;;
  hosted)  COMPOSE=deploy/hosted/docker-compose.yml; ENVFILE=.env.hosted ;;
  *) echo "mode must be private or hosted"; exit 2 ;;
esac
[ -f "$ENVFILE" ] || { echo "$ENVFILE not found"; exit 2; }
ORIGIN="$(grep -E '^ORIGIN=' "$ENVFILE" | cut -d= -f2- | tr -d '"')"

echo "==> 1. fetching releases from github.com/$REPO"
git fetch --tags --force origin
if [ "$TARGET" = latest ]; then
  TARGET="$(git tag -l 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | head -n1)"
fi
[[ "$TARGET" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "invalid release tag: $TARGET"; exit 2; }
CURRENT="$(node -p "require('./package.json').version" 2>/dev/null || echo 0.0.0)"
if [ "$(printf '%s\n%s\n' "${TARGET#v}" "$CURRENT" | sort -V | head -n1)" != "$CURRENT" ] && [ "${ALLOW_DOWNGRADE:-0}" != 1 ]; then
  echo "refusing to downgrade from $CURRENT to $TARGET (set ALLOW_DOWNGRADE=1 to force)"; exit 1
fi

echo "==> 2. checking out $TARGET"
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "working tree has local changes; commit or stash them first"; exit 1; }
git -c advice.detachedHead=false checkout --quiet "$TARGET"
COMMIT="$(git rev-parse HEAD)"

echo "==> 3. downloading the release signature"
curl -fsSL --proto '=https' "https://github.com/$REPO/releases/download/$TARGET/build-manifest.sig" -o release/build-manifest.sig

echo "==> 4. backing up the database"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
if docker compose -f "$COMPOSE" ps --status running app | grep -q app; then
  docker compose -f "$COMPOSE" exec -T app node --input-type=module -e \
    "import D from 'better-sqlite3'; const db = new D('/data/vaultotp.db', { readonly: true }); await db.backup('/data/backup-$STAMP.db'); console.log('backup: /data/backup-$STAMP.db (in the data volume)');"
else
  echo "app is not running; skipping the online backup"
fi

echo "==> 5. building and restarting (the build verifies the code against the signature)"
docker compose -f "$COMPOSE" build --build-arg GIT_COMMIT="$COMMIT" app
docker compose -f "$COMPOSE" up -d app

echo "==> 6. verifying the live instance"
for _ in $(seq 1 30); do curl -fsS "$ORIGIN/api/status" >/dev/null 2>&1 && break; sleep 1; done
if command -v node >/dev/null; then
  node scripts/verify-instance.js "$ORIGIN" --min-version "${TARGET#v}"
else
  echo "node is not installed on the host: verify from any machine with"
  echo "  node scripts/verify-instance.js $ORIGIN --min-version ${TARGET#v}"
fi
echo "==> updated to $TARGET ($COMMIT)"

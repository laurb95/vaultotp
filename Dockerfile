# syntax=docker/dockerfile:1
FROM node:22-bookworm-slim AS build
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
RUN npm ci
COPY client ./client
COPY scripts ./scripts
COPY server ./server
COPY shared ./shared
# The /help pages are built from the user guides.
COPY docs/USER_GUIDE.md docs/USER_GUIDE.ro.md ./docs/
COPY release ./release
COPY release-key.json ./
# The commit is part of the build manifest; it must match the release tag's commit
# for the signature to verify (deploy/update.sh passes it).
ARG GIT_COMMIT=
ENV GIT_COMMIT=${GIT_COMMIT}
RUN npm run build \
 && if [ -f release/build-manifest.sig ]; then \
      cp release/build-manifest.sig client/dist/ && node scripts/verify-dist.js client/dist; \
    else echo "WARNING: unsigned build (no release/build-manifest.sig)"; fi \
 && npm prune --omit=dev

FROM node:22-bookworm-slim
ENV NODE_ENV=production
WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/client/dist ./client/dist
COPY --from=build /app/server ./server
COPY --from=build /app/scripts/enroll-token.js ./scripts/enroll-token.js
COPY package.json ./
RUN mkdir -p /data && chown node:node /data
USER node
ENV DB_PATH=/data/vaultotp.db
CMD ["node", "server/index.js"]

# PartnerIT server image: the Nuxt server built in one stage, run by an unprivileged user in another.
# Build from this directory (the build context must be partnerit-server/, so nothing outside it can enter the image):
#   docker build -t ghcr.io/partnerit-pl/partnerit-server:dev .
# scripts/release.sh builds and publishes it for a version. docker-compose.release.yml runs it with PostgreSQL.

# By its tag on purpose, not by a digest: every release is built on the base with the security fixes of that day.
ARG NODE_IMAGE=node:26-bookworm-slim

# ---- build: dependencies, the Nuxt build and the two command-line tools ----
FROM ${NODE_IMAGE} AS build
WORKDIR /src
COPY package.json package-lock.json ./
# The postinstall script (`nuxt prepare`) needs the sources, so it is skipped here and run by the build.
RUN npm ci --ignore-scripts
COPY . .
RUN npx nuxt prepare && npx nuxt build
# `npm run migrate` and `npm run create-admin` need tsx and the sources, which the built server does not carry.
# Bundle them, with their dependencies, into single files that run on plain Node.
RUN mkdir -p /out/scripts \
 && for tool in migrate create-admin; do \
      npx esbuild "scripts/$tool.ts" --bundle --platform=node --format=esm --target=node22 \
        --external:pg-native \
        "--banner:js=import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);" \
        "--outfile=/out/scripts/$tool.mjs" --log-level=warning; \
    done

# ---- run ----
FROM ${NODE_IMAGE} AS run
ARG VERSION=dev
LABEL org.opencontainers.image.title="PartnerIT server" \
      org.opencontainers.image.description="Login and shared database for the PartnerIT desktop application" \
      org.opencontainers.image.source="https://github.com/PartnerIT-pl/partnerit" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}"
ENV NODE_ENV=production \
    NITRO_HOST=0.0.0.0 \
    NITRO_PORT=3000
WORKDIR /app
COPY --from=build /src/.output ./.output
COPY --from=build /out/scripts ./scripts
COPY --from=build /src/drizzle ./drizzle
# The notices of the libraries in the pages' client bundle (written by scripts/third-party-js.mjs, checked by
# scripts/check-notices.sh): the licences ask for them in every copy. The build fails without the file.
COPY THIRD_PARTY_NOTICES /usr/share/doc/partnerit-server/THIRD_PARTY_NOTICES
# The `node` user (uid 1000) of the base image; the files stay owned by root and are read-only to it.
USER node
EXPOSE 3000
# /api/health answers 503 until the database is reachable and the schema is current (run scripts/migrate.mjs first).
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.NITRO_PORT||3000)+'/api/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
CMD ["node", ".output/server/index.mjs"]

# syntax=docker/dockerfile:1.7
# KòbòGuard Hardened Multi-Stage OCI Build (@AskYoshik "Docker in 5 Pages" Standard)
# - Pinned minor base tag (never floating :latest)
# - Lockfile-first layer caching + BuildKit npm cache mount
# - Multi-stage Next.js standalone build (strips compilers, devDependencies & CVEs)
# - Non-root USER (uid 10001), zero secrets in ENV/ARG, real /api/health HEALTHCHECK, JSON exec CMD

FROM node:22.14-bookworm-slim AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts && npm cache clean --force

FROM node:22.14-bookworm-slim AS builder
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1 \
    KOBOGUARD_STANDALONE=1
# NEXT_PUBLIC_* values are compiled into the client bundle at BUILD time (runtime env can't set
# them). They are public (not secrets), so build args are fine. Production refuses to boot without
# the Turnstile site key and controller details (lib/productionConfig.ts).
ARG NEXT_PUBLIC_TURNSTILE_SITE_KEY=""
ARG NEXT_PUBLIC_KOBOGUARD_CONTROLLER_NAME=""
ARG NEXT_PUBLIC_KOBOGUARD_CONTROLLER_ADDRESS=""
ARG NEXT_PUBLIC_KOBOGUARD_PRIVACY_EMAIL=""
ARG NEXT_PUBLIC_KOBOGUARD_DPO_CONTACT=""
ENV NEXT_PUBLIC_TURNSTILE_SITE_KEY=$NEXT_PUBLIC_TURNSTILE_SITE_KEY \
    NEXT_PUBLIC_KOBOGUARD_CONTROLLER_NAME=$NEXT_PUBLIC_KOBOGUARD_CONTROLLER_NAME \
    NEXT_PUBLIC_KOBOGUARD_CONTROLLER_ADDRESS=$NEXT_PUBLIC_KOBOGUARD_CONTROLLER_ADDRESS \
    NEXT_PUBLIC_KOBOGUARD_PRIVACY_EMAIL=$NEXT_PUBLIC_KOBOGUARD_PRIVACY_EMAIL \
    NEXT_PUBLIC_KOBOGUARD_DPO_CONTACT=$NEXT_PUBLIC_KOBOGUARD_DPO_CONTACT
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build
# Bake OCR language data into the image (read-only at runtime; see lib/ocrPool.ts)
RUN node scripts/prefetch-ocr-data.mjs /app/ocr-data

FROM node:22.14-bookworm-slim AS runner
WORKDIR /app

ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    KOBOGUARD_CONTAINER=1 \
    KOBOGUARD_STDOUT_LOGS=true \
    KOBOGUARD_DATA_DIR=/var/lib/koboguard \
    KOBOGUARD_OCR_DATA_DIR=/app/ocr-data \
    KOBOGUARD_OCR_WORKERS=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3005

# Create dedicated non-root user & durable volume mountpoint in one layer
RUN groupadd --system --gid 10001 koboguard \
    && useradd --system --uid 10001 --gid koboguard --home-dir /app --shell /usr/sbin/nologin koboguard \
    && mkdir -p /var/lib/koboguard \
    && chown -R koboguard:koboguard /var/lib/koboguard

COPY --from=builder --chown=koboguard:koboguard /app/public ./public
COPY --from=builder --chown=koboguard:koboguard /app/.next/standalone ./
COPY --from=builder --chown=koboguard:koboguard /app/.next/static ./.next/static
COPY --from=builder --chown=koboguard:koboguard /app/ocr-data ./ocr-data

USER koboguard

# EXPOSE is documentation metadata only (host binding is restricted to 127.0.0.1 in compose)
EXPOSE 3005

# Real HTTP readiness probe (never `CMD true`)
HEALTHCHECK --interval=20s --timeout=4s --start-period=10s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:3005/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]

# JSON exec form ensures node runs as PID 1 and receives SIGTERM directly for zero-drop drain
CMD ["node", "server.js"]

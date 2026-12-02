# Deploying KòbòGuard

## Shape: one container on one VM

KòbòGuard runs as **exactly one** Docker container (`docker-compose.yml`) on a small VM (2 GB RAM,
EU region), behind Cloudflare. Do **not** run two instances and do **not** deploy to a serverless
host yet:

- Some state is still per-process: the CTI store and audit display cache (`/var/lib/koboguard`
  volume), SSE concurrency counters, OCR pool, triage/OCR caches, Telegram media-group buffering.
  Rate limits, quotas, AI budgets, Telegram dedup/consent/language, case records, consent and
  privacy requests are already shared (Upstash/Supabase).
- Vercel-style hosts cap request bodies (~4.5 MB) and function duration; SSE + OCR don't fit.

Scaling past one instance means first moving the remaining per-process state listed above.

## One-time setup (2 GB EU Ubuntu 24.04 LTS VPS)

1. **Provision a 2 GB `x86_64` EU VPS**: e.g. **Hetzner Cloud `CX22`** (Falkenstein `fsn1` / Nuremberg `nbg1`, Ubuntu 24.04 LTS), **DigitalOcean Basic 2 GB Droplet** (Frankfurt `fra1` / London `lon1`), or **AWS Lightsail 2 GB** (`eu-west-1` Ireland — co-located with Supabase & Upstash).
2. **Clone & copy `.env.local` onto the VM**:
   - Production refuses to boot (`lib/productionConfig.ts`) without a trusted client-IP source, Upstash, Supabase, Turnstile keys, and the privacy-notice controller details (`NEXT_PUBLIC_KOBOGUARD_CONTROLLER_NAME` + `NEXT_PUBLIC_KOBOGUARD_PRIVACY_EMAIL`).
   - Set `KOBOGUARD_ALERT_WEBHOOK_URL` (Slack/Discord) and `KOBOGUARD_READY_TOKEN` (`openssl rand -hex 24`).
3. **Run the automated hardened bootstrap (`scripts/bootstrap-eu-vps.sh`)**:
   ```bash
   sudo bash /opt/koboguard/scripts/bootstrap-eu-vps.sh
   ```
   This enables a 2 GB `/swapfile`, locks inbound ports with `ufw` (OpenSSH only, keeping `3005` strictly on `127.0.0.1`), installs official Docker + `cloudflared`, sets `KOBOGUARD_TRUST_CF_HEADER=true` + `KOBOGUARD_CF_ORIGIN_LOCKED=true`, pulls and starts `koboguard-ai` (`docker compose pull && docker compose up -d`), persists `scripts/egress-firewall.sh br-koboguard` via `systemd`, verifies `http://127.0.0.1:3005/api/ready`, and launches a Cloudflare HTTPS Quick Tunnel (`https://<slug>.trycloudflare.com`) until your custom domain is registered.
   - **Pre-domain Quick Tunnel note**: Add the generated `<slug>.trycloudflare.com` hostname to your Cloudflare Turnstile widget's allowed domains list.
   - **Custom domain cutover (`koboguard.ng`)**: Once the domain zone is active in Cloudflare, bind the hostname route to Named Tunnel `koboguard-vm-origin`, set `CLOUDFLARE_TUNNEL_USE_NAMED="true"` in `/opt/koboguard/.env.local`, and re-run `sudo bash /opt/koboguard/scripts/bootstrap-eu-vps.sh`.
4. **Supabase** (Pro plan recommended for daily backups/PITR): enable `pg_cron`, then apply every file in `supabase/migrations/` in order.
5. **GitHub**: add the `NEXT_PUBLIC_*` values as repository *Variables* (they are compiled into the page — CI passes them as Docker build args).
6. **Uptime monitor** (any external service): `GET https://<domain-or-quick-tunnel>/api/ready` every 1–5 min, alert on non-200. For details: `Authorization: Bearer $KOBOGUARD_READY_TOKEN`.

## Deploy and roll back

CI (`.github/workflows/ci.yml`) runs lint/typecheck/tests/build on every push and, on `main`,
pushes `ghcr.io/<owner>/<repo>:<commit-sha>`.

```bash
# deploy a specific commit
export KOBOGUARD_IMAGE=ghcr.io/<owner>/<repo>
export KOBOGUARD_IMAGE_TAG=<commit-sha>
docker compose pull && docker compose up -d
curl -fsS https://<domain>/api/ready

# roll back: same commands with the previous commit SHA
```

After changing anything in `lib/everydaySafety.ts`'s directory, bump `USSD_DIRECTORY_SW_VERSION`
and `CACHE_NAME` in `public/sw.js` together so installed PWAs refresh the offline directory.

## What to watch

- Alerts in the webhook channel (`level: "error"` logs, throttled, content-free).
- `/api/ready` details: `breakers` (an `OPEN` AI provider), `ocr.waiting` (screenshot backlog),
  `memoryMb`.
- Logs: `cloud_ai_fallback_used` / `CHECK_INCOMPLETE` rate (all AI providers failing), 429s.

## Local gotcha

Don't run `npm run build` while `npm run dev` is running: both write `.next/` and corrupt each other
("Loading chunk failed", missing `./NNNN.js` chunks). To verify a production build while dev is
running, build elsewhere: `KOBOGUARD_DIST_DIR=.next-verify npx next build`.

## Beta routines

- Weekly: `npm run feedback:triage` — untriaged "Report mistake" reports; turn real misses into
  eval cases, then set `triage_status` in Supabase.
- Before/after model or prompt changes: `npm run eval:coverage` against a running server — per
  scam type, was it flagged? (Uses your AI keys, ~18 scans.)
- Monthly: re-check the emergency directory and move `USSD_DIRECTORY_NEXT_REVIEW_DUE` forward —
  CI fails once the date passes, and the app warns users the numbers may be out of date.

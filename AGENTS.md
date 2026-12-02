# KòbòGuard AI — Agent Harness Map (`AGENTS.md`)

> **Map, not a manual (~85 lines):** Read this file first, then open deeper docs in `docs/` **only when your task needs them**.

## 1. Quick Commands (Bootstrap, Verify & Run)

- **One-Command Session Setup & Sensor Gate:** `./scripts/setup.sh`
- **Structural Harness & Docker Linter (Teaching Sensors):** `npm run harness:lint`
- **Typecheck + Unit/Adversarial + Golden AI Evals:** `npm run typecheck && npm test`
- **Production Build & Local Server (`port 3005`):** `npm run build && npm run start -- --port 3005`
- **Hardened Container Stack (`127.0.0.1:3005`):** `docker compose up -d --build`

## 2. On-Demand Documentation Map (Open Only When Needed)

- **System & AI Pipeline Architecture:** `docs/architecture.md` (Multi-image OCR, Live DNS/MX/RDAP/OpenPhish, Hybrid BM25+Vector RAG, Gemini/OpenRouter/Groq waterfall, SSE streaming, Four Golden Signals).
- **Testing, Golden Evals & Teaching Sensors:** `docs/testing-and-evals.md` (`lib/evalSuite.ts`, `lib/agentHarness.ts` Builder/Evaluator split, adding regression cases from `👎` user feedback).
- **Hardened Container & Deploy Spec:** `docs/docker-hardening.md` (Multi-stage standalone build, non-root `cap_drop=ALL`, `read_only` rootfs + `tmpfs` + named volume, `SIGTERM` drain).
- **Deploy Runbook & Launch Plan:** `docs/deploy.md` (single instance, SHA deploys/rollback, monitoring) and `docs/LAUNCH_PLAN.md` (phased launch blockers & decisions).
- **Session Shift Notes & Verified Feature Ledger:** `PROGRESS.md` and `features.json` (flip `"passes": true` *only* after automated tests pass).

## 3. 3-Tier Permissions Blast Radius (`lib/agentHarness.ts`)

1. **Always Allowed:** Read/search repo files, run `typecheck`/`vitest`/`harness:lint`, and run passive SSRF-guarded DoH/RDAP/OpenPhish/RAG lookups.
2. **Ask Human First:** Surface `DIAL_USSD` (`##002#`), bank freeze codes, and WhatsApp broadcasts strictly as user-confirmed UI buttons — never auto-trigger external communications or deploys.
3. **Never:** Commit or log `.env.local` secrets (`GEMINI_API_KEY`, `OPENROUTER_API_KEY`, `GROQ_API_KEY`, `TELEGRAM_BOT_TOKEN`), probe RFC1918/metadata IPs (`169.254.169.254`), mount `/var/run/docker.sock`, or generate offensive phishing content.

## 4. Golden Rules Learned from Real Mistakes (Enforced by Sensors)

- **Rogue 2FA Email / Account Review != SAFE:** Screenshots showing `"Check Your Email"` (`@smtpany.com` / `"Reset now via SMS"`) or WhatsApp `"Account in review"` MUST classify as `ACCOUNT_HIJACK_RESCUE` + `ACTIVE_HIJACK` with a `##002#` USSD card (`sensor-rogue-2fa-never-safe`).
- **Never Dial Attacker Forwarding Codes:** Never place `*21*`, `*67*`, `*61*`, `*62*`, or `*004*` inside a `DIAL_USSD` action button (`sensor-safe-ussd-allowlist` blocks and replaces with `##002#`).
- **Fake Credit Alert Arithmetic:** When `Credit Amount > Available Balance` without overdraft proof, flag as a fabricated transfer alert (`SCAM_DETECTED`).
- **Gemini `v1` Multimodal Schema:** Wrap `{ type: "image" }, { type: "text" }` blocks inside `[{ type: "user_input", content: contentBlocks }]`.
- **Zero Debug Noise & Secret Hygiene:** Use `logStructuredJson` in `lib/observability.ts` — zero `console.log` in `app/` or `lib/`.

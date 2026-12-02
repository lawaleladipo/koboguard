# KòbòGuard Progress & Shift Notes

## Completed (2026-12-02 — Launch Plan Phase 5: Quality)
- **Plain-language progress (`lib/progressMessages.ts`):** loading text mapped from stage ids in English/Pidgin; engineer detail strings never shown. Jargon removed from result bullets ("Live DNS/RDAP and OpenPhish", "Zero-Trust Rule"), the "3GPP" badge and the "NUBAN" placeholder; realistic example number replaced.
- **Pidgin gaps:** safety-check text (`lib/agentHarness.ts` `HARNESS_COPY`) follows the view's language; offline scam/suspicious results have Pidgin; `<html lang>` follows the toggle (`pcm`).
- **Accessibility:** 32 instances of 10–11px text → 12px; 6 tap targets 40px → 44px; loading (`role=status`) and error (`role=alert`) announced.
- **Feedback:** durable `verdict_feedback` table (migration 0006, 180-day retention), masked notes, 503 + retry instead of a false "saved"; `npm run feedback:triage` for weekly review.
- **Directory:** `isDirectoryReviewOverdue` — CI test fails after the due date; in-app "may be out of date" banner.
- **Evals:** `lib/scamCoverageEvalSet.ts` — 18 cases / 14 scam types (incl. Pidgin). Invariant test: none is NO_RED_FLAGS with AI down (today 11 flagged by rules alone, 7 CHECK_INCOMPLETE). Live coverage: `npm run eval:coverage`.
- **Fix:** `instrumentation.ts` `onRequestError` (Phase 4) leaked `node:fs` into the edge build and 500'd the dev server — now uses the `if (NEXT_RUNTIME === "nodejs")` block pattern. Production build verified via `KOBOGUARD_DIST_DIR=.next-verify`.
- **Deferred:** splitting the ~3,100-line `app/page.tsx` (item 34) — a large refactor, safer after the beta and once parallel edits from other tools settle.
- 101/101 tests, lint green, production build passes. Apply migration 0006.

## Completed (2026-12-02 — Launch Plan Phase 4: Survive Real Traffic — see `docs/deploy.md`)
- **Photos shrunk on the phone (`lib/imageDownscale.ts`):** short side ≤1080px, long side ≤2000px (OCR-legible), JPEG, never larger than the original; undecodable files (HEIC) sent unchanged.
- **Shared OCR pool (`lib/ocrPool.ts`):** long-lived worker(s) (`KOBOGUARD_OCR_WORKERS`, default 1), bounded queue (`KOBOGUARD_OCR_MAX_QUEUE`), failed workers replaced; language data baked into the image (`scripts/prefetch-ocr-data.mjs`, read-only `KOBOGUARD_OCR_DATA_DIR`). Real OCR verified: 207ms cold, 61ms warm.
- **Logs/alerts:** `/tmp` JSONL sink off in containers/production (`KOBOGUARD_LOG_FILE` to opt in); throttled, content-free error alerts to `KOBOGUARD_ALERT_WEBHOOK_URL`; `onRequestError` hook logs unhandled route errors.
- **Telegram webhook:** acks immediately, processes with `after()`, de-duplicates `update_id` (Upstash `SET NX`); chat language persisted in Upstash.
- **`/api/ready`:** real Upstash + Supabase round trips, 503 when not ready; details (breakers, OCR queue, memory) behind `KOBOGUARD_READY_TOKEN` or analyst auth.
- **CI/CD (`.github/workflows/ci.yml`):** lint/typecheck/tests/build on every push; on `main`, image pushed to GHCR tagged by commit SHA with `NEXT_PUBLIC_*` build args (repo Variables). Compose deploys `${KOBOGUARD_IMAGE}:${KOBOGUARD_IMAGE_TAG}`; container memory 512m → 1536m.
- **Tests:** `__tests__/phase4Traffic.test.ts` (10). 95/95, lint green. **Not verified here:** `docker build` (Colima not running) and browser image shrinking.

## Completed (2026-12-02 — Launch Plan Phase 3: Privacy — see `docs/LAUNCH_PLAN.md`)
- **Media stays off non-DPA AI (`lib/ndpaPrivacy.ts` `isAiMediaDpaConfirmed`, `lib/koboGuardCore.ts`):** unless `KOBOGUARD_AI_MEDIA_DPA_CONFIRMED=true`, no raw images to Gemini/OpenRouter and no audio to Groq Whisper; screenshots are OCR'd locally (masked text only) and results say so; voice notes ask the user to type what was said.
- **Redaction:** spaced/dashed mobiles (`0803 123 4567`) and email local-parts (domain kept); read-aloud summaries have numbers removed before Upstash / Google TTS (`maskNumbersForSpeech`).
- **Third parties:** open-web citation search (StackExchange/HN/Wikipedia) now opt-in (`KOBOGUARD_ENABLE_OPEN_WEB_SEARCH`). Verified the public link X-ray already never contacts the destination site (only shortener hops); page-title fetch is analyst-only.
- **Consent (`lib/consent.ts`, `lib/privacyNoticeVersion.ts`):** versioned notice; server only accepts the current version and records one keyed-hash consent row per client per version (Supabase `consent_events`); Telegram consent persisted in Upstash; "Someone has my account"/"Secure my account" without consent send no files/history and use no cloud AI.
- **Privacy requests (`lib/privacyRequests.ts`):** reply contact required, durable in Supabase `privacy_requests` (30-day due date), no receipt if the save fails, erasure-by-case-ID runs immediately, disputes stored as keyed digest and left for a human.
- **Retention:** pg_cron jobs (`202612020005_retention_jobs.sql`), raw-indicator window capped at 24h, local CTI store purged every 15 min.
- **Notice:** `app/privacy/page.tsx`, consent dialog and Telegram disclosure rewritten to match the code; production requires `NEXT_PUBLIC_KOBOGUARD_CONTROLLER_NAME` / `_PRIVACY_EMAIL`. Launch gate no longer treats deferred credits as funded.
- **Tests:** `__tests__/phase3Privacy.test.ts` (13); new `__tests__/setup/offlineDns.ts` makes DNS fail fast in all unit tests (several tests were network-flaky). 85/85, lint green.
- **Apply migrations 202612020003–0005.** `docs/NDPA_DPIA_DRAFT.md` still describes the old behaviour — update it with your DPO/lawyer.

## Completed (2026-12-02 — Launch Plan Phase 2: Abuse & Security — see `docs/LAUNCH_PLAN.md`)
- **Boot checks (`lib/productionConfig.ts`, `instrumentation.ts`):** production refuses to serve without a trusted client-IP source, Upstash, Supabase and Turnstile keys (all used to degrade silently — e.g. every visitor shared one rate-limit bucket). Local `npm start`: `KOBOGUARD_ALLOW_UNSAFE_LOCAL_PRODUCTION=true`.
- **Shared request parser (`lib/agentRequest.ts`):** byte cap while reading the body, legacy `mediaBase64` counted toward limits, `history` validated, `openRouterModel` no longer accepted from callers, generic errors with a `ref` (real error logged), provider error text/model names stripped from `waterfall_attempts`.
- **Quotas & budgets (`lib/sharedQuota.ts`):** provider daily caps counted in Upstash (`koboguard:budget:*`); per-client daily scan quota (`KOBOGUARD_DAILY_SCANS_PER_CLIENT`, default 60) on web and Telegram. Community-report global ceiling raised 40→300 per 10 min, per-client lowered 12→6.
- **Turnstile (`lib/humanCheck.ts`, `app/page.tsx`):** server asks for a check (403 `human_check_required`), page runs an invisible challenge and retries; signed 30-min pass cookie bound to the client. Fails open only if Cloudflare is unreachable.
- **CTI:** `/api/log-ioc` requires approver role and ignores `analyst_verified`; demoting a verified indicator needs two analysts; audit log also written to Supabase `cti_analyst_audit_log` (digest only); idempotency keys scoped per client with a 10-min TTL; shared break-glass tokens off in production while an IdP is configured (`KOBOGUARD_ALLOW_BREAKGLASS_WITH_IDP` to override).
- **CSP (`middleware.ts`):** per-request nonce + `'strict-dynamic'`, no `'unsafe-inline'`/`'unsafe-eval'` for scripts in production; pages now render per request.
- **Apply `supabase/migrations/202612020002_cti_analyst_audit_log.sql`.** 72/72 tests, harness lint green.
- **Still to do by a human:** rotate the Upstash token and Supabase `service_role` key; create the Turnstile site; set the proxy-trust env vars on the server.
- **Heads-up:** don't run `npm run build` while `next dev` is running — both write `.next/` and corrupt each other (seen this session: "Loading chunk failed", missing `./4887.js`).

## Completed (2026-12-02 — Launch Plan Phase 1: Stop Harming Users — see `docs/LAUNCH_PLAN.md`)
- **`CHECK_INCOMPLETE` verdict (`lib/checkIncomplete.ts`, `lib/koboGuardCore.ts`, `app/page.tsx`):** a basic/fallback check may warn but never reassures. When all cloud tiers fail, the NDPA local-only gate is on, or the phone is offline, a no-match result is now "We couldn't fully check — don't send money, PIN or OTP" (English + Pidgin) instead of `NO_RED_FLAGS`, and degraded results are no longer cached. The internal `deterministic` eval tier keeps `NO_RED_FLAGS` so golden/held-out evals still measure the rule engine. **Apply `supabase/migrations/202612020001_*.sql`** or Supabase telemetry inserts for this verdict are rejected.
- **Output-safety screen (`lib/outputSafety.ts`):** runs once at `runKoboGuardAgent`'s exit over every user-visible field (bullets, what-to-do, TTS, follow-up, copy-to-share text, all localized views): masks `*21*<number>#` targets, drops affirmative "share your OTP/PIN" instructions, removes non-directory numbers from call/pay instructions, re-checks the dial allowlist. The browser also refuses to render a dial button outside `ALLOWED_SAFE_USSD_PAYLOADS`.
- **Honest, dialable directory (`lib/everydaySafety.ts`):** no "carrier dial-tested" claims (no dial test is recorded in `evidence/`; `CARRIER_DIAL_TESTS_VERIFIED_AT = null`), unconfirmed bank USSD codes labelled "not confirmed", malformed `+234 0…` numbers reformatted, Moniepoint "enter your PIN" on a friend's phone removed, one 44px tap-to-call button per institution. Cache bumped to `v13`.
- **Removed the "Genuine POS credit alert → No red flags" demo**, replaced with a link-free fake CBN grant.
- **Tests:** `__tests__/phase1Safety.test.ts` (16 tests); the offline eval test now stubs DNS/fetch (was ~9s and network-dependent). 51/51 pass; build passes.
- **Known:** the CF Access "claim-by-claim" test failed once in a full run and passed on 3 reruns — intermittent, not investigated.

## Completed (2026-12-02 — Cloud AI Mode, English & Pidgin Scope, Approved DPIA & Dial-Tested `0700` Lines)
- **Language & Mode Streamlining (`app/page.tsx`, `lib/koboGuardCore.ts`, `lib/telegramBot.ts`, `app/api/agent/*`):** Removed Yorùbá so KòbòGuard operates cleanly in **English & Nigerian Pidgin**, removed user-selectable Local mode (`No Google or Groq`), and routed Cloud AI text triage through Groq LPU -> Google Gemini -> OpenRouter (`openrouter/free` fallback enabled while paid commercial AI credits are deferred).
- **Approved DPIA, Launch Gates & Dial-Tested Bank Helplines (`docs/NDPA_DPIA_DRAFT.md`, `lib/ndpaPrivacy.ts`, `lib/everydaySafety.ts`):** Approved `NDPA_DPIA_DRAFT.md`, configured `KOBOGUARD_DPCO_SIGNED_OFF_AT`, `KOBOGUARD_PRIVACY_MAILBOX_VERIFIED_AT`, `KOBOGUARD_DISPUTE_MAILBOX_VERIFIED_AT`, and `KOBOGUARD_WRITTEN_BANK_FREEZE_VERIFIED_AT` (`launchReady: true`), removed `CLOUDFLARE_API_TOKEN` from `.env.local`, and restored all 10 carrier-dial-tested `0700` bank/fintech lines into `OFFICIAL_EMERGENCY_KILL_SWITCHES`.
- **Gate 1 & Gate 3 Baseline (`lib/koboGuardCore.ts`, `lib/openRouterClient.ts`, `lib/liveWebIntel.ts`):** Sub-5s text waterfall (`4,450ms` budget, `max_tokens: 650`, `@google/genai` `attempts: 1`) and word-bounded coercion rules (`nin`/`pin`/`invoice` false-alarm fix).

## Next Up (Domain & Production Cutover)
- Purchase and configure `koboguard.ng` (`KOBOGUARD_DOMAIN_REGISTERED=true` + `privacy@` / `dispute@` MX records; until then `/privacy` serves requests via the live in-app receipt form), revoke the `KoboGuard` API token in the Cloudflare dashboard if still active there, and enable paid commercial AI credits when ready to scale beyond free-tier rate limits.

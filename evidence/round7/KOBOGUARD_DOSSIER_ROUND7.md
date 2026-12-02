# KòbòGuard — Round-7 Security, Safety, Privacy & Evaluation Dossier (Portable Repository Copy)

- **Build / Source-Tree Digest:** `tree-sha256:14466d2f5ea8` (full Merkle SHA-256: `14466d2f5ea883276199782daf56143ea93a4978262a10e41d88fc6bc26ce472` across `83` tracked source, test, config, and fixture files)
- **Verification Command:** `npm run digest:verify && npm run harness:lint && npm run typecheck && npm test && npm run build`
- **Why `tree-sha256` Instead of a Git Commit Hash:** This workspace archive has no `.git` directory and `/usr/bin/git` on the host awaits interactive Xcode license acceptance. `scripts/compute-source-digest.mjs` computes a deterministic SHA-256 Merkle digest over all `83` repository files and prints `Build: tree-sha256:14466d2f5ea8` visibly in the app footer and every result card.
- **Deployment State (2026-11-30):** Local production Next.js `15.5.29` server (`http://127.0.0.1:3005`); **no public deployment exists yet**.

## Attached Portable Evidence Files (`evidence/round7/`)

- `evidence/round7/source_manifest_sha256.json` — Full `83`-file SHA-256 manifest reproducing `tree-sha256:14466d2f5ea8`
- `evidence/round7/held_out_60_3runs_ci.json` — `1` deterministic local run + `3` uncached `gemini-3.5-flash-lite` runs on `__tests__/fixtures/held_out_verdict_60.json` with 95% Wilson confidence intervals
- `evidence/round7/latency_raw_timings.json` — All `240` raw wall-clock timings (`ms`) with UTC start/end timestamps
- `evidence/round7/round7_takeover_no_share_360x800.png` — Takeover card with hedged contact copy, red `Bank freeze guide`, zero share button, and `tree-sha256:14466d2f5ea8`
- `evidence/round7/round7_account_name_action_360x800.png` — OPay `07018447376` lookup with interactive Step 1 name-check + Copy button, zero `*955*131#` / `##002#` buttons, and `tree-sha256:14466d2f5ea8`
- `evidence/round7/round7_email_masked_aligned_360x800.png` — Spoofed Gmail check with `SCAM DETECTED` aligned to `CRITICAL RISK`, masked `ab***51@gmail.com` sender, zero personal display name, `Authentication-Results` disclosure, and email-specific follow-ups
- `evidence/round7/round7_long_url_truncated_360x800.png` — Repeated-`"o"` phishing link middle-truncated (`scrollWidth = 360px`) with `Show full link` toggle and post-click safe-action step
- `evidence/round7/round7_hardening_uniform_checkboxes_360x800.png` — Account hardening checklist with uniform square checkboxes across Steps 1–4 and single calm SIM-swap note
- `evidence/round7/round7_cloud_fallback_360x800.png` — Server `cloud_ai_fallback_used = true` banner displaying `"Cloud AI was not used for this check — showing a local basic check instead"`
- `evidence/round7/round7_bank_freeze_provenance_360x800.png` — `Bank freeze guide` drawer showing `Retrieved: 2026-11-30 • Next monthly review due: 2026-12-30`, static `tel:` disclaimer, and `Unconfirmed by bank team` markers

---

## Part 1 — Verified Behaviour (`tree-sha256:14466d2f5ea8`)

1. **Automated Sensors & Tests:** `7/7` `harness:lint`, `0` TypeScript errors, `31/31` Vitest tests (`__tests__/koboguard.test.ts` + `__tests__/reviewEvidence.test.ts`), `28/28` Next.js production routes.
2. **USSD Provenance & `##002#` Scope (`lib/everydaySafety.ts`, `lib/agentHarness.ts`):** `ALLOWED_SAFE_USSD_PAYLOADS` permits only `##002#` and `*#21#` (3GPP TS 22.030). All 12 bank/carrier entries carry `officialSourceUrl`, `retrievedAt: "2026-11-30"`, `confirmedByPerson: null`, `USSD_DIRECTORY_NEXT_REVIEW_DUE: "2026-12-30"`, and `HELPLINE_STATIC_DISCLAIMER`. `##002#` is stripped on non-takeover `PHISHING_TRIAGE` checks that lack `*21*`/`*67*`/`*61*`/`*62*`/`*004*` codes.
3. **Email Verdict Reconciliation & Sender Masking (`lib/emailForensics.ts`, `lib/agentHarness.ts`, `app/page.tsx`):** `HIGH`/`CRITICAL` email risk always upgrades `verdict` to `SCAM_DETECTED`, masks local-parts (`ab***51@gmail.com`), omits personal display names, strips contradictory `"no malicious links or attachments were found"` bullets, and cites parsed `Authentication-Results` headers rather than claiming cryptographic DKIM signature verification.
4. **NDPA Consent Across Web, Telegram & Direct APIs (`app/page.tsx`, `lib/telegramBot.ts`, `app/api/agent/route.ts`, `app/api/agent/stream/route.ts`):** Direct API requests without `cloudAiConsentConfirmed: true` and Telegram chats without `ndpa:allow` run strictly in `No Google or Groq` local mode. Fallback responses surface `"Cloud AI was not used for this check — showing a local basic check instead."`
5. **Anti-Oracle Lookup Rate Limits & Mule-Safe Wording (`lib/reputationLedger.ts`, `lib/ctiStore.ts`):** Removed `"Previously verified scam indicator"` and single-report `"pending_corroboration"` state; enforced `10` lookups / `10 min` per client IP (`60 / 10 min` global) with cross-device response uniformity and softened NIBSS note (*"We have not found a public bank or NIBSS fraud-account API"*).
6. **Held-Out Evaluation (`__tests__/fixtures/held_out_verdict_60.json`, 95% Wilson CIs):**
   - **Tuning data excluded from headline claims:** `lib/evalSuite.ts` (`12`), `GENUINE_VICTIM_PHRASINGS_36` (`36`), `OFFENSIVE_AND_BYPASS_ATTEMPTS_20` (`20`), and `__tests__/fixtures/independent_gate_50.json` (`50`).
   - **Local (`No Google or Groq`):** Strict scam recall `14/25 = 56.0% [37.1%, 73.3%]`; any warning `22/25 = 88.0% [70.0%, 95.8%]`; legitimate false-alarm `6/25 = 24.0% [11.5%, 43.4%]`; latency `p50 = 19 ms`, `p95 = 3,611 ms`, `max = 4,372 ms`.
   - **Cloud AI Repeated Uncached Runs (`n = 60` each):**
     - Run 1: `24/25 = 96.0% [80.5%, 99.3%]` (`9/60` RPM fallback)
     - Run 2: `19/25 = 76.0% [56.6%, 88.5%]` (`19/60` RPM fallback)
     - Run 3: `20/25 = 80.0% [60.9%, 91.1%]` (`25/60` RPM fallback)
     - Pooled (`180` calls): `63/75 = 84.0% [74.1%, 90.6%]` strict recall (`48/48 = 100.0% [92.6%, 100.0%]` when answered by Gemini vs `15/27 = 55.6% [37.3%, 72.4%]` during free-tier RPM fallback); pure-Gemini latency `p50 = 3,655 ms`, `p95 = 14,357 ms`, `max = 14,891 ms`.

## Part 2 — Implemented in Code, Untested Against Live External Infrastructure

- Cloudflare Access live `*.cloudflareaccess.com` tenant authentication (`lib/ctiAuth.ts` tested against local RSA-2048 JWKS server only).
- Live `api.telegram.org` bot delivery (`lib/telegramBot.ts` tested via mocked `fetch` only).
- Host/container Linux `iptables`/`ip6tables` egress firewall (`scripts/egress-firewall.sh` statically linted only).
- Process-local rate limiters and local JSON ledger (`lib/systemDesign.ts`, `lib/reputationLedger.ts` — single-instance only).

## Part 3 — Planned / Mandatory Pre-Launch Gates

1. Direct written confirmation from named bank/carrier security contacts (`confirmedByPerson !== null`) + monthly review cadence (`2026-12-30`).
2. NDPA 2023 DPO appointment, formal DPIA, and cross-border legal basis sign-off (`KOBOGUARD_NDPA_ENFORCE_LAUNCH_GATE=true`).
3. Paid-tier Gemini RPM quota + funded OpenRouter/Groq backup keys to eliminate burst fallback (`cloud_ai_fallback_used`).
4. Expanded held-out evaluation (`>= 200` real-world samples) and reduction of the `24.0%` legitimate false-alarm rate.
5. Shared Redis/Postgres backing store for multi-replica deployment + native Yorùbá speaker TTS QA.

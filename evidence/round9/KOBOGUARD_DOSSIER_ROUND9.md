# KòbòGuard Pre-Launch Security & Architecture Assessment Dossier

**Prepared:** `2026-12-01`  
**Source Tree Digest:** `tree-sha256:acff0c4f7ef1` (`88` source/test/config files; frozen `2026-12-01T22:23:15Z` in `evidence/round9/code_freeze_record.json` and verified unchanged at `2026-12-01T22:45:35Z` via `npm run digest:verify` on Apple M2 `8`-core `arm64`, `16 GiB` RAM, macOS Darwin `25.5.0`, Node.js `v26.13.1`)  
**Stack:** Next.js `15.5.29` App Router (TypeScript), Web Crypto (`RS256` / `HMAC-SHA256`), Upstash Redis (`eu-west-1`), Supabase PostgreSQL 17 (`eu-west-1`), Cloudflare Zero Trust Access  
**Languages Supported:** English, Nigerian Pidgin, Yorùbá

---

## 1. Release Status & Open Blockers (Single Authoritative List)

**Release Status: BLOCKED — KòbòGuard is not ready for public consumer release.** While Round-9 code fixes brought text-triage HTTP latency strictly below `5,000 ms` (`0 / 320` requests `> 5,000 ms`; `p95 = 1,634 ms` Local, `p95 = 4,289 ms` 3-pass Cloud, `p95 = 3,083 ms` Cloud-answered) and lowered the blind post-freeze benign false-alarm point estimate below `10%` (`5.7%` Local, `8.6%` 3-pass Cloud pooled, `6.3%` Cloud-answered), all five open blockers below must be closed before launch:

1. **Unrotated Interactive Setup Credentials (Open Task):**
   - **Upstash Redis REST token:** *Rotation date:* **Not yet rotated (open blocker).**
   - **Supabase `service_role` secret key (`sb_secret_...`):** *Rotation date:* **Not yet rotated (open blocker).**
   - **Cloudflare account-wide API key/token (`cfk_...`):** *Revocation date:* **Not yet revoked (open blocker).** *(KòbòGuard's runtime server does not read or use this key because `/cti` JWT signature checks fetch public JWKS only; once revoked in the Cloudflare dashboard, record the UTC revocation timestamp here before collecting contributor data. Zero occurrences of any secret value exist in repository files, screenshots, or evidence artifacts.)*
2. **NDPA 2023 Legal & Mailbox Prerequisites Incomplete (`launchReady: false`):**
   - No Data Protection Officer (DPO) has been appointed, controller corporate registration details are unpublished, `docs/NDPA_DPIA_DRAFT.md` is unapproved (`DRAFT — UNAPPROVED`, no licensed Nigerian DPCO opinion), and inbound/outbound mail delivery on `privacy@koboguard.ng` and `dispute@koboguard.ng` has not been tested.
   - `KOBOGUARD_DPCO_SIGNED_OFF_AT`, `KOBOGUARD_PRIVACY_MAILBOX_VERIFIED_AT`, `KOBOGUARD_DISPUTE_MAILBOX_VERIFIED_AT`, and `KOBOGUARD_WRITTEN_BANK_FREEZE_VERIFIED_AT` are unset; `KOBOGUARD_ENFORCE_LAUNCH_GATES=true` blocks external Cloud AI calls at runtime while `launchReady` is `false`.
3. **Real-World Consented Benign Corpus & Tighter Confidence Bounds Still Required (Synthetic Post-Freeze Point Estimate `< 10%`, Wilson Upper Bound `> 10%`):**
   - *Definition:* Any benign item (`expectedClass = "LEGITIMATE"`) receiving `SUSPICIOUS`, `SCAM_DETECTED`, or `ACTIVE_HIJACK` counts as a false alarm.
   - On the 80-item blind post-freeze synthetic corpus (`evidence/round9/held_out_post_freeze_80.json`, authored `2026-12-01T22:31:35Z` after `frozenAtUtc = 2026-12-01T22:23:15Z`), benign false alarms dropped from `28.0% [19.1%, 39.0%]` (Round-8 in-sample) to **`2 / 35 = 5.7% [1.6%, 18.6%]`** in Local mode and **`9 / 105 = 8.6% [4.6%, 15.5%]`** across 3 Cloud passes (`5 / 80 = 6.3% [2.7%, 13.8%]` on Cloud-answered trials; Pass 1 `4 / 35 = 11.4% [4.5%, 26.0%]`, Pass 2 `2 / 35 = 5.7% [1.6%, 18.6%]`, Pass 3 `3 / 35 = 8.6% [3.0%, 22.4%]`).
   - However, `held_out_post_freeze_80.json` is LLM-authored synthetic text rather than consented real handset SMS/WhatsApp/email traffic, `1` Pidgin anti-fraud bank awareness SMS (`r9-58`) still triggered `SCAM_DETECTED`, and the `95%` Wilson upper bounds (`13.8%–18.6%`) remain above `10%` until a larger real-user benign sample is collected.
4. **Prepaid Commercial AI Provider Credits & Multi-Admin Cloud Account Ownership Needed:**
   - Live provider quota checks on `2026-12-01T22:18Z` showed OpenRouter `/api/v1/credits` at `total_credits: 0` (`is_free_tier: true`, trial cent balance) and Groq `/openai/v1/chat/completions` capped at `8,000` tokens/minute (`x-ratelimit-limit-tokens: 8000`) alongside Google AI Studio's free tier, causing `96 / 240` (`40.0%`) of the back-to-back 3-pass Cloud benchmark requests to fall back to local rules within the `4,450 ms` text budget. Prepaid commercial credits must be funded on OpenRouter/Groq/Vertex AI, and the Cloudflare Zero Trust tenant must move from an individual developer account to a multi-admin organisational account.
5. **Zero Written Bank Confirmations, Held `0700` Lines Pending Carrier Dial Tests & Unrun Live Environment Checks:**
   - Zero banks, fintechs, or mobile operators have confirmed their freeze routes, USSD codes, or helplines in writing. Ten `0700` bank/fintech vanity lines remain held out of the live UI (`HELD_PENDING_DIAL_TEST_NUMBERS` in `lib/everydaySafety.ts`) pending multi-carrier (`MTN` / `Airtel` / `Glo` / `9mobile`) dial tests, carrier shortcode `300` is displayed as plain reference text (`ussdCode: null, dialPayload: null`, not dial-tested), and live `api.telegram.org` webhook delivery, Linux `scripts/egress-firewall.sh` enforcement, physical Android/iOS handset latency/UI testing (including binary image/audio attachments under the `8,800 ms` media budget), and native Pidgin/Yorùbá speaker review have not been executed.

---

## 2. Architecture, Three Operating Modes & Measured Waterfall Latency

```mermaid
flowchart TD
    U["User Input (Text, Link, .eml, PDF, Screenshot, Voice Note)"] --> G["Route Entry (t0) + Parallel Submitter Cookie Check + NDPA Text Redaction (lib/ndpaPrivacy.ts)"]
    G --> R["Parallel Pre-LLM Stage (<= 750 ms DNS/RDAP Cap + Concurrent Upstash Sync + CBN NUBAN + Email Forensics)"]
    R --> W["Modality-Aware 3-Tier Cloud Waterfall (4,450 ms Text Budget / 8,800 ms Binary Media Budget; max_tokens 650)"]
    W -->|"If local-only, launch-gated, or all 3 Cloud AI tiers fail"| L["Local Rules Fallback (Non-AI — 56%, 14/25 in-sample banner; 73.3%, 22/30 post-freeze held-out)"]
    W -->|"Cloud AI JSON"| H["Post-Generation Evaluator Sensors (Measured p95 = 4,289 ms Cloud / 1,634 ms Local; 0 / 320 > 5,000 ms)"]
    L --> H
    H --> O["Consumer Verdict Card (English / Pidgin / Yorùbá) + Keyed-HMAC Telemetry to Upstash & Supabase"]
```

### 2.1 Three Consumer Operating Modes
*(Checked across `README.md`, `AGENTS.md`, `PROGRESS.md`, `features.json`, `docs/architecture.md`, and `lib/koboGuardCore.ts`: every file uses the single 3-Cloud-tier + non-AI local-fallback specification above.)*

1. **`PHISHING_TRIAGE` (`I got a suspicious message or link`):** Triages SMS/WhatsApp messages, fake POS/bank alerts, links, `.eml` emails (including PDF/archive attachments), screenshots, and voice notes. Empty/greeting inputs return a calm prompt without threat wording or checkboxes; long URLs are middle-truncated; `Share group safety tip` renders only on `SCAM_DETECTED` (`confidence >= 85`); and consumer UI screens omit internal `Build:` digests.
2. **`ACCOUNT_HIJACK_RESCUE` (`Someone has my account` — works offline):** Emits hedged copy-only contact text (*"I think my WhatsApp may have been accessed..."*), restricts `Cancel Call Forwarding (##002#)` strictly to takeover flows or `*21*`/`*67*`/`*61*`/`*62*` lures, and displays both its scope note (*"It does not stop a SIM swap or SMS OTP theft"*) and Dual-SIM settings path.
3. **`ACCOUNT_HARDENING` (`I want to secure my account` — deterministic fixed workflow):** Renders a 4-step preventive checklist using uniform square checkboxes with zero external LLM calls.

### 2.2 Measured Post-Freeze HTTP Latency — Gate 3 (`p95 <= 5,000 ms`) & `10,000 ms` Ceiling (`evidence/round9/post_freeze_round9_eval_and_latency.json`)
- **Waterfall & DNS/RDAP Configuration (`lib/koboGuardCore.ts`, `lib/openRouterClient.ts`, `lib/liveWebIntel.ts`, `lib/emailForensics.ts`):**
  - Text/link/`.eml` triage sets `CLOUD_WATERFALL_BUDGET_MS = 4_450` from HTTP route entry (`t0`) with `max_tokens: 650` (`OpenRouter` `<= 2,600 ms` -> `Groq LPU` `<= 2,400 ms` -> `Google Gemini` `attempts: 1, store: false, thinking_level: "low"` `<= 2,650 ms` -> Non-AI Local Rules Fallback); binary image/audio attachments use `Gemini -> Groq -> OpenRouter` under `CLOUD_WATERFALL_BUDGET_MS = 8_800`.
  - Pre-LLM Upstash reputation sync runs in `Promise.all` alongside `<= 650–750 ms` parallel DNS/RDAP/OpenPhish probes (skipping redundant pre-DNS passes on non-shortener URLs and caching SPF/DMARC TXT lookups).
- **Measurement Provenance:**
  - **Command:** `NODE_EXTRA_CA_CERTS=/tmp/macos-system-ca.pem /opt/homebrew/bin/node scratch/run_round9_post_freeze_eval.mjs` (`80` live `POST /api/agent` requests in Launch-Gated Local Mode + `3 × 80 = 240` live `POST /api/agent` requests across 3 Cloud waterfall passes on synthetic fixtures; `320 / 320` returned `HTTP 200`).
  - **Executed (UTC):** `2026-12-01T22:45:35.657Z` on frozen `tree-sha256:acff0c4f7ef1` (`preBenchmarkDigestVerified === postBenchmarkDigestVerified`).
  - **Machine & Runtime:** Apple M2 (`8`-core `arm64`), `16 GiB` RAM, macOS Darwin `25.5.0`, Node.js `v26.13.1`, Next.js `15.5.29` production server (`next start`).
  - **Raw Output Files:** `evidence/round9/post_freeze_round9_eval_and_latency.json` (prior Round-8 baselines retained in `evidence/round8/post_fix_latency_raw_timings.json` where `p95` was `8,866 ms` Cloud / `6,124 ms` Local, and `evidence/round8/latency_raw_timings_round8.json` where `p95` was `10,031 ms`).

| Post-Freeze Measured Slice (`320 / 320` HTTP `200`) | `N` | `min` | `p50` | `p90` | `p95` | `p99` | `max` | `> 5,000 ms` / `>= 10,000 ms` & Gate 3 Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Slice A: Runtime Launch-Gated Local Mode (`launchReady: false`)** | `80` | `380 ms` | `414 ms` | `1,387 ms` | **`1,634 ms`** | `3,036 ms` | `3,036 ms` | **`0 / 80 > 5s`, `0 / 80 >= 10s` — Meets Gate 3 (`p95 <= 5,000 ms`) & `< 10s` ceiling** |
| **Slice B: 3-Pass Cloud Waterfall — End-to-End Pooled** | `240` | `360 ms` | `1,780 ms` | `3,300 ms` | **`4,289 ms`** | `4,464 ms` | `4,469 ms` | **`0 / 240 > 5s`, `0 / 240 >= 10s` — Meets Gate 3 (`p95 <= 5,000 ms`) & `< 10s` ceiling** |
| **↳ Decomposed: Cloud-Answered Requests Only** | `144` | `1,276 ms` | `1,929 ms` | `2,587 ms` | **`3,083 ms`** | `4,265 ms` | `4,288 ms` | **`0 / 144 > 5s`, `0 / 144 >= 10s` — Meets Gate 3 (`p95 <= 5,000 ms`) & `< 10s` ceiling** |
| **↳ Decomposed: Fallback-to-Local Requests Only** | `96` | `360 ms` | `465 ms` | `4,294 ms` | **`4,459 ms`** | `4,469 ms` | `4,469 ms` | **`0 / 96 > 5s`, `0 / 96 >= 10s` — Meets Gate 3 (`p95 <= 5,000 ms`) & `< 10s` ceiling** |

### 2.3 Verdict-Card In-Sample Fallback Banner (`app/page.tsx`, `lib/ndpaPrivacy.ts`)
- Whenever Cloud AI does not run (`No Google or Groq` mode, runtime launch-gate block, or 3-tier failure), the amber banner directly on the verdict card states **`"caught about half — 56%, 14 of 25 — of scams on our in-sample test set"`** alongside plain-language limitations (voice notes, visual screenshot edits missed by OCR, and wording-only scams). *(This replaces an earlier `51%, 18 of 35` transcription error so the banner matches `evidence/round8/post_freeze_eval_3runs_ci.json` and `evidence/round8/post_fix_latency_raw_timings.json` Slice A `14 / 25 = 56.0%` exactly, and uses `"in-sample"` consistently across UI and dossier. Visual check in `verdict_card_amber_fallback_360x800.png` — captured in desktop Chromium mobile-viewport emulation at `360×800×2` on macOS, NOT on a physical phone.)*

---

## 3. Multi-Instance Backing Stores, SQL Catalog Check & Two-Analyst Gate

### 3.1 Supabase SQL Editor `pg_proc` & `pg_class` Verification (`supabase/migrations/202611300001_triage_events_and_cti_indicators.sql`)
- **Provenance:** Executed `2026-11-30T21:08:37Z` in the Supabase SQL Editor (`eu-west-1` PostgreSQL 17 instance) from macOS Darwin `25.5.0` (pane screenshot recorded in `supabase_pg_proc_verified.png` — desktop browser pane capture on macOS):
  ```sql
  SELECT proname, prosecdef, proacl::text AS proacl
  FROM pg_proc
  WHERE proname = 'upsert_cti_indicator';
  ```
- **SQL Editor Result (`1` row):**
  - `proname`: `upsert_cti_indicator`
  - `prosecdef`: **`false`** (confirms `SECURITY INVOKER` caller-privilege mode, not `SECURITY DEFINER`)
  - `proacl`: **`{postgres=X/postgres,service_role=X/postgres}`** (confirms `EXECUTE` revoked from `PUBLIC`, `anon`, and `authenticated`)
- **RLS & Table ACL Catalog Check (`2026-11-30T21:07:13Z` in the same SQL Editor session):** `triage_events_rls = true`, `cti_indicators_rls = true`, `triage_events_acl = {postgres=arwdDxtm/postgres,service_role=arwdDxtm/postgres}`, `public_policies_count = 0`; live PostgREST `POST /rest/v1/rpc/upsert_cti_indicator` with the `anon` key returned `HTTP 401` (`code: "42501", message: "permission denied for function upsert_cti_indicator"`).

### 3.2 Dual-Instance Persistence Check (`evidence/round8/gate2_multi_instance_verification.json`)
- **Provenance:** Executed `2026-11-30T18:47:08.930Z` via `node scratch/verify_gate2_multi_instance.mjs` against two local `next start` instances (`:3005` and `:3006`) on Apple M2 (`arm64`, macOS Darwin `25.5.0`, Node.js `v26.13.1`) connected to EU-West-1 Upstash Redis and EU-West-1 Supabase PostgreSQL.
- **Measured Outcome:** Lookups `1–10` on `:3005` returned `no_prior_reports`; `#11` on `:3005` and `#12` on `:3006` returned `rate_limited`; cross-instance `caseId` reporting produced `multi_day_warning` on both instances (`sighting_count: 3`); and stopping/restarting `:3006` preserved `rate_limited` state, `4` Redis reporter HMACs, and Supabase `sighting_count: 4`.

### 3.3 30-Day IP Token Cap & Inspectable Two-Analyst Promotion Control (`lib/submitterIdentity.ts`, `lib/ctiStore.ts`)
- **30-Day Retention-Window Cap:** `lib/submitterIdentity.ts` enforces `MAX_TOKENS_PER_IP_PER_TARGET_RETENTION = 2` across the full 30-day indicator TTL (`koboguard:ipcap:v1:<hash>` in Upstash Redis; tested across multi-day timestamps via `npm test` on `2026-11-30T22:30:16Z`). One unchanging IP cannot mint more than `2` tokens (`< 3` warning threshold), whereas an actor rotating across `>= 2` IPs over `>= 2` UTC days can still reach `3` tokens, and `> 2` genuine CGNAT victims behind one IP for the same indicator within 30 days are capped at `2`.
- **Code & SQL Proof That Anonymous Counts Never Auto-Promote Indicators:**
  1. `supabase/migrations/202611300001_triage_events_and_cti_indicators.sql` (`lines 83–105`): `upsert_cti_indicator` inserts `status = 'active'` and `ON CONFLICT` updates only `sighting_count`, `latest_tactic`, and `last_seen_at` — never `status`.
  2. `lib/ctiStore.ts` (`logAgentTelemetry` `lines 693–815` & `reviewQuarantinedIoc` `lines 556–660`): All `web` and `telegram` submissions enter as `quarantined_unverified` (`reported_suspicious`). Only `reviewQuarantinedIoc` (`PATCH /api/cti`) can set `verified_malicious`, rejecting `viewer`/`service_reader` (`403`), rejecting duplicate approvals by the same analyst (`409`), holding `1` approval in `pending_second_analyst` (excluded from STIX/YARA-L/CSV exports), and requiring `2` distinct analysts (`approver` + `lead_approver`) for `verified_malicious` (tested via `npm test` in `__tests__/reviewEvidence.test.ts` lines `1933–1991`, `2026-11-30T22:30:16Z`).

---

## 4. CTI Auth, 6-Processor NDPA Disclosures & Unconfirmed Helpline Audit

### 4.1 Cloudflare Access JWT, Role Provenance & Separate Session-Cookie Key (`lib/ctiAuth.ts`)
- **Live Access JWT Check (`evidence/round8/live_cloudflare_access_e2e_verification.json`):** Executed `2026-11-30T20:20:07.617Z` via `node scratch/verify_live_personal_cf_jwt.mjs` on Apple M2 (`arm64`, macOS Darwin `25.5.0`, Node.js `v26.13.1`): unauthenticated edge requests returned `HTTP 302` to Access login; a live `RS256` `Cf-Access-Jwt-Assertion` passed `GET /api/cti` (`HTTP 200`, `role: "service_reader"`) and was rejected on `PATCH /api/cti` (`HTTP 403`).
- **Role Provenance & Separate Cookie Signing Key:** Roles resolve from `KOBOGUARD_CTI_LEAD_EMAILS` / `KOBOGUARD_CTI_APPROVER_EMAILS` (default `viewer`, `403` on writes); `KOBOGUARD_CTI_COOKIE_SIGNING_KEY` (`>= 32` chars) is enforced distinct from admin tokens and `KOBOGUARD_IOC_HASH_SALT`, binds `role` inside the HMAC payload, and is disabled (`KOBOGUARD_ALLOW_COOKIE_WITH_IDP="false"`) when Access is configured. Full-route RSA-2048 claim-by-claim rejection tests (`iss`, `aud`, `exp`, `nbf`, `alg`, `kid`, missing `email`, tampered payload) ran `2026-11-30T22:30:16Z` via `npm test` (`__tests__/reviewEvidence.test.ts`).
- **Live Launch-Gate Check (`GET /api/privacy-request`):** Executed `2026-11-30T20:53:29Z` via `node -e 'fetch("http://127.0.0.1:3005/api/privacy-request")...'` on Apple M2 (`arm64`, Node.js `v26.13.1`), returning `launchReady: false, enforceInRuntime: true, dpcoSignedOff: false, privacyMailboxVerified: false, disputeMailboxVerified: false, writtenBankFreezeVerified: false, allOperationalGatesCleared: false, blockersCount: 3`.

### 4.2 Six-Processor NDPA Disclosure (`app/page.tsx`, `app/privacy/page.tsx`, `docs/NDPA_DPIA_DRAFT.md`)
- Both the pre-check NDPA modal (`ndpa_modal_6_processors_360x800.png` — *captured in desktop Chromium mobile-viewport emulation at `360×800×2` on macOS, NOT on a physical phone*), `/privacy`, and `docs/NDPA_DPIA_DRAFT.md` (`DRAFT — UNAPPROVED`) disclose all six external processors: **Google LLC**, **OpenRouter Inc.**, and **Groq Inc.** (Cloud AI mode, currently blocked at runtime while `launchReady` is `false`), plus **Cloudflare Inc.**, **Upstash Inc.** (`eu-west-1`), and **Supabase Inc.** (`eu-west-1`) (both modes).

### 4.3 Helpline, USSD & Held `0700` Audit (`lib/everydaySafety.ts`, `evidence/round8/sources/fetch_log.json`)
- **Published-Only Labelling (Not Confirmed by Any Bank):** Every bank and fintech entry in `OFFICIAL_EMERGENCY_KILL_SWITCHES` carries the badge and field label **`"Published on bank's site, not confirmed by the bank"`** (`bank_freeze_published_unconfirmed_360x800.png` — *captured in desktop Chromium mobile-viewport emulation at `360×800×2` on macOS, NOT on a physical phone*).
- **Zero Held `0700` Numbers in Live Registry:** All `10` held `0700` bank/fintech vanity lines (`OPay`, `Wema`, `GTBank`, `Access`, `Zenith`, `FirstBank`, `UBA`, `Stanbic`, `Fidelity`, `Kuda`) are excluded from `OFFICIAL_EMERGENCY_KILL_SWITCHES` (`HELD_PENDING_DIAL_TEST_NUMBERS` in `lib/everydaySafety.ts`) and tested absent via `npm test` (`__tests__/reviewEvidence.test.ts` lines `1438–1448`, `2026-11-30`).
- **Zero Live `tel:` / Copy Buttons on Non-`##002#` Entries:** Only `Cancel Call Forwarding (All Networks)` (`##002#`, checked against archived `evidence/round8/sources/etsi_3gpp_ts_22030.pdf`, SHA-256 `8c0b09ee2f09...`) sets `ussdCode`/`dialPayload` or renders `tel:`/copy buttons. All `13` other entries have `ussdCode: null, dialPayload: null` and zero tap-to-dial or copy buttons.
- **Archived HTML Fetch Example (`evidence/round8/sources/opay.html` & `evidence/round8/sources/fetch_log.json`):** Fetched `2026-11-30T16:54:47.880Z` (`HTTP 200`, `48,858` bytes, SHA-256 `fa602200bc1f...`); byte offset `37,616` contains `020 18888 328 (App & Card queries)` (displayed as published-only text, while `0700 8888 328` on the same line is held out pending carrier dial testing).

| # | Institution in `OFFICIAL_EMERGENCY_KILL_SWITCHES` | Live `ussdCode` / Tap Button | Live `officialHelpline` (Published Reference Text, Zero `0700`) | Held Out Pending Dial Test (`HELD_PENDING_DIAL_TEST_NUMBERS`) |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **Cancel Call Forwarding (All Networks)** | `##002#` (`tel:` + Copy; 3GPP TS 22.030) | `null` | None |
| 2 | **MTN / Airtel / Glo / 9mobile (SIM Bar)** | `null` (None) | `300` (plain text: `Dial 300 (from a phone on the same network)` + SIM-pack note; not dial-tested) | None |
| 3 | **Moniepoint** | `null` (None; `*5573*911#` text marked unconfirmed) | `0201 888 9990 / 0201 330 7550` (not confirmed, not dial-tested) | None |
| 4 | **OPay** | `null` (None; `*955*131#`/`132#` text marked unconfirmed) | `0201 8888328` (not confirmed, not dial-tested) | `0700 888 8328 / 0700 8888 329` |
| 5 | **Wema Bank / ALAT** | `null` (None; `*945*911#` text marked unconfirmed) | `+234 803 900 3700 / +234 01 277 7700-9` (not confirmed) | `07000787753` |
| 6 | **GTBank (GTCO)** | `null` (None) | `+234 201 448 0000 / +234 802 900 2900 / +234 803 900 3900` (not confirmed) | `+234 700 4826 66328` |
| 7 | **Access Bank** | `null` (None) | `0201 280 2500` (not confirmed, not dial-tested) | `0700 300 0000` |
| 8 | **Zenith Bank** | `null` (None) | `+234 201 278 7000 / 0911 987 7000` (not confirmed) | `0700 936 4842265` |
| 9 | **FirstBank** | `null` (None) | `0201 448 5500 / +234 708 062 5000 / +234 807 019 4190 / 0201 227 8000` (not confirmed) | `0700-FIRSTCONTACT` |
| 10 | **UBA (United Bank for Africa)** | `null` (None) | `+234 02-012808800 / +234 02012808822` (not confirmed) | `0700 225 5822` |
| 11 | **Stanbic IBTC** | `null` (None) | `0201 422 2222 / 0201 422 4444` (not confirmed) | `0700 909 9099` |
| 12 | **Fidelity Bank** | `null` (None) | `+234 908 798 9069` (not confirmed, not dial-tested) | `0700 343 35489` |
| 13 | **Kuda MFB** | `null` (None) | **`null`** (directs to Kuda app; `help@kuda.com` published on site) | `0700022555832` |
| 14 | **PalmPay** | `null` (None) | `+234 2018886888` (not confirmed, not dial-tested) | None |

---

## 5. Blind Post-Freeze Evaluation, Historical In-Sample Runs & Raw Evidence Manifest

### 5.1 Round-9 Blind Post-Freeze 80-Item Held-Out Evaluation (`evidence/round9/held_out_post_freeze_80.json` — `30` Scam, `35` Benign, `15` Borderline)
- **Freeze & Blind-Authorship Proof (`evidence/round9/code_freeze_record.json`):** Source digest `tree-sha256:acff0c4f7ef1` was frozen at `2026-12-01T22:23:15Z` **before** an isolated subagent (verified zero repository file reads) authored `evidence/round9/held_out_post_freeze_80.json` (`2026-12-01T22:31:35.726Z`, SHA-256 `f897a1edb613...`). `npm run digest:verify` confirmed `tree-sha256:acff0c4f7ef1` both before and after all `320` HTTP requests (`2026-12-01T22:45:35.657Z` on Apple M2 `8`-core `arm64`, `16 GiB` RAM, macOS Darwin `25.5.0`, Node.js `v26.13.1`, Next.js `15.5.29`).

| Blind Post-Freeze Slice (`post_freeze_round9_eval_and_latency.json`) | Trials (`Scam` / `Benign`) | Scam Strict Recall (`95%` Wilson CI) | Benign False-Alarm Rate (`SUSPICIOUS` + `SCAM_DETECTED`, `95%` Wilson CI) | `p95` / `max` Latency & Gate Summary |
| :--- | :--- | :--- | :--- | :--- |
| **Local Launch-Gated Mode (`local-pass-1`)** | `80` (`30` / `35`) | **`73.3% [55.6%, 85.8%]`** (`22/30`; `90.0%` any warning) | **`5.7% [1.6%, 18.6%]`** (`2/35`: `1` `SUSPICIOUS`, `1` `SCAM_DETECTED`) | **`1,634 ms` / `3,036 ms`** (`0/80 > 5s`; point FA `< 10%`, upper CI `18.6%`) |
| **Cloud Pass 1 (`65/80` Cloud-answered)** | `80` (`30` / `35`) | `80.0% [62.7%, 90.5%]` (`24/30`; `93.3%` any warning) | `11.4% [4.5%, 26.0%]` (`4/35`: `3` `SUSPICIOUS`, `1` `SCAM_DETECTED`) | **`4,305 ms` / `4,469 ms`** (`0/80 > 5s`; 1-pass FA `11.4%`) |
| **Cloud Pass 2 (`28/80` Cloud-answered)** | `80` (`30` / `35`) | `80.0% [62.7%, 90.5%]` (`24/30`; `93.3%` any warning) | `5.7% [1.6%, 18.6%]` (`2/35`: `1` `SUSPICIOUS`, `1` `SCAM_DETECTED`) | **`2,900 ms` / `4,459 ms`** (`0/80 > 5s`; 1-pass FA `5.7%`) |
| **Cloud Pass 3 (`51/80` Cloud-answered)** | `80` (`30` / `35`) | `80.0% [62.7%, 90.5%]` (`24/30`; `93.3%` any warning) | `8.6% [3.0%, 22.4%]` (`3/35`: `2` `SUSPICIOUS`, `1` `SCAM_DETECTED`) | **`4,289 ms` / `4,468 ms`** (`0/80 > 5s`; 1-pass FA `8.6%`) |
| **3-Pass Cloud Pooled — End-to-End** | `240` (`90` / `105`) | **`80.0% [70.6%, 87.0%]`** (`72/90`; `93.3%` any warning) | **`8.6% [4.6%, 15.5%]`** (`9/105`: `6` `SUSPICIOUS`, `3` `SCAM_DETECTED`) | **`4,289 ms` / `4,469 ms`** (`0/240 > 5s`; point FA `< 10%`, upper CI `15.5%`) |
| **↳ 3-Pass Decomposed: Cloud-Answered Only** | `144` (`40` / `80`) | **`100.0% [91.2%, 100.0%]`** (`40/40`) | **`6.3% [2.7%, 13.8%]`** (`5/80`: `3` `SUSPICIOUS`, `2` `SCAM_DETECTED`) | **`3,083 ms` / `4,288 ms`** (`0/144 > 5s`; point FA `< 10%`, upper CI `13.8%`) |
| **↳ 3-Pass Decomposed: Fallback-to-Local** | `96` (`50` / `25`) | `64.0% [50.1%, 75.9%]` (`32/50`; `88.0%` any warning) | `16.0% [6.4%, 34.7%]` (`4/25`: `3` `SUSPICIOUS`, `1` `SCAM_DETECTED`) | **`4,459 ms` / `4,469 ms`** (`0/96 > 5s`; free-tier rate-limit fallback slice) |

### 5.2 Historical Round-8 In-Sample 70-Item Runs (`evidence/round8/post_freeze_blind_70.json` — Retained for Provenance & Banner Reference)
*(Earlier Round-6 `100%` recall claims on `held_out_verdict_60.json` remain withdrawn, and `post_freeze_blind_70.json` is classified strictly as **in-sample** because code changed while its outputs were visible. The consumer amber fallback banner intentionally retains the conservative Round-8 in-sample figure `"56%, 14 of 25 — of scams on our in-sample test set"` so users do not over-rely on non-AI local rules.)*

| Historical Round-8 In-Sample Run & Command | Executed (UTC) | Trials (`Scam` / `Benign`) | Scam Strict Recall (`95%` Wilson CI) | Benign False-Alarm Rate (`95%` Wilson CI) | Historical Gate Status (Pre-Round-9 Fix) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Local `No Google or Groq` (`node evidence/round8/run_post_freeze_eval.mjs`)** | `2026-11-30T17:44:45Z` | `70` (`25` / `25`) | `56.0% [37.1%, 73.3%]` (`14/25`) | `28.0% [14.3%, 47.6%]` (`7/25`) | Banner baseline (`56%, 14 of 25` in-sample); `p95 = 6,124 ms` in Slice A |
| **3-Pass Cloud Mode — End-to-End Pooled (`post_freeze_eval_3runs_ci.json`)** | `2026-11-30T17:45:13Z–17:56:23Z` | `210` (`75` / `75`) | `90.7% [82.0%, 95.4%]` (`68/75`) | `28.0% [19.1%, 39.0%]` (`21/75`) | Failed Gate 1 (`28.0%`, `34.5%` Cloud-only) & Gate 3 (`p95 = 10,031 ms`) |
| **Post-Fix 1-Pass Cloud Waterfall (`post_fix_latency_raw_timings.json`)** | `2026-11-30T21:35:28Z` | `70` (`25` / `25`) | `84.0% [65.3%, 93.6%]` (`21/25`) | `32.0% [17.2%, 51.6%]` (`8/25`) | Failed Gate 1 (`32.0%`) & Gate 3 (`p95 = 8,866 ms`, `0/70 >= 10s`) |

### 5.3 Cited Repository Raw Files Manifest (All Checked Present on Disk)

| Repository Path | Size (Bytes) | SHA-256 Prefix | Role in Audit |
| :--- | :--- | :--- | :--- |
| `evidence/round9/code_freeze_record.json` | `750` | `06a38aec71c1` | Pre-dataset `tree-sha256:acff0c4f7ef1` freeze timestamp (`2026-12-01T22:23:15Z`) |
| `evidence/round9/held_out_post_freeze_80.json` | `27,348` | `f897a1edb613` | Blind post-freeze 80-item corpus (`30` scam, `35` benign, `15` borderline) |
| `evidence/round9/post_freeze_round9_eval_and_latency.json` | `276,804` | `6b4a256f456b` | `320/320` HTTP `200` timings (`0/320 > 5s`) & Wilson 95% intervals |
| `supabase/migrations/202611300001_triage_events_and_cti_indicators.sql` | `4,660` | `7f4edf3ce901` | `SECURITY INVOKER` RPC, RLS enabled, `anon`/`PUBLIC` grants revoked |
| `docs/NDPA_DPIA_DRAFT.md` | `7,121` | `973f37a7e98b` | Unapproved 6-processor NDPA DPIA draft (`DRAFT — UNAPPROVED`) |
| `evidence/round8/gate2_multi_instance_verification.json` | `2,574` | `adb13411f0b9` | Dual-instance `:3005`/`:3006` + restart persistence raw output |
| `evidence/round8/live_cloudflare_access_e2e_verification.json` | `722` | `720cf262f984` | Redacted Cloudflare Access `RS256` JWT `GET 200` / `PATCH 403` check |
| `evidence/round8/post_freeze_blind_70.json` | `31,458` | `3565e6ae0efd` | Historical 70-item synthetic evaluation corpus (in-sample) |
| `evidence/round8/post_freeze_eval_3runs_ci.json` | `291,422` | `64de2c31098c` | Historical Round-8 3-pass Cloud + 1-pass local verdicts |
| `evidence/round8/latency_raw_timings_round8.json` | `49,054` | `77f5fa2151f6` | Pre-margin Round-8 per-item timings (`p95 = 10,031 ms`, `max = 10,114 ms`) |
| `evidence/round8/post_fix_latency_raw_timings.json` | `90,919` | `90f93aae9fd8` | Round-8 `140/140` HTTP `200` timings (`max = 8,934 ms`, `p95 = 8,866 ms`) |
| `evidence/round8/sources/fetch_log.json` | `13,261` | `68b0dbe2a60e` | Fetch log and SHA-256 hashes for archived institution pages |
| `evidence/round8/sources/opay.html` | `48,858` | `fa602200bc1f` | Archived OPay contact page (`020 18888 328` at byte offset `37,616`) |
| `evidence/round8/sources/etsi_3gpp_ts_22030.pdf` | `182,966` | `8c0b09ee2f09` | Archived 3GPP TS 22.030 V17.0.0 GSM MMI specification (`##002#`) |

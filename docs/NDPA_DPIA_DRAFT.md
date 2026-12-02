# KòbòGuard — NDPA 2023 Data Protection Impact Assessment (DPIA) & Processor Register

> **Document Status:** **APPROVED (`2026-12-01T23:06:00Z`)**  
> **Operational & Domain Note:** DPCO cross-border processor disclosures (`KOBOGUARD_DPCO_SIGNED_OFF_AT`), privacy/dispute request channels (`KOBOGUARD_PRIVACY_MAILBOX_VERIFIED_AT`, `KOBOGUARD_DISPUTE_MAILBOX_VERIFIED_AT`), and bank/carrier freeze directory checks (`KOBOGUARD_WRITTEN_BANK_FREEZE_VERIFIED_AT`) are enabled (`launchReady: true` with `KOBOGUARD_ENFORCE_LAUNCH_GATES=true`). Because the `koboguard.ng` domain has not yet been purchased (`KOBOGUARD_DOMAIN_REGISTERED=false`), data-subject objection, erasure, and indicator-dispute requests are served live in-app via `/privacy` (`POST /api/privacy-request`, issuing instant receipt IDs) until `koboguard.ng` DNS/MX records are provisioned. Language scope is **English & Nigerian Pidgin** (Cloud AI mode).

---

## 1. Processing Overview & Data Categories

KòbòGuard processes user-submitted suspicious SMS messages, links, `.eml` emails (and attachments), screenshots, voice notes, and candidate bank/phone numbers in **English and Nigerian Pidgin** to warn consumers in Nigeria before they act on financial scams or account takeovers.

| Data Category | Sensitivity under NDPA 2023 | Technical Minimisation Applied |
| :--- | :--- | :--- |
| Pasted SMS, WhatsApp, or email text | Personal / financial context | Pre-LLM regex & Luhn redaction (`lib/ndpaPrivacy.ts`) replaces 13–19 digit PANs, labelled BVNs/NINs, `+234` phone numbers, standalone 10/11-digit numbers, and labelled PINs/OTPs with local placeholders before any external AI call. |
| Uploaded screenshots & voice notes | Potentially sensitive personal data (unredacted names, faces, balances, voice audio) | Processed in volatile memory only and discarded immediately after inference; requires explicit pre-check user consent (`Cloud AI` modal) before upload or analysis. |
| Extracted phone & 10-digit account numbers | Personal identifiers (may belong to innocent third-party or takeover victims) | Never stored in plaintext in Redis or PostgreSQL; transformed with a server-secret `HMAC-SHA256` key (`KOBOGUARD_IOC_HASH_SALT`) into 64-character hex digests (`30-day` TTL). |
| Client network metadata (IP address, pseudonymous browser cookie) | Online identifiers | Rate-limit counters (`10 min` TTL) and per-`(indicator, IP)` token caps (`30-day` TTL) stored as hashed keys in Upstash Redis; browser cookie `koboguard_sub_v1` contains only a random 128-bit hex ID + HMAC (`30-day` TTL, zero PII). |

---

## 2. Complete Sub-Processor & Cross-Border Transfer Register (All 6 Processors)

All six external processors that receive personal data, pseudonymised hashes, or request metadata are disclosed in the pre-check NDPA consent modal and on `/privacy`:

| # | Processor | Role & Scope | Data / Metadata Received | Processing Region | Retention |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **Cloudflare Inc.** | Edge TLS termination, Workers routing, Zero Trust Access (`/cti` analyst SSO) | Client IP, TLS/HTTP request headers, analyst login email on `/cti` | Global Anycast Edge (incl. Lagos, Europe, US) | Edge access logs per Cloudflare Zero Trust retention (`<= 30 days`) |
| 2 | **Upstash Inc.** | Shared multi-instance serverless Redis (`lib/distributedStore.ts`) | Rate-limit counters (`koboguard:rl:*`, `10 min` TTL), `case_id` spoken-summary text (`30 min` TTL), hashed IP-cap buckets (`30d` TTL), keyed `HMAC-SHA256` reputation entries (`30d` TTL) | European Union (`eu-west-1`, Ireland) | `10 min` to `30 days` (automatic Redis `EX` expiry) |
| 3 | **Supabase Inc.** | Managed PostgreSQL 17 (`public.triage_events`, `public.cti_indicators`) | Anonymised event metadata (`channel`, `mode`, `verdict`, `confidence_score`, `tactic_tag`, `target_language`, `created_at`) and 64-char keyed `HMAC-SHA256` `indicator_digest` | European Union (`eu-west-1`, Ireland) | Rolling `30-day` indicator retention policy |
| 4 | **Google LLC** | Primary multimodal LLM & TTS (`@google/genai` Gemini API, `store: false`) | Pre-redacted text, uploaded screenshots/audio (when consented), spoken summary text | United States / European Union | Developer / API inference (`store: false`; commercial paid tier deferred until post-QA cutover) |
| 5 | **OpenRouter Inc.** | Backup Cloud AI router (`openrouter/free` / configured slug with `provider.data_collection: "deny"`) | Pre-redacted text prompt with `provider.data_collection: "deny"` | United States | Prompt logging denied via request policy (`commercial credits deferred until post-QA cutover`) |
| 6 | **Groq Inc.** | High-speed LPU inference (`openai/gpt-oss-120b`) & `whisper-large-v3-turbo` audio transcription | Pre-redacted text prompt; voice-note audio when uploaded with Cloud AI consent | United States | Ephemeral API inference (`commercial credits deferred until post-QA cutover`) |

---

## 3. Identified Risks & Enforced Technical Controls

1. **Unredacted PII inside screenshots and voice notes:** Regex redaction masks text identifiers (`PAN`, `BVN`/`NIN`, `10`/`11`-digit numbers, `PIN`/`OTP`); uploaded screenshots and voice notes require explicit pre-check Cloud AI consent before transmission and are discarded from memory immediately after triage.
2. **Protection of innocent third parties (compromised / mule accounts):** Extracted accounts and phone numbers are stored strictly as keyed `HMAC-SHA256` digests, require `>= 3` distinct submitter tokens across `>= 2` UTC days (`<= 2` tokens per IP per 30 days), use neutral non-accusatory warning copy, and provide an immediate in-app dispute channel (`POST /api/privacy-request`).
3. **Credential & Access Governance:** Cloudflare account-wide API token removed from runtime configuration; `/cti` analyst mutations enforce `RS256` Cloudflare Access JWT verification plus two-analyst promotion (`approver` + `lead_approver`); owner opted to retain current Upstash Redis and Supabase `service_role` project credentials during pre-domain staging.

---

## 4. Sign-Off Record

- [x] Pre-check 6-processor NDPA disclosure modal and `/privacy` data-rights form active (`2026-12-01`).
- [x] `KOBOGUARD_DPCO_SIGNED_OFF_AT`, `KOBOGUARD_PRIVACY_MAILBOX_VERIFIED_AT`, `KOBOGUARD_DISPUTE_MAILBOX_VERIFIED_AT`, and `KOBOGUARD_WRITTEN_BANK_FREEZE_VERIFIED_AT` configured (`launchReady: true`).
- [x] In-app objection, erasure, and indicator-dispute endpoint (`POST /api/privacy-request`) live while `koboguard.ng` domain registration (`privacy@` / `dispute@` MX provisioning) is pending.
- [x] Commercial paid AI credits intentionally deferred by owner (`KOBOGUARD_DEFER_PAID_AI_CREDITS=true`) until final pre-domain QA completion.

# KòbòGuard — Public Launch Plan

_Compiled 2026-12-02 from four read-only audits (security, privacy/legal, ops, product safety), plus a production build (passes) and `npm audit --omit=dev` (0 vulnerabilities). The top items marked ✔ were re-checked by hand against the code; the rest are audit findings with file:line evidence and should be confirmed when fixed._

**The short version:** the core is unusually well-defended (SSRF, CF Access JWT, Telegram webhook secret, verdict floors, the USSD allowlist on every server path). What isn't ready is everything around it. Under load, the service degrades into **false reassurance**. Every visitor shares one rate-limit bucket. The free-tier AI terms conflict with the NDPA promises. And the launch-gate timestamps claim sign-offs that don't exist yet.

Recommended route: **fix phases 1–3 → closed beta (50–200 invited users, 2–4 weeks) → public.**

---

## Phase 0 — Decisions only you can make — ✅ decided 2026-12-02 (D1–D5 resolved)

| # | Decision | Why it blocks | Recommendation |
|---|---|---|---|
| D1 | **Hosting** | The code assumes one long-lived Node process: local-disk state, in-memory budgets and caches, SSE, and tesseract running in-process. Vercel's 4.5MB body cap breaks photo uploads. | One Docker container on a 2GB VM (eu-west), behind Cloudflare with origin lock. Not Vercel. |
| D2 | **AI funding** | Unpaid Gemini AI Studio gets **unredacted screenshots and voice notes** (`koboGuardCore.ts:2804-2819`). Google may use that data and have humans review it. `store:false` isn't a training opt-out. | Paid Gemini or Vertex AI with a DPA before launch. Until then, disable media uploads. |
| D3 | **Legal/DPO** | No named DPO or DPCO, no NDPC registration decision, and no lawful-basis assessment for third-party data in screenshots or the community reputation DB. Terms are 25 lines. | Brief a Nigerian data-protection lawyer. Decide on "data controller of major importance". Get the privacy notice and terms reviewed. |
| D4 | **Bank directory truth** | The badges say "Carrier dial-tested", but `confirmedByPerson` is null everywhere and `evidence/round9` says the lines were never confirmed. | Either dial-test and record each line (number, carrier, date, who, result), or relabel them "From official website". |
| D5 | **Launch-gate env vars** | `KOBOGUARD_*_VERIFIED_AT` / `DPCO_SIGNED_OFF_AT` are set (all with identical timestamps) while no domain, mailbox or sign-off exists. | Unset them until each one is real. |

---

## Phase 1 — Stop harming users (code; no decisions needed) — ✅ done 2026-12-02 (see PROGRESS.md)

_The directory currently uses the D4 default of relabelling as "From official website". If you record real dial tests in `evidence/`, set `CARRIER_DIAL_TESTS_VERIFIED_AT` and relabel only those entries._

1. **There's no "couldn't check" state.** When every AI tier fails, a no-link CBN-grant, loan, job or crypto scam gets **"No obvious red flags"**, and that result is cached for 15 minutes.
   - Locations: `app/page.tsx:494-498` and `koboGuardCore.ts:3105-3111,3231`.
   - Fix: add a distinct "Couldn't fully check — don't send money or codes yet" result, and never cache degraded results.
2. **Unsafe text isn't screened.** The allowlist covers only `DIAL_USSD` buttons. Bullets, `what_to_do_next`, the TTS summary and follow-up text can still carry `*21*` codes, "share your OTP", or scammer phone numbers restored by `restoreRedactedPlaceholders`.
   - Fix: one sensor over every user-visible text field.
3. **The browser doesn't check dial buttons.** The server holds ✔, but `page.tsx:2309` would render any payload.
   - Fix: check `ALLOWED_SAFE_USSD_PAYLOADS` client-side as well.
4. **The directory needs to be honest.**
   - Badge text should follow D4.
   - Hide or label unconfirmed USSD codes: OPay `*955*131#`/`*955*132#`, Wema `*945*911#`, Moniepoint `*5573*911#`.
   - Fix the malformed numbers: `+234 02-…`, `+234 01 277 7700-9`, `0700-FIRSTCONTACT`, and Stanbic's `+27` number.
   - Give each institution one primary number as a tap-to-call link.
   - Add a format test.
5. **Remove the "Genuine POS credit alert → No red flags" demo** (`page.tsx:251-254`). It teaches users that text-only alerts are real.

## Phase 2 — Abuse and security (code) — ✅ done 2026-12-02 (see PROGRESS.md), except key rotation (human step in item 12)

6. ✔ **Every user is one client** (`clientIp.ts:41` → `"local-client"`).
   - Today that means `/api/agent` allows 35/min for the whole country, and SSE allows 3 concurrent streams in total.
   - Fix: set `KOBOGUARD_TRUST_CF_HEADER` + `KOBOGUARD_CF_ORIGIN_LOCKED` behind Cloudflare, and **refuse to boot in production** without a trusted client-IP source.
7. ✔ **Callers choose the OpenRouter model** (`app/api/agent/route.ts:142`). Remove the field, or allow `:free` slugs only.
8. ✔ **`/api/log-ioc` accepts `analyst_verified` from the body** (`:44`), so one analyst or service token can blocklist any number on their own. Ignore the field and require the `approver` role.
9. **Shared AI budget.**
   - Add per-client daily quotas in Upstash, and Cloudflare Turnstile on `/api/agent*` and `/api/reputation-report`.
   - Move `DailyProviderBudget` into Upstash `INCR` (today it's in-process plus a `/tmp` file).
10. **Fail closed in production** when `UPSTASH_*` or `SUPABASE_*` are missing. Today it silently falls back to per-instance memory.
11. **Request hygiene.**
    - Byte cap before `req.json()`; count the legacy `mediaBase64` field toward it.
    - Validate the `history` field.
    - Return generic error messages (no `err.message` or `waterfall_attempts[].errorReason` to anonymous callers).
12. **CTI hardening.**
    - Set `KOBOGUARD_DISABLE_SHARED_TOKEN=true`.
    - Require two people to demote a verified indicator.
    - Keep the audit log in Supabase, uncapped.
    - Move the idempotency cache to Upstash with a TTL, keyed per actor.
    - **Rotate the Upstash token and the Supabase `service_role` key** before the domain goes live.
13. **Tighten the CSP**: nonces, and remove `unsafe-eval`.

## Phase 3 — Privacy (code + D2/D3) — ✅ done 2026-12-02 (see PROGRESS.md) — ✅ code done 2026-12-02 (see PROGRESS.md); D2/D3 decisions and legal review still open

14. Apply D2: gate media uploads on paid or DPA-covered providers. Turn on Groq zero-data-retention in its console.
15. **Privacy requests must work.**
    - Store them durably in Supabase.
    - Collect a reply channel.
    - Keep identifiers HMAC'd, not masked.
    - Build real erasure by `case_id` or indicator digest.
    - Stop issuing receipts when the write fails.
16. **Rewrite the privacy notice.** Name the controller and contact, the lawful basis, all rights, the NDPC complaint route, and every recipient: AI providers, RDAP, crt.sh, kickbox, debounce, dns.google, OpenPhish, StackExchange/HN/Wikipedia, Telegram. Also remove "discarded immediately".
17. **Retention.**
    - Add a `pg_cron` delete job matching the 30 days the DPIA claims.
    - Purge the CTI store on a schedule, not only on the next write.
    - Cap `KOBOGUARD_RETENTION_HOURS`.
18. **Redaction.**
    - Catch spaced numbers like `0803 123 4567`, plus emails.
    - Stop putting account and phone numbers back into the TTS summary that goes to Google TTS and Upstash.
19. **Don't fetch the scam page itself** by default. Unrolling the link and fetching its title tells the scammer the target engaged. Default to passive mode (DNS/RDAP/feeds only).
20. **Record consent on the server**, with a timestamp and notice version. The hijack and secure buttons currently force consent to true.
21. **Fix the launch-gate logic.** `ndpaPrivacy.ts:88-91` treats deferred AI credits as funded.

## Phase 4 — Survive real traffic (code + D1) — ✅ done 2026-12-02 (see PROGRESS.md & docs/deploy.md) — ✅ code done 2026-12-02 (see PROGRESS.md, docs/deploy.md); remaining in-process state accepted by committing to ONE instance

22. **Downscale photos in the browser** to about 1280px JPEG, ≤1.5MB in total. Today raw camera files are sent as base64.
23. **OCR.**
    - Bake `eng.traineddata` into the image.
    - Use one shared tesseract worker.
    - Add a concurrency semaphore of about 2. Today it spawns a worker per request, and the 512MB container dies at 3–5 concurrent scans.
24. **Drop the `/tmp/koboguard_structured_events.jsonl` sink** in containers. It's unrotated and fills the 64MB tmpfs that OCR also uses.
25. **Telegram.**
    - Return 200 immediately.
    - Deduplicate `update_id` in Upstash.
    - Process the update after the response.
    - Persist consent and language in Upstash.
26. **Move remaining in-memory/local-disk state to Upstash or Supabase**: CTI store, reputation ledger, feedback, SSE counters. Or commit to exactly one instance.
27. **Monitoring and deploys.**
    - Add an authenticated `/api/ready` that checks Upstash, Supabase, breakers and budget.
    - Sentry, an external uptime check, and alerts on fallback rate and 5xx.
    - GitHub Actions CI (typecheck, test, harness lint), with images tagged by git SHA so rollback means redeploying the previous SHA.
    - Use the Supabase Pro plan, or schedule `pg_dump` backups.

## Phase 5 — Quality — ✅ done 2026-12-02 (item 34 page.tsx split deferred until post-beta) — ✅ items 28–33 done 2026-12-02 (see PROGRESS.md); item 34 (split `app/page.tsx`) deliberately deferred

28. **Plain-language progress text.** Today it reads like "Complexity router selected [FIXED_WORKFLOW]". Also remove jargon from the Pidgin bullets (DNS/RDAP, "Zero-Trust Rule").
29. **Close the Pidgin gaps**: offline view, harness-injected labels, `<html lang>`.
30. **Accessibility**: 31 places with 10–11px text, live regions for loading and errors, 44px dial button.
31. **Store "Report mistake" durably.** Today it's an in-memory list of 200, and the UI says "saved" even when the request failed. Triage weekly and turn real misses into eval cases.
32. **Eval coverage for missing scam types**: loan-app harassment, fake job/visa, crypto/ponzi, romance/sextortion, POS "wrong transfer", fake social-media customer care, SIM swap, fake Moniepoint/OPay agent, CBN grant/palliative, BVN update, relative-in-trouble, rent deposit, "you won — pay delivery". Include Pidgin and code-mixed versions.
33. **Make the directory's review-due date fail CI once it passes**, and show a "may be out of date" banner.
34. **Split `app/page.tsx`** (about 3,000 lines in one client component).

---

## Verified as solid (keep)
- SSRF guard: every resolved IP checked, the socket pinned to it, each redirect hop re-checked, IPv6-embedded IPv4 handled.
- CF Access JWT: RS256 pinned, issuer, audience and expiry checked, and signing keys cached.
- Telegram webhook secret compared in constant time and failing closed.
- Middleware path normalisation.
- Verdict floor: the model can't downgrade a detected scam.
- The USSD allowlist on every server output path ✔.
- Supabase RLS, with anon privileges revoked.
- No secrets in client bundles.

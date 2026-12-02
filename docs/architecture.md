# KòbòGuard AI — System & AI Pipeline Architecture

## 1. Request Lifecycle (`POST /api/agent/stream` SSE)

1. **Input & OWASP LLM01 Guardrails (`lib/securityGuardrails.ts`):** Detects prompt-injection overrides (`AML.T0051`), refuses offensive phishing generation and off-topic general chat, and validates hostnames/IPs against RFC1918 and cloud-metadata (`169.254.169.254`) SSRF.
2. **Multi-Image OCR + Live Internet Forensics (`lib/liveWebIntel.ts`):** Runs `tesseract.js` over up to 6 screenshots, expands shortened links (`Link X-Ray`), queries DNS-over-HTTPS (`A`/`MX`) to spot headless mail-only catch-all domains (`@smtpany.com`), checks Verisign/PIR RDAP domain registration age, and cross-checks live `OpenPhish`.
3. **Hybrid RAG + RRF Reranker (`lib/hybridRag.ts`):** Combines **BM25 exact technical-code matching** (`*21*`, `##002#`, `.apk`) with **TF-IDF + character-trigram + concept-synonym cosine similarity**, fuses top candidates via **Reciprocal Rank Fusion**, and injects the Top-3 cited playbooks at the prompt edges to prevent *"Lost in the Middle"*.
4. **Complexity-Tier Model Router (`lib/koboGuardCore.ts`):**
   - `FIXED_WORKFLOW`: Instant deterministic 60-second 2FA hardening checklist (zero wasted LLM tokens).
   - `FAST_SMALL_MODEL` / `DEEP_MULTIMODAL_REASONING`: 3 Cloud AI Tiers (`Tier 1: Google Gemini` -> `Tier 2: OpenRouter google/gemini-2.5-flash-lite` -> `Tier 3: Groq openai/gpt-oss-120b` + `whisper-large-v3-turbo`, `<= 4,200 ms` per attempt, `8,800 ms` Cloud waterfall budget + `1,200 ms` route/serialization margin) followed by a Non-AI Local Rules Fallback.
5. **Independent Evaluator Sensor Hook (`lib/agentHarness.ts`):** Enforces 6 post-generation safety invariants (`sensor-safe-ussd-allowlist`, `sensor-rogue-2fa-never-safe`, `sensor-hijack-ussd-002`, `sensor-epistemic-confidence-cap`, secret/bias scrubbing, and 3-tier blast-radius tagging) with teaching diagnostics before emitting the final SSE `result`.

## 2. Observability & Data Storage (`lib/observability.ts`, `lib/ctiStore.ts`)

- **Four Golden Signals:** Tracks `p50`/`p95`/`p99` latency, RPM traffic, error rate %, and heap/inflight saturation, plus per-stage `RequestTracer` waterfalls.
- **Cursor Pagination:** `GET /api/cti?after=<cursor>&limit=25` avoids deep `OFFSET` scans.
- **Durable State:** Writes deduplicated IOCs/campaigns to `KOBOGUARD_DATA_DIR` (Docker named volume `/var/lib/koboguard`) or `/tmp` locally.

# KòbòGuard AI — Testing, Golden Evals & Teaching Sensors

## 1. Sensor Layers ("Guides Before, Sensors After")

- **Structural & Container Linter (`npm run harness:lint` / `scripts/harness-lint.mjs`):** Deterministic code sensor verifying `AGENTS.md` line budget, doc links, zero hardcoded secrets, zero `console.log` debug leaks, `Dockerfile` / `docker-compose.yml` hardening invariants, and `features.json` schema. Every failure prints **What Failed** + **How To Fix**.
- **Typecheck (`npm run typecheck`):** Strict `tsc --noEmit` across Next.js App Router, API routes, and Vitest specs.
- **Unit & Adversarial Security Suite (`npm test` / `__tests__/koboguard.test.ts`):** Covers multi-image real failure screenshots, fake credit alert arithmetic, OWASP LLM01 prompt injection, SSRF blocks, single-flight cache stampede protection, consistent hashing, cursor pagination, and independent `agentHarness` evaluator auto-repairs.
- **Golden AI Regression Evals (`GET /api/evals` / `lib/evalSuite.ts`):** 10 real-world failure & adversarial cases grading both **Part 1: Hybrid RAG `Recall@3`** and **Part 2: Deterministic Verdict & Action-Card Assertions**.

## 2. Turning Production Failures into Permanent Fixes

1. Users flag misclassifications via `👍 Accurate` / `👎 Flag Issue` (`POST /api/feedback`), queuing `👎` cases in `observability.evalFeedback.regressionCandidates`.
2. Add every confirmed failure as a permanent test case in `GOLDEN_EVAL_CASES` (`lib/evalSuite.ts`) AND, where structural, as a code sensor in `lib/agentHarness.ts` or rule in `AGENTS.md`.

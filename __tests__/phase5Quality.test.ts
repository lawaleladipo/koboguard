/**
 * Phase 5 quality tests (docs/LAUNCH_PLAN.md, items 28–33).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { runPostGenerationEvaluatorHooks } from "@/lib/agentHarness";
import {
  USSD_DIRECTORY_NEXT_REVIEW_DUE,
  USSD_DIRECTORY_NEXT_REVIEW_HUMAN,
  isDirectoryReviewOverdue,
} from "@/lib/everydaySafety";
import { runKoboGuardAgent } from "@/lib/koboGuardCore";
import { progressMessage } from "@/lib/progressMessages";
import { SCAM_COVERAGE_CASES } from "@/lib/scamCoverageEvalSet";

const env = process.env as Record<string, string | undefined>;
const savedEnv = { ...env };
afterEach(() => {
  for (const k of Object.keys(env)) if (!(k in savedEnv)) delete env[k];
  Object.assign(env, savedEnv);
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("plain-language progress messages", () => {
  it("never show engineer jargon, in either language", () => {
    const steps = ["accepted", "live_web_intel", "hybrid_rag", "routing", "llm_inference", "evaluator_sensor", "nope"];
    for (const lang of ["English", "Pidgin"] as const) {
      for (const step of steps) {
        const msg = progressMessage(step, lang);
        expect(msg.length).toBeGreaterThan(0);
        expect(msg).not.toMatch(/RAG|BM25|router|FIXED_WORKFLOW|sensor|RDAP|OpenPhish|DNS|Evaluator/i);
      }
    }
    expect(progressMessage("routing", "Pidgin")).toMatch(/dey/);
  });
});

describe("safety-check text follows the result's language", () => {
  it("injects Pidgin labels into a Pidgin view", () => {
    const base = {
      mode: "PHISHING_TRIAGE" as const,
      verdict: "SCAM_DETECTED" as const,
      confidenceScore: 90,
      actionCards: [{ type: "DIAL_USSD" as const, label: "Dial", payload: "*21*08091234567#" }],
      iocs: { urls: [], phone_numbers: [], ussd_forwarding_targets: ["08091234567"], bank_accounts: [], apk_or_handles: [] },
      combinedEvidenceText: "Dial *21*08091234567# now",
      headline: "Scam",
    };
    const pcm = runPostGenerationEvaluatorHooks({ ...base, language: "Pidgin" });
    const en = runPostGenerationEvaluatorHooks(base);
    const pcmLabels = pcm.actionCards.map((c) => c.label).join(" ");
    expect(pcmLabels).toMatch(/don dial/);
    expect(en.actionCards.map((c) => c.label).join(" ")).toMatch(/If you dialled/i);
    expect(pcm.actionCards.every((c) => c.type !== "DIAL_USSD" || c.payload === "##002#")).toBe(true);
  });
});

describe("scam-type coverage: a fallback never reassures", () => {
  it(`none of the ${SCAM_COVERAGE_CASES.length} scam shapes is ever NO_RED_FLAGS when AI is down`, async () => {
    env.GEMINI_API_KEY = "";
    env.OPENROUTER_API_KEY = "";
    env.GROQ_API_KEY = "";
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("network disabled in test");
      })
    );
    const types = new Set(SCAM_COVERAGE_CASES.map((c) => c.scamType));
    expect(types.size).toBeGreaterThanOrEqual(13);
    expect(SCAM_COVERAGE_CASES.some((c) => c.lang === "Pidgin")).toBe(true);
    for (const c of SCAM_COVERAGE_CASES) {
      const res = await runKoboGuardAgent({ message: c.input, targetLanguage: c.lang });
      expect(res.verdict, c.id).not.toBe("NO_RED_FLAGS");
      expect(["CHECK_INCOMPLETE", "SUSPICIOUS", "SCAM_DETECTED", "ACTIVE_HIJACK", "GUIDANCE"], c.id).toContain(
        res.verdict
      );
    }
  }, 60_000);
});

describe("emergency directory review date", () => {
  it(`fails CI once the review date (${USSD_DIRECTORY_NEXT_REVIEW_HUMAN}) passes — re-check every entry, then move it forward`, () => {
    expect(isDirectoryReviewOverdue()).toBe(false);
  });

  it("flags overdue only after the due day ends", () => {
    expect(isDirectoryReviewOverdue(new Date(`${USSD_DIRECTORY_NEXT_REVIEW_DUE}T12:00:00Z`))).toBe(false);
    const after = new Date(Date.parse(`${USSD_DIRECTORY_NEXT_REVIEW_DUE}T00:00:00Z`) + 2 * 86_400_000);
    expect(isDirectoryReviewOverdue(after)).toBe(true);
  });
});

describe("/api/feedback", () => {
  it("returns 503 instead of 'saved' when the durable write fails", async () => {
    vi.resetModules();
    vi.doMock("@/lib/distributedStore", async (orig) => ({
      ...(await orig<typeof import("@/lib/distributedStore")>()),
      getSupabaseConfig: () => ({ url: "https://db.example.test", serviceKey: "k" }),
    }));
    vi.stubGlobal("fetch", vi.fn(async () => new Response("boom", { status: 500 })));
    const { POST } = await import("@/app/api/feedback/route");
    const req = new Request("http://x/api/feedback", {
      method: "POST",
      body: JSON.stringify({ caseId: "kg-abc123", rating: "down", comment: "This was a scam, call 0803 123 4567" }),
    }) as unknown as import("next/server").NextRequest;
    const res = await POST(req);
    expect(res.status).toBe(503);

    vi.stubGlobal("fetch", vi.fn(async () => new Response(null, { status: 201 })));
    const ok = await POST(
      new Request("http://x/api/feedback", {
        method: "POST",
        body: JSON.stringify({ caseId: "kg-abc124", rating: "down", comment: "call 0803 123 4567" }),
      }) as unknown as import("next/server").NextRequest
    );
    expect(await ok.json()).toMatchObject({ ok: true, durable: true });
    const sent = String((vi.mocked(fetch).mock.calls[0] as unknown as [string, RequestInit])[1].body);
    expect(sent).not.toContain("0803 123 4567"); // comment masked before storage
    vi.doUnmock("@/lib/distributedStore");
  });
});

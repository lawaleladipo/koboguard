import { NextRequest, NextResponse } from "next/server";
import { readJsonBodyCapped } from "@/lib/agentRequest";
import { getClientRateLimitKey } from "@/lib/clientIp";
import { saveVerdictFeedback } from "@/lib/feedbackStore";
import { recordUserFeedback } from "@/lib/observability";
import { feedbackGlobalRateLimiter, feedbackRateLimiter } from "@/lib/systemDesign";

const MAX_FEEDBACK_BODY_BYTES = 2048;

/**
 * POST /api/feedback. Bounded, PII-Redacted, Rate-Limited Verdict Feedback Collector
 * - Stream-caps request body to 2,048 bytes before buffering (`readJsonBodyCapped`).
 * - Sends ONLY `caseId`, `rating` (`up` | `down`), `verdict`, and an optional short note (`<= 240` chars).
 * - Applies `redactPiiBeforeExternalLlm` + secret scrubbing + HTML entity escaping before storage.
 */
export async function POST(req: NextRequest) {
  const globalRate = feedbackGlobalRateLimiter.allow("feedback:global", 1);
  const actor = getClientRateLimitKey(req);
  const rate = feedbackRateLimiter.allow(`feedback:${actor}`, 1);
  if (!globalRate.allowed || !rate.allowed) {
    const retryAfter = Math.max(globalRate.retryAfterSeconds, rate.retryAfterSeconds);
    return NextResponse.json(
      { error: "Too many feedback submissions. Please wait a few minutes." },
      { status: 429, headers: { "Retry-After": String(retryAfter) } }
    );
  }

  const parsed = await readJsonBodyCapped(req, MAX_FEEDBACK_BODY_BYTES);
  if (!parsed.ok) {
    return NextResponse.json(
      { error: parsed.status === 413 ? "Feedback payload too large (max 2 KB)." : parsed.error },
      { status: parsed.status }
    );
  }

  const body = parsed.body;
  const caseId = typeof body.caseId === "string" ? body.caseId.trim() : "";
  const rating = body.rating === "up" || body.rating === "down" ? body.rating : null;
  if (!caseId || caseId.length > 64 || !/^(?:kg|offline)-[a-z0-9-]+$/i.test(caseId) || !rating) {
    return NextResponse.json(
      { error: "Valid caseId and rating ('up' | 'down') are required." },
      { status: 422 }
    );
  }

  const entry = {
    caseId,
    rating,
    comment: typeof body.comment === "string" ? body.comment.slice(0, 240) : undefined,
    verdict: typeof body.verdict === "string" ? body.verdict.slice(0, 32) : undefined,
  } as const;
  recordUserFeedback(entry); // in-memory metrics (golden signals)
  const durable = await saveVerdictFeedback(entry);
  if (durable === "failed") {
    return NextResponse.json(
      { error: "We couldn't save your report just now. Please try again." },
      { status: 503 }
    );
  }
  return NextResponse.json({ ok: true, durable: durable === "saved" });
}

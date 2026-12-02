import { NextRequest, NextResponse } from "next/server";
import { getClientRateLimitKey } from "@/lib/clientIp";
import { saveVerdictFeedback } from "@/lib/feedbackStore";
import { recordUserFeedback } from "@/lib/observability";
import { feedbackGlobalRateLimiter, feedbackRateLimiter } from "@/lib/systemDesign";

/**
 * POST /api/feedback — Bounded, PII-Redacted, Rate-Limited Verdict Feedback Collector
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

  try {
    const rawBody = await req.text();
    if (rawBody.length > 2048) {
      return NextResponse.json({ error: "Feedback payload too large (max 2 KB)." }, { status: 413 });
    }
    const body = JSON.parse(rawBody) as {
      caseId?: unknown;
      rating?: unknown;
      comment?: unknown;
      verdict?: unknown;
    };
    const caseId = typeof body.caseId === "string" ? body.caseId.trim() : "";
    const rating = body.rating === "up" || body.rating === "down" ? body.rating : null;
    if (!caseId || !/^(?:kg|offline)-[a-z0-9-]+$/i.test(caseId) || !rating) {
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
      // Don't tell the person it was saved when it wasn't — the page offers a retry.
      return NextResponse.json(
        { error: "We couldn't save your report just now. Please try again." },
        { status: 503 }
      );
    }
    return NextResponse.json({ ok: true, durable: durable === "saved" });
  } catch {
    return NextResponse.json({ error: "Invalid feedback payload." }, { status: 400 });
  }
}

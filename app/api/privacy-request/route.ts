import { NextRequest, NextResponse } from "next/server";
import { getClientRateLimitKey } from "@/lib/clientIp";
import { verifyCtiRequestAuth } from "@/lib/ctiAuth";
import {
  getNdpaLaunchReadinessStatus,
  getOperationalLaunchGatesStatus,
} from "@/lib/ndpaPrivacy";
import {
  runAutomaticActions,
  storePrivacyRequest,
  validatePrivacyRequest,
} from "@/lib/privacyRequests";
import { feedbackGlobalRateLimiter, feedbackRateLimiter } from "@/lib/systemDesign";

/**
 * GET / POST /api/privacy-request. NDPA 2023 Data Subject Rights & Merchant Dispute Endpoint
 * - `GET`: Internal launch-readiness status restricted to authenticated CTI analysts.
 * - `POST`: Public endpoint logging a bounded, PII-scrubbed objection, erasure, or indicator-dispute
 *   request with a receipt ID so users can lodge requests in-app alongside email.
 */
export async function GET(req: NextRequest) {
  const auth = await verifyCtiRequestAuth(req);
  if (!auth.authorized) {
    return NextResponse.json({ error: "Unauthorized endpoint." }, { status: 401 });
  }
  const readiness = getNdpaLaunchReadinessStatus();
  const operational = getOperationalLaunchGatesStatus();
  return NextResponse.json({
    launchReady: readiness.launchReady,
    enforceInRuntime: readiness.enforceInRuntime,
    domainRegistered: readiness.domainRegistered,
    dpcoSignedOff: Boolean(readiness.dpcoSignedOffAt),
    privacyMailboxVerified: Boolean(readiness.privacyMailboxVerifiedAt),
    disputeMailboxVerified: Boolean(readiness.disputeMailboxVerifiedAt),
    writtenBankFreezeVerified: Boolean(operational.writtenBankAndCarrierFreezeVerifiedAt),
    fundedBackupProvidersConfigured:
      operational.fundedOpenRouterConfigured && operational.fundedGroqConfigured,
    paidAiCreditsDeferred: operational.paidAiCreditsDeferred,
    allOperationalGatesCleared: operational.allOperationalGatesCleared,
    blockersCount: readiness.blockers.length,
  });
}

export async function POST(req: NextRequest) {
  const globalRate = feedbackGlobalRateLimiter.allow("privacy-req:global", 1);
  const actor = getClientRateLimitKey(req);
  const rate = feedbackRateLimiter.allow(`privacy-req:${actor}`, 1);
  if (!globalRate.allowed || !rate.allowed) {
    const retryAfter = Math.max(globalRate.retryAfterSeconds, rate.retryAfterSeconds);
    return NextResponse.json(
      { error: "Too many requests. Please wait a few minutes and try again." },
      { status: 429, headers: { "Retry-After": String(retryAfter) } }
    );
  }

  let body: Record<string, unknown>;
  try {
    const raw = await req.text();
    if (raw.length > 4096) {
      return NextResponse.json({ error: "Request too large." }, { status: 413 });
    }
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("not an object");
    body = parsed as Record<string, unknown>;
  } catch {
    return NextResponse.json({ error: "Invalid privacy request payload." }, { status: 400 });
  }

  const valid = validatePrivacyRequest(body);
  if (!valid.ok) return NextResponse.json({ error: valid.error }, { status: 422 });

  const autoActions = await runAutomaticActions(valid.value);
  const stored = await storePrivacyRequest(valid.value, autoActions);
  if (!stored.ok) {
    // Never hand out a receipt for a request we failed to save.
    return NextResponse.json(
      {
        error:
          "We couldn't save your request just now. Please try again in a few minutes, nothing was recorded.",
      },
      { status: 503 }
    );
  }

  return NextResponse.json({
    ok: true,
    receiptId: stored.receiptId,
    dueBy: stored.dueAt,
    erasedNow: autoActions.length > 0,
    note:
      "Your request is saved. We will reply to the contact you gave within 30 days. Keep your receipt ID.",
  });
}

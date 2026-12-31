import { NextRequest, NextResponse } from "next/server";
import { getClientRateLimitKey } from "@/lib/clientIp";
import { verifyCtiRequestAuth } from "@/lib/ctiAuth";
import { checkUpstashWindowRateLimit } from "@/lib/distributedStore";
import { getCaseSpokenSummaryRecordAsync } from "@/lib/koboGuardCore";
import { recordAccountOrPhoneReportAsync } from "@/lib/reputationLedger";
import {
  SUBMITTER_COOKIE_MAX_AGE_SECONDS,
  SUBMITTER_COOKIE_NAME,
  resolveWebSubmitterKeyAsync,
} from "@/lib/submitterIdentity";
import {
  feedbackGlobalRateLimiter,
  feedbackRateLimiter,
  triageCache,
} from "@/lib/systemDesign";

/**
 * POST /api/reputation-report. Shared Multi-Instance, Case-Verified Community Indicator Sighting
 * - Verifies server-issued `caseId` across instances via Upstash Redis (`koboguard:case:<caseId>`).
 * - Persists keyed HMAC-SHA256 digests to BOTH Upstash Redis (`koboguard:rep:v1:<hmac>`) and
 *   Supabase PostgreSQL (`public.upsert_cti_indicator` RPC).
 */
export async function POST(req: NextRequest) {
  const actor = getClientRateLimitKey(req);
  const [sharedGlobal, sharedActor] = await Promise.all([
    // Global ceiling is a backstop only. It used to be 40/10min with 12/10min per client, so four
    // clients could block community reports for everyone. Each report also needs a server-issued
    // caseId from a real (daily-quota-limited) scan, so per-client limits do the real work.
    checkUpstashWindowRateLimit({
      scope: "rep-report-global",
      actorKey: "all",
      maxRequests: 300,
      windowSeconds: 600,
    }),
    checkUpstashWindowRateLimit({
      scope: "rep-report-client",
      actorKey: actor,
      maxRequests: 6,
      windowSeconds: 600,
    }),
  ]);

  if (sharedGlobal && sharedActor) {
    if (!sharedGlobal.allowed || !sharedActor.allowed) {
      const retryAfter = Math.max(
        sharedGlobal.retryAfterSeconds,
        sharedActor.retryAfterSeconds
      );
      return NextResponse.json(
        { error: "Rate limit reached for community reports. Please wait a few minutes." },
        { status: 429, headers: { "Retry-After": String(retryAfter) } }
      );
    }
  } else {
    const globalRate = feedbackGlobalRateLimiter.allow("rep-report:global", 1);
    const rate = feedbackRateLimiter.allow(`rep-report:${actor}`, 1);
    if (!globalRate.allowed || !rate.allowed) {
      const retryAfter = Math.max(globalRate.retryAfterSeconds, rate.retryAfterSeconds);
      return NextResponse.json(
        { error: "Rate limit reached for community reports. Please wait a few minutes." },
        { status: 429, headers: { "Retry-After": String(retryAfter) } }
      );
    }
  }

  try {
    const rawBody = await req.text();
    if (rawBody.length > 1536) {
      return NextResponse.json({ error: "Payload too large." }, { status: 413 });
    }
    const body = JSON.parse(rawBody) as {
      caseId?: unknown;
      kind?: unknown;
      value?: unknown;
      bankContext?: unknown;
      deviceHint?: unknown;
      utcDateOverrideForTest?: unknown;
    };

    const caseId = typeof body.caseId === "string" ? body.caseId.trim() : "";
    const verifiedCase = caseId ? await getCaseSpokenSummaryRecordAsync(caseId, "English") : null;
    if (!caseId || !verifiedCase) {
      return NextResponse.json(
        { error: "A valid recent server-issued caseId is required to submit a report." },
        { status: 422 }
      );
    }

    const kind =
      body.kind === "bank_account" || body.kind === "phone" || body.kind === "link"
        ? body.kind
        : null;
    const maxValLen = kind === "link" ? 512 : 32;
    const rawValue = typeof body.value === "string" ? body.value.trim().slice(0, maxValLen) : "";
    if (!kind || !rawValue) {
      return NextResponse.json(
        { error: "Specify kind ('bank_account' | 'phone' | 'link') and value." },
        { status: 422 }
      );
    }

    const subIdentity = await resolveWebSubmitterKeyAsync({
      clientIpKey: actor,
      cookieValue: req.cookies.get(SUBMITTER_COOKIE_NAME)?.value ?? null,
      explicitDeviceHint: typeof body.deviceHint === "string" ? body.deviceHint : null,
      targetScope: `${kind}:${rawValue}`,
    });

    // Allow deterministic multi-day threshold testing ONLY when caller holds valid CTI analyst credentials
    let utcDateOverrideForTest: string | undefined;
    if (
      typeof body.utcDateOverrideForTest === "string" &&
      /^\d{4}-\d{2}-\d{2}$/.test(body.utcDateOverrideForTest)
    ) {
      const ctiIdentity = await verifyCtiRequestAuth(req);
      if (ctiIdentity.authorized) {
        utcDateOverrideForTest = body.utcDateOverrideForTest;
      }
    }

    const outcome = await recordAccountOrPhoneReportAsync({
      kind,
      rawValue,
      reporterKey: subIdentity.submitterKey,
      bankContextText:
        typeof body.bankContext === "string" ? body.bankContext.slice(0, 120) : undefined,
      utcDateOverrideForTest,
    });

    if (!outcome.recorded) {
      return NextResponse.json(
        {
          ok: false,
          accepted: false,
          reason: outcome.reason ?? "rejected",
        },
        { status: 422 }
      );
    }

    // Delete-on-write: invalidate local triage cache so next lookup reflects updated ledger state
    triageCache.deletePrefix("triage:kobo:");

    const okRes = NextResponse.json({
      ok: true,
      accepted: true,
      submitterTokenSource: subIdentity.source,
      note: "Thank you. Keyed hash recorded toward multi-day community verification threshold.",
    });
    if (subIdentity.newCookieValueToSet) {
      okRes.cookies.set(SUBMITTER_COOKIE_NAME, subIdentity.newCookieValueToSet, {
        httpOnly: true,
        sameSite: "lax",
        secure: req.nextUrl.protocol === "https:",
        path: "/",
        maxAge: SUBMITTER_COOKIE_MAX_AGE_SECONDS,
      });
    }
    return okRes;
  } catch {
    return NextResponse.json({ error: "Invalid report payload." }, { status: 400 });
  }
}

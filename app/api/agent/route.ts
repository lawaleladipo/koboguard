import { NextRequest, NextResponse } from "next/server";
import { getClientRateLimitKey } from "@/lib/clientIp";
import {
  getIdempotentResult,
  logAgentTelemetry,
  saveIdempotentResult,
} from "@/lib/ctiStore";
import {
  GENERIC_SCAN_ERROR,
  logInternalError,
  parseAgentRequest,
  readJsonBodyCapped,
  redactInternalDiagnostics,
} from "@/lib/agentRequest";
import { recordConsentOnce } from "@/lib/consent";
import { checkUpstashWindowRateLimit } from "@/lib/distributedStore";
import {
  HUMAN_PASS_COOKIE,
  humanPassCookieOptions,
  verifyHumanOrChallenge,
} from "@/lib/humanCheck";
import { runKoboGuardAgent } from "@/lib/koboGuardCore";
import { DAILY_QUOTA_MESSAGE, consumeDailyScanQuota } from "@/lib/sharedQuota";
import {
  SUBMITTER_COOKIE_MAX_AGE_SECONDS,
  SUBMITTER_COOKIE_NAME,
  resolveWebSubmitterKeyAsync,
} from "@/lib/submitterIdentity";
import { apiRateLimiter, shardRing } from "@/lib/systemDesign";

export async function POST(req: NextRequest) {
  const reqStartMs = Date.now();
  const actor = getClientRateLimitKey(req);
  const [sharedRate, read] = await Promise.all([
    checkUpstashWindowRateLimit({
      scope: "api-agent",
      actorKey: actor,
      maxRequests: 35,
      windowSeconds: 60,
    }),
    readJsonBodyCapped(req),
  ]);
  const rate = sharedRate ?? apiRateLimiter.allow(actor, 1);
  if (!rate.allowed) {
    return NextResponse.json(
      { error: "Too many scans right now. Please retry shortly." },
      {
        status: 429,
        headers: {
          "Retry-After": String(rate.retryAfterSeconds),
          "X-RateLimit-Remaining": "0",
        },
      }
    );
  }

  // Scoped to the caller: an idempotency key must never replay someone else's result.
  const rawIdemKey = req.headers.get("idempotency-key")?.trim().slice(0, 128) || null;
  const idemKey = rawIdemKey ? `${actor}:${rawIdemKey}` : null;
  const cachedReplay = getIdempotentResult<Record<string, unknown>>(idemKey);
  if (cachedReplay) {
    return NextResponse.json(
      { ...cachedReplay, idempotent_replay: true },
      { headers: { "X-RateLimit-Remaining": String(rate.remaining) } }
    );
  }

  if (!read.ok) return NextResponse.json({ error: read.error }, { status: read.status });

  const human = await verifyHumanOrChallenge({
    actorKey: actor,
    passCookie: req.cookies.get(HUMAN_PASS_COOKIE)?.value,
    turnstileToken: read.body.turnstileToken,
    remoteIp: req.headers.get("cf-connecting-ip"),
  });
  if (!human.ok) {
    return NextResponse.json(
      {
        error: human.error,
        human_check_required: true,
        ...(human.turnstileSiteKey ? { turnstile_site_key: human.turnstileSiteKey } : {}),
      },
      { status: human.status }
    );
  }

  const parsed = parseAgentRequest(read.body);
  if (!parsed.ok) {
    return NextResponse.json(
      { error: parsed.error, ...(parsed.consent_required ? { consent_required: true } : {}) },
      { status: parsed.status }
    );
  }
  const { message: rawMsg, targetLanguage, mediaItems, history, preferredProvider, cloudConsent } =
    parsed.value;
  if (cloudConsent) void recordConsentOnce({ subject: actor, channel: "web" });

  const quota = await consumeDailyScanQuota(actor);
  if (!quota.allowed) {
    return NextResponse.json(
      { error: DAILY_QUOTA_MESSAGE[targetLanguage], daily_quota_reached: true },
      { status: 429, headers: { "Retry-After": String(quota.retryAfterSeconds) } }
    );
  }

  try {
    const apiKeyOverride = req.headers.get("x-gemini-api-key") ?? undefined;
    const [result, subIdentity] = await Promise.all([
      runKoboGuardAgent({
        message: rawMsg,
        targetLanguage,
        mediaItems,
        history,
        apiKeyOverride,
        preferredProvider,
        // No consent (fixed "Someone has my account" / "Secure my account" steps) => no cloud AI.
        localOnlyPrivacyMode: !cloudConsent,
        clientLookupKey: actor,
        requestStartedAtMs: reqStartMs,
      }),
      resolveWebSubmitterKeyAsync({
        clientIpKey: actor,
        cookieValue: req.cookies.get(SUBMITTER_COOKIE_NAME)?.value ?? null,
        targetScope: "triage",
      }),
    ]);

    // Only log genuine security triage events (not blocked off-topic prompts) to CTI store
    let camp = { campaignFingerprint: "guardrail-filtered", sightingsCount: 1 };
    if (!result.guardrail_status?.blocked_category) {
      camp = logAgentTelemetry({
        caseId: result.case_id,
        channel: "web",
        submitterKey: subIdentity.submitterKey,
        hashOnly: true,
        language: targetLanguage,
        mode: result.mode,
        verdict: result.verdict,
        confidenceScore: result.confidence_score,
        tacticTag: result.tactic_tag,
        impersonatedBrand: result.impersonated_brand,
        iocs: result.extracted_iocs,
      });
    }

    const enriched = {
      ...redactInternalDiagnostics(result),
      campaign_fingerprint: camp.campaignFingerprint,
      campaign_sightings: camp.sightingsCount,
      shard_node: shardRing.getNode(camp.campaignFingerprint),
    };

    saveIdempotentResult(idemKey, enriched);

    const jsonRes = NextResponse.json(enriched, {
      headers: { "X-RateLimit-Remaining": String(rate.remaining) },
    });
    if (human.setPassCookie) {
      jsonRes.cookies.set(
        HUMAN_PASS_COOKIE,
        human.setPassCookie,
        humanPassCookieOptions(req.nextUrl.protocol === "https:")
      );
    }
    if (subIdentity.newCookieValueToSet) {
      jsonRes.cookies.set(SUBMITTER_COOKIE_NAME, subIdentity.newCookieValueToSet, {
        httpOnly: true,
        sameSite: "lax",
        secure: req.nextUrl.protocol === "https:",
        path: "/",
        maxAge: SUBMITTER_COOKIE_MAX_AGE_SECONDS,
      });
    }
    return jsonRes;
  } catch (err: unknown) {
    const ref = logInternalError("/api/agent", err);
    return NextResponse.json({ error: GENERIC_SCAN_ERROR, ref }, { status: 500 });
  }
}

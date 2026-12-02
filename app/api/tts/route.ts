import { allowProviderCall } from "@/lib/sharedQuota";
import { NextRequest, NextResponse } from "next/server";
import { getClientRateLimitKey } from "@/lib/clientIp";
import {
  KoboLanguage,
  getCaseSpokenSummaryRecordAsync,
  synthesizeKoboGuardTts,
} from "@/lib/koboGuardCore";
import { getNdpaLaunchReadinessStatus } from "@/lib/ndpaPrivacy";
import {
  ttsGlobalRateLimiter,
  ttsRateLimiter,
} from "@/lib/systemDesign";

/**
 * POST /api/tts — Case-Bound, NDPA-Consent-Gated Spoken Verdict Endpoint
 * - Rejects raw caller-supplied `{ text: "..." }` so `/api/tts` can NEVER be abused as a free
 *   speech service against KòbòGuard's Gemini API quota.
 * - Requires BOTH `cloudAiConsentConfirmed === true` on the request AND `allowCloudTts === true`
 *   on the server-held case record (i.e. the verdict itself was created with Cloud AI consent);
 *   otherwise returns `browser_speech_fallback` immediately with ZERO external Google API calls.
 */
export async function POST(req: NextRequest) {
  const globalRate = ttsGlobalRateLimiter.allow("tts:global", 1);
  const actor = getClientRateLimitKey(req);
  const rate = ttsRateLimiter.allow(`tts:${actor}`, 1);
  if (!globalRate.allowed || !rate.allowed) {
    const retryAfter = Math.max(globalRate.retryAfterSeconds, rate.retryAfterSeconds);
    return NextResponse.json(
      { error: "Voice playback rate limit reached. Using phone voice fallback." },
      {
        status: 429,
        headers: {
          "Retry-After": String(retryAfter),
          "X-RateLimit-Remaining": "0",
        },
      }
    );
  }

  try {
    const rawBody = await req.text();
    if (rawBody.length > 1024) {
      return NextResponse.json({ error: "Payload too large." }, { status: 413 });
    }
    const body = JSON.parse(rawBody) as {
      caseId?: unknown;
      language?: unknown;
      cloudAiConsentConfirmed?: unknown;
      text?: unknown;
    };

    const caseId = typeof body.caseId === "string" ? body.caseId.trim() : "";
    if (!caseId || !/^kg-[a-z0-9-]+$/i.test(caseId)) {
      return NextResponse.json(
        {
          error:
            "Arbitrary text synthesis is disabled. Provide a valid server-issued caseId.",
        },
        { status: 422 }
      );
    }

    const language: KoboLanguage = body.language === "Pidgin" ? "Pidgin" : "English";

    const serverHeldRecord = await getCaseSpokenSummaryRecordAsync(caseId, language);
    if (!serverHeldRecord) {
      return NextResponse.json(
        { error: "Spoken summary expired or not found for this caseId." },
        { status: 404 }
      );
    }

    const launchStatus = getNdpaLaunchReadinessStatus();
    const launchGateBlocked = launchStatus.enforceInRuntime && !launchStatus.launchReady;
    if (
      body.cloudAiConsentConfirmed !== true ||
      !serverHeldRecord.allowCloudTts ||
      launchGateBlocked
    ) {
      return NextResponse.json({
        audioBase64: null,
        mimeType: "audio/wav",
        provider: "browser_speech_fallback",
        cacheHit: false,
        fallbackReason:
          "NDPA Cloud AI consent not confirmed; using instant on-device speech synthesis.",
      });
    }

    if (!(await allowProviderCall("gemini"))) {
      return NextResponse.json(
        { error: "Daily voice quota reached; use phone voice fallback." },
        { status: 429 }
      );
    }

    const tts = await synthesizeKoboGuardTts({
      text: serverHeldRecord.text.slice(0, 420),
      language,
    });

    return NextResponse.json(tts);
  } catch {
    return NextResponse.json({ error: "Invalid TTS request." }, { status: 400 });
  }
}

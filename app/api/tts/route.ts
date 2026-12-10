import { allowProviderCall } from "@/lib/sharedQuota";
import { NextRequest, NextResponse } from "next/server";
import { readJsonBodyCapped } from "@/lib/agentRequest";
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

const MAX_TTS_BODY_BYTES = 256;
const MAX_CASE_ID_CHARS = 48;

/**
 * POST /api/tts. Case-Bound Spoken Verdict Endpoint
 * - Accepts `{ caseId, language }` ONLY (rejects extra fields and bodies over 256 bytes).
 * - Enforces per-client (`ttsRateLimiter`) and global (`ttsGlobalRateLimiter`) rate limits.
 * - Relies strictly on `serverHeldRecord.allowCloudTts` recorded when the consented scan ran;
 *   unconsented or local-only cases return `browser_speech_fallback` with zero external calls.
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

  const parsed = await readJsonBodyCapped(req, MAX_TTS_BODY_BYTES);
  if (!parsed.ok) {
    return NextResponse.json(
      { error: parsed.status === 413 ? "Payload too large." : parsed.error },
      { status: parsed.status }
    );
  }

  const body = parsed.body;
  const extraKeys = Object.keys(body).filter((k) => k !== "caseId" && k !== "language");
  if (extraKeys.length > 0) {
    return NextResponse.json(
      { error: "Only caseId and language are accepted." },
      { status: 422 }
    );
  }

  const caseId = typeof body.caseId === "string" ? body.caseId.trim() : "";
  if (!caseId || caseId.length > MAX_CASE_ID_CHARS || !/^kg-[a-z0-9-]+$/i.test(caseId)) {
    return NextResponse.json(
      {
        error: "Provide a valid server-issued caseId.",
      },
      { status: 422 }
    );
  }

  if (
    body.language !== undefined &&
    body.language !== "English" &&
    body.language !== "Pidgin"
  ) {
    return NextResponse.json(
      { error: "Unsupported language." },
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
  if (!serverHeldRecord.allowCloudTts || launchGateBlocked) {
    return NextResponse.json({
      audioBase64: null,
      mimeType: "audio/wav",
      provider: "browser_speech_fallback",
      cacheHit: false,
      fallbackReason:
        "Cloud AI consent was not recorded for this case. Using on-device speech synthesis.",
    });
  }

  if (!(await allowProviderCall("gemini"))) {
    return NextResponse.json(
      { error: "Daily voice quota reached. Using phone voice fallback." },
      { status: 429 }
    );
  }

  const tts = await synthesizeKoboGuardTts({
    text: serverHeldRecord.text.slice(0, 420),
    language,
  });

  return NextResponse.json(tts);
}

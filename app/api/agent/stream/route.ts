import { NextRequest } from "next/server";
import { getClientRateLimitKey } from "@/lib/clientIp";
import { logAgentTelemetry, saveIdempotentResult } from "@/lib/ctiStore";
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
import { StageStreamEvent, runKoboGuardAgent } from "@/lib/koboGuardCore";
import { DAILY_QUOTA_MESSAGE, consumeDailyScanQuota } from "@/lib/sharedQuota";
import { apiRateLimiter, shardRing } from "@/lib/systemDesign";

const MAX_CONCURRENT_SSE_STREAMS = 25;
const MAX_SSE_STREAMS_PER_CLIENT = 3;
const HARD_SSE_LIFETIME_MS = 24_000;
let activeSseStreams = 0;
const clientSseCounts = new Map<string, number>();


/**
 * POST /api/agent/stream. Server-Sent Events (`text/event-stream`) Real-Time Triage Pipeline
 * Implements System Design Part 2 (Page 2/5. SSE one-way stream for AI replies) &
 * AI Engineering (Page 1/5 & 5/5, stream progress immediately to minimize perceived TTFT).
 */
export async function POST(req: NextRequest) {
  const reqStartMs = Date.now();
  if (activeSseStreams >= MAX_CONCURRENT_SSE_STREAMS) {
    return new Response(
      JSON.stringify({ error: "Stream capacity reached. Retry shortly or use POST /api/agent." }),
      {
        status: 503,
        headers: { "Content-Type": "application/json", "Retry-After": "5" },
      }
    );
  }

  const actor = getClientRateLimitKey(req);
  const currentActorStreams = clientSseCounts.get(actor) ?? 0;
  if (currentActorStreams >= MAX_SSE_STREAMS_PER_CLIENT) {
    return new Response(
      JSON.stringify({
        error: "Per-client stream limit reached; falling back to standard check.",
      }),
      {
        status: 429,
        headers: { "Content-Type": "application/json", "Retry-After": "3" },
      }
    );
  }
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
    return new Response(
      JSON.stringify({ error: "Too many scans right now. Please retry shortly." }),
      {
        status: 429,
        headers: {
          "Content-Type": "application/json",
          "Retry-After": String(rate.retryAfterSeconds),
        },
      }
    );
  }

  if (!read.ok) {
    return new Response(JSON.stringify({ error: read.error }), {
      status: read.status,
      headers: { "Content-Type": "application/json" },
    });
  }
  const human = await verifyHumanOrChallenge({
    actorKey: actor,
    passCookie: req.cookies.get(HUMAN_PASS_COOKIE)?.value,
    turnstileToken: read.body.turnstileToken,
    remoteIp: req.headers.get("cf-connecting-ip"),
  });
  if (!human.ok) {
    return new Response(
      JSON.stringify({
        error: human.error,
        human_check_required: true,
        ...(human.turnstileSiteKey ? { turnstile_site_key: human.turnstileSiteKey } : {}),
      }),
      {
        status: human.status,
        headers: { "Content-Type": "application/json" },
      }
    );
  }

  const parsed = parseAgentRequest(read.body);
  if (!parsed.ok) {
    return new Response(
      JSON.stringify({ error: parsed.error, ...(parsed.consent_required ? { consent_required: true } : {}) }),
      {
        status: parsed.status,
        headers: { "Content-Type": "application/json" },
      }
    );
  }
  const { message: rawMsg, targetLanguage, mediaItems, history, preferredProvider, cloudConsent } =
    parsed.value;
  if (cloudConsent) void recordConsentOnce({ subject: actor, channel: "web" });

  const quota = await consumeDailyScanQuota(actor);
  if (!quota.allowed) {
    return new Response(
      JSON.stringify({ error: DAILY_QUOTA_MESSAGE[targetLanguage], daily_quota_reached: true }),
      {
        status: 429,
        headers: { "Content-Type": "application/json", "Retry-After": String(quota.retryAfterSeconds) },
      }
    );
  }

  // Scoped to the caller: an idempotency key must never replay someone else's result.
  const rawIdemKey = req.headers.get("idempotency-key")?.trim().slice(0, 128) || null;
  const idemKey = rawIdemKey ? `${actor}:${rawIdemKey}` : null;
  const apiKeyOverride = req.headers.get("x-gemini-api-key") ?? undefined;

  const encoder = new TextEncoder();
  activeSseStreams += 1;
  clientSseCounts.set(actor, (clientSseCounts.get(actor) ?? 0) + 1);
  let decremented = false;
  const releaseSlot = () => {
    if (!decremented) {
      decremented = true;
      activeSseStreams = Math.max(0, activeSseStreams - 1);
      const nextCount = (clientSseCounts.get(actor) ?? 1) - 1;
      if (nextCount <= 0) clientSseCounts.delete(actor);
      else clientSseCounts.set(actor, nextCount);
    }
  };

  const stream = new ReadableStream({
    async start(controller) {
      let closed = false;
      const safeClose = () => {
        if (!closed) {
          closed = true;
          releaseSlot();
          try {
            controller.close();
          } catch {
            // Already closed
          }
        }
      };

      const hardTimer = setTimeout(() => {
        safeClose();
      }, HARD_SSE_LIFETIME_MS);
      if (typeof hardTimer.unref === "function") hardTimer.unref();

      req.signal.addEventListener("abort", () => {
        clearTimeout(hardTimer);
        safeClose();
      });

      const sendSse = (event: string, payload: unknown) => {
        if (closed) return;
        controller.enqueue(
          encoder.encode(`event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`)
        );
      };

      try {
        sendSse("stage", {
          step: "accepted",
          detail: "Request accepted, running input & OWASP LLM01 guardrails...",
          elapsedMs: 1,
        } satisfies StageStreamEvent);

        const result = await runKoboGuardAgent({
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
          onStage: (evt) => sendSse("stage", evt),
          // SAFETY INVARIANT: Never emit a preliminary NO_RED_FLAGS verdict over SSE, because cloud
          // refinement could upgrade it to SCAM_DETECTED after the user already released funds!
          onPreliminaryVerdict: (prelim) => {
            if (
              prelim.verdict === "SCAM_DETECTED" ||
              prelim.verdict === "ACTIVE_HIJACK" ||
              prelim.verdict === "SUSPICIOUS"
            ) {
              sendSse("preliminary", prelim);
            } else {
              sendSse("stage", {
                step: "checking_cloud",
                detail: "Checking message details...",
                elapsedMs: 5,
              } satisfies StageStreamEvent);
            }
          },
        });

        let camp = { campaignFingerprint: "guardrail-filtered", sightingsCount: 1 };
        if (!result.guardrail_status?.blocked_category) {
          camp = logAgentTelemetry({
            caseId: result.case_id,
            channel: "web",
            submitterKey: actor,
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

        sendSse("result", enriched);
      } catch (err: unknown) {
        const ref = logInternalError("/api/agent/stream", err);
        sendSse("error", { error: GENERIC_SCAN_ERROR, ref });
      } finally {
        clearTimeout(hardTimer);
        safeClose();
      }
    },
    cancel() {
      releaseSlot();
    },
  });

  const sseHeaders = new Headers({
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-cache, no-transform",
    Connection: "keep-alive",
    "X-Accel-Buffering": "no",
  });
  if (human.setPassCookie) {
    const o = humanPassCookieOptions(req.nextUrl.protocol === "https:");
    sseHeaders.append(
      "Set-Cookie",
      `${HUMAN_PASS_COOKIE}=${human.setPassCookie}; Path=${o.path}; Max-Age=${o.maxAge}; HttpOnly; SameSite=Lax${o.secure ? "; Secure" : ""}`
    );
  }
  return new Response(stream, { headers: sseHeaders });
}

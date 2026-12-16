import { NextRequest, NextResponse } from "next/server";
import { IDP_ROLE_PROVENANCE_POLICY, verifyCtiRequestAuth } from "@/lib/ctiAuth";
import {
  autofillCtiFromInternet,
  getCtiSnapshot,
  reviewQuarantinedIoc,
} from "@/lib/ctiStore";
import {
  checkDistributedStoresHealth,
  fetchSupabaseCtiSnapshot,
} from "@/lib/distributedStore";
import { getObservabilitySnapshot } from "@/lib/observability";
import { normalizeOpenRouterModelSlug } from "@/lib/openRouterClient";
import { SUBMITTER_COUNTING_METHODOLOGY } from "@/lib/submitterIdentity";
import {
  apiRateLimiter,
  backgroundQueue,
  geminiBreaker,
  groqBreaker,
  openRouterBreaker,
  rdapBreaker,
  shardRing,
  triageCache,
  ttsAudioCache,
  ttsBreaker,
  webIntelBreaker,
} from "@/lib/systemDesign";
import { getTelegramBotStatus } from "@/lib/telegramBot";
import { getVisitorStatsSnapshot } from "@/lib/visitorAnalytics";

export async function GET(req: NextRequest) {
  const identity = await verifyCtiRequestAuth(req);
  if (!identity.authorized) {
    return NextResponse.json({ error: "Unauthorized CTI analyst endpoint." }, { status: 401 });
  }

  const after = req.nextUrl.searchParams.get("after");
  const rawLimit = Number(req.nextUrl.searchParams.get("limit") ?? "25");
  const limit = Number.isFinite(rawLimit) ? rawLimit : 25;

  let cti = getCtiSnapshot({ after, limit });
  if (
    req.nextUrl.searchParams.get("autofill") !== "0" &&
    cti.summary.internetAutofillIocs === 0 &&
    cti.summary.activeAdvisories === 0
  ) {
    await autofillCtiFromInternet().catch(() => null);
    cti = getCtiSnapshot({ after, limit });
  }

  const [telegram, supa, backingStores, visitorStats] = await Promise.all([
    getTelegramBotStatus(),
    fetchSupabaseCtiSnapshot(40),
    checkDistributedStoresHealth(),
    getVisitorStatsSnapshot(),
  ]);
  const observability = getObservabilitySnapshot(backgroundQueue.pendingDepth);

  return NextResponse.json({
    ...cti,
    summary: {
      ...cti.summary,
      totalEvents: Math.max(cti.summary.totalEvents, supa.triageEventsTotal),
      uniqueIocs: Math.max(cti.summary.uniqueIocs, supa.ctiIndicatorsTotal),
    },
    backingStores,
    visitorStats,
    supabasePersistence: supa,
    authenticatedAnalyst: identity.analystEmail,
    analystRole: identity.role,
    roleSource: identity.roleSource,
    idpRoleProvenancePolicy: IDP_ROLE_PROVENANCE_POLICY,
    submitterCountingMethodology: SUBMITTER_COUNTING_METHODOLOGY,
    authMethod: identity.method,
    telegram,
    observability,
    geminiConfigured: Boolean(process.env.GEMINI_API_KEY?.trim()),
    openRouterConfigured: Boolean(process.env.OPENROUTER_API_KEY?.trim()),
    groqConfigured: Boolean(process.env.GROQ_API_KEY?.trim()),
    models: {
      agent: process.env.KOBOGUARD_GEMINI_MODEL ?? "gemini-3.5-flash-lite",
      openRouterFallback: normalizeOpenRouterModelSlug(process.env.OPENROUTER_MODEL),
      groqFallback: process.env.GROQ_MODEL ?? "openai/gpt-oss-120b",
      decision: process.env.KOBOGUARD_DECISION_MODEL ?? "gemini-decision-1",
      tts: process.env.KOBOGUARD_TTS_MODEL ?? "gemini-3.8-flash-tts",
    },
    systemDesign: {
      triageCache: triageCache.stats(),
      ttsCache: ttsAudioCache.stats(),
      workerQueue: backgroundQueue.stats(),
      deadLetters: backgroundQueue.deadLetters.slice(0, 15),
      rateLimiter: {
        capacity: apiRateLimiter.capacity,
        refillPerSec: apiRateLimiter.refillPerSec,
        rejected429Count: apiRateLimiter.rejected429Count,
      },
      circuitBreakers: [
        geminiBreaker.snapshot(),
        openRouterBreaker.snapshot(),
        groqBreaker.snapshot(),
        ttsBreaker.snapshot(),
        rdapBreaker.snapshot(),
        webIntelBreaker.snapshot(),
      ],
      shardRoutingSample: {
        firstbank: shardRing.getNode("campaign:firstbank"),
        opay: shardRing.getNode("campaign:opay"),
        gtbank: shardRing.getNode("campaign:gtbank"),
      },
    },
  });
}

export async function PATCH(req: NextRequest) {
  const identity = await verifyCtiRequestAuth(req);
  if (!identity.authorized) {
    return NextResponse.json({ error: "Unauthorized CTI analyst endpoint." }, { status: 401 });
  }

  let body: { iocKey?: unknown; decision?: unknown };
  try {
    body = (await req.json()) as { iocKey?: unknown; decision?: unknown };
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  const iocKey = typeof body.iocKey === "string" ? body.iocKey.trim() : "";
  const decision =
    body.decision === "approve" || body.decision === "dismiss" ? body.decision : null;

  if (!iocKey || !decision) {
    return NextResponse.json(
      { error: "Provide iocKey and decision ('approve' | 'dismiss')." },
      { status: 422 }
    );
  }

  const result = reviewQuarantinedIoc({
    iocKey,
    decision,
    analystEmail: identity.analystEmail ?? "authenticated-analyst",
    analystRole: identity.role,
  });
  if (!result.ok) {
    return NextResponse.json(
      { error: result.error },
      { status: result.statusCode ?? 422 }
    );
  }

  return NextResponse.json({ ok: true, updated: result.updated });
}

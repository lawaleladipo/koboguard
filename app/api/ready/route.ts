import { NextRequest, NextResponse } from "next/server";
import { constantTimeSha256Equal, verifyCtiRequestAuth } from "@/lib/ctiAuth";
import { getSupabaseConfig, runUpstashPipeline } from "@/lib/distributedStore";
import { isDrainingShutdown } from "@/lib/observability";
import { ocrPoolStats } from "@/lib/ocrPool";
import {
  dailyProviderBudget,
  geminiBreaker,
  groqBreaker,
  openRouterBreaker,
  withTimeout,
} from "@/lib/systemDesign";

export const dynamic = "force-dynamic";

/**
 * GET /api/ready — readiness for uptime monitoring (docs/LAUNCH_PLAN.md, item 27).
 *
 * `/api/health` only says the process is up. This checks what production actually depends on:
 * Upstash (rate limits, quotas, budgets) and Supabase (telemetry, consent, privacy requests), each
 * with a real round trip. 200 = ready, 503 = not ready (point your uptime monitor here).
 *
 * Anonymous callers get `{ ok }` only. Details (breakers, OCR queue, budget use) need
 * `Authorization: Bearer $KOBOGUARD_READY_TOKEN` or analyst (CTI) auth.
 */
async function pingUpstash(): Promise<boolean> {
  const out = await runUpstashPipeline([["PING"]], 3_500);
  return out?.[0]?.result === "PONG";
}

async function pingSupabase(): Promise<boolean> {
  const cfg = getSupabaseConfig();
  if (!cfg) return false;
  try {
    const res = await withTimeout(
      fetch(`${cfg.url}/rest/v1/triage_events?select=id&limit=1`, {
        headers: { apikey: cfg.serviceKey, Authorization: `Bearer ${cfg.serviceKey}` },
        cache: "no-store",
      }),
      3_500,
      "ready-supabase"
    );
    return res.ok;
  } catch {
    return false;
  }
}

async function isDetailAuthorized(req: NextRequest): Promise<boolean> {
  const token = process.env.KOBOGUARD_READY_TOKEN?.trim();
  const auth = req.headers.get("authorization") ?? "";
  if (token && auth.toLowerCase().startsWith("bearer ")) {
    if (await constantTimeSha256Equal(auth.slice(7).trim(), token)) return true;
  }
  return (await verifyCtiRequestAuth(req)).authorized;
}

export async function GET(req: NextRequest) {
  const draining = isDrainingShutdown();
  const [upstash, supabase] = await Promise.all([pingUpstash(), pingSupabase()]);
  const ok = !draining && upstash && supabase;
  const status = ok ? 200 : 503;
  const headers = { "Cache-Control": "no-store" };

  if (!(await isDetailAuthorized(req))) {
    return NextResponse.json({ ok }, { status, headers });
  }
  const budget = dailyProviderBudget.snapshot();
  return NextResponse.json(
    {
      ok,
      draining,
      dependencies: { upstash, supabase },
      breakers: {
        gemini: geminiBreaker.state,
        openrouter: openRouterBreaker.state,
        groq: groqBreaker.state,
      },
      ocr: ocrPoolStats(),
      // Local counters only; the shared (authoritative) counts live in Upstash koboguard:budget:*.
      budget: { day: budget.dayBucket, caps: budget.caps, blocked: budget.blockedByBudgetCount },
      memoryMb: Math.round(process.memoryUsage().rss / 1_048_576),
    },
    { status, headers }
  );
}

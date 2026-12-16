"use client";

import Link from "next/link";
import React, { useEffect, useState } from "react";
import { CtiExportButtons } from "@/components/CtiExportButtons";
import {
  KoboOMarkIcon,
  KoboSkepticalEyeHero,
  KoboWordmark,
} from "@/components/KoboGuardLogo";

interface LiveSecurityAdvisory {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  knownRansomwareCampaignUse: string;
  sourceUrl: string;
}

interface EvalReport {
  summary: {
    totalCases: number;
    passedCases: number;
    regressionSuitePassRatePercent?: number;
    passRatePercent: number;
    threatCasesCount?: number;
    wrongNoRedFlagsCount?: number;
    falseNegatives?: number;
    ruleOfThreeFnUpperBound95Percent?: number;
    statisticalNote?: string;
    benignCasesCount?: number;
    falsePositives?: number;
    falsePositiveRatePercent?: number;
    ragRecallAt3Percent: number;
    p50LatencyMs: number;
    p95LatencyMs: number;
  };
  heldOut?: {
    summary: {
      sampleSize: number;
      passedCount: number;
      heldOutPassRatePercent: number;
      threatOrVerifySamplesCount: number;
      wrongNoRedFlagsCount: number;
      ruleOfThreeFnUpperBound95Percent: number;
    };
  };
  results: Array<{
    id: string;
    name: string;
    passed: boolean;
    ragRecallHit: boolean;
    actualVerdict: string;
    latencyMs: number;
  }>;
}

interface HarnessAuditPayload {
  ok: boolean;
  drainingShutdown: boolean;
  structuralAudit: {
    passed: boolean;
    passedCount: number;
    totalChecks: number;
    agentsMdLines: number;
    featuresSummary: { total: number; passing: number };
    checks: Array<{
      id: string;
      category: string;
      title: string;
      passed: boolean;
    }>;
  };
  runtimeHarness: {
    permissionMatrix: Array<{ tool: string; tier: string; rationale: string }>;
    evaluatorStats: {
      totalEvaluations: number;
      totalAutoRepairs: number;
      blockedDangerousUssdCount: number;
    };
  };
}

interface CtiDashboardPayload {
  summary: {
    totalEvents: number;
    activeCampaigns: number;
    uniqueIocs: number;
    internetAutofillIocs?: number;
    activeAdvisories?: number;
    telegramEvents: number;
    hijackRescues: number;
  };
  pagination?: {
    limit: number;
    returned: number;
    hasMore: boolean;
    nextCursor: string | null;
  };
  observability?: {
    goldenSignals: {
      latency: { p50Ms: number; p95Ms: number; p99Ms: number; samples: number };
      traffic: { totalRequests: number; requestsPerMinute: number };
      errors: { totalErrors: number; errorRatePercent: number };
      saturation: { inFlightRequests: number; workerQueueDepth: number; heapUsedMb: number };
    };
    modelRouting: Record<string, number>;
    providerDistribution: Record<string, number>;
    safetyTelemetry?: {
      blockedUngroundedIocs: number;
      sensorRewrites: number;
      promptInjectionDetections: number;
      promptInjectionTelemetryNote: string;
    };
    evalFeedback: {
      thumbsUp: number;
      thumbsDown: number;
      approvalRatePercent: number | null;
    };
    recentTraces: Array<{
      traceId: string;
      caseId: string;
      complexityTier: string;
      engineSource: string;
      totalMs: number;
      spans: Array<{ name: string; durationMs: number; detail?: string }>;
    }>;
  };
  visitorStats?: {
    source: "upstash_redis" | "in_memory_fallback";
    todayUtc: string;
    uniqueVisitorsToday: number;
    uniqueVisitors7d: number;
    uniqueVisitors30d: number;
    pageViewsToday: number;
    pageViews7d: number;
    totalPageViewsAllTime: number;
    topPagesToday: Record<string, number>;
    last7Days: Array<{ date: string; uniqueVisitors: number; pageViews: number }>;
  };
  threatBrief?: {
    bullets: string[];
    generatedBy: string;
    updatedAt: string | null;
  };
  advisories?: LiveSecurityAdvisory[];
  telegram: {
    configured: boolean;
    ok: boolean;
    username?: string;
    firstName?: string;
    error?: string;
  };
  geminiConfigured: boolean;
  openRouterConfigured?: boolean;
  groqConfigured?: boolean;
  models: {
    agent: string;
    openRouterFallback?: string;
    groqFallback?: string;
    tts: string;
  };
  iocs: Array<{
    iocKey?: string;
    iocType: string;
    defangedValue: string;
    verificationStatus?:
      | "quarantined_unverified"
      | "pending_second_analyst"
      | "verified_malicious"
      | "dismissed_benign";
    distinctSubmittersCount?: number;
    impersonatedBrand: string | null;
    rdapAgeDays: number | null;
    sightingsCount: number;
    channel: string;
    sourceUrl?: string;
    campaignFingerprint: string;
  }>;
  systemDesign: {
    triageCache: { hitRate: number; hits: number; misses: number; stampedesCoalesced: number };
    workerQueue: { queueDepth: number; processedCount: number; deadLetterCount: number };
    rateLimiter: { rejected429Count: number };
    circuitBreakers: Array<{ name: string; state: string; totalTrips: number }>;
  };
  authenticatedAnalyst?: string;
  analystRole?: string;
  roleSource?: string;
  authMethod?: string;
  idpRoleProvenancePolicy?: {
    cloudflareAccessDefaultJwtNote: string;
    precedenceOrder: string[];
  };
  submitterCountingMethodology?: {
    metricName: string;
    unitDefinition: string;
    cgnatTradeoff: string;
    residualLimitation: string;
  };
  backingStores?: {
    redis: {
      configured: boolean;
      connected: boolean;
      latencyMs: number | null;
      breaker: string;
    };
    supabase: {
      configured: boolean;
      connected: boolean;
      latencyMs: number | null;
      triageEventsCount: number | null;
      ctiIndicatorsCount: number | null;
      breaker: string;
    };
  };
  supabasePersistence?: {
    connected: boolean;
    triageEventsTotal: number;
    ctiIndicatorsTotal: number;
    recentEvents: Array<{
      id: string;
      channel: string;
      mode: string;
      verdict: string;
      confidence_score: number;
      tactic_tag: string;
      target_language: string;
      created_at: string;
    }>;
    recentIndicators: Array<{
      id: string;
      indicator_type: string;
      indicator_digest: string;
      latest_tactic: string;
      sighting_count: number;
      first_seen_at: string;
      last_seen_at: string;
      status: string;
    }>;
  };
}

export default function CtiDashboardPage() {
  const [data, setData] = useState<CtiDashboardPayload | null>(null);
  const [harness, setHarness] = useState<HarnessAuditPayload | null>(null);
  const [evalReport, setEvalReport] = useState<EvalReport | null>(null);
  const [runningEvals, setRunningEvals] = useState(false);
  const [pollingBot, setPollingBot] = useState(false);
  const [autofilling, setAutofilling] = useState(false);
  const [pollNote, setPollNote] = useState<string | null>(null);
  const [cursor, setCursor] = useState<string | null>(null);

  const loadData = async (afterCursor?: string | null) => {
    const qs = afterCursor ? `?after=${encodeURIComponent(afterCursor)}&limit=20` : "?limit=20";
    const [res, hRes] = await Promise.all([
      fetch(`/api/cti${qs}`, { cache: "no-store" }),
      fetch("/api/harness", { cache: "no-store" }),
    ]);
    if (res.ok) {
      setData(await res.json());
    }
    if (hRes.ok) {
      setHarness(await hRes.json());
    }
  };

  useEffect(() => {
    void loadData(null);
  }, []);

  const runGoldenEvalsNow = async () => {
    setRunningEvals(true);
    try {
      const res = await fetch("/api/evals");
      if (res.ok) {
        setEvalReport(await res.json());
      }
    } finally {
      setRunningEvals(false);
    }
  };

  const refreshInternetThreatIntel = async () => {
    setAutofilling(true);
    setPollNote(null);
    try {
      const res = await fetch("/api/cti/autofill", { method: "POST" });
      const json = await res.json();
      if (res.ok) {
        setPollNote(
          `Internet CTI Autofill complete: +${json.ingestedPhishingUrls ?? 0} OpenPhish URLs & ${
            json.ingestedAdvisories ?? 0
          } CISA KEV advisories synced.`
        );
        setCursor(null);
        await loadData(null);
      }
    } finally {
      setAutofilling(false);
    }
  };

  const syncTelegramMessages = async () => {
    setPollingBot(true);
    setPollNote(null);
    try {
      const res = await fetch("/api/webhooks/telegram?poll=1");
      const json = await res.json();
      setPollNote(
        `Processed ${json?.polled?.processed ?? 0} new Telegram message(s)${
          json?.username ? ` on @${json.username}` : ""
        }.`
      );
      await loadData(cursor);
    } finally {
      setPollingBot(false);
    }
  };

  const reviewIoc = async (iocKey: string, decision: "approve" | "dismiss") => {
    const res = await fetch("/api/cti", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ iocKey, decision }),
    });
    if (res.ok) {
      setPollNote(
        decision === "approve"
          ? `Promoted ${iocKey} to verified_malicious (eligible for STIX/YARA-L export).`
          : `Dismissed ${iocKey} from blocklist candidates.`
      );
      await loadData(cursor);
    }
  };

  const gs = data?.observability?.goldenSignals;

  return (
    <div className="min-h-dvh bg-[#0B1320] text-[#F5F3EA]">
      <div className="h-1 w-full flex" aria-hidden="true">
        <span className="flex-1 bg-[#14B65B]" />
        <span className="w-16 sm:w-28 bg-[#E3A82B]" />
        <span className="w-10 sm:w-20 bg-[#111D2F]" />
      </div>
      <div className="max-w-[1360px] mx-auto px-4 sm:px-8 lg:px-12 py-6 sm:py-8 space-y-6">
        <header className="flex flex-wrap items-center justify-between gap-4 border-b-2 border-[#33445E] pb-4">
          <div className="flex flex-wrap items-center gap-3 min-w-0">
            <Link
              href="/"
              className="min-h-[40px] inline-flex items-center px-3 py-1.5 rounded-sm bg-[#111D2F] hover:bg-[#19283F] font-mono text-xs uppercase tracking-wider font-medium text-slate-200 border-2 border-[#33445E]"
            >
              Back to Triage Card
            </Link>
            <KoboOMarkIcon size={40} darkMode />
            <div className="min-w-0">
              <h1 className="kg-display text-lg sm:text-xl text-white flex flex-wrap items-center gap-2">
                <KoboWordmark darkMode className="text-lg sm:text-xl" />
                <span>CTI, AI Evals &amp; Observability Hub</span>
              </h1>
              <p className="text-xs text-slate-400">
                Hybrid RAG, Multi-Provider Waterfall, Cursor-Paginated CTI &amp; p50/p95/p99 Golden Signals
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <CtiExportButtons />
            <button
              type="button"
              onClick={async () => {
                await fetch("/api/cti/auth", { method: "DELETE" });
                window.location.href = "/cti/login";
              }}
              className="min-h-[40px] px-3 py-1.5 rounded-sm bg-[#111D2F] hover:bg-red-900/60 font-mono text-xs uppercase tracking-wider font-medium text-slate-300 border-2 border-[#33445E] cursor-pointer"
            >
              Sign Out
            </button>
          </div>
        </header>

        {/* Direction B Hero Illustration on /cti Dashboard */}
        <section className="rounded-2xl border border-[#1E5A46] bg-gradient-to-r from-[#091913] via-[#0D241B] to-slate-900 p-4 sm:p-5 flex flex-wrap items-center justify-between gap-4 shadow-md">
          <div className="flex items-center gap-4 min-w-0">
            <KoboSkepticalEyeHero size={84} darkMode frameEnhanced />
            <div className="space-y-1 min-w-0">
              <span className="inline-block px-2.5 py-0.5 rounded-full text-[11px] font-extrabold tracking-wide uppercase bg-[#E3A82B]/15 text-[#F0B83A] border border-[#E3A82B]/40">
                Verification Over Blind Trust • Two-Analyst CTI Gate
              </span>
              <h2 className="text-base sm:text-lg font-extrabold text-[#F6F4EC] leading-snug">
                Live Phishing, Link Check &amp; Keyed-HMAC Telemetry Workbench
              </h2>
              <p className="text-xs text-slate-300 max-w-2xl leading-relaxed">
                Unverified web and Telegram sightings remain quarantined until two distinct analysts
                (<code className="text-[#21B585]">approver</code> +{" "}
                <code className="text-[#21B585]">lead_approver</code>) verify them for STIX 2.1,
                Google SecOps YARA-L 2.0, and CSV export.
              </p>
            </div>
          </div>
        </section>

        {/* Multi-Provider & Action Bar */}
        <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-4 flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-1.5 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="px-2.5 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-bold">
                {data?.geminiConfigured ? "● Gemini" : "○ Gemini"}
              </span>
              <span className="px-2.5 py-0.5 rounded-full bg-purple-500/20 text-purple-300 border border-purple-500/40 font-bold">
                {data?.openRouterConfigured ? "● OpenRouter" : "○ OpenRouter"}
              </span>
              <span className="px-2.5 py-0.5 rounded-full bg-amber-500/20 text-amber-300 border border-amber-500/40 font-bold">
                {data?.groqConfigured ? "● Groq 120B" : "○ Groq"}
              </span>
              <span
                className={`px-2.5 py-0.5 rounded-full font-bold border ${
                  data?.backingStores?.redis?.connected
                    ? "bg-teal-500/20 text-teal-200 border-teal-500/40"
                    : "bg-slate-800 text-slate-400 border-slate-700"
                }`}
              >
                {data?.backingStores?.redis?.connected
                  ? `● Upstash Redis (${data.backingStores.redis.latencyMs ?? 0}ms)`
                  : "○ Upstash Redis"}
              </span>
              <span
                className={`px-2.5 py-0.5 rounded-full font-bold border ${
                  data?.backingStores?.supabase?.connected
                    ? "bg-cyan-500/20 text-cyan-200 border-cyan-500/40"
                    : "bg-slate-800 text-slate-400 border-slate-700"
                }`}
              >
                {data?.backingStores?.supabase?.connected
                  ? `● Supabase PG (${data.backingStores.supabase.latencyMs ?? 0}ms)`
                  : "○ Supabase PG"}
              </span>
              {data?.telegram?.ok && (
                <a
                  href={`https://t.me/${data.telegram.username}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="px-2.5 py-0.5 rounded-full bg-sky-500/20 text-sky-300 border border-sky-500/40 font-bold"
                >
                  ● @{data.telegram.username}
                </a>
              )}
            </div>
            {pollNote && <p className="text-emerald-400 font-semibold">{pollNote}</p>}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={runGoldenEvalsNow}
              disabled={runningEvals}
              className="px-3.5 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white text-xs font-extrabold cursor-pointer transition-[transform,opacity]"
            >
              {runningEvals ? "Running Regression + Held-Out..." : "Run Regression & Held-Out Evals"}
            </button>
            <button
              type="button"
              onClick={refreshInternetThreatIntel}
              disabled={autofilling}
              className="px-3.5 py-2 rounded-xl bg-[#059669] hover:bg-emerald-600 disabled:opacity-50 text-white text-xs font-extrabold cursor-pointer transition-[transform,opacity]"
            >
              {autofilling ? "Syncing Feeds..." : "Autofill Live CTI"}
            </button>
            <button
              type="button"
              onClick={syncTelegramMessages}
              disabled={pollingBot}
              className="px-3.5 py-2 rounded-xl bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 text-xs font-extrabold cursor-pointer transition-[transform,opacity]"
            >
              {pollingBot ? "Syncing..." : "Sync Telegram"}
            </button>
          </div>
        </div>

        {/* Live Website Visitors & Page Views (Upstash HyperLogLog + Cookie-Free Daily Hash) */}
        {data?.visitorStats && (
          <section className="bg-slate-900/95 border border-emerald-500/35 rounded-2xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-xs font-extrabold uppercase tracking-wider text-emerald-300">
                  Website Visitors &amp; Page Views (Cookie-Free)
                </h2>
                <p className="text-[11px] text-slate-400">
                  Counts real browser visits across public pages without cookies or raw IP storage.
                </p>
              </div>
              <span className="font-mono text-xs text-slate-300">
                Source:{" "}
                <strong className="text-emerald-300">
                  {data.visitorStats.source === "upstash_redis" ? "UPSTASH REDIS" : "IN-MEMORY"}
                </strong>
              </span>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-3">
                <p className="text-[11px] uppercase tracking-wider text-slate-400 font-bold">
                  Visitors Today
                </p>
                <p className="text-2xl font-extrabold text-white mt-0.5">
                  {data.visitorStats.uniqueVisitorsToday.toLocaleString()}
                </p>
                <p className="text-[11px] text-slate-400">
                  {data.visitorStats.pageViewsToday.toLocaleString()} page views today
                </p>
              </div>

              <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-3">
                <p className="text-[11px] uppercase tracking-wider text-slate-400 font-bold">
                  Visitors (7 Days)
                </p>
                <p className="text-2xl font-extrabold text-emerald-300 mt-0.5">
                  {data.visitorStats.uniqueVisitors7d.toLocaleString()}
                </p>
                <p className="text-[11px] text-slate-400">
                  {data.visitorStats.pageViews7d.toLocaleString()} page views (7d)
                </p>
              </div>

              <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-3">
                <p className="text-[11px] uppercase tracking-wider text-slate-400 font-bold">
                  Visitors (30 Days)
                </p>
                <p className="text-2xl font-extrabold text-sky-300 mt-0.5">
                  {data.visitorStats.uniqueVisitors30d.toLocaleString()}
                </p>
                <p className="text-[11px] text-slate-400">Deduplicated monthly reach</p>
              </div>

              <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-3">
                <p className="text-[11px] uppercase tracking-wider text-slate-400 font-bold">
                  All-Time Page Views
                </p>
                <p className="text-2xl font-extrabold text-amber-300 mt-0.5">
                  {data.visitorStats.totalPageViewsAllTime.toLocaleString()}
                </p>
                <p className="text-[11px] text-slate-400">Total public page loads</p>
              </div>
            </div>

            <div className="grid grid-cols-7 gap-1.5 pt-1">
              {data.visitorStats.last7Days.map((d) => (
                <div
                  key={d.date}
                  className="rounded-lg bg-slate-950/60 border border-slate-800/80 px-2 py-1.5 text-center"
                >
                  <p className="font-mono text-[10px] text-slate-400">{d.date.slice(5)}</p>
                  <p className="text-xs font-extrabold text-white">{d.uniqueVisitors} uv</p>
                  <p className="text-[10px] text-slate-400">{d.pageViews} pv</p>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* Multi-Instance Persistence (Upstash Redis + Supabase Postgres) */}
        {data?.backingStores && (
          <section className="bg-slate-900/95 border border-teal-500/30 rounded-2xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-xs font-extrabold uppercase tracking-wider text-teal-300">
                Multi-Instance Backing Stores (Upstash Redis + Supabase PostgreSQL, eu-west-1)
              </h2>
              <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-slate-300">
                <span>
                  Redis:{" "}
                  <strong className={data.backingStores.redis.connected ? "text-emerald-300" : "text-amber-300"}>
                    {data.backingStores.redis.connected ? "CONNECTED" : "LOCAL FALLBACK"}
                  </strong>
                </span>
                <span>
                  Supabase:{" "}
                  <strong className={data.backingStores.supabase.connected ? "text-emerald-300" : "text-amber-300"}>
                    {data.backingStores.supabase.connected ? "CONNECTED" : "LOCAL FALLBACK"}
                  </strong>
                </span>
                <span>
                  triage_events: <strong className="text-white">{data.supabasePersistence?.triageEventsTotal ?? 0}</strong>
                </span>
                <span>
                  cti_indicators: <strong className="text-white">{data.supabasePersistence?.ctiIndicatorsTotal ?? 0}</strong>
                </span>
              </div>
            </div>

            {data.supabasePersistence && data.supabasePersistence.recentIndicators.length > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs border-collapse">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-1.5 pr-3">Type</th>
                      <th className="py-1.5 pr-3">Keyed HMAC-SHA256 Digest</th>
                      <th className="py-1.5 pr-3">Latest Tactic</th>
                      <th className="py-1.5 pr-3">Sightings</th>
                      <th className="py-1.5 pr-3">Status</th>
                      <th className="py-1.5">Last Seen (UTC)</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono text-[11px]">
                    {data.supabasePersistence.recentIndicators.slice(0, 10).map((ind) => (
                      <tr key={ind.id}>
                        <td className="py-1.5 pr-3 text-teal-300 font-bold">{ind.indicator_type}</td>
                        <td className="py-1.5 pr-3 text-slate-300">
                          {ind.indicator_digest.slice(0, 14)}…{ind.indicator_digest.slice(-8)}
                        </td>
                        <td className="py-1.5 pr-3 font-sans text-slate-200">{ind.latest_tactic}</td>
                        <td className="py-1.5 pr-3 text-emerald-300 font-bold">{ind.sighting_count}</td>
                        <td className="py-1.5 pr-3 text-slate-400">{ind.status}</td>
                        <td className="py-1.5 text-slate-400">
                          {new Date(ind.last_seen_at).toISOString().replace("T", " ").slice(0, 19)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}

        {/* IdP Role Provenance & Mobile CGNAT Submitter Counting Governance */}
        {(data?.idpRoleProvenancePolicy || data?.submitterCountingMethodology) && (
          <section className="grid md:grid-cols-2 gap-3 text-xs">
            {data.idpRoleProvenancePolicy && (
              <div className="bg-slate-900/95 border border-slate-800 rounded-2xl p-4 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-xs font-extrabold uppercase tracking-wider text-emerald-300">
                    IdP Role Provenance
                  </h2>
                  <span className="font-mono text-[11px] text-slate-300">
                    {data.analystRole ?? "viewer"} ({data.roleSource ?? "default"})
                  </span>
                </div>
                <p className="text-slate-300 leading-relaxed text-[11px]">
                  {data.idpRoleProvenancePolicy.cloudflareAccessDefaultJwtNote}
                </p>
              </div>
            )}
            {data.submitterCountingMethodology && (
              <div className="bg-slate-900/95 border border-slate-800 rounded-2xl p-4 space-y-2">
                <h2 className="text-xs font-extrabold uppercase tracking-wider text-amber-300">
                  Web Submitter Counting &amp; Mobile CGNAT Limits
                </h2>
                <p className="text-slate-300 leading-relaxed text-[11px]">
                  {data.submitterCountingMethodology.cgnatTradeoff}
                </p>
                <p className="text-slate-400 leading-relaxed text-[11px]">
                  {data.submitterCountingMethodology.residualLimitation}
                </p>
              </div>
            )}
          </section>
        )}

        {/* AI Evals Scorecard (AI Engineering Page 4/5) */}
        {evalReport && (
          <section className="bg-purple-950/25 border border-purple-500/40 rounded-2xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-xs font-extrabold uppercase tracking-wider text-purple-300">
                Author-Curated Regression Suite + Held-Out Redacted Sample Set
              </h2>
              <div className="flex flex-wrap items-center gap-3 text-xs font-mono">
                <span className="text-emerald-300 font-extrabold">
                  Regression Suite Pass Rate: {evalReport.summary.passedCases}/
                  {evalReport.summary.totalCases} (
                  {evalReport.summary.regressionSuitePassRatePercent ??
                    evalReport.summary.passRatePercent}
                  %)
                </span>
                <span className="text-rose-300 font-extrabold">
                  Missed Threat Count:{" "}
                  {evalReport.summary.wrongNoRedFlagsCount ?? evalReport.summary.falseNegatives ?? 0}
                  /{evalReport.summary.threatCasesCount ?? 0} (95% 3/n Bound: ~
                  {evalReport.summary.ruleOfThreeFnUpperBound95Percent ?? 25}%)
                </span>
                {evalReport.heldOut && (
                  <span className="text-amber-300 font-extrabold">
                    Held-Out Set: {evalReport.heldOut.summary.passedCount}/
                    {evalReport.heldOut.summary.sampleSize} (
                    {evalReport.heldOut.summary.heldOutPassRatePercent}% • 3/n Bound: ~
                    {evalReport.heldOut.summary.ruleOfThreeFnUpperBound95Percent}%)
                  </span>
                )}
                <span className="text-sky-300 font-extrabold">
                  RAG Recall@3: {evalReport.summary.ragRecallAt3Percent}%
                </span>
              </div>
            </div>
            {evalReport.summary.statisticalNote && (
              <p className="text-[11px] text-slate-300 bg-slate-900/80 border border-slate-800 rounded-xl px-3 py-2">
                {evalReport.summary.statisticalNote}
              </p>
            )}
            <div className="grid md:grid-cols-2 gap-2 text-xs">
              {evalReport.results.map((r) => (
                <div
                  key={r.id}
                  className="p-2.5 rounded-xl bg-slate-900/90 border border-slate-800 flex items-center justify-between gap-2"
                >
                  <span className="truncate">
                    {r.passed ? "[PASS]" : "[FAIL]"} {r.name}
                  </span>
                  <span className="shrink-0 font-mono text-[10px] text-slate-400">
                    {r.actualVerdict} • {r.latencyMs}ms
                  </span>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* Google's Four Golden Signals (System Design Part 2, Page 5/5) */}
        {gs && (
          <section className="grid grid-cols-2 md:grid-cols-5 gap-3">
            <div className="bg-slate-900 border border-slate-800 rounded-2xl p-3.5">
              <p className="text-[10px] uppercase tracking-wider text-slate-400 font-bold">
                Latency (p50 / p95 / p99)
              </p>
              <p className="text-base font-black text-emerald-300 mt-1 font-mono">
                {gs.latency.p50Ms} / {gs.latency.p95Ms} / {gs.latency.p99Ms} ms
              </p>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-2xl p-3.5">
              <p className="text-[10px] uppercase tracking-wider text-slate-400 font-bold">
                Traffic (RPM / Total)
              </p>
              <p className="text-base font-black text-white mt-1 font-mono">
                {gs.traffic.requestsPerMinute} rpm ({gs.traffic.totalRequests})
              </p>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-2xl p-3.5">
              <p className="text-[10px] uppercase tracking-wider text-slate-400 font-bold">
                Error Rate
              </p>
              <p className="text-base font-black text-white mt-1 font-mono">
                {gs.errors.errorRatePercent}%
              </p>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-2xl p-3.5">
              <p className="text-[10px] uppercase tracking-wider text-slate-400 font-bold">
                Saturation (Heap / Queue)
              </p>
              <p className="text-base font-black text-sky-300 mt-1 font-mono">
                {gs.saturation.heapUsedMb}MB / q={gs.saturation.workerQueueDepth}
              </p>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-2xl p-3.5">
              <p className="text-[10px] uppercase tracking-wider text-slate-400 font-bold">
                User Eval Feedback
              </p>
              <p className="text-base font-black text-amber-300 mt-1 font-mono">
                Up {data?.observability?.evalFeedback.thumbsUp ?? 0} / Down{" "}
                {data?.observability?.evalFeedback.thumbsDown ?? 0}
              </p>
            </div>
          </section>
        )}

        {/* Safety & Grounding Telemetry Counters */}
        {data?.observability?.safetyTelemetry && (
          <section className="bg-slate-900 border border-emerald-500/30 rounded-2xl p-4 space-y-2">
            <h2 className="text-xs font-extrabold uppercase tracking-wider text-emerald-300">
              Grounding, Evaluator Rewrite &amp; Injection Detection Telemetry
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 font-mono text-xs">
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                <p className="text-[10px] text-slate-400 uppercase">Blocked Ungrounded IOCs</p>
                <p className="text-lg font-black text-emerald-300 mt-0.5">
                  {data.observability.safetyTelemetry.blockedUngroundedIocs}
                </p>
              </div>
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                <p className="text-[10px] text-slate-400 uppercase">Evaluator Sensor Rewrites</p>
                <p className="text-lg font-black text-purple-300 mt-0.5">
                  {data.observability.safetyTelemetry.sensorRewrites}
                </p>
              </div>
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                <p className="text-[10px] text-slate-400 uppercase">
                  Regex Injection Detections (Not Blocks)
                </p>
                <p className="text-lg font-black text-amber-300 mt-0.5">
                  {data.observability.safetyTelemetry.promptInjectionDetections}
                </p>
              </div>
            </div>
            <p className="text-[11px] text-slate-400">
              {data.observability.safetyTelemetry.promptInjectionTelemetryNote}
            </p>
          </section>
        )}

        {/* Harness Engineering & Docker Hardening Sensor Audit */}
        {harness && (
          <section className="bg-slate-900/95 border border-purple-500/30 rounded-2xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-xs font-extrabold uppercase tracking-wider text-purple-300">
                Harness Engineering &amp; Container Hardening Sensors (
                {harness.structuralAudit.passedCount}/{harness.structuralAudit.totalChecks} Passed)
              </h2>
              <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                <span className="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300">
                  features.json: {harness.structuralAudit.featuresSummary.passing}/
                  {harness.structuralAudit.featuresSummary.total}
                </span>
                <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300">
                  AGENTS.md: {harness.structuralAudit.agentsMdLines}L
                </span>
                <span className="px-2 py-0.5 rounded bg-purple-500/20 text-purple-300">
                  Evaluator runs: {harness.runtimeHarness.evaluatorStats.totalEvaluations} (repairs:{" "}
                  {harness.runtimeHarness.evaluatorStats.totalAutoRepairs})
                </span>
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 text-xs">
              {harness.structuralAudit.checks.map((c) => (
                <div
                  key={c.id}
                  className="px-3 py-2 rounded-xl bg-slate-950/80 border border-slate-800 flex items-center gap-2"
                >
                  <span className={c.passed ? "text-emerald-400 font-black" : "text-red-400 font-black"}>
                    {c.passed ? "✓" : "✗"}
                  </span>
                  <span className="text-slate-300 text-[11px] leading-snug">{c.title}</span>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* Grounded AI Threat Landscape Brief */}
        {data?.threatBrief?.bullets && data.threatBrief.bullets.length > 0 && (
          <section className="bg-emerald-950/30 border border-emerald-500/30 rounded-2xl p-4 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-xs font-extrabold uppercase tracking-wider text-emerald-300">
                Live Grounded Cyber Threat Landscape Brief
              </h2>
              <span className="text-[11px] font-mono text-slate-400">
                {data.threatBrief.generatedBy}
              </span>
            </div>
            <ul className="space-y-1.5 text-xs text-slate-200">
              {data.threatBrief.bullets.map((b, i) => (
                <li key={i} className="flex items-start gap-2">
                  <span className="text-emerald-400 font-black">•</span>
                  <span>{b}</span>
                </li>
              ))}
            </ul>
          </section>
        )}

        {/* Cursor-Paginated IOC Table (System Design Part 2, Page 1/5) */}
        <section className="bg-slate-900 border border-slate-800 rounded-2xl overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-extrabold uppercase tracking-wider text-slate-200">
              Verified Phishing &amp; Scam Indicators ({data?.summary.uniqueIocs ?? 0} total)
            </h2>
            <div className="flex items-center gap-2 text-xs">
              {cursor && (
                <button
                  type="button"
                  onClick={() => {
                    setCursor(null);
                    void loadData(null);
                  }}
                  className="px-2.5 py-1 rounded-lg bg-slate-800 text-slate-200 font-bold cursor-pointer"
                >
                  ← First Page
                </button>
              )}
              {data?.pagination?.hasMore && data.pagination.nextCursor && (
                <button
                  type="button"
                  onClick={() => {
                    const next = data.pagination?.nextCursor ?? null;
                    setCursor(next);
                    void loadData(next);
                  }}
                  className="px-2.5 py-1 rounded-lg bg-[#059669] text-white font-bold cursor-pointer"
                >
                  Next Page (Cursor) →
                </button>
              )}
            </div>
          </div>
          <div className="overflow-x-auto max-h-96">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/80 text-slate-400 uppercase sticky top-0">
                <tr>
                  <th className="px-4 py-2.5">Type</th>
                  <th className="px-4 py-2.5">Defanged Indicator</th>
                  <th className="px-4 py-2.5">Status / Distinct Submitters</th>
                  <th className="px-4 py-2.5">RDAP Age</th>
                  <th className="px-4 py-2.5">Analyst Gate</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800 font-mono">
                {(data?.iocs ?? []).map((ioc, i) => (
                  <tr key={`${ioc.iocType}-${i}`} className="hover:bg-slate-800/40">
                    <td className="px-4 py-2.5">
                      <span className="px-2 py-0.5 rounded bg-red-500/20 text-red-300 font-bold uppercase">
                        {ioc.iocType}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-slate-100 break-all max-w-md">
                      {ioc.defangedValue}
                    </td>
                    <td className="px-4 py-2.5 font-sans text-slate-300">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                          ioc.verificationStatus === "verified_malicious"
                            ? "bg-emerald-500/20 text-emerald-300"
                            : ioc.verificationStatus === "pending_second_analyst"
                            ? "bg-sky-500/20 text-sky-300"
                            : "bg-amber-500/20 text-amber-300"
                        }`}
                      >
                        {ioc.verificationStatus === "verified_malicious"
                          ? "Verified (2-Analyst Exportable)"
                          : ioc.verificationStatus === "pending_second_analyst"
                          ? "Pending 2nd Analyst (1/2)"
                          : "Quarantined (Unverified)"}
                      </span>{" "}
                      <span className="text-[10px] text-slate-400">
                        • {ioc.distinctSubmittersCount ?? 1} submitter(s)
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-amber-300">
                      {ioc.rdapAgeDays !== null ? `${ioc.rdapAgeDays}d` : "unknown"}
                    </td>
                    <td className="px-4 py-2.5 font-sans">
                      {(ioc.verificationStatus === "quarantined_unverified" ||
                        ioc.verificationStatus === "pending_second_analyst") &&
                      ioc.iocKey ? (
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => void reviewIoc(ioc.iocKey!, "approve")}
                            className="px-2 py-0.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-[10px] font-bold cursor-pointer"
                          >
                            {ioc.verificationStatus === "pending_second_analyst"
                              ? "2nd Approve"
                              : "1st Approve"}
                          </button>
                          <button
                            type="button"
                            onClick={() => void reviewIoc(ioc.iocKey!, "dismiss")}
                            className="px-2 py-0.5 rounded bg-slate-700 hover:bg-slate-600 text-slate-200 text-[10px] font-bold cursor-pointer"
                          >
                            Dismiss
                          </button>
                        </div>
                      ) : ioc.sourceUrl ? (
                        <a
                          href={ioc.sourceUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-sky-400 hover:underline font-semibold"
                        >
                          {ioc.channel === "internet_autofill" ? "OpenPhish Live" : ioc.channel}
                        </a>
                      ) : (
                        <span className="uppercase text-slate-400">{ioc.channel}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Request Traces Waterfall */}
        {data?.observability?.recentTraces && data.observability.recentTraces.length > 0 && (
          <section className="bg-slate-900 border border-slate-800 rounded-2xl p-4 space-y-2.5">
            <h2 className="text-xs font-extrabold uppercase tracking-wider text-sky-300">
              Recent Distributed Request Traces
            </h2>
            <div className="space-y-2 text-xs font-mono">
              {data.observability.recentTraces.slice(0, 5).map((tr) => (
                <div
                  key={tr.traceId}
                  className="p-2.5 rounded-xl bg-slate-950/70 border border-slate-800 space-y-1"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-emerald-300 font-bold">
                      {tr.traceId} • [{tr.complexityTier}] → {tr.engineSource}
                    </span>
                    <span className="text-white font-bold">{tr.totalMs}ms</span>
                  </div>
                  <div className="flex flex-wrap gap-2 text-[10px] text-slate-400">
                    {tr.spans.map((s, idx) => (
                      <span key={idx} className="px-2 py-0.5 rounded bg-slate-800">
                        {s.name}: {s.durationMs}ms
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* Actively Exploited CISA KEV Vulnerabilities */}
        {data?.advisories && data.advisories.length > 0 && (
          <section className="bg-slate-900 border border-slate-800 rounded-2xl overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
              <h2 className="text-sm font-extrabold uppercase tracking-wider text-amber-300">
                Actively Exploited Device, Browser &amp; Cloud Vulnerabilities (Live CISA KEV)
              </h2>
              <span className="text-xs text-slate-400">{data.advisories.length} active CVEs</span>
            </div>
            <div className="divide-y divide-slate-800">
              {data.advisories.map((adv) => (
                <div key={adv.cveID} className="p-4 space-y-1.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <a
                        href={adv.sourceUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 font-mono font-bold hover:underline"
                      >
                        {adv.cveID}
                      </a>
                      <span className="font-extrabold text-white">
                        {adv.vendorProject}: {adv.product}
                      </span>
                    </div>
                    <span className="text-[11px] font-mono text-slate-400">
                      Added: {adv.dateAdded}
                    </span>
                  </div>
                  <p className="text-slate-300">{adv.shortDescription}</p>
                  <p className="text-[11px] text-emerald-300 font-semibold">
                    Action: {adv.requiredAction}
                  </p>
                </div>
              ))}
            </div>
          </section>
        )}
      </div>
    </div>
  );
}

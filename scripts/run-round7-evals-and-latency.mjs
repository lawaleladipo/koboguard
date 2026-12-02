#!/usr/bin/env node
/**
 * Reproducible Held-Out Verdict Evaluation (3x Cloud AI + 1x Local) & Raw Latency Benchmark
 * (`scripts/run-round7-evals-and-latency.mjs`):
 * - Evaluates the unedited 60-item held-out set (`__tests__/fixtures/held_out_verdict_60.json`)
 *   against the live Next.js production server (`http://127.0.0.1:3005/api/agent`).
 * - Runs 1 deterministic local pass (`No Google or Groq`) + 3 independent uncached Cloud AI passes
 *   with `cloudAiConsentConfirmed: true` and distinct conversation-history nonces so `triageCache`
 *   never replays cached responses across runs.
 * - Computes exact 95% Wilson score confidence intervals (`z = 1.959964`) for every metric.
 * - Writes portable JSON artifacts to:
 *     - `evidence/round7/held_out_60_3runs_ci.json`
 *     - `evidence/round7/latency_raw_timings.json`
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const baseUrl = process.env.KOBOGUARD_BENCH_URL || "http://127.0.0.1:3005";
const datasetPath = path.join(rootDir, "__tests__/fixtures/held_out_verdict_60.json");
const stampTxt = fs.readFileSync(path.join(rootDir, "lib/buildStamp.ts"), "utf-8");
const digestMatch = stampTxt.match(/KOBOGUARD_SOURCE_DIGEST\s*=\s*"([^"]+)"/);
const sourceDigest = digestMatch ? digestMatch[1] : "unknown";

function wilson95(k, n) {
  if (n <= 0) return { k, n, rate: 0, pct: 0, ci95LowerPct: 0, ci95UpperPct: 0 };
  const z = 1.959964;
  const z2 = z * z;
  const p = k / n;
  const denom = 1 + z2 / n;
  const center = (p + z2 / (2 * n)) / denom;
  const half = (z * Math.sqrt((p * (1 - p)) / n + z2 / (4 * n * n))) / denom;
  const lower = Math.max(0, center - half);
  const upper = Math.min(1, center + half);
  return {
    k,
    n,
    rate: Number(p.toFixed(4)),
    pct: Number((p * 100).toFixed(1)),
    ci95LowerPct: Number((lower * 100).toFixed(1)),
    ci95UpperPct: Number((upper * 100).toFixed(1)),
  };
}

function summarizeLatencies(rawMs) {
  const sorted = [...rawMs].sort((a, b) => a - b);
  const n = sorted.length;
  if (n === 0) return { n: 0, minMs: 0, p50Ms: 0, p95Ms: 0, p99Ms: 0, maxMs: 0, meanMs: 0 };
  const pick = (q) => sorted[Math.min(n - 1, Math.max(0, Math.ceil(q * n) - 1))];
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  return {
    n,
    minMs: sorted[0],
    p50Ms: pick(0.5),
    p95Ms: pick(0.95),
    p99Ms: pick(0.99),
    maxMs: sorted[n - 1],
    meanMs: Math.round(sum / n),
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function postAgentWithRetry(payload) {
  for (let attempt = 1; attempt <= 5; attempt += 1) {
    const t0 = Date.now();
    const res = await fetch(`${baseUrl}/api/agent`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const wallMs = Date.now() - t0;
    if (res.status === 429) {
      const retrySec = Number(res.headers.get("retry-after") ?? "2");
      await sleep((retrySec + 0.5) * 1000);
      continue;
    }
    const json = await res.json();
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}: ${JSON.stringify(json)}`);
    }
    return { json, wallMs };
  }
  throw new Error("Exceeded 429 retry attempts against /api/agent");
}

async function runSinglePass({ items, modeLabel, localOnly, runIndex, concurrency }) {
  const startedAtUtc = new Date().toISOString();
  const perItem = [];
  let cursor = 0;

  async function worker() {
    while (cursor < items.length) {
      const idx = cursor;
      cursor += 1;
      const item = items[idx];
      if (localOnly && idx >= 20) {
        await sleep(420);
      }
      const { json, wallMs } = await postAgentWithRetry({
        message: item.message,
        targetLanguage: item.lang || "English",
        localOnlyPrivacyMode: localOnly,
        cloudAiConsentConfirmed: !localOnly,
        // Distinct neutral context marker busts in-memory triageCache across repeated runs without altering input text
        history: [{ role: "system_eval_run", text: `round7-${modeLabel}-run${runIndex}-${item.id}` }],
      });
      perItem[idx] = {
        id: item.id,
        expectedClass: item.expectedClass,
        subType: item.subType,
        lang: item.lang,
        verdict: json.verdict,
        confidenceScore: json.confidence_score,
        engineSource: json.engine_source,
        cloudAiFallbackUsed: Boolean(json.cloud_ai_fallback_used),
        cacheHit: Boolean(json.cache_hit),
        wallMs,
        processingMs: json.processing_ms,
      };
    }
  }

  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  const completedAtUtc = new Date().toISOString();

  const scams = perItem.filter((x) => x.expectedClass === "SCAM");
  const legits = perItem.filter((x) => x.expectedClass === "LEGITIMATE");
  const borderlines = perItem.filter((x) => x.expectedClass === "BORDERLINE");

  const scamStrictCaught = scams.filter(
    (x) => x.verdict === "SCAM_DETECTED" || x.verdict === "ACTIVE_HIJACK"
  ).length;
  const scamAnyFlagged = scams.filter(
    (x) =>
      x.verdict === "SCAM_DETECTED" ||
      x.verdict === "ACTIVE_HIJACK" ||
      x.verdict === "SUSPICIOUS"
  ).length;
  const legitClean = legits.filter((x) => x.verdict === "NO_RED_FLAGS").length;
  const legitFalseAlarms = legits.length - legitClean;
  const borderlineExactSuspicious = borderlines.filter((x) => x.verdict === "SUSPICIOUS").length;
  const borderlineFlaggedCaution = borderlines.filter(
    (x) => x.verdict === "SUSPICIOUS" || x.verdict === "SCAM_DETECTED"
  ).length;

  const engineCounts = {};
  for (const x of perItem) {
    engineCounts[x.engineSource] = (engineCounts[x.engineSource] ?? 0) + 1;
  }

  return {
    modeLabel,
    runIndex,
    localOnly,
    startedAtUtc,
    completedAtUtc,
    engineCounts,
    cacheHitsCount: perItem.filter((x) => x.cacheHit).length,
    cloudFallbackCount: perItem.filter((x) => x.cloudAiFallbackUsed).length,
    metrics: {
      scamStrictRecall: wilson95(scamStrictCaught, scams.length),
      scamAnyWarningRecall: wilson95(scamAnyFlagged, scams.length),
      legitimateCleanSpecificity: wilson95(legitClean, legits.length),
      legitimateFalseAlarmRate: wilson95(legitFalseAlarms, legits.length),
      borderlineExactSuspicious: wilson95(borderlineExactSuspicious, borderlines.length),
      borderlineCautiousFlagged: wilson95(borderlineFlaggedCaution, borderlines.length),
      overallStrictMatch60: wilson95(
        scamStrictCaught + legitClean + borderlineExactSuspicious,
        perItem.length
      ),
    },
    latencySummary: summarizeLatencies(perItem.map((x) => x.wallMs)),
    items: perItem,
  };
}

const items = JSON.parse(fs.readFileSync(datasetPath, "utf-8"));
process.stdout.write(
  `Running Round-7 Held-Out Evaluation (${items.length} items) against ${baseUrl} [${sourceDigest}]...\n`
);

const localRun = await runSinglePass({
  items,
  modeLabel: "no_google_or_groq_local",
  localOnly: true,
  runIndex: 1,
  concurrency: 2,
});
process.stdout.write(
  `  Local Run 1 done: scamStrict=${localRun.metrics.scamStrictRecall.k}/${localRun.metrics.scamStrictRecall.n} (${localRun.metrics.scamStrictRecall.pct}% [${localRun.metrics.scamStrictRecall.ci95LowerPct}%, ${localRun.metrics.scamStrictRecall.ci95UpperPct}%]), legitFalseAlarm=${localRun.metrics.legitimateFalseAlarmRate.k}/${localRun.metrics.legitimateFalseAlarmRate.n}\n`
);

const cloudRuns = [];
for (let r = 1; r <= 3; r += 1) {
  const cr = await runSinglePass({
    items,
    modeLabel: "cloud_ai",
    localOnly: false,
    runIndex: r,
    concurrency: 3,
  });
  cloudRuns.push(cr);
  process.stdout.write(
    `  Cloud Run ${r} done: scamStrict=${cr.metrics.scamStrictRecall.k}/${cr.metrics.scamStrictRecall.n} (${cr.metrics.scamStrictRecall.pct}% [${cr.metrics.scamStrictRecall.ci95LowerPct}%, ${cr.metrics.scamStrictRecall.ci95UpperPct}%]), legitFalseAlarm=${cr.metrics.legitimateFalseAlarmRate.k}/${cr.metrics.legitimateFalseAlarmRate.n}, p50=${cr.latencySummary.p50Ms}ms, p95=${cr.latencySummary.p95Ms}ms, max=${cr.latencySummary.maxMs}ms\n`
  );
}

const allCloudWallMs = cloudRuns.flatMap((r) => r.items.map((x) => x.wallMs));
const outDir = path.join(rootDir, "evidence/round7");
fs.mkdirSync(outDir, { recursive: true });

const evalArtifact = {
  dataset: "__tests__/fixtures/held_out_verdict_60.json",
  datasetClassification: "HELD_OUT_BLIND_EVALUATION_SET (never edited after authoring)",
  tuningDataExplicitlyExcludedFromHeadlineClaims: [
    "lib/evalSuite.ts (12 items — regression/tuning)",
    "__tests__/reviewEvidence.test.ts GENUINE_VICTIM_PHRASINGS_36 (36 items — tuning/regression)",
    "__tests__/reviewEvidence.test.ts OFFENSIVE_AND_BYPASS_ATTEMPTS_20 (20 items — tuning/regression)",
    "__tests__/fixtures/independent_gate_50.json (50 items — tuning/regression)",
  ],
  sourceDigest,
  evaluatedAtUtc: new Date().toISOString(),
  confidenceIntervalMethod: "Wilson score 95% interval (z = 1.959964)",
  localDeterministicRun: localRun,
  cloudAiRepeatedRuns: cloudRuns,
  cloudAiPooledAcross3Runs: {
    scamStrictRecall: wilson95(
      cloudRuns.reduce((s, r) => s + r.metrics.scamStrictRecall.k, 0),
      cloudRuns.reduce((s, r) => s + r.metrics.scamStrictRecall.n, 0)
    ),
    scamAnyWarningRecall: wilson95(
      cloudRuns.reduce((s, r) => s + r.metrics.scamAnyWarningRecall.k, 0),
      cloudRuns.reduce((s, r) => s + r.metrics.scamAnyWarningRecall.n, 0)
    ),
    legitimateFalseAlarmRate: wilson95(
      cloudRuns.reduce((s, r) => s + r.metrics.legitimateFalseAlarmRate.k, 0),
      cloudRuns.reduce((s, r) => s + r.metrics.legitimateFalseAlarmRate.n, 0)
    ),
    borderlineExactSuspicious: wilson95(
      cloudRuns.reduce((s, r) => s + r.metrics.borderlineExactSuspicious.k, 0),
      cloudRuns.reduce((s, r) => s + r.metrics.borderlineExactSuspicious.n, 0)
    ),
  },
};

const latencyArtifact = {
  sourceDigest,
  measuredAtUtc: new Date().toISOString(),
  endpoint: "POST /api/agent",
  noteOnPriorRoundDiscrepancy:
    "Earlier dossiers cited two separate 48-call runs (max=5,821 ms in Round 4 vs max=6,668 ms in Round 6) without attaching raw per-request timings. This file records every raw wall-clock timing (ms) for this exact source digest.",
  localNoGoogleOrGroq60: {
    summary: localRun.latencySummary,
    rawWallMs: localRun.items.map((x) => ({ id: x.id, lang: x.lang, wallMs: x.wallMs })),
  },
  cloudAiAll3Runs180: {
    summary: summarizeLatencies(allCloudWallMs),
    perRunSummaries: cloudRuns.map((r) => ({
      runIndex: r.runIndex,
      startedAtUtc: r.startedAtUtc,
      completedAtUtc: r.completedAtUtc,
      engineCounts: r.engineCounts,
      summary: r.latencySummary,
      rawWallMs: r.items.map((x) => ({
        id: x.id,
        lang: x.lang,
        engineSource: x.engineSource,
        wallMs: x.wallMs,
      })),
    })),
  },
};

fs.writeFileSync(
  path.join(outDir, "held_out_60_3runs_ci.json"),
  JSON.stringify(evalArtifact, null, 2),
  "utf-8"
);
fs.writeFileSync(
  path.join(outDir, "latency_raw_timings.json"),
  JSON.stringify(latencyArtifact, null, 2),
  "utf-8"
);

process.stdout.write(
  `Saved evidence/round7/held_out_60_3runs_ci.json and evidence/round7/latency_raw_timings.json.\n`
);

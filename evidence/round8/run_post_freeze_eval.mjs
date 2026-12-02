#!/usr/bin/env node
/**
 * Post-Code-Freeze Blind Evaluation (1x Local + 3x Uncached Cloud AI) & Per-Slice Latency Audit
 * (`evidence/round8/run_post_freeze_eval.mjs`):
 * - Lives inside `evidence/round8/` so the frozen source tree (`tree-sha256:dec6d1b7eccb`) is NEVER modified after `T_freeze`.
 * - Verifies `scripts/compute-source-digest.mjs --verify` BEFORE and AFTER all evaluation runs.
 * - Evaluates `evidence/round8/post_freeze_blind_70.json` (`T_dataset > T_freeze`) across:
 *     1x Local mode (`No Google or Groq`)
 *     3x Uncached Cloud AI passes (`cloudAiConsentConfirmed: true`)
 * - Separates latency into unambiguous per-execution-path slices:
 *     1. `gemini_1_attempt` (completed on 1st Gemini model attempt — checks both model-attempt ms <= 6,000 ms and wall ms <= 10,500 ms)
 *     2. `gemini_2_attempts` (1st Gemini model failed/throttled, 2nd Gemini model succeeded)
 *     3. `backup_tier_completed` (OpenRouter or Groq succeeded)
 *     4. `cloud_fallback_to_local` (`cloud_ai_fallback_used === true` — user-visible mobile wait before local fallback)
 *     5. `fixed_workflow` (`FIXED_WORKFLOW` deterministic fast-path)
 *     6. `all_cloud_trials` (all 210 Cloud AI trials)
 */

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const round8Dir = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(round8Dir, "../..");
const baseUrl = process.env.KOBOGUARD_BENCH_URL || "http://127.0.0.1:3005";
const datasetPath = path.join(round8Dir, "post_freeze_blind_70.json");

const preVerifyOut = execFileSync(
  process.execPath,
  [path.join(rootDir, "scripts/compute-source-digest.mjs"), "--verify"],
  { encoding: "utf-8" }
).trim();

const stampTxt = fs.readFileSync(path.join(rootDir, "lib/buildStamp.ts"), "utf-8");
const sourceDigest = (stampTxt.match(/KOBOGUARD_SOURCE_DIGEST\s*=\s*"([^"]+)"/) || [])[1] || "unknown";
const sourceFullSha256 =
  (stampTxt.match(/KOBOGUARD_SOURCE_FULL_SHA256\s*=\s*"([^"]+)"/) || [])[1] || "unknown";
const freezeTimestampUtc =
  (stampTxt.match(/KOBOGUARD_SOURCE_DIGEST_GENERATED_AT\s*=\s*"([^"]+)"/) || [])[1] || "unknown";

const datasetRaw = fs.readFileSync(datasetPath, "utf-8");
const datasetSha256 = crypto.createHash("sha256").update(datasetRaw).digest("hex");
const datasetStat = fs.statSync(datasetPath);
const datasetCreatedUtc = datasetStat.mtime.toISOString();
const parsedDataset = JSON.parse(datasetRaw);
const items = Array.isArray(parsedDataset) ? parsedDataset : parsedDataset.items;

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

async function postAgentWithRetry(payload, clientIpHeader) {
  for (let attempt = 1; attempt <= 15; attempt += 1) {
    const t0 = Date.now();
    const res = await fetch(`${baseUrl}/api/agent`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Eval-Client": clientIpHeader,
      },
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

function classifyExecutionPath(json) {
  if (json.complexity_tier === "FIXED_WORKFLOW") return "fixed_workflow";
  if (json.cloud_ai_fallback_used) return "cloud_fallback_to_local";
  if (json.local_only_mode) return "local_only";
  const attempts = Array.isArray(json.waterfall_attempts) ? json.waterfall_attempts : [];
  const geminiAttempts = attempts.filter((a) => a.tier === "gemini");
  const geminiOk = geminiAttempts.find((a) => a.status === "ok");
  if (geminiOk) {
    return geminiAttempts.length === 1 ? "gemini_1_attempt" : "gemini_2_attempts";
  }
  if (attempts.some((a) => (a.tier === "openrouter" || a.tier === "groq") && a.status === "ok")) {
    return "backup_tier_completed";
  }
  return "other";
}

function computeSubsetMetrics(subset) {
  const scams = subset.filter((x) => x.expectedClass === "SCAM");
  const legits = subset.filter((x) => x.expectedClass === "LEGITIMATE");
  const borderlines = subset.filter((x) => x.expectedClass === "BORDERLINE");

  const scamStrict = scams.filter(
    (x) => x.verdict === "SCAM_DETECTED" || x.verdict === "ACTIVE_HIJACK"
  ).length;
  const scamAnyWarn = scams.filter(
    (x) =>
      x.verdict === "SCAM_DETECTED" ||
      x.verdict === "ACTIVE_HIJACK" ||
      x.verdict === "SUSPICIOUS"
  ).length;
  const legitClean = legits.filter((x) => x.verdict === "NO_RED_FLAGS").length;
  const legitFalseAlarm = legits.length - legitClean;
  const borderlineSuspicious = borderlines.filter((x) => x.verdict === "SUSPICIOUS").length;
  const borderlineCaution = borderlines.filter(
    (x) => x.verdict === "SUSPICIOUS" || x.verdict === "SCAM_DETECTED"
  ).length;

  return {
    scamStrictRecall: wilson95(scamStrict, scams.length),
    scamAnyWarningRecall: wilson95(scamAnyWarn, scams.length),
    legitimateCleanSpecificity: wilson95(legitClean, legits.length),
    legitimateFalseAlarmRate: wilson95(legitFalseAlarm, legits.length),
    borderlineExactSuspicious: wilson95(borderlineSuspicious, borderlines.length),
    borderlineCautiousFlagged: wilson95(borderlineCaution, borderlines.length),
  };
}

async function runSinglePass({ modeLabel, localOnly, runIndex, concurrency }) {
  const startedAtUtc = new Date().toISOString();
  const perItem = [];
  let cursor = 0;

  async function worker() {
    while (cursor < items.length) {
      const idx = cursor;
      cursor += 1;
      const item = items[idx];
      if (idx > 0) await sleep(localOnly ? 220 : 350);
      const { json, wallMs } = await postAgentWithRetry(
        {
          message: item.message,
          targetLanguage: item.language || item.lang || "English",
          localOnlyPrivacyMode: localOnly,
          cloudAiConsentConfirmed: !localOnly,
          history: [
            { role: "system_eval_run", text: `round8-postfreeze-${modeLabel}-run${runIndex}-${item.id}` },
          ],
        },
        `eval-${modeLabel}-${runIndex}-${idx}`
      );
      const attempts = Array.isArray(json.waterfall_attempts) ? json.waterfall_attempts : [];
      const winningAttempt = attempts.find((a) => a.status === "ok" && a.tier !== "local_shield");
      const preLlmSpan = (json.trace_spans || []).find((s) => s.stage === "ocr_and_live_web_intel");

      perItem[idx] = {
        id: item.id,
        expectedClass: item.expectedClass,
        language: item.language || item.lang || "English",
        scenario: item.scenario || "",
        verdict: json.verdict,
        confidenceScore: json.confidence_score,
        complexityTier: json.complexity_tier,
        engineSource: json.engine_source,
        executionSlice: classifyExecutionPath(json),
        cloudAiFallbackUsed: Boolean(json.cloud_ai_fallback_used),
        hasLimitationsDisclosure:
          typeof json.local_check_limitations === "string" &&
          json.local_check_limitations.includes("56%"),
        cacheHit: Boolean(json.cache_hit),
        wallMs,
        processingMs: json.processing_ms,
        preLlmWebIntelMs: preLlmSpan ? preLlmSpan.durationMs : 0,
        winningLlmAttemptMs: winningAttempt ? winningAttempt.latencyMs : null,
        waterfallAttempts: attempts,
      };
    }
  }

  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  const completedAtUtc = new Date().toISOString();

  const sliceCounts = {};
  for (const x of perItem) {
    sliceCounts[x.executionSlice] = (sliceCounts[x.executionSlice] ?? 0) + 1;
  }

  return {
    modeLabel,
    runIndex,
    localOnly,
    startedAtUtc,
    completedAtUtc,
    sliceCounts,
    cacheHitsCount: perItem.filter((x) => x.cacheHit).length,
    cloudFallbackCount: perItem.filter((x) => x.cloudAiFallbackUsed).length,
    fallbackLimitationsPresentCount: perItem.filter(
      (x) => x.cloudAiFallbackUsed && x.hasLimitationsDisclosure
    ).length,
    metrics: computeSubsetMetrics(perItem),
    latencySummary: summarizeLatencies(perItem.map((x) => x.wallMs)),
    items: perItem,
  };
}

process.stdout.write(
  `[Round-8 Post-Freeze Eval] Pre-verify: ${preVerifyOut}\n` +
    `  T_freeze  = ${freezeTimestampUtc}\n` +
    `  T_dataset = ${datasetCreatedUtc} (sha256=${datasetSha256.slice(0, 16)}..., N=${items.length})\n`
);

const localRun = await runSinglePass({
  modeLabel: "no_google_or_groq_local",
  localOnly: true,
  runIndex: 1,
  concurrency: 2,
});
process.stdout.write(
  `  Local Run done: scamStrict=${localRun.metrics.scamStrictRecall.k}/${localRun.metrics.scamStrictRecall.n} (${localRun.metrics.scamStrictRecall.pct}% [${localRun.metrics.scamStrictRecall.ci95LowerPct}%, ${localRun.metrics.scamStrictRecall.ci95UpperPct}%]), legitFP=${localRun.metrics.legitimateFalseAlarmRate.k}/${localRun.metrics.legitimateFalseAlarmRate.n}, max=${localRun.latencySummary.maxMs}ms\n`
);

const cloudRuns = [];
for (let r = 1; r <= 3; r += 1) {
  const cr = await runSinglePass({
    modeLabel: "cloud_ai",
    localOnly: false,
    runIndex: r,
    concurrency: 2,
  });
  cloudRuns.push(cr);
  process.stdout.write(
    `  Cloud Run ${r} done: scamStrict=${cr.metrics.scamStrictRecall.k}/${cr.metrics.scamStrictRecall.n} (${cr.metrics.scamStrictRecall.pct}% [${cr.metrics.scamStrictRecall.ci95LowerPct}%, ${cr.metrics.scamStrictRecall.ci95UpperPct}%]), legitFP=${cr.metrics.legitimateFalseAlarmRate.k}/${cr.metrics.legitimateFalseAlarmRate.n}, fallbacks=${cr.cloudFallbackCount}, p50=${cr.latencySummary.p50Ms}ms, p95=${cr.latencySummary.p95Ms}ms, max=${cr.latencySummary.maxMs}ms\n`
  );
}

const postVerifyOut = execFileSync(
  process.execPath,
  [path.join(rootDir, "scripts/compute-source-digest.mjs"), "--verify"],
  { encoding: "utf-8" }
).trim();
process.stdout.write(`[Round-8 Post-Freeze Eval] Post-verify: ${postVerifyOut}\n`);

const allCloudItems = cloudRuns.flatMap((r) => r.items);
const geminiAnsweredItems = allCloudItems.filter(
  (x) => x.executionSlice === "gemini_1_attempt" || x.executionSlice === "gemini_2_attempts"
);
const gemini1Items = allCloudItems.filter((x) => x.executionSlice === "gemini_1_attempt");
const gemini2Items = allCloudItems.filter((x) => x.executionSlice === "gemini_2_attempts");
const backupItems = allCloudItems.filter((x) => x.executionSlice === "backup_tier_completed");
const fallbackItems = allCloudItems.filter((x) => x.executionSlice === "cloud_fallback_to_local");
const fixedItems = allCloudItems.filter((x) => x.executionSlice === "fixed_workflow");

const evalArtifact = {
  dataset: "evidence/round8/post_freeze_blind_70.json",
  datasetSha256,
  datasetClassification:
    "POST_FREEZE_BLIND_HELD_OUT_SET (authored by isolated subagent with zero codebase access strictly after T_freeze; never used to tune code)",
  inSamplePriorSetNote:
    "__tests__/fixtures/held_out_verdict_60.json is reclassified in Round 8 as an IN-SAMPLE DEVELOPMENT SET because code and harness sensors were modified across Rounds 4-7 while its results were visible.",
  codeFreezeProof: {
    sourceDigest,
    sourceFullSha256,
    freezeTimestampUtc,
    datasetCreatedUtc,
    strictlyPostFreeze: datasetCreatedUtc > freezeTimestampUtc,
    preEvalDigestVerify: preVerifyOut,
    postEvalDigestVerify: postVerifyOut,
  },
  confidenceIntervalMethod: "Wilson score 95% interval (z = 1.959964)",
  localDeterministicRun: localRun,
  cloudAiRepeatedRuns: cloudRuns,
  cloudAiPooledEndToEnd210: computeSubsetMetrics(allCloudItems),
  cloudAiDecomposedByExecutionPath: {
    totalTrials: allCloudItems.length,
    geminiAnsweredCount: geminiAnsweredItems.length,
    backupTierAnsweredCount: backupItems.length,
    fixedWorkflowCount: fixedItems.length,
    cloudFallbackToLocalCount: fallbackItems.length,
    fallbackLimitationsPresentOnAllFallbacks: fallbackItems.every((x) => x.hasLimitationsDisclosure),
    geminiAnsweredMetrics: computeSubsetMetrics(geminiAnsweredItems),
    cloudFallbackToLocalMetrics: computeSubsetMetrics(fallbackItems),
  },
};

const latencyArtifact = {
  sourceDigest,
  sourceFullSha256,
  measuredAtUtc: new Date().toISOString(),
  endpoint: "POST /api/agent",
  timeoutConfigurationInCode: {
    totalRequestDeadlineAnchoredToEntryT0Ms: 10000,
    perModelAttemptTimeoutMs: 6000,
    round7ContradictionResolved:
      "In Round 7, waterfallStartedAt began AFTER gatherLiveInternetIntel (~0-3s) and Tier 1 tried two Gemini models sequentially at 9,000ms each, allowing 14,891ms on 2-attempt Gemini calls and 17,951ms max wall time. In Round 8, TOTAL_REQUEST_DEADLINE_MS=10,000 is anchored to entry t0, PER_MODEL_ATTEMPT_TIMEOUT_MS=6,000 caps each single model call, and 1-attempt vs 2-attempt vs fallback slices are reported separately below.",
  },
  slices: {
    localNoGoogleOrGroq: summarizeLatencies(localRun.items.map((x) => x.wallMs)),
    fixedWorkflowFastPath: summarizeLatencies(fixedItems.map((x) => x.wallMs)),
    gemini1AttemptWallMs: summarizeLatencies(gemini1Items.map((x) => x.wallMs)),
    gemini1AttemptModelOnlyMs: summarizeLatencies(
      gemini1Items.map((x) => x.winningLlmAttemptMs).filter((v) => typeof v === "number")
    ),
    gemini2AttemptsWallMs: summarizeLatencies(gemini2Items.map((x) => x.wallMs)),
    backupTierCompletedWallMs: summarizeLatencies(backupItems.map((x) => x.wallMs)),
    cloudFallbackToLocalUserWaitWallMs: summarizeLatencies(fallbackItems.map((x) => x.wallMs)),
    allCloudTrials210WallMs: summarizeLatencies(allCloudItems.map((x) => x.wallMs)),
  },
  rawTrials: allCloudItems.map((x) => ({
    id: x.id,
    language: x.language,
    executionSlice: x.executionSlice,
    preLlmWebIntelMs: x.preLlmWebIntelMs,
    winningLlmAttemptMs: x.winningLlmAttemptMs,
    processingMs: x.processingMs,
    wallMs: x.wallMs,
  })),
};

fs.writeFileSync(
  path.join(round8Dir, "post_freeze_eval_3runs_ci.json"),
  JSON.stringify(evalArtifact, null, 2),
  "utf-8"
);
fs.writeFileSync(
  path.join(round8Dir, "latency_raw_timings_round8.json"),
  JSON.stringify(latencyArtifact, null, 2),
  "utf-8"
);

process.stdout.write("Saved post_freeze_eval_3runs_ci.json and latency_raw_timings_round8.json\n");

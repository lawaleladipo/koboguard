/**
 * KòbòGuard Observability, Golden Signals (`p50`/`p95`/`p99`), Request Traces & Eval Feedback Loop:
 * - Implements System Design Part 2 (Page 5/5 — Logs, Metrics, Traces) & AI Engineering (Page 4/5 — Production Evals):
 *     1. Structured JSON Event Logs (zero secrets/PII logged).
 *     2. Google's Four Golden Signals: Latency (`p50`, `p95`, `p99` — never just average!),
 *        Traffic (requests & RPM), Error Rate %, and Saturation.
 *     3. Per-Request Span Waterfall (`RequestTracer`: guardrails -> ocr -> rag -> web_intel -> llm -> fact_check).
 *     4. User Feedback Collector (`👍` / `👎` + notes) feeding production failures into regression eval candidates.
 */

import fs from "node:fs";
import path from "node:path";
import { sendOpsAlert } from "@/lib/alerting";
import { redactPiiBeforeExternalLlm } from "@/lib/ndpaPrivacy";
import { scrubSecretsAndBias } from "@/lib/securityGuardrails";

export interface TraceSpan {
  name: string;
  durationMs: number;
  detail?: string;
}

export interface WaterfallAttempt {
  tier: "gemini" | "openrouter" | "groq" | "local_shield";
  model: string;
  status: "ok" | "failed" | "skipped";
  errorReason?: string;
  latencyMs: number;
}

export class RequestTracer {
  public readonly traceId: string;
  public readonly spans: TraceSpan[] = [];
  private readonly startedAt = Date.now();

  constructor(traceId: string) {
    this.traceId = traceId;
  }

  async traceSpan<T>(
    name: string,
    fn: () => Promise<T>,
    detailFn?: (res: T) => string
  ): Promise<T> {
    const t0 = Date.now();
    const result = await fn();
    const durationMs = Math.max(0, Date.now() - t0);
    this.spans.push({
      name,
      durationMs,
      detail: detailFn ? detailFn(result) : undefined,
    });
    return result;
  }

  recordSyncSpan(name: string, durationMs: number, detail?: string): void {
    this.spans.push({ name, durationMs: Math.max(0, Math.round(durationMs)), detail });
  }

  totalElapsedMs(): number {
    return Math.max(1, Date.now() - this.startedAt);
  }
}

export interface FeedbackEntry {
  caseId: string;
  rating: "up" | "down";
  comment?: string;
  verdict?: string;
  createdAt: string;
}

interface ObservabilityState {
  latenciesMs: number[];
  requestTimestamps: number[];
  totalRequests: number;
  totalErrors: number;
  inFlightRequests: number;
  routingCounts: Record<string, number>;
  providerCounts: Record<string, number>;
  waterfallTierStats: Record<string, { ok: number; failed: number; lastError?: string }>;
  blockedUngroundedIocsCount: number;
  sensorRewritesCount: number;
  injectionDetectionsCount: number;
  feedback: FeedbackEntry[];
  isShuttingDown: boolean;
  shutdownSignalRegistered: boolean;
  recentTraces: Array<{
    traceId: string;
    caseId: string;
    complexityTier: string;
    engineSource: string;
    totalMs: number;
    spans: TraceSpan[];
    createdAt: string;
  }>;
}

const globalObs = globalThis as unknown as { koboObservability?: ObservabilityState };
const obs: ObservabilityState =
  globalObs.koboObservability ??
  (globalObs.koboObservability = {
    latenciesMs: [],
    requestTimestamps: [],
    totalRequests: 0,
    totalErrors: 0,
    inFlightRequests: 0,
    routingCounts: {},
    providerCounts: {},
    waterfallTierStats: {},
    blockedUngroundedIocsCount: 0,
    sensorRewritesCount: 0,
    injectionDetectionsCount: 0,
    feedback: [],
    isShuttingDown: false,
    shutdownSignalRegistered: false,
    recentTraces: [],
  });

const LOG_FILE = path.join("/tmp", "koboguard_structured_events.jsonl");

export function logStructuredJson(event: Record<string, unknown>): void {
  const line = scrubSecretsAndBias(
    JSON.stringify({ ts: new Date().toISOString(), service: "koboguard-ai", ...event })
  );
  // Docker Page 5/5: Stream structured JSON logs to stdout and errors to stderr in container mode
  if (
    process.env.KOBOGUARD_CONTAINER === "1" ||
    process.env.KOBOGUARD_STDOUT_LOGS === "true"
  ) {
    if (event.level === "error") {
      process.stderr.write(`${line}\n`);
    } else {
      process.stdout.write(`${line}\n`);
    }
  }
  // File sink: opt-in (KOBOGUARD_LOG_FILE), or by default only for local development. In containers
  // it used to append to /tmp forever with no rotation — the same 64MB tmpfs OCR needs.
  const fileSink = resolveLogFileSink();
  if (fileSink) {
    try {
      fs.appendFileSync(fileSink, `${line}\n`, "utf-8");
    } catch {
      // Non-blocking on read-only serverless fs
    }
  }
  if (event.level === "error") sendOpsAlert(event);
}

function resolveLogFileSink(): string | null {
  const explicit = process.env.KOBOGUARD_LOG_FILE?.trim();
  if (explicit) return explicit;
  const isContainer = process.env.KOBOGUARD_CONTAINER === "1";
  const isProduction = process.env.NODE_ENV === "production";
  return isContainer || isProduction ? null : LOG_FILE;
}

export function isDrainingShutdown(): boolean {
  return obs.isShuttingDown;
}

export function markDrainingShutdown(reason = "SIGTERM"): void {
  if (obs.isShuttingDown) return;
  obs.isShuttingDown = true;
  logStructuredJson({
    level: "warn",
    event: "graceful_shutdown_draining",
    signal: reason,
    inFlightRequests: obs.inFlightRequests,
  });
}

// Register SIGTERM handler once per process (Docker Page 5/5: trap SIGTERM, drain in-flight requests within 10s)
if (!obs.shutdownSignalRegistered && typeof process !== "undefined" && typeof process.on === "function") {
  obs.shutdownSignalRegistered = true;
  process.on("SIGTERM", () => {
    markDrainingShutdown("SIGTERM");
    const deadline = Date.now() + 8_500;
    const poll = setInterval(() => {
      if (obs.inFlightRequests <= 0 || Date.now() >= deadline) {
        clearInterval(poll);
        logStructuredJson({
          level: "info",
          event: "graceful_shutdown_complete",
          remainingInFlight: obs.inFlightRequests,
        });
      }
    }, 150);
    if (typeof poll.unref === "function") poll.unref();
  });
}

export function trackInFlightDelta(delta: 1 | -1): void {
  obs.inFlightRequests = Math.max(0, obs.inFlightRequests + delta);
}

export function recordRequestMetrics(params: {
  traceId: string;
  caseId: string;
  latencyMs: number;
  isError: boolean;
  complexityTier: string;
  engineSource: string;
  spans: TraceSpan[];
}): void {
  const now = Date.now();
  obs.totalRequests += 1;
  if (params.isError) obs.totalErrors += 1;

  obs.latenciesMs.push(params.latencyMs);
  if (obs.latenciesMs.length > 500) obs.latenciesMs.shift();

  obs.requestTimestamps.push(now);
  // Keep 5-minute window for RPM calculation
  const cutoff = now - 300_000;
  while (obs.requestTimestamps.length > 0 && obs.requestTimestamps[0] < cutoff) {
    obs.requestTimestamps.shift();
  }

  obs.routingCounts[params.complexityTier] =
    (obs.routingCounts[params.complexityTier] ?? 0) + 1;

  const provPrefix = params.engineSource.split(":")[0] || "unknown";
  obs.providerCounts[provPrefix] = (obs.providerCounts[provPrefix] ?? 0) + 1;

  obs.recentTraces.unshift({
    traceId: params.traceId,
    caseId: params.caseId,
    complexityTier: params.complexityTier,
    engineSource: params.engineSource,
    totalMs: params.latencyMs,
    spans: params.spans,
    createdAt: new Date(now).toISOString(),
  });
  if (obs.recentTraces.length > 30) obs.recentTraces.pop();

  logStructuredJson({
    level: params.isError ? "error" : "info",
    event: "agent_triage_completed",
    traceId: params.traceId,
    caseId: params.caseId,
    complexityTier: params.complexityTier,
    engineSource: params.engineSource,
    latencyMs: params.latencyMs,
    spansCount: params.spans.length,
  });
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx]);
}

function escapeHtmlEntities(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function recordUserFeedback(entry: {
  caseId: string;
  rating: "up" | "down";
  comment?: string;
  verdict?: string;
}): FeedbackEntry {
  const cleanCaseId = entry.caseId.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 40);
  const redactedComment = entry.comment
    ? escapeHtmlEntities(
        redactPiiBeforeExternalLlm(scrubSecretsAndBias(entry.comment.slice(0, 240))).redactedText
      )
    : undefined;
  const saved: FeedbackEntry = {
    caseId: cleanCaseId,
    rating: entry.rating,
    comment: redactedComment,
    verdict: entry.verdict ? entry.verdict.replace(/[^A-Z_]/g, "").slice(0, 32) : undefined,
    createdAt: new Date().toISOString(),
  };
  obs.feedback.unshift(saved);
  if (obs.feedback.length > 200) obs.feedback.pop();

  logStructuredJson({
    level: saved.rating === "down" ? "warn" : "info",
    event: "user_eval_feedback",
    caseId: saved.caseId,
    rating: saved.rating,
    verdict: saved.verdict,
  });

  return saved;
}

export function recordStrippedUngroundedIocs(count: number): void {
  if (count > 0) {
    obs.blockedUngroundedIocsCount += count;
  }
}

export function recordSensorRewrites(count: number): void {
  if (count > 0) {
    obs.sensorRewritesCount += count;
  }
}

export function recordPromptInjectionDetections(count: number): void {
  if (count > 0) {
    obs.injectionDetectionsCount += count;
  }
}

export function recordWaterfallAttempts(attempts: WaterfallAttempt[]): void {
  for (const a of attempts) {
    if (a.status === "skipped") continue;
    const key = `${a.tier}:${a.model}`;
    const entry = obs.waterfallTierStats[key] ?? { ok: 0, failed: 0 };
    if (a.status === "ok") {
      entry.ok += 1;
    } else if (a.status === "failed") {
      entry.failed += 1;
      entry.lastError = a.errorReason ? scrubSecretsAndBias(a.errorReason.slice(0, 180)) : "failed";
      logStructuredJson({
        level: "warn",
        event: "llm_waterfall_tier_failed",
        tier: a.tier,
        model: a.model,
        latencyMs: a.latencyMs,
        errorReason: entry.lastError,
      });
    }
    obs.waterfallTierStats[key] = entry;
  }
}

export function getObservabilitySnapshot(workerQueueDepth = 0) {
  const sortedLat = [...obs.latenciesMs].sort((a, b) => a - b);
  const upCount = obs.feedback.filter((f) => f.rating === "up").length;
  const downCount = obs.feedback.filter((f) => f.rating === "down").length;
  const totalFeedback = upCount + downCount;

  return {
    goldenSignals: {
      latency: {
        p50Ms: percentile(sortedLat, 50),
        p95Ms: percentile(sortedLat, 95),
        p99Ms: percentile(sortedLat, 99),
        samples: sortedLat.length,
      },
      traffic: {
        totalRequests: obs.totalRequests,
        requestsPerMinute: Number((obs.requestTimestamps.length / 5).toFixed(2)),
      },
      errors: {
        totalErrors: obs.totalErrors,
        errorRatePercent:
          obs.totalRequests > 0
            ? Number(((obs.totalErrors / obs.totalRequests) * 100).toFixed(2))
            : 0,
      },
      saturation: {
        inFlightRequests: obs.inFlightRequests,
        workerQueueDepth,
        heapUsedMb: Math.round(process.memoryUsage().heapUsed / (1024 * 1024)),
      },
    },
    modelRouting: obs.routingCounts,
    providerDistribution: obs.providerCounts,
    waterfallTierStats: obs.waterfallTierStats,
    safetyTelemetry: {
      blockedUngroundedIocs: obs.blockedUngroundedIocsCount,
      sensorRewrites: obs.sensorRewritesCount,
      promptInjectionDetections: obs.injectionDetectionsCount,
      promptInjectionTelemetryNote:
        "Regex injection matches are telemetry detections (not blocks); containment relies on OCR data delimiters and zero side-effect tools.",
    },
    evalFeedback: {
      thumbsUp: upCount,
      thumbsDown: downCount,
      approvalRatePercent:
        totalFeedback > 0 ? Math.round((upCount / totalFeedback) * 100) : null,
      regressionCandidates: obs.feedback.filter((f) => f.rating === "down").slice(0, 10),
    },
    recentTraces: obs.recentTraces.slice(0, 12),
  };
}

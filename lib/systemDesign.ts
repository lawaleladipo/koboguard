/**
 * KòbòGuard System Design Infrastructure ("System Design in 5 Pages"):
 * 1. Stateless app-tier helpers + SLA sizing metadata.
 * 2. CacheAsideStore: LRU eviction + ±15% TTL jitter + SingleFlight stampede coalescing + delete-on-write.
 * 3. ConsistentHashRing: 64 virtual nodes (~1/N key movement when scaling shards).
 * 4. TokenBucketRateLimiter: Burst + steady refill -> HTTP 429 + Retry-After header.
 * 5. CircuitBreaker + retryWithBackoffAndJitter + AsyncTaskQueue with Idempotency & Dead-Letter Queue (DLQ).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export class TransientUpstreamError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TransientUpstreamError";
  }
}

export class PermanentClientError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PermanentClientError";
  }
}

interface CacheEntry<T> {
  value: T;
  expiresAt: number;
}

export class CacheAsideStore<T = unknown> {
  private readonly store = new Map<string, CacheEntry<T>>();
  private readonly inflight = new Map<string, Promise<T>>();
  public hits = 0;
  public misses = 0;
  public deletesOnWrite = 0;
  public stampedesCoalesced = 0;

  constructor(
    public readonly maxEntries: number = 1024,
    private readonly jitterRatio: number = 0.15
  ) {}

  private jitteredTtlMs(ttlSeconds: number): number {
    const factor = 1 - this.jitterRatio + Math.random() * (2 * this.jitterRatio);
    return Math.max(1000, Math.round(ttlSeconds * 1000 * factor));
  }

  get(key: string): T | undefined {
    const entry = this.store.get(key);
    if (!entry) {
      this.misses += 1;
      return undefined;
    }
    if (Date.now() >= entry.expiresAt) {
      this.store.delete(key);
      this.misses += 1;
      return undefined;
    }
    // Refresh LRU order
    this.store.delete(key);
    this.store.set(key, entry);
    this.hits += 1;
    return entry.value;
  }

  set(key: string, value: T, ttlSeconds: number): void {
    if (this.store.has(key)) {
      this.store.delete(key);
    } else if (this.store.size >= this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      }
    }
    this.store.set(key, {
      value,
      expiresAt: Date.now() + this.jitteredTtlMs(ttlSeconds),
    });
  }

  /** Page 2 Rule: Delete cached key on write rather than updating in place to prevent race bugs. */
  delete(key: string): boolean {
    const existed = this.store.delete(key);
    if (existed) this.deletesOnWrite += 1;
    return existed;
  }

  deletePrefix(prefix: string): number {
    let removed = 0;
    for (const k of Array.from(this.store.keys())) {
      if (k.startsWith(prefix) && this.delete(k)) {
        removed += 1;
      }
    }
    return removed;
  }

  async getOrCompute(
    key: string,
    ttlSeconds: number,
    computeFn: () => Promise<T>
  ): Promise<{ value: T; cacheHit: boolean }> {
    const cached = this.get(key);
    if (cached !== undefined) {
      return { value: cached, cacheHit: true };
    }

    const existingPromise = this.inflight.get(key);
    if (existingPromise) {
      this.stampedesCoalesced += 1;
      const coalescedVal = await existingPromise;
      return { value: coalescedVal, cacheHit: true };
    }

    const p = (async () => {
      try {
        const fresh = await computeFn();
        this.set(key, fresh, ttlSeconds);
        return fresh;
      } finally {
        this.inflight.delete(key);
      }
    })();

    this.inflight.set(key, p);
    const value = await p;
    return { value, cacheHit: false };
  }

  get hitRate(): number {
    const total = this.hits + this.misses;
    return total > 0 ? Number((this.hits / total).toFixed(4)) : 0;
  }

  stats() {
    return {
      entries: this.store.size,
      maxEntries: this.maxEntries,
      hits: this.hits,
      misses: this.misses,
      hitRate: this.hitRate,
      deletesOnWrite: this.deletesOnWrite,
      stampedesCoalesced: this.stampedesCoalesced,
    };
  }
}

export class ConsistentHashRing {
  private readonly ring = new Map<number, string>();
  private sortedPositions: number[] = [];

  constructor(nodes: string[] = [], private readonly virtualNodes: number = 64) {
    for (const n of nodes) this.addNode(n);
  }

  private hash32(input: string): number {
    const buf = crypto.createHash("sha256").update(input).digest();
    return buf.readUInt32BE(0);
  }

  addNode(node: string): void {
    for (let i = 0; i < this.virtualNodes; i += 1) {
      const pos = this.hash32(`${node}#vn${i}`);
      this.ring.set(pos, node);
      this.sortedPositions.push(pos);
    }
    this.sortedPositions.sort((a, b) => a - b);
  }

  removeNode(node: string): void {
    for (let i = 0; i < this.virtualNodes; i += 1) {
      const pos = this.hash32(`${node}#vn${i}`);
      this.ring.delete(pos);
    }
    this.sortedPositions = Array.from(this.ring.keys()).sort((a, b) => a - b);
  }

  getNode(key: string): string | null {
    if (this.sortedPositions.length === 0) return null;
    const pos = this.hash32(key);
    let low = 0;
    let high = this.sortedPositions.length;
    while (low < high) {
      const mid = (low + high) >>> 1;
      if (this.sortedPositions[mid] < pos) low = mid + 1;
      else high = mid;
    }
    const idx = low === this.sortedPositions.length ? 0 : low;
    return this.ring.get(this.sortedPositions[idx]) ?? null;
  }
}

export class TokenBucketRateLimiter {
  private readonly buckets = new Map<string, { tokens: number; lastTs: number }>();
  public rejected429Count = 0;

  constructor(
    public readonly capacity: number = 25,
    public readonly refillPerSec: number = 2.0
  ) {}

  allow(actorKey: string, cost = 1): {
    allowed: boolean;
    remaining: number;
    retryAfterSeconds: number;
  } {
    const now = Date.now() / 1000;
    const prev = this.buckets.get(actorKey) ?? { tokens: this.capacity, lastTs: now };
    const elapsed = Math.max(0, now - prev.lastTs);
    const refilled = Math.min(this.capacity, prev.tokens + elapsed * this.refillPerSec);

    if (refilled >= cost) {
      const nextTokens = refilled - cost;
      this.buckets.set(actorKey, { tokens: nextTokens, lastTs: now });
      return { allowed: true, remaining: Math.floor(nextTokens), retryAfterSeconds: 0 };
    }

    this.buckets.set(actorKey, { tokens: refilled, lastTs: now });
    this.rejected429Count += 1;
    const retryAfterSeconds = Math.max(1, Math.ceil((cost - refilled) / this.refillPerSec));
    return { allowed: false, remaining: 0, retryAfterSeconds };
  }
}

export class CircuitBreaker {
  public state: "CLOSED" | "OPEN" | "HALF_OPEN" = "CLOSED";
  public consecutiveFailures = 0;
  public totalTrips = 0;
  private openedAtMs = 0;

  constructor(
    public readonly name: string,
    private readonly failureThreshold: number = 4,
    private readonly recoveryMs: number = 30_000
  ) {}

  allowRequest(): boolean {
    if (this.state === "CLOSED") return true;
    if (this.state === "OPEN") {
      if (Date.now() - this.openedAtMs >= this.recoveryMs) {
        this.state = "HALF_OPEN";
        return true;
      }
      return false;
    }
    return true;
  }

  recordSuccess(): void {
    this.consecutiveFailures = 0;
    this.state = "CLOSED";
  }

  recordFailure(): void {
    this.consecutiveFailures += 1;
    if (this.consecutiveFailures >= this.failureThreshold || this.state === "HALF_OPEN") {
      if (this.state !== "OPEN") this.totalTrips += 1;
      this.state = "OPEN";
      this.openedAtMs = Date.now();
    }
  }

  snapshot() {
    return {
      name: this.name,
      state: this.state,
      consecutiveFailures: this.consecutiveFailures,
      totalTrips: this.totalTrips,
    };
  }
}

export async function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label = "call"): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () => reject(new TransientUpstreamError(`${label} timed out after ${timeoutMs}ms`)),
      timeoutMs
    );
  });
  try {
    return await Promise.race([promise, timeoutPromise]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function retryWithBackoffAndJitter<T>(
  op: () => Promise<T>,
  options: {
    timeoutMs: number;
    maxAttempts?: number;
    baseDelayMs?: number;
    breaker?: CircuitBreaker;
    label?: string;
  }
): Promise<T> {
  const { timeoutMs, maxAttempts = 3, baseDelayMs = 400, breaker, label = "upstream" } = options;
  if (breaker && !breaker.allowRequest()) {
    throw new TransientUpstreamError(`Circuit breaker '${breaker.name}' is OPEN`);
  }

  let lastErr: unknown;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    try {
      const res = await withTimeout(op(), timeoutMs, label);
      breaker?.recordSuccess();
      return res;
    } catch (err: unknown) {
      if (err instanceof PermanentClientError) throw err;
      const status = (err as { status?: number; statusCode?: number })?.status ??
        (err as { statusCode?: number })?.statusCode;
      if (typeof status === "number" && status >= 400 && status < 500 && status !== 429) {
        throw new PermanentClientError(err instanceof Error ? err.message : String(err));
      }
      lastErr = err;
      breaker?.recordFailure();
      if (attempt + 1 >= maxAttempts || breaker?.state === "OPEN") break;
      const delay = baseDelayMs * 2 ** attempt + Math.floor(Math.random() * 220);
      await new Promise((r) => setTimeout(r, delay));
    }
  }

  throw new TransientUpstreamError(
    `${label} failed after retries: ${lastErr instanceof Error ? lastErr.message : String(lastErr)}`
  );
}

export interface DeadLetterItem {
  jobId: string;
  jobType: string;
  idempotencyKey: string;
  error: string;
  attempts: number;
  failedAt: string;
}

export class AsyncTaskQueue {
  private readonly completedKeys = new Set<string>();
  private readonly inflightKeys = new Set<string>();
  public readonly deadLetters: DeadLetterItem[] = [];
  public processedCount = 0;
  public deduplicatedCount = 0;
  public pendingDepth = 0;

  constructor(private readonly maxRetries: number = 3, private readonly baseDelayMs: number = 150) {}

  enqueue(job: {
    jobId: string;
    jobType: string;
    idempotencyKey: string;
    run: () => Promise<void>;
  }): boolean {
    if (this.completedKeys.has(job.idempotencyKey) || this.inflightKeys.has(job.idempotencyKey)) {
      this.deduplicatedCount += 1;
      return false;
    }

    this.inflightKeys.add(job.idempotencyKey);
    this.pendingDepth += 1;

    void (async () => {
      let attempts = 0;
      while (attempts < this.maxRetries) {
        attempts += 1;
        try {
          await job.run();
          this.completedKeys.add(job.idempotencyKey);
          this.processedCount += 1;
          this.inflightKeys.delete(job.idempotencyKey);
          this.pendingDepth = Math.max(0, this.pendingDepth - 1);
          return;
        } catch (err: unknown) {
          if (attempts >= this.maxRetries) {
            this.inflightKeys.delete(job.idempotencyKey);
            this.pendingDepth = Math.max(0, this.pendingDepth - 1);
            this.deadLetters.unshift({
              jobId: job.jobId,
              jobType: job.jobType,
              idempotencyKey: job.idempotencyKey,
              error: err instanceof Error ? err.message : String(err),
              attempts,
              failedAt: new Date().toISOString(),
            });
            if (this.deadLetters.length > 100) this.deadLetters.pop();
            return;
          }
          const delay = this.baseDelayMs * 2 ** (attempts - 1) + Math.floor(Math.random() * 80);
          await new Promise((r) => setTimeout(r, delay));
        }
      }
    })();

    return true;
  }

  stats() {
    return {
      queueDepth: this.pendingDepth,
      inFlight: this.inflightKeys.size,
      processedCount: this.processedCount,
      deduplicatedReplays: this.deduplicatedCount,
      deadLetterCount: this.deadLetters.length,
    };
  }
}

export class DailyProviderBudget {
  private dayBucket = new Date().toISOString().slice(0, 10);
  private counts: Record<string, number> = {};
  public blockedByBudgetCount = 0;
  private readonly storePath: string;

  constructor() {
    const dir = process.env.KOBOGUARD_DATA_DIR?.trim() || "/tmp";
    this.storePath = path.join(dir, "koboguard_daily_provider_budget.json");
    this.loadFromDisk();
  }

  private loadFromDisk(): void {
    try {
      if (!fs.existsSync(this.storePath)) return;
      const parsed = JSON.parse(fs.readFileSync(this.storePath, "utf-8")) as {
        dayBucket?: string;
        counts?: Record<string, number>;
        blockedByBudgetCount?: number;
      };
      const today = new Date().toISOString().slice(0, 10);
      if (parsed.dayBucket === today && parsed.counts && typeof parsed.counts === "object") {
        this.dayBucket = today;
        this.counts = { ...parsed.counts };
        this.blockedByBudgetCount = Number(parsed.blockedByBudgetCount ?? 0) || 0;
      }
    } catch {
      // Ignore corrupt or missing file
    }
  }

  private persistToDisk(): void {
    try {
      const dir = path.dirname(this.storePath);
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(
        this.storePath,
        JSON.stringify({
          dayBucket: this.dayBucket,
          counts: this.counts,
          blockedByBudgetCount: this.blockedByBudgetCount,
          updatedAt: new Date().toISOString(),
        }),
        "utf-8"
      );
    } catch {
      // Safe fallback on read-only fs
    }
  }

  /** Public alias used by the shared (Upstash) budget in lib/sharedQuota.ts. */
  capFor(provider: "gemini" | "openrouter" | "groq"): number {
    return this.getCap(provider);
  }

  private getCap(provider: "gemini" | "openrouter" | "groq"): number {
    const envMap: Record<typeof provider, string | undefined> = {
      gemini: process.env.KOBOGUARD_DAILY_GEMINI_CAP,
      openrouter: process.env.KOBOGUARD_DAILY_OPENROUTER_CAP,
      groq: process.env.KOBOGUARD_DAILY_GROQ_CAP,
    };
    const parsed = Number(envMap[provider] ?? "2000");
    return Number.isFinite(parsed) && parsed >= 1 ? parsed : 2000;
  }

  allow(provider: "gemini" | "openrouter" | "groq"): boolean {
    const today = new Date().toISOString().slice(0, 10);
    if (today !== this.dayBucket) {
      this.dayBucket = today;
      this.counts = {};
      this.blockedByBudgetCount = 0;
    }
    const used = this.counts[provider] ?? 0;
    const cap = this.getCap(provider);
    if (used >= cap) {
      this.blockedByBudgetCount += 1;
      this.persistToDisk();
      return false;
    }
    this.counts[provider] = used + 1;
    this.persistToDisk();
    return true;
  }

  snapshot() {
    return {
      dayBucket: this.dayBucket,
      used: { ...this.counts },
      caps: {
        gemini: this.getCap("gemini"),
        openrouter: this.getCap("openrouter"),
        groq: this.getCap("groq"),
      },
      blockedByBudgetCount: this.blockedByBudgetCount,
    };
  }
}

// Global singleton infrastructure across warm Next.js serverless invocations
const globalForInfra = globalThis as unknown as {
  koboCache?: CacheAsideStore<unknown>;
  koboTtsCache?: CacheAsideStore<string>;
  koboRateLimiter?: TokenBucketRateLimiter;
  koboTtsRateLimiter?: TokenBucketRateLimiter;
  koboTtsGlobalRateLimiter?: TokenBucketRateLimiter;
  koboFeedbackRateLimiter?: TokenBucketRateLimiter;
  koboFeedbackGlobalRateLimiter?: TokenBucketRateLimiter;
  koboDailyBudget?: DailyProviderBudget;
  koboGeminiBreaker?: CircuitBreaker;
  koboOpenRouterBreaker?: CircuitBreaker;
  koboGroqBreaker?: CircuitBreaker;
  koboTtsBreaker?: CircuitBreaker;
  koboRdapBreaker?: CircuitBreaker;
  koboWebIntelBreaker?: CircuitBreaker;
  koboQueue?: AsyncTaskQueue;
  koboHashRing?: ConsistentHashRing;
};

export const triageCache =
  globalForInfra.koboCache ?? (globalForInfra.koboCache = new CacheAsideStore(1024));
export const ttsAudioCache =
  globalForInfra.koboTtsCache ?? (globalForInfra.koboTtsCache = new CacheAsideStore<string>(512));
export const apiRateLimiter =
  globalForInfra.koboRateLimiter ?? (globalForInfra.koboRateLimiter = new TokenBucketRateLimiter(30, 2.5));
export const ttsRateLimiter =
  globalForInfra.koboTtsRateLimiter ??
  (globalForInfra.koboTtsRateLimiter = new TokenBucketRateLimiter(6, 6 / 60));
export const ttsGlobalRateLimiter =
  globalForInfra.koboTtsGlobalRateLimiter ??
  (globalForInfra.koboTtsGlobalRateLimiter = new TokenBucketRateLimiter(25, 25 / 60));
export const feedbackRateLimiter =
  globalForInfra.koboFeedbackRateLimiter ??
  (globalForInfra.koboFeedbackRateLimiter = new TokenBucketRateLimiter(5, 5 / 600));
export const feedbackGlobalRateLimiter =
  globalForInfra.koboFeedbackGlobalRateLimiter ??
  (globalForInfra.koboFeedbackGlobalRateLimiter = new TokenBucketRateLimiter(30, 30 / 600));
export const dailyProviderBudget =
  globalForInfra.koboDailyBudget ?? (globalForInfra.koboDailyBudget = new DailyProviderBudget());
export const geminiBreaker =
  globalForInfra.koboGeminiBreaker ??
  (globalForInfra.koboGeminiBreaker = new CircuitBreaker("gemini-api", 2, 60_000));
export const openRouterBreaker =
  globalForInfra.koboOpenRouterBreaker ??
  (globalForInfra.koboOpenRouterBreaker = new CircuitBreaker("openrouter-api", 6, 15_000));
export const groqBreaker =
  globalForInfra.koboGroqBreaker ??
  (globalForInfra.koboGroqBreaker = new CircuitBreaker("groq-api", 6, 15_000));
export const ttsBreaker =
  globalForInfra.koboTtsBreaker ?? (globalForInfra.koboTtsBreaker = new CircuitBreaker("gemini-tts", 4, 30_000));
export const rdapBreaker =
  globalForInfra.koboRdapBreaker ?? (globalForInfra.koboRdapBreaker = new CircuitBreaker("passive-rdap", 4, 30_000));
export const webIntelBreaker =
  globalForInfra.koboWebIntelBreaker ??
  (globalForInfra.koboWebIntelBreaker = new CircuitBreaker("live-web-intel", 5, 20_000));
export const backgroundQueue =
  globalForInfra.koboQueue ?? (globalForInfra.koboQueue = new AsyncTaskQueue(3, 150));
export const shardRing =
  globalForInfra.koboHashRing ??
  (globalForInfra.koboHashRing = new ConsistentHashRing([
    "lagos-edge-1",
    "lagos-edge-2",
    "abuja-edge-1",
    "vercel-fra1",
  ]));

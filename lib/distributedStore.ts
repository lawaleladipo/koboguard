/**
 * Multi-Instance Backing Store Adapter (`lib/distributedStore.ts`):
 * Connects KòbòGuard horizontally scaled instances (e.g. ports `3005` & `3006` or serverless workers)
 * to shared `eu-west-1` (Ireland) infrastructure:
 *   1. Upstash Redis REST Pipeline (`UPSTASH_REDIS_REST_URL` + `UPSTASH_REDIS_REST_TOKEN`):
 *      - Shared fixed/sliding-window rate limits (`koboguard:rl:*`, including the `10 / 10 min`
 *        phone & NUBAN anti-oracle lookup cap across instances and restarts).
 *      - Shared daily LLM provider call budgets (`koboguard:budget:*`).
 *      - Shared server-issued `case_id` TTL records (`koboguard:case:*`, 30-min TTL) so `/api/tts`
 *        and `/api/reputation-report` work across round-robin instances.
 *      - Shared keyed-HMAC reputation records (`koboguard:rep:v1:*`, 30-day TTL).
 *   2. Supabase PostgreSQL (`NEXT_PUBLIC_SUPABASE_URL` / `SUPABASE_URL` + `SUPABASE_SERVICE_ROLE_KEY`):
 *      - Durable `public.triage_events` telemetry rows.
 *      - Durable `public.cti_indicators` keyed-HMAC sightings via atomic `public.upsert_cti_indicator` RPC.
 *
 * Isolation note: Automatically disabled inside offline Vitest runs (`process.env.VITEST`) unless
 * `KOBOGUARD_TEST_LIVE_DISTRIBUTED=true` is explicitly set, keeping unit tests deterministic and offline-safe.
 */

import { CircuitBreaker, withTimeout } from "@/lib/systemDesign";

export type SupabaseIndicatorType =
  | "url"
  | "phone_number"
  | "bank_account"
  | "ussd_forwarding_target"
  | "apk_or_handle";

export interface SupabaseTriageEventRow {
  id: string;
  channel: "web" | "telegram" | "api";
  mode: string;
  verdict: string;
  confidence_score: number;
  tactic_tag: string;
  target_language: string;
  created_at: string;
}

export interface SupabaseCtiIndicatorRow {
  id: string;
  indicator_type: SupabaseIndicatorType;
  indicator_digest: string;
  latest_tactic: string;
  sighting_count: number;
  first_seen_at: string;
  last_seen_at: string;
  status: string;
}

const redisBreaker = new CircuitBreaker("upstash-redis", 5, 15_000);
const supabaseBreaker = new CircuitBreaker("supabase-postgres", 5, 15_000);

function isLiveBackingAllowed(): boolean {
  if (process.env.VITEST && process.env.KOBOGUARD_TEST_LIVE_DISTRIBUTED !== "true") {
    return false;
  }
  return true;
}

export function getUpstashConfig(): { url: string; token: string } | null {
  if (!isLiveBackingAllowed()) return null;
  const url = (process.env.UPSTASH_REDIS_REST_URL ?? "").trim().replace(/\/+$/, "");
  const token = (process.env.UPSTASH_REDIS_REST_TOKEN ?? "").trim();
  if (!url || !token) return null;
  return { url, token };
}

export function getSupabaseConfig(): { url: string; serviceKey: string } | null {
  if (!isLiveBackingAllowed()) return null;
  const url = (
    process.env.SUPABASE_URL ??
    process.env.NEXT_PUBLIC_SUPABASE_URL ??
    ""
  )
    .trim()
    .replace(/\/+$/, "");
  const serviceKey = (process.env.SUPABASE_SERVICE_ROLE_KEY ?? "").trim();
  if (!url || !serviceKey) return null;
  return { url, serviceKey };
}

export async function runUpstashPipeline(
  commands: Array<Array<string | number>>,
  timeoutMs = 1_500
): Promise<Array<{ result?: unknown; error?: string }> | null> {
  const cfg = getUpstashConfig();
  if (!cfg || !redisBreaker.allowRequest()) return null;
  try {
    const res = await withTimeout(
      fetch(`${cfg.url}/pipeline`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${cfg.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(commands),
        cache: "no-store",
      }),
      timeoutMs,
      "upstash-pipeline"
    );
    if (!res.ok) {
      redisBreaker.recordFailure();
      return null;
    }
    const parsed = (await res.json()) as Array<{ result?: unknown; error?: string }>;
    redisBreaker.recordSuccess();
    return Array.isArray(parsed) ? parsed : null;
  } catch {
    redisBreaker.recordFailure();
    return null;
  }
}

/**
 * Atomic Shared Window Rate Limiter in Upstash Redis (`INCR` + `EXPIRE NX` + `TTL`).
 * Returns `null` when Upstash is unconfigured or temporarily unreachable so callers fall back
 * cleanly to in-memory `TokenBucketRateLimiter`.
 */
export async function checkUpstashWindowRateLimit(params: {
  scope: string;
  actorKey: string;
  maxRequests: number;
  windowSeconds: number;
}): Promise<{
  allowed: boolean;
  count: number;
  remaining: number;
  retryAfterSeconds: number;
} | null> {
  const redisKey = `koboguard:rl:${params.scope}:${params.actorKey}`;
  const out = await runUpstashPipeline([
    ["INCR", redisKey],
    ["EXPIRE", redisKey, params.windowSeconds, "NX"],
    ["TTL", redisKey],
  ]);
  if (!out || out.length < 3 || out[0]?.error) return null;

  const count = Number(out[0]?.result ?? 0);
  const rawTtl = Number(out[2]?.result ?? params.windowSeconds);
  const retryAfterSeconds = rawTtl > 0 ? rawTtl : params.windowSeconds;

  // Defensive repair if key somehow lacked an expiry (`TTL === -1`)
  if (rawTtl === -1) {
    void runUpstashPipeline([["EXPIRE", redisKey, params.windowSeconds]]);
  }

  const allowed = count <= params.maxRequests;
  return {
    allowed,
    count,
    remaining: Math.max(0, params.maxRequests - count),
    retryAfterSeconds: allowed ? 0 : retryAfterSeconds,
  };
}

export async function setUpstashJson(
  key: string,
  value: unknown,
  ttlSeconds: number
): Promise<boolean> {
  const out = await runUpstashPipeline([
    ["SET", key, JSON.stringify(value), "EX", Math.max(1, Math.floor(ttlSeconds))],
  ]);
  return Boolean(out && out[0]?.result === "OK");
}

export async function getUpstashJson<T>(key: string): Promise<T | null> {
  const out = await runUpstashPipeline([["GET", key]]);
  const raw = out?.[0]?.result;
  if (typeof raw !== "string" || !raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export async function getMultipleUpstashJson<T>(keys: string[]): Promise<Record<string, T>> {
  const result: Record<string, T> = {};
  if (keys.length === 0) return result;
  const out = await runUpstashPipeline([["MGET", ...keys]]);
  const arr = out?.[0]?.result;
  if (!Array.isArray(arr)) return result;
  for (let i = 0; i < keys.length; i += 1) {
    const raw = arr[i];
    if (typeof raw === "string" && raw) {
      try {
        result[keys[i]] = JSON.parse(raw) as T;
      } catch {
        // ignore malformed entry
      }
    }
  }
  return result;
}

export function mapToSupabaseIndicatorType(
  iocType: string
): SupabaseIndicatorType {
  switch (iocType) {
    case "phone":
    case "phone_number":
      return "phone_number";
    case "bank_account":
      return "bank_account";
    case "ussd_target":
    case "ussd_forwarding_target":
      return "ussd_forwarding_target";
    case "apk_or_handle":
      return "apk_or_handle";
    default:
      return "url";
  }
}

function buildSupabaseHeaders(serviceKey: string, extra?: Record<string, string>): Record<string, string> {
  return {
    apikey: serviceKey,
    Authorization: `Bearer ${serviceKey}`,
    "Content-Type": "application/json",
    ...(extra ?? {}),
  };
}

export async function insertSupabaseTriageEvent(params: {
  channel: "web" | "telegram" | "internet_autofill" | "api";
  mode: string;
  verdict: string;
  confidenceScore: number;
  tacticTag: string;
  targetLanguage: string;
}): Promise<boolean> {
  const cfg = getSupabaseConfig();
  if (!cfg || !supabaseBreaker.allowRequest()) return false;

  const safeChannel: "web" | "telegram" | "api" =
    params.channel === "telegram"
      ? "telegram"
      : params.channel === "web"
      ? "web"
      : "api";

  const allowedModes = new Set([
    "PHISHING_TRIAGE",
    "ACCOUNT_HIJACK_RESCUE",
    "ACCOUNT_HARDENING",
  ]);
  const safeMode = allowedModes.has(params.mode) ? params.mode : "PHISHING_TRIAGE";

  const allowedVerdicts = new Set([
    "SCAM_DETECTED",
    "ACTIVE_HIJACK",
    "SUSPICIOUS",
    "NO_RED_FLAGS",
    "CHECK_INCOMPLETE",
    "GUIDANCE",
  ]);
  const safeVerdict = allowedVerdicts.has(params.verdict) ? params.verdict : "SUSPICIOUS";

  try {
    const res = await withTimeout(
      fetch(`${cfg.url}/rest/v1/triage_events`, {
        method: "POST",
        headers: buildSupabaseHeaders(cfg.serviceKey, { Prefer: "return=minimal" }),
        body: JSON.stringify({
          channel: safeChannel,
          mode: safeMode,
          verdict: safeVerdict,
          confidence_score: Math.max(0, Math.min(100, Math.round(params.confidenceScore))),
          tactic_tag: (params.tacticTag || "Triage").slice(0, 160),
          target_language: (params.targetLanguage || "English").slice(0, 32),
        }),
        cache: "no-store",
      }),
      2_000,
      "supabase-insert-triage-event"
    );
    if (!res.ok) {
      supabaseBreaker.recordFailure();
      return false;
    }
    supabaseBreaker.recordSuccess();
    return true;
  } catch {
    supabaseBreaker.recordFailure();
    return false;
  }
}

/** Appends one analyst decision to the durable `public.cti_analyst_audit_log` (digest only, never raw values). */
export async function insertSupabaseAuditEntry(params: {
  id: string;
  analyst: string;
  action: string;
  indicatorType: string;
  indicatorDigest: string;
  createdAt: string;
}): Promise<boolean> {
  const cfg = getSupabaseConfig();
  if (!cfg || !supabaseBreaker.allowRequest()) return false;
  if (!/^[a-f0-9]{64}$/i.test(params.indicatorDigest)) return false;
  try {
    const res = await withTimeout(
      fetch(`${cfg.url}/rest/v1/cti_analyst_audit_log`, {
        method: "POST",
        headers: buildSupabaseHeaders(cfg.serviceKey, { Prefer: "return=minimal" }),
        body: JSON.stringify({
          id: params.id.slice(0, 64),
          analyst: params.analyst.slice(0, 254),
          action: params.action,
          indicator_type: params.indicatorType.slice(0, 32),
          indicator_digest: params.indicatorDigest.toLowerCase(),
          created_at: params.createdAt,
        }),
        cache: "no-store",
      }),
      2_000,
      "supabase-insert-audit-entry"
    );
    if (!res.ok) {
      supabaseBreaker.recordFailure();
      return false;
    }
    supabaseBreaker.recordSuccess();
    return true;
  } catch {
    supabaseBreaker.recordFailure();
    return false;
  }
}

export async function upsertSupabaseCtiIndicator(params: {
  indicatorType: string;
  indicatorDigest: string;
  latestTactic: string;
}): Promise<boolean> {
  const cfg = getSupabaseConfig();
  if (!cfg || !supabaseBreaker.allowRequest()) return false;
  if (!/^[a-f0-9]{64}$/i.test(params.indicatorDigest)) return false;

  const p_type = mapToSupabaseIndicatorType(params.indicatorType);
  try {
    const res = await withTimeout(
      fetch(`${cfg.url}/rest/v1/rpc/upsert_cti_indicator`, {
        method: "POST",
        headers: buildSupabaseHeaders(cfg.serviceKey),
        body: JSON.stringify({
          p_type,
          p_digest: params.indicatorDigest.toLowerCase(),
          p_tactic: (params.latestTactic || "Suspicious Indicator").slice(0, 160),
        }),
        cache: "no-store",
      }),
      2_000,
      "supabase-upsert-cti-indicator"
    );
    if (!res.ok) {
      supabaseBreaker.recordFailure();
      return false;
    }
    supabaseBreaker.recordSuccess();
    return true;
  } catch {
    supabaseBreaker.recordFailure();
    return false;
  }
}

export async function fetchSupabaseIndicatorByDigest(
  indicatorDigest: string
): Promise<SupabaseCtiIndicatorRow | null> {
  const cfg = getSupabaseConfig();
  if (!cfg || !supabaseBreaker.allowRequest()) return null;
  if (!/^[a-f0-9]{64}$/i.test(indicatorDigest)) return null;
  try {
    const res = await withTimeout(
      fetch(
        `${cfg.url}/rest/v1/cti_indicators?indicator_digest=eq.${indicatorDigest.toLowerCase()}&limit=1`,
        {
          headers: buildSupabaseHeaders(cfg.serviceKey),
          cache: "no-store",
        }
      ),
      1_500,
      "supabase-get-indicator"
    );
    if (!res.ok) return null;
    const rows = (await res.json()) as SupabaseCtiIndicatorRow[];
    return Array.isArray(rows) && rows.length > 0 ? rows[0] : null;
  } catch {
    return null;
  }
}

export async function fetchSupabaseCtiSnapshot(limit = 40): Promise<{
  connected: boolean;
  triageEventsTotal: number;
  ctiIndicatorsTotal: number;
  recentEvents: SupabaseTriageEventRow[];
  recentIndicators: SupabaseCtiIndicatorRow[];
}> {
  const cfg = getSupabaseConfig();
  if (!cfg || !supabaseBreaker.allowRequest()) {
    return {
      connected: false,
      triageEventsTotal: 0,
      ctiIndicatorsTotal: 0,
      recentEvents: [],
      recentIndicators: [],
    };
  }

  const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
  try {
    const [evRes, indRes] = await Promise.all([
      withTimeout(
        fetch(
          `${cfg.url}/rest/v1/triage_events?select=*&order=created_at.desc&limit=${safeLimit}`,
          {
            headers: buildSupabaseHeaders(cfg.serviceKey, { Prefer: "count=exact" }),
            cache: "no-store",
          }
        ),
        2_200,
        "supabase-list-events"
      ),
      withTimeout(
        fetch(
          `${cfg.url}/rest/v1/cti_indicators?select=*&order=last_seen_at.desc&limit=${safeLimit}`,
          {
            headers: buildSupabaseHeaders(cfg.serviceKey, { Prefer: "count=exact" }),
            cache: "no-store",
          }
        ),
        2_200,
        "supabase-list-indicators"
      ),
    ]);

    if (!evRes.ok || !indRes.ok) {
      supabaseBreaker.recordFailure();
      return {
        connected: false,
        triageEventsTotal: 0,
        ctiIndicatorsTotal: 0,
        recentEvents: [],
        recentIndicators: [],
      };
    }

    supabaseBreaker.recordSuccess();
    const parseTotal = (r: Response, fallbackLen: number): number => {
      const cr = r.headers.get("content-range") || "";
      const m = cr.match(/\/(\d+)$/);
      return m ? Number(m[1]) : fallbackLen;
    };

    const recentEvents = (await evRes.json()) as SupabaseTriageEventRow[];
    const recentIndicators = (await indRes.json()) as SupabaseCtiIndicatorRow[];

    return {
      connected: true,
      triageEventsTotal: parseTotal(evRes, recentEvents.length),
      ctiIndicatorsTotal: parseTotal(indRes, recentIndicators.length),
      recentEvents: Array.isArray(recentEvents) ? recentEvents : [],
      recentIndicators: Array.isArray(recentIndicators) ? recentIndicators : [],
    };
  } catch {
    supabaseBreaker.recordFailure();
    return {
      connected: false,
      triageEventsTotal: 0,
      ctiIndicatorsTotal: 0,
      recentEvents: [],
      recentIndicators: [],
    };
  }
}

export async function checkDistributedStoresHealth(): Promise<{
  redis: { configured: boolean; connected: boolean; latencyMs: number | null; breaker: string };
  supabase: {
    configured: boolean;
    connected: boolean;
    latencyMs: number | null;
    triageEventsCount: number | null;
    ctiIndicatorsCount: number | null;
    breaker: string;
  };
}> {
  const redisCfg = getUpstashConfig();
  const supaCfg = getSupabaseConfig();

  let redisConnected = false;
  let redisLatencyMs: number | null = null;
  if (redisCfg) {
    const t0 = Date.now();
    const pong = await runUpstashPipeline([["PING"]], 1_500);
    if (pong?.[0]?.result === "PONG") {
      redisConnected = true;
      redisLatencyMs = Date.now() - t0;
    }
  }

  let supaConnected = false;
  let supaLatencyMs: number | null = null;
  let triageEventsCount: number | null = null;
  let ctiIndicatorsCount: number | null = null;
  if (supaCfg) {
    const t0 = Date.now();
    const snap = await fetchSupabaseCtiSnapshot(1);
    if (snap.connected) {
      supaConnected = true;
      supaLatencyMs = Date.now() - t0;
      triageEventsCount = snap.triageEventsTotal;
      ctiIndicatorsCount = snap.ctiIndicatorsTotal;
    }
  }

  return {
    redis: {
      configured: Boolean(redisCfg),
      connected: redisConnected,
      latencyMs: redisLatencyMs,
      breaker: redisBreaker.state,
    },
    supabase: {
      configured: Boolean(supaCfg),
      connected: supaConnected,
      latencyMs: supaLatencyMs,
      triageEventsCount,
      ctiIndicatorsCount,
      breaker: supabaseBreaker.state,
    },
  };
}

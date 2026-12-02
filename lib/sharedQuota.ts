/**
 * Shared AI budgets and per-client daily quotas (docs/LAUNCH_PLAN.md, item 9).
 *
 * Before: `DailyProviderBudget` was one counter per process (memory + a /tmp file), and there was
 * no per-client limit beyond 35 scans/min. One anonymous client sending varied messages (which
 * defeats the triage cache) could use up every provider's daily cap for everyone, after which all
 * users got the basic local fallback.
 *
 * Now:
 *  - Provider budgets are counted in Upstash (`koboguard:budget:{provider}:{UTC day}`), so they
 *    hold across restarts and instances. The local counter is only a fallback while Upstash is
 *    briefly unreachable (production boot already requires Upstash to be configured).
 *  - Each client gets a daily scan quota (`KOBOGUARD_DAILY_SCANS_PER_CLIENT`, default 60): far
 *    above what a real person checking suspicious messages needs, far below "drain the budget".
 */

import { runUpstashPipeline } from "@/lib/distributedStore";
import { dailyProviderBudget } from "@/lib/systemDesign";

export type AiProvider = "gemini" | "openrouter" | "groq";

function utcDay(now = new Date()): string {
  return now.toISOString().slice(0, 10);
}

function secondsUntilUtcMidnight(now = new Date()): number {
  const next = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1);
  return Math.max(1, Math.ceil((next - now.getTime()) / 1000));
}

/** Atomically INCRs a day-scoped Upstash counter. Returns the new count, or null if Upstash is unavailable. */
async function incrementDailyCounter(key: string): Promise<number | null> {
  const out = await runUpstashPipeline([
    ["INCR", key],
    // 2 days: survives clock skew between instances; the day is part of the key anyway.
    ["EXPIRE", key, 172_800, "NX"],
  ]);
  if (!out || out[0]?.error) return null;
  const n = Number(out[0]?.result);
  return Number.isFinite(n) ? n : null;
}

/** Shared replacement for `dailyProviderBudget.allow(provider)`. */
export async function allowProviderCall(provider: AiProvider): Promise<boolean> {
  const count = await incrementDailyCounter(`koboguard:budget:${provider}:${utcDay()}`);
  if (count === null) return dailyProviderBudget.allow(provider);
  const allowed = count <= dailyProviderBudget.capFor(provider);
  if (!allowed) dailyProviderBudget.blockedByBudgetCount += 1;
  return allowed;
}

export function dailyScanQuotaPerClient(): number {
  const n = Number(process.env.KOBOGUARD_DAILY_SCANS_PER_CLIENT ?? "60");
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : 60;
}

// Fallback while Upstash is unreachable: per-process, per-day counts.
const localScanCounts = new Map<string, number>();
let localScanDay = utcDay();

export interface DailyQuotaResult {
  allowed: boolean;
  used: number;
  limit: number;
  retryAfterSeconds: number;
}

/**
 * Counts one scan against `clientKey`'s daily quota. `clientKey` must be a trusted identity
 * (`getClientRateLimitKey(req)` for web, `tg:{userId}` for Telegram).
 */
export async function consumeDailyScanQuota(clientKey: string): Promise<DailyQuotaResult> {
  const limit = dailyScanQuotaPerClient();
  const day = utcDay();
  let used = await incrementDailyCounter(`koboguard:quota:scan:${day}:${clientKey}`);
  if (used === null) {
    if (day !== localScanDay) {
      localScanCounts.clear();
      localScanDay = day;
    }
    used = (localScanCounts.get(clientKey) ?? 0) + 1;
    localScanCounts.set(clientKey, used);
  }
  const allowed = used <= limit;
  return { allowed, used, limit, retryAfterSeconds: allowed ? 0 : secondsUntilUtcMidnight() };
}

export const DAILY_QUOTA_MESSAGE = {
  English:
    "You've reached today's limit for checks. If you're worried about a message right now, don't send money or codes — call your bank on the number on the back of your card.",
  Pidgin:
    "You don reach today limit for check. If one message dey worry you now, no send money or code — call your bank with the number wey dey back of your card.",
} as const;

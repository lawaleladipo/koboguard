/**
 * Cookie-Free, NDPA-Safe First-Party Visitor Analytics (`lib/visitorAnalytics.ts`):
 * - Counts Unique Visitors (Today, Last 7 Days, Last 30 Days) via Redis HyperLogLog (`PFADD` / `PFCOUNT`)
 *   and Page Views (Today, Last 7 Days, All-Time) in Upstash Redis (`eu-west-1`).
 * - Never stores cookies or raw IP addresses: each visitor key is hashed with a server-secret HMAC
 *   (`visit-v1|{actorKey}`) truncated to 16 hex characters and inserted into probabilistic HyperLogLog
 *   registers (`PFADD`), with every daily key expiring automatically after 35 days.
 * - Falls back cleanly to in-memory counters during local development or offline unit tests.
 */

import crypto from "node:crypto";
import { runUpstashPipeline } from "@/lib/distributedStore";

export interface DailyVisitPoint {
  date: string;
  uniqueVisitors: number;
  pageViews: number;
}

export interface VisitorStatsSnapshot {
  source: "upstash_redis" | "in_memory_fallback";
  todayUtc: string;
  uniqueVisitorsToday: number;
  uniqueVisitors7d: number;
  uniqueVisitors30d: number;
  pageViewsToday: number;
  pageViews7d: number;
  totalPageViewsAllTime: number;
  topPagesToday: Record<string, number>;
  last7Days: DailyVisitPoint[];
}

const RETENTION_SECONDS = 35 * 86_400;
const ALLOWED_PUBLIC_PATHS = new Set(["/", "/privacy", "/terms"]);

interface LocalDayRecord {
  visitors: Set<string>;
  pageViews: number;
  pages: Record<string, number>;
}

interface LocalVisitorState {
  totalPageViews: number;
  byDay: Map<string, LocalDayRecord>;
}

const globalVisitors = globalThis as unknown as { koboVisitorState?: LocalVisitorState };
const localState: LocalVisitorState =
  globalVisitors.koboVisitorState ??
  (globalVisitors.koboVisitorState = {
    totalPageViews: 0,
    byDay: new Map(),
  });

function utcDateOffset(daysAgo: number, base = new Date()): string {
  const d = new Date(Date.UTC(base.getUTCFullYear(), base.getUTCMonth(), base.getUTCDate() - daysAgo));
  return d.toISOString().slice(0, 10);
}

export function normalizeVisitedPath(rawPath: unknown): string {
  if (typeof rawPath !== "string" || !rawPath.trim()) return "/";
  const clean = rawPath.trim().split("?")[0].split("#")[0].replace(/\/+$/, "") || "/";
  return ALLOWED_PUBLIC_PATHS.has(clean) ? clean : "/other";
}

export function computeVisitorSketchToken(actorKey: string): string {
  const secret =
    (process.env.KOBOGUARD_IOC_HASH_SALT ?? "").trim() || "koboguard-dev-visitor-salt-v1";
  return crypto
    .createHmac("sha256", secret)
    .update(`visit-v1|${actorKey}`)
    .digest("hex")
    .slice(0, 16);
}

export function isAutomatedCrawlerUserAgent(ua: string | null | undefined): boolean {
  if (!ua) return false;
  return /\b(?:bot|crawler|spider|slurp|WhatsApp|facebookexternalhit|Facebot|Twitterbot|LinkedInBot|Slackbot|TelegramBot|Discordbot|HeadlessChrome|Lighthouse|Google-InspectionTool|UptimeRobot|Pingdom)\b/i.test(
    ua
  );
}

export async function recordPageVisit(params: {
  actorKey: string;
  path?: unknown;
  now?: Date;
}): Promise<void> {
  const day = utcDateOffset(0, params.now);
  const cleanPath = normalizeVisitedPath(params.path);
  const visitorHash = computeVisitorSketchToken(params.actorKey);

  // Always update in-memory state first so local dev and offline tests stay accurate
  localState.totalPageViews += 1;
  let dayRec = localState.byDay.get(day);
  if (!dayRec) {
    dayRec = { visitors: new Set(), pageViews: 0, pages: {} };
    localState.byDay.set(day, dayRec);
    if (localState.byDay.size > 45) {
      const oldest = localState.byDay.keys().next().value;
      if (oldest) localState.byDay.delete(oldest);
    }
  }
  dayRec.pageViews += 1;
  dayRec.visitors.add(visitorHash);
  dayRec.pages[cleanPath] = (dayRec.pages[cleanPath] ?? 0) + 1;

  const pvKey = `koboguard:visits:pv:${day}`;
  const uvKey = `koboguard:visits:uv:${day}`;
  const pagesKey = `koboguard:visits:pages:${day}`;

  await runUpstashPipeline([
    ["INCR", "koboguard:visits:total_pv"],
    ["INCR", pvKey],
    ["EXPIRE", pvKey, RETENTION_SECONDS, "NX"],
    ["PFADD", uvKey, visitorHash],
    ["EXPIRE", uvKey, RETENTION_SECONDS, "NX"],
    ["HINCRBY", pagesKey, cleanPath, 1],
    ["EXPIRE", pagesKey, RETENTION_SECONDS, "NX"],
  ]);
}

function parseRedisHashPairs(raw: unknown): Record<string, number> {
  const out: Record<string, number> = {};
  if (!Array.isArray(raw)) return out;
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const k = String(raw[i] ?? "");
    const v = Number(raw[i + 1] ?? 0);
    if (k && Number.isFinite(v)) out[k] = v;
  }
  return out;
}

export async function getVisitorStatsSnapshot(now = new Date()): Promise<VisitorStatsSnapshot> {
  const days7 = Array.from({ length: 7 }, (_, i) => utcDateOffset(i, now));
  const days30 = Array.from({ length: 30 }, (_, i) => utcDateOffset(i, now));
  const today = days7[0];

  const commands: Array<Array<string | number>> = [
    ["GET", "koboguard:visits:total_pv"],
    ["PFCOUNT", ...days7.map((d) => `koboguard:visits:uv:${d}`)],
    ["PFCOUNT", ...days30.map((d) => `koboguard:visits:uv:${d}`)],
    ["HGETALL", `koboguard:visits:pages:${today}`],
  ];
  for (const d of days7) {
    commands.push(["PFCOUNT", `koboguard:visits:uv:${d}`]);
    commands.push(["GET", `koboguard:visits:pv:${d}`]);
  }

  const res = await runUpstashPipeline(commands);
  if (res && res.length >= 4 + days7.length * 2 && !res[0]?.error) {
    const totalAllTime = Number(res[0]?.result ?? 0) || 0;
    const uv7d = Number(res[1]?.result ?? 0) || 0;
    const uv30d = Number(res[2]?.result ?? 0) || 0;
    const topPagesToday = parseRedisHashPairs(res[3]?.result);

    const last7Days: DailyVisitPoint[] = [];
    let pv7d = 0;
    for (let i = 0; i < days7.length; i += 1) {
      const baseIdx = 4 + i * 2;
      const uv = Number(res[baseIdx]?.result ?? 0) || 0;
      const pv = Number(res[baseIdx + 1]?.result ?? 0) || 0;
      pv7d += pv;
      last7Days.push({
        date: days7[i],
        uniqueVisitors: uv,
        pageViews: pv,
      });
    }

    const todayPoint = last7Days[0];
    const chronologicalLast7 = [...last7Days].reverse();

    return {
      source: "upstash_redis",
      todayUtc: today,
      uniqueVisitorsToday: todayPoint?.uniqueVisitors ?? 0,
      uniqueVisitors7d: uv7d,
      uniqueVisitors30d: uv30d,
      pageViewsToday: todayPoint?.pageViews ?? 0,
      pageViews7d: pv7d,
      totalPageViewsAllTime: Math.max(totalAllTime, pv7d),
      topPagesToday,
      last7Days: chronologicalLast7,
    };
  }

  // Fallback to local process counters
  const union7 = new Set<string>();
  const union30 = new Set<string>();
  let pv7dLocal = 0;

  for (const d of days30) {
    const rec = localState.byDay.get(d);
    if (!rec) continue;
    for (const v of rec.visitors) union30.add(v);
  }

  const last7Local: DailyVisitPoint[] = [];
  for (const d of days7) {
    const rec = localState.byDay.get(d);
    const uv = rec ? rec.visitors.size : 0;
    const pv = rec ? rec.pageViews : 0;
    pv7dLocal += pv;
    if (rec) {
      for (const v of rec.visitors) union7.add(v);
    }
    last7Local.push({
      date: d,
      uniqueVisitors: uv,
      pageViews: pv,
    });
  }

  const todayRec = localState.byDay.get(today);
  return {
    source: "in_memory_fallback",
    todayUtc: today,
    uniqueVisitorsToday: todayRec ? todayRec.visitors.size : 0,
    uniqueVisitors7d: union7.size,
    uniqueVisitors30d: union30.size,
    pageViewsToday: todayRec ? todayRec.pageViews : 0,
    pageViews7d: pv7dLocal,
    totalPageViewsAllTime: localState.totalPageViews,
    topPagesToday: todayRec ? { ...todayRec.pages } : {},
    last7Days: last7Local.reverse(),
  };
}

export function clearVisitorStatsForTesting(): void {
  localState.totalPageViews = 0;
  localState.byDay.clear();
}

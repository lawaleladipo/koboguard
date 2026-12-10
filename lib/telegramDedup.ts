/**
 * Telegram webhook de-duplication (docs/LAUNCH_PLAN.md, item 25).
 *
 * Telegram re-delivers an update if it doesn't get a quick 2xx. The webhook used to run the whole
 * triage (OCR + AI, sometimes 30s+) before answering, and only the polling path de-duplicated , 
 * so slow checks were re-delivered and users got duplicate scans and replies (and burned AI quota).
 *
 * `claimTelegramUpdate` returns true exactly once per update_id: atomically via Upstash
 * (`SET NX`, 24h) across instances, or via a bounded in-memory set if Upstash is briefly down.
 */

import { runUpstashPipeline } from "@/lib/distributedStore";

const LOCAL_MAX = 5_000;
const localSeen = new Set<number>();

function claimLocally(updateId: number): boolean {
  if (localSeen.has(updateId)) return false;
  localSeen.add(updateId);
  if (localSeen.size > LOCAL_MAX) {
    const oldest = localSeen.values().next().value;
    if (oldest !== undefined) localSeen.delete(oldest);
  }
  return true;
}

export async function claimTelegramUpdate(updateId: unknown): Promise<boolean> {
  if (typeof updateId !== "number" || !Number.isFinite(updateId)) return true; // can't dedupe; process
  const out = await runUpstashPipeline([
    ["SET", `koboguard:tg:update:${updateId}`, "1", "EX", 86_400, "NX"],
  ]);
  if (out && !out[0]?.error) {
    const fresh = out[0]?.result === "OK";
    if (fresh) claimLocally(updateId);
    return fresh;
  }
  return claimLocally(updateId);
}

export function resetTelegramDedupForTesting(): void {
  localSeen.clear();
}

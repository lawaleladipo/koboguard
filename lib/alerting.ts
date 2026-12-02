/**
 * Minimal error alerting with no new dependency (docs/LAUNCH_PLAN.md, item 27).
 *
 * Before: errors only went to stdout; nobody would know the service was failing until users
 * complained. Now every `level: "error"` structured log can also post to a chat webhook
 * (`KOBOGUARD_ALERT_WEBHOOK_URL` — a Slack incoming webhook or a Discord webhook URL).
 *
 * - Throttled: at most one alert per event type per 5 minutes per process (+ a count of what was
 *   suppressed), so an outage doesn't flood the channel.
 * - Content-free: only the event name, route, reference id and error class are sent — never
 *   message text, numbers, or anything a user submitted.
 */

const THROTTLE_MS = 5 * 60 * 1000;
const lastSentAt = new Map<string, number>();
const suppressed = new Map<string, number>();

const SAFE_FIELDS = ["event", "route", "ref", "routeType", "path", "method", "signal"] as const;

function safeSummary(event: Record<string, unknown>): string {
  const parts: string[] = [];
  for (const k of SAFE_FIELDS) {
    const v = event[k];
    if (typeof v === "string" && v) parts.push(`${k}=${v.slice(0, 120)}`);
  }
  const err = event.error;
  if (typeof err === "string") {
    // Error class only (e.g. "TypeError"), never the message, which can echo user input.
    const cls = err.match(/^([A-Za-z]*Error)\b/)?.[1];
    if (cls) parts.push(`error=${cls}`);
  }
  return parts.join(" ");
}

export function sendOpsAlert(event: Record<string, unknown>, nowMs = Date.now()): boolean {
  const url = process.env.KOBOGUARD_ALERT_WEBHOOK_URL?.trim();
  if (!url) return false;
  const key = typeof event.event === "string" ? event.event : "error";
  const last = lastSentAt.get(key) ?? 0;
  if (nowMs - last < THROTTLE_MS) {
    suppressed.set(key, (suppressed.get(key) ?? 0) + 1);
    return false;
  }
  lastSentAt.set(key, nowMs);
  const extra = suppressed.get(key);
  suppressed.delete(key);
  const env = process.env.KOBOGUARD_ENV_NAME?.trim() || process.env.NODE_ENV || "unknown";
  const text = `:rotating_light: KòbòGuard [${env}] ${safeSummary(event)}${
    extra ? ` (+${extra} similar in the last 5 min)` : ""
  }`;
  // Slack reads `text`, Discord reads `content`; sending both works for either.
  void fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text, content: text }),
    signal: AbortSignal.timeout(3_000),
  }).catch(() => null);
  return true;
}

export function resetAlertThrottleForTesting(): void {
  lastSentAt.clear();
  suppressed.clear();
}

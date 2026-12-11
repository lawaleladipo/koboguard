/**
 * Cloudflare Turnstile bot check for public, AI-spending endpoints (docs/LAUNCH_PLAN.md, item 9).
 *
 * Flow (keeps friction low on cheap phones, one challenge per ~30 minutes, not per scan):
 *  1. A request without a valid pass cookie gets 403 `{ human_check_required: true }`.
 *  2. The page runs an invisible Turnstile challenge and retries once with `turnstileToken`.
 *  3. The token is verified server-side; on success a signed pass cookie (`kg_hp`, 30 min, bound to
 *     the client's rate-limit key) is set, so following scans skip the challenge.
 *
 * Enabled only when `TURNSTILE_SECRET_KEY` is set (production boot requires it, see
 * lib/productionConfig.ts). If Cloudflare's verify endpoint is unreachable we let the request
 * through and log it: rate limits and daily quotas still apply, and a scam checker going dark
 * during a Cloudflare incident is the worse failure. An invalid token is always rejected.
 */

import crypto from "node:crypto";
import { logStructuredJson } from "@/lib/observability";
import { withTimeout } from "@/lib/systemDesign";

export const HUMAN_PASS_COOKIE = "kg_hp";
export const HUMAN_PASS_TTL_SECONDS = 30 * 60;
const SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

export function isHumanCheckEnabled(): boolean {
  if (
    process.env.NODE_ENV === "development" &&
    process.env.KOBOGUARD_FORCE_DEV_TURNSTILE !== "true"
  ) {
    return false;
  }
  return Boolean(process.env.TURNSTILE_SECRET_KEY?.trim());
}

function passKey(): Buffer {
  return crypto
    .createHash("sha256")
    .update(`kg-human-pass-v1|${process.env.TURNSTILE_SECRET_KEY ?? ""}`)
    .digest();
}

function actorDigest(actorKey: string): string {
  return crypto.createHmac("sha256", passKey()).update(`actor|${actorKey}`).digest("hex").slice(0, 16);
}

export function issueHumanPass(actorKey: string, nowMs = Date.now()): string {
  const exp = Math.floor(nowMs / 1000) + HUMAN_PASS_TTL_SECONDS;
  const body = `v1.${exp}.${actorDigest(actorKey)}`;
  const sig = crypto.createHmac("sha256", passKey()).update(body).digest("base64url");
  return `${body}.${sig}`;
}

export function isValidHumanPass(cookie: string | undefined, actorKey: string, nowMs = Date.now()): boolean {
  if (!cookie) return false;
  const parts = cookie.split(".");
  if (parts.length !== 4 || parts[0] !== "v1") return false;
  const [, expRaw, actor, sig] = parts;
  const exp = Number(expRaw);
  if (!Number.isFinite(exp) || exp * 1000 < nowMs) return false;
  if (actor !== actorDigest(actorKey)) return false;
  const expected = crypto.createHmac("sha256", passKey()).update(`v1.${expRaw}.${actor}`).digest();
  let given: Buffer;
  try {
    given = Buffer.from(sig, "base64url");
  } catch {
    return false;
  }
  return given.length === expected.length && crypto.timingSafeEqual(given, expected);
}

export type HumanCheckResult =
  | { ok: true; setPassCookie?: string }
  | {
      ok: false;
      status: number;
      error: string;
      human_check_required: true;
      turnstileSiteKey?: string;
    };

function buildRequiredResult(): HumanCheckResult {
  const siteKey = process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY?.trim() || undefined;
  return {
    ok: false,
    status: 403,
    error: "Please complete the quick security check, then try again.",
    human_check_required: true,
    ...(siteKey ? { turnstileSiteKey: siteKey } : {}),
  };
}

export async function verifyHumanOrChallenge(params: {
  actorKey: string;
  passCookie: string | undefined;
  turnstileToken: unknown;
  remoteIp?: string | null;
}): Promise<HumanCheckResult> {
  if (!isHumanCheckEnabled()) return { ok: true };
  if (isValidHumanPass(params.passCookie, params.actorKey)) return { ok: true };

  const token = typeof params.turnstileToken === "string" ? params.turnstileToken.trim() : "";
  if (!token || token.length > 2048) return buildRequiredResult();

  const form = new URLSearchParams({
    secret: process.env.TURNSTILE_SECRET_KEY!.trim(),
    response: token,
    idempotency_key: crypto.randomUUID(),
  });
  if (params.remoteIp) form.set("remoteip", params.remoteIp);

  try {
    const res = await withTimeout(
      fetch(SITEVERIFY_URL, { method: "POST", body: form, cache: "no-store" }),
      3_000,
      "turnstile-siteverify"
    );
    const data = (await res.json()) as { success?: boolean; "error-codes"?: string[] };
    if (data.success === true) {
      return { ok: true, setPassCookie: issueHumanPass(params.actorKey) };
    }
    logStructuredJson({ level: "warn", event: "turnstile_rejected", codes: data["error-codes"] ?? [] });
    return buildRequiredResult();
  } catch (err) {
    logStructuredJson({
      level: "warn",
      event: "turnstile_unreachable_fail_open",
      error: err instanceof Error ? err.message : String(err),
    });
    return { ok: true };
  }
}

export function humanPassCookieOptions(secure: boolean) {
  return {
    httpOnly: true,
    sameSite: "lax" as const,
    secure,
    path: "/",
    maxAge: HUMAN_PASS_TTL_SECONDS,
  };
}

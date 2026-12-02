/**
 * Production launch configuration checks, run once at boot (`instrumentation.ts`).
 *
 * Each of these used to degrade SILENTLY (docs/LAUNCH_PLAN.md, items 6 and 10):
 *  - No trusted client-IP source → every visitor resolves to `"local-client"` and the whole
 *    country shares ONE rate-limit bucket (35 scans/min, 3 concurrent streams in total).
 *  - No Upstash → rate limits, AI budgets and quotas fall back to per-process memory, so they
 *    reset on restart and don't hold across instances.
 *  - No Supabase → telemetry and CTI writes are dropped with no error.
 *
 * In production these now fail closed at boot. For running a production build locally
 * (e.g. `npm start` on a laptop), set `KOBOGUARD_ALLOW_UNSAFE_LOCAL_PRODUCTION=true`: problems are
 * then logged as warnings instead. Never set that on a public deployment.
 */

import { getSupabaseConfig, getUpstashConfig } from "@/lib/distributedStore";
import { logStructuredJson } from "@/lib/observability";

type EnvLike = Record<string, string | undefined>;

export function hasTrustedClientIpSource(env: EnvLike = process.env): boolean {
  const cfLocked = env.KOBOGUARD_TRUST_CF_HEADER === "true" && env.KOBOGUARD_CF_ORIGIN_LOCKED === "true";
  const hops = parseInt(env.KOBOGUARD_TRUSTED_PROXY_HOPS ?? "0", 10);
  return cfLocked || (Number.isFinite(hops) && hops >= 1);
}

export function findProductionConfigProblems(env: EnvLike = process.env): string[] {
  const problems: string[] = [];
  if (!hasTrustedClientIpSource(env)) {
    problems.push(
      "No trusted client-IP source: every visitor would share one rate-limit bucket. Set KOBOGUARD_TRUST_CF_HEADER=true + KOBOGUARD_CF_ORIGIN_LOCKED=true (behind Cloudflare with origin locked), or KOBOGUARD_TRUSTED_PROXY_HOPS=N for your reverse proxy."
    );
  }
  if (!getUpstashConfig()) {
    problems.push(
      "UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN missing: rate limits, AI budgets and daily quotas would be per-process only."
    );
  }
  if (!env.TURNSTILE_SECRET_KEY?.trim() || !env.NEXT_PUBLIC_TURNSTILE_SITE_KEY?.trim()) {
    problems.push(
      "TURNSTILE_SECRET_KEY / NEXT_PUBLIC_TURNSTILE_SITE_KEY missing: scans would have no bot check, so scripts could drain the AI budget (NEXT_PUBLIC_ is read at build time — rebuild after setting it)."
    );
  }
  if (
    !env.NEXT_PUBLIC_KOBOGUARD_CONTROLLER_NAME?.trim() ||
    !env.NEXT_PUBLIC_KOBOGUARD_PRIVACY_EMAIL?.trim()
  ) {
    problems.push(
      "NEXT_PUBLIC_KOBOGUARD_CONTROLLER_NAME / NEXT_PUBLIC_KOBOGUARD_PRIVACY_EMAIL missing: the privacy notice would not name the data controller or a contact (NDPA). Rebuild after setting them."
    );
  }
  if (!getSupabaseConfig()) {
    problems.push(
      "SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY missing: telemetry and CTI indicator writes would be silently dropped."
    );
  }
  return problems;
}

export function assertProductionLaunchConfig(env: EnvLike = process.env): void {
  const isProductionRuntime =
    env.NODE_ENV === "production" && env.NEXT_PHASE !== "phase-production-build" && !env.VITEST;
  if (!isProductionRuntime) return;

  const problems = findProductionConfigProblems(env);
  if (problems.length === 0) return;

  if (env.KOBOGUARD_ALLOW_UNSAFE_LOCAL_PRODUCTION === "true") {
    logStructuredJson({
      level: "warn",
      event: "unsafe_local_production_config",
      problems,
      note: "KOBOGUARD_ALLOW_UNSAFE_LOCAL_PRODUCTION=true — acceptable on a laptop, never on a public deployment.",
    });
    return;
  }
  throw new Error(
    `FATAL: KòbòGuard production config is unsafe for public traffic:\n- ${problems.join(
      "\n- "
    )}\n(For a local production build only, set KOBOGUARD_ALLOW_UNSAFE_LOCAL_PRODUCTION=true.)`
  );
}

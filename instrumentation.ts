/**
 * Next.js Server Startup Instrumentation (`instrumentation.ts`):
 * Enforces mandatory production secrets (`KOBOGUARD_IOC_HASH_SALT >= 32 chars`) at boot time
 * so a misconfigured production container fails closed immediately rather than falling back to
 * a predictable HMAC salt.
 */
/**
 * Next.js calls this for every unhandled error in a route, page or server action. Logs it as a
 * structured error, which also triggers a throttled, content-free ops alert (lib/alerting.ts).
 */
export async function onRequestError(
  err: unknown,
  request: { path: string; method: string },
  context: { routeType?: string }
) {
  // Must be an `if (NEXT_RUNTIME === "nodejs")` BLOCK (not an early return): Next.js only strips
  // Node-only imports (node:fs in the logger) from the edge build for this exact pattern.
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const { logStructuredJson } = await import("@/lib/observability");
    logStructuredJson({
      level: "error",
      event: "unhandled_request_error",
      path: request.path.split("?")[0],
      method: request.method,
      routeType: context.routeType ?? "unknown",
      error: err instanceof Error ? `${err.name}: ${err.message}` : String(err),
    });
  }
}

export async function register() {
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const { assertProductionCtiSecrets } = await import("@/lib/ctiStore");
    assertProductionCtiSecrets();
    // Fail closed if production would silently degrade (shared rate-limit bucket, per-process
    // budgets, dropped telemetry). See lib/productionConfig.ts.
    const { assertProductionLaunchConfig } = await import("@/lib/productionConfig");
    assertProductionLaunchConfig();

    // Enforce local retention on a schedule (not only when some later request writes state).
    const { purgeExpiredCtiState } = await import("@/lib/ctiStore");
    purgeExpiredCtiState();
    const purgeTimer = setInterval(purgeExpiredCtiState, 15 * 60 * 1000);
    purgeTimer.unref?.();
  }
}

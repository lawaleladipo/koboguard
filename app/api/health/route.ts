import { NextResponse } from "next/server";
import { isDrainingShutdown } from "@/lib/observability";

/**
 * GET /api/health — Minimal Public Liveness/Readiness Probe
 * Returns status ONLY (`{ status: "ok" | "draining" }`) without exposing provider keys,
 * circuit-breaker state, or internal telemetry.
 */
export async function GET() {
  const draining = isDrainingShutdown();
  return NextResponse.json(
    { status: draining ? "draining" : "ok" },
    { status: draining ? 503 : 200 }
  );
}

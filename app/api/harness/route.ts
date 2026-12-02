import { NextRequest, NextResponse } from "next/server";
import { getHarnessRuntimeSummary } from "@/lib/agentHarness";
import { verifyCtiRequestAuth } from "@/lib/ctiAuth";
import { runStructuralHarnessAndDockerAudit } from "@/lib/harnessRepoAudit";
import { isDrainingShutdown } from "@/lib/observability";

export async function GET(req: NextRequest) {
  const identity = await verifyCtiRequestAuth(req);
  if (!identity.authorized) {
    return NextResponse.json({ error: "Unauthorized CTI analyst endpoint." }, { status: 401 });
  }

  const structuralAudit = runStructuralHarnessAndDockerAudit(process.cwd());
  const runtimeHarness = getHarnessRuntimeSummary();

  return NextResponse.json({
    ok: structuralAudit.passed,
    analyst: identity.analystEmail,
    drainingShutdown: isDrainingShutdown(),
    structuralAudit,
    runtimeHarness,
  });
}

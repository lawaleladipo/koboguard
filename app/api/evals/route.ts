import { NextRequest, NextResponse } from "next/server";
import { getClientRateLimitKey } from "@/lib/clientIp";
import { verifyCtiRequestAuth } from "@/lib/ctiAuth";
import { GOLDEN_EVAL_CASES, runGoldenEvalSuite } from "@/lib/evalSuite";
import { runHeldOutEvaluation } from "@/lib/heldOutEvalSet";
import { apiRateLimiter } from "@/lib/systemDesign";

export async function GET(req: NextRequest) {
  const identity = await verifyCtiRequestAuth(req);
  if (!identity.authorized) {
    return NextResponse.json({ error: "Unauthorized CTI analyst endpoint." }, { status: 401 });
  }

  const [regression, heldOut] = await Promise.all([
    runGoldenEvalSuite({ fastOfflineOnly: true }),
    runHeldOutEvaluation({ fastOfflineOnly: true }),
  ]);

  return NextResponse.json({
    ok: true,
    analyst: identity.analystEmail,
    mode: "fast_code_and_rag_eval",
    casesCount: GOLDEN_EVAL_CASES.length,
    ...regression,
    heldOut,
  });
}

export async function POST(req: NextRequest) {
  const identity = await verifyCtiRequestAuth(req);
  if (!identity.authorized) {
    return NextResponse.json({ error: "Unauthorized CTI analyst endpoint." }, { status: 401 });
  }

  const actor = getClientRateLimitKey(req);
  const rate = apiRateLimiter.allow(`evals:${actor}`, 3);
  if (!rate.allowed) {
    return NextResponse.json(
      { error: "Eval suite rate limit reached." },
      { status: 429, headers: { "Retry-After": String(rate.retryAfterSeconds) } }
    );
  }

  const body = await req.json().catch(() => ({}));
  const liveLlm = body.liveLlm === true;
  const [regression, heldOut] = await Promise.all([
    runGoldenEvalSuite({ fastOfflineOnly: !liveLlm }),
    runHeldOutEvaluation({ fastOfflineOnly: !liveLlm }),
  ]);

  return NextResponse.json({
    ok: true,
    analyst: identity.analystEmail,
    mode: liveLlm ? "live_llm_and_rag_eval" : "fast_code_and_rag_eval",
    ...regression,
    heldOut,
  });
}

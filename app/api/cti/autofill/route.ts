import { NextRequest, NextResponse } from "next/server";
import { getClientRateLimitKey } from "@/lib/clientIp";
import { verifyCtiRequestAuth } from "@/lib/ctiAuth";
import { autofillCtiFromInternet, getCtiSnapshot } from "@/lib/ctiStore";
import { apiRateLimiter } from "@/lib/systemDesign";

export async function POST(req: NextRequest) {
  const identity = await verifyCtiRequestAuth(req);
  if (!identity.authorized) {
    return NextResponse.json({ error: "Unauthorized CTI analyst endpoint." }, { status: 401 });
  }

  const actor = getClientRateLimitKey(req);
  const rate = apiRateLimiter.allow(`autofill:${actor}`, 2);
  if (!rate.allowed) {
    return NextResponse.json(
      { error: "CTI autofill rate limit reached. Please wait a few seconds." },
      { status: 429, headers: { "Retry-After": String(rate.retryAfterSeconds) } }
    );
  }

  try {
    const apiKeyOverride = req.headers.get("x-gemini-api-key") ?? undefined;
    const stats = await autofillCtiFromInternet(apiKeyOverride);
    return NextResponse.json({
      ok: true,
      analyst: identity.analystEmail,
      ...stats,
      snapshot: getCtiSnapshot(),
    });
  } catch (err: unknown) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "CTI internet autofill failed" },
      { status: 500 }
    );
  }
}

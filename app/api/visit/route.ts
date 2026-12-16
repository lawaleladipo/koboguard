import { NextRequest, NextResponse } from "next/server";
import { readJsonBodyCapped } from "@/lib/agentRequest";
import { getClientRateLimitKey } from "@/lib/clientIp";
import { verifyCtiRequestAuth } from "@/lib/ctiAuth";
import { checkUpstashWindowRateLimit } from "@/lib/distributedStore";
import { TokenBucketRateLimiter } from "@/lib/systemDesign";
import {
  getVisitorStatsSnapshot,
  isAutomatedCrawlerUserAgent,
  recordPageVisit,
} from "@/lib/visitorAnalytics";

const visitLimiter = new TokenBucketRateLimiter(20, 0.35);

export async function POST(req: NextRequest) {
  if (isAutomatedCrawlerUserAgent(req.headers.get("user-agent"))) {
    return NextResponse.json({ ok: true });
  }

  const read = await readJsonBodyCapped(req, 256);
  if (!read.ok) {
    return NextResponse.json({ error: read.error }, { status: read.status });
  }

  const actor = getClientRateLimitKey(req);
  const shared = await checkUpstashWindowRateLimit({
    scope: "api-visit",
    actorKey: actor,
    maxRequests: 20,
    windowSeconds: 60,
  });
  const rate = shared ?? visitLimiter.allow(actor, 1);
  if (!rate.allowed) {
    return NextResponse.json(
      { ok: true },
      { status: 202, headers: { "Retry-After": String(rate.retryAfterSeconds) } }
    );
  }

  await recordPageVisit({
    actorKey: actor,
    path: read.body.path,
  });

  return NextResponse.json({ ok: true });
}

export async function GET(req: NextRequest) {
  const identity = await verifyCtiRequestAuth(req);
  if (!identity.authorized) {
    return NextResponse.json({ error: "Unauthorized endpoint." }, { status: 401 });
  }
  const stats = await getVisitorStatsSnapshot();
  return NextResponse.json(stats);
}

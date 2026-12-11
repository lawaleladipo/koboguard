import { NextRequest, NextResponse } from "next/server";
import { getClientRateLimitKey } from "@/lib/clientIp";
import {
  CTI_AUTH_COOKIE,
  IDP_ROLE_PROVENANCE_POLICY,
  constantTimeSha256Equal,
  getConfiguredCtiAdminToken,
  getConfiguredCtiCookieSigningKey,
  getConfiguredSecondApproverToken,
  isIdpConfigured,
  issueSignedCtiSessionCookie,
  sanitizeCtiNextRedirect,
  validateSeparateCookieSigningKey,
  verifyCtiRequestAuth,
} from "@/lib/ctiAuth";
import { logStructuredJson } from "@/lib/observability";
import { TokenBucketRateLimiter } from "@/lib/systemDesign";

// Strict brute-force login limiter: burst 5, 5 attempts per 15 minutes (900s) + global cap
const ctiLoginLimiter = new TokenBucketRateLimiter(5, 5 / 900);
const ctiLoginGlobalLimiter = new TokenBucketRateLimiter(25, 25 / 900);

export async function GET(req: NextRequest) {
  const auth = await verifyCtiRequestAuth(req);
  if (!auth.authorized) {
    return NextResponse.json({ error: "Unauthorized endpoint." }, { status: 401 });
  }
  return NextResponse.json({
    ok: true,
    idp: isIdpConfigured(),
    roleProvenancePolicy: IDP_ROLE_PROVENANCE_POLICY,
  });
}

export async function POST(req: NextRequest) {
  const globalRate = ctiLoginGlobalLimiter.allow("cti-login:global", 1);
  const actor = getClientRateLimitKey(req);
  const rate = ctiLoginLimiter.allow(`cti-login:${actor}`, 1);

  if (!globalRate.allowed || !rate.allowed) {
    const retryAfter = Math.max(globalRate.retryAfterSeconds, rate.retryAfterSeconds);
    return NextResponse.json(
      { error: "Too many sign-in attempts. Please wait 15 minutes or use SSO." },
      { status: 429, headers: { "Retry-After": String(retryAfter) } }
    );
  }

  const expectedPrimary = getConfiguredCtiAdminToken();
  const expectedSecondary = getConfiguredSecondApproverToken();
  const cookieSigningKey = getConfiguredCtiCookieSigningKey();
  const cookieKeyCheck = validateSeparateCookieSigningKey(cookieSigningKey);

  const idp = isIdpConfigured();
  if (!idp.cookieAuthEnabled || !expectedPrimary || !cookieKeyCheck.valid) {
    return NextResponse.json(
      { error: "Token sign-in is not available on this server." },
      { status: idp.idpActive ? 403 : 503 }
    );
  }

  let body: { token?: unknown; next?: unknown };
  try {
    body = (await req.json()) as { token?: unknown; next?: unknown };
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  const candidate = typeof body.token === "string" ? body.token.trim() : "";
  const matchedPrimary = await constantTimeSha256Equal(candidate, expectedPrimary);
  const matchedSecondary =
    !matchedPrimary && expectedSecondary
      ? await constantTimeSha256Equal(candidate, expectedSecondary)
      : false;

  if (!matchedPrimary && !matchedSecondary) {
    logStructuredJson({
      level: "warn",
      event: "cti_login_failed",
      actorBucket: actor,
    });
    return NextResponse.json({ error: "Invalid CTI Analyst credentials." }, { status: 401 });
  }

  const analystLabel = matchedSecondary
    ? "breakglass-analyst-secondary"
    : "breakglass-analyst-primary";

  const signedSession = await issueSignedCtiSessionCookie({
    signingKey: cookieSigningKey,
    analystLabel,
    role: "approver",
    ttlSeconds: 4 * 3600,
  });

  const safeRedirect = sanitizeCtiNextRedirect(
    typeof body.next === "string" ? body.next : "/cti"
  );

  logStructuredJson({
    level: "info",
    event: "cti_login_succeeded",
    method: "signed_session_cookie",
    analystLabel,
    actorBucket: actor,
  });

  const isSecureTransport =
    process.env.NODE_ENV === "production" || req.nextUrl.protocol === "https:";

  const res = NextResponse.json({ ok: true, redirectTo: safeRedirect });
  res.cookies.set(CTI_AUTH_COOKIE, signedSession, {
    httpOnly: true,
    sameSite: "strict",
    secure: isSecureTransport,
    path: "/",
    maxAge: 4 * 3600,
  });
  return res;
}

export async function DELETE(req: NextRequest) {
  const isSecureTransport =
    process.env.NODE_ENV === "production" || req.nextUrl.protocol === "https:";
  const res = NextResponse.json({ ok: true });
  res.cookies.set(CTI_AUTH_COOKIE, "", {
    httpOnly: true,
    sameSite: "strict",
    secure: isSecureTransport,
    path: "/",
    maxAge: 0,
  });
  return res;
}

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
} from "@/lib/ctiAuth";
import { logStructuredJson } from "@/lib/observability";
import { TokenBucketRateLimiter } from "@/lib/systemDesign";

// Strict brute-force login limiter: burst 5, 5 attempts per 15 minutes (900s) + global cap
const ctiLoginLimiter = new TokenBucketRateLimiter(5, 5 / 900);
const ctiLoginGlobalLimiter = new TokenBucketRateLimiter(25, 25 / 900);

export async function GET() {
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
  if (!idp.cookieAuthEnabled) {
    const activeIdpLabel =
      idp.cloudflareAccess && idp.googleIap
        ? "Cloudflare Access or Google Cloud IAP"
        : idp.cloudflareAccess
        ? "Cloudflare Access"
        : idp.googleIap
        ? "Google Cloud IAP"
        : null;
    return NextResponse.json(
      {
        error: activeIdpLabel
          ? `Cookie sign-in is disabled because ${activeIdpLabel} is configured. Sign in through ${activeIdpLabel}.`
          : !cookieKeyCheck.valid
          ? cookieKeyCheck.reason ??
            "Separate KOBOGUARD_CTI_COOKIE_SIGNING_KEY (>= 32 chars, distinct from admin token and IOC salt) is required."
          : "Shared token sign-in is disabled on this server.",
      },
      { status: idp.idpActive ? 403 : 503 }
    );
  }

  if (!expectedPrimary || !cookieKeyCheck.valid) {
    return NextResponse.json(
      {
        error:
          cookieKeyCheck.reason ??
          "CTI break-glass token or separate session-cookie signing key is not configured.",
      },
      { status: 503 }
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

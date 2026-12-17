import { NextRequest, NextResponse } from "next/server";
import { sanitizeCtiNextRedirect, verifyCtiRequestAuth } from "@/lib/ctiAuth";

/**
 * Deny-by-Default Access Control Middleware (`middleware.ts`):
 * - Strips any client-forged `x-koboguard-*` headers on inbound requests BEFORE forwarding to route handlers.
 * - Normalizes duplicate slashes (`//api/evals`), percent-encoding (`/api/%65vals`), trailing slashes,
 *   and path casing (`/api/Evals`), plus RSC/data variants (`/cti.rsc`, `/_next/data/.../cti.json`).
 * - `/api/openrouter` is NOT public (prevents open LLM relay).
 * - Static matcher exclusions are exact-anchored (`$`) rather than prefix-matched.
 */
const EXPLICIT_PUBLIC_API_ROUTES = new Set<string>([
  "/api/agent",
  "/api/agent/stream",
  "/api/xray",
  "/api/tts",
  "/api/feedback",
  "/api/reputation-report",
  "/api/health",
  "/api/voice/status", // yes/no + length limit only, no addresses or tokens
  "/api/ready", // anonymous callers get { ok } only; details need a token (see the route)
]);

function normalizePathname(rawPathname: string): string | null {
  try {
    const decoded = decodeURIComponent(rawPathname);
    const collapsed = decoded.replace(/\/{2,}/g, "/");
    const trimmed =
      collapsed.length > 1 && collapsed.endsWith("/") ? collapsed.slice(0, -1) : collapsed;
    return trimmed.toLowerCase();
  } catch {
    return null;
  }
}

export function buildStrippedRequestHeaders(req: Pick<Request, "headers">): Headers {
  const clean = new Headers(req.headers);
  for (const key of Array.from(clean.keys())) {
    if (key.toLowerCase().startsWith("x-koboguard-")) {
      clean.delete(key);
    }
  }
  return clean;
}

/**
 * Per-request nonce CSP (docs/LAUNCH_PLAN.md, item 13). Replaces the static
 * `script-src 'self' 'unsafe-inline' 'unsafe-eval'` from next.config.ts, which let any injected
 * inline script run. Next.js reads the nonce from the request's CSP header and applies it to its
 * own scripts; `'strict-dynamic'` then trusts scripts those load (e.g. Cloudflare Turnstile).
 * `'unsafe-eval'` is only allowed in `next dev` (React Refresh); OCR runs server-side.
 */
function buildContentSecurityPolicy(nonce: string): string {
  const isDev = process.env.NODE_ENV === "development";
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic' https://challenges.cloudflare.com https://va.vercel-scripts.com${isDev ? " 'unsafe-eval'" : ""}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "media-src 'self' data: blob:",
    "font-src 'self' data:",
    "connect-src 'self' https://challenges.cloudflare.com https://vitals.vercel-insights.com",
    "frame-src https://challenges.cloudflare.com",
    "worker-src 'self' blob:",
    "manifest-src 'self'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join("; ");
}

function withCsp(res: NextResponse, csp: string): NextResponse {
  res.headers.set("Content-Security-Policy", csp);
  return res;
}

export async function middleware(req: NextRequest) {
  const nonce = btoa(crypto.randomUUID());
  const csp = buildContentSecurityPolicy(nonce);
  const res = await routeRequest(req, nonce, csp);
  return withCsp(res, csp);
}

async function routeRequest(req: NextRequest, nonce: string, csp: string): Promise<NextResponse> {
  const normPath = normalizePathname(req.nextUrl.pathname);
  if (!normPath) {
    return NextResponse.json({ error: "Malformed request URI." }, { status: 400 });
  }

  const cleanReqHeaders = buildStrippedRequestHeaders(req);
  cleanReqHeaders.set("x-nonce", nonce);
  cleanReqHeaders.set("Content-Security-Policy", csp);

  const isApiPath = normPath === "/api" || normPath.startsWith("/api/");
  const isCtiPath =
    normPath === "/cti" ||
    normPath.startsWith("/cti/") ||
    normPath.startsWith("/cti.") ||
    /^\/_next\/data\/[^/]+\/cti(?:\.|\/|$)/.test(normPath);

  if (!isApiPath && !isCtiPath) {
    return NextResponse.next({ request: { headers: cleanReqHeaders } });
  }

  if (normPath === "/cti/login" || normPath === "/cti/login.rsc") {
    return NextResponse.next({ request: { headers: cleanReqHeaders } });
  }

  if (EXPLICIT_PUBLIC_API_ROUTES.has(normPath)) {
    return NextResponse.next({ request: { headers: cleanReqHeaders } });
  }

  if (normPath === "/api/privacy-request" && req.method === "POST") {
    return NextResponse.next({ request: { headers: cleanReqHeaders } });
  }

  if (normPath === "/api/visit" && req.method === "POST") {
    return NextResponse.next({ request: { headers: cleanReqHeaders } });
  }

  if (normPath === "/api/cti/auth" && (req.method === "POST" || req.method === "DELETE")) {
    return NextResponse.next({ request: { headers: cleanReqHeaders } });
  }

  if (normPath === "/api/webhooks/telegram" && req.method === "POST") {
    return NextResponse.next({ request: { headers: cleanReqHeaders } });
  }

  const identity = await verifyCtiRequestAuth(req);
  if (identity.authorized) {
    if (identity.analystEmail) {
      cleanReqHeaders.set("x-koboguard-analyst", identity.analystEmail);
    }
    if (identity.role) {
      cleanReqHeaders.set("x-koboguard-role", identity.role);
    }
    return NextResponse.next({ request: { headers: cleanReqHeaders } });
  }

  if (isApiPath || normPath.endsWith(".rsc") || normPath.endsWith(".json")) {
    return NextResponse.json(
      {
        error: "Unauthorized endpoint.",
      },
      { status: 401 }
    );
  }

  const loginUrl = req.nextUrl.clone();
  loginUrl.pathname = "/cti/login";
  loginUrl.searchParams.set("next", sanitizeCtiNextRedirect(req.nextUrl.pathname));
  return NextResponse.redirect(loginUrl);
}

export const config = {
  matcher: [
    "/((?!_next/static/|_next/image/|_vercel/|favicon\\.ico$|manifest\\.webmanifest$|sw\\.js$|robots\\.txt$|sitemap\\.xml$|llms\\.txt$|icons/icon-(?:192|512)\\.png$).*)",
  ],
};

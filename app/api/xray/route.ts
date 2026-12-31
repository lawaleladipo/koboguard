import { NextRequest, NextResponse } from "next/server";
import { readJsonBodyCapped } from "@/lib/agentRequest";
import { getClientRateLimitKey } from "@/lib/clientIp";
import { verifyCtiRequestAuth } from "@/lib/ctiAuth";
import {
  fetchPageTitleHardened,
  isKnownUrlShortener,
  resolveAndVerifyPublicIps,
  unrollUrlHardened,
  xrayGlobalRateLimiter,
  xrayRateLimiter,
} from "@/lib/linkXray";
import {
  getApexDomain,
  getLiveOpenPhishSet,
  queryCertTransparencySummary,
  queryIpHostingCountry,
  queryRdapLive,
} from "@/lib/liveWebIntel";
import { parseAndValidateExternalUrl } from "@/lib/securityGuardrails";
import { withTimeout } from "@/lib/systemDesign";

/**
 * POST /api/xray. Dedicated SSRF & DNS-Rebinding-Hardened Link check Route
 * - Spoof-safe per-client (`getClientRateLimitKey`) + global (`xrayGlobalRateLimiter`) rate limits.
 *   Note: Unproxied requests without trusted proxy headers share the `"local-client"` bucket.
 * - Passive / Shortener-Only by Default on Public Requests:
 *     * Unauthenticated callers NEVER trigger outbound HTTP connections to arbitrary destination
 *       hosts. Redirects are followed ONLY across vetted URL shortener domains (`bit.ly`,
 *       `tinyurl.com`, `t.co`, etc.) and stop immediately at the first non-shortener hop.
 *     * Active destination probing (`activeProbe: true`) is permitted ONLY when authenticated
 *       with CTI analyst credentials (Cloudflare Access / Google IAP JWT or CTI token).
 * - Uses `Promise.allSettled` with tight `1,500 ms` per-call timeouts and sanitizes all blocked
 *   reasons so internal/resolved IP addresses are never echoed to clients.
 */
export async function POST(req: NextRequest) {
  const globalRate = xrayGlobalRateLimiter.allow("xray:global", 1);
  if (!globalRate.allowed) {
    return NextResponse.json(
      { error: "Link check service busy (global rate cap). Retry shortly." },
      {
        status: 429,
        headers: {
          "Retry-After": String(globalRate.retryAfterSeconds),
          "X-RateLimit-Remaining": "0",
        },
      }
    );
  }

  const actor = getClientRateLimitKey(req);
  const rate = xrayRateLimiter.allow(`xray:${actor}`, 1);
  if (!rate.allowed) {
    return NextResponse.json(
      { error: "Link check rate limit reached (max 5 per minute). Retry shortly." },
      {
        status: 429,
        headers: {
          "Retry-After": String(rate.retryAfterSeconds),
          "X-RateLimit-Remaining": "0",
        },
      }
    );
  }

  const parsedBody = await readJsonBodyCapped(req, 2048);
  if (!parsedBody.ok) {
    return NextResponse.json(
      { error: parsedBody.status === 413 ? "Payload too large." : "Invalid JSON body." },
      { status: parsedBody.status }
    );
  }
  const body = parsedBody.body as {
    url?: unknown;
    passiveOnly?: unknown;
    activeProbe?: unknown;
  };

  const rawUrl = typeof body.url === "string" ? body.url.trim() : "";
  const preCheck = parseAndValidateExternalUrl(rawUrl);
  if (!preCheck.ok || !preCheck.url) {
    return NextResponse.json(
      {
        blocked: true,
        error: "Target URL blocked by outbound network safety policy.",
      },
      { status: 422 }
    );
  }

  // Only authenticated CTI analysts can opt into active probing of non-shortener hosts
  const ctiIdentity =
    body.activeProbe === true ? await verifyCtiRequestAuth(req) : { authorized: false };
  const allowActiveNonShortenerProbe = body.activeProbe === true && ctiIdentity.authorized;

  // On the public path: passiveOnly defaults to true UNLESS the initial URL is a known shortener,
  // in which case we unroll ONLY shortener hops and stop before touching the destination server!
  const explicitPassive = body.passiveOnly === true;
  const unrolled = await unrollUrlHardened(preCheck.url, {
    passiveOnly: explicitPassive,
    allowActiveNonShortenerProbe,
  });

  if (unrolled.blockedReason) {
    return NextResponse.json(
      {
        blocked: true,
        initialUrl: unrolled.initialUrl,
        hops: unrolled.hops,
        error: unrolled.blockedReason,
      },
      { status: 422 }
    );
  }

  let finalParsed: URL;
  try {
    finalParsed = new URL(unrolled.finalUrl);
  } catch {
    return NextResponse.json(
      {
        blocked: true,
        initialUrl: unrolled.initialUrl,
        hops: unrolled.hops,
        error: "Unrolled destination is not a valid HTTP/HTTPS URL.",
      },
      { status: 422 }
    );
  }

  const finalHost = finalParsed.hostname.toLowerCase();
  const apex = getApexDomain(finalHost);
  const isNgCcTld = apex.endsWith(".ng");

  const [dnsSettled, rdapSettled, openPhishSettled, crtSettled, titleSettled] =
    await Promise.allSettled([
      withTimeout(resolveAndVerifyPublicIps(finalHost), 1500, "xray-dns"),
      withTimeout(queryRdapLive(apex, 1500), 1500, "xray-rdap"),
      withTimeout(getLiveOpenPhishSet(1500), 1500, "xray-openphish"),
      withTimeout(queryCertTransparencySummary(apex, 1500), 1500, "xray-crtsh"),
      allowActiveNonShortenerProbe
        ? withTimeout(
            fetchPageTitleHardened(finalHost, { allowActiveProbe: true }),
            1500,
            "xray-title"
          )
        : Promise.resolve(null),
    ]);

  const dnsVerify =
    dnsSettled.status === "fulfilled"
      ? dnsSettled.value
      : ({ ok: false } as { ok: boolean; pinnedIp?: string });
  const rdap =
    rdapSettled.status === "fulfilled"
      ? rdapSettled.value
      : { ageDays: null, registeredAt: null, registrar: null, nameservers: [], rdapUrl: "" };
  const crt = crtSettled.status === "fulfilled" ? crtSettled.value : null;
  const hostingCountry =
    dnsVerify.ok && dnsVerify.pinnedIp
      ? await withTimeout(queryIpHostingCountry(dnsVerify.pinnedIp, 800), 800, "xray-ip-country").catch(
          () => null
        )
      : null;
  const openPhish =
    openPhishSettled.status === "fulfilled"
      ? openPhishSettled.value
      : { urls: new Set<string>(), hosts: new Set<string>(), rawList: [] };
  const pageTitle = titleSettled.status === "fulfilled" ? titleSettled.value : null;

  const normInit = unrolled.initialUrl.toLowerCase().replace(/\/$/, "");
  const normFinal = unrolled.finalUrl.toLowerCase().replace(/\/$/, "");
  const listedOnOpenPhish =
    openPhish.urls.has(normInit) ||
    openPhish.urls.has(normFinal) ||
    openPhish.hosts.has(finalHost) ||
    openPhish.hosts.has(apex);

  const rdapAgeStatus =
    rdap.ageDays !== null
      ? "known"
      : isNgCcTld
      ? "unknown_nira_ng_rdap_unavailable"
      : "unknown";

  return NextResponse.json({
    blocked: false,
    passiveMode: unrolled.passiveMode,
    stoppedAtNonShortenerHop: unrolled.stoppedAtNonShortenerHop,
    initialHostIsKnownShortener: isKnownUrlShortener(preCheck.url.hostname),
    egressPrivacyNotice: allowActiveNonShortenerProbe
      ? "Authenticated CTI active probe contacted the destination server (16 KB cap, IP-pinned)."
      : unrolled.hops.length > 1
      ? "Shortener-only unmasking: contacted only known URL shortener(s); no web request was made to the destination server (DNS and RDAP lookups still query the domain's nameserver and registry)."
      : "No web request was made (DNS and RDAP lookups still query the domain's nameserver and registry).",
    epistemicCaveat:
      "Phishing kits frequently cloak against datacenter IPs and return different responses to HEAD vs GET. Absence from OpenPhish, a benign title, or unknown RDAP age (including .ng/.com.ng domains) is neutral/unknown evidence and NEVER proves a link is benign.",
    initialUrl: unrolled.initialUrl,
    finalUrl: unrolled.finalUrl,
    finalDomain: finalHost,
    redirectHops: unrolled.hops,
    wasShortenedOrRedirected: unrolled.hops.length > 1,
    hasWebARecord: dnsVerify.ok,
    rdapAgeDays: rdap.ageDays,
    rdapAgeStatus,
    rdapRegisteredAt: rdap.registeredAt,
    registrar: rdap.registrar,
    hostingCountry,
    certCount: crt?.certCount ?? null,
    firstCertIssuedAt: crt?.firstIssuedAt ?? null,
    certIssuer: crt?.issuer ?? null,
    listedOnOpenPhish,
    livePageTitle: pageTitle,
  });
}

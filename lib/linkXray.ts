/**
 * Hardened SSRF & DNS-Rebinding-Safe Link X-Ray Engine (`lib/linkXray.ts`):
 * - Accepts pre-validated `URL` objects (`preCheck.url`) so validation and fetching share the
 *   exact same parsed URL representation.
 * - Default Public Safety Posture (Passive / Shortener-Only Unmasking):
 *   On public consumer paths, HTTP `HEAD` requests are sent ONLY to vetted third-party URL
 *   shorteners (`KNOWN_SHORTENER_DOMAINS` like `bit.ly`, `tinyurl.com`, `t.co`) and STOP
 *   immediately at the first non-shortener hop — never contacting the attacker's server or
 *   exposing KòbòGuard's server IP. Active probing of non-shortener hosts requires authenticated
 *   CTI analyst privileges.
 * - Defeats `TTL=0` DNS Rebinding (TOCTOU): resolves both `A` and `AAAA` once per hop, verifies
 *   EVERY returned IP via `isSafePublicIp`, and pins the socket's `lookup` callback directly to
 *   that verified IP.
 * - Never leaks resolved IP addresses in client-facing `blockedReason` strings (logs detail
 *   server-side via `logStructuredJson`).
 * - Clears `hardTimer` deterministically on every request settle path.
 */

import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { logStructuredJson } from "@/lib/observability";
import { isSafePublicIp, parseAndValidateExternalUrl } from "@/lib/securityGuardrails";
import { TokenBucketRateLimiter, webIntelBreaker, withTimeout } from "@/lib/systemDesign";

// Per-client TokenBucket (burst 5, 5 req/min) + Global TokenBucket (burst 30, 30 req/min)
export const xrayRateLimiter = new TokenBucketRateLimiter(5, 5 / 60);
export const xrayGlobalRateLimiter = new TokenBucketRateLimiter(30, 30 / 60);

const MAX_REDIRECT_HOPS = 4;
const HOP_TIMEOUT_MS = 1200;
const MAX_BODY_BYTES = 16 * 1024; // 16 KB hard stream ceiling

export const KNOWN_SHORTENER_DOMAINS = new Set<string>([
  "bit.ly",
  "bitly.com",
  "j.mp",
  "tinyurl.com",
  "t.co",
  "cutt.ly",
  "rb.gy",
  "is.gd",
  "v.gd",
  "ow.ly",
  "tiny.cc",
  "rebrand.ly",
  "shorturl.at",
  "s.id",
  "lnkd.in",
  "buff.ly",
  "bl.ink",
  "trib.al",
  "soo.gd",
  "clck.ru",
  "qr.ae",
]);

export function isKnownUrlShortener(hostname: string): boolean {
  const clean = hostname.trim().toLowerCase().replace(/^www\./, "").replace(/\.$/, "");
  return KNOWN_SHORTENER_DOMAINS.has(clean);
}

export interface PinnedHttpResult {
  statusCode: number;
  location: string | null;
  bodySnippet: string;
  pinnedIp: string;
}

export async function resolveAndVerifyPublicIps(hostname: string): Promise<{
  ok: boolean;
  pinnedIp?: string;
  family?: 4 | 6;
  publicReason?: string;
  internalDetail?: string;
}> {
  const cleanHost = hostname.replace(/^\[|\]$/g, "");
  const ipVer = net.isIP(cleanHost);
  if (ipVer === 4 || ipVer === 6) {
    if (!isSafePublicIp(cleanHost)) {
      return {
        ok: false,
        publicReason: "Target address blocked by outbound network safety policy.",
        internalDetail: `Blocked non-public IP literal '${cleanHost}'.`,
      };
    }
    return { ok: true, pinnedIp: cleanHost, family: ipVer };
  }

  const [v4, v6] = await Promise.all([
    withTimeout(dns.resolve4(cleanHost), 850, "xray-a").catch(() => [] as string[]),
    withTimeout(dns.resolve6(cleanHost), 850, "xray-aaaa").catch(() => [] as string[]),
  ]);

  const all = [...v4, ...v6];
  if (all.length === 0) {
    return {
      ok: false,
      publicReason: "Destination domain has no public DNS A/AAAA records (NXDOMAIN or offline).",
      internalDetail: `NXDOMAIN for '${cleanHost}'.`,
    };
  }

  // If ANY record in a round-robin / dual-stack DNS answer points to an internal range, abort!
  const unsafe = all.find((ip) => !isSafePublicIp(ip));
  if (unsafe) {
    logStructuredJson({
      level: "warn",
      event: "xray_dns_rebinding_or_ssrf_blocked",
      hostname: cleanHost,
      blockedIpCategory: net.isIP(unsafe) === 6 ? "non_public_ipv6" : "non_public_ipv4",
    });
    return {
      ok: false,
      publicReason: "Target domain blocked by outbound network safety policy.",
      internalDetail: `Blocked non-public DNS answer for '${cleanHost}'.`,
    };
  }

  if (v4.length > 0) {
    return { ok: true, pinnedIp: v4[0], family: 4 };
  }
  return { ok: true, pinnedIp: v6[0], family: 6 };
}

class BlockedOutboundTargetError extends Error {
  public readonly publicReason: string;
  constructor(publicReason: string, internalDetail?: string) {
    super(internalDetail || publicReason);
    this.name = "BlockedOutboundTargetError";
    this.publicReason = publicReason;
  }
}

export async function pinnedSafeHttpRequest(
  targetUrl: URL,
  method: "HEAD" | "GET"
): Promise<PinnedHttpResult> {
  const dnsCheck = await resolveAndVerifyPublicIps(targetUrl.hostname);
  if (!dnsCheck.ok || !dnsCheck.pinnedIp || !dnsCheck.family) {
    if (dnsCheck.publicReason?.includes("blocked")) {
      throw new BlockedOutboundTargetError(
        dnsCheck.publicReason,
        dnsCheck.internalDetail
      );
    }
    throw new Error(dnsCheck.publicReason ?? "DNS validation failed");
  }

  const pinnedIp = dnsCheck.pinnedIp;
  const family = dnsCheck.family;
  const isHttps = targetUrl.protocol === "https:";
  const mod = isHttps ? https : http;

  return new Promise<PinnedHttpResult>((resolve, reject) => {
    let settled = false;
    const hardTimer = setTimeout(() => {
      req.destroy(new Error("Link X-Ray hard timeout exceeded"));
    }, HOP_TIMEOUT_MS + 250);
    if (typeof hardTimer.unref === "function") hardTimer.unref();

    const finishOk = (val: PinnedHttpResult) => {
      if (!settled) {
        settled = true;
        clearTimeout(hardTimer);
        resolve(val);
      }
    };

    const finishErr = (err: Error) => {
      if (!settled) {
        settled = true;
        clearTimeout(hardTimer);
        reject(err);
      }
    };

    const req = mod.request(
      {
        protocol: targetUrl.protocol,
        hostname: targetUrl.hostname.replace(/^\[|\]$/g, ""),
        port: targetUrl.port || (isHttps ? 443 : 80),
        path: `${targetUrl.protocol === "http:" || targetUrl.protocol === "https:" ? targetUrl.pathname || "/" : "/"}${targetUrl.search || ""}`,
        method,
        timeout: HOP_TIMEOUT_MS,
        headers: {
          Host: targetUrl.host,
          "User-Agent": "KoboGuardLinkSafetyCheck/2.3",
          Accept: method === "GET" ? "text/html,application/xhtml+xml;q=0.9" : "*/*",
          "Accept-Encoding": "identity",
          Connection: "close",
        },
        // Pin socket connection strictly to the pre-verified IP to defeat TTL=0 DNS rebinding!
        lookup: (_host, opts, cb) => {
          if (opts && typeof opts === "object" && "all" in opts && opts.all) {
            cb(null, [{ address: pinnedIp, family }]);
          } else {
            cb(null, pinnedIp, family);
          }
        },
      },
      (res) => {
        const statusCode = res.statusCode ?? 0;
        const rawLoc = res.headers.location;
        const location = typeof rawLoc === "string" ? rawLoc : null;

        if (method === "HEAD" || (statusCode >= 300 && statusCode < 400)) {
          res.resume();
          finishOk({ statusCode, location, bodySnippet: "", pinnedIp });
          return;
        }

        const chunks: Buffer[] = [];
        let receivedBytes = 0;

        res.on("data", (chunk: Buffer) => {
          receivedBytes += chunk.length;
          if (receivedBytes <= MAX_BODY_BYTES) {
            chunks.push(chunk);
          } else {
            const allowed = MAX_BODY_BYTES - (receivedBytes - chunk.length);
            if (allowed > 0) chunks.push(chunk.subarray(0, allowed));
            req.destroy();
            finishOk({
              statusCode,
              location,
              bodySnippet: Buffer.concat(chunks).toString("utf-8"),
              pinnedIp,
            });
          }
        });

        res.on("end", () => {
          finishOk({
            statusCode,
            location,
            bodySnippet: Buffer.concat(chunks).toString("utf-8"),
            pinnedIp,
          });
        });

        res.on("error", (err) => finishErr(err));
      }
    );

    req.on("timeout", () => {
      req.destroy(new Error("Link X-Ray hop timed out"));
    });
    req.on("error", (err) => finishErr(err));

    req.end();
  });
}

export async function unrollUrlHardened(
  inputUrl: string | URL,
  options?: {
    passiveOnly?: boolean;
    /** Only true when caller holds authenticated CTI analyst credentials */
    allowActiveNonShortenerProbe?: boolean;
  }
): Promise<{
  initialUrl: string;
  finalUrl: string;
  hops: string[];
  blockedReason?: string;
  passiveMode: boolean;
  stoppedAtNonShortenerHop: boolean;
}> {
  let currentUrl: URL;
  if (inputUrl instanceof URL) {
    const recheck = parseAndValidateExternalUrl(inputUrl.toString());
    if (!recheck.ok || !recheck.url) {
      return {
        initialUrl: inputUrl.toString(),
        finalUrl: inputUrl.toString(),
        hops: [inputUrl.toString()],
        blockedReason: recheck.reason ?? "Target URL blocked by outbound network safety policy.",
        passiveMode: true,
        stoppedAtNonShortenerHop: false,
      };
    }
    currentUrl = recheck.url;
  } else {
    const initialCheck = parseAndValidateExternalUrl(inputUrl);
    if (!initialCheck.ok || !initialCheck.url) {
      return {
        initialUrl: inputUrl.trim(),
        finalUrl: inputUrl.trim(),
        hops: [inputUrl.trim()],
        blockedReason:
          initialCheck.reason ?? "Target URL blocked by outbound network safety policy.",
        passiveMode: true,
        stoppedAtNonShortenerHop: false,
      };
    }
    currentUrl = initialCheck.url;
  }

  const hops: string[] = [currentUrl.toString()];
  const forcePassiveEnv = process.env.KOBOGUARD_PASSIVE_XRAY_ONLY === "true";
  const allowActiveDestination = options?.allowActiveNonShortenerProbe === true && !forcePassiveEnv;
  const strictPassive = options?.passiveOnly === true || forcePassiveEnv;

  // Pure passive mode (or non-shortener URL on public path): verify DNS without making HTTP contact
  if (
    strictPassive ||
    !webIntelBreaker.allowRequest() ||
    (!allowActiveDestination && !isKnownUrlShortener(currentUrl.hostname))
  ) {
    const dnsOnly = await resolveAndVerifyPublicIps(currentUrl.hostname);
    const isBlockedPolicy = Boolean(dnsOnly.publicReason?.includes("blocked"));
    return {
      initialUrl: hops[0],
      finalUrl: currentUrl.toString(),
      hops,
      blockedReason: isBlockedPolicy ? dnsOnly.publicReason : undefined,
      passiveMode: true,
      stoppedAtNonShortenerHop: !isKnownUrlShortener(currentUrl.hostname),
    };
  }

  let blockedReason: string | undefined;
  let stoppedAtNonShortenerHop = false;

  for (let hop = 0; hop < MAX_REDIRECT_HOPS; hop += 1) {
    // Public mode: follow redirects ONLY through known URL shortener services; stop at first non-shortener!
    if (!allowActiveDestination && !isKnownUrlShortener(currentUrl.hostname)) {
      stoppedAtNonShortenerHop = true;
      // Still verify DNS of the landed non-shortener domain passively without HTTP contact
      const finalDns = await resolveAndVerifyPublicIps(currentUrl.hostname);
      if (!finalDns.ok && finalDns.publicReason?.includes("blocked")) {
        blockedReason = finalDns.publicReason;
      }
      break;
    }

    try {
      const res = await pinnedSafeHttpRequest(currentUrl, "HEAD");
      if (res.statusCode >= 300 && res.statusCode < 400 && res.location) {
        let candidateNextStr: string;
        try {
          candidateNextStr = new URL(res.location, currentUrl.toString()).toString();
        } catch {
          blockedReason = "Malformed redirect Location header.";
          break;
        }
        const hopCheck = parseAndValidateExternalUrl(candidateNextStr);
        if (!hopCheck.ok || !hopCheck.url) {
          blockedReason = "Redirect hop blocked by outbound network safety policy.";
          break;
        }
        currentUrl = hopCheck.url;
        hops.push(currentUrl.toString());
      } else {
        break;
      }
    } catch (err: unknown) {
      if (err instanceof BlockedOutboundTargetError) {
        blockedReason = err.publicReason;
      }
      break;
    }
  }

  return {
    initialUrl: hops[0],
    finalUrl: currentUrl.toString(),
    hops,
    blockedReason,
    passiveMode: !allowActiveDestination,
    stoppedAtNonShortenerHop,
  };
}

/**
 * Active root-page `<title>` fetch:
 * Restricted strictly to authenticated CTI analyst probes (`allowActiveProbe === true`).
 * Public consumer triage NEVER calls this against arbitrary attacker-controlled domains.
 */
export async function fetchPageTitleHardened(
  rawHost: string,
  options?: { allowActiveProbe?: boolean }
): Promise<string | null> {
  if (
    options?.allowActiveProbe !== true ||
    process.env.KOBOGUARD_PASSIVE_XRAY_ONLY === "true" ||
    !webIntelBreaker.allowRequest()
  ) {
    return null;
  }
  const check = parseAndValidateExternalUrl(`https://${rawHost}`);
  if (!check.ok || !check.url) return null;
  try {
    const res = await pinnedSafeHttpRequest(check.url, "GET");
    if (res.statusCode < 200 || res.statusCode >= 300 || !res.bodySnippet) return null;
    const m = res.bodySnippet.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
    if (!m?.[1]) return null;
    return m[1].replace(/\s+/g, " ").trim().slice(0, 140);
  } catch {
    return null;
  }
}

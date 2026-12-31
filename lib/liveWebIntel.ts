/**
 * KòbòGuard Live Internet Intelligence, Link check & Multi-Image OCR Engine (`lib/liveWebIntel.ts`):
 * - SSRF-hardened (`isSafeExternalHost` + `isSafePublicIp` on all DNS A/AAAA & HTTP redirect hops).
 * - Safe Shortlink Unmasker & Link check (`unrollUrlSafely` via `redirect: "manual"`).
 * - Live OpenPhish Active Phishing Feed check (`https://openphish.com/feed.txt`).
 * - Live DNS (`A`/`AAAA`/`MX`/`TXT`/`NS`), Registry RDAP (`Verisign`/`PIR`/`IANA`),
 *   Certificate Transparency (`crt.sh`), Disposable-Email APIs (`Kickbox`/`Debounce`),
 *   and Open Web Search (`StackExchange Security`, `Hacker News`, `Wikipedia`).
 */

import crypto from "node:crypto";
import dns from "node:dns/promises";
import { recognizeImage } from "@/lib/ocrPool";
import {
  EmailForensicsReport,
  analyzeRawEmailMessage,
  isEmlAttachment,
  looksLikeRawEmailHeaders,
} from "@/lib/emailForensics";
import {
  fetchPageTitleHardened,
  isKnownUrlShortener,
  unrollUrlHardened,
} from "@/lib/linkXray";
import { isSafeExternalHost, isSafePublicIp } from "@/lib/securityGuardrails";
import {
  backgroundQueue,
  rdapBreaker,
  retryWithBackoffAndJitter,
  triageCache,
  webIntelBreaker,
  withTimeout,
} from "@/lib/systemDesign";

export interface WebCitation {
  title: string;
  url: string;
  snippet?: string;
  source?: string;
}

export interface CertTransparencySummary {
  certCount: number;
  firstIssuedAt: string | null;
  latestIssuedAt: string | null;
  issuer: string | null;
}

export interface LinkXrayResult {
  initialUrl: string;
  finalUrl: string;
  finalDomain: string;
  redirectHops: string[];
  wasShortenedOrRedirected: boolean;
  listedOnOpenPhish: boolean;
  rdapAgeDays: number | null;
  rdapRegisteredAt?: string | null;
  registrar?: string | null;
  hostingCountry?: string | null;
  certCount?: number | null;
  firstCertIssuedAt?: string | null;
  certIssuer?: string | null;
  communityReportCount?: number | null;
  communityWarningActive?: boolean;
  regulatorCheckNote?: string | null;
  hasWebARecord: boolean;
  isHeadlessMailOnly: boolean;
  livePageTitle: string | null;
}

export interface DomainLiveIntel {
  domain: string;
  sourceContext: "email" | "url" | "text";
  hasWebARecord: boolean;
  hasMxRecord: boolean;
  mxHosts: string[];
  nameservers: string[];
  hasSpf: boolean;
  isDisposableEmailService: boolean;
  isCatchAllEmailRelay: boolean;
  isHeadlessMailOnlyDomain: boolean;
  listedOnOpenPhish: boolean;
  rdapAgeDays: number | null;
  rdapRegisteredAt: string | null;
  registrar?: string | null;
  hostingCountry?: string | null;
  rdapUrl: string | null;
  livePageTitle: string | null;
  certCount: number | null;
  firstCertIssuedAt?: string | null;
  certIssuer?: string | null;
  riskScore: number;
  riskReasons: string[];
}

export interface OcrFrameResult {
  index: number;
  fileName: string;
  text: string;
  confidence: number;
}

export interface LiveInternetReport {
  ocrFrames: OcrFrameResult[];
  combinedOcrText: string;
  emailForensics: EmailForensicsReport[];
  combinedEmailText: string;
  extractedEmails: string[];
  domains: DomainLiveIntel[];
  linkXrays: LinkXrayResult[];
  webSources: WebCitation[];
  searchQueries: string[];
  riskFlags: string[];
  verifiedEvidence: string[];
}

const WELL_KNOWN_CONSUMER_MAIL_PROVIDERS = new Set([
  "gmail.com",
  "googlemail.com",
  "yahoo.com",
  "ymail.com",
  "outlook.com",
  "hotmail.com",
  "live.com",
  "msn.com",
  "icloud.com",
  "me.com",
  "proton.me",
  "protonmail.com",
  "aol.com",
  "zoho.com",
]);

const WELL_KNOWN_BENIGN_PLATFORMS = new Set([
  "whatsapp.com",
  "telegram.org",
  "t.me",
  "apple.com",
  "google.com",
  "android.com",
]);

const EMAIL_FORWARDING_OR_TEMP_MX_PATTERNS = [
  /mx\.cloudflare\.net$/i,
  /improvmx\.com$/i,
  /forwardemail\.net$/i,
  /anonaddy\.me$/i,
  /addy\.io$/i,
  /simplelogin\.co$/i,
  /temp-?mail/i,
  /1secmail/i,
  /guerrillamail/i,
  /mailinator/i,
  /yopmail/i,
];

export async function extractTextFromImages(
  images: Array<{ name?: string; base64: string; mimeType: string }>
): Promise<OcrFrameResult[]> {
  const validImages = images.filter(
    (img) =>
      img.base64 &&
      img.mimeType.startsWith("image/") &&
      img.mimeType !== "image/svg+xml"
  );
  if (validImages.length === 0) return [];

  const results: OcrFrameResult[] = [];
  const uncachedIndices: number[] = [];

  for (let i = 0; i < validImages.length; i += 1) {
    const img = validImages[i];
    const digest = crypto.createHash("sha256").update(img.base64).digest("hex").slice(0, 24);
    const cached = triageCache.get(`ocr:img:${digest}`) as
      | { text: string; confidence: number }
      | undefined;
    if (cached) {
      results[i] = {
        index: i + 1,
        fileName: img.name ?? `screenshot-${i + 1}.jpg`,
        text: cached.text,
        confidence: cached.confidence,
      };
    } else {
      uncachedIndices.push(i);
    }
  }

  if (uncachedIndices.length === 0) return results;

  // Shared, bounded worker pool (lib/ocrPool.ts), never one tesseract worker per request.
  for (const idx of uncachedIndices) {
    const img = validImages[idx];
    const fileName = img.name ?? `screenshot-${idx + 1}.jpg`;
    const rec = await recognizeImage(Buffer.from(img.base64, "base64"));
    if (!rec) {
      // Pool saturated: leave the frame unread rather than queue unbounded memory.
      results[idx] = { index: idx + 1, fileName, text: "", confidence: 0 };
      continue;
    }
    const cleanText = rec.text
      .replace(/\r/g, "")
      .replace(/[ \t]+\n/g, "\n")
      .replace(/\n{3,}/g, "\n\n")
      .trim();
    if (cleanText) {
      const digest = crypto.createHash("sha256").update(img.base64).digest("hex").slice(0, 24);
      triageCache.set(`ocr:img:${digest}`, { text: cleanText, confidence: rec.confidence }, 3600);
    }
    results[idx] = { index: idx + 1, fileName, text: cleanText, confidence: rec.confidence };
  }

  return results.filter(Boolean);
}

export function getApexDomain(rawHost: string): string {
  const clean = rawHost.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
  const parts = clean.split(".").filter(Boolean);
  if (parts.length <= 2) return clean;
  const secondLast = parts[parts.length - 2];
  const last = parts[parts.length - 1];
  if (last.length === 2 && ["com", "org", "gov", "edu", "net", "co"].includes(secondLast)) {
    return parts.slice(-3).join(".");
  }
  return parts.slice(-2).join(".");
}

export function resolveRdapEndpoint(apex: string): string | null {
  const tld = apex.split(".").pop()?.toLowerCase() ?? "";
  // NiRA (.ng / .com.ng) does not expose a public IANA-bootstrapped RDAP server;
  // treat .ng registration age strictly as unknown (null) without stalling on rdap.org 404s.
  if (tld === "ng") {
    return null;
  }
  if (tld === "com" || tld === "net") {
    return `https://rdap.verisign.com/${tld}/v1/domain/${encodeURIComponent(apex)}`;
  }
  if (tld === "org") {
    return `https://rdap.publicinterestregistry.org/rdap/domain/${encodeURIComponent(apex)}`;
  }
  return `https://rdap.org/domain/${encodeURIComponent(apex)}`;
}

function extractRegistrarFromRdapEntities(entities: unknown): string | null {
  if (!Array.isArray(entities)) return null;
  for (const ent of entities) {
    if (!ent || typeof ent !== "object") continue;
    const rec = ent as {
      roles?: unknown;
      vcardArray?: unknown;
      handle?: unknown;
    };
    const roles = Array.isArray(rec.roles) ? rec.roles.map((r) => String(r).toLowerCase()) : [];
    if (!roles.includes("registrar")) continue;
    if (Array.isArray(rec.vcardArray) && Array.isArray(rec.vcardArray[1])) {
      for (const prop of rec.vcardArray[1] as unknown[]) {
        if (Array.isArray(prop) && (prop[0] === "fn" || prop[0] === "org") && typeof prop[3] === "string") {
          const val = prop[3].trim();
          if (val) return val.slice(0, 80);
        }
      }
    }
    if (typeof rec.handle === "string" && rec.handle.trim()) {
      return rec.handle.trim().slice(0, 80);
    }
  }
  return null;
}

const REGION_DISPLAY =
  typeof Intl !== "undefined" && typeof Intl.DisplayNames === "function"
    ? new Intl.DisplayNames(["en-GB"], { type: "region" })
    : null;

function formatCountryCode(code: string | null | undefined): string | null {
  const clean = (code ?? "").trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(clean)) return null;
  if (clean === "ZZ" || clean === "XX") return null;
  try {
    const label = REGION_DISPLAY?.of(clean);
    return label && label !== clean ? `${label} (${clean})` : clean;
  } catch {
    return clean;
  }
}

export async function queryIpHostingCountry(
  publicIp: string,
  timeoutMs = 550
): Promise<string | null> {
  if (!publicIp || !isSafePublicIp(publicIp) || !rdapBreaker.allowRequest()) return null;
  const cachePrefix = publicIp.includes(":")
    ? publicIp.split(":").slice(0, 4).join(":")
    : publicIp.split(".").slice(0, 3).join(".");
  const cacheKey = `iprdap:country:${cachePrefix}`;
  const cached = triageCache.get(cacheKey) as string | null | undefined;
  if (cached !== undefined) return cached;

  try {
    const res = await fetch(`https://rdap.org/ip/${encodeURIComponent(publicIp)}`, {
      headers: { Accept: "application/rdap+json, application/json" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return null;
    const text = await res.text();
    if (!text.trim().startsWith("{")) return null;
    const json = JSON.parse(text) as { country?: string };
    const formatted = formatCountryCode(json.country);
    triageCache.set(cacheKey, formatted, 3600);
    return formatted;
  } catch {
    return null;
  }
}

export async function queryRdapLive(
  apex: string,
  timeoutMs = 650
): Promise<{
  ageDays: number | null;
  registeredAt: string | null;
  registrar: string | null;
  nameservers: string[];
  rdapUrl: string | null;
}> {
  const endpoint = resolveRdapEndpoint(apex);
  if (!endpoint || !isSafeExternalHost(apex) || !rdapBreaker.allowRequest()) {
    return { ageDays: null, registeredAt: null, registrar: null, nameservers: [], rdapUrl: endpoint };
  }

  try {
    const data = await retryWithBackoffAndJitter(
      async () => {
        const res = await fetch(endpoint, {
          headers: { Accept: "application/rdap+json, application/json" },
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (res.status === 404) return null;
        if (res.status >= 500 || res.status === 429) {
          const err = new Error(`RDAP ${res.status}`) as Error & { status?: number };
          err.status = res.status;
          throw err;
        }
        if (!res.ok) return null;
        const text = await res.text();
        if (!text.trim().startsWith("{")) return null;
        return JSON.parse(text) as {
          events?: Array<{ eventAction?: string; eventDate?: string }>;
          nameservers?: Array<{ ldhName?: string }>;
          entities?: unknown[];
        };
      },
      { timeoutMs, maxAttempts: 1, baseDelayMs: 150, breaker: rdapBreaker, label: "rdap-live" }
    );

    if (!data) {
      return { ageDays: null, registeredAt: null, registrar: null, nameservers: [], rdapUrl: endpoint };
    }

    const reg = data.events?.find(
      (e) => e.eventAction === "registration" || e.eventAction === "registered"
    );
    const regDate = reg?.eventDate ?? null;
    const ageDays =
      regDate && !Number.isNaN(Date.parse(regDate))
        ? Math.max(0, Math.floor((Date.now() - Date.parse(regDate)) / 86_400_000))
        : null;
    const registrar = extractRegistrarFromRdapEntities(data.entities);
    const nameservers = (data.nameservers ?? [])
      .map((n) => (n.ldhName ?? "").toLowerCase())
      .filter(Boolean);

    return { ageDays, registeredAt: regDate, registrar, nameservers, rdapUrl: endpoint };
  } catch {
    return { ageDays: null, registeredAt: null, registrar: null, nameservers: [], rdapUrl: endpoint };
  }
}

/**
 * Fetches & caches the live OpenPhish public feed (`https://openphish.com/feed.txt`) for 15 minutes
 * so KòbòGuard checks every submitted domain/URL against active global phishing infrastructure!
 */
export async function getLiveOpenPhishSet(timeoutMs = 650): Promise<{
  urls: Set<string>;
  hosts: Set<string>;
  rawList: string[];
}> {
  if (!webIntelBreaker.allowRequest()) {
    return { urls: new Set(), hosts: new Set(), rawList: [] };
  }
  try {
    const { value } = await triageCache.getOrCompute("openphish:live_feed", 900, async () => {
      const res = await withTimeout(
        fetch("https://openphish.com/feed.txt", {
          headers: { "User-Agent": "KoboGuardThreatDefense/2.3" },
        }),
        timeoutMs,
        "openphish-feed"
      );
      if (!res.ok) return [] as string[];
      const txt = await res.text();
      return txt
        .split("\n")
        .map((l) => l.trim())
        .filter((l) => l.startsWith("http"))
        .slice(0, 1500);
    });

    const rawList = (value as string[]) ?? [];
    const urls = new Set<string>();
    const hosts = new Set<string>();
    for (const u of rawList) {
      urls.add(u.toLowerCase().replace(/\/$/, ""));
      try {
        hosts.add(new URL(u).hostname.toLowerCase());
      } catch {
        // skip
      }
    }
    return { urls, hosts, rawList };
  } catch {
    return { urls: new Set(), hosts: new Set(), rawList: [] };
  }
}

/**
 * SSRF-Safe Shortlink Unmasker (`redirect: "manual"` up to 4 hops):
 * Resolves DNS first and blocks any private/loopback/metadata IP at every hop.
 */
export async function unrollUrlSafely(rawUrl: string): Promise<{
  initialUrl: string;
  finalUrl: string;
  hops: string[];
}> {
  const res = await unrollUrlHardened(rawUrl);
  return {
    initialUrl: res.initialUrl,
    finalUrl: res.finalUrl,
    hops: res.hops,
  };
}

async function checkDisposableApisLive(apex: string): Promise<boolean> {
  if (
    WELL_KNOWN_CONSUMER_MAIL_PROVIDERS.has(apex) ||
    !isSafeExternalHost(apex) ||
    !webIntelBreaker.allowRequest()
  ) {
    return false;
  }

  const [kickbox, debounce] = await Promise.allSettled([
    withTimeout(
      fetch(`https://open.kickbox.com/v1/disposable/${encodeURIComponent(apex)}`, {
        signal: AbortSignal.timeout(600),
      }).then((r) => (r.ok ? (r.json() as Promise<{ disposable?: boolean }>) : null)),
      650,
      "kickbox-disposable"
    ),
    withTimeout(
      fetch(`https://disposable.debounce.io/?email=${encodeURIComponent(`verify@${apex}`)}`, {
        signal: AbortSignal.timeout(600),
      }).then((r) => (r.ok ? (r.json() as Promise<{ disposable?: string | boolean }>) : null)),
      650,
      "debounce-disposable"
    ),
  ]);

  const kbFlag = kickbox.status === "fulfilled" && kickbox.value?.disposable === true;
  const dbFlag =
    debounce.status === "fulfilled" &&
    (debounce.value?.disposable === true || debounce.value?.disposable === "true");
  return kbFlag || dbFlag;
}

async function fetchLiveWebpageTitleSafe(
  host: string,
  resolvedV4: string[],
  resolvedV6: string[]
): Promise<string | null> {
  const allIps = [...resolvedV4, ...resolvedV6];
  if (allIps.length === 0 || allIps.some((ip) => !isSafePublicIp(ip))) return null;
  return fetchPageTitleHardened(host);
}

function cleanCertIssuer(rawIssuer?: string | null): string | null {
  if (!rawIssuer) return null;
  const orgMatch = rawIssuer.match(/(?:^|,\s*)O=([^,]+)/i);
  if (orgMatch?.[1]) return orgMatch[1].replace(/^"+|"+$/g, "").trim().slice(0, 60);
  const cnMatch = rawIssuer.match(/(?:^|,\s*)CN=([^,]+)/i);
  if (cnMatch?.[1]) return cnMatch[1].replace(/^"+|"+$/g, "").trim().slice(0, 60);
  return rawIssuer.trim().slice(0, 60) || null;
}

export async function queryCertTransparencySummary(
  apex: string,
  timeoutMs = 2500
): Promise<CertTransparencySummary | null> {
  if (!isSafeExternalHost(apex) || !webIntelBreaker.allowRequest()) return null;
  try {
    const res = await withTimeout(
      fetch(`https://crt.sh/?q=${encodeURIComponent(apex)}&output=json`, {
        headers: { Accept: "application/json" },
      }),
      timeoutMs,
      `crtsh-${apex}`
    );
    if (!res.ok) return null;
    const text = await res.text();
    if (!text.trim().startsWith("[")) return null;
    const arr = JSON.parse(text) as Array<{
      not_before?: string;
      entry_timestamp?: string;
      issuer_name?: string;
    }>;
    if (!Array.isArray(arr)) return null;
    if (arr.length === 0) {
      return { certCount: 0, firstIssuedAt: null, latestIssuedAt: null, issuer: null };
    }
    let earliestMs = Infinity;
    let latestMs = -Infinity;
    let firstIso: string | null = null;
    let latestIso: string | null = null;
    let latestIssuer: string | null = null;
    for (const row of arr.slice(0, 400)) {
      const rawDate = row?.not_before || row?.entry_timestamp;
      if (!rawDate) continue;
      const ms = Date.parse(rawDate);
      if (Number.isNaN(ms)) continue;
      if (ms < earliestMs) {
        earliestMs = ms;
        firstIso = new Date(ms).toISOString().slice(0, 10);
      }
      if (ms > latestMs) {
        latestMs = ms;
        latestIso = new Date(ms).toISOString().slice(0, 10);
        latestIssuer = cleanCertIssuer(row?.issuer_name);
      }
    }
    return {
      certCount: arr.length,
      firstIssuedAt: firstIso,
      latestIssuedAt: latestIso,
      issuer: latestIssuer,
    };
  } catch {
    return null;
  }
}

export async function inspectDomainOnInternet(
  rawHost: string,
  sourceContext: "email" | "url" | "text"
): Promise<DomainLiveIntel> {
  const host = rawHost.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
  const apex = getApexDomain(host);
  const cacheKey = `webintel:domain:v2:${sourceContext}:${host}`;

  const { value } = await triageCache.getOrCompute(cacheKey, 1800, async () => {
    if (!isSafeExternalHost(host)) {
      return {
        domain: host,
        sourceContext,
        hasWebARecord: false,
        hasMxRecord: false,
        mxHosts: [],
        nameservers: [],
        hasSpf: false,
        isDisposableEmailService: false,
        isCatchAllEmailRelay: false,
        isHeadlessMailOnlyDomain: false,
        listedOnOpenPhish: false,
        rdapAgeDays: null,
        rdapRegisteredAt: null,
        rdapUrl: null,
        livePageTitle: null,
        certCount: null,
        riskScore: 60,
        riskReasons: [`Blocked private/local address '${host}' (SSRF security protection).`],
      } satisfies DomainLiveIntel;
    }

    // Critical verdict signals (DNS, RDAP, OpenPhish, Disposable MX) run within a tight 900ms parallel budget via Promise.allSettled;
    // slow non-verdict enrichment (`crt.sh` CT logs) is deferred asynchronously off the critical path!
    const [
      aSettled,
      aaaaSettled,
      mxSettled,
      txtSettled,
      nsSettled,
      rdapSettled,
      disposableSettled,
      openPhishSettled,
      crtFastSettled,
    ] = await Promise.allSettled([
      withTimeout(dns.resolve4(host), 650, "dns-a"),
      withTimeout(dns.resolve6(host), 650, "dns-aaaa"),
      withTimeout(dns.resolveMx(apex), 650, "dns-mx"),
      withTimeout(dns.resolveTxt(apex), 650, "dns-txt"),
      withTimeout(dns.resolveNs(apex), 650, "dns-ns"),
      queryRdapLive(apex, 650),
      withTimeout(checkDisposableApisLive(apex), 650, "disposable-check"),
      getLiveOpenPhishSet(650),
      queryCertTransparencySummary(apex, 650),
    ]);

    const aRecords = aSettled.status === "fulfilled" ? aSettled.value : [];
    const aaaaRecords = aaaaSettled.status === "fulfilled" ? aaaaSettled.value : [];
    const mxRecords = mxSettled.status === "fulfilled" ? mxSettled.value : [];
    const txtRecords = txtSettled.status === "fulfilled" ? txtSettled.value : [];
    const nsRecords = nsSettled.status === "fulfilled" ? nsSettled.value : [];
    const rdap =
      rdapSettled.status === "fulfilled"
        ? rdapSettled.value
        : { ageDays: null, registeredAt: null, registrar: null, nameservers: [], rdapUrl: null };
    const isDisposable = disposableSettled.status === "fulfilled" ? disposableSettled.value : false;
    const openPhish =
      openPhishSettled.status === "fulfilled"
        ? openPhishSettled.value
        : { urls: new Set<string>(), hosts: new Set<string>(), rawList: [] };

    const primaryPublicIp =
      [...aRecords, ...aaaaRecords].find((ip) => isSafePublicIp(ip)) ?? null;
    const hostingCountry = primaryPublicIp
      ? await queryIpHostingCountry(primaryPublicIp, 450)
      : null;

    const crtCacheKey = `crtsh:summary:${apex}`;
    let crtSummary = triageCache.get(crtCacheKey) as CertTransparencySummary | undefined;
    if (!crtSummary && crtFastSettled.status === "fulfilled" && crtFastSettled.value) {
      crtSummary = crtFastSettled.value;
      triageCache.set(crtCacheKey, crtSummary, 3600);
    }
    if (!crtSummary) {
      backgroundQueue.enqueue({
        jobId: `crtsh-${apex}`,
        jobType: "deferred_crtsh_enrichment",
        idempotencyKey: crtCacheKey,
        run: async () => {
          const summary = await queryCertTransparencySummary(apex, 3000);
          if (summary) triageCache.set(crtCacheKey, summary, 3600);
        },
      });
    }
    const certCount = crtSummary?.certCount ?? null;
    const firstCertIssuedAt = crtSummary?.firstIssuedAt ?? null;
    const certIssuer = crtSummary?.issuer ?? null;

    const hasWebARecord = aRecords.length > 0 || aaaaRecords.length > 0;
    const mxHosts = mxRecords
      .sort((a, b) => a.priority - b.priority)
      .map((m) => m.exchange.toLowerCase().replace(/\.$/, ""));
    const hasMxRecord = mxHosts.length > 0;
    const flatTxt = txtRecords.map((chunks) => chunks.join("")).join(" ");
    const hasSpf = /v=spf1/i.test(flatTxt);
    const listedOnOpenPhish = openPhish.hosts.has(host) || openPhish.hosts.has(apex);

    // Public consumer triage stays passive toward destination servers (no active HTTP GET to attacker hosts;
    // scam pages also cloak against datacenter IPs, so benign titles are never trusted).
    const livePageTitle: string | null = null;

    const isCatchAllEmailRelay = mxHosts.some((mx) =>
      EMAIL_FORWARDING_OR_TEMP_MX_PATTERNS.some((rx) => rx.test(mx))
    );

    const isKnownConsumerMail = WELL_KNOWN_CONSUMER_MAIL_PROVIDERS.has(apex);
    const isKnownBenignPlatform = WELL_KNOWN_BENIGN_PLATFORMS.has(apex);

    const isHeadlessMailOnlyDomain =
      !isKnownConsumerMail && !isKnownBenignPlatform && hasMxRecord && !hasWebARecord;

    let riskScore = 0;
    const riskReasons: string[] = [];

    if (listedOnOpenPhish) {
      riskScore += 95;
      riskReasons.push(
        `Domain '${host}' is actively listed on the live OpenPhish global phishing intelligence feed.`
      );
    }

    if (isDisposable) {
      riskScore += 70;
      riskReasons.push(
        `Live disposable-email directory confirms '${apex}' is a public burner/temp-mail service.`
      );
    }

    if (isHeadlessMailOnlyDomain) {
      riskScore += 55;
      riskReasons.push(
        `Live DNS shows '${apex}' has NO public website (NXDOMAIN A/AAAA record) while running active MX mail routing (${mxHosts.slice(0, 2).join(", ")}), characteristic of a custom burner domain used to trap 2FA/OTP codes.`
      );
    }

    if (!isKnownConsumerMail && isCatchAllEmailRelay && sourceContext === "email") {
      riskScore += 30;
      riskReasons.push(
        `Domain '${apex}' routes incoming mail through an email-forwarding/catch-all relay (${mxHosts[0]}), commonly abused for throwaway takeover inboxes.`
      );
    }

    // Objective age scoring (NOTE: never penalizes legitimate ccTLDs like .ng solely for TLD!)
    if (rdap.ageDays !== null && rdap.ageDays <= 180 && !isKnownConsumerMail && !isKnownBenignPlatform) {
      riskScore += rdap.ageDays <= 30 ? 42 : 24;
      riskReasons.push(
        `Live RDAP WHOIS shows '${apex}' was registered recently (${rdap.ageDays} days ago${
          rdap.registeredAt ? ` on ${rdap.registeredAt.slice(0, 10)}` : ""
        }).`
      );
    }

    if (
      !isKnownConsumerMail &&
      !isKnownBenignPlatform &&
      /\.(xyz|top|icu|buzz|vip|sbs|click|tk|ml)$/i.test(apex)
    ) {
      // Moderate risk signal (28 = SUSPICIOUS, not automatic SCAM_DETECTED without corroborating evidence!)
      riskScore += 28;
      riskReasons.push(
        `Domain '${apex}' uses a high-abuse TLD, verify official sender before trusting.`
      );
    }

    if (sourceContext === "url" && !hasWebARecord && !hasMxRecord) {
      riskScore += 25;
      riskReasons.push(`Domain '${host}' fails live DNS resolution (unregistered or taken down).`);
    }

    return {
      domain: host,
      sourceContext,
      hasWebARecord,
      hasMxRecord,
      mxHosts,
      nameservers: nsRecords.length > 0 ? nsRecords.map((n) => n.toLowerCase()) : rdap.nameservers,
      hasSpf,
      isDisposableEmailService: isDisposable,
      isCatchAllEmailRelay,
      isHeadlessMailOnlyDomain,
      listedOnOpenPhish,
      rdapAgeDays: rdap.ageDays,
      rdapRegisteredAt: rdap.registeredAt,
      registrar: rdap.registrar,
      hostingCountry,
      rdapUrl: rdap.rdapUrl,
      livePageTitle,
      certCount,
      firstCertIssuedAt,
      certIssuer,
      riskScore: Math.min(99, riskScore),
      riskReasons,
    } satisfies DomainLiveIntel;
  });

  return value as DomainLiveIntel;
}

export async function searchOpenWeb(queries: string[]): Promise<WebCitation[]> {
  const uniqueQueries = Array.from(new Set(queries.map((q) => q.trim()).filter(Boolean))).slice(
    0,
    3
  );
  if (uniqueQueries.length === 0 || !webIntelBreaker.allowRequest()) return [];

  const citations: WebCitation[] = [];
  const seenUrls = new Set<string>();

  const addCite = (c: WebCitation) => {
    if (!c.url || seenUrls.has(c.url)) return;
    seenUrls.add(c.url);
    citations.push(c);
  };

  await Promise.allSettled(
    uniqueQueries.map(async (q) => {
      const cacheKey = `webintel:search:${q.toLowerCase()}`;
      const { value } = await triageCache.getOrCompute(cacheKey, 1800, async () => {
        const localHits: WebCitation[] = [];
        const [secSe, hn, wiki] = await Promise.allSettled([
          withTimeout(
            fetch(
              `https://api.stackexchange.com/2.3/search/advanced?order=desc&sort=relevance&q=${encodeURIComponent(
                q
              )}&site=security&pagesize=2`
            ).then((r) =>
              r.ok
                ? (r.json() as Promise<{ items?: Array<{ title?: string; link?: string }> }>)
                : null
            ),
            3000,
            "stackexchange-security"
          ),
          withTimeout(
            fetch(
              `https://hn.algolia.com/api/v1/search?query=${encodeURIComponent(q)}&hitsPerPage=2`
            ).then((r) =>
              r.ok
                ? (r.json() as Promise<{
                    hits?: Array<{ title?: string; url?: string; objectID?: string }>;
                  }>)
                : null
            ),
            3000,
            "hn-algolia"
          ),
          withTimeout(
            fetch(
              `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(
                q
              )}&srlimit=1&format=json`
            ).then((r) =>
              r.ok
                ? (r.json() as Promise<{
                    query?: { search?: Array<{ title?: string; snippet?: string }> };
                  }>)
                : null
            ),
            3000,
            "wikipedia-search"
          ),
        ]);

        if (secSe.status === "fulfilled" && secSe.value?.items) {
          for (const item of secSe.value.items) {
            if (item.title && item.link) {
              localHits.push({
                title: item.title.replace(/&#39;/g, "'").replace(/&quot;/g, '"'),
                url: item.link,
                source: "Security StackExchange",
              });
            }
          }
        }

        if (hn.status === "fulfilled" && hn.value?.hits) {
          for (const hit of hn.value.hits) {
            if (hit.title) {
              localHits.push({
                title: hit.title,
                url: hit.url || `https://news.ycombinator.com/item?id=${hit.objectID}`,
                source: "Hacker News",
              });
            }
          }
        }

        if (wiki.status === "fulfilled" && wiki.value?.query?.search?.length) {
          const top = wiki.value.query.search[0];
          if (top?.title) {
            localHits.push({
              title: `${top.title}. Security Reference`,
              url: `https://en.wikipedia.org/wiki/${encodeURIComponent(top.title.replace(/ /g, "_"))}`,
              snippet: (top.snippet ?? "").replace(/<[^>]+>/g, ""),
              source: "Wikipedia",
            });
          }
        }

        return localHits;
      });

      for (const h of (value as WebCitation[]) ?? []) addCite(h);
    })
  );

  return citations.slice(0, 6);
}

export async function gatherLiveInternetIntel(params: {
  userMessage: string;
  mediaItems?: Array<{ name?: string; base64: string; mimeType: string }>;
}): Promise<LiveInternetReport> {
  const ocrFrames = await extractTextFromImages(params.mediaItems ?? []);
  // Rejoin mobile SMS URLs wrapped across line breaks by iOS/Android bubbles (e.g. `https://bit.ly/\nYelloRewards`)
  const rejoinWrappedUrls = (txt: string) =>
    txt
      .replace(/https?:\/([A-Za-z0-9.-]+\/)/gi, "https://$1")
      .replace(/(https?:\/\/[^\s"'<>]+\/)\s*\n\s*([A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]{2,64})/g, "$1$2");

  const combinedOcrText = ocrFrames
    .filter((f) => f.text)
    .map((f) => `[Screenshot ${f.index} (${f.fileName})]:\n${rejoinWrappedUrls(f.text)}`)
    .join("\n\n");

  // Unpack & forensically inspect any attached `.eml` / `.txt` email files or pasted RFC 5322 headers
  const emailForensics: EmailForensicsReport[] = [];
  for (const item of params.mediaItems ?? []) {
    if (!item.base64) continue;
    const isTxt = (item.name ?? "").toLowerCase().endsWith(".txt") || item.mimeType === "text/plain";
    if (isEmlAttachment(item) || isTxt) {
      try {
        const rawUtf8 = Buffer.from(item.base64, "base64").toString("utf-8");
        if (isEmlAttachment(item) || looksLikeRawEmailHeaders(rawUtf8)) {
          const report = await analyzeRawEmailMessage(
            rawUtf8,
            item.name || "Uploaded .eml Message"
          );
          emailForensics.push(report);
        }
      } catch {
        // Ignore unreadable binary masquerading as text
      }
    }
  }
  if (emailForensics.length === 0 && looksLikeRawEmailHeaders(params.userMessage || "")) {
    const pastedReport = await analyzeRawEmailMessage(
      params.userMessage,
      "Pasted RFC 5322 Email Headers"
    );
    emailForensics.push(pastedReport);
  }

  const combinedEmailText = emailForensics
    .map(
      (ef, i) =>
        `[Email ${i + 1} (${ef.sourceLabel}). Subject: ${ef.subject ?? "(none)"} | From: ${
          ef.fromRaw ?? "(none)"
        } | Reply-To: ${ef.replyToAddress ?? "(none)"} | Return-Path: ${
          ef.returnPathAddress ?? "(none)"
        } | SPF=${ef.authResults.spf}, DKIM=${ef.authResults.dkim}, DMARC=${
          ef.authResults.dmarc
        }]:\n${ef.extractedBodySnippet}\n${ef.extractedBodyUrls.join("\n")}\n${ef.attachments
          .map((a) => a.fileName)
          .join(" ")}`
    )
    .join("\n\n");

  const fullText = `${params.userMessage || ""}\n${combinedOcrText}\n${combinedEmailText}`.trim();
  const low = fullText.toLowerCase();

  const extractedEmails = new Set<string>();
  const domainTargets = new Map<string, "email" | "url" | "text">();
  const rawUrlsToXray: string[] = [];

  // 1. Extract emails (including UI-masked `da•••b@smtpany.com` or OCR `da b@smtpany.com`)
  const emailRegex =
    /(?:([A-Za-z0-9._%+-]{1,24}(?:[\s•*·._-]{1,12}[A-Za-z0-9._%+-]{1,24})?)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,14}))/g;
  for (const m of fullText.matchAll(emailRegex)) {
    const localPart = m[1].trim().replace(/\s+/g, "•");
    const domainPart = m[2].trim().toLowerCase().replace(/[.,;:!?)]+$/, "");
    if (domainPart.includes(".")) {
      extractedEmails.add(`${localPart}@${domainPart}`);
      domainTargets.set(domainPart, "email");
    }
  }

  // 2. Extract URLs & domains
  const urlOrDomainRegex =
    /(?:https?:\/\/[^\s<>'")]+|\b(?:[a-z0-9-]+\.)+(?:com|ng|org|net|xyz|top|icu|buzz|vip|sbs|click|shop|online|site|app|io|co|ly|me|info|biz|dev|cc|ru|cn|tk|ml)(?:\/[^\s<>'")]*)?)/gi;
  for (const m of fullText.matchAll(urlOrDomainRegex)) {
    const raw = m[0].replace(/[.,;:!?)]+$/, "");
    if (/\.(apk|xapk|apkm|ogg|mp3|wav|png|jpg|jpeg)$/i.test(raw) && !raw.includes("/")) {
      continue;
    }
    try {
      const u = new URL(raw.startsWith("http") ? raw : `https://${raw}`);
      const host = u.hostname.toLowerCase();
      if (host.includes(".") && !domainTargets.has(host)) {
        const isUrl = raw.includes("/") || raw.startsWith("http");
        domainTargets.set(host, isUrl ? "url" : "text");
        if (
          rawUrlsToXray.length < 3 &&
          (isUrl || !WELL_KNOWN_CONSUMER_MAIL_PROVIDERS.has(getApexDomain(host)))
        ) {
          rawUrlsToXray.push(raw.startsWith("http") ? raw : `https://${raw}`);
        }
      }
    } catch {
      // ignore
    }
  }

  // 3. Unroll known shortlinks safely (Link check); non-shortener URLs stay passive without redundant pre-DNS pass!
  const unrolledResults = await Promise.all(
    rawUrlsToXray.map(async (u) => {
      try {
        const parsedHost = new URL(u.startsWith("http") ? u : `https://${u}`).hostname.toLowerCase();
        if (!isKnownUrlShortener(parsedHost)) {
          const normalized = u.startsWith("http") ? u : `https://${u}`;
          return { initialUrl: normalized, finalUrl: normalized, hops: [normalized] };
        }
      } catch {
        // fall through to unrollUrlSafely validation
      }
      return withTimeout(unrollUrlSafely(u), 1200, "shortlink-unroll").catch(() => ({
        initialUrl: u,
        finalUrl: u,
        hops: [u],
      }));
    })
  );
  for (const ur of unrolledResults) {
    try {
      const finalHost = new URL(ur.finalUrl).hostname.toLowerCase();
      if (finalHost.includes(".") && !domainTargets.has(finalHost)) {
        domainTargets.set(finalHost, "url");
      }
    } catch {
      // skip
    }
  }

  const domainsToInspect = Array.from(domainTargets.entries()).slice(0, 5);
  const shouldCheckOpenPhish = domainsToInspect.length > 0 || unrolledResults.length > 0;
  const [domainIntels, openPhish] = await Promise.all([
    Promise.all(
      domainsToInspect.map(([host, ctx]) =>
        withTimeout(inspectDomainOnInternet(host, ctx), 750, `domain-intel:${host}`).catch(() => ({
          domain: host,
          sourceContext: ctx,
          hasWebARecord: false,
          hasMxRecord: false,
          mxHosts: [],
          nameservers: [],
          hasSpf: false,
          isDisposableEmailService: false,
          isCatchAllEmailRelay: false,
          isHeadlessMailOnlyDomain: false,
          listedOnOpenPhish: false,
          rdapAgeDays: null,
          rdapRegisteredAt: null,
          registrar: null,
          hostingCountry: null,
          rdapUrl: null,
          livePageTitle: null,
          certCount: null,
          firstCertIssuedAt: null,
          certIssuer: null,
          riskScore: ctx === "url" ? 25 : 0,
          riskReasons: [],
        } satisfies DomainLiveIntel))
      )
    ),
    shouldCheckOpenPhish
      ? getLiveOpenPhishSet(900)
      : Promise.resolve({ urls: new Set<string>(), hosts: new Set<string>(), rawList: [] as string[] }),
  ]);
  const linkXrays: LinkXrayResult[] = unrolledResults.map((ur) => {
    let finalDomain = "";
    try {
      finalDomain = new URL(ur.finalUrl).hostname.toLowerCase();
    } catch {
      finalDomain = ur.finalUrl;
    }
    const domIntel = domainIntels.find((d) => d.domain === finalDomain);
    const normInit = ur.initialUrl.toLowerCase().replace(/\/$/, "");
    const normFinal = ur.finalUrl.toLowerCase().replace(/\/$/, "");
    const listedUrl =
      openPhish.urls.has(normInit) ||
      openPhish.urls.has(normFinal) ||
      Boolean(domIntel?.listedOnOpenPhish);

    return {
      initialUrl: ur.initialUrl,
      finalUrl: ur.finalUrl,
      finalDomain,
      redirectHops: ur.hops,
      wasShortenedOrRedirected: ur.hops.length > 1,
      listedOnOpenPhish: listedUrl,
      rdapAgeDays: domIntel?.rdapAgeDays ?? null,
      rdapRegisteredAt: domIntel?.rdapRegisteredAt ?? null,
      registrar: domIntel?.registrar ?? null,
      hostingCountry: domIntel?.hostingCountry ?? null,
      certCount: domIntel?.certCount ?? null,
      firstCertIssuedAt: domIntel?.firstCertIssuedAt ?? null,
      certIssuer: domIntel?.certIssuer ?? null,
      hasWebARecord: domIntel?.hasWebARecord ?? false,
      isHeadlessMailOnly: domIntel?.isHeadlessMailOnlyDomain ?? false,
      livePageTitle: domIntel?.livePageTitle ?? null,
    };
  });

  // Build search queries & verified evidence summary
  const searchQueries: string[] = [];
  const verifiedEvidence: string[] = [];

  if (ocrFrames.some((f) => f.text.length > 0)) {
    verifiedEvidence.push(
      `OCR verified text across ${ocrFrames.filter((f) => f.text.length > 0).length} screenshot(s).`
    );
  }

  for (const ef of emailForensics) {
    verifiedEvidence.push(
      `RFC 5322 Email Forensics [${ef.sourceLabel}]: From=${ef.fromAddress ?? "unknown"}, Reply-To=${
        ef.replyToAddress ?? "same"
      }, SPF=${ef.authResults.spf.toUpperCase()}, DKIM=${ef.authResults.dkim.toUpperCase()}, DMARC=${ef.authResults.dmarc.toUpperCase()} (DNS _dmarc=${
        ef.liveDnsPolicy.dmarcPolicy
      }), Risk=${ef.riskLevel} (${ef.riskScore}/99).`
    );
    for (const r of ef.riskReasons.slice(0, 4)) {
      verifiedEvidence.push(`Email Header Alert: ${r}`);
    }
  }

  for (const d of domainIntels) {
    verifiedEvidence.push(
      `DNS/RDAP [${d.domain}]: Web A=${d.hasWebARecord ? "present" : "NXDOMAIN"}, MX=${
        d.mxHosts[0] ?? "none"
      }, Age=${d.rdapAgeDays !== null ? `${d.rdapAgeDays}d` : "unknown"}${
        d.registrar ? `, Registrar=${d.registrar}` : ""
      }${d.hostingCountry ? `, Hosting=${d.hostingCountry}` : ""}${
        d.certCount !== null
          ? `, Certs=${d.certCount}${d.firstCertIssuedAt ? ` (first ${d.firstCertIssuedAt})` : ""}`
          : ""
      }${d.listedOnOpenPhish ? ", LISTED ON OPENPHISH LIVE FEED" : ""}.`
    );
    if (
      !WELL_KNOWN_CONSUMER_MAIL_PROVIDERS.has(d.domain) &&
      !WELL_KNOWN_BENIGN_PLATFORMS.has(d.domain)
    ) {
      searchQueries.push(`${d.domain} phishing OR disposable email`);
    }
  }

  for (const x of linkXrays) {
    if (x.wasShortenedOrRedirected) {
      verifiedEvidence.push(
        `Link check unrolled '${x.initialUrl}' → '${x.finalUrl}' (${x.redirectHops.length - 1} redirect hop(s)).`
      );
    }
  }

  if (/reset\s+now\s+via\s+sms|email\s+will\s+be\s+reset|check\s+your\s+email/i.test(low)) {
    searchQueries.push("telegram hacked login email reset via sms");
  }
  if (/account\s+in\s+review|follows\s+our\s+terms\s+of\s+service/i.test(low)) {
    searchQueries.push("whatsapp account in review hacked stolen");
  }

  const webSources: WebCitation[] = [];
  const seenUrls = new Set<string>();
  const pushSource = (c: WebCitation) => {
    if (!c.url || seenUrls.has(c.url)) return;
    seenUrls.add(c.url);
    webSources.push(c);
  };

  for (const d of domainIntels) {
    if (d.listedOnOpenPhish) {
      pushSource({
        title: `OpenPhish Live Threat Feed Match: ${d.domain}`,
        url: "https://openphish.com/",
        snippet: `Domain '${d.domain}' is currently active in the OpenPhish global phishing feed.`,
        source: "OpenPhish Live CTI",
      });
    }
    if (
      !WELL_KNOWN_CONSUMER_MAIL_PROVIDERS.has(d.domain) &&
      !WELL_KNOWN_BENIGN_PLATFORMS.has(d.domain)
    ) {
      if (d.rdapUrl && (d.rdapAgeDays !== null || d.nameservers.length > 0)) {
        pushSource({
          title: `Live RDAP WHOIS: ${d.domain} (${
            d.rdapAgeDays !== null ? `registered ${d.rdapAgeDays}d ago` : "active record"
          }, MX: ${d.mxHosts[0] ?? "none"}, Web A: ${d.hasWebARecord ? "yes" : "NXDOMAIN"})`,
          url: d.rdapUrl,
          snippet: d.riskReasons[0] ?? `Nameservers: ${d.nameservers.slice(0, 2).join(", ")}`,
          source: "Live Registry RDAP + DNS",
        });
      }
      if (d.certCount !== null && d.certCount > 0) {
        pushSource({
          title: `Certificate Transparency Log: ${d.domain} (${d.certCount} TLS cert records)`,
          url: `https://crt.sh/?q=${encodeURIComponent(d.domain)}`,
          source: "crt.sh CT Log",
        });
      }
    }
  }

  if (/telegram|reset\s+now\s+via\s+sms|email\s+will\s+be\s+reset/i.test(low)) {
    pushSource({
      title: "Telegram Login Email & Two-Step Verification Recovery FAQ",
      url: "https://telegram.org/faq#q-how-does-two-step-verification-work",
      snippet:
        "How Telegram login emails, SMS resets, and active session termination work after unauthorized access.",
      source: "Telegram Official Security",
    });
  }
  if (/whatsapp|account\s+in\s+review|stolen\s+phone\s+and\s+accounts/i.test(low)) {
    pushSource({
      title: "WhatsApp Help Center. Recovering Stolen or Reviewed Accounts",
      url: "https://faq.whatsapp.com/1131652977717250",
      snippet:
        "Official steps when your WhatsApp account is stolen, placed in review, or locked with an attacker's Two-Step PIN.",
      source: "WhatsApp Help Center",
    });
  }

  // Defer slow open-web search (`StackExchange`/`HN`/`Wikipedia`) off the blocking verdict path:
  // serve immediately if cached, otherwise warm asynchronously in the background queue.
  for (const q of searchQueries.slice(0, 2)) {
    const cachedHits = triageCache.get(`websearch:${q.toLowerCase()}`) as WebCitation[] | undefined;
    if (Array.isArray(cachedHits)) {
      for (const h of cachedHits) pushSource(h);
    }
  }
  // Open-web citation search sends domains taken from the user's message to StackExchange, HN
  // Algolia and Wikipedia. It only adds supporting citations (never the verdict), so it is opt-in:
  // fewer third parties receive user-derived data by default (docs/LAUNCH_PLAN.md, item 19).
  if (searchQueries.length > 0 && process.env.KOBOGUARD_ENABLE_OPEN_WEB_SEARCH === "true") {
    backgroundQueue.enqueue({
      jobId: `websearch-${crypto.randomUUID().slice(0, 8)}`,
      jobType: "deferred_open_web_citations",
      idempotencyKey: `websearch-warm:${searchQueries[0].toLowerCase().slice(0, 48)}`,
      run: async () => {
        await searchOpenWeb(searchQueries);
      },
    });
  }

  const riskFlags = [
    ...emailForensics.flatMap((ef) => ef.riskReasons),
    ...domainIntels.flatMap((d) => d.riskReasons),
    ...linkXrays
      .filter((x) => x.listedOnOpenPhish)
      .map((x) => `URL '${x.finalUrl}' matched the live OpenPhish phishing feed.`),
  ];

  return {
    ocrFrames,
    combinedOcrText,
    emailForensics,
    combinedEmailText,
    extractedEmails: Array.from(extractedEmails),
    domains: domainIntels,
    linkXrays,
    webSources: webSources.slice(0, 8),
    searchQueries,
    riskFlags,
    verifiedEvidence,
  };
}

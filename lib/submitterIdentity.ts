/**
 * Web Submitter Counting & Carrier-Grade NAT (CGNAT) Sybil Mitigation (`lib/submitterIdentity.ts`):
 *
 * Why pure IP-based counting fails on Nigerian mobile networks (MTN, Airtel, Glo, 9mobile):
 *   1. Under-counting (CGNAT collision): Mobile operators place thousands of unrelated subscribers
 *      behind a single shared Carrier-Grade NAT IPv4 egress address. Keying submitters solely by IP
 *      collapses independent victims on the same carrier tower/gateway into `1` submitter.
 *   2. Over-counting (IP rotation & cookie clearing): A single user toggling Airplane mode, switching
 *      between SIM1/SIM2/Wi-Fi, or clearing browser storage acquires a new IP or token, allowing one
 *      person to appear as multiple submitters.
 *
 * KòbòGuard's Full-Retention-Window IP Cap (`MAX_TOKENS_PER_IP_PER_TARGET_RETENTION = 2`):
 *   - Note why a per-24h cap is insufficient: if an IP could mint 2 tokens on UTC Day 1 and 2 new
 *     tokens on UTC Day 2, a single IP clearing cookies across two days would produce 4 distinct
 *     tokens across 2 UTC days — meeting the `>= 3` tokens & `>= 2` days warning threshold!
 *   - Therefore, KòbòGuard caps distinct submitter tokens per `(indicator, clientIpBucket)` at `2`
 *     across the ENTIRE 30-day indicator retention window (`RETENTION_CAP_TTL_SECONDS = 30 * 86_400`,
 *     stored in Upstash Redis `koboguard:ipcap:v1:<hmac>` + in-memory mirror without any daily reset).
 *   - Consequently, a single unchanging IP address can NEVER produce more than `2` distinct tokens
 *     for the same indicator across the full 30-day window (`< 3` threshold), while two real CGNAT
 *     users sharing one carrier gateway IP with distinct `HttpOnly` signed cookies (`koboguard_sub_v1`)
 *     still count separately.
 *   - Residual multi-IP limitation (stated openly): An adversary who BOTH clears cookies AND rotates
 *     across `>= 2` distinct carrier/Wi-Fi IP addresses across `>= 2` UTC days can still synthesize
 *     `>= 3` tokens, and `> 2` genuine victims behind the exact same CGNAT IP for the exact same
 *     indicator within 30 days are capped at `2`. Therefore, anonymous web reports NEVER auto-promote
 *     any IOC to `verified_malicious` (which strictly requires two authenticated human analysts).
 */

import crypto from "node:crypto";
import { getUpstashConfig, getUpstashJson, setUpstashJson } from "@/lib/distributedStore";

export const SUBMITTER_COOKIE_NAME = "koboguard_sub_v1";
export const SUBMITTER_COOKIE_MAX_AGE_SECONDS = 30 * 86_400;
export const MAX_TOKENS_PER_IP_PER_TARGET_RETENTION = 2;
const RETENTION_CAP_TTL_SECONDS = 30 * 86_400;

export const SUBMITTER_COUNTING_METHODOLOGY = {
  metricName: "distinctSubmitterTokens",
  unitDefinition:
    "Distinct keyed-HMAC pseudonymous submitter tokens (HttpOnly HMAC-signed browser cookie `koboguard_sub_v1` on web; webhook-verified chat ID on Telegram), capped at 2 distinct tokens per (indicator, client IP) across the full 30-day retention window.",
  cgnatTradeoff:
    "Mobile carriers (MTN, Airtel, Glo, 9mobile) share IPv4 addresses via Carrier-Grade NAT (CGNAT): pure IP counting under-counts independent mobile victims sharing one gateway IP and over-counts a single user rotating IPs across SIMs/Wi-Fi. Signed HttpOnly cookies distinguish up to 2 concurrent CGNAT users per IP per indicator while capping any single unchanging IP at 2 tokens across the entire 30-day retention window (below the 3-token threshold even across multiple UTC days).",
  residualLimitation:
    "An actor rotating across >= 2 distinct mobile/Wi-Fi IPs across >= 2 UTC days while clearing cookies can still synthesize >= 3 tokens, and > 2 genuine CGNAT users on one IP for the same indicator within 30 days are capped at 2. Anonymous web tokens remain a heuristic signal and never auto-promote an indicator to `verified_malicious` (two-analyst IdP approval required).",
} as const;

interface IpTargetRetentionBucket {
  expiresAtMs: number;
  tokens: string[];
}

const ipTargetBuckets = new Map<string, IpTargetRetentionBucket>();

function deriveSubmitterCookieKey(): Buffer {
  const dedicated = (process.env.KOBOGUARD_SUBMITTER_COOKIE_SECRET ?? "").trim();
  const base =
    dedicated ||
    (process.env.KOBOGUARD_IOC_HASH_SALT ?? "").trim() ||
    "koboguard-dev-only-submitter-cookie-key-v1";
  return crypto
    .createHmac("sha256", "koboguard-submitter-cookie-domain-separation-v1")
    .update(base)
    .digest();
}

function hashIpTargetKey(clientIpKey: string, targetScope: string): string {
  return crypto
    .createHmac("sha256", deriveSubmitterCookieKey())
    .update(`ipcap:v1:${clientIpKey}|${targetScope}`)
    .digest("hex")
    .slice(0, 40);
}

function signSubmitterPayload(unsignedPayload: string): string {
  return crypto
    .createHmac("sha256", deriveSubmitterCookieKey())
    .update(unsignedPayload)
    .digest("base64url");
}

export function issueSignedSubmitterCookie(nowMs = Date.now()): {
  tokenId: string;
  cookieValue: string;
} {
  const issuedUnix = Math.floor(nowMs / 1000);
  const tokenId = crypto.randomBytes(16).toString("hex");
  const unsigned = `v1.${issuedUnix}.${tokenId}`;
  const sig = signSubmitterPayload(unsigned);
  return {
    tokenId,
    cookieValue: `${unsigned}.${sig}`,
  };
}

export function verifySignedSubmitterCookie(
  rawCookie: string | undefined | null,
  nowMs = Date.now()
): { valid: boolean; tokenId?: string } {
  if (!rawCookie) return { valid: false };
  const parts = rawCookie.trim().split(".");
  if (parts.length !== 4 || parts[0] !== "v1") return { valid: false };

  const issuedUnix = Number(parts[1]);
  const nowSec = Math.floor(nowMs / 1000);
  if (
    !Number.isFinite(issuedUnix) ||
    issuedUnix > nowSec + 60 ||
    nowSec - issuedUnix > SUBMITTER_COOKIE_MAX_AGE_SECONDS
  ) {
    return { valid: false };
  }

  const tokenId = parts[2];
  if (!/^[a-f0-9]{32}$/.test(tokenId)) return { valid: false };

  const unsigned = `${parts[0]}.${parts[1]}.${parts[2]}`;
  const expectedSig = Buffer.from(signSubmitterPayload(unsigned), "utf8");
  const candidateSig = Buffer.from(parts[3], "utf8");
  if (
    expectedSig.length !== candidateSig.length ||
    !crypto.timingSafeEqual(expectedSig, candidateSig)
  ) {
    return { valid: false };
  }

  return { valid: true, tokenId };
}

function applyBucketCap(
  existingTokens: string[],
  candidateTokenId: string,
  initialSource: "signed_cookie" | "issued_cookie"
): {
  updatedTokens: string[];
  effectiveTokenId: string;
  source: "signed_cookie" | "issued_cookie" | "ip_cap_coalesced";
} {
  if (existingTokens.includes(candidateTokenId)) {
    return {
      updatedTokens: existingTokens,
      effectiveTokenId: candidateTokenId,
      source: initialSource,
    };
  }
  if (existingTokens.length < MAX_TOKENS_PER_IP_PER_TARGET_RETENTION) {
    const next = [...existingTokens, candidateTokenId];
    return {
      updatedTokens: next,
      effectiveTokenId: candidateTokenId,
      source: initialSource,
    };
  }
  const coalescedId = existingTokens[MAX_TOKENS_PER_IP_PER_TARGET_RETENTION - 1];
  return {
    updatedTokens: existingTokens,
    effectiveTokenId: coalescedId,
    source: "ip_cap_coalesced",
  };
}

/**
 * Synchronous in-memory 30-day retention-window cap resolver (used in unit tests & local fallback).
 * Does NOT reset on UTC midnight — persists across the full 30-day indicator retention window.
 */
export function resolveWebSubmitterKey(params: {
  clientIpKey: string;
  cookieValue?: string | null;
  explicitDeviceHint?: string | null;
  targetScope?: string;
  nowMs?: number;
}): {
  submitterKey: string;
  newCookieValueToSet: string | null;
  source: "signed_cookie" | "issued_cookie" | "ip_cap_coalesced";
} {
  const nowMs = params.nowMs ?? Date.now();
  const existing = verifySignedSubmitterCookie(params.cookieValue, nowMs);
  let tokenId: string;
  let newCookieValueToSet: string | null = null;
  let initialSource: "signed_cookie" | "issued_cookie";

  if (existing.valid && existing.tokenId) {
    tokenId = existing.tokenId;
    initialSource = "signed_cookie";
  } else if (
    params.explicitDeviceHint &&
    /^[a-z0-9_-]{8,40}$/i.test(params.explicitDeviceHint)
  ) {
    tokenId = crypto
      .createHash("sha256")
      .update(`hint:${params.clientIpKey}:${params.explicitDeviceHint}`)
      .digest("hex")
      .slice(0, 32);
    const minted = issueSignedSubmitterCookie(nowMs);
    newCookieValueToSet = minted.cookieValue;
    initialSource = "issued_cookie";
  } else {
    const minted = issueSignedSubmitterCookie(nowMs);
    tokenId = minted.tokenId;
    newCookieValueToSet = minted.cookieValue;
    initialSource = "issued_cookie";
  }

  const scopeHash = hashIpTargetKey(params.clientIpKey, params.targetScope ?? "global");
  if (ipTargetBuckets.size > 5_000) {
    for (const [k, v] of ipTargetBuckets.entries()) {
      if (v.expiresAtMs <= nowMs) ipTargetBuckets.delete(k);
    }
  }

  const currentBucket = ipTargetBuckets.get(scopeHash);
  const priorTokens =
    currentBucket && currentBucket.expiresAtMs > nowMs ? currentBucket.tokens : [];
  const applied = applyBucketCap(priorTokens, tokenId, initialSource);
  ipTargetBuckets.set(scopeHash, {
    expiresAtMs:
      currentBucket && currentBucket.expiresAtMs > nowMs
        ? currentBucket.expiresAtMs
        : nowMs + RETENTION_CAP_TTL_SECONDS * 1000,
    tokens: applied.updatedTokens,
  });

  return {
    submitterKey: `websub:${applied.effectiveTokenId}`,
    newCookieValueToSet,
    source: applied.source,
  };
}

/**
 * Multi-instance Upstash Redis-backed 30-day retention-window IP token cap resolver.
 * Guarantees that across instances AND across multiple UTC days (full 30d TTL), a single unchanging
 * IP cannot mint > 2 distinct submitter tokens for the same indicator.
 */
export async function resolveWebSubmitterKeyAsync(params: {
  clientIpKey: string;
  cookieValue?: string | null;
  explicitDeviceHint?: string | null;
  targetScope?: string;
}): Promise<{
  submitterKey: string;
  newCookieValueToSet: string | null;
  source: "signed_cookie" | "issued_cookie" | "ip_cap_coalesced";
}> {
  const scopeHash = hashIpTargetKey(params.clientIpKey, params.targetScope ?? "global");
  const redisKey = `koboguard:ipcap:v1:${scopeHash}`;

  if (getUpstashConfig()) {
    const remote = await getUpstashJson<{ tokens?: string[]; expiresAtMs?: number }>(redisKey);
    if (remote && Array.isArray(remote.tokens) && remote.tokens.length > 0) {
      ipTargetBuckets.set(scopeHash, {
        expiresAtMs: remote.expiresAtMs ?? Date.now() + RETENTION_CAP_TTL_SECONDS * 1000,
        tokens: remote.tokens.slice(0, MAX_TOKENS_PER_IP_PER_TARGET_RETENTION),
      });
    }
  }

  const localRes = resolveWebSubmitterKey(params);

  if (getUpstashConfig()) {
    const updated = ipTargetBuckets.get(scopeHash);
    if (updated) {
      const remainingSeconds = Math.max(
        60,
        Math.floor((updated.expiresAtMs - Date.now()) / 1000)
      );
      await setUpstashJson(
        redisKey,
        { tokens: updated.tokens, expiresAtMs: updated.expiresAtMs },
        remainingSeconds
      );
    }
  }

  return localRes;
}

export function resetSubmitterBucketsForTesting(): void {
  ipTargetBuckets.clear();
}

/**
 * Pre-LLM Crowdsourced Account & Phone Reputation Ledger (`lib/reputationLedger.ts`):
 * - Runs deterministically BEFORE any Cloud AI call so both "No Google or Groq" and "Cloud AI"
 *   modes benefit identically without leaking indicators to external models.
 * - Validates 10-digit Nigerian bank accounts against the official CBN NUBAN Modulo-10 check-digit
 *   standard (`validateNigerianNuban`) and normalises phone numbers to canonical E.164
 *   (`normalizePhoneToE164`) so typos and formatting differences do not cause false matches.
 * - Stores ONLY keyed `HMAC-SHA256` digests (`KOBOGUARD_IOC_HASH_SALT` + rotation support), never
 *   unkeyed hashes (which are enumerable across the 10-digit NUBAN space) and never raw numbers or
 *   reporter identities.
 * - Enforces a dual threshold (`>= 3` distinct keyed reporter tokens AND `>= 2` distinct UTC
 *   calendar days) plus per-reporter deduplication and server-issued `caseId` verification to
 *   resist single-day mass-reporting poisoning.
 * - Protects money-mule / takeover victims by returning strictly aggregate, count-free,
 *   payment-risk wording ("reported several times across recent days") without accusing the
 *   account holder.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  OWNED_BRAND_APEX_ALLOWLIST,
  SHARED_MULTI_TENANT_OR_SHORTENER_HOSTS,
  assertProductionCtiSecrets,
  isOwnedBrandAllowlistedHostOrUrl,
  lookupIndicatorReputation,
} from "@/lib/ctiStore";
import {
  checkUpstashWindowRateLimit,
  getMultipleUpstashJson,
  getUpstashConfig,
  getUpstashJson,
  setUpstashJson,
  upsertSupabaseCtiIndicator,
} from "@/lib/distributedStore";
import { getApexDomain } from "@/lib/liveWebIntel";
import { getRetentionWindowMs } from "@/lib/ndpaPrivacy";
import { TokenBucketRateLimiter } from "@/lib/systemDesign";

export type ReputationIndicatorKind = "bank_account" | "phone" | "link";

export interface ReputationAggregateEntry {
  keyedHmac: string;
  kind: ReputationIndicatorKind;
  distinctReporterHmacs: string[];
  distinctUtcDays: string[];
  verifiedCaseCount: number;
  firstReportedAt: string;
  lastReportedAt: string;
  expiresAt: string;
  status: "collecting" | "active_warning" | "dismissed_dispute";
}

interface ReputationLedgerDiskState {
  entries: Record<string, ReputationAggregateEntry>;
  hourlyTargetBurstCount: Record<string, number>;
}

export const MIN_DISTINCT_REPORTERS_FOR_WARNING = 3;
export const MIN_DISTINCT_UTC_DAYS_FOR_WARNING = 2;
export const REPUTATION_LOOKUP_PER_CLIENT_PER_10MIN = 10;
export const REPUTATION_LOOKUP_GLOBAL_PER_10MIN = 60;
const REPUTATION_TTL_DAYS = 30;
const MAX_REPORTS_PER_INDICATOR_PER_HOUR = 8;

// Anti-oracle rate limiters on phone & account lookups:
// Prevents a scammer from enumerating or polling mule accounts repeatedly to see when a warning activates.
let lookupClientLimiter = new TokenBucketRateLimiter(
  REPUTATION_LOOKUP_PER_CLIENT_PER_10MIN,
  REPUTATION_LOOKUP_PER_CLIENT_PER_10MIN / 600
);
let lookupGlobalLimiter = new TokenBucketRateLimiter(
  REPUTATION_LOOKUP_GLOBAL_PER_10MIN,
  REPUTATION_LOOKUP_GLOBAL_PER_10MIN / 600
);

export function checkReputationLookupRateLimit(clientKey?: string): {
  allowed: boolean;
  retryAfterSeconds: number;
} {
  if (!clientKey) {
    return { allowed: true, retryAfterSeconds: 0 };
  }
  const g = lookupGlobalLimiter.allow("rep-lookup:global", 1);
  const c = lookupClientLimiter.allow(`rep-lookup:${clientKey}`, 1);
  if (!g.allowed || !c.allowed) {
    return {
      allowed: false,
      retryAfterSeconds: Math.max(g.retryAfterSeconds, c.retryAfterSeconds),
    };
  }
  return { allowed: true, retryAfterSeconds: 0 };
}

export function resetReputationLookupRateLimitsForTesting(): void {
  lookupClientLimiter = new TokenBucketRateLimiter(
    REPUTATION_LOOKUP_PER_CLIENT_PER_10MIN,
    REPUTATION_LOOKUP_PER_CLIENT_PER_10MIN / 600
  );
  lookupGlobalLimiter = new TokenBucketRateLimiter(
    REPUTATION_LOOKUP_GLOBAL_PER_10MIN,
    REPUTATION_LOOKUP_GLOBAL_PER_10MIN / 600
  );
}

/**
 * Official Central Bank of Nigeria (CBN) DMB & Licensed MMO/MFB codes used for NUBAN Modulo-10 validation.
 * Includes standard 3-digit DMB codes (Revised CBN NUBAN Standard) and 5/6-digit OFI/MMO codes.
 */
export const NIGERIAN_INSTITUTION_NUBAN_CODES: Record<string, string[]> = {
  access: ["044", "063"],
  citibank: ["023"],
  ecobank: ["050"],
  fidelity: ["070"],
  firstbank: ["011"],
  fcmb: ["214"],
  globus: ["00103", "103"],
  gtbank: ["058"],
  heritage: ["030"],
  jaiz: ["301"],
  keystone: ["082"],
  lotus: ["303"],
  optimus: ["107"],
  parallex: ["104"],
  polaris: ["076"],
  premiumtrust: ["105"],
  providus: ["101"],
  signature: ["106"],
  stanbic: ["221"],
  standardchartered: ["068"],
  sterling: ["232"],
  suntrust: ["100"],
  titan: ["102"],
  uba: ["033"],
  union: ["032"],
  unity: ["215"],
  wema: ["035"],
  zenith: ["057"],
  opay: ["999992", "100004", "305"],
  palmpay: ["999991", "100033"],
  kuda: ["50211", "090267"],
};

const ALL_KNOWN_BANK_CODES: string[] = Array.from(
  new Set(Object.values(NIGERIAN_INSTITUTION_NUBAN_CODES).flat())
);

const DMB_WEIGHTS_12 = [3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3] as const;
const OFI_WEIGHTS_15 = [3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3] as const;

function computeCbnCheckDigitForCode(bankCode: string, serial9: string): number | null {
  if (!/^\d{9}$/.test(serial9) || !/^\d+$/.test(bankCode)) return null;

  if (bankCode.length === 3) {
    const combined12 = `${bankCode}${serial9}`;
    let sum = 0;
    for (let i = 0; i < 12; i += 1) {
      sum += (combined12.charCodeAt(i) - 48) * DMB_WEIGHTS_12[i];
    }
    return (10 - (sum % 10)) % 10;
  }

  // CBN 2020 Revised OFI NUBAN Standard: 5-digit code is prefixed with '9' -> 6 digits; 6-digit code used directly
  const normalized6 = bankCode.length === 5 ? `9${bankCode}` : bankCode.length === 6 ? bankCode : null;
  if (!normalized6) return null;
  const combined15 = `${normalized6}${serial9}`;
  let sum = 0;
  for (let i = 0; i < 15; i += 1) {
    sum += (combined15.charCodeAt(i) - 48) * OFI_WEIGHTS_15[i];
  }
  return (10 - (sum % 10)) % 10;
}

function inferBankKeyFromContext(contextText?: string): string | null {
  if (!contextText) return null;
  const low = contextText.toLowerCase();
  if (/\b(?:gtb|gtbank|gtco)\b/.test(low)) return "gtbank";
  if (/\b(?:access\s*bank|access|diamond)\b/.test(low)) return "access";
  if (/\bzenith\b/.test(low)) return "zenith";
  if (/\b(?:first\s*bank|firstbank)\b/.test(low)) return "firstbank";
  if (/\b(?:uba|united\s*bank\s*for\s*africa)\b/.test(low)) return "uba";
  if (/\bfidelity\b/.test(low)) return "fidelity";
  if (/\bfcmb\b/.test(low)) return "fcmb";
  if (/\bstanbic\b/.test(low)) return "stanbic";
  if (/\bsterling\b/.test(low)) return "sterling";
  if (/\b(?:wema|alat)\b/.test(low)) return "wema";
  if (/\bunion\s*bank\b/.test(low)) return "union";
  if (/\becobank\b/.test(low)) return "ecobank";
  if (/\bpolaris\b/.test(low)) return "polaris";
  if (/\bkeystone\b/.test(low)) return "keystone";
  if (/\bprovidus\b/.test(low)) return "providus";
  if (/\bglobus\b/.test(low)) return "globus";
  if (/\bopay\b/.test(low)) return "opay";
  if (/\bpalmpay\b/.test(low)) return "palmpay";
  if (/\bkuda\b/.test(low)) return "kuda";
  return null;
}

/**
 * Validates a 10-digit Nigerian account number against the CBN NUBAN Modulo-10 check-digit algorithm
 * (plus OPay/PalmPay phone-derived 10-digit wallet accounts starting with `70/80/81/90/91`).
 */
export function validateNigerianNuban(
  rawAccount: string,
  bankContextOrCode?: string
): { valid: boolean; normalizedNuban: string | null } {
  const digits = (rawAccount ?? "").replace(/\D/g, "");
  if (digits.length !== 10 || /^(\d)\1{9}$/.test(digits)) {
    return { valid: false, normalizedNuban: null };
  }

  const inferredBank = inferBankKeyFromContext(bankContextOrCode);
  const serial9 = digits.slice(0, 9);
  const checkDigit = digits.charCodeAt(9) - 48;

  // Direct numeric bank code passed explicitly (e.g. "011" or "058")
  if (bankContextOrCode && /^\d{3,6}$/.test(bankContextOrCode.trim())) {
    const expected = computeCbnCheckDigitForCode(bankContextOrCode.trim(), serial9);
    return {
      valid: expected === checkDigit,
      normalizedNuban: expected === checkDigit ? digits : null,
    };
  }

  // OPay / PalmPay wallet accounts frequently use the last 10 digits of a Nigerian mobile number
  const isPhoneDerivedWallet = /^[789][01]\d{8}$/.test(digits);
  if (
    isPhoneDerivedWallet &&
    (!inferredBank || inferredBank === "opay" || inferredBank === "palmpay")
  ) {
    return { valid: true, normalizedNuban: digits };
  }

  if (inferredBank && NIGERIAN_INSTITUTION_NUBAN_CODES[inferredBank]) {
    const matchesNamedBank = NIGERIAN_INSTITUTION_NUBAN_CODES[inferredBank].some(
      (code) => computeCbnCheckDigitForCode(code, serial9) === checkDigit
    );
    if (matchesNamedBank) {
      return { valid: true, normalizedNuban: digits };
    }
    return { valid: false, normalizedNuban: null };
  }

  // No single bank specified: verify check digit satisfies at least one licensed Nigerian institution code
  const matchesAnyInstitution = ALL_KNOWN_BANK_CODES.some(
    (code) => computeCbnCheckDigitForCode(code, serial9) === checkDigit
  );
  return {
    valid: matchesAnyInstitution,
    normalizedNuban: matchesAnyInstitution ? digits : null,
  };
}

/**
 * Normalises Nigerian (`080...`, `23480...`, `+234 (0) 80...`) and international phone numbers
 * to canonical E.164 format (`+2348031234567`) so formatting differences never split hashes.
 */
export function normalizePhoneToE164(rawPhone: string): string | null {
  const cleaned = (rawPhone ?? "")
    .trim()
    .replace(/\(0\)/g, "")
    .replace(/[\s().-]+/g, "");
  if (!cleaned) return null;

  if (/^0[789][01]\d{8}$/.test(cleaned)) {
    return `+234${cleaned.slice(1)}`;
  }
  if (/^234[789][01]\d{8}$/.test(cleaned)) {
    return `+${cleaned}`;
  }
  if (/^\+2340[789][01]\d{8}$/.test(cleaned)) {
    return `+234${cleaned.slice(5)}`;
  }
  if (/^\+234[789][01]\d{8}$/.test(cleaned)) {
    return cleaned;
  }
  if (/^\+[1-9]\d{7,14}$/.test(cleaned)) {
    return cleaned;
  }
  return null;
}

function getReputationSecrets(): { primary: string; previous: string[] } {
  assertProductionCtiSecrets();
  const primary =
    process.env.KOBOGUARD_IOC_HASH_SALT?.trim() ||
    "koboguard-dev-only-salted-ioc-ledger-v1-do-not-use-in-prod";
  const previous = (process.env.KOBOGUARD_IOC_HASH_SALT_PREVIOUS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && s !== primary);
  return { primary, previous };
}

export function computeKeyedReputationHmac(
  kind: ReputationIndicatorKind,
  canonicalValue: string,
  secretOverride?: string
): string {
  const secret = secretOverride ?? getReputationSecrets().primary;
  return crypto
    .createHmac("sha256", secret)
    .update(`koboguard-rep-v1:${kind}:${canonicalValue}`)
    .digest("hex");
}

export function computeKeyedReporterHmac(reporterToken: string): string {
  const { primary } = getReputationSecrets();
  return crypto
    .createHmac("sha256", primary)
    .update(`koboguard-reporter-v1:${reporterToken.trim().toLowerCase()}`)
    .digest("hex")
    .slice(0, 32);
}

function getReputationStorePath(): string {
  const dir = process.env.KOBOGUARD_DATA_DIR?.trim() || "/tmp";
  try {
    fs.mkdirSync(dir, { recursive: true });
  } catch {
    // ignore on read-only fs
  }
  return path.join(dir, "koboguard_reputation_ledger_v1.json");
}

function loadReputationState(): ReputationLedgerDiskState {
  const filePath = getReputationStorePath();
  try {
    if (fs.existsSync(filePath)) {
      const parsed = JSON.parse(fs.readFileSync(filePath, "utf-8")) as Partial<ReputationLedgerDiskState>;
      return {
        entries: parsed.entries ?? {},
        hourlyTargetBurstCount: parsed.hourlyTargetBurstCount ?? {},
      };
    }
  } catch {
    // ignore corrupt state
  }
  return { entries: {}, hourlyTargetBurstCount: {} };
}

const globalForRep = globalThis as unknown as {
  koboReputationState?: ReputationLedgerDiskState;
};

function getState(): ReputationLedgerDiskState {
  if (!globalForRep.koboReputationState) {
    globalForRep.koboReputationState = loadReputationState();
  }
  return globalForRep.koboReputationState;
}

function persistReputationState(): void {
  const st = getState();
  const nowIso = new Date().toISOString();
  const currentHourPrefix = nowIso.slice(0, 13);

  for (const [k, v] of Object.entries(st.entries)) {
    if (v.expiresAt < nowIso) {
      delete st.entries[k];
    }
  }
  for (const k of Object.keys(st.hourlyTargetBurstCount)) {
    if (!k.startsWith(`${currentHourPrefix}:`)) {
      delete st.hourlyTargetBurstCount[k];
    }
  }

  try {
    fs.writeFileSync(getReputationStorePath(), JSON.stringify(st), "utf-8");
  } catch {
    // non-blocking on read-only fs
  }
}

export function clearReputationStateForTesting(): void {
  globalForRep.koboReputationState = { entries: {}, hourlyTargetBurstCount: {} };
  resetReputationLookupRateLimitsForTesting();
  try {
    const p = getReputationStorePath();
    if (fs.existsSync(p)) fs.unlinkSync(p);
  } catch {
    // ignore
  }
}

function findEntryWithKeyRotation(
  kind: ReputationIndicatorKind,
  canonicalValue: string
): { primaryHmac: string; entry: ReputationAggregateEntry | undefined } {
  const st = getState();
  const { primary, previous } = getReputationSecrets();
  const primaryHmac = computeKeyedReputationHmac(kind, canonicalValue, primary);
  if (st.entries[primaryHmac]) {
    return { primaryHmac, entry: st.entries[primaryHmac] };
  }
  for (const oldKey of previous) {
    const oldHmac = computeKeyedReputationHmac(kind, canonicalValue, oldKey);
    const found = st.entries[oldHmac];
    if (found) {
      const migrated: ReputationAggregateEntry = { ...found, keyedHmac: primaryHmac };
      st.entries[primaryHmac] = migrated;
      delete st.entries[oldHmac];
      return { primaryHmac, entry: migrated };
    }
  }
  return { primaryHmac, entry: undefined };
}

/**
 * Normalises a reported website link or domain into a canonical reputation target while blocking
 * official bank/fintech/regulator domains (`OWNED_BRAND_APEX_ALLOWLIST`) and bare shared platforms.
 */
export function normalizeReportedLinkTarget(rawUrlOrHost: string): {
  canonical: string | null;
  reason?: string;
} {
  const trimmed = (rawUrlOrHost ?? "").trim();
  if (!trimmed) return { canonical: null, reason: "invalid_link_format" };
  if (isOwnedBrandAllowlistedHostOrUrl(trimmed)) {
    return { canonical: null, reason: "official_domain_protected" };
  }
  try {
    const parsed = new URL(trimmed.startsWith("http") ? trimmed : `https://${trimmed}`);
    const host = parsed.hostname.toLowerCase().replace(/^www\./, "").replace(/\.$/, "");
    if (!host || !host.includes(".")) {
      return { canonical: null, reason: "invalid_link_format" };
    }
    const apex = getApexDomain(host);
    if (OWNED_BRAND_APEX_ALLOWLIST.has(host) || OWNED_BRAND_APEX_ALLOWLIST.has(apex)) {
      return { canonical: null, reason: "official_domain_protected" };
    }
    if (
      SHARED_MULTI_TENANT_OR_SHORTENER_HOSTS.has(host) ||
      SHARED_MULTI_TENANT_OR_SHORTENER_HOSTS.has(apex)
    ) {
      const cleanPath = (parsed.pathname || "/").replace(/\/+$/, "");
      if (!cleanPath || cleanPath === "/") {
        return { canonical: null, reason: "shared_platform_requires_specific_path" };
      }
      return { canonical: `${host}${cleanPath.toLowerCase()}` };
    }
    return { canonical: apex };
  } catch {
    return { canonical: null, reason: "invalid_link_format" };
  }
}

export function inferNigerianCarrierPrefixNote(e164: string): string | null {
  if (!e164) return null;
  if (!e164.startsWith("+234")) {
    return `Foreign country prefix (${e164.slice(0, 4)}). Treat claims of being a Nigerian bank or regulator with caution.`;
  }
  const local = `0${e164.slice(4)}`;
  if (/^0(?:803|806|703|706|813|816|810|814|903|906|913|916|704|7025|7026)/.test(local)) {
    return "MTN Nigeria prefix block (number portability applies)";
  }
  if (/^0(?:802|808|708|812|701|902|901|904|907|912)/.test(local)) {
    return "Airtel Nigeria prefix block (number portability applies)";
  }
  if (/^0(?:805|807|705|815|811|905|915)/.test(local)) {
    return "Globacom (Glo) prefix block (number portability applies)";
  }
  if (/^0(?:809|818|817|909|908)/.test(local)) {
    return "9mobile prefix block (number portability applies)";
  }
  return null;
}

export function recordAccountOrPhoneReport(params: {
  kind: ReputationIndicatorKind;
  rawValue: string;
  reporterKey: string;
  bankContextText?: string;
  utcDateOverrideForTest?: string;
}): {
  recorded: boolean;
  reason?: string;
  warningActive: boolean;
  corroboratedReportCount?: number | null;
} {
  let canonical: string | null = null;
  if (params.kind === "bank_account") {
    const nuban = validateNigerianNuban(params.rawValue, params.bankContextText);
    if (!nuban.valid || !nuban.normalizedNuban) {
      return { recorded: false, reason: "invalid_nuban_check_digit", warningActive: false };
    }
    canonical = nuban.normalizedNuban;
  } else if (params.kind === "link") {
    const linkNorm = normalizeReportedLinkTarget(params.rawValue);
    if (!linkNorm.canonical) {
      return {
        recorded: false,
        reason: linkNorm.reason ?? "invalid_link_format",
        warningActive: false,
      };
    }
    canonical = linkNorm.canonical;
  } else {
    canonical = normalizePhoneToE164(params.rawValue);
    if (!canonical) {
      return { recorded: false, reason: "invalid_phone_format", warningActive: false };
    }
  }

  const st = getState();
  const { primaryHmac, entry: existing } = findEntryWithKeyRotation(params.kind, canonical);
  if (existing?.status === "dismissed_dispute") {
    return { recorded: false, reason: "dismissed_after_dispute", warningActive: false };
  }

  const now = new Date();
  const nowIso = now.toISOString();
  const utcDay = params.utcDateOverrideForTest ?? nowIso.slice(0, 10);
  const hourBucketKey = `${nowIso.slice(0, 13)}:${primaryHmac}`;
  const currentBurst = st.hourlyTargetBurstCount[hourBucketKey] ?? 0;
  if (currentBurst >= MAX_REPORTS_PER_INDICATOR_PER_HOUR) {
    return {
      recorded: false,
      reason: "hourly_target_burst_cap",
      warningActive: existing?.status === "active_warning",
    };
  }
  st.hourlyTargetBurstCount[hourBucketKey] = currentBurst + 1;

  const reporterHmac = computeKeyedReporterHmac(params.reporterKey);
  const retentionMs = Math.max(getRetentionWindowMs(), REPUTATION_TTL_DAYS * 86_400_000);
  const expiresAt = new Date(now.getTime() + retentionMs).toISOString();

  const updated: ReputationAggregateEntry = existing
    ? {
        ...existing,
        distinctReporterHmacs: Array.from(
          new Set([...existing.distinctReporterHmacs, reporterHmac])
        ).slice(0, 50),
        distinctUtcDays: Array.from(new Set([...existing.distinctUtcDays, utcDay])).slice(0, 30),
        verifiedCaseCount: existing.verifiedCaseCount + 1,
        lastReportedAt: nowIso,
        expiresAt,
      }
    : {
        keyedHmac: primaryHmac,
        kind: params.kind,
        distinctReporterHmacs: [reporterHmac],
        distinctUtcDays: [utcDay],
        verifiedCaseCount: 1,
        firstReportedAt: nowIso,
        lastReportedAt: nowIso,
        expiresAt,
        status: "collecting",
      };

  const meetsThreshold =
    updated.distinctReporterHmacs.length >= MIN_DISTINCT_REPORTERS_FOR_WARNING &&
    updated.distinctUtcDays.length >= MIN_DISTINCT_UTC_DAYS_FOR_WARNING;

  if (meetsThreshold) {
    updated.status = "active_warning";
  }

  st.entries[primaryHmac] = updated;
  persistReputationState();

  const isActive = updated.status === "active_warning";
  return {
    recorded: true,
    warningActive: isActive,
    corroboratedReportCount: isActive ? updated.distinctReporterHmacs.length : null,
  };
}

/**
 * Multi-Instance Shared Reputation Recorder (`recordAccountOrPhoneReportAsync`):
 * 1. Pulls the latest `ReputationAggregateEntry` from Upstash Redis (`koboguard:rep:v1:<hmac>`) first
 *    so concurrent reports on different instances (`:3005` & `:3006`) merge without overwriting.
 * 2. Applies NUBAN/E.164 validation, burst caps, and distinct-reporter/distinct-day rules.
 * 3. Persists the updated keyed-HMAC record to BOTH Upstash Redis (30-day TTL) and Supabase
 *    PostgreSQL (`public.upsert_cti_indicator` RPC, keyed HMAC only, zero plaintext PII).
 */
export async function recordAccountOrPhoneReportAsync(params: {
  kind: ReputationIndicatorKind;
  rawValue: string;
  reporterKey: string;
  bankContextText?: string;
  utcDateOverrideForTest?: string;
}): Promise<{
  recorded: boolean;
  reason?: string;
  warningActive: boolean;
}> {
  let canonical: string | null = null;
  if (params.kind === "bank_account") {
    const nuban = validateNigerianNuban(params.rawValue, params.bankContextText);
    if (nuban.valid && nuban.normalizedNuban) canonical = nuban.normalizedNuban;
  } else if (params.kind === "link") {
    canonical = normalizeReportedLinkTarget(params.rawValue).canonical;
  } else {
    canonical = normalizePhoneToE164(params.rawValue);
  }

  if (canonical && getUpstashConfig()) {
    const primaryHmac = computeKeyedReputationHmac(params.kind, canonical);
    const remoteEntry = await getUpstashJson<ReputationAggregateEntry>(
      `koboguard:rep:v1:${primaryHmac}`
    );
    if (remoteEntry && remoteEntry.keyedHmac === primaryHmac) {
      const st = getState();
      const local = st.entries[primaryHmac];
      if (!local) {
        st.entries[primaryHmac] = remoteEntry;
      } else {
        st.entries[primaryHmac] = {
          ...remoteEntry,
          distinctReporterHmacs: Array.from(
            new Set([...remoteEntry.distinctReporterHmacs, ...local.distinctReporterHmacs])
          ).slice(0, 50),
          distinctUtcDays: Array.from(
            new Set([...remoteEntry.distinctUtcDays, ...local.distinctUtcDays])
          ).slice(0, 30),
          verifiedCaseCount: Math.max(remoteEntry.verifiedCaseCount, local.verifiedCaseCount),
          status:
            remoteEntry.status === "dismissed_dispute" || local.status === "dismissed_dispute"
              ? "dismissed_dispute"
              : remoteEntry.status === "active_warning" || local.status === "active_warning"
              ? "active_warning"
              : "collecting",
        };
      }
    }
  }

  const out = recordAccountOrPhoneReport(params);
  if (out.recorded && canonical) {
    const primaryHmac = computeKeyedReputationHmac(params.kind, canonical);
    const updated = getState().entries[primaryHmac];
    if (updated) {
      await Promise.allSettled([
        setUpstashJson(
          `koboguard:rep:v1:${primaryHmac}`,
          updated,
          REPUTATION_TTL_DAYS * 86_400
        ),
        upsertSupabaseCtiIndicator({
          indicatorType:
            params.kind === "phone"
              ? "phone_number"
              : params.kind === "link"
              ? "url"
              : "bank_account",
          indicatorDigest: primaryHmac,
          latestTactic:
            updated.status === "active_warning"
              ? "Corroborated Multi-Day Community Scam Report"
              : "Community Reputation Sighting",
        }),
      ]);
    }
  }
  return out;
}

/**
 * Multi-Instance Pre-Triage Reputation & Anti-Oracle Lookup Sync (`syncDistributedReputationBeforeTriage`):
 * Runs once at the start of `runKoboGuardAgent` when Upstash Redis is configured:
 * - Enforces the shared `10 / 10 min` per-client and `60 / 10 min` global phone/NUBAN lookup caps
 *   across all running app instances (`:3005`, `:3006`, etc.) and across server restarts.
 * - Hydrates in-memory `ReputationAggregateEntry` records from Upstash Redis so `synthesizeWithLiveInternetIntel`
 *   and `inspectBankAccountsInText` see identical cross-instance reputation state synchronously.
 */
export async function syncDistributedReputationBeforeTriage(
  rawText: string,
  clientKey?: string
): Promise<{ precheckedDistributedRateLimited?: boolean }> {
  const text = (rawText ?? "").trim();
  if (!text || !getUpstashConfig()) return {};

  const low = text.toLowerCase();
  const inferredBankKey = inferBankKeyFromContext(text);
  const hasPhoneCandidate =
    /(?:\+?234[\s-]?\d{3}[\s-]?\d{3}[\s-]?\d{4}|\b0[789][01]\d[\s-]?\d{3}[\s-]?\d{4}\b|\*{1,2}(?:21|67|61|62)\*[0-9+]{7,15}#)/.test(
      text
    );
  const hasBankOrPaymentCue =
    Boolean(inferredBankKey) ||
    /^\d{10}$/.test(text) ||
    /\b(?:nuban|account|acct|pay|transfer|send|refund|wire|deposit)\b/.test(low);

  const hasLinkCandidate = /(?:https?:\/\/[^\s<>'")]+|\b[a-z0-9-]+\.(?:com|ng|org|net|xyz|top|icu|buzz|vip|sbs|click|shop|online|site|app|io|co|ly)\b)/i.test(
    text
  );

  if (!hasBankOrPaymentCue && !hasPhoneCandidate && !hasLinkCandidate) return {};

  let precheckedDistributedRateLimited: boolean | undefined;
  if (clientKey) {
    const [globalLim, clientLim] = await Promise.all([
      checkUpstashWindowRateLimit({
        scope: "rep-lookup-global",
        actorKey: "all",
        maxRequests: REPUTATION_LOOKUP_GLOBAL_PER_10MIN,
        windowSeconds: 600,
      }),
      checkUpstashWindowRateLimit({
        scope: "rep-lookup-client",
        actorKey: clientKey,
        maxRequests: REPUTATION_LOOKUP_PER_CLIENT_PER_10MIN,
        windowSeconds: 600,
      }),
    ]);
    if (globalLim && clientLim) {
      precheckedDistributedRateLimited = !globalLim.allowed || !clientLim.allowed;
    }
  }

  if (precheckedDistributedRateLimited) {
    return { precheckedDistributedRateLimited: true };
  }

  // Collect candidate keyed HMACs to MGET from Upstash Redis in a single round-trip
  const hmacToRedisKey = new Map<string, string>();
  for (const m of text.matchAll(/\b(\d{10})\b/g)) {
    const h = computeKeyedReputationHmac("bank_account", m[1]);
    hmacToRedisKey.set(`koboguard:rep:v1:${h}`, h);
  }
  for (const m of text.matchAll(/\b(0[789][01]\d{8})\b/g)) {
    const guessed10 = m[1].slice(1);
    const hAcct = computeKeyedReputationHmac("bank_account", guessed10);
    hmacToRedisKey.set(`koboguard:rep:v1:${hAcct}`, hAcct);
    const e164 = normalizePhoneToE164(m[1]);
    if (e164) {
      const hPhone = computeKeyedReputationHmac("phone", e164);
      hmacToRedisKey.set(`koboguard:rep:v1:${hPhone}`, hPhone);
    }
  }
  for (const m of text.matchAll(
    /(?:\+?234[\s-]?\d{3}[\s-]?\d{3}[\s-]?\d{4}|\*{1,2}(?:21|67|61|62)\*([0-9+]{7,15})#)/g
  )) {
    const rawMatched = (m[1] ?? m[0]).replace(/[\s-]+/g, "");
    const e164 = normalizePhoneToE164(rawMatched);
    if (e164) {
      const hPhone = computeKeyedReputationHmac("phone", e164);
      hmacToRedisKey.set(`koboguard:rep:v1:${hPhone}`, hPhone);
    }
  }

  for (const m of text.matchAll(/(?:https?:\/\/[^\s<>'")]+|\b(?:[a-z0-9-]+\.)+(?:com|ng|org|net|xyz|top|icu|buzz|vip|sbs|click|shop|online|site|app|io|co|ly)(?:\/[^\s<>'")]*)?)/gi)) {
    const normLink = normalizeReportedLinkTarget(m[0].replace(/[.,;:!?)]+$/, ""));
    if (normLink.canonical) {
      const hLink = computeKeyedReputationHmac("link", normLink.canonical);
      hmacToRedisKey.set(`koboguard:rep:v1:${hLink}`, hLink);
    }
  }
  const redisKeys = Array.from(hmacToRedisKey.keys()).slice(0, 12);
  if (redisKeys.length > 0) {
    const fetched = await getMultipleUpstashJson<ReputationAggregateEntry>(redisKeys);
    const st = getState();
    for (const [rk, entry] of Object.entries(fetched)) {
      const expectedHmac = hmacToRedisKey.get(rk);
      if (expectedHmac && entry && entry.keyedHmac === expectedHmac) {
        st.entries[expectedHmac] = entry;
      }
    }
  }

  return { precheckedDistributedRateLimited };
}

/**
 * Deterministic Pre-LLM Lookup (`lookupAccountOrPhoneReputation`):
 * - Runs BEFORE any LLM call in both "No Google or Groq" and "Cloud AI" modes.
 * - Never returns exact counts ("reported 14 times") or names/accuses the account holder,
 *   protecting innocent money-mule or account-takeover victims.
 */
export function lookupAccountOrPhoneReputation(params: {
  kind: ReputationIndicatorKind;
  rawValue: string;
  bankContextText?: string;
}): {
  warningActive: boolean;
  reportCount: number | null;
  aggregateMessageByLang: {
    English: string;
    Pidgin: string;
  } | null;
} {
  let canonical: string | null = null;
  if (params.kind === "bank_account") {
    const nuban = validateNigerianNuban(params.rawValue, params.bankContextText);
    if (!nuban.valid || !nuban.normalizedNuban) {
      return { warningActive: false, reportCount: null, aggregateMessageByLang: null };
    }
    canonical = nuban.normalizedNuban;
  } else if (params.kind === "link") {
    canonical = normalizeReportedLinkTarget(params.rawValue).canonical;
    if (!canonical) {
      return { warningActive: false, reportCount: null, aggregateMessageByLang: null };
    }
  } else {
    canonical = normalizePhoneToE164(params.rawValue);
    if (!canonical) {
      return { warningActive: false, reportCount: null, aggregateMessageByLang: null };
    }
  }

  const { entry } = findEntryWithKeyRotation(params.kind, canonical);
  if (
    !entry ||
    entry.status !== "active_warning" ||
    entry.distinctReporterHmacs.length < MIN_DISTINCT_REPORTERS_FOR_WARNING ||
    entry.distinctUtcDays.length < MIN_DISTINCT_UTC_DAYS_FOR_WARNING
  ) {
    return { warningActive: false, reportCount: null, aggregateMessageByLang: null };
  }

  const count = entry.distinctReporterHmacs.length;
  if (params.kind === "link") {
    return {
      warningActive: true,
      reportCount: count,
      aggregateMessageByLang: {
        English: `Community warning: Reported ${count} times across recent days as a suspicious website or link. Do not enter passwords, card details, or OTPs on it.`,
        Pidgin: `Community warning: People don report dis website or link ${count} times across recent days say e suspicious. No type your password, card detail, or OTP inside am.`,
      },
    };
  }

  const nounEn = params.kind === "bank_account" ? "payment account" : "phone number";
  const nounPcm = params.kind === "bank_account" ? "account number" : "phone number";

  return {
    warningActive: true,
    reportCount: count,
    aggregateMessageByLang: {
      English: `Payment risk note: Reported ${count} times (several times across recent days) in suspicious payment requests involving this ${nounEn}. Scammers sometimes route money through third-party or compromised accounts, so confirm directly with the intended recipient before paying.`,
      Pidgin: `Payment risk note: People don report dis ${nounPcm} ${count} times across recent days inside suspicious payment message. Scammers fit use another person account collect money, so confirm direct with the real person before you send shishi.`,
    },
  };
}

export function lookupLinkCommunityReputation(rawUrlOrHost: string): {
  warningActive: boolean;
  reportCount: number | null;
  detailText: string | null;
} {
  const ctiUrl = lookupIndicatorReputation("url", rawUrlOrHost);
  if (ctiUrl.flagged) {
    return {
      warningActive: true,
      reportCount: null,
      detailText:
        ctiUrl.safeAdvisoryText ??
        "Community warning: This link has been flagged across multiple checks as suspicious.",
    };
  }
  const rep = lookupAccountOrPhoneReputation({ kind: "link", rawValue: rawUrlOrHost });
  if (rep.warningActive && rep.aggregateMessageByLang) {
    return {
      warningActive: true,
      reportCount: rep.reportCount,
      detailText: rep.aggregateMessageByLang.English,
    };
  }
  return { warningActive: false, reportCount: null, detailText: null };
}

export type PriorReportState =
  | "multi_day_warning"
  | "no_prior_reports"
  | "rate_limited";

export interface NubanCheckDetail {
  itemKind?: "bank_account" | "phone";
  typedValue: string;
  possibleAccountNumber: string;
  reportableValue?: string;
  isGuessedFromMobile: boolean;
  inferredBankFromText: string | null;
  inferredBankNote: string;
  carrierPrefixNote?: string | null;
  verificationState:
    | "check_digit_verified"
    | "check_digit_failed"
    | "format_only_unverified";
  badgeLabel: string;
  primaryInstruction: string;
  numberCheckNote: string;
  walletQuestionPrompt: string | null;
  priorReportState?: PriorReportState;
  priorReportBadge?: string;
  priorReportCount?: number | null;
  communityWarningActive: boolean;
  communityNote: string;
}

/**
 * Uniform, Mule-Safe Lookup Summary (`summarizeCombinedPriorReport`):
 * - NEVER emits accusatory labels ("Previously verified scam indicator") because a number may belong
 *   to an innocent money-mule or takeover victim.
 * - NEVER exposes single-report ("pending_corroboration") state so an attacker cannot probe after 1
 *   report to see whether a victim reported a mule account.
 * - Responses are 100% uniform across devices (keyed strictly on canonical indicator HMAC, never on
 *   caller `deviceHint` or cookies), gated by `checkReputationLookupRateLimit` (`10 / 10 min` per IP).
 */
function summarizeCombinedPriorReport(
  kind: ReputationIndicatorKind,
  canonicalValue: string,
  rawLookupVariants: string[],
  bankContextText?: string
): {
  state: PriorReportState;
  badge: string;
  reportCount: number | null;
  warningActive: boolean;
  detailText: string;
} {
  const ctiType = kind === "bank_account" ? "bank_account" : kind === "link" ? "url" : "phone";
  for (const variant of [canonicalValue, ...rawLookupVariants]) {
    const ctiRep = lookupIndicatorReputation(ctiType, variant);
    if (ctiRep.flagged) {
      return {
        state: "multi_day_warning",
        badge: "Payment risk note (reported across multiple checks)",
        reportCount: null,
        warningActive: true,
        detailText:
          ctiRep.safeAdvisoryText ??
          "Payment risk note: Suspicious payment requests mentioning this number have been reported across multiple checks. Scammers frequently route funds through innocent third-party or compromised accounts, so confirm directly with the intended recipient before paying (disputes: dispute@koboguard.ng).",
      };
    }
  }

  const rep = lookupAccountOrPhoneReputation({
    kind,
    rawValue: canonicalValue,
    bankContextText,
  });
  if (rep.warningActive && rep.aggregateMessageByLang) {
    return {
      state: "multi_day_warning",
      badge: rep.reportCount
        ? `Reported ${rep.reportCount} times`
        : "Payment risk note (reported across multiple days)",
      reportCount: rep.reportCount,
      warningActive: true,
      detailText: rep.aggregateMessageByLang.English,
    };
  }

  return {
    state: "no_prior_reports",
    badge: "No reports yet",
    reportCount: null,
    warningActive: false,
    detailText: "No reports yet. That doesn't mean it's safe.",
  };
}

const BANK_DISPLAY_LABELS: Record<string, string> = {
  access: "Access Bank",
  citibank: "Citibank Nigeria",
  ecobank: "Ecobank",
  fidelity: "Fidelity Bank",
  firstbank: "FirstBank",
  fcmb: "FCMB",
  globus: "Globus Bank",
  gtbank: "GTBank (GTCO)",
  heritage: "Heritage Bank",
  jaiz: "Jaiz Bank",
  keystone: "Keystone Bank",
  lotus: "Lotus Bank",
  optimus: "Optimus Bank",
  parallex: "Parallex Bank",
  polaris: "Polaris Bank",
  premiumtrust: "PremiumTrust Bank",
  providus: "Providus Bank",
  signature: "Signature Bank",
  stanbic: "Stanbic IBTC",
  standardchartered: "Standard Chartered",
  sterling: "Sterling Bank",
  suntrust: "SunTrust Bank",
  titan: "Titan Trust Bank",
  uba: "UBA",
  union: "Union Bank",
  unity: "Unity Bank",
  wema: "Wema Bank / ALAT",
  zenith: "Zenith Bank",
  opay: "OPay",
  palmpay: "PalmPay",
  kuda: "Kuda MFB",
};

const WALLET_BANKS_WITHOUT_SINGLE_MODULO10 = new Set([
  "opay",
  "palmpay",
  "kuda",
]);

/**
 * Inspects candidate bank/wallet numbers in user-submitted text WITHOUT overclaiming resolution:
 * - Labels candidates "Possible account number" (never "Resolved").
 * - Puts "Confirm the account name in your bank app before paying." as the primary instruction.
 * - Shows a verified check-digit tick ONLY when a deterministic commercial bank code is known and
 *   its CBN Modulo-10 check digit passed; otherwise shows "Format only, check digit not verified".
 * - Separates bank-name text inference from number validation, and turns the 11->10 leading-zero
 *   wallet pattern into a question for the user rather than an assumed mapping.
 */
export function inspectBankAccountsInText(
  rawText: string,
  options?: { clientKey?: string; precheckedDistributedRateLimited?: boolean }
): NubanCheckDetail[] {
  const text = (rawText ?? "").trim();
  if (!text) return [];
  const low = text.toLowerCase();
  const inferredBankKey = inferBankKeyFromContext(text);
  const detectedLabel = inferredBankKey ? BANK_DISPLAY_LABELS[inferredBankKey] ?? inferredBankKey : null;
  const hasPhoneCandidate =
    /(?:\+?234[\s-]?\d{3}[\s-]?\d{3}[\s-]?\d{4}|\b0[789][01]\d[\s-]?\d{3}[\s-]?\d{4}\b|\*{1,2}(?:21|67|61|62)\*[0-9+]{7,15}#)/.test(
      text
    );
  const hasBankOrPaymentCue =
    Boolean(inferredBankKey) ||
    /^\d{10}$/.test(text) ||
    /\b(?:nuban|account|acct|pay|transfer|send|refund|wire|deposit)\b/.test(low);

  if (!hasBankOrPaymentCue && !hasPhoneCandidate) return [];

  const isLookupRateLimited =
    options?.precheckedDistributedRateLimited !== undefined
      ? options.precheckedDistributedRateLimited
      : !checkReputationLookupRateLimit(options?.clientKey).allowed;
  const rateLimitMessage =
    "Phone/account lookup rate limit reached (max 10 lookups per 10 minutes per client) to deter automated account enumeration. Confirm the account name directly inside your official banking app.";

  const seen = new Set<string>();
  const results: NubanCheckDetail[] = [];

  // 1. 11-digit mobile number typed alongside a wallet name (e.g. "pay to opay 07018447376"):
  if (inferredBankKey === "opay" || inferredBankKey === "palmpay") {
    for (const m of text.matchAll(/\b(0[789][01]\d{8})\b/g)) {
      const submitted11 = m[1];
      const guessed10 = submitted11.slice(1);
      if (seen.has(`11:${submitted11}`)) continue;
      seen.add(`11:${submitted11}`);
      if (normalizePhoneToE164(submitted11)) {
        seen.add(`phone:${normalizePhoneToE164(submitted11)}`);
      }

      const normalizedE164 = normalizePhoneToE164(submitted11) ?? submitted11;
      let priorState: PriorReportState = isLookupRateLimited ? "rate_limited" : "no_prior_reports";
      let priorBadge = isLookupRateLimited
        ? "Lookup rate limit reached"
        : "No reports yet";
      let warningActive = false;
      let communityNote = isLookupRateLimited
        ? rateLimitMessage
        : `Checked typed phone ${normalizedE164} and guessed 10-digit candidate ${guessed10}. No reports yet. That doesn't mean it's safe.`;

      if (!isLookupRateLimited) {
        const phonePrior = summarizeCombinedPriorReport(
          "phone",
          normalizedE164,
          [submitted11, normalizedE164.replace(/^\+/, "")],
          text
        );
        const guessedAcctPrior = summarizeCombinedPriorReport(
          "bank_account",
          guessed10,
          [guessed10],
          text
        );

        if (phonePrior.warningActive) {
          priorState = phonePrior.state;
          priorBadge = phonePrior.badge;
          warningActive = true;
          communityNote = `Typed phone (${normalizedE164}): ${phonePrior.detailText} (Also checked guessed 10-digit candidate ${guessed10}.)`;
        } else if (guessedAcctPrior.warningActive) {
          priorState = guessedAcctPrior.state;
          priorBadge = guessedAcctPrior.badge;
          warningActive = true;
          communityNote = `Guessed 10-digit candidate (${guessed10}, unconfirmed from dropping leading 0): ${guessedAcctPrior.detailText}`;
        }
      }

      results.push({
        itemKind: "phone",
        typedValue: submitted11,
        possibleAccountNumber: guessed10,
        reportableValue: normalizedE164,
        isGuessedFromMobile: true,
        inferredBankFromText: detectedLabel,
        inferredBankNote: `Bank inferred from your text: ${detectedLabel} (not verified with the bank).`,
        verificationState: "format_only_unverified",
        badgeLabel: "Format check only. The check digit is not verified.",
        primaryInstruction: "Confirm the account name in your bank app before paying.",
        numberCheckNote: `You typed an 11-digit phone number (${submitted11}), not a 10-digit account number. KòbòGuard cannot verify whether ${guessed10} belongs to the same person.`,
        walletQuestionPrompt: `Is ${guessed10} (without the leading 0) the exact account number you were given in the ${detectedLabel} app? Wallets can assign account numbers independently of phone numbers.`,
        priorReportState: priorState,
        priorReportBadge: priorBadge,
        communityWarningActive: warningActive,
        communityNote,
      });
    }
  }

  // 2. Standalone 10-digit account candidates (when payment/bank cue or 10-digit input is present)
  if (hasBankOrPaymentCue) {
    for (const m of text.matchAll(/\b(\d{10})\b/g)) {
      const candidate10 = m[1];
      if (seen.has(`10:${candidate10}`)) continue;
      if (new RegExp(`\\b0${candidate10}\\b`).test(text)) continue;
      seen.add(`10:${candidate10}`);

      const serial9 = candidate10.slice(0, 9);
      const checkDigit = candidate10.charCodeAt(9) - 48;

      let verificationState: NubanCheckDetail["verificationState"] = "format_only_unverified";
      let badgeLabel = "Format check only. The check digit is not verified.";
      let inferredBankNote = detectedLabel
        ? `Bank inferred from your text: ${detectedLabel} (not verified with the bank).`
        : "Bank not specified in message. The check digit cannot be verified from 10 digits alone.";
      let numberCheckNote =
        "10 digits entered. Because the NUBAN check digit depends on the 3-digit bank code, 10 digits alone only confirm length, not validity.";

      if (inferredBankKey && !WALLET_BANKS_WITHOUT_SINGLE_MODULO10.has(inferredBankKey)) {
        const codes = NIGERIAN_INSTITUTION_NUBAN_CODES[inferredBankKey] ?? [];
        const matchedCode = codes.find(
          (code) => computeCbnCheckDigitForCode(code, serial9) === checkDigit
        );
        if (matchedCode) {
          verificationState = "check_digit_verified";
          badgeLabel = `Check digit verified (CBN code ${matchedCode})`;
          inferredBankNote = `Bank inferred from your text: ${detectedLabel} (CBN code ${matchedCode}).`;
          numberCheckNote = `10th digit matches the CBN Modulo-10 check-digit formula for ${detectedLabel} (code ${matchedCode}). Check-digit math spots typos only and never confirms who owns the account.`;
        } else if (codes.length > 0) {
          verificationState = "check_digit_failed";
          badgeLabel = `Check digit mismatch (${detectedLabel})`;
          inferredBankNote = `Bank inferred from your text: ${detectedLabel} (CBN code ${codes.join("/")}).`;
          numberCheckNote = `10th digit does not match the CBN Modulo-10 formula for ${detectedLabel} (code ${codes.join("/")}). Check for a mistyped digit or wrong bank name.`;
        }
      } else if (inferredBankKey && WALLET_BANKS_WITHOUT_SINGLE_MODULO10.has(inferredBankKey)) {
        verificationState = "format_only_unverified";
        badgeLabel = "Format check only. The check digit is not verified.";
        numberCheckNote = `10 digits entered. ${detectedLabel} wallet account numbers (including phone-derived numbers) cannot be verified by a 3-digit CBN check-digit formula alone.`;
      }

      const acctPrior = isLookupRateLimited
        ? {
            state: "rate_limited" as const,
            badge: "Lookup rate limit reached",
            warningActive: false,
            detailText: rateLimitMessage,
          }
        : summarizeCombinedPriorReport("bank_account", candidate10, [candidate10], text);

      results.push({
        itemKind: "bank_account",
        typedValue: candidate10,
        possibleAccountNumber: candidate10,
        reportableValue: candidate10,
        isGuessedFromMobile: false,
        inferredBankFromText: detectedLabel,
        inferredBankNote,
        verificationState,
        badgeLabel,
        primaryInstruction: "Confirm the account name in your bank app before paying.",
        numberCheckNote,
        walletQuestionPrompt: null,
        priorReportState: acctPrior.state,
        priorReportBadge: acctPrior.badge,
        priorReportCount: "reportCount" in acctPrior ? acctPrior.reportCount : null,
        communityWarningActive: acctPrior.warningActive,
        communityNote: isLookupRateLimited
          ? rateLimitMessage
          : `Typed 10-digit number (${candidate10}): ${acctPrior.detailText}`,
      });
    }
  }

  // 3. Standalone Phone Numbers (e.g. "08091234567", "+2348091234567", or "*21*08091234567#")
  for (const m of text.matchAll(
    /(?:\+?234[\s-]?\d{3}[\s-]?\d{3}[\s-]?\d{4}|\b0[789][01]\d[\s-]?\d{3}[\s-]?\d{4}\b|\*{1,2}(?:21|67|61|62)\*([0-9+]{7,15})#)/g
  )) {
    const rawMatched = (m[1] ?? m[0]).replace(/[\s-]+/g, "");
    const e164 = normalizePhoneToE164(rawMatched);
    if (!e164 || seen.has(`phone:${e164}`)) continue;

    // Skip victim's own recipient line ("with phone: +234...")
    const idx = m.index ?? 0;
    const preceding = text.slice(Math.max(0, idx - 22), idx).toLowerCase();
    if (/(?:with\s+phone|your\s+phone|your\s+number)[:\s]*$/.test(preceding)) continue;

    seen.add(`phone:${e164}`);
    const local0 = e164.startsWith("+234") ? `0${e164.slice(4)}` : rawMatched;
    const carrierNote = inferNigerianCarrierPrefixNote(e164);
    const phonePrior = isLookupRateLimited
      ? {
          state: "rate_limited" as const,
          badge: "Lookup rate limit reached",
          reportCount: null,
          warningActive: false,
          detailText: rateLimitMessage,
        }
      : summarizeCombinedPriorReport(
          "phone",
          e164,
          [rawMatched, local0, e164.replace(/^\+/, "")],
          text
        );

    results.push({
      itemKind: "phone",
      typedValue: rawMatched,
      possibleAccountNumber: e164,
      reportableValue: e164,
      isGuessedFromMobile: false,
      inferredBankFromText: null,
      inferredBankNote: `Normalised phone format: ${e164} (from ${rawMatched}).${
        carrierNote ? ` ${carrierNote}.` : ""
      }`,
      carrierPrefixNote: carrierNote,
      verificationState: "format_only_unverified",
      badgeLabel: phonePrior.badge,
      primaryInstruction:
        "Never trust caller ID or WhatsApp display names alone. Verify directly on a known number before acting.",
      numberCheckNote: `Checked phone number ${e164} against KòbòGuard's local keyed-HMAC community ledger.`,
      walletQuestionPrompt: null,
      priorReportState: phonePrior.state,
      priorReportBadge: phonePrior.badge,
      priorReportCount: phonePrior.reportCount,
      communityWarningActive: phonePrior.warningActive,
      communityNote: phonePrior.detailText,
    });
  }

  return results.slice(0, 4);
}

/**
 * KòbòGuard CTI & Anti-Poisoning Threat Feed Sink (`lib/ctiStore.ts`):
 * - Anti-Poisoning & SOC Blocklist Safety:
 *     1. `OWNED_BRAND_APEX_ALLOWLIST`: Protects official bank, fintech, telco, and regulator
 *        domains from ever entering malicious IOC tables or STIX/YARA-L exports, while explicitly
 *        EXCLUDING shared multi-tenant platforms & shorteners (`docs.google.com`, `forms.gle`,
 *        `wa.me`, `t.me`, `bit.ly`, `vercel.app`, etc.) where scams are hosted.
 *     2. Quarantine-First Ingestion: All public Web & Telegram triage indicators enter as
 *        `"quarantined_unverified"`. STIX 2.1, Google SecOps YARA-L 2.0, and CSV blocklists
 *        export ONLY `"verified_malicious"` indicators (analyst-approved or live OpenPhish).
 *     3. Distinct-Submitter Deduplication & Salted Hash Sighting Ledger: Raw unverified IOCs
 *        auto-purge after 24h (NDPA data minimization), while aggregate sighting counts persist
 *        solely as HMAC-SHA256 salted hashes (`hmac(salt, type:value)`) counting distinct
 *        salted submitters, never raw account numbers or phone numbers, and never emitting
 *        defamatory raw report counts ("reported N times").
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { GoogleGenAI } from "@google/genai";
import {
  insertSupabaseAuditEntry,
  insertSupabaseTriageEvent,
  upsertSupabaseCtiIndicator,
} from "@/lib/distributedStore";
import { getApexDomain, getLiveOpenPhishSet, queryRdapLive } from "@/lib/liveWebIntel";
import { getRetentionWindowMs } from "@/lib/ndpaPrivacy";
import { scrubSecretsAndBias } from "@/lib/securityGuardrails";
import {
  backgroundQueue,
  geminiBreaker,
  retryWithBackoffAndJitter,
  triageCache,
  webIntelBreaker,
  withTimeout,
} from "@/lib/systemDesign";

export interface ExtractedIocs {
  urls: string[];
  phone_numbers: string[];
  ussd_forwarding_targets: string[];
  bank_accounts: string[];
  apk_or_handles: string[];
}

export type IocVerificationStatus =
  | "quarantined_unverified"
  | "pending_second_analyst"
  | "verified_malicious"
  | "dismissed_benign";

export interface IocRecord {
  iocKey: string;
  iocType: "url" | "domain" | "phone" | "ussd_target" | "bank_account" | "apk_or_handle";
  value: string;
  defangedValue: string;
  impersonatedBrand: string | null;
  rdapAgeDays: number | null;
  sightingsCount: number;
  distinctSubmittersCount: number;
  verificationStatus: IocVerificationStatus;
  approvals?: string[];
  /** Distinct analysts who voted to demote a verified_malicious indicator (two required). */
  dismissals?: string[];
  approvedBy?: string | null;
  approvedAt?: string | null;
  campaignFingerprint: string;
  channel: "web" | "telegram" | "internet_autofill";
  sourceUrl?: string;
  firstSeenAt: string;
  lastSeenAt: string;
}

export interface SaltedSightingAggregate {
  saltedHash: string;
  iocType: IocRecord["iocType"];
  distinctSubmitterHashes: string[];
  channels?: Array<"web" | "telegram" | "internet_autofill">;
  totalSubmissions: number;
  status: "reported_suspicious" | "analyst_verified_malicious" | "dismissed_benign";
  firstSeenAt: string;
  lastSeenAt: string;
  expiresAt: string;
}

export interface AnalystAuditEntry {
  id: string;
  analystEmail: string;
  action:
    | "approve_ioc_first"
    | "approve_ioc_second_verified"
    | "dismiss_ioc"
    | "dismiss_verified_ioc_first"
    | "dismiss_verified_ioc_second";
  iocKey: string;
  createdAt: string;
}

export interface CampaignRecord {
  fingerprint: string;
  mode: string;
  verdict: string;
  tacticTag: string;
  impersonatedBrand: string | null;
  sightingsCount: number;
  channels: string[];
  version: number;
  status: "active_threat" | "blocked" | "monitoring" | "false_positive";
  sourceUrl?: string;
  firstSeenAt: string;
  lastSeenAt: string;
}

export interface LiveSecurityAdvisory {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  knownRansomwareCampaignUse: string;
  sourceUrl: string;
}

export interface TelemetryEvent {
  caseId: string;
  idempotencyKey?: string;
  channel: "web" | "telegram" | "internet_autofill";
  language: string;
  mode: string;
  verdict: string;
  confidenceScore: number;
  tacticTag: string;
  impersonatedBrand: string | null;
  campaignFingerprint: string;
  iocsCount: number;
  createdAt: string;
}

interface CtiState {
  iocs: Record<string, IocRecord>;
  saltedSightings: Record<string, SaltedSightingAggregate>;
  analystAuditLog: AnalystAuditEntry[];
  campaigns: Record<string, CampaignRecord>;
  advisories: LiveSecurityAdvisory[];
  threatBrief: {
    bullets: string[];
    generatedBy: string;
    updatedAt: string | null;
  };
  events: TelemetryEvent[];
  idempotencyMap: Record<string, unknown>;
}

/**
 * Shared multi-tenant hosting, form builders, messaging deep-links & URL shorteners:
 * NEVER allowlist these even when operated by major tech brands, because scammers host phishing
 * forms, APKs, and WhatsApp/Telegram lures on them!
 */
export const SHARED_MULTI_TENANT_OR_SHORTENER_HOSTS = new Set<string>([
  "docs.google.com",
  "forms.gle",
  "drive.google.com",
  "sites.google.com",
  "storage.googleapis.com",
  "firebasestorage.googleapis.com",
  "script.google.com",
  "wa.me",
  "chat.whatsapp.com",
  "api.whatsapp.com",
  "t.me",
  "telegram.me",
  "telegra.ph",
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
  "linktr.ee",
  "github.io",
  "raw.githubusercontent.com",
  "gist.github.com",
  "vercel.app",
  "netlify.app",
  "pages.dev",
  "workers.dev",
  "r2.dev",
  "web.app",
  "firebaseapp.com",
  "herokuapp.com",
  "onrender.com",
  "railway.app",
  "ngrok-free.app",
  "ngrok.io",
  "trycloudflare.com",
  "discord.gg",
  "onedrive.live.com",
  "1drv.ms",
  "dropbox.com",
]);

/**
 * Single-tenant corporate domains owned by legitimate Nigerian banks, fintechs, telcos & regulators
 * so attacker submissions can NEVER poison STIX/YARA-L blocklists against genuine institutions.
 */
export const OWNED_BRAND_APEX_ALLOWLIST = new Set<string>([
  "gtbank.com",
  "gtcoplc.com",
  "accessbankplc.com",
  "zenithbank.com",
  "firstbanknigeria.com",
  "firstbankgroup.com",
  "ubagroup.com",
  "opayweb.com",
  "moniepoint.com",
  "palmpay.com",
  "palmpay-inc.com",
  "kuda.com",
  "alat.ng",
  "stanbicibtcbank.com",
  "fcmb.com",
  "fidelitybank.ng",
  "sterling.ng",
  "wemabank.com",
  "ecobank.com",
  "unionbankng.com",
  "unitybankng.com",
  "providusbank.com",
  "globusbank.com",
  "jaizbankplc.com",
  "cbn.gov.ng",
  "ndic.gov.ng",
  "efcc.gov.ng",
  "ncc.gov.ng",
  "nitda.gov.ng",
  "ndpc.gov.ng",
  "nibss-plc.com.ng",
  "mtn.ng",
  "mtnonline.com",
  "airtel.com.ng",
  "gloworld.com",
  "9mobile.com.ng",
  "betacare.ng",
  "whatsapp.com",
  "telegram.org",
]);

export function isOwnedBrandAllowlistedHostOrUrl(rawUrlOrHost: string): boolean {
  const trimmed = (rawUrlOrHost ?? "").trim().toLowerCase();
  if (!trimmed) return false;
  let hostname = trimmed;
  try {
    const parsed = new URL(/^https?:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`);
    hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    hostname = trimmed.split("/")[0].replace(/\.$/, "");
  }
  if (!hostname.includes(".")) return false;

  // Never allowlist shared multi-tenant platforms or subdomains under them
  if (SHARED_MULTI_TENANT_OR_SHORTENER_HOSTS.has(hostname)) return false;
  for (const shared of SHARED_MULTI_TENANT_OR_SHORTENER_HOSTS) {
    if (hostname.endsWith(`.${shared}`)) return false;
  }

  const apex = getApexDomain(hostname);
  return OWNED_BRAND_APEX_ALLOWLIST.has(hostname) || OWNED_BRAND_APEX_ALLOWLIST.has(apex);
}

/**
 * Production Startup & Runtime HMAC Key Enforcement + Seamless Key Rotation (`KOBOGUARD_IOC_HASH_SALT` & `KOBOGUARD_IOC_HASH_SALT_PREVIOUS`):
 * - Fails closed in production (`NODE_ENV === "production"`, outside `next build` static collection) if
 *   `KOBOGUARD_IOC_HASH_SALT` is unset or shorter than 32 characters.
 * - Supports key rotation via comma-separated `KOBOGUARD_IOC_HASH_SALT_PREVIOUS`: new writes use the
 *   current primary key, and lookups seamlessly verify and re-key entries hashed under previous keys.
 */
export function assertProductionCtiSecrets(): void {
  const isBuildPhase = process.env.NEXT_PHASE === "phase-production-build";
  if (process.env.NODE_ENV === "production" && !isBuildPhase) {
    const salt = (process.env.KOBOGUARD_IOC_HASH_SALT ?? "").trim();
    if (salt.length < 32) {
      throw new Error(
        "FATAL: KOBOGUARD_IOC_HASH_SALT (>= 32 random chars) must be configured in production before starting KòbòGuard."
      );
    }
  }
}

function getIocHashSalts(): { primary: string; previous: string[] } {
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

function computeHmacWithSalt(salt: string, normPayload: string): string {
  return crypto.createHmac("sha256", salt).update(normPayload).digest("hex");
}

/**
 * Applies the retention rules now, without waiting for the next write. Raw phone/account indicators
 * previously sat on disk past their 24h window until some unrelated request happened to persist
 * state. Called on a timer from instrumentation.ts.
 */
export function purgeExpiredCtiState(): void {
  pruneIdempotencyMap(Date.now());
  persistState();
}

/** NDPA erasure: removes locally held telemetry events for one case. Returns how many were removed. */
export function eraseCaseTelemetry(caseId: string): number {
  const before = state.events.length;
  state.events = state.events.filter((e) => e.caseId !== caseId);
  const removed = before - state.events.length;
  if (removed > 0) persistState();
  return removed;
}

export function hashIndicatorSalted(iocType: IocRecord["iocType"], rawVal: string): string {
  const norm = rawVal.trim().toLowerCase().replace(/\/+$/, "");
  const { primary } = getIocHashSalts();
  return computeHmacWithSalt(primary, `ioc:${iocType}:${norm}`);
}

function resolveSightingAggregateWithRotation(
  iocType: IocRecord["iocType"],
  rawVal: string
): { primaryHash: string; aggregate: SaltedSightingAggregate | undefined } {
  const norm = rawVal.trim().toLowerCase().replace(/\/+$/, "");
  const { primary, previous } = getIocHashSalts();
  const primaryHash = computeHmacWithSalt(primary, `ioc:${iocType}:${norm}`);
  if (state.saltedSightings[primaryHash]) {
    return { primaryHash, aggregate: state.saltedSightings[primaryHash] };
  }
  for (const oldSalt of previous) {
    const legacyHash = computeHmacWithSalt(oldSalt, `ioc:${iocType}:${norm}`);
    const found = state.saltedSightings[legacyHash];
    if (found) {
      // Seamlessly migrate to current rotated HMAC key
      const migrated: SaltedSightingAggregate = { ...found, saltedHash: primaryHash };
      state.saltedSightings[primaryHash] = migrated;
      delete state.saltedSightings[legacyHash];
      return { primaryHash, aggregate: migrated };
    }
  }
  return { primaryHash, aggregate: undefined };
}

export function hashSubmitterSalted(submitterId: string): string {
  const dayBucket = new Date().toISOString().slice(0, 10);
  const { primary } = getIocHashSalts();
  return computeHmacWithSalt(primary, `submitter:${dayBucket}:${submitterId.trim().toLowerCase()}`).slice(
    0,
    24
  );
}

function resolveDurableStoreFile(): string {
  const customDir = process.env.KOBOGUARD_DATA_DIR?.trim();
  if (customDir) {
    try {
      fs.mkdirSync(customDir, { recursive: true });
      return path.join(customDir, "koboguard_cti_state_v4.json");
    } catch {
      // Fallback cleanly to /tmp
    }
  }
  return path.join("/tmp", "koboguard_cti_state_v4.json");
}

const STORE_FILE = resolveDurableStoreFile();

function loadInitialState(): CtiState {
  try {
    if (fs.existsSync(STORE_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(STORE_FILE, "utf-8")) as Partial<CtiState>;
      return {
        iocs: parsed.iocs ?? {},
        saltedSightings: parsed.saltedSightings ?? {},
        analystAuditLog: parsed.analystAuditLog ?? [],
        campaigns: parsed.campaigns ?? {},
        advisories: parsed.advisories ?? [],
        threatBrief: parsed.threatBrief ?? { bullets: [], generatedBy: "none", updatedAt: null },
        events: parsed.events ?? [],
        idempotencyMap: parsed.idempotencyMap ?? {},
      };
    }
  } catch {
    // Ignore corrupt tmp file
  }
  return {
    iocs: {},
    saltedSightings: {},
    analystAuditLog: [],
    campaigns: {},
    advisories: [],
    threatBrief: { bullets: [], generatedBy: "none", updatedAt: null },
    events: [],
    idempotencyMap: {},
  };
}

const globalForCti = globalThis as unknown as { koboCtiStateV4?: CtiState };
const state: CtiState =
  globalForCti.koboCtiStateV4 ?? (globalForCti.koboCtiStateV4 = loadInitialState());

function persistState(): void {
  const nowMs = Date.now();
  const rawCutoffIso = new Date(nowMs - getRetentionWindowMs()).toISOString();
  const nowIso = new Date(nowMs).toISOString();

  state.events = state.events.filter((e) => e.createdAt >= rawCutoffIso);

  // Raw plaintext IOCs from unauthenticated channels expire on the 24h NDPA retention window
  // (and raw phone/bank_account values NEVER persist past 24h regardless of status).
  for (const [k, ioc] of Object.entries(state.iocs)) {
    const isPiiBearingType = ioc.iocType === "bank_account" || ioc.iocType === "phone";
    if (ioc.lastSeenAt < rawCutoffIso) {
      if (isPiiBearingType || ioc.verificationStatus !== "verified_malicious") {
        delete state.iocs[k];
      }
    }
  }

  // Salted irreversible HMAC sighting hashes expire after their bounded 30-day window
  for (const [hashKey, agg] of Object.entries(state.saltedSightings)) {
    if (agg.expiresAt < nowIso) {
      delete state.saltedSightings[hashKey];
    }
  }

  try {
    fs.writeFileSync(STORE_FILE, JSON.stringify(state), "utf-8");
  } catch {
    // Read-only fs safe fallback
  }
}

export function defangValue(raw: string): string {
  return raw
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/\./g, "[.]");
}

export function computeCampaignFingerprint(
  mode: string,
  tacticTag: string,
  brand: string | null,
  iocs: ExtractedIocs
): string {
  const anchors = [
    ...iocs.urls.map((u) => `u:${u.toLowerCase()}`),
    ...iocs.ussd_forwarding_targets.map((u) => `ussd:${u}`),
    ...iocs.bank_accounts.map((b) => `acct:${b}`),
    ...iocs.apk_or_handles.map((a) => `apk:${a.toLowerCase()}`),
  ]
    .sort()
    .slice(0, 3);
  const seed = `${mode}|${(brand ?? "generic").toLowerCase()}|${tacticTag.toLowerCase()}|${anchors.join("|")}`;
  return `camp-${crypto.createHash("sha256").update(seed).digest("hex").slice(0, 12)}`;
}

async function fetchDomainAgeDays(urlOrHost: string): Promise<number | null> {
  let host = urlOrHost.trim().toLowerCase();
  try {
    const parsed = new URL(host.startsWith("http") ? host : `https://${host}`);
    host = parsed.hostname;
  } catch {
    return null;
  }
  const apex = getApexDomain(host);
  if (!apex.includes(".")) return null;
  const rdap = await queryRdapLive(apex, 1500);
  return rdap.ageDays;
}

/**
 * Idempotent replay of a scan result. Entries expire after 10 minutes and the map is capped:
 * results contain phone/account numbers, so they must not outlive a retry window (previously the
 * map was never pruned and was rewritten to disk on every request). Callers scope keys per client.
 */
const IDEMPOTENCY_TTL_MS = 10 * 60 * 1000;
const IDEMPOTENCY_MAX_ENTRIES = 500;

interface IdempotencyEntry {
  expiresAt: number;
  payload: unknown;
}

function isIdempotencyEntry(v: unknown): v is IdempotencyEntry {
  return Boolean(v) && typeof v === "object" && typeof (v as IdempotencyEntry).expiresAt === "number";
}

function pruneIdempotencyMap(nowMs: number): void {
  for (const [k, v] of Object.entries(state.idempotencyMap)) {
    // Legacy entries (pre-TTL, bare payloads) are dropped too.
    if (!isIdempotencyEntry(v) || v.expiresAt <= nowMs) delete state.idempotencyMap[k];
  }
  const live = Object.entries(state.idempotencyMap) as Array<[string, IdempotencyEntry]>;
  if (live.length > IDEMPOTENCY_MAX_ENTRIES) {
    live
      .sort((a, b) => a[1].expiresAt - b[1].expiresAt)
      .slice(0, live.length - IDEMPOTENCY_MAX_ENTRIES)
      .forEach(([k]) => delete state.idempotencyMap[k]);
  }
}

export function getIdempotentResult<T>(idempotencyKey?: string | null): T | null {
  if (!idempotencyKey) return null;
  const found = state.idempotencyMap[idempotencyKey];
  if (!isIdempotencyEntry(found) || found.expiresAt <= Date.now()) return null;
  return found.payload as T;
}

export function saveIdempotentResult(
  idempotencyKey: string | null | undefined,
  payload: unknown
): void {
  if (!idempotencyKey) return;
  const nowMs = Date.now();
  pruneIdempotencyMap(nowMs);
  state.idempotencyMap[idempotencyKey] = { expiresAt: nowMs + IDEMPOTENCY_TTL_MS, payload };
  persistState();
}

/**
 * Non-Defamatory Salted Reputation Lookup:
 * - Never returns raw submission counts ("reported 14 times") to prevent competitor mass-reporting
 *   defamation and NDPA profiling harm.
 * - Never flags owned-brand allowlisted domains (`firstbanknigeria.com`, `gtbank.com`, etc.).
 * - Requires EITHER two-analyst verification OR >= 5 distinct submitters across MULTIPLE channels
 *   (`web` AND `telegram`, so two or even fifty Telegram accounts alone cannot label a merchant!).
 * - Includes `dispute@koboguard.ng` dispute contact on unverified community advisories.
 */
export function lookupIndicatorReputation(
  iocType: IocRecord["iocType"],
  rawValue: string
): {
  flagged: boolean;
  allowlistedBrand: boolean;
  classification: "none" | "reported_as_suspicious" | "analyst_verified_malicious";
  safeAdvisoryText: string | null;
} {
  if ((iocType === "url" || iocType === "domain") && isOwnedBrandAllowlistedHostOrUrl(rawValue)) {
    return {
      flagged: false,
      allowlistedBrand: true,
      classification: "none",
      safeAdvisoryText: null,
    };
  }

  const { aggregate: agg } = resolveSightingAggregateWithRotation(iocType, rawValue);
  if (!agg || agg.status === "dismissed_benign") {
    return {
      flagged: false,
      allowlistedBrand: false,
      classification: "none",
      safeAdvisoryText: null,
    };
  }

  if (agg.status === "analyst_verified_malicious") {
    const isPaymentOrPhone = iocType === "bank_account" || iocType === "phone";
    return {
      flagged: true,
      allowlistedBrand: false,
      classification: "analyst_verified_malicious",
      safeAdvisoryText: isPaymentOrPhone
        ? "Payment risk note: Suspicious payment requests mentioning this number have been reviewed in previous checks. Because scammers often route funds through innocent third-party or compromised accounts, confirm directly with the intended recipient before paying (disputes: dispute@koboguard.ng)."
        : "Previously verified by two security analysts as a phishing or scam domain/URL indicator (disputes: dispute@koboguard.ng).",
    };
  }

  const seenChannels = new Set(agg.channels ?? []);
  const hasCrossChannelCorroboration = seenChannels.has("web") && seenChannels.has("telegram");
  if (agg.distinctSubmitterHashes.length >= 5 && hasCrossChannelCorroboration) {
    return {
      flagged: true,
      allowlistedBrand: false,
      classification: "reported_as_suspicious",
      safeAdvisoryText:
        "Previously reported as suspicious across multiple channels (unverified community signal, confirm via official bank channels; merchants may dispute mistaken flags at dispute@koboguard.ng).",
    };
  }

  return {
    flagged: false,
    allowlistedBrand: false,
    classification: "none",
    safeAdvisoryText: null,
  };
}

const LOCAL_AUDIT_LOG_DISPLAY_CAP = 500;

/**
 * Records an analyst decision. The local list is only a display cache (capped); the durable,
 * uncapped, append-only record is `public.cti_analyst_audit_log` in Supabase, which stores the
 * indicator type + keyed HMAC digest, never the raw phone number / account / URL.
 */
function recordAnalystAudit(
  entry: AnalystAuditEntry,
  iocType: IocRecord["iocType"],
  indicatorDigest: string
): void {
  state.analystAuditLog.unshift(entry);
  if (state.analystAuditLog.length > LOCAL_AUDIT_LOG_DISPLAY_CAP) {
    state.analystAuditLog.length = LOCAL_AUDIT_LOG_DISPLAY_CAP;
  }
  void insertSupabaseAuditEntry({
    id: entry.id,
    analyst: entry.analystEmail,
    action: entry.action,
    indicatorType: iocType,
    indicatorDigest,
    createdAt: entry.createdAt,
  });
}

/**
 * Authenticated CTI Two-Analyst Promotion / Dismissal Control (with Role Enforcement & Audit Log):
 * - Viewers & service tokens (`service_reader` / `viewer`) are forbidden (`statusCode: 403`) from
 *   approving or dismissing indicators.
 * - Promoting a quarantined indicator into `"verified_malicious"` (STIX / YARA-L / CSV blocklist exports)
 *   requires TWO DISTINCT analyst identities (`approvals.length >= 2`). A single analyst approval
 *   moves the indicator to `"pending_second_analyst"`, which remains excluded from blocklist exports.
 */
export function reviewQuarantinedIoc(params: {
  iocKey: string;
  decision: "approve" | "dismiss";
  analystEmail: string;
  analystRole?: "service_reader" | "viewer" | "approver" | "lead_approver";
}): { ok: boolean; statusCode?: number; updated?: IocRecord; error?: string } {
  const role = params.analystRole ?? "approver";
  if (role !== "approver" && role !== "lead_approver") {
    return {
      ok: false,
      statusCode: 403,
      error: `Forbidden: role '${role}' is read-only and cannot promote or dismiss CTI indicators.`,
    };
  }

  const existing = state.iocs[params.iocKey];
  if (!existing) {
    return {
      ok: false,
      statusCode: 404,
      error: `Indicator '${params.iocKey}' not found in active CTI store.`,
    };
  }

  const normAnalyst = params.analystEmail.trim().toLowerCase();
  if (!normAnalyst) {
    return { ok: false, statusCode: 422, error: "Analyst identity is required." };
  }

  if (
    params.decision === "approve" &&
    (existing.iocType === "url" || existing.iocType === "domain") &&
    isOwnedBrandAllowlistedHostOrUrl(existing.value)
  ) {
    return {
      ok: false,
      statusCode: 422,
      error: `Cannot mark allowlisted official brand domain '${existing.value}' as malicious.`,
    };
  }

  const now = new Date().toISOString();
  const { primaryHash } = resolveSightingAggregateWithRotation(existing.iocType, existing.value);

  const audit = (action: AnalystAuditEntry["action"]) =>
    recordAnalystAudit(
      {
        id: `aud-${crypto.randomUUID().slice(0, 8)}`,
        analystEmail: normAnalyst,
        action,
        iocKey: params.iocKey,
        createdAt: now,
      },
      existing.iocType,
      primaryHash
    );

  if (params.decision === "dismiss" && existing.verificationStatus === "verified_malicious") {
    // Demoting a verified indicator needs two distinct analysts, the same as promoting it:
    // otherwise one analyst (or one compromised account) could silently un-blocklist a scammer.
    const priorDismissals = Array.isArray(existing.dismissals) ? [...existing.dismissals] : [];
    if (priorDismissals.includes(normAnalyst)) {
      return {
        ok: false,
        statusCode: 409,
        error: `Two-analyst rule: '${normAnalyst}' already voted to dismiss. A second distinct analyst must confirm before this verified indicator is demoted.`,
      };
    }
    priorDismissals.push(normAnalyst);
    existing.dismissals = priorDismissals;
    if (priorDismissals.length >= 2) {
      existing.verificationStatus = "dismissed_benign";
      existing.approvals = [];
      existing.approvedBy = priorDismissals.join(", ");
      existing.approvedAt = now;
      if (state.saltedSightings[primaryHash]) {
        state.saltedSightings[primaryHash].status = "dismissed_benign";
      }
      audit("dismiss_verified_ioc_second");
    } else {
      audit("dismiss_verified_ioc_first");
    }
  } else if (params.decision === "dismiss") {
    existing.verificationStatus = "dismissed_benign";
    existing.approvals = [];
    existing.dismissals = [];
    existing.approvedBy = normAnalyst;
    existing.approvedAt = now;
    if (state.saltedSightings[primaryHash]) {
      state.saltedSightings[primaryHash].status = "dismissed_benign";
    }
    audit("dismiss_ioc");
  } else {
    const priorApprovals = Array.isArray(existing.approvals) ? [...existing.approvals] : [];
    if (priorApprovals.includes(normAnalyst)) {
      return {
        ok: false,
        statusCode: 409,
        error: `Two-analyst rule: '${normAnalyst}' already recorded first approval. A second distinct analyst must approve before blocklist export promotion.`,
      };
    }
    priorApprovals.push(normAnalyst);
    existing.approvals = priorApprovals;

    if (priorApprovals.length >= 2) {
      existing.verificationStatus = "verified_malicious";
      existing.approvedBy = priorApprovals.join(", ");
      existing.approvedAt = now;
      if (state.saltedSightings[primaryHash]) {
        state.saltedSightings[primaryHash].status = "analyst_verified_malicious";
      }
      existing.dismissals = [];
      audit("approve_ioc_second_verified");
    } else {
      existing.verificationStatus = "pending_second_analyst";
      existing.approvedBy = `${normAnalyst} (1/2)`;
      existing.approvedAt = now;
      audit("approve_ioc_first");
    }
  }

  triageCache.deletePrefix("cti:feed:");
  persistState();
  return { ok: true, updated: existing };
}

export function logAgentTelemetry(params: {
  caseId: string;
  channel: "web" | "telegram" | "internet_autofill";
  submitterKey?: string;
  analystVerified?: boolean;
  analystEmail?: string;
  /** When true (public web and Telegram scans), store keyed HMAC digests only; never store raw URLs, numbers, or APKs. */
  hashOnly?: boolean;
  language: string;
  mode: string;
  verdict: string;
  confidenceScore: number;
  tacticTag: string;
  impersonatedBrand: string | null;
  iocs: ExtractedIocs;
  sourceUrl?: string;
}): { campaignFingerprint: string; sightingsCount: number } {
  const nowMs = Date.now();
  const now = new Date(nowMs).toISOString();
  const thirtyDaysIso = new Date(nowMs + 30 * 86_400_000).toISOString();
  const fp = computeCampaignFingerprint(
    params.mode,
    params.tacticTag,
    params.impersonatedBrand,
    params.iocs
  );

  // Never log indicators from NO_RED_FLAGS or GUIDANCE verdicts into CTI tables
  const shouldRecordIndicators =
    params.verdict === "SCAM_DETECTED" ||
    params.verdict === "ACTIVE_HIJACK" ||
    params.verdict === "SUSPICIOUS";

  const isAutoTrustedFeed =
    params.channel === "internet_autofill" || params.analystVerified === true;
  const submitterToken = hashSubmitterSalted(
    params.submitterKey || `${params.channel}:default-actor`
  );

  const existingCamp = state.campaigns[fp];
  if (existingCamp) {
    existingCamp.sightingsCount += 1;
    existingCamp.lastSeenAt = now;
    if (!existingCamp.channels.includes(params.channel)) {
      existingCamp.channels.push(params.channel);
    }
    if (params.sourceUrl && !existingCamp.sourceUrl) {
      existingCamp.sourceUrl = params.sourceUrl;
    }
  } else {
    state.campaigns[fp] = {
      fingerprint: fp,
      mode: params.mode,
      verdict: params.verdict,
      tacticTag: params.tacticTag,
      impersonatedBrand: params.impersonatedBrand,
      sightingsCount: 1,
      channels: [params.channel],
      version: 1,
      status:
        params.verdict === "SCAM_DETECTED" || params.verdict === "ACTIVE_HIJACK"
          ? "active_threat"
          : "monitoring",
      sourceUrl: params.sourceUrl,
      firstSeenAt: now,
      lastSeenAt: now,
    };
  }

  const upsertIoc = (iocType: IocRecord["iocType"], rawVal: string) => {
    if (!shouldRecordIndicators) return;
    const clean = rawVal.trim();
    if (!clean) return;

    // Never ingest allowlisted official brand domains (`firstbanknigeria.com`, `gtbank.com`, etc.)
    if (
      (iocType === "url" || iocType === "domain") &&
      isOwnedBrandAllowlistedHostOrUrl(clean)
    ) {
      return;
    }

    // 1. Update Salted Hash Sighting Aggregate (with HMAC rotation + cross-channel tracking!)
    const { primaryHash: saltedHash, aggregate: existingAgg } = resolveSightingAggregateWithRotation(
      iocType,
      clean
    );
    let distinctCount = 1;
    if (existingAgg) {
      existingAgg.totalSubmissions += 1;
      existingAgg.lastSeenAt = now;
      existingAgg.expiresAt = thirtyDaysIso;
      if (!existingAgg.channels) existingAgg.channels = [];
      if (!existingAgg.channels.includes(params.channel)) {
        existingAgg.channels.push(params.channel);
      }
      if (
        !existingAgg.distinctSubmitterHashes.includes(submitterToken) &&
        existingAgg.distinctSubmitterHashes.length < 50
      ) {
        existingAgg.distinctSubmitterHashes.push(submitterToken);
      }
      if (isAutoTrustedFeed) {
        existingAgg.status = "analyst_verified_malicious";
      }
      distinctCount = existingAgg.distinctSubmitterHashes.length;
    } else {
      state.saltedSightings[saltedHash] = {
        saltedHash,
        iocType,
        distinctSubmitterHashes: [submitterToken],
        channels: [params.channel],
        totalSubmissions: 1,
        status: isAutoTrustedFeed ? "analyst_verified_malicious" : "reported_suspicious",
        firstSeenAt: now,
        lastSeenAt: now,
        expiresAt: thirtyDaysIso,
      };
    }

    // 2. Upsert Raw CTI Record ONLY for trusted feeds / analyst submissions (public checks set hashOnly: true)
    if (!params.hashOnly || isAutoTrustedFeed) {
      const key = `${iocType}:${clean.toLowerCase()}`;
      const existing = state.iocs[key];
      if (existing) {
        existing.sightingsCount += 1;
        existing.distinctSubmittersCount = distinctCount;
        existing.lastSeenAt = now;
        if (isAutoTrustedFeed && existing.verificationStatus === "quarantined_unverified") {
          existing.verificationStatus = "verified_malicious";
          existing.approvedBy = params.analystEmail ?? "openphish_live_feed";
          existing.approvedAt = now;
        }
      } else {
        state.iocs[key] = {
          iocKey: key,
          iocType,
          value: clean,
          defangedValue:
            iocType === "url" || iocType === "domain" || iocType === "apk_or_handle"
              ? defangValue(clean)
              : clean,
          impersonatedBrand: params.impersonatedBrand,
          rdapAgeDays: null,
          sightingsCount: 1,
          distinctSubmittersCount: distinctCount,
          verificationStatus: isAutoTrustedFeed ? "verified_malicious" : "quarantined_unverified",
          approvedBy: isAutoTrustedFeed ? params.analystEmail ?? "openphish_live_feed" : null,
          approvedAt: isAutoTrustedFeed ? now : null,
          campaignFingerprint: fp,
          channel: params.channel,
          sourceUrl: params.sourceUrl,
          firstSeenAt: now,
          lastSeenAt: now,
        };
      }
    }

    // Persist ONLY the keyed HMAC-SHA256 digest (`saltedHash`, never raw PII) to Supabase `public.cti_indicators`
    void upsertSupabaseCtiIndicator({
      indicatorType: iocType,
      indicatorDigest: saltedHash,
      latestTactic: params.tacticTag,
    });
  };

  params.iocs.urls.forEach((u) => upsertIoc("url", u));
  params.iocs.phone_numbers.forEach((p) => upsertIoc("phone", p));
  params.iocs.ussd_forwarding_targets.forEach((u) => upsertIoc("ussd_target", u));
  params.iocs.bank_accounts.forEach((b) => upsertIoc("bank_account", b));
  params.iocs.apk_or_handles.forEach((a) => upsertIoc("apk_or_handle", a));

  const totalIocs =
    params.iocs.urls.length +
    params.iocs.phone_numbers.length +
    params.iocs.ussd_forwarding_targets.length +
    params.iocs.bank_accounts.length +
    params.iocs.apk_or_handles.length;

  state.events.unshift({
    caseId: params.caseId,
    channel: params.channel,
    language: params.language,
    mode: params.mode,
    verdict: params.verdict,
    confidenceScore: params.confidenceScore,
    tacticTag: params.tacticTag,
    impersonatedBrand: params.impersonatedBrand,
    campaignFingerprint: fp,
    iocsCount: totalIocs,
    createdAt: now,
  });
  if (state.events.length > 250) state.events.pop();
  persistState();

  // Persist anonymised triage event telemetry to Supabase `public.triage_events`
  void insertSupabaseTriageEvent({
    channel: params.channel,
    mode: params.mode,
    verdict: params.verdict,
    confidenceScore: params.confidenceScore,
    tacticTag: params.tacticTag,
    targetLanguage: params.language,
  });

  if (shouldRecordIndicators && params.iocs.urls.length > 0) {
    backgroundQueue.enqueue({
      jobId: `enrich-${params.caseId}`,
      jobType: "passive_rdap_enrichment",
      idempotencyKey: `enrich:${params.caseId}`,
      run: async () => {
        for (const u of params.iocs.urls.slice(0, 3)) {
          const age = await fetchDomainAgeDays(u).catch(() => null);
          const key = `url:${u.trim().toLowerCase()}`;
          if (age !== null && state.iocs[key]) {
            state.iocs[key].rdapAgeDays = age;
          }
        }
        triageCache.deletePrefix("cti:feed:");
        persistState();
      },
    });
  }

  return {
    campaignFingerprint: fp,
    sightingsCount: state.campaigns[fp].sightingsCount,
  };
}

function inferPhishingTargetFromUrl(rawUrl: string): string {
  const low = rawUrl.toLowerCase();
  if (/whatsapp|wa\.me/.test(low)) return "WhatsApp";
  if (/telegram|t\.me/.test(low)) return "Telegram";
  if (/microsoft|office|outlook|onedrive|sharepoint|live/.test(low)) return "Microsoft 365";
  if (/google|gmail|drive/.test(low)) return "Google Workspace";
  if (/apple|icloud/.test(low)) return "Apple iCloud";
  if (/paypal|stripe|wise|cashapp|revolut|bank|wallet|pay|finance/.test(low))
    return "Banking / Payment Wallet";
  if (/trezor|ledger|metamask|coinbase|binance|crypto/.test(low)) return "Crypto / Web3 Wallet";
  if (/facebook|instagram|meta/.test(low)) return "Meta Social Account";
  if (/dhl|usps|fedex|ups/.test(low)) return "Delivery / Customs Lure";
  return "Credential Harvesting Phishing";
}

export async function autofillCtiFromInternet(apiKeyOverride?: string): Promise<{
  ingestedPhishingUrls: number;
  ingestedAdvisories: number;
  threatBrief: CtiState["threatBrief"];
}> {
  let ingestedPhishingUrls = 0;

  const openPhish = await getLiveOpenPhishSet(4000);
  const prioritized = [
    ...openPhish.rawList.filter((u) =>
      /(pay|bank|wallet|login|verify|auth|sso|mail|whatsapp|telegram|apple|microsoft|account|secure)/i.test(
        u
      )
    ),
    ...openPhish.rawList,
  ];

  const pickedUrls: string[] = [];
  const seenHosts = new Set<string>();
  for (const u of prioritized) {
    if (pickedUrls.length >= 12) break;
    try {
      const h = new URL(u).hostname.toLowerCase();
      if (!seenHosts.has(h) && !isOwnedBrandAllowlistedHostOrUrl(h)) {
        seenHosts.add(h);
        pickedUrls.push(u);
      }
    } catch {
      // skip
    }
  }

  for (const phishUrl of pickedUrls) {
    const key = `url:${phishUrl.trim().toLowerCase()}`;
    const alreadyHad = Boolean(state.iocs[key]);
    const target = inferPhishingTargetFromUrl(phishUrl);
    logAgentTelemetry({
      caseId: `openphish-${crypto.createHash("md5").update(phishUrl).digest("hex").slice(0, 8)}`,
      channel: "internet_autofill",
      submitterKey: "openphish_feed",
      analystVerified: true,
      analystEmail: "openphish_live_feed",
      language: "English",
      mode: "PHISHING_TRIAGE",
      verdict: "SCAM_DETECTED",
      confidenceScore: 97,
      tacticTag: `Live OpenPhish Feed (${target})`,
      impersonatedBrand: target,
      sourceUrl: "https://openphish.com/feed.txt",
      iocs: {
        urls: [phishUrl],
        phone_numbers: [],
        ussd_forwarding_targets: [],
        bank_accounts: [],
        apk_or_handles: [],
      },
    });
    if (!alreadyHad) ingestedPhishingUrls += 1;
  }

  await Promise.allSettled(
    pickedUrls.slice(0, 5).map(async (u) => {
      const age = await fetchDomainAgeDays(u);
      const key = `url:${u.trim().toLowerCase()}`;
      if (age !== null && state.iocs[key]) {
        state.iocs[key].rdapAgeDays = age;
      }
    })
  );

  let advisories: LiveSecurityAdvisory[] = state.advisories;
  if (webIntelBreaker.allowRequest()) {
    try {
      const { value } = await triageCache.getOrCompute("cisa:kev_live", 1800, async () => {
        const res = await withTimeout(
          fetch(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            { headers: { Accept: "application/json" } }
          ),
          5500,
          "cisa-kev"
        );
        if (!res.ok) return [] as LiveSecurityAdvisory[];
        const json = (await res.json()) as {
          vulnerabilities?: Array<{
            cveID: string;
            vendorProject: string;
            product: string;
            vulnerabilityName: string;
            dateAdded: string;
            shortDescription: string;
            requiredAction: string;
            knownRansomwareCampaignUse: string;
          }>;
        };
        const vulns = json.vulnerabilities ?? [];
        const sorted = [...vulns].sort((a, b) => b.dateAdded.localeCompare(a.dateAdded));
        const relevant = sorted.filter((v) =>
          /(apple|ios|android|google|chrome|samsung|whatsapp|telegram|microsoft|windows|mozilla|firefox|openssl|fortinet|ivanti|cisco|palo alto|cloudflare)/i.test(
            `${v.vendorProject} ${v.product} ${v.vulnerabilityName}`
          )
        );
        return (relevant.length >= 6 ? relevant : sorted).slice(0, 8).map((v) => ({
          ...v,
          sourceUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cveID)}`,
        }));
      });
      if (Array.isArray(value) && value.length > 0) {
        advisories = value as LiveSecurityAdvisory[];
        state.advisories = advisories;
      }
    } catch {
      // preserve existing advisories
    }
  }

  const apiKey = (apiKeyOverride ?? "").trim() || (process.env.GEMINI_API_KEY ?? "").trim();
  const sampleDomains = pickedUrls.slice(0, 5).map((u) => defangValue(new URL(u).hostname));
  const sampleCves = advisories
    .slice(0, 4)
    .map((a) => `${a.cveID} (${a.vendorProject} ${a.product}, added ${a.dateAdded})`);

  let bullets: string[] = [
    `Active Phishing Infrastructure (OpenPhish Live): ${pickedUrls.length} verified credential-harvesting domains ingested (including ${
      sampleDomains.slice(0, 3).join(", ") || "live web lures"
    }).`,
    `Actively Exploited Software Threats (CISA KEV): Keep mobile devices and browsers patched against ${
      sampleCves.slice(0, 2).join("; ") || "recent zero-day vulnerabilities"
    }.`,
    `Account Defense Priority: Enforce Two-Step Verification PINs + personal recovery emails on WhatsApp/Telegram and verify all transfer alerts inside official banking apps.`,
  ];
  let generatedBy = "deterministic_grounded_feed";

  if (apiKey && geminiBreaker.allowRequest() && (sampleDomains.length > 0 || sampleCves.length > 0)) {
    try {
      const model = (process.env.KOBOGUARD_GEMINI_MODEL ?? "gemini-3.5-flash-lite").trim();
      const client = new GoogleGenAI({ apiKey });
      const inter = await retryWithBackoffAndJitter(
        async () =>
          client.interactions.create({
            model,
            system_instruction:
              "You are a SOC Cyber Threat Intelligence analyst. Summarize ONLY the exact OpenPhish domains and CISA KEV CVEs provided in the prompt into 3 concise, factual, unbiased defensive bullets for everyday users and analysts. NEVER invent CVEs, domains, statistics, or unverified claims.",
            input: `Live OpenPhish Domains: ${sampleDomains.join(", ")}\nLive CISA KEV Advisories: ${sampleCves.join("; ")}`,
            response_format: {
              type: "text",
              mime_type: "application/json",
              schema: {
                type: "object",
                properties: {
                  bullets: { type: "array", items: { type: "string" } },
                },
                required: ["bullets"],
              },
            } as never,
          }),
        { timeoutMs: 9000, maxAttempts: 2, breaker: geminiBreaker, label: "cti-brief" }
      );
      const parsed = JSON.parse(inter.output_text || "{}") as { bullets?: string[] };
      if (Array.isArray(parsed.bullets) && parsed.bullets.length >= 2) {
        bullets = parsed.bullets.slice(0, 3).map((b) => scrubSecretsAndBias(b));
        generatedBy = `gemini:${model} (grounded on OpenPhish + CISA KEV)`;
      }
    } catch {
      // Keep deterministic grounded brief
    }
  }

  state.threatBrief = {
    bullets,
    generatedBy,
    updatedAt: new Date().toISOString(),
  };
  triageCache.deletePrefix("cti:feed:");
  persistState();

  return {
    ingestedPhishingUrls,
    ingestedAdvisories: advisories.length,
    threatBrief: state.threatBrief,
  };
}

export function getCtiSnapshot(pagination?: { after?: string | null; limit?: number }) {
  const campaigns = Object.values(state.campaigns).sort(
    (a, b) => b.sightingsCount - a.sightingsCount || b.lastSeenAt.localeCompare(a.lastSeenAt)
  );
  const allIocs = Object.values(state.iocs).sort(
    (a, b) =>
      (a.verificationStatus === "verified_malicious" ? -1 : 1) -
        (b.verificationStatus === "verified_malicious" ? -1 : 1) ||
      b.distinctSubmittersCount - a.distinctSubmittersCount ||
      b.lastSeenAt.localeCompare(a.lastSeenAt)
  );

  const safeLimit = Math.min(100, Math.max(1, pagination?.limit ?? 25));
  let startIdx = 0;
  if (pagination?.after) {
    const foundIdx = allIocs.findIndex(
      (x) => `${x.iocType}:${x.value.toLowerCase()}` === pagination.after
    );
    if (foundIdx >= 0) startIdx = foundIdx + 1;
  }
  const pagedIocs = allIocs.slice(startIdx, startIdx + safeLimit);
  const hasMore = startIdx + safeLimit < allIocs.length;
  const lastItem = pagedIocs[pagedIocs.length - 1];
  const nextCursor =
    hasMore && lastItem ? `${lastItem.iocType}:${lastItem.value.toLowerCase()}` : null;

  return {
    summary: {
      totalEvents: state.events.length,
      activeCampaigns: campaigns.length,
      uniqueIocs: allIocs.length,
      verifiedMaliciousIocs: allIocs.filter((i) => i.verificationStatus === "verified_malicious")
        .length,
      quarantinedUnverifiedIocs: allIocs.filter(
        (i) => i.verificationStatus === "quarantined_unverified"
      ).length,
      saltedSightingHashes: Object.keys(state.saltedSightings).length,
      internetAutofillIocs: allIocs.filter((i) => i.channel === "internet_autofill").length,
      activeAdvisories: state.advisories.length,
      telegramEvents: state.events.filter((e) => e.channel === "telegram").length,
      hijackRescues: state.events.filter((e) => e.mode === "ACCOUNT_HIJACK_RESCUE").length,
    },
    pagination: {
      limit: safeLimit,
      returned: pagedIocs.length,
      hasMore,
      nextCursor,
    },
    threatBrief: state.threatBrief,
    advisories: state.advisories,
    campaigns,
    iocs: pagedIocs,
    analystAuditLog: state.analystAuditLog.slice(0, 25),
    recentEvents: state.events.slice(0, 40),
  };
}

function getExportEligibleIocs(options?: { includeQuarantined?: boolean }): IocRecord[] {
  return Object.values(state.iocs)
    .filter((ioc) => {
      if (ioc.verificationStatus === "dismissed_benign") return false;
      if (
        (ioc.iocType === "url" || ioc.iocType === "domain") &&
        isOwnedBrandAllowlistedHostOrUrl(ioc.value)
      ) {
        return false;
      }
      if (options?.includeQuarantined) return true;
      // Default SOC blocklist export gate: ONLY analyst-verified or OpenPhish-verified indicators!
      return ioc.verificationStatus === "verified_malicious";
    })
    .sort((a, b) => (b.lastSeenAt || "").localeCompare(a.lastSeenAt || ""));
}

function sanitizeStixStringLiteral(raw: string): string {
  return raw.replace(/[\r\n\0]/g, "").replace(/\\/g, "\\\\").replace(/'/g, "\\'");
}

export function sanitizeCsvField(raw: string): string {
  // Inspect RAW cell BEFORE trimming/replacing so leading \t, \r, \n, =, +, -, @ are ALWAYS neutralized!
  const startsWithFormulaTrigger =
    /^[=+\-@\t\r\n]/.test(raw) || /^[=+\-@]/.test(raw.trimStart());
  const oneLine = raw.replace(/[\r\n\t]+/g, " ").trim();
  const formulaSafe = startsWithFormulaTrigger ? `'${oneLine}` : oneLine;
  return `"${formulaSafe.replace(/"/g, '""')}"`;
}

export function buildStix21Bundle(options?: { includeQuarantined?: boolean }) {
  const now = new Date().toISOString();
  const identityId = "identity--7f8c9a12-4b5e-4d91-9a22-koboguard0001";
  const objects: Array<Record<string, unknown>> = [
    {
      type: "identity",
      spec_version: "2.1",
      id: identityId,
      created: now,
      modified: now,
      name: "KòbòGuard AI Cyber Threat Intelligence & Account Shield",
      identity_class: "system",
    },
  ];

  for (const ioc of getExportEligibleIocs(options)) {
    const hash = crypto
      .createHash("md5")
      .update(`${ioc.iocType}:${ioc.value}`)
      .digest("hex");
    const uuidLike = `${hash.slice(0, 8)}-${hash.slice(8, 12)}-4${hash.slice(13, 16)}-a${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
    const escaped = sanitizeStixStringLiteral(ioc.value);
    const pattern =
      ioc.iocType === "url"
        ? `[url:value = '${escaped}']`
        : ioc.iocType === "domain"
        ? `[domain-name:value = '${escaped}']`
        : `[x-koboguard-ioc:value = '${escaped}']`;

    objects.push({
      type: "indicator",
      spec_version: "2.1",
      id: `indicator--${uuidLike}`,
      created: ioc.firstSeenAt,
      modified: ioc.lastSeenAt,
      created_by_ref: identityId,
      name: `KòbòGuard ${ioc.iocType.toUpperCase()}: ${ioc.defangedValue}`,
      indicator_types:
        ioc.verificationStatus === "verified_malicious"
          ? ["malicious-activity", "phishing"]
          : ["anomalous-activity"],
      pattern,
      pattern_type: "stix",
      valid_from: ioc.firstSeenAt,
      labels: [
        ioc.iocType,
        ioc.verificationStatus,
        ioc.channel,
        ioc.impersonatedBrand ?? "cyber-triage",
      ],
    });
  }

  return {
    type: "bundle",
    id: `bundle--${crypto.randomUUID()}`,
    objects,
  };
}

export function buildSecOpsYaraLDraft(options?: { includeQuarantined?: boolean }): string {
  const hostnames = new Set<string>();
  // Strict LDH hostname syntax check prevents backticks, quotes, newlines, or regex metacharacter injection into YARA-L
  const strictLdhHostRx = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;
  for (const ioc of getExportEligibleIocs(options)) {
    if (ioc.iocType === "url" || ioc.iocType === "domain") {
      try {
        const cleanVal = ioc.value.replace(/[\r\n\t"'`\\]/g, "").trim();
        const u = new URL(cleanVal.startsWith("http") ? cleanVal : `https://${cleanVal}`);
        const host = u.hostname.toLowerCase();
        if (
          host &&
          strictLdhHostRx.test(host) &&
          !isOwnedBrandAllowlistedHostOrUrl(host) &&
          !SHARED_MULTI_TENANT_OR_SHORTENER_HOSTS.has(host)
        ) {
          hostnames.add(host);
        }
      } catch {
        // Skip invalid URL
      }
    }
  }
  const list = Array.from(hostnames).slice(0, 25);
  if (list.length === 0) list.push("example-koboguard-typosquat.xyz");
  const alternation = list.map((h) => h.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
  const today = new Date().toISOString().slice(0, 10);

  return `// rule_name: koboguard_phishing_and_hijack_domains
// severity: High
// priority: High
// mitre_tactic: Initial Access
// mitre_technique: T1566.002
// log_source: CLOUDFLARE, NETSKOPE_ALERT_V2
// rule_version: 1.1
// chronicle_rule_id: ""
// alerting_enabled: false
// author: KòbòGuard CTI Pipeline
// description: Outbound access or SASE alerts matching analyst-verified phishing domains (excludes owned brands & shared hosts).

rule koboguard_phishing_and_hijack_domains {
  meta:
    author = "KòbòGuard CTI Pipeline"
    description = "Matches analyst-verified and live-autofilled phishing domains"
    severity = "High"
    priority = "High"
    mitre_attack_tactic = "Initial Access"
    mitre_attack_technique = "T1566.002"
    created_date = "${today}"

  events:
    (
      $e.metadata.log_type = "CLOUDFLARE" or
      $e.metadata.log_type = "NETSKOPE_ALERT_V2"
    )
    $e.metadata.product_event_type != ""
    (
      re.regex($e.target.hostname, \`(?:^|\\.)${alternation}$\`) nocase or
      re.regex($e.target.url, \`${alternation}\`) nocase
    )
    $principal_host = $e.principal.hostname

  match:
    $principal_host over 15m

  outcome:
    $risk_score = 80
    $event_count = count_distinct($e.metadata.id)
    $matched_domains = array_distinct($e.target.hostname)
    $matched_urls = array_distinct($e.target.url)

  condition:
    $e
}
`;
}

export function buildCsvBlocklist(options?: { includeQuarantined?: boolean }): string {
  const header =
    "ioc_type,value,defanged_value,verification_status,approved_by,impersonated_brand,rdap_age_days,distinct_submitters,channel,source_url,campaign_fingerprint,last_seen_at";
  const rows = getExportEligibleIocs(options).map((r) =>
    [
      r.iocType,
      sanitizeCsvField(r.value),
      sanitizeCsvField(r.defangedValue),
      r.verificationStatus,
      sanitizeCsvField(r.approvedBy ?? ""),
      sanitizeCsvField(r.impersonatedBrand ?? ""),
      r.rdapAgeDays ?? "",
      r.distinctSubmittersCount,
      r.channel,
      sanitizeCsvField(r.sourceUrl ?? ""),
      r.campaignFingerprint,
      r.lastSeenAt,
    ].join(",")
  );
  return [header, ...rows].join("\n");
}

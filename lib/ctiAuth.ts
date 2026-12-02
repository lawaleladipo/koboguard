/**
 * CTI & Analyst Surface Access Control (`lib/ctiAuth.ts` — Edge & Node Runtime Compatible):
 * - Zero `node:crypto` imports so Next.js Edge `middleware.ts` and Node route handlers share the
 *   exact same cryptographic verification logic via standard Web Crypto (`globalThis.crypto.subtle`).
 *
 * 1. Where Roles Come From for IdP Users (`resolveAnalystRoleWithProvenance`):
 *    - Cloudflare Access Application JWTs (`Cf-Access-Jwt-Assertion`) contain `{ email, sub, iss,
 *      aud, iat, exp, type }` and carry NO group claims by default (group claims appear only when an
 *      upstream OIDC/SAML IdP is explicitly configured in Cloudflare Access to pass custom group
 *      attributes).
 *    - Therefore, KòbòGuard resolves human IdP roles deterministically in strict order:
 *        (a) `KOBOGUARD_CTI_LEAD_EMAILS` exact email allowlist -> `lead_approver` (`email_allowlist_lead`)
 *        (b) `KOBOGUARD_CTI_APPROVER_EMAILS` exact email allowlist -> `approver` (`email_allowlist_approver`)
 *        (c) Optional verified IdP group claims (`groups` / `custom.groups`), enabled ONLY when
 *            `KOBOGUARD_TRUST_IDP_GROUP_CLAIMS=true` -> `KOBOGUARD_CTI_IDP_LEAD_GROUPS` (`lead_approver`)
 *            or `KOBOGUARD_CTI_IDP_APPROVER_GROUPS` (`approver`) (`idp_group_claim`)
 *        (d) Default least-privilege fallback -> `viewer` (`default_viewer_least_privilege` — read-only;
 *            cannot approve or dismiss indicators via `PATCH /api/cti`, which returns `403 Forbidden`).
 *    - Service tokens (no `@` email): rejected unless `CF_ALLOW_SERVICE_TOKENS=true`, and restricted
 *      unconditionally to `service_reader` (`service_token_restriction` — read-only).
 *
 * 2. Dedicated Separate Session-Cookie Signing Key (`KOBOGUARD_CTI_COOKIE_SIGNING_KEY`):
 *    - Session cookies NEVER use `KOBOGUARD_CTI_ADMIN_TOKEN`, `KOBOGUARD_CTI_SECOND_APPROVER_TOKEN`,
 *      or `KOBOGUARD_IOC_HASH_SALT` (`validateSeparateCookieSigningKey` enforces strict inequality
 *      and `>= 32` character length).
 *    - Cookie format `v2.<iatUnix>.<expUnix>.<role>.<subB64>.<hmacB64>` signs canonical domain-separated
 *      bytes `koboguard-cti-cookie-v2|iat=<iat>|exp=<exp>|role=<role>|sub=<sub>` so `role`, `iat`,
 *      `exp`, and `sub` are all cryptographically covered by HMAC-SHA256.
 *    - Cookie auth is automatically disabled whenever Cloudflare Access or Google Cloud IAP is active.
 */

export const CTI_AUTH_COOKIE = "koboguard_cti_session";

export type CtiRole = "service_reader" | "viewer" | "approver" | "lead_approver";

export type CtiRoleSource =
  | "email_allowlist_lead"
  | "email_allowlist_approver"
  | "idp_group_claim"
  | "default_viewer_least_privilege"
  | "service_token_restriction"
  | "shared_breakglass_token"
  | "signed_session_cookie";

export interface CtiAuthIdentity {
  authorized: boolean;
  method?:
    | "cloudflare_access_jwt"
    | "google_iap_jwt"
    | "shared_admin_token"
    | "signed_session_cookie";
  analystEmail?: string;
  role?: CtiRole;
  roleSource?: CtiRoleSource;
}

export const IDP_ROLE_PROVENANCE_POLICY = {
  cloudflareAccessDefaultJwtNote:
    "Cloudflare Access JWTs do not carry group claims by default; role assignment uses server-side email allowlists (`KOBOGUARD_CTI_LEAD_EMAILS`, `KOBOGUARD_CTI_APPROVER_EMAILS`), optional OIDC/SAML forwarded `groups` claims when `KOBOGUARD_TRUST_IDP_GROUP_CLAIMS=true`, and defaults unlisted authenticated human users to read-only `viewer`.",
  precedenceOrder: [
    "1. KOBOGUARD_CTI_LEAD_EMAILS -> lead_approver",
    "2. KOBOGUARD_CTI_APPROVER_EMAILS -> approver",
    "3. Forwarded OIDC/SAML groups (only when KOBOGUARD_TRUST_IDP_GROUP_CLAIMS=true) -> lead_approver / approver",
    "4. Authenticated human not in allowlists/groups -> viewer (read-only; 403 on IOC promotion)",
    "5. Non-human Access Service Token (when CF_ALLOW_SERVICE_TOKENS=true) -> service_reader (read-only)",
  ],
} as const;

const encoder = new TextEncoder();

/**
 * Shared break-glass tokens are off when explicitly disabled, AND in production whenever an IdP
 * (Cloudflare Access / Google IAP) is configured: otherwise a static bearer token bypasses SSO/MFA
 * on every /api and /cti path, with approver rights and no per-person attribution. To keep a
 * break-glass path alongside an IdP anyway, set KOBOGUARD_ALLOW_BREAKGLASS_WITH_IDP=true.
 */
function sharedTokensDisabled(): boolean {
  if (process.env.KOBOGUARD_DISABLE_SHARED_TOKEN === "true") return true;
  const idpActive =
    Boolean(process.env.CF_ACCESS_TEAM_DOMAIN?.trim() && process.env.CF_ACCESS_AUD?.trim()) ||
    Boolean(process.env.GOOGLE_IAP_AUD?.trim());
  return (
    idpActive &&
    process.env.NODE_ENV === "production" &&
    process.env.KOBOGUARD_ALLOW_BREAKGLASS_WITH_IDP !== "true"
  );
}

export function getConfiguredCtiAdminToken(): string {
  if (sharedTokensDisabled()) return "";
  return (process.env.KOBOGUARD_CTI_ADMIN_TOKEN ?? "").trim();
}

export function getConfiguredSecondApproverToken(): string {
  if (sharedTokensDisabled()) return "";
  return (process.env.KOBOGUARD_CTI_SECOND_APPROVER_TOKEN ?? "").trim();
}

export function getConfiguredCtiCookieSigningKey(): string {
  return (process.env.KOBOGUARD_CTI_COOKIE_SIGNING_KEY ?? "").trim();
}

/**
 * Constant-time byte slice comparison (fixed iteration over max length >= 32; never branches early on length).
 */
export function constantTimeBytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  let diff = a.length ^ b.length;
  const maxLen = Math.max(a.length, b.length, 32);
  for (let i = 0; i < maxLen; i += 1) {
    const av = i < a.length ? a[i] : 0;
    const bv = i < b.length ? b[i] : 0;
    diff |= av ^ bv;
  }
  return diff === 0 && a.length > 0 && b.length > 0;
}

export function constantTimeStringEqual(candidate: string, expected: string): boolean {
  if (!expected) return false;
  const a = encoder.encode(candidate);
  const b = encoder.encode(expected);
  return constantTimeBytesEqual(a, b);
}

export async function constantTimeSha256Equal(
  candidate: string,
  expected: string
): Promise<boolean> {
  if (!expected || !candidate) return false;
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    return constantTimeStringEqual(candidate, expected);
  }
  const [da, db] = await Promise.all([
    subtle.digest("SHA-256", encoder.encode(candidate)),
    subtle.digest("SHA-256", encoder.encode(expected)),
  ]);
  return constantTimeBytesEqual(new Uint8Array(da), new Uint8Array(db));
}

/**
 * Enforces cryptographic key separation:
 * The session-cookie signing key MUST be >= 32 characters and strictly distinct from:
 *   - `KOBOGUARD_CTI_ADMIN_TOKEN` (shared break-glass token)
 *   - `KOBOGUARD_CTI_SECOND_APPROVER_TOKEN`
 *   - `KOBOGUARD_IOC_HASH_SALT` and `KOBOGUARD_IOC_HASH_SALT_PREVIOUS`
 */
export function validateSeparateCookieSigningKey(candidateSigningKey: string): {
  valid: boolean;
  reason?: string;
} {
  const key = (candidateSigningKey ?? "").trim();
  if (key.length < 32) {
    return {
      valid: false,
      reason: "KOBOGUARD_CTI_COOKIE_SIGNING_KEY must be at least 32 characters.",
    };
  }

  const forbiddenMatches: Array<{ name: string; value: string }> = [
    { name: "KOBOGUARD_CTI_ADMIN_TOKEN", value: (process.env.KOBOGUARD_CTI_ADMIN_TOKEN ?? "").trim() },
    {
      name: "KOBOGUARD_CTI_SECOND_APPROVER_TOKEN",
      value: (process.env.KOBOGUARD_CTI_SECOND_APPROVER_TOKEN ?? "").trim(),
    },
    { name: "KOBOGUARD_IOC_HASH_SALT", value: (process.env.KOBOGUARD_IOC_HASH_SALT ?? "").trim() },
  ];
  for (const prev of (process.env.KOBOGUARD_IOC_HASH_SALT_PREVIOUS ?? "").split(",")) {
    const trimmed = prev.trim();
    if (trimmed) {
      forbiddenMatches.push({ name: "KOBOGUARD_IOC_HASH_SALT_PREVIOUS", value: trimmed });
    }
  }

  for (const item of forbiddenMatches) {
    if (item.value && constantTimeStringEqual(key, item.value)) {
      return {
        valid: false,
        reason: `Session-cookie signing key must be separate from ${item.name}.`,
      };
    }
  }

  return { valid: true };
}

export function isIdpConfigured(): {
  cloudflareAccess: boolean;
  googleIap: boolean;
  idpActive: boolean;
  sharedTokenEnabled: boolean;
  separateCookieKeyValid: boolean;
  cookieAuthEnabled: boolean;
} {
  const cloudflareAccess = Boolean(
    process.env.CF_ACCESS_TEAM_DOMAIN?.trim() && process.env.CF_ACCESS_AUD?.trim()
  );
  const googleIap = Boolean(process.env.GOOGLE_IAP_AUD?.trim());
  const idpActive = cloudflareAccess || googleIap;
  const sharedTokenEnabled = Boolean(getConfiguredCtiAdminToken());
  const separateCookieKeyValid = validateSeparateCookieSigningKey(
    getConfiguredCtiCookieSigningKey()
  ).valid;
  const cookieAuthEnabled =
    sharedTokenEnabled &&
    separateCookieKeyValid &&
    (!idpActive || process.env.KOBOGUARD_ALLOW_COOKIE_WITH_IDP === "true");
  return {
    cloudflareAccess,
    googleIap,
    idpActive,
    sharedTokenEnabled,
    separateCookieKeyValid,
    cookieAuthEnabled,
  };
}

function parseCsvLower(raw: string | undefined): string[] {
  return (raw ?? "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

export function resolveAnalystRoleWithProvenance(
  email: string,
  idpGroups?: string[]
): { role: CtiRole; roleSource: CtiRoleSource } {
  const norm = email.trim().toLowerCase();
  if (!norm.includes("@")) {
    return { role: "viewer", roleSource: "default_viewer_least_privilege" };
  }

  const leads = parseCsvLower(process.env.KOBOGUARD_CTI_LEAD_EMAILS);
  if (leads.includes(norm)) {
    return { role: "lead_approver", roleSource: "email_allowlist_lead" };
  }

  const approvers = parseCsvLower(process.env.KOBOGUARD_CTI_APPROVER_EMAILS);
  if (approvers.includes(norm)) {
    return { role: "approver", roleSource: "email_allowlist_approver" };
  }

  if (process.env.KOBOGUARD_TRUST_IDP_GROUP_CLAIMS === "true" && Array.isArray(idpGroups)) {
    const normalizedClaimGroups = idpGroups.map((g) => String(g).trim().toLowerCase()).filter(Boolean);
    const leadGroups = parseCsvLower(process.env.KOBOGUARD_CTI_IDP_LEAD_GROUPS);
    if (normalizedClaimGroups.some((g) => leadGroups.includes(g))) {
      return { role: "lead_approver", roleSource: "idp_group_claim" };
    }
    const approverGroups = parseCsvLower(process.env.KOBOGUARD_CTI_IDP_APPROVER_GROUPS);
    if (normalizedClaimGroups.some((g) => approverGroups.includes(g))) {
      return { role: "approver", roleSource: "idp_group_claim" };
    }
  }

  // Default least-privilege for authenticated IdP users not in allowlists/groups: read-only `viewer`
  return { role: "viewer", roleSource: "default_viewer_least_privilege" };
}

export function resolveAnalystRole(email: string, idpGroups?: string[]): CtiRole {
  return resolveAnalystRoleWithProvenance(email, idpGroups).role;
}

function uint8ArrayToBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToUint8Array(b64url: string): Uint8Array {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function buildCanonicalCookieSigningInput(params: {
  iatUnix: number;
  expUnix: number;
  role: CtiRole;
  subB64: string;
}): string {
  return `koboguard-cti-cookie-v2|iat=${params.iatUnix}|exp=${params.expUnix}|role=${params.role}|sub=${params.subB64}`;
}

async function computeSessionCookieHmac(
  separateSigningKey: string,
  canonicalInput: string
): Promise<Uint8Array> {
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    encoder.encode(separateSigningKey),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await globalThis.crypto.subtle.sign("HMAC", key, encoder.encode(canonicalInput));
  return new Uint8Array(sig);
}

export async function issueSignedCtiSessionCookie(params: {
  signingKey: string;
  analystLabel?: string;
  role?: CtiRole;
  ttlSeconds?: number;
}): Promise<string> {
  const keyCheck = validateSeparateCookieSigningKey(params.signingKey);
  if (!keyCheck.valid) {
    throw new Error(keyCheck.reason ?? "Invalid CTI cookie signing key.");
  }

  const ttl = Math.max(60, Math.min(8 * 3600, params.ttlSeconds ?? 4 * 3600));
  const iatUnix = Math.floor(Date.now() / 1000);
  const expUnix = iatUnix + ttl;
  const role: CtiRole = params.role ?? "approver";
  const subB64 = uint8ArrayToBase64Url(
    encoder.encode(params.analystLabel ?? "breakglass-cookie-analyst")
  );
  const canonicalInput = buildCanonicalCookieSigningInput({
    iatUnix,
    expUnix,
    role,
    subB64,
  });
  const mac = await computeSessionCookieHmac(params.signingKey.trim(), canonicalInput);
  return `v2.${iatUnix}.${expUnix}.${role}.${subB64}.${uint8ArrayToBase64Url(mac)}`;
}

export async function verifySignedCtiSessionCookie(
  cookieVal: string,
  signingKey: string
): Promise<{ valid: boolean; analystLabel?: string; role?: CtiRole }> {
  try {
    if (!cookieVal || !signingKey) return { valid: false };
    const keyCheck = validateSeparateCookieSigningKey(signingKey);
    if (!keyCheck.valid) return { valid: false };

    const parts = cookieVal.split(".");
    if (parts.length !== 6 || parts[0] !== "v2") return { valid: false };

    const iatUnix = Number(parts[1]);
    const expUnix = Number(parts[2]);
    const nowSec = Math.floor(Date.now() / 1000);
    if (
      !Number.isFinite(iatUnix) ||
      !Number.isFinite(expUnix) ||
      iatUnix > nowSec + 60 ||
      expUnix <= nowSec ||
      expUnix <= iatUnix
    ) {
      return { valid: false };
    }

    const role = parts[3] as CtiRole;
    if (
      role !== "service_reader" &&
      role !== "viewer" &&
      role !== "approver" &&
      role !== "lead_approver"
    ) {
      return { valid: false };
    }

    const subB64 = parts[4];
    const canonicalInput = buildCanonicalCookieSigningInput({
      iatUnix,
      expUnix,
      role,
      subB64,
    });
    const expectedMac = await computeSessionCookieHmac(signingKey.trim(), canonicalInput);
    const candidateMac = base64UrlToUint8Array(parts[5]);
    if (!constantTimeBytesEqual(candidateMac, expectedMac)) {
      return { valid: false };
    }

    const analystLabel = new TextDecoder().decode(base64UrlToUint8Array(subB64));
    if (!analystLabel) return { valid: false };
    return { valid: true, analystLabel, role };
  } catch {
    return { valid: false };
  }
}

interface JwksCacheEntry {
  expiresAt: number;
  lastForcedRefreshAt: number;
  keys: JsonWebKey[];
}
const jwksCache = new Map<string, JwksCacheEntry>();
let testJwksFetcherOverride: JwksFetcher | null = null;

export function clearJwksCacheForTesting(): void {
  jwksCache.clear();
}

export function setTestJwksFetcherOverride(fetcher: JwksFetcher | null): void {
  testJwksFetcherOverride = fetcher;
  jwksCache.clear();
}

export type JwksFetcher = (jwksUrl: string) => Promise<JsonWebKey[]>;

async function defaultFetchJwksFromNetwork(jwksUrl: string): Promise<JsonWebKey[]> {
  const res = await fetch(jwksUrl, { signal: AbortSignal.timeout(2500) });
  if (!res.ok) return [];
  const data = (await res.json()) as { keys?: JsonWebKey[] };
  return Array.isArray(data.keys) ? data.keys : [];
}

async function getJwksKeys(
  jwksUrl: string,
  options?: { forceRefresh?: boolean; customFetcher?: JwksFetcher }
): Promise<JsonWebKey[]> {
  const now = Date.now();
  const cached = jwksCache.get(jwksUrl);
  const custom = options?.customFetcher ?? testJwksFetcherOverride ?? undefined;
  const fetcher = custom ?? defaultFetchJwksFromNetwork;

  if (!options?.forceRefresh && cached && cached.expiresAt > now) {
    return cached.keys;
  }

  // Prevent forced-refresh amplification DoS on unknown random `kid` values (allow max 1 forced refetch per 10s unless customFetcher in test)
  if (
    options?.forceRefresh &&
    !custom &&
    cached &&
    now - cached.lastForcedRefreshAt < 10_000
  ) {
    return cached.keys;
  }

  const keys = await fetcher(jwksUrl);
  jwksCache.set(jwksUrl, {
    expiresAt: now + 10 * 60_000,
    lastForcedRefreshAt: options?.forceRefresh ? now : cached?.lastForcedRefreshAt ?? 0,
    keys,
  });
  return keys;
}

export async function verifyIdpJwt(params: {
  jwt: string;
  jwksUrl: string;
  expectedAud: string;
  expectedIss: string;
  alg: "RS256" | "ES256";
  allowServiceTokens?: boolean;
  customJwksFetcher?: JwksFetcher;
}): Promise<{ valid: boolean; email?: string; isServiceToken?: boolean; groups?: string[] }> {
  try {
    const parts = params.jwt.split(".");
    if (parts.length !== 3 || !parts[2]) return { valid: false };

    const header = JSON.parse(
      new TextDecoder().decode(base64UrlToUint8Array(parts[0]))
    ) as { alg?: string; kid?: string };
    const payload = JSON.parse(
      new TextDecoder().decode(base64UrlToUint8Array(parts[1]))
    ) as {
      aud?: string | string[];
      iss?: string;
      exp?: number;
      nbf?: number;
      email?: string;
      common_name?: string;
      sub?: string;
      groups?: unknown;
      custom?: { groups?: unknown };
    };

    // Strict algorithm & non-empty `kid` enforcement (blocks `alg: "none"`, HS256 confusion, and `keys[0]` fallback)
    if (header.alg !== params.alg) return { valid: false };
    if (typeof header.kid !== "string" || !header.kid.trim()) return { valid: false };

    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== "number" || payload.exp <= nowSec - 15) return { valid: false };
    if (typeof payload.nbf === "number" && payload.nbf > nowSec + 30) return { valid: false };

    // Exact issuer equality — NEVER `startsWith` (blocks `https://team.cloudflareaccess.com.attacker.com`)
    const normalizedIss = (payload.iss ?? "").replace(/\/$/, "");
    const normalizedExpectedIss = params.expectedIss.replace(/\/$/, "");
    if (!normalizedIss || normalizedIss !== normalizedExpectedIss) return { valid: false };

    const audList = Array.isArray(payload.aud) ? payload.aud : payload.aud ? [payload.aud] : [];
    if (!audList.includes(params.expectedAud)) return { valid: false };

    // Match `kid` strictly; on cache miss, refetch JWKS once and reject if still unmatched!
    let keys = await getJwksKeys(params.jwksUrl, { customFetcher: params.customJwksFetcher });
    let matchingKey = keys.find((k) => (k as { kid?: string }).kid === header.kid);
    if (!matchingKey) {
      keys = await getJwksKeys(params.jwksUrl, {
        forceRefresh: true,
        customFetcher: params.customJwksFetcher,
      });
      matchingKey = keys.find((k) => (k as { kid?: string }).kid === header.kid);
    }
    if (!matchingKey || !globalThis.crypto?.subtle) return { valid: false };

    const importParams =
      params.alg === "RS256"
        ? { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }
        : { name: "ECDSA", namedCurve: "P-256" };
    const verifyParams =
      params.alg === "RS256"
        ? { name: "RSASSA-PKCS1-v1_5" }
        : { name: "ECDSA", hash: "SHA-256" };

    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "jwk",
      matchingKey,
      importParams,
      false,
      ["verify"]
    );
    const signedBytes = encoder.encode(`${parts[0]}.${parts[1]}`);
    const sigBytes = base64UrlToUint8Array(parts[2]);
    const ok = await globalThis.crypto.subtle.verify(
      verifyParams,
      cryptoKey,
      sigBytes as BufferSource,
      signedBytes as BufferSource
    );
    if (!ok) return { valid: false };

    const rawGroups = Array.isArray(payload.groups)
      ? payload.groups
      : Array.isArray(payload.custom?.groups)
      ? payload.custom.groups
      : [];
    const groups = rawGroups.filter((g): g is string => typeof g === "string");

    const humanEmail =
      typeof payload.email === "string" && payload.email.includes("@")
        ? payload.email.trim().toLowerCase()
        : "";
    if (!humanEmail) {
      // Cloudflare Access service tokens carry `common_name` and no user `email`
      if (!params.allowServiceTokens) {
        return { valid: false };
      }
      const svcName = (payload.common_name || payload.sub || "cf-service-token").trim();
      return {
        valid: true,
        email: `service:${svcName}`,
        isServiceToken: true,
        groups: [],
      };
    }

    return { valid: true, email: humanEmail, isServiceToken: false, groups };
  } catch {
    return { valid: false };
  }
}

export async function verifyCtiRequestAuth(
  req: {
    headers: { get(name: string): string | null };
    cookies?: { get(name: string): { value?: string } | undefined };
  },
  options?: { customJwksFetcher?: JwksFetcher }
): Promise<CtiAuthIdentity> {
  const idp = isIdpConfigured();
  const allowServiceTokens = process.env.CF_ALLOW_SERVICE_TOKENS === "true";

  // 1. Cloudflare Access Zero-Trust JWT (`Cf-Access-Jwt-Assertion`)
  const cfDomain = process.env.CF_ACCESS_TEAM_DOMAIN?.trim()
    .replace(/^https?:\/\//, "")
    .replace(/\/$/, "");
  const cfAud = process.env.CF_ACCESS_AUD?.trim();
  const cfJwt = req.headers.get("cf-access-jwt-assertion")?.trim();
  if (cfDomain && cfAud && cfJwt) {
    const cfCheck = await verifyIdpJwt({
      jwt: cfJwt,
      jwksUrl: `https://${cfDomain}/cdn-cgi/access/certs`,
      expectedAud: cfAud,
      expectedIss: `https://${cfDomain}`,
      alg: "RS256",
      allowServiceTokens,
      customJwksFetcher: options?.customJwksFetcher,
    });
    if (cfCheck.valid && cfCheck.email) {
      if (cfCheck.isServiceToken) {
        return {
          authorized: true,
          method: "cloudflare_access_jwt",
          analystEmail: cfCheck.email,
          role: "service_reader",
          roleSource: "service_token_restriction",
        };
      }
      const resolved = resolveAnalystRoleWithProvenance(cfCheck.email, cfCheck.groups);
      return {
        authorized: true,
        method: "cloudflare_access_jwt",
        analystEmail: cfCheck.email,
        role: resolved.role,
        roleSource: resolved.roleSource,
      };
    }
  }

  // 2. Google Cloud Identity-Aware Proxy (`X-Goog-IAP-JWT-Assertion`)
  const iapAud = process.env.GOOGLE_IAP_AUD?.trim();
  const iapJwt = req.headers.get("x-goog-iap-jwt-assertion")?.trim();
  if (iapAud && iapJwt) {
    const iapCheck = await verifyIdpJwt({
      jwt: iapJwt,
      jwksUrl: "https://www.gstatic.com/iap/verify/public_key-jwk",
      expectedAud: iapAud,
      expectedIss: "https://cloud.google.com/iap",
      alg: "ES256",
      allowServiceTokens: false,
      customJwksFetcher: options?.customJwksFetcher,
    });
    if (iapCheck.valid && iapCheck.email) {
      const resolved = resolveAnalystRoleWithProvenance(iapCheck.email, iapCheck.groups);
      return {
        authorized: true,
        method: "google_iap_jwt",
        analystEmail: iapCheck.email,
        role: resolved.role,
        roleSource: resolved.roleSource,
      };
    }
  }

  // 3. Break-Glass Shared Admin Token Fallback (disabled when KOBOGUARD_DISABLE_SHARED_TOKEN=true)
  const expectedPrimary = getConfiguredCtiAdminToken();
  const expectedSecondary = getConfiguredSecondApproverToken();
  if (!expectedPrimary && !expectedSecondary) return { authorized: false };

  const extractHeaderSecret = (): string => {
    const authHeader = req.headers.get("authorization") ?? "";
    if (authHeader.toLowerCase().startsWith("bearer ")) {
      return authHeader.slice(7).trim();
    }
    return req.headers.get("x-cti-admin-key")?.trim() ?? "";
  };

  const headerSecret = extractHeaderSecret();
  if (headerSecret) {
    if (expectedPrimary && (await constantTimeSha256Equal(headerSecret, expectedPrimary))) {
      return {
        authorized: true,
        method: "shared_admin_token",
        analystEmail: "breakglass-analyst-primary",
        role: "approver",
        roleSource: "shared_breakglass_token",
      };
    }
    if (expectedSecondary && (await constantTimeSha256Equal(headerSecret, expectedSecondary))) {
      return {
        authorized: true,
        method: "shared_admin_token",
        analystEmail: "breakglass-analyst-secondary",
        role: "approver",
        roleSource: "shared_breakglass_token",
      };
    }
  }

  // 4. Signed Expiring Session Cookie (signed with SEPARATE `KOBOGUARD_CTI_COOKIE_SIGNING_KEY`, disabled when IdP is configured!)
  const cookieSigningKey = getConfiguredCtiCookieSigningKey();
  if (idp.cookieAuthEnabled && cookieSigningKey) {
    const cookieVal = req.cookies?.get(CTI_AUTH_COOKIE)?.value?.trim() ?? "";
    if (cookieVal) {
      const sessionCheck = await verifySignedCtiSessionCookie(cookieVal, cookieSigningKey);
      if (sessionCheck.valid) {
        return {
          authorized: true,
          method: "signed_session_cookie",
          analystEmail: sessionCheck.analystLabel ?? "breakglass-cookie-analyst",
          role: sessionCheck.role ?? "approver",
          roleSource: "signed_session_cookie",
        };
      }
    }
  }

  return { authorized: false };
}

/**
 * Validates post-login `next` redirect parameter to prevent Open Redirect attacks (`//evil.com`,
 * `/\evil.com`, `https://evil.com`). Allows ONLY relative `/cti` paths.
 */
export function sanitizeCtiNextRedirect(rawNext: string | null | undefined): string {
  const trimmed = (rawNext ?? "").trim();
  if (!trimmed) return "/cti";
  if (!trimmed.startsWith("/") || trimmed.startsWith("//") || trimmed.startsWith("/\\")) {
    return "/cti";
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) return "/cti";
  if (!trimmed.startsWith("/cti") || trimmed.startsWith("/cti/login")) {
    return "/cti";
  }
  return trimmed;
}

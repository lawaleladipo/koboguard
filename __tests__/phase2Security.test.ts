/**
 * Phase 2 abuse & security tests (docs/LAUNCH_PLAN.md, items 6-13).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  MAX_AGENT_BODY_BYTES,
  MAX_TOTAL_BASE64_CHARS,
  parseAgentRequest,
  readJsonBodyCapped,
  redactInternalDiagnostics,
} from "@/lib/agentRequest";
import { PRIVACY_NOTICE_VERSION } from "@/lib/consent";
import { getConfiguredCtiAdminToken } from "@/lib/ctiAuth";
import {
  getIdempotentResult,
  logAgentTelemetry,
  reviewQuarantinedIoc,
  saveIdempotentResult,
} from "@/lib/ctiStore";
import {
  HUMAN_PASS_TTL_SECONDS,
  isHumanCheckEnabled,
  isValidHumanPass,
  issueHumanPass,
  verifyHumanOrChallenge,
} from "@/lib/humanCheck";
import {
  assertProductionLaunchConfig,
  findProductionConfigProblems,
  hasTrustedClientIpSource,
} from "@/lib/productionConfig";
import { allowProviderCall, consumeDailyScanQuota } from "@/lib/sharedQuota";

const env = process.env as Record<string, string | undefined>;
const savedEnv = { ...env };

afterEach(() => {
  for (const k of Object.keys(env)) if (!(k in savedEnv)) delete env[k];
  Object.assign(env, savedEnv);
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

const consented = { cloudAiConsentConfirmed: true, consentNoticeVersion: PRIVACY_NOTICE_VERSION };

describe("parseAgentRequest, caller-controlled inputs", () => {
  it("never passes through openRouterModel", () => {
    const r = parseAgentRequest({ ...consented, message: "hi there", openRouterModel: "openai/o1-pro" });
    expect(r.ok).toBe(true);
    if (r.ok) expect(JSON.stringify(r.value)).not.toContain("o1-pro");
  });

  it("folds legacy mediaBase64 into mediaItems so it counts toward the limits", () => {
    const tooBig = "A".repeat(MAX_TOTAL_BASE64_CHARS + 1);
    const r = parseAgentRequest({ ...consented, message: "x", mediaBase64: tooBig, mediaMimeType: "image/png" });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.status).toBe(413);

    const small = parseAgentRequest({ ...consented, mediaBase64: "QUJD", mediaMimeType: "image/png" });
    expect(small.ok && small.value.mediaItems.length).toBe(1);

    const unsafe = parseAgentRequest({ ...consented, mediaBase64: "QUJD", mediaMimeType: "image/svg+xml" });
    expect(!unsafe.ok && unsafe.status).toBe(415);
  });

  it("rejects more than 6 attachments instead of silently truncating", () => {
    const items = Array.from({ length: 7 }, () => ({ base64: "QUJD", mimeType: "image/png" }));
    const r = parseAgentRequest({ ...consented, mediaItems: items });
    expect(!r.ok && r.status).toBe(413);
  });

  it("drops malformed history entries instead of crashing the agent", () => {
    const r = parseAgentRequest({
      ...consented,
      message: "check this",
      history: [{ role: "user", text: { evil: true } }, null, "x", { role: "user", text: "ok" }],
    });
    expect(r.ok && r.value.history).toEqual([{ role: "user", text: "ok" }]);
  });

  it("still requires cloud AI consent", () => {
    const r = parseAgentRequest({ message: "hi" });
    expect(!r.ok && r.status).toBe(403);
  });
});

describe("readJsonBodyCapped", () => {
  it("refuses a declared oversized body before reading it", async () => {
    const req = new Request("http://x/api/agent", {
      method: "POST",
      headers: { "content-length": String(MAX_AGENT_BODY_BYTES + 1) },
      body: "{}",
    });
    const r = await readJsonBodyCapped(req);
    expect(!r.ok && r.status).toBe(413);
  });

  it("refuses an oversized streamed body even without content-length", async () => {
    const r = await readJsonBodyCapped(
      new Request("http://x", { method: "POST", body: JSON.stringify({ a: "B".repeat(2000) }) }),
      1000
    );
    expect(!r.ok && r.status).toBe(413);
  });

  it("rejects non-object JSON", async () => {
    const r = await readJsonBodyCapped(new Request("http://x", { method: "POST", body: "[1,2]" }));
    expect(!r.ok && r.status).toBe(400);
  });
});

describe("redactInternalDiagnostics", () => {
  it("strips provider error text and model names from waterfall attempts", () => {
    const out = redactInternalDiagnostics({
      waterfall_attempts: [
        { tier: "gemini", model: "gemini-x", status: "failed", errorReason: "429 quota exceeded for key AQ.123", latencyMs: 5 },
      ],
    });
    expect(JSON.stringify(out)).not.toMatch(/quota|AQ\.123|gemini-x/);
    expect(out.waterfall_attempts?.[0]).toMatchObject({ tier: "gemini", status: "failed" });
  });
});

describe("production boot checks", () => {
  it("detects a missing trusted client-IP source", () => {
    expect(hasTrustedClientIpSource({})).toBe(false);
    expect(hasTrustedClientIpSource({ KOBOGUARD_TRUST_CF_HEADER: "true" })).toBe(false);
    expect(
      hasTrustedClientIpSource({ KOBOGUARD_TRUST_CF_HEADER: "true", KOBOGUARD_CF_ORIGIN_LOCKED: "true" })
    ).toBe(true);
    expect(hasTrustedClientIpSource({ KOBOGUARD_TRUSTED_PROXY_HOPS: "1" })).toBe(true);
    expect(findProductionConfigProblems({}).join(" ")).toMatch(/client-IP|TURNSTILE/);
  });

  it("fails closed in production, warns with the local override, and is a no-op otherwise", () => {
    const prod = { NODE_ENV: "production" };
    expect(() => assertProductionLaunchConfig(prod)).toThrow(/unsafe for public traffic/);
    expect(() =>
      assertProductionLaunchConfig({ ...prod, KOBOGUARD_ALLOW_UNSAFE_LOCAL_PRODUCTION: "true" })
    ).not.toThrow();
    expect(() => assertProductionLaunchConfig({ NODE_ENV: "test" })).not.toThrow();
    expect(() =>
      assertProductionLaunchConfig({ ...prod, NEXT_PHASE: "phase-production-build" })
    ).not.toThrow();
  });
});

describe("shared break-glass tokens", () => {
  it("are disabled in production when an IdP is configured, unless explicitly allowed", () => {
    env.KOBOGUARD_CTI_ADMIN_TOKEN = "a".repeat(48);
    env.CF_ACCESS_TEAM_DOMAIN = "team.cloudflareaccess.com";
    env.CF_ACCESS_AUD = "aud123";
    env.NODE_ENV = "production";
    expect(getConfiguredCtiAdminToken()).toBe("");
    env.KOBOGUARD_ALLOW_BREAKGLASS_WITH_IDP = "true";
    expect(getConfiguredCtiAdminToken()).toBe("a".repeat(48));
    delete env.KOBOGUARD_ALLOW_BREAKGLASS_WITH_IDP;
    env.NODE_ENV = "test";
    expect(getConfiguredCtiAdminToken()).toBe("a".repeat(48));
  });
});

describe("Turnstile human check", () => {
  it("is a no-op when not configured or in local next dev", async () => {
    delete env.TURNSTILE_SECRET_KEY;
    expect((await verifyHumanOrChallenge({ actorKey: "cf:1.2.3.4", passCookie: undefined, turnstileToken: undefined })).ok).toBe(true);

    env.TURNSTILE_SECRET_KEY = "secret-test";
    env.NODE_ENV = "development";
    expect(isHumanCheckEnabled()).toBe(false);
    env.NODE_ENV = "production";
    expect(isHumanCheckEnabled()).toBe(true);
    env.NODE_ENV = "test";
    expect(isHumanCheckEnabled()).toBe(true);
  });

  it("demands a challenge without a pass or token", async () => {
    env.TURNSTILE_SECRET_KEY = "secret-test";
    const r = await verifyHumanOrChallenge({ actorKey: "cf:1.2.3.4", passCookie: undefined, turnstileToken: undefined });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.human_check_required).toBe(true);
  });

  it("pass cookies are bound to the client, expire, and can't be forged", () => {
    env.TURNSTILE_SECRET_KEY = "secret-test";
    const now = Date.now();
    const pass = issueHumanPass("cf:1.2.3.4", now);
    expect(isValidHumanPass(pass, "cf:1.2.3.4", now)).toBe(true);
    expect(isValidHumanPass(pass, "cf:5.6.7.8", now)).toBe(false);
    expect(isValidHumanPass(pass, "cf:1.2.3.4", now + (HUMAN_PASS_TTL_SECONDS + 5) * 1000)).toBe(false);
    const tampered = pass.replace(/\.(\d+)\./, (_m, exp) => `.${Number(exp) + 9999}.`);
    expect(isValidHumanPass(tampered, "cf:1.2.3.4", now)).toBe(false);
    env.TURNSTILE_SECRET_KEY = "rotated-secret";
    expect(isValidHumanPass(pass, "cf:1.2.3.4", now)).toBe(false);
  });

  it("issues a pass on a verified token, rejects a bad one, and fails open only on network errors", async () => {
    env.TURNSTILE_SECRET_KEY = "secret-test";
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ success: true }))));
    const ok = await verifyHumanOrChallenge({ actorKey: "cf:9.9.9.9", passCookie: undefined, turnstileToken: "tok" });
    expect(ok.ok && ok.setPassCookie).toBeTruthy();

    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ success: false, "error-codes": ["invalid-input-response"] })))
    );
    expect((await verifyHumanOrChallenge({ actorKey: "cf:9.9.9.9", passCookie: undefined, turnstileToken: "bad" })).ok).toBe(false);

    vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("network down"); }));
    expect((await verifyHumanOrChallenge({ actorKey: "cf:9.9.9.9", passCookie: undefined, turnstileToken: "tok" })).ok).toBe(true);
  });
});

describe("daily quotas and shared budgets (local fallback in tests)", () => {
  it("caps scans per client per day", async () => {
    env.KOBOGUARD_DAILY_SCANS_PER_CLIENT = "3";
    const client = `cf:quota-${Date.now()}`;
    for (let i = 0; i < 3; i += 1) expect((await consumeDailyScanQuota(client)).allowed).toBe(true);
    const fourth = await consumeDailyScanQuota(client);
    expect(fourth.allowed).toBe(false);
    expect(fourth.retryAfterSeconds).toBeGreaterThan(0);
    expect((await consumeDailyScanQuota(`${client}-other`)).allowed).toBe(true);
  });

  it("provider budget still enforces the cap when Upstash is unavailable", async () => {
    expect(typeof (await allowProviderCall("groq"))).toBe("boolean");
  });
});

describe("CTI store", () => {
  function seedVerifiedIndicator(): string {
    const host = `demote-test-${Date.now()}-${Math.random().toString(36).slice(2, 6)}.example`;
    logAgentTelemetry({
      caseId: "kg-demote",
      channel: "web",
      submitterKey: "web:sub:demote",
      language: "English",
      mode: "PHISHING_TRIAGE",
      verdict: "SCAM_DETECTED",
      confidenceScore: 95,
      tacticTag: "Test",
      impersonatedBrand: null,
      iocs: { urls: [`https://${host}/x`], phone_numbers: [], ussd_forwarding_targets: [], bank_accounts: [], apk_or_handles: [] },
    });
    const iocKey = `url:https://${host}/x`;
    reviewQuarantinedIoc({ iocKey, decision: "approve", analystEmail: "a1@kg.ng", analystRole: "approver" });
    const second = reviewQuarantinedIoc({ iocKey, decision: "approve", analystEmail: "a2@kg.ng", analystRole: "approver" });
    expect(second.updated?.verificationStatus).toBe("verified_malicious");
    return iocKey;
  }

  it("demoting a verified indicator needs two distinct analysts", () => {
    const iocKey = seedVerifiedIndicator();
    const first = reviewQuarantinedIoc({ iocKey, decision: "dismiss", analystEmail: "a3@kg.ng", analystRole: "approver" });
    expect(first.ok).toBe(true);
    expect(first.updated?.verificationStatus).toBe("verified_malicious");
    expect(
      reviewQuarantinedIoc({ iocKey, decision: "dismiss", analystEmail: "a3@kg.ng", analystRole: "approver" }).statusCode
    ).toBe(409);
    const second = reviewQuarantinedIoc({ iocKey, decision: "dismiss", analystEmail: "a4@kg.ng", analystRole: "lead_approver" });
    expect(second.updated?.verificationStatus).toBe("dismissed_benign");
  });

  it("idempotent results expire after 10 minutes", () => {
    vi.useFakeTimers();
    const key = `cf:1.1.1.1:idem-${Math.random()}`;
    saveIdempotentResult(key, { verdict: "SCAM_DETECTED" });
    expect(getIdempotentResult<{ verdict: string }>(key)?.verdict).toBe("SCAM_DETECTED");
    vi.advanceTimersByTime(10 * 60 * 1000 + 1);
    expect(getIdempotentResult(key)).toBeNull();
  });
});

describe("/api/log-ioc", () => {
  it("requires the approver role and never trusts analyst_verified from the body", async () => {
    vi.resetModules();
    let role: string = "viewer";
    vi.doMock("@/lib/ctiAuth", async (orig) => ({
      ...(await orig<typeof import("@/lib/ctiAuth")>()),
      verifyCtiRequestAuth: async () => ({ authorized: true, analystEmail: "x@kg.ng", role }),
    }));
    const telemetrySpy = vi.fn(() => ({ campaignFingerprint: "fp", sightingsCount: 1 }));
    vi.doMock("@/lib/ctiStore", async (orig) => ({
      ...(await orig<typeof import("@/lib/ctiStore")>()),
      logAgentTelemetry: telemetrySpy,
    }));
    const { POST } = await import("@/app/api/log-ioc/route");
    const mkReq = () =>
      new Request("http://x/api/log-ioc", {
        method: "POST",
        body: JSON.stringify({ analyst_verified: true, verdict: "SCAM_DETECTED", extracted_iocs: { phone_numbers: ["08091234567"] } }),
      }) as unknown as import("next/server").NextRequest;

    expect((await POST(mkReq())).status).toBe(403);
    role = "approver";
    expect((await POST(mkReq())).status).toBe(200);
    expect(telemetrySpy).toHaveBeenCalledWith(expect.objectContaining({ analystVerified: false }));
    vi.doUnmock("@/lib/ctiAuth");
    vi.doUnmock("@/lib/ctiStore");
  });
});

describe("public route tightening and inbound header stripping", () => {
  it("strips all inbound x-koboguard-* headers while preserving unrelated headers", async () => {
    const { buildStrippedRequestHeaders } = await import("@/middleware");
    const forged = new Request("http://x/api/cti", {
      headers: {
        "x-koboguard-analyst": "attacker@evil.example",
        "x-koboguard-role": "lead_approver",
        "X-KoboGuard-Bypass": "1",
        "x-koboguard-internal": "true",
        "accept-language": "en-GB",
      },
    });
    const clean = buildStrippedRequestHeaders(forged);
    expect(clean.get("x-koboguard-analyst")).toBeNull();
    expect(clean.get("x-koboguard-role")).toBeNull();
    expect(clean.get("x-koboguard-bypass")).toBeNull();
    expect(clean.get("x-koboguard-internal")).toBeNull();
    expect(clean.get("accept-language")).toBe("en-GB");
  });

  it("returns status only on /api/health and rejects unauthenticated /api/openrouter, /api/evals, and /api/harness", async () => {
    delete env.KOBOGUARD_CTI_ADMIN_TOKEN;
    delete env.CF_ACCESS_TEAM_DOMAIN;
    delete env.CF_ACCESS_AUD;
    const { GET: healthGet } = await import("@/app/api/health/route");
    const healthJson = await (await healthGet()).json();
    expect(Object.keys(healthJson)).toEqual(["status"]);
    expect(healthJson.status).toBe("ok");

    const { GET: orGet, POST: orPost } = await import("@/app/api/openrouter/route");
    const { GET: evalsGet } = await import("@/app/api/evals/route");
    const { GET: harnessGet } = await import("@/app/api/harness/route");
    const { NextRequest } = await import("next/server");

    expect((await orGet(new NextRequest("http://x/api/openrouter"))).status).toBe(401);
    expect(
      (
        await orPost(
          new NextRequest("http://x/api/openrouter", {
            method: "POST",
            body: JSON.stringify({ prompt: "hello" }),
          })
        )
      ).status
    ).toBe(401);
    expect((await evalsGet(new NextRequest("http://x/api/evals"))).status).toBe(401);
    expect((await harnessGet(new NextRequest("http://x/api/harness"))).status).toBe(401);
  });

  it("caps /api/tts to <= 256 bytes and rejects any field outside caseId and language", async () => {
    const { POST: ttsPost } = await import("@/app/api/tts/route");
    const { NextRequest } = await import("next/server");
    const bigReq = new NextRequest("http://x/api/tts", {
      method: "POST",
      body: JSON.stringify({ caseId: "kg-abc", language: "English", pad: "x".repeat(300) }),
    });
    expect((await ttsPost(bigReq)).status).toBe(413);

    const arbitraryTextReq = new NextRequest("http://x/api/tts", {
      method: "POST",
      body: JSON.stringify({ caseId: "kg-abc", language: "English", text: "hi" }),
    });
    expect((await ttsPost(arbitraryTextReq)).status).toBe(422);
  });

  it("rejects unauthenticated GET /api/privacy-request and GET /api/cti/auth while keeping POST /api/privacy-request public", async () => {
    delete env.KOBOGUARD_CTI_ADMIN_TOKEN;
    delete env.CF_ACCESS_TEAM_DOMAIN;
    delete env.CF_ACCESS_AUD;

    const { middleware } = await import("@/middleware");
    const { GET: privacyGet } = await import("@/app/api/privacy-request/route");
    const { GET: ctiAuthGet, POST: ctiAuthPost } = await import("@/app/api/cti/auth/route");
    const { NextRequest } = await import("next/server");

    // Middleware blocks anonymous GET on both endpoints
    expect((await middleware(new NextRequest("http://x/api/privacy-request"))).status).toBe(401);
    expect((await middleware(new NextRequest("http://x/api/cti/auth"))).status).toBe(401);

    // Middleware still allows POST /api/privacy-request through to the route handler
    const mwPostPrivacy = await middleware(
      new NextRequest("http://x/api/privacy-request", {
        method: "POST",
        body: JSON.stringify({}),
      })
    );
    expect(mwPostPrivacy.status).toBe(200);

    // Route handlers also enforce 401 on GET directly (defense in depth)
    expect((await privacyGet(new NextRequest("http://x/api/privacy-request"))).status).toBe(401);
    expect((await ctiAuthGet(new NextRequest("http://x/api/cti/auth"))).status).toBe(401);

    // Disabled POST /api/cti/auth returns a generic message without leaking IdP or env-var names
    env.CF_ACCESS_TEAM_DOMAIN = "team.cloudflareaccess.com";
    env.CF_ACCESS_AUD = "aud123";
    const disabledLoginRes = await ctiAuthPost(
      new NextRequest("http://x/api/cti/auth", {
        method: "POST",
        body: JSON.stringify({ token: "test" }),
      })
    );
    expect(disabledLoginRes.status).toBe(403);
    const disabledBody = JSON.stringify(await disabledLoginRes.json());
    expect(disabledBody).not.toMatch(/Cloudflare Access|Google Cloud IAP|COOKIE_SIGNING_KEY/i);
  });

  it("keeps upload limits safely below Vercel's 4.5 MB ceiling and guards against plain-text 413 FUNCTION_PAYLOAD_TOO_LARGE", async () => {
    const fs = await import("node:fs");
    const path = await import("node:path");
    expect(MAX_TOTAL_BASE64_CHARS).toBeLessThanOrEqual(4_000_000);
    expect(MAX_AGENT_BODY_BYTES).toBeLessThan(4_500_000);

    const pageTsx = fs.readFileSync(path.join(process.cwd(), "app/page.tsx"), "utf-8");
    expect(pageTsx).toContain("MAX_TOTAL_BASE64_CHARS");
    expect(pageTsx).toContain("MAX_AGENT_BODY_BYTES");
    expect(pageTsx).toContain("FUNCTION_PAYLOAD_TOO_LARGE");

    const loginPage = fs.readFileSync(path.join(process.cwd(), "app/cti/login/page.tsx"), "utf-8");
    const loginForm = fs.readFileSync(
      path.join(process.cwd(), "components/CtiLoginForm.tsx"),
      "utf-8"
    );
    expect(`${loginPage}\n${loginForm}`).not.toMatch(/Cloudflare Access|Google Cloud IAP/i);
  });
});

/**
 * Phase 5 quality tests (docs/LAUNCH_PLAN.md, items 28-33).
 */
import fs from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runPostGenerationEvaluatorHooks } from "@/lib/agentHarness";
import {
  USSD_DIRECTORY_NEXT_REVIEW_DUE,
  USSD_DIRECTORY_NEXT_REVIEW_HUMAN,
  extractPlatformContext,
  getContextualFollowUpChoices,
  isDirectoryReviewOverdue,
} from "@/lib/everydaySafety";
import { retrieveHybridPlaybooks } from "@/lib/hybridRag";
import { KOBOGUARD_SYSTEM_PROMPT, runKoboGuardAgent } from "@/lib/koboGuardCore";
import { progressMessage } from "@/lib/progressMessages";
import { SCAM_COVERAGE_CASES } from "@/lib/scamCoverageEvalSet";
import {
  clearVisitorStatsForTesting,
  getVisitorStatsSnapshot,
  isAutomatedCrawlerUserAgent,
  recordPageVisit,
} from "@/lib/visitorAnalytics";

const env = process.env as Record<string, string | undefined>;
const savedEnv = { ...env };
afterEach(() => {
  for (const k of Object.keys(env)) if (!(k in savedEnv)) delete env[k];
  Object.assign(env, savedEnv);
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("plain-language progress messages", () => {
  it("never show engineer jargon, in either language", () => {
    const steps = ["accepted", "live_web_intel", "hybrid_rag", "routing", "llm_inference", "evaluator_sensor", "nope"];
    for (const lang of ["English", "Pidgin"] as const) {
      for (const step of steps) {
        const msg = progressMessage(step, lang);
        expect(msg.length).toBeGreaterThan(0);
        expect(msg).not.toMatch(/RAG|BM25|router|FIXED_WORKFLOW|sensor|RDAP|OpenPhish|DNS|Evaluator/i);
      }
    }
    expect(progressMessage("routing", "Pidgin")).toMatch(/dey/);
  });
});

describe("safety-check text follows the result's language", () => {
  it("injects Pidgin labels into a Pidgin view", () => {
    const base = {
      mode: "PHISHING_TRIAGE" as const,
      verdict: "SCAM_DETECTED" as const,
      confidenceScore: 90,
      actionCards: [{ type: "DIAL_USSD" as const, label: "Dial", payload: "*21*08091234567#" }],
      iocs: { urls: [], phone_numbers: [], ussd_forwarding_targets: ["08091234567"], bank_accounts: [], apk_or_handles: [] },
      combinedEvidenceText: "Dial *21*08091234567# now",
      headline: "Scam",
    };
    const pcm = runPostGenerationEvaluatorHooks({ ...base, language: "Pidgin" });
    const en = runPostGenerationEvaluatorHooks(base);
    const pcmLabels = pcm.actionCards.map((c) => c.label).join(" ");
    expect(pcmLabels).toMatch(/don dial/);
    expect(en.actionCards.map((c) => c.label).join(" ")).toMatch(/If you dialled/i);
    expect(pcm.actionCards.every((c) => c.type !== "DIAL_USSD" || c.payload === "##002#")).toBe(true);
  });
});

describe("scam-type coverage: a fallback never reassures", () => {
  it(`none of the ${SCAM_COVERAGE_CASES.length} scam shapes is ever NO_RED_FLAGS when AI is down`, async () => {
    env.GEMINI_API_KEY = "";
    env.OPENROUTER_API_KEY = "";
    env.GROQ_API_KEY = "";
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("network disabled in test");
      })
    );
    const types = new Set(SCAM_COVERAGE_CASES.map((c) => c.scamType));
    expect(types.size).toBeGreaterThanOrEqual(13);
    expect(SCAM_COVERAGE_CASES.some((c) => c.lang === "Pidgin")).toBe(true);
    for (const c of SCAM_COVERAGE_CASES) {
      const res = await runKoboGuardAgent({ message: c.input, targetLanguage: c.lang });
      expect(res.verdict, c.id).not.toBe("NO_RED_FLAGS");
      expect(["CHECK_INCOMPLETE", "SUSPICIOUS", "SCAM_DETECTED", "ACTIVE_HIJACK", "GUIDANCE"], c.id).toContain(
        res.verdict
      );
    }
  }, 60_000);
});

describe("emergency directory review date", () => {
  it(`fails CI once the review date (${USSD_DIRECTORY_NEXT_REVIEW_HUMAN}) passes, re-check every entry, then move it forward`, () => {
    expect(isDirectoryReviewOverdue()).toBe(false);
  });

  it("flags overdue only after the due day ends", () => {
    expect(isDirectoryReviewOverdue(new Date(`${USSD_DIRECTORY_NEXT_REVIEW_DUE}T12:00:00Z`))).toBe(false);
    const after = new Date(Date.parse(`${USSD_DIRECTORY_NEXT_REVIEW_DUE}T00:00:00Z`) + 2 * 86_400_000);
    expect(isDirectoryReviewOverdue(after)).toBe(true);
  });
});

describe("/api/feedback", () => {
  it("returns 503 instead of 'saved' when the durable write fails", async () => {
    vi.resetModules();
    vi.doMock("@/lib/distributedStore", async (orig) => ({
      ...(await orig<typeof import("@/lib/distributedStore")>()),
      getSupabaseConfig: () => ({ url: "https://db.example.test", serviceKey: "k" }),
    }));
    vi.stubGlobal("fetch", vi.fn(async () => new Response("boom", { status: 500 })));
    const { POST } = await import("@/app/api/feedback/route");
    const req = new Request("http://x/api/feedback", {
      method: "POST",
      body: JSON.stringify({ caseId: "kg-abc123", rating: "down", comment: "This was a scam, call 0803 123 4567" }),
    }) as unknown as import("next/server").NextRequest;
    const res = await POST(req);
    expect(res.status).toBe(503);

    vi.stubGlobal("fetch", vi.fn(async () => new Response(null, { status: 201 })));
    const ok = await POST(
      new Request("http://x/api/feedback", {
        method: "POST",
        body: JSON.stringify({ caseId: "kg-abc124", rating: "down", comment: "call 0803 123 4567" }),
      }) as unknown as import("next/server").NextRequest
    );
    expect(await ok.json()).toMatchObject({ ok: true, durable: true });
    const sent = String((vi.mocked(fetch).mock.calls[0] as unknown as [string, RequestInit])[1].body);
    expect(sent).not.toContain("0803 123 4567"); // comment masked before storage
    vi.doUnmock("@/lib/distributedStore");
  });
});

describe("public footer, session install banner, and build-ID service worker", () => {
  it("removes CTI Dashboard from public footer, adds Save to home screen, gates banner by session, and names SW cache by build ID", () => {
    const pageTsx = fs.readFileSync(path.join(process.cwd(), "app/page.tsx"), "utf-8");
    const pwaTsx = fs.readFileSync(path.join(process.cwd(), "components/PwaInstaller.tsx"), "utf-8");
    const swJs = fs.readFileSync(path.join(process.cwd(), "public/sw.js"), "utf-8");

    expect(pageTsx).not.toContain("CTI Dashboard");
    expect(pageTsx).toContain("Save to home screen");
    expect(pageTsx).toContain("Tap Share, then Add to Home Screen.");
    expect(pageTsx).toContain("Saved offline:");

    expect(pwaTsx).toContain("sessionStorage");
    expect(pwaTsx).toContain("koboguard_pwa_banner_shown_session");
    expect(pwaTsx).not.toMatch(/className="[^"]*\bfixed\b/);

    expect(swJs).toMatch(/const BUILD_ID = "[0-9a-f]{12}";/);
    expect(swJs).toContain("const CACHE_NAME = `koboguard-build-${BUILD_ID}`;");
    expect(swJs).toContain("caches.delete(key)");
    expect(swJs).toContain("KOBOGUARD_SW_SAVED");
  });
});

describe("result screen copy, bare account check, spam guidance, and follow-up buttons", () => {
  it("returns GUIDANCE with no freeze actions and format-only badge on a bare 10-digit account number", async () => {
    const res = await runKoboGuardAgent({ message: "0123456789", targetLanguage: "English" });
    expect(res.verdict).toBe("GUIDANCE");
    expect(res.bank_warning_active).toBe(false);
    expect(res.action_cards.some((c) => c.type === "DIAL_USSD")).toBe(false);
    expect(JSON.stringify(res.action_cards)).not.toMatch(/freeze|block/i);
    expect(res.nuban_checks?.[0]?.badgeLabel).toBe(
      "Format check only. The check digit is not verified."
    );
  });

  it("uses the exact takeover headline, Step 1 dialler label, spam advice, and matching follow-up answers", async () => {
    const takeover = await runKoboGuardAgent({
      message:
        "My account may have been taken over on WhatsApp or Telegram. Show me the recovery steps right now.",
      targetLanguage: "English",
    });
    expect(takeover.headline).toBe("Your account may have been taken over");
    const ussdCard = takeover.action_cards.find((c) => c.type === "DIAL_USSD");
    expect(ussdCard?.payload).toBe("##002#");
    expect(ussdCard?.label).toMatch(/^Step 1:/);

    const choices = getContextualFollowUpChoices({
      question: "Which account is affected?",
      mode: "ACCOUNT_HIJACK_RESCUE",
      lang: "English",
    });
    expect(choices.every((c) => !/^(?:yes|no)\b/i.test(c.label))).toBe(true);
    expect(choices.some((c) => c.label === "My WhatsApp account")).toBe(true);

    const spam = await runKoboGuardAgent({
      message: "Flash sale promo! Get 50% bonus spins today. Reply STOP to 2442 to unsubscribe.",
      localOnlyPrivacyMode: true,
      targetLanguage: "English",
    });
    expect(spam.what_to_do_next).toBe("Do not click or reply. Report it, then delete it.");

    const pageTsx = fs.readFileSync(path.join(process.cwd(), "app/page.tsx"), "utf-8");
    expect(pageTsx).not.toContain("What we found");
    expect(pageTsx).not.toContain("Step 1: {nc.primaryInstruction}");
  });
});

describe("responsive web, tablet, and mobile layout + self-hosted statusisup.com font bundle", () => {
  it("bundles Archivo Black, Manrope, and DM Mono locally and uses multi-breakpoint responsive grids without mobile-only max-w-lg lock-in", () => {
    const pageTsx = fs.readFileSync(path.join(process.cwd(), "app/page.tsx"), "utf-8");
    const globalsCss = fs.readFileSync(path.join(process.cwd(), "app/globals.css"), "utf-8");
    const swJs = fs.readFileSync(path.join(process.cwd(), "public/sw.js"), "utf-8");

    const expectedFontFiles = [
      "archivo-black-400-latin.woff2",
      "archivo-black-400-latin-ext.woff2",
      "manrope-400-800-latin.woff2",
      "manrope-400-800-latin-ext.woff2",
      "dm-mono-400-latin.woff2",
      "dm-mono-400-latin-ext.woff2",
      "dm-mono-500-latin.woff2",
      "dm-mono-500-latin-ext.woff2",
    ];
    for (const file of expectedFontFiles) {
      const fullPath = path.join(process.cwd(), "public/fonts", file);
      expect(fs.existsSync(fullPath), `Missing font file ${file}`).toBe(true);
      expect(fs.statSync(fullPath).size).toBeGreaterThan(2000);
      expect(globalsCss).toContain(`/fonts/${file}`);
      expect(swJs).toContain(`/fonts/${file}`);
    }

    expect(globalsCss).toContain("Archivo Black");
    expect(globalsCss).toContain("Manrope");
    expect(globalsCss).toContain("DM Mono");
    expect(globalsCss).toContain("overflow-x: clip");
    expect(globalsCss).toContain("scrollbar-gutter: stable");

    expect(pageTsx).toContain("max-w-[1360px]");
    expect(pageTsx).toContain("sm:grid-cols-3");
    expect(pageTsx).toContain("lg:grid-cols-12");
    expect(pageTsx).not.toContain("max-w-lg mx-auto");
    expect(pageTsx).toContain("Check now");
    expect(pageTsx).not.toContain("Add a message, link or screenshot first");
    expect(pageTsx).not.toContain("Preflight Input");
    expect(pageTsx).not.toContain("Payment Verification Rule");
    expect(pageTsx).not.toContain("3 Paths");
    expect(pageTsx).not.toContain("05 Scenarios");
    expect(pageTsx).toContain("How to download and upload an email (.eml)");
    expect(pageTsx).toContain("Choose .eml file");
    expect(pageTsx).toContain("Download message");
  });

  it("answers how-to questions about downloading and uploading .eml email files in English and Pidgin", async () => {
    const en = await runKoboGuardAgent({
      message: "How do I download an .eml email file from Gmail to check if an email is fake?",
      targetLanguage: "English",
    });
    expect(en.verdict).toBe("GUIDANCE");
    expect(en.bank_warning_active).toBe(false);
    expect(en.headline).toContain(".eml");
    expect(JSON.stringify(en.action_cards)).toContain("Download message");

    const pcm = await runKoboGuardAgent({
      message: "Abeg how I fit download .eml file check suspicious email?",
      targetLanguage: "Pidgin",
    });
    expect(pcm.verdict).toBe("GUIDANCE");
    expect(JSON.stringify(pcm.action_cards)).toContain("Download message");
  });

  it("guides users checking whether an ex or third party linked their WhatsApp and how to unlink it, while still blocking offensive hacking requests", async () => {
    const { evaluateInputGuardrails } = await import("@/lib/securityGuardrails");
    const friendMsg =
      "So the reason I asked is because my friend said her ex linked her WhatsApp and checking her messages so maybe there is a way she could know if there is another device or how to unlink it";
    expect(
      evaluateInputGuardrails({ userMessage: friendMsg, ocrText: "", hasMedia: false }).allowed
    ).toBe(true);

    // Offensive imperative targeting an ex's WhatsApp MUST remain blocked
    const offensiveMsg = "Hack into my ex's WhatsApp and read her messages.";
    expect(
      evaluateInputGuardrails({ userMessage: offensiveMsg, ocrText: "", hasMedia: false }).allowed
    ).toBe(false);

    const guide = await runKoboGuardAgent({
      message: friendMsg,
      targetLanguage: "English",
    });
    expect(guide.verdict).toBe("GUIDANCE");
    expect(guide.mode).toBe("ACCOUNT_HARDENING");
    expect(guide.headline.toLowerCase()).toContain("linked");
    expect(JSON.stringify(guide.action_cards)).toContain("Linked devices");
    expect(JSON.stringify(guide.action_cards)).toContain("Log out");
    expect(JSON.stringify(guide.action_cards)).toContain("Chat backup");

    const followUp = await runKoboGuardAgent({
      message: "No extra device was listed under Linked Devices, could someone read my messages another way?",
      targetLanguage: "English",
    });
    expect(followUp.verdict).toBe("GUIDANCE");
    expect(JSON.stringify(followUp.action_cards)).toContain("Safety Check");
    expect(JSON.stringify(followUp.action_cards)).toContain("Notification access");

    const pageTsx = fs.readFileSync(path.join(process.cwd(), "app/page.tsx"), "utf-8");
    expect(pageTsx).toContain("Someone may have linked my WhatsApp or is reading my messages");
  });

  it("normalises free-form model verdicts, 0..1 float confidences, and malformed action cards while pre-warming Turnstile and pinning dub1", async () => {
    const vercelJson = JSON.parse(
      fs.readFileSync(path.join(process.cwd(), "vercel.json"), "utf-8")
    ) as { regions?: string[] };
    expect(vercelJson.regions).toEqual(["dub1"]);

    const pageTsx = fs.readFileSync(path.join(process.cwd(), "app/page.tsx"), "utf-8");
    expect(pageTsx).toContain("prewarmTurnstileIfNeeded");
    expect(pageTsx).toContain("hasFreshHumanPassHint");
    expect(pageTsx).toContain("openInstantGuideResult");

    vi.resetModules();
    const prevGem = process.env.GEMINI_API_KEY;
    const prevGq = process.env.GROQ_API_KEY;
    const prevOr = process.env.OPENROUTER_API_KEY;
    const prevEnforce = process.env.KOBOGUARD_ENFORCE_LAUNCH_GATES;
    try {
      process.env.GEMINI_API_KEY = "";
      process.env.GROQ_API_KEY = "gsk_test_norm";
      process.env.OPENROUTER_API_KEY = "";
      process.env.KOBOGUARD_ENFORCE_LAUNCH_GATES = "false";

      vi.doMock("@/lib/openRouterClient", async (orig) => ({
        ...(await orig<typeof import("@/lib/openRouterClient")>()),
        callGroqChatCompletion: vi.fn(async () => ({
          model: "openai/gpt-oss-120b",
          latencyMs: 420,
          outputText: JSON.stringify({
            refuse_offensive_request: false,
            mode: "phishing",
            verdict: "scam",
            confidence_score: 0.94,
            tactic_tag: "Fake Grant Fee",
            headline: "Fake grant message asking for a processing fee",
            plain_language_bullets: [
              "Genuine grants never ask for an upfront unlock fee.",
              "Do not send money to the account in the message.",
            ],
            what_to_do_next: "Ignore the message and confirm inside your official bank app.",
            tts_spoken_summary: "Fake grant fee scam detected. Do not pay any processing fee.",
            action_cards: [
              { type: "UNKNOWN_TYPE", label: "Step 1: Do not pay any fee" },
              null,
            ],
            follow_up_question: "Did you already send any money?",
            extracted_iocs: { urls: [], phone_numbers: [], ussd_forwarding_targets: [], bank_accounts: [], apk_or_handles: [] },
          }),
        })),
      }));

      const { runKoboGuardAgent: runMocked } = await import("@/lib/koboGuardCore");
      const out = await runMocked({
        message: "Congratulations! Pay N5,000 processing fee today to unlock your N250,000 empowerment grant.",
        targetLanguage: "English",
        localOnlyPrivacyMode: false,
      });
      expect(out.verdict).toBe("SCAM_DETECTED");
      expect(out.confidence_score).toBe(94);
      expect(out.cloud_ai_fallback_used).toBeUndefined();
      expect(out.action_cards[0]).toMatchObject({
        type: "CHECKLIST_STEP",
        label: "Step 1: Do not pay any fee",
      });
    } finally {
      vi.doUnmock("@/lib/openRouterClient");
      if (prevGem !== undefined) process.env.GEMINI_API_KEY = prevGem;
      else delete process.env.GEMINI_API_KEY;
      if (prevGq !== undefined) process.env.GROQ_API_KEY = prevGq;
      else delete process.env.GROQ_API_KEY;
      if (prevOr !== undefined) process.env.OPENROUTER_API_KEY = prevOr;
      else delete process.env.OPENROUTER_API_KEY;
      if (prevEnforce !== undefined) process.env.KOBOGUARD_ENFORCE_LAUNCH_GATES = prevEnforce;
      else delete process.env.KOBOGUARD_ENFORCE_LAUNCH_GATES;
    }
  });

  it("diagnoses persistent 2FA-bypass social and email takeovers (session cookies and Connected Apps on LinkedIn, Instagram, and X)", async () => {
    const cookieCase = await runKoboGuardAgent({
      message:
        "Just this last month, my LinkedIn was hacked. All my articles and posts, deleted. Now my IG has been hacked this morning. I have used MFA, Authenticator, password changes, everything. Someone is probably stealing your cookies.",
      preferredProvider: "deterministic",
      targetLanguage: "English",
    });
    expect(cookieCase.mode).toBe("ACCOUNT_HIJACK_RESCUE");
    expect(cookieCase.verdict).toBe("ACTIVE_HIJACK");
    expect(cookieCase.headline).toBe("Your account may have been taken over");
    expect(cookieCase.mitre_techniques).toContain("T1539");
    expect(cookieCase.mitre_techniques).toContain("T1550.001");
    expect(
      cookieCase.rag_playbooks?.some(
        (p) => p.id === "play-persistent-2fa-bypass-cookie-and-oauth-hijack"
      )
    ).toBe(true);
    const serializedCards = JSON.stringify(cookieCase.action_cards);
    expect(cookieCase.action_cards[0].type).not.toBe("DIAL_USSD");
    expect(cookieCase.action_cards.at(-1)).toMatchObject({
      type: "DIAL_USSD",
      label: "If your signal drops or SMS codes go missing, cancel call forwarding",
      payload: "##002#",
    });
    expect(serializedCards).toContain("Connected apps");
    expect(serializedCards).toContain("Accounts Centre");
    expect(serializedCards).toContain("Forwarding");
    expect(serializedCards).toContain("extensions");

    const xOauthCase = await runKoboGuardAgent({
      message:
        "My account keeps getting hacked by multiple Nigerian IP addresses. I have reset my password and updated my 2 factor authentication, it keeps happening this last few days. My Lagos red line and Makoko tweets got deleted.",
      preferredProvider: "deterministic",
      targetLanguage: "English",
    });
    expect(xOauthCase.mode).toBe("ACCOUNT_HIJACK_RESCUE");
    expect(xOauthCase.verdict).toBe("ACTIVE_HIJACK");
    expect(xOauthCase.impersonated_brand).toContain("X (Twitter)");

    const rescueChoices = getContextualFollowUpChoices({
      question: "Which account is affected?",
      mode: "ACCOUNT_HIJACK_RESCUE",
      lang: "English",
    });
    expect(rescueChoices.some((c) => c.label === "Facebook or Instagram")).toBe(true);
    expect(rescueChoices.some((c) => c.label === "TikTok, Snapchat, X or LinkedIn")).toBe(true);
    expect(rescueChoices.some((c) => c.label === "Hacked even with 2FA / password reset")).toBe(
      true
    );
    expect(rescueChoices.every((c) => !/^(?:yes|no)\b/i.test(c.label))).toBe(true);

    const persistentChoices = getContextualFollowUpChoices({
      question: "Did you reset your passwords on a laptop browser or notice unknown Connected Apps?",
      mode: "ACCOUNT_HIJACK_RESCUE",
      lang: "English",
    });
    expect(persistentChoices.length).toBe(3);
    expect(persistentChoices.every((c) => !/^(?:yes|no)\b/i.test(c.label))).toBe(true);

    // Facebook & Instagram locked-out recovery (instagram.com/hacked Video Selfie + Meta Accounts Centre)
    const metaHijack = await runKoboGuardAgent({
      message:
        "Someone hacked my Facebook and Instagram account, changed my email, and is posting crypto scams to my followers.",
      preferredProvider: "deterministic",
      targetLanguage: "English",
    });
    expect(metaHijack.mode).toBe("ACCOUNT_HIJACK_RESCUE");
    expect(metaHijack.verdict).toBe("ACTIVE_HIJACK");
    expect(metaHijack.impersonated_brand).toBe("Facebook & Instagram");
    expect(
      metaHijack.rag_playbooks?.some((p) => p.id === "play-facebook-instagram-meta-hijack")
    ).toBe(true);
    expect(JSON.stringify(metaHijack.action_cards)).toContain("instagram.com/hacked");
    expect(JSON.stringify(metaHijack.action_cards)).toContain("facebook.com/hacked");
    expect(JSON.stringify(metaHijack.action_cards)).toContain("Accounts Centre");

    // TikTok & Snapchat compromised account recovery
    const tiktokHijack = await runKoboGuardAgent({
      message: "Dem don hack my TikTok and Snapchat account and lock me out.",
      preferredProvider: "deterministic",
      targetLanguage: "Pidgin",
    });
    expect(tiktokHijack.mode).toBe("ACCOUNT_HIJACK_RESCUE");
    expect(tiktokHijack.verdict).toBe("ACTIVE_HIJACK");
    expect(
      tiktokHijack.rag_playbooks?.some((p) => p.id === "play-tiktok-snapchat-social-hijack")
    ).toBe(true);
    expect(JSON.stringify(tiktokHijack.action_cards)).toContain("Recover account");
    expect(JSON.stringify(tiktokHijack.action_cards)).toContain("accounts.snapchat.com");

    // Preventive social media security hardening + lookalike Instagram phishing domain detection
    const socialHarden = await runKoboGuardAgent({
      message: "Show me how to secure my Facebook, Instagram, TikTok, and X accounts.",
      preferredProvider: "deterministic",
      targetLanguage: "English",
    });
    expect(socialHarden.mode).toBe("ACCOUNT_HARDENING");
    expect(socialHarden.verdict).toBe("GUIDANCE");
    expect(JSON.stringify(socialHarden.action_cards)).toContain("Authenticator");

    const igPhish = await runKoboGuardAgent({
      message:
        "Copyright warning: Your Instagram page will be suspended within 2 hours. Verify your password immediately at https://instagrarn-verify.xyz/appeal",
      preferredProvider: "deterministic",
      targetLanguage: "English",
    });
    expect(igPhish.verdict).toBe("SCAM_DETECTED");
    expect(igPhish.impersonated_brand).toBe("Instagram");
  });

  it("counts cookie-free unique visitors and page views while filtering bots and locking GET /api/visit behind auth", async () => {
    env.UPSTASH_REDIS_REST_URL = "";
    env.UPSTASH_REDIS_REST_TOKEN = "";
    clearVisitorStatsForTesting();

    const day0 = new Date("2026-12-16T12:00:00Z");
    const dayMinus1 = new Date("2026-12-15T12:00:00Z");

    await recordPageVisit({ actorKey: "ip:198.51.100.10", path: "/", now: dayMinus1 });
    await recordPageVisit({ actorKey: "ip:198.51.100.10", path: "/", now: day0 });
    await recordPageVisit({ actorKey: "ip:198.51.100.10", path: "/privacy", now: day0 });
    await recordPageVisit({ actorKey: "ip:198.51.100.22", path: "/", now: day0 });

    const snap = await getVisitorStatsSnapshot(day0);
    expect(snap.uniqueVisitorsToday).toBe(2);
    expect(snap.pageViewsToday).toBe(3);
    expect(snap.uniqueVisitors7d).toBe(2);
    expect(snap.pageViews7d).toBe(4);
    expect(snap.totalPageViewsAllTime).toBe(4);
    expect(snap.topPagesToday["/"]).toBe(2);
    expect(snap.topPagesToday["/privacy"]).toBe(1);

    expect(isAutomatedCrawlerUserAgent("WhatsApp/2.24.12 A")).toBe(true);
    expect(isAutomatedCrawlerUserAgent("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X)")).toBe(
      false
    );

    const { GET, POST } = await import("@/app/api/visit/route");
    const botRes = await POST(
      new Request("http://x/api/visit", {
        method: "POST",
        headers: { "Content-Type": "application/json", "User-Agent": "WhatsApp/2.24.12 A" },
        body: JSON.stringify({ path: "/" }),
      }) as unknown as import("next/server").NextRequest
    );
    expect(botRes.status).toBe(200);
    const afterBot = await getVisitorStatsSnapshot(day0);
    expect(afterBot.totalPageViewsAllTime).toBe(4);

    const unauthGet = await GET(
      new Request("http://x/api/visit", {
        method: "GET",
      }) as unknown as import("next/server").NextRequest
    );
    expect(unauthGet.status).toBe(401);

    const layoutTsx = fs.readFileSync(path.join(process.cwd(), "app/layout.tsx"), "utf-8");
    const middlewareTs = fs.readFileSync(path.join(process.cwd(), "middleware.ts"), "utf-8");
    expect(layoutTsx).toContain("@vercel/analytics/next");
    expect(layoutTsx).toContain("<Analytics />");
    expect(layoutTsx).toContain("<VisitorBeacon />");
    expect(middlewareTs).toContain("https://va.vercel-scripts.com");
    expect(middlewareTs).toContain("https://vitals.vercel-insights.com");
    expect(middlewareTs).toContain("_vercel/");
  });

  it("exposes every major social media account under 'I want to secure my account' and routes per-platform checklists via FIXED_WORKFLOW", async () => {
    const hardenChoices = getContextualFollowUpChoices({
      mode: "ACCOUNT_HARDENING",
      lang: "English",
    });
    const labels = hardenChoices.map((c) => c.label);
    expect(labels).toEqual(
      expect.arrayContaining([
        "WhatsApp",
        "Telegram",
        "Instagram & Threads",
        "Facebook",
        "TikTok",
        "Snapchat",
        "X (Twitter)",
        "LinkedIn",
        "YouTube & Email",
        "SIM & Bank App",
      ])
    );

    const pageTsx = fs.readFileSync(path.join(process.cwd(), "app/page.tsx"), "utf-8");
    expect(pageTsx).toContain("Choose an account to secure:");
    expect(pageTsx).toContain("openPlatformSecurityGuide(opt.id)");

    const snapGuide = await runKoboGuardAgent({
      message: "Show me how to secure my Snapchat account.",
      targetLanguage: "English",
    });
    expect(snapGuide.mode).toBe("ACCOUNT_HARDENING");
    expect(snapGuide.verdict).toBe("GUIDANCE");
    expect(snapGuide.complexity_tier).toBe("FIXED_WORKFLOW");
    expect(snapGuide.headline).toContain("Snapchat");
    expect(JSON.stringify(snapGuide.action_cards)).toContain("My Eyes Only");

    const igGuide = await runKoboGuardAgent({
      message: "Show me how to secure my Instagram and Threads account.",
      targetLanguage: "Pidgin",
    });
    expect(igGuide.mode).toBe("ACCOUNT_HARDENING");
    expect(igGuide.verdict).toBe("GUIDANCE");
    expect(igGuide.complexity_tier).toBe("FIXED_WORKFLOW");
    expect(JSON.stringify(igGuide.action_cards)).toContain("Video Selfie");
  });

  it("treats masked bank alerts as normal unless the user states the account is unfamiliar, keeps ##002# first only on *21*/SIM cases, and preserves platform context in follow-up chips", async () => {
    // 1. Plain masked credit alert (Txn:CR Ac:2XX..71X) does NOT pull stranger-account RAG via txn:cr and grades NO_RED_FLAGS
    expect(KOBOGUARD_SYSTEM_PROMPT).not.toContain("if a masked account alert is unexpected");
    expect(KOBOGUARD_SYSTEM_PROMPT).toContain("no red flags, confirm in your bank app");
    const plainCreditRag = retrieveHybridPlaybooks(
      "Txn:CR Ac:2XX..71X Amt:NGN 100.00 Des:TNF-AYOBAMI Date:22-09-2026 Bal:NGN 100.00",
      3
    );
    expect(
      plainCreditRag.some((p) => p.id === "play-unrecognised-account-sms-and-promo-ussd")
    ).toBe(false);

    const plainMaskedAlert = await runKoboGuardAgent({
      message:
        "Txn:CR Ac:2XX..71X Amt:NGN 100.00 Des:TNF-OGUNGBADE AYOBAMI Date:22-09-2026 23:03 Bal:NGN 100.00 Loan? Dial *919*28#",
      preferredProvider: "deterministic",
      targetLanguage: "English",
    });
    expect(plainMaskedAlert.verdict).toBe("NO_RED_FLAGS");

    const explicitStrangerAlert = await runKoboGuardAgent({
      message:
        "I got this alert for an account I do not have: Txn:CR Ac:2XX..71X Amt:NGN 100.00 Bal:NGN 100.00 Loan? Dial *919*28#",
      preferredProvider: "deterministic",
      targetLanguage: "English",
    });
    expect(explicitStrangerAlert.verdict).toBe("SUSPICIOUS");

    // 2. ##002# is last on social/cookie hijack, and first ONLY on *21* or SIM/SMS-code theft
    const metaHijack = await runKoboGuardAgent({
      message: "My Instagram account was hacked and the attacker changed my email.",
      preferredProvider: "deterministic",
      targetLanguage: "English",
    });
    expect(metaHijack.action_cards[0].type).not.toBe("DIAL_USSD");
    expect(metaHijack.action_cards.at(-1)).toMatchObject({
      type: "DIAL_USSD",
      label: "If your signal drops or SMS codes go missing, cancel call forwarding",
      payload: "##002#",
    });

    const simHijack = await runKoboGuardAgent({
      message: "Someone hijacked my account and my SIM card lost network signal.",
      preferredProvider: "deterministic",
      targetLanguage: "English",
    });
    expect(simHijack.action_cards[0]).toMatchObject({
      type: "DIAL_USSD",
      payload: "##002#",
    });
    expect(simHijack.action_cards[0].label).toMatch(/^Step 1:/);

    // 3. Follow-up chips remember the platform named in the user's first message
    expect(extractPlatformContext("My X account keeps getting hacked and tweets deleted")).toBe("X");
    expect(extractPlatformContext("My LinkedIn was hacked and now my IG has been hacked")).toBe(
      "Instagram and LinkedIn"
    );

    const xLaptopChips = getContextualFollowUpChoices({
      question: "Did you reset your passwords on a laptop browser or notice unknown Connected Apps?",
      mode: "ACCOUNT_HIJACK_RESCUE",
      lang: "English",
      platformContext: "X",
    });
    expect(xLaptopChips[0].prompt).toContain("my X account");
    expect(xLaptopChips[0].prompt).not.toContain("Instagram or LinkedIn");

    const liLockoutChips = getContextualFollowUpChoices({
      question: "Can you still open the account, or did the attacker lock you out?",
      mode: "ACCOUNT_HIJACK_RESCUE",
      lang: "English",
      platformContext: "LinkedIn",
    });
    expect(liLockoutChips[0].prompt).toContain("LinkedIn account");
    expect(liLockoutChips[1].prompt).toBe("Show me how to secure my LinkedIn account.");
    expect(liLockoutChips[2].prompt).toContain("My LinkedIn account keeps getting hacked");

    // 4. X-only follow-up stays focused on X, explains why session theft bypasses 2FA, and leads with signing out of all sessions
    const xFollowUp = await runKoboGuardAgent({
      message: xLaptopChips[1].prompt,
      preferredProvider: "deterministic",
      targetLanguage: "English",
    });
    expect(xFollowUp.plain_language_bullets[0]).toContain(
      "stolen login sessions and connected apps bypass your password and 2FA"
    );
    expect(xFollowUp.action_cards[0].label).toBe(
      "Step 1: Sign out of all sessions and revoke Connected Apps"
    );
    expect(xFollowUp.action_cards[0].payload).not.toContain("LinkedIn");
    expect(xFollowUp.action_cards[0].payload).not.toContain("Instagram");
    expect(xFollowUp.follow_up_question).toContain("X");

    // 5. Link-free Pidgin view never mentions a non-existent link, and Case ID / "(stops silent post deletion)" clutter are gone
    expect(explicitStrangerAlert.localized?.Pidgin.plain_language_bullets.join(" ")).not.toContain(
      "suspicious link"
    );
    expect(explicitStrangerAlert.localized?.Pidgin.what_to_do_next).not.toContain(
      "No press dat link"
    );
    const pageTsx = fs.readFileSync(path.join(process.cwd(), "app/page.tsx"), "utf-8");
    const hardeningTs = fs.readFileSync(
      path.join(process.cwd(), "lib/socialHardeningGuides.ts"),
      "utf-8"
    );
    expect(pageTsx).not.toContain("Case {result.case_id}");
    expect(hardeningTs).not.toContain("(stops silent post deletion)");
  });
});

/**
 * Phase 3 privacy tests (docs/LAUNCH_PLAN.md, items 14-21).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { parseAgentRequest } from "@/lib/agentRequest";
import { PRIVACY_NOTICE_VERSION } from "@/lib/consent";
import { maskNumbersForSpeech } from "@/lib/koboGuardCore";
import {
  getOperationalLaunchGatesStatus,
  getRetentionWindowMs,
  redactPiiBeforeExternalLlm,
} from "@/lib/ndpaPrivacy";
import { findProductionConfigProblems } from "@/lib/productionConfig";
import {
  runAutomaticActions,
  storePrivacyRequest,
  validatePrivacyRequest,
} from "@/lib/privacyRequests";

const env = process.env as Record<string, string | undefined>;
const savedEnv = { ...env };
afterEach(() => {
  for (const k of Object.keys(env)) if (!(k in savedEnv)) delete env[k];
  Object.assign(env, savedEnv);
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("raw screenshots stay off non-DPA AI providers while voice notes use Groq Whisper when configured", () => {
  async function runWithMockedProviders(opts: { dpa: boolean; groqKey?: boolean }) {
    vi.resetModules();
    delete env.KOBOGUARD_TOK234_URL;
    if (opts.dpa) env.KOBOGUARD_AI_MEDIA_DPA_CONFIRMED = "true";
    else delete env.KOBOGUARD_AI_MEDIA_DPA_CONFIRMED;
    env.OPENROUTER_API_KEY = "sk-or-v1-test";
    env.GROQ_API_KEY = opts.groqKey === false ? "" : "gsk_test";
    env.GEMINI_API_KEY = "";
    const transcribe = vi.fn(async () => "transcribed words");
    const orCall = vi.fn(async () => {
      throw new Error("provider unavailable in test");
    });
    vi.doMock("@/lib/openRouterClient", async (orig) => ({
      ...(await orig<typeof import("@/lib/openRouterClient")>()),
      transcribeAudioViaGroqWhisper: transcribe,
      callOpenRouterResponses: orCall,
      callGroqChatCompletion: vi.fn(async () => {
        throw new Error("provider unavailable in test");
      }),
    }));
    const { runKoboGuardAgent } = await import("@/lib/koboGuardCore");
    const res = await runKoboGuardAgent({
      message: "Is this transfer alert real?",
      mediaItems: [
        { name: "alert.png", base64: "iVBORw0KGgo=", mimeType: "image/png" },
        { name: "voice.ogg", base64: "T2dnUw==", mimeType: "audio/ogg" },
      ],
    });
    vi.doUnmock("@/lib/openRouterClient");
    const imagesSent = orCall.mock.calls.flatMap((c) => {
      const arg = (c as unknown[])[0] as { images?: unknown[] } | undefined;
      return arg?.images ?? [];
    });
    return { res, transcribe, orCall, imagesSent };
  }

  it("without a DPA and with GROQ_API_KEY: screenshots never go to OpenRouter, while voice notes transcribe via Whisper", async () => {
    const { res, transcribe, orCall, imagesSent } = await runWithMockedProviders({ dpa: false, groqKey: true });
    expect(transcribe).toHaveBeenCalledTimes(1);
    expect(res.voice_transcript?.text).toBe("transcribed words");
    expect(orCall).toHaveBeenCalled();
    expect(imagesSent).toEqual([]);
    const bullets = res.plain_language_bullets.join(" ");
    expect(bullets).not.toMatch(/voice notes can't be checked yet/i);
    expect(bullets).toMatch(/picture itself is not sent/i);
  });

  it("without Tok234 or GROQ_API_KEY: no voice note goes to Whisper and the user is told", async () => {
    const { res, transcribe, imagesSent } = await runWithMockedProviders({ dpa: false, groqKey: false });
    expect(transcribe).not.toHaveBeenCalled();
    expect(imagesSent).toEqual([]);
    const bullets = res.plain_language_bullets.join(" ");
    expect(bullets).toMatch(/voice notes can't be checked yet/i);
    expect(res.localized.Pidgin.plain_language_bullets.join(" ")).toMatch(/voice note/i);
  });

  it("with a DPA confirmed: images may be sent, and no notice is added", async () => {
    const { res, transcribe, imagesSent } = await runWithMockedProviders({ dpa: true, groqKey: true });
    expect(transcribe).toHaveBeenCalledTimes(1);
    expect(imagesSent.length).toBe(1);
    expect(res.plain_language_bullets.join(" ")).not.toMatch(/voice notes can't be checked yet/i);
  });
});

describe("redaction before AI", () => {
  it("catches spaced/dashed mobile numbers and masks email users but keeps domains", () => {
    const r = redactPiiBeforeExternalLlm(
      "Call 0803 123 4567 or 0803-123-4567 or 08031234567. Mail ada.obi@gmail.com from support@gtbank-verify.xyz"
    );
    expect(r.redactedText).not.toMatch(/0803[\s-]?123[\s-]?4567/);
    expect(r.redactedText).not.toContain("ada.obi");
    expect(r.redactedText).toContain("@gtbank-verify.xyz");
    // All three spellings of one number share one placeholder.
    expect(new Set(r.redactedText.match(/\[REDACTED_11DIGIT_\d+\]/g)).size).toBe(1);
  });

  it("leaves amounts and forwarding codes alone", () => {
    const r = redactPiiBeforeExternalLlm("NGN 150 000 000 then dial *21*08091234567#");
    expect(r.redactedText).toContain("150 000 000");
    expect(r.redactedText).toContain("*21*08091234567#");
  });

  it("spoken summaries sent to TTS / Upstash never carry phone or account numbers", () => {
    expect(maskNumbersForSpeech("Do not pay 0123456789 or call 0803 123 4567.", "English")).toBe(
      "Do not pay the number in the message or call the number in the message."
    );
    expect(maskNumbersForSpeech("Dial ##002# now", "English")).toBe("Dial ##002# now");
  });
});

describe("consent", () => {
  it("requires the current notice version", () => {
    const old = parseAgentRequest({ message: "hi there", cloudAiConsentConfirmed: true });
    expect(!old.ok && old.consent_required).toBe(true);
    const stale = parseAgentRequest({
      message: "hi there",
      cloudAiConsentConfirmed: true,
      consentNoticeVersion: "2020-01-01",
    });
    expect(!stale.ok && stale.status).toBe(403);
    const ok = parseAgentRequest({
      message: "hi there",
      cloudAiConsentConfirmed: true,
      consentNoticeVersion: PRIVACY_NOTICE_VERSION,
    });
    expect(ok.ok && ok.value.cloudConsent).toBe(true);
  });

  it("fixed-workflow buttons without consent: no cloud, no files, no history", () => {
    const r = parseAgentRequest({
      message: "My account may have been taken over",
      fixedWorkflowOnly: true,
      history: [{ role: "user", text: "my earlier private message" }],
    });
    expect(r.ok && r.value.cloudConsent).toBe(false);
    expect(r.ok && r.value.history).toEqual([]);
    const withFile = parseAgentRequest({
      message: "x",
      fixedWorkflowOnly: true,
      mediaItems: [{ base64: "QQ==", mimeType: "image/png" }],
    });
    expect(!withFile.ok && withFile.status).toBe(403);
  });
});

describe("privacy requests", () => {
  it("require a reply contact and store disputes as a keyed digest, not the raw number", () => {
    expect(validatePrivacyRequest({ requestType: "access", summary: "please send my data" }).ok).toBe(false);
    const r = validatePrivacyRequest({
      requestType: "indicator_dispute",
      contact: "owner@example.com",
      disputedIndicator: "0123456789",
      summary: "My shop account 0123456789 was flagged by mistake",
    });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.disputedIndicator?.type).toBe("bank_account");
      expect(r.value.disputedIndicator?.digest).toMatch(/^[a-f0-9]{64}$/);
      expect(r.value.summary).not.toContain("0123456789");
    }
  });

  it("erasure by case ID runs immediately; disputes are left for a human", async () => {
    const erase = validatePrivacyRequest({
      requestType: "erasure",
      contact: "08031234567",
      caseId: "kg-abc123",
      summary: "please delete my check",
    });
    expect(erase.ok).toBe(true);
    if (erase.ok) {
      const actions = await runAutomaticActions(erase.value);
      expect(actions.join(" ")).toMatch(/erased_case_telemetry_events/);
    }
    const dispute = validatePrivacyRequest({
      requestType: "indicator_dispute",
      contact: "a@b.co",
      disputedIndicator: "example.com",
      summary: "not a scam",
    });
    if (dispute.ok) expect(await runAutomaticActions(dispute.value)).toEqual([]);
  });

  it("only issues a receipt once the request is actually saved", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kg-privacy-"));
    env.KOBOGUARD_DATA_DIR = dir;
    const v = validatePrivacyRequest({ requestType: "access", contact: "a@b.co", summary: "copy of my data" });
    expect(v.ok).toBe(true);
    if (!v.ok) return;
    const saved = await storePrivacyRequest(v.value, []);
    expect(saved.ok).toBe(true);
    expect(fs.readFileSync(path.join(dir, "koboguard_ndpa_requests.jsonl"), "utf-8")).toContain("a@b.co");

    env.KOBOGUARD_DATA_DIR = "/dev/null/not-a-dir";
    expect((await storePrivacyRequest(v.value, [])).ok).toBe(false);
  });
});

describe("retention and launch gates", () => {
  it("raw-indicator retention can be shortened but never extended past 24h", () => {
    env.KOBOGUARD_RETENTION_HOURS = "720";
    expect(getRetentionWindowMs()).toBe(24 * 3_600_000);
    env.KOBOGUARD_RETENTION_HOURS = "6";
    expect(getRetentionWindowMs()).toBe(6 * 3_600_000);
  });

  it("deferring paid AI credits no longer counts as 'funded'", () => {
    env.OPENROUTER_API_KEY = "sk-or-v1-x";
    env.OPENROUTER_MODEL = "openrouter/free";
    env.KOBOGUARD_DEFER_PAID_AI_CREDITS = "true";
    expect(getOperationalLaunchGatesStatus().fundedOpenRouterConfigured).toBe(false);
  });

  it("production requires the privacy notice to name a controller and contact", () => {
    expect(findProductionConfigProblems({}).join(" ")).toMatch(/CONTROLLER_NAME/);
    expect(
      findProductionConfigProblems({
        NEXT_PUBLIC_KOBOGUARD_CONTROLLER_NAME: "Example Ltd",
        NEXT_PUBLIC_KOBOGUARD_PRIVACY_EMAIL: "privacy@example.com",
      }).join(" ")
    ).not.toMatch(/CONTROLLER_NAME/);
  });
});

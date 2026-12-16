/**
 * Regression tests for the Dec 2026 review fixes: platform-aware follow-up chips, Pidgin view built
 * from the same findings as English, Telegram voice-note copy, UI wiring, and the Meta URL rewrite.
 */
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { withPlatformContext } from "@/lib/everydaySafety";
import { runKoboGuardAgent } from "@/lib/koboGuardCore";
import { applyOutputSafety } from "@/lib/outputSafety";
import { TELEGRAM_NDPA_DISCLOSURE_MARKDOWN } from "@/lib/telegramBot";

const read = (rel: string) => fs.readFileSync(path.join(__dirname, "..", rel), "utf8");

describe("withPlatformContext", () => {
  it("prefixes a canned chip prompt with the known platform", () => {
    expect(withPlatformContext("Yes, I clicked the link.", "Instagram")).toBe(
      "(About my Instagram account) Yes, I clicked the link."
    );
  });

  it("leaves the prompt alone with no platform, or when it already names one", () => {
    expect(withPlatformContext("Yes, I clicked the link.", null)).toBe("Yes, I clicked the link.");
    expect(withPlatformContext("Yes, I clicked the link.", "  ")).toBe("Yes, I clicked the link.");
    const named = "My Instagram account was hacked and I am locked out.";
    expect(withPlatformContext(named, "X (Twitter)")).toBe(named);
  });

  it("does not break the exact secure-my-account offline trigger", () => {
    const trigger = "I want to secure my account and protect my WhatsApp, Telegram, and SIM card.";
    expect(withPlatformContext(trigger, "Instagram")).toBe(trigger);
  });
});

describe("Pidgin and English views come from the same findings", () => {
  const joined = (v: { plain_language_bullets: string[]; what_to_do_next: string; tts_spoken_summary: string }) =>
    [...v.plain_language_bullets, v.what_to_do_next, v.tts_spoken_summary].join(" ");

  it("a plain link lure invents no APK or *21* lines in either language", async () => {
    const res = await runKoboGuardAgent({
      message: "URGENT: your account is blocked. Verify now at http://gtb-verify-login.example.xyz/update",
      localOnlyPrivacyMode: true,
      targetLanguage: "Pidgin",
    });
    for (const lang of ["English", "Pidgin"] as const) {
      const text = joined(res.localized[lang]);
      expect(text, lang).not.toMatch(/\*21\*/);
      expect(text, lang).not.toMatch(/\bapk\b/i);
    }
  });

  it("a *21* lure keeps the call-forwarding warning in both languages", async () => {
    const res = await runKoboGuardAgent({
      message:
        "GTB-ALERT: A reversal of NGN 85,000.00 has been initiated. Dial *21*08091234567# within 10 mins to cancel.",
      localOnlyPrivacyMode: true,
      targetLanguage: "English",
    });
    expect(joined(res.localized.English)).toMatch(/\*21\*/);
    expect(joined(res.localized.Pidgin)).toMatch(/\*21\*/);
  });

  it("an APK lure keeps the APK warning in both languages", async () => {
    const res = await runKoboGuardAgent({
      message: "Download the new bank app now: http://bank-update.example.xyz/app-release.apk and install it.",
      localOnlyPrivacyMode: true,
      targetLanguage: "English",
    });
    expect(joined(res.localized.English)).toMatch(/apk/i);
    expect(joined(res.localized.Pidgin)).toMatch(/apk/i);
  });
});

describe("Meta recovery URL rewrite", () => {
  it("never leaves a made-up scentreset host in the output", () => {
    const { response } = applyOutputSafety({
      plain_language_bullets: ["Open https://accounts.scentreset.meta.com to remove linked accounts."],
      localized: {},
    } as never);
    const out = JSON.stringify(response);
    expect(out).not.toMatch(/scentreset/i);
    expect(out).toMatch(/accountscenter\.(facebook|instagram)\.com/);
  });
});

describe("Telegram copy does not promise voice-note checking", () => {
  it("disclosure lists no voice notes as checked and says they are not checked", () => {
    expect(TELEGRAM_NDPA_DISCLOSURE_MARKDOWN).not.toMatch(/screenshots, and voice notes using/i);
    expect(TELEGRAM_NDPA_DISCLOSURE_MARKDOWN).toMatch(/voice notes are not checked/i);
  });

  it("welcome and consent messages tell users to type what was said", () => {
    const src = read("lib/telegramBot.ts");
    expect(src).not.toMatch(/screenshot, or voice note/i);
    expect(src.match(/Voice notes are not checked yet/g)?.length).toBeGreaterThanOrEqual(3);
  });
});

describe("web UI wiring", () => {
  const page = read("app/page.tsx");

  it("the voice note button is disabled and no longer opens the audio picker", () => {
    expect(page).not.toMatch(/requestUploadWithConsentCheck\("audio"\)/);
    expect(page).not.toMatch(/Upload voice note/);
    expect(page).toMatch(/disabled\s+aria-disabled="true"[\s\S]{0,200}Voice notes are not checked yet/);
  });

  it("Check a link prefills https:// and no longer reads the clipboard", () => {
    expect(page).toMatch(/prev\.trim\(\) \? prev : "https:\/\/"/);
    expect(page).not.toMatch(/clipboard\.readText/);
  });

  it("follow-up chips send the platform-aware prompt", () => {
    expect(page).toMatch(/runAnalysis\(\s*withPlatformContext\(\s*chip\.prompt/);
  });
});

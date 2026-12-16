/**
 * Phase 1 launch-safety tests (docs/LAUNCH_PLAN.md):
 *  1. A basic/fallback check never reassures (CHECK_INCOMPLETE, never cached).
 *  2. No user-visible text can carry a forwarding code, an OTP/PIN-sharing instruction, or a
 *     non-directory number to call/pay.
 *  3. The emergency directory is honest and dialable.
 */
import dns from "node:dns/promises";
import { afterEach, describe, expect, it, vi } from "vitest";
import { getCheckIncompleteCopy } from "@/lib/checkIncomplete";
import {
  CARRIER_DIAL_TESTS_VERIFIED_AT,
  HELPLINE_STATIC_DISCLAIMER,
  OFFICIAL_EMERGENCY_KILL_SWITCHES,
  getPrimaryDialNumber,
} from "@/lib/everydaySafety";
import { runKoboGuardAgent } from "@/lib/koboGuardCore";
import {
  HIDDEN_FORWARDING_TARGET,
  OFFICIAL_DIRECTORY_NUMBERS,
  REMOVED_LINK_PLACEHOLDER,
  REMOVED_NUMBER_PLACEHOLDER,
  applyOutputSafety,
  type SafetyTextView,
} from "@/lib/outputSafety";

function view(overrides: Partial<SafetyTextView> = {}): SafetyTextView {
  return {
    headline: "Scam detected",
    plain_language_bullets: [],
    what_to_do_next: "",
    tts_spoken_summary: "",
    action_cards: [],
    follow_up_question: "",
    ...overrides,
  };
}

function screen(v: SafetyTextView) {
  return applyOutputSafety({ ...v, localized: { English: v } });
}

// Keep these tests fast and deterministic: no live DNS/HTTP, no cloud AI keys.
function goOffline() {
  const offline = async () => {
    throw Object.assign(new Error("network disabled in test"), { code: "ECONNREFUSED" });
  };
  for (const fn of ["resolve4", "resolve6", "resolveMx", "resolveTxt", "resolveNs"] as const) {
    vi.spyOn(dns, fn).mockImplementation(offline as never);
  }
  vi.stubGlobal("fetch", vi.fn(offline));
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("CHECK_INCOMPLETE, a basic check never reassures", () => {
  it("a link-free CBN-grant scam with all cloud AI down is NOT 'no red flags'", async () => {
    goOffline();
    const saved = {
      g: process.env.GEMINI_API_KEY,
      o: process.env.OPENROUTER_API_KEY,
      q: process.env.GROQ_API_KEY,
    };
    process.env.GEMINI_API_KEY = "";
    process.env.OPENROUTER_API_KEY = "";
    process.env.GROQ_API_KEY = "";
    try {
      const msg =
        "Congratulations! You have been selected for the CBN palliative grant of N250,000. Pay N5,000 processing fee to receive it today.";
      const res = await runKoboGuardAgent({ message: msg, targetLanguage: "English" });
      expect(res.verdict).not.toBe("NO_RED_FLAGS");
      expect(["CHECK_INCOMPLETE", "SUSPICIOUS", "SCAM_DETECTED"]).toContain(res.verdict);
      if (res.verdict === "CHECK_INCOMPLETE") {
        expect(res.cloud_ai_fallback_used).toBe(true);
        expect(res.headline).toContain("couldn't fully check");
        expect(res.localized.Pidgin.headline).toContain("We no fit check");
        expect(res.cache_hit).toBe(false);
        // Not cached: an identical second request is evaluated again, not served stale.
        const again = await runKoboGuardAgent({ message: msg, targetLanguage: "English" });
        expect(again.cache_hit).toBe(false);
      }
    } finally {
      process.env.GEMINI_API_KEY = saved.g;
      process.env.OPENROUTER_API_KEY = saved.o;
      process.env.GROQ_API_KEY = saved.q;
    }
  });

  it("a detected scam is still a scam in the fallback (no downgrade to CHECK_INCOMPLETE)", async () => {
    goOffline();
    const res = await runKoboGuardAgent({
      message: "GTB: reversal pending. Dial *21*08091234567# now to cancel.",
      localOnlyPrivacyMode: true,
    });
    expect(res.verdict).not.toBe("CHECK_INCOMPLETE");
    expect(res.verdict).not.toBe("NO_RED_FLAGS");
  });

  it("copy tells users not to pay, in both languages, and only offers a retry when retrying can help", () => {
    for (const lang of ["English", "Pidgin"] as const) {
      const cloud = getCheckIncompleteCopy(lang, "cloud_unavailable");
      const basic = getCheckIncompleteCopy(lang, "basic_only");
      expect(cloud.whatToDoNext.toLowerCase()).toMatch(/send money/);
      expect(cloud.bullets.length).toBe(basic.bullets.length + 1);
      expect(JSON.stringify(cloud).toLowerCase()).not.toMatch(/\bsafe\b|no red flags/);
    }
  });
});

describe("applyOutputSafety, every user-visible text field", () => {
  it("masks call-forwarding targets anywhere in text", () => {
    const { response, report } = screen(
      view({ what_to_do_next: "Do NOT dial *21*08091234567#, it forwards your calls." })
    );
    expect(response.what_to_do_next).not.toContain("08091234567");
    expect(response.what_to_do_next).toContain(`*21*${HIDDEN_FORWARDING_TARGET}#`);
    expect(report.repairs).toBeGreaterThan(0);
  });

  it("removes affirmative OTP/PIN-sharing instructions from every field", () => {
    const bad = "Share your OTP with the agent to complete the reversal.";
    const { response } = screen(
      view({
        plain_language_bullets: [bad, "Check your balance in your bank app."],
        what_to_do_next: bad,
        tts_spoken_summary: bad,
        action_cards: [{ type: "COPY_BROADCAST", label: "Copy", payload: bad }],
      })
    );
    const all = JSON.stringify(response);
    expect(all).not.toContain("Share your OTP");
    expect(response.plain_language_bullets).toEqual(["Check your balance in your bank app."]);
  });

  it("keeps warnings, questions and recovery advice about OTPs", () => {
    const keep = [
      "Never share your OTP with anyone.",
      "No bank staff will ask you to send your PIN.",
      "Scammers ask you to share your OTP.",
      "If you shared your PIN, call your bank now.",
      "Make you no send your OTP give anybody.",
    ];
    const { response, report } = screen(
      view({ plain_language_bullets: keep, follow_up_question: "Did you share your OTP?" })
    );
    expect(response.plain_language_bullets).toEqual(keep);
    expect(response.follow_up_question).toBe("Did you share your OTP?");
    expect(report.repairs).toBe(0);
  });

  it("never tells users to call or pay a number outside the official directory", () => {
    const { response } = screen(
      view({
        what_to_do_next: "Call 0809 123 4567 to reverse the transfer.",
        plain_language_bullets: ["Send the money to 8142223399 to unlock your account."],
      })
    );
    expect(response.what_to_do_next).not.toContain("0809 123 4567");
    expect(response.what_to_do_next).toContain(REMOVED_NUMBER_PLACEHOLDER);
    expect(response.plain_language_bullets[0]).not.toContain("8142223399");
  });

  it("keeps official directory numbers and scam numbers mentioned as warnings", () => {
    const official = getPrimaryDialNumber(
      OFFICIAL_EMERGENCY_KILL_SWITCHES.find((e) => e.institution === "Access Bank")!
    )!;
    const { response } = screen(
      view({
        what_to_do_next: `Call Access Bank on ${official.display} to freeze your account.`,
        plain_language_bullets: ["Do not call 0809 123 4567 back."],
      })
    );
    expect(response.what_to_do_next).toContain(official.display);
    expect(response.plain_language_bullets[0]).toContain("0809 123 4567");
  });

  it("drops any dial button outside the USSD allowlist, keeps ##002#", () => {
    const { response } = screen(
      view({
        action_cards: [
          { type: "DIAL_USSD", label: "Dial", payload: "*21*08091234567#" },
          { type: "DIAL_USSD", label: "Dial", payload: "*955*131#" },
          { type: "DIAL_USSD", label: "Cancel forwarding", payload: "##002#" },
        ],
      })
    );
    expect(response.action_cards.map((c) => c.payload)).toEqual(["##002#"]);
  });

  it("screens localized views too, not just the top-level fields", () => {
    const bad = view({ what_to_do_next: "Send your PIN to the caller." });
    const { response } = applyOutputSafety({ ...view(), localized: { English: bad, Pidgin: bad } });
    expect(response.localized.English.what_to_do_next).toBe("");
    expect(response.localized.Pidgin.what_to_do_next).toBe("");
  });

  it("removes em/en dashes, emojis, banned jargon, and raw enum names from model output", () => {
    const rawView = view({
      headline: `MULTI_CHANNEL_TAKEOVER \u2014 Link X-Ray \u{1F6A8} flagged this`,
      plain_language_bullets: [
        `Scrutinise lines 7700\u20137709 and wipe GSM call forwarding for [REDACTED_BVN_NIN_1].`,
      ],
      what_to_do_next: `Do not reply \u2014 check your bank app \u{1F512}.`,
    });
    const { response, report } = applyOutputSafety({
      ...rawView,
      localized: { English: rawView, Pidgin: rawView },
    });
    const serialized = JSON.stringify(response);
    expect(serialized).not.toMatch(/[\u2013\u2014]/);
    expect(serialized).not.toMatch(/\p{Extended_Pictographic}/u);
    expect(serialized).not.toMatch(/\bx-?rays?\b|\bscrutini[sz]e\b|\bwipe\b|\bgsm\b|MULTI_CHANNEL_TAKEOVER/i);
    expect(response.plain_language_bullets[0]).toContain("7700 to 7709");
    expect(response.plain_language_bullets[0]).toContain("[REDACTED_BVN_NIN_1]");
    expect(report.repairs).toBeGreaterThan(0);
  });

  it("hedges model wording that states unverified inference as fact", () => {
    const rawView = view({
      headline: "Confirmed: Your WhatsApp account has been hacked",
      plain_language_bullets: [
        "Your SIM card was swapped this morning.",
        "This account belongs to Chief Obi.",
        "This transfer is 100% genuine.",
      ],
    });
    const { response, report } = applyOutputSafety({
      ...rawView,
      localized: { English: rawView },
    });
    const joined = JSON.stringify(response);
    expect(joined).toContain("Your account may have been taken over");
    expect(joined).toContain("Your SIM card may have been swapped");
    expect(joined).toContain("is claimed to belong to");
    expect(joined).toContain("No obvious scam signs were found");
    expect(joined).not.toContain("has been hacked");
    expect(joined).not.toContain("100% genuine");
    expect(report.repairs).toBeGreaterThan(0);
  });

  it("replaces hallucinated Meta 'scentreset' URLs and removes links outside official recovery sites while preserving official ones", () => {
    const rawView = view({
      plain_language_bullets: [
        "Open https://www.facebook.com/scentreset or meta.com/scentreset to recover your Facebook.",
        "For Instagram, open accounts.scentreset.meta.com or instagram.com/scentreset or https://fake-ig-recovery.net/appeal right away.",
        "Check emails from security@mail.instagram.com and open instagram.com/hacked or facebook.com/hacked.",
      ],
      what_to_do_next:
        "Visit unverified-helpdesk.org or https://evil-reset-portal.xyz/form to unlock your profile.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Use official recovery",
          payload:
            "Open instagram.com/hacked, facebook.com/login/identify, accounts.snapchat.com, or help.x.com/forms/account-access/regain-access/hacked-or-compromised instead of facebook.com/random-invented-slug.",
        },
      ],
    });
    const { response, report } = applyOutputSafety({
      ...rawView,
      localized: { English: rawView, Pidgin: rawView },
    });
    const serialized = JSON.stringify(response);
    expect(serialized).not.toContain("scentreset");
    expect(serialized).not.toContain("fake-ig-recovery.net");
    expect(serialized).not.toContain("unverified-helpdesk.org");
    expect(serialized).not.toContain("evil-reset-portal.xyz");
    expect(serialized).not.toContain("random-invented-slug");
    expect(serialized).toContain(REMOVED_LINK_PLACEHOLDER);
    expect(serialized).toContain("instagram.com/hacked");
    expect(serialized).toContain("accountscenter.instagram.com");
    expect(serialized).toContain("facebook.com/hacked");
    expect(serialized).toContain("facebook.com/login/identify");
    expect(serialized).toContain("accounts.snapchat.com");
    expect(serialized).toContain("security@mail.instagram.com");
    expect(report.repairs).toBeGreaterThanOrEqual(5);
  });
});

describe("Emergency directory, honest and dialable", () => {
  const banks = OFFICIAL_EMERGENCY_KILL_SWITCHES.filter((e) => e.category !== "Telecom");

  it("makes no dial-test claim without a recorded dial test", () => {
    const serialized = JSON.stringify(OFFICIAL_EMERGENCY_KILL_SWITCHES).toLowerCase();
    if (CARRIER_DIAL_TESTS_VERIFIED_AT === null) {
      expect(serialized).not.toContain("carrier dial-tested");
      expect(HELPLINE_STATIC_DISCLAIMER).not.toMatch(/dial-tested on/i);
    }
  });

  it("every bank/fintech has one dialable primary number", () => {
    for (const e of banks) {
      const p = getPrimaryDialNumber(e);
      expect(p, `${e.institution} needs a dialable primary number`).not.toBeNull();
      expect(p!.tel).toMatch(/^(?:\+\d{11,15}|0\d{9,13})$/);
    }
  });

  it("has no malformed numbers (+234 followed by 0, letters in the primary line)", () => {
    for (const e of OFFICIAL_EMERGENCY_KILL_SWITCHES) {
      const lines = [e.officialHelpline ?? "", ...(e.contactLines ?? []).map((c) => c.value)];
      for (const line of lines) {
        expect(line, `${e.institution}: "${line}"`).not.toMatch(/\+234[\s-]*0/);
      }
      expect(e.officialHelpline ?? "", e.institution).not.toMatch(/\d-[A-Z]{3,}/);
    }
  });

  it("labels unconfirmed bank USSD codes and never shows them as dial buttons", () => {
    for (const e of banks) {
      expect(e.verifiedUssdOptions, e.institution).toBeUndefined();
      if (e.verifiedUssdDisplay) {
        expect(e.verifiedUssdLabel, e.institution).toMatch(/not confirmed/i);
      }
    }
  });

  it("never tells users to enter their PIN on someone else's phone", () => {
    for (const e of OFFICIAL_EMERGENCY_KILL_SWITCHES) {
      expect(e.instructions, e.institution).not.toMatch(/enter your PIN/i);
    }
  });

  it("feeds every directory number into the output-safety allowlist", () => {
    for (const e of banks) {
      const p = getPrimaryDialNumber(e)!;
      let digits = p.tel.replace(/\D/g, "");
      if (digits.startsWith("234")) digits = `0${digits.slice(3)}`;
      expect(OFFICIAL_DIRECTORY_NUMBERS.has(digits), e.institution).toBe(true);
    }
  });
});

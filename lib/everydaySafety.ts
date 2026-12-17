/**
 * Everyday User Digital Safety, Defanged WhatsApp Sharing & Emergency Kill-Switch Directory (`lib/everydaySafety.ts`):
 * - Every USSD code records `checkedAgainstOfficialPageAt` (date checked against published web pages)
 *   and `bankConfirmationNote` ("Confirm directly with bank / product team before emergency reliance")
 *   rather than claiming live out-of-band carrier verification.
 * - Includes `buildDefangedWhatsAppWarning` for safe community sharing: defangs URLs/domains
 *   (`hxxps://`, `[.]`), strips all victim PII/phone/account numbers, uses neutral
 *   `"reported as suspicious"` wording, and restricts sharing to high-confidence verdicts (`>= 80%`).
 */

import { HARDENING_PLATFORM_OPTIONS } from "@/lib/socialHardeningGuides";

export const USSD_DIRECTORY_CHECKED_DATE = "2026-11-30";
export const USSD_DIRECTORY_LAST_REVIEWED_HUMAN = "30 Nov 2026";
export const USSD_DIRECTORY_NEXT_REVIEW_DUE = "2026-12-30";
export const USSD_DIRECTORY_NEXT_REVIEW_HUMAN = "30 Dec 2026";

/**
 * True once the directory's review date has passed (docs/LAUNCH_PLAN.md item 33). The page then
 * warns that numbers may be out of date, and __tests__/phase5Quality.test.ts fails CI until someone
 * re-checks every entry and moves USSD_DIRECTORY_NEXT_REVIEW_DUE forward.
 */
export function isDirectoryReviewOverdue(now: Date = new Date()): boolean {
  return now.getTime() > Date.parse(`${USSD_DIRECTORY_NEXT_REVIEW_DUE}T23:59:59Z`);
}

export const BANK_FREEZE_GUIDE_INTRO =
  "KòbòGuard cannot freeze your account itself. Use your bank's official app or the 24-hour number printed on the back of your debit card (contacts below are copied from each institution's site for offline reference only).";

export const HOW_TO_UNDO_BANK_FREEZE_DETAIL =
  "Unfreezing usually requires visiting a bank branch with your valid ID and BVN, or completing video verification in your official bank app. Only freeze if you shared your PIN/OTP, lost your phone or SIM, or noticed an unauthorised debit.";

/**
 * Set ONLY when a dial test is actually recorded in `evidence/` (number, carrier, date, who, result).
 * No such record exists yet (see evidence/round9/KOBOGUARD_DOSSIER_ROUND9.md), so this is null and
 * no entry may claim "dial-tested". Enforced by __tests__/directory.test.ts.
 */
export const CARRIER_DIAL_TESTS_VERIFIED_AT: string | null = null;

export const HELPLINE_STATIC_DISCLAIMER =
  "Directory notice: Every phone number, 0700 line, WhatsApp line, email, and USSD code below is copied from each institution's official website (checked 30 Nov 2026). KòbòGuard has not dial-tested these numbers and contacts are NOT checked in real time. Always cross-check against the 24-hour number printed on the back of your debit card.";

/**
 * Audit record of bank/fintech lines withheld from the directory pending a recorded dial test.
 * Empty: lines are shown, but labelled "From official website" (not "dial-tested") until a
 * dial test is recorded in `evidence/`.
 */
export const HELD_PENDING_DIAL_TEST_NUMBERS: ReadonlyArray<{
  institution: string;
  heldValue: string;
  reason: string;
}> = [];

export interface BankSourceLink {
  label: string;
  url: string;
  suffix?: string;
}

export interface VerifiedUssdOption {
  code: string;
  note?: string;
}

export interface BankContactLine {
  label: string;
  value: string;
}

export interface BankKillSwitch {
  institution: string;
  category: "Bank" | "Fintech" | "Telecom";
  badgeLabel?: string;
  sourceLinks?: BankSourceLink[];
  ussdCode: string | null;
  dialPayload: string | null;
  verifiedUssdLabel?: string;
  verifiedUssdDisplay?: string;
  verifiedUssdOptions?: VerifiedUssdOption[];
  inAppFreezeLabel?: string;
  inAppFreezeRoute?: string;
  scopeNote?: string;
  officialHelpline: string | null;
  contactLines?: BankContactLine[];
  retrievedAt: string;
  checkedAgainstOfficialPageAt: string;
  /** @deprecated Kept for backwards compatibility; prefer `retrievedAt` */
  lastVerifiedAt: string;
  officialSourceUrl: string;
  savedSnapshotPath: string | null;
  snapshotSha256: string | null;
  verbatimSourceQuote: string | null;
  verifiedFromSavedSnapshot: boolean;
  confirmedByPerson: string | null;
  humanConfirmationStatus: "confirm_with_bank_before_reliance" | "confirmed_standard_mmi";
  instructions: string;
}

export const DUAL_SIM_CALL_FORWARDING_WARNING =
  "Using two SIMs? First check Phone Settings → SIM Manager (or WhatsApp → Settings → Account) to confirm which SIM number is linked to your bank and WhatsApp, then dial ##002# on that exact SIM.";

export const DUAL_SIM_CALL_FORWARDING_WARNING_BY_LANG = {
  English: DUAL_SIM_CALL_FORWARDING_WARNING,
  Pidgin:
    "You get two SIMs? First check Phone Settings → SIM Manager (or WhatsApp → Settings → Account) confirm which SIM number link to your bank and WhatsApp, den dial ##002# on top dat exact SIM.",
} as const;

export const CALL_FORWARDING_SCOPE_LIMIT_BY_LANG = {
  English:
    "This clears call forwarding. It does not stop a SIM swap or SMS OTP theft. If your network signal drops for no reason, call your mobile operator at once from another phone.",
  Pidgin:
    "Dis code dey clear call forwarding only. E no dey stop SIM swap. If your network bar quench for no reason, borrow another phone call your network operator at once.",
} as const;

/**
 * The first dialable phone number in an entry's `officialHelpline` (10+ digits; short codes like
 * NCC's `300` and vanity names like `0700-FIRSTCONTACT` are skipped). Used for the directory's
 * single tap-to-call button, so a panicking user doesn't have to retype a number.
 */
export function getPrimaryDialNumber(
  entry: Pick<BankKillSwitch, "officialHelpline">
): { display: string; tel: string } | null {
  const candidates = (entry.officialHelpline ?? "").match(/\+?\d[\d\s-]{8,17}\d/g) ?? [];
  for (const raw of candidates) {
    const display = raw.trim();
    const digits = display.replace(/\D/g, "");
    const nationalLength = digits.startsWith("234") ? digits.length - 2 : digits.length;
    if (nationalLength < 10 || nationalLength > 14) continue;
    return { display, tel: display.startsWith("+") ? `+${digits}` : digits };
  }
  return null;
}

export function buildSafeTelHref(ussdOrPhone: string): string {
  // Encode `#` as `%23` and `*` cleanly so both iOS Safari and Android dialers preserve MMI prefixes
  const clean = ussdOrPhone.trim().replace(/\s+/g, "");
  return `tel:${clean.replace(/#/g, "%23")}`;
}

/**
 * Middle-truncates long or obfuscated URLs (e.g. hosts padded with repeated 'o' characters)
 * so they never overflow or fill a 360px mobile card unreadably, while preserving both the
 * scheme/opening host prefix and the true registrable domain / path suffix.
 */
export function truncateUrlMiddle(
  rawUrl: string,
  maxChars = 54
): { truncated: string; wasTruncated: boolean } {
  const clean = (rawUrl ?? "").trim();
  if (clean.length <= maxChars) {
    return { truncated: clean, wasTruncated: false };
  }
  const headLen = Math.max(18, Math.ceil((maxChars - 1) * 0.54));
  const tailLen = Math.max(14, maxChars - 1 - headLen);
  return {
    truncated: `${clean.slice(0, headLen)}…${clean.slice(clean.length - tailLen)}`,
    wasTruncated: true,
  };
}

const CANNED_MULTI_PLATFORM_PROMPTS = new Set([
  "show me how to secure my facebook, instagram, tiktok, and x accounts.",
  "my instagram, x, linkedin, or email keeps getting hacked even after changing my password and turning on 2fa.",
  "my tiktok, snapchat, x, or linkedin account was hacked and i need to recover it.",
  "i want to secure my account and protect my whatsapp, telegram, and sim card.",
]);

export function extractPlatformPortsFromText(raw?: string | null): string[] {
  if (!raw) return [];
  const s = raw.trim();
  if (!s || CANNED_MULTI_PLATFORM_PROMPTS.has(s.toLowerCase())) return [];

  // Strip email addresses (e.g. scammer@gmail.com) so sender domains in phishing checks never count as the user's own account
  const withoutEmails = s.replace(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}/g, " ");

  const found: string[] = [];
  if (/\b(?:instagram|\big\b)\b/i.test(withoutEmails)) found.push("Instagram");
  if (/\bthreads\b/i.test(withoutEmails)) found.push("Threads");
  if (/\b(?:facebook|\bfb\b)\b/i.test(withoutEmails)) found.push("Facebook");
  if (/\blinkedin\b/i.test(withoutEmails)) found.push("LinkedIn");
  if (
    /^x$/i.test(withoutEmails.trim()) ||
    /\b(?:x\s*\(twitter\)|twitter|x\.com|\bmy\s+x\b|\bx\s+account\b|\bon\s+x\b(?![\s-]*ray)|tweets?)\b/i.test(
      withoutEmails
    )
  ) {
    found.push("X");
  }
  if (/\btiktok\b/i.test(withoutEmails)) found.push("TikTok");
  if (/\bsnapchat\b/i.test(withoutEmails)) found.push("Snapchat");
  if (/\byoutube\b/i.test(withoutEmails)) found.push("YouTube");
  if (/\bgmail\b/i.test(withoutEmails)) found.push("Gmail");
  if (/\boutlook\b/i.test(withoutEmails)) found.push("Outlook");
  if (/\bwhatsapp\b/i.test(withoutEmails)) found.push("WhatsApp");
  if (/\btelegram\b/i.test(withoutEmails)) found.push("Telegram");

  return found;
}

export function extractPlatformContext(raw?: string | null): string | null {
  const found = extractPlatformPortsFromText(raw);
  if (found.length === 0) return null;
  if (found.length === 1) return found[0];
  if (found.length <= 3) {
    return `${found.slice(0, -1).join(", ")} and ${found[found.length - 1]}`;
  }
  return `${found.slice(0, 3).join(", ")} and others`;
}

/**
 * Follow-up chips send a short canned sentence ("Yes, I clicked the link"). Once the user has
 * named a platform, prefix it so the next answer stays about that platform and does not drift
 * to unrelated apps. Prompts that already name a platform, or that match an exact offline-guide
 * trigger, are left untouched. Only validated platform names are accepted (never raw user text).
 */
export function withPlatformContext(prompt: string, platform?: string | null): string {
  const parts = extractPlatformPortsFromText(platform);
  if (parts.length === 0) return prompt;
  if (extractPlatformContext(prompt)) return prompt;
  if (/^I want to secure my account and protect my WhatsApp, Telegram, and SIM card\.?$/i.test(prompt)) {
    return prompt;
  }
  const label = extractPlatformContext(platform)!;
  const noun = parts.length > 1 ? "accounts" : "account";
  return `(About my ${label} ${noun}) ${prompt}`;
}

export function getContextualFollowUpChoices(params: {
  question?: string;
  mode: "PHISHING_TRIAGE" | "ACCOUNT_HIJACK_RESCUE" | "ACCOUNT_HARDENING";
  lang: "English" | "Pidgin";
  isEmailCase?: boolean;
  platformContext?: string | null;
}): Array<{ label: string; prompt: string }> {
  const q = (params.question ?? "").toLowerCase();
  const { mode, lang, isEmailCase } = params;
  // Strictly extract known platform names only (no raw-text fallback) and skip on email header checks
  const platformList = isEmailCase ? [] : extractPlatformPortsFromText(params.platformContext);
  const namedPlatform = platformList.length > 0 ? extractPlatformContext(params.platformContext) : null;
  const isPluralPlat = platformList.length > 1;
  const acctNoun = isPluralPlat ? "accounts" : "account";

  if (/what message|which message|examine|paste/.test(q)) {
    return [
      {
        label: "Check a sample fake POS alert",
        prompt:
          "Acct: 012****891 Amt: NGN 150,000.00 CR Desc: NIP/OPAY/MUSA Avail Bal: NGN 42,500.00. Abeg I mistakenly sent N150k instead of N15k to your POS, please refund N135,000 sharp-sharp!",
      },
      {
        label: "Check a sample *21* call code SMS",
        prompt:
          "GTB-ALERT: A reversal of NGN 85,000.00 has been initiated on your POS account. Dial *21*08091234567# within 10 mins to cancel.",
      },
    ];
  }

  if (/pay into this account|pay inside this account/.test(q)) {
    if (lang === "Pidgin") {
      return [
        { label: "No, I just dey check the number", prompt: "I want to secure my account and protect my WhatsApp, Telegram, and SIM card." },
        { label: "Yes, for normal market or transfer", prompt: "Someone asked me to pay into this account for goods or a transfer. How do I verify safely?" },
        { label: "Yes, dem ask for fee or refund", prompt: "Someone asked me to pay a processing fee or refund money into this account." },
      ];
    }
    return [
      { label: "No, I am just checking the number", prompt: "I want to secure my account and protect my WhatsApp, Telegram, and SIM card." },
      { label: "Yes, for a purchase or transfer", prompt: "Someone asked me to pay into this account for goods or a transfer. How do I verify safely?" },
      { label: "Yes, they asked for a fee or refund", prompt: "Someone asked me to pay a processing fee or refund money into this account." },
    ];
  }

  if (/would you like|make we run|60-second|safety check/.test(q)) {
    if (lang === "Pidgin") {
      return [
        { label: "Yes, show me the 4 safety steps", prompt: "I want to secure my account and protect my WhatsApp, Telegram, and SIM card." },
        { label: "Lock my WhatsApp PIN", prompt: "Show me how to lock my WhatsApp 6-digit PIN and linked devices." },
        { label: "Lock my Telegram password", prompt: "Show me how to set my Telegram Two-Step password and recovery email." },
      ];
    }
    return [
      { label: "Yes, show me the 4 safety steps", prompt: "I want to secure my account and protect my WhatsApp, Telegram, and SIM card." },
      { label: "Protect my WhatsApp", prompt: "Show me how to turn on WhatsApp Two-Step PIN and check Linked Devices." },
      { label: "Protect my Telegram", prompt: "Show me how to set a Telegram Two-Step password and recovery email." },
    ];
  }

  if (/unfamiliar browser or phone under linked devices|strange browser or phone for linked devices/.test(q)) {
    if (lang === "Pidgin") {
      return [
        {
          label: "Yes, I see strange device and log am out",
          prompt: "I found an unknown device under WhatsApp Linked Devices and logged it out. What else should I lock?",
        },
        {
          label: "No device dey there, how else person fit read am?",
          prompt: "No extra device was listed under Linked Devices, could someone read my messages another way?",
        },
        {
          label: "Dem don lock me comot for my WhatsApp",
          prompt: "My account may have been taken over on WhatsApp or Telegram. Show me the recovery steps right now.",
        },
      ];
    }
    return [
      {
        label: "Yes, I logged out an unknown device",
        prompt: "I found an unknown device under WhatsApp Linked Devices and logged it out. What else should I lock?",
      },
      {
        label: "No extra device was listed there",
        prompt: "No extra device was listed under Linked Devices, could someone read my messages another way?",
      },
      {
        label: "I am locked out of my WhatsApp",
        prompt: "My account may have been taken over on WhatsApp or Telegram. Show me the recovery steps right now.",
      },
    ];
  }

  if (mode === "ACCOUNT_HARDENING" || /which app|secure next|check next/.test(q)) {
    return HARDENING_PLATFORM_OPTIONS.filter((opt) => opt.id !== "overview").map((opt) => ({
      label: lang === "Pidgin" ? opt.labelPidgin : opt.labelEn,
      prompt: opt.prompt,
    }));
  }

  if (/sms code arrive/.test(q)) {
    if (lang === "Pidgin") {
      return [
        { label: "Yes, SMS code entered my phone", prompt: "Yes, the SMS reset code arrived on my SIM." },
        { label: "No, SMS code did not arrive", prompt: "No, the SMS reset code did not arrive on my phone." },
        { label: "My SIM lost network signal", prompt: "My SIM card suddenly has no network signal at all." },
      ];
    }
    return [
      { label: "Yes, the SMS code arrived", prompt: "Yes, the SMS reset code arrived on my SIM." },
      { label: "No, the SMS code has not arrived", prompt: "No, the SMS reset code did not arrive on my phone." },
      { label: "My SIM has lost network signal", prompt: "My SIM card suddenly lost mobile network signal." },
    ];
  }

  if (/receive normal phone calls/.test(q)) {
    if (lang === "Pidgin") {
      return [
        { label: "Yes, calls and SMS still dey enter", prompt: "Yes, my SIM still receives normal phone calls and SMS." },
        { label: "No, my SIM network don quench", prompt: "My SIM card suddenly has no network signal at all." },
        { label: "My bank app fit dey risk too", prompt: "Someone may also have access to my bank account or OTPs." },
      ];
    }
    return [
      { label: "Yes, calls and texts still arrive", prompt: "Yes, my SIM still receives normal phone calls and SMS." },
      { label: "No, my SIM has lost network signal", prompt: "My SIM card suddenly lost mobile network signal." },
      { label: "My bank app may be affected too", prompt: "I am worried my bank account or OTPs were exposed too." },
    ];
  }

  if (/recent transactions|unfamiliar debit|downloaded file/.test(q)) {
    if (lang === "Pidgin") {
      return [
        { label: "No, my balance still complete", prompt: "No unfamiliar debit occurred; I want to secure my accounts next." },
        { label: "Yes, money comot for my bank", prompt: "Yes, I already shared my PIN, password, or 6-digit OTP, wetin make I do now?" },
      ];
    }
    return [
      { label: "No, my bank balance is intact", prompt: "I want to secure my account and protect my WhatsApp, Telegram, and SIM card." },
      { label: "Yes, I noticed an unfamiliar debit", prompt: "I am worried my bank account or OTPs were exposed too." },
    ];
  }

  if (/laptop browser|connected apps|strange connected apps/.test(q)) {
    const laptopAcct = namedPlatform ? `my ${namedPlatform} ${acctNoun}` : "my Instagram or LinkedIn";
    const deleteLead = namedPlatform
      ? `My ${namedPlatform} ${isPluralPlat ? "accounts keep" : "account keeps"}`
      : "My X or social media account keeps";
    const alreadyHasEmail = platformList.some((p) => p === "Gmail" || p === "Outlook");
    const multiScopeSummary =
      platformList.length === 0
        ? null
        : alreadyHasEmail
        ? `${platformList.join(", ")} and other accounts`
        : `${platformList.slice(0, 3).join(", ")} and Email`;
    const multiPrompt = namedPlatform
      ? `My ${multiScopeSummary} were hacked despite MFA and password changes. How do I secure my email and browser?`
      : "Both my LinkedIn and Instagram were hacked despite MFA and password changes. How do I secure my email and browser?";
    if (lang === "Pidgin") {
      return [
        {
          label: "I use my laptop browser change password",
          prompt: `I changed my passwords on my laptop browser and ${laptopAcct} still got hacked even with Authenticator 2FA.`,
        },
        {
          label: "My posts or tweets dey delete by themselves",
          prompt: `${deleteLead} getting hacked and tweets or posts get deleted even after resetting my password and 2FA.`,
        },
        {
          label: multiScopeSummary
            ? `More than one account (${multiScopeSummary}) get problem`
            : "More than one account don get problem",
          prompt: multiPrompt,
        },
      ];
    }
    return [
      {
        label: "I used my laptop browser to reset passwords",
        prompt: `I changed my passwords on my laptop browser and ${laptopAcct} still got hacked even with Authenticator 2FA.`,
      },
      {
        label: "Posts or tweets keep getting deleted",
        prompt: `${deleteLead} getting hacked and tweets or posts get deleted even after resetting my password and 2FA.`,
      },
      {
        label: multiScopeSummary
          ? `More than one account (${multiScopeSummary}) was hit`
          : "More than one account (IG, LinkedIn, Email) was hit",
        prompt: multiPrompt,
      },
    ];
  }

  if (/still open the account|still fit open the account/.test(q)) {
    const lockedTarget = namedPlatform ? `${namedPlatform} ${acctNoun}` : "social media account";
    const hardenPrompt = namedPlatform
      ? `Show me how to secure my ${namedPlatform} ${acctNoun}.`
      : "Show me how to secure my Facebook, Instagram, TikTok, and X accounts.";
    const repeatPrompt = namedPlatform
      ? `My ${namedPlatform} ${isPluralPlat ? "accounts keep" : "account keeps"} getting hacked even after changing my password and turning on 2FA.`
      : "My Instagram, X, LinkedIn, or Email keeps getting hacked even after changing my password and turning on 2FA.";
    if (lang === "Pidgin") {
      return [
        {
          label: "Dem don lock me comot and change my email",
          prompt: `The attacker locked me out of my ${lockedTarget} and changed my email and phone number.`,
        },
        {
          label: "I still fit open am right now",
          prompt: hardenPrompt,
        },
        {
          label: "E still dey hack even with 2FA",
          prompt: repeatPrompt,
        },
      ];
    }
    return [
      {
        label: "The attacker locked me out and changed my email",
        prompt: `The attacker locked me out of my ${lockedTarget} and changed my email and phone number.`,
      },
      {
        label: "I can still open the account right now",
        prompt: hardenPrompt,
      },
      {
        label: "It keeps getting hacked even with 2FA",
        prompt: repeatPrompt,
      },
    ];
  }

  if (mode === "ACCOUNT_HIJACK_RESCUE" || /which account|locked out/.test(q)) {
    const repeat2faPrompt = namedPlatform
      ? `My ${namedPlatform} ${isPluralPlat ? "accounts keep" : "account keeps"} getting hacked even after changing my password and turning on 2FA.`
      : "My Instagram, X, LinkedIn, or Email keeps getting hacked even after changing my password and turning on 2FA.";
    const bankPromptEn = namedPlatform
      ? `My ${namedPlatform} ${isPluralPlat ? "accounts were" : "account was"} affected and I am worried my bank account or OTPs were exposed too.`
      : "I am worried my bank account or OTPs were exposed too.";
    const bankPromptPcm = namedPlatform
      ? `My ${namedPlatform} ${acctNoun} get problem and someone may also have access to my bank account or OTPs.`
      : "Someone may also have access to my bank account or OTPs.";
    if (lang === "Pidgin") {
      return [
        ...(namedPlatform
          ? [
              {
                label: `Dem lock me comot for ${namedPlatform}`,
                prompt: `My ${namedPlatform} ${isPluralPlat ? "accounts were" : "account was"} hacked and I am locked out right now.`,
              },
            ]
          : []),
        { label: "My WhatsApp account", prompt: "I am locked out of my WhatsApp account right now." },
        { label: "My Telegram account", prompt: "I am locked out of my Telegram account right now." },
        {
          label: "Facebook or Instagram",
          prompt: "My Facebook or Instagram account was hacked and I need to recover it.",
        },
        {
          label: "TikTok, Snapchat, X or LinkedIn",
          prompt: "My TikTok, Snapchat, X, or LinkedIn account was hacked and I need to recover it.",
        },
        {
          label: "Hacked even with 2FA / password reset",
          prompt: repeat2faPrompt,
        },
        { label: "My bank app too", prompt: bankPromptPcm },
      ];
    }
    return [
      ...(namedPlatform
        ? [
            {
              label: `Locked out of my ${namedPlatform} ${acctNoun}`,
              prompt: `My ${namedPlatform} ${isPluralPlat ? "accounts were" : "account was"} hacked and I am locked out right now.`,
            },
          ]
        : []),
      { label: "My WhatsApp account", prompt: "Yes, I am currently locked out of my WhatsApp account." },
      { label: "My Telegram account", prompt: "Yes, I am currently locked out of my Telegram account." },
      {
        label: "Facebook or Instagram",
        prompt: "My Facebook or Instagram account was hacked and I need to recover it.",
      },
      {
        label: "TikTok, Snapchat, X or LinkedIn",
        prompt: "My TikTok, Snapchat, X, or LinkedIn account was hacked and I need to recover it.",
      },
      {
        label: "Hacked even with 2FA / password reset",
        prompt: repeat2faPrompt,
      },
      { label: "My bank app too", prompt: bankPromptEn },
    ];
  }

  // Email-specific follow-up choices (NEVER list "*21* code" on an email check!)
  if (isEmailCase) {
    if (lang === "Pidgin") {
      return [
        { label: "No, I never reply, press link or open file", prompt: "No, I have not replied, clicked any link, or opened any attachment in the email." },
        { label: "Yes, I pressed a link inside the email", prompt: "I clicked a link in the email, but I did not enter my password or PIN." },
        { label: "Yes, I opened an attachment or put password", prompt: "Yes, I opened an attachment or entered my password, wetin make I do now?" },
        { label: "Yes, I don already send bank transfer", prompt: "Yes, I already sent a bank transfer after reading this email." },
      ];
    }
    return [
      { label: "No, I did not reply, click or open attachments", prompt: "No, I have not replied, clicked any link, or opened any attachment in the email." },
      { label: "Yes, I clicked a link in the email", prompt: "I clicked a link in the email, but I did not enter my password or PIN." },
      { label: "Yes, I opened an attachment or entered my password", prompt: "Yes, I opened an attachment or entered my password, what should I do immediately?" },
      { label: "Yes, I already sent a bank transfer", prompt: "Yes, I already sent a bank transfer after reading this email." },
    ];
  }

  if (lang === "Pidgin") {
    return [
      { label: "No, I never press am or share code", prompt: "No, I have not clicked the link, dialled any code, or shared my PIN/OTP." },
      { label: "Yes, I shared my PIN or OTP", prompt: "Yes, I already shared my PIN, password, or 6-digit OTP, wetin make I do now?" },
      { label: "Yes, I dialled a *21* code", prompt: "Yes, I dialled the *21* code on my phone, how I go clear am?" },
      { label: "Yes, I clicked the link only", prompt: "I clicked the link but did not enter my PIN or OTP." },
    ];
  }
  return [
    { label: "No, I have not clicked or shared anything", prompt: "No, I have not clicked the link, dialled any code, or shared my PIN or OTP." },
    { label: "Yes, I shared a PIN, OTP or password", prompt: "Yes, I already shared my PIN, password, or 6-digit OTP, what should I do immediately?" },
    { label: "Yes, I dialled a *21* code", prompt: "Yes, I already dialled a *21* code on my SIM." },
    { label: "Yes, I clicked the link only", prompt: "I clicked the link, but I did not enter my PIN, card details, or OTP." },
  ];
}

/**
 * Builds a privacy-safe, defanged WhatsApp warning message ONLY for high-confidence scam/hijack
 * verdicts (`>= 80%`). Never includes victim names, phone numbers, BVN/NIN, or bank account numbers,
 * defangs all URLs/domains (`hxxps://`, `[.]`), and uses non-defamatory `"reported as suspicious"` wording.
 */
export function buildDefangedWhatsAppWarning(params: {
  verdict: string;
  confidenceScore: number;
  tacticTag: string;
  urls?: string[];
  impersonatedBrand?: string | null;
}): string | null {
  if (
    (params.verdict !== "SCAM_DETECTED" && params.verdict !== "ACTIVE_HIJACK") ||
    params.confidenceScore < 80
  ) {
    return null;
  }

  const defangUrl = (raw: string): string => {
    try {
      const u = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`);
      // Strip query/path tokens that could carry recipient identifiers/phones!
      return `hxxps://${u.hostname.toLowerCase().replace(/\./g, "[.]")}`;
    } catch {
      return raw
        .replace(/^https:\/\//i, "hxxps://")
        .replace(/^http:\/\//i, "hxxp://")
        .split(/[?#\s]/)[0]
        .replace(/\./g, "[.]")
        .slice(0, 80);
    }
  };

  const sampleHost = params.urls?.[0] ? defangUrl(params.urls[0]) : null;
  const brandNote = params.impersonatedBrand
    ? ` impersonating ${params.impersonatedBrand}`
    : "";

  return [
    `Security Heads-Up (KòbòGuard Safety Check):`,
    `A message${brandNote} (${params.tacticTag}) has been reported as suspicious.`,
    sampleHost ? `Defanged link indicator (do NOT open): ${sampleHost}` : null,
    `Safety reminder: Never share 6-digit OTPs/PINs, dial ##002# on your bank/WhatsApp SIM if asked to dial *21* codes, and confirm all alerts inside your official bank app.`,
  ]
    .filter(Boolean)
    .join("\n");
}

export type VerifiedShareablePattern =
  | "POS_FAKE_ALERT_REFUND"
  | "CALL_FORWARD_21_CODE"
  | "BVN_NIN_PHISHING"
  | "MESSAGING_OTP_TAKEOVER"
  | "BEC_PAYMENT_DIVERSION";

/**
 * Classifies whether a high-confidence verdict matches a verified, repeatable scam pattern
 * eligible for community pattern-only sharing (never arbitrary unverified verdicts!).
 */
export function detectVerifiedShareablePattern(params: {
  verdict: string;
  mode: string;
  confidenceScore: number;
  tacticTag: string;
  ussdTargets?: string[];
  hasEmailSpoofOrReplyToMismatch?: boolean;
  evidenceText?: string;
}): VerifiedShareablePattern | null {
  // Share is gated STRICTLY on SCAM_DETECTED with a verified repeatable scam pattern
  // (never on ACCOUNT_HIJACK_RESCUE takeover verdicts, SUSPICIOUS, NO_RED_FLAGS, or GUIDANCE).
  if (
    params.verdict !== "SCAM_DETECTED" ||
    params.mode === "ACCOUNT_HIJACK_RESCUE" ||
    params.confidenceScore < 85
  ) {
    return null;
  }
  const combined = `${params.tacticTag} ${params.evidenceText ?? ""}`.toLowerCase();

  if ((params.ussdTargets?.length ?? 0) > 0 || /\*21\*|\*67\*|\*61\*|\*62\*|call[- ]?forward/.test(combined)) {
    return "CALL_FORWARD_21_CODE";
  }
  if (/6-digit|registration\s+code|verification\s+code/.test(combined) && /whatsapp|telegram/.test(combined)) {
    return "MESSAGING_OTP_TAKEOVER";
  }
  if (params.hasEmailSpoofOrReplyToMismatch || /business email|invoice|reply-to|supplier|wire/.test(combined)) {
    return "BEC_PAYMENT_DIVERSION";
  }
  if (/fake.*alert|fake.*receipt|overpay|refund|reversal|avail\s*bal|pos/.test(combined)) {
    return "POS_FAKE_ALERT_REFUND";
  }
  if (/bvn|nin|kyc|account.*suspend|account.*block|typosquat|phish/.test(combined)) {
    return "BVN_NIN_PHISHING";
  }
  return null;
}

/**
 * Builds a plain, UNBRANDED, pattern-only community safety message in the user's selected language:
 * 1. Never names KòbòGuard or any bank header so scammers cannot imitate a branded warning card.
 * 2. Never repeats phone numbers, account numbers, URLs, domains, or victim details.
 * 3. Always includes the closing rule: "Always confirm a credit in your bank app before you release goods or refund money."
 */
export function buildUnbrandedPatternShareWarning(params: {
  pattern: VerifiedShareablePattern;
  language: "English" | "Pidgin";
}): string {
  const templates: Record<
    VerifiedShareablePattern,
    Record<"English" | "Pidgin", string>
  > = {
    POS_FAKE_ALERT_REFUND: {
      English:
        "Community safety reminder: A fake transfer-alert trick is circulating where a buyer sends an edited SMS or receipt, claims they overpaid by mistake, and pressures you to refund the difference quickly. Never rely on SMS or screenshots. Always confirm a credit in your bank app before you release goods or refund money.",
      Pidgin:
        "Community safety reminder: Fake transfer-alert format dey move round where customer go show edited SMS or receipt, claim say dem mistakenly send pass di money, come rush you make you refund balance sharp-sharp. No trust SMS or screenshot alone. Always confirm a credit in your bank app before you release goods or refund money.",
    },
    CALL_FORWARD_21_CODE: {
      English:
        "Community safety reminder: Callers posing as bank or telecom staff are asking people to dial codes starting with *21* to 'stop a debit' or 'fix network issues'. Dialling *21* forwards your calls and voice codes to another line. If you ever dialled it, dial ##002# on that SIM to clear call forwarding. Always confirm a credit in your bank app before you release goods or refund money.",
      Pidgin:
        "Community safety reminder: People wey pretend like bank or network customer care dey tell person make e dial *21* code to 'stop debit'. Dat *21* code dey divert your phone calls and voice OTP go another number. If you don press am, dial ##002# on top dat SIM sharp-sharp. Always confirm a credit in your bank app before you release goods or refund money.",
    },
    BVN_NIN_PHISHING: {
      English:
        "Community safety reminder: Messages claiming your BVN, NIN, or bank account will be blocked unless you click a link and enter your PIN or 6-digit OTP are scams. No genuine bank asks for your PIN or OTP through a web link. Always confirm a credit in your bank app before you release goods or refund money.",
      Pidgin:
        "Community safety reminder: Any SMS or message wey talk say your BVN, NIN, or bank account go block if you no press link put your PIN or 6-digit OTP na scam. Real bank no dey ask for PIN or OTP inside link. Always confirm a credit in your bank app before you release goods or refund money.",
    },
    MESSAGING_OTP_TAKEOVER: {
      English:
        "Community safety reminder: Scammers are taking over WhatsApp and Telegram accounts by asking for the 6-digit SMS registration code (often pretending to be a group admin), then messaging contacts for urgent money. Never share 6-digit SMS codes, and call any friend directly before sending money. Always confirm a credit in your bank app before you release goods or refund money.",
      Pidgin:
        "Community safety reminder: Scammers dey collect people WhatsApp and Telegram account by asking for di 6-digit SMS code (dem fit pretend like church or estate admin), den use di account beg contacts for urgent money. No give anybody 6-digit SMS code, and call your friend hear im voice before you send money. Always confirm a credit in your bank app before you release goods or refund money.",
    },
    BEC_PAYMENT_DIVERSION: {
      English:
        "Community safety reminder: Emails claiming a supplier, landlord, or director has urgently changed bank accounts and cannot take phone calls are a common payment-diversion scam. Verify any bank-account change by calling the person on a known phone number you already had on file. Always confirm a credit in your bank app before you release goods or refund money.",
      Pidgin:
        "Community safety reminder: Email wey talk say supplier or oga don change bank account sharp-sharp and no fit pick call na payment-diversion scam. Call di person with di old phone number wey you sabi before you wire any money. Always confirm a credit in your bank app before you release goods or refund money.",
    },
  };

  const text = templates[params.pattern][params.language] ?? templates[params.pattern].English;
  // Defensive invariant: strip any accidental URL, email, or 10/11-digit number
  return text
    .replace(/https?:\/\/\S+/gi, "")
    .replace(/\b\d{10,11}\b/g, "")
    .trim();
}

export const OFFICIAL_EMERGENCY_KILL_SWITCHES: BankKillSwitch[] = [
  {
    institution: "Cancel Call Forwarding (All Networks)",
    category: "Telecom",
    badgeLabel: "Standard code, works on every network",
    ussdCode: "##002#",
    dialPayload: "##002#",
    verifiedUssdLabel: "Dial",
    verifiedUssdDisplay: "##002#",
    verifiedUssdOptions: [{ code: "##002#" }],
    inAppFreezeLabel: "Phone settings route",
    inAppFreezeRoute: "Phone Settings -> Calls -> Call Forwarding -> Disable all",
    scopeNote: "This clears call forwarding only. It does not stop an operator SIM swap.",
    officialHelpline: null,
    retrievedAt: "2026-11-30",
    checkedAgainstOfficialPageAt: "2026-11-30",
    lastVerifiedAt: "2026-11-30",
    officialSourceUrl:
      "https://www.etsi.org/deliver/etsi_ts/122000_122099/122030/17.00.00_60/ts_122030v170000p.pdf",
    savedSnapshotPath: "evidence/round8/sources/etsi_3gpp_ts_22030.pdf",
    snapshotSha256: "8c0b09ee2f09b1a1b42fe9d45bca8fa12a63f5960a304cb14c55259ce673e98d",
    verbatimSourceQuote:
      "Clause 6.5.2: Erasure : ##SC*SI#; Annex B Table B.1 (22.082): CFU 21, CF Busy 67, CF No Reply 61, CF Not Reachable 62, all CF 002",
    verifiedFromSavedSnapshot: true,
    confirmedByPerson: "3GPP TS 22.030 V17.0.0 Standard mobile MMI (universal call-diversion erasure)",
    humanConfirmationStatus: "confirmed_standard_mmi",
    instructions:
      "Clears *21*, *67*, *61*, and *62* call diversions across mobile networks. (Using two SIMs? Check Phone Settings -> SIM Manager first to confirm which SIM is linked to your bank and WhatsApp, then dial on that exact SIM.)",
  },
  {
    institution: "MTN / Airtel / Glo / 9mobile (Bar Lost or Swapped SIM)",
    category: "Telecom",
    badgeLabel: "App route + NCC unified shortcode",
    ussdCode: null,
    dialPayload: null,
    inAppFreezeLabel: "In-app freeze route",
    inAppFreezeRoute: "MyMTN / MyAirtel / Glo Café / 9mobile App → SIM Management",
    officialHelpline: "300",
    contactLines: [
      {
        label: "Helpline",
        value:
          "Dial 300 (from a phone on the same network) • Also check the number printed on your SIM pack.",
      },
    ],
    retrievedAt: "2026-11-30",
    checkedAgainstOfficialPageAt: "2026-11-30",
    lastVerifiedAt: "2026-11-30",
    officialSourceUrl: "https://ncc.gov.ng/media-centre/press-releases",
    savedSnapshotPath: "evidence/round8/sources/ncc_harmonised_shortcodes.html",
    snapshotSha256: "f50f5d9434a0a824278ed6d9f4f847c7da9508ee6196e4d092f824340d6d4813",
    verbatimSourceQuote: null,
    verifiedFromSavedSnapshot: false,
    confirmedByPerson: null,
    humanConfirmationStatus: "confirm_with_bank_before_reliance",
    instructions:
      "If your network signal drops without reason, dial 300 from another phone on the same network at once to bar your SIM, or visit an official carrier shop with your NIN.",
  },
  {
    institution: "Moniepoint",
    category: "Fintech",
    badgeLabel: "From official website",
    sourceLinks: [
      { label: "support.moniepoint.com", url: "https://support.moniepoint.com" },
      { label: "moniepoint.com", url: "https://moniepoint.com" },
    ],
    ussdCode: null,
    dialPayload: null,
    verifiedUssdLabel: "USSD code (not confirmed by KòbòGuard, check with the bank before dialling)",
    verifiedUssdDisplay: "*5573*911#",
    inAppFreezeLabel: "In-app freeze route",
    inAppFreezeRoute: "Moniepoint App → Cards / Security → Freeze Card or Restrict Account",
    officialHelpline: "0201 888 9990 / 0201 330 7550",
    contactLines: [
      {
        label: "Phone",
        value: "0201 888 9990 / 0201 330 7550",
      },
      {
        label: "Email",
        value: "frauddesk@moniepoint.com (fraud & suspicious activity) / support@moniepoint.com",
      },
    ],
    retrievedAt: "2026-11-30",
    checkedAgainstOfficialPageAt: "2026-11-30",
    lastVerifiedAt: "2026-11-30",
    officialSourceUrl: "https://support.moniepoint.com",
    savedSnapshotPath: null,
    snapshotSha256: null,
    verbatimSourceQuote: null,
    verifiedFromSavedSnapshot: false,
    confirmedByPerson: null,
    humanConfirmationStatus: "confirm_with_bank_before_reliance",
    instructions:
      'Freeze your card or restrict your account inside the official Moniepoint app, or contact support using the number on the back of your card.',
  },
  {
    institution: "OPay",
    category: "Fintech",
    badgeLabel: "From official website",
    sourceLinks: [
      { label: "opayweb.com/contact-us", url: "https://opayweb.com/contact-us" },
      { label: "opayweb.com/security", url: "https://opayweb.com/security" },
    ],
    ussdCode: null,
    dialPayload: null,
    verifiedUssdLabel: "USSD code (not confirmed by KòbòGuard, check with the bank before dialling)",
    verifiedUssdDisplay: "*955*131# (lock account) or *955*132# (lock card)",
    inAppFreezeLabel: "In-app freeze route",
    inAppFreezeRoute: "OPay App → Me → Account Security → Emergency Lock",
    officialHelpline: "0700 888 8328 / 0201 8888328",
    contactLines: [
      {
        label: "Phone",
        value: "0700 888 8328 / 0201 8888328 (POS: 0700 8888 329 / 0201 8888329)",
      },
      {
        label: "WhatsApp",
        value: "+234 916 599 8936",
      },
    ],
    retrievedAt: "2026-11-30",
    checkedAgainstOfficialPageAt: "2026-11-30",
    lastVerifiedAt: "2026-11-30",
    officialSourceUrl: "https://opayweb.com/contact-us",
    savedSnapshotPath: "evidence/round8/sources/opay.html",
    snapshotSha256: "fa602200bc1fd127ecbb8906cd883f6896ceffef60f773d984a5faf65eca3e88",
    verbatimSourceQuote: "020 18888 328 (App & Card queries)",
    verifiedFromSavedSnapshot: true,
    confirmedByPerson: null,
    humanConfirmationStatus: "confirm_with_bank_before_reliance",
    instructions:
      "Use Emergency Lock inside the official OPay app, or contact OPay support (also cross-check the number on the back of your OPay card).",
  },
  {
    institution: "Wema Bank / ALAT",
    category: "Bank",
    badgeLabel: "From official website",
    sourceLinks: [
      { label: "wemabank.com/contact-us", url: "https://wemabank.com/contact-us" },
      { label: "alat.ng", url: "https://alat.ng" },
    ],
    ussdCode: null,
    dialPayload: null,
    verifiedUssdLabel: "USSD code (not confirmed by KòbòGuard, check with the bank before dialling)",
    verifiedUssdDisplay: "*945*911# (block account)",
    inAppFreezeLabel: "In-app freeze route",
    inAppFreezeRoute: "ALAT App → Security / Cards → Lock Card & Restrict Account",
    officialHelpline: "07000787753 / +234 803 900 3700 / 01 277 7700",
    contactLines: [
      {
        label: "Phone",
        value: "07000787753 (07000PURPLE) / +234 803 900 3700 / 01 277 7700 (lines 7700-7709)",
      },
      {
        label: "WhatsApp",
        value: "0904 441 1010",
      },
      {
        label: "Email",
        value: "purpleconnect@wemabank.com / help@alat.ng",
      },
    ],
    retrievedAt: "2026-11-30",
    checkedAgainstOfficialPageAt: "2026-11-30",
    lastVerifiedAt: "2026-11-30",
    officialSourceUrl: "https://wemabank.com/contact-us",
    savedSnapshotPath: "evidence/round8/sources/wemabank.html",
    snapshotSha256: "8c7cc6d65c058934f93d8142336a8756edb415fee2075b0cdc0419a66eb5c741",
    verbatimSourceQuote: null,
    verifiedFromSavedSnapshot: false,
    confirmedByPerson: null,
    humanConfirmationStatus: "confirm_with_bank_before_reliance",
    instructions:
      "Lock your card and account inside the official ALAT app, or contact Wema support (cross-check the number on the back of your debit card).",
  },
  {
    institution: "GTBank (GTCO)",
    category: "Bank",
    badgeLabel: "From official website",
    sourceLinks: [
      { label: "gtbank.com/help-centre/contact-us", url: "https://gtbank.com/help-centre/contact-us" },
    ],
    ussdCode: null,
    dialPayload: null,
    inAppFreezeLabel: "In-app freeze route",
    inAppFreezeRoute: "GTWorld App → Cards → Hotlist / Freeze Card",
    officialHelpline: "+234 700 4826 66328 / +234 201 448 0000 / +234 802 900 2900 / +234 803 900 3900",
    contactLines: [
      {
        label: "Phone. GTConnect",
        value: "+234 700 4826 66328 / +234 201 448 0000 / +234 802 900 2900 / +234 803 900 3900",
      },
      {
        label: "Email",
        value: "Web contact form on gtbank.com (also check the back of your GTBank debit card).",
      },
    ],
    retrievedAt: "2026-11-30",
    checkedAgainstOfficialPageAt: "2026-11-30",
    lastVerifiedAt: "2026-11-30",
    officialSourceUrl: "https://gtbank.com/help-centre/contact-us",
    savedSnapshotPath: "evidence/round8/sources/gtco.html",
    snapshotSha256: "d02032286070b4dd9d8fbd985a7bdca8af8edf52b89ff177db3bfcb2c8a9c43d",
    verbatimSourceQuote: null,
    verifiedFromSavedSnapshot: false,
    confirmedByPerson: null,
    humanConfirmationStatus: "confirm_with_bank_before_reliance",
    instructions:
      "Freeze your card or profile inside the official GTWorld app, or call GTConnect support.",
  },
  {
    institution: "Access Bank",
    category: "Bank",
    badgeLabel: "From official website",
    sourceLinks: [
      {
        label: "accessbankplc.com/help/complaint-channels",
        url: "https://accessbankplc.com/help/complaint-channels",
      },
    ],
    ussdCode: null,
    dialPayload: null,
    inAppFreezeLabel: "In-app freeze route",
    inAppFreezeRoute: "AccessMore App → Cards / Security → Block Account or Card",
    officialHelpline: "0700 300 0000 / 0201 280 2500",
    contactLines: [
      {
        label: "Phone",
        value: "0700 300 0000 / 0201 280 2500",
      },
      {
        label: "WhatsApp Banking",
        value: "0909 090 1901",
      },
      {
        label: "Email",
        value: "contactcenter@accessbankplc.com",
      },
    ],
    retrievedAt: "2026-11-30",
    checkedAgainstOfficialPageAt: "2026-11-30",
    lastVerifiedAt: "2026-11-30",
    officialSourceUrl: "https://accessbankplc.com/help/complaint-channels",
    savedSnapshotPath: "evidence/round8/sources/accessbank.html",
    snapshotSha256: "a40a8565c8dc5e8faf331b2103338ebed5fff7a6e0d345adafbe73ab11208c69",
    verbatimSourceQuote: "02012802500. Contact Us 24/7",
    verifiedFromSavedSnapshot: true,
    confirmedByPerson: null,
    humanConfirmationStatus: "confirm_with_bank_before_reliance",
    instructions:
      "Freeze your card or account inside the official AccessMore app, or contact Access Bank support.",
  },
  {
    institution: "Zenith Bank",
    category: "Bank",
    badgeLabel: "From official website",
    sourceLinks: [
      {
        label: "ibank.zenithbank.com",
        url: "https://ibank.zenithbank.com",
        suffix: "(zenithbank.com)",
      },
    ],
    ussdCode: null,
    dialPayload: null,
    inAppFreezeLabel: "In-app freeze route",
    inAppFreezeRoute: "Zenith Mobile App → Cards / Settings → Deactivate USSD & Card",
    officialHelpline: "0700 936 4842265 / +234 201 278 7000 / 0911 987 7000",
    contactLines: [
      {
        label: "Phone. ZenithDirect 24hr",
        value: "0700 936 4842265 (0700ZENITHBANK) / +234 201 278 7000 / 0911 987 7000",
      },
      {
        label: "Email",
        value: "zenithdirect@zenithbank.com",
      },
    ],
    retrievedAt: "2026-11-30",
    checkedAgainstOfficialPageAt: "2026-11-30",
    lastVerifiedAt: "2026-11-30",
    officialSourceUrl: "https://ibank.zenithbank.com",
    savedSnapshotPath: "evidence/round8/sources/zenithbank.html",
    snapshotSha256: "04c317c886b323dbd09c00c2e5f9cdde625ff0dd2524f7894d73d519286e67cf",
    verbatimSourceQuote: null,
    verifiedFromSavedSnapshot: false,
    confirmedByPerson: null,
    humanConfirmationStatus: "confirm_with_bank_before_reliance",
    instructions:
      "Freeze your card and USSD channel inside the official Zenith Mobile app, or call ZenithDirect 24-hour support.",
  },
  {
    institution: "FirstBank",
    category: "Bank",
    badgeLabel: "From official website",
    sourceLinks: [
      { label: "firstbankgroup.com", url: "https://firstbankgroup.com" },
      { label: "complaints.firstbanknigeria.com", url: "https://complaints.firstbanknigeria.com" },
    ],
    ussdCode: null,
    dialPayload: null,
    inAppFreezeLabel: "In-app freeze route",
    inAppFreezeRoute: "FirstMobile App → Card Services → Block Card / Account",
    officialHelpline: "0201 448 5500 / +234 708 062 5000 / +234 807 019 4190 / 0201 227 8000",
    contactLines: [
      {
        label: "Phone. FirstContact",
        value:
          "0201 448 5500 / +234 708 062 5000 / +234 807 019 4190 / 0201 227 8000 (also advertised as 0700-FIRSTCONTACT)",
      },
      {
        label: "Email",
        value: "firstcontact@firstbanknigeria.com / firstcontactcomplaints@firstbanknigeria.com",
      },
    ],
    retrievedAt: "2026-11-30",
    checkedAgainstOfficialPageAt: "2026-11-30",
    lastVerifiedAt: "2026-11-30",
    officialSourceUrl: "https://firstbankgroup.com",
    savedSnapshotPath: null,
    snapshotSha256: null,
    verbatimSourceQuote: null,
    verifiedFromSavedSnapshot: false,
    confirmedByPerson: null,
    humanConfirmationStatus: "confirm_with_bank_before_reliance",
    instructions:
      "Block your card or profile inside the official FirstMobile app, or contact FirstContact 24-hour support.",
  },
  {
    institution: "UBA (United Bank for Africa)",
    category: "Bank",
    badgeLabel: "From official website",
    sourceLinks: [
      {
        label: "ubagroup.com/nigeria/help/contact-us/",
        url: "https://ubagroup.com/nigeria/help/contact-us/",
      },
    ],
    ussdCode: null,
    dialPayload: null,
    inAppFreezeLabel: "In-app freeze route",
    inAppFreezeRoute: "UBA Mobile App → Cards → Block Card / Restrict Profile",
    officialHelpline: "0700 225 5822 / 0201 280 8800 / 0201 280 8822",
    contactLines: [
      {
        label: "Phone. Fraud Help Desk",
        value: "0201 280 8800 / 0201 280 8822",
      },
      {
        label: "Phone. General Contact",
        value: "0700 225 5822 (0700-CALL-UBA) / 0201 280 8822 / 0201 280 7000",
      },
      {
        label: "Email",
        value: "cfc@ubagroup.com",
      },
    ],
    retrievedAt: "2026-11-30",
    checkedAgainstOfficialPageAt: "2026-11-30",
    lastVerifiedAt: "2026-11-30",
    officialSourceUrl: "https://ubagroup.com/nigeria/help/contact-us/",
    savedSnapshotPath: "evidence/round8/sources/uba.html",
    snapshotSha256: "d02032286070b4dd9d8fbd985a7bdca8af8edf52b89ff177db3bfcb2c8a9c43d",
    verbatimSourceQuote: null,
    verifiedFromSavedSnapshot: false,
    confirmedByPerson: null,
    humanConfirmationStatus: "confirm_with_bank_before_reliance",
    instructions:
      "Block your card or restrict your profile inside the official UBA Mobile app, or contact UBA support.",
  },
  {
    institution: "Stanbic IBTC",
    category: "Bank",
    badgeLabel: "From official website",
    sourceLinks: [
      {
        label: "stanbicibtcbank.com/nigeriabank/personal/contact-us/contact-us-details",
        url: "https://stanbicibtcbank.com/nigeriabank/personal/contact-us/contact-us-details",
      },
    ],
    ussdCode: null,
    dialPayload: null,
    inAppFreezeLabel: "In-app freeze route",
    inAppFreezeRoute: "Stanbic IBTC Mobile App → My Cards → Temporary Block",
    officialHelpline: "0700 909 9099 / 0201 422 2222 / 0201 422 4444",
    contactLines: [
      {
        label: "Phone. Customer Care",
        value: "0700 909 9099 / 0201 422 2222",
      },
      {
        label: "Phone. Anti-Fraud",
        value: "0201 422 4444",
      },
      {
        label: "Phone. Standard Bank group fraud line (South Africa, international call charges)",
        value: "+27 31 571 5459",
      },
      {
        label: "Email",
        value: "CustomerCareNigeria@stanbicibtc.com",
      },
    ],
    retrievedAt: "2026-11-30",
    checkedAgainstOfficialPageAt: "2026-11-30",
    lastVerifiedAt: "2026-11-30",
    officialSourceUrl:
      "https://stanbicibtcbank.com/nigeriabank/personal/contact-us/contact-us-details",
    savedSnapshotPath: "evidence/round8/sources/stanbic.html",
    snapshotSha256: "adb2493bb2246674f664d548f327827cec08cd431620c63862739028d91cef4b",
    verbatimSourceQuote: "0201 4222 222",
    verifiedFromSavedSnapshot: false,
    confirmedByPerson: null,
    humanConfirmationStatus: "confirm_with_bank_before_reliance",
    instructions:
      "Temporarily block your card inside the official Stanbic IBTC Mobile app, or contact Stanbic IBTC support.",
  },
  {
    institution: "Fidelity Bank",
    category: "Bank",
    badgeLabel: "From official website",
    sourceLinks: [{ label: "fidelitybank.ng", url: "https://fidelitybank.ng" }],
    ussdCode: null,
    dialPayload: null,
    inAppFreezeLabel: "In-app freeze route",
    inAppFreezeRoute: "Fidelity Online Banking App → Cards / Security → Hotlist",
    officialHelpline: "0700 343 35489 / +234 908 798 9069",
    contactLines: [
      {
        label: "Phone, 24/7",
        value: "0700 343 35489 / +234 908 798 9069",
      },
      {
        label: "WhatsApp",
        value: "+234 903 000 5252",
      },
      {
        label: "Email",
        value: "true.serve@fidelitybank.ng",
      },
    ],
    retrievedAt: "2026-11-30",
    checkedAgainstOfficialPageAt: "2026-11-30",
    lastVerifiedAt: "2026-11-30",
    officialSourceUrl: "https://fidelitybank.ng",
    savedSnapshotPath: "evidence/round8/sources/fidelitybank.html",
    snapshotSha256: "75e1304ad275abf93b491da060fdd2e25f56b80e3fe82b5e5999406382ac0e01",
    verbatimSourceQuote: "0908 798 9069",
    verifiedFromSavedSnapshot: true,
    confirmedByPerson: null,
    humanConfirmationStatus: "confirm_with_bank_before_reliance",
    instructions:
      "Hotlist your card inside the official Fidelity Online Banking app, or contact TrueServe 24/7 support.",
  },
  {
    institution: "Kuda MFB",
    category: "Fintech",
    badgeLabel: "From official website",
    sourceLinks: [
      { label: "kuda.com/contact/", url: "https://kuda.com/contact/" },
      { label: "help.kuda.com", url: "https://help.kuda.com" },
    ],
    ussdCode: null,
    dialPayload: null,
    inAppFreezeLabel: "In-app freeze route",
    inAppFreezeRoute: "Kuda App → More / Cards → Block Card or Restrict Account",
    officialHelpline: "0700022555832",
    contactLines: [
      {
        label: "Phone",
        value:
          "0700022555832 (phone support is not 24/7, block your card inside the official Kuda app immediately)",
      },
      {
        label: "Email",
        value: "help@kuda.com",
      },
    ],
    retrievedAt: "2026-11-30",
    checkedAgainstOfficialPageAt: "2026-11-30",
    lastVerifiedAt: "2026-11-30",
    officialSourceUrl: "https://kuda.com/contact/",
    savedSnapshotPath: "evidence/round8/sources/kuda.html",
    snapshotSha256: "56117adab0ce2f566ace85aa3431ae47315ad0e171017c61faf77d0070765af9",
    verbatimSourceQuote: null,
    verifiedFromSavedSnapshot: false,
    confirmedByPerson: null,
    humanConfirmationStatus: "confirm_with_bank_before_reliance",
    instructions:
      "Block your card inside the official Kuda app immediately. Phone support is not 24/7, outside operating hours, use the app.",
  },
  {
    institution: "PalmPay",
    category: "Fintech",
    badgeLabel: "From official website",
    sourceLinks: [
      { label: "palmpay.com/company/contact/", url: "https://palmpay.com/company/contact/" },
    ],
    ussdCode: null,
    dialPayload: null,
    inAppFreezeLabel: "In-app freeze route",
    inAppFreezeRoute: "PalmPay App -> Me -> Security Centre -> Freeze Account or Card",
    officialHelpline: "+234 2018886888",
    contactLines: [
      {
        label: "Phone",
        value: "+234 2018886888",
      },
      {
        label: "Email",
        value:
          "palmpay-business@palmpay-inc.com (business inquiries only, use the official app or phone line for personal account freezes)",
      },
    ],
    retrievedAt: "2026-11-30",
    checkedAgainstOfficialPageAt: "2026-11-30",
    lastVerifiedAt: "2026-11-30",
    officialSourceUrl: "https://palmpay.com/company/contact/",
    savedSnapshotPath: "evidence/round8/sources/palmpay.html",
    snapshotSha256: "2d93c7720650853034aaa3c80a8a6264e94e4b6333905917cdcf1caa75dee953",
    verbatimSourceQuote: null,
    verifiedFromSavedSnapshot: false,
    confirmedByPerson: null,
    humanConfirmationStatus: "confirm_with_bank_before_reliance",
    instructions:
      "Freeze your wallet or card inside the official PalmPay app, or call PalmPay Customer Service. (PalmPay lists no WhatsApp support number on its contact page, ignore WhatsApp numbers found online.)",
  },
];

/**
 * Static allowlist of every USSD / shortcode payload permitted inside an automated LLM `DIAL_USSD`
 * urgent action button on result cards (restricted strictly to universal 3GPP GSM MMI codes `##002#`
 * and `*#21#`, while bank-specific freeze USSD codes live inside the dedicated Bank Freeze Guide drawer).
 */
export const USSD_DIRECTORY_SAVED_DATE = "2026-11-30";
export const USSD_DIRECTORY_SW_VERSION = "koboguard-ussd-2026-12-02-v13";

export const HOW_TO_UNDO_BANK_FREEZE = `${BANK_FREEZE_GUIDE_INTRO} How to unfreeze later: ${HOW_TO_UNDO_BANK_FREEZE_DETAIL}`;

export const ALLOWED_SAFE_USSD_PAYLOADS: ReadonlySet<string> = new Set(["##002#", "*#21#"]);

export function getVerifiedUssdEntry(payload: string): BankKillSwitch | undefined {
  const norm = payload.trim().replace(/\s+/g, "");
  return OFFICIAL_EMERGENCY_KILL_SWITCHES.find(
    (item) => item.dialPayload?.replace(/\s+/g, "") === norm
  );
}

/**
 * Offline-capable emergency hijack recovery steps (works with zero mobile data / zero API calls).
 */
export const OFFLINE_HIJACK_RESCUE_STEPS: Record<
  "English" | "Pidgin",
  {
    headline: string;
    steps: string[];
    whatToDoNext: string;
  }
> = {
  English: {
    headline: "Your account may have been taken over",
    steps: [
      "1. Cancel hidden call forwarding on your bank/WhatsApp SIM by dialling ##002# (does not stop a SIM swap, if signal disappears, call your mobile operator from another phone).",
      "2. Open WhatsApp or Telegram on your phone, request a fresh SMS code, and tap 'Reset now via SMS' if an unrecognised email appears.",
      "3. Go to Settings, then Linked Devices or Devices, and log out every unfamiliar computer or browser.",
      "4. If money is at risk, tap 'Bank freeze guide' at the top of this screen for your bank's official block steps.",
    ],
    whatToDoNext:
      "Dial ##002# on your bank/WhatsApp SIM first, then log back into your app and warn close contacts not to send money.",
  },
  Pidgin: {
    headline: "Person fit don collect your account",
    steps: [
      "1. Dial ##002# for the SIM wey join your bank and WhatsApp so OTP call no go divert go scammer phone.",
      "2. Open your WhatsApp or Telegram request new SMS code, and press 'Reset now via SMS' if strange email show.",
      "3. Enter Settings, then Linked Devices or Devices, and comot any computer or browser wey you no sabi.",
      "4. If your bank money dey risk, press 'Bank freeze guide' for top see your bank official block steps.",
    ],
    whatToDoNext:
      "Dial ##002# first for your main SIM, collect your account back, then tell family and friends make dem no send money.",
  },
};

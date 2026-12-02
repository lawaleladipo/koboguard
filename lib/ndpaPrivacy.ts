/**
 * Nigeria Data Protection Act (NDPA) 2023 Privacy, Pre-LLM PII Redaction & Placeholder Restoration (`lib/ndpaPrivacy.ts`):
 * - Minimizes personal data before cross-border Cloud AI transmission (Google Gemini, OpenRouter, Groq).
 * - Replaces sensitive numeric identifiers with deterministic per-call indexed placeholders while
 *   keeping `placeholderMap` strictly in volatile server memory for local indicator parsing and
 *   display restoration (`restoreRedactedPlaceholders`):
 *     1. 13–19 digit payment card numbers passing the Luhn check (`[REDACTED_CARD_ENDING_xxxx]`).
 *     2. Labeled BVN / NIN values (`[REDACTED_BVN_NIN_n]`).
 *     3. International Nigerian phone numbers (`+234...` -> `[REDACTED_NG_PHONE_n]`).
 *     4. ALL standalone 11-digit numbers (`\b\d{11}\b` — covering unlabeled NINs, BVNs, and local
 *        mobile numbers -> `[REDACTED_11DIGIT_n]`).
 *     5. ALL standalone 10-digit numbers (`\b\d{10}\b` — covering Nigerian NUBAN bank account
 *        numbers -> `[REDACTED_10DIGIT_n]`).
 *     6. Explicitly labeled OTP, PIN, CVV, passcode, or password strings (`[REDACTED_SECRET_CODE]`).
 */

export const DEFAULT_RETENTION_HOURS = 24;

export interface NdpaLaunchReadinessStatus {
  launchReady: boolean;
  enforceInRuntime: boolean;
  domainRegistered: boolean;
  dpcoSignedOffAt: string | null;
  privacyMailboxVerifiedAt: string | null;
  disputeMailboxVerifiedAt: string | null;
  blockers: string[];
}

export interface OperationalLaunchGatesStatus {
  enforceInRuntime: boolean;
  ndpaLaunchReady: boolean;
  domainRegistered: boolean;
  writtenBankAndCarrierFreezeVerifiedAt: string | null;
  fundedOpenRouterConfigured: boolean;
  fundedGroqConfigured: boolean;
  paidAiCreditsDeferred: boolean;
  allOperationalGatesCleared: boolean;
}

/**
 * Raw screenshots and voice notes may only go to cloud AI providers covered by a data-processing
 * agreement (paid Gemini / Vertex AI, Groq with zero data retention, a DPA-covered OpenRouter
 * provider). Free tiers may use inputs for training and human review, and redaction can only
 * cover TEXT — an image or recording is sent as-is.
 *
 * Off by default. While off: screenshots are still read by the server's local OCR and only the
 * (redacted) text reaches AI; voice notes are not transcribed. Set
 * `KOBOGUARD_AI_MEDIA_DPA_CONFIRMED=true` only after those agreements are in place
 * (docs/LAUNCH_PLAN.md decision D2).
 */
export function isAiMediaDpaConfirmed(): boolean {
  return process.env.KOBOGUARD_AI_MEDIA_DPA_CONFIRMED === "true";
}

export const MEDIA_NOT_SENT_NOTES = {
  voice: {
    English:
      "For privacy, voice notes can't be checked yet. Type out what the voice note or caller said and check again.",
    Pidgin:
      "Because of privacy, we never fit check voice note now. Type wetin the voice note or caller talk, then check again.",
  },
  image: {
    English: "We read the text in your screenshot on our own server — the picture itself is not sent to AI.",
    Pidgin: "We read the writing for your screenshot for our own server — we no send the picture go AI.",
  },
} as const;

/**
 * Launch-Blocking NDPA 2023 Readiness Check:
 * Evaluates DPCO sign-off and privacy/dispute channel verification timestamps.
 */
export function getNdpaLaunchReadinessStatus(): NdpaLaunchReadinessStatus {
  const dpcoSignedOffAt = process.env.KOBOGUARD_DPCO_SIGNED_OFF_AT?.trim() || null;
  const privacyMailboxVerifiedAt =
    process.env.KOBOGUARD_PRIVACY_MAILBOX_VERIFIED_AT?.trim() || null;
  const disputeMailboxVerifiedAt =
    process.env.KOBOGUARD_DISPUTE_MAILBOX_VERIFIED_AT?.trim() || null;
  const enforceInRuntime = process.env.KOBOGUARD_ENFORCE_LAUNCH_GATES === "true";
  const domainRegistered = process.env.KOBOGUARD_DOMAIN_REGISTERED === "true";

  const blockers: string[] = [];
  if (!dpcoSignedOffAt) {
    blockers.push(
      "Licensed Nigerian DPCO sign-off on cross-border processor notices (KOBOGUARD_DPCO_SIGNED_OFF_AT) is pending."
    );
  }
  if (!privacyMailboxVerifiedAt) {
    blockers.push(
      "Privacy request channel verification (KOBOGUARD_PRIVACY_MAILBOX_VERIFIED_AT) is pending."
    );
  }
  if (!disputeMailboxVerifiedAt) {
    blockers.push(
      "Dispute request channel verification (KOBOGUARD_DISPUTE_MAILBOX_VERIFIED_AT) is pending."
    );
  }

  return {
    launchReady: blockers.length === 0,
    enforceInRuntime,
    domainRegistered,
    dpcoSignedOffAt,
    privacyMailboxVerifiedAt,
    disputeMailboxVerifiedAt,
    blockers,
  };
}

export function getOperationalLaunchGatesStatus(): OperationalLaunchGatesStatus {
  const ndpa = getNdpaLaunchReadinessStatus();
  const writtenBankAndCarrierFreezeVerifiedAt =
    process.env.KOBOGUARD_WRITTEN_BANK_FREEZE_VERIFIED_AT?.trim() || null;
  const orKey = (process.env.OPENROUTER_API_KEY ?? "").trim();
  const orModel = (process.env.OPENROUTER_MODEL ?? "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\/(?:www\.)?openrouter\.ai\//, "")
    .replace(/^(?:www\.)?openrouter\.ai\//, "")
    .replace(/\/+$/, "");
  const paidAiCreditsDeferred = process.env.KOBOGUARD_DEFER_PAID_AI_CREDITS === "true";
  // Deferring paid credits must NOT count as "funded" (it used to, so this gate could never fail
  // on AI funding). Only a configured, non-free model counts.
  const fundedOpenRouterConfigured =
    Boolean(orKey) &&
    Boolean(orModel) &&
    !orModel.endsWith(":free") &&
    orModel !== "openrouter/free";
  const fundedGroqConfigured = Boolean((process.env.GROQ_API_KEY ?? "").trim());

  return {
    enforceInRuntime: ndpa.enforceInRuntime,
    ndpaLaunchReady: ndpa.launchReady,
    domainRegistered: ndpa.domainRegistered,
    writtenBankAndCarrierFreezeVerifiedAt,
    fundedOpenRouterConfigured,
    fundedGroqConfigured,
    paidAiCreditsDeferred,
    allOperationalGatesCleared:
      ndpa.launchReady &&
      Boolean(writtenBankAndCarrierFreezeVerifiedAt) &&
      fundedOpenRouterConfigured &&
      fundedGroqConfigured,
  };
}

export const NO_GOOGLE_OR_GROQ_LIMITATIONS = {
  English:
    "What this fallback basic check can and cannot catch: On our in-sample test set, non-AI rules alone caught only about half (56%, 14 of 25) of scam messages. It checks for *21* call-forwarding codes, balance-mismatch figures, risky email headers/attachments, and known flagged links — but it cannot transcribe voice notes, catch visual screenshot edits missed by OCR, or spot wording-only scams without known patterns. Always confirm every transfer inside your official bank app.",
  Pidgin:
    "Wetin dis fallback basic check fit catch and wetin e no fit catch: For our in-sample test set, local check alone catch only about half (56%, 14 out of 25) of scam messages. E dey check *21* call-divert code, balance mismatch number, bad email header/attachment, and known scam link — but e no fit read voice note, e no fit see photoshop screenshot edit if OCR miss am, and e fit miss sweet-mouth scam message wey no carry known code/link. Always confirm money inside your official bank app.",
} as const;

export function getRetentionWindowMs(): number {
  // The privacy notice promises raw indicators are kept at most 24 hours, so configuration may
  // shorten this window but never extend it (it used to accept up to 720h / 30 days).
  const raw = Number(process.env.KOBOGUARD_RETENTION_HOURS ?? DEFAULT_RETENTION_HOURS);
  const safeHours =
    Number.isFinite(raw) && raw >= 1 && raw <= DEFAULT_RETENTION_HOURS ? raw : DEFAULT_RETENTION_HOURS;
  return safeHours * 3_600_000;
}

function passesLuhnCheck(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19 || /^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let doubleIt = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (doubleIt) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    doubleIt = !doubleIt;
  }
  return sum % 10 === 0;
}

export interface PiiRedactionResult {
  redactedText: string;
  redactedTypes: string[];
  placeholderCount: number;
  /** In-memory map from placeholder token -> original user-submitted value (for display swap-back only; never sent to external LLMs or persisted) */
  placeholderMap: Record<string, string>;
}

export function redactPiiBeforeExternalLlm(rawText: string): PiiRedactionResult {
  if (!rawText) {
    return { redactedText: "", redactedTypes: [], placeholderCount: 0, placeholderMap: {} };
  }
  const types = new Set<string>();
  const tokenIndexMap = new Map<string, string>();
  const placeholderMap: Record<string, string> = {};
  let counter11 = 0;
  let counter10 = 0;
  let counterPhone = 0;
  let placeholderCount = 0;
  let out = rawText;

  // 1. Payment card PANs FIRST (13–19 digits passing Luhn check) — never swapped back to full PAN!
  out = out.replace(/\b(?:\d[ -]*?){13,19}\b/g, (candidate) => {
    const digits = candidate.replace(/\D/g, "");
    if (digits.length >= 13 && digits.length <= 19 && passesLuhnCheck(digits)) {
      types.add("PAYMENT_CARD_PAN");
      placeholderCount += 1;
      return `[REDACTED_CARD_ENDING_${digits.slice(-4)}]`;
    }
    return candidate;
  });

  // 2. Explicitly labeled BVN / NIN (11 digits) — never swapped back to raw BVN/NIN!
  out = out.replace(
    /\b((?:bvn|nin|national\s*id|bank\s*verification(?:\s*number)?)[\s:#=-]{0,12})(\d{11})\b/gi,
    (_m, prefix, digits: string) => {
      types.add("BVN_OR_NIN");
      let tag = tokenIndexMap.get(`bvn:${digits}`);
      if (!tag) {
        counter11 += 1;
        tag = `[REDACTED_BVN_NIN_${counter11}]`;
        tokenIndexMap.set(`bvn:${digits}`, tag);
      }
      placeholderCount += 1;
      return `${prefix}${tag}`;
    }
  );

  // 3. International Nigerian phone numbers (+234 / 234 followed by 10 digits)
  out = out.replace(
    /(?<![*\d])(\+?234[\s-]?\d{3}[\s-]?\d{3}[\s-]?\d{4})(?![#\d])/g,
    (match) => {
      const normalized = match.replace(/\D/g, "");
      types.add("NG_PHONE_NUMBER");
      let tag = tokenIndexMap.get(`ngphone:${normalized}`);
      if (!tag) {
        counterPhone += 1;
        tag = `[REDACTED_NG_PHONE_${counterPhone}]`;
        tokenIndexMap.set(`ngphone:${normalized}`, tag);
        placeholderMap[tag] = match.trim();
      }
      placeholderCount += 1;
      return tag;
    }
  );

  // 3b. Spaced or dashed local mobile numbers ("0803 123 4567", "0803-123-4567", "0803 1234 567"),
  //     which step 4's unbroken-digit rule misses. Same tag as the unspaced form, so the model sees
  //     one consistent placeholder per number.
  out = out.replace(
    /(?<![*+\dA-Za-z])(0[789][01]\d(?:[\s-]+\d+){1,3})(?![#\dA-Za-z])/g,
    (match) => {
      const digits = match.replace(/\D/g, "");
      if (digits.length !== 11) return match;
      types.add("NG_PHONE_NUMBER");
      let tag = tokenIndexMap.get(`d11:${digits}`);
      if (!tag) {
        counter11 += 1;
        tag = `[REDACTED_11DIGIT_${counter11}]`;
        tokenIndexMap.set(`d11:${digits}`, tag);
        placeholderMap[tag] = match.trim();
      }
      placeholderCount += 1;
      return tag;
    }
  );

  // 3c. Email addresses: mask the personal part, keep the domain (a lookalike domain is evidence).
  out = out.replace(
    /\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\b/g,
    (_m, _local, domain: string) => {
      types.add("EMAIL_ADDRESS");
      placeholderCount += 1;
      return `[REDACTED_EMAIL_USER]@${domain}`;
    }
  );

  // 4. ALL standalone 11-digit numbers (unlabeled NINs, BVNs, and 080/081/070/090/091 numbers)
  out = out.replace(/(?<![*+A-Za-z0-9])(\d{11})(?![#A-Za-z0-9])/g, (digits) => {
    const isBvnPrefix = digits.startsWith("22");
    types.add(isBvnPrefix ? "BVN_PREFIX_22" : "UNLABELED_11DIGIT_ID_OR_PHONE");
    let tag = tokenIndexMap.get(`d11:${digits}`);
    if (!tag) {
      counter11 += 1;
      tag = `[REDACTED_11DIGIT_${counter11}]`;
      tokenIndexMap.set(`d11:${digits}`, tag);
      // Only swap back mobile-prefix 11-digit numbers (`070/080/081/090/091`); keep `22...` BVN / NIN masked!
      if (/^0[789][01]\d{8}$/.test(digits)) {
        placeholderMap[tag] = digits;
      }
    }
    placeholderCount += 1;
    return tag;
  });

  // 5. ALL standalone 10-digit numbers (Nigerian NUBAN bank account numbers)
  out = out.replace(/(?<![*+=A-Za-z0-9]|\d\.)(\d{10})(?![#A-Za-z0-9]|\.\d)/g, (digits) => {
    types.add("NUBAN_OR_10DIGIT_ACCOUNT");
    let tag = tokenIndexMap.get(`d10:${digits}`);
    if (!tag) {
      counter10 += 1;
      tag = `[REDACTED_10DIGIT_${counter10}]`;
      tokenIndexMap.set(`d10:${digits}`, tag);
      placeholderMap[tag] = digits;
    }
    placeholderCount += 1;
    return tag;
  });

  // 6. Explicitly labeled PIN / OTP / CVV / Password / Token strings — never swapped back!
  out = out.replace(
    /\b((?:pin|otp|cvv|cvc|passcode|password|token\s*code)\s*(?:is|:|=|-)\s*)([A-Za-z0-9!@#$%^&*_-]{3,24})\b/gi,
    (_m, prefix) => {
      types.add("PIN_OTP_OR_PASSWORD");
      placeholderCount += 1;
      return `${prefix}[REDACTED_SECRET_CODE]`;
    }
  );

  return {
    redactedText: out,
    redactedTypes: Array.from(types),
    placeholderCount,
    placeholderMap,
  };
}

/**
 * Swaps `[REDACTED_10DIGIT_n]`, `[REDACTED_11DIGIT_n]` (mobile numbers), and `[REDACTED_NG_PHONE_n]`
 * placeholders back to the user's submitted account/phone numbers in user-facing output strings
 * while keeping card PANs, BVNs, NINs, and PINs/OTPs masked.
 */
export function restoreRedactedPlaceholders(
  text: string,
  placeholderMap: Record<string, string>
): string {
  if (!text) return text;
  let restored = text;
  for (const [placeholder, realValue] of Object.entries(placeholderMap)) {
    if (restored.includes(placeholder)) {
      restored = restored.split(placeholder).join(realValue);
    }
  }
  return restored;
}

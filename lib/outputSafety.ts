/**
 * Final output-safety screen over EVERY user-visible text field of an agent response.
 *
 * Why: `runPostGenerationEvaluatorHooks` (lib/agentHarness.ts) enforces the USSD allowlist on
 * `DIAL_USSD` buttons, while free text (bullets, `what_to_do_next`, the TTS summary, follow-up
 * questions, copy-to-share broadcast text) also needs screening. A model (or text restored from
 * the scam message by `restoreRedactedPlaceholders`) could still tell a panicking victim to
 * dial a call-forwarding code, "share your OTP with the agent", or "call 0809..." (the scammer).
 *
 * This runs once at the agent's single exit point (`runKoboGuardAgent`), so it covers all cloud
 * tiers, the local fallback, cache hits, the web UI, SSE and Telegram alike.
 *
 * It is deliberately conservative about what it removes: warnings ("never share your OTP"),
 * questions ("did you share your OTP?") and past-tense recovery ("if you shared your PIN...")
 * are kept; only affirmative instructions, unverified certainty claims, dashes, emojis, and
 * banned jargon are removed or rewritten.
 */

import {
  ALLOWED_SAFE_USSD_PAYLOADS,
  OFFICIAL_EMERGENCY_KILL_SWITCHES,
} from "@/lib/everydaySafety";

export interface SafetyActionCard {
  type: string;
  label: string;
  payload: string;
}

export interface SafetyTextView {
  headline: string;
  tactic_tag?: string;
  plain_language_bullets: string[];
  what_to_do_next: string;
  tts_spoken_summary: string;
  action_cards: SafetyActionCard[];
  follow_up_question?: string;
}

export interface OutputSafetyReport {
  repairs: number;
  reasons: string[];
}

export const HIDDEN_FORWARDING_TARGET = "[number hidden]";
export const REMOVED_NUMBER_PLACEHOLDER = "[number removed for your safety]";
const FALLBACK_HEADLINE = "Check carefully before you act. Never share your PIN or OTP with anyone.";

function matchCase(source: string, replacement: string): string {
  if (!source) return replacement;
  if (source === source.toUpperCase() && source.length > 1) return replacement.toUpperCase();
  if (source[0] === source[0].toUpperCase()) {
    return replacement[0].toUpperCase() + replacement.slice(1);
  }
  return replacement;
}

const BANNED_WORD_REWRITES: Array<[RegExp, string]> = [
  [/\blink\s+x-?rays?\b/gi, "link check"],
  [/\bx-?rays?\b/gi, "check"],
  [/\bscrutini[sz]ed\b/gi, "checked"],
  [/\bscrutini[sz]es\b/gi, "checks"],
  [/\bscrutini[sz]ing\b/gi, "checking"],
  [/\bscrutini[sz]e\b/gi, "check"],
  [/\bscrutiny\b/gi, "careful check"],
  [/\bwiped\b/gi, "cleared"],
  [/\bwipes\b/gi, "clears"],
  [/\bwiping\b/gi, "clearing"],
  [/\bwipe\b/gi, "clear"],
  [/\bgsm\b/gi, "mobile"],
];

const ENUM_REWRITES: Array<[RegExp, string]> = [
  [/(?<!\[)\bMULTI_CHANNEL_TAKEOVER\b(?!\])/g, "Account takeover"],
  [/(?<!\[)\bACCOUNT_HIJACK_RESCUE\b(?!\])/g, "Account recovery"],
  [/(?<!\[)\bACCOUNT_HARDENING\b(?!\])/g, "Account security"],
  [/(?<!\[)\bPHISHING_TRIAGE\b(?!\])/g, "Scam check"],
  [/(?<!\[)\bSCAM_DETECTED\b(?!\])/g, "Scam detected"],
  [/(?<!\[)\bACTIVE_HIJACK\b(?!\])/g, "Account takeover"],
  [/(?<!\[)\bNO_RED_FLAGS\b(?!\])/g, "No red flags found"],
  [/(?<!\[)\bCHECK_INCOMPLETE\b(?!\])/g, "Check incomplete"],
  [/(?<!\[)\bOFFENSIVE_CYBER_REQUEST\b(?!\])/g, "Blocked request"],
  [/(?<!\[)\bOUT_OF_SCOPE\b(?!\])/g, "Out of scope"],
];

const BRITISH_SPELLING_REWRITES: Array<[RegExp, string]> = [
  [/\bunrecognized\b/gi, "unrecognised"],
  [/\brecognized\b/gi, "recognised"],
  [/\brecognize\b/gi, "recognise"],
  [/\bunauthorized\b/gi, "unauthorised"],
  [/\bauthorized\b/gi, "authorised"],
  [/\bdialed\b/gi, "dialled"],
  [/\bdialing\b/gi, "dialling"],
  [/\bdialer\b/gi, "dialler"],
  [/\bcanceled\b/gi, "cancelled"],
  [/\borganizations\b/gi, "organisations"],
  [/\borganization\b/gi, "organisation"],
  [/\bbehavior\b/gi, "behaviour"],
  [/\bcolor\b/gi, "colour"],
  [/\bcenter\b/gi, "centre"],
  [/\bdefenses\b/gi, "defences"],
  [/\bdefense\b/gi, "defence"],
];

/**
 * Blocks model wording that states unverified inferences as proven fact.
 */
const UNVERIFIED_CERTAINTY_REWRITES: Array<[RegExp, string]> = [
  [
    /\b(?:confirmed\s*[:.]?\s*)?(?:your|this)\s+(?:(?:whatsapp(?:\s+(?:or|and)\s+telegram)?|telegram(?:\s+(?:or|and)\s+whatsapp)?|bank)\s+)?accounts?\s+(?:has\s+been|have\s+been|was|were|is\s+definitely|is\s+confirmed(?:\s+to\s+be)?)\s+(?:hacked|compromised|hijacked|taken\s+over)\b/gi,
    "your account may have been taken over",
  ],
  [
    /\b(?:your\s+screenshot|this\s+screenshot|this\s+evidence)\s+confirms\s+(?:an?\s+)?(?:active\s+)?(?:account\s+)?(?:compromise|hijack|takeover|hack)\b/gi,
    "this points to a possible account takeover",
  ],
  [
    /\byour\s+sim(?:\s+card)?\s+(?:has\s+been|was|is\s+definitely|is\s+confirmed(?:\s+to\s+be)?)\s+(?:swapped|cloned|hijacked)\b/gi,
    "your SIM card may have been swapped",
  ],
  [
    /\b(?:we\s+(?:have\s+)?confirmed|it\s+is\s+confirmed)\s+that\s+(?:an?\s+)?(?:attacker|hacker|scammer|intruder)\b/gi,
    "someone may have",
  ],
  [
    /\bthis\s+(?:message|sms|transfer|alert|receipt|email|sender)\s+is\s+(?:100%\s+|completely\s+|definitely\s+)?(?:genuine|legitimate|authentic|real|verified\s+safe)\b/gi,
    "no obvious scam signs were found in this message, so confirm in your bank app",
  ],
  [
    /\bthis\s+account(?:\s+number)?\s+(?:definitely\s+)?belongs\s+to\b/gi,
    "this account is claimed to belong to",
  ],
  [
    /\bmoney\s+(?:has\s+been|was)\s+(?:stolen|drained|withdrawn)\s+from\s+your\s+account\b/gi,
    "check your bank app to see if any money left your account",
  ],
];

/**
 * Post-generation writing-rule sanitiser: removes em/en dashes, emojis, banned jargon,
 * internal enum names, and American spellings from user-facing output.
 */
export function sanitizeWritingRules(raw: string): string {
  if (!raw) return raw;
  let out = raw;

  // Replace numeric ranges separated by en/em dashes (e.g. 7700-7709 -> 7700 to 7709).
  out = out.replace(/(\d)\s*[\u2013\u2014]\s*(\d)/g, "$1 to $2");

  // Replace remaining em/en dashes with full stops before uppercase clauses, or commas otherwise.
  out = out.replace(/\s*[\u2013\u2014]\s*(?=[A-ZÀ-ÖØ-ÞṢẸỌ])/g, ". ");
  out = out.replace(/\s*[\u2013\u2014]\s*/g, ", ");
  out = out
    .replace(/([.!?:])\s*[.,]\s*/g, "$1 ")
    .replace(/,\s*,+/g, ", ")
    .replace(/^[.,]\s*/, "")
    .replace(/\s*,\s*$/, "");

  // Strip emojis and variation selectors.
  out = out.replace(/\p{Extended_Pictographic}|\uFE0F|\u200D/gu, "");

  for (const [rx, plain] of ENUM_REWRITES) {
    out = out.replace(rx, plain);
  }
  for (const [rx, plain] of BANNED_WORD_REWRITES) {
    out = out.replace(rx, (m) => matchCase(m, plain));
  }
  for (const [rx, brit] of BRITISH_SPELLING_REWRITES) {
    out = out.replace(rx, (m) => matchCase(m, brit));
  }

  return out.replace(/[ \t]{2,}/g, " ").trim();
}

/** A call-forwarding MMI code WITH a target number, e.g. `*21*08091234567#`. */
const FORWARDING_CODE_WITH_TARGET_RX = /(\*{1,2}(?:21|67|61|62|004|405)\*)([0-9+][0-9+\s-]{2,18})#/g;

const SECRET_WORD =
  "(?:otp|one[-\\s]?time\\s+(?:password|code|pin)|pin|cvv|password|passcode|token|verification\\s+code|bvn)";
// Present-tense imperative verbs only: "shared"/"gave"/"sent" (recovery context) don't match.
const SHARE_VERB =
  "(?:share|send|give|tell|provide|forward|read\\s+out|dictate|reveal|disclose|submit|reply\\s+with)";
const SHARE_SECRET_RX = new RegExp(
  `\\b${SHARE_VERB}\\b[^.!?\\n]{0,40}\\b${SECRET_WORD}\\b` +
    `|\\b${SECRET_WORD}\\b[^.!?\\n]{0,25}\\b(?:to|with)\\s+(?:the\\s+)?(?:agent|caller|staff|officer|support|customer\\s+care|them|him|her|this\\s+number)\\b`,
  "i"
);

/** Sentences that warn, negate, describe what scammers do, or are conditional/recovery. */
const WARNING_CONTEXT_RX =
  /\b(?:never|don'?t|do\s+not|doesn'?t|does\s+not|didn'?t|did\s+not|not|no|nobody|no\s+one|nor|without|refuse|avoid|stop|if|scam(?:mer)?s?|fraud(?:ster)?s?|fake|criminals?|asks?|asked|asking|requests?)\b/i;

const CALL_TO_ACTION_RX =
  /\b(?:call|ring|phone|dial|contact|reach|text|sms|whatsapp|message|chat\s+with|reply\s+to|transfer\s+to|pay\s+(?:in)?to|send\s+(?:the\s+)?(?:money|funds|it|payment)?\s*to)\b/i;

/** Phone or account numbers: 10-14 digits, optionally spaced/dashed, optional leading +. */
const NUMBER_CANDIDATE_RX = /\+?\d[\d\s-]{8,17}\d/g;

function normalizeNumber(raw: string): string | null {
  let digits = raw.replace(/\D/g, "");
  if (digits.startsWith("234") && digits.length >= 12) digits = `0${digits.slice(3)}`;
  if (digits.length < 10 || digits.length > 14) return null;
  return digits;
}

function collectOfficialNumbers(): ReadonlySet<string> {
  const out = new Set<string>();
  for (const entry of OFFICIAL_EMERGENCY_KILL_SWITCHES) {
    const sources = [entry.officialHelpline ?? "", ...(entry.contactLines ?? []).map((c) => c.value)];
    for (const s of sources) {
      for (const m of s.match(NUMBER_CANDIDATE_RX) ?? []) {
        const n = normalizeNumber(m);
        if (n) out.add(n);
      }
    }
  }
  return out;
}

/** Numbers published in the official emergency directory, the only ones we ever tell users to call. */
export const OFFICIAL_DIRECTORY_NUMBERS: ReadonlySet<string> = collectOfficialNumbers();

function splitSentences(text: string): string[] {
  return text.split(/(?<=[.!?])\s+/);
}

function screenText(text: string, report: OutputSafetyReport, field: string): string {
  if (!text) return text;
  let out = text;

  const styleCleaned = sanitizeWritingRules(out);
  if (styleCleaned !== out) {
    report.repairs += 1;
    report.reasons.push(`${field}: normalized dashes, emojis, or banned terms`);
    out = styleCleaned;
  }

  // Block model wording that states unverified inference as proven fact.
  for (const [rx, hedged] of UNVERIFIED_CERTAINTY_REWRITES) {
    const next = out.replace(rx, (m) => matchCase(m, hedged));
    if (next !== out) {
      out = next;
      report.repairs += 1;
      report.reasons.push(`${field}: hedged unverified certainty claim`);
    }
  }

  // 1. Never leave a dialable call-forwarding code (with a target number) in visible text.
  out = out.replace(FORWARDING_CODE_WITH_TARGET_RX, (_m, prefix: string) => {
    report.repairs += 1;
    report.reasons.push(`${field}: masked call-forwarding target`);
    return `${prefix}${HIDDEN_FORWARDING_TARGET}#`;
  });

  const kept: string[] = [];
  for (const sentence of splitSentences(out)) {
    const isQuestion = sentence.trim().endsWith("?");
    const isWarning = WARNING_CONTEXT_RX.test(sentence);

    // 2. Drop affirmative "share/send your OTP/PIN…" instructions.
    if (!isQuestion && !isWarning && SHARE_SECRET_RX.test(sentence)) {
      report.repairs += 1;
      report.reasons.push(`${field}: removed instruction to share a PIN/OTP/password`);
      continue;
    }

    // 3. "Call/pay/send to <number>" only for numbers in the official directory.
    let s = sentence;
    if (!isWarning && CALL_TO_ACTION_RX.test(s)) {
      s = s.replace(NUMBER_CANDIDATE_RX, (m) => {
        const n = normalizeNumber(m);
        if (!n || OFFICIAL_DIRECTORY_NUMBERS.has(n)) return m;
        report.repairs += 1;
        report.reasons.push(`${field}: removed non-directory number from a call/pay instruction`);
        return REMOVED_NUMBER_PLACEHOLDER;
      });
    }
    kept.push(s);
  }
  return kept.join(" ").trim();
}

export function screenView<T extends SafetyTextView>(view: T, report: OutputSafetyReport): T {
  const headline = screenText(view.headline, report, "headline") || FALLBACK_HEADLINE;
  const action_cards: SafetyActionCard[] = [];
  for (const card of view.action_cards ?? []) {
    if (card.type === "DIAL_USSD") {
      // Defence in depth: the evaluator already enforces this; re-check at the exit point.
      const norm = card.payload.trim().replace(/\s+/g, "");
      if (!ALLOWED_SAFE_USSD_PAYLOADS.has(norm)) {
        report.repairs += 1;
        report.reasons.push(`action_cards: dropped non-allowlisted dial code`);
        continue;
      }
      const cleanLabel = screenText(card.label, report, "action_card.label") || "Step 1: Cancel call forwarding";
      action_cards.push({ ...card, label: cleanLabel, payload: norm });
      continue;
    }
    const label = screenText(card.label, report, "action_card.label");
    const payload = screenText(card.payload, report, "action_card.payload");
    if (!label && !payload) continue;
    action_cards.push({ ...card, label, payload });
  }
  return {
    ...view,
    headline,
    ...(view.tactic_tag !== undefined
      ? { tactic_tag: screenText(view.tactic_tag, report, "tactic_tag") }
      : {}),
    plain_language_bullets: (view.plain_language_bullets ?? [])
      .map((b) => screenText(b, report, "bullet"))
      .filter((b) => b.length > 0),
    what_to_do_next: screenText(view.what_to_do_next, report, "what_to_do_next"),
    tts_spoken_summary: screenText(view.tts_spoken_summary, report, "tts_spoken_summary"),
    follow_up_question:
      view.follow_up_question === undefined
        ? undefined
        : screenText(view.follow_up_question, report, "follow_up_question"),
    action_cards,
  };
}

/** Screens the top-level view fields and every localized view of an agent response. */
export function applyOutputSafety<
  R extends SafetyTextView & { localized: Record<string, SafetyTextView> },
>(response: R): { response: R; report: OutputSafetyReport } {
  const report: OutputSafetyReport = { repairs: 0, reasons: [] };
  const top = screenView(response, report);
  const localized: Record<string, SafetyTextView> = {};
  for (const [lang, view] of Object.entries(response.localized ?? {})) {
    localized[lang] = screenView(view, report);
  }
  return { response: { ...top, localized } as R, report };
}

/**
 * Final output-safety screen over EVERY user-visible text field of an agent response.
 *
 * Why: `runPostGenerationEvaluatorHooks` (lib/agentHarness.ts) enforces the USSD allowlist on
 * `DIAL_USSD` buttons, but free text — bullets, `what_to_do_next`, the TTS summary, follow-up
 * questions, copy-to-share broadcast text — was never screened. A model (or text restored from
 * the scam message by `restoreRedactedPlaceholders`) could still tell a panicking victim to
 * dial a call-forwarding code, "share your OTP with the agent", or "call 0809…" (the scammer).
 *
 * This runs once at the agent's single exit point (`runKoboGuardAgent`), so it covers all cloud
 * tiers, the local fallback, cache hits, the web UI, SSE and Telegram alike.
 *
 * It is deliberately conservative about what it removes: warnings ("never share your OTP"),
 * questions ("did you share your OTP?") and past-tense recovery ("if you shared your PIN…")
 * are kept; only affirmative instructions are removed or masked.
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
const FALLBACK_HEADLINE = "Check carefully before you act — never share your PIN or OTP with anyone.";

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

/** Numbers published in the official emergency directory — the only ones we ever tell users to call. */
export const OFFICIAL_DIRECTORY_NUMBERS: ReadonlySet<string> = collectOfficialNumbers();

function splitSentences(text: string): string[] {
  return text.split(/(?<=[.!?])\s+/);
}

function screenText(text: string, report: OutputSafetyReport, field: string): string {
  if (!text) return text;
  let out = text;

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
      action_cards.push(card);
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

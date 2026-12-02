/**
 * Plain-language progress messages shown while a check runs (docs/LAUNCH_PLAN.md, item 28).
 *
 * The server's stage `detail` strings are written for engineers ("Complexity router selected
 * [FIXED_WORKFLOW]", "Hybrid RAG (BM25 + Vector)…", "Independent Evaluator verified 7/7 safety
 * sensors") and used to be shown to users verbatim. The page now shows these phrases instead,
 * keyed by the stage's `step` id, in the user's language. Unknown steps fall back to "Checking…".
 */

export type ProgressLanguage = "English" | "Pidgin";

const MESSAGES: Record<string, Record<ProgressLanguage, string>> = {
  accepted: { English: "Starting your check...", Pidgin: "We don start your check..." },
  live_web_intel: {
    English: "Looking at the links and senders...",
    Pidgin: "We dey look the link and who send am...",
  },
  security_guardrails: { English: "Reading your message...", Pidgin: "We dey read your message..." },
  hybrid_rag: { English: "Comparing with known scams...", Pidgin: "We dey compare am with scam wey we know..." },
  routing: { English: "Reading your message...", Pidgin: "We dey read your message..." },
  checking_cloud: { English: "Checking the details...", Pidgin: "We dey check the details..." },
  llm_inference: { English: "Checking the details...", Pidgin: "We dey check the details..." },
  evaluator_sensor: { English: "Double-checking the advice...", Pidgin: "We dey double-check wetin we go tell you..." },
  human_check: { English: "Quick security check...", Pidgin: "Small security check..." },
};

const FALLBACK: Record<ProgressLanguage, string> = {
  English: "Checking...",
  Pidgin: "We dey check...",
};

export function progressMessage(step: unknown, lang: ProgressLanguage): string {
  if (typeof step === "string" && MESSAGES[step]) return MESSAGES[step][lang];
  return FALLBACK[lang];
}

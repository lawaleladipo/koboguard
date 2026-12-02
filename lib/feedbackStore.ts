/**
 * Durable verdict feedback (docs/LAUNCH_PLAN.md, item 31). Writes to `public.verdict_feedback`
 * so "Report mistake" survives restarts and can be triaged weekly (`npm run feedback:triage`).
 */

import { getSupabaseConfig } from "@/lib/distributedStore";
import { redactPiiBeforeExternalLlm } from "@/lib/ndpaPrivacy";
import { scrubSecretsAndBias } from "@/lib/securityGuardrails";
import { withTimeout } from "@/lib/systemDesign";

export type FeedbackSaveResult = "saved" | "not_configured" | "failed";

export async function saveVerdictFeedback(entry: {
  caseId: string;
  rating: "up" | "down";
  verdict?: string;
  comment?: string;
}): Promise<FeedbackSaveResult> {
  const cfg = getSupabaseConfig();
  if (!cfg) return "not_configured"; // local development only; production boot requires Supabase
  const comment = entry.comment?.trim()
    ? redactPiiBeforeExternalLlm(scrubSecretsAndBias(entry.comment.trim().slice(0, 240))).redactedText
    : null;
  try {
    const res = await withTimeout(
      fetch(`${cfg.url}/rest/v1/verdict_feedback`, {
        method: "POST",
        headers: {
          apikey: cfg.serviceKey,
          Authorization: `Bearer ${cfg.serviceKey}`,
          "Content-Type": "application/json",
          Prefer: "return=minimal",
        },
        body: JSON.stringify({
          case_id: entry.caseId.slice(0, 64),
          rating: entry.rating,
          verdict: entry.verdict?.slice(0, 32) ?? null,
          comment,
        }),
        cache: "no-store",
      }),
      2_500,
      "supabase-insert-feedback"
    );
    return res.ok ? "saved" : "failed";
  } catch {
    return "failed";
  }
}

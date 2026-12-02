/**
 * NDPA 2023 data-subject requests (docs/LAUNCH_PLAN.md, item 15).
 *
 * Before: requests went to a /tmp file (lost on restart; a receipt was issued even when the write
 * failed), collected no way to reply, masked the very number being disputed, and no request type
 * was actually carried out.
 *
 * Now:
 *  - Every request stores a reply contact and is written durably to Supabase
 *    (`public.privacy_requests`, 30-day response due date). If that write fails, the person is
 *    told so — no receipt for a request we don't have.
 *  - Erasure with a case ID runs immediately (that case's spoken summary + local telemetry). It
 *    only touches the case's own data, so it's safe to automate.
 *  - Indicator disputes are stored as the keyed HMAC digest (same as `cti_indicators`), so an
 *    analyst can find the record without us keeping the raw number. They are NOT auto-actioned:
 *    automatically un-flagging on request would let a scammer clear their own number.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { eraseCaseTelemetry, hashIndicatorSalted } from "@/lib/ctiStore";
import { getSupabaseConfig } from "@/lib/distributedStore";
import { eraseCaseSpokenSummaries } from "@/lib/koboGuardCore";
import { redactPiiBeforeExternalLlm } from "@/lib/ndpaPrivacy";
import { scrubSecretsAndBias } from "@/lib/securityGuardrails";
import { withTimeout } from "@/lib/systemDesign";

export const PRIVACY_REQUEST_TYPES = [
  "access",
  "erasure",
  "rectification",
  "objection",
  "consent_withdrawal",
  "indicator_dispute",
] as const;
export type PrivacyRequestType = (typeof PRIVACY_REQUEST_TYPES)[number];

export interface ValidPrivacyRequest {
  requestType: PrivacyRequestType;
  contact: string;
  caseId: string | null;
  disputedIndicator: { type: "phone" | "bank_account" | "url" | "domain"; digest: string } | null;
  summary: string;
}

const EMAIL_RX = /^[^\s@]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/;
const PHONE_RX = /^\+?\d[\d\s-]{8,17}\d$/;

function classifyIndicator(raw: string): ValidPrivacyRequest["disputedIndicator"] {
  const v = raw.trim();
  if (!v) return null;
  const digits = v.replace(/\D/g, "");
  if (/^\d[\d\s-]*$/.test(v) && digits.length === 10) {
    return { type: "bank_account", digest: hashIndicatorSalted("bank_account", digits) };
  }
  if (PHONE_RX.test(v) && digits.length >= 11) {
    const local = digits.startsWith("234") ? `0${digits.slice(3)}` : digits;
    return { type: "phone", digest: hashIndicatorSalted("phone", local) };
  }
  if (/^https?:\/\//i.test(v)) return { type: "url", digest: hashIndicatorSalted("url", v) };
  if (/^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(v)) {
    return { type: "domain", digest: hashIndicatorSalted("domain", v.toLowerCase()) };
  }
  return null;
}

export function validatePrivacyRequest(
  body: Record<string, unknown>
): { ok: true; value: ValidPrivacyRequest } | { ok: false; error: string } {
  const requestType = PRIVACY_REQUEST_TYPES.find((t) => t === body.requestType);
  if (!requestType) return { ok: false, error: "Choose a request type." };

  const contact = typeof body.contact === "string" ? body.contact.trim().slice(0, 120) : "";
  if (!EMAIL_RX.test(contact) && !PHONE_RX.test(contact)) {
    return { ok: false, error: "Enter an email address or phone number so we can reply to you." };
  }

  const summaryRaw = typeof body.summary === "string" ? body.summary.trim().slice(0, 600) : "";
  if (summaryRaw.length < 5) return { ok: false, error: "Briefly describe your request." };

  const caseId =
    typeof body.caseId === "string" && body.caseId.trim()
      ? body.caseId.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 40) || null
      : null;

  let disputedIndicator: ValidPrivacyRequest["disputedIndicator"] = null;
  if (requestType === "indicator_dispute") {
    disputedIndicator =
      typeof body.disputedIndicator === "string" ? classifyIndicator(body.disputedIndicator) : null;
    if (!disputedIndicator) {
      return {
        ok: false,
        error: "Enter the account number, phone number, website or link you are disputing.",
      };
    }
  }

  return {
    ok: true,
    value: {
      requestType,
      contact,
      caseId,
      disputedIndicator,
      // Free text is masked (numbers, emails) — the contact field is the only place we keep a reply address.
      summary: redactPiiBeforeExternalLlm(scrubSecretsAndBias(summaryRaw)).redactedText,
    },
  };
}

/** Runs the parts of a request that are safe to automate. Returns what was done, for the record. */
export async function runAutomaticActions(req: ValidPrivacyRequest): Promise<string[]> {
  const actions: string[] = [];
  if (req.requestType === "erasure" && req.caseId) {
    const spoken = await eraseCaseSpokenSummaries(req.caseId);
    const events = eraseCaseTelemetry(req.caseId);
    actions.push(`erased_case_spoken_summary:${spoken ? "yes" : "none_found"}`);
    actions.push(`erased_case_telemetry_events:${events}`);
  }
  return actions;
}

export async function storePrivacyRequest(
  req: ValidPrivacyRequest,
  autoActions: string[]
): Promise<{ ok: true; receiptId: string; dueAt: string } | { ok: false }> {
  const receiptId = `ndpa-${crypto.randomUUID().slice(0, 12)}`;
  const createdAt = new Date();
  const dueAt = new Date(createdAt.getTime() + 30 * 24 * 3600 * 1000).toISOString();
  const row = {
    receipt_id: receiptId,
    request_type: req.requestType,
    contact: req.contact,
    case_id: req.caseId,
    indicator_type: req.disputedIndicator?.type ?? null,
    indicator_digest: req.disputedIndicator?.digest ?? null,
    summary: req.summary,
    auto_actions: autoActions,
    created_at: createdAt.toISOString(),
    due_at: dueAt,
  };

  const cfg = getSupabaseConfig();
  if (cfg) {
    try {
      const res = await withTimeout(
        fetch(`${cfg.url}/rest/v1/privacy_requests`, {
          method: "POST",
          headers: {
            apikey: cfg.serviceKey,
            Authorization: `Bearer ${cfg.serviceKey}`,
            "Content-Type": "application/json",
            Prefer: "return=minimal",
          },
          body: JSON.stringify(row),
          cache: "no-store",
        }),
        3_000,
        "supabase-insert-privacy-request"
      );
      return res.ok ? { ok: true, receiptId, dueAt } : { ok: false };
    } catch {
      return { ok: false };
    }
  }

  // No Supabase (local development only — production boot requires it): durable local file.
  try {
    const dir = process.env.KOBOGUARD_DATA_DIR?.trim() || "/tmp";
    fs.mkdirSync(dir, { recursive: true });
    fs.appendFileSync(path.join(dir, "koboguard_ndpa_requests.jsonl"), `${JSON.stringify(row)}\n`, "utf-8");
    return { ok: true, receiptId, dueAt };
  } catch {
    return { ok: false };
  }
}

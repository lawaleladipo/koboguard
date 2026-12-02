import crypto from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import { logInternalError } from "@/lib/agentRequest";
import { getClientRateLimitKey } from "@/lib/clientIp";
import { verifyCtiRequestAuth } from "@/lib/ctiAuth";
import { ExtractedIocs, logAgentTelemetry } from "@/lib/ctiStore";
import { apiRateLimiter } from "@/lib/systemDesign";

export async function POST(req: NextRequest) {
  const identity = await verifyCtiRequestAuth(req);
  if (!identity.authorized) {
    return NextResponse.json({ error: "Unauthorized CTI analyst endpoint." }, { status: 401 });
  }
  // Writing indicators needs an approver. Viewers and CF service tokens (`service_reader`) are read-only.
  if (identity.role !== "approver" && identity.role !== "lead_approver") {
    return NextResponse.json(
      { error: "Logging indicators requires the approver role." },
      { status: 403 }
    );
  }

  const actor = getClientRateLimitKey(req);
  const rate = apiRateLimiter.allow(`log-ioc:${actor}`, 2);
  if (!rate.allowed) {
    return NextResponse.json(
      { error: "Rate limit reached." },
      { status: 429, headers: { "Retry-After": String(rate.retryAfterSeconds) } }
    );
  }

  try {
    const body = await req.json();
    const iocs: ExtractedIocs = {
      urls: Array.isArray(body.extracted_iocs?.urls) ? body.extracted_iocs.urls : [],
      phone_numbers: Array.isArray(body.extracted_iocs?.phone_numbers)
        ? body.extracted_iocs.phone_numbers
        : [],
      ussd_forwarding_targets: Array.isArray(body.extracted_iocs?.ussd_forwarding_targets)
        ? body.extracted_iocs.ussd_forwarding_targets
        : [],
      bank_accounts: Array.isArray(body.extracted_iocs?.bank_accounts)
        ? body.extracted_iocs.bank_accounts
        : [],
      apk_or_handles: Array.isArray(body.extracted_iocs?.apk_or_handles)
        ? body.extracted_iocs.apk_or_handles
        : [],
    };

    const logged = logAgentTelemetry({
      caseId:
        typeof body.case_id === "string"
          ? body.case_id
          : `ioc-${crypto.randomUUID().slice(0, 8)}`,
      channel: body.channel === "telegram" ? "telegram" : "web",
      submitterKey: identity.analystEmail ?? actor,
      // Never trust `analyst_verified` from the request body: one analyst (or a leaked service token)
      // could otherwise blocklist any number on their own. Everything enters quarantine; promotion to
      // verified_malicious only happens through the two-analyst approval flow in /api/cti.
      analystVerified: false,
      analystEmail: identity.analystEmail,
      language: typeof body.language === "string" ? body.language : "English",
      mode: typeof body.mode === "string" ? body.mode : "PHISHING_TRIAGE",
      verdict: typeof body.verdict === "string" ? body.verdict : "SUSPICIOUS",
      confidenceScore: Number(body.confidence_score) || 80,
      tacticTag: typeof body.tactic_tag === "string" ? body.tactic_tag : "Analyst Logged IOC",
      impersonatedBrand:
        typeof body.impersonated_brand === "string" ? body.impersonated_brand : null,
      iocs,
    });

    return NextResponse.json({ ok: true, ...logged });
  } catch (err: unknown) {
    const ref = logInternalError("/api/log-ioc", err);
    return NextResponse.json({ error: "Failed to log IOCs.", ref }, { status: 400 });
  }
}

/**
 * Server-side evidence of Cloud AI consent (docs/LAUNCH_PLAN.md, item 20).
 *
 * Before: consent was a client-asserted boolean (`cloudAiConsentConfirmed: true`) with no record of
 * when it was given or which notice the person saw; Telegram consent lived in an in-memory Map and
 * was lost on restart; and the web page's "Someone has my account" / "Secure my account" buttons
 * sent `true` (with attachments and history) without the person ever agreeing.
 *
 * Now:
 *  - The privacy notice has a version. The page sends the version the person accepted; the server
 *    only accepts the CURRENT version, so changing the notice re-prompts everyone.
 *  - The first acceptance per client per version is recorded in Supabase
 *    (`public.consent_events`: keyed HMAC of the client, never the raw IP/chat id).
 *  - Telegram consent is persisted in Upstash, keyed by chat, with the version.
 */

import crypto from "node:crypto";
import { getSupabaseConfig, runUpstashPipeline } from "@/lib/distributedStore";
import { withTimeout } from "@/lib/systemDesign";

import { PRIVACY_NOTICE_VERSION } from "@/lib/privacyNoticeVersion";

export { PRIVACY_NOTICE_VERSION };

const CONSENT_RECORD_TTL_SECONDS = 400 * 24 * 3600; // consent evidence kept ~13 months

function consentSubjectDigest(subject: string): string {
  const salt = (process.env.KOBOGUARD_IOC_HASH_SALT ?? "").trim() || "koboguard-dev-only-consent-salt";
  return crypto.createHmac("sha256", salt).update(`consent:v1:${subject}`).digest("hex");
}

/**
 * Records that `subject` (a trusted client key: `cf:<ip>` / `tg:<chatId>`) accepted the current
 * notice. Idempotent per subject+version (Upstash SET NX), so it writes one row, not one per scan.
 */
export async function recordConsentOnce(params: {
  subject: string;
  channel: "web" | "telegram";
  noticeVersion?: string;
}): Promise<void> {
  const version = params.noticeVersion ?? PRIVACY_NOTICE_VERSION;
  const digest = consentSubjectDigest(params.subject);
  const out = await runUpstashPipeline([
    ["SET", `koboguard:consent:${digest}:${version}`, "1", "EX", CONSENT_RECORD_TTL_SECONDS, "NX"],
  ]);
  // null = Upstash unavailable: still try to record (a duplicate row beats a missing one).
  const isNew = out === null || out[0]?.result === "OK";
  if (!isNew) return;

  const cfg = getSupabaseConfig();
  if (!cfg) return;
  try {
    await withTimeout(
      fetch(`${cfg.url}/rest/v1/consent_events`, {
        method: "POST",
        headers: {
          apikey: cfg.serviceKey,
          Authorization: `Bearer ${cfg.serviceKey}`,
          "Content-Type": "application/json",
          Prefer: "return=minimal",
        },
        body: JSON.stringify({
          subject_digest: digest,
          channel: params.channel,
          notice_version: version,
          consent_scope: "cloud_ai_processing",
        }),
        cache: "no-store",
      }),
      2_000,
      "supabase-insert-consent"
    );
  } catch {
    // Best-effort evidence; the scan itself must not fail because telemetry did.
  }
}

/** Telegram consent survives restarts: stored per chat with the notice version accepted. */
export async function loadTelegramConsentVersion(chatId: number): Promise<string | null> {
  const out = await runUpstashPipeline([["GET", `koboguard:tg:consent:${chatId}`]]);
  const v = out?.[0]?.result;
  return typeof v === "string" && v ? v : null;
}

export async function saveTelegramConsent(chatId: number): Promise<void> {
  await runUpstashPipeline([
    ["SET", `koboguard:tg:consent:${chatId}`, PRIVACY_NOTICE_VERSION, "EX", CONSENT_RECORD_TTL_SECONDS],
  ]);
  await recordConsentOnce({ subject: `tg:${chatId}`, channel: "telegram" });
}

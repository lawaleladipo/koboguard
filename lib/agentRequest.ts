/**
 * Shared, hardened request handling for the public scan endpoints (`/api/agent`, `/api/agent/stream`).
 *
 * Previously both routes parsed bodies separately and had these gaps (docs/LAUNCH_PLAN.md, item 11):
 *  - `req.json()` ran with no byte cap, so the 16MB media check only happened after a huge body
 *    was fully buffered and parsed;
 *  - the legacy `mediaBase64` field skipped the size and count limits entirely;
 *  - `history[].text` was not type-checked (a non-string crashed the agent with a 500);
 *  - `openRouterModel` let an anonymous caller pick any paid OpenRouter model, billed to our key;
 *  - raw `err.message` and provider error text were returned to anonymous callers.
 */

import crypto from "node:crypto";
import type { KoboLanguage, MediaAttachment } from "@/lib/koboGuardCore";
import { PRIVACY_NOTICE_VERSION } from "@/lib/consent";
import { logStructuredJson } from "@/lib/observability";

export const MAX_MESSAGE_CHARS = 8_000;
export const MAX_MEDIA_ITEMS = 6;
export const MAX_TOTAL_BASE64_CHARS = 16 * 1024 * 1024;
/** Media ceiling plus room for JSON framing, message text and history. */
export const MAX_AGENT_BODY_BYTES = MAX_TOTAL_BASE64_CHARS + 256 * 1024;
const MAX_HISTORY_TURNS = 6;
const MAX_HISTORY_TEXT_CHARS = 2_000;

const ALLOWED_MIME_PREFIXES = [
  "image/jpeg",
  "image/png",
  "image/webp",
  "image/gif",
  "audio/",
  "message/rfc822",
  "application/eml",
  "text/plain",
  "application/vnd.android.package-archive",
  "application/octet-stream",
];

export function isSafeMimeType(mime: string): boolean {
  const low = mime.trim().toLowerCase();
  if (low.includes("svg") || low.includes("xml") || low.includes("html")) return false; // SVG XXE / HTML XSS
  return ALLOWED_MIME_PREFIXES.some((p) => low.startsWith(p));
}

export type ParseFailure = { ok: false; status: number; error: string; consent_required?: boolean };

/** Reads a JSON object body, refusing anything larger than `maxBytes` before it is buffered in full. */
export async function readJsonBodyCapped(
  req: Request,
  maxBytes: number = MAX_AGENT_BODY_BYTES
): Promise<{ ok: true; body: Record<string, unknown> } | ParseFailure> {
  const tooLarge: ParseFailure = {
    ok: false,
    status: 413,
    error: "That's too much to check at once. Try fewer or smaller screenshots.",
  };
  const declared = Number(req.headers.get("content-length") ?? "");
  if (Number.isFinite(declared) && declared > maxBytes) return tooLarge;
  if (!req.body) return { ok: false, status: 400, error: "Empty request body." };

  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let received = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    received += value.byteLength;
    if (received > maxBytes) {
      await reader.cancel().catch(() => undefined);
      return tooLarge;
    }
    chunks.push(value);
  }
  try {
    const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString("utf-8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, status: 400, error: "Request body must be a JSON object." };
    }
    return { ok: true, body: parsed as Record<string, unknown> };
  } catch {
    return { ok: false, status: 400, error: "Invalid JSON request body." };
  }
}

export interface ParsedAgentRequest {
  message: string;
  targetLanguage: KoboLanguage;
  mediaItems: MediaAttachment[];
  history: Array<{ role: string; text: string }>;
  preferredProvider: "auto" | "gemini" | "openrouter" | "groq";
  /** True when the person accepted the current notice; false = fixed workflow, no cloud AI. */
  cloudConsent: boolean;
}

function str(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

/**
 * Validates a scan request body. Never passes through `openRouterModel` (callers can't choose a
 * paid model) or a separate `mediaBase64` (the legacy single-file fields are folded into
 * `mediaItems` so they count toward the same item and size limits).
 */
export function parseAgentRequest(body: Record<string, unknown>): { ok: true; value: ParsedAgentRequest } | ParseFailure {
  const message = str(body.message) ?? "";
  if (message.length > MAX_MESSAGE_CHARS) {
    return { ok: false, status: 413, error: `Message is longer than ${MAX_MESSAGE_CHARS} characters.` };
  }

  // Consent (lib/consent.ts). Two allowed shapes:
  //  - cloud: the person accepted the CURRENT privacy notice version → cloud AI may be used;
  //  - fixedWorkflowOnly: "Someone has my account" / "Secure my account" before any consent →
  //    no cloud AI, no attachments, no history (those flows are fixed steps anyway).
  const fixedWorkflowOnly = body.fixedWorkflowOnly === true;
  if (!fixedWorkflowOnly) {
    if (body.localOnlyPrivacyMode === true || body.cloudAiConsentConfirmed !== true) {
      return {
        ok: false,
        status: 403,
        consent_required: true,
        error: "Cloud AI consent (cloudAiConsentConfirmed: true) is required; Local mode is disabled.",
      };
    }
    if (body.consentNoticeVersion !== PRIVACY_NOTICE_VERSION) {
      return {
        ok: false,
        status: 403,
        consent_required: true,
        error: "Our privacy notice has changed. Please review it and confirm again before checking.",
      };
    }
  }

  const rawItems: unknown[] = Array.isArray(body.mediaItems)
    ? body.mediaItems
    : Array.isArray(body.media_items)
    ? body.media_items
    : [];
  const legacyBase64 = str(body.mediaBase64);
  if (legacyBase64) {
    rawItems.push({
      base64: legacyBase64,
      mimeType: str(body.mediaMimeType) ?? "application/octet-stream",
      name: str(body.mediaFileName),
    });
  }
  if (fixedWorkflowOnly && rawItems.length > 0) {
    return {
      ok: false,
      status: 403,
      consent_required: true,
      error: "Files can only be checked after you confirm the Cloud AI privacy notice.",
    };
  }
  if (rawItems.length > MAX_MEDIA_ITEMS) {
    return { ok: false, status: 413, error: `Attach at most ${MAX_MEDIA_ITEMS} files at once.` };
  }

  const mediaItems: MediaAttachment[] = [];
  let totalBase64 = 0;
  for (const raw of rawItems) {
    if (!raw || typeof raw !== "object") continue;
    const item = raw as Record<string, unknown>;
    const base64 = str(item.base64);
    if (!base64) continue;
    const mimeType = str(item.mimeType) ?? "application/octet-stream";
    if (!isSafeMimeType(mimeType)) {
      return {
        ok: false,
        status: 415,
        error: `Unsupported file type (${mimeType.slice(0, 60)}). Use PNG/JPG/WebP screenshots, audio, or .eml.`,
      };
    }
    totalBase64 += base64.length;
    if (totalBase64 > MAX_TOTAL_BASE64_CHARS) {
      return { ok: false, status: 413, error: "Attached files are too large. Try fewer or smaller screenshots." };
    }
    mediaItems.push({ base64, mimeType, name: str(item.name)?.slice(0, 140) });
  }

  const history = (Array.isArray(body.history) && !fixedWorkflowOnly ? body.history : [])
    .filter(
      (h): h is { role: string; text: string } =>
        Boolean(h) &&
        typeof h === "object" &&
        typeof (h as { role?: unknown }).role === "string" &&
        typeof (h as { text?: unknown }).text === "string"
    )
    .slice(-MAX_HISTORY_TURNS)
    .map((h) => ({ role: h.role.slice(0, 20), text: h.text.slice(0, MAX_HISTORY_TEXT_CHARS) }));

  if (!message.trim() && mediaItems.length === 0) {
    return {
      ok: false,
      status: 422,
      error: "Provide a suspicious SMS/link, upload 1+ screenshots/audio, or describe a hijack.",
    };
  }

  const pp = body.preferredProvider;
  const preferredProvider: ParsedAgentRequest["preferredProvider"] =
    pp === "gemini" || pp === "openrouter" || pp === "groq" ? pp : "auto";

  return {
    ok: true,
    value: {
      message,
      targetLanguage: body.targetLanguage === "Pidgin" ? "Pidgin" : "English",
      mediaItems,
      history,
      preferredProvider,
      cloudConsent: !fixedWorkflowOnly,
    },
  };
}

export const GENERIC_SCAN_ERROR =
  "Something went wrong while checking this. Don't send money or codes yet — please try again in a moment.";

/** Logs the real error server-side and returns a short reference the user can quote to support. */
export function logInternalError(route: string, err: unknown): string {
  const ref = crypto.randomUUID().slice(0, 8);
  logStructuredJson({
    level: "error",
    event: "internal_error",
    route,
    ref,
    error: err instanceof Error ? `${err.name}: ${err.message}` : String(err),
  });
  return ref;
}

/**
 * Strips provider error text (quota messages, model names, upstream errors) from the per-tier
 * attempt log before it is returned to an anonymous caller. Tier, status and latency are kept.
 */
export function redactInternalDiagnostics<T extends { waterfall_attempts?: ReadonlyArray<object> }>(
  result: T
): T {
  if (!Array.isArray(result.waterfall_attempts)) return result;
  return {
    ...result,
    waterfall_attempts: result.waterfall_attempts.map((a) => {
      const { errorReason: _omit, model: _model, ...rest } = a as Record<string, unknown>;
      return rest;
    }),
  } as T;
}

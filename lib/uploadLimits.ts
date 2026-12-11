/**
 * Shared client + server upload budget constants (`lib/uploadLimits.ts`).
 *
 * Kept free of Node-only imports so both `"use client"` components (`app/page.tsx`) and
 * server route validators (`lib/agentRequest.ts`) enforce the exact same ceiling safely
 * below Vercel's 4.5 MB (`4,500,000` byte) serverless request body limit.
 */

export const MAX_MEDIA_ITEMS = 6;

/**
 * 3,800,000 base64 characters (~2.85 MB of raw binary attachments across up to 6 files).
 * Leaves ~300 KB for JSON framing, message text, and conversation history inside 4.1 MB,
 * staying well below Vercel's 4.5 MB hard function payload ceiling.
 */
export const MAX_TOTAL_BASE64_CHARS = 3_800_000;

/** Approximate raw binary budget (~2.85 MB) corresponding to `MAX_TOTAL_BASE64_CHARS`. */
export const MAX_RAW_UPLOAD_BYTES = Math.floor((MAX_TOTAL_BASE64_CHARS * 3) / 4);

/** Total HTTP JSON body ceiling (4.1 MB < Vercel's 4.5 MB FUNCTION_PAYLOAD_TOO_LARGE limit). */
export const MAX_AGENT_BODY_BYTES = 4_100_000;

export function estimateRawBytesFromBase64Length(base64Length: number): number {
  return Math.ceil((base64Length * 3) / 4);
}

export function formatMegabytes(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

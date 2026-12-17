/**
 * Voice-note transcription through a self-hosted Tok234 server (tools/tok234-server).
 *
 * Tok234 (https://huggingface.co/Ray-Tala/Tok234) understands Nigerian English, Hausa, Igbo,
 * Yorùbá and Nigerian Pidgin. Because the server is ours, the recording never goes to a
 * third-party AI provider, so unlike Groq Whisper this path needs no data-processing agreement.
 * The transcript is plain text and goes through the usual redaction before any cloud AI sees it.
 *
 * Configure with KOBOGUARD_TOK234_URL (e.g. http://127.0.0.1:8765) and, if the server sets one,
 * KOBOGUARD_TOK234_TOKEN. Unset means voice notes are off.
 */

export interface VoiceTranscript {
  text: string;
  /** Language tag the model wrote first: en, ha, ig, yo or pd. null when it wrote none. */
  language: string | null;
  durationSeconds: number | null;
}

export type TranscribeOutcome =
  | { ok: true; transcript: VoiceTranscript }
  | { ok: false; reason: "not_configured" | "empty" | "unreachable" | "rejected" };

const LANGUAGE_NAMES: Record<string, string> = {
  en: "English",
  ha: "Hausa",
  ig: "Igbo",
  yo: "Yorùbá",
  pd: "Nigerian Pidgin",
  pcm: "Nigerian Pidgin",
};

export function languageLabel(code: string | null | undefined): string | null {
  if (!code) return null;
  return LANGUAGE_NAMES[code.toLowerCase()] ?? null;
}

function baseUrl(): string | null {
  const raw = process.env.KOBOGUARD_TOK234_URL?.trim();
  if (!raw) return null;
  return raw.replace(/\/+$/, "");
}

export function isTok234Configured(): boolean {
  return baseUrl() !== null;
}

export function isGroqWhisperConfigured(): boolean {
  return Boolean(process.env.GROQ_API_KEY?.trim());
}

/** True when either a self-hosted Tok234 server or Groq Whisper cloud transcription is configured. */
export function isVoiceTranscriptionConfigured(): boolean {
  return isTok234Configured() || isGroqWhisperConfigured();
}

let healthCache: { at: number; ok: boolean } | null = null;

/**
 * Is the Tok234 server answering right now? Used by the page so the voice buttons say "offline"
 * instead of failing after a recording. The server may live on a laptop that sleeps, so this is
 * a short, cached probe (10 s) and never throws.
 */
export async function isVoiceServerReachable(): Promise<boolean> {
  const url = baseUrl();
  if (!url) return false;
  const now = Date.now();
  if (healthCache && now - healthCache.at < 10_000) return healthCache.ok;
  let ok = false;
  try {
    const res = await fetch(`${url}/health`, { signal: AbortSignal.timeout(1500), cache: "no-store" });
    ok = res.ok;
  } catch {
    ok = false;
  }
  healthCache = { at: now, ok };
  return ok;
}

export function resetVoiceHealthCacheForTesting(): void {
  healthCache = null;
}

/** Max recording length the server accepts, in seconds. Mirrored by the web recorder. */
export const MAX_VOICE_SECONDS = 60;

export async function transcribeWithTok234(input: {
  base64: string;
  mimeType: string;
}): Promise<TranscribeOutcome> {
  const url = baseUrl();
  if (!url) return { ok: false, reason: "not_configured" };

  const headers: Record<string, string> = {
    "Content-Type": input.mimeType || "application/octet-stream",
  };
  const token = process.env.KOBOGUARD_TOK234_TOKEN?.trim();
  if (token) headers.Authorization = `Bearer ${token}`;

  try {
    const res = await fetch(`${url}/transcribe`, {
      method: "POST",
      headers,
      body: Buffer.from(input.base64, "base64"),
      // A 60 s clip decodes in a few seconds on a laptop CPU; the first call also loads the model.
      signal: AbortSignal.timeout(90_000),
    });
    if (!res.ok) return { ok: false, reason: "rejected" };
    const data = (await res.json()) as {
      text?: unknown;
      language?: unknown;
      duration_s?: unknown;
    };
    const text = typeof data.text === "string" ? data.text.trim() : "";
    if (!text) return { ok: false, reason: "empty" };
    return {
      ok: true,
      transcript: {
        text: text.slice(0, 4000),
        language: typeof data.language === "string" ? data.language : null,
        durationSeconds: typeof data.duration_s === "number" ? data.duration_s : null,
      },
    };
  } catch {
    return { ok: false, reason: "unreachable" };
  }
}

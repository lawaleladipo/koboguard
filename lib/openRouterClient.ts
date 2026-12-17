/**
 * OpenRouter Official TypeScript SDK (`@openrouter/sdk`) & Groq Multi-Provider Client:
 * - Follows https://openrouter.ai/docs/quickstart (`new OpenRouter({ apiKey })` + `client.responses.send`).
 * - Reads `OPENROUTER_API_KEY` from environment; if missing, instructs user to create one at
 *   https://openrouter.ai/keys (never hardcodes or logs secrets).
 * - Selects models by OpenRouter slug (https://openrouter.ai/models), defaulting to `OPENROUTER_MODEL`
 *   or `openrouter/free`, with structured error handling for 401/402/429/timeouts and optional
 *   free-tier fallback slugs (`google/gemma-4-31b-it:free`, `nvidia/nemotron-3.5-super-vl:free`).
 * - Provides Groq LPU (`openai/gpt-oss-120b` + `whisper-large-v3-turbo`) as secondary ultra-fast fallback.
 */

// Kept lightweight with native `fetch` against `https://openrouter.ai/api/v1/chat/completions` for low TTFT
import { scrubSecretsAndBias } from "@/lib/securityGuardrails";
import {
  PermanentClientError,
  groqBreaker,
  openRouterBreaker,
  retryWithBackoffAndJitter,
  withTimeout,
} from "@/lib/systemDesign";

export const OPENROUTER_MISSING_KEY_MESSAGE =
  "OPENROUTER_API_KEY is not set in your environment. Please create an API key at https://openrouter.ai/keys and add OPENROUTER_API_KEY=<your_key> to .env.local (never commit the key).";

export class MissingOpenRouterKeyError extends PermanentClientError {
  public readonly helpUrl = "https://openrouter.ai/keys";
  constructor() {
    super(OPENROUTER_MISSING_KEY_MESSAGE);
    this.name = "MissingOpenRouterKeyError";
  }
}

export interface OpenRouterRunResult {
  id: string;
  requestedModel: string;
  resolvedModel: string;
  outputText: string;
  latencyMs: number;
  usedFreeFallback: boolean;
}

export const OPENROUTER_FREE_ROUTER_URL = "https://openrouter.ai/openrouter/free";
export const DEFAULT_OPENROUTER_MODEL = "openrouter/free";

const DEFAULT_FREE_FALLBACK_SLUGS = [
  DEFAULT_OPENROUTER_MODEL,
  "google/gemma-4-31b-it:free",
  "nvidia/nemotron-3.5-lightning:free",
];

/**
 * Normalizes OpenRouter model slugs, stripping optional `https://openrouter.ai/` or
 * `openrouter.ai/` prefixes (e.g. `openrouter.ai/openrouter/free` -> `openrouter/free`)
 * and defaulting to `openrouter/free` (`https://openrouter.ai/openrouter/free`).
 */
export function normalizeOpenRouterModelSlug(rawModel?: string | null): string {
  const trimmed = (rawModel ?? "").trim().replace(/^["']+|["']+$/g, "").trim();
  if (!trimmed) return DEFAULT_OPENROUTER_MODEL;
  const withoutDomain = trimmed
    .replace(/^https?:\/\/(?:www\.)?openrouter\.ai\//i, "")
    .replace(/^(?:www\.)?openrouter\.ai\//i, "")
    .replace(/^models\//i, "")
    .replace(/\/+$/, "")
    .trim();
  return withoutDomain || DEFAULT_OPENROUTER_MODEL;
}

export function resolveOpenRouterKey(overrideKey?: string): string {
  const key = (overrideKey ?? "").trim() || (process.env.OPENROUTER_API_KEY ?? "").trim();
  if (!key) {
    throw new MissingOpenRouterKeyError();
  }
  return key;
}

/**
 * Executes a type-safe request via the official `@openrouter/sdk` (`client.responses.send`)
 * with timeout, `CircuitBreaker`, `retryWithBackoffAndJitter`, and actionable error handling.
 */
export async function callOpenRouterResponses(params: {
  input: string;
  instructions?: string;
  model?: string;
  images?: Array<{ mimeType: string; base64: string }>;
  apiKeyOverride?: string;
  allowFreeFallbackOn402?: boolean;
  timeoutMs?: number;
  maxAttempts?: number;
}): Promise<OpenRouterRunResult> {
  const t0 = Date.now();
  const apiKey = resolveOpenRouterKey(params.apiKeyOverride);
  const requestedModel = normalizeOpenRouterModelSlug(
    (params.model ?? "").trim() || (process.env.OPENROUTER_MODEL ?? "").trim()
  );
  const perCallTimeoutMs = params.timeoutMs ?? 6_000;
  const maxAttempts = params.maxAttempts ?? 1;
  // Deny upstream prompt logging/training on OpenRouter unless explicitly overridden
  const dataCollectionPolicy =
    process.env.KOBOGUARD_ALLOW_OPENROUTER_DATA_COLLECTION === "true" ? "allow" : "deny";

  const combinedInput = params.instructions
    ? `${params.instructions}\n\n${params.input}`
    : params.input;
  const imageItems = (params.images ?? [])
    .filter((img) => img && img.base64 && img.mimeType.startsWith("image/"))
    .slice(0, 4);
  const buildUserContent = (text: string) =>
    imageItems.length > 0
      ? [
          { type: "text", text },
          ...imageItems.map((img) => ({
            type: "image_url",
            image_url: { url: `data:${img.mimeType};base64,${img.base64}` },
          })),
        ]
      : text;

  const invokeSlug = async (slug: string, budgetMs: number) =>
    retryWithBackoffAndJitter(
      async () => {
        const httpRes = await fetch("https://openrouter.ai/api/v1/chat/completions", {
          method: "POST",
          signal: AbortSignal.timeout(budgetMs),
          headers: {
            Authorization: `Bearer ${apiKey}`,
            "Content-Type": "application/json",
            "HTTP-Referer": (
              process.env.NEXT_PUBLIC_APP_URL?.trim() || "https://koboguard.vercel.app"
            ).replace(/\/+$/, ""),
            "X-Title": "KòbòGuard Cybersecurity AI",
          },
          body: JSON.stringify({
            model: slug,
            temperature: 0.1,
            max_tokens: slug === DEFAULT_OPENROUTER_MODEL || slug.endsWith(":free") ? 900 : 650,
            reasoning: { effort: "low", exclude: true },
            provider: {
              data_collection: dataCollectionPolicy,
            },
            messages: params.instructions
              ? [
                  { role: "system", content: params.instructions },
                  { role: "user", content: buildUserContent(params.input) },
                ]
              : [{ role: "user", content: buildUserContent(combinedInput) }],
          }),
        });

        if (httpRes.status === 401 || httpRes.status === 403) {
          throw new Error(`401 Unauthorized from OpenRouter (${httpRes.status})`);
        }
        if (!httpRes.ok) {
          const errBody = await httpRes.text().catch(() => "");
          throw new Error(`OpenRouter HTTP ${httpRes.status}: ${errBody.slice(0, 180)}`);
        }

        const json = (await httpRes.json()) as {
          id?: string;
          model?: string;
          choices?: Array<{ message?: { content?: string } }>;
          error?: { message?: string };
        };
        if (json.error?.message) {
          throw new Error(json.error.message);
        }
        const text = json.choices?.[0]?.message?.content?.trim() ?? "";
        if (!text) {
          throw new Error("OpenRouter returned an empty chat completion payload.");
        }
        return {
          id: json.id ?? `or-${Date.now()}`,
          resolvedModel: json.model || slug,
          text: scrubSecretsAndBias(text),
        };
      },
      {
        timeoutMs: budgetMs,
        maxAttempts,
        baseDelayMs: 200,
        breaker: openRouterBreaker,
        label: `openrouter:${slug}`,
      }
    );

  try {
    const out = await invokeSlug(requestedModel, perCallTimeoutMs);
    return {
      id: out.id,
      requestedModel,
      resolvedModel: out.resolvedModel,
      outputText: out.text,
      latencyMs: Math.max(1, Date.now() - t0),
      usedFreeFallback: false,
    };
  } catch (err: unknown) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    if (/401|unauthorized|invalid.*key/i.test(rawMsg)) {
      throw new PermanentClientError(
        "OpenRouter rejected OPENROUTER_API_KEY (401 Unauthorized). Verify or rotate your key at https://openrouter.ai/keys."
      );
    }

    const isCreditOrModelGate =
      /402|insufficient\s+credits|afford|payment|404|no\s+endpoints|rate\s*limit|429/i.test(rawMsg);

    if (params.allowFreeFallbackOn402 !== false && isCreditOrModelGate) {
      for (const fallbackSlug of DEFAULT_FREE_FALLBACK_SLUGS) {
        if (fallbackSlug === requestedModel) continue;
        const remaining = perCallTimeoutMs - (Date.now() - t0);
        if (remaining < 1500) break;
        try {
          const fb = await invokeSlug(fallbackSlug, remaining);
          return {
            id: fb.id,
            requestedModel,
            resolvedModel: fb.resolvedModel,
            outputText: fb.text,
            latencyMs: Math.max(1, Date.now() - t0),
            usedFreeFallback: true,
          };
        } catch {
          // Try next free slug
        }
      }
    }

    if (/402|insufficient\s+credits|afford/i.test(rawMsg)) {
      throw new PermanentClientError(
        `OpenRouter model '${requestedModel}' requires paid credits (402). Add credits at https://openrouter.ai/settings/credits or pick a ':free' slug such as 'openrouter/free' or 'google/gemma-4-31b-it:free' from https://openrouter.ai/models.`
      );
    }

    throw new Error(`OpenRouter request failed (${requestedModel}): ${scrubSecretsAndBias(rawMsg)}`);
  }
}

/**
 * Secondary High-Speed Fallback via Groq OpenAI-compatible API (`https://api.groq.com/openai/v1`)
 */
export async function callGroqChatCompletion(params: {
  systemPrompt: string;
  userPrompt: string;
  model?: string;
  jsonMode?: boolean;
  timeoutMs?: number;
}): Promise<{ model: string; outputText: string; latencyMs: number }> {
  const t0 = Date.now();
  const apiKey = (process.env.GROQ_API_KEY ?? "").trim();
  if (!apiKey) {
    throw new PermanentClientError("GROQ_API_KEY is not set.");
  }
  const model = (params.model ?? process.env.GROQ_MODEL ?? "openai/gpt-oss-120b").trim();

  const res = await retryWithBackoffAndJitter(
    async () => {
      const r = await fetch("https://api.groq.com/openai/v1/chat/completions", {
        method: "POST",
        signal: AbortSignal.timeout(params.timeoutMs ?? 6_000),
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          model,
          temperature: 0.1,
          max_tokens: model.includes("gpt-oss") ? 1100 : 650,
          ...(model.includes("gpt-oss") ? { reasoning_effort: "low" } : {}),
          messages: [
            { role: "system", content: params.systemPrompt },
            { role: "user", content: params.userPrompt },
          ],
          ...(params.jsonMode ? { response_format: { type: "json_object" } } : {}),
        }),
      });
      if (r.status === 401 || r.status === 403) {
        throw new PermanentClientError(`Groq API unauthorized (${r.status}).`);
      }
      if (!r.ok) {
        const err = new Error(`Groq HTTP ${r.status}`) as Error & { status?: number };
        err.status = r.status;
        throw err;
      }
      return (await r.json()) as {
        model?: string;
        choices?: Array<{ message?: { content?: string } }>;
      };
    },
    {
      timeoutMs: params.timeoutMs ?? 6_000,
      maxAttempts: 1,
      baseDelayMs: 200,
      breaker: groqBreaker,
      label: `groq:${model}`,
    }
  );

  const text = res.choices?.[0]?.message?.content?.trim() ?? "";
  if (!text) throw new Error("Groq returned empty completion.");

  return {
    model: res.model ?? model,
    outputText: scrubSecretsAndBias(text),
    latencyMs: Math.max(1, Date.now() - t0),
  };
}

function normalizeWhisperFile(
  rawName: string,
  rawMime: string
): { fileName: string; blobType: string } {
  const lowerName = (rawName || "").trim().toLowerCase();
  const lowerMime = (rawMime || "").trim().toLowerCase();
  const baseName = (rawName || "voice-note").replace(/\.[a-z0-9]{1,6}$/i, "") || "voice-note";

  if (lowerName.endsWith(".oga") || lowerName.endsWith(".opus")) {
    return { fileName: `${baseName}.ogg`, blobType: "audio/ogg" };
  }
  const allowedMatch = lowerName.match(/\.(flac|mp3|mp4|mpeg|mpga|m4a|ogg|wav|webm)$/);
  if (allowedMatch) {
    const ext = allowedMatch[1];
    const blobType =
      ext === "wav"
        ? "audio/wav"
        : ext === "mp3" || ext === "mpeg" || ext === "mpga"
        ? "audio/mpeg"
        : ext === "m4a" || ext === "mp4"
        ? "audio/mp4"
        : ext === "webm"
        ? "audio/webm"
        : ext === "flac"
        ? "audio/flac"
        : "audio/ogg";
    return { fileName: rawName.trim(), blobType };
  }

  if (lowerMime.includes("wav")) return { fileName: `${baseName}.wav`, blobType: "audio/wav" };
  if (lowerMime.includes("mpeg") || lowerMime.includes("mp3")) {
    return { fileName: `${baseName}.mp3`, blobType: "audio/mpeg" };
  }
  if (lowerMime.includes("mp4") || lowerMime.includes("m4a")) {
    return { fileName: `${baseName}.m4a`, blobType: "audio/mp4" };
  }
  if (lowerMime.includes("webm")) return { fileName: `${baseName}.webm`, blobType: "audio/webm" };
  if (lowerMime.includes("flac")) return { fileName: `${baseName}.flac`, blobType: "audio/flac" };
  return { fileName: `${baseName}.ogg`, blobType: "audio/ogg" };
}

/**
 * Transcribes recorded or uploaded voice notes via Groq `whisper-large-v3-turbo`
 * (WAV, OGG/Opus, MP3, M4A, WebM) when no self-hosted Tok234 server is active.
 */
export async function transcribeAudioViaGroqWhisper(
  base64Audio: string,
  mimeType: string,
  fileName = "voice.ogg"
): Promise<string | null> {
  const apiKey = (process.env.GROQ_API_KEY ?? "").trim();
  if (!apiKey || !base64Audio || !groqBreaker.allowRequest()) return null;

  try {
    const buf = Buffer.from(base64Audio, "base64");
    const { fileName: safeFileName, blobType } = normalizeWhisperFile(fileName, mimeType);
    const form = new FormData();
    form.append("model", "whisper-large-v3-turbo");
    form.append("file", new Blob([buf], { type: blobType }), safeFileName);

    const res = await withTimeout(
      fetch("https://api.groq.com/openai/v1/audio/transcriptions", {
        method: "POST",
        headers: { Authorization: `Bearer ${apiKey}` },
        body: form,
      }),
      20_000,
      "groq-whisper"
    );
    if (!res.ok) return null;
    const json = (await res.json()) as { text?: string };
    return json.text?.trim() || null;
  } catch {
    return null;
  }
}

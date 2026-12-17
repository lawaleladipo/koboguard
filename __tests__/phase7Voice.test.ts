/**
 * Voice notes: Tok234 client, transcript flow through the agent, WAV encoding, status route and page wiring.
 */
import fs from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { GET as voiceStatus } from "@/app/api/voice/status/route";
import { runKoboGuardAgent } from "@/lib/koboGuardCore";
import {
  isVoiceServerReachable,
  isVoiceTranscriptionConfigured,
  languageLabel,
  resetVoiceHealthCacheForTesting,
  transcribeWithTok234,
} from "@/lib/tok234Client";
import { bytesToBase64, encodeWav } from "@/lib/voiceAudio";

const env = process.env as Record<string, string | undefined>;
const saved = { ...env };
afterEach(() => {
  for (const k of Object.keys(env)) if (!(k in saved)) delete env[k];
  Object.assign(env, saved);
  vi.unstubAllGlobals();
});

const read = (rel: string) => fs.readFileSync(path.join(__dirname, "..", rel), "utf8");
const AUDIO = bytesToBase64(encodeWav(new Float32Array(1600)));

/** Stub only the Tok234 server; every other outbound call fails fast as it does in unit tests. */
function stubTok234(reply: () => Response | Promise<Response>) {
  const calls: Array<{ url: string; init?: RequestInit }> = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      if (String(url).startsWith("http://tok234.test")) {
        calls.push({ url: String(url), init });
        return reply();
      }
      throw new Error("network disabled in unit tests");
    })
  );
  return calls;
}

describe("encodeWav", () => {
  it("writes a valid 16 kHz mono 16-bit PCM header and clamps samples", () => {
    const wav = encodeWav(new Float32Array([0, 0.5, -0.5, 2, -2]));
    const text = (a: number, b: number) => String.fromCharCode(...wav.subarray(a, b));
    const v = new DataView(wav.buffer);
    expect(text(0, 4)).toBe("RIFF");
    expect(text(8, 12)).toBe("WAVE");
    expect(v.getUint16(20, true)).toBe(1);
    expect(v.getUint16(22, true)).toBe(1);
    expect(v.getUint32(24, true)).toBe(16000);
    expect(v.getUint16(34, true)).toBe(16);
    expect(v.getUint32(40, true)).toBe(10);
    expect(wav.length).toBe(44 + 10);
    expect(v.getInt16(44 + 6, true)).toBe(32767);
    expect(v.getInt16(44 + 8, true)).toBe(-32768);
  });
});

describe("Tok234 client", () => {
  it("is off until KOBOGUARD_TOK234_URL or GROQ_API_KEY is set", async () => {
    delete env.KOBOGUARD_TOK234_URL;
    delete env.GROQ_API_KEY;
    expect(isVoiceTranscriptionConfigured()).toBe(false);
    expect(await transcribeWithTok234({ base64: AUDIO, mimeType: "audio/wav" })).toEqual({
      ok: false,
      reason: "not_configured",
    });
    const body = await (await voiceStatus()).json();
    expect(body.enabled).toBe(false);
    expect(body.available).toBe(false);
  });

  it("posts the audio with the bearer token and returns text and language", async () => {
    env.KOBOGUARD_TOK234_URL = "http://tok234.test/";
    env.KOBOGUARD_TOK234_TOKEN = "s3cret";
    const calls = stubTok234(() =>
      Response.json({ text: " bawo ni ", language: "yo", duration_s: 3.2 })
    );
    const out = await transcribeWithTok234({ base64: AUDIO, mimeType: "audio/wav" });
    expect(out).toEqual({
      ok: true,
      transcript: { text: "bawo ni", language: "yo", durationSeconds: 3.2 },
    });
    expect(calls[0].url).toBe("http://tok234.test/transcribe");
    expect((calls[0].init?.headers as Record<string, string>).Authorization).toBe("Bearer s3cret");
    expect((await (await voiceStatus()).json()).enabled).toBe(true);
  });

  it("reports empty, rejected and unreachable servers without throwing", async () => {
    env.KOBOGUARD_TOK234_URL = "http://tok234.test";
    stubTok234(() => Response.json({ text: "  " }));
    expect(await transcribeWithTok234({ base64: AUDIO, mimeType: "audio/wav" })).toEqual({
      ok: false,
      reason: "empty",
    });
    stubTok234(() => new Response("no", { status: 401 }));
    expect(await transcribeWithTok234({ base64: AUDIO, mimeType: "audio/wav" })).toEqual({
      ok: false,
      reason: "rejected",
    });
    stubTok234(() => {
      throw new Error("ECONNREFUSED");
    });
    expect(await transcribeWithTok234({ base64: AUDIO, mimeType: "audio/wav" })).toEqual({
      ok: false,
      reason: "unreachable",
    });
  });

  it("names the five supported languages", () => {
    expect(languageLabel("yo")).toBe("Yorùbá");
    expect(languageLabel("pd")).toBe("Nigerian Pidgin");
    expect(languageLabel("ha")).toBe("Hausa");
    expect(languageLabel("ig")).toBe("Igbo");
    expect(languageLabel("en")).toBe("English");
    expect(languageLabel("xx")).toBeNull();
  });
});

describe("voice note through the agent", () => {
  const media = [{ base64: AUDIO, mimeType: "audio/wav", name: "voice-note.wav" }];

  it("reads a scam voice note, shows what was heard, and flags it", async () => {
    env.KOBOGUARD_TOK234_URL = "http://tok234.test";
    stubTok234(() =>
      Response.json({
        text: "Dial star 21 star 08091234567 hash now to cancel the reversal or send the refund of 85,000 naira",
        language: "en",
        duration_s: 6,
      })
    );
    const res = await runKoboGuardAgent({ mediaItems: media, targetLanguage: "English" });
    expect(res.voice_transcript?.text).toMatch(/refund/);
    expect(res.voice_transcript?.language_label).toBe("English");
    expect(res.verdict).not.toBe("NO_RED_FLAGS");
    expect(res.plain_language_bullets.join(" ")).not.toMatch(/can't be checked yet/i);
  });

  it("keeps the Yorùbá transcript and its language label", async () => {
    env.KOBOGUARD_TOK234_URL = "http://tok234.test";
    stubTok234(() =>
      Response.json({ text: "e jowo ẹ fi ọgbọn ẹgbẹrun naira ranṣẹ si akọọlẹ yii", language: "yo" })
    );
    const res = await runKoboGuardAgent({ mediaItems: media, targetLanguage: "Pidgin" });
    expect(res.voice_transcript).toMatchObject({ language: "yo", language_label: "Yorùbá" });
    expect(res.voice_transcript?.text).toContain("ẹgbẹrun");
  });

  it("an unread voice note is never 'no red flags' and the user is told to type it", async () => {
    env.KOBOGUARD_TOK234_URL = "http://tok234.test";
    stubTok234(() => {
      throw new Error("ECONNREFUSED");
    });
    const res = await runKoboGuardAgent({ mediaItems: media, targetLanguage: "English" });
    expect(res.voice_transcript).toBeUndefined();
    expect(res.verdict).not.toBe("NO_RED_FLAGS");
    expect(res.plain_language_bullets.join(" ")).toMatch(/could not read this voice note/i);
    expect(res.plain_language_bullets.join(" ")).not.toMatch(/for privacy/i);
  });

  it("without Tok234 or GROQ_API_KEY the earlier behaviour is unchanged", async () => {
    delete env.KOBOGUARD_TOK234_URL;
    delete env.GROQ_API_KEY;
    const res = await runKoboGuardAgent({ mediaItems: media, targetLanguage: "English" });
    expect(res.voice_transcript).toBeUndefined();
    expect(res.verdict).not.toBe("NO_RED_FLAGS");
  });

  it("automatically uses Groq Whisper when Tok234 is not set (Vercel and Telegram mode)", async () => {
    delete env.KOBOGUARD_TOK234_URL;
    env.GROQ_API_KEY = "gsk_live_test";
    const statusBody = await (await voiceStatus()).json();
    expect(statusBody).toMatchObject({ enabled: true, available: true });

    let uploadedFileName = "";
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (String(url) === "https://api.groq.com/openai/v1/audio/transcriptions") {
          const form = init?.body as FormData;
          const file = form.get("file") as File;
          uploadedFileName = file.name;
          return Response.json({
            text: "Please dial *21*08091234567# right now or send the 50,000 naira refund",
          });
        }
        throw new Error("network disabled in unit tests");
      })
    );

    const tgMedia = [{ base64: AUDIO, mimeType: "audio/oga", name: "file_42.oga" }];
    const res = await runKoboGuardAgent({ mediaItems: tgMedia, targetLanguage: "English" });
    expect(uploadedFileName).toBe("file_42.ogg");
    expect(res.voice_transcript?.text).toMatch(/50,000 naira refund/);
    expect(res.verdict).toBe("SCAM_DETECTED");
    expect(res.plain_language_bullets.join(" ")).not.toMatch(/can't be checked yet/i);
  });
});

describe("server offline (laptop closed)", () => {
  it("status says enabled but not available when Tok234 is down and no Groq fallback is set", async () => {
    env.KOBOGUARD_TOK234_URL = "http://tok234.test";
    delete env.GROQ_API_KEY;
    resetVoiceHealthCacheForTesting();
    stubTok234(() => {
      throw new Error("ECONNREFUSED");
    });
    expect(await isVoiceServerReachable()).toBe(false);
    resetVoiceHealthCacheForTesting();
    const body = await (await voiceStatus()).json();
    expect(body).toMatchObject({ enabled: true, available: false });
  });

  it("falls back to Groq Whisper seamlessly when Tok234 is unreachable", async () => {
    env.KOBOGUARD_TOK234_URL = "http://tok234.test";
    env.GROQ_API_KEY = "gsk_fallback_test";
    resetVoiceHealthCacheForTesting();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (String(url).startsWith("http://tok234.test")) {
          throw new Error("ECONNREFUSED");
        }
        if (String(url) === "https://api.groq.com/openai/v1/audio/transcriptions") {
          return Response.json({ text: "Send your 6-digit OTP to unlock your GTBank app" });
        }
        throw new Error("network disabled in unit tests");
      })
    );
    const body = await (await voiceStatus()).json();
    expect(body).toMatchObject({ enabled: true, available: true });
    const res = await runKoboGuardAgent({
      mediaItems: [{ base64: AUDIO, mimeType: "audio/wav", name: "voice-note.wav" }],
      targetLanguage: "English",
    });
    expect(res.voice_transcript?.text).toMatch(/6-digit OTP/);
    expect(res.verdict).not.toBe("NO_RED_FLAGS");
    resetVoiceHealthCacheForTesting();
  });

  it("status says available when /health answers, and caches the probe", async () => {
    env.KOBOGUARD_TOK234_URL = "http://tok234.test";
    resetVoiceHealthCacheForTesting();
    const calls = stubTok234(() => Response.json({ ok: true }));
    expect(await isVoiceServerReachable()).toBe(true);
    expect(await isVoiceServerReachable()).toBe(true);
    expect(calls.length).toBe(1);
    expect(calls[0].url).toBe("http://tok234.test/health");
    resetVoiceHealthCacheForTesting();
  });

  it("is never available when no server is configured", async () => {
    delete env.KOBOGUARD_TOK234_URL;
    resetVoiceHealthCacheForTesting();
    expect(await isVoiceServerReachable()).toBe(false);
  });

  it("the page re-checks on focus and shows the offline label", () => {
    const page = read("app/page.tsx");
    expect(page).toMatch(/visibilitychange/);
    expect(page).toMatch(/Voice notes: offline right now/);
    expect(page).toMatch(/d\?\.enabled && d\?\.available/);
  });
});

describe("privacy notice matches the voice feature", () => {
  const privacy = read("app/privacy/page.tsx");

  it("no longer says voice notes are not checked, and explains both Tok234 and Groq Whisper", () => {
    expect(privacy).not.toMatch(/Voice notes are not checked at the moment/);
    expect(privacy).toMatch(/own\s+speech-to-text server/);
    expect(privacy).toMatch(/Groq.*Whisper/s);
    expect(privacy).toMatch(/does not store the recording/);
  });

  it("credits Tok234 and Whisper with their licences", () => {
    expect(privacy).toMatch(/huggingface\.co\/Ray-Tala\/Tok234/);
    expect(privacy).toMatch(/CC BY-NC-SA 4\.0/);
    expect(privacy).toMatch(/Whisper \(Apache 2\.0\)/);
  });

  it("the notice version was bumped so everyone consents again", () => {
    const v = read("lib/privacyNoticeVersion.ts");
    expect(v).toMatch(/PRIVACY_NOTICE_VERSION = "2026-12-17-v2"/);
  });
});

describe("web UI wiring", () => {
  const page = read("app/page.tsx");

  it("offers both Record and Upload, enabled only when the server says voice is on", () => {
    expect(page).toMatch(/Record voice note/);
    expect(page).toMatch(/Upload voice note/);
    expect(page).toMatch(/fetch\("\/api\/voice\/status"/);
    expect(page).toMatch(/disabled=\{!voiceEnabled \|\| recState !== "idle"\}/);
  });

  it("records with the microphone, converts to WAV, and can stop or cancel", () => {
    expect(page).toMatch(/getUserMedia\(/);
    expect(page).toMatch(/new MediaRecorder\(/);
    expect(page).toMatch(/recordingToWavBase64\(/);
    expect(page).toMatch(/Stop and attach/);
    expect(page).toMatch(/stopRecording\(true\)/);
  });

  it("shows what was heard without a guessed language label, and removes the temp test clip", () => {
    expect(page).toMatch(/What we heard/);
    expect(page).toMatch(/result\.voice_transcript/);
    expect(page).not.toMatch(/voice_transcript\.language_label/);
    expect(fs.existsSync(path.join(__dirname, "..", "public", "_voice_test.wav"))).toBe(false);
  });
});

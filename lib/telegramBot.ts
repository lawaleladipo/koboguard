/**
 * KòbòGuard Telegram Bot Integration (`https://api.telegram.org/bot<TOKEN>/...`):
 * - Handles text messages, forwarded WhatsApp/SMS screenshots (`photo`), `.ogg` voice notes (`voice`),
 *   and inline language/rescue callback buttons!
 * - Sends immediate KòbòGuard text verdict + action steps AND spoken Pidgin/English audio
 *   via `gemini-3.8-flash-tts` (`sendAudio` WAV).
 * - Supports BOTH production webhook (`POST /api/webhooks/telegram`) AND local `getUpdates` polling!
 */

import { logAgentTelemetry } from "@/lib/ctiStore";
import {
  isGroqWhisperConfigured,
  isTok234Configured,
} from "@/lib/tok234Client";
import {
  KoboLanguage,
  formatForTelegramMarkdown,
  runKoboGuardAgent,
  synthesizeKoboGuardTts,
} from "@/lib/koboGuardCore";
import {
  PRIVACY_NOTICE_VERSION,
  loadTelegramConsentVersion,
  saveTelegramConsent,
} from "@/lib/consent";
import { runUpstashPipeline } from "@/lib/distributedStore";
import { DAILY_QUOTA_MESSAGE, consumeDailyScanQuota } from "@/lib/sharedQuota";
import { TokenBucketRateLimiter } from "@/lib/systemDesign";

const TELEGRAM_API_BASE = "https://api.telegram.org";
const MAX_TG_FILE_BYTES = 5_000_000; // 5 MB hard download cap

// Per-chat TokenBucket (burst 6, 6 msgs/min) + Global Bot TokenBucket (burst 40, 40 msgs/min)
const telegramChatLimiter = new TokenBucketRateLimiter(6, 6 / 60);
const telegramGlobalLimiter = new TokenBucketRateLimiter(40, 40 / 60);

interface TelegramUpdate {
  update_id: number;
  message?: {
    message_id: number;
    chat: { id: number; type?: string };
    media_group_id?: string;
    text?: string;
    caption?: string;
    photo?: Array<{ file_id: string; width: number; height: number }>;
    voice?: { file_id: string; mime_type?: string };
    audio?: { file_id: string; mime_type?: string; file_name?: string };
    document?: { file_id: string; file_name?: string; mime_type?: string; file_size?: number };
  };
  callback_query?: {
    id: string;
    data?: string;
    message?: { chat: { id: number } };
  };
}

const chatLanguagePrefs = new Map<number, KoboLanguage>();
// NDPA 2023 Telegram Cloud AI Consent Gate (Local mode removed):
// Before running Cloud AI triage on forwarded messages/media, the user confirms the NDPA notice (`ndpa:allow`).
const chatCloudAiConsent = new Map<number, boolean>();
let lastPolledUpdateId = 0;

/** Voice notes use our own Tok234 server when configured, or Groq Whisper automatically otherwise. */
function voiceCopy(): string {
  if (isTok234Configured()) {
    return "You can also send a voice note (English, Pidgin, Yorùbá, Hausa or Igbo, up to 60 seconds).";
  }
  if (isGroqWhisperConfigured()) {
    return "You can also send a voice note (up to 60 seconds; never speak a PIN, OTP or BVN).";
  }
  return "Voice notes are not checked yet, so type what was said.";
}

export function getTelegramNdpaDisclosure(): string {
  const voiceDisclosure = isTok234Configured()
    ? "Voice notes are turned into text on our own server, which does not keep the recording, and only that text goes to AI."
    : isGroqWhisperConfigured()
    ? "Voice notes go to *Groq* (Whisper) to turn them into text (KòbòGuard does not keep the recording), and numbers/OTPs are hidden in that text before the scam check runs."
    : "Voice notes are not checked for now.";
  return [
    "*Before Using KòbòGuard Cloud AI on Telegram (NDPA Privacy Notice)*",
    "",
    "- *Cloud AI mode:* KòbòGuard checks messages, links, `.eml` files and screenshots using Cloud AI (*Local mode is disabled*).",
    `- *What leaves Telegram when you confirm:* the text of what you forward, with phone/account/card numbers, BVN/NIN and PINs/OTPs hidden, goes to *Google* (Gemini), *Groq* or *OpenRouter* (\`data_collection: deny\`). Screenshots are read on our own server and only the text goes to AI. ${voiceDisclosure} Hosting and storage: *Cloudflare*, *Upstash* (EU), *Supabase* (EU).`,
    "- *Retention:* pasted messages, links and APK files are not stored or logged; results stay in memory up to 15 minutes, and scam indicators are kept only as scrambled keyed hashes for 30 days. Full notice and data requests: the KòbòGuard privacy page.",
    "- *Confirm below:* Tap *Confirm Cloud AI* once to start checking messages in this chat.",
  ].join("\n");
}

/** Snapshot for the case where no voice server is configured (the default). */
export const TELEGRAM_NDPA_DISCLOSURE_MARKDOWN = getTelegramNdpaDisclosure();

export function getTelegramChatCloudConsent(chatId: number): boolean {
  return chatCloudAiConsent.get(chatId) === true;
}

export function setTelegramChatCloudConsentForTesting(chatId: number, allowed: boolean): void {
  chatCloudAiConsent.set(chatId, allowed);
}

export function clearTelegramBotStateForTesting(): void {
  chatLanguagePrefs.clear();
  chatCloudAiConsent.clear();
}

function getBotToken(): string {
  return (process.env.TELEGRAM_BOT_TOKEN ?? "").trim();
}

async function downloadTelegramFile(
  token: string,
  fileId: string,
  overrideName?: string,
  overrideMime?: string
): Promise<{ base64: string; mimeType: string; fileName: string } | null> {
  const metaRes = await fetch(
    `${TELEGRAM_API_BASE}/bot${token}/getFile?file_id=${encodeURIComponent(fileId)}`,
    { signal: AbortSignal.timeout(8000) }
  );
  if (!metaRes.ok) return null;
  const metaJson = (await metaRes.json()) as {
    ok?: boolean;
    result?: { file_path?: string; file_size?: number };
  };
  const filePath = metaJson.result?.file_path;
  if (!filePath || filePath.includes("..") || !/^[A-Za-z0-9_./-]+$/.test(filePath)) {
    return null;
  }
  if ((metaJson.result?.file_size ?? 0) > MAX_TG_FILE_BYTES) return null;

  const binRes = await fetch(`${TELEGRAM_API_BASE}/file/bot${token}/${filePath}`, {
    signal: AbortSignal.timeout(12_000),
  });
  if (!binRes.ok) return null;
  const contentLen = Number(binRes.headers.get("content-length") ?? "0");
  if (contentLen > MAX_TG_FILE_BYTES) {
    binRes.body?.cancel().catch(() => null);
    return null;
  }
  const arrayBuf = await binRes.arrayBuffer();
  if (arrayBuf.byteLength > MAX_TG_FILE_BYTES) return null;
  const base64 = Buffer.from(arrayBuf).toString("base64");

  const finalName = overrideName || filePath.split("/").pop() || "telegram_media";
  const lower = finalName.toLowerCase();
  const mimeType =
    lower.endsWith(".eml") || lower.endsWith(".email") || overrideMime === "message/rfc822"
      ? "message/rfc822"
      : lower.endsWith(".txt") || overrideMime === "text/plain"
      ? "text/plain"
      : lower.endsWith(".ogg") || lower.endsWith(".oga") || lower.endsWith(".opus")
      ? "audio/ogg"
      : lower.endsWith(".mp3")
      ? "audio/mpeg"
      : lower.endsWith(".m4a")
      ? "audio/mp4"
      : lower.endsWith(".webm")
      ? "audio/webm"
      : lower.endsWith(".flac")
      ? "audio/flac"
      : lower.endsWith(".wav")
      ? "audio/wav"
      : lower.endsWith(".png")
      ? "image/png"
      : "image/jpeg";

  return { base64, mimeType, fileName: finalName };
}

async function sendTelegramMessage(
  token: string,
  chatId: number,
  markdownText: string,
  customKeyboardRows?: Array<Array<{ text: string; callback_data: string }>>
): Promise<void> {
  const cloudAllowed = getTelegramChatCloudConsent(chatId);
  const keyboard = {
    inline_keyboard:
      customKeyboardRows ?? [
        [
          { text: "English", callback_data: "lang:English" },
          { text: "Pidgin", callback_data: "lang:Pidgin" },
        ],
        [
          { text: "Someone has my account", callback_data: "mode:rescue" },
          { text: "I want to secure my account", callback_data: "mode:harden" },
        ],
        ...(!cloudAllowed
          ? [[{ text: "Confirm Cloud AI (NDPA Notice)", callback_data: "ndpa:prompt" }]]
          : []),
      ],
  };

  const resp = await fetch(`${TELEGRAM_API_BASE}/bot${token}/sendMessage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      chat_id: chatId,
      text: markdownText,
      parse_mode: "Markdown",
      reply_markup: keyboard,
    }),
    signal: AbortSignal.timeout(8000),
  });

  // Fallback to plain text if Telegram Markdown parser rejects special characters
  if (!resp.ok) {
    await fetch(`${TELEGRAM_API_BASE}/bot${token}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id: chatId,
        text: markdownText.replace(/[*_`]/g, ""),
        reply_markup: keyboard,
      }),
      signal: AbortSignal.timeout(8000),
    });
  }
}

async function sendTelegramSpokenAlert(
  token: string,
  chatId: number,
  spokenSummary: string,
  language: KoboLanguage
): Promise<void> {
  try {
    const tts = await synthesizeKoboGuardTts({ text: spokenSummary, language });
    if (!tts.audioBase64) return;

    const wavBuffer = Buffer.from(tts.audioBase64, "base64");
    const formData = new FormData();
    formData.append("chat_id", String(chatId));
    formData.append("title", `KòbòGuard ${language} Safety Alert`);
    formData.append("caption", `KòbòGuard Voice Alert (${language})`);
    formData.append(
      "audio",
      new Blob([wavBuffer], { type: "audio/wav" }),
      `koboguard_${language.toLowerCase()}.wav`
    );

    await fetch(`${TELEGRAM_API_BASE}/bot${token}/sendAudio`, {
      method: "POST",
      body: formData,
      signal: AbortSignal.timeout(15_000),
    });
  } catch {
    // Non-blocking voice delivery
  }
}

export async function handleTelegramUpdate(
  update: TelegramUpdate,
  groupedUpdates: TelegramUpdate[] = []
): Promise<{ handled: boolean }> {
  const token = getBotToken();
  if (!token) return { handled: false };

  // Consent survives restarts/instances (lib/consent.ts): load it once per update, before any handler.
  const consentChatId = update.callback_query?.message?.chat?.id ?? update.message?.chat?.id;
  if (consentChatId !== undefined && chatCloudAiConsent.get(consentChatId) !== true) {
    if ((await loadTelegramConsentVersion(consentChatId)) === PRIVACY_NOTICE_VERSION) {
      chatCloudAiConsent.set(consentChatId, true);
    }
  }
  // Language choice also survives restarts (Upstash), so replies don't flip back to English.
  if (consentChatId !== undefined && !chatLanguagePrefs.has(consentChatId)) {
    const saved = await runUpstashPipeline([["GET", `koboguard:tg:lang:${consentChatId}`]]);
    const v = saved?.[0]?.result;
    if (v === "Pidgin" || v === "English") chatLanguagePrefs.set(consentChatId, v);
  }

  // Handle inline button taps (Language switch / Hijack Rescue / 60s Hardening)
  if (update.callback_query?.message?.chat?.id) {
    const chatId = update.callback_query.message.chat.id;
    const data = update.callback_query.data ?? "";
    await fetch(`${TELEGRAM_API_BASE}/bot${token}/answerCallbackQuery`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ callback_query_id: update.callback_query.id }),
      signal: AbortSignal.timeout(5000),
    }).catch(() => null);

    if (data.startsWith("lang:")) {
      const chosen: KoboLanguage = data.slice(5) === "Pidgin" ? "Pidgin" : "English";
      chatLanguagePrefs.set(chatId, chosen);
      await runUpstashPipeline([["SET", `koboguard:tg:lang:${chatId}`, chosen, "EX", 400 * 24 * 3600]]);
      await sendTelegramMessage(
        token,
        chatId,
        `*KòbòGuard language set to ${chosen}.*\nForward any suspicious SMS, link, email or screenshot to check it with Cloud AI. ${voiceCopy()}`
      );
      return { handled: true };
    }

    if (data === "ndpa:prompt") {
      await sendTelegramMessage(token, chatId, getTelegramNdpaDisclosure(), [
        [{ text: "Confirm Cloud AI (Accept NDPA Notice)", callback_data: "ndpa:allow" }],
      ]);
      return { handled: true };
    }

    if (data === "ndpa:allow") {
      chatCloudAiConsent.set(chatId, true);
      await saveTelegramConsent(chatId);
      await sendTelegramMessage(
        token,
        chatId,
        `*Cloud AI enabled for this chat.*\nForward any suspicious SMS, link, \`.eml\` file or screenshot to check it. ${voiceCopy()}`
      );
      return { handled: true };
    }

    const syntheticPrompt =
      data === "mode:rescue"
        ? "My account may have been taken over on WhatsApp or Telegram. Show me the recovery steps right now."
        : "I want to secure my account and protect my WhatsApp, Telegram, and SIM card.";
    const prefLang = chatLanguagePrefs.get(chatId) ?? "English";
    const allowCloud = getTelegramChatCloudConsent(chatId);
    const result = await runKoboGuardAgent({
      message: syntheticPrompt,
      targetLanguage: prefLang,
      localOnlyPrivacyMode: !allowCloud,
      clientLookupKey: `telegram:${chatId}`,
    });
    logAgentTelemetry({
      caseId: result.case_id,
      channel: "telegram",
      hashOnly: true,
      language: prefLang,
      mode: result.mode,
      verdict: result.verdict,
      confidenceScore: result.confidence_score,
      tacticTag: result.tactic_tag,
      impersonatedBrand: result.impersonated_brand,
      iocs: result.extracted_iocs,
    });
    await sendTelegramMessage(token, chatId, formatForTelegramMarkdown(result));
    if (allowCloud && result.tts_spoken_summary) {
      await sendTelegramSpokenAlert(token, chatId, result.tts_spoken_summary, prefLang);
    }
    return { handled: true };
  }

  const msg = update.message;
  if (!msg?.chat?.id) return { handled: false };

  const chatId = msg.chat.id;
  if (
    !telegramGlobalLimiter.allow("tg:global", 1).allowed ||
    !telegramChatLimiter.allow(`tg:${chatId}`, 1).allowed
  ) {
    await sendTelegramMessage(
      token,
      chatId,
      "Rate limit reached (max 6 checks per minute). Please wait a few seconds before forwarding another item."
    );
    return { handled: false };
  }
  // Same per-client daily quota as the web app (lib/sharedQuota.ts), keyed by Telegram chat.
  const dailyQuota = await consumeDailyScanQuota(`tg:${chatId}`);
  if (!dailyQuota.allowed) {
    await sendTelegramMessage(
      token,
      chatId,
      DAILY_QUOTA_MESSAGE[chatLanguagePrefs.get(chatId) ?? "English"]
    );
    return { handled: false };
  }

  const rawText = ((msg.text ?? msg.caption ?? "").trim()).slice(0, 6000);
  const prefLang = chatLanguagePrefs.get(chatId) ?? "English";

  if (rawText === "/start" || rawText === "/help" || rawText === "/privacy") {
    await sendTelegramMessage(
      token,
      chatId,
      [
        "*Welcome to KòbòGuard. Check before you act.*",
        "",
        `Forward any suspicious *SMS, email (.eml or headers), transfer alert, link or screenshot* in *English or Pidgin*. ${voiceCopy()}`,
        "",
        `- *Cloud AI Status:* *${
          getTelegramChatCloudConsent(chatId)
            ? "Enabled"
            : "Pending one-time NDPA confirmation"
        }*`,
        "- Tap *Someone has my account* below for immediate `##002#` call-forwarding recovery steps.",
      ].join("\n")
    );
    return { handled: true };
  }

  if (!getTelegramChatCloudConsent(chatId)) {
    await sendTelegramMessage(token, chatId, getTelegramNdpaDisclosure(), [
      [{ text: "Confirm Cloud AI (Accept NDPA Notice)", callback_data: "ndpa:allow" }],
    ]);
    return { handled: true };
  }

  const allMessages = [msg, ...groupedUpdates.map((u) => u.message).filter(Boolean)];
  const combinedCaption = allMessages
    .map((m) => (m?.text ?? m?.caption ?? "").trim())
    .filter(Boolean)
    .join("\n");

  const mediaItems: Array<{ name?: string; base64: string; mimeType: string }> = [];
  for (const m of allMessages) {
    if (!m) continue;
    if (m.photo?.length) {
      const dl = await downloadTelegramFile(token, m.photo[m.photo.length - 1].file_id);
      if (dl) mediaItems.push({ name: dl.fileName, base64: dl.base64, mimeType: dl.mimeType });
    } else if (m.voice?.file_id) {
      const dl = await downloadTelegramFile(token, m.voice.file_id);
      if (dl) mediaItems.push({ name: dl.fileName, base64: dl.base64, mimeType: dl.mimeType });
    } else if (m.audio?.file_id) {
      const dl = await downloadTelegramFile(token, m.audio.file_id);
      if (dl) mediaItems.push({ name: dl.fileName, base64: dl.base64, mimeType: dl.mimeType });
    } else if (m.document?.file_id) {
      const dName = (m.document.file_name ?? "").toLowerCase();
      const dMime = (m.document.mime_type ?? "").toLowerCase();
      const isInspectableDoc =
        dName.endsWith(".eml") ||
        dName.endsWith(".email") ||
        dName.endsWith(".txt") ||
        dMime === "message/rfc822" ||
        dMime === "text/plain" ||
        dMime.startsWith("image/") ||
        dMime.startsWith("audio/");
      if (isInspectableDoc && (m.document.file_size ?? 0) <= 5_000_000) {
        const dl = await downloadTelegramFile(
          token,
          m.document.file_id,
          m.document.file_name,
          m.document.mime_type
        );
        if (dl) mediaItems.push({ name: dl.fileName, base64: dl.base64, mimeType: dl.mimeType });
      }
    }
  }

  const docName = msg.document?.file_name;
  const allowCloud = getTelegramChatCloudConsent(chatId);
  const result = await runKoboGuardAgent({
    message: combinedCaption || rawText,
    targetLanguage: prefLang,
    mediaItems,
    mediaFileName: docName,
    localOnlyPrivacyMode: !allowCloud,
    clientLookupKey: `telegram:${chatId}`,
  });

  if (!result.guardrail_status?.blocked_category) {
    logAgentTelemetry({
      caseId: result.case_id,
      channel: "telegram",
      submitterKey: `telegram:${chatId}`,
      hashOnly: true,
      language: prefLang,
      mode: result.mode,
      verdict: result.verdict,
      confidenceScore: result.confidence_score,
      tacticTag: result.tactic_tag,
      impersonatedBrand: result.impersonated_brand,
      iocs: result.extracted_iocs,
    });
  }

  await sendTelegramMessage(token, chatId, formatForTelegramMarkdown(result));
  if (allowCloud && result.tts_spoken_summary) {
    await sendTelegramSpokenAlert(token, chatId, result.tts_spoken_summary, prefLang);
  }

  return { handled: true };
}

export async function getTelegramBotStatus(): Promise<{
  configured: boolean;
  ok: boolean;
  username?: string;
  firstName?: string;
  error?: string;
}> {
  const token = getBotToken();
  if (!token) return { configured: false, ok: false };
  try {
    const res = await fetch(`${TELEGRAM_API_BASE}/bot${token}/getMe`, {
      signal: AbortSignal.timeout(5000),
    });
    const data = (await res.json()) as {
      ok?: boolean;
      description?: string;
      result?: { username?: string; first_name?: string };
    };
    if (!data.ok) {
      return { configured: true, ok: false, error: data.description ?? "Invalid token" };
    }
    return {
      configured: true,
      ok: true,
      username: data.result?.username,
      firstName: data.result?.first_name,
    };
  } catch (err: unknown) {
    return {
      configured: true,
      ok: false,
      error: err instanceof Error ? err.message : "Connection failed",
    };
  }
}

export async function pollTelegramUpdatesOnce(): Promise<{ processed: number }> {
  const token = getBotToken();
  if (!token) return { processed: 0 };
  const offsetParam = lastPolledUpdateId > 0 ? `&offset=${lastPolledUpdateId + 1}` : "";
  const res = await fetch(`${TELEGRAM_API_BASE}/bot${token}/getUpdates?timeout=1${offsetParam}`, {
    signal: AbortSignal.timeout(6000),
  });
  if (!res.ok) return { processed: 0 };
  const data = (await res.json()) as { ok?: boolean; result?: TelegramUpdate[] };
  let processed = 0;
  const updates = data.result ?? [];
  const consumedIds = new Set<number>();
  for (let i = 0; i < updates.length; i += 1) {
    const upd = updates[i];
    lastPolledUpdateId = Math.max(lastPolledUpdateId, upd.update_id);
    if (consumedIds.has(upd.update_id)) continue;

    const groupId = upd.message?.media_group_id;
    const siblings: TelegramUpdate[] = [];
    if (groupId) {
      for (let j = i + 1; j < updates.length; j += 1) {
        if (updates[j].message?.media_group_id === groupId) {
          siblings.push(updates[j]);
          consumedIds.add(updates[j].update_id);
          lastPolledUpdateId = Math.max(lastPolledUpdateId, updates[j].update_id);
        }
      }
    }
    const out = await handleTelegramUpdate(upd, siblings);
    if (out.handled) processed += 1;
  }
  return { processed };
}

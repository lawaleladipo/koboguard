import { NextResponse } from "next/server";
import {
  MAX_VOICE_SECONDS,
  isGroqWhisperConfigured,
  isTok234Configured,
  isVoiceServerReachable,
} from "@/lib/tok234Client";

/**
 * GET /api/voice/status. Tells the page whether voice notes are set up (`enabled`) and whether a
 * transcriber (self-hosted Tok234 or automatic Groq Whisper fallback) can answer right now
 * (`available`). No addresses or tokens are exposed.
 */
export async function GET() {
  const tok234 = isTok234Configured();
  const groq = isGroqWhisperConfigured();
  const enabled = tok234 || groq;
  const available = tok234 ? (await isVoiceServerReachable()) || groq : groq;
  return NextResponse.json(
    { enabled, available, maxSeconds: MAX_VOICE_SECONDS },
    { headers: { "Cache-Control": "no-store" } }
  );
}

import { NextResponse } from "next/server";
import {
  MAX_VOICE_SECONDS,
  isVoiceServerReachable,
  isVoiceTranscriptionConfigured,
} from "@/lib/tok234Client";

/**
 * GET /api/voice/status. Tells the page whether voice notes are set up (`enabled`) and whether the
 * transcriber is answering right now (`available`). No addresses or tokens are exposed.
 */
export async function GET() {
  const enabled = isVoiceTranscriptionConfigured();
  const available = enabled ? await isVoiceServerReachable() : false;
  return NextResponse.json(
    { enabled, available, maxSeconds: MAX_VOICE_SECONDS },
    { headers: { "Cache-Control": "no-store" } }
  );
}

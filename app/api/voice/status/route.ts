import { NextResponse } from "next/server";
import { MAX_VOICE_SECONDS, isVoiceTranscriptionConfigured } from "@/lib/tok234Client";

/**
 * GET /api/voice/status. Tells the page whether voice notes can be read (a Tok234 server is
 * configured). No addresses or tokens are exposed, only a yes/no and the length limit.
 */
export async function GET() {
  return NextResponse.json(
    { enabled: isVoiceTranscriptionConfigured(), maxSeconds: MAX_VOICE_SECONDS },
    { headers: { "Cache-Control": "no-store" } }
  );
}

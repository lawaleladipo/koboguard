import { NextRequest, NextResponse, after } from "next/server";
import { constantTimeSha256Equal, verifyCtiRequestAuth } from "@/lib/ctiAuth";
import { claimTelegramUpdate } from "@/lib/telegramDedup";
import { logStructuredJson } from "@/lib/observability";
import {
  getTelegramBotStatus,
  handleTelegramUpdate,
  pollTelegramUpdatesOnce,
} from "@/lib/telegramBot";

export async function POST(req: NextRequest) {
  const expectedSecret = process.env.TELEGRAM_WEBHOOK_SECRET?.trim() ?? "";
  // Fail closed in ALL non-test environments (including ngrok dev tunnels!) unless TELEGRAM_WEBHOOK_SECRET is configured!
  if (
    !expectedSecret &&
    process.env.NODE_ENV !== "test" &&
    process.env.KOBOGUARD_ALLOW_INSECURE_TG_WEBHOOK !== "true"
  ) {
    return NextResponse.json(
      { error: "TELEGRAM_WEBHOOK_SECRET must be configured before accepting webhook POSTs." },
      { status: 503 }
    );
  }

  if (expectedSecret) {
    const gotSecret = req.headers.get("x-telegram-bot-api-secret-token")?.trim() ?? "";
    if (!(await constantTimeSha256Equal(gotSecret, expectedSecret))) {
      return NextResponse.json({ error: "Forbidden" }, { status: 403 });
    }
  }

  let update: { update_id?: unknown };
  try {
    const rawBody = await req.text();
    if (rawBody.length > 262_144) {
      return NextResponse.json({ error: "Payload too large" }, { status: 413 });
    }
    update = JSON.parse(rawBody);
  } catch {
    return NextResponse.json({ ok: true }); // malformed: acknowledge so Telegram doesn't retry
  }

  // Each update is processed exactly once, even if Telegram re-delivers it (lib/telegramDedup.ts).
  if (!(await claimTelegramUpdate(update.update_id))) {
    return NextResponse.json({ ok: true, duplicate: true });
  }

  // Acknowledge immediately; do the (possibly 30s+) OCR + AI check after the response is sent,
  // so Telegram never times out and re-delivers.
  after(async () => {
    try {
      await handleTelegramUpdate(update as Parameters<typeof handleTelegramUpdate>[0]);
    } catch (err: unknown) {
      logStructuredJson({
        level: "error",
        event: "telegram_webhook_error",
        error: err instanceof Error ? `${err.name}: ${err.message}` : "unknown_error",
      });
    }
  });
  return NextResponse.json({ ok: true });
}

export async function GET(req: NextRequest) {
  const identity = await verifyCtiRequestAuth(req);
  if (!identity.authorized) {
    return NextResponse.json({ error: "Unauthorized CTI analyst endpoint." }, { status: 401 });
  }

  const shouldPoll = req.nextUrl.searchParams.get("poll") === "1";
  const status = await getTelegramBotStatus();
  if (shouldPoll && status.ok) {
    const polled = await pollTelegramUpdatesOnce();
    return NextResponse.json({ ...status, polled });
  }
  return NextResponse.json(status);
}

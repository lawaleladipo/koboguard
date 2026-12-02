import { NextRequest, NextResponse } from "next/server";
import { getClientRateLimitKey } from "@/lib/clientIp";
import { verifyCtiRequestAuth } from "@/lib/ctiAuth";
import {
  MissingOpenRouterKeyError,
  OPENROUTER_FREE_ROUTER_URL,
  OPENROUTER_MISSING_KEY_MESSAGE,
  callOpenRouterResponses,
  normalizeOpenRouterModelSlug,
} from "@/lib/openRouterClient";
import { evaluateInputGuardrails } from "@/lib/securityGuardrails";
import { PermanentClientError, apiRateLimiter } from "@/lib/systemDesign";

/**
 * /api/openrouter — Authenticated Diagnostics Route ONLY (Removed from Public API List!)
 * Requires valid analyst authentication (`verifyCtiRequestAuth`) on BOTH `GET` and `POST`
 * so anonymous callers can NEVER use KòbòGuard's `OPENROUTER_API_KEY` as a free LLM relay.
 */
export async function GET(req: NextRequest) {
  const identity = await verifyCtiRequestAuth(req);
  if (!identity.authorized) {
    return NextResponse.json({ error: "Unauthorized diagnostics endpoint." }, { status: 401 });
  }

  const configured = Boolean(process.env.OPENROUTER_API_KEY?.trim());
  if (!configured) {
    return NextResponse.json(
      {
        ok: false,
        configured: false,
        error: OPENROUTER_MISSING_KEY_MESSAGE,
      },
      { status: 400 }
    );
  }

  const runLiveTest = req.nextUrl.searchParams.get("test") === "1";
  if (!runLiveTest) {
    return NextResponse.json({
      ok: true,
      configured: true,
      defaultModel: normalizeOpenRouterModelSlug(process.env.OPENROUTER_MODEL),
      routerUrl: OPENROUTER_FREE_ROUTER_URL,
    });
  }

  try {
    const model = req.nextUrl.searchParams.get("model") ?? undefined;
    const result = await callOpenRouterResponses({
      model,
      instructions:
        "You are KòbòGuard, a defensive cybersecurity assistant. Reply concisely in 2 sentences.",
      input:
        "Explain why dialing ##002# before requesting an SMS OTP reset helps defeat *21* call-forwarding hijacks.",
    });
    return NextResponse.json({ ok: true, configured: true, ...result });
  } catch (err: unknown) {
    const status = err instanceof PermanentClientError ? 400 : 502;
    return NextResponse.json(
      {
        ok: false,
        configured: true,
        error: err instanceof Error ? err.message : "OpenRouter request failed",
      },
      { status }
    );
  }
}

export async function POST(req: NextRequest) {
  const identity = await verifyCtiRequestAuth(req);
  if (!identity.authorized) {
    return NextResponse.json({ error: "Unauthorized diagnostics endpoint." }, { status: 401 });
  }

  const actor = getClientRateLimitKey(req);
  const rate = apiRateLimiter.allow(`openrouter:${actor}`, 1);
  if (!rate.allowed) {
    return NextResponse.json(
      { error: "Rate limit reached. Please retry shortly." },
      { status: 429, headers: { "Retry-After": String(rate.retryAfterSeconds) } }
    );
  }

  try {
    const body = await req.json().catch(() => ({}));
    const prompt =
      typeof body.prompt === "string" && body.prompt.trim()
        ? body.prompt.trim().slice(0, 1000)
        : "Summarize 3 key checks to spot a phishing domain or rogue 2FA recovery email.";
    const model = typeof body.model === "string" ? body.model.trim() : undefined;
    const strictModel = body.strictModel === true;

    const guard = evaluateInputGuardrails({
      userMessage: prompt,
      ocrText: "",
      hasMedia: false,
    });
    if (!guard.allowed) {
      return NextResponse.json(
        {
          ok: false,
          blockedCategory: guard.blockedCategory,
          error: guard.refusalHeadline ?? "Defensive cybersecurity prompts only.",
        },
        { status: 422 }
      );
    }

    const result = await callOpenRouterResponses({
      input: prompt,
      model,
      allowFreeFallbackOn402: !strictModel,
      instructions:
        "You are KòbòGuard, a defensive cybersecurity AI agent. Provide clear, accurate security guidance.",
    });

    return NextResponse.json({
      ok: true,
      ...result,
    });
  } catch (err: unknown) {
    if (err instanceof MissingOpenRouterKeyError) {
      return NextResponse.json(
        {
          ok: false,
          error: err.message,
          createKeyUrl: err.helpUrl,
        },
        { status: 400 }
      );
    }
    const status = err instanceof PermanentClientError ? 400 : 502;
    return NextResponse.json(
      {
        ok: false,
        error: err instanceof Error ? err.message : "OpenRouter request failed",
      },
      { status }
    );
  }
}

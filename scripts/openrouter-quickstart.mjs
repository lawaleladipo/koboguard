#!/usr/bin/env node
/**
 * KòbòGuard — End-to-End OpenRouter Quickstart & Fallback Verification (`@openrouter/sdk`)
 *
 * Usage:
 *   npm run openrouter:test
 *   npm run openrouter:test -- "google/gemma-4-31b-it:free"
 *   npm run openrouter:test -- "anthropic/claude-opus-5.5"
 *
 * Browse all available model slugs at: https://openrouter.ai/models
 */

import fs from "node:fs";
import path from "node:path";
import { OpenRouter } from "@openrouter/sdk";

// Load gitignored `.env.local` if `OPENROUTER_API_KEY` wasn't already exported in shell
if (!process.env.OPENROUTER_API_KEY) {
  const envLocalPath = path.resolve(process.cwd(), ".env.local");
  if (fs.existsSync(envLocalPath)) {
    const raw = fs.readFileSync(envLocalPath, "utf-8");
    for (const line of raw.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const eq = trimmed.indexOf("=");
      if (eq > 0) {
        const k = trimmed.slice(0, eq).trim();
        const v = trimmed.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
        if (!process.env[k]) process.env[k] = v;
      }
    }
  }
}

const apiKey = (process.env.OPENROUTER_API_KEY ?? "").trim();
if (!apiKey) {
  console.error(
    "\n[OpenRouter Setup Required]\n" +
      "OPENROUTER_API_KEY is not set in your environment or .env.local.\n" +
      "1. Create an API key at: https://openrouter.ai/keys\n" +
      "2. Add OPENROUTER_API_KEY=<your_key> to .env.local (never commit the key)\n" +
      "3. Re-run: npm run openrouter:test\n"
  );
  process.exit(1);
}

const requestedModel =
  process.argv[2]?.trim() ||
  process.env.OPENROUTER_MODEL?.trim() ||
  "openrouter/free";

const prompt =
  process.argv[3]?.trim() ||
  "Give 3 concise defensive cybersecurity bullets explaining how to spot a rogue burner 2FA login email (like @smtpany.com) and why dialing ##002# first prevents *21* OTP call-forwarding theft.";

const client = new OpenRouter({
  apiKey,
  httpReferer: "https://koboguard.app",
  appTitle: "KòbòGuard Cybersecurity AI",
});

async function main() {
  const t0 = Date.now();
  console.log(`→ Sending OpenRouter request via @openrouter/sdk (model slug: '${requestedModel}')...`);

  try {
    const response = await client.responses.send({
      responsesRequest: {
        model: requestedModel,
        input: prompt,
      },
    });

    if (!("output" in response)) {
      throw new Error("Expected a non-streaming OpenRouter response.");
    }
    if (response.status !== "completed") {
      throw new Error(response.error?.message ?? `Response ended with status '${response.status}'`);
    }

    const message = response.output.find((item) => item.type === "message");
    const text = message?.content?.find((part) => part.type === "output_text")?.text ?? "";

    console.log(`\n✓ OpenRouter Completed in ${Date.now() - t0} ms`);
    console.log(`  Requested Slug : ${requestedModel}`);
    console.log(`  Resolved Model : ${response.model}`);
    console.log(`  Response ID    : ${response.id}\n`);
    console.log(text.trim());
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`\n✗ OpenRouter Error (${requestedModel}): ${msg}`);
    if (/401|unauthorized/i.test(msg)) {
      console.error("  → Check or regenerate your OPENROUTER_API_KEY at https://openrouter.ai/keys");
    } else if (/402|credits|afford/i.test(msg)) {
      console.error(
        "  → That model slug requires paid credits. Add credits at https://openrouter.ai/settings/credits or pass a free slug like 'openrouter/free' or 'google/gemma-4-31b-it:free' (see https://openrouter.ai/models)."
      );
    }
    process.exit(1);
  }
}

main();

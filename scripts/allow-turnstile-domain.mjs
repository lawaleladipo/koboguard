#!/usr/bin/env node
/**
 * Safely adds one or more hostnames (for example `koboguard.vercel.app`) to the
 * existing KòbòGuard Cloudflare Turnstile widget (`NEXT_PUBLIC_TURNSTILE_SITE_KEY`)
 * via Cloudflare's PUT /accounts/:account_id/challenges/widgets/:sitekey endpoint.
 *
 * Security invariants:
 *  - Never prints `CLOUDFLARE_API_TOKEN` or `widget.secret`.
 *  - Normalises full URLs (`https://koboguard.vercel.app/`) down to bare hostnames
 *    (`koboguard.vercel.app`), which Cloudflare Turnstile requires.
 *  - Preserves existing widget name, mode, clearance_level, bot_fight_mode, and domains.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";

function normalizeHostname(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return "";
  try {
    if (/^https?:\/\//i.test(trimmed)) {
      return new URL(trimmed).hostname.toLowerCase();
    }
  } catch {
    // Fall through to manual stripping
  }
  return trimmed
    .replace(/^https?:\/\//i, "")
    .split("/")[0]
    .split(":")[0]
    .trim()
    .toLowerCase();
}

function readPublicSiteKeyFromDotEnv() {
  if (process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY?.trim()) {
    return process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY.trim();
  }
  const envLocalPath = path.join(process.cwd(), ".env.local");
  if (!fs.existsSync(envLocalPath)) return "";
  const lines = fs.readFileSync(envLocalPath, "utf8").split("\n");
  for (const line of lines) {
    const m = line.match(/^\s*NEXT_PUBLIC_TURNSTILE_SITE_KEY\s*=\s*(.+?)\s*$/);
    if (m) {
      return m[1].replace(/^['"]|['"]$/g, "").trim();
    }
  }
  return "";
}

function readTokenFileIfPresent() {
  const tokenFile = path.join(os.homedir(), ".cf-turnstile-token");
  if (!fs.existsSync(tokenFile)) return "";
  return fs.readFileSync(tokenFile, "utf8").trim();
}

function promptHidden(question) {
  return new Promise((resolve) => {
    if (!process.stdin.isTTY) {
      resolve("");
      return;
    }
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stderr,
      terminal: true,
    });
    process.stderr.write(question);
    const origWrite = rl._writeToOutput;
    rl._writeToOutput = function () {};
    rl.question("", (answer) => {
      rl._writeToOutput = origWrite;
      process.stderr.write("\n");
      rl.close();
      resolve(answer.trim());
    });
  });
}

async function cfApi(token, method, apiPath, body) {
  const res = await fetch(`https://api.cloudflare.com/client/v4${apiPath}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(15_000),
  });
  const json = await res.json().catch(() => null);
  if (!res.ok || !json?.success) {
    const errText = JSON.stringify(json?.errors ?? { status: res.status });
    throw new Error(`Cloudflare API ${method} ${apiPath} failed (${res.status}): ${errText}`);
  }
  return json.result;
}

async function main() {
  const rawDomains = process.argv.slice(2);
  const domainsToAdd = (rawDomains.length > 0 ? rawDomains : ["koboguard.vercel.app"])
    .map(normalizeHostname)
    .filter(Boolean);

  if (domainsToAdd.length === 0) {
    process.stderr.write("Usage: npm run turnstile:allow-domain -- koboguard.vercel.app\n");
    process.exit(1);
  }

  const sitekey = readPublicSiteKeyFromDotEnv();
  if (!sitekey) {
    process.stderr.write(
      "Missing NEXT_PUBLIC_TURNSTILE_SITE_KEY in environment or .env.local.\n"
    );
    process.exit(1);
  }

  let token = (process.env.CLOUDFLARE_API_TOKEN || "").trim() || readTokenFileIfPresent();
  if (!token) {
    token = await promptHidden(
      "Enter Cloudflare API token (Account.Turnstile:Edit permission, hidden input): "
    );
  }
  if (!token) {
    process.stderr.write(
      "No Cloudflare API token provided. Create a Custom Token with Account -> Turnstile -> Edit at https://dash.cloudflare.com/profile/api-tokens or add koboguard.vercel.app directly in https://dash.cloudflare.com/?to=/:account/turnstile\n"
    );
    process.exit(1);
  }

  let accountId = (process.env.CLOUDFLARE_ACCOUNT_ID || "").trim();
  if (!accountId) {
    const accounts = await cfApi(token, "GET", "/accounts");
    if (!Array.isArray(accounts) || accounts.length === 0) {
      throw new Error("Token cannot list Cloudflare accounts. Export CLOUDFLARE_ACCOUNT_ID first.");
    }
    if (accounts.length > 1) {
      const choices = accounts.map((a) => `${a.id} (${a.name})`).join(", ");
      throw new Error(`Multiple Cloudflare accounts found (${choices}). Export CLOUDFLARE_ACCOUNT_ID and re-run.`);
    }
    accountId = accounts[0].id;
  }

  const existing = await cfApi(
    token,
    "GET",
    `/accounts/${accountId}/challenges/widgets/${sitekey}`
  );

  const mergedDomains = Array.from(
    new Set([...(Array.isArray(existing.domains) ? existing.domains : []), ...domainsToAdd])
  );

  const putPayload = {
    name: existing.name,
    mode: existing.mode,
    domains: mergedDomains,
    bot_fight_mode: Boolean(existing.bot_fight_mode),
  };
  if (existing.clearance_level) {
    putPayload.clearance_level = existing.clearance_level;
  }
  if (typeof existing.offlabel === "boolean") {
    putPayload.offlabel = existing.offlabel;
  }
  if (existing.region) {
    putPayload.region = existing.region;
  }

  const updated = await cfApi(
    token,
    "PUT",
    `/accounts/${accountId}/challenges/widgets/${sitekey}`,
    putPayload
  );

  token = "";
  process.stdout.write(
    `${JSON.stringify(
      {
        ok: true,
        sitekey: updated.sitekey,
        name: updated.name,
        mode: updated.mode,
        domains: updated.domains,
      },
      null,
      2
    )}\n`
  );
}

main().catch((err) => {
  process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});

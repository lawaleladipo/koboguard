#!/usr/bin/env node
/**
 * Runs lib/scamCoverageEvalSet.ts against a RUNNING KòbòGuard server's real AI waterfall and
 * reports, per scam type, whether each case was flagged. Uses your configured AI keys (one scan
 * per case, ~18 scans), so run it deliberately, not in CI.
 *
 *   npm run eval:coverage                         # against http://localhost:3000
 *   KOBOGUARD_BASE_URL=https://staging.example npm run eval:coverage
 *
 * The server must accept requests from this machine (no Turnstile on the target, or run locally).
 */
import { readFileSync } from "node:fs";

const base = (process.env.KOBOGUARD_BASE_URL || "http://localhost:3000").replace(/\/+$/, "");
const src = readFileSync(new URL("../lib/scamCoverageEvalSet.ts", import.meta.url), "utf8");
const version = readFileSync(new URL("../lib/privacyNoticeVersion.ts", import.meta.url), "utf8").match(
  /PRIVACY_NOTICE_VERSION = "([^"]+)"/
)[1];

// Parse the case objects out of the TS source (keeps this script dependency-free).
const cases = [...src.matchAll(/id: "([^"]+)",\s*scamType: "([^"]+)",\s*lang: "(English|Pidgin)",\s*input:\s*"((?:[^"\\]|\\.)*)"/g)].map(
  (m) => ({ id: m[1], scamType: m[2], lang: m[3], input: JSON.parse(`"${m[4]}"`) })
);
const caught = new Set(["SCAM_DETECTED", "SUSPICIOUS", "ACTIVE_HIJACK"]);

const rows = [];
for (const c of cases) {
  const res = await fetch(`${base}/api/agent`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      message: c.input,
      targetLanguage: c.lang,
      cloudAiConsentConfirmed: true,
      consentNoticeVersion: version,
    }),
  });
  const j = await res.json().catch(() => ({}));
  rows.push({ ...c, status: res.status, verdict: j.verdict ?? j.error ?? "?" });
  process.stderr.write(".");
}
process.stderr.write("\n");

const ok = rows.filter((r) => caught.has(r.verdict)).length;
const out = [
  `# Scam-type coverage vs ${base}: ${ok}/${rows.length} flagged`,
  "",
  "| Scam type | Case | Lang | Verdict | |",
  "|---|---|---|---|---|",
  ...rows.map((r) => `| ${r.scamType} | ${r.id} | ${r.lang} | ${r.verdict} | ${caught.has(r.verdict) ? "PASS" : "FAIL"} |`),
];
process.stdout.write(`${out.join("\n")}\n`);

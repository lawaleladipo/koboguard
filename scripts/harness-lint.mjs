#!/usr/bin/env node
/**
 * KòbòGuard Structural Harness & Docker Hardening Linter (`npm run harness:lint`)
 * Prints clear TEACHING diagnostics (What Failed + Exact Fix) so agents and humans self-repair fast.
 */

import fs from "node:fs";
import path from "node:path";

const rootDir = process.cwd();
const readSafe = (rel) => {
  const p = path.join(rootDir, rel);
  return fs.existsSync(p) ? fs.readFileSync(p, "utf-8") : null;
};

const failures = [];
const passes = [];

function check(id, title, ok, whatFailed, howToFix) {
  if (ok) {
    passes.push(`✓ [${id}] ${title}`);
  } else {
    failures.push(`✗ [${id}] ${title}\n    WHAT FAILED: ${whatFailed}\n    HOW TO FIX:  ${howToFix}`);
  }
}

// 1. AGENTS.md budget & docs map
const agentsMd = readSafe("AGENTS.md") ?? "";
const lines = agentsMd ? agentsMd.split("\n").length : 0;
const docs = ["docs/architecture.md", "docs/testing-and-evals.md", "docs/docker-hardening.md"];
const missingDocs = docs.filter((d) => !agentsMd.includes(d) || !fs.existsSync(path.join(rootDir, d)));
check(
  "harness-agents-map",
  `AGENTS.md concise map (${lines} lines <= 120) + valid docs/ pointers`,
  lines > 10 && lines <= 120 && missingDocs.length === 0,
  `AGENTS.md has ${lines} lines or missing doc files: ${missingDocs.join(", ")}`,
  "Keep AGENTS.md <= 120 lines and move detailed specs into docs/*.md linked on demand."
);

// 2. PROGRESS.md & scripts/setup.sh
check(
  "harness-shift-notes",
  "PROGRESS.md shift notes & scripts/setup.sh bootstrap script present",
  fs.existsSync(path.join(rootDir, "PROGRESS.md")) && fs.existsSync(path.join(rootDir, "scripts/setup.sh")),
  "PROGRESS.md or scripts/setup.sh is missing.",
  "Maintain PROGRESS.md for session handoffs and scripts/setup.sh for one-command boot checks."
);

// 3. features.json ledger
let features = [];
try {
  features = JSON.parse(readSafe("features.json") ?? "[]");
} catch {
  features = [];
}
const validFeatures = features.filter(
  (f) => f.passes === true && fs.existsSync(path.join(rootDir, f.verification))
);
check(
  "harness-features-json",
  `features.json structured verification ledger (${validFeatures.length}/${features.length} passing)`,
  features.length >= 6 && validFeatures.length === features.length,
  `Only ${validFeatures.length}/${features.length} features are verified passing.`,
  "Verify each feature with tests before setting passes=true in features.json."
);

// 4. Hardened Dockerfile & .dockerignore
const dockerfile = readSafe("Dockerfile") ?? "";
const dockerignore = readSafe(".dockerignore") ?? "";
check(
  "docker-image-hardening",
  "Multi-stage pinned Dockerfile + non-root USER + JSON exec CMD + /api/health HEALTHCHECK",
  (dockerfile.match(/^FROM\s+/gm) ?? []).length >= 3 &&
    !/^FROM\s+\S+:latest/m.test(dockerfile) &&
    /^USER\s+(?!root\b)\w+/m.test(dockerfile) &&
    /CMD\s+\["node",\s*"server\.js"\]/.test(dockerfile) &&
    dockerfile.includes("/api/health") &&
    dockerignore.includes(".env"),
  "Dockerfile/.dockerignore violated multi-stage, pinned tag, non-root USER, JSON CMD, or secret exclusion.",
  "Use 3-stage node:22.14-bookworm-slim, USER koboguard, JSON CMD [\"node\", \"server.js\"], and ignore .env* in .dockerignore."
);

// 5. Hardened docker-compose.yml
const compose = readSafe("docker-compose.yml") ?? "";
check(
  "docker-compose-hardening",
  "docker-compose.yml: 127.0.0.1 bind, read_only rootfs, tmpfs, named volume, cap_drop=ALL, log rotation",
  compose.includes("127.0.0.1:3005:3005") &&
    /read_only:\s*true/.test(compose) &&
    compose.includes("/tmp:") &&
    compose.includes("koboguard-cti-data:/var/lib/koboguard") &&
    /cap_drop:\s*\n\s*-\s*ALL/.test(compose) &&
    !compose.includes("docker.sock") &&
    compose.includes("max-size"),
  "docker-compose.yml missed localhost binding, read_only rootfs, tmpfs, named volume, cap_drop=ALL, or log rotation.",
  "Bind 127.0.0.1:3005:3005, set read_only: true + tmpfs + named volume, cap_drop: [ALL], and never mount docker.sock."
);

// 6. Source code console.log, secret hygiene & API MIME contract for .eml
let badConsole = null;
let badSecret = null;
const streamRouteTxt = readSafe("app/api/agent/stream/route.ts") ?? "";
const agentRouteTxt = readSafe("app/api/agent/route.ts") ?? "";
// Both routes share one parser (lib/agentRequest.ts): the MIME list lives there, and each route
// must actually use it (so neither can drift back to its own, weaker parsing).
const agentRequestTxt = readSafe("lib/agentRequest.ts") ?? "";
const sharedParserHasEml =
  agentRequestTxt.includes("message/rfc822") &&
  agentRequestTxt.includes("application/eml") &&
  agentRequestTxt.includes("text/plain");
const routesUseSharedParser =
  streamRouteTxt.includes("parseAgentRequest(") && agentRouteTxt.includes("parseAgentRequest(");
const emlMimeSupported = sharedParserHasEml && routesUseSharedParser;
check(
  "api-eml-mime-contract",
  "Both /api/agent and /api/agent/stream allow message/rfc822 (.eml) uploads via lib/agentRequest.ts",
  emlMimeSupported,
  "lib/agentRequest.ts ALLOWED_MIME_PREFIXES omitted message/rfc822, or a scan route no longer calls parseAgentRequest().",
  "Keep 'message/rfc822', 'application/eml', and 'text/plain' in lib/agentRequest.ts and parse both routes with parseAgentRequest()."
);
const secretRx = /(AQ\.Ab8RN6[A-Za-z0-9_-]{20,}|sk-or-v1-[a-f0-9]{32,}|gsk_[A-Za-z0-9]{30,})/;
function walk(dir) {
  if (!fs.existsSync(dir)) return;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) walk(full);
    else if (/\.(ts|tsx|js|mjs)$/.test(ent.name)) {
      const txt = fs.readFileSync(full, "utf-8");
      if (/\bconsole\.log\s*\(/.test(txt) && !badConsole) badConsole = path.relative(rootDir, full);
      if (secretRx.test(txt) && !badSecret) badSecret = path.relative(rootDir, full);
    }
  }
}
walk(path.join(rootDir, "app"));
walk(path.join(rootDir, "lib"));
check(
  "security-hygiene",
  "Zero console.log debug statements & zero hardcoded secrets in app/ and lib/",
  !badConsole && !badSecret,
  badConsole ? `Found console.log in ${badConsole}` : `Found hardcoded key in ${badSecret}`,
  "Use logStructuredJson() in lib/observability.ts and read keys strictly from process.env."
);

for (const p of passes) process.stdout.write(`${p}\n`);
if (failures.length > 0) {
  for (const f of failures) process.stderr.write(`\n${f}\n`);
  process.exit(1);
}
process.stdout.write(`\nAll ${passes.length}/${passes.length} Harness & Docker Hardening sensors PASSED.\n`);

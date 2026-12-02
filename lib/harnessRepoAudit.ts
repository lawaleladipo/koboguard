/**
 * KòbòGuard Structural Harness & Docker Hardening Sensor (`lib/harnessRepoAudit.ts`):
 * - Implements Harness Engineering (Page 4/5: "Prefer checks that are code" & "Make error messages teach")
 *   and Docker in 5 Pages (Pages 1–5 container hardening invariants).
 */

import fs from "node:fs";
import path from "node:path";

export interface StructuralCheckResult {
  id: string;
  category: "harness_engineering" | "docker_hardening" | "security_hygiene";
  title: string;
  passed: boolean;
  whatFailed?: string;
  howToFix?: string;
}

export interface FeatureLedgerItem {
  id: string;
  feature: string;
  verification: string;
  passes: boolean;
}

export function runStructuralHarnessAndDockerAudit(rootDir = process.cwd()): {
  passed: boolean;
  passedCount: number;
  totalChecks: number;
  agentsMdLines: number;
  featuresSummary: { total: number; passing: number; items: FeatureLedgerItem[] };
  checks: StructuralCheckResult[];
} {
  const checks: StructuralCheckResult[] = [];
  const readSafe = (rel: string) => {
    const p = path.join(rootDir, rel);
    return fs.existsSync(p) ? fs.readFileSync(p, "utf-8") : null;
  };

  // 1. AGENTS.md map budget (`<= 120` lines) & valid on-demand doc links
  const agentsMd = readSafe("AGENTS.md") ?? "";
  const agentsMdLines = agentsMd ? agentsMd.split("\n").length : 0;
  const requiredDocs = [
    "docs/architecture.md",
    "docs/testing-and-evals.md",
    "docs/docker-hardening.md",
  ];
  const missingDocs = requiredDocs.filter(
    (d) => !agentsMd.includes(d) || !fs.existsSync(path.join(rootDir, d))
  );
  checks.push({
    id: "harness-agents-md-map",
    category: "harness_engineering",
    title: "AGENTS.md is a concise <120-line map pointing to deeper docs/",
    passed: agentsMdLines > 10 && agentsMdLines <= 120 && missingDocs.length === 0,
    ...(agentsMdLines > 120 || agentsMdLines <= 10 || missingDocs.length > 0
      ? {
          whatFailed: `AGENTS.md has ${agentsMdLines} lines or missing doc links (${missingDocs.join(", ")}).`,
          howToFix:
            "Keep AGENTS.md between 20 and 120 lines and ensure docs/architecture.md, docs/testing-and-evals.md, and docs/docker-hardening.md exist and are linked.",
        }
      : {}),
  });

  // 2. Shift notes (`PROGRESS.md`) & setup script (`scripts/setup.sh`) exist
  const hasShiftFiles =
    fs.existsSync(path.join(rootDir, "PROGRESS.md")) &&
    fs.existsSync(path.join(rootDir, "scripts/setup.sh"));
  checks.push({
    id: "harness-shift-notes-and-setup",
    category: "harness_engineering",
    title: "Session amnesia cure: PROGRESS.md shift notes & scripts/setup.sh present",
    passed: hasShiftFiles,
    ...(!hasShiftFiles
      ? {
          whatFailed: "PROGRESS.md or scripts/setup.sh is missing.",
          howToFix:
            "Create PROGRESS.md summarizing current state/next steps and scripts/setup.sh to bootstrap verification in one command.",
        }
      : {}),
  });

  // 3. Structured `features.json` checklist
  let featureItems: FeatureLedgerItem[] = [];
  try {
    const rawFeat = readSafe("features.json");
    if (rawFeat) featureItems = JSON.parse(rawFeat) as FeatureLedgerItem[];
  } catch {
    featureItems = [];
  }
  const passingFeatures = featureItems.filter(
    (f) => f.passes === true && fs.existsSync(path.join(rootDir, f.verification))
  ).length;
  checks.push({
    id: "harness-features-json-ledger",
    category: "harness_engineering",
    title: "Structured features.json checklist with verified file targets",
    passed: featureItems.length >= 6 && passingFeatures === featureItems.length,
    ...(featureItems.length < 6 || passingFeatures !== featureItems.length
      ? {
          whatFailed: `Only ${passingFeatures}/${featureItems.length} features in features.json have passes=true and valid verification paths.`,
          howToFix:
            "Keep features in features.json with real verification file paths and flip passes=true only after tests pass.",
        }
      : {}),
  });

  // 4. Docker multi-stage, pinned base, non-root USER, JSON exec CMD, real HEALTHCHECK, .dockerignore
  const dockerfile = readSafe("Dockerfile") ?? "";
  const dockerignore = readSafe(".dockerignore") ?? "";
  const hasMultiStage = (dockerfile.match(/^FROM\s+/gm) ?? []).length >= 3;
  const noFloatingLatest = !/^FROM\s+\S+:latest/m.test(dockerfile);
  const hasNonRootUser = /^USER\s+(?!root\b)\w+/m.test(dockerfile);
  const hasJsonExecCmd = /CMD\s+\["node",\s*"server\.js"\]/.test(dockerfile);
  const hasRealHealthcheck =
    /HEALTHCHECK/.test(dockerfile) && dockerfile.includes("/api/health");
  const ignoresSecretsAndGit =
    dockerignore.includes(".env") &&
    dockerignore.includes(".git") &&
    dockerignore.includes("node_modules");

  const dockerImageOk =
    hasMultiStage &&
    noFloatingLatest &&
    hasNonRootUser &&
    hasJsonExecCmd &&
    hasRealHealthcheck &&
    ignoresSecretsAndGit;
  checks.push({
    id: "docker-multistage-nonroot-exec",
    category: "docker_hardening",
    title: "Multi-stage pinned Dockerfile, .dockerignore, non-root USER, JSON CMD & /api/health probe",
    passed: dockerImageOk,
    ...(!dockerImageOk
      ? {
          whatFailed:
            "Dockerfile or .dockerignore missed one of: 3-stage build, pinned tag, non-root USER, JSON exec CMD [\"node\",\"server.js\"], /api/health HEALTHCHECK, or .env/.git exclusion.",
          howToFix:
            "Pin node:22.x-bookworm-slim, copy lockfiles before source, set USER koboguard, use JSON exec CMD [\"node\", \"server.js\"] for SIGTERM delivery, and exclude .env* in .dockerignore.",
        }
      : {}),
  });

  // 5. docker-compose.yml network/storage/capability hardening
  const compose = readSafe("docker-compose.yml") ?? "";
  const hasLocalhostBind = compose.includes("127.0.0.1:3005:3005");
  const hasReadOnlyRoot = /read_only:\s*true/.test(compose);
  const hasTmpfs = compose.includes("/tmp:") && compose.includes("/run/secrets");
  const hasNamedVolume = compose.includes("koboguard-cti-data:/var/lib/koboguard");
  const hasCapDropAll = /cap_drop:\s*\n\s*-\s*ALL/.test(compose);
  const noDockerSock = !compose.includes("docker.sock");
  const hasLogRotation = compose.includes("max-size") && compose.includes("max-file");
  const hasCgroupCaps = compose.includes("mem_limit") && compose.includes("cpus");

  const composeHardened =
    hasLocalhostBind &&
    hasReadOnlyRoot &&
    hasTmpfs &&
    hasNamedVolume &&
    hasCapDropAll &&
    noDockerSock &&
    hasLogRotation &&
    hasCgroupCaps;
  checks.push({
    id: "docker-compose-runtime-hardening",
    category: "docker_hardening",
    title: "Compose: 127.0.0.1 bind, read_only rootfs, tmpfs, named volume, cap_drop=ALL, cgroups & log rotation",
    passed: composeHardened,
    ...(!composeHardened
      ? {
          whatFailed:
            "docker-compose.yml is missing localhost port binding, read_only rootfs, tmpfs, named volume, cap_drop=ALL, cgroup limits, or log rotation.",
          howToFix:
            "Bind ports to 127.0.0.1:3005:3005, set read_only: true with /tmp tmpfs and named volume, drop ALL capabilities, never mount docker.sock, and configure json-file max-size/max-file.",
        }
      : {}),
  });

  // 6. Zero stray console.log & zero hardcoded live API keys in app/ & lib/
  const scanDirs = ["app", "lib"];
  let debugLeakFile: string | null = null;
  let secretLeakFile: string | null = null;
  // Pattern checks real keys (>=20 alnum chars after prefix), ignoring sanitizer regexes/test fixtures
  const realSecretRx = /(AQ\.Ab8RN6[A-Za-z0-9_-]{20,}|sk-or-v1-[a-f0-9]{32,}|gsk_[A-Za-z0-9]{30,})/;

  const walk = (dir: string) => {
    if (!fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (/\.(ts|tsx|js|mjs)$/.test(entry.name)) {
        const text = fs.readFileSync(full, "utf-8");
        if (/\bconsole\.log\s*\(/.test(text) && !debugLeakFile) {
          debugLeakFile = path.relative(rootDir, full);
        }
        if (realSecretRx.test(text) && !secretLeakFile) {
          secretLeakFile = path.relative(rootDir, full);
        }
      }
    }
  };
  for (const d of scanDirs) walk(path.join(rootDir, d));

  checks.push({
    id: "security-zero-console-and-secrets",
    category: "security_hygiene",
    title: "Zero console.log debug leaks & zero hardcoded API keys in app/ and lib/",
    passed: !debugLeakFile && !secretLeakFile,
    ...(debugLeakFile || secretLeakFile
      ? {
          whatFailed: debugLeakFile
            ? `Found console.log in ${debugLeakFile}.`
            : `Found hardcoded secret literal in ${secretLeakFile}.`,
          howToFix:
            "Use logStructuredJson() from @/lib/observability instead of console.log, and read all API keys strictly from process.env (.env.local).",
        }
      : {}),
  });

  const passedCount = checks.filter((c) => c.passed).length;
  return {
    passed: passedCount === checks.length,
    passedCount,
    totalChecks: checks.length,
    agentsMdLines,
    featuresSummary: {
      total: featureItems.length,
      passing: passingFeatures,
      items: featureItems,
    },
    checks,
  };
}

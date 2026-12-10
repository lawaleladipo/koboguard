#!/usr/bin/env node
/**
 * Computes a deterministic 12-hex build ID over app/, components/, and lib/
 * and stamps `BUILD_ID` into `public/sw.js` so every build gets its own
 * Service Worker cache name (`koboguard-build-<buildId>`).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function walkFiles(relDir, acc = []) {
  const absDir = path.join(rootDir, relDir);
  if (!fs.existsSync(absDir)) return acc;
  for (const ent of fs.readdirSync(absDir, { withFileTypes: true })) {
    if (ent.name.startsWith(".")) continue;
    const rel = path.posix.join(relDir, ent.name);
    if (ent.isDirectory()) {
      walkFiles(rel, acc);
    } else if (ent.isFile() && rel !== "lib/buildStamp.ts") {
      acc.push(rel);
    }
  }
  return acc;
}

export function computeAppBuildId() {
  const files = [
    ...walkFiles("app"),
    ...walkFiles("components"),
    ...walkFiles("lib"),
  ].sort((a, b) => a.localeCompare(b));
  const h = crypto.createHash("sha256");
  for (const rel of files) {
    const digest = crypto.createHash("sha256").update(fs.readFileSync(path.join(rootDir, rel))).digest("hex");
    h.update(`${rel}\0${digest}\n`);
  }
  return h.digest("hex").slice(0, 12);
}

const buildId = computeAppBuildId();
const swPath = path.join(rootDir, "public/sw.js");
if (fs.existsSync(swPath)) {
  const raw = fs.readFileSync(swPath, "utf-8");
  const next = raw.replace(
    /const BUILD_ID = "[^"]*";/,
    `const BUILD_ID = "${buildId}";`
  );
  if (next !== raw) {
    fs.writeFileSync(swPath, next, "utf-8");
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.stdout.write(`Stamped public/sw.js with BUILD_ID=${buildId}\n`);
}

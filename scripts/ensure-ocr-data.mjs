#!/usr/bin/env node
/**
 * Ensures `ocr-data/eng.traineddata` exists before `next build` so Vercel serverless functions
 * and standalone builds bundle English OCR language data read-only without downloading 5 MB into
 * `/tmp` on cold start. Reuses `.ocr-cache/eng.traineddata` locally when already present.
 */
import fs from "node:fs";
import path from "node:path";
import { createWorker } from "tesseract.js";

const rootDir = process.cwd();
const targetDir = path.join(rootDir, "ocr-data");
const targetFile = path.join(targetDir, "eng.traineddata");
const localCacheFile = path.join(rootDir, ".ocr-cache", "eng.traineddata");

fs.mkdirSync(targetDir, { recursive: true });

if (fs.existsSync(targetFile) && fs.statSync(targetFile).size >= 1_000_000) {
  process.stdout.write(`ensure-ocr-data: ready (${fs.statSync(targetFile).size} bytes)\n`);
  process.exit(0);
}

if (fs.existsSync(localCacheFile) && fs.statSync(localCacheFile).size >= 1_000_000) {
  fs.copyFileSync(localCacheFile, targetFile);
  process.stdout.write(`ensure-ocr-data: copied from .ocr-cache (${fs.statSync(targetFile).size} bytes)\n`);
  process.exit(0);
}

const worker = await createWorker("eng", 1, { cachePath: targetDir });
await worker.terminate();

if (!fs.existsSync(targetFile) || fs.statSync(targetFile).size < 1_000_000) {
  process.stderr.write(`ensure-ocr-data: ${targetFile} missing or incomplete\n`);
  process.exit(1);
}
process.stdout.write(`ensure-ocr-data: downloaded (${fs.statSync(targetFile).size} bytes)\n`);

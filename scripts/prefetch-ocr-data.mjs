#!/usr/bin/env node
/**
 * Downloads tesseract's English language data ONCE, at Docker image build time, into the folder
 * given as the first argument (default ./ocr-data). The runtime image then reads it read-only via
 * KOBOGUARD_OCR_DATA_DIR (lib/ocrPool.ts), instead of downloading 5MB into a 64MB /tmp on every
 * cold start. `.ocr-cache` is git- and docker-ignored, so CI-built images need this step.
 *
 * Usage: node scripts/prefetch-ocr-data.mjs /app/ocr-data
 */
import fs from "node:fs";
import path from "node:path";
import { createWorker } from "tesseract.js";

const dir = path.resolve(process.argv[2] ?? "ocr-data");
fs.mkdirSync(dir, { recursive: true });

const worker = await createWorker("eng", 1, { cachePath: dir });
await worker.terminate();

const file = path.join(dir, "eng.traineddata");
if (!fs.existsSync(file) || fs.statSync(file).size < 1_000_000) {
  process.stderr.write(`prefetch-ocr-data: ${file} missing or too small\n`);
  process.exit(1);
}
process.stdout.write(`prefetch-ocr-data: ${file} (${fs.statSync(file).size} bytes)\n`);

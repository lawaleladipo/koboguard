/**
 * Shared, bounded OCR (docs/LAUNCH_PLAN.md, item 23).
 *
 * Before: every request created its own tesseract worker (~100-200MB each) and terminated it after,
 * with up to 25 concurrent streams allowed, 3-5 simultaneous screenshot checks could exhaust the
 * 512MB container. Each cold worker also re-read (or re-downloaded) the 5MB language data.
 *
 * Now: a small pool of long-lived workers (`KOBOGUARD_OCR_WORKERS`, default 1) serves all requests.
 * Extra work waits in a bounded queue (`KOBOGUARD_OCR_MAX_QUEUE`, default 12 frames); beyond that,
 * or after waiting too long, a frame is returned unread (text "") rather than piling up memory , 
 * the check then says it couldn't fully read the screenshot instead of the process dying.
 * A worker that errors or times out is terminated and replaced.
 *
 * Language data: `KOBOGUARD_OCR_DATA_DIR` (baked into the Docker image by
 * scripts/prefetch-ocr-data.mjs, read-only) or the local `.ocr-cache` in development.
 */

import fs from "node:fs";
import path from "node:path";
import { createWorker } from "tesseract.js";
import { withTimeout } from "@/lib/systemDesign";

type TesseractWorker = Awaited<ReturnType<typeof createWorker>>;

const INIT_TIMEOUT_MS = 12_000;
const FRAME_TIMEOUT_MS = 10_000;
const MAX_QUEUE_WAIT_MS = 15_000;

function poolSize(): number {
  const n = Number(process.env.KOBOGUARD_OCR_WORKERS ?? "1");
  return Number.isFinite(n) && n >= 1 && n <= 4 ? Math.floor(n) : 1;
}

function maxQueue(): number {
  const n = Number(process.env.KOBOGUARD_OCR_MAX_QUEUE ?? "12");
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : 12;
}

function resolveOcrDataDir(): { cachePath: string; readOnly: boolean } {
  const candidates = [
    process.env.KOBOGUARD_OCR_DATA_DIR?.trim(),
    path.join(process.cwd(), "ocr-data"),
  ].filter((d): d is string => Boolean(d));

  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, "eng.traineddata"))) {
      return { cachePath: dir, readOnly: true };
    }
  }

  if (!process.env.VERCEL) {
    const localDir = path.join(process.cwd(), ".ocr-cache");
    try {
      fs.mkdirSync(localDir, { recursive: true });
      return { cachePath: localDir, readOnly: false };
    } catch {
      // Fall through to /tmp
    }
  }

  const tmpDir = path.join("/tmp", "koboguard-ocr-cache");
  try {
    fs.mkdirSync(tmpDir, { recursive: true });
  } catch {
    // ignore
  }
  return { cachePath: tmpDir, readOnly: false };
}

interface Slot {
  worker: TesseractWorker | null;
  busy: boolean;
  onError: ((err: unknown) => void) | null;
}

const globalForOcr = globalThis as unknown as {
  koboOcrPool?: { slots: Slot[]; waiters: Array<(slot: Slot | null) => void> };
};
const pool =
  globalForOcr.koboOcrPool ??
  (globalForOcr.koboOcrPool = { slots: [], waiters: [] });

export function ocrPoolStats() {
  return {
    size: poolSize(),
    started: pool.slots.filter((s) => s.worker).length,
    busy: pool.slots.filter((s) => s.busy).length,
    waiting: pool.waiters.length,
  };
}

async function ensureWorker(slot: Slot): Promise<TesseractWorker> {
  if (slot.worker) return slot.worker;
  const { cachePath, readOnly } = resolveOcrDataDir();
  const initFailure = new Promise<never>((_, reject) => {
    slot.onError = (err) => reject(err instanceof Error ? err : new Error(String(err)));
  });
  try {
    slot.worker = await withTimeout(
      Promise.race([
        createWorker("eng", 1, {
          cachePath,
          ...(readOnly ? { cacheMethod: "readOnly" } : {}),
          // Route tesseract.js Worker error messages into the in-flight promise
          // instead of tesseract's default `throw Error(err)` (which crashes Node with an uncaught exception).
          errorHandler: (err: unknown) => {
            slot.onError?.(err);
          },
        }),
        initFailure,
      ]),
      INIT_TIMEOUT_MS,
      "tesseract-init"
    );
    return slot.worker;
  } finally {
    slot.onError = null;
  }
}

async function discardWorker(slot: Slot): Promise<void> {
  const w = slot.worker;
  slot.worker = null;
  if (w) await w.terminate().catch(() => null);
}

function acquire(): Promise<Slot | null> {
  while (pool.slots.length < poolSize()) pool.slots.push({ worker: null, busy: false, onError: null });
  const free = pool.slots.find((s) => !s.busy);
  if (free) {
    free.busy = true;
    return Promise.resolve(free);
  }
  if (pool.waiters.length >= maxQueue()) return Promise.resolve(null);
  return new Promise((resolve) => {
    const waiter = (slot: Slot | null) => {
      clearTimeout(timer);
      resolve(slot);
    };
    const timer = setTimeout(() => {
      const i = pool.waiters.indexOf(waiter);
      if (i >= 0) pool.waiters.splice(i, 1);
      resolve(null);
    }, MAX_QUEUE_WAIT_MS);
    pool.waiters.push(waiter);
  });
}

function release(slot: Slot): void {
  const next = pool.waiters.shift();
  if (next) next(slot); // hand the slot straight to the next waiter (stays busy)
  else slot.busy = false;
}

/**
 * Reads the text in one image. Returns `null` when the pool is saturated (caller treats the frame
 * as unread), and `{ text: "", confidence: 0 }` when OCR itself failed.
 */
export async function recognizeImage(buf: Buffer): Promise<{ text: string; confidence: number } | null> {
  const slot = await acquire();
  if (!slot) return null;
  try {
    const worker = await ensureWorker(slot);
    const workerFailure = new Promise<never>((_, reject) => {
      slot.onError = (err) => reject(err instanceof Error ? err : new Error(String(err)));
    });
    const rec = await withTimeout(
      Promise.race([worker.recognize(buf), workerFailure]),
      FRAME_TIMEOUT_MS,
      "ocr-frame"
    );
    return { text: rec.data.text ?? "", confidence: Math.round(rec.data.confidence ?? 0) };
  } catch {
    // A failed or hung worker may be in a bad state: replace it.
    await discardWorker(slot);
    return { text: "", confidence: 0 };
  } finally {
    slot.onError = null;
    release(slot);
  }
}

/** Test/shutdown helper. */
export async function shutdownOcrPool(): Promise<void> {
  for (const slot of pool.slots) await discardWorker(slot);
  pool.slots = [];
  for (const w of pool.waiters.splice(0)) w(null);
}

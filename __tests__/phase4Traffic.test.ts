/**
 * Phase 4 "survive real traffic" tests (docs/LAUNCH_PLAN.md, items 22–27).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { resetAlertThrottleForTesting, sendOpsAlert } from "@/lib/alerting";
import { computeTargetSize } from "@/lib/imageDownscale";
import { claimTelegramUpdate, resetTelegramDedupForTesting } from "@/lib/telegramDedup";

const env = process.env as Record<string, string | undefined>;
const savedEnv = { ...env };
afterEach(() => {
  for (const k of Object.keys(env)) if (!(k in savedEnv)) delete env[k];
  Object.assign(env, savedEnv);
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("image downscale sizing (keeps screenshots legible for OCR)", () => {
  it("caps the short side at 1080 and the long side at 2000, never upscales", () => {
    expect(computeTargetSize(4000, 3000)).toEqual({ width: 1440, height: 1080 });
    expect(computeTargetSize(1080, 2400)).toEqual({ width: 900, height: 2000 });
    expect(computeTargetSize(720, 1600)).toEqual({ width: 720, height: 1600 });
    expect(computeTargetSize(300, 200)).toEqual({ width: 300, height: 200 });
  });
});

describe("OCR pool", () => {
  it("reuses one worker and returns null (unread) instead of queueing without bound", async () => {
    vi.resetModules();
    env.KOBOGUARD_OCR_WORKERS = "1";
    env.KOBOGUARD_OCR_MAX_QUEUE = "1";
    let created = 0;
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => (release = r));
    vi.doMock("tesseract.js", () => ({
      createWorker: vi.fn(async () => {
        created += 1;
        return {
          recognize: vi.fn(async () => {
            await gate;
            return { data: { text: "Amt: NGN 5,000 CR", confidence: 91 } };
          }),
          terminate: vi.fn(async () => undefined),
        };
      }),
    }));
    const { recognizeImage, ocrPoolStats, shutdownOcrPool } = await import("@/lib/ocrPool");
    const a = recognizeImage(Buffer.from("a")); // runs
    const b = recognizeImage(Buffer.from("b")); // waits (queue of 1)
    const c = recognizeImage(Buffer.from("c")); // queue full → null immediately
    expect(await c).toBeNull();
    await vi.waitFor(() => expect(ocrPoolStats().waiting).toBe(1));
    release();
    expect((await a)?.text).toContain("NGN 5,000");
    expect((await b)?.confidence).toBe(91);
    expect(created).toBe(1); // one long-lived worker served both
    await shutdownOcrPool();
    vi.doUnmock("tesseract.js");
  });

  it("replaces a worker after it fails", async () => {
    vi.resetModules();
    env.KOBOGUARD_OCR_WORKERS = "1";
    let created = 0;
    vi.doMock("tesseract.js", () => ({
      createWorker: vi.fn(async () => {
        created += 1;
        const n = created;
        return {
          recognize: vi.fn(async () => {
            if (n === 1) throw new Error("worker crashed");
            return { data: { text: "ok", confidence: 80 } };
          }),
          terminate: vi.fn(async () => undefined),
        };
      }),
    }));
    const { recognizeImage, shutdownOcrPool } = await import("@/lib/ocrPool");
    expect(await recognizeImage(Buffer.from("x"))).toEqual({ text: "", confidence: 0 });
    expect((await recognizeImage(Buffer.from("y")))?.text).toBe("ok");
    expect(created).toBe(2);
    await shutdownOcrPool();
    vi.doUnmock("tesseract.js");
  });
});

describe("Telegram webhook", () => {
  it("claims each update_id exactly once", async () => {
    resetTelegramDedupForTesting();
    expect(await claimTelegramUpdate(1001)).toBe(true);
    expect(await claimTelegramUpdate(1001)).toBe(false);
    expect(await claimTelegramUpdate(1002)).toBe(true);
  });

  it("acknowledges immediately, processes after the response, and drops re-deliveries", async () => {
    vi.resetModules();
    resetTelegramDedupForTesting();
    env.TELEGRAM_WEBHOOK_SECRET = "s3cret";
    const deferred: Array<() => Promise<void>> = [];
    vi.doMock("next/server", async (orig) => ({
      ...(await orig<typeof import("next/server")>()),
      after: (fn: () => Promise<void>) => deferred.push(fn),
    }));
    const handle = vi.fn(async () => ({ handled: true }));
    vi.doMock("@/lib/telegramBot", async (orig) => ({
      ...(await orig<typeof import("@/lib/telegramBot")>()),
      handleTelegramUpdate: handle,
    }));
    const { POST } = await import("@/app/api/webhooks/telegram/route");
    const mk = () =>
      new Request("http://x/api/webhooks/telegram", {
        method: "POST",
        headers: { "x-telegram-bot-api-secret-token": "s3cret" },
        body: JSON.stringify({ update_id: 777, message: { chat: { id: 1 }, text: "hi" } }),
      }) as unknown as import("next/server").NextRequest;

    const first = await POST(mk());
    expect(first.status).toBe(200);
    expect(handle).not.toHaveBeenCalled(); // not processed before responding
    const second = await POST(mk());
    expect(await second.json()).toMatchObject({ duplicate: true });
    expect(deferred).toHaveLength(1);
    await deferred[0]();
    expect(handle).toHaveBeenCalledTimes(1);
    vi.doUnmock("next/server");
    vi.doUnmock("@/lib/telegramBot");
  });
});

describe("ops alerts", () => {
  it("are throttled and never include error messages (which can echo user input)", () => {
    resetAlertThrottleForTesting();
    env.KOBOGUARD_ALERT_WEBHOOK_URL = "https://hooks.example.test/x";
    const fetchSpy = vi.fn(async () => new Response("ok"));
    vi.stubGlobal("fetch", fetchSpy);
    const t0 = Date.now();
    const ev = { level: "error", event: "internal_error", route: "/api/agent", ref: "ab12", error: "TypeError: cannot read 08031234567" };
    expect(sendOpsAlert(ev, t0)).toBe(true);
    expect(sendOpsAlert(ev, t0 + 1000)).toBe(false);
    expect(sendOpsAlert(ev, t0 + 6 * 60 * 1000)).toBe(true);
    const bodies = fetchSpy.mock.calls.map((c) => String((c as unknown as [string, RequestInit])[1].body));
    expect(bodies[0]).toContain("TypeError");
    expect(bodies.join(" ")).not.toContain("08031234567");
    expect(bodies[1]).toContain("+1 similar");
  });

  it("are off without a webhook URL", () => {
    resetAlertThrottleForTesting();
    delete env.KOBOGUARD_ALERT_WEBHOOK_URL;
    expect(sendOpsAlert({ event: "x" })).toBe(false);
  });
});

describe("structured log file sink", () => {
  it("is off in containers/production unless explicitly configured", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kg-log-"));
    const file = path.join(dir, "events.jsonl");
    const { logStructuredJson } = await import("@/lib/observability");
    env.KOBOGUARD_CONTAINER = "1";
    env.KOBOGUARD_STDOUT_LOGS = "false";
    logStructuredJson({ level: "info", event: "probe_a" });
    env.KOBOGUARD_LOG_FILE = file;
    logStructuredJson({ level: "info", event: "probe_b" });
    const content = fs.readFileSync(file, "utf-8");
    expect(content).toContain("probe_b");
    expect(content).not.toContain("probe_a");
  });
});

describe("/api/ready", () => {
  it("is 503 when dependencies are unreachable and hides details from anonymous callers", async () => {
    const { GET } = await import("@/app/api/ready/route");
    const res = await GET(new Request("http://x/api/ready") as unknown as import("next/server").NextRequest);
    expect(res.status).toBe(503); // Upstash/Supabase are disabled in unit tests
    expect(await res.json()).toEqual({ ok: false });
  });

  it("shows details with the ready token", async () => {
    env.KOBOGUARD_READY_TOKEN = "t0ken-for-tests";
    const { GET } = await import("@/app/api/ready/route");
    const res = await GET(
      new Request("http://x/api/ready", {
        headers: { authorization: "Bearer t0ken-for-tests" },
      }) as unknown as import("next/server").NextRequest
    );
    const body = await res.json();
    expect(body.dependencies).toEqual({ upstash: false, supabase: false });
    expect(body.ocr).toHaveProperty("waiting");
  });
});

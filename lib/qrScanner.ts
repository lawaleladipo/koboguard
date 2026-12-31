/**
 * Client-Side QR Code Scanner (`lib/qrScanner.ts`):
 * - Decodes QR codes 100% locally in the browser using native `BarcodeDetector` when supported and
 *   falling back to `jsQR` (works on iOS Safari, macOS Safari, Firefox, and Chrome).
 * - Privacy guarantee: camera frames and uploaded QR images stay in browser memory and are never
 *   uploaded or stored. Only the decoded link or text is placed into the KòbòGuard check box so
 *   users can spot quishing links, fake POS stickers, APK downloads, or `*21*` codes safely.
 */

import jsQR from "jsqr";

interface NativeBarcodeDetector {
  detect: (source: ImageBitmapSource) => Promise<Array<{ rawValue?: string }>>;
}

function getNativeQrDetector(): NativeBarcodeDetector | null {
  if (typeof window === "undefined") return null;
  const Ctor = (
    window as unknown as {
      BarcodeDetector?: new (opts: { formats: string[] }) => NativeBarcodeDetector;
    }
  ).BarcodeDetector;
  if (!Ctor) return null;
  try {
    return new Ctor({ formats: ["qr_code"] });
  } catch {
    return null;
  }
}

/** Pure RGBA buffer QR decoder (exported for unit tests). */
export function decodeQrFromRgba(
  data: Uint8ClampedArray,
  width: number,
  height: number
): string | null {
  if (!data || width <= 0 || height <= 0) return null;
  const code = jsQR(data, width, height, { inversionAttempts: "attemptBoth" });
  const text = code?.data?.trim() ?? "";
  return text ? text.slice(0, 2000) : null;
}

export async function decodeQrFromImageFile(file: Blob): Promise<string | null> {
  const native = getNativeQrDetector();
  if (native && typeof createImageBitmap === "function") {
    try {
      const bmp = await createImageBitmap(file);
      try {
        const hits = await native.detect(bmp);
        const val = hits.find((h) => h.rawValue?.trim())?.rawValue?.trim();
        if (val) return val.slice(0, 2000);
      } finally {
        bmp.close();
      }
    } catch {
      // Fall through to jsQR canvas decode
    }
  }

  if (typeof document === "undefined" || typeof createImageBitmap !== "function") return null;
  const bitmap = await createImageBitmap(file);
  try {
    const maxSide = 1024;
    const scale = Math.min(1, maxSide / Math.max(bitmap.width, bitmap.height, 1));
    const w = Math.max(1, Math.round(bitmap.width * scale));
    const h = Math.max(1, Math.round(bitmap.height * scale));
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) return null;
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, w, h);
    ctx.drawImage(bitmap, 0, 0, w, h);
    const imgData = ctx.getImageData(0, 0, w, h);
    return decodeQrFromRgba(imgData.data, w, h);
  } finally {
    bitmap.close();
  }
}

export async function decodeQrFromVideoFrame(
  video: HTMLVideoElement,
  canvas: HTMLCanvasElement
): Promise<string | null> {
  if (video.readyState < 2 || video.videoWidth <= 0 || video.videoHeight <= 0) return null;

  const native = getNativeQrDetector();
  if (native) {
    try {
      const hits = await native.detect(video);
      const val = hits.find((h) => h.rawValue?.trim())?.rawValue?.trim();
      if (val) return val.slice(0, 2000);
    } catch {
      // Fall through to jsQR
    }
  }

  const maxSide = 720;
  const scale = Math.min(1, maxSide / Math.max(video.videoWidth, video.videoHeight, 1));
  const w = Math.max(1, Math.round(video.videoWidth * scale));
  const h = Math.max(1, Math.round(video.videoHeight * scale));
  if (canvas.width !== w) canvas.width = w;
  if (canvas.height !== h) canvas.height = h;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) return null;
  ctx.drawImage(video, 0, 0, w, h);
  const imgData = ctx.getImageData(0, 0, w, h);
  return decodeQrFromRgba(imgData.data, w, h);
}

export async function openRearQrCamera(): Promise<MediaStream> {
  if (typeof navigator === "undefined" || !navigator.mediaDevices?.getUserMedia) {
    throw new Error("Camera access is not available in this browser.");
  }
  try {
    return await navigator.mediaDevices.getUserMedia({
      video: { facingMode: { ideal: "environment" } },
      audio: false,
    });
  } catch (err) {
    const name = (err as { name?: string } | null)?.name;
    if (name === "OverconstrainedError" || name === "ConstraintNotSatisfiedError") {
      return navigator.mediaDevices.getUserMedia({ video: true, audio: false });
    }
    throw err;
  }
}

export function formatDecodedQrPayload(rawPayload: string): {
  prompt: string;
  extractedUrl: string | null;
  immediateWarning: string | null;
} {
  const clean = (rawPayload ?? "").trim().slice(0, 1500);
  if (!clean) {
    return { prompt: "", extractedUrl: null, immediateWarning: null };
  }

  if (/(\*{1,2}(?:21|67|61|62|004|405)\*[0-9+]{4,16}#)/i.test(clean)) {
    return {
      prompt: `QR code contains: ${clean}`,
      extractedUrl: null,
      immediateWarning:
        "Danger: this QR code contains a call-forwarding code. Do not dial it. Tap Check now for safe steps.",
    };
  }

  const urlMatch = clean.match(/https?:\/\/[^\s<>'")]+/i);
  if (urlMatch?.[0]) {
    const url = urlMatch[0];
    const isApk = /\.(?:apk|xapk|apkm)(?:[?#]|$)/i.test(url);
    return {
      prompt: `QR code link: ${url}`,
      extractedUrl: url,
      immediateWarning: isApk
        ? "Warning: this QR code points to an Android app file (.apk). Do not install it. Tap Check now to inspect the link."
        : null,
    };
  }

  return {
    prompt: `QR code content: ${clean}`,
    extractedUrl: null,
    immediateWarning: null,
  };
}

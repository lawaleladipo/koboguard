/**
 * Browser-side image shrinking before upload (docs/LAUNCH_PLAN.md, item 22).
 *
 * Before: camera photos (often 3-8MB) were sent as raw base64 (+33%), slow on 3G and over many
 * hosts' request-size limits; the server also OCR'd full-resolution images.
 *
 * Limits are chosen for OCR legibility, not just size: the SHORT side is capped at 1080px (a
 * phone screenshot's native width, text stays readable) and the LONG side at 2000px. Output is
 * JPEG; if it is still over ~1.2MB it is re-encoded at lower quality. Anything that can't be
 * decoded here (e.g. HEIC on some browsers) or animated GIFs are sent unchanged.
 */

export const MAX_SHORT_SIDE = 1080;
export const MAX_LONG_SIDE = 2000;
const TARGET_MAX_BYTES = 1_200_000;

/** Pure sizing rule (exported for tests). Never upscales. */
export function computeTargetSize(width: number, height: number): { width: number; height: number } {
  const short = Math.min(width, height);
  const long = Math.max(width, height);
  const scale = Math.min(1, MAX_SHORT_SIDE / short, MAX_LONG_SIDE / long);
  return { width: Math.max(1, Math.round(width * scale)), height: Math.max(1, Math.round(height * scale)) };
}

export interface PreparedImage {
  base64: string;
  mimeType: string;
  dataUrl: string;
}

function readAsDataUrl(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(r.result as string);
    r.onerror = () => reject(r.error ?? new Error("read failed"));
    r.readAsDataURL(blob);
  });
}

function toBlob(canvas: HTMLCanvasElement, quality: number): Promise<Blob | null> {
  return new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", quality));
}

function inferFallbackMime(file: File): string {
  if (file.type) return file.type;
  const n = (file.name || "").toLowerCase();
  if (/\.(ogg|oga|opus)$/.test(n)) return "audio/ogg";
  if (n.endsWith(".m4a")) return "audio/mp4";
  if (n.endsWith(".mp3")) return "audio/mpeg";
  if (n.endsWith(".wav")) return "audio/wav";
  if (n.endsWith(".webm")) return "audio/webm";
  if (n.endsWith(".flac")) return "audio/flac";
  return "application/octet-stream";
}

export async function prepareImageForUpload(file: File): Promise<PreparedImage> {
  const original = async (): Promise<PreparedImage> => {
    const dataUrl = await readAsDataUrl(file);
    return { dataUrl, base64: dataUrl.split(",")[1] ?? "", mimeType: inferFallbackMime(file) };
  };
  const type = (file.type || "").toLowerCase();
  if (!type.startsWith("image/") || type === "image/gif" || type.includes("svg")) return original();

  try {
    const bitmap = await createImageBitmap(file, { imageOrientation: "from-image" });
    const target = computeTargetSize(bitmap.width, bitmap.height);
    const alreadySmall =
      target.width === bitmap.width && target.height === bitmap.height && file.size <= TARGET_MAX_BYTES;
    if (alreadySmall) {
      bitmap.close();
      return original();
    }
    const canvas = document.createElement("canvas");
    canvas.width = target.width;
    canvas.height = target.height;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      bitmap.close();
      return original();
    }
    ctx.fillStyle = "#ffffff"; // transparent PNG areas become white, not black, in JPEG
    ctx.fillRect(0, 0, target.width, target.height);
    ctx.drawImage(bitmap, 0, 0, target.width, target.height);
    bitmap.close();

    let blob = await toBlob(canvas, 0.82);
    if (blob && blob.size > TARGET_MAX_BYTES) blob = (await toBlob(canvas, 0.62)) ?? blob;
    if (!blob || blob.size >= file.size) return original(); // never make it bigger
    const dataUrl = await readAsDataUrl(blob);
    return { dataUrl, base64: dataUrl.split(",")[1] ?? "", mimeType: "image/jpeg" };
  } catch {
    return original();
  }
}

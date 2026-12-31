import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { NextConfig } from "next";

function computeAppBuildId(): string {
  const rootDir = process.cwd();
  const walk = (relDir: string, acc: string[] = []): string[] => {
    const absDir = path.join(rootDir, relDir);
    if (!fs.existsSync(absDir)) return acc;
    for (const ent of fs.readdirSync(absDir, { withFileTypes: true })) {
      if (ent.name.startsWith(".")) continue;
      const rel = path.posix.join(relDir, ent.name);
      if (ent.isDirectory()) walk(rel, acc);
      else if (ent.isFile() && rel !== "lib/buildStamp.ts") acc.push(rel);
    }
    return acc;
  };
  const files = [...walk("app"), ...walk("components"), ...walk("lib")].sort((a, b) =>
    a.localeCompare(b)
  );
  const h = crypto.createHash("sha256");
  for (const rel of files) {
    const digest = crypto.createHash("sha256").update(fs.readFileSync(path.join(rootDir, rel))).digest("hex");
    h.update(`${rel}\0${digest}\n`);
  }
  return h.digest("hex").slice(0, 12);
}

const nextConfig: NextConfig = {
  ...(process.env.KOBOGUARD_STANDALONE === "1" ? { output: "standalone" } : {}),
  // Lets a verification build run while `next dev` is running, without both writing `.next/`
  // and corrupting each other: KOBOGUARD_DIST_DIR=.next-verify npm run build
  ...(process.env.KOBOGUARD_DIST_DIR ? { distDir: process.env.KOBOGUARD_DIST_DIR } : {}),
  generateBuildId: async () => computeAppBuildId(),
  reactStrictMode: true,
  poweredByHeader: false,
  skipTrailingSlashRedirect: true,
  skipMiddlewareUrlNormalize: true,
  serverExternalPackages: ["tesseract.js", "sharp"],
  outputFileTracingIncludes: {
    "/api/agent": [
      "./node_modules/tesseract.js-core/**/*.wasm",
      "./node_modules/tesseract.js-core/**/*.js",
      "./node_modules/tesseract.js/**/*",
      "./node_modules/wasm-feature-detect/**/*",
      "./ocr-data/**/*",
    ],
    "/api/agent/stream": [
      "./node_modules/tesseract.js-core/**/*.wasm",
      "./node_modules/tesseract.js-core/**/*.js",
      "./node_modules/tesseract.js/**/*",
      "./node_modules/wasm-feature-detect/**/*",
      "./ocr-data/**/*",
    ],
    "/api/webhooks/telegram": [
      "./node_modules/tesseract.js-core/**/*.wasm",
      "./node_modules/tesseract.js-core/**/*.js",
      "./node_modules/tesseract.js/**/*",
      "./node_modules/wasm-feature-detect/**/*",
      "./ocr-data/**/*",
    ],
  },
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          {
            key: "Strict-Transport-Security",
            value: "max-age=63072000; includeSubDomains; preload",
          },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          {
            key: "Permissions-Policy",
            value: "camera=(self), microphone=(), geolocation=(), payment=(), usb=()",
          },
          // Content-Security-Policy is set per request (with a nonce) in middleware.ts.
        ],
      },
    ];
  },
};

export default nextConfig;

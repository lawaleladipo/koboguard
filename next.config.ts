import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  ...(process.env.KOBOGUARD_STANDALONE === "1" ? { output: "standalone" } : {}),
  // Lets a verification build run while `next dev` is running, without both writing `.next/`
  // and corrupting each other: KOBOGUARD_DIST_DIR=.next-verify npm run build
  ...(process.env.KOBOGUARD_DIST_DIR ? { distDir: process.env.KOBOGUARD_DIST_DIR } : {}),
  reactStrictMode: true,
  poweredByHeader: false,
  skipTrailingSlashRedirect: true,
  skipMiddlewareUrlNormalize: true,
  serverExternalPackages: ["tesseract.js"],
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
            value: "camera=(), geolocation=(), payment=(), usb=()",
          },
          // Content-Security-Policy is set per request (with a nonce) in middleware.ts.
        ],
      },
    ];
  },
};

export default nextConfig;

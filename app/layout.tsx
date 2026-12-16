import type { Metadata, Viewport } from "next";
import { Analytics } from "@vercel/analytics/next";
import { headers } from "next/headers";
import "./globals.css";
import { PwaInstaller } from "@/components/PwaInstaller";
import { VisitorBeacon } from "@/components/VisitorBeacon";

const APP_URL = (process.env.NEXT_PUBLIC_APP_URL?.trim() || "https://koboguard.vercel.app").replace(
  /\/+$/,
  ""
);

export const metadata: Metadata = {
  metadataBase: new URL(APP_URL),
  title: "KòbòGuard: Check Messages, Links and Bank Alerts Before You Act",
  description:
    "Check suspicious SMS, transfer receipts, emails and links, or recover a hijacked WhatsApp or Telegram account in English and Nigerian Pidgin.",
  alternates: {
    canonical: "/",
  },
  openGraph: {
    title: "KòbòGuard: Check Messages, Links and Bank Alerts Before You Act",
    description:
      "Check suspicious SMS, transfer receipts and links, and open offline bank freeze contacts and account recovery steps in English and Pidgin.",
    url: APP_URL,
    siteName: "KòbòGuard",
    type: "website",
    images: [{ url: "/brand/og-image.png", width: 1200, height: 630, alt: "KòbòGuard: check messages, links and bank alerts before you act" }],
  },
  twitter: {
    card: "summary_large_image",
    title: "KòbòGuard: Check Messages and Links Before You Act",
    description:
      "Check suspicious links, transfer alerts and emails in English and Pidgin.",
    images: ["/brand/og-image.png"],
  },
  appleWebApp: {
    capable: true,
    statusBarStyle: "default",
    title: "KòbòGuard",
  },
  icons: {
    icon: [
      { url: "/favicon.svg", type: "image/svg+xml" },
      { url: "/icons/icon-32.png", sizes: "32x32", type: "image/png" },
      { url: "/icons/icon-192.png", sizes: "192x192", type: "image/png" },
      { url: "/icons/icon-512.png", sizes: "512x512", type: "image/png" },
    ],
    apple: "/icons/apple-touch-icon.png",
  },
};

export const viewport: Viewport = {
  themeColor: "#0B6E4F",
  width: "device-width",
  initialScale: 1,
};

const jsonLd = {
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: "KòbòGuard",
  applicationCategory: "SecurityApplication",
  operatingSystem: "Web, iOS, Android",
  description:
    "Multilingual scam, phishing, and fake transfer alert checker with offline emergency bank freeze directory and account recovery steps.",
  url: APP_URL,
  isAccessibleForFree: true,
  offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
};

export default async function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  // Reading request headers renders pages per request, which is what lets Next.js apply the
  // per-request CSP nonce from middleware.ts to its own scripts (no 'unsafe-inline' needed).
  // The JSON-LD block below is a non-executed data block, so it needs no nonce (and browsers hide
  // nonce values from the DOM, which would cause a hydration mismatch).
  await headers();
  return (
    <html lang="en">
      <head>
        <script
          type="application/ld+json"
          dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }}
        />
      </head>
      <body className="bg-[#F5F3EA] text-[#111D2F] antialiased">
        {children}
        <PwaInstaller />
        <VisitorBeacon />
        {Boolean(process.env.VERCEL) && <Analytics />}
      </body>
    </html>
  );
}

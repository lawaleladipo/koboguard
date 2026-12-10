import type { MetadataRoute } from "next";

export default function robots(): MetadataRoute.Robots {
  const baseUrl = (
    process.env.NEXT_PUBLIC_APP_URL?.trim() || "https://koboguard.vercel.app"
  ).replace(/\/+$/, "");
  return {
    rules: [
      {
        userAgent: "*",
        allow: ["/", "/cti", "/privacy", "/terms", "/llms.txt"],
        disallow: ["/api/webhooks/"],
      },
    ],
    sitemap: `${baseUrl}/sitemap.xml`,
  };
}

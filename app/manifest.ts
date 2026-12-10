import type { MetadataRoute } from "next";

export default function manifest(): MetadataRoute.Manifest {
  return {
    name: "KòbòGuard: Scam and Account Shield",
    short_name: "KòbòGuard",
    description:
      "Check suspicious messages, bank alerts and links, or recover a WhatsApp or Telegram account in English and Nigerian Pidgin.",
    start_url: "/",
    display: "standalone",
    orientation: "portrait",
    background_color: "#F6F4EC",
    theme_color: "#0B6E4F",
    categories: ["security", "finance", "utilities"],
    icons: [
      {
        src: "/icons/icon-32.png",
        sizes: "32x32",
        type: "image/png",
        purpose: "any",
      },
      {
        src: "/icons/icon-192.png",
        sizes: "192x192",
        type: "image/png",
        purpose: "any",
      },
      {
        src: "/icons/icon-512.png",
        sizes: "512x512",
        type: "image/png",
        purpose: "any",
      },
      {
        src: "/icons/icon-maskable-512.png",
        sizes: "512x512",
        type: "image/png",
        purpose: "maskable",
      },
    ],
  };
}

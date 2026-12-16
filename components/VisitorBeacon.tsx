"use client";

import { usePathname } from "next/navigation";
import { useEffect } from "react";

/**
 * Lightweight, cookie-free, first-party page-visit beacon (`POST /api/visit`).
 * Fires asynchronously after hydration on public consumer pages (skipping `/cti*` analyst routes
 * and automated webdriver browsers) so page load time is unaffected (`0 ms`).
 */
export function VisitorBeacon() {
  const pathname = usePathname();

  useEffect(() => {
    if (!pathname || pathname.startsWith("/cti")) return;
    if (typeof navigator !== "undefined" && navigator.webdriver) return;

    const timer = setTimeout(() => {
      const payload = JSON.stringify({ path: pathname });
      try {
        if (typeof navigator !== "undefined" && typeof navigator.sendBeacon === "function") {
          const blob = new Blob([payload], { type: "application/json" });
          if (navigator.sendBeacon("/api/visit", blob)) return;
        }
      } catch {
        // Fall through to keepalive fetch
      }
      void fetch("/api/visit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: payload,
        keepalive: true,
      }).catch(() => null);
    }, 350);

    return () => clearTimeout(timer);
  }, [pathname]);

  return null;
}

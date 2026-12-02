// Bump `USSD_DIRECTORY_SW_VERSION` whenever any USSD code in `lib/everydaySafety.ts` changes
// so installed PWAs purge stale caches and refresh the offline bank freeze directory automatically!
const CACHE_NAME = "koboguard-ussd-2026-12-02-v13";
const APP_SHELL = [
  "/",
  "/privacy",
  "/terms",
  "/manifest.webmanifest",
  "/favicon.svg",
  "/icons/icon-32.png",
  "/icons/icon-192.png",
  "/icons/icon-512.png",
  "/icons/icon-maskable-512.png",
  "/brand/koboguard-c-o-mark.svg",
  "/brand/koboguard-b-skeptical-eye.svg",
  "/brand/koboguard-mark.svg",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    (async () => {
      const cache = await caches.open(CACHE_NAME);
      await cache.addAll(APP_SHELL);
      try {
        const homeRes = await fetch("/");
        if (homeRes.ok) {
          const html = await homeRes.clone().text();
          await cache.put("/", homeRes);
          const assetMatches = html.match(/\/_next\/static\/[^"'()\s<>]+/g) || [];
          const uniqueAssets = Array.from(new Set(assetMatches)).slice(0, 40);
          await Promise.allSettled(uniqueAssets.map((assetUrl) => cache.add(assetUrl)));
        }
      } catch {
        // Ignore network error during install
      }
    })()
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key)))
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET") return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  // Never cache `/api/*` or `/cti*` routes
  if (url.pathname.startsWith("/api/") || url.pathname === "/cti" || url.pathname.startsWith("/cti/")) {
    return;
  }

  if (url.pathname.startsWith("/_next/static/")) {
    event.respondWith(
      caches.match(request).then(
        (cached) =>
          cached ||
          fetch(request).then((res) => {
            if (res.ok) {
              const copy = res.clone();
              caches.open(CACHE_NAME).then((c) => c.put(request, copy));
            }
            return res;
          })
      )
    );
    return;
  }

  event.respondWith(
    fetch(request)
      .then((response) => {
        if (response.ok) {
          const cloned = response.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(request, cloned));
        }
        return response;
      })
      .catch(async () => {
        const exact = await caches.match(request);
        if (exact) return exact;
        if (request.mode === "navigate") {
          const homeShell = await caches.match("/");
          if (homeShell) return homeShell;
        }
        return new Response("Offline — open KòbòGuard home screen for emergency freeze codes.", {
          status: 503,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        });
      })
  );
});

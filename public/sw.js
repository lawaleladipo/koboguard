// Service worker cache is named by deterministic build ID (`scripts/stamp-sw-build-id.mjs`).
// Old caches are purged on `activate`, and the saved timestamp is stored for the offline freeze guide.
const BUILD_ID = "4cae79a9073e";
const CACHE_NAME = `koboguard-build-${BUILD_ID}`;
const OFFLINE_META_URL = "/__koboguard_offline_meta";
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
  "/fonts/archivo-black-400-latin.woff2",
  "/fonts/archivo-black-400-latin-ext.woff2",
  "/fonts/manrope-400-800-latin.woff2",
  "/fonts/manrope-400-800-latin-ext.woff2",
  "/fonts/dm-mono-400-latin.woff2",
  "/fonts/dm-mono-400-latin-ext.woff2",
  "/fonts/dm-mono-500-latin.woff2",
  "/fonts/dm-mono-500-latin-ext.woff2",
];

async function writeOfflineSavedMeta(cache) {
  const savedAt = new Date().toISOString();
  const payload = JSON.stringify({ buildId: BUILD_ID, cacheName: CACHE_NAME, savedAt });
  await cache.put(
    OFFLINE_META_URL,
    new Response(payload, {
      status: 200,
      headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
    })
  );
  try {
    const clients = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const client of clients) {
      client.postMessage({ type: "KOBOGUARD_SW_SAVED", buildId: BUILD_ID, savedAt });
    }
  } catch {
    // Ignore client broadcast errors
  }
}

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
      await writeOfflineSavedMeta(cache);
    })()
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key)));
      await self.clients.claim();
    })()
  );
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET") return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  if (url.pathname === OFFLINE_META_URL) {
    event.respondWith(
      caches.open(CACHE_NAME).then(async (cache) => {
        const meta = await cache.match(OFFLINE_META_URL);
        if (meta) return meta;
        return new Response(JSON.stringify({ buildId: BUILD_ID, savedAt: null }), {
          status: 200,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        });
      })
    );
    return;
  }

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
          caches.open(CACHE_NAME).then(async (cache) => {
            await cache.put(request, cloned);
            if (url.pathname === "/") {
              await writeOfflineSavedMeta(cache);
            }
          });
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
        return new Response("Offline. Open the KòbòGuard home screen for emergency freeze contacts.", {
          status: 503,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        });
      })
  );
});

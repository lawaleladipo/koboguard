/**
 * Spoof-Resistant Client Rate-Limit Key Resolver (`lib/clientIp.ts`):
 * - NEVER trusts `x-forwarded-for[0]`, which an unauthenticated client can spoof arbitrarily
 *   to bypass per-IP TokenBucket rate limits.
 * - `CF-Connecting-IP` is trusted ONLY when BOTH `KOBOGUARD_TRUST_CF_HEADER=true` AND
 *   `KOBOGUARD_CF_ORIGIN_LOCKED=true` (explicitly attesting that the origin accepts TCP traffic
 *   solely from Cloudflare's published IP ranges or Cloudflare Tunnel — otherwise a direct client
 *   forging `CF-Connecting-IP` is ignored and placed in `"local-client"`).
 * - When `KOBOGUARD_TRUSTED_PROXY_HOPS` is set to `N >= 1`, selects `parts[parts.length - N]`.
 * - Direct requests without a verified proxy share the `"local-client"` bucket backed by global limits.
 */

export function getClientRateLimitKey(req: {
  headers: { get(name: string): string | null };
}): string {
  if (
    process.env.KOBOGUARD_TRUST_CF_HEADER === "true" &&
    process.env.KOBOGUARD_CF_ORIGIN_LOCKED === "true"
  ) {
    const cfIp = req.headers.get("cf-connecting-ip")?.trim();
    if (cfIp) return `cf:${cfIp}`;
  }

  const trustedHops = parseInt(process.env.KOBOGUARD_TRUSTED_PROXY_HOPS ?? "0", 10);
  if (Number.isFinite(trustedHops) && trustedHops >= 1) {
    const xff = req.headers.get("x-forwarded-for");
    if (xff) {
      const parts = xff
        .split(",")
        .map((p) => p.trim())
        .filter(Boolean);
      if (parts.length > 0) {
        const idx = Math.max(0, parts.length - trustedHops);
        return `proxy:${parts[idx]}`;
      }
    }
    const realIp = req.headers.get("x-real-ip")?.trim();
    if (realIp) return `realip:${realIp}`;
  }

  return "local-client";
}

/**
 * Unit tests must not depend on the network. Live-intel code resolves the (made-up) scam domains in
 * fixtures with real DNS; each lookup waits out a 650–850ms timeout, which made several tests slow
 * and flaky (they passed alone, then timed out under full-suite load).
 *
 * Before every test, DNS lookups fail fast. Tests that need specific DNS answers (SSRF / rebinding
 * checks) mock `node:dns/promises` themselves, which takes precedence over this default.
 */
import dns from "node:dns/promises";
import { beforeEach, vi } from "vitest";

const offline = async () => {
  throw Object.assign(new Error("DNS disabled in unit tests"), { code: "ECONNREFUSED" });
};

beforeEach(() => {
  for (const fn of ["resolve4", "resolve6", "resolveMx", "resolveTxt", "resolveNs"] as const) {
    vi.spyOn(dns, fn).mockImplementation(offline as never);
  }
});

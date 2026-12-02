"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import React, { Suspense, useEffect, useState } from "react";
import { sanitizeCtiNextRedirect } from "@/lib/ctiAuth";
import {
  KoboOMarkIcon,
  KoboSkepticalEyeHero,
  KoboWordmark,
} from "@/components/KoboGuardLogo";

function CtiLoginFormInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const safeNext = sanitizeCtiNextRedirect(searchParams.get("next"));

  const [token, setToken] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [cookieAuthEnabled, setCookieAuthEnabled] = useState(true);
  const [idpActive, setIdpActive] = useState(false);

  useEffect(() => {
    fetch("/api/cti/auth")
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d?.idp) {
          setCookieAuthEnabled(Boolean(d.idp.cookieAuthEnabled));
          setIdpActive(Boolean(d.idp.idpActive));
        }
      })
      .catch(() => null);
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/cti/auth", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token, next: safeNext }),
      });
      const json = await res.json();
      if (!res.ok) {
        setError(json.error || "Invalid analyst credentials.");
        return;
      }
      const target = sanitizeCtiNextRedirect(json.redirectTo ?? safeNext);
      router.push(target);
      router.refresh();
    } catch {
      setError("Network error verifying analyst credentials.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="w-full max-w-md bg-slate-900 border border-slate-700 rounded-2xl p-6 space-y-4 shadow-xl">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <KoboOMarkIcon size={32} darkMode />
          <span className="text-xs font-extrabold uppercase tracking-wider text-[#21B585]">
            Separated SOC / CTI Surface
          </span>
        </div>
        <Link
          href="/"
          className="min-h-[44px] inline-flex items-center text-xs text-slate-300 hover:text-white underline"
        >
          ← Consumer App
        </Link>
      </div>

      <div className="flex items-center gap-3.5 rounded-xl bg-[#091913] border border-[#1E5A46] p-3">
        <KoboSkepticalEyeHero size={64} darkMode xrayEnhanced />
        <div>
          <h1 className="text-lg font-extrabold text-white">
            <KoboWordmark darkMode className="text-lg" /> CTI Sign-In
          </h1>
          <p className="text-xs text-slate-300 mt-0.5 leading-relaxed">
            Per-analyst MFA, role RBAC, and two-analyst indicator promotion via{" "}
            <strong className="text-white">Cloudflare Access</strong> or{" "}
            <strong className="text-white">Google Cloud IAP</strong>.
          </p>
        </div>
      </div>

      {!cookieAuthEnabled ? (
        <div className="rounded-xl border border-amber-500/40 bg-amber-950/40 p-4 text-xs text-amber-100 leading-relaxed">
          {idpActive
            ? "Cookie sign-in is disabled because an enterprise Identity Provider (Cloudflare Access / Google Cloud IAP) is active. Access /cti through your SSO proxy."
            : "Break-glass shared token sign-in is disabled on this server."}
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="space-y-3">
          <label htmlFor="cti-token-input" className="block text-xs font-bold text-slate-200">
            Local / Break-Glass Analyst Token (issues a 4-hour HMAC-signed session cookie)
          </label>
          <input
            id="cti-token-input"
            type="password"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="Enter KOBOGUARD_CTI_ADMIN_TOKEN..."
            required
            autoComplete="off"
            className="w-full min-h-[44px] rounded-xl bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:ring-2 focus:ring-emerald-500"
          />
          {error && (
            <p className="text-xs font-bold text-red-300">
              <span aria-hidden="true">⚠️ </span>
              {error}
            </p>
          )}
          <button
            type="submit"
            disabled={loading || !token.trim()}
            className="w-full min-h-[48px] py-2.5 rounded-xl bg-[#0B6E4F] hover:bg-[#08553D] disabled:bg-slate-800 disabled:text-slate-400 text-white text-sm font-extrabold cursor-pointer"
          >
            {loading ? "Verifying..." : "Unlock CTI & Ops Hub"}
          </button>
        </form>
      )}
    </div>
  );
}

export default function CtiAnalystLoginPage() {
  return (
    <main className="min-h-screen bg-[#0B1120] text-slate-100 flex items-center justify-center px-4">
      <Suspense fallback={<div className="text-xs text-slate-300">Loading CTI Sign-In...</div>}>
        <CtiLoginFormInner />
      </Suspense>
    </main>
  );
}

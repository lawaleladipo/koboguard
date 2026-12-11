"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import React, { useState } from "react";
import { sanitizeCtiNextRedirect } from "@/lib/ctiAuth";
import {
  KoboOMarkIcon,
  KoboSkepticalEyeHero,
  KoboWordmark,
} from "@/components/KoboGuardLogo";
import { AlertIcon } from "@/components/UiIcons";

export function CtiLoginForm({ cookieAuthEnabled }: { cookieAuthEnabled: boolean }) {
  const router = useRouter();
  const searchParams = useSearchParams();
  const safeNext = sanitizeCtiNextRedirect(searchParams.get("next"));

  const [token, setToken] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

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
      const raw = await res.text();
      let json: { error?: string; redirectTo?: string } = {};
      try {
        json = JSON.parse(raw) as { error?: string; redirectTo?: string };
      } catch {
        // Ignore non-JSON error body
      }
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
    <div className="w-full max-w-md sm:max-w-lg bg-[#111D2F] border-2 border-[#33445E] rounded-sm p-5 sm:p-7 space-y-4 shadow-[4px_4px_0px_0px_#050A12] sm:shadow-[6px_6px_0px_0px_#050A12]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <KoboOMarkIcon size={32} darkMode />
          <span className="font-mono text-[11px] font-medium uppercase tracking-wider text-[#21B585]">
            Separated SOC / CTI Surface
          </span>
        </div>
        <Link
          href="/"
          className="min-h-[44px] inline-flex items-center font-mono text-xs uppercase tracking-wider text-slate-300 hover:text-white underline"
        >
          Consumer App
        </Link>
      </div>

      <div className="flex items-center gap-3.5 rounded-sm bg-[#091913] border-2 border-[#1E5A46] p-3.5">
        <KoboSkepticalEyeHero size={64} darkMode frameEnhanced />
        <div className="min-w-0">
          <h1 className="kg-display text-lg sm:text-xl text-[#F5F3EA]">
            <KoboWordmark darkMode className="text-lg sm:text-xl" /> CTI Sign-In
          </h1>
          <p className="text-xs text-slate-300 mt-0.5 leading-relaxed">
            {cookieAuthEnabled
              ? "Authorised analyst sign-in."
              : "Authorised single sign-on is required to open this workspace."}
          </p>
        </div>
      </div>

      {!cookieAuthEnabled ? (
        <div className="rounded-sm border-2 border-amber-500/40 bg-amber-950/40 p-4 text-xs text-amber-100 leading-relaxed">
          Interactive token sign-in is not enabled here. Open /cti through your authorised single sign-on portal.
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="space-y-3">
          <label htmlFor="cti-token-input" className="block text-xs font-bold text-slate-200">
            Local Analyst Token (issues a 4-hour HMAC-signed session cookie)
          </label>
          <input
            id="cti-token-input"
            type="password"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="Enter analyst token..."
            required
            autoComplete="off"
            className="w-full min-h-[44px] rounded-sm bg-[#0B1320] border-2 border-[#33445E] px-3.5 py-2.5 text-sm text-white focus:outline-none focus:ring-2 focus:ring-emerald-500"
          />
          {error && (
            <p className="text-xs font-bold text-red-300 flex items-center gap-1.5">
              <AlertIcon />
              <span>{error}</span>
            </p>
          )}
          <button
            type="submit"
            disabled={loading || !token.trim()}
            className="w-full min-h-[48px] py-2.5 rounded-sm bg-[#0B6E4F] hover:bg-[#08553D] disabled:bg-slate-800 disabled:text-slate-400 text-white text-sm font-extrabold uppercase tracking-wider cursor-pointer"
          >
            {loading ? "Verifying..." : "Sign in to CTI"}
          </button>
        </form>
      )}
    </div>
  );
}

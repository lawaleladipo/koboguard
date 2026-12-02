"use client";

import React from "react";

export default function GlobalErrorPage({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <main className="min-h-screen bg-[#0B1120] text-slate-100 flex items-center justify-center p-6">
      <div className="max-w-md w-full bg-slate-900 border border-red-500/30 rounded-2xl p-6 text-center space-y-4">
        <div className="h-12 w-12 mx-auto rounded-2xl bg-red-600/20 text-red-400 font-black text-xl flex items-center justify-center">
          !
        </div>
        <h1 className="text-lg font-extrabold">Temporary Protection Error</h1>
        <p className="text-xs text-slate-400">
          {error?.message || "An unexpected error occurred. Never trust unverified links while retrying."}
        </p>
        <button
          type="button"
          onClick={() => reset()}
          className="px-4 py-2.5 rounded-xl bg-[#059669] hover:bg-emerald-600 text-white text-xs font-extrabold cursor-pointer"
        >
          Retry Safely
        </button>
      </div>
    </main>
  );
}

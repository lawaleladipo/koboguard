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
    <main className="min-h-dvh bg-[#F5F3EA] text-[#111D2F] flex items-center justify-center px-4 sm:px-6 py-8">
      <div className="max-w-md sm:max-w-lg w-full bg-[#FFFEF8] border-2 border-[#111D2F] rounded-sm p-6 sm:p-8 text-center space-y-4 shadow-[4px_4px_0px_0px_#111D2F] sm:shadow-[6px_6px_0px_0px_#111D2F]">
        <div className="h-12 w-12 mx-auto rounded-sm border-2 border-[#B91C1C] bg-red-50 text-[#B91C1C] font-mono font-bold text-xl flex items-center justify-center">
          !
        </div>
        <h1 className="kg-display text-xl sm:text-2xl text-[#111D2F]">Temporary Protection Error</h1>
        <p className="text-xs sm:text-sm text-[#425063] leading-relaxed">
          {error?.message || "An unexpected error occurred. Never trust unverified links while retrying."}
        </p>
        <button
          type="button"
          onClick={() => reset()}
          className="min-h-[44px] px-5 py-2.5 rounded-sm border-2 border-[#111D2F] bg-[#0B6E4F] hover:bg-[#08553D] text-white text-xs font-extrabold uppercase tracking-wider cursor-pointer"
        >
          Retry Safely
        </button>
      </div>
    </main>
  );
}

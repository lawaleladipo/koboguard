"use client";

import React from "react";
import { DownloadIcon } from "@/components/UiIcons";

export function CtiExportButtons() {
  const download = (fmt: "stix" | "yaral" | "csv" | "json") => {
    window.open(`/api/cti/export?format=${fmt}`, "_blank", "noopener,noreferrer");
  };

  return (
    <div className="flex flex-wrap items-center gap-2">
      <button
        type="button"
        onClick={() => download("stix")}
        className="px-3 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold shadow-sm transition-[transform,opacity] cursor-pointer inline-flex items-center gap-1.5"
      >
        <DownloadIcon />
        <span>STIX 2.1 Bundle</span>
      </button>
      <button
        type="button"
        onClick={() => download("yaral")}
        className="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 text-xs font-bold transition-[transform,opacity] cursor-pointer inline-flex items-center gap-1.5"
      >
        <DownloadIcon />
        <span>SecOps YARA-L Draft</span>
      </button>
      <button
        type="button"
        onClick={() => download("csv")}
        className="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 text-xs font-bold transition-[transform,opacity] cursor-pointer inline-flex items-center gap-1.5"
      >
        <DownloadIcon />
        <span>CSV Blocklist</span>
      </button>
      <button
        type="button"
        onClick={() => download("json")}
        className="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 text-xs font-bold transition-[transform,opacity] cursor-pointer"
      >
        {`{ } Raw JSON Feed`}
      </button>
    </div>
  );
}

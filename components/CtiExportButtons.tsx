"use client";

import React from "react";

export function CtiExportButtons() {
  const download = (fmt: "stix" | "yaral" | "csv" | "json") => {
    window.open(`/api/cti/export?format=${fmt}`, "_blank", "noopener,noreferrer");
  };

  return (
    <div className="flex flex-wrap items-center gap-2">
      <button
        type="button"
        onClick={() => download("stix")}
        className="px-3 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold shadow-sm transition cursor-pointer"
      >
        ⬇ STIX 2.1 Bundle
      </button>
      <button
        type="button"
        onClick={() => download("yaral")}
        className="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 text-xs font-bold transition cursor-pointer"
      >
        ⬇ SecOps YARA-L Draft
      </button>
      <button
        type="button"
        onClick={() => download("csv")}
        className="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 text-xs font-bold transition cursor-pointer"
      >
        ⬇ CSV Blocklist
      </button>
      <button
        type="button"
        onClick={() => download("json")}
        className="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 text-xs font-bold transition cursor-pointer"
      >
        {`{ } Raw JSON Feed`}
      </button>
    </div>
  );
}

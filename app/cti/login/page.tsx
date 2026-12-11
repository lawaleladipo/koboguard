import { Suspense } from "react";
import { headers } from "next/headers";
import { CtiLoginForm } from "@/components/CtiLoginForm";
import { isIdpConfigured } from "@/lib/ctiAuth";

export default async function CtiAnalystLoginPage() {
  await headers();
  const { cookieAuthEnabled } = isIdpConfigured();

  return (
    <main className="min-h-dvh bg-[#0B1320] text-[#F5F3EA] flex flex-col">
      <div className="h-1 w-full flex" aria-hidden="true">
        <span className="flex-1 bg-[#14B65B]" />
        <span className="w-16 sm:w-28 bg-[#E3A82B]" />
        <span className="w-10 sm:w-20 bg-[#111D2F]" />
      </div>
      <div className="flex-1 flex items-center justify-center px-4 sm:px-6 py-8">
        <Suspense fallback={<div className="font-mono text-xs text-slate-300">Loading CTI Sign-In...</div>}>
          <CtiLoginForm cookieAuthEnabled={cookieAuthEnabled} />
        </Suspense>
      </div>
    </main>
  );
}

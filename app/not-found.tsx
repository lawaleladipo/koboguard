import Link from "next/link";

export default function NotFoundPage() {
  return (
    <main className="min-h-screen bg-[#0B1120] text-slate-100 flex items-center justify-center p-6">
      <div className="max-w-md w-full bg-slate-900 border border-slate-800 rounded-2xl p-6 text-center space-y-4">
        <div className="h-12 w-12 mx-auto rounded-2xl bg-amber-500/20 text-amber-400 font-black text-xl flex items-center justify-center">
          404
        </div>
        <h1 className="text-lg font-extrabold">Page Not Found</h1>
        <p className="text-xs text-slate-400">
          The page you requested does not exist. Always verify links carefully before clicking unknown URLs.
        </p>
        <Link
          href="/"
          className="inline-block px-4 py-2.5 rounded-xl bg-[#059669] hover:bg-emerald-600 text-white text-xs font-extrabold"
        >
          ← Return to KòbòGuard Shield
        </Link>
      </div>
    </main>
  );
}

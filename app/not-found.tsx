import Link from "next/link";

export default function NotFoundPage() {
  return (
    <main className="min-h-dvh bg-[#F5F3EA] text-[#111D2F] flex items-center justify-center px-4 sm:px-6 py-8">
      <div className="max-w-md sm:max-w-lg w-full bg-[#FFFEF8] border-2 border-[#111D2F] rounded-sm p-6 sm:p-8 text-center space-y-4 shadow-[4px_4px_0px_0px_#111D2F] sm:shadow-[6px_6px_0px_0px_#111D2F]">
        <div className="h-12 w-16 mx-auto rounded-sm border-2 border-[#111D2F] bg-[#EDEAE0] text-[#111D2F] font-mono font-bold text-base flex items-center justify-center">
          404
        </div>
        <h1 className="kg-display text-xl sm:text-2xl text-[#111D2F]">Page Not Found</h1>
        <p className="text-xs sm:text-sm text-[#425063] leading-relaxed">
          The page you requested does not exist. Always verify links carefully before clicking unknown URLs.
        </p>
        <Link
          href="/"
          className="min-h-[44px] inline-flex items-center justify-center px-5 py-2.5 rounded-sm border-2 border-[#111D2F] bg-[#0B6E4F] hover:bg-[#08553D] text-white text-xs font-extrabold uppercase tracking-wider"
        >
          Return to KòbòGuard
        </Link>
      </div>
    </main>
  );
}

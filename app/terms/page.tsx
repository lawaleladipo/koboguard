import Link from "next/link";

export default function TermsPage() {
  return (
    <main className="min-h-dvh bg-[#F5F3EA] text-[#111D2F]">
      <div className="h-1 w-full flex" aria-hidden="true">
        <span className="flex-1 bg-[#14B65B]" />
        <span className="w-16 sm:w-28 bg-[#E3A82B]" />
        <span className="w-10 sm:w-20 bg-[#111D2F]" />
      </div>
      <div className="px-4 sm:px-8 lg:px-12 py-6 sm:py-10">
        <article className="max-w-3xl mx-auto bg-[#FFFEF8] border-2 border-[#111D2F] rounded-sm p-5 sm:p-8 space-y-4 text-sm shadow-[4px_4px_0px_0px_#111D2F] sm:shadow-[6px_6px_0px_0px_#111D2F]">
          <Link
            href="/"
            className="inline-flex items-center min-h-[44px] font-mono text-xs uppercase tracking-wider font-medium text-[#0B6E4F] hover:underline"
          >
            Back to KòbòGuard
          </Link>
          <h1 className="kg-display text-2xl sm:text-3xl text-[#111D2F]">Terms of Defensive Use</h1>
          <p className="leading-relaxed">
            KòbòGuard is provided strictly for defensive cybersecurity awareness, scam checks and victim account recovery.
          </p>
          <ul className="list-disc pl-5 space-y-2 text-xs sm:text-sm text-[#425063] leading-relaxed">
            <li>
              <strong className="text-[#111D2F]">Authorised defensive scope:</strong> Attempting to use KòbòGuard to write phishing kits, spoof transfer alerts or compromise accounts is prohibited and blocked by automated guardrails.
            </li>
            <li>
              <strong className="text-[#111D2F]">Official verification:</strong> Always confirm settled ledger and available balances directly inside your official banking or POS application before releasing funds or goods.
            </li>
          </ul>
        </article>
      </div>
    </main>
  );
}

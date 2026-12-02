import Link from "next/link";

export default function TermsPage() {
  return (
    <main className="min-h-screen bg-[#F8FAFC] text-slate-900 px-4 py-8">
      <article className="max-w-2xl mx-auto bg-white border border-slate-200 rounded-2xl p-6 space-y-4 text-sm">
        <Link href="/" className="text-xs font-extrabold text-[#059669] hover:underline">
          ← Back to KòbòGuard
        </Link>
        <h1 className="text-xl font-extrabold">Terms of Defensive Use</h1>
        <p>
          KòbòGuard AI is provided strictly for defensive cybersecurity awareness, scam triage, and victim account recovery.
        </p>
        <ul className="list-disc pl-5 space-y-1.5 text-xs text-slate-700">
          <li>
            <strong>Authorized Defensive Scope:</strong> Attempting to use KòbòGuard to author phishing kits, spoof transfer alerts, or compromise accounts is prohibited and blocked by automated guardrails.
          </li>
          <li>
            <strong>Official Verification:</strong> Always confirm settled ledger and available balances directly inside your official banking or POS application before releasing funds or goods.
          </li>
        </ul>
      </article>
    </main>
  );
}

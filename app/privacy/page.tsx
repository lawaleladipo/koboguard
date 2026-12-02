"use client";

import Link from "next/link";
import React, { useState } from "react";
import { PRIVACY_NOTICE_VERSION } from "@/lib/privacyNoticeVersion";

/**
 * Privacy notice (NDPA 2023). Describes what the code actually does — keep it in sync:
 *  - media handling: lib/ndpaPrivacy.ts `isAiMediaDpaConfirmed` (this text assumes it is OFF;
 *    if you turn it on, update section 4 and bump lib/privacyNoticeVersion.ts);
 *  - recipients: lib/liveWebIntel.ts, lib/linkXray.ts, lib/emailForensics.ts, lib/openRouterClient.ts;
 *  - retention: lib/ctiStore.ts, lib/koboGuardCore.ts, supabase/migrations/*retention*.sql.
 * Controller details come from NEXT_PUBLIC_KOBOGUARD_CONTROLLER_* (production refuses to boot
 * without them — lib/productionConfig.ts). Lawful-basis wording needs legal review (LAUNCH_PLAN D3).
 */
const CONTROLLER_NAME = process.env.NEXT_PUBLIC_KOBOGUARD_CONTROLLER_NAME || "";
const CONTROLLER_ADDRESS = process.env.NEXT_PUBLIC_KOBOGUARD_CONTROLLER_ADDRESS || "";
const PRIVACY_EMAIL = process.env.NEXT_PUBLIC_KOBOGUARD_PRIVACY_EMAIL || "";
const DPO_CONTACT = process.env.NEXT_PUBLIC_KOBOGUARD_DPO_CONTACT || "";

type RequestType =
  | "access"
  | "erasure"
  | "rectification"
  | "objection"
  | "consent_withdrawal"
  | "indicator_dispute";

const REQUEST_LABELS: Record<RequestType, string> = {
  access: "Get a copy of data you hold about me",
  erasure: "Delete my check (needs the Case ID)",
  rectification: "Correct something about me",
  objection: "Object to how my data is used",
  consent_withdrawal: "Withdraw my Cloud AI consent",
  indicator_dispute: "Dispute a flagged account, number or website",
};

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <tr>
      <th scope="row" className="p-2.5 bg-slate-100 text-left font-extrabold align-top w-40">
        {label}
      </th>
      <td className="p-2.5 align-top">{children}</td>
    </tr>
  );
}

export default function PrivacyPolicyPage() {
  const [requestType, setRequestType] = useState<RequestType>("access");
  const [contact, setContact] = useState("");
  const [caseId, setCaseId] = useState("");
  const [disputedIndicator, setDisputedIndicator] = useState("");
  const [summary, setSummary] = useState("");
  const [receipt, setReceipt] = useState<{ id: string; dueBy: string; erasedNow: boolean } | null>(null);
  const [submitErr, setSubmitErr] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmitRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setSubmitErr(null);
    setReceipt(null);
    try {
      const res = await fetch("/api/privacy-request", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          requestType,
          contact: contact.trim(),
          caseId: caseId.trim() || undefined,
          disputedIndicator: requestType === "indicator_dispute" ? disputedIndicator.trim() : undefined,
          summary,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Could not submit request.");
      setReceipt({ id: data.receiptId, dueBy: data.dueBy, erasedNow: Boolean(data.erasedNow) });
      setSummary("");
    } catch (err: unknown) {
      setSubmitErr(err instanceof Error ? err.message : "Could not submit request.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="min-h-screen bg-[#F8FAFC] text-slate-900 px-4 py-10">
      <div className="max-w-3xl mx-auto bg-white border border-slate-200 rounded-2xl p-6 space-y-6 shadow-sm">
        <Link
          href="/"
          className="inline-flex items-center min-h-[44px] text-sm font-bold text-[#0B6E4F] hover:underline"
        >
          ← Back to KòbòGuard
        </Link>

        <div className="space-y-1">
          <h1 className="text-2xl font-extrabold tracking-tight text-slate-900">Privacy notice</h1>
          <p className="text-xs text-slate-700">
            Version {PRIVACY_NOTICE_VERSION} • Nigeria Data Protection Act (NDPA) 2023
          </p>
        </div>

        <section className="space-y-2 text-sm text-slate-800 leading-relaxed">
          <h2 className="text-base font-extrabold text-slate-900">1. Who is responsible for your data</h2>
          <p>
            The data controller is <strong>{CONTROLLER_NAME || "[controller name not yet configured]"}</strong>
            {CONTROLLER_ADDRESS ? `, ${CONTROLLER_ADDRESS}` : ""}. Privacy questions:{" "}
            {PRIVACY_EMAIL ? <a className="underline" href={`mailto:${PRIVACY_EMAIL}`}>{PRIVACY_EMAIL}</a> : "the form below"}
            {DPO_CONTACT ? <> • Data Protection Officer: {DPO_CONTACT}</> : null}.
          </p>
        </section>

        <section className="space-y-2 text-sm text-slate-800 leading-relaxed">
          <h2 className="text-base font-extrabold text-slate-900">2. In short</h2>
          <ul className="list-disc pl-5 space-y-1">
            <li>We only use what you send us to check it for scams and to protect other people from the same scam.</li>
            <li>
              Before text goes to an AI service, we hide phone numbers, account numbers, card numbers, BVN/NIN,
              PINs/OTPs and the personal part of email addresses.
            </li>
            <li>
              Screenshots are read on our own server. Only the text (with numbers hidden) goes to AI — the picture
              itself is not sent. Voice notes are not checked at the moment.
            </li>
            <li>We don&apos;t sell your data or use it for advertising.</li>
          </ul>
        </section>

        <section className="space-y-2 text-sm text-slate-800 leading-relaxed">
          <h2 className="text-base font-extrabold text-slate-900">3. What we collect and why</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-xs border border-slate-300">
              <tbody className="divide-y divide-slate-200">
                <Row label="What you send">
                  Messages, links, screenshots, voice notes and emails you choose to check — to give you a
                  result. Basis: your consent, which you give before your first check and can withdraw.
                </Row>
                <Row label="Scam details">
                  Phone numbers, account numbers and links found in a scam message — to warn other people
                  about the same scam. Basis: legitimate interest in preventing fraud.
                </Row>
                <Row label="Your connection">
                  Your IP address, used only to limit how many checks one connection can make and to stop
                  abuse. Kept as short-lived counters, not as a profile.
                </Row>
                <Row label="Your consent">
                  A record that a device or Telegram chat accepted this notice (stored as a scrambled code,
                  not your IP or chat ID) — so we can show consent was given.
                </Row>
                <Row label="Your requests">
                  If you use the form below: the contact details you give, so we can reply.
                </Row>
              </tbody>
            </table>
          </div>
        </section>

        <section className="space-y-2 text-sm text-slate-800 leading-relaxed">
          <h2 className="text-base font-extrabold text-slate-900">4. Who else receives data</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-xs border border-slate-300">
              <tbody className="divide-y divide-slate-200">
                <Row label="AI services">
                  Google (Gemini), Groq and OpenRouter receive the text of your check with numbers hidden. We
                  ask OpenRouter&apos;s providers not to keep it (<code>data_collection: deny</code>).
                </Row>
                <Row label="Lookup services">
                  To check links and email senders we look up <strong>website and email domain names</strong>{" "}
                  (never your message) with: Google Public DNS, domain registries (RDAP), crt.sh certificate
                  logs, Kickbox and Debounce (disposable-email checks). If a link is shortened (e.g. bit.ly),
                  we ask the shortening service where it leads — from our server, not your phone — and we
                  stop before contacting the destination website.
                </Row>
                <Row label="Hosting & storage">
                  Cloudflare (network and security), Upstash and Supabase (databases in Ireland, EU). If you
                  use our Telegram bot, Telegram also processes your messages.
                </Row>
              </tbody>
            </table>
          </div>
          <p>
            Some of these services are in the United States or the European Union, so your data may be
            processed outside Nigeria.
          </p>
        </section>

        <section className="space-y-2 text-sm text-slate-800 leading-relaxed">
          <h2 className="text-base font-extrabold text-slate-900">5. How long we keep it</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-xs border border-slate-300">
              <tbody className="divide-y divide-slate-200">
                <Row label="Your message & files">
                  Processed in memory. To answer a repeated check quickly we keep the result for up to 15
                  minutes and text read from a screenshot for up to 1 hour.
                </Row>
                <Row label="Read-aloud summary">30 minutes, with numbers removed.</Row>
                <Row label="Scam details">
                  Raw phone/account numbers and links: up to 24 hours. A scrambled code (keyed hash) of them:
                  30 days. Links our analysts confirm as scams: until they are reviewed again.
                </Row>
                <Row label="Check statistics">
                  Result type, language and time — no message content: 30 days.
                </Row>
                <Row label="Limits & consent">
                  Rate-limit counters: up to 2 days. Consent records: about 13 months.
                </Row>
                <Row label="Your requests">Until your request is closed.</Row>
              </tbody>
            </table>
          </div>
        </section>

        <section className="space-y-2 text-sm text-slate-800 leading-relaxed">
          <h2 className="text-base font-extrabold text-slate-900">6. Your rights</h2>
          <p>
            You can ask to see, correct or delete your data, object to how it is used, or withdraw your
            consent at any time (clearing this site&apos;s data in your browser also removes the consent
            saved on your phone). We reply within 30 days. If you are not happy with our answer, you can
            complain to the Nigeria Data Protection Commission (NDPC).
          </p>
        </section>

        <section className="space-y-3 border-t border-slate-200 pt-4">
          <h2 className="text-base font-extrabold text-slate-900">7. Make a request</h2>
          <form onSubmit={(e) => void handleSubmitRequest(e)} className="space-y-3 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <label className="space-y-1 font-bold">
                <span>What do you want to do?</span>
                <select
                  value={requestType}
                  onChange={(e) => setRequestType(e.target.value as RequestType)}
                  className="w-full min-h-[44px] rounded-xl border border-slate-300 bg-slate-50 px-3 py-2"
                >
                  {(Object.keys(REQUEST_LABELS) as RequestType[]).map((t) => (
                    <option key={t} value={t}>
                      {REQUEST_LABELS[t]}
                    </option>
                  ))}
                </select>
              </label>
              <label className="space-y-1 font-bold">
                <span>Email or phone, so we can reply</span>
                <input
                  type="text"
                  required
                  autoComplete="email"
                  value={contact}
                  onChange={(e) => setContact(e.target.value)}
                  placeholder="you@example.com or 0803…"
                  className="w-full min-h-[44px] rounded-xl border border-slate-300 bg-slate-50 px-3 py-2"
                />
              </label>
              <label className="space-y-1 font-bold">
                <span>Case ID {requestType === "erasure" ? "(needed to delete a check)" : "(optional)"}</span>
                <input
                  type="text"
                  value={caseId}
                  onChange={(e) => setCaseId(e.target.value)}
                  placeholder="e.g. kg-a1b2c3d4"
                  className="w-full min-h-[44px] rounded-xl border border-slate-300 bg-slate-50 px-3 py-2"
                />
              </label>
              {requestType === "indicator_dispute" && (
                <label className="space-y-1 font-bold">
                  <span>Account number, phone or website you are disputing</span>
                  <input
                    type="text"
                    required
                    value={disputedIndicator}
                    onChange={(e) => setDisputedIndicator(e.target.value)}
                    placeholder="e.g. 0123456789 or example.com"
                    className="w-full min-h-[44px] rounded-xl border border-slate-300 bg-slate-50 px-3 py-2"
                  />
                </label>
              )}
            </div>
            <label className="block space-y-1 font-bold">
              <span>Details (never enter a PIN, OTP or BVN)</span>
              <textarea
                rows={3}
                maxLength={600}
                required
                value={summary}
                onChange={(e) => setSummary(e.target.value)}
                placeholder="Tell us briefly what you need..."
                className="w-full rounded-xl border border-slate-300 bg-slate-50 p-3"
              />
            </label>
            <button
              type="submit"
              disabled={submitting || summary.trim().length < 5 || contact.trim().length < 5}
              className="min-h-[44px] px-4 py-2.5 rounded-xl bg-[#0B6E4F] hover:bg-[#08553D] disabled:bg-slate-300 text-white font-extrabold cursor-pointer"
            >
              {submitting ? "Sending..." : "Send request"}
            </button>
            <div aria-live="polite">
              {receipt && (
                <p className="rounded-xl bg-emerald-50 border border-emerald-500 p-3 font-bold text-slate-900">
                  Request saved. Receipt ID: <code>{receipt.id}</code>.{" "}
                  {receipt.erasedNow ? "That check's stored data has been deleted. " : ""}
                  We&apos;ll reply by {new Date(receipt.dueBy).toLocaleDateString()}.
                </p>
              )}
              {submitErr && (
                <p className="rounded-xl bg-red-50 border border-red-400 p-3 font-bold text-red-900">{submitErr}</p>
              )}
            </div>
          </form>
        </section>
      </div>
    </main>
  );
}

"use client";

import Link from "next/link";
import React, { useState } from "react";
import { PRIVACY_NOTICE_VERSION } from "@/lib/privacyNoticeVersion";

/**
 * Privacy notice (NDPA 2023). Describes what the code actually does. Keep it in sync:
 *  - media handling: lib/ndpaPrivacy.ts `isAiMediaDpaConfirmed` (this text assumes it is OFF;
 *    if you turn it on, update section 4 and bump lib/privacyNoticeVersion.ts);
 *  - recipients: lib/liveWebIntel.ts, lib/linkXray.ts, lib/emailForensics.ts, lib/openRouterClient.ts;
 *  - retention: lib/ctiStore.ts, lib/koboGuardCore.ts, supabase/migrations/*retention*.sql.
 * Controller details come from NEXT_PUBLIC_KOBOGUARD_CONTROLLER_* (production refuses to boot
 * without them, see lib/productionConfig.ts). Lawful-basis wording needs legal review (LAUNCH_PLAN D3).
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
      <th
        scope="row"
        className="p-2.5 sm:p-3 bg-[#EDEAE0] text-left font-mono text-[11px] uppercase tracking-wider font-medium text-[#111D2F] align-top w-28 sm:w-44 border-r border-[#CBD3C9]"
      >
        {label}
      </th>
      <td className="p-2.5 sm:p-3 align-top text-[#111D2F]">{children}</td>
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
    <main className="min-h-dvh bg-[#F5F3EA] text-[#111D2F]">
      <div className="h-1 w-full flex" aria-hidden="true">
        <span className="flex-1 bg-[#14B65B]" />
        <span className="w-16 sm:w-28 bg-[#E3A82B]" />
        <span className="w-10 sm:w-20 bg-[#111D2F]" />
      </div>
      <div className="px-4 sm:px-8 lg:px-12 py-6 sm:py-10">
        <div className="max-w-4xl mx-auto bg-[#FFFEF8] border-2 border-[#111D2F] rounded-sm p-4 sm:p-7 lg:p-9 space-y-6 shadow-[4px_4px_0px_0px_#111D2F] sm:shadow-[6px_6px_0px_0px_#111D2F]">
          <Link
            href="/"
            className="inline-flex items-center min-h-[44px] font-mono text-xs uppercase tracking-wider font-medium text-[#0B6E4F] hover:underline"
          >
            Back to KòbòGuard
          </Link>

          <div className="space-y-1.5 border-b-2 border-[#CBD3C9] pb-4">
            <h1 className="kg-display text-2xl sm:text-3xl text-[#111D2F]">Privacy notice</h1>
            <p className="font-mono text-xs text-[#425063]">
              Version {PRIVACY_NOTICE_VERSION}. Nigeria Data Protection Act (NDPA) 2023.
            </p>
          </div>

          <section className="space-y-2 text-sm text-[#111D2F] leading-relaxed">
            <h2 className="kg-display text-base sm:text-lg text-[#111D2F]">1. Who is responsible for your data</h2>
            <p>
              The data controller is <strong>{CONTROLLER_NAME || "[controller name not yet configured]"}</strong>
              {CONTROLLER_ADDRESS ? `, ${CONTROLLER_ADDRESS}` : ""}. Privacy questions:{" "}
              {PRIVACY_EMAIL ? <a className="underline" href={`mailto:${PRIVACY_EMAIL}`}>{PRIVACY_EMAIL}</a> : "the form below"}
              {DPO_CONTACT ? <>. Data Protection Officer: {DPO_CONTACT}</> : null}.
            </p>
          </section>

          <section className="space-y-2 text-sm text-[#111D2F] leading-relaxed">
            <h2 className="kg-display text-base sm:text-lg text-[#111D2F]">2. In short</h2>
            <ul className="list-disc pl-5 space-y-1">
              <li>We only use what you send us to check it for scams and to protect other people from the same scam.</li>
              <li>
                Before text goes to an AI service, we hide phone numbers, account numbers, card numbers, BVN, NIN,
                PINs, OTPs and the personal part of email addresses.
              </li>
              <li>
                Screenshots are read on our own server. Only the text, with numbers hidden, goes to AI. The picture
                itself is not sent.
              </li>
              <li>
                Voice notes are turned into text on our own speech-to-text server when available, or by Groq
                (Whisper) when it is not. KòbòGuard does not store the recording, and numbers, PINs and OTPs are
                hidden in the text before the scam check runs. Never speak a PIN, OTP or BVN in a voice note.
              </li>
              <li>We do not sell your data or use it for advertising.</li>
            </ul>
          </section>

          <section className="space-y-2 text-sm text-[#111D2F] leading-relaxed">
            <h2 className="kg-display text-base sm:text-lg text-[#111D2F]">3. What we collect and why</h2>
            <div className="overflow-x-auto">
              <table className="w-full text-xs border-2 border-[#111D2F]">
                <tbody className="divide-y divide-[#CBD3C9]">
                  <Row label="What you send">
                    Messages, links, screenshots, voice notes and emails you choose to check, so we can give you a
                    result. Basis: your consent, which you give before your first check and can withdraw.
                  </Row>
                  <Row label="Scam details">
                    Phone numbers, account numbers and links found in a scam message, so we can warn other people
                    about the same scam. Basis: legitimate interest in preventing fraud.
                  </Row>
                  <Row label="Your connection">
                    Your IP address, used only to limit how many checks one connection can make and to stop
                    abuse. Kept as short-lived counters, not as a profile.
                  </Row>
                  <Row label="Your consent">
                    A record that a device or Telegram chat accepted this notice, stored as a scrambled code rather
                    than your IP or chat ID, so we can show consent was given.
                  </Row>
                  <Row label="Your requests">
                    If you use the form below: the contact details you give, so we can reply.
                  </Row>
                </tbody>
              </table>
            </div>
          </section>

          <section className="space-y-2 text-sm text-[#111D2F] leading-relaxed">
            <h2 className="kg-display text-base sm:text-lg text-[#111D2F]">4. Who else receives data (vendors)</h2>
            <div className="overflow-x-auto">
              <table className="w-full text-xs border-2 border-[#111D2F]">
                <tbody className="divide-y divide-[#CBD3C9]">
                  <Row label="AI services">
                    <strong>Google LLC</strong> (Gemini), <strong>Groq</strong> and <strong>OpenRouter</strong>{" "}
                    receive the text of your check after 10 and 11 digit numbers, card numbers, BVN, NIN, PINs, OTPs
                    and email local parts are masked. On OpenRouter requests we set{" "}
                    <code>data_collection: &quot;deny&quot;</code>.
                  </Row>
                  <Row label="Voice notes">
                    When our own speech-to-text server (Tok234, see Credits below) is running, your recording is
                    turned into text there and the server does not store the recording. When our own speech-to-text
                    server is not configured, the recording is sent to <strong>Groq</strong> (Whisper) to turn it
                    into text, and KòbòGuard does not store the recording. In both cases, numbers, PINs and OTPs
                    are hidden in the text before it reaches an AI model for the scam check, and the app shows you
                    the text it heard because speech recognition can make mistakes. Never speak a PIN, OTP or BVN
                    in a recording.
                  </Row>
                  <Row label="Lookup services">
                    To check links and email senders we look up <strong>website and email domain names</strong>{" "}
                    (never your message) with Google Public DNS, domain registries (RDAP), crt.sh certificate
                    logs, OpenPhish, Kickbox and Debounce (disposable-email checks). If a link is shortened (for
                    example bit.ly), our server asks the shortening service where it leads and stops before
                    contacting the destination website.
                  </Row>
                  <Row label="Hosting & storage">
                    <strong>Vercel</strong> hosts the web application and records cookie-free aggregate page views.{" "}
                    <strong>Cloudflare</strong> provides edge security and bot checks. <strong>Upstash</strong>{" "}
                    (Ireland, EU) stores short-lived rate limits, keyed-hash reputation counters and cookie-free
                    visitor counts. <strong>Supabase</strong> (Ireland, EU) stores anonymised check statistics, keyed
                    hashes and privacy requests. If you use our Telegram bot, Telegram also processes your messages.
                  </Row>
                </tbody>
              </table>
            </div>
            <p>
              Some of these services are in the United States or the European Union, so your data may be
              processed outside Nigeria.
            </p>
          </section>

          <section className="space-y-2 text-sm text-[#111D2F] leading-relaxed">
            <h2 className="kg-display text-base sm:text-lg text-[#111D2F]">5. How long we keep it</h2>
            <div className="overflow-x-auto">
              <table className="w-full text-xs border-2 border-[#111D2F]">
                <tbody className="divide-y divide-[#CBD3C9]">
                  <Row label="Your message & files">
                    Pasted messages, links and APK files are processed in memory and are not stored or logged. To
                    answer a repeated check quickly we keep the result in volatile memory for up to 15 minutes and
                    text read from a screenshot for up to 1 hour. A voice recording is processed in memory and is
                    not saved.
                  </Row>
                  <Row label="Read-aloud summary">30 minutes, with numbers removed.</Row>
                  <Row label="Scam details">
                    Normal checks store only a scrambled code (keyed hash) of reported scam links, phone numbers and
                    account numbers for up to 30 days, never the raw message, link or number. Public phishing-feed
                    entries and analyst-reviewed scam domains stay until reviewed again.
                  </Row>
                  <Row label="Check statistics">
                    Result type, language and time, with no message content: 30 days.
                  </Row>
                  <Row label="Limits & consent">
                    Rate-limit counters: up to 2 days. Consent records: about 13 months.
                  </Row>
                  <Row label="Your requests">Until your request is closed.</Row>
                </tbody>
              </table>
            </div>
          </section>

          <section className="space-y-2 text-sm text-[#111D2F] leading-relaxed">
            <h2 className="kg-display text-base sm:text-lg text-[#111D2F]">6. Your rights</h2>
            <p>
              You can ask to see, correct or delete your data, object to how it is used, or withdraw your
              consent at any time (clearing this site&apos;s data in your browser also removes the consent
              saved on your phone). We reply within 30 days. If you are not happy with our answer, you can
              complain to the Nigeria Data Protection Commission (NDPC).
            </p>
          </section>

          <section className="space-y-3 border-t-2 border-[#CBD3C9] pt-5">
            <h2 className="kg-display text-base sm:text-lg text-[#111D2F]">7. Make a request</h2>
            <form onSubmit={(e) => void handleSubmitRequest(e)} className="space-y-3 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1 font-bold">
                  <span>What do you want to do?</span>
                  <select
                    value={requestType}
                    onChange={(e) => setRequestType(e.target.value as RequestType)}
                    className="w-full min-h-[44px] rounded-sm border-2 border-[#111D2F] bg-[#F5F3EA] px-3 py-2"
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
                    placeholder="you@example.com or 0803..."
                    className="w-full min-h-[44px] rounded-sm border-2 border-[#111D2F] bg-[#F5F3EA] px-3 py-2"
                  />
                </label>
                <label className="space-y-1 font-bold">
                  <span>Case ID {requestType === "erasure" ? "(needed to delete a check)" : "(optional)"}</span>
                  <input
                    type="text"
                    value={caseId}
                    onChange={(e) => setCaseId(e.target.value)}
                    placeholder="e.g. kg-a1b2c3d4"
                    className="w-full min-h-[44px] rounded-sm border-2 border-[#111D2F] bg-[#F5F3EA] px-3 py-2"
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
                      className="w-full min-h-[44px] rounded-sm border-2 border-[#111D2F] bg-[#F5F3EA] px-3 py-2"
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
                  className="w-full rounded-sm border-2 border-[#111D2F] bg-[#F5F3EA] p-3"
                />
              </label>
              <button
                type="submit"
                disabled={submitting || summary.trim().length < 5 || contact.trim().length < 5}
                className="min-h-[44px] px-5 py-2.5 rounded-sm border-2 border-[#111D2F] bg-[#0B6E4F] hover:bg-[#08553D] disabled:bg-[#EDEAE0] disabled:border-[#9CA89A] disabled:text-[#425063] text-white font-extrabold uppercase tracking-wider cursor-pointer"
              >
                {submitting ? "Sending..." : "Send request"}
              </button>
              <div aria-live="polite">
                {receipt && (
                  <p className="rounded-sm bg-emerald-50 border-2 border-emerald-700 p-3 font-bold text-[#111D2F]">
                    Request saved. Receipt ID: <code>{receipt.id}</code>.{" "}
                    {receipt.erasedNow ? "That check's stored data has been deleted. " : ""}
                    We&apos;ll reply by {new Date(receipt.dueBy).toLocaleDateString()}.
                  </p>
                )}
                {submitErr && (
                  <p className="rounded-sm bg-red-50 border-2 border-red-700 p-3 font-bold text-red-900">{submitErr}</p>
                )}
              </div>
            </form>
          </section>

          <section className="space-y-2 border-t-2 border-[#CBD3C9] pt-5 text-sm text-[#111D2F] leading-relaxed">
            <h2 className="kg-display text-base sm:text-lg text-[#111D2F]">Credits</h2>
            <p>
              When a self-hosted speech server is attached, voice notes in English, Hausa, Igbo, Yorùbá and
              Nigerian Pidgin are read with{" "}
              <a
                href="https://huggingface.co/Ray-Tala/Tok234"
                target="_blank"
                rel="noopener noreferrer"
                className="underline font-bold"
              >
                Tok234
              </a>{" "}
              by Ray-Tala (Tala Research), released under the{" "}
              <a
                href="https://creativecommons.org/licenses/by-nc-sa/4.0/"
                target="_blank"
                rel="noopener noreferrer"
                className="underline font-bold"
              >
                CC BY-NC-SA 4.0
              </a>{" "}
              licence. Tok234 builds on SBPN-Large (Ogun et al.) and NVIDIA Parakeet-TDT-0.6B-v3. Otherwise voice
              notes are transcribed with OpenAI Whisper (Apache 2.0) on Groq. We did not train or change either
              model. KòbòGuard is free to use and is not run for profit.
            </p>
          </section>
        </div>
      </div>
    </main>
  );
}

"use client";

import Link from "next/link";
import React, { useEffect, useRef, useState } from "react";
import {
  ALLOWED_SAFE_USSD_PAYLOADS,
  BANK_FREEZE_GUIDE_INTRO,
  CALL_FORWARDING_SCOPE_LIMIT_BY_LANG,
  DUAL_SIM_CALL_FORWARDING_WARNING_BY_LANG,
  HELPLINE_STATIC_DISCLAIMER,
  HOW_TO_UNDO_BANK_FREEZE_DETAIL,
  OFFICIAL_EMERGENCY_KILL_SWITCHES,
  OFFLINE_HIJACK_RESCUE_STEPS,
  USSD_DIRECTORY_LAST_REVIEWED_HUMAN,
  USSD_DIRECTORY_NEXT_REVIEW_HUMAN,
  isDirectoryReviewOverdue,
  buildSafeTelHref,
  buildUnbrandedPatternShareWarning,
  getPrimaryDialNumber,
  detectVerifiedShareablePattern,
  extractPlatformContext,
  getContextualFollowUpChoices,
  truncateUrlMiddle,
  withPlatformContext,
} from "@/lib/everydaySafety";
import { CHECK_INCOMPLETE_CONFIDENCE, getCheckIncompleteCopy } from "@/lib/checkIncomplete";
import { prepareImageForUpload } from "@/lib/imageDownscale";
import { progressMessage } from "@/lib/progressMessages";
import { PRIVACY_NOTICE_VERSION } from "@/lib/privacyNoticeVersion";
import {
  HARDENING_GUIDES_BY_PLATFORM,
  HARDENING_PLATFORM_OPTIONS,
  detectHardeningPlatformFromPrompt,
  type HardeningPlatformId,
} from "@/lib/socialHardeningGuides";
import {
  MAX_AGENT_BODY_BYTES,
  MAX_MEDIA_ITEMS,
  MAX_RAW_UPLOAD_BYTES,
  MAX_TOTAL_BASE64_CHARS,
  estimateRawBytesFromBase64Length,
  formatMegabytes,
} from "@/lib/uploadLimits";
import { recordingToWavBase64 } from "@/lib/voiceAudio";
import {
  decodeQrFromImageFile,
  decodeQrFromVideoFrame,
  formatDecodedQrPayload,
  openRearQrCamera,
} from "@/lib/qrScanner";
import {
  KoboOMarkIcon,
  KoboSkepticalEyeHero,
  KoboWordmark,
} from "@/components/KoboGuardLogo";
import {
  OFFLINE_SAVED_AT_STORAGE_KEY,
  triggerSaveToHomeScreen,
} from "@/components/PwaInstaller";
import {
  AlertIcon,
  BankIcon,
  FileTextIcon,
  ImageIcon,
  LinkIcon,
  MailIcon,
  MicIcon,
  MoonIcon,
  PhoneIcon,
  QrIcon,
  ShareIcon,
  SmartphoneIcon,
  SunIcon,
  ThumbDownIcon,
  ThumbUpIcon,
} from "@/components/UiIcons";

type Language = "English" | "Pidgin";

// Sister product: KòbòGuard answers "is this a scam?"; Oranfe answers "has my email, password or domain leaked?".
// Set NEXT_PUBLIC_ORANFE_URL to point elsewhere, or to "off" to hide the link. Plain https only.
const ORANFE_URL_RAW = (process.env.NEXT_PUBLIC_ORANFE_URL ?? "").trim();
const ORANFE_URL =
  ORANFE_URL_RAW.toLowerCase() === "off"
    ? ""
    : /^https:\/\/[a-z0-9.-]+(:\d+)?\/?$/i.test(ORANFE_URL_RAW)
      ? ORANFE_URL_RAW
      : "https://oranfe.vercel.app";

// Cloudflare Turnstile bot check (lib/humanCheck.ts). Preloaded on user interaction and
// solved before the first upload on non-localhost origins so screenshots never upload twice.
const TURNSTILE_SITE_KEY = process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY ?? "";
const HUMAN_PASS_UNTIL_STORAGE_KEY = "koboguard_hp_until_v1";
const HUMAN_PASS_HINT_TTL_MS = 27 * 60 * 1000;

function isLocalDevHost(): boolean {
  if (typeof window === "undefined") return false;
  const h = window.location.hostname;
  return h === "localhost" || h === "127.0.0.1" || h === "::1";
}

function hasFreshHumanPassHint(): boolean {
  if (typeof window === "undefined") return false;
  try {
    const raw = sessionStorage.getItem(HUMAN_PASS_UNTIL_STORAGE_KEY);
    const until = raw ? Number(raw) : 0;
    return Number.isFinite(until) && until > Date.now();
  } catch {
    return false;
  }
}

function markHumanPassFresh(): void {
  if (typeof window === "undefined") return;
  try {
    sessionStorage.setItem(HUMAN_PASS_UNTIL_STORAGE_KEY, String(Date.now() + HUMAN_PASS_HINT_TTL_MS));
  } catch {
    // ignore storage errors
  }
}

function clearHumanPassHint(): void {
  if (typeof window === "undefined") return;
  try {
    sessionStorage.removeItem(HUMAN_PASS_UNTIL_STORAGE_KEY);
  } catch {
    // ignore storage errors
  }
}

function prewarmTurnstileIfNeeded(): void {
  if (typeof window === "undefined") return;
  if (!TURNSTILE_SITE_KEY || isLocalDevHost() || hasFreshHumanPassHint()) return;
  void loadTurnstile().catch(() => null);
}

interface TurnstileApi {
  render: (
    el: HTMLElement,
    opts: {
      sitekey: string;
      action?: string;
      retry?: "auto" | "never";
      appearance?: "always" | "execute" | "interaction-only";
      callback: (token: string) => void;
      "error-callback"?: (errorCode?: string) => boolean | void;
      "expired-callback"?: () => void;
    }
  ) => string;
  remove: (widgetId: string) => void;
}

function loadTurnstile(): Promise<TurnstileApi> {
  const w = window as unknown as { turnstile?: TurnstileApi };
  if (w.turnstile) return Promise.resolve(w.turnstile);
  return new Promise((resolve, reject) => {
    const existing = document.getElementById("cf-turnstile-script") as HTMLScriptElement | null;
    const script = existing ?? document.createElement("script");
    const done = () =>
      w.turnstile ? resolve(w.turnstile) : reject(new Error("Security check could not load."));
    script.addEventListener("load", done, { once: true });
    script.addEventListener("error", () => reject(new Error("Security check could not load.")), {
      once: true,
    });
    if (!existing) {
      script.id = "cf-turnstile-script";
      script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
      script.async = true;
      document.head.appendChild(script);
    }
  });
}

async function getTurnstileToken(
  container: HTMLElement | null,
  runtimeSiteKey?: string
): Promise<string> {
  const activeSiteKey = (runtimeSiteKey || TURNSTILE_SITE_KEY).trim();
  if (!container || !activeSiteKey) throw new Error("Security check is not available.");
  const api = await loadTurnstile();
  return new Promise((resolve, reject) => {
    container.innerHTML = "";
    let widgetId = "";
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        if (widgetId) api.remove(widgetId);
      } catch {
        // widget already gone
      }
      fn();
    };
    const timer = setTimeout(
      () => finish(() => reject(new Error("Security check timed out. Please try again."))),
      60_000
    );
    widgetId = api.render(container, {
      sitekey: activeSiteKey,
      action: "scan",
      retry: "auto",
      appearance: "interaction-only",
      callback: (token) => finish(() => resolve(token)),
      "error-callback": (errorCode?: string) => {
        const code = String(errorCode ?? "").trim();
        // Fatal widget configuration errors (domain not allowlisted or deleted/invalid sitekey)
        if (code === "110200") {
          finish(() =>
            reject(
              new Error(
                "This website domain is not yet allowed in Cloudflare Turnstile settings. Add the domain under Turnstile Hostnames and redeploy"
              )
            )
          );
          return true;
        }
        if (
          code === "110100" ||
          code === "110110" ||
          code === "400020" ||
          code === "400070"
        ) {
          finish(() =>
            reject(
              new Error(
                "Cloudflare Turnstile site key is invalid or out of date. Update NEXT_PUBLIC_TURNSTILE_SITE_KEY and redeploy"
              )
            )
          );
          return true;
        }
        // Let Turnstile auto-retry transient 300xxx / 600xxx challenge checks or show the checkbox
        if (/^(?:300|600)/.test(code)) {
          return false;
        }
        finish(() => reject(new Error("Security check failed. Please try again")));
        return true;
      },
    });
  });
}

interface ActionCard {
  type: "DIAL_USSD" | "COPY_BROADCAST" | "CHECKLIST_STEP" | "NEXT_QUESTION";
  label: string;
  payload: string;
}

interface ExtractedIocs {
  urls: string[];
  phone_numbers: string[];
  ussd_forwarding_targets: string[];
  bank_accounts: string[];
  apk_or_handles: string[];
}

interface WebCitation {
  title: string;
  url: string;
  snippet?: string;
  source?: string;
}

interface LinkXrayResult {
  initialUrl: string;
  finalUrl: string;
  finalDomain: string;
  redirectHops: string[];
  wasShortenedOrRedirected: boolean;
  listedOnOpenPhish: boolean;
  rdapAgeDays: number | null;
  rdapRegisteredAt?: string | null;
  registrar?: string | null;
  hostingCountry?: string | null;
  certCount?: number | null;
  firstCertIssuedAt?: string | null;
  certIssuer?: string | null;
  communityReportCount?: number | null;
  communityWarningActive?: boolean;
  regulatorCheckNote?: string | null;
  hasWebARecord: boolean;
  isHeadlessMailOnly: boolean;
  livePageTitle: string | null;
}

interface EmailForensicsUi {
  sourceLabel: string;
  subject: string | null;
  fromRaw: string | null;
  fromDisplayName?: string | null;
  fromAddress: string | null;
  maskedFromAddress?: string | null;
  fromDomain: string | null;
  replyToAddress: string | null;
  maskedReplyToAddress?: string | null;
  returnPathAddress: string | null;
  maskedReturnPathAddress?: string | null;
  checkedHeadersSummary?: string;
  originatingIp: string | null;
  authResults: {
    spf: string;
    dkim: string;
    dmarc: string;
    dkimSigningDomain: string | null;
  };
  liveDnsPolicy: {
    hasSpfRecord: boolean;
    hasDmarcRecord: boolean;
    dmarcPolicy: string;
  };
  spoofingSignals: {
    replyToDomainMismatch: boolean;
    returnPathMismatchUnauthenticated: boolean;
    displayNameSpoofsEmailOrBrand: boolean;
    spoofedBrandInDisplayName: string | null;
    freemailUsedForCorporateClaim: boolean;
  };
  deceptiveLinks: Array<{
    visibleTextDomain: string;
    actualHrefUrl: string;
    actualHrefDomain: string;
  }>;
  attachments: Array<{
    fileName: string;
    contentType: string;
    sizeBytes: number;
    sha256: string | null;
    isDangerousExtension: boolean;
    extractedUrlsCount?: number;
    extractedTextPreview?: string | null;
    riskReason: string | null;
  }>;
  riskScore: number;
  riskLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  riskReasons: string[];
}

interface LocalizedView {
  headline: string;
  tactic_tag: string;
  plain_language_bullets: string[];
  what_to_do_next: string;
  tts_spoken_summary: string;
  action_cards: ActionCard[];
  follow_up_question: string;
}

interface AgentResponse {
  case_id: string;
  trace_id?: string;
  complexity_tier?: string;
  trace_spans?: Array<{ name: string; durationMs: number; detail?: string }>;
  mode: "PHISHING_TRIAGE" | "ACCOUNT_HIJACK_RESCUE" | "ACCOUNT_HARDENING";
  verdict:
    | "SCAM_DETECTED"
    | "ACTIVE_HIJACK"
    | "SUSPICIOUS"
    | "NO_RED_FLAGS"
    | "CHECK_INCOMPLETE"
    | "GUIDANCE";
  confidence_score: number;
  waterfall_attempts?: Array<{
    tier: string;
    model: string;
    status: string;
    errorReason?: string;
    latencyMs: number;
  }>;
  pii_redacted_types?: string[];
  local_only_mode?: boolean;
  basic_check_only?: boolean;
  cloud_ai_fallback_used?: boolean;
  local_check_limitations?: string;
  bank_warning_active?: boolean;
  offline_network_fallback?: boolean;
  needs_input_prompt?: boolean;
  tactic_tag: string;
  impersonated_brand: string | null;
  headline: string;
  plain_language_bullets: string[];
  what_to_do_next: string;
  tts_spoken_summary: string;
  action_cards: ActionCard[];
  follow_up_question?: string;
  extracted_iocs: ExtractedIocs;
  ocr_extracted_text?: string;
  mitre_techniques?: string[];
  localized?: Record<Language, LocalizedView>;
  web_sources?: WebCitation[];
  link_xrays?: LinkXrayResult[];
  email_forensics?: EmailForensicsUi[];
  voice_transcript?: { text: string; language: string | null; language_label: string | null };
  nuban_checks?: Array<{
    itemKind?: "bank_account" | "phone";
    typedValue: string;
    possibleAccountNumber: string;
    reportableValue?: string;
    isGuessedFromMobile: boolean;
    inferredBankFromText: string | null;
    inferredBankNote: string;
    carrierPrefixNote?: string | null;
    verificationState:
      | "check_digit_verified"
      | "check_digit_failed"
      | "format_only_unverified";
    badgeLabel: string;
    primaryInstruction: string;
    numberCheckNote: string;
    walletQuestionPrompt: string | null;
    priorReportState?:
      | "verified_scam"
      | "multi_day_warning"
      | "pending_corroboration"
      | "no_prior_reports"
      | "rate_limited";
    priorReportBadge?: string;
    communityWarningActive: boolean;
    communityNote: string;
  }>;
  evidence_basis?: string[];
  engine_source?: string;
  processing_ms?: number;
}

interface AttachedMediaItem {
  id: string;
  name: string;
  base64: string;
  mimeType: string;
  previewUrl?: string;
}

const MAX_ATTACHMENTS = MAX_MEDIA_ITEMS;
const CLOUD_CONSENT_STORAGE_KEY = "koboguard_ndpa_precheck_v2";

const DEMO_SCENARIOS: Array<{
  title: string;
  summary: string;
  lang?: Language;
  expectedBadge?: string;
  prompt: string;
}> = [
  {
    title: "Fake POS transfer alert asking for a refund",
    summary: "Customer claims N150,000 was sent by mistake and asks for an urgent N135,000 refund.",
    lang: "English",
    prompt:
      "Acct: 012****891 Amt: NGN 150,000.00 CR Desc: NIP/OPAY/MUSA Avail Bal: NGN 42,500.00. Abeg I mistakenly sent N150k instead of N15k to your POS, please refund N135,000 to 8142223399 sharp-sharp!",
  },
  {
    title: "Fake bank message with a *21* code",
    summary: "SMS claiming an N85,000 reversal and telling you to dial *21*08091234567#.",
    lang: "English",
    prompt:
      "GTB-ALERT: A reversal of NGN 85,000.00 has been initiated on your POS account. Dial *21*08091234567# or visit http://gtb-reversal-ng.xyz within 10 mins to cancel.",
  },
  {
    title: "Fake bank email asking for your BVN",
    summary: "Email pretending to be FirstBank with a fake login link and a Gmail reply address.",
    lang: "English",
    prompt: [
      "Return-Path: <bounce@mailer-alert-verify.xyz>",
      "Received: from mail.mailer-alert-verify.xyz (198.51.100.42) by mx.google.com;",
      "Authentication-Results: mx.google.com; spf=fail smtp.mailfrom=bounce@mailer-alert-verify.xyz; dkim=fail; dmarc=fail (p=REJECT)",
      'From: "FirstBank Compliance Desk" <compliance@firstbanknigeria.com>',
      "Reply-To: <urgent-settlement-desk@gmail.com>",
      "Subject: URGENT: POS Settlement Frozen. Verify BVN and Pay Clearance Fee",
      "MIME-Version: 1.0",
      "Content-Type: text/html; charset=UTF-8",
      "",
      '<p>Dear Merchant, verify at <a href="http://firstbank-kyc-portal.xyz/login">https://firstbanknigeria.com/verify</a> within 30 minutes.</p>',
    ].join("\n"),
  },
  {
    title: "Hacked Telegram or WhatsApp account",
    summary: "Telegram shows an unrecognised login email and WhatsApp shows 'Account in review'.",
    lang: "English",
    prompt:
      "Telegram is showing an email I do not recognise (da***b@smtpany.com, Email will be reset in 6 days / Reset now via SMS) after my account was hacked, and my WhatsApp says 'Account in review'.",
  },
  // No "genuine alert" demo on purpose: forged POS alerts are usually plain text too, so showing a
  // text-only alert that "clears" teaches users the wrong lesson. Only a bank app balance confirms a credit.
  {
    title: "Fake CBN grant that asks for a fee",
    summary: "No link at all, just a fake grant that asks you to pay a processing fee.",
    lang: "English",
    prompt:
      "CONGRATULATIONS! Your BVN has been selected for the CBN Palliative Support Grant of N250,000. Pay N5,000 processing fee to 0123456789 (Access Bank, CBN Grant Desk) today to receive your funds within 24 hours.",
  },
];

// Pidgin for every fixed English string the offline on-device check can produce, so the language
// toggle still works without a connection (docs/LAUNCH_PLAN.md item 29). Unlisted text stays as-is.
const OFFLINE_PIDGIN: Record<string, string> = {
  "Scam detected (offline check). Do not dial that *21* call-forwarding code":
    "Scam detected (offline check). No dial that *21* call-forwarding code",
  "Scam detected (offline check). Claimed transfer exceeds available balance with refund pressure":
    "Scam detected (offline check). The money wey dem say dem send pass the balance, and dem dey push you to refund",
  "Scam detected (offline check). Phishing link asking for sensitive bank details":
    "Scam detected (offline check). Scam link wey dey ask for your bank details",
  "Do NOT dial the *21* code. If you already dialled it, tap ##002# below on that SIM to clear call forwarding.":
    "No dial the *21* code. If you don dial am already, tap ##002# for down on that same SIM to cancel call forwarding.",
  "Do NOT release goods, refund money, or click the link. Check your official banking app balance directly.":
    "No release goods, no refund money, no click the link. Check your balance yourself for your official bank app.",
  "Step 1: Cancel call forwarding": "Step 1: Cancel call forwarding",
  "Codes starting with *21*, *67*, *61*, or *62* divert your incoming calls and voice codes to another number.":
    "Codes wey start with *21*, *67*, *61* or *62* dey divert your calls and voice codes go another person number.",
  "The claimed credit is larger than the available balance shown, paired with pressure to refund money quickly.":
    "The credit wey dem claim big pass the balance wey show, and dem dey rush you make you refund quick-quick.",
  "Real banks do not ask you to verify your BVN, NIN, PIN, or OTP through an SMS or chat link.":
    "Real bank no dey ask you to confirm BVN, NIN, PIN or OTP through SMS or chat link.",
  "Offline basic check only. Treat with caution until you verify in your official app":
    "Offline small check only. Make you careful until you confirm am for your official app",
  "Attached screenshots, emails, or voice notes could not be inspected while offline.":
    "We no fit check the screenshot, email or voice note wey you attach because network no dey.",
  "This message contains payment, account, or link cues that require verification in your official banking app.":
    "This message get payment, account or link wey you suppose confirm for your official bank app.",
  "Offline On-Device Basic Check": "Offline check for your phone",
  "Did you already click any link, dial a code, or send money?":
    "You don click any link, dial any code, or send money already?",
};

function toOfflinePidgin(view: LocalizedView): LocalizedView {
  const tr = (x: string) => OFFLINE_PIDGIN[x] ?? x;
  const headline = tr(view.headline);
  const whatToDo = tr(view.what_to_do_next);
  return {
    ...view,
    headline,
    tactic_tag: tr(view.tactic_tag),
    plain_language_bullets: view.plain_language_bullets.map(tr),
    what_to_do_next: whatToDo,
    tts_spoken_summary: `${headline}. ${whatToDo}`,
    action_cards: view.action_cards.map((c) => ({ ...c, label: tr(c.label) })),
    follow_up_question: tr(view.follow_up_question),
  };
}

function isBareEmptyOrMetaInput(raw: string): boolean {
  const t = raw.trim();
  if (!t) return true;
  return /^(?:hi|hello|hey|good\s*(?:morning|afternoon|evening)|help|check|check\s+(?:this|a\s+message|message|account|link)|analy[sz]e|test|start)\s*[.!?]*$/i.test(
    t
  );
}

/**
 * Returns complete-sentence answer buttons tailored specifically to the active follow-up question
 * so choices never mix unrelated categories ("WhatsApp" next to ambiguous bare "Yes" / "No").
 */
function getMatchedFollowUpChoices(
  question: string | undefined,
  mode: AgentResponse["mode"],
  lang: Language,
  isEmailCase = false,
  platformContext?: string | null
): Array<{ label: string; prompt: string }> {
  return getContextualFollowUpChoices({
    question,
    mode,
    lang,
    isEmailCase,
    platformContext,
  });
}

function stripLeadingStepNumber(line: string): string {
  return line.replace(/^(?:(?:step|ìgbésẹ̀)\s*\d+\s*[:.)-]\s*|\d+\s*[.)-]\s*)/i, "").trim();
}

function buildOfflineHijackResponse(): AgentResponse {
  const broadcastByLang: Record<Language, string> = {
    English:
      "I think my WhatsApp or Telegram account may have been accessed. Please ignore any money or code requests from my account until you speak to me by phone.",
    Pidgin:
      "I think person fit don enter my WhatsApp or Telegram account. Abeg ignore any money or code request from my account until you call hear my voice.",
  };
  const mkView = (lang: Language): LocalizedView => {
    const src = OFFLINE_HIJACK_RESCUE_STEPS[lang];
    return {
      headline:
        lang === "Pidgin"
          ? "Person fit don collect your account"
          : "Your account may have been taken over",
      tactic_tag: "Account Recovery",
      plain_language_bullets: [
        lang === "Pidgin"
          ? "If your SIM network bar quench suddenly for no reason, borrow another phone call your network operator immediately (SIM-swap sign)."
          : "If your mobile network signal disappeared for no reason, call your mobile network operator immediately from another phone (sign of SIM swap).",
      ],
      what_to_do_next: src.whatToDoNext,
      tts_spoken_summary: `${src.headline}. ${src.steps.map(stripLeadingStepNumber).join(" ")}`,
      action_cards: [
        {
          type: "DIAL_USSD",
          label: "Step 1: Cancel all call & OTP forwarding",
          payload: "##002#",
        },
        {
          type: "COPY_BROADCAST",
          label: "Step 2: Copy message for your contacts",
          payload: broadcastByLang[lang],
        },
        ...src.steps.slice(1).map((step, idx) => ({
          type: "CHECKLIST_STEP" as const,
          label: `Step ${idx + 3}`,
          payload: stripLeadingStepNumber(step),
        })),
      ],
      follow_up_question:
        lang === "Pidgin" ? "Which account get problem now?" : "Which account is affected?",
    };
  };

  const en = mkView("English");
  return {
    case_id: `offline-rescue-${Date.now().toString(36)}`,
    mode: "ACCOUNT_HIJACK_RESCUE",
    verdict: "ACTIVE_HIJACK",
    confidence_score: 98,
    local_only_mode: true,
    basic_check_only: false,
    tactic_tag: en.tactic_tag,
    impersonated_brand: null,
    headline: en.headline,
    plain_language_bullets: en.plain_language_bullets,
    what_to_do_next: en.what_to_do_next,
    tts_spoken_summary: en.tts_spoken_summary,
    action_cards: en.action_cards,
    extracted_iocs: {
      urls: [],
      phone_numbers: [],
      ussd_forwarding_targets: [],
      bank_accounts: [],
      apk_or_handles: [],
    },
    localized: {
      English: en,
      Pidgin: mkView("Pidgin"),
    },
    evidence_basis: ["Loaded from offline on-device emergency guide."],
    engine_source: "On-Device Offline Rescue",
  };
}

function buildOfflinePlatformHardeningResponse(platformId: HardeningPlatformId): AgentResponse {
  const byLang = HARDENING_GUIDES_BY_PLATFORM[platformId];
  const en = byLang.English;
  return {
    case_id: `offline-secure-${platformId}-${Date.now().toString(36)}`,
    mode: "ACCOUNT_HARDENING",
    verdict: "GUIDANCE",
    confidence_score: 99,
    local_only_mode: true,
    tactic_tag: en.tactic_tag,
    impersonated_brand: null,
    headline: en.headline,
    plain_language_bullets: en.plain_language_bullets,
    what_to_do_next: en.what_to_do_next,
    tts_spoken_summary: en.tts_spoken_summary,
    action_cards: en.action_cards,
    follow_up_question: en.follow_up_question,
    extracted_iocs: {
      urls: [],
      phone_numbers: [],
      ussd_forwarding_targets: [],
      bank_accounts: [],
      apk_or_handles: [],
    },
    localized: {
      English: byLang.English,
      Pidgin: byLang.Pidgin,
    },
    evidence_basis: ["On-device account and social media security steps."],
    engine_source: "On-Device Guide",
  };
}

function buildOfflineSecureAccountResponse(): AgentResponse {
  return buildOfflinePlatformHardeningResponse("overview");
}

function buildOfflineLinkedDevicesResponse(): AgentResponse {
  const mkView = (lang: Language): LocalizedView => {
    if (lang === "Pidgin") {
      return {
        headline: "How to check if another device link to your WhatsApp and comot am",
        tactic_tag: "Linked Devices Check",
        plain_language_bullets: [
          "Once you tap Log out on any strange device inside Linked Devices, the person no fit see your WhatsApp message again. If nothing show inside Linked Devices, no second WhatsApp phone or browser connect right now.",
        ],
        what_to_do_next:
          "Follow Step 1 now-now see every device wey connect to your WhatsApp and log out anyone wey no be yours.",
        tts_spoken_summary:
          "Open WhatsApp now. For Android, tap the three dots for top right and tap Linked devices. For iPhone, tap Settings for bottom right and tap Linked Devices. Tap any browser or phone wey you no sabi and tap Log out. Then check your chat backup email, change your phone PIN, and set six-digit WhatsApp PIN.",
        action_cards: [
          {
            type: "CHECKLIST_STEP",
            label: "Step 1: Check and log out WhatsApp Linked Devices (Android & iPhone)",
            payload:
              "For Android: open WhatsApp, tap the three dots for top right, and tap Linked devices. For iPhone: open WhatsApp, tap Settings for bottom right, and tap Linked Devices. Check every browser or phone wey show there. Tap anyone wey no be your own and tap Log out.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 2: Check WhatsApp Chat Backup email and Telegram Devices",
            payload:
              "Inside WhatsApp, go Settings, Chats, then Chat backup, confirm say the Google or iCloud email na your own alone. For Telegram, go Settings, Devices, tap Terminate All Other Sessions.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 3: Change your phone unlock PIN and lock WhatsApp",
            payload:
              "Change your phone screen PIN to new one wey nobody sabi, turn on WhatsApp Two-step verification 6-digit PIN, and put fingerprint or Face ID App lock for WhatsApp.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 4: Check Notification Access or iPhone Safety Check",
            payload:
              "Check Android Settings, Notification access (off any strange app) or iPhone Settings, Privacy & Security, Safety Check take block shared access.",
          },
        ],
        follow_up_question: "You see any strange browser or phone for Linked Devices?",
      };
    }

    return {
      headline: "How to check if another device is linked to your WhatsApp and unlink it",
      tactic_tag: "Linked Devices Check",
      plain_language_bullets: [
        "Logging out an unknown entry under Linked Devices cuts off its access to your WhatsApp chats immediately. If nothing is listed under Linked Devices, no second WhatsApp browser or phone is connected right now.",
      ],
      what_to_do_next:
        "Follow Step 1 right now to see every connected device and log out anything you do not recognise.",
      tts_spoken_summary:
        "Open WhatsApp right now. On Android, tap the three dots at the top right and tap Linked devices. On iPhone, tap Settings at the bottom right and tap Linked Devices. Tap any unfamiliar browser or phone and tap Log out. Then check your chat backup email, change your phone PIN, and turn on a six-digit WhatsApp PIN.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Check and log out WhatsApp Linked Devices (Android & iPhone)",
          payload:
            "On Android: open WhatsApp, tap the three dots at the top right, and tap Linked devices. On iPhone: open WhatsApp, tap Settings at the bottom right, and tap Linked Devices. Check the list (and Last active time). Tap any browser or phone you do not recognise and tap Log out.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Check WhatsApp Chat Backup email and Telegram Devices",
          payload:
            "In WhatsApp, open Settings, tap Chats, then tap Chat backup, and make sure the Google or iCloud account shown is yours alone (not an ex's or someone else's email). In Telegram, open Settings, tap Devices, and tap Terminate All Other Sessions.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Change your phone screen PIN and lock WhatsApp",
          payload:
            "Set a new phone unlock PIN nobody else knows, turn on WhatsApp Two-step verification (Settings, Account, Two-step verification), and turn on WhatsApp App lock (Settings, Privacy, App lock).",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Check phone Notification Access or iPhone Safety Check",
          payload:
            "Check Android Settings, Notification access (turn off unfamiliar apps) or iPhone Settings, Privacy & Security, Safety Check to remove shared access.",
        },
      ],
      follow_up_question: "Did you find any unfamiliar browser or phone under Linked Devices?",
    };
  };

  const en = mkView("English");
  return {
    case_id: `offline-linked-${Date.now().toString(36)}`,
    mode: "ACCOUNT_HARDENING",
    verdict: "GUIDANCE",
    confidence_score: 99,
    local_only_mode: true,
    tactic_tag: en.tactic_tag,
    impersonated_brand: null,
    headline: en.headline,
    plain_language_bullets: en.plain_language_bullets,
    what_to_do_next: en.what_to_do_next,
    tts_spoken_summary: en.tts_spoken_summary,
    action_cards: en.action_cards,
    follow_up_question: en.follow_up_question,
    extracted_iocs: {
      urls: [],
      phone_numbers: [],
      ussd_forwarding_targets: [],
      bank_accounts: [],
      apk_or_handles: [],
    },
    localized: {
      English: en,
      Pidgin: mkView("Pidgin"),
    },
    evidence_basis: ["On-device WhatsApp and Telegram Linked Devices check and unlinking steps."],
    engine_source: "On-Device Guide",
  };
}

function buildOfflineNoLinkedDevicesFollowUpResponse(): AgentResponse {
  const mkView = (lang: Language): LocalizedView => {
    if (lang === "Pidgin") {
      return {
        headline: "Other ways person fit read chat if Linked Devices empty",
        tactic_tag: "Linked Devices Check",
        plain_language_bullets: [
          "If Linked Devices empty patapata, nobody dey use WhatsApp Web or second phone read your chat right now.",
          "Check dis four places below just in case person wey know your phone PIN use backup or strange app.",
        ],
        what_to_do_next:
          "Follow Step 1 reach Step 4 below block shared backup, notification app, and cloud login.",
        tts_spoken_summary:
          "If Linked Devices empty, no second WhatsApp phone or browser connect. Check your WhatsApp chat backup email, check notification access or iPhone Safety Check, comot strange apps, and change your phone PIN.",
        action_cards: [
          {
            type: "CHECKLIST_STEP",
            label: "Step 1: Check your WhatsApp Chat Backup email",
            payload:
              "Inside WhatsApp, go Settings, Chats, then Chat backup. Confirm say the Google Account or iCloud na your own alone, and turn on End-to-end encrypted backup.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 2: Check Notification Access or iPhone Safety Check",
            payload:
              "For Android, open Phone Settings, search 'Notification access', and off any strange app. For iPhone, go Settings, Privacy & Security, Safety Check, and tap Emergency Reset.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 3: Comot strange apps and unknown Google or Apple devices",
            payload:
              "Open Phone Settings, then Apps, uninstall any app wey you no sabi. Check your Google Account or Apple ID device list sign out any phone or laptop wey no be yours.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 4: Change your phone screen PIN and email password",
            payload:
              "Change your phone unlock PIN to new number wey nobody sabi, change your email password, and put fingerprint or Face ID App lock for WhatsApp.",
          },
        ],
        follow_up_question: "Which app you wan check next?",
      };
    }

    return {
      headline: "Other ways someone could read messages if Linked Devices is empty",
      tactic_tag: "Linked Devices Check",
      plain_language_bullets: [
        "If Linked Devices is completely empty, nobody is reading live through WhatsApp Web or a companion phone right now.",
        "Check the four places below in case someone who knew your phone PIN used backups, notifications, or a shared cloud account.",
      ],
      what_to_do_next:
        "Work through Step 1 to Step 4 below to cut off shared backups, notification apps, and cloud access.",
      tts_spoken_summary:
        "If Linked Devices is empty, no second WhatsApp browser or phone is connected. Next, check your WhatsApp chat backup email, check Android notification access or iPhone Safety Check, remove unknown apps, and change your phone and email passcodes.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Check your WhatsApp Chat Backup email account",
          payload:
            "In WhatsApp, open Settings, tap Chats, then tap Chat backup. Make sure the Google Account (Android) or iCloud account (iPhone) belongs to you alone, and turn on End-to-end encrypted backup.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Check Notification Access or iPhone Safety Check",
          payload:
            "On Android, open Phone Settings, search 'Notification access', and turn off any app you do not recognise. On iPhone (iOS 16+), open Settings, Privacy & Security, Safety Check, and tap Emergency Reset to stop sharing.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Check installed apps and Google or Apple devices",
          payload:
            "Open Phone Settings, then Apps, and uninstall any unfamiliar screen-recorder, parental-control, or backup app. Check your Google Account (myaccount.google.com, Security, Your devices) or Apple ID device list and sign out unknown devices.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Change your phone unlock PIN and email password",
          payload:
            "Pick a new phone screen lock PIN that nobody else knows, change your email password, and turn on WhatsApp App lock with fingerprint or Face ID.",
        },
      ],
      follow_up_question: "Which app would you like to secure next?",
    };
  };

  const en = mkView("English");
  return {
    case_id: `offline-nolinked-${Date.now().toString(36)}`,
    mode: "ACCOUNT_HARDENING",
    verdict: "GUIDANCE",
    confidence_score: 98,
    local_only_mode: true,
    tactic_tag: en.tactic_tag,
    impersonated_brand: null,
    headline: en.headline,
    plain_language_bullets: en.plain_language_bullets,
    what_to_do_next: en.what_to_do_next,
    tts_spoken_summary: en.tts_spoken_summary,
    action_cards: en.action_cards,
    follow_up_question: en.follow_up_question,
    extracted_iocs: {
      urls: [],
      phone_numbers: [],
      ussd_forwarding_targets: [],
      bank_accounts: [],
      apk_or_handles: [],
    },
    localized: {
      English: en,
      Pidgin: mkView("Pidgin"),
    },
    evidence_basis: ["On-device guide for secondary phone, backup, and notification access checks."],
    engine_source: "On-Device Guide",
  };
}

function buildOfflinePersistentHijackResponse(): AgentResponse {
  const mkView = (lang: Language): LocalizedView => {
    if (lang === "Pidgin") {
      return {
        headline: "Person fit don collect your account",
        tactic_tag: "Persistent Takeover: Stolen Cookies or Connected Apps",
        plain_language_bullets: [
          "Why e still dey happen: stolen login session and connected app dey bypass your password and 2FA. Password change alone no go stop hacker if old session cookie or connected app still dey active.",
          "Authenticator app only dey block login screen. If bad Chrome extension or virus dey your laptop, anytime you change password for dat same laptop, e go steal your new session cookie sharp-sharp.",
          "Check Instagram Accounts Centre (accountscenter.instagram.com), X Connected apps, and hidden Gmail or Outlook forwarding rule too.",
        ],
        what_to_do_next:
          "Stop to dey change password for dat laptop! Use clean phone on mobile data sign out all sessions for Step 1 below.",
        tts_spoken_summary:
          "Stolen login session and connected app dey bypass your password and 2FA. Leave your laptop first. Use clean phone sign out all sessions and comot Connected Apps, check your email forwarding rules, and clean your laptop browser extensions before you login there again.",
        action_cards: [
          {
            type: "CHECKLIST_STEP",
            label: "Step 1: Sign out of all sessions and comot Connected Apps",
            payload:
              "With your phone: for X go Settings, Security and account access, Apps and sessions, tap Log out of all other sessions and revoke strange Connected apps. For Instagram go Settings, Accounts Centre (accountscenter.instagram.com), log out unknown devices and comot strange linked account. For LinkedIn end all sessions and comot Permitted services.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 2: Lock your main email and delete forwarding rules (for phone)",
            payload:
              "Use clean phone (no be laptop) change your Gmail or Outlook password, sign out all devices, and check Forwarding plus Filters/Rules delete any strange rule.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 3: Comot browser extensions and scan your laptop",
            payload:
              "For your laptop, comot strange Chrome or Edge extensions, sign out browser sync, and run full virus scan before you login any account for dat computer again.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 4: Set new passwords from your clean phone",
            payload:
              "After you don comot Connected Apps and all sessions, use your clean phone set new password and fresh Authenticator backup codes.",
          },
          {
            type: "DIAL_USSD",
            label: "If your network bar quench or SMS code no dey enter, cancel call forwarding",
            payload: "##002#",
          },
        ],
        follow_up_question:
          "You use laptop browser change your password or you see strange Connected Apps?",
      };
    }

    return {
      headline: "Your account may have been taken over",
      tactic_tag: "Persistent Takeover: Session Cookies or Connected Apps",
      plain_language_bullets: [
        "Why this keeps happening: stolen login sessions and connected apps bypass your password and 2FA. Changing your password alone will not stop an attacker while an old session cookie or connected app is still active.",
        "An Authenticator app only guards the login screen. If a rogue browser extension or cookie-stealing malware is on your laptop, resetting passwords on that same computer hands the attacker your new logged-in session cookie immediately.",
        "Attackers also hide backdoors inside Meta Accounts Centre (accountscenter.instagram.com or accountscenter.facebook.com), X Delegate settings, or silent Gmail and Outlook forwarding rules.",
      ],
      what_to_do_next:
        "Stop resetting passwords on your laptop. Use a clean phone on mobile data and start by signing out of all sessions in Step 1 below.",
      tts_spoken_summary:
        "Stolen login sessions and connected apps bypass your password and two-factor authentication. Stop using your laptop to reset passwords. On a clean phone, sign out of all sessions and revoke Connected Apps, check your email forwarding rules and reset your email password, then remove browser extensions and scan your computer before logging in on it again.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Sign out of all sessions and revoke Connected Apps",
          payload:
            "Using your phone: on X open Settings, Security and account access, Apps and sessions, tap Log out of all other sessions under Sessions, then open Connected apps to revoke unfamiliar apps. On Instagram open Settings, Accounts Centre (accountscenter.instagram.com), log out unknown devices under Where you're logged in, and remove unknown linked accounts. On LinkedIn open Sign in & security (End all sessions) and Data privacy, Permitted services.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Lock your primary email and delete forwarding rules (from your phone)",
          payload:
            "From a clean phone (not your laptop), change your Gmail or Outlook password, sign out all other email devices, and check Forwarding and Filters/Rules to delete any rule forwarding or trashing security alerts.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Remove browser extensions and scan your laptop before logging in there",
          payload:
            "On your laptop, open Chrome, Edge, or Brave extensions and remove every extension you do not strictly need, sign out of browser profile sync, and run a full malware scan before signing back into any account on that computer.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Rotate passwords from your clean phone with an Authenticator app",
          payload:
            "Only after revoking Connected Apps and logging out all sessions, set fresh unique passwords from your clean phone and regenerate your 2FA backup codes.",
        },
        {
          type: "DIAL_USSD",
          label: "If your signal drops or SMS codes go missing, cancel call forwarding",
          payload: "##002#",
        },
      ],
      follow_up_question:
        "Did you reset your passwords on a laptop browser or notice unknown Connected Apps?",
    };
  };

  const en = mkView("English");
  return {
    case_id: `offline-persistent-${Date.now().toString(36)}`,
    mode: "ACCOUNT_HIJACK_RESCUE",
    verdict: "ACTIVE_HIJACK",
    confidence_score: 98,
    local_only_mode: true,
    tactic_tag: en.tactic_tag,
    impersonated_brand: null,
    headline: en.headline,
    plain_language_bullets: en.plain_language_bullets,
    what_to_do_next: en.what_to_do_next,
    tts_spoken_summary: en.tts_spoken_summary,
    action_cards: en.action_cards,
    follow_up_question: en.follow_up_question,
    extracted_iocs: {
      urls: [],
      phone_numbers: [],
      ussd_forwarding_targets: [],
      bank_accounts: [],
      apk_or_handles: [],
    },
    localized: {
      English: en,
      Pidgin: mkView("Pidgin"),
    },
    evidence_basis: ["On-device session-cookie theft and Connected Apps recovery checklist."],
    engine_source: "On-Device Guide",
  };
}

function buildOfflineMetaHijackResponse(): AgentResponse {
  const mkView = (lang: Language): LocalizedView => {
    if (lang === "Pidgin") {
      return {
        headline: "Person fit don collect your account",
        tactic_tag: "Facebook & Instagram Account Recovery",
        plain_language_bullets: [
          "Check your email inbox sharp-sharp for message from security@mail.instagram.com or security@facebookmail.com say dem change your email, and tap 'Secure my account' or 'Revert this change'.",
          "Abeg NEVER pay anybody for comment, DM, or Telegram wey claim say e fit recover hacked Instagram or Facebook. All of dem na scam!",
          "Once you enter back, check Meta Accounts Centre because hacker dey link strange Facebook or Meta account take enter back.",
        ],
        what_to_do_next:
          "Use the phone wey you dey use open am before follow Step 1 reach Step 4 below.",
        tts_spoken_summary:
          "Person fit don enter your Facebook or Instagram. First, warn your friends make nobody send money or press link for your page. Second, open instagram dot com slash hacked do Video Selfie verification, or open facebook dot com slash hacked for your normal phone. Comot strange linked account for Meta Accounts Centre and no pay any fake recovery hacker.",
        action_cards: [
          {
            type: "COPY_BROADCAST",
            label: "Step 1: Copy message for your contacts",
            payload:
              "I think person fit don enter my Facebook or Instagram account. Abeg ignore any money, crypto, or code message from my page until you call hear my voice.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 2: Open official instagram.com/hacked (Video Selfie) or facebook.com/hacked",
            payload:
              "For Instagram: open instagram.com/hacked (or tap 'Forgot password?', then 'Can't reset your password?') and do 'Take a Video Selfie' make Meta match your face with your pictures. For Facebook: open facebook.com/hacked on top the phone wey you dey use login before.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 3: Comot strange account for Meta Accounts Centre and unknown devices",
            payload:
              "Once you enter back, go Settings, Accounts Centre: tap 'Accounts' comot any strange Facebook or Meta account wey hacker join, tap 'Where you're logged in' log out unknown devices, and check Facebook Page Access if you get business page.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 4: Lock your email and turn on Authenticator 2FA",
            payload:
              "Change your email password for clean phone, check email Forwarding rules, and turn on Two-Factor Authentication with Authenticator app.",
          },
          {
            type: "DIAL_USSD",
            label: "If your network bar quench or SMS code no dey enter, cancel call forwarding",
            payload: "##002#",
          },
        ],
        follow_up_question: "You still fit open the account, abi dem don lock you comot?",
      };
    }

    return {
      headline: "Your account may have been taken over",
      tactic_tag: "Facebook & Instagram Account Recovery",
      plain_language_bullets: [
        "Check your email inbox immediately for a message from security@mail.instagram.com or security@facebookmail.com about an email change, and tap 'Secure my account' or 'Revert this change' if still active.",
        "Never pay anyone in comments, DMs, or Telegram claiming to be an 'ethical hacker' or 'Meta recovery agent'. Every single one is an advance-fee scam.",
        "Once recovered, check Meta Accounts Centre because attackers often link a rogue Facebook or Meta account as a hidden backdoor.",
      ],
      what_to_do_next:
        "Use a familiar phone on mobile data and follow Step 1 to Step 4 below to recover your account and warn your followers.",
      tts_spoken_summary:
        "Your Facebook or Instagram account may have been taken over. First, warn your friends not to send money or click links from your profile. Second, open instagram dot com slash hacked and choose Video Selfie verification, or open facebook dot com slash hacked from a phone you have used before. Once back in, remove any strange linked account inside Meta Accounts Centre and never pay fake recovery agents.",
      action_cards: [
        {
          type: "COPY_BROADCAST",
          label: "Step 1: Copy message for your contacts",
          payload:
            "I think my Facebook or Instagram account may have been accessed. Please ignore any money, investment, or code messages from my profile until you speak to me by phone.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Use official instagram.com/hacked (Video Selfie) or facebook.com/hacked",
          payload:
            "On Instagram: open instagram.com/hacked (or tap 'Forgot password?', then 'Can't reset your password?' in the app) and select 'Take a Video Selfie' so Meta matches your face to your profile photos and restores access to a fresh email. On Facebook: open facebook.com/hacked from a phone or browser you have used to log in before.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Remove backdoors in Meta Accounts Centre and log out sessions",
          payload:
            "Once back inside, open Settings, Accounts Centre: tap 'Accounts' to remove any unknown Facebook or Meta account linked by the attacker, tap 'Password and security', 'Where you're logged in' to log out unknown devices, check 'Apps and websites', and check Facebook Page Access if you run a business page.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Lock your email and switch 2FA to an Authenticator app",
          payload:
            "Change your email password on a clean phone, check Gmail or Outlook Forwarding rules, and turn on Two-Factor Authentication using an Authenticator app (Google Authenticator or Authy) rather than SMS alone.",
        },
        {
          type: "DIAL_USSD",
          label: "If your signal drops or SMS codes go missing, cancel call forwarding",
          payload: "##002#",
        },
      ],
      follow_up_question: "Can you still open the account, or did the attacker lock you out?",
    };
  };

  const en = mkView("English");
  return {
    case_id: `offline-meta-${Date.now().toString(36)}`,
    mode: "ACCOUNT_HIJACK_RESCUE",
    verdict: "ACTIVE_HIJACK",
    confidence_score: 98,
    local_only_mode: true,
    tactic_tag: en.tactic_tag,
    impersonated_brand: "Facebook & Instagram",
    headline: en.headline,
    plain_language_bullets: en.plain_language_bullets,
    what_to_do_next: en.what_to_do_next,
    tts_spoken_summary: en.tts_spoken_summary,
    action_cards: en.action_cards,
    follow_up_question: en.follow_up_question,
    extracted_iocs: {
      urls: [],
      phone_numbers: [],
      ussd_forwarding_targets: [],
      bank_accounts: [],
      apk_or_handles: [],
    },
    localized: {
      English: en,
      Pidgin: mkView("Pidgin"),
    },
    evidence_basis: ["On-device Facebook, Instagram, and Meta Accounts Centre recovery guide."],
    engine_source: "On-Device Guide",
  };
}

function buildOfflineOtherSocialHijackResponse(): AgentResponse {
  const mkView = (lang: Language): LocalizedView => {
    if (lang === "Pidgin") {
      return {
        headline: "Person fit don collect your account",
        tactic_tag: "TikTok, Snapchat, X & LinkedIn Recovery",
        plain_language_bullets: [
          "Use only the official app recovery form for the phone wey you dey use login before, and check your email for any 'email changed' revert link.",
          "Abeg NEVER pay anybody wey claim say e fit recover hacked TikTok, Snapchat, X, or LinkedIn account. Na pure scam!",
          "Once you enter back, comot strange Connected Apps and unknown devices sharp-sharp.",
        ],
        what_to_do_next:
          "Follow Step 1 reach Step 4 below for clean phone take recover your account and comot strange devices.",
        tts_spoken_summary:
          "Person fit don enter your social media account. Warn your people make nobody send money, fill the official recovery form for your normal phone, and comot strange devices plus Connected Apps.",
        action_cards: [
          {
            type: "COPY_BROADCAST",
            label: "Step 1: Copy message for your contacts",
            payload:
              "I think person fit don enter my social media account. Abeg ignore any money, link, or code message from my page until you call hear my voice.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 2: Use official recovery form on top your normal phone",
            payload:
              "TikTok: tap '?' for login screen, 'Recover account'. Snapchat: go accounts.snapchat.com, 'Compromised account'. X: go help.x.com hacked form. LinkedIn: go linkedin.com/help identity recovery. YouTube/Google: go accounts.google.com/signin/recovery.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 3: Comot unknown devices and Connected Apps",
            payload:
              "TikTok: Security and permissions, Manage devices & Manage app permissions. Snapchat: Forget Devices. X: Connected apps & Log out all sessions. LinkedIn: End all sessions & Permitted services.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 4: Lock your email and turn on Authenticator 2FA",
            payload:
              "Change your email password for clean phone, check email Forwarding rules, and turn on 2-step verification with Authenticator app.",
          },
          {
            type: "DIAL_USSD",
            label: "If your network bar quench or SMS code no dey enter, cancel call forwarding",
            payload: "##002#",
          },
        ],
        follow_up_question: "You still fit open the account, abi dem don lock you comot?",
      };
    }

    return {
      headline: "Your account may have been taken over",
      tactic_tag: "TikTok, Snapchat, X & LinkedIn Recovery",
      plain_language_bullets: [
        "Use only the official recovery form from a phone you have previously used to log in, and check your email for any 'email or phone changed' revert link.",
        "Never pay anyone in comments, DMs, or Telegram claiming they can recover hacked TikTok, Snapchat, X, or LinkedIn accounts. They are advance-fee scammers.",
        "Once recovered, revoke unknown Connected Apps and remembered devices so the attacker cannot re-enter.",
      ],
      what_to_do_next:
        "Follow Step 1 to Step 4 below on a clean phone to recover access, warn contacts, and remove unknown devices.",
      tts_spoken_summary:
        "Your social media account may have been taken over. Warn your contacts not to send money, submit the official compromised-account recovery form from your usual phone, then remove unknown devices and connected apps and turn on Authenticator two-step verification.",
      action_cards: [
        {
          type: "COPY_BROADCAST",
          label: "Step 1: Copy message for your contacts",
          payload:
            "I think my social media account may have been accessed. Please ignore any money, link, or code requests from my profile until you speak to me by phone.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Submit the official platform recovery form from your usual phone",
          payload:
            "TikTok: tap '?' on the login screen, 'Recover account' (or Support, Report a problem, Account and profile, Compromised account). Snapchat: open accounts.snapchat.com, 'I think my account was compromised'. X: open help.x.com hacked-account form. LinkedIn: open linkedin.com/help identity recovery. YouTube/Google: open accounts.google.com/signin/recovery.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Remove unknown devices and third-party Connected Apps",
          payload:
            "TikTok: Settings and privacy, Security and permissions, Manage devices & Manage app permissions. Snapchat: Two-Factor Authentication, Forget Devices. X: Apps and sessions, Connected apps & Log out all other sessions. LinkedIn: End all sessions & Permitted services.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Secure your email inbox and enable Authenticator 2FA",
          payload:
            "Reset your email password from a clean phone, delete unknown Gmail or Outlook forwarding rules, and turn on 2-step verification with an Authenticator app.",
        },
        {
          type: "DIAL_USSD",
          label: "If your signal drops or SMS codes go missing, cancel call forwarding",
          payload: "##002#",
        },
      ],
      follow_up_question: "Can you still open the account, or did the attacker lock you out?",
    };
  };

  const en = mkView("English");
  return {
    case_id: `offline-social-${Date.now().toString(36)}`,
    mode: "ACCOUNT_HIJACK_RESCUE",
    verdict: "ACTIVE_HIJACK",
    confidence_score: 98,
    local_only_mode: true,
    tactic_tag: en.tactic_tag,
    impersonated_brand: null,
    headline: en.headline,
    plain_language_bullets: en.plain_language_bullets,
    what_to_do_next: en.what_to_do_next,
    tts_spoken_summary: en.tts_spoken_summary,
    action_cards: en.action_cards,
    follow_up_question: en.follow_up_question,
    extracted_iocs: {
      urls: [],
      phone_numbers: [],
      ussd_forwarding_targets: [],
      bank_accounts: [],
      apk_or_handles: [],
    },
    localized: {
      English: en,
      Pidgin: mkView("Pidgin"),
    },
    evidence_basis: ["On-device TikTok, Snapchat, X, LinkedIn, and YouTube recovery guide."],
    engine_source: "On-Device Guide",
  };
}

function buildOfflineSocialHardeningResponse(): AgentResponse {
  const mkView = (lang: Language): LocalizedView => {
    if (lang === "Pidgin") {
      return {
        headline: "Lock Your Facebook, Instagram, TikTok, X & LinkedIn Well-Well",
        tactic_tag: "Social Media Security Guide",
        plain_language_bullets: [
          "Most social media hack dey pass through fake blue-tick or copyright link, SIM swap, strange Connected Apps, or weak email password.",
        ],
        what_to_do_next:
          "Follow Step 1 reach Step 4 below take lock all your social media pages.",
        tts_spoken_summary:
          "Follow dis four steps lock your social media: use Authenticator app instead of ordinary SMS code, check Meta Accounts Centre and Connected Apps, comot unknown devices, and put strong separate password plus two-step for your main email.",
        action_cards: [
          {
            type: "CHECKLIST_STEP",
            label: "Step 1: Use Authenticator app for 2FA (no be SMS alone)",
            payload:
              "For Instagram, Facebook, TikTok, Snapchat, X, and LinkedIn, turn on Two-Factor Authentication with Google Authenticator or Authy and save your backup codes.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 2: Check Meta Accounts Centre and Connected Apps",
            payload:
              "For Instagram and Facebook go Settings, Accounts Centre -> Accounts (make sure strange account no join) and Apps and websites. For X check Connected apps; for TikTok check Manage app permissions; for LinkedIn check Permitted services.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 3: Log out strange devices for every app",
            payload:
              "Check Where you're logged in (IG/FB), Manage devices (TikTok), Sessions (X), and Where you're signed in (LinkedIn) log out old phones or browsers.",
          },
          {
            type: "CHECKLIST_STEP",
            label: "Step 4: Lock your main email with separate password",
            payload:
              "Put unique password plus 2FA for your Gmail or Outlook, and keep clear picture of your face for Instagram archive so Video Selfie recovery go work if anything happen.",
          },
        ],
        follow_up_question: "Which app you wan check next?",
      };
    }

    return {
      headline: "Lock Down Your Facebook, Instagram, TikTok, X & LinkedIn",
      tactic_tag: "Social Media Security Guide",
      plain_language_bullets: [
        "Most social media takeovers happen through SMS SIM swaps, fake verification-badge or copyright links, rogue Connected Apps, or shared email passwords.",
      ],
      what_to_do_next:
        "Complete Step 1 through Step 4 below to protect your social media accounts.",
      tts_spoken_summary:
        "Follow these four steps to lock your social media accounts: use an Authenticator app instead of SMS codes, check Meta Accounts Centre and Connected Apps across Instagram, Facebook, TikTok, X, and LinkedIn, remove unknown logged-in devices, and secure your main email inbox with a unique password.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Switch 2FA from SMS to an Authenticator app",
          payload:
            "On Instagram, Facebook, TikTok, Snapchat, X, and LinkedIn, turn on Two-Factor Authentication using Google Authenticator or Authy (instead of SMS alone) and save your backup codes offline.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Audit Meta Accounts Centre and Connected Apps",
          payload:
            "On Instagram and Facebook open Settings, Accounts Centre -> Accounts (confirm only your own accounts are linked) and Apps and websites. On X check Apps and sessions -> Connected apps; on TikTok check Manage app permissions; on LinkedIn check Permitted services.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Log out unfamiliar devices across all apps",
          payload:
            "Check Where you're logged in (Instagram/Facebook), Manage devices (TikTok), Sessions (X), and Where you're signed in (LinkedIn) and log out every old browser or device.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Keep clear profile photos for selfie recovery & lock your email",
          payload:
            "Keep at least two clear photos of your face on Instagram (or in your private archive) so Meta Video Selfie recovery works if you ever lose access, and use a unique password + 2FA on your main Gmail or Outlook inbox.",
        },
      ],
      follow_up_question: "Which app would you like to secure next?",
    };
  };

  const en = mkView("English");
  return {
    case_id: `offline-social-harden-${Date.now().toString(36)}`,
    mode: "ACCOUNT_HARDENING",
    verdict: "GUIDANCE",
    confidence_score: 99,
    local_only_mode: true,
    tactic_tag: en.tactic_tag,
    impersonated_brand: null,
    headline: en.headline,
    plain_language_bullets: en.plain_language_bullets,
    what_to_do_next: en.what_to_do_next,
    tts_spoken_summary: en.tts_spoken_summary,
    action_cards: en.action_cards,
    follow_up_question: en.follow_up_question,
    extracted_iocs: {
      urls: [],
      phone_numbers: [],
      ussd_forwarding_targets: [],
      bank_accounts: [],
      apk_or_handles: [],
    },
    localized: {
      English: en,
      Pidgin: mkView("Pidgin"),
    },
    evidence_basis: ["On-device Facebook, Instagram, TikTok, X, and LinkedIn security guide."],
    engine_source: "On-Device Guide",
  };
}

/**
 * On-Device Offline Basic Verdict Fallback (`buildClientOfflineBasicVerdict`):
 * Runs right in the browser whenever `fetch` fails (`Failed to fetch` when mobile data drops or
 * the server is unreachable) so the user never hits a dead-end error without a scoped local verdict.
 */
function buildClientOfflineBasicVerdict(
  query: string,
  lang: Language,
  hasAttachments: boolean
): AgentResponse {
  const trimmedQuery = query.trim();
  if (!hasAttachments && /^\d{10}$/.test(trimmedQuery)) {
    const bareEn: LocalizedView = {
      headline: "Format check only. The check digit is not verified.",
      tactic_tag: "Format check only. The check digit is not verified.",
      plain_language_bullets: [
        "Ten digits alone only confirm the length of the number, not who owns the account.",
        "Type the bank name alongside the number if you want the CBN check digit tested.",
      ],
      what_to_do_next:
        "Enter the 10-digit number in your official bank app and confirm the registered account name before you send money.",
      tts_spoken_summary:
        "Format check only. The check digit is not verified. Enter the number in your official bank app and confirm the account name before you send money.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Confirm the account name in your bank app",
          payload:
            "Open your official bank app, enter the 10-digit number, and confirm the registered name matches the person you intend to pay.",
        },
      ],
      follow_up_question: "Did someone ask you to pay into this account?",
    };
    const barePcm: LocalizedView = {
      headline: "Format check only. The check digit is not verified.",
      tactic_tag: "Format check only. The check digit is not verified.",
      plain_language_bullets: [
        "Ten digits alone only show say the number reach ten digits, e no show who get the account.",
        "Put the bank name join the number if you want make we test the CBN check digit.",
      ],
      what_to_do_next:
        "Type the 10-digit number inside your official bank app and confirm the account name before you send money.",
      tts_spoken_summary:
        "Format check only. The check digit is not verified. Type the number inside your official bank app confirm the name before you pay.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Confirm the account name inside your bank app",
          payload:
            "Open your official bank app, type the 10-digit number, and confirm say the name match the person you wan pay.",
        },
      ],
      follow_up_question: "Person ask you make you pay inside this account?",
    };
    const activeBare = lang === "Pidgin" ? barePcm : bareEn;
    return {
      case_id: `offline-bare-${Date.now().toString(36)}`,
      mode: "PHISHING_TRIAGE",
      verdict: "GUIDANCE",
      confidence_score: 90,
      local_only_mode: true,
      basic_check_only: false,
      bank_warning_active: false,
      offline_network_fallback: true,
      tactic_tag: activeBare.tactic_tag,
      impersonated_brand: null,
      headline: activeBare.headline,
      plain_language_bullets: activeBare.plain_language_bullets,
      what_to_do_next: activeBare.what_to_do_next,
      tts_spoken_summary: activeBare.tts_spoken_summary,
      action_cards: activeBare.action_cards,
      follow_up_question: activeBare.follow_up_question,
      extracted_iocs: {
        urls: [],
        phone_numbers: [],
        ussd_forwarding_targets: [],
        bank_accounts: [trimmedQuery],
        apk_or_handles: [],
      },
      localized: { English: bareEn, Pidgin: barePcm },
      nuban_checks: [
        {
          typedValue: trimmedQuery,
          possibleAccountNumber: trimmedQuery,
          isGuessedFromMobile: false,
          inferredBankFromText: null,
          inferredBankNote: "Bank not specified. The check digit cannot be verified from 10 digits alone.",
          verificationState: "format_only_unverified",
          badgeLabel: "Format check only. The check digit is not verified.",
          primaryInstruction: "Confirm the account name in your bank app before paying.",
          numberCheckNote: "10 digits entered. Confirm the live registered recipient name inside your banking app.",
          walletQuestionPrompt: null,
          communityWarningActive: false,
          communityNote: "Offline: server ledger could not be checked while disconnected.",
        },
      ],
      evidence_basis: ["Offline format check on bare 10-digit account number."],
      engine_source: "On-Device Offline Fallback",
    };
  }

  const low = query.toLowerCase();
  if (
    /(hacked|locked\s*out|logged\s*out|account\s+in\s+review|not\s+my\s+email|stole\s+my\s+whatsapp|stole\s+my\s+telegram)/i.test(
      low
    )
  ) {
    return {
      ...buildOfflineHijackResponse(),
      offline_network_fallback: true,
    };
  }

  const has21Ussd = /\*{1,2}(?:21|67|61|62|004|405)\*[0-9+]{4,16}#/.test(query);
  const amtMatch = low.match(/(?:amt|amount|credited)[:\s]*(?:ngn|₦|n)?\s*([\d,]+(?:\.\d{2})?)/);
  const balMatch = low.match(/(?:avail\s*bal|available\s*balance|bal)[:\s]*(?:ngn|₦|n)?\s*([\d,]+(?:\.\d{2})?)/);
  const hasBalanceMismatch =
    Boolean(amtMatch && balMatch) &&
    parseFloat(amtMatch![1].replace(/,/g, "")) > parseFloat(balMatch![1].replace(/,/g, ""));
  const hasRefundOrPhish =
    /(refund|mistakenly|send\s*back|reversal|bvn|nin|otp|pin|suspended|blocked)/i.test(low);
  const hasLink = /https?:\/\/\S+/i.test(query);

  // An offline on-device check may warn, but must never reassure (lib/checkIncomplete.ts):
  // if none of these few patterns match, the answer is "couldn't fully check", not "no red flags".
  const incompleteCopy = getCheckIncompleteCopy(lang, "offline");
  let verdict: AgentResponse["verdict"] = "CHECK_INCOMPLETE";
  let headline = incompleteCopy.headline;
  let whatToDo = incompleteCopy.whatToDoNext;
  const bullets: string[] = [];
  const cards: ActionCard[] = [];

  if (has21Ussd || (hasBalanceMismatch && hasRefundOrPhish) || (hasLink && hasRefundOrPhish)) {
    verdict = "SCAM_DETECTED";
    headline = has21Ussd
      ? "Scam detected (offline check). Do not dial that *21* call-forwarding code"
      : hasBalanceMismatch
      ? "Scam detected (offline check). Claimed transfer exceeds available balance with refund pressure"
      : "Scam detected (offline check). Phishing link asking for sensitive bank details";
    whatToDo = has21Ussd
      ? "Do NOT dial the *21* code. If you already dialled it, tap ##002# below on that SIM to clear call forwarding."
      : "Do NOT release goods, refund money, or click the link. Check your official banking app balance directly.";
    if (has21Ussd) {
      cards.push({
        type: "DIAL_USSD",
        label: "Step 1: Cancel call forwarding",
        payload: "##002#",
      });
      bullets.push("Codes starting with *21*, *67*, *61*, or *62* divert your incoming calls and voice codes to another number.");
    }
    if (hasBalanceMismatch) {
      bullets.push("The claimed credit is larger than the available balance shown, paired with pressure to refund money quickly.");
    }
    if (hasLink) {
      bullets.push("Real banks do not ask you to verify your BVN, NIN, PIN, or OTP through an SMS or chat link.");
    }
  } else if (hasAttachments || hasLink || hasRefundOrPhish || hasBalanceMismatch) {
    verdict = "SUSPICIOUS";
    headline =
      "Offline basic check only. Treat with caution until you verify in your official app";
    bullets.push(
      hasAttachments
        ? "Attached screenshots, emails, or voice notes could not be inspected while offline."
        : "This message contains payment, account, or link cues that require verification in your official banking app."
    );
  } else {
    bullets.push(...incompleteCopy.bullets);
  }

  const nubanChecks: AgentResponse["nuban_checks"] = [];
  const m11 = query.match(/\b(0[789][01]\d{8})\b/);
  const m10 = query.match(/\b(\d{10})\b/);
  const walletMatch = low.match(/\b(opay|palmpay|kuda)\b/i);
  if (m11 && walletMatch) {
    const bankName =
      walletMatch[1].toLowerCase() === "opay"
        ? "OPay"
        : walletMatch[1].toLowerCase() === "palmpay"
        ? "PalmPay"
        : "Kuda MFB";
    const guessed10 = m11[1].slice(1);
    nubanChecks.push({
      typedValue: m11[1],
      possibleAccountNumber: guessed10,
      isGuessedFromMobile: true,
      inferredBankFromText: bankName,
      inferredBankNote: `Bank inferred from your text: ${bankName} (not verified with the bank).`,
      verificationState: "format_only_unverified",
      badgeLabel: "Format check only. The check digit is not verified.",
      primaryInstruction: "Confirm the account name in your bank app before paying.",
      numberCheckNote: `You typed an 11-digit phone number (${m11[1]}). KòbòGuard cannot verify offline whether ${guessed10} belongs to the same person.`,
      walletQuestionPrompt: `Is ${guessed10} (without the leading 0) the exact account number you were given in the ${bankName} app? Wallets can assign account numbers independently of phone numbers.`,
      communityWarningActive: false,
      communityNote: "Offline: server ledger could not be checked while disconnected.",
    });
  } else if (m10 && !m11) {
    nubanChecks.push({
      typedValue: m10[1],
      possibleAccountNumber: m10[1],
      isGuessedFromMobile: false,
      inferredBankFromText: null,
      inferredBankNote: "Offline check. Bank check digit and ledger could not be verified on the server.",
      verificationState: "format_only_unverified",
      badgeLabel: "Format check only. The check digit is not verified.",
      primaryInstruction: "Confirm the account name in your bank app before paying.",
      numberCheckNote: "10 digits entered. Confirm the live registered recipient name inside your banking app.",
      walletQuestionPrompt: null,
      communityWarningActive: false,
      communityNote: "Offline: server ledger could not be checked while disconnected.",
    });
  }

  const singleView: LocalizedView = {
    headline,
    tactic_tag: "Offline On-Device Basic Check",
    plain_language_bullets: bullets,
    what_to_do_next: whatToDo,
    tts_spoken_summary: `${headline}. ${whatToDo}`,
    action_cards: cards,
    follow_up_question: "Did you already click any link, dial a code, or send money?",
  };
  // "Couldn't fully check" has real copy in both languages, so the language toggle works offline too.
  const incompleteViewFor = (l: Language): LocalizedView => {
    const c = getCheckIncompleteCopy(l, "offline");
    return {
      ...singleView,
      headline: c.headline,
      plain_language_bullets: c.bullets,
      what_to_do_next: c.whatToDoNext,
      tts_spoken_summary: `${c.headline} ${c.whatToDoNext}`,
    };
  };
  const offlineLocalized: Record<Language, LocalizedView> =
    verdict === "CHECK_INCOMPLETE"
      ? { English: incompleteViewFor("English"), Pidgin: incompleteViewFor("Pidgin") }
      : { English: singleView, Pidgin: toOfflinePidgin(singleView) };

  return {
    case_id: `offline-local-${Date.now().toString(36)}`,
    mode: "PHISHING_TRIAGE",
    verdict,
    confidence_score:
      verdict === "SCAM_DETECTED"
        ? 90
        : verdict === "CHECK_INCOMPLETE"
        ? CHECK_INCOMPLETE_CONFIDENCE
        : 72,
    local_only_mode: true,
    basic_check_only: true,
    offline_network_fallback: true,
    tactic_tag: singleView.tactic_tag,
    impersonated_brand: null,
    headline: singleView.headline,
    plain_language_bullets: singleView.plain_language_bullets,
    what_to_do_next: singleView.what_to_do_next,
    tts_spoken_summary: singleView.tts_spoken_summary,
    action_cards: singleView.action_cards,
    follow_up_question: singleView.follow_up_question,
    extracted_iocs: {
      urls: [],
      phone_numbers: [],
      ussd_forwarding_targets: [],
      bank_accounts: [],
      apk_or_handles: [],
    },
    localized: offlineLocalized,
    nuban_checks: nubanChecks.length > 0 ? nubanChecks : undefined,
    evidence_basis: ["Server unreachable. Evaluated locally in browser via on-device basic rules."],
    engine_source: "On-Device Offline Fallback",
  };
}

export default function KoboGuardPage() {
  const [language, setLanguage] = useState<Language>("English");
  // Screen readers pronounce by the page language: "pcm" is Nigerian Pidgin (it was always "en").
  useEffect(() => {
    document.documentElement.lang = language === "Pidgin" ? "pcm" : "en";
  }, [language]);
  const [cyberMode, setCyberMode] = useState(false);
  const [showKillSwitch, setShowKillSwitch] = useState(false);
  const [offlineSavedDateHuman, setOfflineSavedDateHuman] = useState<string | null>(null);
  const [homeScreenHint, setHomeScreenHint] = useState<string | null>(null);

  const [inputText, setInputText] = useState("");
  const [followUpText, setFollowUpText] = useState("");
  const [showFreeTextReply, setShowFreeTextReply] = useState(false);
  const [mediaFiles, setMediaFiles] = useState<AttachedMediaItem[]>([]);
  const [isDragging, setIsDragging] = useState(false);
  const [checkedSteps, setCheckedSteps] = useState<Record<number, boolean>>({});

  const [loading, setLoading] = useState(false);
  const [loadingStage, setLoadingStage] = useState("");
  const [preliminaryVerdict, setPreliminaryVerdict] = useState<{
    verdict: string;
    confidence_score: number;
    tactic_tag: string;
    headline: string;
  } | null>(null);
  const [wasDowngradedFromPreliminary, setWasDowngradedFromPreliminary] = useState(false);
  const [feedbackSent, setFeedbackSent] = useState<"up" | "down" | null>(null);
  const [feedbackError, setFeedbackError] = useState<string | null>(null);
  const [feedbackSending, setFeedbackSending] = useState(false);
  const [showMistakeNoteBox, setShowMistakeNoteBox] = useState(false);
  const [mistakeNote, setMistakeNote] = useState("");
  const [emptyPromptNotice, setEmptyPromptNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AgentResponse | null>(null);
  const [history, setHistory] = useState<Array<{ role: string; text: string }>>([]);
  const [rememberedPlatform, setRememberedPlatform] = useState<string | null>(null);
  const lastOnlineCheckRef = useRef<{
    query: string;
    attachments: AttachedMediaItem[];
    generatedLangs: Set<Language>;
  } | null>(null);

  const [audioLoading, setAudioLoading] = useState(false);
  const [audioPlaying, setAudioPlaying] = useState(false);
  const [audioProvider, setAudioProvider] = useState<string>("Voice");
  const audioRef = useRef<HTMLAudioElement | null>(null);

  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);
  const [copiedUssdCode, setCopiedUssdCode] = useState<string | null>(null);
  const [copiedAccountNum, setCopiedAccountNum] = useState<string | null>(null);
  const [checkedAccountSteps, setCheckedAccountSteps] = useState<Record<number, boolean>>({});
  const [expandedLinks, setExpandedLinks] = useState<Record<number, boolean>>({});
  const [cloudConsentGranted, setCloudConsentGranted] = useState(false);
  const [reputationReported, setReputationReported] = useState(false);
  const [reportedIndicatorNotes, setReportedIndicatorNotes] = useState<Record<string, string>>({});
  const [showShareConfirmBox, setShowShareConfirmBox] = useState(false);
  const [showEmailGuide, setShowEmailGuide] = useState(false);
  const [showQrScanner, setShowQrScanner] = useState(false);
  const [qrCameraActive, setQrCameraActive] = useState(false);
  const [qrNotice, setQrNotice] = useState<string | null>(null);
  const [qrError, setQrError] = useState<string | null>(null);
  const qrInputRef = useRef<HTMLInputElement | null>(null);
  const qrVideoRef = useRef<HTMLVideoElement | null>(null);
  const qrStreamRef = useRef<MediaStream | null>(null);
  const qrLoopRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const [pendingUploadAction, setPendingUploadAction] = useState<{
    kind: "image" | "audio" | "files" | "check";
    files?: File[];
    overridePrompt?: string;
    overrideLang?: Language;
    offlineFallbackKind?: "hijack_fallback" | "secure_fallback" | "linked_devices_fallback";
  } | null>(null);

  const imageInputRef = useRef<HTMLInputElement | null>(null);
  const audioInputRef = useRef<HTMLInputElement | null>(null);
  const emlInputRef = useRef<HTMLInputElement | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const turnstileContainerRef = useRef<HTMLDivElement | null>(null);

  // Voice notes: upload an audio clip, convert to 16 kHz WAV when possible, and transcribe on the server.
  const [voiceEnabled, setVoiceEnabled] = useState<boolean | null>(null);
  const [voiceMaxSeconds, setVoiceMaxSeconds] = useState(60);
  const [recState, setRecState] = useState<"idle" | "processing">("idle");
  const [voiceError, setVoiceError] = useState<string | null>(null);

  // The voice server may run on a laptop that sleeps, so re-check when the tab regains focus and
  // every 30 s while it is visible. `voiceEnabled` means "usable right now".
  const [voiceOffline, setVoiceOffline] = useState(false);
  useEffect(() => {
    let alive = true;
    const refresh = () => {
      fetch("/api/voice/status", { cache: "no-store" })
        .then((r) => (r.ok ? r.json() : null))
        .then((d: { enabled?: boolean; available?: boolean; maxSeconds?: number } | null) => {
          if (!alive) return;
          setVoiceEnabled(Boolean(d?.enabled && d?.available));
          setVoiceOffline(Boolean(d?.enabled && !d?.available));
          if (d?.maxSeconds) setVoiceMaxSeconds(d.maxSeconds);
        })
        .catch(() => {
          if (alive) setVoiceEnabled(false);
        });
    };
    const onVisible = () => {
      if (document.visibilityState === "visible") refresh();
    };
    refresh();
    const timer = setInterval(onVisible, 30_000);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      alive = false;
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, []);

  useEffect(() => {
    try {
      if (localStorage.getItem(CLOUD_CONSENT_STORAGE_KEY) === `granted:${PRIVACY_NOTICE_VERSION}`) {
        setCloudConsentGranted(true);
      }
      const savedIso = localStorage.getItem(OFFLINE_SAVED_AT_STORAGE_KEY);
      if (savedIso) {
        const d = new Date(savedIso);
        if (!Number.isNaN(d.getTime())) {
          setOfflineSavedDateHuman(
            d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })
          );
        }
      }
    } catch {
      // ignore storage errors
    }

    const onSwSaved = (evt: Event) => {
      const savedAt = (evt as CustomEvent<{ savedAt?: string }>).detail?.savedAt;
      if (!savedAt) return;
      const d = new Date(savedAt);
      if (!Number.isNaN(d.getTime())) {
        setOfflineSavedDateHuman(
          d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })
        );
      }
    };
    window.addEventListener("koboguard:sw-saved", onSwSaved);
    return () => window.removeEventListener("koboguard:sw-saved", onSwSaved);
  }, []);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const isEmergency = showKillSwitch || result?.mode === "ACCOUNT_HIJACK_RESCUE";
    const completedNormalCheck =
      Boolean(result) &&
      result?.mode !== "ACCOUNT_HIJACK_RESCUE" &&
      !result?.case_id.startsWith("offline-");
    window.dispatchEvent(
      new CustomEvent("koboguard:ui-state", {
        detail: {
          hasCompletedCheck: completedNormalCheck,
          isEmergencyOpen: isEmergency,
        },
      })
    );
  }, [result, showKillSwitch]);

  const activeView: LocalizedView | null = result
    ? result.localized?.[language] ?? {
        headline: result.headline,
        tactic_tag: result.tactic_tag,
        plain_language_bullets: result.plain_language_bullets,
        what_to_do_next: result.what_to_do_next,
        tts_spoken_summary: result.tts_spoken_summary,
        action_cards: result.action_cards,
        follow_up_question: result.follow_up_question ?? "",
      }
    : null;

  const stopAudio = () => {
    if (audioRef.current) {
      audioRef.current.pause();
      audioRef.current = null;
    }
    if (typeof window !== "undefined" && "speechSynthesis" in window) {
      window.speechSynthesis.cancel();
    }
    setAudioPlaying(false);
  };

  const handleLanguageChange = (nextLang: Language) => {
    stopAudio();
    setLanguage(nextLang);
    const snap = lastOnlineCheckRef.current;
    if (
      result &&
      !result.case_id.startsWith("offline-") &&
      !loading &&
      snap &&
      !snap.generatedLangs.has(nextLang) &&
      hasStoredCloudConsent()
    ) {
      void executeAnalysisNow(snap.query, nextLang, undefined, true, snap.attachments, true);
    }
  };

  const getUploadTooLargeMessage = (chosenLang: Language = language) =>
    chosenLang === "Pidgin"
      ? `Attached files pass the ${formatMegabytes(MAX_RAW_UPLOAD_BYTES)} upload limit for one check. Comot one file or use shorter voice note or smaller screenshot.`
      : `Attached files exceed the ${formatMegabytes(MAX_RAW_UPLOAD_BYTES)} total upload limit for one check. Remove a file or use a shorter voice note or smaller screenshot.`;

  const readAndAttachFiles = (incomingFiles: FileList | File[] | null | undefined) => {
    if (!incomingFiles) return;
    const list = Array.from(incomingFiles);
    if (list.length === 0) return;

    prewarmTurnstileIfNeeded();
    setError(null);
    list.forEach((file, idx) => {
      const isShrinkableImage = (file.type || "").toLowerCase().startsWith("image/");
      if (!isShrinkableImage && file.size > MAX_RAW_UPLOAD_BYTES) {
        setError(getUploadTooLargeMessage());
        return;
      }

      // Images are shrunk on the phone first (lib/imageDownscale.ts); other files are read as-is.
      void prepareImageForUpload(file)
        .then(({ dataUrl, base64, mimeType }) => {
          if (base64.length > MAX_TOTAL_BASE64_CHARS) {
            setError(getUploadTooLargeMessage());
            return;
          }
          const newItem: AttachedMediaItem = {
            id: `${Date.now()}-${idx}-${Math.random().toString(36).slice(2, 7)}`,
            name: file.name || `upload-${Date.now()}.png`,
            base64,
            mimeType,
            previewUrl: mimeType.startsWith("image/") ? dataUrl : undefined,
          };
          setMediaFiles((prev) => {
            if (prev.length >= MAX_ATTACHMENTS) {
              setError(
                language === "Pidgin"
                  ? `You fit attach at most ${MAX_ATTACHMENTS} files at once.`
                  : `You can attach at most ${MAX_ATTACHMENTS} files at once.`
              );
              return prev;
            }
            const prevBase64Total = prev.reduce((sum, item) => sum + item.base64.length, 0);
            if (prevBase64Total + base64.length > MAX_TOTAL_BASE64_CHARS) {
              setError(getUploadTooLargeMessage());
              return prev;
            }
            return [...prev, newItem];
          });
        })
        .catch(() => {
          setError(
            language === "Pidgin"
              ? "We no fit read that file. Try another screenshot or .eml file."
              : "Could not read that file. Try another screenshot or .eml file."
          );
        });
    });
  };

  const isBinaryCloudMedia = (file: File): boolean => {
    const t = (file.type || "").toLowerCase();
    const n = (file.name || "").toLowerCase();
    return (
      t.startsWith("image/") ||
      t.startsWith("audio/") ||
      /\.(png|jpe?g|webp|gif|ogg|oga|opus|mp3|wav|m4a|webm)$/i.test(n)
    );
  };

  const hasStoredCloudConsent = (): boolean => {
    if (cloudConsentGranted) return true;
    try {
      if (localStorage.getItem(CLOUD_CONSENT_STORAGE_KEY) === `granted:${PRIVACY_NOTICE_VERSION}`) {
        setCloudConsentGranted(true);
        return true;
      }
    } catch {
      // ignore storage errors
    }
    return false;
  };

  /** Convert a picked audio file to 16 kHz WAV (or fall back to raw file) and attach it. */
  const attachVoiceBlob = async (blob: Blob, label: string, fallbackFile?: File) => {
    setVoiceError(null);
    setRecState("processing");
    try {
      const { base64, seconds } = await recordingToWavBase64(blob);
      if (seconds < 0.7) {
        setVoiceError("That voice note is too short. Please choose a longer clip.");
        return;
      }
      if (seconds > voiceMaxSeconds + 1) {
        setVoiceError(`Voice notes can be at most ${voiceMaxSeconds} seconds. Please send a shorter one.`);
        return;
      }
      prewarmTurnstileIfNeeded();
      const item: AttachedMediaItem = {
        id: `${Date.now()}-voice-${Math.random().toString(36).slice(2, 7)}`,
        name: `${label}-${Math.round(seconds)}s.wav`,
        base64,
        mimeType: "audio/wav",
      };
      setMediaFiles((prev) => {
        // One voice note per check keeps the transcript and the result easy to follow.
        const others = prev.filter((m) => !m.mimeType.startsWith("audio/"));
        const total = others.reduce((sum, m) => sum + m.base64.length, 0) + base64.length;
        if (others.length >= MAX_ATTACHMENTS || total > MAX_TOTAL_BASE64_CHARS) {
          setVoiceError(getUploadTooLargeMessage());
          return prev;
        }
        return [...others, item];
      });
    } catch {
      if (fallbackFile && fallbackFile.size <= MAX_RAW_UPLOAD_BYTES) {
        // This browser cannot decode the format; the server reads OGG/Opus and WAV directly.
        readAndAttachFiles([fallbackFile]);
      } else {
        setVoiceError(
          "We could not read that audio. Choose a WAV, OGG, MP3 or M4A voice note up to 60 seconds."
        );
      }
    } finally {
      setRecState("idle");
    }
  };

  const stopQrCamera = () => {
    if (qrLoopRef.current) {
      clearInterval(qrLoopRef.current);
      qrLoopRef.current = null;
    }
    qrStreamRef.current?.getTracks().forEach((t) => t.stop());
    qrStreamRef.current = null;
    if (qrVideoRef.current) {
      qrVideoRef.current.srcObject = null;
    }
    setQrCameraActive(false);
  };

  useEffect(() => {
    return () => {
      if (qrLoopRef.current) clearInterval(qrLoopRef.current);
      qrStreamRef.current?.getTracks().forEach((t) => t.stop());
    };
  }, []);

  const applyDecodedQrValue = (decoded: string) => {
    stopQrCamera();
    const formatted = formatDecodedQrPayload(decoded);
    setQrError(null);
    setQrNotice(
      formatted.immediateWarning ??
        `Decoded QR code locally on your device (${decoded.slice(0, 80)}${
          decoded.length > 80 ? "..." : ""
        }). Tap Check now to inspect it safely.`
    );
    setInputText(formatted.prompt);
    setShowQrScanner(false);
    setTimeout(() => textareaRef.current?.focus(), 20);
  };

  const handleQrImagePick = async (files: FileList | null) => {
    const file = files?.[0];
    if (!file) return;
    setQrError(null);
    setQrNotice(null);
    try {
      const decoded = await decodeQrFromImageFile(file);
      if (!decoded) {
        setQrError(
          "No clear QR code was found in that picture. Crop closer to the square QR code and try again."
        );
        return;
      }
      applyDecodedQrValue(decoded);
    } catch {
      setQrError("Could not read that QR picture. Try a clearer photo or screenshot.");
    }
  };

  useEffect(() => {
    if (!qrCameraActive) return;
    const stream = qrStreamRef.current;
    const video = qrVideoRef.current;
    if (!stream || !video) return;
    video.srcObject = stream;
    void video.play().catch(() => null);
    const scratch = document.createElement("canvas");
    const interval = setInterval(() => {
      if (!qrVideoRef.current) return;
      void decodeQrFromVideoFrame(qrVideoRef.current, scratch).then((val) => {
        if (val) applyDecodedQrValue(val);
      });
    }, 220);
    qrLoopRef.current = interval;
    return () => {
      clearInterval(interval);
      if (qrLoopRef.current === interval) qrLoopRef.current = null;
    };
  }, [qrCameraActive]);

  const startLiveQrScan = async () => {
    setQrError(null);
    setQrNotice(null);
    try {
      const stream = await openRearQrCamera();
      qrStreamRef.current = stream;
      setQrCameraActive(true);
    } catch (err) {
      stopQrCamera();
      const errName = (err as { name?: string } | null)?.name;
      if (errName === "NotFoundError" || errName === "DevicesNotFoundError") {
        setQrError(
          "No camera was found on this device. Tap Choose QR photo to check a photo or screenshot of the QR code."
        );
      } else {
        setQrError(
          "Camera access is blocked in your browser. Click the camera or lock icon in your address bar to allow Camera, or tap Choose QR photo."
        );
      }
    }
  };

  const requestVoiceFileWithConsentCheck = (files: FileList | null) => {
    const file = files?.[0];
    if (!file) return;
    if (!hasStoredCloudConsent()) {
      setPendingUploadAction({ kind: "audio", files: [file] });
      return;
    }
    void attachVoiceBlob(file, "voice-upload", file);
  };

  const requestUploadWithConsentCheck = (
    kind: "image" | "audio" | "files",
    incomingFiles?: FileList | File[] | null
  ) => {
    const consented = hasStoredCloudConsent();
    if (incomingFiles) {
      const arr = Array.from(incomingFiles);
      const hasBinaryMedia = arr.some(isBinaryCloudMedia);
      if (!consented && hasBinaryMedia) {
        setPendingUploadAction({ kind: "files", files: arr });
        return;
      }
      readAndAttachFiles(arr);
      return;
    }

    if (!consented) {
      setPendingUploadAction({ kind });
      return;
    }

    if (kind === "image") imageInputRef.current?.click();
    if (kind === "audio") audioInputRef.current?.click();
  };

  const handleCloudConsentDecision = (decision: "allow_cloud" | "cancel") => {
    const pending = pendingUploadAction;
    setPendingUploadAction(null);
    if (!pending || decision === "cancel") return;

    setCloudConsentGranted(true);
    prewarmTurnstileIfNeeded();
    try {
      localStorage.setItem(CLOUD_CONSENT_STORAGE_KEY, `granted:${PRIVACY_NOTICE_VERSION}`);
    } catch {
      // ignore storage restrictions
    }

    if (pending.kind === "check") {
      void executeAnalysisNow(
        pending.overridePrompt,
        pending.overrideLang,
        pending.offlineFallbackKind,
        true
      );
    } else if (pending.kind === "files" && pending.files) {
      readAndAttachFiles(pending.files);
    } else if (pending.kind === "image") {
      imageInputRef.current?.click();
    } else if (pending.kind === "audio") {
      if (pending.files?.[0]) void attachVoiceBlob(pending.files[0], "voice-upload", pending.files[0]);
      else audioInputRef.current?.click();
    }
  };

  const removeMediaItem = (id: string) => {
    setMediaFiles((prev) => prev.filter((item) => item.id !== id));
  };

  const handlePasteEvent = (e: React.ClipboardEvent) => {
    const items = e.clipboardData?.items;
    if (!items) return;
    const pastedFiles: File[] = [];
    for (let i = 0; i < items.length; i += 1) {
      if (items[i].kind === "file") {
        const f = items[i].getAsFile();
        if (f) pastedFiles.push(f);
      }
    }
    if (pastedFiles.length > 0) {
      e.preventDefault();
      requestUploadWithConsentCheck("files", pastedFiles);
    }
  };

  // Focus the box and prefill "https://" so the user can paste or type the link straight away.
  // No clipboard read: it prompted for permission and silently pasted unrelated text.
  const handleCheckLinkButton = () => {
    setInputText((prev) => (prev.trim() ? prev : "https://"));
    const el = textareaRef.current;
    if (!el) return;
    el.focus();
    requestAnimationFrame(() => {
      const end = el.value.length;
      el.setSelectionRange(end, end);
    });
  };

  // Only says "sent" once the server confirms it (it used to say "saved" even when the request failed).
  const submitEvalFeedback = async (rating: "up" | "down", optionalComment?: string) => {
    if (!result || feedbackSent || feedbackSending) return;
    setFeedbackSending(true);
    setFeedbackError(null);
    try {
      const res = await fetch("/api/feedback", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          caseId: result.case_id,
          rating,
          verdict: result.verdict,
          comment: optionalComment?.trim() ? optionalComment.trim().slice(0, 240) : undefined,
        }),
      });
      if (!res.ok) throw new Error("not saved");
      setFeedbackSent(rating);
      setShowMistakeNoteBox(false);
    } catch {
      setFeedbackError(
        language === "Pidgin"
          ? "We no fit send am now. Abeg try again."
          : "Couldn't send that just now. Please try again."
      );
    } finally {
      setFeedbackSending(false);
    }
  };

  const openInstantGuideResult = (built: AgentResponse) => {
    stopAudio();
    setError(null);
    setEmptyPromptNotice(null);
    setCheckedSteps({});
    setCheckedAccountSteps({});
    setExpandedLinks({});
    setFeedbackSent(null);
    setFeedbackError(null);
    setReputationReported(false);
    setReportedIndicatorNotes({});
    setShowShareConfirmBox(false);
    setShowMistakeNoteBox(false);
    setMistakeNote("");
    setShowFreeTextReply(false);
    setPreliminaryVerdict(null);
    setWasDowngradedFromPreliminary(false);
    setResult(built);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const openEmergencyHijackRescue = () => {
    openInstantGuideResult(buildOfflineHijackResponse());
  };

  const openCalmSecurityGuide = () => {
    openInstantGuideResult(buildOfflineSecureAccountResponse());
  };

  const openPlatformSecurityGuide = (platformId: HardeningPlatformId) => {
    stopAudio();
    setError(null);
    setCheckedSteps({});
    setShowFreeTextReply(false);
    setResult(buildOfflinePlatformHardeningResponse(platformId));
  };

  const openLinkedDevicesGuide = () => {
    openInstantGuideResult(buildOfflineLinkedDevicesResponse());
  };

  const runAnalysis = async (
    overridePrompt?: string,
    overrideLang?: Language,
    offlineFallbackKind?: "hijack_fallback" | "secure_fallback" | "linked_devices_fallback"
  ) => {
    const query = (overridePrompt ?? inputText).trim();
    const detectedPlatFromQuery = extractPlatformContext(query);
    if (detectedPlatFromQuery) {
      setRememberedPlatform((prev) => (!overridePrompt || !prev ? detectedPlatFromQuery : prev));
    }
    if (
      mediaFiles.length === 0 &&
      /\bno\s+extra\s+device\s+was\s+listed\s+under\s+linked\s+devices\b/i.test(query)
    ) {
      openInstantGuideResult(buildOfflineNoLinkedDevicesFollowUpResponse());
      return;
    }
    if (
      mediaFiles.length === 0 &&
      /^I want to secure my account and protect my WhatsApp, Telegram, and SIM card\.?$/i.test(query)
    ) {
      openInstantGuideResult(buildOfflineSecureAccountResponse());
      return;
    }
    const matchedHardeningPlatform =
      mediaFiles.length === 0 ? detectHardeningPlatformFromPrompt(query) : null;
    if (matchedHardeningPlatform) {
      openInstantGuideResult(buildOfflinePlatformHardeningResponse(matchedHardeningPlatform));
      return;
    }
    if (
      mediaFiles.length === 0 &&
      /^My Facebook or Instagram account was hacked and I need to recover it\.?$/i.test(query)
    ) {
      openInstantGuideResult(buildOfflineMetaHijackResponse());
      return;
    }
    if (
      mediaFiles.length === 0 &&
      /^My TikTok, Snapchat, X, or LinkedIn account was hacked and I need to recover it\.?$/i.test(query)
    ) {
      openInstantGuideResult(buildOfflineOtherSocialHijackResponse());
      return;
    }
    if (
      mediaFiles.length === 0 &&
      /^Show me how to secure my Facebook, Instagram, TikTok, and X accounts\.?$/i.test(query)
    ) {
      openInstantGuideResult(buildOfflineSocialHardeningResponse());
      return;
    }
    if (
      mediaFiles.length === 0 &&
      /^My Instagram, X, LinkedIn, or Email keeps getting hacked even after changing my password and turning on 2FA\.?$/i.test(
        query
      )
    ) {
      openInstantGuideResult(buildOfflinePersistentHijackResponse());
      return;
    }
    if (
      mediaFiles.length === 0 &&
      /^My account may have been taken over on WhatsApp or Telegram\.\s*Show me the recovery steps right now\.?$/i.test(
        query
      )
    ) {
      openInstantGuideResult(buildOfflineHijackResponse());
      return;
    }
    if (!offlineFallbackKind && mediaFiles.length === 0 && isBareEmptyOrMetaInput(query)) {
      setResult(null);
      setError(null);
      textareaRef.current?.focus();
      return;
    }
    setEmptyPromptNotice(null);

    const consented = hasStoredCloudConsent();
    if (!consented && !offlineFallbackKind) {
      setPendingUploadAction({
        kind: "check",
        overridePrompt,
        overrideLang,
        offlineFallbackKind,
      });
      return;
    }

    await executeAnalysisNow(overridePrompt, overrideLang, offlineFallbackKind, consented);
  };

  const executeAnalysisNow = async (
    overridePrompt?: string,
    overrideLang?: Language,
    offlineFallbackKind?: "hijack_fallback" | "secure_fallback" | "linked_devices_fallback",
    explicitCloudConsent = cloudConsentGranted,
    overrideAttachments?: AttachedMediaItem[],
    isLanguageRetranslate = false
  ) => {
    const chosenLang = overrideLang ?? language;
    const query = (overridePrompt ?? inputText).trim();
    const activeAttachments = overrideAttachments ?? mediaFiles;
    const detectedPlatFromQuery = extractPlatformContext(query);
    if (detectedPlatFromQuery) {
      setRememberedPlatform((prev) => (!overridePrompt || !prev ? detectedPlatFromQuery : prev));
    }
    if (!offlineFallbackKind && activeAttachments.length === 0 && isBareEmptyOrMetaInput(query)) {
      setResult(null);
      setEmptyPromptNotice(
        "Paste the message, transfer alert, email, link, or account number you want to check, or upload a screenshot."
      );
      textareaRef.current?.focus();
      return;
    }

    const currentAttachments = [...activeAttachments];
    const currentBase64Total = currentAttachments.reduce((sum, m) => sum + m.base64.length, 0);
    if (currentBase64Total > MAX_TOTAL_BASE64_CHARS) {
      setError(getUploadTooLargeMessage(chosenLang));
      return;
    }

    setLoading(true);
    setError(null);
    setEmptyPromptNotice(null);
    setCheckedSteps({});
    setCheckedAccountSteps({});
    setExpandedLinks({});
    setFeedbackSent(null);
    setFeedbackError(null);
    setReputationReported(false);
    setReportedIndicatorNotes({});
    setShowShareConfirmBox(false);
    setShowMistakeNoteBox(false);
    setMistakeNote("");
    setShowFreeTextReply(false);
    setPreliminaryVerdict(null);
    setWasDowngradedFromPreliminary(false);
    setLoadingStage(progressMessage("accepted", chosenLang));
    stopAudio();

    // Without consent, the "Someone has my account" / "Secure my account" buttons run as fixed
    // steps only: no cloud AI, and no attachments or chat history leave the phone (lib/consent.ts).
    const fixedWorkflowOnly = Boolean(offlineFallbackKind) && !explicitCloudConsent;
    const payloadObj = fixedWorkflowOnly
      ? { message: query, targetLanguage: chosenLang, fixedWorkflowOnly: true }
      : {
          message: query,
          targetLanguage: chosenLang,
          localOnlyPrivacyMode: false,
          cloudAiConsentConfirmed: Boolean(explicitCloudConsent),
          consentNoticeVersion: PRIVACY_NOTICE_VERSION,
          mediaItems: currentAttachments.map((m) => ({
            name: m.name,
            base64: m.base64,
            mimeType: m.mimeType,
          })),
          history,
        };
    let payloadBody = JSON.stringify(payloadObj);
    if (new TextEncoder().encode(payloadBody).byteLength > MAX_AGENT_BODY_BYTES) {
      setLoading(false);
      setLoadingStage("");
      setError(getUploadTooLargeMessage(chosenLang));
      return;
    }

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "Idempotency-Key": `kobo-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    };

    // POSTs a scan; pre-solves Turnstile before uploading when no fresh pass cookie exists so
    // screenshots never upload twice, and falls back to a 403 retry if the pass expired or IP changed.
    let preSolvedTurnstile = false;
    const postScan = async (url: string): Promise<Response> => {
      if (!preSolvedTurnstile && TURNSTILE_SITE_KEY && !isLocalDevHost() && !hasFreshHumanPassHint()) {
        preSolvedTurnstile = true;
        setLoadingStage(progressMessage("human_check", chosenLang));
        const token = await getTurnstileToken(turnstileContainerRef.current, TURNSTILE_SITE_KEY);
        payloadBody = JSON.stringify({ ...payloadObj, turnstileToken: token });
        setLoadingStage(progressMessage("accepted", chosenLang));
      }
      let res = await fetch(url, { method: "POST", headers, body: payloadBody });
      if (res.status === 403) {
        clearHumanPassHint();
        const j = (await res.clone().json().catch(() => null)) as {
          human_check_required?: boolean;
          turnstile_site_key?: string;
        } | null;
        const candidateSiteKey = (j?.turnstile_site_key || TURNSTILE_SITE_KEY).trim();
        if (j?.human_check_required && candidateSiteKey) {
          setLoadingStage(progressMessage("human_check", chosenLang));
          const token = await getTurnstileToken(turnstileContainerRef.current, candidateSiteKey);
          payloadBody = JSON.stringify({ ...payloadObj, turnstileToken: token });
          setLoadingStage(progressMessage("accepted", chosenLang));
          res = await fetch(url, { method: "POST", headers, body: payloadBody });
        }
      }
      if (res.ok) {
        markHumanPassFresh();
      }
      return res;
    };

    try {
      let finalData: AgentResponse | null = null;
      let sawPrelimVerdict: string | null = null;

      const sseRes = await postScan("/api/agent/stream");
      if (sseRes.status === 413) {
        throw new Error(getUploadTooLargeMessage(chosenLang));
      }

      if (
        sseRes.ok &&
        sseRes.headers.get("content-type")?.includes("text/event-stream") &&
        sseRes.body
      ) {
        const reader = sseRes.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";

        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split("\n\n");
          buffer = frames.pop() ?? "";

          for (const frame of frames) {
            const eventMatch = frame.match(/^event:\s*(.+)$/m);
            const dataMatch = frame.match(/^data:\s*(.+)$/m);
            if (!eventMatch || !dataMatch) continue;
            const evtType = eventMatch[1].trim();
            const parsedJson = JSON.parse(dataMatch[1]);
            if (evtType === "stage") {
              // Plain-language phrase by step id (lib/progressMessages.ts), never the engineer-facing detail.
              setLoadingStage(progressMessage(parsedJson.step, chosenLang));
            } else if (evtType === "preliminary") {
              if (
                parsedJson.verdict === "SCAM_DETECTED" ||
                parsedJson.verdict === "ACTIVE_HIJACK" ||
                parsedJson.verdict === "SUSPICIOUS"
              ) {
                sawPrelimVerdict = parsedJson.verdict;
                setPreliminaryVerdict(parsedJson);
              }
            } else if (evtType === "result") {
              finalData = parsedJson as AgentResponse;
            } else if (evtType === "error") {
              throw new Error(parsedJson.error || "Check could not finish");
            }
          }
        }
      } else {
        const res = await postScan("/api/agent");
        const rawText = await res.text();
        if (
          res.status === 413 ||
          /FUNCTION_PAYLOAD_TOO_LARGE|Request Entity Too Large/i.test(rawText)
        ) {
          throw new Error(getUploadTooLargeMessage(chosenLang));
        }
        let data: Record<string, unknown> | null = null;
        try {
          data = JSON.parse(rawText) as Record<string, unknown>;
        } catch {
          throw new Error(
            chosenLang === "Pidgin"
              ? `Server no fit complete this check right now (${res.status}). Try smaller upload or try again.`
              : `Could not complete this check right now (${res.status}). Try a smaller upload or try again.`
          );
        }
        if (!res.ok && data?.consent_required) {
          setCloudConsentGranted(false);
          try {
            localStorage.removeItem(CLOUD_CONSENT_STORAGE_KEY);
          } catch {
            // ignore storage restrictions
          }
        }
        if (!res.ok) {
          const errText = typeof data?.error === "string" ? data.error : `Check failed (${res.status})`;
          throw new Error(errText);
        }
        finalData = data as unknown as AgentResponse;
      }

      if (!finalData) {
        throw new Error("Empty response from server.");
      }

      if (
        finalData.needs_input_prompt ||
        /no\s+message\s+provided\s+for\s+analy/i.test(finalData.headline)
      ) {
        setResult(null);
        setEmptyPromptNotice(
          "Paste the message, transfer alert, email, link, or account number you want to check, or upload a screenshot or voice note."
        );
        textareaRef.current?.focus();
        return;
      }

      // Define the preliminary -> final downgrade case explicitly!
      const severityRank: Record<string, number> = {
        ACTIVE_HIJACK: 3,
        SCAM_DETECTED: 3,
        SUSPICIOUS: 2,
        CHECK_INCOMPLETE: 2,
        NO_RED_FLAGS: 1,
        GUIDANCE: 1,
      };
      if (
        sawPrelimVerdict &&
        (severityRank[finalData.verdict] ?? 1) < (severityRank[sawPrelimVerdict] ?? 0)
      ) {
        setWasDowngradedFromPreliminary(true);
      }

      setResult((prev) => {
        if (isLanguageRetranslate && prev && prev.localized && finalData.localized) {
          return {
            ...finalData,
            localized: {
              ...finalData.localized,
              ...prev.localized,
              [chosenLang]: finalData.localized[chosenLang],
            },
          };
        }
        return finalData;
      });
      if (isLanguageRetranslate && lastOnlineCheckRef.current) {
        lastOnlineCheckRef.current.generatedLangs.add(chosenLang);
      } else {
        lastOnlineCheckRef.current = {
          query,
          attachments: currentAttachments,
          generatedLangs: new Set([chosenLang]),
        };
      }
      const detectedTurnPlatform =
        extractPlatformContext(query) ??
        extractPlatformContext(finalData.impersonated_brand) ??
        extractPlatformContext(finalData.ocr_extracted_text);
      if (detectedTurnPlatform) {
        setRememberedPlatform((prev) => prev ?? detectedTurnPlatform);
      }
      if (!isLanguageRetranslate) {
        const attachmentNote =
          currentAttachments.length > 0
            ? ` [${currentAttachments.length} file(s): ${currentAttachments
                .map((f) => f.name)
                .join(", ")}]`
            : "";
        setHistory((prev) => [
          ...prev,
          { role: "user", text: `${query}${attachmentNote}`.trim() },
          { role: "agent", text: finalData.headline },
        ]);
      }
      if (!overridePrompt) setInputText("");
      setFollowUpText("");
      if (!fixedWorkflowOnly) setMediaFiles([]);
      window.scrollTo({ top: 0, behavior: "smooth" });
    } catch (err: unknown) {
      if (offlineFallbackKind === "hijack_fallback") {
        setResult(buildOfflineHijackResponse());
        return;
      }
      if (offlineFallbackKind === "secure_fallback") {
        setResult(buildOfflineSecureAccountResponse());
        return;
      }
      if (offlineFallbackKind === "linked_devices_fallback") {
        setResult(buildOfflineLinkedDevicesResponse());
        return;
      }
      // Network / fetch failure fallback ("Failed to fetch"): fall back to an honest on-device
      // basic verdict rather than stranding the user on an empty red error screen!
      const msgLower = err instanceof Error ? err.message.toLowerCase() : "";
      if (
        query.length > 0 &&
        (msgLower.includes("failed to fetch") ||
          msgLower.includes("networkerror") ||
          msgLower.includes("load failed") ||
          (typeof navigator !== "undefined" && navigator.onLine === false))
      ) {
        setError(null);
        setResult(
          buildClientOfflineBasicVerdict(query, chosenLang, currentAttachments.length > 0)
        );
        window.scrollTo({ top: 0, behavior: "smooth" });
        return;
      }
      setError(
        err instanceof Error
          ? `${err.message.replace(/\.+$/, "")}. If you have no data, you can still use 'Bank freeze guide' or 'Someone has my account' offline.`
          : "No internet connection. You can still use 'Bank freeze guide' and 'Someone has my account' offline."
      );
    } finally {
      setLoading(false);
      setLoadingStage("");
    }
  };

  const playBrowserSpeechFallback = (rawText: string) => {
    setAudioProvider("Phone Voice");
    const clean = rawText.replace(/<[^>]+>/g, " ");
    if (typeof window === "undefined" || !("speechSynthesis" in window)) {
      setAudioPlaying(false);
      return;
    }
    window.speechSynthesis.cancel();
    const utter = new SpeechSynthesisUtterance(clean);
    utter.lang = "en-NG";
    utter.rate = 0.96;
    utter.onend = () => setAudioPlaying(false);
    utter.onerror = () => setAudioPlaying(false);
    setAudioPlaying(true);
    window.speechSynthesis.speak(utter);
  };

  // Case-bound TTS playback (`{ caseId, language }`, never arbitrary text; starts ONLY on final verdict)
  const handlePlayTts = async () => {
    if (!result || loading) return;
    const spoken = activeView?.tts_spoken_summary?.trim();
    if (!spoken) return;
    if (audioPlaying) {
      stopAudio();
      return;
    }

    if (
      result.case_id.startsWith("offline-") ||
      (typeof navigator !== "undefined" && !navigator.onLine)
    ) {
      playBrowserSpeechFallback(spoken);
      return;
    }

    setAudioLoading(true);
    try {
      const res = await fetch("/api/tts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          caseId: result.case_id,
          language,
        }),
      });
      const data = await res.json();
      if (res.ok && data.audioBase64) {
        setAudioProvider("Cloud Voice");
        const audioSrc = `data:${data.mimeType || "audio/wav"};base64,${data.audioBase64}`;
        const audio = new Audio(audioSrc);
        audioRef.current = audio;
        audio.onended = () => setAudioPlaying(false);
        audio.onerror = () => playBrowserSpeechFallback(spoken);
        await audio.play();
        setAudioPlaying(true);
        return;
      }
      playBrowserSpeechFallback(spoken);
    } catch {
      playBrowserSpeechFallback(spoken);
    } finally {
      setAudioLoading(false);
    }
  };

  const downloadIncidentSummary = () => {
    if (!result || !activeView) return;
    const lines = [
      `KÒBÒGUARD INCIDENT & EVIDENCE SUMMARY`,
      `PRIVACY NOTICE: Saved onto your own device. Delete this file from your Downloads folder after sharing it with your bank's official fraud desk.`,
      `Case ID: ${result.case_id}`,
      `Generated At: ${new Date().toISOString()}`,
      `Verdict: ${result.verdict}${result.basic_check_only ? " (Basic check only)" : ""}`,
      `Summary: ${activeView.headline}`,
      ``,
      `WHAT TO DO:`,
      activeView.what_to_do_next,
      ``,
      `NOTES:`,
      ...activeView.plain_language_bullets.map((b, i) => `${i + 1}. ${stripLeadingStepNumber(b)}`),
      ``,
      `EXTRACTED DETAILS (FOR BANK FRAUD DESK):`,
      JSON.stringify(result.extracted_iocs, null, 2),
    ];
    const blob = new Blob([lines.join("\n")], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `koboguard-incident-${result.case_id}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const copyText = (text: string, idx: number) => {
    void navigator.clipboard.writeText(text);
    setCopiedIndex(idx);
    setTimeout(() => setCopiedIndex(null), 2000);
  };

  const copyUssdCode = (code: string) => {
    void navigator.clipboard.writeText(code);
    setCopiedUssdCode(code);
    setTimeout(() => setCopiedUssdCode(null), 2500);
  };

  const sharePatternTip = async (text: string) => {
    if (typeof navigator !== "undefined" && typeof navigator.share === "function") {
      try {
        await navigator.share({ text });
        setShowShareConfirmBox(false);
        return;
      } catch {
        // User cancelled or Web Share unsupported for text; fall back to wa.me picker
      }
    }
    window.open(`https://wa.me/?text=${encodeURIComponent(text)}`, "_blank", "noopener,noreferrer");
    setShowShareConfirmBox(false);
  };

  const reportSpecificIndicator = async (params: {
    kind: "bank_account" | "phone" | "link";
    value: string;
    bankContext?: string | null;
  }) => {
    if (!result || result.case_id.startsWith("offline-")) return;
    const key = `${params.kind}:${params.value}`;
    if (reportedIndicatorNotes[key]) return;
    const deviceHint = (() => {
      try {
        let id = localStorage.getItem("koboguard_rep_device_v1");
        if (!id) {
          id = `dev-${Math.random().toString(36).slice(2, 12)}-${Date.now().toString(36)}`;
          localStorage.setItem("koboguard_rep_device_v1", id);
        }
        return id;
      } catch {
        return undefined;
      }
    })();

    try {
      const res = await fetch("/api/reputation-report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          caseId: result.case_id,
          kind: params.kind,
          value: params.value,
          bankContext: params.bankContext ?? undefined,
          deviceHint,
        }),
      });
      const data = await res.json();
      if (res.ok && data.accepted) {
        setReportedIndicatorNotes((prev) => ({
          ...prev,
          [key]:
            "✓ Keyed hash recorded in KòbòGuard's ledger (awaiting independent reports across 2+ days before raising an active warning).",
        }));
      } else {
        setReportedIndicatorNotes((prev) => ({
          ...prev,
          [key]: `Could not record report (${data.reason ?? data.error ?? "rejected"}).`,
        }));
      }
    } catch {
      setReportedIndicatorNotes((prev) => ({
        ...prev,
        [key]: "Network error. Could not send report right now.",
      }));
    }
  };

  const reportScamPaymentIndicators = async () => {
    if (!result || reputationReported) return;
    setReputationReported(true);
    const deviceHint = (() => {
      try {
        let id = localStorage.getItem("koboguard_rep_device_v1");
        if (!id) {
          id = `dev-${Math.random().toString(36).slice(2, 12)}-${Date.now().toString(36)}`;
          localStorage.setItem("koboguard_rep_device_v1", id);
        }
        return id;
      } catch {
        return undefined;
      }
    })();

    const firstAcct = result.extracted_iocs?.bank_accounts?.[0];
    const firstPhone = result.extracted_iocs?.phone_numbers?.[0];
    const firstUrl = result.extracted_iocs?.urls?.[0];
    if (firstAcct) {
      await fetch("/api/reputation-report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          caseId: result.case_id,
          kind: "bank_account",
          value: firstAcct,
          bankContext: result.impersonated_brand ?? result.headline,
          deviceHint,
        }),
      }).catch(() => null);
    } else if (firstPhone) {
      await fetch("/api/reputation-report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          caseId: result.case_id,
          kind: "phone",
          value: firstPhone,
          deviceHint,
        }),
      }).catch(() => null);
    } else if (firstUrl) {
      await fetch("/api/reputation-report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          caseId: result.case_id,
          kind: "link",
          value: firstUrl,
          deviceHint,
        }),
      }).catch(() => null);
    }
  };

  const resetSession = () => {
    stopAudio();
    setResult(null);
    setHistory([]);
    setRememberedPlatform(null);
    lastOnlineCheckRef.current = null;
    setInputText("");
    setFollowUpText("");
    setMediaFiles([]);
    setCheckedSteps({});
    setError(null);
    setWasDowngradedFromPreliminary(false);
    setShowMistakeNoteBox(false);
    setMistakeNote("");
  };

  const getVerdictBannerStyle = (verdict: AgentResponse["verdict"]) => {
    switch (verdict) {
      case "SCAM_DETECTED":
      case "ACTIVE_HIJACK":
        return "bg-[#B91C1C] text-white";
      case "SUSPICIOUS":
      case "CHECK_INCOMPLETE":
        return "bg-[#92400E] text-white";
      case "NO_RED_FLAGS":
        return "bg-slate-800 text-white";
      default:
        return "bg-slate-800 text-white";
    }
  };

  const getPlainVerdictTitle = (res: AgentResponse) => {
    const basicPrefix = res.basic_check_only ? "BASIC CHECK ONLY. " : "";
    switch (res.verdict) {
      case "SCAM_DETECTED":
        return `${basicPrefix}${
          language === "Pidgin"
            ? "HIGH SCAM RISK. DO NOT PAY OR CLICK"
            : "SCAM DETECTED. DO NOT PAY OR CLICK"
        }`;
      case "ACTIVE_HIJACK":
        return `${basicPrefix}ACCOUNT RECOVERY STEPS`;
      case "SUSPICIOUS":
        return `${basicPrefix}${
          language === "Pidgin"
            ? "BE CAREFUL. RED FLAGS FOUND"
            : "SUSPICIOUS. CHECK IN YOUR BANK APP"
        }`;
      case "NO_RED_FLAGS":
        return `${basicPrefix}${
          language === "Pidgin"
            ? "NO OBVIOUS SCAM SIGN. CONFIRM FOR YOUR BANK APP"
            : "NO RED FLAGS FOUND. CONFIRM IN YOUR BANK APP"
        }`;
      case "CHECK_INCOMPLETE":
        // No "BASIC CHECK ONLY" prefix: the title itself already says the check was incomplete.
        return getCheckIncompleteCopy(language, "basic_only").bannerTitle;
      case "GUIDANCE":
        if (res.mode === "PHISHING_TRIAGE") {
          return (res.nuban_checks?.length ?? 0) > 0
            ? "FORMAT CHECK ONLY. THE CHECK DIGIT IS NOT VERIFIED"
            : "HOW TO CHECK AN EMAIL";
        }
        return "ACCOUNT PROTECTION STEPS";
      default:
        return "ACCOUNT PROTECTION STEPS";
    }
  };

  const isTakeoverMode = result?.mode === "ACCOUNT_HIJACK_RESCUE";
  const isBankWarningMode = Boolean(result?.bank_warning_active);
  const isStepByStepMode =
    result?.mode === "ACCOUNT_HIJACK_RESCUE" || result?.mode === "ACCOUNT_HARDENING";
  const hasReadyInput = Boolean(inputText.trim() || mediaFiles.length > 0);

  const surfaceBg = cyberMode ? "bg-[#0B1320] text-[#F5F3EA]" : "bg-[#F5F3EA] text-[#111D2F]";
  const cardBg = cyberMode
    ? "bg-[#111D2F] border-[#33445E] text-[#F5F3EA]"
    : "bg-[#FFFEF8] border-[#111D2F] text-[#111D2F]";
  const subtleBg = cyberMode
    ? "bg-[#18263C] border-[#33445E] text-[#F5F3EA]"
    : "bg-[#E6ECE5] border-[#CBD3C9] text-[#111D2F]";
  const mutedText = cyberMode ? "text-[#CBD5E1]" : "text-[#425063]";
  const borderStrong = cyberMode ? "border-[#33445E]" : "border-[#111D2F]";
  const divideStrong = cyberMode ? "divide-[#33445E]" : "divide-[#111D2F]";
  const boardShadow = cyberMode
    ? "shadow-[4px_4px_0px_0px_#050911] sm:shadow-[6px_6px_0px_0px_#050911]"
    : "shadow-[4px_4px_0px_0px_#111D2F] sm:shadow-[6px_6px_0px_0px_#111D2F]";

  return (
    <div
      className={`min-h-dvh flex flex-col items-center ${surfaceBg}`}
      onPaste={handlePasteEvent}
    >
      <input
        ref={imageInputRef}
        type="file"
        multiple
        accept="image/png,image/jpeg,image/webp,image/gif,.apk"
        onChange={(e) => {
          requestUploadWithConsentCheck("files", e.target.files);
          e.target.value = "";
        }}
        className="hidden"
      />
      <input
        ref={emlInputRef}
        type="file"
        multiple
        accept=".eml,.email,.txt,message/rfc822,text/plain"
        onChange={(e) => {
          readAndAttachFiles(e.target.files);
          setShowEmailGuide(false);
          e.target.value = "";
        }}
        className="hidden"
      />
      <input
        ref={audioInputRef}
        type="file"
        accept="audio/*,.ogg,.oga,.opus,.mp3,.wav,.m4a,.webm"
        onChange={(e) => {
          requestVoiceFileWithConsentCheck(e.target.files);
          e.target.value = "";
        }}
        className="hidden"
      />
      <input
        ref={qrInputRef}
        type="file"
        accept="image/*"
        onChange={(e) => {
          void handleQrImagePick(e.target.files);
          e.target.value = "";
        }}
        className="hidden"
      />

      {/* First-Time Cloud AI Pre-Check NDPA 2023 Disclosure Modal (Before First Cloud AI Check or Upload) */}
      {pendingUploadAction && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="cloud-consent-title"
          className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-3 sm:p-6"
        >
          <div className={`w-full max-w-md sm:max-w-lg rounded-sm border-2 p-4 sm:p-6 space-y-3 max-h-[94dvh] overflow-y-auto ${cardBg} ${boardShadow}`}>
            <h2 id="cloud-consent-title" className="kg-display text-base sm:text-lg">
              {language === "Pidgin"
                ? "Before Your First Cloud AI Check (Privacy Notice)"
                : "Before Your First Cloud AI Check (NDPA Privacy Notice)"}
            </h2>
            <ul className={`text-xs sm:text-sm leading-snug space-y-1.5 list-disc pl-4 ${mutedText}`}>
              <li>
                <strong>What we check:</strong> what you send us, to tell you if it looks like a scam.
                Before text goes to AI we hide phone, account and card numbers, BVN, NIN, PINs, OTPs and
                the personal part of email addresses.
              </li>
              <li>
                <strong>Screenshots and voice notes:</strong> screenshots are read on our own server
                and only the text goes to AI, not the picture. Voice notes are turned into text on our
                own server when available, or by Groq (Whisper) when it is not, and numbers and PINs
                are hidden in that text before the scam check runs. Never speak a PIN, OTP or BVN, and
                we do not keep the recording.
              </li>
              <li>
                <strong>Where it goes:</strong> external AI and security services in the EU and US
                process the masked text and domain lookups. Full vendor details are on{" "}
                <Link href="/privacy" className="underline font-bold">
                  the privacy page
                </Link>
                .
              </li>
              <li>
                <strong>How long:</strong> pasted messages, links and APK files are not stored or
                logged. Results stay in memory up to 15 minutes, and reported scam links and numbers
                are kept only as scrambled codes for 30 days.
              </li>
              <li>
                <strong>Your choice:</strong> tap <strong>Cancel</strong> if you do not want to send
                anything. You can ask to see or delete your data, or withdraw consent, on{" "}
                <Link href="/privacy" className="underline font-bold">
                  the privacy page
                </Link>
                .
              </li>
            </ul>
            <div className="flex flex-col sm:flex-row-reverse sm:items-center gap-2 pt-1">
              <button
                type="button"
                onClick={() => handleCloudConsentDecision("allow_cloud")}
                className="w-full sm:flex-1 min-h-[44px] px-4 py-2.5 rounded-sm bg-[#0B6E4F] hover:bg-[#08553D] text-white text-xs sm:text-sm font-extrabold cursor-pointer"
              >
                Continue with Cloud AI
              </button>
              <button
                type="button"
                onClick={() => handleCloudConsentDecision("cancel")}
                className={`w-full sm:w-auto min-h-[44px] px-4 py-1.5 rounded-sm text-xs sm:text-sm font-bold underline cursor-pointer ${mutedText}`}
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Constant Single-Row Sticky Header (StatusIsUp Editorial Bar, Zero Scroll-Driven Resize) */}
      <header
        className={`w-full sticky top-0 z-20 backdrop-blur border-b ${
          cyberMode ? "bg-[#0B1320]/95 border-[#33445E]" : "bg-[#F5F3EA]/95 border-[#CBD3C9]"
        }`}
      >
        <div aria-hidden="true" className="w-full h-[3px] grid grid-cols-12">
          <span className="col-span-5 bg-[#14B65B]" />
          <span className="col-span-3 bg-[#E3A82B]" />
          <span className="col-span-4 bg-[#111D2F]" />
        </div>
        <div className="w-full max-w-[1360px] mx-auto px-4 sm:px-8 lg:px-12 py-2.5 flex items-center justify-between gap-2 sm:gap-3">
          <button
            type="button"
            onClick={resetSession}
            className="min-h-[44px] flex items-center gap-2 sm:gap-2.5 text-left cursor-pointer shrink-0"
          >
            <KoboOMarkIcon size={32} darkMode={cyberMode} />
            <KoboWordmark darkMode={cyberMode} className="text-base sm:text-lg block whitespace-nowrap" />
          </button>

          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setShowKillSwitch((v) => !v)}
              className={`min-h-[44px] px-2.5 sm:px-4 py-2 rounded-sm text-[11px] sm:text-xs font-extrabold uppercase tracking-normal sm:tracking-wider leading-tight text-center cursor-pointer border-2 whitespace-nowrap ${
                isTakeoverMode || isBankWarningMode || showKillSwitch
                  ? "bg-[#B91C1C] border-[#B91C1C] text-white"
                  : cyberMode
                  ? "bg-[#111D2F] border-[#33445E] text-[#F5F3EA] hover:border-[#14B65B]"
                  : "bg-[#111D2F] border-[#111D2F] text-[#FFFEF8] hover:bg-[#1C2D46]"
              }`}
            >
              Bank freeze guide
            </button>
            <button
              type="button"
              onClick={() => setCyberMode((v) => !v)}
              aria-label={cyberMode ? "Switch to light mode" : "Switch to dark mode"}
              className={`min-h-[44px] min-w-[44px] px-2.5 py-2 rounded-sm border-2 text-sm font-bold flex items-center justify-center cursor-pointer ${
                cyberMode
                  ? "bg-[#111D2F] border-[#33445E] text-[#F5F3EA]"
                  : "bg-[#FFFEF8] border-[#111D2F] text-[#111D2F]"
              }`}
            >
              {cyberMode ? <SunIcon /> : <MoonIcon />}
            </button>
          </div>
        </div>
      </header>

      {/* Responsive Main Stage (Mobile single column, Tablet 2-3 col grids, Desktop 12-col split workspace) */}
      <main className="w-full max-w-[1360px] mx-auto flex-1 px-4 sm:px-8 lg:px-12 py-4 sm:py-7 lg:py-9 space-y-5 sm:space-y-7">
        {/* Language Tabs (Scrolls naturally with the page) */}
        <div className="flex sm:justify-end">
          <nav
            aria-label="Choose language"
            className={`w-full sm:w-72 grid grid-cols-2 gap-1 p-1 rounded-sm border-2 ${
              cyberMode ? "bg-[#111D2F] border-[#33445E]" : "bg-[#FFFEF8] border-[#111D2F]"
            }`}
          >
            {(["English", "Pidgin"] as Language[]).map((lang) => (
              <button
                key={lang}
                type="button"
                onClick={() => handleLanguageChange(lang)}
                className={`min-h-[44px] px-2 py-2 text-xs font-extrabold uppercase tracking-wider rounded-sm transition-[transform,opacity] cursor-pointer ${
                  language === lang
                    ? "bg-[#0B6E4F] text-white"
                    : cyberMode
                    ? "text-[#CBD5E1] hover:text-white"
                    : "text-[#111D2F] hover:bg-[#E6ECE5]"
                }`}
              >
                {lang}
              </button>
            ))}
          </nav>
        </div>

        {/* Offline-Ready Bank & SIM Freeze Reference Guide (14 Verified Official Domain Entries) */}
        {showKillSwitch && (
          <div className={`rounded-sm border-2 p-4 sm:p-6 space-y-3.5 max-h-96 sm:max-h-[70dvh] overflow-y-auto ${cardBg} ${boardShadow}`}>
            <div className="flex items-center justify-between gap-2">
              <div>
                <p className="text-xs font-extrabold text-[#B91C1C]">
                  Bank &amp; SIM Freeze Reference Guide (Works Offline)
                </p>
                <p className={`text-xs font-semibold ${mutedText}`}>
                  Saved offline: {offlineSavedDateHuman ?? USSD_DIRECTORY_LAST_REVIEWED_HUMAN} • Last
                  reviewed: {USSD_DIRECTORY_LAST_REVIEWED_HUMAN} • Next review due:{" "}
                  {USSD_DIRECTORY_NEXT_REVIEW_HUMAN}
                </p>
                {isDirectoryReviewOverdue() && (
                  <p role="note" className="mt-1 text-xs font-bold text-[#92400E]">
                    {language === "Pidgin"
                      ? "These numbers fit don old. Use the number wey dey back of your ATM card first."
                      : "These contacts may be out of date. Use the number on the back of your card first."}
                  </p>
                )}
              </div>
              <button
                type="button"
                onClick={() => setShowKillSwitch(false)}
                className={`min-h-[44px] px-3 py-1.5 rounded-lg border text-xs font-extrabold cursor-pointer ${subtleBg}`}
              >
                Close
              </button>
            </div>

            <div className="rounded-xl bg-amber-50 border border-amber-400 p-2.5 text-xs text-slate-900 leading-snug space-y-1.5">
              <p>{BANK_FREEZE_GUIDE_INTRO}</p>
              <p>
                <strong>How to unfreeze later:</strong> {HOW_TO_UNDO_BANK_FREEZE_DETAIL}
              </p>
              <p className="text-xs">
                <strong>Directory notice:</strong>{" "}
                {HELPLINE_STATIC_DISCLAIMER.replace(/^Directory notice:\s*/i, "")}
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              {OFFICIAL_EMERGENCY_KILL_SWITCHES.map((item) => {
                const isStandardMmi = item.confirmedByPerson !== null;
                return (
                  <div
                    key={item.institution}
                    className={`p-3 rounded-xl border space-y-1.5 ${subtleBg}`}
                  >
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <p className="text-xs font-extrabold">{item.institution}</p>
                        {item.badgeLabel && (
                          <span
                            className={`px-2 py-0.5 rounded text-xs font-bold ${
                              isStandardMmi
                                ? "bg-emerald-100 text-emerald-950 border border-emerald-400"
                                : item.category === "Telecom"
                                ? "bg-sky-100 text-sky-950 border border-sky-400"
                                : "bg-amber-100 text-amber-950 border border-amber-400"
                            }`}
                          >
                            {item.badgeLabel}
                          </span>
                        )}
                      </div>

                      {item.sourceLinks && item.sourceLinks.length > 0 && (
                        <p className={`text-xs ${mutedText}`}>
                          <strong>Source:</strong>{" "}
                          {item.sourceLinks.map((src, sIdx) => (
                            <React.Fragment key={src.url}>
                              {sIdx > 0 ? " / " : ""}
                              <a
                                href={src.url}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="underline font-semibold"
                              >
                                {src.label}
                              </a>
                              {src.suffix ? ` ${src.suffix}` : ""}
                            </React.Fragment>
                          ))}
                        </p>
                      )}

                      <p className={`text-xs leading-snug ${mutedText}`}>{item.instructions}</p>

                      {isStandardMmi && item.verifiedUssdDisplay && (
                        <p className={`text-xs ${mutedText}`}>
                          <strong>{item.verifiedUssdLabel ?? "Dial"}:</strong>{" "}
                          <span className="font-mono font-bold">{item.verifiedUssdDisplay}</span>
                        </p>
                      )}

                      {item.inAppFreezeRoute && (
                        <p className={`text-xs ${mutedText}`}>
                          <strong>{item.inAppFreezeLabel ?? "In-app freeze route"}:</strong>{" "}
                          {item.inAppFreezeRoute}
                        </p>
                      )}

                      {!isStandardMmi && item.verifiedUssdDisplay && (
                        <p className={`text-xs ${mutedText}`}>
                          <strong>{item.verifiedUssdLabel ?? "Verified USSD freeze"}:</strong>{" "}
                          <span className="font-semibold">{item.verifiedUssdDisplay}</span>
                        </p>
                      )}

                      {item.scopeNote && (
                        <p className={`text-xs ${mutedText}`}>
                          <strong>Note:</strong> {item.scopeNote}
                        </p>
                      )}

                      {item.contactLines?.map((cLine) => (
                        <p key={`${item.institution}-${cLine.label}`} className={`text-xs ${mutedText}`}>
                          <strong>{cLine.label}:</strong> {cLine.value}
                        </p>
                      ))}
                    </div>

                    {(() => {
                      const primary = getPrimaryDialNumber(item);
                      if (!primary) return null;
                      return (
                        <a
                          href={`tel:${primary.tel}`}
                          className="min-h-[44px] inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-[#047857] hover:bg-[#065F46] text-white text-xs font-extrabold"
                        >
                          <PhoneIcon />
                          <span>Call {item.institution.split(" (")[0]}, {primary.display}</span>
                        </a>
                      );
                    })()}

                    {item.verifiedUssdOptions && item.verifiedUssdOptions.length > 0 && (
                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        {item.verifiedUssdOptions.map((uOpt) => (
                          <React.Fragment key={uOpt.code}>
                            <a
                              href={buildSafeTelHref(uOpt.code)}
                              className="min-h-[44px] inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#B91C1C] text-white font-mono text-xs font-extrabold"
                            >
                              <PhoneIcon />
                              <span>
                                Dial {uOpt.code}
                                {uOpt.note ? ` (${uOpt.note})` : ""}
                              </span>
                            </a>
                            <button
                              type="button"
                              onClick={() => copyUssdCode(uOpt.code)}
                              className={`min-h-[44px] px-3 py-1.5 rounded-xl border text-xs font-extrabold cursor-pointer ${cardBg}`}
                            >
                              {copiedUssdCode === uOpt.code
                                ? `Copied ${uOpt.code}`
                                : `Copy ${uOpt.code}`}
                            </button>
                          </React.Fragment>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}
        {/* Top Payment Safety Card (StatusIsUp Framed Callout Board) */}
        {!result && !loading && (
          <section
            aria-label="Bank app check notice"
            className={`rounded-sm border-2 px-4 py-3.5 sm:px-6 sm:py-5 flex items-center gap-4 sm:gap-5 ${cardBg} ${boardShadow}`}
          >
            <KoboSkepticalEyeHero size={68} darkMode={cyberMode} frameEnhanced />
            <div className="min-w-0 space-y-1">
              <p className="kg-display text-base sm:text-xl lg:text-2xl">
                {language === "Pidgin"
                  ? "Check the alert for your bank app"
                  : "Check the alert in your bank app"}
              </p>
              <p className={`text-xs sm:text-sm font-medium leading-relaxed max-w-3xl ${mutedText}`}>
                {language === "Pidgin"
                  ? "Credit alert for your phone no be proof say money enter. Open your bank app and confirm the money before you release goods."
                  : "A credit alert on your phone is not proof of payment. Open your bank app and confirm the money before you release goods."}
              </p>
            </div>
          </section>
        )}

        {/* Three Clear Choices Above the Fold */}
        {!result && !loading && (
          <section aria-label="What do you need help with?" className="space-y-3">
            <h1 className="kg-display text-lg sm:text-2xl">
              {language === "Pidgin" ? "Wetin happen?" : "What happened?"}
            </h1>

            <div
              className={`grid grid-cols-1 sm:grid-cols-3 border-2 rounded-sm overflow-hidden divide-y-2 sm:divide-y-0 sm:divide-x-2 ${borderStrong} ${divideStrong} ${boardShadow}`}
            >
              <button
                type="button"
                onClick={() => textareaRef.current?.focus()}
                className={`w-full h-full min-h-[60px] sm:min-h-[88px] text-left p-4 sm:p-5 flex items-center justify-between gap-3 cursor-pointer transition-[transform,opacity] ${
                  cyberMode
                    ? "bg-[#111D2F] hover:bg-[#18263C] text-[#F5F3EA]"
                    : "bg-[#FFFEF8] hover:bg-[#E6ECE5]/70 text-[#111D2F]"
                }`}
              >
                <span className="text-sm sm:text-base font-extrabold leading-snug block">
                  I got a suspicious message or link
                </span>
              </button>

              <button
                type="button"
                onClick={() => void openEmergencyHijackRescue()}
                className="w-full h-full min-h-[60px] sm:min-h-[88px] text-left p-4 sm:p-5 bg-[#B91C1C] hover:bg-red-800 text-white flex items-center justify-between gap-3 cursor-pointer transition-[transform,opacity]"
              >
                <div className="space-y-0.5">
                  <span className="text-sm sm:text-base font-extrabold leading-snug block">
                    Someone has my account
                  </span>
                  <span className="font-mono text-[11px] uppercase tracking-wider opacity-95 block">
                    {language === "Pidgin" ? "E dey work offline" : "Works offline"}
                  </span>
                </div>
              </button>

              <button
                type="button"
                onClick={() => void openCalmSecurityGuide()}
                className={`w-full h-full min-h-[60px] sm:min-h-[88px] text-left p-4 sm:p-5 flex items-center justify-between gap-3 cursor-pointer transition-[transform,opacity] ${
                  cyberMode
                    ? "bg-[#111D2F] hover:bg-[#18263C] text-[#F5F3EA]"
                    : "bg-[#FFFEF8] hover:bg-[#E6ECE5]/70 text-[#111D2F]"
                }`}
              >
                <span className="text-sm sm:text-base font-extrabold leading-snug block">
                  I want to secure my account
                </span>
              </button>
            </div>

            <button
              type="button"
              onClick={() => void openLinkedDevicesGuide()}
              className={`w-full min-h-[52px] rounded-sm border-2 px-4 py-3 text-left flex flex-wrap items-center justify-between gap-2 cursor-pointer transition-[transform,opacity] ${
                cyberMode
                  ? "bg-[#111D2F] hover:bg-[#18263C] border-[#33445E] text-[#F5F3EA]"
                  : "bg-[#FFFEF8] hover:bg-[#E6ECE5]/70 border-[#111D2F] text-[#111D2F]"
              } ${boardShadow}`}
            >
              <span className="text-xs sm:text-sm font-extrabold inline-flex items-center gap-2">
                <SmartphoneIcon />
                <span>
                  {language === "Pidgin"
                    ? "Person fit don link my WhatsApp or dey read my messages"
                    : "Someone may have linked my WhatsApp or is reading my messages"}
                </span>
              </span>
              <span
                className={`font-mono text-[11px] uppercase tracking-wider font-bold ${
                  cyberMode ? "text-[#14B65B]" : "text-[#0B6E4F]"
                }`}
              >
                {language === "Pidgin"
                  ? "Check & comot device (Offline)"
                  : "Check & unlink devices (Works offline)"}
              </span>
            </button>
          </section>
        )}

        {/* Responsive Home Workspace: Stacked on mobile/tablet, 12-col split (Input + Examples) on desktop */}
        {!result && !loading && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 lg:gap-8 items-start">
            {/* Message / Link / Screenshot Check Board */}
            <section
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setIsDragging(false);
                requestUploadWithConsentCheck("files", e.dataTransfer.files);
              }}
              className={`lg:col-span-7 border-2 rounded-sm p-4 sm:p-6 space-y-4 transition-[transform,opacity] ${cardBg} ${boardShadow} ${
                isDragging ? "ring-2 ring-[#0B6E4F] border-[#0B6E4F]" : ""
              }`}
            >
              <label htmlFor="koboguard-check-input" className="kg-display text-base sm:text-xl block">
                {language === "Pidgin"
                  ? "Paste or upload wetin dem send you"
                  : "Paste or upload what you received"}
              </label>

              <textarea
                id="koboguard-check-input"
                ref={textareaRef}
                rows={4}
                value={inputText}
                onFocus={() => prewarmTurnstileIfNeeded()}
                onChange={(e) => setInputText(e.target.value)}
                placeholder={
                  language === "Pidgin"
                    ? "Paste SMS, alert, email or link. To check account, type the bank and number, for example OPay 0123456789"
                    : "Paste an SMS, alert, email or link. To check an account, type the bank and number, for example OPay 0123456789"
                }
                className={`w-full sm:min-h-[148px] rounded-sm border-2 p-3.5 text-sm font-medium focus:outline-none focus:ring-2 focus:ring-[#0B6E4F] transition-[transform,opacity] ${
                  cyberMode
                    ? "bg-[#0B1320] border-[#33445E] text-[#F5F3EA] placeholder:text-slate-400"
                    : "bg-[#F5F3EA]/60 border-[#111D2F] text-[#111D2F] placeholder:text-[#425063] focus:bg-white"
                }`}
              />

              {/* Attached Files Strip */}
              {mediaFiles.length > 0 && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between text-xs font-bold">
                    <span className={cyberMode ? "text-emerald-300" : "text-[#08553D]"}>
                      {mediaFiles.length} of {MAX_ATTACHMENTS} file(s) attached (
                      {formatMegabytes(
                        estimateRawBytesFromBase64Length(
                          mediaFiles.reduce((sum, item) => sum + item.base64.length, 0)
                        )
                      )}{" "}
                      of {formatMegabytes(MAX_RAW_UPLOAD_BYTES)})
                    </span>
                    <button
                      type="button"
                      onClick={() => setMediaFiles([])}
                      className="min-h-[44px] px-2 text-[#B91C1C] underline cursor-pointer"
                    >
                      Clear all
                    </button>
                  </div>

                  <div className="flex items-center gap-2.5 overflow-x-auto pb-1">
                    {mediaFiles.map((item, idx) => (
                      <div
                        key={item.id}
                        className={`relative shrink-0 rounded-sm border overflow-hidden ${subtleBg}`}
                      >
                        {item.previewUrl ? (
                          <img
                            src={item.previewUrl}
                            alt={`Uploaded image ${idx + 1}: ${item.name}`}
                            className="h-20 w-16 object-cover"
                          />
                        ) : (
                          <div className="h-20 w-24 p-2 flex flex-col justify-center items-center text-center gap-1">
                            {item.mimeType.startsWith("audio/") ? <MicIcon size={18} /> : <MailIcon size={18} />}
                            <span className="text-xs font-bold truncate w-full">
                              {item.name}
                            </span>
                          </div>
                        )}
                        <button
                          type="button"
                          aria-label={`Remove ${item.name}`}
                          onClick={() => removeMediaItem(item.id)}
                          className="absolute top-0 right-0 h-11 w-11 flex items-start justify-end p-1 cursor-pointer"
                        >
                          <span className="h-6 w-6 rounded-full bg-black/80 text-white text-xs font-extrabold flex items-center justify-center">
                            ✕
                          </span>
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Voice note upload status */}
              {recState === "processing" && (
                <p role="status" className="text-xs font-bold">
                  Getting your voice note ready…
                </p>
              )}
              {voiceError && (
                <p role="alert" className="text-xs font-bold text-[#B91C1C]">
                  {voiceError}
                </p>
              )}
              {qrNotice && (
                <p role="status" className={`rounded-sm border px-3 py-2 text-xs font-bold ${subtleBg}`}>
                  {qrNotice}
                </p>
              )}
              {qrError && (
                <p role="alert" className="text-xs font-bold text-[#B91C1C]">
                  {qrError}
                </p>
              )}

              {/* Plain-Language Upload & Check Buttons (2-across on mobile, 3 on tablet, 5 on web) */}
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2 sm:gap-2.5">
                <button
                  type="button"
                  onClick={() => requestUploadWithConsentCheck("image")}
                  className={`min-h-[48px] py-2.5 px-3 rounded-sm border text-xs font-extrabold flex items-center justify-center gap-1.5 cursor-pointer ${subtleBg}`}
                >
                  <ImageIcon />
                  <span>Upload screenshot</span>
                </button>
                <button
                  type="button"
                  aria-expanded={showEmailGuide}
                  onClick={() => {
                    setShowQrScanner(false);
                    stopQrCamera();
                    setShowEmailGuide((v) => !v);
                  }}
                  className={`min-h-[48px] py-2.5 px-3 rounded-sm border text-xs font-extrabold flex items-center justify-center gap-1.5 cursor-pointer ${
                    showEmailGuide
                      ? "bg-[#0B6E4F] border-[#0B6E4F] text-white"
                      : subtleBg
                  }`}
                >
                  <MailIcon />
                  <span>Check an email</span>
                </button>
                <button
                  type="button"
                  disabled={!voiceEnabled || recState !== "idle"}
                  aria-disabled={!voiceEnabled || recState !== "idle"}
                  title={
                    voiceEnabled
                      ? "Upload a voice note (up to 60 seconds)"
                      : voiceOffline
                      ? "The voice server is offline right now. Please type what was said, or try again later."
                      : "Voice notes are not set up on this server yet. Please type what was said."
                  }
                  onClick={() => audioInputRef.current?.click()}
                  className={`min-h-[48px] py-2.5 px-3 rounded-sm border text-xs font-extrabold flex items-center justify-center gap-1.5 ${
                    voiceEnabled && recState === "idle" ? "cursor-pointer" : "cursor-not-allowed opacity-50"
                  } ${subtleBg}`}
                >
                  <MicIcon />
                  <span>
                    {voiceOffline
                      ? "Voice notes: offline right now"
                      : voiceEnabled === false
                      ? "Voice notes: not set up"
                      : "Upload voice note"}
                  </span>
                </button>
                <button
                  type="button"
                  aria-expanded={showQrScanner}
                  onClick={() => {
                    setShowEmailGuide(false);
                    if (showQrScanner) stopQrCamera();
                    setShowQrScanner((v) => !v);
                  }}
                  className={`min-h-[48px] py-2.5 px-3 rounded-sm border text-xs font-extrabold flex items-center justify-center gap-1.5 cursor-pointer ${
                    showQrScanner
                      ? "bg-[#0B6E4F] border-[#0B6E4F] text-white"
                      : subtleBg
                  }`}
                >
                  <QrIcon />
                  <span>Scan QR code</span>
                </button>
                <button
                  type="button"
                  onClick={handleCheckLinkButton}
                  className={`min-h-[48px] py-2.5 px-3 rounded-sm border text-xs font-extrabold flex items-center justify-center gap-1.5 cursor-pointer ${subtleBg}`}
                >
                  <LinkIcon />
                  <span>Check a link</span>
                </button>
              </div>

              {/* Client-Side QR Code Scanner (Fake POS Stickers & Quishing Links; Never Uploads Camera Frames) */}
              {showQrScanner && (
                <div className={`rounded-sm border-2 p-3.5 sm:p-4 space-y-3 ${borderStrong} ${subtleBg}`}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="space-y-0.5">
                      <p className="text-xs sm:text-sm font-extrabold">
                        {language === "Pidgin"
                          ? "Check QR code before you open am (POS sticker or email)"
                          : "Scan a QR code safely before opening it (POS stickers or emails)"}
                      </p>
                      <p className={`text-xs ${mutedText}`}>
                        {language === "Pidgin"
                          ? "Your phone dey read the QR code inside browser. The picture no dey leave your phone."
                          : "Read locally in your browser. Your camera view and QR picture are never uploaded."}
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {!qrCameraActive ? (
                        <button
                          type="button"
                          onClick={() => void startLiveQrScan()}
                          className="min-h-[40px] px-3.5 py-1.5 rounded-sm bg-[#0B6E4F] hover:bg-[#08553D] text-white text-xs font-extrabold cursor-pointer"
                        >
                          Scan with camera
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={stopQrCamera}
                          className="min-h-[40px] px-3.5 py-1.5 rounded-sm bg-[#B91C1C] text-white text-xs font-extrabold cursor-pointer"
                        >
                          Stop camera
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => qrInputRef.current?.click()}
                        className={`min-h-[40px] px-3.5 py-1.5 rounded-sm border text-xs font-extrabold cursor-pointer ${cardBg}`}
                      >
                        Choose QR photo
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          stopQrCamera();
                          setShowQrScanner(false);
                        }}
                        className={`min-h-[40px] px-3 py-1.5 rounded-sm border text-xs font-bold cursor-pointer ${cardBg}`}
                      >
                        Close
                      </button>
                    </div>
                  </div>
                  {qrCameraActive && (
                    <div className="rounded-sm overflow-hidden border-2 border-[#111D2F] bg-black max-w-sm">
                      <video
                        ref={qrVideoRef}
                        playsInline
                        muted
                        className="w-full h-56 object-cover"
                      />
                    </div>
                  )}
                </div>
              )}

              {/* Plain-Language Guide: How to Download & Upload an .eml Email File */}
              {showEmailGuide && (
                <div className={`rounded-sm border-2 p-3.5 sm:p-4 space-y-3 ${borderStrong} ${subtleBg}`}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-xs sm:text-sm font-extrabold">
                      {language === "Pidgin"
                        ? "How to save and upload email (.eml)"
                        : "How to download and upload an email (.eml)"}
                    </p>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => emlInputRef.current?.click()}
                        className="min-h-[40px] px-3.5 py-1.5 rounded-sm bg-[#0B6E4F] hover:bg-[#08553D] text-white text-xs font-extrabold cursor-pointer"
                      >
                        {language === "Pidgin" ? "Choose .eml file" : "Choose .eml file"}
                      </button>
                      <button
                        type="button"
                        onClick={() => setShowEmailGuide(false)}
                        className={`min-h-[40px] px-3 py-1.5 rounded-sm border text-xs font-bold cursor-pointer ${cardBg}`}
                      >
                        Close
                      </button>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs leading-relaxed">
                    <div className={`rounded-sm border p-2.5 space-y-1 ${cardBg}`}>
                      <p className="font-extrabold">1. Gmail (browser)</p>
                      <p className={mutedText}>
                        {language === "Pidgin"
                          ? "Open the email, tap the three dots at the top right of the message, then tap Download message (.eml). Or tap Show original, copy the text, and paste am inside the box above."
                          : "Open the email, click the three dots at the top right of the message, and click Download message (.eml). Or click Show original, copy the text, and paste it above."}
                      </p>
                    </div>
                    <div className={`rounded-sm border p-2.5 space-y-1 ${cardBg}`}>
                      <p className="font-extrabold">2. Outlook or Yahoo</p>
                      <p className={mutedText}>
                        {language === "Pidgin"
                          ? "Open the email for browser, tap More actions (...), and tap Download or Save as .eml. You fit also tap View message source and paste the text above."
                          : "Open the email in a browser, click More actions (...), and click Download or Save as .eml. You can also click View message source and paste the text above."}
                      </p>
                    </div>
                    <div className={`rounded-sm border p-2.5 space-y-1 ${cardBg}`}>
                      <p className="font-extrabold">
                        {language === "Pidgin" ? "3. On phone app" : "3. On a phone app"}
                      </p>
                      <p className={mutedText}>
                        {language === "Pidgin"
                          ? "Phone mail apps rarely save .eml files. Tap the sender name so the real email address show, take screenshot, and tap Upload screenshot instead."
                          : "Phone mail apps rarely save .eml files. Tap the sender name so the real email address shows, take a screenshot, and use Upload screenshot instead."}
                      </p>
                    </div>
                  </div>
                </div>
              )}

              {/* Calm Empty-Input Prompt */}
              {emptyPromptNotice && (
                <div
                  role="status"
                  className={`rounded-sm border px-3.5 py-2.5 text-xs font-semibold leading-snug ${subtleBg}`}
                >
                  {emptyPromptNotice}
                </div>
              )}

              {/* Primary Call-To-Action Button */}
              <button
                type="button"
                disabled={loading}
                aria-disabled={!hasReadyInput || loading}
                onClick={() => {
                  if (loading) return;
                  if (!hasReadyInput) {
                    textareaRef.current?.focus();
                    return;
                  }
                  void runAnalysis();
                }}
                className={`w-full min-h-[52px] py-3.5 px-4 rounded-sm text-sm font-extrabold uppercase tracking-wider transition-[transform,opacity] cursor-pointer bg-[#0B6E4F] hover:bg-[#08553D] text-white border-2 ${
                  cyberMode
                    ? "border-[#14B65B] shadow-[3px_3px_0px_0px_#050A12]"
                    : "border-[#111D2F] shadow-[3px_3px_0px_0px_#111D2F]"
                } active:scale-[0.99]`}
              >
                {language === "Pidgin"
                  ? `Check am now${mediaFiles.length > 1 ? ` (${mediaFiles.length} files)` : ""}`
                  : `Check now${mediaFiles.length > 1 ? ` (${mediaFiles.length} files)` : ""}`}
              </button>
            </section>

            {/* Try an Example Board */}
            <section className={`lg:col-span-5 border-2 rounded-sm overflow-hidden ${cardBg} ${boardShadow}`}>
              <div
                className={`px-4 py-3 border-b-2 ${borderStrong} ${
                  cyberMode ? "bg-[#18263C]" : "bg-[#E6ECE5]/70"
                }`}
              >
                <h2 className="kg-display text-sm sm:text-base">Try an example</h2>
              </div>
              <div
                className={`grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-1 divide-y ${
                  cyberMode ? "divide-[#33445E]" : "divide-[#CBD3C9]"
                }`}
              >
                {DEMO_SCENARIOS.map((demo) => (
                  <button
                    key={demo.title}
                    type="button"
                    onClick={() => {
                      if (demo.lang) setLanguage(demo.lang);
                      setInputText(demo.prompt);
                      void runAnalysis(demo.prompt, demo.lang);
                    }}
                    className={`w-full h-full min-h-[56px] text-left p-3.5 sm:p-4 flex items-start justify-between gap-3 transition-[transform,opacity] cursor-pointer ${
                      cyberMode ? "hover:bg-[#18263C]" : "hover:bg-[#E6ECE5]/55"
                    }`}
                  >
                    <div className="min-w-0 space-y-0.5">
                      <p className="text-xs sm:text-sm font-extrabold leading-snug">{demo.title}</p>
                      <p className={`text-xs line-clamp-2 leading-relaxed ${mutedText}`}>
                        {demo.summary}
                      </p>
                      {demo.expectedBadge && (
                        <span className="mt-1 inline-block px-2 py-0.5 rounded-sm bg-emerald-100 border border-emerald-400 text-emerald-950 text-xs font-extrabold">
                          ✓ {demo.expectedBadge}
                        </span>
                      )}
                    </div>
                    <span
                      className={`shrink-0 px-2 py-0.5 rounded-sm font-mono text-[11px] uppercase tracking-wider font-medium ${
                        cyberMode
                          ? "bg-slate-700 text-slate-200 border border-slate-600"
                          : "bg-slate-200 text-slate-800 border border-slate-300"
                      }`}
                    >
                      Example
                    </span>
                  </button>
                ))}
              </div>
            </section>
          </div>
        )}

        {/* Cloudflare Turnstile mounts here only when the server asks for a bot check (invisible unless interaction is needed) */}
        <div ref={turnstileContainerRef} className="flex justify-center empty:hidden" />

        {/* Checking State */}
        {loading && (
          <section
            role="status"
            aria-live="polite"
            className={`max-w-3xl mx-auto w-full border-2 rounded-sm p-5 sm:p-6 space-y-3 ${cardBg} ${boardShadow}`}
          >
            <p className="text-sm sm:text-base font-extrabold flex items-center gap-2.5">
              <span
                aria-hidden="true"
                className="inline-block h-3 w-3 rounded-full bg-[#14B65B] animate-ping"
              />
              <span>{loadingStage || "Checking..."}</span>
            </p>
            {preliminaryVerdict &&
              (preliminaryVerdict.verdict === "SCAM_DETECTED" ||
                preliminaryVerdict.verdict === "ACTIVE_HIJACK" ||
                preliminaryVerdict.verdict === "SUSPICIOUS") && (
                <div className="p-3.5 rounded-sm border-2 border-amber-500 bg-amber-50 text-slate-900 text-xs space-y-1">
                  <p className="kg-kicker text-[#92400E]">
                    Early warning (finishing full check...):
                  </p>
                  <p className="font-bold">{preliminaryVerdict.headline}</p>
                </div>
              )}
          </section>
        )}

        {error && (
          <div
            role="alert"
            className="max-w-3xl mx-auto w-full rounded-sm bg-red-50 border-2 border-red-500 p-3.5 text-xs font-bold text-red-900 flex items-start gap-2"
          >
            <AlertIcon className="mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        {/* ================= RESULT SCREEN: URGENT ACTION ABOVE THE FOLD! ================= */}
        {result && activeView && !loading && (
          <div className="space-y-4 sm:space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <button
                type="button"
                onClick={resetSession}
                className={`min-h-[44px] px-4 py-2 rounded-sm border-2 text-xs font-extrabold uppercase tracking-wider cursor-pointer ${cardBg}`}
              >
                Check another
              </button>
              <div className="flex flex-wrap items-center gap-2">
                {(() => {
                  const shareablePattern = detectVerifiedShareablePattern({
                    verdict: result.verdict,
                    mode: result.mode,
                    confidenceScore: result.confidence_score,
                    tacticTag: activeView.tactic_tag,
                    ussdTargets: result.extracted_iocs?.ussd_forwarding_targets,
                    hasEmailSpoofOrReplyToMismatch: Boolean(
                      result.email_forensics?.some(
                        (ef) =>
                          ef.spoofingSignals.replyToDomainMismatch ||
                          ef.authResults.dmarc === "fail"
                      )
                    ),
                    evidenceText: `${activeView.headline} ${activeView.plain_language_bullets.join(" ")}`,
                  });
                  return shareablePattern ? (
                    <button
                      type="button"
                      onClick={() => setShowShareConfirmBox((v) => !v)}
                      className={`min-h-[44px] px-3.5 py-2 rounded-sm border-2 text-xs font-extrabold cursor-pointer inline-flex items-center gap-1.5 ${
                        showShareConfirmBox
                          ? "bg-[#0B6E4F] border-[#0B6E4F] text-white"
                          : subtleBg
                      }`}
                    >
                      <ShareIcon />
                      <span>Share group safety tip</span>
                    </button>
                  ) : null;
                })()}
                <button
                  type="button"
                  onClick={downloadIncidentSummary}
                  className={`min-h-[44px] px-3.5 py-2 rounded-sm border-2 text-xs font-extrabold cursor-pointer inline-flex items-center gap-1.5 ${subtleBg}`}
                >
                  <FileTextIcon />
                  <span>Save summary (.txt)</span>
                </button>
              </div>
            </div>

            {/* Confirmation-Gated, Unbranded, Pattern-Only Group Safety Share (Zero Numbers / Zero Branding!) */}
            {showShareConfirmBox &&
              (() => {
                const shareablePattern = detectVerifiedShareablePattern({
                  verdict: result.verdict,
                  mode: result.mode,
                  confidenceScore: result.confidence_score,
                  tacticTag: activeView.tactic_tag,
                  ussdTargets: result.extracted_iocs?.ussd_forwarding_targets,
                  hasEmailSpoofOrReplyToMismatch: Boolean(
                    result.email_forensics?.some(
                      (ef) =>
                        ef.spoofingSignals.replyToDomainMismatch ||
                        ef.authResults.dmarc === "fail"
                    )
                  ),
                  evidenceText: `${activeView.headline} ${activeView.plain_language_bullets.join(" ")}`,
                });
                if (!shareablePattern) return null;
                const unbrandedText = buildUnbrandedPatternShareWarning({
                  pattern: shareablePattern,
                  language,
                });
                return (
                  <div className={`rounded-2xl border p-4 space-y-2.5 ${cardBg}`}>
                    <p className="text-xs font-extrabold">
                      {language === "Pidgin"
                        ? "Confirm before sharing to your family, church, or POS group:"
                        : "Confirm before sharing to your family, church, or estate group:"}
                    </p>
                    <p className={`text-xs ${mutedText}`}>
                      Only share if you confirmed in your official bank or messaging app that this
                      was a scam attempt. To prevent false alarms or harassment, this message is{" "}
                      <strong>unbranded</strong> and describes <strong>only the scam trick</strong>{" "}
                      (no phone numbers, account numbers, or personal details):
                    </p>
                    <p className={`text-xs p-3 rounded-xl border leading-relaxed ${subtleBg}`}>
                      {unbrandedText}
                    </p>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => void sharePatternTip(unbrandedText)}
                        className="min-h-[44px] px-3.5 py-2 rounded-xl bg-[#0B6E4F] hover:bg-[#08553D] text-white text-xs font-extrabold cursor-pointer"
                      >
                        I confirmed, share tip
                      </button>
                      <button
                        type="button"
                        onClick={() => setShowShareConfirmBox(false)}
                        className={`min-h-[44px] px-3 py-2 rounded-xl border text-xs font-bold cursor-pointer ${subtleBg}`}
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                );
              })()}

            {/* Preliminary -> Final Downgrade Notice */}
            {wasDowngradedFromPreliminary && (
              <div className="rounded-xl border border-amber-500 bg-amber-50 px-3.5 py-3 text-xs font-bold text-slate-900">
                Updated: the full check found fewer red flags. Confirm in your bank app.
              </div>
            )}

            {/* Responsive Result Grid: Stacked on mobile/tablet, 12-col split on desktop */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 lg:gap-8 items-start">
              {/* Main Result Card: Headline and Immediate Action Steps Above the Fold */}
              <article
                className={`${
                  (result.nuban_checks?.length ?? 0) > 0 ||
                  (result.link_xrays?.length ?? 0) > 0 ||
                  (result.email_forensics?.length ?? 0) > 0
                    ? "lg:col-span-7"
                    : "lg:col-span-8"
                } border-2 rounded-sm overflow-hidden ${cardBg} ${boardShadow}`}
              >
                <div className={`px-4 sm:px-6 py-3.5 ${getVerdictBannerStyle(result.verdict)}`}>
                  <p className="font-mono text-xs font-medium uppercase tracking-[0.075em]">
                    {getPlainVerdictTitle(result)}
                  </p>
                </div>

                <div className="p-4 sm:p-6 space-y-4">
                  {result.mode === "ACCOUNT_HARDENING" && (
                    <div className={`rounded-sm border-2 p-3 space-y-2 ${subtleBg}`}>
                      <p className={`kg-kicker ${mutedText}`}>
                        {language === "Pidgin"
                          ? "Pick the account wey you wan lock:"
                          : "Choose an account to secure:"}
                      </p>
                      <div className="flex flex-wrap gap-1.5 sm:gap-2">
                        {HARDENING_PLATFORM_OPTIONS.map((opt) => {
                          const activeHardeningId = activeView.tactic_tag.startsWith(
                            "Account Security Guide: "
                          )
                            ? activeView.tactic_tag.replace("Account Security Guide: ", "").trim()
                            : null;
                          const isSelected = activeHardeningId === opt.id;
                          return (
                            <button
                              key={opt.id}
                              type="button"
                              aria-pressed={isSelected}
                              onClick={() => openPlatformSecurityGuide(opt.id)}
                              className={`min-h-[40px] px-3 py-1.5 rounded-sm border-2 text-xs font-extrabold cursor-pointer transition-[transform,opacity] ${
                                isSelected
                                  ? "bg-[#0B6E4F] border-[#0B6E4F] text-white"
                                  : `${cardBg} hover:border-[#0B6E4F]`
                              }`}
                            >
                              {language === "Pidgin" ? opt.labelPidgin : opt.labelEn}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  )}

                  <h1 className="kg-display text-lg sm:text-2xl">{activeView.headline}</h1>

                  {result.voice_transcript && (
                    <div className={`rounded-sm border p-3 text-sm ${subtleBg}`}>
                      <p className="text-xs font-extrabold uppercase tracking-wide">
                        What we heard
                      </p>
                      <p lang={result.voice_transcript.language === "yo" ? "yo" : undefined} className="mt-1 font-medium">
                        {result.voice_transcript.text}
                      </p>
                      <p className="mt-1 text-xs opacity-80">
                        This was read by a computer and may have mistakes. Check it makes sense.
                      </p>
                    </div>
                  )}

                {/* Urgent ##002# Dialler Button Directly Under the Headline ONLY when ##002# is Step 1 (index 0) */}
                {result.mode !== "ACCOUNT_HARDENING" &&
                  (() => {
                    const firstCard = activeView.action_cards[0];
                    if (
                      !firstCard ||
                      firstCard.type !== "DIAL_USSD" ||
                      !ALLOWED_SAFE_USSD_PAYLOADS.has(firstCard.payload.replace(/\s+/g, ""))
                    ) {
                      return null;
                    }
                    const card = firstCard;
                    const cleanCode = card.payload.replace(/\s+/g, "");
                    const is002 = cleanCode === "##002#";
                    const step1Label = /^step\s*1\b/i.test(card.label.trim())
                      ? card.label.trim()
                      : `Step 1: ${card.label.trim()}`;
                    return (
                      <div className={`border-2 rounded-sm p-3.5 space-y-2.5 ${subtleBg}`}>
                        <a
                          href={buildSafeTelHref(cleanCode)}
                          className="min-h-[52px] flex items-center justify-between w-full p-3.5 rounded-sm font-extrabold border-2 border-[#111D2F] active:scale-[0.99] transition-[transform,opacity] bg-[#B91C1C] hover:bg-red-800 text-white"
                        >
                          <span className="text-sm pr-2">{step1Label}</span>
                          <span className="px-3 py-1.5 rounded-sm bg-black/30 font-mono text-sm shrink-0 inline-flex items-center gap-1.5">
                            <PhoneIcon />
                            <span>{cleanCode}</span>
                          </span>
                        </a>

                        {is002 && (
                          <p className="text-xs font-bold text-amber-950 bg-amber-100 border-2 border-amber-500 rounded-sm px-3 py-2 flex items-start gap-1.5">
                            <SmartphoneIcon className="mt-0.5" />
                            <span>{DUAL_SIM_CALL_FORWARDING_WARNING_BY_LANG[language]}</span>
                          </p>
                        )}

                        {is002 && (
                          <p className={`text-xs font-semibold leading-snug ${mutedText}`}>
                            {CALL_FORWARDING_SCOPE_LIMIT_BY_LANG[language]}
                          </p>
                        )}

                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <button
                            type="button"
                            onClick={() => copyUssdCode(cleanCode)}
                            className={`min-h-[44px] px-3.5 py-2 rounded-sm border-2 text-xs font-extrabold cursor-pointer ${cardBg}`}
                          >
                            {copiedUssdCode === cleanCode
                              ? `Copied ${cleanCode}`
                              : `Copy ${cleanCode}`}
                          </button>
                          <p className={`text-xs flex-1 min-w-[170px] ${mutedText}`}>
                            Or open your Phone dialler, paste{" "}
                            <code className="font-mono font-bold">{cleanCode}</code>, and press Call.
                          </p>
                        </div>
                      </div>
                    );
                  })()}

                {/* 1. WHAT TO DO: SINGLE ACTION STEP LIST */}
                <div className="space-y-2.5">
                  <h2 className={`kg-kicker ${mutedText}`}>
                    What to do
                  </h2>

                  {/* Show concise summary line ONLY on non-step-by-step message checks */}
                  {!isStepByStepMode && activeView.what_to_do_next && (
                    <div
                      className={`p-3 rounded-sm border-l-4 text-sm font-bold ${
                        result.verdict === "NO_RED_FLAGS" || result.verdict === "GUIDANCE"
                          ? `${subtleBg} border-[#111D2F]`
                          : result.verdict === "CHECK_INCOMPLETE"
                          ? "bg-amber-50 border-[#92400E] text-slate-900"
                          : "bg-red-50 border-[#B91C1C] text-slate-900"
                      }`}
                    >
                      {activeView.what_to_do_next}
                    </div>
                  )}

                  {/* Interactive Action Steps (Uniform Square Checkboxes on ACCOUNT_HARDENING; Remaining Steps Below Top Dialler) */}
                  {(() => {
                    const topUssdIdx =
                      result.mode !== "ACCOUNT_HARDENING" &&
                      activeView.action_cards[0]?.type === "DIAL_USSD" &&
                      ALLOWED_SAFE_USSD_PAYLOADS.has(
                        activeView.action_cards[0].payload.replace(/\s+/g, "")
                      )
                        ? 0
                        : -1;
                    return activeView.action_cards.map((card, idx) => {
                      if (idx === topUssdIdx) return null;

                      if (card.type === "DIAL_USSD") {
                        const cleanCode = card.payload.replace(/\s+/g, "");
                        if (!ALLOWED_SAFE_USSD_PAYLOADS.has(cleanCode)) return null;
                        const is002 = cleanCode === "##002#";
                        const displayUssdLabel =
                          idx === 0
                            ? /^step\s*1\b/i.test(card.label.trim())
                              ? card.label.trim()
                              : `Step 1: ${card.label.trim()}`
                            : card.label.trim();

                        // Calm-time ACCOUNT_HARDENING OR trailing conditional ##002# card at the end of social/cookie recovery
                        const isDone = Boolean(checkedSteps[idx]);
                        return (
                          <div
                            key={idx}
                            className={`w-full border-2 rounded-sm p-3.5 space-y-2.5 transition-[transform,opacity] ${cardBg} ${
                              isDone ? "border-[#0B6E4F] opacity-85" : ""
                            }`}
                          >
                            <button
                              type="button"
                              role="checkbox"
                              aria-checked={isDone}
                              onClick={() =>
                                setCheckedSteps((prev) => ({ ...prev, [idx]: !prev[idx] }))
                              }
                              className="w-full text-left flex items-start gap-3 cursor-pointer"
                            >
                              <span
                                aria-hidden="true"
                                className={`h-6 w-6 rounded-md border-2 font-black text-xs flex items-center justify-center shrink-0 mt-0.5 ${
                                  isDone
                                    ? "bg-[#0B6E4F] border-[#0B6E4F] text-white"
                                    : "border-slate-500 bg-transparent text-transparent"
                                }`}
                              >
                                ✓
                              </span>
                              <div className="text-xs space-y-1">
                                <p className={`font-extrabold ${isDone ? "line-through" : ""}`}>
                                  {displayUssdLabel} ({cleanCode})
                                </p>
                                {is002 && (
                                  <p className={mutedText}>
                                    {CALL_FORWARDING_SCOPE_LIMIT_BY_LANG[language]}
                                  </p>
                                )}
                              </div>
                            </button>

                            {is002 && (
                              <p className="text-xs font-semibold text-amber-950 bg-amber-100 border border-amber-400 rounded-xl px-2.5 py-1.5 flex items-start gap-1.5">
                                <SmartphoneIcon className="mt-0.5" />
                                <span>{DUAL_SIM_CALL_FORWARDING_WARNING_BY_LANG[language]}</span>
                              </p>
                            )}

                            <div className="flex flex-wrap items-center gap-2 pl-9">
                              <a
                                href={buildSafeTelHref(cleanCode)}
                                className="min-h-[44px] inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-900 text-white font-mono text-xs font-extrabold"
                              >
                                <PhoneIcon />
                                <span>Dial {cleanCode}</span>
                              </a>
                              <button
                                type="button"
                                onClick={() => copyUssdCode(cleanCode)}
                                className={`min-h-[44px] px-3 py-1.5 rounded-xl border text-xs font-extrabold cursor-pointer ${subtleBg}`}
                              >
                                {copiedUssdCode === cleanCode
                                  ? `Copied ${cleanCode}`
                                  : `Copy ${cleanCode}`}
                              </button>
                            </div>
                          </div>
                        );
                      }

                      if (card.type === "COPY_BROADCAST") {
                        return (
                          <div key={idx} className={`border rounded-2xl p-3.5 space-y-2.5 ${subtleBg}`}>
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="text-xs font-extrabold inline-flex items-center gap-1.5">
                                <FileTextIcon />
                                <span>{card.label}</span>
                              </span>
                              <button
                                type="button"
                                onClick={() => copyText(card.payload, idx)}
                                className={`min-h-[44px] px-3 py-2 rounded-xl border text-xs font-extrabold cursor-pointer ${cardBg}`}
                              >
                                {copiedIndex === idx ? "Copied" : "Copy message"}
                              </button>
                            </div>
                            <p className={`text-xs p-2.5 rounded-xl border ${cardBg}`}>
                              {card.payload}
                            </p>
                          </div>
                        );
                      }

                      if (!isStepByStepMode) {
                        const plainLabel = stripLeadingStepNumber(card.label);
                        return (
                          <div
                            key={idx}
                            className={`w-full border-2 rounded-sm p-3.5 flex items-start gap-3 ${cardBg}`}
                          >
                            <span
                              aria-hidden="true"
                              className="h-6 w-6 rounded-sm bg-[#111D2F] text-white font-mono font-medium text-xs flex items-center justify-center shrink-0 mt-0.5"
                            >
                              {idx + 1}
                            </span>
                            <div className="text-xs space-y-0.5">
                              <p className="font-extrabold">
                                Step {idx + 1}: {plainLabel}
                              </p>
                              <p className={mutedText}>{card.payload}</p>
                            </div>
                          </div>
                        );
                      }

                      const isDone = Boolean(checkedSteps[idx]);
                      return (
                        <button
                          key={idx}
                          type="button"
                          role="checkbox"
                          aria-checked={isDone}
                          onClick={() =>
                            setCheckedSteps((prev) => ({ ...prev, [idx]: !prev[idx] }))
                          }
                          className={`w-full min-h-[52px] text-left border-2 rounded-sm p-3.5 flex items-start gap-3 transition-[transform,opacity] cursor-pointer ${cardBg} ${
                            isDone ? "border-[#0B6E4F] opacity-85" : ""
                          }`}
                        >
                          <span
                            aria-hidden="true"
                            className={`h-6 w-6 rounded-md border-2 font-black text-xs flex items-center justify-center shrink-0 mt-0.5 ${
                              isDone
                                ? "bg-[#0B6E4F] border-[#0B6E4F] text-white"
                                : "border-slate-500 bg-transparent text-transparent"
                            }`}
                          >
                            ✓
                          </span>
                          <div className="text-xs space-y-0.5">
                            <p className={`font-extrabold ${isDone ? "line-through" : ""}`}>
                              {card.label}
                            </p>
                            <p className={mutedText}>{card.payload}</p>
                          </div>
                        </button>
                      );
                    });
                  })()}

                  {/* When nothing suspicious was found, fold bullets directly into "What to do" */}
                  {!isTakeoverMode &&
                    result.mode !== "ACCOUNT_HARDENING" &&
                    (result.verdict === "NO_RED_FLAGS" ||
                      result.verdict === "GUIDANCE" ||
                      result.verdict === "CHECK_INCOMPLETE") &&
                    activeView.plain_language_bullets.length > 0 && (
                      <ul className="space-y-1.5 text-sm pt-1">
                        {activeView.plain_language_bullets.map((b, idx) => (
                          <li key={idx} className="flex items-start gap-2">
                            <span aria-hidden="true" className="font-black">
                              •
                            </span>
                            <span>{stripLeadingStepNumber(b)}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                </div>

                {/* 2. Flagged Reasons (Shown ONLY when red flags were found; calm note on ACCOUNT_HARDENING) */}
                {!isTakeoverMode && activeView.plain_language_bullets.length > 0 && (
                  result.mode === "ACCOUNT_HARDENING" ? (
                    <div className={`rounded-sm border-2 p-3 text-xs leading-relaxed ${subtleBg}`}>
                      <p className="font-extrabold mb-0.5">
                        {activeView.tactic_tag === "Account Security Guide: overview" ||
                        activeView.tactic_tag === "Account Security Guide: sim_bank" ||
                        activeView.tactic_tag === "60-Second Account & SIM Hardening Shield"
                          ? "Note on SIM swaps:"
                          : "Good to know:"}
                      </p>
                      {activeView.plain_language_bullets.map((b, idx) => (
                        <p key={idx} className={mutedText}>
                          {stripLeadingStepNumber(b)}
                        </p>
                      ))}
                    </div>
                  ) : result.verdict === "SCAM_DETECTED" || result.verdict === "SUSPICIOUS" ? (
                    <div>
                      <h2 className={`text-xs font-extrabold uppercase tracking-wider mb-1.5 ${mutedText}`}>
                        Why this was flagged
                      </h2>
                      <ul className="space-y-1.5 text-sm">
                        {activeView.plain_language_bullets.map((b, idx) => (
                          <li key={idx} className="flex items-start gap-2">
                            <span aria-hidden="true" className="font-black">
                              •
                            </span>
                            <span>{stripLeadingStepNumber(b)}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null
                )}

                {result.offline_network_fallback ? (
                  <div className="rounded-sm bg-amber-50 border border-amber-500 px-3 py-2 text-xs text-slate-900">
                    <p className="font-semibold">
                      Offline check only. Your phone could not reach the server, so confirm any
                      transfer inside your official bank app.
                    </p>
                  </div>
                ) : null}

                {/* 3. Spoken Audio Bar (Starts ONLY on Final Verdict, Case-ID Bound) */}
                <div className={`flex items-center justify-between gap-3 p-2.5 rounded-sm border-2 ${subtleBg}`}>
                  <button
                    type="button"
                    onClick={() => void handlePlayTts()}
                    disabled={audioLoading}
                    className="min-h-[44px] px-3.5 py-2 rounded-sm bg-[#0B6E4F] hover:bg-[#08553D] text-white text-xs font-extrabold uppercase tracking-wider shrink-0 cursor-pointer transition-[transform,opacity]"
                  >
                    {audioLoading
                      ? "Loading voice..."
                      : audioPlaying
                      ? "Stop voice"
                      : `Listen in ${language}`}
                  </button>
                  <span className={`text-xs font-bold ${mutedText}`}>{audioProvider}</span>
                </div>

                {/* Optional Keyed-Hash Payment Indicator Reputation Report (Only on SCAM_DETECTED with valid account/phone) */}
                {result.verdict === "SCAM_DETECTED" &&
                  ((result.extracted_iocs?.bank_accounts?.length ?? 0) > 0 ||
                    (result.extracted_iocs?.phone_numbers?.length ?? 0) > 0) && (
                    <div className={`rounded-xl border p-3 text-xs space-y-2 ${subtleBg}`}>
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-bold">
                          {reputationReported
                            ? "✓ Keyed hash recorded toward multi-day community check."
                            : "Confirmed in your bank app this payment request was a scam?"}
                        </span>
                        {!reputationReported && (
                          <button
                            type="button"
                            onClick={() => void reportScamPaymentIndicators()}
                            className={`min-h-[44px] px-3 py-1.5 rounded-xl border text-xs font-extrabold cursor-pointer ${cardBg}`}
                          >
                            Flag payment details
                          </button>
                        )}
                      </div>
                      <p className={`text-xs ${mutedText}`}>
                        Stores a keyed hash only (never raw account numbers or your identity).
                        Single reports never trigger a warning until multiple distinct users report
                        across multiple days.
                      </p>
                    </div>
                  )}

                {/* 4. Feedback ("Report mistake" with explicit privacy disclosure + redaction) */}
                <div className="pt-2 border-t border-slate-300/60 space-y-2 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className={mutedText} aria-live="polite">
                      {feedbackSent
                        ? language === "Pidgin"
                          ? "Thank you. We don receive am."
                          : "Thank you. We received your feedback."
                        : feedbackError
                        ? feedbackError
                        : language === "Pidgin"
                        ? "E help you?"
                        : "Was this helpful?"}
                    </span>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={Boolean(feedbackSent)}
                        onClick={() => void submitEvalFeedback("up")}
                        className={`min-h-[44px] px-3 py-2 rounded-xl border font-bold cursor-pointer disabled:opacity-60 inline-flex items-center gap-1.5 ${subtleBg}`}
                      >
                        <ThumbUpIcon />
                        <span>Yes</span>
                      </button>
                      <button
                        type="button"
                        disabled={Boolean(feedbackSent)}
                        onClick={() => setShowMistakeNoteBox((v) => !v)}
                        className={`min-h-[44px] px-3 py-2 rounded-xl border font-bold cursor-pointer disabled:opacity-60 inline-flex items-center gap-1.5 ${subtleBg}`}
                      >
                        <ThumbDownIcon />
                        <span>Report mistake</span>
                      </button>
                    </div>
                  </div>
                  <p className={`text-xs ${mutedText}`}>
                    Reporting sends only this check&apos;s verdict (no screenshot; any note is
                    scrubbed of phone and account numbers).
                  </p>
                  {showMistakeNoteBox && !feedbackSent && (
                    <div className="flex gap-2 pt-1">
                      <input
                        type="text"
                        maxLength={240}
                        value={mistakeNote}
                        onChange={(e) => setMistakeNote(e.target.value)}
                        placeholder="Optional: what was wrong? (avoid personal details)"
                        className={`flex-1 min-h-[44px] rounded-xl border px-3 py-2 text-xs ${
                          cyberMode
                            ? "bg-slate-950 border-slate-700 text-slate-100"
                            : "bg-slate-50 border-slate-300 text-slate-900"
                        }`}
                      />
                      <button
                        type="button"
                        onClick={() => void submitEvalFeedback("down", mistakeNote)}
                        className="min-h-[44px] px-3.5 py-2 rounded-xl bg-slate-800 text-white text-xs font-extrabold cursor-pointer"
                      >
                        Submit
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </article>

            {/* Right-Hand Forensics & Follow-Up Column on Desktop (Stacked Naturally Below on Mobile/Tablet) */}
            <div
              className={`${
                (result.nuban_checks?.length ?? 0) > 0 ||
                (result.link_xrays?.length ?? 0) > 0 ||
                (result.email_forensics?.length ?? 0) > 0
                  ? "lg:col-span-5"
                  : "lg:col-span-4 lg:sticky lg:top-20"
              } space-y-4`}
            >
              {/* Phone & Account Number Check (Strict Verification Discipline + Prior-Report Status) */}
            {result.nuban_checks && result.nuban_checks.length > 0 && (
              <section className={`border-2 rounded-sm p-4 sm:p-5 space-y-3 ${cardBg} ${boardShadow}`}>
                <h2 className="kg-kicker inline-flex items-center gap-1.5">
                  <BankIcon />
                  <span>Phone &amp; Account Number Check</span>
                </h2>
                {result.nuban_checks.map((nc, idx) => {
                  const repKind = nc.itemKind ?? "bank_account";
                  const repVal = nc.reportableValue ?? nc.typedValue;
                  const repKey = `${repKind}:${repVal}`;
                  const justReportedMsg = reportedIndicatorNotes[repKey];
                  const isPhoneOnlyCard = repKind === "phone" && !nc.isGuessedFromMobile;

                  return (
                    <div key={idx} className={`p-3 rounded-xl border text-xs space-y-2.5 ${subtleBg}`}>
                      {/* 1. Primary Name-Check Guidance + Copy Number Helper (No duplicate Step 1 list!) */}
                      <div className="p-3 rounded-xl bg-amber-100 border border-amber-400 text-slate-950 space-y-2">
                        <p className="font-extrabold leading-snug">{nc.primaryInstruction}</p>
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            onClick={() => {
                              void navigator.clipboard.writeText(nc.possibleAccountNumber);
                              setCopiedAccountNum(nc.possibleAccountNumber);
                              setTimeout(() => setCopiedAccountNum(null), 2500);
                            }}
                            className="min-h-[44px] px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-xs font-extrabold cursor-pointer"
                          >
                            {copiedAccountNum === nc.possibleAccountNumber
                              ? `Copied ${nc.possibleAccountNumber}`
                              : isPhoneOnlyCard
                              ? `Copy ${nc.possibleAccountNumber}`
                              : `Copy ${nc.possibleAccountNumber} to check name in bank app`}
                          </button>
                        </div>
                      </div>

                      {/* 2. Label + Format / Check-Digit Badge */}
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <span className="font-extrabold text-sm">
                          {isPhoneOnlyCard ? "Phone number: " : "Possible account number: "}
                          <span className="font-mono">{nc.possibleAccountNumber}</span>
                        </span>
                        <span
                          className={`px-2 py-0.5 rounded font-bold ${
                            nc.verificationState === "check_digit_verified"
                              ? "bg-emerald-100 text-emerald-900"
                              : nc.verificationState === "check_digit_failed"
                              ? "bg-red-100 text-red-900"
                              : "bg-slate-200 text-slate-900"
                          }`}
                        >
                          {nc.badgeLabel}
                        </span>
                      </div>

                      {/* 3. Prior-Report Status Badge + Separate Bank Inference */}
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <span className={`text-xs font-semibold ${mutedText}`}>
                          {nc.inferredBankNote}
                        </span>
                        {nc.priorReportBadge && !isPhoneOnlyCard && (
                          <span
                            className={`px-2 py-0.5 rounded text-xs font-bold ${
                              nc.communityWarningActive
                                ? "bg-red-100 text-red-950 border border-red-300"
                                : nc.priorReportState === "pending_corroboration"
                                ? "bg-amber-100 text-amber-950 border border-amber-400"
                                : "bg-slate-200 text-slate-900"
                            }`}
                          >
                            {nc.priorReportBadge}
                          </span>
                        )}
                      </div>

                      <p className="leading-snug">{nc.numberCheckNote}</p>

                      {/* 4. Wallet Leading-Zero Pattern Shown as a Question to the User */}
                      {nc.walletQuestionPrompt && (
                        <div className={`p-2.5 rounded-lg border font-semibold leading-snug ${cardBg}`}>
                          {nc.walletQuestionPrompt}
                        </div>
                      )}

                      {/* 5. Prior Scam Report Status & Inline Report Button */}
                      <div
                        className={`p-2.5 rounded-lg space-y-2 ${
                          nc.communityWarningActive
                            ? "bg-red-100 text-red-950 border border-red-300"
                            : nc.priorReportState === "pending_corroboration" || justReportedMsg
                            ? "bg-amber-50 text-slate-900 border border-amber-400"
                            : "bg-slate-200/70 text-slate-900"
                        }`}
                      >
                        <p className="font-semibold leading-snug">
                          {justReportedMsg ?? nc.communityNote}
                        </p>
                        {!justReportedMsg &&
                          !result.case_id.startsWith("offline-") &&
                          nc.verificationState !== "check_digit_failed" && (
                            <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-slate-300/70">
                              <span className="text-xs">
                                Was <code className="font-mono font-bold">{repVal}</code> used in a
                                confirmed scam?
                              </span>
                              <button
                                type="button"
                                onClick={() =>
                                  void reportSpecificIndicator({
                                    kind: repKind,
                                    value: repVal,
                                    bankContext: nc.inferredBankFromText,
                                  })
                                }
                                className={`min-h-[38px] px-2.5 py-1 rounded-lg border text-xs font-extrabold cursor-pointer ${cardBg}`}
                              >
                                Report scam {repKind === "phone" ? "phone" : "account"}
                              </button>
                            </div>
                          )}
                      </div>
                    </div>
                  );
                })}
              </section>
            )}

            {/* Website & Vendor Check Details (Domain Age, Registrar, Country, Cert History, Regulator & Community Reports) */}
            {result.link_xrays && result.link_xrays.length > 0 && (
              <section className={`border-2 rounded-sm p-4 sm:p-5 space-y-3 ${cardBg} ${boardShadow}`}>
                <h2 className="kg-kicker inline-flex items-center gap-1.5">
                  <LinkIcon />
                  <span>Website &amp; Vendor Check</span>
                </h2>
                {result.link_xrays.map((lx, i) => {
                  const fullDisplay = lx.wasShortenedOrRedirected
                    ? `${lx.initialUrl} -> ${lx.finalUrl}`
                    : lx.finalUrl;
                  const mid = truncateUrlMiddle(fullDisplay, 54);
                  const isExpanded = Boolean(expandedLinks[i]);
                  const linkRepKey = `link:${lx.finalUrl}`;
                  const justReportedLink = reportedIndicatorNotes[linkRepKey];
                  const isOfficialMatch = Boolean(
                    lx.regulatorCheckNote && lx.regulatorCheckNote.includes("matches ")
                  );
                  return (
                    <div key={i} className={`p-3 rounded-xl border text-xs space-y-2.5 min-w-0 ${subtleBg}`}>
                      <p className="font-mono break-all [overflow-wrap:anywhere] min-w-0 leading-relaxed">
                        {isExpanded || !mid.wasTruncated ? fullDisplay : mid.truncated}
                      </p>
                      {mid.wasTruncated && (
                        <button
                          type="button"
                          onClick={() =>
                            setExpandedLinks((prev) => ({ ...prev, [i]: !prev[i] }))
                          }
                          className={`min-h-[36px] px-2.5 py-1 rounded-lg border text-xs font-extrabold cursor-pointer ${cardBg}`}
                        >
                          {isExpanded ? "Hide full link" : "Show full link"}
                        </button>
                      )}
                      <div className="flex flex-wrap gap-1.5 text-xs font-bold">
                        <span className="px-2 py-0.5 rounded bg-slate-200 text-slate-900">
                          Domain age: {lx.rdapAgeDays !== null ? `${lx.rdapAgeDays} days` : "Unknown"}
                        </span>
                        {lx.registrar && (
                          <span className="px-2 py-0.5 rounded bg-slate-200 text-slate-900">
                            Registrar: {lx.registrar}
                          </span>
                        )}
                        {lx.hostingCountry && (
                          <span className="px-2 py-0.5 rounded bg-slate-200 text-slate-900">
                            Hosting: {lx.hostingCountry}
                          </span>
                        )}
                        {typeof lx.certCount === "number" && (
                          <span className="px-2 py-0.5 rounded bg-slate-200 text-slate-900">
                            Certificates: {lx.certCount}
                            {lx.firstCertIssuedAt ? ` (first ${lx.firstCertIssuedAt})` : ""}
                            {lx.certIssuer ? `, ${lx.certIssuer}` : ""}
                          </span>
                        )}
                        {lx.communityWarningActive && (
                          <span className="px-2 py-0.5 rounded bg-red-100 text-red-950 border border-red-300">
                            {lx.communityReportCount
                              ? `Reported ${lx.communityReportCount} times`
                              : "Community warning active"}
                          </span>
                        )}
                        {lx.listedOnOpenPhish && (
                          <span className="px-2 py-0.5 rounded bg-[#B91C1C] text-white">
                            Reported phishing link
                          </span>
                        )}
                      </div>
                      {lx.regulatorCheckNote && (
                        <p className={`p-2.5 rounded-lg border font-semibold leading-snug ${cardBg}`}>
                          {lx.regulatorCheckNote}
                        </p>
                      )}
                      {!result.case_id.startsWith("offline-") && !isOfficialMatch && (
                        <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-slate-300/70">
                          <span className="text-xs">
                            {justReportedLink
                              ? justReportedLink
                              : "Was this website or link used in a scam?"}
                          </span>
                          {!justReportedLink && (
                            <button
                              type="button"
                              onClick={() =>
                                void reportSpecificIndicator({
                                  kind: "link",
                                  value: lx.finalUrl,
                                })
                              }
                              className={`min-h-[38px] px-2.5 py-1 rounded-lg border text-xs font-extrabold cursor-pointer ${cardBg}`}
                            >
                              Report suspicious link
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </section>
            )}

            {/* Email Sender Check Details (Masked Sender, Zero Personal Display Names, Reconciled Risk Badge) */}
            {result.email_forensics && result.email_forensics.length > 0 && (
              <section className={`border-2 rounded-sm p-4 sm:p-5 space-y-3 ${cardBg} ${boardShadow}`}>
                <h2 className="kg-kicker inline-flex items-center gap-1.5">
                  <MailIcon />
                  <span>Email Sender Verification</span>
                </h2>
                {result.email_forensics.map((ef, idx) => {
                  const alignedBadgeLabel =
                    result.verdict === "SCAM_DETECTED"
                      ? `${ef.riskLevel === "CRITICAL" ? "CRITICAL" : "HIGH"} RISK`
                      : result.verdict === "SUSPICIOUS"
                      ? "MEDIUM RISK"
                      : result.verdict === "CHECK_INCOMPLETE"
                      ? "NOT FULLY CHECKED"
                      : "LOW RISK";
                  const alignedBadgeTone =
                    result.verdict === "SCAM_DETECTED"
                      ? "bg-[#B91C1C] text-white"
                      : result.verdict === "SUSPICIOUS" || result.verdict === "CHECK_INCOMPLETE"
                      ? "bg-[#92400E] text-white"
                      : "bg-slate-200 text-slate-900";
                  const safeMaskedSender =
                    ef.maskedFromAddress ??
                    (ef.fromAddress
                      ? `${ef.fromAddress.slice(0, 2)}***@${ef.fromDomain ?? "unknown"}`
                      : ef.fromDomain ?? "unknown");
                  const safeMaskedReplyTo =
                    ef.maskedReplyToAddress ??
                    (ef.replyToAddress
                      ? `${ef.replyToAddress.slice(0, 2)}***@${ef.replyToAddress.split("@")[1] ?? "unknown"}`
                      : null);

                  return (
                    <div key={idx} className={`p-3 rounded-xl border text-xs space-y-2 ${subtleBg}`}>
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <span className="font-extrabold truncate">
                          {ef.subject ? `"${ef.subject}"` : ef.sourceLabel}
                        </span>
                        <span className={`px-2 py-0.5 rounded font-bold ${alignedBadgeTone}`}>
                          {alignedBadgeLabel}
                        </span>
                      </div>
                      <p className="font-mono break-all">
                        Sender address (masked): <span>{safeMaskedSender}</span>
                      </p>
                      {ef.spoofingSignals.spoofedBrandInDisplayName && (
                        <p className="font-semibold text-[#B91C1C]">
                          Impersonated brand in header:{" "}
                          <strong>{ef.spoofingSignals.spoofedBrandInDisplayName}</strong> (does not
                          match sender domain <code>{ef.fromDomain ?? "unknown"}</code>)
                        </p>
                      )}
                      {safeMaskedReplyTo && (
                        <p className="font-mono break-all font-bold text-[#B91C1C]">
                          Replies route to (masked): <span>{safeMaskedReplyTo}</span>
                        </p>
                      )}
                      {ef.checkedHeadersSummary && (
                        <p className={`text-xs leading-snug ${mutedText}`}>
                          {ef.checkedHeadersSummary}
                        </p>
                      )}
                      {ef.deceptiveLinks.length > 0 && (
                        <p className="p-2 rounded-lg bg-red-100 text-red-950 font-mono">
                          Link shows <b>{ef.deceptiveLinks[0].visibleTextDomain}</b> but actually
                          opens <b>{ef.deceptiveLinks[0].actualHrefDomain}</b>
                        </p>
                      )}
                      {ef.attachments.length > 0 && (
                        <div className="space-y-1.5 pt-1 border-t border-slate-300/60">
                          <p className="font-extrabold">
                            Attachments unpacked ({ef.attachments.length}):
                          </p>
                          {ef.attachments.map((att, aIdx) => (
                            <div
                              key={aIdx}
                              className={`p-2 rounded-lg border space-y-1 ${cardBg}`}
                            >
                              <div className="flex flex-wrap items-center justify-between gap-1 font-mono text-xs">
                                <span className="font-bold break-all">{att.fileName}</span>
                                <span>
                                  {att.contentType} • {Math.max(1, Math.round(att.sizeBytes / 1024))} KB
                                </span>
                              </div>
                              {att.sha256 && (
                                <p className={`font-mono text-xs break-all ${mutedText}`}>
                                  SHA-256: {att.sha256.slice(0, 24)}…
                                </p>
                              )}
                              {typeof att.extractedUrlsCount === "number" &&
                                att.extractedUrlsCount > 0 && (
                                  <p className="text-xs font-bold text-amber-900">
                                    Extracted {att.extractedUrlsCount} link(s) from inside attachment
                                  </p>
                                )}
                              {att.extractedTextPreview && (
                                <p className={`text-xs italic ${mutedText}`}>
                                  Text inside file: &ldquo;{att.extractedTextPreview}&rdquo;
                                </p>
                              )}
                              {att.riskReason && (
                                <p className="text-xs font-bold text-[#B91C1C] flex items-start gap-1.5">
                                  <AlertIcon className="mt-0.5" />
                                  <span>{att.riskReason}</span>
                                </p>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })}
              </section>
            )}

            {/* One-Tap Follow-Up Reply Buttons (Tailored for Email, SMS, and Takeover) */}
            <section className={`border-2 rounded-sm p-4 sm:p-5 space-y-3 ${cardBg} ${boardShadow}`}>
              <h2 className="text-xs sm:text-sm font-extrabold">
                {activeView.follow_up_question ||
                  (result.mode === "ACCOUNT_HIJACK_RESCUE"
                    ? language === "Pidgin"
                      ? "Which account get problem now?"
                      : "Which account is affected?"
                    : result.mode === "ACCOUNT_HARDENING"
                    ? language === "Pidgin"
                      ? "Which app you wan check next?"
                      : "Which app would you like to secure next?"
                    : language === "Pidgin"
                    ? "You don click any link, dial any code or share PIN or OTP?"
                    : "Did you click a link, dial a code or share a PIN or OTP?")}
              </h2>

              <div className="flex flex-wrap gap-2">
                {getMatchedFollowUpChoices(
                  activeView.follow_up_question,
                  result.mode,
                  language,
                  Boolean(result.email_forensics && result.email_forensics.length > 0),
                  rememberedPlatform ?? extractPlatformContext(result.impersonated_brand)
                ).map((chip) => (
                  <button
                    key={chip.label}
                    type="button"
                    onClick={() =>
                      void runAnalysis(
                        withPlatformContext(
                          chip.prompt,
                          rememberedPlatform ?? extractPlatformContext(result.impersonated_brand)
                        )
                      )
                    }
                    className={`min-h-[44px] px-3.5 py-2 rounded-sm border-2 text-xs font-extrabold cursor-pointer hover:border-[#0B6E4F] ${subtleBg}`}
                  >
                    {chip.label}
                  </button>
                ))}
                <button
                  type="button"
                  onClick={() => setShowFreeTextReply((v) => !v)}
                  className={`min-h-[44px] px-3 py-2 rounded-sm border-2 text-xs font-semibold underline cursor-pointer ${cardBg}`}
                >
                  {showFreeTextReply ? "Hide text box" : "Type something else"}
                </button>
              </div>

              {showFreeTextReply && (
                <div className="flex gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => requestUploadWithConsentCheck("image")}
                    aria-label="Upload another screenshot"
                    className={`min-h-[44px] min-w-[44px] px-3 py-2 rounded-xl border text-xs font-extrabold shrink-0 cursor-pointer flex items-center justify-center ${subtleBg}`}
                  >
                    <ImageIcon />
                  </button>
                  <input
                    id="koboguard-followup-input"
                    type="text"
                    value={followUpText}
                    onChange={(e) => setFollowUpText(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && (followUpText.trim() || mediaFiles.length > 0)) {
                        e.preventDefault();
                        void runAnalysis(followUpText);
                      }
                    }}
                    placeholder="Type a question..."
                    className={`flex-1 min-h-[44px] rounded-xl border px-3 py-2 text-xs ${
                      cyberMode
                        ? "bg-slate-950 border-slate-700 text-slate-100"
                        : "bg-slate-50 border-slate-300 text-slate-900"
                    }`}
                  />
                  <button
                    type="button"
                    disabled={!followUpText.trim() && mediaFiles.length === 0}
                    onClick={() => void runAnalysis(followUpText)}
                    className="min-h-[44px] px-4 py-2 rounded-xl bg-[#0B6E4F] disabled:bg-slate-300 disabled:text-slate-700 text-white text-xs font-extrabold shrink-0 cursor-pointer"
                  >
                    Send
                  </button>
                </div>
              )}
            </section>
            </div>
            </div>
          </div>
        )}
      </main>

      {/* Clean Full-Bleed Responsive Footer */}
      <footer
        className={`w-full border-t-2 ${
          cyberMode ? "border-[#33445E] bg-[#0B1320]" : "border-[#CBD3C9] bg-[#F5F3EA]"
        } text-xs ${mutedText}`}
      >
        <div className="w-full max-w-[1360px] mx-auto px-4 sm:px-8 lg:px-12 py-5 space-y-2">
          {homeScreenHint && (
            <p
              role="status"
              className={`rounded-sm border px-3 py-2 text-xs font-semibold ${subtleBg}`}
            >
              {homeScreenHint}
            </p>
          )}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono text-[11px] uppercase tracking-wider font-medium block">
              KòbòGuard
            </span>
            <div className="flex flex-wrap items-center gap-3 sm:gap-4">
              <button
                type="button"
                onClick={async () => {
                  const outcome = await triggerSaveToHomeScreen();
                  if (outcome === "accepted") {
                    setHomeScreenHint("Saved to your home screen.");
                  } else if (outcome === "already_installed") {
                    setHomeScreenHint("Already saved to your home screen.");
                  } else if (outcome === "manual_instructions") {
                    setHomeScreenHint("Tap Share, then Add to Home Screen.");
                  } else {
                    setHomeScreenHint(null);
                  }
                }}
                className="min-h-[44px] px-1 inline-flex items-center justify-center underline font-semibold cursor-pointer"
              >
                Save to home screen
              </button>
              {ORANFE_URL && (
                <a
                  href={ORANFE_URL}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="min-h-[44px] px-1 inline-flex items-center justify-center underline font-semibold"
                >
                  Check if your email or password leaked (Oranfe)
                </a>
              )}
              <Link
                href="/privacy"
                className="min-h-[44px] min-w-[44px] px-1 inline-flex items-center justify-center underline font-semibold"
              >
                Privacy
              </Link>
              <Link
                href="/terms"
                className="min-h-[44px] min-w-[44px] px-1 inline-flex items-center justify-center underline font-semibold"
              >
                Terms
              </Link>
            </div>
          </div>
        </div>
      </footer>
    </div>
  );
}

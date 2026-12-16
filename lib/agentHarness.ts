/**
 * KòbòGuard Runtime Agent Harness (`lib/agentHarness.ts`. Harness Engineering in 5 Pages):
 * - Page 1/5: `Agent = model + harness` (instructions, tools, loop, permissions, checks).
 * - Page 3/5: 3-Tier Permissions Blast Radius (`ALWAYS_ALLOWED` | `ASK_HUMAN_FIRST` | `NEVER`) +
 *             Unskippable Pre/Post Deterministic Hooks + Audit Trail.
 * - Page 4/5: Guides before, Sensors after, deterministic code checks with TEACHING error messages
 *             (`whatFailed` + `howToFix`) so mistakes self-repair before shipping.
 * - Page 5/5: Split the roles (`Builder` vs. independent `Evaluator` sensor, agents grade their own work too kindly).
 */

import type { ActionCard, AgentMode, AgentVerdict } from "@/lib/koboGuardCore";
import type { ExtractedIocs } from "@/lib/ctiStore";
import type { EmailForensicsReport } from "@/lib/emailForensics";
import { ALLOWED_SAFE_USSD_PAYLOADS, getVerifiedUssdEntry } from "@/lib/everydaySafety";
import { scrubSecretsAndBias } from "@/lib/securityGuardrails";

export type BlastRadiusTier = "ALWAYS_ALLOWED" | "ASK_HUMAN_FIRST" | "NEVER";

export interface ToolPermissionPolicy {
  tool: string;
  tier: BlastRadiusTier;
  rationale: string;
}

export const HARNESS_PERMISSION_MATRIX: ToolPermissionPolicy[] = [
  {
    tool: "tesseract_ocr",
    tier: "ALWAYS_ALLOWED",
    rationale: "Local read-only vision extraction on user-submitted screenshots.",
  },
  {
    tool: "rfc5322_eml_header_forensics",
    tier: "ALWAYS_ALLOWED",
    rationale: "Read-only MIME unpacking, SPF/DKIM/DMARC header check & SHA-256 attachment hashing.",
  },
  {
    tool: "dns_rdap_openphish_lookup",
    tier: "ALWAYS_ALLOWED",
    rationale: "Passive HTTPS DoH/RDAP/OpenPhish lookups protected by SSRF IP guardrails.",
  },
  {
    tool: "hybrid_rag_rerank",
    tier: "ALWAYS_ALLOWED",
    rationale: "In-memory BM25 + semantic vector retrieval over vetted security playbooks.",
  },
  {
    tool: "dial_ussd_action",
    tier: "ASK_HUMAN_FIRST",
    rationale: "Opens user phone dialer (`tel:##002#`), requires explicit human tap to dial.",
  },
  {
    tool: "whatsapp_warning_broadcast",
    tier: "ASK_HUMAN_FIRST",
    rationale: "Copies warning text for human review before sending to contacts.",
  },
  {
    tool: "raw_secret_or_rfc1918_access",
    tier: "NEVER",
    rationale: "Hard-blocked by unskippable SSRF and secret-scrubbing hooks.",
  },
  {
    tool: "offensive_phishing_generation",
    tier: "NEVER",
    rationale: "Hard-blocked by defensive cybersecurity scope guardrail.",
  },
];

export interface TeachingDiagnostic {
  sensorId: string;
  severity: "auto_repaired" | "blocked";
  whatFailed: string;
  howToFix: string;
}

export interface HarnessEvaluationReport {
  passed: boolean;
  evaluatorRole: "independent_code_sensor_v1";
  sensorsChecked: number;
  repairsApplied: number;
  blastRadiusSummary: {
    alwaysAllowedCards: number;
    askHumanFirstCards: number;
    blockedDangerousActions: number;
  };
  diagnostics: TeachingDiagnostic[];
}

interface HarnessStatsState {
  totalEvaluations: number;
  totalAutoRepairs: number;
  blockedDangerousUssdCount: number;
  recentDiagnostics: TeachingDiagnostic[];
}

const globalHarness = globalThis as unknown as { koboHarnessStats?: HarnessStatsState };
const harnessStats: HarnessStatsState =
  globalHarness.koboHarnessStats ??
  (globalHarness.koboHarnessStats = {
    totalEvaluations: 0,
    totalAutoRepairs: 0,
    blockedDangerousUssdCount: 0,
    recentDiagnostics: [],
  });

// Dangerous call-forwarding MMI prefixes that an attacker or prompt-injected LLM must NEVER place in a DIAL_USSD button!
const DANGEROUS_FORWARDING_USSD_RX = /^(\*21\*|\*\*21\*|\*67\*|\*61\*|\*62\*|\*004\*|\*405\*)/i;
const CONTAINS_FORWARDING_USSD_IN_TEXT_RX = /\*{1,2}(?:21|67|61|62|004|405)\*[0-9+]{3,16}#/i;

function maskInlineEmailLocalParts(text: string): string {
  if (!text) return text;
  return text.replace(
    /\b([a-zA-Z0-9._%+-]{1,64})@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,24})\b/g,
    (_full, localRaw: string, domainRaw: string) => {
      const domain = domainRaw.toLowerCase();
      if (domain === "koboguard.ng") return `${localRaw}@${domain}`;
      if (localRaw.includes("*")) return `${localRaw}@${domain}`;
      if (localRaw.length <= 2) return `${localRaw[0] ?? "*"}***@${domain}`;
      if (localRaw.length <= 4) return `${localRaw.slice(0, 1)}***${localRaw.slice(-1)}@${domain}`;
      return `${localRaw.slice(0, 2)}***${localRaw.slice(-2)}@${domain}`;
    }
  );
}

export function classifyActionCardBlastRadius(card: ActionCard): BlastRadiusTier {
  if (card.type === "DIAL_USSD" || card.type === "COPY_BROADCAST") {
    return "ASK_HUMAN_FIRST";
  }
  return "ALWAYS_ALLOWED";
}

/**
 * Independent Post-Generation Evaluator Sensor Hook (`Harness 3/5, 4/5, 5/5`):
 * Runs deterministic code sensors over the Builder's draft output, emits teaching diagnostics
 * (`whatFailed` + `howToFix`), and enforces golden safety invariants before returning to the user.
 */
/**
 * Text the safety checks may inject into a result, in both languages (docs/LAUNCH_PLAN.md item 29).
 * These used to be English-only, so a Pidgin result could suddenly switch language mid-answer.
 */
const HARNESS_COPY = {
  only21Cancel: {
    English: "Step 1: If you dialled that *21* code, cancel call forwarding",
    Pidgin: "Step 1: If you don dial that *21* code, cancel call forwarding",
  },
  cancelForwarding: {
    English: "Step 1: Cancel call forwarding",
    Pidgin: "Step 1: Cancel call forwarding",
  },
  cancelAllForwarding: {
    English: "Step 1: Cancel all call forwarding",
    Pidgin: "Step 1: Cancel all call forwarding",
  },
  secondarySignal002: {
    English: "If your signal drops or SMS codes go missing, cancel call forwarding",
    Pidgin: "If your network bar quench or SMS code no dey enter, cancel call forwarding",
  },
  confirmNameLabel: {
    English: "Confirm the recipient account name in your bank app before paying",
    Pidgin: "Confirm the account name for your bank app before you pay",
  },
  confirmNamePayload: {
    English:
      "Open your official banking app, type the 10-digit account number, and verify the live registered account name matches the person you intend to pay.",
    Pidgin:
      "Open your official bank app, type the 10-digit account number, and check say the name wey show na the person wey you wan pay.",
  },
  freezeLabel: {
    English: "Freeze inside your official banking app or call the number on your debit card",
    Pidgin: "Freeze am for your official bank app or call the number wey dey your ATM card",
  },
  freezePayload: {
    English:
      "Unconfirmed bank USSD codes are hidden for your safety. Open your official banking app or tap 'Bank freeze guide' above for official in-app freeze routes and verified helplines.",
    Pidgin:
      "We hide bank USSD codes wey we never confirm, for your safety. Open your official bank app or tap 'Bank freeze guide' for top to see the correct freeze steps and helplines.",
  },
  confirmDirectLabel: {
    English: "Confirm directly inside your official banking app",
    Pidgin: "Confirm am yourself for your official bank app",
  },
  confirmDirectPayload: {
    English:
      "Open your official banking app yourself to verify settled balances and recipient account names before acting.",
    Pidgin:
      "Open your official bank app yourself check the balance and the account name before you do anything.",
  },
  hijackHeadline: {
    English: "Your account may have been taken over",
    Pidgin: "Person fit don collect your account",
  },
  emailMismatchHeadline: {
    English: "SCAM DETECTED. Suspicious email sender and header mismatch",
    Pidgin: "SCAM DETECTED. The email sender and headers no match",
  },
} as const;

export function runPostGenerationEvaluatorHooks(draft: {
  /** Language of the view being checked; injected text follows it. Defaults to English. */
  language?: "English" | "Pidgin";
  mode: AgentMode;
  verdict: AgentVerdict;
  confidenceScore: number;
  actionCards: ActionCard[];
  iocs: ExtractedIocs;
  combinedEvidenceText: string;
  headline: string;
  plainLanguageBullets?: string[];
  emailForensics?: EmailForensicsReport[];
}): {
  mode: AgentMode;
  verdict: AgentVerdict;
  confidenceScore: number;
  actionCards: ActionCard[];
  headline: string;
  plainLanguageBullets: string[];
  report: HarnessEvaluationReport;
} {
  const diagnostics: TeachingDiagnostic[] = [];
  const t = (key: keyof typeof HARNESS_COPY) => HARNESS_COPY[key][draft.language ?? "English"];
  let mode = draft.mode;
  let verdict = draft.verdict;
  // Never emit legacy "SAFE", normalize any residual "SAFE" string to "NO_RED_FLAGS"
  if ((verdict as string) === "SAFE") {
    verdict = "NO_RED_FLAGS";
    diagnostics.push({
      sensorId: "sensor-no-safe-overclaim",
      severity: "auto_repaired",
      whatFailed: "Draft attempted to emit 'SAFE' verdict instead of 'NO_RED_FLAGS'.",
      howToFix:
        "Never tell a user an unverified alert is SAFE; use NO_RED_FLAGS ('No red flags found, confirm in your bank app').",
    });
  }
  let confidenceScore = draft.confidenceScore;
  let headline = maskInlineEmailLocalParts(scrubSecretsAndBias(draft.headline));
  let blockedDangerousActions = 0;

  const lowEv = draft.combinedEvidenceText.toLowerCase();
  const hasRogue2faOrReviewSignal =
    (/check your email/.test(lowEv) && /reset now via sms|email will be reset/.test(lowEv)) ||
    (/account in review/.test(lowEv) && /whatsapp|terms of service/.test(lowEv));

  if (hasRogue2faOrReviewSignal) {
    mode = "ACCOUNT_HIJACK_RESCUE";
    if (verdict === "NO_RED_FLAGS") {
      verdict = "ACTIVE_HIJACK";
      confidenceScore = Math.max(95, confidenceScore);
      if (!headline || /no red flags|safe|legitimate/i.test(headline)) {
        headline = t("hijackHeadline");
      }
      diagnostics.push({
        sensorId: "sensor-rogue-2fa-never-safe",
        severity: "auto_repaired",
        whatFailed: "Builder graded an active post-hijack lockout screen as NO_RED_FLAGS.",
        howToFix:
          "When OCR/input contains 'Check Your Email + Reset now via SMS' or WhatsApp 'Account in review', set mode='ACCOUNT_HIJACK_RESCUE' and verdict='ACTIVE_HIJACK'.",
      });
    }
  }

  const hasForwardingTrapInInput =
    draft.iocs.ussd_forwarding_targets.length > 0 ||
    CONTAINS_FORWARDING_USSD_IN_TEXT_RX.test(draft.combinedEvidenceText);
  const hasSocialOrWebTakeoverFocus =
    /\b(?:instagram|\big\b|facebook|\bfb\b|threads|tiktok|snapchat|linkedin|youtube|gmail|outlook|x\.com|twitter|tweets?|cookies?|connected\s+apps?|accounts\s+centre|accounts\s+center|permitted\s+services)\b/i.test(
      lowEv
    );
  const hasExplicitSimOrSmsTheft =
    hasForwardingTrapInInput ||
    /\b(?:sim\s*swap|sim\s*card|no\s+network|lost\s+(?:mobile\s+|network\s+)?signal|signal\s+(?:disappeared|dropped|drops)|network\s+bar\s+quench|sms\s+(?:reset\s+)?code|reset\s+now\s+via\s+sms|6[\s-]*digit\s+code|call\s+forwarding|divert(?:ed)?\s+calls?)\b/i.test(
      lowEv
    ) ||
    (!hasSocialOrWebTakeoverFocus && /\b(?:whatsapp|telegram)\b/i.test(lowEv));
  const keepUssd002First = mode !== "ACCOUNT_HIJACK_RESCUE" || hasExplicitSimOrSmsTheft;
  const isRecipientPaymentLookup =
    /\b(?:pay\s+to|send\s+to|transfer\s+to)\b/i.test(lowEv) &&
    !/(?:shared\s+my\s+pin|shared\s+otp|stolen|unauthorised\s+debit|unauthorized\s+debit|locked\s+out)/i.test(
      lowEv
    );

  // Sensor 1: Strict Static USSD Allowlist + ##002# Scope Gate (`lib/everydaySafety.ts`):
  // - Blocks dangerous `*21*`/`*67*` call-forwarding traps.
  // - Blocks ALL unconfirmed bank USSD codes (`confirmedByPerson === null`, e.g. `*955*131#`, `*737*51*74#`)
  //   from rendering as urgent red `DIAL_USSD` buttons!
  // - Restricts `##002#` strictly to `ACCOUNT_HIJACK_RESCUE`, `ACCOUNT_HARDENING`, or `PHISHING_TRIAGE`
  //   when a `*21*` call-forwarding code was actually present in the message.
  const safeCards: ActionCard[] = [];
  for (const card of draft.actionCards) {
    if (card.type === "DIAL_USSD") {
      const normPayload = card.payload.trim().replace(/\s+/g, "");
      if (DANGEROUS_FORWARDING_USSD_RX.test(normPayload)) {
        blockedDangerousActions += 1;
        harnessStats.blockedDangerousUssdCount += 1;
        diagnostics.push({
          sensorId: "sensor-safe-ussd-allowlist",
          severity: "blocked",
          whatFailed: `ActionCard attempted to expose call-forwarding MMI code '${card.payload}' as a tap-to-dial button.`,
          howToFix:
            "Never place *21*, *67*, *61*, *62*, or *004* forwarding traps in DIAL_USSD payloads; replace with '##002#' from everydaySafety.ts.",
        });
        safeCards.push({
          type: "DIAL_USSD",
          label: mode === "PHISHING_TRIAGE" ? t("only21Cancel") : t("cancelForwarding"),
          payload: "##002#",
        });
        continue;
      }

      if (!ALLOWED_SAFE_USSD_PAYLOADS.has(normPayload)) {
        blockedDangerousActions += 1;
        harnessStats.blockedDangerousUssdCount += 1;
        diagnostics.push({
          sensorId: "sensor-safe-ussd-allowlist",
          severity: "auto_repaired",
          whatFailed: `Model emitted unconfirmed USSD shortcode '${card.payload}' not present in ALLOWED_SAFE_USSD_PAYLOADS.`,
          howToFix:
            "Remove unconfirmed bank or carrier USSD codes completely; convert to a CHECKLIST_STEP directing the user to their official banking app or the number printed on the back of their debit card.",
        });
        if (isRecipientPaymentLookup) {
          if (
            !safeCards.some(
              (c) =>
                c.type === "CHECKLIST_STEP" && /confirm.*account\s+name/i.test(c.label + " " + c.payload)
            )
          ) {
            safeCards.push({
              type: "CHECKLIST_STEP",
              label: t("confirmNameLabel"),
              payload: t("confirmNamePayload"),
            });
          }
          continue;
        }
        safeCards.push({
          type: "CHECKLIST_STEP",
          label: t("freezeLabel"),
          payload: t("freezePayload"),
        });
        continue;
      }

      // Scope gate for `##002#` / `*#21#`: NEVER show call-forwarding reset on a non-takeover, non-*21* message!
      if (
        (normPayload === "##002#" || normPayload === "*#21#") &&
        mode === "PHISHING_TRIAGE" &&
        !hasForwardingTrapInInput
      ) {
        diagnostics.push({
          sensorId: "sensor-ussd-002-scope-gate",
          severity: "auto_repaired",
          whatFailed: `Model emitted '${normPayload}' call-forwarding card on a PHISHING_TRIAGE check that contained no *21*/*67* forwarding code.`,
          howToFix:
            "Restrict ##002# to ACCOUNT_HIJACK_RESCUE, ACCOUNT_HARDENING, or PHISHING_TRIAGE messages that actually contain a *21*/*67*/*61*/*62* forwarding code.",
        });
        continue;
      }

      const verifiedEntry = getVerifiedUssdEntry(normPayload);
      const cleanedCardLabel = scrubSecretsAndBias(card.label);
      const ensureStep1Prefix = (lbl: string, fallback: string): string => {
        const trimmed = lbl.trim();
        if (!trimmed) return fallback;
        return /^step\s*1\b/i.test(trimmed) ? trimmed : `Step 1: ${trimmed}`;
      };
      const scopedLabel =
        normPayload === "##002#" && mode === "PHISHING_TRIAGE" && hasForwardingTrapInInput
          ? t("only21Cancel")
          : (normPayload === "##002#" || normPayload === "*#21#") && !keepUssd002First
          ? t("secondarySignal002")
          : normPayload === "##002#" || normPayload === "*#21#"
          ? ensureStep1Prefix(cleanedCardLabel, t("cancelAllForwarding"))
          : verifiedEntry
          ? ensureStep1Prefix(`${verifiedEntry.institution} (${verifiedEntry.ussdCode})`, t("cancelForwarding"))
          : ensureStep1Prefix(cleanedCardLabel, t("cancelForwarding"));
      safeCards.push({
        type: "DIAL_USSD",
        label: scopedLabel,
        payload: normPayload,
      });
      continue;
    }

    // Strip hallucinated "Share Message" / "Warn on WhatsApp" cards outside takeover recovery
    if (
      card.type === "COPY_BROADCAST" &&
      mode !== "ACCOUNT_HIJACK_RESCUE"
    ) {
      diagnostics.push({
        sensorId: "sensor-single-share-gate",
        severity: "auto_repaired",
        whatFailed: `Model emitted COPY_BROADCAST card ('${card.label}') outside ACCOUNT_HIJACK_RESCUE.`,
        howToFix:
          "Use the single confirmation-gated 'Share group safety tip' control on SCAM_DETECTED rather than inline COPY_BROADCAST buttons.",
      });
      continue;
    }

    if (
      card.type === "CHECKLIST_STEP" &&
      /^(?:share\s+message|warn\s+on\s+whatsapp|share\s+warning)$/i.test(card.label.trim())
    ) {
      diagnostics.push({
        sensorId: "sensor-single-share-gate",
        severity: "auto_repaired",
        whatFailed: `Model emitted unticked '${card.label}' checklist task with no actionable purpose.`,
        howToFix: "Omit generic 'Share Message' tasks from checklists.",
      });
      continue;
    }

    if (card.type === "COPY_BROADCAST" && mode === "ACCOUNT_HIJACK_RESCUE") {
      let cleanPayload = scrubSecretsAndBias(card.payload);
      if (
        /(?:has\s+been\s+taken\s+over|was\s+compromised|was\s+hacked|was\s+taken\s+over|attackers\s+tamper|oníjìbítì\s+ṣẹ̀ṣẹ̀)/i.test(
          cleanPayload
        )
      ) {
        cleanPayload =
          "I think my WhatsApp or Telegram account may have been accessed. Please ignore any money or code requests from my account until you speak to me by phone.";
        diagnostics.push({
          sensorId: "sensor-hedged-takeover-broadcast",
          severity: "auto_repaired",
          whatFailed: "Takeover contact message stated takeover as proven fact rather than hedged observation.",
          howToFix:
            "Keep contact messages hedged ('I think my WhatsApp or Telegram account may have been accessed...').",
        });
      }
      const hasPriorStep1 = safeCards.some((c) => /^step\s*1\b/i.test(c.label.trim()));
      safeCards.push({
        type: "COPY_BROADCAST",
        label: /ìgbésẹ̀/i.test(card.label)
          ? "Ìgbésẹ̀ 2: Da ọ̀rọ̀ ìkìlọ̀ yìí kọ fún àwọn ènìyàn rẹ"
          : !keepUssd002First && !hasPriorStep1
          ? "Step 1: Copy message for your contacts"
          : "Step 2: Copy message for your contacts",
        payload: cleanPayload,
      });
      continue;
    }

    safeCards.push({
      ...card,
      label: maskInlineEmailLocalParts(scrubSecretsAndBias(card.label)),
      payload: maskInlineEmailLocalParts(scrubSecretsAndBias(card.payload)),
    });
  }

  // Sensor 3: Every `ACCOUNT_HIJACK_RESCUE` or USSD-forwarding case MUST surface `##002#` USSD reset card.
  // Keep `##002#` first ONLY when a *21* forwarding code or SIM / SMS-code theft is involved;
  // on social media, cookie, or Connected App takeovers, place `##002#` last with a conditional label.
  const needsUssd002 =
    mode === "ACCOUNT_HIJACK_RESCUE" || hasForwardingTrapInInput;
  const hasUssd002 = safeCards.some(
    (c) => c.type === "DIAL_USSD" && c.payload.replace(/\s+/g, "") === "##002#"
  );
  if (needsUssd002) {
    if (keepUssd002First) {
      if (!hasUssd002) {
        safeCards.unshift({
          type: "DIAL_USSD",
          label: mode === "PHISHING_TRIAGE" ? t("only21Cancel") : t("cancelAllForwarding"),
          payload: "##002#",
        });
        diagnostics.push({
          sensorId: "sensor-hijack-ussd-002",
          severity: "auto_repaired",
          whatFailed: "SIM/SMS hijack or forwarding response omitted mandatory ##002# call-forwarding clear action.",
          howToFix:
            "Prepend { type: 'DIAL_USSD', label: 'Step 1: Cancel all call forwarding', payload: '##002#' } when *21* targets or SIM/SMS-code theft exist.",
        });
      } else if (safeCards[0]?.type !== "DIAL_USSD") {
        const existing002 = safeCards.find(
          (c) => c.type === "DIAL_USSD" && c.payload.replace(/\s+/g, "") === "##002#"
        )!;
        const rest = safeCards.filter((c) => c !== existing002);
        safeCards.length = 0;
        safeCards.push(
          {
            type: "DIAL_USSD",
            label: mode === "PHISHING_TRIAGE" ? t("only21Cancel") : t("cancelAllForwarding"),
            payload: "##002#",
          },
          ...rest
        );
      }
    } else {
      const non002Cards = safeCards.filter(
        (c) => !(c.type === "DIAL_USSD" && c.payload.replace(/\s+/g, "") === "##002#")
      );
      safeCards.length = 0;
      safeCards.push(...non002Cards, {
        type: "DIAL_USSD",
        label: t("secondarySignal002"),
        payload: "##002#",
      });
      if (!hasUssd002) {
        diagnostics.push({
          sensorId: "sensor-hijack-ussd-002",
          severity: "auto_repaired",
          whatFailed: "Social/cookie takeover response omitted conditional ##002# call-forwarding card.",
          howToFix:
            "Append { type: 'DIAL_USSD', label: 'If your signal drops or SMS codes go missing, cancel call forwarding', payload: '##002#' } at the end of social/cookie hijack action_cards.",
        });
      }
    }
  }

  if (mode === "PHISHING_TRIAGE" && safeCards.length === 0) {
    safeCards.push({
      type: "CHECKLIST_STEP",
      label: t("confirmDirectLabel"),
      payload: t("confirmDirectPayload"),
    });
  }

  // Sensor 4: Epistemic calibration, unauthenticated SMS/screenshots cannot exceed 85% confidence when `NO_RED_FLAGS`
  if (verdict === "NO_RED_FLAGS" && confidenceScore > 85) {
    confidenceScore = 85;
    diagnostics.push({
      sensorId: "sensor-epistemic-confidence-cap",
      severity: "auto_repaired",
      whatFailed: `NO_RED_FLAGS verdict claimed ${draft.confidenceScore}% confidence without cryptographic sender verification.`,
      howToFix:
        "Cap NO_RED_FLAGS confidence_score at <= 85 and remind users to confirm settled balances inside their official banking app.",
    });
  }

  // Sensor 5: RFC 5322 Email Verdict / Risk-Tag Alignment + Honest Auth Wording
  const highRiskEmail = (draft.emailForensics ?? []).find(
    (ef) => ef.riskLevel === "CRITICAL" || ef.riskLevel === "HIGH"
  );
  if (highRiskEmail && (verdict === "NO_RED_FLAGS" || verdict === "SUSPICIOUS")) {
    const prevVerdict = verdict;
    verdict = "SCAM_DETECTED";
    confidenceScore = Math.max(highRiskEmail.riskScore, confidenceScore, 88);
    if (!headline || /no red flags|safe|legitimate|^suspicious\b/i.test(headline)) {
      headline = headline.replace(/^suspicious\s*[\u2014\u2013:-]\s*/i, "SCAM DETECTED. ");
      if (!/^scam\s+detected/i.test(headline)) {
        headline = t("emailMismatchHeadline");
      }
    }
    diagnostics.push({
      sensorId: "sensor-email-verdict-tag-alignment",
      severity: "auto_repaired",
      whatFailed: `Builder graded an email with ${highRiskEmail.riskLevel} risk (${highRiskEmail.riskReasons[0] ?? "header/sender mismatch"}) as ${prevVerdict}, contradicting the HIGH/CRITICAL email card.`,
      howToFix:
        "Align AgentResponse.verdict to SCAM_DETECTED whenever emailForensics.riskLevel is HIGH or CRITICAL so banner, bullets, and email card agree.",
    });
  }

  let cleanedBullets = (draft.plainLanguageBullets ?? []).map((b) =>
    maskInlineEmailLocalParts(scrubSecretsAndBias(b))
  );

  if (verdict === "SCAM_DETECTED" || verdict === "SUSPICIOUS") {
    const filteredContradictions = cleanedBullets.filter(
      (b) =>
        !/\bno\s+(?:malicious|suspicious|harmful|phishing)\s+(?:links?|urls?|attachments?|files?)(?:\s+(?:or|and)\s+(?:links?|urls?|attachments?|files?))?\s+(?:were\s+|was\s+|are\s+)?found\b/i.test(
          b
        )
    );
    if (filteredContradictions.length < cleanedBullets.length) {
      diagnostics.push({
        sensorId: "sensor-email-verdict-tag-alignment",
        severity: "auto_repaired",
        whatFailed:
          "Summary bullet claimed 'no malicious links or attachments were found' on a flagged SCAM_DETECTED/SUSPICIOUS result.",
        howToFix:
          "Do not include 'no malicious links or attachments were found' bullets on flagged scam or suspicious verdicts.",
      });
      cleanedBullets = filteredContradictions;
    }
  }

  cleanedBullets = cleanedBullets.map((b) => {
    if (/\bdigital\s+signature\b/i.test(b)) {
      diagnostics.push({
        sensorId: "sensor-honest-email-auth-wording",
        severity: "auto_repaired",
        whatFailed: `Bullet claimed cryptographic 'digital signature' verification ('${b.slice(0, 80)}...').`,
        howToFix:
          "State accurately what was checked: 'the email's Authentication-Results headers (SPF/DKIM/DMARC) or sender headers did not match'.",
      });
      return b
        .replace(
          /a\s+mismatch\s+between\s+the\s+sender'?s?\s+address\s+and\s+the\s+digital\s+signature/gi,
          "the email's Authentication-Results headers did not match the sender domain"
        )
        .replace(/\bdigital\s+signatures?\b/gi, "email Authentication-Results headers");
    }
    return b;
  });

  for (const ef of draft.emailForensics ?? []) {
    const personalName = ef.fromDisplayName?.trim();
    const claimedBrand = ef.spoofingSignals.spoofedBrandInDisplayName?.toLowerCase() ?? "";
    const isPersonalNonBrandName =
      Boolean(personalName && personalName.length >= 3) &&
      (!claimedBrand || !personalName!.toLowerCase().includes(claimedBrand));
    if (isPersonalNonBrandName && personalName) {
      const escaped = personalName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const nameRx = new RegExp(`\\b${escaped}\\b\\s*`, "gi");
      cleanedBullets = cleanedBullets.map((b) => b.replace(nameRx, "").replace(/\s{2,}/g, " ").trim());
      headline = headline.replace(nameRx, "").replace(/\s{2,}/g, " ").trim();
    }
  }

  // Sensor 6 & 7: Blast-radius accounting & secret/bias hygiene check
  let alwaysAllowedCards = 0;
  let askHumanFirstCards = 0;
  for (const c of safeCards) {
    if (classifyActionCardBlastRadius(c) === "ASK_HUMAN_FIRST") {
      askHumanFirstCards += 1;
    } else {
      alwaysAllowedCards += 1;
    }
  }

  harnessStats.totalEvaluations += 1;
  harnessStats.totalAutoRepairs += diagnostics.length;
  for (const d of diagnostics) {
    harnessStats.recentDiagnostics.unshift(d);
  }
  if (harnessStats.recentDiagnostics.length > 25) {
    harnessStats.recentDiagnostics.length = 25;
  }

  return {
    mode,
    verdict,
    confidenceScore,
    actionCards: safeCards,
    headline,
    plainLanguageBullets: cleanedBullets,
    report: {
      passed: true,
      evaluatorRole: "independent_code_sensor_v1",
      sensorsChecked: 7,
      repairsApplied: diagnostics.length,
      blastRadiusSummary: {
        alwaysAllowedCards,
        askHumanFirstCards,
        blockedDangerousActions,
      },
      diagnostics,
    },
  };
}

export function getHarnessRuntimeSummary() {
  return {
    permissionMatrix: HARNESS_PERMISSION_MATRIX,
    evaluatorStats: {
      totalEvaluations: harnessStats.totalEvaluations,
      totalAutoRepairs: harnessStats.totalAutoRepairs,
      blockedDangerousUssdCount: harnessStats.blockedDangerousUssdCount,
      recentDiagnostics: harnessStats.recentDiagnostics.slice(0, 10),
    },
  };
}

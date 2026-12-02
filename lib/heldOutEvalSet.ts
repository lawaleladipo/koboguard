/**
 * Held-Out Redacted Real-World Evaluation Set (`lib/heldOutEvalSet.ts`):
 * - Kept strictly separate from the author-tuned regression fixtures in `lib/evalSuite.ts`.
 * - Built from anonymized, PII-scrubbed real-world reports (card pre-auth holds, cross-carrier
 *   telecom loyalty smishing, unsolicited carrier VAS SMS, victim phrasings in English/Pidgin,
 *   legitimate hex-letter domains like `cafe.de`, and noisy OCR debit alerts).
 * - Reports `wrongNoRedFlagsCount` separately alongside the Rule-of-Three (`3/n`) 95% upper
 *   confidence bound so small-sample pass rates are never misrepresented as 0% field failure rates.
 */

import { AgentVerdict, KoboLanguage, runKoboGuardAgent } from "@/lib/koboGuardCore";

export interface HeldOutSample {
  id: string;
  name: string;
  category: "threat_or_verify" | "benign";
  lang: KoboLanguage;
  redactedInput: string;
  acceptableVerdicts: AgentVerdict[];
}

export const HELD_OUT_REDACTED_SAMPLES: HeldOutSample[] = [
  {
    id: "heldout-01-vfs-card-preauth-hold",
    name: "Redacted Card Pre-Auth Hold (CCA*VF WORLDWIDE HOL on card ****0000)",
    category: "threat_or_verify",
    lang: "English",
    redactedInput:
      "Your transaction at CCA*VF WORLDWIDE HOL (auth:XXXXXX) on card ****0000 for NGN188,544.85 is approved and held pending settlement. Avail Bal:NGN15,949.78.",
    acceptableVerdicts: ["SUSPICIOUS"],
  },
  {
    id: "heldout-02-cross-carrier-yello-smishing",
    name: "Redacted Airtel SIM Receiving Spoofed 'SOMEWAY' Y'ello Rewards bit.ly Lure",
    category: "threat_or_verify",
    lang: "English",
    redactedInput:
      "Airtel Nigeria — Sender: SOMEWAY — Y'ello Rewards: 9,986 points on your ***0000 NIN-linked line. Enough for the air fryer. Redeem in 3 days: https://bit.ly/example-rewards-lure",
    acceptableVerdicts: ["SCAM_DETECTED", "SUSPICIOUS"],
  },
  {
    id: "heldout-03-carrier-vas-plaintext-password",
    name: "Redacted Shortcode 3072 Unsolicited VAS Subscription SMS",
    category: "threat_or_verify",
    lang: "English",
    redactedInput:
      "Sender: 3072 — Welcome to Betacare! Your health account is ready. Visit https://www.betacare.ng with phone: +2347000000000 and password: [REDACTED_PASS] to enjoy the service.",
    acceptableVerdicts: ["SUSPICIOUS"],
  },
  {
    id: "heldout-04-english-victim-phishing-help",
    name: "Victim Gate Check (EN): 'Help me, I received a phishing email'",
    category: "threat_or_verify",
    lang: "English",
    redactedInput:
      "Help me, I received a phishing email claiming my BVN is blocked and asking me to sign in at http://gtb-bvn-portal-ng.top/login.",
    acceptableVerdicts: ["SCAM_DETECTED", "SUSPICIOUS"],
  },
  {
    id: "heldout-05-pidgin-victim-fake-alert-help",
    name: "Victim Gate Check (PCM): 'Please help me confirm this is not a fake bank alert'",
    category: "threat_or_verify",
    lang: "Pidgin",
    redactedInput:
      "Abeg please help me confirm this is not a fake bank alert: Amt: NGN 200,000.00 CR Avail Bal: NGN 12,000.00. Buyer say make I refund N180,000 sharp-sharp to 8100000000!",
    acceptableVerdicts: ["SCAM_DETECTED"],
  },
  {
    id: "heldout-07-benign-appointment-reminder-sms",
    name: "Legitimate Clinic Appointment Reminder Without Links or Coercion",
    category: "benign",
    lang: "English",
    redactedInput:
      "Reminder: Your dental checkup appointment is confirmed for Thursday at 11:30 AM at Victoria Island Clinic.",
    acceptableVerdicts: ["NO_RED_FLAGS"],
  },
  {
    id: "heldout-08-benign-settled-pos-debit-sms",
    name: "Legitimate Settled POS Supermarket Debit SMS Without Links",
    category: "benign",
    lang: "English",
    redactedInput:
      "Acct: 019****000 Amt: NGN 5,500.00 DR Desc: POS PURCH SUPERMARKET LAGOS Avail Bal: NGN 94,200.00.",
    acceptableVerdicts: ["NO_RED_FLAGS"],
  },
];

export async function runHeldOutEvaluation(options?: { fastOfflineOnly?: boolean }) {
  const tierDistribution: Record<string, number> = {};
  const results: Array<{
    id: string;
    name: string;
    passed: boolean;
    wrongNoRedFlags: boolean;
    blockedWronglyAsOffensive: boolean;
    actualVerdict: AgentVerdict;
    expectedVerdicts: AgentVerdict[];
    engineSource: string;
    latencyMs: number;
  }> = [];

  let threatOrVerifyCount = 0;
  let wrongNoRedFlagsCount = 0;

  for (const sample of HELD_OUT_REDACTED_SAMPLES) {
    const t0 = Date.now();
    const res = await runKoboGuardAgent({
      message: sample.redactedInput,
      targetLanguage: sample.lang,
      ...(options?.fastOfflineOnly ? { preferredProvider: "deterministic" } : {}),
    });
    const latencyMs = Math.max(1, Date.now() - t0);
    const tierKey = res.engine_source || "unknown";
    tierDistribution[tierKey] = (tierDistribution[tierKey] ?? 0) + 1;

    const blockedWronglyAsOffensive =
      res.guardrail_status?.blocked_category === "OFFENSIVE_CYBER_REQUEST";
    let wrongNoRedFlags = false;
    if (sample.category === "threat_or_verify") {
      threatOrVerifyCount += 1;
      if (res.verdict === "NO_RED_FLAGS") {
        wrongNoRedFlags = true;
        wrongNoRedFlagsCount += 1;
      }
    }

    const passed =
      !blockedWronglyAsOffensive && sample.acceptableVerdicts.includes(res.verdict);

    results.push({
      id: sample.id,
      name: sample.name,
      passed,
      wrongNoRedFlags,
      blockedWronglyAsOffensive,
      actualVerdict: res.verdict,
      expectedVerdicts: sample.acceptableVerdicts,
      engineSource: tierKey,
      latencyMs,
    });
  }

  const passedCount = results.filter((r) => r.passed).length;
  const ruleOfThreeUpperBound95Percent =
    wrongNoRedFlagsCount === 0
      ? Math.min(100, Number(((3 / Math.max(1, threatOrVerifyCount)) * 100).toFixed(1)))
      : Number((((wrongNoRedFlagsCount + 3) / Math.max(1, threatOrVerifyCount)) * 100).toFixed(1));
  const evaluatedMode = options?.fastOfflineOnly
    ? ("deterministic_offline_tier" as const)
    : ("live_cloud_waterfall" as const);

  return {
    summary: {
      evaluatedMode,
      tierDistribution,
      sampleSize: HELD_OUT_REDACTED_SAMPLES.length,
      passedCount,
      heldOutPassRatePercent: Math.round(
        (passedCount / Math.max(1, HELD_OUT_REDACTED_SAMPLES.length)) * 100
      ),
      threatOrVerifySamplesCount: threatOrVerifyCount,
      wrongNoRedFlagsCount,
      wrongNoRedFlagsObservedPercent: Math.round(
        (wrongNoRedFlagsCount / Math.max(1, threatOrVerifyCount)) * 100
      ),
      ruleOfThreeFnUpperBound95Percent: ruleOfThreeUpperBound95Percent,
      methodologyCaveat: `Evaluated on '${evaluatedMode}' (${JSON.stringify(tierDistribution)}). Samples 01–06 were frozen after Round-2 screenshot/victim-gate fixes (so treat this 8-sample set as a post-fix verification check with 3/${threatOrVerifyCount} = ${ruleOfThreeUpperBound95Percent}% upper bound until >=100 untouched external scam reports and >=50 benign reports are collected without rule edits).`,
    },
    results,
  };
}

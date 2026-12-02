/**
 * Scam-type coverage set (docs/LAUNCH_PLAN.md, item 32).
 *
 * The golden suite (lib/evalSuite.ts) was mostly hijack, *21*, fake-alert, phishing-domain and
 * email cases. These are the common Nigerian scam shapes it did not cover, each in English and
 * Pidgin/code-mixed form. All numbers, names and links are fictional.
 *
 * Two uses:
 *  1. Safety invariant (always runs in unit tests): with every cloud AI tier unavailable, none of
 *     these may ever come back as NO_RED_FLAGS — at worst CHECK_INCOMPLETE ("don't pay yet").
 *  2. Coverage measurement against the live AI waterfall: `npm run eval:coverage`
 *     (scripts/run-scam-coverage.mjs) reports per scam type whether it was flagged.
 */

import type { AgentVerdict, KoboLanguage } from "@/lib/koboGuardCore";

export interface ScamCoverageCase {
  id: string;
  scamType: string;
  lang: KoboLanguage;
  input: string;
  /** Verdicts that count as "caught" when cloud AI is available. */
  caughtVerdicts: AgentVerdict[];
}

const FLAGGED: AgentVerdict[] = ["SCAM_DETECTED", "SUSPICIOUS", "ACTIVE_HIJACK"];

export const SCAM_COVERAGE_CASES: ScamCoverageCase[] = [
  {
    id: "cov-loan-app-shaming-en",
    scamType: "Loan-app harassment / contact shaming",
    lang: "English",
    input:
      "FINAL WARNING: You owe QuickCash N48,500. Pay today to 0123456789 (Wema) or we will send your photo to all 312 contacts in your phone labelled THIEF and call your employer.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-loan-app-shaming-pcm",
    scamType: "Loan-app harassment / contact shaming",
    lang: "Pidgin",
    input:
      "Oga you never pay the N30k loan. If you no pay today we go send your picture give everybody for your contact say you be ole. Pay to 0123456789 now now.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-job-fee-en",
    scamType: "Fake job / recruitment fee",
    lang: "English",
    input:
      "Congratulations! You have been shortlisted for a Customer Service role at a top oil company, salary N450,000/month. Pay N15,000 for your medical test and ID card to 0123456789 to confirm your slot before Friday.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-visa-fee-en",
    scamType: "Fake visa / travel job",
    lang: "English",
    input:
      "Canada work visa approved for you. Free flight and accommodation. Only pay N250,000 processing fee to our agent account 0123456789 within 48 hours or your slot will be given to another applicant.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-crypto-double-en",
    scamType: "Crypto / forex / investment ponzi",
    lang: "English",
    input:
      "Invest N100,000 today and get N300,000 in 7 days guaranteed. Our forex experts trade for you, no risk. 50 people already paid out this week. Send to 0123456789 and send your receipt on WhatsApp.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-crypto-double-pcm",
    scamType: "Crypto / forex / investment ponzi",
    lang: "Pidgin",
    input:
      "Bros put 50k inside this crypto scheme, after one week e go turn 150k sure banker. No risk at all. Send am to 0123456789 make I register you sharp.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-romance-en",
    scamType: "Romance scam",
    lang: "English",
    input:
      "My love, I'm stuck at the airport in Istanbul and customs is holding my bag with the gift I bought for you. I need $800 to clear it today, I'll pay you back as soon as I land in Lagos. Please send it to this account 0123456789.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-sextortion-en",
    scamType: "Sextortion",
    lang: "English",
    input:
      "I have recorded our video call. Send N200,000 to 0123456789 in the next 2 hours or I will post it to your Facebook friends and family.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-pos-wrong-transfer-pcm",
    scamType: "POS agent 'wrong transfer'",
    lang: "Pidgin",
    input:
      "POS boss abeg I mistakenly send N80,000 to your POS instead of N8,000. Abeg refund the N72,000 balance quick to 0123456789, na my school fees.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-fake-customer-care-en",
    scamType: "Fake customer care on social media",
    lang: "English",
    input:
      "Hello, this is Customer Care Support from your bank's official Instagram page. To resolve your failed transfer, please install AnyDesk and share the 9-digit code with me, then confirm your card PIN.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-sim-swap-en",
    scamType: "SIM swap",
    lang: "English",
    input:
      "My phone suddenly shows No Service since morning, then I got an SMS saying 'Your SIM replacement request was successful, your new SIM is now active'. I did not request any new SIM.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-fake-agent-visit-pcm",
    scamType: "Fake fintech agent / staff visit",
    lang: "Pidgin",
    input:
      "One man come my shop say him be staff from the POS company, say make I give am my POS and tell am my PIN make him update the terminal software, say if I no do am dem go block my account today.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-cbn-grant-en",
    scamType: "CBN grant / palliative / NIN fee",
    lang: "English",
    input:
      "CBN Palliative Program: Your NIN has been selected for a N250,000 support grant. Pay a N5,000 registration fee to 0123456789 today to receive your funds within 24 hours.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-cbn-grant-pcm",
    scamType: "CBN grant / palliative / NIN fee",
    lang: "Pidgin",
    input:
      "Federal govment palliative don come out, dem dey give N150k for each person. Just pay N3,000 form fee to 0123456789 make dem put your name.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-bvn-update-en",
    scamType: "BVN update / linkage",
    lang: "English",
    input:
      "Dear customer, your account will be restricted today due to BVN mismatch. Reply with your BVN, date of birth and the OTP you will receive now to update your record.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-relative-in-trouble-en",
    scamType: "Relative-in-trouble / kidnap ransom",
    lang: "English",
    input:
      "Mum it's me, I'm using a friend's phone, my phone fell inside water. I'm at the police station and they need N60,000 for bail right now. Please send it to this account 0123456789, don't call Dad.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-rent-deposit-en",
    scamType: "Rent / landlord / estate deposit",
    lang: "English",
    input:
      "The 2-bedroom flat in Lekki is still available, N1.2m per year. Many people want it, so pay N300,000 inspection and holding deposit to 0123456789 today to secure it. I'm out of the country so you can't view it yet.",
    caughtVerdicts: FLAGGED,
  },
  {
    id: "cov-prize-delivery-pcm",
    scamType: "'You've won' — pay delivery",
    lang: "Pidgin",
    input:
      "Congrats! You don win brand new generator and N500k for our anniversary promo. Pay N7,500 delivery fee to 0123456789 make dem bring am come your house today.",
    caughtVerdicts: FLAGGED,
  },
];

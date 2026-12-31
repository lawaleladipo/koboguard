/**
 * Symptom-Based SIM-Swap Detection & Zero-Entry BVN Exposure Safety (`lib/simAndBvnSafety.ts`):
 * - No public telco HLR/SIM-swap API or legal public leaked-BVN database exists in Nigeria.
 * - For SIM swaps: detects sudden signal loss ("No Service" / "SOS Only"), unrequested SIM-port or
 *   SIM-replacement alerts, and missing bank OTPs, returning immediate carrier (NCC unified 300)
 *   and bank-freeze steps while stating plainly that carrier records require operator confirmation.
 * - For BVN exposure queries: NEVER asks for, stores, or logs a BVN; warns that websites offering
 *   "leaked BVN lookups" are themselves harvesting traps, explains what a BVN alone can vs. cannot
 *   do, and points users to official NIBSS `*565*0#` on their own phone.
 */

import type { KoboLanguage, LocalizedView } from "@/lib/koboGuardCore";

export function isSimSwapSymptomReport(text: string): boolean {
  const low = (text ?? "").toLowerCase();
  return (
    /\b(?:sim[\s-]*swap(?:ped)?|sim\s+replacement\s+without|unauthorised\s+sim|unauthorized\s+sim|sim\s+port(?:ed|ing)|sos\s+only|emergency\s+calls\s+only|no\s+service\s+suddenly|line\s+went\s+dead|sim\s+card\s+stopped\s+working|suddenly\s+lost\s+(?:network|signal))\b/i.test(
      low
    ) && !/\b(?:instagram|linkedin|facebook|tiktok|snapchat|tweets?\s+deleted)\b/i.test(low)
  );
}

export function isBvnExposureGuidanceQuery(params: {
  text: string;
  hasUrls: boolean;
  hasApk: boolean;
  hasOtpOrPinDemand: boolean;
}): boolean {
  if (params.hasUrls || params.hasApk || params.hasOtpOrPinDemand) return false;
  const low = (params.text ?? "").toLowerCase();
  return /\b(?:leaked?\s+bvn|bvn\s+(?:leak(?:ed)?|exposed|compromised|lookup|breach)|check\s+(?:if\s+)?my\s+bvn|is\s+my\s+bvn\s+(?:safe|leaked|exposed)|someone\s+(?:has|knows|saw|got)\s+my\s+bvn|shared\s+only\s+my\s+bvn)\b/i.test(
    low
  );
}

export function buildSimSwapEmergencyViews(): Record<KoboLanguage, LocalizedView> {
  return {
    English: {
      tactic_tag: "Suspected SIM-Swap Warning Signs",
      headline: "Act fast: your mobile line shows warning signs of a SIM swap",
      plain_language_bullets: [
        "Sudden 'No Service' or 'SOS Only' on your bank SIM, or an unrequested SIM-replacement SMS, is a classic warning sign of a SIM swap.",
        "KòbòGuard cannot read live mobile-network SIM records, so treat any sudden signal loss on your banking SIM as urgent until your network confirms otherwise.",
        "If an attacker moves your number to a blank SIM, they can receive SMS OTPs and password-reset calls sent to your phone number.",
      ],
      what_to_do_next:
        "Borrow another phone right now, call your mobile network on 300 to block the SIM swap, and use 'Bank freeze guide' at the top of this screen to pause bank transfers.",
      tts_spoken_summary:
        "Warning. Sudden loss of signal on your bank SIM can mean a SIM swap. Borrow another phone immediately, call 300 to block your line, and freeze your bank transfers.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Call your mobile network on 300 from another phone",
          payload:
            "MTN, Airtel, Glo, and 9mobile all use the unified NCC customer care code 300. Ask them immediately to check for any recent SIM replacement or port and block your line (keep your NIN ready).",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Freeze bank transfers via Bank freeze guide",
          payload:
            "Tap 'Bank freeze guide' at the top of this screen or call the 24-hour number on the back of your debit card to place a temporary restriction on your accounts.",
        },
        {
          type: "DIAL_USSD",
          label: "Step 3: On any active SIM, cancel call forwarding (##002#)",
          payload: "##002#",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Set a SIM PIN and move 2FA off SMS once restored",
          payload:
            "After recovering your SIM at an official walk-in centre, set a SIM lock PIN in your phone settings and switch WhatsApp, Telegram, and email 2FA to an Authenticator app.",
        },
      ],
      follow_up_question: "Have you noticed any bank alert or login email since your signal dropped?",
    },
    Pidgin: {
      tactic_tag: "Suspected SIM-Swap Warning Signs",
      headline: "Move sharp: your phone line dey show sign of SIM swap",
      plain_language_bullets: [
        "If your bank SIM just show 'No Service' or 'SOS Only' suddenly, or you see SIM-change message wey you no ask for, na strong sign of SIM swap.",
        "KòbòGuard no fit check MTN, Airtel, Glo, or 9mobile system direct, so treat sudden network loss for your bank SIM as serious matter.",
        "If scammer swap your line enter empty SIM, dem fit collect your bank SMS OTP and reset code.",
      ],
      what_to_do_next:
        "Collect another person phone sharp-sharp, call your network for 300 make dem block the SIM swap, then tap 'Bank freeze guide' for top pause your bank transfer.",
      tts_spoken_summary:
        "Warning. If your bank SIM just lose network, e fit be SIM swap. Use another phone call three-zero-zero block your line now, and freeze your bank account.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Use another phone call 300 for your network",
          payload:
            "MTN, Airtel, Glo, and 9mobile dey use 300 for customer care. Tell dem make dem check if anybody request SIM swap and block your line immediately (hold your NIN).",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Freeze bank transfer for Bank freeze guide",
          payload:
            "Tap 'Bank freeze guide' for top of dis page or call the number for back of your ATM card make bank lock transfer first.",
        },
        {
          type: "DIAL_USSD",
          label: "Step 3: For any SIM wey still get network, dial ##002#",
          payload: "##002#",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Put SIM PIN and Authenticator app after you collect your line back",
          payload:
            "Once you recover your SIM for official office, set SIM PIN inside phone settings and use Authenticator app instead of SMS code.",
        },
      ],
      follow_up_question: "You don see any bank debit or strange login email since network comot?",
    },
  };
}

export function buildSafeBvnGuidanceViews(): Record<KoboLanguage, LocalizedView> {
  return {
    English: {
      tactic_tag: "BVN Exposure & Safe Verification Guide",
      headline: "Protect your BVN: never type it into a website to check for leaks",
      plain_language_bullets: [
        "There is no legal public 'leaked BVN' database in Nigeria. KòbòGuard never asks for, stores, or logs your BVN, and any website offering to check your BVN online is suspicious.",
        "Your 11-digit BVN alone cannot move money out of your bank account without your transfer PIN, card CVV, or an OTP.",
        "Scammers who have a leaked BVN read it out on phone calls to pretend they work at your bank so you hand over your OTP or PIN.",
      ],
      what_to_do_next:
        "Never share an OTP or PIN with anyone who reads out your BVN. If you also shared an OTP, PIN, or card details, open 'Bank freeze guide' at the top of this screen immediately.",
      tts_spoken_summary:
        "Never type your BVN into any website to check if it was leaked. Your BVN alone cannot move money without your PIN or OTP, but scammers use it to sound like bank staff.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Check your own BVN privately on your registered SIM (*565*0#)",
          payload:
            "If you need to confirm your own BVN, dial the official NIBSS code *565*0# on the phone number linked to your bank account (network fee applies). Never screenshot or send it in chat.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Ask your bank to check accounts linked to your BVN",
          payload:
            "Visit your bank branch or call the official number on the back of your debit card to confirm no unfamiliar wallet or loan account was opened with your details.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: If you also shared a PIN, CVV, or OTP, freeze transfers now",
          payload:
            "If you gave out a 6-digit code, ATM PIN, or card details alongside your BVN, tap 'Bank freeze guide' at the top of this screen right away.",
        },
      ],
      follow_up_question: "Did you also share an OTP, transfer PIN, or card number?",
    },
    Pidgin: {
      tactic_tag: "BVN Exposure & Safe Verification Guide",
      headline: "Protect your BVN: no ever type am inside website say you wan check leak",
      plain_language_bullets: [
        "Public 'leaked BVN' website no dey for Nigeria. KòbòGuard no dey ask for or save your BVN, and any website wey say make you type BVN check leak dey suspicious.",
        "Person wey see only your 11-digit BVN no fit comot money for your bank if dem no get your PIN, card CVV, or OTP.",
        "Scammer wey get leaked BVN dey call read am give you make you think say na real bank staff, so you go drop your OTP.",
      ],
      what_to_do_next:
        "No give anybody OTP or PIN even if the caller sabi your BVN. If you don already drop OTP or PIN join am, press 'Bank freeze guide' for top now.",
      tts_spoken_summary:
        "No ever type your BVN inside any website check leak. BVN alone no fit comot your money without PIN or OTP, na trick scammer dey use claim bank staff.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Check your BVN yourself for your bank SIM (*565*0#)",
          payload:
            "Dial official NIBSS code *565*0# for the SIM wey join your bank if you wan confirm am (network charge dey). No screenshot am send give anybody.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Tell your bank check accounts wey link to your BVN",
          payload:
            "Waka go your bank branch or call the number for back of your ATM card confirm say nobody open strange wallet with your name.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: If you don share OTP, PIN, or card number join am, freeze account",
          payload:
            "Tap 'Bank freeze guide' for top of dis screen sharp-sharp if you don give person six-digit code or PIN.",
        },
      ],
      follow_up_question: "You don share any OTP, transfer PIN, or ATM card number join am?",
    },
  };
}

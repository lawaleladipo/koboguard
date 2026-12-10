/**
 * `CHECK_INCOMPLETE`, the verdict for "we could not properly check this".
 *
 * Why this exists: when every cloud AI tier fails (outage, free-tier 429s, budget cap) or
 * the NDPA launch gates force local-only mode, only a handful of regex rules run. Those rules
 * catch links, `*21*` codes, refund pressure and balance mismatches, but NOT link-free scams
 * (fake CBN grants, loan apps, jobs, crypto "double your money", romance). Previously such a
 * message fell through to `NO_RED_FLAGS` ("No obvious red flags"), which a frightened user
 * reads as reassurance. That is the worst failure a scam checker can have.
 *
 * Rule: a basic/fallback check may raise a warning, but it must never reassure. If it finds
 * nothing, the answer is "we couldn't fully check, don't pay yet", not "no red flags".
 *
 * Shared by the server fallback (`lib/koboGuardCore.ts`) and the browser's offline check
 * (`app/page.tsx`) so both say exactly the same thing.
 */

export type CheckIncompleteLanguage = "English" | "Pidgin";

export interface CheckIncompleteCopy {
  bannerTitle: string;
  headline: string;
  bullets: string[];
  whatToDoNext: string;
}

export type CheckIncompleteReason =
  /** Cloud AI was tried and every tier failed, retrying later may work. */
  | "cloud_unavailable"
  /** The phone could not reach KòbòGuard's server at all. */
  | "offline"
  /** Cloud AI was deliberately not used (e.g. NDPA local-only launch gate). */
  | "basic_only";

const RETRY_LINE: Record<CheckIncompleteLanguage, Record<CheckIncompleteReason, string | null>> = {
  English: {
    cloud_unavailable: "Our full check is busy right now. Try again in a few minutes.",
    offline: "Your phone couldn't reach KòbòGuard. Check again when you have a connection.",
    basic_only: null,
  },
  Pidgin: {
    cloud_unavailable: "Our full check dey busy now. Try again after few minutes.",
    offline: "Your phone no fit reach KòbòGuard. Check again when network don come.",
    basic_only: null,
  },
};

export function getCheckIncompleteCopy(
  lang: CheckIncompleteLanguage,
  reason: CheckIncompleteReason
): CheckIncompleteCopy {
  const retry = RETRY_LINE[lang][reason];
  if (lang === "Pidgin") {
    return {
      bannerTitle: "WE NO FIT CHECK AM WELL. NO PAY YET",
      headline:
        "We no fit check this message well. No send money, PIN or OTP until you confirm am another way.",
      bullets: [
        "Na only small basic check we do. Plenty scam, such as fake grant, loan, job or investment, no go show for basic check.",
        "Say we no see red flag no mean say the message correct.",
        ...(retry ? [retry] : []),
      ],
      whatToDoNext:
        "No send money or share any code yet. Check your balance for your official bank app, or call your bank with the number wey dey back of your card.",
    };
  }
  return {
    bannerTitle: "COULDN'T FULLY CHECK. DON'T PAY YET",
    headline:
      "We couldn't fully check this message. Don't send money, a PIN or an OTP until you confirm it another way.",
    bullets: [
      "Only a few basic checks ran. Many scams, such as fake grants, loans, jobs or investments, don't show up in a basic check.",
      "Not finding a red flag here does not mean the message is genuine.",
      ...(retry ? [retry] : []),
    ],
    whatToDoNext:
      "Don't send money or share any code yet. Check your balance in your official bank app, or call your bank on the number on the back of your card.",
  };
}

/** Confidence shown for an incomplete check: we genuinely don't know either way. */
export const CHECK_INCOMPLETE_CONFIDENCE = 50;

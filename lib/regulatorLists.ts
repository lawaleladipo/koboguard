/**
 * Curated Nigerian Regulator & Official Domain Snapshot (`lib/regulatorLists.ts`):
 * - Checks loan apps, investment platforms, banks, and vendor websites against a maintained
 *   snapshot of CBN, FCCPC (Digital Money Lenders), and SEC Nigeria (Capital Market Operators)
 *   public registers.
 * - Legal & Safety Cautions enforced in code:
 *     1. NEVER says "this bank/company is a scam" from list absence alone. Always uses cautious
 *        "Suspicious" wording with concrete evidence right next to the verdict, because regulator
 *        lists change and have no live public API.
 *     2. NEVER blindly reassures a user from a name match alone: scammers copy real brand names on
 *        lookalike domains, WhatsApp groups, and Instagram pages. Only an exact apex-domain match
 *        counts as an official domain match, and even then we remind users never to pay into a
 *        personal bank account.
 *     3. Explicitly stamps `REGULATOR_SNAPSHOT_DATE` and `ownerReviewRequired` so the site owner
 *        can audit and update `CURATED_REGULATED_ENTITIES` on a schedule.
 */

import { getApexDomain } from "@/lib/liveWebIntel";

export const REGULATOR_SNAPSHOT_DATE = "31 Dec 2026";
export const FCCPC_LENDER_LIST_URL =
  "https://fccpc.gov.ng/limited-interim-regulatory-registration-framework-and-guidelines-for-digital-lending-2022/";
export const SEC_CMO_LIST_URL = "https://sec.gov.ng/cmos/";
export const CBN_INSTITUTIONS_URL = "https://www.cbn.gov.ng/supervision/finstitutions.html";

export type RegulatedCategory = "bank_or_mmo" | "digital_lender" | "investment_platform";

export interface RegulatedEntityEntry {
  name: string;
  aliases: string[];
  category: RegulatedCategory;
  regulator: "CBN" | "FCCPC" | "SEC Nigeria" | "CBN & FCCPC";
  officialApexDomains: string[];
  regulatorVerifyUrl: string;
  /** Keep explicit so every entry in the curated domain list can be reviewed by the project owner. */
  ownerReviewedAt: string;
}

export const CURATED_REGULATED_ENTITIES: readonly RegulatedEntityEntry[] = [
  {
    name: "Guaranty Trust Bank (GTBank / GTCO)",
    aliases: ["gtbank", "gtb", "gtco", "gtworld"],
    category: "bank_or_mmo",
    regulator: "CBN",
    officialApexDomains: ["gtbank.com", "gtcoplc.com"],
    regulatorVerifyUrl: CBN_INSTITUTIONS_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Access Bank",
    aliases: ["access bank", "accessmore"],
    category: "bank_or_mmo",
    regulator: "CBN",
    officialApexDomains: ["accessbankplc.com"],
    regulatorVerifyUrl: CBN_INSTITUTIONS_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Zenith Bank",
    aliases: ["zenith bank", "zenith"],
    category: "bank_or_mmo",
    regulator: "CBN",
    officialApexDomains: ["zenithbank.com"],
    regulatorVerifyUrl: CBN_INSTITUTIONS_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "First Bank of Nigeria",
    aliases: ["firstbank", "first bank", "firstmonie"],
    category: "bank_or_mmo",
    regulator: "CBN",
    officialApexDomains: ["firstbanknigeria.com", "firstbankgroup.com"],
    regulatorVerifyUrl: CBN_INSTITUTIONS_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "United Bank for Africa (UBA)",
    aliases: ["uba", "united bank for africa"],
    category: "bank_or_mmo",
    regulator: "CBN",
    officialApexDomains: ["ubagroup.com"],
    regulatorVerifyUrl: CBN_INSTITUTIONS_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Stanbic IBTC",
    aliases: ["stanbic", "stanbic ibtc"],
    category: "bank_or_mmo",
    regulator: "CBN",
    officialApexDomains: ["stanbicibtcbank.com", "stanbicibtcassetmanagement.com"],
    regulatorVerifyUrl: CBN_INSTITUTIONS_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Fidelity Bank",
    aliases: ["fidelity bank"],
    category: "bank_or_mmo",
    regulator: "CBN",
    officialApexDomains: ["fidelitybank.ng"],
    regulatorVerifyUrl: CBN_INSTITUTIONS_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "First City Monument Bank (FCMB)",
    aliases: ["fcmb"],
    category: "bank_or_mmo",
    regulator: "CBN",
    officialApexDomains: ["fcmb.com"],
    regulatorVerifyUrl: CBN_INSTITUTIONS_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Wema Bank / ALAT",
    aliases: ["wema bank", "alat by wema", "alat"],
    category: "bank_or_mmo",
    regulator: "CBN",
    officialApexDomains: ["wemabank.com", "alat.ng"],
    regulatorVerifyUrl: CBN_INSTITUTIONS_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Sterling Bank",
    aliases: ["sterling bank", "onebank"],
    category: "bank_or_mmo",
    regulator: "CBN",
    officialApexDomains: ["sterling.ng"],
    regulatorVerifyUrl: CBN_INSTITUTIONS_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Moniepoint Microfinance Bank",
    aliases: ["moniepoint"],
    category: "bank_or_mmo",
    regulator: "CBN",
    officialApexDomains: ["moniepoint.com"],
    regulatorVerifyUrl: CBN_INSTITUTIONS_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "OPay",
    aliases: ["opay"],
    category: "bank_or_mmo",
    regulator: "CBN",
    officialApexDomains: ["opayweb.com"],
    regulatorVerifyUrl: CBN_INSTITUTIONS_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "PalmPay",
    aliases: ["palmpay"],
    category: "bank_or_mmo",
    regulator: "CBN",
    officialApexDomains: ["palmpay.com", "palmpay-inc.com"],
    regulatorVerifyUrl: CBN_INSTITUTIONS_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Kuda Microfinance Bank",
    aliases: ["kuda", "kuda bank"],
    category: "bank_or_mmo",
    regulator: "CBN",
    officialApexDomains: ["kuda.com"],
    regulatorVerifyUrl: CBN_INSTITUTIONS_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  // Curated Digital Lenders (CBN MFB / FCCPC Digital Lending Framework snapshot)
  {
    name: "FairMoney Microfinance Bank",
    aliases: ["fairmoney"],
    category: "digital_lender",
    regulator: "CBN & FCCPC",
    officialApexDomains: ["fairmoney.io"],
    regulatorVerifyUrl: FCCPC_LENDER_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Carbon Microfinance Bank",
    aliases: ["carbon loan", "getcarbon"],
    category: "digital_lender",
    regulator: "CBN & FCCPC",
    officialApexDomains: ["getcarbon.co"],
    regulatorVerifyUrl: FCCPC_LENDER_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Branch International",
    aliases: ["branch loan", "branch app"],
    category: "digital_lender",
    regulator: "CBN & FCCPC",
    officialApexDomains: ["branch.com.ng", "branch.co"],
    regulatorVerifyUrl: FCCPC_LENDER_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Renmoney Microfinance Bank",
    aliases: ["renmoney"],
    category: "digital_lender",
    regulator: "CBN & FCCPC",
    officialApexDomains: ["renmoney.com"],
    regulatorVerifyUrl: FCCPC_LENDER_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "QuickCheck",
    aliases: ["quickcheck"],
    category: "digital_lender",
    regulator: "FCCPC",
    officialApexDomains: ["quickcheck.ng"],
    regulatorVerifyUrl: FCCPC_LENDER_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Palmcredit (Newedge Finance)",
    aliases: ["palmcredit", "newedge finance"],
    category: "digital_lender",
    regulator: "FCCPC",
    officialApexDomains: ["newedgefinance.com"],
    regulatorVerifyUrl: FCCPC_LENDER_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Aella",
    aliases: ["aella", "aella credit"],
    category: "digital_lender",
    regulator: "FCCPC",
    officialApexDomains: ["aellaapp.com"],
    regulatorVerifyUrl: FCCPC_LENDER_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Credit Direct",
    aliases: ["credit direct"],
    category: "digital_lender",
    regulator: "CBN & FCCPC",
    officialApexDomains: ["creditdirect.ng"],
    regulatorVerifyUrl: FCCPC_LENDER_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Sycamore",
    aliases: ["sycamore ng", "sycamore loan"],
    category: "digital_lender",
    regulator: "FCCPC",
    officialApexDomains: ["sycamore.ng"],
    regulatorVerifyUrl: FCCPC_LENDER_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "CredPal",
    aliases: ["credpal"],
    category: "digital_lender",
    regulator: "FCCPC",
    officialApexDomains: ["credpal.com"],
    regulatorVerifyUrl: FCCPC_LENDER_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  // Curated Savings & Investment Platforms (SEC Nigeria CMOs / Licensed Partners snapshot)
  {
    name: "PiggyVest",
    aliases: ["piggyvest", "piggybank ng"],
    category: "investment_platform",
    regulator: "SEC Nigeria",
    officialApexDomains: ["piggyvest.com"],
    regulatorVerifyUrl: SEC_CMO_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Cowrywise",
    aliases: ["cowrywise"],
    category: "investment_platform",
    regulator: "SEC Nigeria",
    officialApexDomains: ["cowrywise.com"],
    regulatorVerifyUrl: SEC_CMO_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Bamboo",
    aliases: ["investbamboo", "bamboo invest"],
    category: "investment_platform",
    regulator: "SEC Nigeria",
    officialApexDomains: ["investbamboo.com"],
    regulatorVerifyUrl: SEC_CMO_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Risevest",
    aliases: ["risevest"],
    category: "investment_platform",
    regulator: "SEC Nigeria",
    officialApexDomains: ["risevest.com"],
    regulatorVerifyUrl: SEC_CMO_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Trove Finance",
    aliases: ["trove finance", "trove invest"],
    category: "investment_platform",
    regulator: "SEC Nigeria",
    officialApexDomains: ["trovefinance.com"],
    regulatorVerifyUrl: SEC_CMO_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Chaka",
    aliases: ["chaka invest", "chaka.com"],
    category: "investment_platform",
    regulator: "SEC Nigeria",
    officialApexDomains: ["chaka.com"],
    regulatorVerifyUrl: SEC_CMO_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "ARM Investment Managers",
    aliases: ["arm investment", "arm pensions"],
    category: "investment_platform",
    regulator: "SEC Nigeria",
    officialApexDomains: ["arm.com.ng"],
    regulatorVerifyUrl: SEC_CMO_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Meristem",
    aliases: ["meristem", "meristem wealth"],
    category: "investment_platform",
    regulator: "SEC Nigeria",
    officialApexDomains: ["meristemng.com"],
    regulatorVerifyUrl: SEC_CMO_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "CardinalStone",
    aliases: ["cardinalstone"],
    category: "investment_platform",
    regulator: "SEC Nigeria",
    officialApexDomains: ["cardinalstone.com"],
    regulatorVerifyUrl: SEC_CMO_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
  {
    name: "Afrinvest",
    aliases: ["afrinvest"],
    category: "investment_platform",
    regulator: "SEC Nigeria",
    officialApexDomains: ["afrinvest.com"],
    regulatorVerifyUrl: SEC_CMO_LIST_URL,
    ownerReviewedAt: REGULATOR_SNAPSHOT_DATE,
  },
];

export type RegulatorCheckStatus =
  | "official_domain_match"
  | "brand_domain_mismatch"
  | "unlisted_lender_or_investment"
  | "vendor_shop_caution";

export interface RegulatorAndVendorFinding {
  status: RegulatorCheckStatus;
  matchedEntityName: string | null;
  checkedDomain: string | null;
  officialDomains: string[];
  regulatorName: string | null;
  regulatorVerifyUrl: string;
  snapshotDate: string;
  suspiciousSignal: boolean;
  summaryEn: string;
  summaryPidgin: string;
}

function escapeRx(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function findOfficialEntityByDomain(rawHostOrUrl: string): RegulatedEntityEntry | null {
  const clean = rawHostOrUrl.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
  if (!clean) return null;
  const apex = getApexDomain(clean);
  return (
    CURATED_REGULATED_ENTITIES.find((ent) => ent.officialApexDomains.includes(apex)) ?? null
  );
}

/**
 * Evaluates loan apps, investment pitches, and online / Instagram shop websites against the
 * curated regulator snapshot and live domain metadata. Always uses cautious "Suspicious" wording
 * backed by concrete evidence, never accusing a real institution of being a scam.
 */
export function evaluateRegulatorAndVendorContext(params: {
  fullText: string;
  domains: Array<{
    domain: string;
    rdapAgeDays: number | null;
    registrar?: string | null;
    hostingCountry?: string | null;
    certCount?: number | null;
    firstCertIssuedAt?: string | null;
  }>;
}): RegulatorAndVendorFinding | null {
  const text = (params.fullText ?? "").trim();
  const low = text.toLowerCase();
  if (!text && params.domains.length === 0) return null;

  const nonMailDomains = params.domains.filter(
    (d) => !["gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com"].includes(getApexDomain(d.domain))
  );
  const primaryDom = nonMailDomains[0] ?? null;
  const primaryApex = primaryDom ? getApexDomain(primaryDom.domain) : null;

  // 1. Exact official domain match in curated snapshot
  if (primaryApex) {
    const exactMatch = CURATED_REGULATED_ENTITIES.find((e) =>
      e.officialApexDomains.includes(primaryApex)
    );
    if (exactMatch) {
      return {
        status: "official_domain_match",
        matchedEntityName: exactMatch.name,
        checkedDomain: primaryApex,
        officialDomains: exactMatch.officialApexDomains,
        regulatorName: exactMatch.regulator,
        regulatorVerifyUrl: exactMatch.regulatorVerifyUrl,
        snapshotDate: REGULATOR_SNAPSHOT_DATE,
        suspiciousSignal: false,
        summaryEn: `Domain '${primaryApex}' matches ${exactMatch.name} in KòbòGuard's curated ${exactMatch.regulator} snapshot (${REGULATOR_SNAPSHOT_DATE}). Still confirm requests inside the official app and never pay into a personal bank account.`,
        summaryPidgin: `Domain '${primaryApex}' match ${exactMatch.name} inside KòbòGuard ${exactMatch.regulator} list (${REGULATOR_SNAPSHOT_DATE}). Still check inside the official app and no ever pay money enter personal account.`,
      };
    }
  }

  // 2. Lookalike / brand-impersonation mismatch: mentions or embeds a curated brand on an unofficial domain!
  if (primaryApex) {
    for (const ent of CURATED_REGULATED_ENTITIES) {
      const domainStemHit = ent.aliases.some((alias) => {
        const compact = alias.replace(/\s+/g, "");
        return compact.length >= 4 && primaryApex.includes(compact);
      });
      const textHit = ent.aliases.some((alias) =>
        new RegExp(`\\b${escapeRx(alias)}\\b`, "i").test(low)
      );
      if (domainStemHit || textHit) {
        const officialList = ent.officialApexDomains.join(", ");
        return {
          status: "brand_domain_mismatch",
          matchedEntityName: ent.name,
          checkedDomain: primaryApex,
          officialDomains: ent.officialApexDomains,
          regulatorName: ent.regulator,
          regulatorVerifyUrl: ent.regulatorVerifyUrl,
          snapshotDate: REGULATOR_SNAPSHOT_DATE,
          suspiciousSignal: true,
          summaryEn: `Suspicious domain mismatch: this message references ${ent.name}, whose official website in our curated list is ${officialList}, not '${primaryApex}'.`,
          summaryPidgin: `Suspicious website mismatch: dis message mention ${ent.name}, wey get official website ${officialList}, no be '${primaryApex}'.`,
        };
      }
    }
  }

  // 3. Loan app or investment platform check against FCCPC / SEC snapshot
  const isInvestmentContext =
    /\b(?:invest(?:ment|ing)?\s+platform|daily\s+roi|guaranteed\s+(?:profit|returns?)|double\s+your\s+money|\d{2,3}%\s*(?:daily|weekly|monthly|roi|profit)|forex\s+investment|crypto\s+yield|ponzi|mining\s+plan|vip\s+trading)\b/i.test(
      low
    );
  const isLoanAppContext =
    /\b(?:loan\s+app|instant\s+loan|quick\s+loan|loan\s+disbursement|loan\s+activation\s+fee|processing\s+fee\s+before\s+loan|overdue\s+loan\s+defamation|download\s+.*\bloan\b.*\.apk)\b/i.test(
      low
    );

  if (isInvestmentContext || isLoanAppContext) {
    // Check if text names a curated entity without any suspicious domain
    const namedEntity = CURATED_REGULATED_ENTITIES.find((ent) =>
      ent.aliases.some((alias) => new RegExp(`\\b${escapeRx(alias)}\\b`, "i").test(low))
    );
    const hasHighRiskReturnOrFee =
      /\b(?:double\s+your\s+money|guaranteed\s+(?:profit|returns?)|[2-9]\d%\s*(?:daily|weekly)|100%\s*(?:daily|weekly|roi)|activation\s+fee|processing\s+fee\s+before|whatsapp\s+group|telegram\s+admin)\b/i.test(
        low
      );

    if (!namedEntity || hasHighRiskReturnOrFee) {
      const regLabel = isInvestmentContext ? "SEC Nigeria operator" : "FCCPC approved digital lender";
      const regUrl = isInvestmentContext ? SEC_CMO_LIST_URL : FCCPC_LENDER_LIST_URL;
      const domDetail = primaryDom
        ? ` Website '${primaryDom.domain}'${
            primaryDom.rdapAgeDays !== null ? ` was registered ${primaryDom.rdapAgeDays} days ago` : ""
          }${primaryDom.registrar ? ` via ${primaryDom.registrar}` : ""}${
            primaryDom.hostingCountry ? `, hosted in ${primaryDom.hostingCountry}` : ""
          }.`
        : "";
      return {
        status: "unlisted_lender_or_investment",
        matchedEntityName: namedEntity?.name ?? null,
        checkedDomain: primaryApex,
        officialDomains: namedEntity?.officialApexDomains ?? [],
        regulatorName: isInvestmentContext ? "SEC Nigeria" : "FCCPC",
        regulatorVerifyUrl: regUrl,
        snapshotDate: REGULATOR_SNAPSHOT_DATE,
        suspiciousSignal: true,
        summaryEn: hasHighRiskReturnOrFee && namedEntity
          ? `Suspicious offer using the name ${namedEntity.name}: legitimate ${regLabel}s do not promise guaranteed fast multipliers or ask for upfront loan activation fees into personal accounts.${domDetail} Check the official register at ${regUrl}.`
          : `Suspicious: this ${
              isInvestmentContext ? "investment offer" : "loan offer"
            } was not matched to an official domain in KòbòGuard's ${REGULATOR_SNAPSHOT_DATE} ${regLabel} snapshot.${domDetail} Regulator lists change, so verify directly on ${regUrl} before sending money or documents.`,
        summaryPidgin: `Suspicious: we no see dis ${
          isInvestmentContext ? "investment platform" : "loan app"
        } official website inside KòbòGuard ${REGULATOR_SNAPSHOT_DATE} ${regLabel} snapshot.${domDetail} Check ${regUrl} yourself before you send money or BVN.`,
      };
    }
  }

  // 4. Online vendor / Instagram or TikTok shop check
  const isVendorShopContext =
    /\b(?:instagram\s+(?:shop|vendor|store)|ig\s+vendor|tiktok\s+vendor|dm\s+to\s+order|no\s+pay(?:ment)?\s+on\s+delivery|pay\s+before\s+delivery|delivery\s+rider\s+fee|thrift\s+store|hair\s+vendor|gadget\s+store)\b/i.test(
      low
    ) || Boolean(primaryApex && /\.(?:shop|store|boutique|fashion|deals)$/i.test(primaryApex));

  if (
    isVendorShopContext &&
    primaryDom &&
    ((primaryDom.rdapAgeDays !== null && primaryDom.rdapAgeDays <= 180) ||
      /\b(?:no\s+pay(?:ment)?\s+on\s+delivery|pay\s+in\s+full\s+before)\b/i.test(low))
  ) {
    const evidenceParts: string[] = [];
    if (primaryDom.rdapAgeDays !== null) {
      evidenceParts.push(`registered ${primaryDom.rdapAgeDays} days ago`);
    }
    if (primaryDom.registrar) {
      evidenceParts.push(`registrar ${primaryDom.registrar}`);
    }
    if (primaryDom.hostingCountry) {
      evidenceParts.push(`hosted in ${primaryDom.hostingCountry}`);
    }
    if (primaryDom.certCount !== null) {
      evidenceParts.push(
        `${primaryDom.certCount} certificate record(s)${
          primaryDom.firstCertIssuedAt ? ` since ${primaryDom.firstCertIssuedAt}` : ""
        }`
      );
    }
    const evText = evidenceParts.length > 0 ? ` (${evidenceParts.join(", ")})` : "";
    return {
      status: "vendor_shop_caution",
      matchedEntityName: null,
      checkedDomain: primaryApex,
      officialDomains: [],
      regulatorName: "CAC / FCCPC",
      regulatorVerifyUrl: "https://search.cac.gov.ng/",
      snapshotDate: REGULATOR_SNAPSHOT_DATE,
      suspiciousSignal: true,
      summaryEn: `Suspicious vendor signals on '${primaryDom.domain}'${evText}. Confirm CAC registration, insist on escrow or payment on delivery after inspecting goods, and check that the bank account name matches the business name.`,
      summaryPidgin: `Suspicious vendor sign for '${primaryDom.domain}'${evText}. Check CAC registration, use escrow or pay-on-delivery after you see the load, and make sure bank account name match the shop name.`,
    };
  }

  return null;
}

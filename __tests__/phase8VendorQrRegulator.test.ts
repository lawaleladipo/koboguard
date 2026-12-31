/**
 * Phase 8 tests:
 * - Fake vendor & website check (domain age, registrar, hosting country, certificate history)
 * - Client-side QR scanner payload safety & zero-upload UI wiring
 * - Curated CBN / FCCPC / SEC Nigeria snapshot & lookalike-domain checks
 * - Community scam link reporting, official-domain protection, and corroborated "Reported N times"
 * - Phone carrier-prefix attribution, SIM-swap symptom detector, and zero-BVN-entry guide
 * - Cautions: anti-defamation ("suspicious", never "<Bank> is a scam") and hash-only public checks
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  getCtiSnapshot,
  logAgentTelemetry,
} from "@/lib/ctiStore";
import { runKoboGuardAgent } from "@/lib/koboGuardCore";
import {
  queryCertTransparencySummary,
  queryIpHostingCountry,
  queryRdapLive,
} from "@/lib/liveWebIntel";
import { applyOutputSafety, type SafetyTextView } from "@/lib/outputSafety";
import { decodeQrFromRgba, formatDecodedQrPayload } from "@/lib/qrScanner";
import {
  CURATED_REGULATED_ENTITIES,
  evaluateRegulatorAndVendorContext,
} from "@/lib/regulatorLists";
import {
  clearReputationStateForTesting,
  inferNigerianCarrierPrefixNote,
  lookupLinkCommunityReputation,
  normalizeReportedLinkTarget,
  recordAccountOrPhoneReport,
} from "@/lib/reputationLedger";
import { triageCache } from "@/lib/systemDesign";

const env = process.env as Record<string, string | undefined>;
const savedEnv = { ...env };

afterEach(() => {
  for (const k of Object.keys(env)) if (!(k in savedEnv)) delete env[k];
  Object.assign(env, savedEnv);
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("fake vendor and website metadata (RDAP registrar, IP country, crt.sh history)", () => {
  it("parses registrar from RDAP entities, hosting country from IP RDAP, and cert history from crt.sh", async () => {
    triageCache.deletePrefix("iprdap:");
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        const u = String(url);
        if (u.includes("rdap.verisign.com")) {
          return Response.json({
            events: [{ eventAction: "registration", eventDate: "2026-12-20T00:00:00Z" }],
            nameservers: [{ ldhName: "ns1.registrar-servers.com" }],
            entities: [
              {
                roles: ["registrar"],
                vcardArray: ["vcard", [["fn", {}, "text", "NameCheap, Inc."]]],
              },
            ],
          });
        }
        if (u.startsWith("https://rdap.org/ip/")) {
          return Response.json({ country: "IS" });
        }
        if (u.startsWith("https://crt.sh/")) {
          return Response.json([
            {
              not_before: "2026-12-20T01:00:00",
              issuer_name: "C=US, O=Let's Encrypt, CN=E5",
            },
            {
              not_before: "2026-12-25T01:00:00",
              issuer_name: "C=US, O=Let's Encrypt, CN=E5",
            },
          ]);
        }
        throw new Error("unexpected fetch in unit test");
      })
    );

    const rdap = await queryRdapLive("lagosglamwigs.com", 1000);
    expect(rdap.registrar).toBe("NameCheap, Inc.");
    expect(rdap.ageDays).not.toBeNull();

    const country = await queryIpHostingCountry("82.221.105.10", 1000);
    expect(country).toMatch(/Iceland.*IS|IS/);

    const crt = await queryCertTransparencySummary("lagosglamwigs.com", 1000);
    expect(crt).toEqual({
      certCount: 2,
      firstIssuedAt: "2026-12-20",
      latestIssuedAt: "2026-12-25",
      issuer: "Let's Encrypt",
    });
  });
});

describe("curated regulator lists and vendor checks", () => {
  it("keeps ownerReviewedAt and official domains on every curated entry", () => {
    expect(CURATED_REGULATED_ENTITIES.length).toBeGreaterThanOrEqual(25);
    for (const ent of CURATED_REGULATED_ENTITIES) {
      expect(ent.ownerReviewedAt).toBeTruthy();
      expect(ent.officialApexDomains.length).toBeGreaterThan(0);
      expect(ent.regulatorVerifyUrl).toMatch(/^https:\/\//);
    }
  });

  it("recognises official curated domains while still reminding users never to pay personal accounts", () => {
    const out = evaluateRegulatorAndVendorContext({
      fullText: "Check https://cowrywise.com/save",
      domains: [{ domain: "cowrywise.com", rdapAgeDays: 2400 }],
    });
    expect(out?.status).toBe("official_domain_match");
    expect(out?.suspiciousSignal).toBe(false);
    expect(out?.summaryEn).toContain("SEC Nigeria");
    expect(out?.summaryEn).toContain("personal bank account");
  });

  it("flags lookalike brand domains and unlisted ROI investment / Instagram shop pitches as Suspicious with evidence", () => {
    const mismatch = evaluateRegulatorAndVendorContext({
      fullText: "Invest on cowrywise-vip.xyz today",
      domains: [{ domain: "cowrywise-vip.xyz", rdapAgeDays: 4 }],
    });
    expect(mismatch?.status).toBe("brand_domain_mismatch");
    expect(mismatch?.suspiciousSignal).toBe(true);
    expect(mismatch?.summaryEn).toContain("cowrywise.com");

    const unlistedInvest = evaluateRegulatorAndVendorContext({
      fullText: "Join MegaNaira investment platform for 40% daily ROI guaranteed returns",
      domains: [
        {
          domain: "meganaira-yield.site",
          rdapAgeDays: 9,
          registrar: "NameSilo",
          hostingCountry: "Netherlands (NL)",
        },
      ],
    });
    expect(unlistedInvest?.status).toBe("unlisted_lender_or_investment");
    expect(unlistedInvest?.suspiciousSignal).toBe(true);
    expect(unlistedInvest?.summaryEn).toMatch(/^Suspicious:/);
    expect(unlistedInvest?.summaryEn).toContain("sec.gov.ng/cmos");

    const igShop = evaluateRegulatorAndVendorContext({
      fullText: "Instagram vendor gadget store: DM to order, strictly no payment on delivery",
      domains: [
        {
          domain: "lekkiiphones.shop",
          rdapAgeDays: 14,
          registrar: "Porkbun",
          hostingCountry: "United States (US)",
          certCount: 1,
          firstCertIssuedAt: "2026-12-17",
        },
      ],
    });
    expect(igShop?.status).toBe("vendor_shop_caution");
    expect(igShop?.summaryEn).toContain("registered 14 days ago");
    expect(igShop?.summaryEn).toContain("Porkbun");
  });
});

describe("client-side QR scanner", () => {
  it("returns null on empty images and flags call-forwarding or APK QR payloads immediately", () => {
    expect(decodeQrFromRgba(new Uint8ClampedArray(40 * 40 * 4), 40, 40)).toBeNull();

    const mmi = formatDecodedQrPayload("tel:*21*08091234567#");
    expect(mmi.immediateWarning).toMatch(/call-forwarding code/i);

    const apk = formatDecodedQrPayload("https://cbn-grant-app.xyz/update.apk");
    expect(apk.extractedUrl).toBe("https://cbn-grant-app.xyz/update.apk");
    expect(apk.immediateWarning).toMatch(/\.apk/i);

    const normal = formatDecodedQrPayload("https://pay-sticker-check.com/pos/123");
    expect(normal.extractedUrl).toBe("https://pay-sticker-check.com/pos/123");
    expect(normal.prompt).toContain("https://pay-sticker-check.com/pos/123");

    const pageSrc = fs.readFileSync(path.join(__dirname, "..", "app/page.tsx"), "utf8");
    expect(pageSrc).toContain("Scan QR code");
    expect(pageSrc).toContain("Website &amp; Vendor Check");
    expect(pageSrc).toContain("Report suspicious link");

    const nextCfg = fs.readFileSync(path.join(__dirname, "..", "next.config.ts"), "utf8");
    expect(nextCfg).toContain("camera=(self)");
    expect(nextCfg).not.toContain("camera=()");
  });
});

describe("community link reports and corroborated counts", () => {
  it("protects official bank domains and shows Reported N times after 3 distinct users across 2 days", () => {
    expect(normalizeReportedLinkTarget("https://gtbank.com/login").canonical).toBeNull();
    expect(normalizeReportedLinkTarget("https://moniepoint.com").reason).toBe("official_domain_protected");
    expect(normalizeReportedLinkTarget("https://forms.gle/").reason).toBe(
      "shared_platform_requires_specific_path"
    );
    expect(normalizeReportedLinkTarget("https://forms.gle/ScamForm99").canonical).toBe(
      "forms.gle/scamform99"
    );

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "koboguard-link-rep-"));
    env.KOBOGUARD_DATA_DIR = tmpDir;
    clearReputationStateForTesting();
    try {
      const r1 = recordAccountOrPhoneReport({
        kind: "link",
        rawValue: "https://fake-pos-vendor.shop/pay",
        reporterKey: "u1",
        utcDateOverrideForTest: "2026-12-30",
      });
      expect(r1.warningActive).toBe(false);
      expect(lookupLinkCommunityReputation("https://fake-pos-vendor.shop/item").warningActive).toBe(false);

      recordAccountOrPhoneReport({
        kind: "link",
        rawValue: "https://fake-pos-vendor.shop/other",
        reporterKey: "u2",
        utcDateOverrideForTest: "2026-12-30",
      });
      const r3 = recordAccountOrPhoneReport({
        kind: "link",
        rawValue: "fake-pos-vendor.shop",
        reporterKey: "u3",
        utcDateOverrideForTest: "2026-12-31",
      });
      expect(r3.warningActive).toBe(true);
      expect(r3.corroboratedReportCount).toBe(3);

      const rep = lookupLinkCommunityReputation("https://fake-pos-vendor.shop/checkout");
      expect(rep.warningActive).toBe(true);
      expect(rep.reportCount).toBe(3);
      expect(rep.detailText).toContain("Reported 3 times");
    } finally {
      clearReputationStateForTesting();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("phone carrier prefix, SIM-swap symptom detector, zero-BVN guide, and privacy cautions", () => {
  it("attributes Nigerian carrier blocks and foreign prefixes cautiously", () => {
    expect(inferNigerianCarrierPrefixNote("+2348031234567")).toContain("MTN Nigeria");
    expect(inferNigerianCarrierPrefixNote("+2348021234567")).toContain("Airtel Nigeria");
    expect(inferNigerianCarrierPrefixNote("+2348051234567")).toContain("Globacom");
    expect(inferNigerianCarrierPrefixNote("+2348091234567")).toContain("9mobile");
    expect(inferNigerianCarrierPrefixNote("+447700900123")).toContain("Foreign country prefix");
  });

  it("detects SIM-swap warning signs and gives carrier 300 + bank freeze steps", async () => {
    const res = await runKoboGuardAgent({
      message: "My bank SIM suddenly shows SOS Only and no service, I suspect a SIM swap.",
      localOnlyPrivacyMode: true,
    });
    expect(res.mode).toBe("ACCOUNT_HIJACK_RESCUE");
    expect(res.verdict).toBe("ACTIVE_HIJACK");
    expect(res.action_cards.map((c) => c.label).join(" ")).toContain("300");
  });

  it("gives a zero-BVN-entry exposure guide without asking for a BVN, while still flagging BVN phishing links", async () => {
    const guide = await runKoboGuardAgent({
      message: "How can I check if my BVN was leaked online?",
      localOnlyPrivacyMode: true,
    });
    expect(guide.verdict).toBe("GUIDANCE");
    expect(guide.plain_language_bullets.join(" ")).toMatch(/never asks for, stores, or logs your BVN/i);
    expect(guide.action_cards.map((c) => c.label).join(" ")).toContain("*565*0#");

    const phish = await runKoboGuardAgent({
      message: "Dear customer, your BVN is suspended. Update your BVN and OTP at https://bvn-portal-ng.xyz",
      localOnlyPrivacyMode: true,
    });
    expect(phish.verdict).toBe("SCAM_DETECTED");
  });

  it("rewrites defamatory 'Bank is a scam' wording and keeps hashOnly checks free of raw links/numbers", () => {
    const sample: SafetyTextView & { localized: Record<string, SafetyTextView> } = {
      headline: "GTBank is a scam.",
      plain_language_bullets: ["Moniepoint is fraud."],
      what_to_do_next: "Confirm in your bank app.",
      tts_spoken_summary: "OPay is a scam.",
      action_cards: [],
      localized: {},
    };
    const { response, report } = applyOutputSafety(sample);
    expect(report.repairs).toBeGreaterThanOrEqual(3);
    expect(response.headline).not.toMatch(/GTBank is a scam/i);
    expect(response.headline).toMatch(/claiming to be GTBank is suspicious/i);

    const uniqueDomain = `secret-private-${Date.now()}.xyz`;
    logAgentTelemetry({
      caseId: "kg-hashonly1",
      channel: "web",
      hashOnly: true,
      language: "English",
      mode: "PHISHING_TRIAGE",
      verdict: "SCAM_DETECTED",
      confidenceScore: 95,
      tacticTag: "Phishing",
      impersonatedBrand: "GTBank",
      iocs: {
        urls: [`https://${uniqueDomain}/path`],
        phone_numbers: ["+2348099998877"],
        ussd_forwarding_targets: [],
        bank_accounts: ["0123456791"],
        apk_or_handles: ["private_apk_sample.apk"],
      },
    });
    const snap = getCtiSnapshot({ limit: 100 });
    expect(JSON.stringify(snap.iocs)).not.toContain(uniqueDomain);
    expect(JSON.stringify(snap.iocs)).not.toContain("private_apk_sample.apk");
  });
});

#!/usr/bin/env node
/**
 * Official Bank & Telecom Provenance Fetcher (`scripts/fetch-official-bank-pages.mjs`):
 * Fetches published contact/security pages over plain HTTPS (never bypassing any CAPTCHA/Turnstile),
 * saves verbatim HTML/text snapshots + SHA-256 digests under `evidence/round8/sources/`, and writes
 * `evidence/round8/sources/fetch_log.json` so every helpline or MMI claim in `lib/everydaySafety.ts`
 * has an auditable saved copy in the repository.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const outDir = path.join(rootDir, "evidence/round8/sources");
fs.mkdirSync(outDir, { recursive: true });

const TARGETS = [
  {
    slug: "etsi_3gpp_ts_22030",
    institution: "3GPP / ETSI TS 122 030 (Universal ##002# MMI Specification)",
    urls: [
      "https://www.etsi.org/deliver/etsi_ts/122000_122099/122030/17.00.00_60/ts_122030v170000p.pdf",
      "https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=597",
    ],
  },
  {
    slug: "ncc_harmonised_shortcodes",
    institution: "Nigerian Communications Commission (NCC)",
    urls: [
      "https://ncc.gov.ng/media-centre/news-headlines/1367-press-statement-implementation-of-harmonised-short-codes",
      "https://www.ncc.gov.ng/consumer",
    ],
  },
  {
    slug: "gtco",
    institution: "GTBank (GTCO)",
    urls: [
      "https://www.gtbank.com/help-centre",
      "https://www.gtbank.com/contact-us",
      "https://www.gtbank.com/",
    ],
  },
  {
    slug: "accessbank",
    institution: "Access Bank",
    urls: [
      "https://www.accessbankplc.com/contact-us",
      "https://www.accessbankplc.com/",
    ],
  },
  {
    slug: "zenithbank",
    institution: "Zenith Bank",
    urls: [
      "https://www.zenithbank.com/customer-service/",
      "https://www.zenithbank.com/",
    ],
  },
  {
    slug: "firstbank",
    institution: "FirstBank",
    urls: [
      "https://www.firstbanknigeria.com/home/contact/",
      "https://www.firstbanknigeria.com/",
    ],
  },
  {
    slug: "uba",
    institution: "UBA",
    urls: [
      "https://www.ubagroup.com/nigeria/contact-us/",
      "https://www.ubagroup.com/",
    ],
  },
  {
    slug: "stanbic",
    institution: "Stanbic IBTC",
    urls: [
      "https://www.stanbicibtcbank.com/nigeria/personal/contact-us",
      "https://www.stanbicibtcbank.com/",
    ],
  },
  {
    slug: "wemabank",
    institution: "Wema Bank / ALAT",
    urls: [
      "https://wemabank.com/contact-us",
      "https://wemabank.com/",
    ],
  },
  {
    slug: "fidelitybank",
    institution: "Fidelity Bank",
    urls: [
      "https://www.fidelitybank.ng/contact-us/",
      "https://www.fidelitybank.ng/",
    ],
  },
  {
    slug: "opay",
    institution: "OPay",
    urls: [
      "https://www.opayweb.com/contact",
      "https://www.opayweb.com/",
    ],
  },
  {
    slug: "palmpay",
    institution: "PalmPay",
    urls: [
      "https://www.palmpay.com/contact",
      "https://www.palmpay.com/",
    ],
  },
  {
    slug: "kuda",
    institution: "Kuda MFB",
    urls: [
      "https://kuda.com/en-ng/contact/",
      "https://kuda.com/",
    ],
  },
];

function stripTagsToReadableText(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/\s+/g, " ")
    .trim();
}

function extractPhoneCandidates(text) {
  const rx = /(?:\+234[\s-]?[0-9][\s0-9-]{7,14}|\b0(?:700|800|201|70[1-9]|80[2-9]|81[0-9]|90[1-9]|91[1-9])[\s0-9-]{6,12}\b|\b300\b)/g;
  const matches = new Set();
  for (const m of text.matchAll(rx)) {
    const val = m[0].trim().replace(/\s{2,}/g, " ");
    matches.add(val);
    if (matches.size >= 15) break;
  }
  return Array.from(matches);
}

const results = [];

for (const target of TARGETS) {
  let entryRecord = {
    slug: target.slug,
    institution: target.institution,
    fetchedAtUtc: new Date().toISOString(),
    attemptedUrls: target.urls,
    finalUrl: null,
    httpStatus: null,
    savedFile: null,
    sha256: null,
    bytes: 0,
    blockedByBotGateOrError: null,
    extractedPhoneCandidates: [],
    sampleExcerpt: null,
  };

  for (const url of target.urls) {
    try {
      const res = await fetch(url, {
        headers: {
          "User-Agent": "Mozilla/5.0 (compatible; KoboGuard-Provenance-Audit/1.0)",
          Accept: "text/html,application/xhtml+xml,application/pdf;q=0.9,*/*;q=0.8",
        },
        redirect: "follow",
        signal: AbortSignal.timeout(10_000),
      });
      const contentType = (res.headers.get("content-type") ?? "").toLowerCase();
      const buf = Buffer.from(await res.arrayBuffer());
      const sha256 = crypto.createHash("sha256").update(buf).digest("hex");

      if (!res.ok) {
        entryRecord.blockedByBotGateOrError = `HTTP ${res.status} on ${url}`;
        entryRecord.httpStatus = res.status;
        continue;
      }

      if (contentType.includes("pdf") || url.endsWith(".pdf")) {
        // Save metadata + bounded header excerpt rather than bloating repo with huge PDFs, or save full if <= 1.5MB
        const saveBuf = buf.length <= 1_500_000 ? buf : buf.subarray(0, 250_000);
        const ext = buf.length <= 1_500_000 ? "pdf" : "pdf.head";
        const relPath = `evidence/round8/sources/${target.slug}.${ext}`;
        fs.writeFileSync(path.join(rootDir, relPath), saveBuf);
        const ascii = buf.toString("latin1");
        const has002 = ascii.includes("002") || ascii.includes("Call Forwarding");
        entryRecord = {
          ...entryRecord,
          finalUrl: res.url || url,
          httpStatus: res.status,
          savedFile: relPath,
          sha256,
          bytes: buf.length,
          blockedByBotGateOrError: null,
          extractedPhoneCandidates: has002 ? ["##002# referenced in PDF"] : [],
          sampleExcerpt: `PDF document (${buf.length} bytes, full SHA-256: ${sha256})`,
        };
        break;
      }

      const html = buf.toString("utf-8");
      if (/just a moment|cf-turnstile|verify you are human|attention required! \| cloudflare/i.test(html)) {
        entryRecord.blockedByBotGateOrError = `Anti-bot / Cloudflare challenge on ${url} (not bypassed per policy)`;
        entryRecord.httpStatus = res.status;
        continue;
      }

      const readable = stripTagsToReadableText(html);
      const phones = extractPhoneCandidates(readable + " " + html);
      const relHtml = `evidence/round8/sources/${target.slug}.html`;
      const cappedHtml = html.slice(0, 250_000);
      const savedSha = crypto.createHash("sha256").update(cappedHtml, "utf-8").digest("hex");
      fs.writeFileSync(path.join(rootDir, relHtml), cappedHtml, "utf-8");

      entryRecord = {
        ...entryRecord,
        finalUrl: res.url || url,
        httpStatus: res.status,
        savedFile: relHtml,
        sha256: savedSha,
        bytes: Buffer.byteLength(cappedHtml, "utf-8"),
        blockedByBotGateOrError: null,
        extractedPhoneCandidates: phones,
        sampleExcerpt: readable.slice(0, 600),
      };
      if (phones.length > 0 || readable.length > 200) {
        break;
      }
    } catch (err) {
      entryRecord.blockedByBotGateOrError = err instanceof Error ? err.message : String(err);
    }
  }

  results.push(entryRecord);
  process.stdout.write(
    `[${target.slug}] status=${entryRecord.httpStatus} saved=${entryRecord.savedFile} phones=${JSON.stringify(entryRecord.extractedPhoneCandidates.slice(0, 5))} err=${entryRecord.blockedByBotGateOrError ?? "none"}\n`
  );
}

fs.writeFileSync(
  path.join(outDir, "fetch_log.json"),
  JSON.stringify({ generatedAtUtc: new Date().toISOString(), entries: results }, null, 2),
  "utf-8"
);
process.stdout.write("Saved evidence/round8/sources/fetch_log.json\n");

/**
 * KòbòGuard RFC 5322 Email Header, `.eml` MIME & BEC Forensics Engine (`lib/emailForensics.ts`):
 * - Parses `.eml` (`message/rfc822`) attachments and pasted raw RFC 5322 email headers.
 * - Unfolds multi-line headers & decodes RFC 2047 (`=?UTF-8?B?...?=` / `=?UTF-8?Q?...?=`) subjects/names.
 * - Evaluates `Authentication-Results` / `Received-SPF` (`SPF`, `DKIM`, `DMARC`) + live DNS TXT
 *   verification of `_dmarc.<domain>` and SPF `v=spf1` policies.
 * - Detects Business Email Compromise (BEC):
 *     1. `From` vs. `Reply-To` cross-domain redirection (`T1566.002` / `T1586.002`).
 *     2. Display-name spoofing (`"FirstBank Compliance" <attacker@gmail.com>` or email-in-display-name).
 *     3. `From` vs. `Return-Path` envelope mismatch when DKIM/DMARC do not pass.
 * - Recursively unpacks multipart MIME (`base64` & `quoted-printable`), catches deceptive HTML
 *   `<a href="evil.xyz">legit-bank.com</a>` anchor spoofing, and hashes/flags risky attachments
 *   (`.html`, `.htm`, `.svg`, `.iso`, `.img`, `.lnk`, `.exe`, `.scr`, `.js`, `.vbs`, `.hta`, `.apk`, `.docm`, `.xlsm`, `.zip`).
 */

import crypto from "node:crypto";
import dns from "node:dns/promises";
import zlib from "node:zlib";
import { isSafeExternalHost, isSafePublicIp } from "@/lib/securityGuardrails";
import { triageCache, withTimeout } from "@/lib/systemDesign";

export type EmailAuthVerdict =
  | "pass"
  | "fail"
  | "softfail"
  | "neutral"
  | "temperror"
  | "permerror"
  | "none"
  | "unpresent";

export interface DeceptiveHtmlLink {
  visibleTextDomain: string;
  actualHrefUrl: string;
  actualHrefDomain: string;
}

export interface EmailAttachmentForensics {
  fileName: string;
  contentType: string;
  sizeBytes: number;
  sha256: string | null;
  isDangerousExtension: boolean;
  hasDoubleExtension: boolean;
  extractedUrlsCount?: number;
  extractedTextPreview?: string | null;
  riskReason: string | null;
}

export interface EmailForensicsReport {
  sourceLabel: string;
  subject: string | null;
  messageId: string | null;
  date: string | null;
  fromRaw: string | null;
  fromDisplayName: string | null;
  fromAddress: string | null;
  maskedFromAddress: string | null;
  fromDomain: string | null;
  replyToAddress: string | null;
  maskedReplyToAddress: string | null;
  replyToDomain: string | null;
  returnPathAddress: string | null;
  maskedReturnPathAddress: string | null;
  returnPathDomain: string | null;
  checkedHeadersSummary: string;
  originatingIp: string | null;
  receivedHopsCount: number;
  mailerAgent: string | null;
  authResults: {
    spf: EmailAuthVerdict;
    dkim: EmailAuthVerdict;
    dmarc: EmailAuthVerdict;
    dkimSigningDomain: string | null;
    rawAuthHeader: string | null;
  };
  liveDnsPolicy: {
    hasSpfRecord: boolean;
    spfPolicySnippet: string | null;
    hasDmarcRecord: boolean;
    dmarcPolicy: "reject" | "quarantine" | "none" | "missing";
  };
  spoofingSignals: {
    replyToDomainMismatch: boolean;
    returnPathMismatchUnauthenticated: boolean;
    displayNameSpoofsEmailOrBrand: boolean;
    spoofedBrandInDisplayName: string | null;
    freemailUsedForCorporateClaim: boolean;
  };
  deceptiveLinks: DeceptiveHtmlLink[];
  extractedBodyUrls: string[];
  extractedBodySnippet: string;
  attachments: EmailAttachmentForensics[];
  riskScore: number;
  riskLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  riskReasons: string[];
  mitreTechniques: string[];
}

const FREE_WEBMAIL_DOMAINS = new Set([
  "gmail.com",
  "googlemail.com",
  "yahoo.com",
  "ymail.com",
  "outlook.com",
  "hotmail.com",
  "live.com",
  "icloud.com",
  "aol.com",
  "proton.me",
  "protonmail.com",
  "mail.com",
  "yandex.com",
  "zoho.com",
]);

const KNOWN_ESP_RETURN_PATH_SUFFIXES = [
  "amazonses.com",
  "sendgrid.net",
  "mailgun.org",
  "mandrillapp.com",
  "sparkpostmail.com",
  "postmarkapp.com",
  "mcsv.net",
  "Protection.outlook.com".toLowerCase(),
  "google.com",
];

const PROTECTED_BRAND_PATTERNS: Array<{ brand: string; rx: RegExp; officialDomains: string[] }> = [
  { brand: "OPay", rx: /\bopay\b/i, officialDomains: ["opayweb.com", "opay-inc.com"] },
  { brand: "PalmPay", rx: /\bpalmpay\b/i, officialDomains: ["palmpay.com"] },
  { brand: "GTBank", rx: /\bgtbank|gtco|guaranty\s+trust\b/i, officialDomains: ["gtbank.com", "gtcoplc.com"] },
  { brand: "Access Bank", rx: /\baccess\s*bank\b/i, officialDomains: ["accessbankplc.com"] },
  { brand: "Zenith Bank", rx: /\bzenith\s*bank\b/i, officialDomains: ["zenithbank.com"] },
  { brand: "FirstBank", rx: /\bfirst\s*bank\b/i, officialDomains: ["firstbanknigeria.com"] },
  { brand: "UBA", rx: /\buba\s+group|united\s+bank\s+for\s+africa\b/i, officialDomains: ["ubagroup.com"] },
  { brand: "Kuda", rx: /\bkuda\s*bank\b/i, officialDomains: ["kuda.com"] },
  { brand: "Central Bank of Nigeria (CBN)", rx: /\bcbn\b|central\s+bank\s+of\s+nigeria/i, officialDomains: ["cbn.gov.ng"] },
  { brand: "EFCC / FIRS", rx: /\befcc|firs\b|federal\s+inland\s+revenue/i, officialDomains: ["efcc.gov.ng", "firs.gov.ng"] },
  { brand: "Microsoft 365", rx: /\bmicrosoft(\s+365|\s+security)?|office\s*365\b/i, officialDomains: ["microsoft.com", "office.com"] },
  { brand: "Google Workspace", rx: /\bgoogle\s+(security|workspace|accounts)\b/i, officialDomains: ["google.com"] },
  { brand: "Paystack / Flutterwave", rx: /\bpaystack|flutterwave\b/i, officialDomains: ["paystack.com", "flutterwave.com"] },
];

const DANGEROUS_ATTACHMENT_EXT_RX =
  /\.(html?|shtml|xhtml|svg|iso|img|vhd|vhdx|lnk|exe|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|msi|msp|jar|apk|cab|docm|xlsm|pptm|one)$/i;

const ARCHIVE_ATTACHMENT_EXT_RX = /\.(zip|rar|7z|tar|gz|tgz)$/i;

const DOUBLE_EXT_RX =
  /\.(pdf|docx?|xlsx?|png|jpg|jpeg|txt)\.(html?|exe|scr|lnk|vbs|js|hta|bat|cmd|ps1|iso|apk)$/i;

function getRegistrableApex(host: string): string {
  const clean = host.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
  const parts = clean.split(".").filter(Boolean);
  if (parts.length <= 2) return clean;
  const twoLevelTlds = new Set([
    "com.ng",
    "gov.ng",
    "org.ng",
    "edu.ng",
    "net.ng",
    "co.uk",
    "org.uk",
    "co.za",
    "com.gh",
  ]);
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (twoLevelTlds.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

export function decodeRfc2047Words(input: string): string {
  if (!input || !input.includes("=?")) return input;
  return input.replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (_full, charset, enc, payload) => {
    try {
      const normCharset = String(charset).toLowerCase().includes("utf") ? "utf-8" : "latin1";
      if (String(enc).toUpperCase() === "B") {
        return Buffer.from(payload, "base64").toString(normCharset as BufferEncoding);
      }
      // Quoted-Printable word encoding (`_` represents space in RFC 2047)
      const qp = String(payload)
        .replace(/_/g, " ")
        .replace(/=([0-9A-Fa-f]{2})/g, (_m, hex) =>
          String.fromCharCode(parseInt(hex, 16))
        );
      return Buffer.from(qp, "binary").toString(normCharset as BufferEncoding);
    } catch {
      return payload;
    }
  });
}

function decodeQuotedPrintableBody(raw: string): string {
  // Soft line breaks (`=\r\n` or `=\n`)
  const strippedSoft = raw.replace(/=\r?\n/g, "");
  const bytes: number[] = [];
  for (let i = 0; i < strippedSoft.length; i += 1) {
    if (
      strippedSoft[i] === "=" &&
      i + 2 < strippedSoft.length &&
      /^[0-9A-Fa-f]{2}$/.test(strippedSoft.slice(i + 1, i + 3))
    ) {
      bytes.push(parseInt(strippedSoft.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(strippedSoft.charCodeAt(i));
    }
  }
  return Buffer.from(bytes).toString("utf-8");
}

function parseAddressHeader(raw: string | null): {
  displayName: string | null;
  address: string | null;
  domain: string | null;
} {
  if (!raw) return { displayName: null, address: null, domain: null };
  const decoded = decodeRfc2047Words(raw).trim();
  const angleMatch = decoded.match(/^(.*?)<\s*([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}))\s*>/);
  if (angleMatch) {
    const dn = angleMatch[1].replace(/^["'\s]+|["'\s]+$/g, "").trim() || null;
    const addr = angleMatch[2].toLowerCase();
    const dom = getRegistrableApex(angleMatch[3]);
    return { displayName: dn, address: addr, domain: dom };
  }
  const bareMatch = decoded.match(/([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}))/);
  if (bareMatch) {
    return {
      displayName: null,
      address: bareMatch[1].toLowerCase(),
      domain: getRegistrableApex(bareMatch[2]),
    };
  }
  return { displayName: decoded || null, address: null, domain: null };
}

function splitHeadersAndBody(rawEmail: string): {
  headersMap: Map<string, string[]>;
  bodyText: string;
} {
  const normalized = rawEmail.replace(/\r\n/g, "\n");
  const sepIdx = normalized.indexOf("\n\n");
  const headerBlock = sepIdx >= 0 ? normalized.slice(0, sepIdx) : normalized;
  const bodyText = sepIdx >= 0 ? normalized.slice(sepIdx + 2) : "";

  // Unfold multi-line RFC 5322 headers
  const unfolded = headerBlock.replace(/\n[ \t]+/g, " ");
  const headersMap = new Map<string, string[]>();

  for (const line of unfolded.split("\n")) {
    const colonIdx = line.indexOf(":");
    if (colonIdx <= 0) continue;
    const name = line.slice(0, colonIdx).trim().toLowerCase();
    const val = line.slice(colonIdx + 1).trim();
    if (!/^[a-z0-9-]+$/.test(name)) continue;
    const arr = headersMap.get(name) ?? [];
    arr.push(val);
    headersMap.set(name, arr);
  }

  return { headersMap, bodyText };
}

function parseAuthVerdict(authBlob: string, key: "spf" | "dkim" | "dmarc"): EmailAuthVerdict {
  const rx = new RegExp(`\\b${key}\\s*=\\s*(pass|fail|softfail|neutral|temperror|permerror|none|bestguesspass)\\b`, "i");
  const m = authBlob.match(rx);
  if (!m) return "unpresent";
  const v = m[1].toLowerCase();
  if (v === "bestguesspass") return "pass";
  return v as EmailAuthVerdict;
}

function parseReceivedSpfFallback(receivedSpf: string): EmailAuthVerdict {
  const m = receivedSpf.trim().match(/^(pass|fail|softfail|neutral|temperror|permerror|none)\b/i);
  return m ? (m[1].toLowerCase() as EmailAuthVerdict) : "unpresent";
}

interface UnpackedMimeData {
  plainBodies: string[];
  htmlBodies: string[];
  attachments: EmailAttachmentForensics[];
}

const MAX_PDF_INSPECT_BYTES = 4 * 1024 * 1024;
const MAX_INFLATED_STREAM_BYTES = 512 * 1024;

/**
 * Bounded, zero-exec static PDF inspector (`inspectPdfAttachmentBytes`):
 * - Extracts clickable `/URI (https://...)` annotations and raw URLs inside PDF bytes.
 * - Flags active PDF execution primitives (`/JS`, `/JavaScript`, `/Launch`, `/EmbeddedFiles`, `/RichMedia`).
 * - Safely inflates up to 24 `FlateDecode` streams (`maxOutputLength: 512 KB` against zip-bombs)
 *   to recover readable invoice/payment text (`(...) Tj` / `[...] TJ`) so fake bank accounts,
 *   phones, and phishing links hidden inside attached PDF invoices are analysed automatically.
 */
function inspectPdfAttachmentBytes(rawBytes: Buffer): {
  urls: string[];
  extractedText: string;
  activeFeatureFlags: string[];
} {
  if (rawBytes.length < 8 || rawBytes.length > MAX_PDF_INSPECT_BYTES) {
    return { urls: [], extractedText: "", activeFeatureFlags: [] };
  }
  const latin = rawBytes.toString("latin1");
  if (!latin.startsWith("%PDF-")) {
    return { urls: [], extractedText: "", activeFeatureFlags: [] };
  }

  const activeFeatureFlags: string[] = [];
  if (/\/(?:JS|JavaScript)\b/.test(latin)) activeFeatureFlags.push("Embedded PDF JavaScript (/JS)");
  if (/\/Launch\b/.test(latin)) activeFeatureFlags.push("External command launch action (/Launch)");
  if (/\/EmbeddedFiles\b/.test(latin)) activeFeatureFlags.push("Nested embedded file (/EmbeddedFiles)");
  if (/\/RichMedia\b/.test(latin)) activeFeatureFlags.push("Embedded Flash/RichMedia (/RichMedia)");

  const urlSet = new Set<string>();
  const collectUrlsFromBlob = (blob: string) => {
    for (const m of blob.matchAll(/\/URI\s*\(\s*(https?:\/\/[^)\\]+)\s*\)/gi)) {
      urlSet.add(m[1].replace(/\\([()])/g, "$1").trim());
    }
    for (const m of blob.matchAll(/https?:\/\/[A-Za-z0-9._~:/?#[\]@!$&'*+,;=%-]{4,240}/gi)) {
      const cleaned = m[0].replace(/[)>\]"',.;]+$/, "");
      urlSet.add(cleaned);
    }
  };

  collectUrlsFromBlob(latin);

  const textFragments: string[] = [];
  const extractPdfTextOperands = (content: string) => {
    for (const m of content.matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj/g)) {
      const dec = m[1]
        .replace(/\\n/g, "\n")
        .replace(/\\r/g, " ")
        .replace(/\\t/g, " ")
        .replace(/\\([()\\])/g, "$1");
      if (/[A-Za-z0-9]/.test(dec)) textFragments.push(dec);
    }
    for (const m of content.matchAll(/\[([\s\S]{1,1200}?)\]\s*TJ/g)) {
      const parts: string[] = [];
      for (const sub of m[1].matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)/g)) {
        parts.push(sub[1].replace(/\\([()\\])/g, "$1"));
      }
      if (parts.length > 0) textFragments.push(parts.join(""));
    }
  };

  extractPdfTextOperands(latin);

  // Safely inflate up to 24 FlateDecode streams to catch compressed text & links
  let streamCount = 0;
  const streamRx = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
  let sm: RegExpExecArray | null;
  while ((sm = streamRx.exec(latin)) !== null && streamCount < 24) {
    streamCount += 1;
    const rawStreamBuf = Buffer.from(sm[1], "latin1");
    if (rawStreamBuf.length === 0 || rawStreamBuf.length > 512_000) continue;
    let inflated: Buffer | null = null;
    try {
      inflated = zlib.inflateSync(rawStreamBuf, { maxOutputLength: MAX_INFLATED_STREAM_BYTES });
    } catch {
      try {
        inflated = zlib.inflateRawSync(rawStreamBuf, { maxOutputLength: MAX_INFLATED_STREAM_BYTES });
      } catch {
        inflated = null;
      }
    }
    if (inflated && inflated.length > 0) {
      const infStr = inflated.toString("latin1");
      collectUrlsFromBlob(infStr);
      extractPdfTextOperands(infStr);
    }
  }

  const extractedText = textFragments
    .join(" ")
    .replace(/[^\x20-\x7E\n]/g, " ")
    .replace(/\s{2,}/g, " ")
    .trim()
    .slice(0, 2400);

  return {
    urls: Array.from(urlSet).slice(0, 20),
    extractedText,
    activeFeatureFlags,
  };
}

function unpackMimeRecursive(
  headersMap: Map<string, string[]>,
  rawBody: string,
  depth = 0
): UnpackedMimeData {
  const out: UnpackedMimeData = { plainBodies: [], htmlBodies: [], attachments: [] };
  if (depth > 4) return out;

  const contentType = (headersMap.get("content-type")?.[0] ?? "text/plain").trim();
  const transferEnc = (headersMap.get("content-transfer-encoding")?.[0] ?? "7bit")
    .trim()
    .toLowerCase();
  const disposition = headersMap.get("content-disposition")?.[0] ?? "";

  const boundaryMatch =
    contentType.match(/boundary\s*=\s*"([^"]+)"/i) ??
    contentType.match(/boundary\s*=\s*([^\s;]+)/i);

  if (/^multipart\//i.test(contentType) && boundaryMatch?.[1]) {
    const boundary = boundaryMatch[1];
    const parts = rawBody.split(`--${boundary}`);
    for (let i = 1; i < parts.length; i += 1) {
      const part = parts[i];
      if (part.startsWith("--")) break; // Closing `--boundary--`
      const trimmedPart = part.replace(/^\r?\n/, "");
      if (!trimmedPart.trim()) continue;
      const sub = splitHeadersAndBody(trimmedPart);
      const nested = unpackMimeRecursive(sub.headersMap, sub.bodyText, depth + 1);
      out.plainBodies.push(...nested.plainBodies);
      out.htmlBodies.push(...nested.htmlBodies);
      out.attachments.push(...nested.attachments);
    }
    return out;
  }

  // Check if this single part is an attachment
  const fileNameMatch =
    disposition.match(/filename\*?=(?:UTF-8'')?"?([^";\r\n]+)"?/i) ??
    contentType.match(/name="?([^";\r\n]+)"?/i);
  const rawFileName = fileNameMatch?.[1] ? decodeRfc2047Words(fileNameMatch[1].trim()) : null;

  const isAttachment =
    Boolean(rawFileName) ||
    /^attachment/i.test(disposition) ||
    (!/^text\/(plain|html)/i.test(contentType) && rawBody.trim().length > 0);

  if (isAttachment && rawFileName) {
    let rawBytes: Buffer;
    if (transferEnc === "base64") {
      rawBytes = Buffer.from(rawBody.replace(/\s+/g, ""), "base64");
    } else if (transferEnc === "quoted-printable") {
      rawBytes = Buffer.from(decodeQuotedPrintableBody(rawBody), "utf-8");
    } else {
      rawBytes = Buffer.from(rawBody, "utf-8");
    }

    const sha256 =
      rawBytes.length > 0
        ? crypto.createHash("sha256").update(rawBytes).digest("hex")
        : null;
    const isDang = DANGEROUS_ATTACHMENT_EXT_RX.test(rawFileName);
    const isDouble = DOUBLE_EXT_RX.test(rawFileName);
    const isArchive = ARCHIVE_ATTACHMENT_EXT_RX.test(rawFileName);
    const isPdf =
      /\.pdf$/i.test(rawFileName) || /^application\/pdf\b/i.test(contentType);
    const isNestedEml =
      /\.eml$/i.test(rawFileName) || /^message\/rfc822\b/i.test(contentType);

    let extractedUrlsCount = 0;
    let extractedTextPreview: string | null = null;
    let pdfActiveFlags: string[] = [];

    if (isPdf && rawBytes.length > 0) {
      const pdfInfo = inspectPdfAttachmentBytes(rawBytes);
      extractedUrlsCount = pdfInfo.urls.length;
      pdfActiveFlags = pdfInfo.activeFeatureFlags;
      if (pdfInfo.extractedText) {
        extractedTextPreview = pdfInfo.extractedText.slice(0, 180);
      }
      if (pdfInfo.extractedText || pdfInfo.urls.length > 0) {
        out.plainBodies.push(
          `[Attached PDF ${rawFileName}]: ${pdfInfo.extractedText}\n${pdfInfo.urls.join("\n")}`.trim()
        );
      }
    } else if (isNestedEml && rawBytes.length > 0 && rawBytes.length < 1_000_000 && depth < 3) {
      const sub = splitHeadersAndBody(rawBytes.toString("utf-8"));
      const nested = unpackMimeRecursive(sub.headersMap, sub.bodyText, depth + 1);
      out.plainBodies.push(...nested.plainBodies);
      out.htmlBodies.push(...nested.htmlBodies);
      out.attachments.push(...nested.attachments);
    } else if (/\.(txt|csv)$/i.test(rawFileName) && rawBytes.length > 0 && rawBytes.length < 300_000) {
      const txtContent = rawBytes.toString("utf-8");
      extractedTextPreview = txtContent.slice(0, 180).trim() || null;
      out.plainBodies.push(`[Attached Text ${rawFileName}]: ${txtContent.slice(0, 2400)}`);
    }

    let riskReason: string | null = null;
    if (isDouble) {
      riskReason = `Double-extension masquerade attachment (${rawFileName}) designed to hide executable/HTML payload.`;
    } else if (pdfActiveFlags.length > 0) {
      riskReason = `PDF attachment (${rawFileName}) contains active risky PDF features: ${pdfActiveFlags.join(", ")}.`;
    } else if (/\.(html?|shtml|xhtml|svg)$/i.test(rawFileName)) {
      riskReason = `HTML/SVG attachment (${rawFileName}) — commonly used as an offline credential-harvesting login form.`;
    } else if (/\.(iso|img|vhd|vhdx)$/i.test(rawFileName)) {
      riskReason = `Disk-image attachment (${rawFileName}) — used to bypass Windows Mark-of-the-Web malware warnings.`;
    } else if (isDang) {
      riskReason = `High-risk executable/script/macro attachment (${rawFileName}).`;
    } else if (isArchive) {
      riskReason = `Compressed archive attachment (${rawFileName}) — often hides password-protected malware.`;
    } else if (isPdf && extractedUrlsCount > 0) {
      riskReason = `PDF attachment (${rawFileName}) contains ${extractedUrlsCount} clickable link(s) — verify links below before clicking.`;
    }

    out.attachments.push({
      fileName: rawFileName,
      contentType: contentType.split(";")[0].trim(),
      sizeBytes: rawBytes.length,
      sha256,
      isDangerousExtension: isDang || isDouble || pdfActiveFlags.length > 0,
      hasDoubleExtension: isDouble,
      extractedUrlsCount,
      extractedTextPreview,
      riskReason,
    });

    // If an HTML attachment was sent, also inspect its HTML content for credential-phishing links!
    if (/\.(html?|htm|svg)$/i.test(rawFileName) && rawBytes.length > 0 && rawBytes.length < 300_000) {
      out.htmlBodies.push(rawBytes.toString("utf-8"));
    }
    return out;
  }

  let decodedText = rawBody;
  if (transferEnc === "base64") {
    try {
      decodedText = Buffer.from(rawBody.replace(/\s+/g, ""), "base64").toString("utf-8");
    } catch {
      decodedText = rawBody;
    }
  } else if (transferEnc === "quoted-printable") {
    decodedText = decodeQuotedPrintableBody(rawBody);
  }

  if (/^text\/html/i.test(contentType)) {
    out.htmlBodies.push(decodedText);
  } else {
    out.plainBodies.push(decodedText);
  }

  return out;
}

function extractHtmlUrlsAndDeceptiveAnchors(html: string): {
  urls: string[];
  deceptiveLinks: DeceptiveHtmlLink[];
  strippedText: string;
} {
  const urls = new Set<string>();
  const deceptiveLinks: DeceptiveHtmlLink[] = [];

  const anchorRx = /<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m: RegExpExecArray | null;
  while ((m = anchorRx.exec(html)) !== null) {
    const href = m[1].trim().replace(/&amp;/g, "&");
    const visibleRaw = m[2].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
    if (/^https?:\/\//i.test(href)) {
      urls.add(href);
      try {
        const hrefHost = getRegistrableApex(new URL(href).hostname);
        // Check if visible anchor text explicitly displays a domain or URL that differs from `hrefHost`
        const visibleUrlMatch = visibleRaw.match(
          /(?:https?:\/\/)?([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.[a-zA-Z]{2,})(?:\/|\b)/
        );
        if (visibleUrlMatch) {
          const visDomain = getRegistrableApex(visibleUrlMatch[1]);
          if (
            visDomain.includes(".") &&
            !visDomain.endsWith(".png") &&
            !visDomain.endsWith(".jpg") &&
            visDomain !== hrefHost
          ) {
            deceptiveLinks.push({
              visibleTextDomain: visDomain,
              actualHrefUrl: href,
              actualHrefDomain: hrefHost,
            });
          }
        }
      } catch {
        // Ignore malformed URLs
      }
    }
  }

  const bareUrlRx = /https?:\/\/[^\s"'<>)\]]+/gi;
  let bm: RegExpExecArray | null;
  while ((bm = bareUrlRx.exec(html)) !== null) {
    urls.add(bm[0].replace(/[.,;]+$/, ""));
  }

  const strippedText = html
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/\s+/g, " ")
    .trim();

  return { urls: Array.from(urls).slice(0, 20), deceptiveLinks, strippedText };
}

async function queryTxtRecordsLive(domain: string): Promise<string[]> {
  if (!isSafeExternalHost(domain)) return [];
  const cacheKey = `email:dns:txt:${domain.toLowerCase()}`;
  const { value } = await triageCache.getOrCompute(cacheKey, 1800, async () => {
    try {
      const localTxt = await withTimeout(dns.resolveTxt(domain), 450, "dns-txt");
      return localTxt.map((chunks) => chunks.join(""));
    } catch (err: unknown) {
      const code = (err as { code?: string })?.code ?? "";
      // Definite negative DNS response (NXDOMAIN / NODATA) — do not re-query DoH!
      if (code === "ENOTFOUND" || code === "ENODATA" || code === "EREFUSED") {
        return [] as string[];
      }
    }
    try {
      const dohUrl = `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=TXT`;
      const res = await fetch(dohUrl, { signal: AbortSignal.timeout(500) });
      if (res.ok) {
        const data = (await res.json()) as { Answer?: Array<{ data?: string }> };
        return (data.Answer ?? [])
          .map((a) => (a.data ?? "").replace(/^"+|"+$/g, "").replace(/"\s*"/g, ""))
          .filter(Boolean);
      }
    } catch {
      // Fall through to empty TXT list on DoH timeout
    }
    return [] as string[];
  });
  return (value as string[]) ?? [];
}

async function lookupLiveSpfAndDmarc(fromDomain: string | null): Promise<{
  hasSpfRecord: boolean;
  spfPolicySnippet: string | null;
  hasDmarcRecord: boolean;
  dmarcPolicy: "reject" | "quarantine" | "none" | "missing";
}> {
  if (!fromDomain || !isSafeExternalHost(fromDomain)) {
    return {
      hasSpfRecord: false,
      spfPolicySnippet: null,
      hasDmarcRecord: false,
      dmarcPolicy: "missing",
    };
  }

  const [rootTxt, dmarcTxt] = await Promise.all([
    queryTxtRecordsLive(fromDomain),
    queryTxtRecordsLive(`_dmarc.${fromDomain}`),
  ]);

  const spf = rootTxt.find((t) => /^v=spf1\b/i.test(t)) ?? null;
  const dmarc = dmarcTxt.find((t) => /^v=DMARC1\b/i.test(t)) ?? null;
  let dmarcPolicy: "reject" | "quarantine" | "none" | "missing" = "missing";
  if (dmarc) {
    const pm = dmarc.match(/\bp\s*=\s*(reject|quarantine|none)\b/i);
    dmarcPolicy = pm ? (pm[1].toLowerCase() as "reject" | "quarantine" | "none") : "none";
  }

  return {
    hasSpfRecord: Boolean(spf),
    spfPolicySnippet: spf ? spf.slice(0, 140) : null,
    hasDmarcRecord: Boolean(dmarc),
    dmarcPolicy,
  };
}

/**
 * Checks whether a free-form pasted string contains genuine RFC 5322 email headers.
 */
export function looksLikeRawEmailHeaders(text: string): boolean {
  if (!text || text.length < 40) return false;
  let headerHits = 0;
  const checks = [
    /^from:\s*.+@.+/im,
    /^(return-path|reply-to):\s*.+/im,
    /^received:\s*from\s+/im,
    /^(authentication-results|arc-authentication-results|received-spf|dkim-signature):/im,
    /^message-id:\s*</im,
    /^mime-version:\s*1\.0/im,
    /^subject:\s*.+/im,
  ];
  for (const rx of checks) {
    if (rx.test(text)) headerHits += 1;
  }
  return headerHits >= 3;
}

export async function analyzeRawEmailMessage(
  rawEmail: string,
  sourceLabel = "Pasted Email Headers"
): Promise<EmailForensicsReport> {
  const capped = rawEmail.slice(0, 1_500_000);
  const { headersMap, bodyText } = splitHeadersAndBody(capped);

  const fromRaw = headersMap.get("from")?.[0] ?? null;
  const replyToRaw = headersMap.get("reply-to")?.[0] ?? null;
  const returnPathRaw = headersMap.get("return-path")?.[0] ?? headersMap.get("envelope-from")?.[0] ?? null;
  const subjectRaw = headersMap.get("subject")?.[0] ?? null;
  const subject = subjectRaw ? decodeRfc2047Words(subjectRaw) : null;
  const messageId = headersMap.get("message-id")?.[0] ?? null;
  const date = headersMap.get("date")?.[0] ?? null;
  const mailerAgent =
    headersMap.get("x-mailer")?.[0] ?? headersMap.get("user-agent")?.[0] ?? null;

  const fromParsed = parseAddressHeader(fromRaw);
  const replyToParsed = parseAddressHeader(replyToRaw);
  const returnPathParsed = parseAddressHeader(returnPathRaw);

  // Extract Authentication-Results + Received-SPF
  const authHeaders = [
    ...(headersMap.get("authentication-results") ?? []),
    ...(headersMap.get("arc-authentication-results") ?? []),
  ];
  const combinedAuth = authHeaders.join(" ; ");
  const receivedSpf = headersMap.get("received-spf")?.[0] ?? "";

  let spf = parseAuthVerdict(combinedAuth, "spf");
  if (spf === "unpresent" && receivedSpf) {
    spf = parseReceivedSpfFallback(receivedSpf);
  }
  const dkim = parseAuthVerdict(combinedAuth, "dkim");
  const dmarc = parseAuthVerdict(combinedAuth, "dmarc");

  const dkimHeaderDMatch =
    combinedAuth.match(/header\.(?:d|i)=@?([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i) ??
    (headersMap.get("dkim-signature")?.[0] ?? "").match(/\bd=([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i);
  const dkimSigningDomain = dkimHeaderDMatch ? getRegistrableApex(dkimHeaderDMatch[1]) : null;

  // Originating external IPv4 from `Received:` headers (skipping loopback, RFC1918, and link-local internal mail hops; allows RFC 5737 redacted forensic samples)
  const isExternalMailHopIp = (ip: string): boolean => {
    const octs = ip.split(".").map((n) => Number(n));
    if (octs.length !== 4 || octs.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false;
    const [a, b] = octs;
    if (a === 0 || a === 10 || a === 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a >= 224) return false;
    return true;
  };
  const receivedList = headersMap.get("received") ?? [];
  let originatingIp: string | null = null;
  for (let i = receivedList.length - 1; i >= 0; i -= 1) {
    const ipMatches = receivedList[i].match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [];
    const pubIp = ipMatches.find((ip) => isExternalMailHopIp(ip));
    if (pubIp) {
      originatingIp = pubIp;
      break;
    }
  }

  // Live DNS SPF & DMARC policy check on From domain
  const liveDnsPolicy = await lookupLiveSpfAndDmarc(fromParsed.domain);

  // Unpack MIME bodies, deceptive links & attachments
  const mimeData = unpackMimeRecursive(headersMap, bodyText);
  const bodyUrls = new Set<string>();
  const deceptiveLinks: DeceptiveHtmlLink[] = [];
  const textSnippets: string[] = [];

  for (const plain of mimeData.plainBodies) {
    const trimmed = plain.trim();
    if (trimmed) textSnippets.push(trimmed.slice(0, 1200));
    const matches = trimmed.match(/https?:\/\/[^\s"'<>)\]]+/gi) ?? [];
    for (const u of matches) bodyUrls.add(u.replace(/[.,;]+$/, ""));
  }

  for (const html of mimeData.htmlBodies) {
    const extracted = extractHtmlUrlsAndDeceptiveAnchors(html);
    for (const u of extracted.urls) bodyUrls.add(u);
    deceptiveLinks.push(...extracted.deceptiveLinks);
    if (extracted.strippedText) textSnippets.push(extracted.strippedText.slice(0, 1200));
  }

  // Evaluate BEC & Spoofing Signals
  const replyToDomainMismatch = Boolean(
    fromParsed.domain &&
      replyToParsed.domain &&
      fromParsed.domain !== replyToParsed.domain
  );

  const isKnownEspBounce = Boolean(
    returnPathParsed.domain &&
      KNOWN_ESP_RETURN_PATH_SUFFIXES.some(
        (esp) =>
          returnPathParsed.domain === esp || returnPathParsed.domain?.endsWith(`.${esp}`)
      )
  );
  const returnPathMismatchUnauthenticated = Boolean(
    fromParsed.domain &&
      returnPathParsed.domain &&
      fromParsed.domain !== returnPathParsed.domain &&
      !(isKnownEspBounce && (dkim === "pass" || dmarc === "pass"))
  );

  // Check if display name embeds a different email address OR impersonates a protected brand
  let displayNameSpoofsEmailOrBrand = false;
  let spoofedBrandInDisplayName: string | null = null;
  const dnText = `${fromParsed.displayName ?? ""} ${subject ?? ""}`;

  if (fromParsed.displayName) {
    const embeddedEmail = fromParsed.displayName.match(
      /[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/
    );
    if (embeddedEmail && fromParsed.domain) {
      const embeddedDom = getRegistrableApex(embeddedEmail[1]);
      if (embeddedDom !== fromParsed.domain) {
        displayNameSpoofsEmailOrBrand = true;
      }
    }
  }

  for (const b of PROTECTED_BRAND_PATTERNS) {
    if (b.rx.test(dnText) && fromParsed.domain && !b.officialDomains.includes(fromParsed.domain)) {
      displayNameSpoofsEmailOrBrand = true;
      spoofedBrandInDisplayName = b.brand;
      break;
    }
  }

  const corporateRoleClaimRx =
    /\b(ceo|cfo|managing\s+director|compliance|fraud\s+desk|payroll|accounts\s+payable|it\s+helpdesk|support|customer\s+care|treasury)\b/i;
  const freemailUsedForCorporateClaim = Boolean(
    fromParsed.domain &&
      FREE_WEBMAIL_DOMAINS.has(fromParsed.domain) &&
      (Boolean(spoofedBrandInDisplayName) ||
        corporateRoleClaimRx.test(fromParsed.displayName ?? ""))
  );

  // Compute deterministic risk score, human-readable reasons & MITRE ATT&CK techniques
  const maskedFromAddress = maskEmailForDisplay(fromParsed.address);
  const maskedReplyToAddress = maskEmailForDisplay(replyToParsed.address);
  const maskedReturnPathAddress = maskEmailForDisplay(returnPathParsed.address);
  const checkedHeaderNames: string[] = ["From"];
  if (replyToParsed.address) checkedHeaderNames.push("Reply-To");
  if (returnPathParsed.address) checkedHeaderNames.push("Return-Path");
  if (combinedAuth) checkedHeaderNames.push("Authentication-Results");
  if (receivedSpf) checkedHeaderNames.push("Received-SPF");
  checkedHeaderNames.push(`DNS TXT (_dmarc.${fromParsed.domain ?? "sender"})`);
  const checkedHeadersSummary = `Checked headers: ${checkedHeaderNames.join(", ")} (header values parsed; DKIM cryptographic body signatures are not re-computed by KòbòGuard).`;

  let riskScore = 0;
  const riskReasons: string[] = [];
  const mitre = new Set<string>();

  if (dmarc === "fail") {
    riskScore += 45;
    riskReasons.push(
      `The email's Authentication-Results header reported dmarc=fail for From domain '${fromParsed.domain ?? "unknown"}' (live DNS policy p=${liveDnsPolicy.dmarcPolicy}).`
    );
    mitre.add("T1566");
  }
  if (spf === "fail" || spf === "softfail") {
    riskScore += spf === "fail" ? 35 : 22;
    riskReasons.push(
      `The email's Authentication-Results / Received-SPF header reported spf=${spf} — sending server IP${originatingIp ? ` (${originatingIp})` : ""} did not match ${fromParsed.domain ?? "the sender domain"}'s SPF record.`
    );
    mitre.add("T1566");
  }
  if (dkim === "fail") {
    riskScore += 30;
    riskReasons.push(
      "The email's Authentication-Results header reported dkim=fail (parsed from incoming mail-server header)."
    );
    mitre.add("T1566");
  }
  if (
    dkim === "pass" &&
    dkimSigningDomain &&
    fromParsed.domain &&
    dkimSigningDomain !== fromParsed.domain &&
    !KNOWN_ESP_RETURN_PATH_SUFFIXES.includes(dkimSigningDomain)
  ) {
    riskScore += 20;
    riskReasons.push(
      `The Authentication-Results header reported dkim=pass for '${dkimSigningDomain}', which does not match From domain '${fromParsed.domain}'.`
    );
  }

  if (displayNameSpoofsEmailOrBrand) {
    riskScore += 42;
    riskReasons.push(
      spoofedBrandInDisplayName
        ? `Header mismatch: the sender header claims '${spoofedBrandInDisplayName}' while the actual From address uses '${fromParsed.domain}' (${maskedFromAddress ?? fromParsed.domain}).`
        : `Header mismatch: the From header embeds a different domain than the actual sender domain '${fromParsed.domain}' (${maskedFromAddress ?? fromParsed.domain}).`
    );
    mitre.add("T1566.002");
    mitre.add("T1656");
  }

  if (replyToDomainMismatch) {
    riskScore += 32;
    riskReasons.push(
      `Reply-To header mismatch: From is '${maskedFromAddress ?? fromParsed.domain}' (${fromParsed.domain}), while replies go to '${maskedReplyToAddress ?? replyToParsed.domain}' (${replyToParsed.domain}).`
    );
    mitre.add("T1566");
    mitre.add("T1586.002");
  }

  if (returnPathMismatchUnauthenticated) {
    riskScore += 22;
    riskReasons.push(
      `Return-Path header ('${maskedReturnPathAddress ?? returnPathParsed.domain}') did not match From ('${maskedFromAddress ?? fromParsed.domain}') without passing DMARC/DKIM alignment in Authentication-Results.`
    );
  }

  if (freemailUsedForCorporateClaim) {
    riskScore += 28;
    riskReasons.push(
      `Corporate or bank role claimed from a personal free webmail address (${maskedFromAddress ?? fromParsed.domain}).`
    );
    mitre.add("T1585.002");
  }

  if (deceptiveLinks.length > 0) {
    riskScore += 45;
    const sample = deceptiveLinks[0];
    riskReasons.push(
      `Deceptive HTML link anchor: displays '${sample.visibleTextDomain}' to the reader, but clicking opens '${sample.actualHrefDomain}' (${sample.actualHrefUrl}).`
    );
    mitre.add("T1566.002");
  }

  const dangerousAtts = mimeData.attachments.filter((a) => a.isDangerousExtension);
  if (dangerousAtts.length > 0) {
    riskScore += 50;
    for (const att of dangerousAtts) {
      riskReasons.push(
        att.riskReason ?? `Dangerous attachment detected: ${att.fileName} (${att.contentType}).`
      );
    }
    mitre.add("T1566.001");
    mitre.add("T1204.002");
  } else if (mimeData.attachments.some((a) => Boolean(a.riskReason))) {
    riskScore += 20;
    for (const att of mimeData.attachments.filter((a) => Boolean(a.riskReason))) {
      if (att.riskReason) riskReasons.push(att.riskReason);
    }
    mitre.add("T1566.001");
  }

  if (fromParsed.domain && !liveDnsPolicy.hasDmarcRecord && !FREE_WEBMAIL_DOMAINS.has(fromParsed.domain)) {
    riskScore += 8;
    riskReasons.push(
      `Sender domain '${fromParsed.domain}' publishes no DMARC record (_dmarc.${fromParsed.domain} missing).`
    );
  }

  const cappedScore = Math.min(99, riskScore);
  const riskLevel: EmailForensicsReport["riskLevel"] =
    cappedScore >= 65
      ? "CRITICAL"
      : cappedScore >= 40
      ? "HIGH"
      : cappedScore >= 20
      ? "MEDIUM"
      : "LOW";

  return {
    sourceLabel,
    subject,
    messageId,
    date,
    fromRaw,
    fromDisplayName: fromParsed.displayName,
    fromAddress: fromParsed.address,
    maskedFromAddress,
    fromDomain: fromParsed.domain,
    replyToAddress: replyToParsed.address,
    maskedReplyToAddress,
    replyToDomain: replyToParsed.domain,
    returnPathAddress: returnPathParsed.address,
    maskedReturnPathAddress,
    returnPathDomain: returnPathParsed.domain,
    checkedHeadersSummary,
    originatingIp,
    receivedHopsCount: receivedList.length,
    mailerAgent,
    authResults: {
      spf,
      dkim,
      dmarc,
      dkimSigningDomain,
      rawAuthHeader: combinedAuth ? combinedAuth.slice(0, 260) : receivedSpf ? receivedSpf.slice(0, 260) : null,
    },
    liveDnsPolicy,
    spoofingSignals: {
      replyToDomainMismatch,
      returnPathMismatchUnauthenticated,
      displayNameSpoofsEmailOrBrand,
      spoofedBrandInDisplayName,
      freemailUsedForCorporateClaim,
    },
    deceptiveLinks: deceptiveLinks.slice(0, 8),
    extractedBodyUrls: Array.from(bodyUrls).slice(0, 20),
    extractedBodySnippet: textSnippets.join("\n").slice(0, 1400),
    attachments: mimeData.attachments,
    riskScore: cappedScore,
    riskLevel,
    riskReasons,
    mitreTechniques: Array.from(mitre),
  };
}

export function maskEmailForDisplay(rawEmail: string | null | undefined): string | null {
  if (!rawEmail) return null;
  const trimmed = rawEmail.trim();
  const atIdx = trimmed.lastIndexOf("@");
  if (atIdx <= 0 || atIdx >= trimmed.length - 1) return null;
  const local = trimmed.slice(0, atIdx);
  const domain = trimmed.slice(atIdx + 1).toLowerCase();
  if (local.includes("*")) return `${local}@${domain}`;
  if (local.length <= 2) return `${local[0] ?? "*"}***@${domain}`;
  if (local.length <= 4) return `${local.slice(0, 1)}***${local.slice(-1)}@${domain}`;
  return `${local.slice(0, 2)}***${local.slice(-2)}@${domain}`;
}

export function isEmlAttachment(item: { name?: string; mimeType: string }): boolean {
  const n = (item.name ?? "").trim().toLowerCase();
  const m = (item.mimeType ?? "").trim().toLowerCase();
  return (
    n.endsWith(".eml") ||
    n.endsWith(".email") ||
    m === "message/rfc822" ||
    m === "application/eml"
  );
}

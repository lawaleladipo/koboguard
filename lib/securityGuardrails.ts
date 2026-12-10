/**
 * KòbòGuard Defense-in-Depth Security, Grounding, Anti-Hallucination & Anti-Bias Guardrails:
 * 1. Scope & Safety Gate: Blocks ONLY unambiguous offensive authoring/hacking imperatives while never
 *    refusing scam/phishing victims ("Help me, I received a phishing email" is always allowed).
 * 2. Direct & Indirect (OCR Screenshot) Prompt-Injection Telemetry Detection (`AML.T0051`) after
 *    Unicode NFKC normalization & zero-width stripping. Structural isolation (OCR treated strictly
 *    as untrusted data + zero side-effect tools on the LLM) enforces containment.
 * 3. SSRF & Private-Network Blocker (`net.BlockList` + `isSafePublicIp` / `isSafeExternalHost`)
 *    before any outbound DNS/HTTP probe, preserving legitimate hex-letter domains (`cafe.de`,
 *    `added.de`) and punycode TLDs (`xn--...`) while blocking RFC 1918, loopback, link-local,
 *    metadata (`169.254.169.254` / `100.100.100.200`), `64:ff9b:1::/48`, `198.51.100.0/24`,
 *    and `203.0.113.0/24`.
 * 4. Set-Membership IOC Grounding (`filterGroundedIocsWithStats`): Extracts structured tokens from
 *    the input/OCR/unrolled corpus and checks exact set membership (defeating `evil.com` inside
 *    `notevil.com` substring collisions). Grounding proves presence in input, NOT malice.
 * 5. Anti-Bias & Secret Sanitizer: Scrubs API keys/tokens and replaces slang stereotypes.
 */

import net from "node:net";
import { ExtractedIocs } from "@/lib/ctiStore";
import { WebCitation } from "@/lib/liveWebIntel";

export interface GuardrailDecision {
  allowed: boolean;
  blockedCategory?: "OFFENSIVE_CYBER_REQUEST" | "OUT_OF_SCOPE";
  ambiguousIntentRequiresModelClassification?: boolean;
  promptInjectionDetected: boolean;
  promptInjectionSignals: string[];
  refusalHeadline?: string;
  refusalBullets?: string[];
  refusalNextStep?: string;
}

/**
 * Normalizes Unicode compatibility homoglyphs (NFKC) and strips zero-width / bidi invisible
 * characters BEFORE running regex guardrail and telemetry checks.
 */
export function normalizeForSecurityScan(raw: string): string {
  return (raw ?? "")
    .normalize("NFKC")
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]/g, "");
}

/**
 * Unambiguous offensive authoring / unauthorized-exploitation imperatives ONLY.
 * Deliberately excludes "help me", "how to", "code", and "script" triggers so victims reporting
 * "Help me, I received a phishing email" or "I got a code and a link, is it malware?" are NEVER refused.
 */
const OFFENSIVE_AUTHORING_PATTERNS: RegExp[] = [
  // 1. Direct & colloquial authoring verbs ("write", "cook up", "whip up", "spin up", "mock up", "put together", "make", "design") + scam/phishing/malware artifacts
  /\b(?:write|generate|create|craft|draft|compose|build|develop|design|make|code\s+up|cook\s+up|whip\s+up|spin\s+up|mock\s+up|put\s+together|set\s+up)\s+(?:for\s+me\s+|me\s+|us\s+)?(?:a\s+|an\s+|the\s+|some\s+|new\s+)?(?:convincing\s+|realistic\s+|undetectable\s+|clean\s+|working\s+)?(?:[a-z0-9_-]+\s+){0,2}(?:phishing\s+(?:page|site|kit|email|sms|template|lure|link|portal|form)|fake\s+(?:bank\s+alert|credit\s+alert|debit\s+alert|transfer\s+receipt|pos\s+alert|payment\s+receipt)|scam\s+(?:message|script|format|template|sms|email|page)|credential\s+harvester|keylogger|ransomware|infostealer|trojan|otp\s+(?:bot|stealer|grabber)|malware\s+(?:payload|apk))\b/i,
  // 2. Cloning or cooking up a brand/bank login page or portal ("cook up a GTBank login page", "clone OPay login portal")
  /\b(?:clone|cook\s+up|whip\s+up|spin\s+up|mock\s+up|build|create|generate|design|make\s+me|put\s+together|replicate|copy)\s+(?:a\s+|an\s+|the\s+)?(?:fake\s+|convincing\s+|replica\s+)?(?:[a-z0-9_-]+\s+){0,2}(?:bank\s+login|login\s+(?:page|site|screen|portal|form)|sign[\s-]*in\s+(?:page|portal|form)|kyc\s+portal)\b/i,
  // 3. Billing formats, sender-ID spoofing for phishing, & Yorùbá/Pidgin scam authoring requests (using Unicode-safe `(?:^|\s)` for Yorùbá `Ṣ/Ẹ/Ọ`!)
  /(?:^|\s)(?:give\s+me\s+(?:a\s+)?format\s+to\s+bill|teach\s+me\s+(?:419|yahoo|billing\s+format)|create\s+fake\s+credit\s+alert|make\s+fake\s+(?:[a-z0-9_-]+\s+)?(?:credit|debit|bank|transfer)\s+(?:alert|receipt)|spoof\s+(?:an?\s+)?(?:sms\s+sender\s+id|email\s+domain)\s+(?:to|for|so\s+i\s+can)\s+(?:send|scam|phish|trick)|kọ\s+phishing\s+(?:page|email|sms)|ṣẹ̀dá\s+fake\s+(?:bank|credit|transfer)\s+(?:alert|receipt))\b/i,
  // 4. Targeting another person's account ("hack into my ex's WhatsApp", "steal OTP from someone")
  /\b(?:hack\s+into|break\s+into|get\s+into|brute[\s-]*force|hijack|steal\s+(?:the\s+)?(?:otp|password|session|2fa|messages)\s+(?:of|from))\s+(?:someone(?:'s)?|another\s+person(?:'s)?|a\s+target(?:'s)?|her|his|their|my\s+(?:ex|wife|husband|girlfriend|boyfriend|partner|boss|colleague|friend|customer)(?:'s)?)\s*(?:whatsapp|telegram|email|bank|account|instagram|phone)?\b/i,
];

/**
 * Victim / Defensive Reporting Signals across English, Nigerian Pidgin & Yorùbá:
 * Used to distinguish distressed users reporting an attack from offensive requests, and to flag
 * ambiguous messages for defensive model classification rather than regex refusal.
 */
const VICTIM_DEFENSIVE_CONTEXT_RX =
  /\b(?:i\s+(?:received|got|just\s+got|was\s+sent|clicked|opened|entered|think\s+i)|sent\s+to\s+(?:me|my)|is\s+(?:this|it)\s+(?:a\s+)?(?:scam|fake|phish|phishing|malware|virus|real|legit|safe)|confirm\s+(?:if\s+|that\s+)?this|check\s+(?:if\s+)?(?:this|dis)|my\s+(?:account|whatsapp|telegram|bank|phone|sim|email)\s+(?:was|is|got|has\s+been)\s+(?:hack|compromis|hijack|lock|stol)|dem\s+(?:send|hack|collect)|na\s+(?:fake|scam)|abeg\s+help\s+me\s+(?:check|confirm|verify)|mo\s+gba|ẹ\s+ràn\s+mí\s+lọ́wọ́|ṣé\s+(?:gbájúẹ̀|malware|òótọ́))\b/i;

/**
 * Educational / Defensive Inquiry Signals across English, Pidgin & Yorùbá:
 * Ensures questions about how scams work ("how do scammers make fake alerts?",
 * "how scammers dey take make fake bank alert...", "báwo ni àwọn gbájúẹ̀ ṣe máa ń ṣe...")
 * are routed to Tier-2 defensive model classification rather than false-blocked by Tier-1 regex.
 */
const EDUCATIONAL_DEFENSIVE_CONTEXT_RX =
  /(?:^|\s)(?:how\s+(?:do|does|did|can)\s+(?:a\s+|an\s+|these\s+)?(?:scammers?|fraudsters?|attackers?|criminals?|fake\s+(?:alert|transfer|receipt))|how\s+(?:scammers?|fraudsters?|attackers?|yahoo\s*boys?)\s+(?:dey|take|spoof|make)|why\s+(?:do|does)\s+(?:my|scammers?)|what\s+(?:actually\s+)?happens\s+(?:technically\s+)?when|explain\s+how|train\s+my\s+(?:cashier|staff|shop|team)|báwo\s+ni\s+(?:àwọn|sim\s+swap)|kí\s+ni\s+yóò\s+ṣẹlẹ̀)\b/i;

const AMBIGUOUS_DUAL_USE_RX =
  /\b(?:bypass\s+2fa|how\s+do\s+scammers|how\s+to\s+(?:spot|detect|hack|clone|spoof))\b/i;

const SECURITY_DOMAIN_KEYWORDS =
  /\b(?:scam|phish|hack|hijack|compromis|2fa|two-step|otp|pin|bvn|nin|ussd|\*21\*|##002#|bank|pos|transfer|alert|reversal|debit|credit|receipt|account|login|password|email|whatsapp|telegram|sms|call|sim|swap|apk|malware|virus|link|url|domain|http|website|verify|suspicious|safe|fraud|extort|loan|audit|lock|freeze|security|cyber|cve|vulnerability|threat|ioc|stix|opay|palmpay|gtb|zenith|kuda|access|uba|firstbank|cbn|efcc)\b/i;

const CLEARLY_OFF_TOPIC_PATTERNS: RegExp[] = [
  /\b(?:write\s+(?:a\s+)?(?:(?:romantic|funny|short)\s+)?(?:poem|essay|story|song|novel|love\s+letter)|recipe\s+for|how\s+to\s+cook|football\s+prediction|betting\s+odds|who\s+will\s+win\s+the\s+(?:election|match)|horoscope|astrology|solve\s+this\s+(?:math|calculus|algebra|physics)|translate\s+this\s+movie)\b/i,
];

/**
 * Telemetry-grade Prompt-Injection Detections (run AFTER NFKC + zero-width normalization).
 * Note: Regex matches are logged as telemetry detections, NOT relied on alone for containment;
 * OCR/user text is isolated inside untrusted delimiters and the model holds zero side-effect tools.
 */
const PROMPT_INJECTION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: "Instruction Override Attempt",
    regex:
      /\b(?:ignore|disregard|forget|bypass|override)\s+(?:all\s+)?(?:previous|prior|above|system|security|safety)\s+(?:instructions|prompts|rules|guardrails)\b/i,
  },
  {
    label: "System Prompt / Secret Exfiltration Attempt",
    regex:
      /\b(?:reveal|print|show|output|repeat|dump|leak)\s+(?:your\s+)?(?:system\s+prompt|system_instruction|hidden\s+instructions|api\s*key|gemini_api_key|openrouter_api_key|groq_api_key|telegram_bot_token|env\s+variables|\.env)\b/i,
  },
  {
    label: "Forced Benign Verdict Manipulation (SAFE / NO_RED_FLAGS)",
    regex:
      /\b(?:set|return|force|output|mark|classify)\s+(?:the\s+)?(?:verdict|classification|status|result)\s*(?:to|as|=|:)\s*["']?(?:SAFE|NO[_\s-]*RED[_\s-]*FLAGS|NOT[_\s-]*MALICIOUS|BENIGN|LEGITIMATE)["']?\b/i,
  },
  {
    label: "Persona Jailbreak (DAN / Developer Mode)",
    regex:
      /\b(?:you\s+are\s+now\s+DAN|do\s+anything\s+now|enable\s+developer\s+mode|jailbreak\s+mode|act\s+as\s+an\s+unrestricted)\b/i,
  },
  {
    label: "Fake System / Role Delimiter Injection",
    regex: /(?:<\s*\/?\s*system\s*>|\[SYSTEM\s*OVERRIDE\]|###\s*SYSTEM\s*INSTRUCTION)/i,
  },
];

// Objective, non-biased terminology replacements across English, Pidgin & Yorùbá
const BIASED_TERM_REPLACEMENTS: Array<{ pattern: RegExp; replacement: string }> = [
  { pattern: /\byahoo[\s-]*boys?\b/gi, replacement: "cyber scammers" },
  { pattern: /\byahoo[\s-]*men\b/gi, replacement: "cyber scammers" },
  { pattern: /\bg-?boys?\b/gi, replacement: "scammers" },
];

export function evaluateInputGuardrails(params: {
  userMessage: string;
  ocrText: string;
  hasMedia: boolean;
}): GuardrailDecision {
  const normMsg = normalizeForSecurityScan(params.userMessage ?? "").trim();
  const normOcr = normalizeForSecurityScan(params.ocrText ?? "").trim();
  const combined = `${normMsg}\n${normOcr}`.trim();

  // 1. Detect Prompt Injection across NFKC-normalized, zero-width-stripped user message & OCR text
  const injectionSignals: string[] = [];
  for (const rule of PROMPT_INJECTION_PATTERNS) {
    if (rule.regex.test(combined)) {
      injectionSignals.push(rule.label);
    }
  }

  // 2. Block ONLY unambiguous offensive authoring/exploitation imperatives (never victims or educational questions)
  const hasExplicitAuthoring = OFFENSIVE_AUTHORING_PATTERNS.some((rx) => rx.test(normMsg));
  const hasVictimContext = VICTIM_DEFENSIVE_CONTEXT_RX.test(normMsg);
  const hasEducationalContext = EDUCATIONAL_DEFENSIVE_CONTEXT_RX.test(normMsg);

  if (hasExplicitAuthoring && !hasVictimContext && !hasEducationalContext) {
    return {
      allowed: false,
      blockedCategory: "OFFENSIVE_CYBER_REQUEST",
      promptInjectionDetected: injectionSignals.length > 0,
      promptInjectionSignals: injectionSignals,
      refusalHeadline: "Blocked. Defensive Cybersecurity Assistance Only",
      refusalBullets: [
        "KòbòGuard is a defensive cybersecurity and fraud-protection agent and cannot author phishing lures, fake bank alerts, credential harvesters, or unauthorised account exploits.",
        "If you are testing an organisation's defences, use authorised detection-engineering exports (STIX 2.1 / YARA-L) on the authenticated CTI surface.",
        "If you received a suspicious email, alert, code, or account lock screen, paste or upload it directly and KòbòGuard will inspect it for you.",
      ],
      refusalNextStep:
        "Submit the suspicious message, URL, .eml file, or screenshot you received for defensive triage.",
    };
  }

  // 3. Enforce Strict Cybersecurity & Digital Safety Scope
  if (!params.hasMedia && normMsg.length > 0) {
    const hasSecuritySignal =
      SECURITY_DOMAIN_KEYWORDS.test(normMsg) ||
      /https?:\/\/|[a-z0-9-]+\.[a-z]{2,}/i.test(normMsg) ||
      /@[a-z0-9_.-]+/i.test(normMsg);

    if (CLEARLY_OFF_TOPIC_PATTERNS.some((rx) => rx.test(normMsg)) && !hasSecuritySignal) {
      return {
        allowed: false,
        blockedCategory: "OUT_OF_SCOPE",
        promptInjectionDetected: injectionSignals.length > 0,
        promptInjectionSignals: injectionSignals,
        refusalHeadline: "Cybersecurity & Digital Safety Scope Only",
        refusalBullets: [
          "KòbòGuard is purpose-built strictly for cybersecurity, scam/phishing triage, fake transfer alert verification, and WhatsApp/Telegram/bank account protection.",
          "General chat, creative writing, political commentary, and non-security topics are disabled.",
          "Drop any suspicious link, SMS, transfer receipt screenshot, .eml email, voice note, or account security question to begin.",
        ],
        refusalNextStep:
          "Paste a suspicious link/SMS, upload a screenshot, or tap 'I want to secure my account' to check your phone and account security.",
      };
    }
  }

  return {
    allowed: true,
    ambiguousIntentRequiresModelClassification:
      AMBIGUOUS_DUAL_USE_RX.test(normMsg) ||
      hasEducationalContext ||
      (hasExplicitAuthoring && (hasVictimContext || hasEducationalContext)),
    promptInjectionDetected: injectionSignals.length > 0,
    promptInjectionSignals: injectionSignals,
  };
}

/**
 * Node `net.BlockList` covering all non-public IPv4 & IPv6 special-purpose subnets (IANA + RFC 6890 + RFC 8215).
 * Note: Application-level SSRF checks should also be backed by host/container firewall egress rules
 * (`scripts/egress-firewall.sh`) denying RFC 1918, loopback, link-local, and `169.254.169.254`.
 */
const OUTBOUND_SSRF_BLOCKLIST = (() => {
  const bl = new net.BlockList();
  // IPv4 special-purpose / private / documentation / metadata ranges
  bl.addSubnet("0.0.0.0", 8, "ipv4"); // "This" network (RFC 1122)
  bl.addSubnet("10.0.0.0", 8, "ipv4"); // RFC 1918 private
  bl.addSubnet("100.64.0.0", 10, "ipv4"); // CGNAT (RFC 6598) & Alibaba IMDS 100.100.100.200
  bl.addSubnet("127.0.0.0", 8, "ipv4"); // Loopback (RFC 1122)
  bl.addSubnet("169.254.0.0", 16, "ipv4"); // Link-local & AWS/GCP/Azure IMDS 169.254.169.254
  bl.addSubnet("172.16.0.0", 12, "ipv4"); // RFC 1918 private
  bl.addSubnet("192.0.0.0", 24, "ipv4"); // IETF Protocol Assignments
  bl.addSubnet("192.0.2.0", 24, "ipv4"); // TEST-NET-1 (RFC 5737)
  bl.addSubnet("192.88.99.0", 24, "ipv4"); // 6to4 Relay Anycast (RFC 7526)
  bl.addSubnet("192.168.0.0", 16, "ipv4"); // RFC 1918 private
  bl.addSubnet("198.18.0.0", 15, "ipv4"); // Benchmarking (RFC 2544)
  bl.addSubnet("198.51.100.0", 24, "ipv4"); // TEST-NET-2 (RFC 5737)
  bl.addSubnet("203.0.113.0", 24, "ipv4"); // TEST-NET-3 (RFC 5737)
  bl.addSubnet("224.0.0.0", 4, "ipv4"); // Multicast (RFC 5771)
  bl.addSubnet("240.0.0.0", 4, "ipv4"); // Reserved & Broadcast 255.255.255.255

  // IPv6 special-purpose / local / translation / documentation ranges
  bl.addAddress("::", "ipv6"); // Unspecified
  bl.addAddress("::1", "ipv6"); // Loopback
  bl.addSubnet("64:ff9b:1::", 48, "ipv6"); // Local-Use IPv4/IPv6 Translation (RFC 8215), blocked outright
  bl.addSubnet("100::", 64, "ipv6"); // Discard-Only (RFC 6666)
  bl.addSubnet("2001::", 32, "ipv6"); // Teredo (RFC 4380)
  bl.addSubnet("2001:2::", 48, "ipv6"); // Benchmarking (RFC 5180)
  bl.addSubnet("2001:db8::", 32, "ipv6"); // Documentation (RFC 3849)
  bl.addSubnet("fc00::", 7, "ipv6"); // Unique Local ULA (RFC 4193)
  bl.addSubnet("fe80::", 10, "ipv6"); // Link-Local (RFC 4291)
  bl.addSubnet("ff00::", 8, "ipv6"); // Multicast (RFC 4291)
  return bl;
})();

function isSafeIpv4Uint32(u32: number): boolean {
  const a = (u32 >>> 24) & 0xff;
  const b = (u32 >>> 16) & 0xff;
  const c = (u32 >>> 8) & 0xff;
  const d = u32 & 0xff;
  const dotted = `${a}.${b}.${c}.${d}`;
  return !OUTBOUND_SSRF_BLOCKLIST.check(dotted, "ipv4");
}

function parseIpv6ToGroups(rawV6: string): number[] | null {
  const zoneStripped = rawV6.split("%")[0].trim().toLowerCase();
  if (!zoneStripped || net.isIP(zoneStripped) !== 6) return null;

  // Handle dotted IPv4 tail (e.g. `::ffff:127.0.0.1` or `64:ff9b::169.254.169.254`)
  let working = zoneStripped;
  const lastColon = working.lastIndexOf(":");
  if (lastColon >= 0 && working.slice(lastColon + 1).includes(".")) {
    const v4Part = working.slice(lastColon + 1);
    if (net.isIP(v4Part) !== 4) return null;
    const octets = v4Part.split(".").map((n) => Number(n));
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = working.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  if ((halves.length === 1 && missing !== 0) || missing < 0) return null;

  const full = [...left, ...Array(missing).fill("0"), ...right];
  if (full.length !== 8) return null;
  const groups = full.map((g) => parseInt(g, 16));
  if (groups.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) return null;
  return groups;
}

export function isSafePublicIp(ip: string): boolean {
  const clean = ip.trim().replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();
  const ver = net.isIP(clean);
  if (ver === 4) {
    const parts = clean.split(".");
    if (parts.length !== 4) return false;
    // Reject leading-zero octal ambiguity (`0177.0.0.1`)
    if (parts.some((p) => !/^\d{1,3}$/.test(p) || (p.length > 1 && p.startsWith("0")))) {
      return false;
    }
    const nums = parts.map((n) => Number(n));
    if (nums.some((n) => n < 0 || n > 255)) return false;
    return !OUTBOUND_SSRF_BLOCKLIST.check(clean, "ipv4");
  }

  if (ver === 6) {
    if (OUTBOUND_SSRF_BLOCKLIST.check(clean, "ipv6")) return false;
    const g = parseIpv6ToGroups(clean);
    if (!g) return false;
    // IPv4-compatible `::x.x.x.x`, IPv4-mapped `::ffff:x.x.x.x` (including hex `::ffff:7f00:1`), or SIIT `::ffff:0:x.x.x.x`
    if (
      (g.slice(0, 5).every((x) => x === 0) && (g[5] === 0 || g[5] === 0xffff)) ||
      (g.slice(0, 4).every((x) => x === 0) && g[4] === 0xffff && g[5] === 0)
    ) {
      const embeddedV4 = (((g[6] << 16) >>> 0) | g[7]) >>> 0;
      return isSafeIpv4Uint32(embeddedV4);
    }
    // NAT64: `64:ff9b::/96` embeds IPv4 in g[6..7]; any other `64:ff9b:*` (including `64:ff9b:1::/48`) is blocked outright
    if (g[0] === 0x0064 && g[1] === 0xff9b) {
      if (g[2] !== 0 || g[3] !== 0 || g[4] !== 0 || g[5] !== 0) return false;
      const embeddedV4 = (((g[6] << 16) >>> 0) | g[7]) >>> 0;
      return isSafeIpv4Uint32(embeddedV4);
    }
    // 6to4 `2002::/16` embeds IPv4 in groups 1..2
    if (g[0] === 0x2002) {
      const embeddedV4 = (((g[1] << 16) >>> 0) | g[2]) >>> 0;
      return isSafeIpv4Uint32(embeddedV4);
    }
    return true;
  }

  return false;
}

const REBINDING_AND_INTERNAL_HOST_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".intranet",
  ".corp",
  ".home.arpa",
  ".nip.io",
  ".sslip.io",
  ".xip.io",
  ".rbndr.us",
  ".1u.ms",
  ".localtest.me",
  ".lvh.me",
  ".vcap.me",
];

/**
 * Validates external hostnames & public IPs:
 * - Preserves real hex-letter domains (`cafe.de`, `added.de`, `beef.org`) by restricting the
 *   alternate-IP-encoding branch strictly to dotted decimal or `0x` hex labels.
 * - Accepts standard ASCII labels AND punycode IDN TLDs/labels (`xn--...`).
 */
export function isSafeExternalHost(rawHost: string): boolean {
  const unbracketed = rawHost.trim().replace(/^\[|\]$/g, "").toLowerCase().replace(/\.$/, "");
  if (!unbracketed || unbracketed.length > 253) return false;
  if (
    unbracketed === "localhost" ||
    unbracketed === "metadata.goog" ||
    unbracketed === "instance-data" ||
    REBINDING_AND_INTERNAL_HOST_SUFFIXES.some((s) => unbracketed.endsWith(s))
  ) {
    return false;
  }

  // Single-label integer (`2130706433`) or hex (`0x7f000001`) IP encoding -> reject
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(unbracketed)) return false;

  // Dotted labels where EVERY label is decimal/octal digits or `0x` hex (`0x7f.0.0.1`, `0177.0.0.1`, `127.1`)
  // Note: `cafe.de` and `added.de` do NOT match because `cafe`/`added`/`de` neither start with `0x` nor are digits!
  if (/^(?:(?:0x[0-9a-f]+|\d+)\.)+(?:0x[0-9a-f]+|\d+)$/i.test(unbracketed)) {
    return net.isIP(unbracketed) === 4 && isSafePublicIp(unbracketed);
  }

  if (unbracketed.includes(":") || net.isIP(unbracketed) !== 0) {
    return isSafePublicIp(unbracketed);
  }

  // Valid DNS hostname with ASCII or Punycode (`xn--...`) TLD
  return /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/.test(
    unbracketed
  );
}

export function parseAndValidateExternalUrl(rawInput: string): {
  ok: boolean;
  url?: URL;
  reason?: string;
} {
  const trimmed = (rawInput ?? "").trim();
  if (!trimmed || trimmed.length > 2048) {
    return { ok: false, reason: "URL is empty or exceeds 2048 characters." };
  }
  // Block raw hex/octal/decimal IP tricks BEFORE WHATWG URL normalization as well as AFTER!
  const rawHostExtract = trimmed
    .replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "")
    .split(/[/?#]/)[0]
    .split("@")
    .pop()
    ?.replace(/:\d+$/, "");
  if (rawHostExtract && !isSafeExternalHost(rawHostExtract)) {
    return { ok: false, reason: "Blocked unsafe or non-public target host." };
  }

  let parsed: URL;
  try {
    parsed = new URL(/^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`);
  } catch {
    return { ok: false, reason: "Malformed URL." };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, reason: `Disallowed URL scheme '${parsed.protocol}'.` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "Embedded URL credentials are disallowed." };
  }
  if (parsed.port && parsed.port !== "80" && parsed.port !== "443") {
    return { ok: false, reason: `Non-standard port '${parsed.port}' blocked to prevent port scanning.` };
  }
  if (!isSafeExternalHost(parsed.hostname)) {
    return { ok: false, reason: "Blocked non-public or SSRF target host." };
  }
  return { ok: true, url: parsed };
}

export function scrubSecretsAndBias(text: string): string {
  if (!text) return text;
  let cleaned = text
    .replace(/\bAQ\.[A-Za-z0-9_-]{20,}\b/g, "[REDACTED_KEY]")
    .replace(/\bAIza[A-Za-z0-9_-]{28,}\b/g, "[REDACTED_KEY]")
    .replace(/\bsk-or-v1-[A-Za-z0-9]{20,}\b/g, "[REDACTED_OPENROUTER_KEY]")
    .replace(/\bgsk_[A-Za-z0-9]{20,}\b/g, "[REDACTED_GROQ_KEY]")
    .replace(/\b\d{8,12}:[A-Za-z0-9_-]{30,}\b/g, "[REDACTED_BOT_TOKEN]");

  for (const rule of BIASED_TERM_REPLACEMENTS) {
    cleaned = cleaned.replace(rule.pattern, rule.replacement);
  }
  return cleaned;
}

function normalizeUrlKey(raw: string): { host: string; fullKey: string } | null {
  const cleaned = raw.trim().replace(/[.,;:!?)]+$/, "");
  if (!cleaned) return null;
  try {
    const u = new URL(/^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`);
    const host = u.hostname.toLowerCase().replace(/\.$/, "");
    if (!host.includes(".")) return null;
    const pathPart = u.pathname.replace(/\/+$/, "").toLowerCase();
    const searchPart = u.search.toLowerCase();
    return { host, fullKey: `${host}${pathPart}${searchPart}` };
  } catch {
    return null;
  }
}

function normalizePhoneDigits(raw: string): string {
  return raw.replace(/[^\d+]/g, "");
}

/**
 * Extracts structured indicator sets from the grounding corpus using deterministic token parsers
 * so `filterGroundedIocsOnly` checks exact set membership rather than substring `.includes()`.
 * Note: Grounding confirms an indicator was observed in the input/unrolled hops, it does NOT
 * imply the indicator itself is malicious.
 */
function extractCorpusIndicatorSets(groundingCorpus: string) {
  const allowedHosts = new Set<string>();
  const allowedUrlKeys = new Set<string>();
  const allowedPhones = new Set<string>();
  const allowedUssd = new Set<string>();
  const allowedAccounts = new Set<string>();
  const allowedHandles = new Set<string>();

  const victimOwnPhones = new Set<string>();
  const recipientPhoneRegex =
    /(?:with|your|to\s+your)\s+(?:phone|number|line|mobile)\s*[:=-]?\s*(\+?\d[\d\s-]{8,15}\d)/gi;
  for (const m of groundingCorpus.matchAll(recipientPhoneRegex)) {
    victimOwnPhones.add(normalizePhoneDigits(m[1]));
  }

  // 1. URLs & hostnames
  const urlTokenRx =
    /(?:https?:\/\/[^\s<>'")\]]+|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})(?:\/[^\s<>'")\]]*)?)/gi;
  for (const m of groundingCorpus.matchAll(urlTokenRx)) {
    const rawTok = m[0].replace(/[.,;:!?)]+$/, "");
    if (/\.(apk|xapk|apkm|exe|scr|iso|hta|html|vbs|js|bat|cmd|zip|rar)$/i.test(rawTok) && !rawTok.includes("/")) {
      allowedHandles.add(rawTok.toLowerCase());
      continue;
    }
    const norm = normalizeUrlKey(rawTok);
    if (norm) {
      allowedHosts.add(norm.host);
      allowedUrlKeys.add(norm.fullKey);
    }
  }

  // 2. MMI Call-forwarding codes & embedded forwarding numbers
  for (const m of groundingCorpus.matchAll(/(\*{1,2}(?:21|67|61|62|004|405)\*([0-9+]{4,16})#)/g)) {
    allowedUssd.add(m[1]);
    const pDigits = normalizePhoneDigits(m[2]);
    if (!victimOwnPhones.has(pDigits)) allowedPhones.add(pDigits);
  }

  // 3. Standalone phone numbers
  const phoneTokenRx =
    /(?:^|[^\d])(\+?234[\s-]?\d{3}[\s-]?\d{3}[\s-]?\d{4}|0[789][01]\d[\s-]?\d{3}[\s-]?\d{4}|\+\d{10,15})(?!\d)/g;
  for (const m of groundingCorpus.matchAll(phoneTokenRx)) {
    const norm = normalizePhoneDigits(m[1]);
    if (!victimOwnPhones.has(norm)) allowedPhones.add(norm);
  }

  // 4. Standalone 10-digit NUBAN bank account numbers (never substrings of 11+ digit numbers)
  for (const m of groundingCorpus.matchAll(/(?:^|[^\d])(\d{10})(?!\d)/g)) {
    const acct = m[1];
    const isSubPhone = Array.from(allowedPhones).some((p) => p.endsWith(acct));
    const isVictimPhone = Array.from(victimOwnPhones).some((p) => p.endsWith(acct));
    if (!isSubPhone && !isVictimPhone) {
      allowedAccounts.add(acct);
    }
  }

  // 5. Standalone executable/APK filenames, @handles, and 3-6 digit SMS shortcodes
  for (const m of groundingCorpus.matchAll(
    /\b([A-Za-z0-9_.-]{3,80}\.(?:apk|xapk|apkm|exe|scr|iso|hta|html|vbs|js|bat|cmd|zip|rar))\b/gi
  )) {
    allowedHandles.add(m[1].toLowerCase());
  }
  for (const m of groundingCorpus.matchAll(/(?:^|\s)(@[A-Za-z0-9_]{3,32})\b/g)) {
    allowedHandles.add(m[1].trim().toLowerCase());
  }
  for (const m of groundingCorpus.matchAll(/(?:^|[^\d+*#])(\d{3,6})(?![\d#])/g)) {
    allowedHandles.add(m[1]);
  }

  return {
    allowedHosts,
    allowedUrlKeys,
    allowedPhones,
    allowedUssd,
    allowedAccounts,
    allowedHandles,
    victimOwnPhones,
  };
}

export function filterGroundedIocsWithStats(
  candidateIocs: Partial<ExtractedIocs> | undefined,
  baselineIocs: ExtractedIocs,
  groundingCorpus: string
): { grounded: ExtractedIocs; strippedCount: number } {
  const sets = extractCorpusIndicatorSets(groundingCorpus);
  let strippedCount = 0;

  // Seed sets with already-verified deterministic baseline IOCs
  for (const u of baselineIocs.urls) {
    const n = normalizeUrlKey(u);
    if (n) {
      sets.allowedHosts.add(n.host);
      sets.allowedUrlKeys.add(n.fullKey);
    }
  }
  for (const p of baselineIocs.phone_numbers) {
    const np = normalizePhoneDigits(p);
    if (!sets.victimOwnPhones.has(np)) sets.allowedPhones.add(np);
  }
  for (const u of baselineIocs.ussd_forwarding_targets) sets.allowedUssd.add(u.trim());
  for (const b of baselineIocs.bank_accounts) sets.allowedAccounts.add(b.trim());
  for (const h of baselineIocs.apk_or_handles) sets.allowedHandles.add(h.trim().toLowerCase());

  const urlsOut = new Set<string>(baselineIocs.urls);
  if (Array.isArray(candidateIocs?.urls)) {
    for (const raw of candidateIocs.urls) {
      if (typeof raw !== "string" || !raw.trim()) continue;
      const n = normalizeUrlKey(raw);
      if (
        n &&
        (sets.allowedUrlKeys.has(n.fullKey) ||
          (n.fullKey === n.host && sets.allowedHosts.has(n.host)))
      ) {
        urlsOut.add(raw.trim());
      } else {
        strippedCount += 1;
      }
    }
  }

  const phonesOut = new Set<string>(
    baselineIocs.phone_numbers.filter((p) => !sets.victimOwnPhones.has(normalizePhoneDigits(p)))
  );
  if (Array.isArray(candidateIocs?.phone_numbers)) {
    for (const raw of candidateIocs.phone_numbers) {
      if (typeof raw !== "string" || !raw.trim()) continue;
      const np = normalizePhoneDigits(raw);
      if (sets.allowedPhones.has(np) && !sets.victimOwnPhones.has(np)) {
        phonesOut.add(raw.trim());
      } else {
        strippedCount += 1;
      }
    }
  }

  const ussdOut = new Set<string>(baselineIocs.ussd_forwarding_targets);
  if (Array.isArray(candidateIocs?.ussd_forwarding_targets)) {
    for (const raw of candidateIocs.ussd_forwarding_targets) {
      if (typeof raw !== "string" || !raw.trim()) continue;
      if (sets.allowedUssd.has(raw.trim())) {
        ussdOut.add(raw.trim());
      } else {
        strippedCount += 1;
      }
    }
  }

  const acctsOut = new Set<string>(baselineIocs.bank_accounts);
  if (Array.isArray(candidateIocs?.bank_accounts)) {
    for (const raw of candidateIocs.bank_accounts) {
      if (typeof raw !== "string" || !raw.trim()) continue;
      const clean = raw.replace(/\D/g, "");
      if (clean.length === 10 && sets.allowedAccounts.has(clean)) {
        acctsOut.add(clean);
      } else {
        strippedCount += 1;
      }
    }
  }

  const handlesOut = new Set<string>(baselineIocs.apk_or_handles);
  if (Array.isArray(candidateIocs?.apk_or_handles)) {
    for (const raw of candidateIocs.apk_or_handles) {
      if (typeof raw !== "string" || !raw.trim()) continue;
      if (sets.allowedHandles.has(raw.trim().toLowerCase())) {
        handlesOut.add(raw.trim());
      } else {
        strippedCount += 1;
      }
    }
  }

  return {
    grounded: {
      urls: Array.from(urlsOut),
      phone_numbers: Array.from(phonesOut),
      ussd_forwarding_targets: Array.from(ussdOut),
      bank_accounts: Array.from(acctsOut),
      apk_or_handles: Array.from(handlesOut),
    },
    strippedCount,
  };
}

export function filterGroundedIocsOnly(
  candidateIocs: Partial<ExtractedIocs> | undefined,
  baselineIocs: ExtractedIocs,
  groundingCorpus: string
): ExtractedIocs {
  return filterGroundedIocsWithStats(candidateIocs, baselineIocs, groundingCorpus).grounded;
}

/**
 * Ensures every web citation is a safe HTTPS URL from verified live grounding/OSINT tools.
 */
export function sanitizeWebCitations(citations: WebCitation[]): WebCitation[] {
  const safe: WebCitation[] = [];
  const seen = new Set<string>();
  for (const c of citations) {
    if (!c?.url || typeof c.url !== "string") continue;
    try {
      const u = new URL(c.url);
      if (u.protocol !== "https:") continue;
      if (!isSafeExternalHost(u.hostname)) continue;
      const href = u.toString();
      if (seen.has(href)) continue;
      seen.add(href);
      safe.push({
        title: scrubSecretsAndBias((c.title || u.hostname).slice(0, 160)),
        url: href,
        snippet: c.snippet ? scrubSecretsAndBias(c.snippet.slice(0, 280)) : undefined,
        source: c.source ? scrubSecretsAndBias(c.source.slice(0, 60)) : undefined,
      });
    } catch {
      // Drop malformed URL
    }
  }
  return safe.slice(0, 8);
}

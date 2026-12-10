#!/usr/bin/env node
/**
 * KòbòGuard Brand & PWA Icon Suite Generator (`scripts/generate-brand-assets.mjs`)
 *
 * Shared Design Choices:
 * - Deep Naira Green (`#0B6E4F`), trust & structural anchor
 * - Kobo-Coin Gold (`#E3A82B`), money, kobo coin & verification accent
 * - Dark Ink (`#0F2A1F`), typography, pupil & dark-mode surface
 * - Warm Coin Ivory (`#F6F4EC`), tactile coin-ring contrast on green/dark tiles
 * - Zero checkmarks by design: KòbòGuard never promises "SAFE", every mark conveys verification.
 *
 * Generates clean SVGs + 512px, 192px, and 32px PNGs via Next.js's built-in Rust `resvg.wasm`.
 */

import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const require = createRequire(path.join(rootDir, "package.json"));
const React = require("react");
const { ImageResponse } = require("next/dist/compiled/@vercel/og/index.node.js");
const brandDir = path.join(rootDir, "public", "brand");
const iconsDir = path.join(rootDir, "public", "icons");
fs.mkdirSync(brandDir, { recursive: true });
fs.mkdirSync(iconsDir, { recursive: true });

function loadShowcaseFonts() {
  const regularPath = "/System/Library/Fonts/Supplemental/Arial.ttf";
  const boldPath = "/System/Library/Fonts/Supplemental/Arial Bold.ttf";
  const fonts = [];
  if (fs.existsSync(regularPath)) {
    fonts.push({ name: "KoboSans", data: fs.readFileSync(regularPath), weight: 400, style: "normal" });
  }
  if (fs.existsSync(boldPath)) {
    fonts.push({ name: "KoboSans", data: fs.readFileSync(boldPath), weight: 700, style: "normal" });
  }
  return fonts;
}

const SHOWCASE_FONTS = loadShowcaseFonts();
const HAS_ACCENT_FONT = SHOWCASE_FONTS.length > 0;
const KOBO_WORD = HAS_ACCENT_FONT ? "Kòbò" : "Kobo";

export const PALETTE = {
  nairaGreen: "#0B6E4F",
  nairaGreenDarkStroke: "#21B585",
  koboGold: "#E3A82B",
  koboGoldBright: "#F0B83A",
  darkInk: "#0F2A1F",
  deepSurface: "#091913",
  coinIvory: "#F6F4EC",
  pureWhite: "#FFFFFF",
};

/**
 * Direction A · Coin Shield
 * A kobo coin with milled edge dots and a geometric "K", set inside a pointed crest shield.
 */
function svgCoinShield({ mode = "light", sizeHint = 512 } = {}) {
  const isSmall = sizeHint <= 48;
  if (mode === "mono-light") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" fill="none">
  <path d="M256 44L426 98V244C426 352 348 424 256 468C164 424 86 352 86 244V98L256 44Z" fill="${PALETTE.darkInk}"/>
  <circle cx="256" cy="252" r="118" fill="${PALETTE.pureWhite}"/>
  ${!isSmall ? `<circle cx="256" cy="252" r="95" stroke="${PALETTE.darkInk}" stroke-width="7" stroke-linecap="round" stroke-dasharray="0.5 24.37"/>` : ""}
  <path d="M224 198V306M228 254L292 200M248 238L294 306" stroke="${PALETTE.darkInk}" stroke-width="${isSmall ? 24 : 20}" stroke-linecap="round" stroke-linejoin="round"/>
</svg>`;
  }
  if (mode === "mono-dark") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" fill="none">
  <path d="M256 44L426 98V244C426 352 348 424 256 468C164 424 86 352 86 244V98L256 44Z" fill="${PALETTE.coinIvory}"/>
  <circle cx="256" cy="252" r="118" fill="${PALETTE.darkInk}"/>
  ${!isSmall ? `<circle cx="256" cy="252" r="95" stroke="${PALETTE.coinIvory}" stroke-width="7" stroke-linecap="round" stroke-dasharray="0.5 24.37"/>` : ""}
  <path d="M224 198V306M228 254L292 200M248 238L294 306" stroke="${PALETTE.coinIvory}" stroke-width="${isSmall ? 24 : 20}" stroke-linecap="round" stroke-linejoin="round"/>
</svg>`;
  }
  const shieldFill = mode === "dark" ? PALETTE.darkInk : PALETTE.nairaGreen;
  const shieldStroke =
    mode === "dark" ? ` stroke="${PALETTE.nairaGreenDarkStroke}" stroke-width="14"` : "";
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" fill="none">
  <path d="M256 44L426 98V244C426 352 348 424 256 468C164 424 86 352 86 244V98L256 44Z" fill="${shieldFill}"${shieldStroke} stroke-linejoin="round"/>
  <circle cx="256" cy="252" r="118" fill="${PALETTE.koboGold}"/>
  ${!isSmall ? `<circle cx="256" cy="252" r="95" stroke="${PALETTE.darkInk}" stroke-width="7" stroke-linecap="round" stroke-dasharray="0.5 24.37"/>` : ""}
  <path d="M224 198V306M228 254L292 200M248 238L294 306" stroke="${PALETTE.darkInk}" stroke-width="${isSmall ? 24 : 20}" stroke-linecap="round" stroke-linejoin="round"/>
</svg>`;
}

/**
 * Direction B · Skeptical Eye
 * Kobo-coin iris, dashed horizontal scan line (OCR / Link check), and raised grave-accent eyebrow (`ò`).
 */
function svgSkepticalEye({ mode = "light", sizeHint = 512 } = {}) {
  const isSmall = sizeHint <= 48;
  const lidStroke = isSmall ? 30 : 24;
  const browStroke = isSmall ? 32 : 26;

  if (mode === "mono-light") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" fill="none">
  <line x1="184" y1="104" x2="256" y2="154" stroke="${PALETTE.darkInk}" stroke-width="${browStroke}" stroke-linecap="round"/>
  <path d="M48 282C132 172 380 172 464 282C380 392 132 392 48 282Z" fill="${PALETTE.pureWhite}" stroke="${PALETTE.darkInk}" stroke-width="${lidStroke}" stroke-linejoin="round"/>
  <circle cx="256" cy="282" r="76" stroke="${PALETTE.darkInk}" stroke-width="18"/>
  <circle cx="256" cy="282" r="28" fill="${PALETTE.darkInk}"/>
  ${!isSmall ? `<line x1="78" y1="282" x2="434" y2="282" stroke="${PALETTE.darkInk}" stroke-width="7" stroke-linecap="round" stroke-dasharray="10 14"/>` : ""}
</svg>`;
  }

  if (mode === "mono-dark") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" fill="none">
  <line x1="184" y1="104" x2="256" y2="154" stroke="${PALETTE.coinIvory}" stroke-width="${browStroke}" stroke-linecap="round"/>
  <path d="M48 282C132 172 380 172 464 282C380 392 132 392 48 282Z" fill="${PALETTE.darkInk}" stroke="${PALETTE.coinIvory}" stroke-width="${lidStroke}" stroke-linejoin="round"/>
  <circle cx="256" cy="282" r="76" stroke="${PALETTE.coinIvory}" stroke-width="18"/>
  <circle cx="256" cy="282" r="28" fill="${PALETTE.coinIvory}"/>
  ${!isSmall ? `<line x1="78" y1="282" x2="434" y2="282" stroke="${PALETTE.coinIvory}" stroke-width="7" stroke-linecap="round" stroke-dasharray="10 14"/>` : ""}
</svg>`;
  }

  const scleraFill = mode === "dark" ? PALETTE.darkInk : PALETTE.pureWhite;
  const contourColor = mode === "dark" ? PALETTE.nairaGreenDarkStroke : PALETTE.nairaGreen;
  const scanColor = mode === "dark" ? PALETTE.nairaGreenDarkStroke : PALETTE.nairaGreen;
  const browColor = mode === "dark" ? PALETTE.koboGoldBright : PALETTE.koboGold;

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" fill="none">
  <line x1="184" y1="104" x2="256" y2="154" stroke="${browColor}" stroke-width="${browStroke}" stroke-linecap="round"/>
  <path d="M48 282C132 172 380 172 464 282C380 392 132 392 48 282Z" fill="${scleraFill}" stroke="${contourColor}" stroke-width="${lidStroke}" stroke-linejoin="round"/>
  <circle cx="256" cy="282" r="78" fill="${PALETTE.koboGold}"/>
  <circle cx="256" cy="282" r="30" fill="${PALETTE.darkInk}"/>
  ${
    !isSmall
      ? `<line x1="78" y1="282" x2="434" y2="282" stroke="${scanColor}" stroke-width="7" stroke-linecap="round" stroke-dasharray="10 13"/>`
      : `<line x1="88" y1="282" x2="424" y2="282" stroke="${scanColor}" stroke-width="11" stroke-linecap="round" stroke-dasharray="16 18"/>`
  }
</svg>`;
}

/**
 * Direction C · The `ò` Mark (App Icon, PWA Manifest Icon, Favicon & Avatar)
 * Rounded-square Naira-green tile, warm ivory coin ring, and tactile gold grave accent (`\`).
 */
function svgOMark({ mode = "light", sizeHint = 512, maskable = false } = {}) {
  const isSmall = sizeHint <= 48;
  const rx = maskable ? 0 : isSmall ? 104 : 116;

  // Scale inner motif slightly inward on Android maskable icons (80% safe zone)
  const groupOpen = maskable ? `<g transform="translate(51.2 51.2) scale(0.8)">` : "";
  const groupClose = maskable ? `</g>` : "";

  const ringStroke = isSmall ? 56 : 48;
  const accentStroke = isSmall ? 48 : 42;

  if (mode === "mono-light") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" fill="none">
  <rect width="512" height="512" rx="${rx}" fill="${PALETTE.darkInk}"/>
  ${groupOpen}
  <circle cx="256" cy="300" r="118" stroke="${PALETTE.pureWhite}" stroke-width="${ringStroke}"/>
  <line x1="168" y1="104" x2="244" y2="168" stroke="${PALETTE.pureWhite}" stroke-width="${accentStroke}" stroke-linecap="round"/>
  ${groupClose}
</svg>`;
  }

  if (mode === "mono-dark") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" fill="none">
  <rect width="512" height="512" rx="${rx}" fill="${PALETTE.coinIvory}"/>
  ${groupOpen}
  <circle cx="256" cy="300" r="118" stroke="${PALETTE.darkInk}" stroke-width="${ringStroke}"/>
  <line x1="168" y1="104" x2="244" y2="168" stroke="${PALETTE.darkInk}" stroke-width="${accentStroke}" stroke-linecap="round"/>
  ${groupClose}
</svg>`;
  }

  if (mode === "dark") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" fill="none">
  <rect x="8" y="8" width="496" height="496" rx="${Math.max(0, rx - 4)}" fill="${PALETTE.darkInk}" stroke="${PALETTE.nairaGreenDarkStroke}" stroke-width="16"/>
  ${groupOpen}
  <circle cx="256" cy="300" r="118" stroke="${PALETTE.coinIvory}" stroke-width="${ringStroke}"/>
  <line x1="168" y1="104" x2="244" y2="168" stroke="${PALETTE.koboGoldBright}" stroke-width="${accentStroke}" stroke-linecap="round"/>
  ${groupClose}
</svg>`;
  }

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" fill="none">
  <rect width="512" height="512" rx="${rx}" fill="${PALETTE.nairaGreen}"/>
  ${groupOpen}
  <circle cx="256" cy="300" r="118" stroke="${PALETTE.coinIvory}" stroke-width="${ringStroke}"/>
  <line x1="168" y1="104" x2="244" y2="168" stroke="${PALETTE.koboGold}" stroke-width="${accentStroke}" stroke-linecap="round"/>
  ${groupClose}
</svg>`;
}

/**
 * Direction B+ (Pushed Further) · Skeptical Framed Kobo Lens
 * Evolves Direction B by uniting the whole brand system:
 * 1. Milled kobo-coin edge dots inside the gold iris so the iris reads unmistakably as a Nigerian kobo coin.
 * 2. Subtle OCR / Link check viewfinder corner brackets framing the inspection zone.
 * 3. Precision optical lens catchlight inside the dark-ink pupil + calibrated scan reticle ticks,
 *    preserving zero checkmarks and an iconic silhouette from 32px up to hero scale.
 */
function svgSkepticalEyePlus({ mode = "light", sizeHint = 512 } = {}) {
  const isSmall = sizeHint <= 48;
  const lidStroke = isSmall ? 30 : 24;
  const browStroke = isSmall ? 32 : 26;

  if (mode === "mono") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" fill="none">
  ${
    !isSmall
      ? `<path d="M56 144V108C56 99.2 63.2 92 72 92H108M404 92H440C448.8 92 456 99.2 456 108V144M456 412V448C456 456.8 448.8 464 440 464H404M108 464H72C63.2 464 56 456.8 56 448V412" stroke="${PALETTE.darkInk}" stroke-opacity="0.32" stroke-width="10" stroke-linecap="round"/>`
      : ""
  }
  <line x1="184" y1="104" x2="256" y2="154" stroke="${PALETTE.darkInk}" stroke-width="${browStroke}" stroke-linecap="round"/>
  <path d="M48 282C132 172 380 172 464 282C380 392 132 392 48 282Z" fill="${PALETTE.pureWhite}" stroke="${PALETTE.darkInk}" stroke-width="${lidStroke}" stroke-linejoin="round"/>
  <circle cx="256" cy="282" r="80" stroke="${PALETTE.darkInk}" stroke-width="16"/>
  ${!isSmall ? `<circle cx="256" cy="282" r="60" stroke="${PALETTE.darkInk}" stroke-width="5" stroke-linecap="round" stroke-dasharray="0.5 18.35"/>` : ""}
  <circle cx="256" cy="282" r="31" fill="${PALETTE.darkInk}"/>
  ${!isSmall ? `<circle cx="244" cy="270" r="7.5" fill="${PALETTE.pureWhite}"/>` : ""}
  ${!isSmall ? `<line x1="76" y1="282" x2="436" y2="282" stroke="${PALETTE.darkInk}" stroke-width="7" stroke-linecap="round" stroke-dasharray="10 13"/>` : ""}
</svg>`;
  }

  const isDark = mode === "dark";
  const scleraFill = isDark ? PALETTE.darkInk : PALETTE.pureWhite;
  const contourColor = isDark ? PALETTE.nairaGreenDarkStroke : PALETTE.nairaGreen;
  const bracketColor = isDark ? PALETTE.nairaGreenDarkStroke : PALETTE.nairaGreen;
  const browColor = isDark ? PALETTE.koboGoldBright : PALETTE.koboGold;
  const scanColor = isDark ? PALETTE.nairaGreenDarkStroke : PALETTE.nairaGreen;

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" fill="none">
  ${
    !isSmall
      ? `<path d="M56 146V110C56 101.2 63.2 94 72 94H108M404 94H440C448.8 94 456 101.2 456 110V146M456 410V446C456 454.8 448.8 462 440 462H404M108 462H72C63.2 462 56 454.8 56 446V410" stroke="${bracketColor}" stroke-opacity="${isDark ? "0.42" : "0.3"}" stroke-width="10" stroke-linecap="round"/>`
      : ""
  }
  <line x1="184" y1="104" x2="256" y2="154" stroke="${browColor}" stroke-width="${browStroke}" stroke-linecap="round"/>
  <path d="M48 282C132 172 380 172 464 282C380 392 132 392 48 282Z" fill="${scleraFill}" stroke="${contourColor}" stroke-width="${lidStroke}" stroke-linejoin="round"/>
  <circle cx="256" cy="282" r="80" fill="${PALETTE.koboGold}"/>
  ${
    !isSmall
      ? `<circle cx="256" cy="282" r="63" stroke="${PALETTE.darkInk}" stroke-opacity="0.45" stroke-width="5.5" stroke-linecap="round" stroke-dasharray="0.5 19.3"/>`
      : ""
  }
  <circle cx="256" cy="282" r="32" fill="${PALETTE.darkInk}"/>
  ${!isSmall ? `<circle cx="244" cy="269" r="8" fill="${PALETTE.coinIvory}"/>` : ""}
  ${
    !isSmall
      ? `<line x1="76" y1="282" x2="436" y2="282" stroke="${scanColor}" stroke-width="7" stroke-linecap="round" stroke-dasharray="10 13"/>`
      : `<line x1="88" y1="282" x2="424" y2="282" stroke="${scanColor}" stroke-width="11" stroke-linecap="round" stroke-dasharray="16 18"/>`
  }
</svg>`;
}

/**
 * Horizontal Lockup (`C · The ò mark` + `KòbòGuard` wordmark)
 */
function svgHorizontalLockup({ mode = "light" } = {}) {
  const isDark = mode === "dark";
  const isMono = mode === "mono";
  const koboColor = isMono ? PALETTE.darkInk : isDark ? PALETTE.coinIvory : PALETTE.darkInk;
  const guardColor = isMono
    ? PALETTE.darkInk
    : isDark
    ? PALETTE.nairaGreenDarkStroke
    : PALETTE.nairaGreen;
  const tileFill = isMono ? PALETTE.darkInk : isDark ? PALETTE.darkInk : PALETTE.nairaGreen;
  const tileStroke = isDark
    ? ` stroke="${PALETTE.nairaGreenDarkStroke}" stroke-width="6"`
    : "";
  const ringStroke = isMono ? PALETTE.pureWhite : PALETTE.coinIvory;
  const accentStroke = isMono ? PALETTE.pureWhite : isDark ? PALETTE.koboGoldBright : PALETTE.koboGold;

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 220" fill="none">
  <rect x="20" y="20" width="180" height="180" rx="40" fill="${tileFill}"${tileStroke}/>
  <circle cx="110" cy="126" r="42" stroke="${ringStroke}" stroke-width="17"/>
  <line x1="79" y1="56" x2="106" y2="79" stroke="${accentStroke}" stroke-width="15" stroke-linecap="round"/>
  <text x="234" y="140" font-family="system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif" font-size="96" font-weight="800" letter-spacing="-2.5">
    <tspan fill="${koboColor}">Kòbò</tspan><tspan fill="${guardColor}">Guard</tspan>
  </text>
</svg>`;
}

async function rasterizeSvgToPng(svgMarkup, width, height, outPath) {
  const dataUri = `data:image/svg+xml;base64,${Buffer.from(svgMarkup, "utf-8").toString("base64")}`;
  const element = React.createElement(
    "div",
    {
      style: {
        display: "flex",
        width: "100%",
        height: "100%",
        alignItems: "center",
        justifyContent: "center",
        backgroundColor: "transparent",
      },
    },
    React.createElement("img", {
      src: dataUri,
      width,
      height,
      style: { width: `${width}px`, height: `${height}px` },
    })
  );
  const response = new ImageResponse(element, { width, height });
  const pngBuffer = Buffer.from(await response.arrayBuffer());
  fs.writeFileSync(outPath, pngBuffer);
  return pngBuffer.length;
}

async function buildBrandShowcaseSheet(outPath) {
  const cards = [
    {
      title: "A · Coin shield",
      sub: "Money protection emblem",
      svg: svgCoinShield({ mode: "light" }),
      dark: false,
    },
    {
      title: "B · Skeptical eye",
      sub: "Landing & /cti hero motif",
      svg: svgSkepticalEye({ mode: "light" }),
      dark: false,
    },
    {
      title: "C · The ò mark",
      sub: "App icon, PWA & favicon",
      svg: svgOMark({ mode: "light" }),
      dark: false,
    },
    {
      title: "B+ · Framed Kobo Lens",
      sub: "Pushed further (milled coin + reticle)",
      svg: svgSkepticalEyePlus({ mode: "light" }),
      dark: false,
    },
    {
      title: "Dark-mode family",
      sub: "B+ Hero & C Icon on #091913",
      svg: svgSkepticalEyePlus({ mode: "dark" }),
      dark: true,
    },
    {
      title: "Monochrome stamp",
      sub: "Single-ink #0F2A1F / reverse",
      svg: svgOMark({ mode: "mono-light" }),
      dark: false,
    },
  ];

  const cardEls = cards.map((c, i) => {
    const uri = `data:image/svg+xml;base64,${Buffer.from(c.svg, "utf-8").toString("base64")}`;
    return React.createElement(
      "div",
      {
        key: String(i),
        style: {
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "space-between",
          width: "352px",
          height: "372px",
          borderRadius: "28px",
          padding: "28px 20px 24px 20px",
          backgroundColor: c.dark ? "#091913" : "#FFFFFF",
          border: c.dark ? "2px solid #1E5A46" : "2px solid #E2E8F0",
        },
      },
      React.createElement("img", { src: uri, width: 210, height: 210 }),
      React.createElement(
        "div",
        {
          style: {
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
          },
        },
        React.createElement(
          "div",
          {
            style: {
              display: "flex",
              fontSize: "26px",
              fontWeight: 700,
              color: c.dark ? "#F6F4EC" : "#0F2A1F",
            },
          },
          KOBO_WORD,
          React.createElement(
            "span",
            { style: { color: c.dark ? "#21B585" : "#0B6E4F" } },
            "Guard"
          )
        ),
        React.createElement(
          "div",
          {
            style: {
              fontSize: "17px",
              fontWeight: 700,
              marginTop: "6px",
              color: c.dark ? "#E3A82B" : "#334155",
            },
          },
          c.title
        ),
        React.createElement(
          "div",
          {
            style: {
              fontSize: "14px",
              marginTop: "2px",
              color: c.dark ? "#94A3B8" : "#64748B",
            },
          },
          c.sub
        )
      )
    );
  });

  const sheet = React.createElement(
    "div",
    {
      style: {
        display: "flex",
        flexWrap: "wrap",
        gap: "28px",
        padding: "40px",
        width: "1192px",
        height: "852px",
        backgroundColor: "#0E1311",
        alignItems: "center",
        justifyContent: "center",
      },
    },
    ...cardEls
  );

  const res = new ImageResponse(sheet, {
    width: 1192,
    height: 852,
    ...(HAS_ACCENT_FONT ? { fonts: SHOWCASE_FONTS } : {}),
  });
  const buf = Buffer.from(await res.arrayBuffer());
  fs.writeFileSync(outPath, buf);
  return buf.length;
}

async function main() {
  const svgSpecs = [
    // Direction A · Coin shield
    { name: "koboguard-a-coin-shield", fn: (sz) => svgCoinShield({ mode: "light", sizeHint: sz }), sizes: [512, 192, 32] },
    { name: "koboguard-a-coin-shield-dark", fn: (sz) => svgCoinShield({ mode: "dark", sizeHint: sz }), sizes: [512, 192, 32] },
    { name: "koboguard-a-coin-shield-mono", fn: (sz) => svgCoinShield({ mode: "mono-light", sizeHint: sz }), sizes: [512, 192, 32] },
    { name: "koboguard-a-coin-shield-mono-dark", fn: (sz) => svgCoinShield({ mode: "mono-dark", sizeHint: sz }), sizes: [512] },

    // Direction B · Skeptical eye
    { name: "koboguard-b-skeptical-eye", fn: (sz) => svgSkepticalEye({ mode: "light", sizeHint: sz }), sizes: [512, 192, 32] },
    { name: "koboguard-b-skeptical-eye-dark", fn: (sz) => svgSkepticalEye({ mode: "dark", sizeHint: sz }), sizes: [512, 192, 32] },
    { name: "koboguard-b-skeptical-eye-mono", fn: (sz) => svgSkepticalEye({ mode: "mono-light", sizeHint: sz }), sizes: [512, 192, 32] },
    { name: "koboguard-b-skeptical-eye-mono-dark", fn: (sz) => svgSkepticalEye({ mode: "mono-dark", sizeHint: sz }), sizes: [512] },

    // Direction C · The ò mark
    { name: "koboguard-c-o-mark", fn: (sz) => svgOMark({ mode: "light", sizeHint: sz }), sizes: [512, 192, 32] },
    { name: "koboguard-c-o-mark-dark", fn: (sz) => svgOMark({ mode: "dark", sizeHint: sz }), sizes: [512, 192, 32] },
    { name: "koboguard-c-o-mark-mono", fn: (sz) => svgOMark({ mode: "mono-light", sizeHint: sz }), sizes: [512, 192, 32] },
    { name: "koboguard-c-o-mark-mono-dark", fn: (sz) => svgOMark({ mode: "mono-dark", sizeHint: sz }), sizes: [512] },

    // Direction B+ (Pushed Further) · Skeptical Framed Kobo Lens
    { name: "koboguard-b-plus-xray-eye", fn: (sz) => svgSkepticalEyePlus({ mode: "light", sizeHint: sz }), sizes: [512, 192, 32] },
    { name: "koboguard-b-plus-xray-eye-dark", fn: (sz) => svgSkepticalEyePlus({ mode: "dark", sizeHint: sz }), sizes: [512, 192, 32] },
    { name: "koboguard-b-plus-xray-eye-mono", fn: (sz) => svgSkepticalEyePlus({ mode: "mono", sizeHint: sz }), sizes: [512, 192, 32] },
  ];

  let exportedCount = 0;

  for (const spec of svgSpecs) {
    const masterSvg = spec.fn(512);
    const svgOut = path.join(brandDir, `${spec.name}.svg`);
    fs.writeFileSync(svgOut, `${masterSvg}\n`, "utf-8");
    exportedCount += 1;

    for (const sz of spec.sizes) {
      const sizedSvg = spec.fn(sz);
      const pngOut = path.join(brandDir, `${spec.name}-${sz}.png`);
      await rasterizeSvgToPng(sizedSvg, sz, sz, pngOut);
      exportedCount += 1;
    }
  }

  // Horizontal lockup SVGs
  for (const mode of ["light", "dark", "mono"]) {
    const lockSvg = svgHorizontalLockup({ mode });
    fs.writeFileSync(path.join(brandDir, `koboguard-lockup-${mode}.svg`), `${lockSvg}\n`, "utf-8");
    exportedCount += 1;
  }

  // Canonical App Icon & Favicon (Direction C · The ò mark) for Next.js App Router & PWA Manifest
  const canonicalIconSvg = svgOMark({ mode: "light", sizeHint: 512 });
  const canonicalMonoSvg = svgOMark({ mode: "mono-light", sizeHint: 512 });
  const smallFaviconSvg = svgOMark({ mode: "light", sizeHint: 32 });
  const maskableSvg = svgOMark({ mode: "light", sizeHint: 512, maskable: true });

  fs.writeFileSync(path.join(rootDir, "app", "icon.svg"), `${canonicalIconSvg}\n`, "utf-8");
  fs.writeFileSync(path.join(rootDir, "public", "favicon.svg"), `${canonicalIconSvg}\n`, "utf-8");
  fs.writeFileSync(path.join(brandDir, "koboguard-mark.svg"), `${canonicalIconSvg}\n`, "utf-8");
  fs.writeFileSync(path.join(brandDir, "koboguard-mark-mono.svg"), `${canonicalMonoSvg}\n`, "utf-8");
  fs.writeFileSync(path.join(brandDir, "koboguard-mark-maskable.svg"), `${maskableSvg}\n`, "utf-8");
  await rasterizeSvgToPng(smallFaviconSvg, 32, 32, path.join(iconsDir, "icon-32.png"));
  await rasterizeSvgToPng(smallFaviconSvg, 32, 32, path.join(iconsDir, "favicon-32.png"));
  await rasterizeSvgToPng(canonicalIconSvg, 192, 192, path.join(iconsDir, "icon-192.png"));
  await rasterizeSvgToPng(canonicalIconSvg, 512, 512, path.join(iconsDir, "icon-512.png"));
  await rasterizeSvgToPng(maskableSvg, 512, 512, path.join(iconsDir, "icon-maskable-512.png"));
  await rasterizeSvgToPng(maskableSvg, 180, 180, path.join(iconsDir, "apple-touch-icon.png"));
  exportedCount += 11;

  // OpenGraph 1200x630 social banner uniting Direction C (ò mark) & Direction B (Skeptical eye)
  const ogSvg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 630">
  <rect width="1200" height="630" fill="${PALETTE.coinIvory}"/>
  <rect x="44" y="44" width="1112" height="542" rx="36" fill="#FFFFFF" stroke="#E2DEC9" stroke-width="3"/>
  <g transform="translate(88 195) scale(0.47)">
    <rect x="32" y="32" width="448" height="448" rx="112" fill="${PALETTE.nairaGreen}"/>
    <circle cx="256" cy="306" r="108" fill="none" stroke="${PALETTE.coinIvory}" stroke-width="50"/>
    <line x1="184" y1="104" x2="254" y2="174" stroke="${PALETTE.koboGold}" stroke-width="44" stroke-linecap="round"/>
  </g>
  <text x="356" y="294" font-family="system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif" font-size="88" font-weight="800" fill="${PALETTE.darkInk}">Kòbò<tspan fill="${PALETTE.nairaGreen}">Guard</tspan></text>
  <text x="360" y="362" font-family="system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif" font-size="32" font-weight="600" fill="#334155">Check suspicious SMS, transfer receipts &amp; links</text>
  <text x="360" y="408" font-family="system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif" font-size="28" font-weight="600" fill="${PALETTE.nairaGreen}">verification before you act • Confirm in your bank app</text>
  <g transform="translate(930 205) scale(0.36)">
    <path d="M56 290 C138 176 374 176 456 290 C374 404 138 404 56 290 Z" fill="#FFFFFF" stroke="${PALETTE.nairaGreen}" stroke-width="28" stroke-linejoin="round"/>
    <line x1="92" y1="290" x2="420" y2="290" stroke="${PALETTE.nairaGreen}" stroke-width="10" stroke-dasharray="14 16" stroke-linecap="round"/>
    <circle cx="256" cy="290" r="76" fill="${PALETTE.koboGold}"/>
    <circle cx="256" cy="290" r="30" fill="${PALETTE.darkInk}"/>
    <line x1="184" y1="112" x2="262" y2="164" stroke="${PALETTE.koboGold}" stroke-width="28" stroke-linecap="round"/>
  </g>
</svg>`;
  fs.writeFileSync(path.join(brandDir, "koboguard-og.svg"), `${ogSvg}\n`, "utf-8");
  const ogEyeData = `data:image/svg+xml;base64,${Buffer.from(svgSkepticalEye({ mode: "light", sizeHint: 512 }), "utf-8").toString("base64")}`;
  const ogMarkData = `data:image/svg+xml;base64,${Buffer.from(canonicalIconSvg, "utf-8").toString("base64")}`;
  const ogElement = React.createElement(
    "div",
    {
      style: {
        width: "1200px",
        height: "630px",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        backgroundColor: PALETTE.coinIvory,
        padding: "56px 72px",
      },
    },
    React.createElement(
      "div",
      {
        style: {
          width: "1056px",
          height: "518px",
          backgroundColor: "#FFFFFF",
          borderRadius: "36px",
          border: "3px solid #E2DEC9",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "0 56px",
        },
      },
      React.createElement(
        "div",
        { style: { display: "flex", alignItems: "center" } },
        React.createElement("img", {
          src: ogMarkData,
          width: 184,
          height: 184,
          style: { width: "184px", height: "184px", marginRight: "32px" },
        }),
        React.createElement(
          "div",
          { style: { display: "flex", flexDirection: "column" } },
          React.createElement(
            "div",
            {
              style: {
                display: "flex",
                fontSize: "72px",
                fontWeight: 700,
                color: PALETTE.darkInk,
              },
            },
            KOBO_WORD,
            React.createElement("span", { style: { color: PALETTE.nairaGreen } }, "Guard")
          ),
          React.createElement(
            "div",
            { style: { fontSize: "26px", color: "#334155", marginTop: "10px" } },
            "Check SMS, alerts & links before you act"
          ),
          React.createElement(
            "div",
            {
              style: {
                fontSize: "22px",
                color: PALETTE.nairaGreen,
                fontWeight: 700,
                marginTop: "10px",
              },
            },
            HAS_ACCENT_FONT ? "NO_RED_FLAGS. Confirm in your bank app" : "NO_RED_FLAGS - Confirm in your bank app"
          )
        )
      ),
      React.createElement("img", {
        src: ogEyeData,
        width: 184,
        height: 184,
        style: { width: "184px", height: "184px" },
      })
    )
  );
  const ogResp = new ImageResponse(ogElement, {
    width: 1200,
    height: 630,
    ...(HAS_ACCENT_FONT ? { fonts: SHOWCASE_FONTS } : {}),
  });
  fs.writeFileSync(path.join(brandDir, "og-image.png"), Buffer.from(await ogResp.arrayBuffer()));
  exportedCount += 2;

  // Showcase comparison sheet
  await buildBrandShowcaseSheet(path.join(brandDir, "koboguard-brand-sheet.png"));
  exportedCount += 1;

  process.stdout.write(`Generated ${exportedCount} SVG & PNG brand assets in public/brand/ and public/icons/.\n`);
}

main().catch((err) => {
  process.stderr.write(`Brand generation failed: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});

import React from "react";

/**
 * Shared KòbòGuard Brand System (`components/KoboGuardLogo.tsx`)
 * - Deep Naira Green (`#0B6E4F`) for trust & structure (`#21B585` dark-mode luminous stroke)
 * - Kobo-Coin Gold (`#E3A82B`) for money & grave-accent motif (`#F0B83A` dark-mode highlight)
 * - Dark Ink (`#0F2A1F`) for typography & pupil (`#F6F4EC` warm coin ivory on dark surfaces)
 * - Zero checkmarks by design: conveys scrutiny ("NO_RED_FLAGS — Confirm in your bank app").
 */

export function KoboOMarkIcon({
  size = 36,
  darkMode = false,
  monochrome = false,
  className = "",
}: {
  size?: number;
  darkMode?: boolean;
  monochrome?: boolean;
  className?: string;
}) {
  if (monochrome) {
    const bg = darkMode ? "#F6F4EC" : "#0F2A1F";
    const fg = darkMode ? "#0F2A1F" : "#FFFFFF";
    return (
      <svg
        width={size}
        height={size}
        viewBox="0 0 512 512"
        fill="none"
        aria-hidden="true"
        className={`shrink-0 ${className}`}
      >
        <rect width="512" height="512" rx="116" fill={bg} />
        <circle cx="256" cy="300" r="118" stroke={fg} strokeWidth="50" />
        <line
          x1="168"
          y1="104"
          x2="244"
          y2="168"
          stroke={fg}
          strokeWidth="44"
          strokeLinecap="round"
        />
      </svg>
    );
  }

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 512 512"
      fill="none"
      aria-hidden="true"
      className={`shrink-0 ${className}`}
    >
      {darkMode ? (
        <rect
          x="10"
          y="10"
          width="492"
          height="492"
          rx="112"
          fill="#0F2A1F"
          stroke="#21B585"
          strokeWidth="20"
        />
      ) : (
        <rect width="512" height="512" rx="116" fill="#0B6E4F" />
      )}
      <circle cx="256" cy="300" r="118" stroke="#F6F4EC" strokeWidth="50" />
      <line
        x1="168"
        y1="104"
        x2="244"
        y2="168"
        stroke={darkMode ? "#F0B83A" : "#E3A82B"}
        strokeWidth="44"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function KoboSkepticalEyeHero({
  size = 88,
  darkMode = false,
  xrayEnhanced = true,
  className = "",
}: {
  size?: number;
  darkMode?: boolean;
  xrayEnhanced?: boolean;
  className?: string;
}) {
  const scleraFill = darkMode ? "#0F2A1F" : "#FFFFFF";
  const contourColor = darkMode ? "#21B585" : "#0B6E4F";
  const browColor = darkMode ? "#F0B83A" : "#E3A82B";

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 512 512"
      fill="none"
      role="img"
      aria-label="KòbòGuard skeptical inspection eye with kobo-coin iris and scan line"
      className={`shrink-0 ${className}`}
    >
      {xrayEnhanced && (
        <path
          d="M56 146V110C56 101.2 63.2 94 72 94H108M404 94H440C448.8 94 456 101.2 456 110V146M456 410V446C456 454.8 448.8 462 440 462H404M108 462H72C63.2 462 56 454.8 56 446V410"
          stroke={contourColor}
          strokeOpacity={darkMode ? 0.44 : 0.32}
          strokeWidth="11"
          strokeLinecap="round"
        />
      )}
      <line
        x1="184"
        y1="104"
        x2="256"
        y2="154"
        stroke={browColor}
        strokeWidth="26"
        strokeLinecap="round"
      />
      <path
        d="M48 282C132 172 380 172 464 282C380 392 132 392 48 282Z"
        fill={scleraFill}
        stroke={contourColor}
        strokeWidth="24"
        strokeLinejoin="round"
      />
      <circle cx="256" cy="282" r={xrayEnhanced ? 80 : 78} fill="#E3A82B" />
      {xrayEnhanced && (
        <circle
          cx="256"
          cy="282"
          r="63"
          stroke="#0F2A1F"
          strokeOpacity="0.45"
          strokeWidth="5.5"
          strokeLinecap="round"
          strokeDasharray="0.5 19.3"
        />
      )}
      <circle cx="256" cy="282" r={xrayEnhanced ? 32 : 30} fill="#0F2A1F" />
      {xrayEnhanced && <circle cx="244" cy="269" r="8" fill="#F6F4EC" />}
      <line
        x1="76"
        y1="282"
        x2="436"
        y2="282"
        stroke={contourColor}
        strokeWidth="7"
        strokeLinecap="round"
        strokeDasharray="10 13"
      />
    </svg>
  );
}

export function KoboWordmark({
  darkMode = false,
  className = "text-base",
}: {
  darkMode?: boolean;
  className?: string;
}) {
  return (
    <span className={`font-extrabold tracking-tight leading-tight ${className}`}>
      <span style={{ color: darkMode ? "#F6F4EC" : "#0F2A1F" }}>Kòbò</span>
      <span style={{ color: darkMode ? "#21B585" : "#0B6E4F" }}>Guard</span>
    </span>
  );
}

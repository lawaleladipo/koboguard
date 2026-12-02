"use client";

import { useEffect, useState } from "react";

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: "accepted" | "dismissed" }>;
}

const PWA_DISMISS_STORAGE_KEY = "koboguard_pwa_dismissed_until";
const THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000;

function isDismissedWithin30Days(): boolean {
  try {
    const raw = localStorage.getItem(PWA_DISMISS_STORAGE_KEY);
    if (!raw) return false;
    const until = Number(raw);
    return Number.isFinite(until) && Date.now() < until;
  } catch {
    return false;
  }
}

function detectStandaloneMode(): boolean {
  if (typeof window === "undefined") return false;
  if (window.matchMedia?.("(display-mode: standalone)").matches) return true;
  if ((window.navigator as { standalone?: boolean }).standalone === true) return true;
  return false;
}

function detectIosSafariWithoutInstallPrompt(): boolean {
  if (typeof window === "undefined") return false;
  const ua = window.navigator.userAgent || "";
  return (
    /iPad|iPhone|iPod/i.test(ua) ||
    (window.navigator.platform === "MacIntel" && window.navigator.maxTouchPoints > 1)
  );
}

export function PwaInstaller() {
  const [deferredPrompt, setDeferredPrompt] = useState<BeforeInstallPromptEvent | null>(null);
  const [isIosDevice, setIsIosDevice] = useState(false);
  const [isStandalone, setIsStandalone] = useState(false);
  const [dismissed, setDismissed] = useState(true);
  const [hasCompletedFirstCheck, setHasCompletedFirstCheck] = useState(false);
  const [isEmergencyOpen, setIsEmergencyOpen] = useState(false);

  useEffect(() => {
    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js").catch(() => {
        // Ignore SW registration failure in unsupported contexts
      });
    }

    setIsStandalone(detectStandaloneMode());
    setIsIosDevice(detectIosSafariWithoutInstallPrompt());
    setDismissed(isDismissedWithin30Days());

    const promptHandler = (e: Event) => {
      e.preventDefault();
      setDeferredPrompt(e as BeforeInstallPromptEvent);
    };

    const uiStateHandler = (e: Event) => {
      const detail = (e as CustomEvent<{
        hasCompletedCheck?: boolean;
        isEmergencyOpen?: boolean;
      }>).detail;
      if (detail?.hasCompletedCheck) {
        setHasCompletedFirstCheck(true);
      }
      setIsEmergencyOpen(Boolean(detail?.isEmergencyOpen));
    };

    window.addEventListener("beforeinstallprompt", promptHandler);
    window.addEventListener("koboguard:ui-state", uiStateHandler);
    return () => {
      window.removeEventListener("beforeinstallprompt", promptHandler);
      window.removeEventListener("koboguard:ui-state", uiStateHandler);
    };
  }, []);

  const dismissFor30Days = () => {
    setDismissed(true);
    try {
      localStorage.setItem(PWA_DISMISS_STORAGE_KEY, String(Date.now() + THIRTY_DAYS_MS));
    } catch {
      // Ignore storage errors
    }
  };

  const handleInstall = async () => {
    if (!deferredPrompt) return;
    await deferredPrompt.prompt();
    const { outcome } = await deferredPrompt.userChoice;
    if (outcome === "accepted") {
      setIsStandalone(true);
    } else {
      dismissFor30Days();
    }
    setDeferredPrompt(null);
  };

  const canOfferInstall = Boolean(deferredPrompt) || isIosDevice;
  if (
    isStandalone ||
    dismissed ||
    !hasCompletedFirstCheck ||
    isEmergencyOpen ||
    !canOfferInstall
  ) {
    return null;
  }

  // Rendered in normal document flow (NEVER `fixed` floating over "What to do" or action cards!)
  return (
    <div className="w-full max-w-lg mx-auto px-4 pb-2">
      <aside
        aria-label="Save KòbòGuard for offline emergency access"
        className="bg-slate-900 text-white px-4 py-3.5 rounded-2xl shadow-sm border border-slate-700 flex flex-wrap items-center justify-between gap-3"
      >
        <div className="text-xs flex-1 min-w-[200px] space-y-0.5">
          <p className="font-extrabold text-white">Save KòbòGuard for Offline Emergencies</p>
          {isIosDevice && !deferredPrompt ? (
            <p className="text-slate-200 text-xs leading-snug">
              On iPhone or iPad: tap <strong>Share</strong>, then{" "}
              <strong>Add to Home Screen</strong> so bank freeze codes work without data.
            </p>
          ) : (
            <p className="text-slate-200 text-xs leading-snug">
              Add to your home screen so bank freeze codes &amp; recovery steps work offline.
            </p>
          )}
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={dismissFor30Days}
            className="min-h-[44px] px-3 py-2 rounded-xl border border-slate-600 text-xs font-bold text-slate-200 hover:text-white cursor-pointer"
          >
            Later
          </button>
          {deferredPrompt && (
            <button
              type="button"
              onClick={() => void handleInstall()}
              className="min-h-[44px] px-3.5 py-2 rounded-xl bg-[#0B6E4F] hover:bg-[#08553D] text-white text-xs font-extrabold transition cursor-pointer"
            >
              Install
            </button>
          )}
        </div>
      </aside>
    </div>
  );
}

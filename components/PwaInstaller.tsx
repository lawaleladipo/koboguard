"use client";

import { useEffect, useRef, useState } from "react";

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: "accepted" | "dismissed" }>;
}

const PWA_DISMISS_STORAGE_KEY = "koboguard_pwa_dismissed_until";
const PWA_SESSION_SHOWN_KEY = "koboguard_pwa_banner_shown_session";
export const OFFLINE_SAVED_AT_STORAGE_KEY = "koboguard_offline_saved_at";
const THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000;

let sharedDeferredPrompt: BeforeInstallPromptEvent | null = null;
const promptListeners = new Set<(evt: BeforeInstallPromptEvent | null) => void>();

function notifyPromptListeners(next: BeforeInstallPromptEvent | null) {
  sharedDeferredPrompt = next;
  for (const fn of promptListeners) fn(next);
}

export async function triggerSaveToHomeScreen(): Promise<
  "accepted" | "dismissed" | "manual_instructions" | "already_installed"
> {
  if (detectStandaloneMode()) {
    return "already_installed";
  }
  if (sharedDeferredPrompt) {
    const evt = sharedDeferredPrompt;
    notifyPromptListeners(null);
    await evt.prompt();
    const { outcome } = await evt.userChoice;
    return outcome === "accepted" ? "accepted" : "dismissed";
  }
  return "manual_instructions";
}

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

function wasShownEarlierInSession(): boolean {
  try {
    return sessionStorage.getItem(PWA_SESSION_SHOWN_KEY) === "1";
  } catch {
    return false;
  }
}

function markShownInSession(): void {
  try {
    sessionStorage.setItem(PWA_SESSION_SHOWN_KEY, "1");
  } catch {
    // Ignore storage errors
  }
}

function recordOfflineSavedAt(isoDate: string): void {
  if (!isoDate) return;
  try {
    localStorage.setItem(OFFLINE_SAVED_AT_STORAGE_KEY, isoDate);
  } catch {
    // Ignore storage errors
  }
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent("koboguard:sw-saved", { detail: { savedAt: isoDate } }));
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
  const [deferredPrompt, setDeferredPrompt] = useState<BeforeInstallPromptEvent | null>(
    () => sharedDeferredPrompt
  );
  const [isIosDevice, setIsIosDevice] = useState(false);
  const [isStandalone, setIsStandalone] = useState(false);
  const [dismissed, setDismissed] = useState(true);
  const [shownInPriorLoad, setShownInPriorLoad] = useState(true);
  const [retiredAfterFirstDisplay, setRetiredAfterFirstDisplay] = useState(false);
  const [hasCompletedFirstCheck, setHasCompletedFirstCheck] = useState(false);
  const [isEmergencyOpen, setIsEmergencyOpen] = useState(false);
  const didDisplayThisMountRef = useRef(false);

  useEffect(() => {
    const syncListener = (next: BeforeInstallPromptEvent | null) => {
      setDeferredPrompt(next);
    };
    promptListeners.add(syncListener);

    let onSwMessage: ((evt: MessageEvent) => void) | null = null;
    if ("serviceWorker" in navigator) {
      onSwMessage = (evt: MessageEvent) => {
        const data = evt.data as { type?: string; savedAt?: string } | null;
        if (data?.type === "KOBOGUARD_SW_SAVED" && typeof data.savedAt === "string") {
          recordOfflineSavedAt(data.savedAt);
        }
      };
      navigator.serviceWorker.addEventListener("message", onSwMessage);
      navigator.serviceWorker
        .register("/sw.js")
        .then(async () => {
          if ("caches" in window) {
            const metaRes = await window.caches.match("/__koboguard_offline_meta");
            if (metaRes) {
              const metaJson = (await metaRes.json().catch(() => null)) as { savedAt?: string } | null;
              if (metaJson?.savedAt) {
                recordOfflineSavedAt(metaJson.savedAt);
              }
            }
          }
        })
        .catch(() => {
          // Ignore SW registration failure in unsupported contexts
        });
    }

    setIsStandalone(detectStandaloneMode());
    setIsIosDevice(detectIosSafariWithoutInstallPrompt());
    setDismissed(isDismissedWithin30Days());
    setShownInPriorLoad(wasShownEarlierInSession());

    const promptHandler = (e: Event) => {
      e.preventDefault();
      notifyPromptListeners(e as BeforeInstallPromptEvent);
    };

    const uiStateHandler = (e: Event) => {
      const detail = (e as CustomEvent<{
        hasCompletedCheck?: boolean;
        isEmergencyOpen?: boolean;
      }>).detail;
      if (detail?.hasCompletedCheck) {
        setHasCompletedFirstCheck(true);
      }
      const emergencyNow = Boolean(detail?.isEmergencyOpen);
      setIsEmergencyOpen(emergencyNow);
      if (emergencyNow && didDisplayThisMountRef.current) {
        setRetiredAfterFirstDisplay(true);
      }
    };

    window.addEventListener("beforeinstallprompt", promptHandler);
    window.addEventListener("koboguard:ui-state", uiStateHandler);
    return () => {
      promptListeners.delete(syncListener);
      window.removeEventListener("beforeinstallprompt", promptHandler);
      window.removeEventListener("koboguard:ui-state", uiStateHandler);
      if (onSwMessage && "serviceWorker" in navigator) {
        navigator.serviceWorker.removeEventListener("message", onSwMessage);
      }
    };
  }, []);

  const dismissFor30Days = () => {
    setDismissed(true);
    markShownInSession();
    try {
      localStorage.setItem(PWA_DISMISS_STORAGE_KEY, String(Date.now() + THIRTY_DAYS_MS));
    } catch {
      // Ignore storage errors
    }
  };

  const handleInstall = async () => {
    markShownInSession();
    const outcome = await triggerSaveToHomeScreen();
    if (outcome === "accepted" || outcome === "already_installed") {
      setIsStandalone(true);
    } else if (outcome === "dismissed") {
      dismissFor30Days();
    }
  };

  const canOfferInstall = Boolean(deferredPrompt) || isIosDevice;
  const shouldRender =
    !isStandalone &&
    !dismissed &&
    !shownInPriorLoad &&
    !retiredAfterFirstDisplay &&
    hasCompletedFirstCheck &&
    !isEmergencyOpen &&
    canOfferInstall;

  useEffect(() => {
    if (shouldRender && !didDisplayThisMountRef.current) {
      didDisplayThisMountRef.current = true;
      markShownInSession();
    }
  }, [shouldRender]);

  if (!shouldRender) {
    return null;
  }

  // Rendered in normal document flow (never `fixed` floating over content).
  return (
    <div className="w-full max-w-[1360px] mx-auto px-4 sm:px-8 lg:px-12 pb-4">
      <aside
        aria-label="Save KòbòGuard for offline access"
        className="bg-[#111D2F] text-[#F5F3EA] px-4 sm:px-6 py-3.5 rounded-sm border-2 border-[#111D2F] shadow-[4px_4px_0px_0px_#0B6E4F] flex flex-wrap items-center justify-between gap-3"
      >
        <div className="text-xs flex-1 min-w-[200px] space-y-0.5">
          <p className="kg-display text-sm text-[#F5F3EA]">Save KòbòGuard for offline use</p>
          {isIosDevice && !deferredPrompt ? (
            <p className="text-slate-200 text-xs leading-snug">
              Tap <strong>Share</strong>, then <strong>Add to Home Screen</strong>.
            </p>
          ) : (
            <p className="text-slate-200 text-xs leading-snug">
              Add KòbòGuard to your home screen so bank freeze contacts and recovery steps work offline.
            </p>
          )}
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={dismissFor30Days}
            className="min-h-[44px] px-3.5 py-2 rounded-sm border-2 border-[#33445E] text-xs font-bold text-slate-200 hover:text-white cursor-pointer"
          >
            Later
          </button>
          {deferredPrompt && (
            <button
              type="button"
              onClick={() => void handleInstall()}
              className="min-h-[44px] px-4 py-2 rounded-sm bg-[#0B6E4F] hover:bg-[#08553D] border-2 border-[#0B6E4F] text-white text-xs font-extrabold uppercase tracking-wider transition-[transform,opacity] cursor-pointer"
            >
              Install
            </button>
          )}
        </div>
      </aside>
    </div>
  );
}

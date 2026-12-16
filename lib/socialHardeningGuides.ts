/**
 * Per-Platform Account & Social Media Hardening Guides (`lib/socialHardeningGuides.ts`):
 * Powers the instant offline platform selector inside "I want to secure my account",
 * follow-up buttons, and server-side FIXED_WORKFLOW hardening responses across
 * English and Nigerian Pidgin.
 */

export type HardeningPlatformId =
  | "overview"
  | "whatsapp"
  | "telegram"
  | "instagram"
  | "facebook"
  | "tiktok"
  | "snapchat"
  | "x"
  | "linkedin"
  | "youtube_email"
  | "sim_bank";

export interface HardeningCardStep {
  type: "DIAL_USSD" | "CHECKLIST_STEP";
  label: string;
  payload: string;
}

export interface HardeningLocalizedGuide {
  headline: string;
  tactic_tag: string;
  plain_language_bullets: string[];
  what_to_do_next: string;
  tts_spoken_summary: string;
  action_cards: HardeningCardStep[];
  follow_up_question: string;
}

export interface HardeningPlatformOption {
  id: HardeningPlatformId;
  labelEn: string;
  labelPidgin: string;
  prompt: string;
}

export const HARDENING_PLATFORM_OPTIONS: HardeningPlatformOption[] = [
  {
    id: "overview",
    labelEn: "All Accounts",
    labelPidgin: "All Accounts",
    prompt: "I want to secure my account and protect my WhatsApp, Telegram, and SIM card.",
  },
  {
    id: "whatsapp",
    labelEn: "WhatsApp",
    labelPidgin: "WhatsApp",
    prompt: "Show me how to turn on WhatsApp Two-Step PIN and check Linked Devices.",
  },
  {
    id: "telegram",
    labelEn: "Telegram",
    labelPidgin: "Telegram",
    prompt: "Show me how to set a Telegram Two-Step password and recovery email.",
  },
  {
    id: "instagram",
    labelEn: "Instagram & Threads",
    labelPidgin: "Instagram & Threads",
    prompt: "Show me how to secure my Instagram and Threads account.",
  },
  {
    id: "facebook",
    labelEn: "Facebook",
    labelPidgin: "Facebook",
    prompt: "Show me how to secure my Facebook account.",
  },
  {
    id: "tiktok",
    labelEn: "TikTok",
    labelPidgin: "TikTok",
    prompt: "Show me how to secure my TikTok account.",
  },
  {
    id: "snapchat",
    labelEn: "Snapchat",
    labelPidgin: "Snapchat",
    prompt: "Show me how to secure my Snapchat account.",
  },
  {
    id: "x",
    labelEn: "X (Twitter)",
    labelPidgin: "X (Twitter)",
    prompt: "Show me how to secure my X Twitter account.",
  },
  {
    id: "linkedin",
    labelEn: "LinkedIn",
    labelPidgin: "LinkedIn",
    prompt: "Show me how to secure my LinkedIn account.",
  },
  {
    id: "youtube_email",
    labelEn: "YouTube & Email",
    labelPidgin: "YouTube & Email",
    prompt: "Show me how to secure my YouTube, Gmail, and Outlook email account.",
  },
  {
    id: "sim_bank",
    labelEn: "SIM & Bank App",
    labelPidgin: "SIM & Bank App",
    prompt: "Show me how to protect my SIM card and banking app.",
  },
];

export const HARDENING_GUIDES_BY_PLATFORM: Record<
  HardeningPlatformId,
  Record<"English" | "Pidgin", HardeningLocalizedGuide>
> = {
  overview: {
    English: {
      headline: "Protect Your Messaging, Social Media, Email & SIM Card",
      tactic_tag: "Account Security Guide: overview",
      plain_language_bullets: [
        "Pick any app above for exact settings, or complete these four core steps first. If your mobile network signal disappears suddenly for no reason, call your network operator from another phone immediately to block a SIM swap.",
      ],
      what_to_do_next: "Complete Step 1 through Step 4 below, or tap any social media app above.",
      tts_spoken_summary:
        "Four steps to protect all your accounts: clear call forwarding with pound-pound-zero-zero-two-pound, switch two-factor login from SMS to an Authenticator app on your social media and email, remove unknown linked devices and connected apps, and set a SIM card PIN.",
      action_cards: [
        {
          type: "DIAL_USSD",
          label: "Step 1: Clear any call forwarding on your SIM",
          payload: "##002#",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Turn on PINs and Authenticator 2FA across your apps",
          payload:
            "Set a 6-digit Two-Step PIN in WhatsApp, a Two-Step password in Telegram, and Google Authenticator or Authy 2FA (instead of SMS alone) on Instagram, Facebook, TikTok, Snapchat, X, LinkedIn, and Email.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Remove unknown devices and Connected Apps",
          payload:
            "Log out unfamiliar devices and revoke unknown Connected Apps in WhatsApp Linked Devices, Telegram Devices, Meta Accounts Centre, TikTok, X, and LinkedIn.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Set a SIM card PIN and lock your main email",
          payload:
            "In Phone Settings, tap SIM Lock and set a SIM PIN against phone theft. Use a unique password on your Gmail or Outlook inbox because email resets every social media account.",
        },
      ],
      follow_up_question: "Which app would you like to secure next?",
    },
    Pidgin: {
      headline: "Protect Your WhatsApp, Social Media, Email & SIM Card",
      tactic_tag: "Account Security Guide: overview",
      plain_language_bullets: [
        "Tap any app for top see the exact settings, or do dis four main steps first. If your SIM network bar quench suddenly for no reason, borrow another phone call your network operator sharp-sharp.",
      ],
      what_to_do_next: "Complete Step 1 reach Step 4 below, or tap any social media app for top.",
      tts_spoken_summary:
        "Four steps to protect all your accounts: clear call forwarding with hash-hash-zero-zero-two-hash, put Authenticator two-factor and six-digit PIN for your social media and chat apps, comot unknown linked devices and connected apps, and set SIM lock PIN.",
      action_cards: [
        {
          type: "DIAL_USSD",
          label: "Step 1: Clear any call forwarding on your SIM",
          payload: "##002#",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Put PIN and Authenticator 2FA for all your apps",
          payload:
            "Set 6-digit Two-Step PIN for WhatsApp, Two-Step password for Telegram, and Google Authenticator or Authy 2FA for Instagram, Facebook, TikTok, Snapchat, X, LinkedIn, and your Email.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Comot strange devices and Connected Apps",
          payload:
            "Log out any phone or browser wey you no sabi for WhatsApp Linked Devices, Telegram Devices, Meta Accounts Centre, TikTok, X, and LinkedIn.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Set SIM card PIN and lock your main email",
          payload:
            "Inside Phone Settings, open SIM Lock put SIM PIN against phone theft. Put separate strong password for your Gmail or Outlook inbox.",
        },
      ],
      follow_up_question: "Which app you wan check next?",
    },
  },

  whatsapp: {
    English: {
      headline: "Secure Your WhatsApp Account",
      tactic_tag: "Account Security Guide: whatsapp",
      plain_language_bullets: [
        "WhatsApp never calls or messages you asking for a 6-digit SMS code. Never share a code even if a friend's chat asks for it.",
      ],
      what_to_do_next: "Complete Step 1 through Step 4 inside WhatsApp Settings.",
      tts_spoken_summary:
        "To secure WhatsApp: turn on a six-digit Two-Step Verification PIN and add your recovery email, log out unfamiliar browsers under Linked Devices, encrypt your chat backup, and turn on App Lock plus Silence Unknown Callers.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Turn on Two-step verification (6-digit PIN + email)",
          payload:
            "Open WhatsApp, tap Settings, tap Account, then tap Two-step verification. Set a 6-digit PIN you do not use anywhere else and add your personal email address for safe PIN recovery.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Audit Linked Devices and log out strangers",
          payload:
            "On Android tap the three dots, then Linked devices. On iPhone tap Settings, then Linked Devices. Tap any unfamiliar browser or companion phone and tap Log out.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Check Chat Backup email and turn on encryption",
          payload:
            "Open Settings, tap Chats, then tap Chat backup. Confirm the Google or iCloud email belongs to you alone and turn on End-to-end encrypted backup.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Enable App Lock and Silence Unknown Callers",
          payload:
            "Open Settings, tap Privacy, turn on App lock (fingerprint or Face ID), and open Calls to turn on Silence unknown callers.",
        },
      ],
      follow_up_question: "Which app would you like to secure next?",
    },
    Pidgin: {
      headline: "Lock Down Your WhatsApp Account",
      tactic_tag: "Account Security Guide: whatsapp",
      plain_language_bullets: [
        "WhatsApp no dey ever call or message you ask for 6-digit code. Even if your friend chat beg for code, no send am.",
      ],
      what_to_do_next: "Follow Step 1 reach Step 4 inside WhatsApp Settings.",
      tts_spoken_summary:
        "To lock your WhatsApp: put six-digit Two-step PIN plus your own email, check Linked Devices log out strange browser, encrypt your chat backup, and turn on fingerprint App Lock plus Silence Unknown Callers.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Turn on Two-step verification (6-digit PIN + email)",
          payload:
            "Open WhatsApp, tap Settings, tap Account, then tap Two-step verification. Put 6-digit PIN wey nobody sabi and add your personal email.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Check Linked Devices and log out strange device",
          payload:
            "For Android tap the three dots, then Linked devices. For iPhone tap Settings, then Linked Devices. Tap any browser or phone wey no be yours and tap Log out.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Check Chat Backup email and turn on encryption",
          payload:
            "Open Settings, tap Chats, then Chat backup. Confirm say the Google or iCloud email na your own alone and turn on End-to-end encrypted backup.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Turn on App Lock and Silence Unknown Callers",
          payload:
            "Open Settings, tap Privacy, turn on App lock with fingerprint or Face ID, and open Calls turn on Silence unknown callers.",
        },
      ],
      follow_up_question: "Which app you wan check next?",
    },
  },

  telegram: {
    English: {
      headline: "Secure Your Telegram Account",
      tactic_tag: "Account Security Guide: telegram",
      plain_language_bullets: [
        "Without a Two-Step Cloud Password, anyone who intercepts one SMS or call code can take over your Telegram and add their own recovery email.",
      ],
      what_to_do_next: "Complete Step 1 through Step 4 inside Telegram Settings.",
      tts_spoken_summary:
        "To secure Telegram: set a Two-Step Verification password and your own recovery email, terminate unknown sessions under Devices, set a Passcode Lock, and hide your phone number from strangers.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Set a Two-Step Verification password and recovery email",
          payload:
            "Open Telegram, tap Settings, tap Privacy and Security, then tap Two-Step Verification. Set a strong cloud password and confirm the recovery email belongs to you.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Remove unknown sessions under Devices",
          payload:
            "Open Settings, then tap Devices. Check every active phone and desktop session and tap Terminate All Other Sessions if anything looks unfamiliar.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Turn on Telegram Passcode Lock",
          payload:
            "Open Settings, tap Privacy and Security, then tap Passcode Lock so nobody holding your unlocked phone can read chats or approve login codes.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Hide your phone number and restrict group invites",
          payload:
            "In Settings, Privacy and Security, set Phone Number to My Contacts (or Nobody) and set Invites to My Contacts to block fake investment groups.",
        },
      ],
      follow_up_question: "Which app would you like to secure next?",
    },
    Pidgin: {
      headline: "Lock Down Your Telegram Account",
      tactic_tag: "Account Security Guide: telegram",
      plain_language_bullets: [
        "If you never put Two-Step Cloud Password, anybody wey grab one SMS code fit collect your Telegram put dem own email.",
      ],
      what_to_do_next: "Follow Step 1 reach Step 4 inside Telegram Settings.",
      tts_spoken_summary:
        "To lock your Telegram: set Two-Step Verification password plus your own recovery email, comot strange sessions inside Devices, put Passcode Lock, and hide your phone number from strangers.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Set Two-Step Verification password and recovery email",
          payload:
            "Open Telegram, tap Settings, tap Privacy and Security, then Two-Step Verification. Put strong password and make sure the recovery email na your own.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Comot strange logins inside Devices",
          payload:
            "Open Settings, then tap Devices. Check all active sessions and tap Terminate All Other Sessions if you see anything wey you no sabi.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Turn on Telegram Passcode Lock",
          payload:
            "Open Settings, tap Privacy and Security, then tap Passcode Lock so person wey hold your phone no fit open your Telegram.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Hide your phone number and block random group add",
          payload:
            "Inside Privacy and Security, set Phone Number to My Contacts or Nobody, and set Invites to My Contacts so scammers no fit add you enter fake crypto group.",
        },
      ],
      follow_up_question: "Which app you wan check next?",
    },
  },

  instagram: {
    English: {
      headline: "Secure Your Instagram & Threads Account",
      tactic_tag: "Account Security Guide: instagram",
      plain_language_bullets: [
        "Instagram never sends DMs threatening copyright suspension or offering paid blue-tick links. Check all genuine Meta emails inside Settings, Emails from Instagram.",
      ],
      what_to_do_next: "Complete Step 1 through Step 4 inside Instagram Accounts Centre.",
      tts_spoken_summary:
        "To secure Instagram and Threads: turn on Two-Factor Authentication with an Authenticator app and save your backup codes, check Meta Accounts Centre for unknown linked accounts or devices, remove unused Apps and Websites, and keep two clear photos of your face for Meta Video Selfie recovery.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Switch 2FA to an Authenticator app and save backup codes",
          payload:
            "Open Instagram, tap Settings, tap Accounts Centre, tap Password and security, then tap Two-factor authentication. Choose Authentication app (Google Authenticator or Authy) instead of SMS alone, and screenshot or write down your 8-digit Backup codes offline.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Check Meta Accounts Centre linked accounts and devices",
          payload:
            "In Accounts Centre, tap Accounts and confirm no stranger's Facebook or Meta Horizon profile is linked to your Instagram. Then tap Password and security, Where you're logged in, and log out unfamiliar phones or browsers.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Remove unused third-party Apps and websites",
          payload:
            "In Instagram Settings, tap Website permissions, then Apps and websites, and remove any follower-tracker, giveaway, or third-party app.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Keep two clear face photos for Video Selfie recovery",
          payload:
            "Keep at least two clear photos of your face on your profile or in your private Instagram Archive so Meta Video Selfie verification can restore your account if you are ever locked out.",
        },
      ],
      follow_up_question: "Which app would you like to secure next?",
    },
    Pidgin: {
      headline: "Lock Down Your Instagram & Threads Account",
      tactic_tag: "Account Security Guide: instagram",
      plain_language_bullets: [
        "Instagram no dey send DM say dem wan block your page for copyright or blue tick. Check real Instagram message inside Settings, Emails from Instagram.",
      ],
      what_to_do_next: "Follow Step 1 reach Step 4 inside Instagram Accounts Centre.",
      tts_spoken_summary:
        "To lock your Instagram and Threads: turn on Authenticator app two-factor and save your backup codes, check Meta Accounts Centre comot strange linked account and unknown devices, comot third-party apps, and keep two clear picture of your face for archive so Video Selfie recovery go work.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Put Authenticator app 2FA and save your Backup codes",
          payload:
            "Open Instagram, tap Settings, tap Accounts Centre, tap Password and security, then Two-factor authentication. Pick Authentication app (Google Authenticator or Authy) and write down your 8-digit Backup codes.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Check Meta Accounts Centre linked accounts and logins",
          payload:
            "Inside Accounts Centre, tap Accounts make sure strange Facebook or Meta Horizon account no join your IG. Tap Password and security, Where you're logged in, log out any phone or browser wey you no sabi.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Comot strange Apps and websites",
          payload:
            "Inside Instagram Settings, tap Website permissions, then Apps and websites, remove any follower-checker or giveaway app.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Keep two clear face photos for Video Selfie recovery",
          payload:
            "Keep at least two clear picture of your face for your page or private Archive so Instagram Video Selfie fit verify you if anything ever happen.",
        },
      ],
      follow_up_question: "Which app you wan check next?",
    },
  },

  facebook: {
    English: {
      headline: "Secure Your Facebook Account",
      tactic_tag: "Account Security Guide: facebook",
      plain_language_bullets: [
        "Attackers often link a rogue Instagram or Meta account inside Accounts Centre so they can re-enter your Facebook even after a password change.",
      ],
      what_to_do_next: "Complete Step 1 through Step 4 inside Facebook Settings.",
      tts_spoken_summary:
        "To secure Facebook: turn on Authenticator app or security key two-factor authentication, check Meta Accounts Centre for unknown linked accounts and active sessions, revoke unused Apps and Websites, and turn on Login Alerts.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Turn on Authenticator app or Passkey 2FA",
          payload:
            "Open Facebook, tap Settings & privacy, tap Settings, tap Accounts Centre, tap Password and security, then tap Two-factor authentication. Enable an Authentication app or Passkey and save your recovery codes.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Check linked accounts and Where you're logged in",
          payload:
            "In Accounts Centre, tap Accounts to confirm only your own profiles are connected. Then open Password and security, tap Where you're logged in, and log out every unrecognised device.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Remove old Apps, websites, and Business integrations",
          payload:
            "In Facebook Settings, open Apps and websites (and Business integrations if you manage Pages) and remove any third-party app or quiz you no longer trust.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Turn on Login alerts and check contact emails",
          payload:
            "In Accounts Centre, tap Personal details, Contact info, remove any old phone number or unfamiliar email, and enable Login alerts under Password and security.",
        },
      ],
      follow_up_question: "Which app would you like to secure next?",
    },
    Pidgin: {
      headline: "Lock Down Your Facebook Account",
      tactic_tag: "Account Security Guide: facebook",
      plain_language_bullets: [
        "Yahoo boys dey join strange Instagram or Meta account inside Accounts Centre so dem fit enter your Facebook back even after you change password.",
      ],
      what_to_do_next: "Follow Step 1 reach Step 4 inside Facebook Settings.",
      tts_spoken_summary:
        "To lock your Facebook: turn on Authenticator app two-factor authentication, check Meta Accounts Centre comot strange linked account and unknown phones, remove old Apps and websites, and turn on Login alerts.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Put Authenticator app or Passkey 2FA",
          payload:
            "Open Facebook, tap Settings & privacy, tap Settings, tap Accounts Centre, tap Password and security, then Two-factor authentication. Use Authentication app or Passkey and save your backup codes.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Check linked accounts and Where you're logged in",
          payload:
            "Inside Accounts Centre, tap Accounts confirm say na only your own account dey there. Open Password and security, tap Where you're logged in, log out strange devices.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Comot old Apps, websites, and Business integrations",
          payload:
            "Inside Facebook Settings, open Apps and websites (plus Business integrations if you get Page) remove any strange app or quiz.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Check your email/phone and turn on Login alerts",
          payload:
            "Inside Accounts Centre, tap Personal details, Contact info, comot old number or strange email, and turn on Login alerts.",
        },
      ],
      follow_up_question: "Which app you wan check next?",
    },
  },

  tiktok: {
    English: {
      headline: "Secure Your TikTok Account",
      tactic_tag: "Account Security Guide: tiktok",
      plain_language_bullets: [
        "Fake TikTok Creator Fund, brand sponsorship, and live-agency links are a common way attackers steal TikTok logins.",
      ],
      what_to_do_next: "Complete Step 1 through Step 4 inside TikTok Settings and privacy.",
      tts_spoken_summary:
        "To secure TikTok: turn on 2-step verification with an Authenticator app and email, remove unknown phones under Manage devices, revoke unfamiliar third-party apps under Manage app permissions, and set up a Passkey.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Enable 2-step verification with Authenticator app",
          payload:
            "Open TikTok, tap Profile, tap the menu button at the top right, tap Settings and privacy, tap Security & permissions, then tap 2-step verification. Select Authenticator app and Email (not SMS alone).",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Remove unknown phones and browsers under Manage devices",
          payload:
            "In Security & permissions, tap Manage devices and tap the delete icon beside any phone, PC, or browser you do not recognise.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Revoke third-party access in Manage app permissions",
          payload:
            "In Security & permissions, tap Manage app permissions and remove any third-party editing, analytics, or giveaway tool you do not actively use.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Turn on Passkey and verify your recovery email",
          payload:
            "In Settings and privacy, tap Account, tap Account information to confirm both your phone number and personal email are verified, and enable Passkey on your phone.",
        },
      ],
      follow_up_question: "Which app would you like to secure next?",
    },
    Pidgin: {
      headline: "Lock Down Your TikTok Account",
      tactic_tag: "Account Security Guide: tiktok",
      plain_language_bullets: [
        "Scammers plenty wey dey send fake TikTok Creator Fund, brand deal, or live-agency link take steal TikTok login.",
      ],
      what_to_do_next: "Follow Step 1 reach Step 4 inside TikTok Settings and privacy.",
      tts_spoken_summary:
        "To lock your TikTok: turn on two-step verification with Authenticator app and email, comot unknown phones inside Manage devices, remove strange apps inside Manage app permissions, and set Passkey.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Turn on 2-step verification with Authenticator app",
          payload:
            "Open TikTok, tap Profile, tap top-right menu, tap Settings and privacy, tap Security & permissions, then 2-step verification. Pick Authenticator app plus Email.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Comot strange phones inside Manage devices",
          payload:
            "Inside Security & permissions, tap Manage devices and delete any phone or laptop browser wey no be your own.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Remove strange apps inside Manage app permissions",
          payload:
            "Inside Security & permissions, tap Manage app permissions remove any third-party app wey you no sabi.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Set Passkey and confirm your email",
          payload:
            "Inside Settings and privacy, tap Account, tap Account information confirm say your email and phone number correct, and turn on Passkey.",
        },
      ],
      follow_up_question: "Which app you wan check next?",
    },
  },

  snapchat: {
    English: {
      headline: "Secure Your Snapchat Account",
      tactic_tag: "Account Security Guide: snapchat",
      plain_language_bullets: [
        "Never share a Snapchat login code or click 'votes / leaked snap' links sent from a friend's compromised account.",
      ],
      what_to_do_next: "Complete Step 1 through Step 4 inside Snapchat Settings.",
      tts_spoken_summary:
        "To secure Snapchat: turn on Two-Factor Authentication with an Authentication App and save your Recovery Code, log out unfamiliar sessions under Session Management, verify both your email and mobile number, and set a separate passcode for My Eyes Only.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Turn on Two-Factor Authentication (Authentication App)",
          payload:
            "Open Snapchat, tap your profile icon, tap the gear icon (Settings), then tap Two-Factor Authentication. Enable Authentication App (stronger than SMS) and tap Recovery Code to save your backup code offline.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Clear unfamiliar logins in Session Management",
          payload:
            "In Snapchat Settings, tap Session Management (and Partner Connections / Forgotten Devices) and remove every device or web session you do not recognise.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Verify both your Email and Mobile Number",
          payload:
            "In Settings, check Email and Mobile Number to make sure both are verified and belong strictly to you so nobody else can trigger a password reset.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Lock My Eyes Only with a separate passcode",
          payload:
            "Open Memories, tap My Eyes Only, and set a unique 4-digit passcode different from your phone screen PIN and Snapchat password.",
        },
      ],
      follow_up_question: "Which app would you like to secure next?",
    },
    Pidgin: {
      headline: "Lock Down Your Snapchat Account",
      tactic_tag: "Account Security Guide: snapchat",
      plain_language_bullets: [
        "No ever share Snapchat login code or click 'vote for me / leaked snap' link even if e come from your friend chat.",
      ],
      what_to_do_next: "Follow Step 1 reach Step 4 inside Snapchat Settings.",
      tts_spoken_summary:
        "To lock your Snapchat: turn on Two-Factor Authentication with Authentication App and save your Recovery Code, comot strange phones inside Session Management, verify your email and number, and put separate PIN for My Eyes Only.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Put Two-Factor Authentication (Authentication App)",
          payload:
            "Open Snapchat, tap your profile, tap Settings gear icon, then tap Two-Factor Authentication. Choose Authentication App and save your Recovery Code offline.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Comot unknown devices inside Session Management",
          payload:
            "Inside Snapchat Settings, tap Session Management (and Partner Connections) remove any phone or web login wey no be yours.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Confirm your Email and Mobile Number",
          payload:
            "Inside Settings, check Email and Mobile Number make sure say both of dem show verified and na your own alone.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Put separate passcode for My Eyes Only",
          payload:
            "Open Memories, tap My Eyes Only, put 4-digit PIN wey different from your phone unlock PIN.",
        },
      ],
      follow_up_question: "Which app you wan check next?",
    },
  },

  x: {
    English: {
      headline: "Secure Your X (Twitter) Account",
      tactic_tag: "Account Security Guide: x",
      plain_language_bullets: [
        "Even with 2FA enabled, a malicious third-party 'Connected app' can post scams or delete your tweets without needing your password again.",
      ],
      what_to_do_next: "Complete Step 1 through Step 4 inside X Settings and privacy.",
      tts_spoken_summary:
        "To secure your X account: enable Two-factor authentication with an Authenticator app or Passkey, revoke unfamiliar Connected apps, log out all other active Sessions, and turn on Password reset protection.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Enable Authenticator app or Passkey 2FA",
          payload:
            "Open X, tap Settings and privacy, tap Security and account access, tap Security, then tap Two-factor authentication. Turn on Authentication app or Passkey/Security key and save your single-use backup code.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Revoke unfamiliar Connected apps (stops silent post deletion)",
          payload:
            "In Security and account access, tap Apps and sessions, then tap Connected apps. Open each app and tap Revoke app permissions on anything you do not recognise.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Log out all other active Sessions",
          payload:
            "In Apps and sessions, tap Sessions and tap Log out of all other sessions to invalidate old browser cookies.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Turn on Password reset protection",
          payload:
            "In Security and account access, tap Security and turn on Password reset protection so nobody can start a password reset using only your public @handle.",
        },
      ],
      follow_up_question: "Which app would you like to secure next?",
    },
    Pidgin: {
      headline: "Lock Down Your X (Twitter) Account",
      tactic_tag: "Account Security Guide: x",
      plain_language_bullets: [
        "Even if you put 2FA, any bad 'Connected app' wey get permission fit post scam or delete your tweet without asking for password again.",
      ],
      what_to_do_next: "Follow Step 1 reach Step 4 inside X Settings and privacy.",
      tts_spoken_summary:
        "To lock your X account: turn on Authenticator app or Passkey two-factor, revoke strange Connected apps, log out all other Sessions, and turn on Password reset protection.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Turn on Authenticator app or Passkey 2FA",
          payload:
            "Open X, tap Settings and privacy, tap Security and account access, tap Security, then Two-factor authentication. Turn on Authentication app or Passkey and save your backup code.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Revoke strange Connected apps",
          payload:
            "Inside Security and account access, tap Apps and sessions, then Connected apps. Tap Revoke app permissions for any app wey you no sabi.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Log out all other Sessions",
          payload:
            "Inside Apps and sessions, tap Sessions and tap Log out of all other sessions so old browser cookies go die.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Turn on Password reset protection",
          payload:
            "Inside Security, turn on Password reset protection so person no fit use only your @handle start password reset.",
        },
      ],
      follow_up_question: "Which app you wan check next?",
    },
  },

  linkedin: {
    English: {
      headline: "Secure Your LinkedIn Account",
      tactic_tag: "Account Security Guide: linkedin",
      plain_language_bullets: [
        "Fake recruiter job PDFs, browser extensions, and lookalike 'Verify your profile' links are the top ways LinkedIn accounts get hijacked.",
      ],
      what_to_do_next: "Complete Step 1 through Step 4 inside LinkedIn Settings & Privacy.",
      tts_spoken_summary:
        "To secure LinkedIn: enable Two-step verification using an Authenticator app, end unknown sessions under Where you're signed in, remove unfamiliar Permitted services, and add a verified backup email.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Turn on Two-step verification (Authenticator App)",
          payload:
            "Open LinkedIn, tap Settings, tap Sign in & security, then tap Two-step verification. Choose Authenticator App instead of SMS text messages.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: End unknown sessions under Where you're signed in",
          payload:
            "In Sign in & security, tap Where you're signed in and tap End all sessions (except your current phone) to clear stolen browser sessions.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Audit Permitted services and Passkeys",
          payload:
            "In Data privacy (or Sign in & security), check Permitted services and remove third-party tools you do not use, then add a Passkey on your phone.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Keep two verified email addresses on file",
          payload:
            "In Sign in & security, tap Email addresses, confirm your primary email has its own unique password + 2FA, and add a second personal backup email.",
        },
      ],
      follow_up_question: "Which app would you like to secure next?",
    },
    Pidgin: {
      headline: "Lock Down Your LinkedIn Account",
      tactic_tag: "Account Security Guide: linkedin",
      plain_language_bullets: [
        "Fake recruiter job files, bad Chrome extensions, and fake 'Verify profile' links na wetin hackers dey use collect LinkedIn.",
      ],
      what_to_do_next: "Follow Step 1 reach Step 4 inside LinkedIn Settings.",
      tts_spoken_summary:
        "To lock your LinkedIn: turn on Two-step verification with Authenticator App, end strange sessions inside Where you're signed in, comot strange Permitted services, and add second backup email.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Turn on Two-step verification (Authenticator App)",
          payload:
            "Open LinkedIn, tap Settings, tap Sign in & security, then Two-step verification. Pick Authenticator App instead of ordinary SMS.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: End strange sessions inside Where you're signed in",
          payload:
            "Inside Sign in & security, tap Where you're signed in and end every other laptop or browser session.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Check Permitted services and set Passkey",
          payload:
            "Check Permitted services remove any third-party app wey you no dey use, and add Passkey for your phone.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Put second backup email wey get 2FA",
          payload:
            "Inside Sign in & security, tap Email addresses, make sure your main email get separate password plus 2FA, and add second personal email.",
        },
      ],
      follow_up_question: "Which app you wan check next?",
    },
  },

  youtube_email: {
    English: {
      headline: "Secure Your YouTube, Gmail & Outlook Email",
      tactic_tag: "Account Security Guide: youtube_email",
      plain_language_bullets: [
        "Your email inbox is the master key to every bank and social media account. If an attacker gets into your email, they can reset all your other apps.",
      ],
      what_to_do_next: "Complete Step 1 through Step 4 in your Google or Microsoft account.",
      tts_spoken_summary:
        "To secure your email and YouTube: turn on Passkeys and Authenticator two-step verification, sign out unknown devices, check for hidden email forwarding rules and third-party apps, and audit YouTube Brand Account permissions.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Use a unique password + Authenticator or Passkey",
          payload:
            "Open myaccount.google.com (Security) or account.microsoft.com (Security). Set a password never used on any other site and turn on 2-Step Verification with an Authenticator app or Passkey.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Sign out unknown phones and laptops",
          payload:
            "In Google Security, tap Your devices (or Microsoft Sign-in activity) and sign out every unfamiliar computer, browser, or old phone.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Check Email Forwarding rules and Third-party apps",
          payload:
            "In Gmail Settings, open Forwarding and POP/IMAP and Filters to confirm nobody is silently forwarding your reset codes. In Google Security, check Third-party apps & services and remove unknown access.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Audit YouTube Studio permissions (for creators)",
          payload:
            "If you run a YouTube channel, open YouTube Studio, tap Settings, then Permissions, and confirm no unknown Manager or Editor email has been added.",
        },
      ],
      follow_up_question: "Which app would you like to secure next?",
    },
    Pidgin: {
      headline: "Lock Down Your YouTube, Gmail & Outlook Email",
      tactic_tag: "Account Security Guide: youtube_email",
      plain_language_bullets: [
        "Your email na the master key for all your social media and bank apps. Anybody wey enter your email fit reset every other account.",
      ],
      what_to_do_next: "Follow Step 1 reach Step 4 inside your Google or Microsoft account.",
      tts_spoken_summary:
        "To lock your email and YouTube: use separate password plus Authenticator or Passkey, sign out strange phones and laptops, check hidden Gmail or Outlook forwarding rules plus third-party apps, and check YouTube Studio permissions.",
      action_cards: [
        {
          type: "CHECKLIST_STEP",
          label: "Step 1: Put separate password + Authenticator or Passkey",
          payload:
            "Open myaccount.google.com (Security) or account.microsoft.com. Put strong password wey you no use anywhere else and turn on 2-Step Verification with Authenticator or Passkey.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Sign out strange phones and laptops",
          payload:
            "Inside Google Security, tap Your devices and sign out any laptop or phone wey you no sabi.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Check Email Forwarding rules and Third-party apps",
          payload:
            "Inside Gmail Settings, check Forwarding and Filters make sure nobody dey forward your OTP codes go another email. Remove unknown Third-party apps.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Check YouTube Studio Permissions",
          payload:
            "If you get YouTube channel, open YouTube Studio, tap Settings, then Permissions, confirm say strange Manager email no dey there.",
        },
      ],
      follow_up_question: "Which app you wan check next?",
    },
  },

  sim_bank: {
    English: {
      headline: "Protect Your SIM Card & Banking Apps",
      tactic_tag: "Account Security Guide: sim_bank",
      plain_language_bullets: [
        "If someone snatches an unlocked phone or swaps an unprotected SIM into another phone, they receive SMS bank OTPs immediately unless SIM Lock is enabled.",
      ],
      what_to_do_next: "Complete Step 1 through Step 4 on your phone right now.",
      tts_spoken_summary:
        "Four steps to protect your SIM and bank app: dial pound-pound-zero-zero-two-pound to clear call forwarding, turn on a physical SIM Lock PIN, keep your bank transfer PIN different from your phone screen PIN, and hide SMS OTP previews on your lock screen.",
      action_cards: [
        {
          type: "DIAL_USSD",
          label: "Step 1: Clear any call forwarding on your SIM",
          payload: "##002#",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Set a physical SIM Card PIN (SIM Lock)",
          payload:
            "Open Phone Settings, search 'SIM Lock' (Android: Security, SIM card lock; iPhone: Mobile Service, SIM PIN), and replace the default 0000 or 1234 PIN so a stolen SIM cannot work in another phone.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Use different PINs for your phone screen and bank transfers",
          payload:
            "Never use the same 4-digit or 6-digit number for your phone unlock screen, ATM card, and mobile banking transfer PIN.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Hide SMS OTP previews on your locked screen",
          payload:
            "In Phone Settings, Notifications, set Lock Screen notifications to 'Show notifications without content' (Android) or 'Show Previews: When Unlocked' (iPhone) so nobody can read bank OTPs on a locked phone.",
        },
      ],
      follow_up_question: "Which app would you like to secure next?",
    },
    Pidgin: {
      headline: "Protect Your SIM Card & Bank Apps",
      tactic_tag: "Account Security Guide: sim_bank",
      plain_language_bullets: [
        "If thief snatch phone comot your SIM put for another phone, dem go see all your bank SMS OTP sharp-sharp if SIM Lock PIN no dey on.",
      ],
      what_to_do_next: "Follow Step 1 reach Step 4 for your phone now.",
      tts_spoken_summary:
        "Four steps to protect your SIM and bank app: dial hash-hash-zero-zero-two-hash clear call forwarding, put SIM Lock PIN for Phone Settings, make sure your bank transfer PIN different from your phone screen PIN, and hide SMS OTP preview for lock screen.",
      action_cards: [
        {
          type: "DIAL_USSD",
          label: "Step 1: Clear any call forwarding on your SIM",
          payload: "##002#",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 2: Put SIM Card PIN (SIM Lock)",
          payload:
            "Open Phone Settings, search 'SIM Lock' (Android: Security, SIM card lock; iPhone: Mobile Service, SIM PIN), change default 0000 to your own secret PIN.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 3: Use different PIN for phone screen and bank transfer",
          payload:
            "No ever use the same 4-digit or 6-digit PIN for your phone lock screen and your bank app transfer PIN.",
        },
        {
          type: "CHECKLIST_STEP",
          label: "Step 4: Hide SMS OTP preview for lock screen",
          payload:
            "Inside Phone Settings, Notifications, set Lock Screen preview to 'When Unlocked' so person no fit read bank OTP when your phone lock.",
        },
      ],
      follow_up_question: "Which app you wan check next?",
    },
  },
};

/**
 * Maps a calm-time hardening request ("secure my Instagram", "protect my Snapchat",
 * "set a Telegram Two-Step password", etc.) to a specific `HardeningPlatformId` when unambiguous.
 */
export function detectHardeningPlatformFromPrompt(
  rawQuery: string | null | undefined
): HardeningPlatformId | null {
  const q = (rawQuery ?? "").trim();
  if (!q || q.length > 220) return null;
  if (/https?:\/\/|\*{1,2}(?:21|67|61|62|004|405)\*|\b\d{6,11}\b/i.test(q)) return null;

  // Must never steal active takeover / locked-out / hacked emergencies or incoming scam alerts
  if (
    /\b(?:hacked|hijacked|stolen|locked\s+out|took\s+over|taken\s+over|changed\s+my\s+(?:email|password|phone)|keeps\s+getting\s+hacked|don\s+hack|collect\s+my\s+account|lock\s+me\s+(?:out|comot)|suspended|restricted|frozen|blocked|urgent|alert|dear\s+customer|verify\s+your|reply\s+with|send\s+(?:me|your|the)|within\s+\d+|expires)\b/i.test(
      q
    )
  ) {
    return null;
  }

  // Must be an explicit user request asking how to secure / lock down / protect their own account
  if (
    !/^(?:show\s+me\s+how\s+to|how\s+(?:do\s+i|can\s+i|to)|help\s+me|i\s+want\s+to|please\s+(?:help\s+me\s+)?|abeg\s+)?\s*(?:secure|protect|lock(?:\s+down)?|harden|turn\s+on|set(?:\s+up|\s+a|\s+my)?)\b/i.test(
      q
    )
  ) {
    return null;
  }

  // Multi-platform social overview ("secure my Facebook, Instagram, TikTok, and X accounts" -> keep social bundle or overview)
  const matchedSocialCount = [
    /\b(?:instagram|threads|\big\b)\b/i.test(q),
    /\bfacebook\b/i.test(q),
    /\btiktok\b/i.test(q),
    /\bsnapchat\b/i.test(q),
    /\b(?:twitter|\bx\s+account|\bx\s+twitter)\b/i.test(q),
    /\blinkedin\b/i.test(q),
    /\b(?:youtube|gmail|outlook)\b/i.test(q),
  ].filter(Boolean).length;

  if (matchedSocialCount >= 3) {
    return null; // Let the multi-platform social hardening overview handle 3+ social apps mentioned together
  }

  if (
    /^I want to secure my account and protect my WhatsApp, Telegram, and SIM card\.?$/i.test(q) ||
    /\b(?:60[\s-]*second|all\s+my\s+accounts|secure\s+my\s+account\s*$)\b/i.test(q)
  ) {
    return "overview";
  }

  if (/\b(?:instagram|threads|\big\b)\b/i.test(q)) return "instagram";
  if (/\bfacebook\b/i.test(q)) return "facebook";
  if (/\btiktok\b/i.test(q)) return "tiktok";
  if (/\bsnapchat\b/i.test(q)) return "snapchat";
  if (/\blinkedin\b/i.test(q)) return "linkedin";
  if (/\b(?:youtube|gmail|outlook|email\s+account)\b/i.test(q)) return "youtube_email";
  if (/\b(?:twitter|\bx\s+account|\bx\s+twitter|\bmy\s+x\b)\b/i.test(q)) return "x";
  if (/\b(?:sim\s+card|banking\s+app|bank\s+app)\b/i.test(q) && !/\bwhatsapp\b/i.test(q)) {
    return "sim_bank";
  }
  if (/\btelegram\b/i.test(q) && !/\bwhatsapp\b/i.test(q)) return "telegram";
  if (/\bwhatsapp\b/i.test(q) && !/\btelegram\b/i.test(q)) return "whatsapp";

  return null;
}

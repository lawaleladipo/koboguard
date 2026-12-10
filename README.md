# KòbòGuard AI. Nigerian Fintech Scam & Account Shield

Mobile-first Next.js App Router PWA + Telegram Bot protecting everyday Nigerians, POS field agents, and SME merchants against financial phishing, fake bank/POS reversals, malicious `.apk` sideloads, `*21*` MMI call-forwarding traps, and WhatsApp/Telegram account hijacks, in **English** and **Nigerian Pidgin**.

## Features

- **3 Autonomous Agent Operating Modes (`lib/koboGuardCore.ts`):**
  1. `PHISHING_TRIAGE`. Nigerian fintech/bank typosquat & homograph math (`OPay`, `PalmPay`, `GTBank`, `Access`, `Zenith`, `FirstBank`, `UBA`, `CBN`, `NIBSS`, `NIMC`, `EFCC`), `.apk` malware traps, `*21*`/`*67*` OTP call-forwarding hijacks, and Fake Credit Alert balance mismatch detection.
  2. `ACCOUNT_HIJACK_RESCUE`. Emergency `Someone has my account` workflow emitting a 1-tap **`tel:%23%23002%23` USSD reset card** + copyable **"DO NOT SEND MONEY" contact warning broadcast** + step-by-step OTP & 2-Step PIN recovery.
  3. `ACCOUNT_HARDENING`, 60-second WhatsApp/Telegram/SIM lockdown checklist.
- **3-Tier Cloud AI Waterfall (`lib/koboGuardCore.ts`):**
  - High-speed text & multimodal routing across **Groq LPU** (`openai/gpt-oss-120b` + `whisper-large-v3-turbo`), **Google Gemini** (`@google/genai` multimodal + TTS), and **OpenRouter** (`openrouter/free`, `data_collection: "deny"`), with safety fallback if all 3 Cloud AI providers are unreachable.
- **Live Analyst CTI Dashboard (`/cti`):** Campaign clustering, defanged IOC table, passive RDAP domain-age enrichment, **STIX 2.1**, **Google SecOps YARA-L 2.0** (`// alerting_enabled: false`), and **CSV** blocklist exports.
- **Telegram Bot (`/api/webhooks/telegram`):** Accepts text, forwarded screenshots, and `.ogg` voice notes after NDPA Cloud AI confirmation, replying with Markdown verdicts, inline language/rescue buttons, and spoken English/Pidgin audio.

## Local Development

```bash
cp .env.example .env.local   # Add GEMINI_API_KEY and TELEGRAM_BOT_TOKEN
npm install
npm run dev                  # http://localhost:3000
```

## Deploy to Vercel & Connect Telegram Webhook

```bash
vercel deploy --prod
# Register your deployed HTTPS webhook with Telegram:
curl -X POST "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/setWebhook" \
  -d "url=https://<your-koboguard-domain>.vercel.app/api/webhooks/telegram"
```

-- Server-side evidence of Cloud AI consent (lib/consent.ts, docs/LAUNCH_PLAN.md item 20).
-- One row per client per privacy-notice version. `subject_digest` is a keyed HMAC of the client key
-- (IP-based web key or Telegram chat id) — never the raw IP or chat id.

CREATE TABLE IF NOT EXISTS public.consent_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  subject_digest TEXT NOT NULL CHECK (subject_digest ~ '^[a-f0-9]{64}$'),
  channel TEXT NOT NULL CHECK (channel IN ('web', 'telegram')),
  notice_version TEXT NOT NULL,
  consent_scope TEXT NOT NULL DEFAULT 'cloud_ai_processing',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_consent_events_subject
  ON public.consent_events (subject_digest, notice_version);

ALTER TABLE public.consent_events ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.consent_events FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT, DELETE ON TABLE public.consent_events TO service_role;

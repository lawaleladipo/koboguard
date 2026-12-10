-- ============================================================================
-- KòbòGuard - Combined Idempotent Supabase Migration Bundle (0001 -> 0006)
-- Prerequisite: Enable `pg_cron` in Supabase (Database -> Extensions -> pg_cron)
-- Safe to run in one shot in the Supabase SQL Editor.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pg_cron;

-- [0001] Allow CHECK_INCOMPLETE verdict in public.triage_events
ALTER TABLE public.triage_events
  DROP CONSTRAINT IF EXISTS triage_events_verdict_check;

ALTER TABLE public.triage_events
  ADD CONSTRAINT triage_events_verdict_check CHECK (
    verdict IN (
      'SCAM_DETECTED',
      'ACTIVE_HIJACK',
      'SUSPICIOUS',
      'NO_RED_FLAGS',
      'CHECK_INCOMPLETE',
      'GUIDANCE'
    )
  );

-- [0002] Durable, append-only CTI analyst audit log
CREATE TABLE IF NOT EXISTS public.cti_analyst_audit_log (
  id TEXT PRIMARY KEY,
  analyst TEXT NOT NULL,
  action TEXT NOT NULL CHECK (
    action IN (
      'approve_ioc_first',
      'approve_ioc_second_verified',
      'dismiss_ioc',
      'dismiss_verified_ioc_first',
      'dismiss_verified_ioc_second'
    )
  ),
  indicator_type TEXT NOT NULL,
  indicator_digest TEXT NOT NULL CHECK (indicator_digest ~ '^[a-f0-9]{64}$'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_cti_analyst_audit_log_created_at
  ON public.cti_analyst_audit_log (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_cti_analyst_audit_log_digest
  ON public.cti_analyst_audit_log (indicator_digest);

ALTER TABLE public.cti_analyst_audit_log ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.cti_analyst_audit_log FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT ON TABLE public.cti_analyst_audit_log TO service_role;

-- [0003] Server-side evidence of Cloud AI consent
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

-- [0004] Durable NDPA data-subject requests
CREATE TABLE IF NOT EXISTS public.privacy_requests (
  receipt_id TEXT PRIMARY KEY,
  request_type TEXT NOT NULL CHECK (
    request_type IN (
      'access',
      'erasure',
      'rectification',
      'objection',
      'consent_withdrawal',
      'indicator_dispute'
    )
  ),
  contact TEXT NOT NULL,
  case_id TEXT,
  indicator_type TEXT,
  indicator_digest TEXT CHECK (indicator_digest IS NULL OR indicator_digest ~ '^[a-f0-9]{64}$'),
  summary TEXT NOT NULL,
  auto_actions TEXT[] NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'closed', 'rejected')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  due_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '30 days'),
  closed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_privacy_requests_open_due
  ON public.privacy_requests (status, due_at);

ALTER TABLE public.privacy_requests ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.privacy_requests FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.privacy_requests TO service_role;

-- [0005] Scheduled retention purge jobs (pg_cron)
SELECT cron.schedule(
  'koboguard-retention-triage-events',
  '10 3 * * *',
  $$DELETE FROM public.triage_events WHERE created_at < now() - interval '30 days'$$
);

SELECT cron.schedule(
  'koboguard-retention-cti-indicators',
  '20 3 * * *',
  $$DELETE FROM public.cti_indicators
      WHERE last_seen_at < now() - interval '30 days'
        AND status <> 'verified_malicious'$$
);

SELECT cron.schedule(
  'koboguard-retention-consent-events',
  '30 3 * * *',
  $$DELETE FROM public.consent_events WHERE created_at < now() - interval '400 days'$$
);

SELECT cron.schedule(
  'koboguard-retention-privacy-requests',
  '40 3 * * *',
  $$UPDATE public.privacy_requests
      SET contact = '[removed]', summary = '[removed]'
      WHERE status IN ('closed', 'rejected')
        AND closed_at IS NOT NULL
        AND closed_at < now() - interval '90 days'
        AND contact <> '[removed]'$$
);

-- [0006] Durable verdict feedback ("Report mistake") + 180d retention
CREATE TABLE IF NOT EXISTS public.verdict_feedback (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id TEXT NOT NULL,
  rating TEXT NOT NULL CHECK (rating IN ('up', 'down')),
  verdict TEXT,
  comment TEXT,
  triage_status TEXT NOT NULL DEFAULT 'new'
    CHECK (triage_status IN ('new', 'triaged', 'eval_added', 'dismissed')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_verdict_feedback_rating_created
  ON public.verdict_feedback (rating, created_at DESC);

ALTER TABLE public.verdict_feedback ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.verdict_feedback FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.verdict_feedback TO service_role;

SELECT cron.schedule(
  'koboguard-retention-verdict-feedback',
  '50 3 * * *',
  $$DELETE FROM public.verdict_feedback WHERE created_at < now() - interval '180 days'$$
);

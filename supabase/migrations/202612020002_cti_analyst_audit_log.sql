-- Durable, append-only CTI analyst audit log (docs/LAUNCH_PLAN.md, item 12).
-- Previously the audit log lived only in a local JSON file capped at 200 entries, per instance.
-- Stores the indicator TYPE and its keyed HMAC-SHA256 digest (same as public.cti_indicators),
-- never the raw phone number / account / URL.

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

-- Default-deny RLS, no policies; only the server's service_role may write. Append-only: no UPDATE/DELETE.
ALTER TABLE public.cti_analyst_audit_log ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.cti_analyst_audit_log FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT ON TABLE public.cti_analyst_audit_log TO service_role;

-- Durable NDPA data-subject requests (lib/privacyRequests.ts, docs/LAUNCH_PLAN.md item 15).
-- Previously requests were appended to a /tmp file (lost on restart / read-only fs, with a receipt
-- issued even when the write failed) and had no way to reply to the requester.
--
-- `contact` is the requester's own email/phone, given so we can reply. It is personal data:
-- service_role only, and should be deleted once the request is closed (see `closed_at`).
-- Disputed indicators are stored as the same keyed HMAC digest used in public.cti_indicators.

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

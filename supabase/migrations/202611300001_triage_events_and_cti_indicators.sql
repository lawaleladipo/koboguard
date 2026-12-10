-- ============================================================================
-- KòbòGuard AI - Multi-Instance CTI & Triage Persistence Migration
-- Target: Supabase PostgreSQL 17 (`eu-west-1` Ireland)
-- Security Design:
--   1. `cti_indicators` stores ONLY 64-character keyed HMAC-SHA256 hex digests
--      (`indicator_digest`) - NEVER plaintext phone or bank account numbers.
--   2. `public.upsert_cti_indicator` uses `SECURITY INVOKER` (caller-privilege mode),
--      so it executes strictly with the caller's own privileges.
--   3. `ENABLE ROW LEVEL SECURITY` is enabled on both tables with NO permissive
--      policies for `anon` or `authenticated` (default-deny), and `EXECUTE` / table
--      privileges are revoked from `PUBLIC`, `anon`, and `authenticated`. Only the
--      server-side `service_role` (`BYPASSRLS`) can invoke the RPC or access rows.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Triage Events Telemetry Table (`public.triage_events`)
CREATE TABLE IF NOT EXISTS public.triage_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  channel TEXT NOT NULL CHECK (channel IN ('web', 'telegram', 'api')),
  mode TEXT NOT NULL CHECK (
    mode IN ('PHISHING_TRIAGE', 'ACCOUNT_HIJACK_RESCUE', 'ACCOUNT_HARDENING')
  ),
  verdict TEXT NOT NULL CHECK (
    verdict IN ('SCAM_DETECTED', 'ACTIVE_HIJACK', 'SUSPICIOUS', 'NO_RED_FLAGS', 'GUIDANCE')
  ),
  confidence_score INTEGER NOT NULL CHECK (confidence_score >= 0 AND confidence_score <= 100),
  tactic_tag TEXT NOT NULL,
  target_language TEXT NOT NULL DEFAULT 'English',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_triage_events_created_at_desc
  ON public.triage_events (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_triage_events_verdict_created_at
  ON public.triage_events (verdict, created_at DESC);

-- 2. Pseudonymised Keyed-HMAC CTI Indicators (`public.cti_indicators`)
CREATE TABLE IF NOT EXISTS public.cti_indicators (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  indicator_type TEXT NOT NULL CHECK (
    indicator_type IN (
      'url',
      'phone_number',
      'bank_account',
      'ussd_forwarding_target',
      'apk_or_handle'
    )
  ),
  indicator_digest TEXT NOT NULL CHECK (char_length(indicator_digest) = 64),
  latest_tactic TEXT NOT NULL,
  sighting_count INTEGER NOT NULL DEFAULT 1 CHECK (sighting_count >= 1),
  first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  status TEXT NOT NULL DEFAULT 'active' CHECK (
    status IN ('active', 'quarantined', 'verified_malicious', 'dismissed_benign')
  ),
  CONSTRAINT uq_cti_indicators_type_digest UNIQUE (indicator_type, indicator_digest)
);

COMMENT ON COLUMN public.cti_indicators.indicator_digest IS
  'HMAC-SHA256 hex of normalised value, keyed with server secret. Never store the plain value.';

CREATE INDEX IF NOT EXISTS idx_cti_indicators_digest
  ON public.cti_indicators (indicator_digest);

CREATE INDEX IF NOT EXISTS idx_cti_indicators_last_seen_desc
  ON public.cti_indicators (last_seen_at DESC);

-- 3. Atomic Upsert RPC (`public.upsert_cti_indicator` - `SECURITY INVOKER`)
CREATE OR REPLACE FUNCTION public.upsert_cti_indicator(
  p_type TEXT,
  p_digest TEXT,
  p_tactic TEXT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = public
AS $$
BEGIN
  INSERT INTO public.cti_indicators (
    indicator_type,
    indicator_digest,
    latest_tactic,
    sighting_count,
    first_seen_at,
    last_seen_at,
    status
  )
  VALUES (
    p_type,
    p_digest,
    p_tactic,
    1,
    now(),
    now(),
    'active'
  )
  ON CONFLICT (indicator_type, indicator_digest)
  DO UPDATE SET
    sighting_count = public.cti_indicators.sighting_count + 1,
    latest_tactic = EXCLUDED.latest_tactic,
    last_seen_at = now();
END;
$$;

-- 4. Row-Level Security (Default-Deny: zero policies for `anon` / `authenticated`) & Explicit Privilege Revocation
ALTER TABLE public.triage_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.cti_indicators ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.triage_events FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.cti_indicators FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.triage_events TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.cti_indicators TO service_role;

REVOKE EXECUTE ON FUNCTION public.upsert_cti_indicator(TEXT, TEXT, TEXT)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.upsert_cti_indicator(TEXT, TEXT, TEXT)
  TO service_role;

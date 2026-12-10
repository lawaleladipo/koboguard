-- Enforce the retention periods stated in the privacy notice (app/privacy/page.tsx section 5) and
-- the DPIA. Before this, nothing in the database was ever deleted. Requires the pg_cron extension
-- (Supabase: Database → Extensions → pg_cron). Jobs run daily at 03:xx UTC; re-running this file
-- updates the jobs in place (cron.schedule with the same name).

CREATE EXTENSION IF NOT EXISTS pg_cron;

-- Check statistics (no message content): 30 days.
SELECT cron.schedule(
  'koboguard-retention-triage-events',
  '10 3 * * *',
  $$DELETE FROM public.triage_events WHERE created_at < now() - interval '30 days'$$
);

-- Keyed-hash indicator records: 30 days since last seen, except analyst-verified ones
-- ("until reviewed again" - demotion needs two analysts, see lib/ctiStore.ts).
SELECT cron.schedule(
  'koboguard-retention-cti-indicators',
  '20 3 * * *',
  $$DELETE FROM public.cti_indicators
      WHERE last_seen_at < now() - interval '30 days'
        AND status <> 'verified_malicious'$$
);

-- Consent evidence: ~13 months (matches CONSENT_RECORD_TTL_SECONDS in lib/consent.ts).
SELECT cron.schedule(
  'koboguard-retention-consent-events',
  '30 3 * * *',
  $$DELETE FROM public.consent_events WHERE created_at < now() - interval '400 days'$$
);

-- Privacy requests: once closed or rejected for 90 days, remove the requester's contact details and
-- free text; keep the bare record (type, dates, actions) as evidence the request was handled.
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

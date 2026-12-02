-- Allow the CHECK_INCOMPLETE verdict (lib/checkIncomplete.ts) in triage telemetry.
-- Without this, inserts for "couldn't fully check" results are rejected by the CHECK constraint
-- and the telemetry write fails silently (insertSupabaseTriageEvent returns false).
-- The original inline constraint was unnamed, so Postgres named it triage_events_verdict_check.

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

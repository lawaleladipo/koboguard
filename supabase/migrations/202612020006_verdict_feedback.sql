-- Durable "Was this helpful? / Report mistake" feedback (lib/feedbackStore.ts, LAUNCH_PLAN item 31).
-- Previously kept in an in-memory list of 200 (lost on restart) while the UI said "saved".
-- `comment` is masked before storage (numbers, emails, secrets). Triage weekly with
-- `npm run feedback:triage`; turn real misses into eval cases (lib/evalSuite.ts).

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

-- Retention: 180 days (long enough to spot patterns; comments are already masked).
SELECT cron.schedule(
  'koboguard-retention-verdict-feedback',
  '50 3 * * *',
  $$DELETE FROM public.verdict_feedback WHERE created_at < now() - interval '180 days'$$
);

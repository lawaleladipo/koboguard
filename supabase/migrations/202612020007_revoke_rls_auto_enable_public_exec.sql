-- Revoke PUBLIC/anon/authenticated EXECUTE on Supabase's event-trigger helper `public.rls_auto_enable()`
-- so PostgREST never exposes `/rest/v1/rpc/rls_auto_enable` (clears Supabase security lints 0028 & 0029).
DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public' AND p.proname = 'rls_auto_enable'
  ) THEN
    EXECUTE 'REVOKE ALL ON FUNCTION public.rls_auto_enable() FROM PUBLIC, anon, authenticated';
  END IF;
END $$;

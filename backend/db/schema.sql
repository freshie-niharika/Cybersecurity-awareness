-- ScamShield schema (PostgreSQL). Supabase-style RLS: policies use auth.uid().
-- Principles: NO raw message content stored; only salted hashes of phones/links; per-user RLS.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- On plain Postgres (docker-compose) auth.uid() doesn't exist; add a shim reading app.user_id.
-- On Supabase it already exists, so this block does nothing.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                 WHERE n.nspname = 'auth' AND p.proname = 'uid') THEN
    CREATE SCHEMA IF NOT EXISTS auth;
    CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS
      $f$ SELECT NULLIF(current_setting('app.user_id', true), '')::uuid $f$;
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS app_users (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at  timestamptz NOT NULL DEFAULT now()
);

-- DPDP-aligned consent log: what was consented to, under which notice version, when.
CREATE TABLE IF NOT EXISTS consents (
  id             bigserial PRIMARY KEY,
  user_id        uuid NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  purpose        text NOT NULL CHECK (purpose IN ('analysis','live_call','reporting')),
  notice_version text NOT NULL,
  granted        boolean NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now()
);

-- Reports: ONLY a salted hash. One report per user per target, so counts = independent reporters.
CREATE TABLE IF NOT EXISTS reports (
  id           bigserial PRIMARY KEY,
  reporter_id  uuid NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  target_type  text NOT NULL CHECK (target_type IN ('phone','link')),
  target_hash  text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (reporter_id, target_type, target_hash)
);
CREATE INDEX IF NOT EXISTS reports_target_idx ON reports (target_type, target_hash);

ALTER TABLE app_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE consents  ENABLE ROW LEVEL SECURITY;
ALTER TABLE reports   ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS users_self    ON app_users;
DROP POLICY IF EXISTS consents_self ON consents;
DROP POLICY IF EXISTS reports_self  ON reports;
CREATE POLICY users_self    ON app_users FOR ALL USING (id = auth.uid())      WITH CHECK (id = auth.uid());
CREATE POLICY consents_self ON consents  FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());
CREATE POLICY reports_self  ON reports   FOR ALL USING (reporter_id = auth.uid()) WITH CHECK (reporter_id = auth.uid());

-- Reputation: users can't read others' reports, only a COUNT of independent reporters per hash.
CREATE OR REPLACE FUNCTION report_count(p_type text, p_hash text) RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS
$$ SELECT count(DISTINCT reporter_id)::int FROM reports WHERE target_type = p_type AND target_hash = p_hash $$;

-- "Delete my data": removes the caller's account; consents and reports cascade.
CREATE OR REPLACE FUNCTION delete_my_data() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public AS
$$ DELETE FROM app_users WHERE id = auth.uid() $$;

-- Retention: purge old reports. Admin-only (run by scripts/purge_old_reports.py on a schedule).
CREATE OR REPLACE FUNCTION purge_old_reports(days integer) RETURNS integer
LANGUAGE sql SECURITY DEFINER SET search_path = public AS
$$ WITH d AS (DELETE FROM reports WHERE created_at < now() - make_interval(days => days) RETURNING 1)
   SELECT count(*)::int FROM d $$;
REVOKE ALL ON FUNCTION purge_old_reports(integer) FROM PUBLIC;

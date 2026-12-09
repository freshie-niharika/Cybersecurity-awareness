-- Migration 001: ScamShield v2 schema updates
-- Adds auth (email/password, phone OTP, sessions), policy_versions, expanded consents,
-- scans (no raw content), reputation summary, and updated RLS + retention helpers.
-- Preserves existing app_users, consents, and reports data.

-- 1. Extend app_users for email+password and phone+OTP accounts (guests are local-only, never stored here)
ALTER TABLE app_users
  ADD COLUMN IF NOT EXISTS auth_method   text NOT NULL DEFAULT 'anon' CHECK (auth_method IN ('anon', 'email', 'phone')),
  ADD COLUMN IF NOT EXISTS email         text,
  ADD COLUMN IF NOT EXISTS phone_hash    text,
  ADD COLUMN IF NOT EXISTS phone_masked  text,
  ADD COLUMN IF NOT EXISTS password_hash text;

CREATE UNIQUE INDEX IF NOT EXISTS app_users_email_uniq
  ON app_users (lower(email)) WHERE email IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS app_users_phone_hash_uniq
  ON app_users (phone_hash) WHERE phone_hash IS NOT NULL;

-- 2. OTP challenges (6-digit OTP stored ONLY as a salted hash; 5-min expiry; max 3 attempts; single use)
CREATE TABLE IF NOT EXISTS otp_challenges (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  phone_hash  text NOT NULL,
  otp_hash    text NOT NULL,
  expires_at  timestamptz NOT NULL,
  attempts    integer NOT NULL DEFAULT 0,
  consumed_at timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS otp_challenges_phone_idx ON otp_challenges (phone_hash, created_at DESC);

-- 3. Sessions (token_hash stored so sessions can be revoked on logout)
CREATE TABLE IF NOT EXISTS sessions (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     uuid NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  token_hash  text NOT NULL UNIQUE,
  expires_at  timestamptz NOT NULL,
  revoked_at  timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions (user_id, expires_at DESC);

-- 4. Policy versions (Terms & Conditions, Privacy Policy)
CREATE TABLE IF NOT EXISTS policy_versions (
  id           bigserial PRIMARY KEY,
  type         text NOT NULL CHECK (type IN ('terms', 'privacy')),
  version      text NOT NULL,
  published_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (type, version)
);

-- Seed initial draft policy versions (DRAFT: legal review required; TODO-VERIFY DPDP Act wording)
INSERT INTO policy_versions (type, version)
VALUES ('terms', '0.2-draft'), ('privacy', '0.2-draft')
ON CONFLICT (type, version) DO NOTHING;

-- 5. Expand consents.purpose to cover all v2 consent types while keeping v1 types for compatibility
ALTER TABLE consents DROP CONSTRAINT IF EXISTS consents_purpose_check;
ALTER TABLE consents
  ADD CONSTRAINT consents_purpose_check CHECK (
    purpose IN (
      'analysis', 'live_call', 'reporting',
      'screen_capture', 'microphone', 'report_sharing', 'online_llm',
      'terms_acceptance', 'privacy_acceptance'
    )
  );

-- 6. Scans (metadata only — NEVER store raw message, URL, audio, or image content)
CREATE TABLE IF NOT EXISTS scans (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     uuid REFERENCES app_users(id) ON DELETE CASCADE,
  type        text NOT NULL CHECK (type IN ('link', 'qr', 'text', 'otp', 'number', 'image', 'voice', 'apk')),
  risk        text NOT NULL CHECK (risk IN ('Low', 'Medium', 'High')),
  category    text NOT NULL,
  reasons     jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS scans_user_idx ON scans (user_id, created_at DESC);

-- 7. Extend reports with optional scam category and allow syncing from consented users
ALTER TABLE reports
  ADD COLUMN IF NOT EXISTS category text;

-- 8. Reputation aggregate table (no PII; only hashed indicator counts and last_reported)
CREATE TABLE IF NOT EXISTS reputation (
  indicator_hash text PRIMARY KEY,
  indicator_type text NOT NULL CHECK (indicator_type IN ('phone', 'link')),
  report_count   integer NOT NULL DEFAULT 0,
  last_reported  timestamptz NOT NULL DEFAULT now()
);

-- Keep reputation table in sync when reports are inserted or deleted
CREATE OR REPLACE FUNCTION sync_reputation_from_reports() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  t_hash text;
  t_type text;
  cnt integer;
BEGIN
  t_hash := COALESCE(NEW.target_hash, OLD.target_hash);
  t_type := COALESCE(NEW.target_type, OLD.target_type);
  SELECT count(DISTINCT reporter_id)::int INTO cnt
  FROM reports WHERE target_type = t_type AND target_hash = t_hash;

  IF cnt > 0 THEN
    INSERT INTO reputation (indicator_hash, indicator_type, report_count, last_reported)
    VALUES (t_hash, t_type, cnt, now())
    ON CONFLICT (indicator_hash) DO UPDATE
      SET report_count = EXCLUDED.report_count,
          last_reported = GREATEST(reputation.last_reported, EXCLUDED.last_reported);
  ELSE
    DELETE FROM reputation WHERE indicator_hash = t_hash;
  END IF;
  RETURN NULL;
END $$;

DROP TRIGGER IF EXISTS trg_reports_reputation ON reports;
CREATE TRIGGER trg_reports_reputation
  AFTER INSERT OR DELETE ON reports
  FOR EACH ROW EXECUTE FUNCTION sync_reputation_from_reports();

-- 9. Row-Level Security for new user-scoped tables
ALTER TABLE sessions       ENABLE ROW LEVEL SECURITY;
ALTER TABLE scans          ENABLE ROW LEVEL SECURITY;
ALTER TABLE otp_challenges ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS sessions_self ON sessions;
CREATE POLICY sessions_self ON sessions
  FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

DROP POLICY IF EXISTS scans_self ON scans;
CREATE POLICY scans_self ON scans
  FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

-- otp_challenges has no user-facing RLS policy (deny all direct row access; managed via backend/SECURITY DEFINER)
DROP POLICY IF EXISTS otp_none ON otp_challenges;
CREATE POLICY otp_none ON otp_challenges FOR ALL USING (false) WITH CHECK (false);

-- 10. SECURITY DEFINER auth helpers (so non-superuser app role can authenticate without bypassing RLS)
CREATE OR REPLACE FUNCTION auth_lookup_email(p_email text)
RETURNS TABLE(user_id uuid, pw_hash text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT id, password_hash
  FROM app_users
  WHERE auth_method = 'email' AND lower(email) = lower(p_email)
  LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION auth_create_otp(
  p_phone_hash text,
  p_otp_hash text,
  p_expires_at timestamptz,
  p_cooldown_sec integer DEFAULT 30
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  recent_count integer;
BEGIN
  SELECT count(*)::int INTO recent_count
  FROM otp_challenges
  WHERE phone_hash = p_phone_hash
    AND created_at > now() - make_interval(secs => p_cooldown_sec);
  IF recent_count > 0 THEN
    RETURN false;
  END IF;
  INSERT INTO otp_challenges (phone_hash, otp_hash, expires_at)
  VALUES (p_phone_hash, p_otp_hash, p_expires_at);
  RETURN true;
END $$;

CREATE OR REPLACE FUNCTION auth_verify_otp(
  p_phone_hash text,
  p_otp_hash text,
  p_phone_masked text
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  ch otp_challenges%ROWTYPE;
  uid uuid;
BEGIN
  SELECT * INTO ch
  FROM otp_challenges
  WHERE phone_hash = p_phone_hash
    AND consumed_at IS NULL
    AND expires_at > now()
  ORDER BY created_at DESC
  LIMIT 1
  FOR UPDATE;

  IF NOT FOUND OR ch.attempts >= 3 THEN
    RETURN NULL;
  END IF;

  UPDATE otp_challenges SET attempts = attempts + 1 WHERE id = ch.id;

  IF ch.otp_hash <> p_otp_hash THEN
    RETURN NULL;
  END IF;

  UPDATE otp_challenges SET consumed_at = now() WHERE id = ch.id;

  SELECT id INTO uid FROM app_users WHERE phone_hash = p_phone_hash LIMIT 1;
  IF NOT FOUND THEN
    INSERT INTO app_users (auth_method, phone_hash, phone_masked)
    VALUES ('phone', p_phone_hash, p_phone_masked)
    RETURNING id INTO uid;
  END IF;
  RETURN uid;
END $$;

CREATE OR REPLACE FUNCTION auth_session_valid(p_sid uuid, p_user_id uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT EXISTS (
    SELECT 1 FROM sessions
    WHERE id = p_sid AND user_id = p_user_id AND revoked_at IS NULL AND expires_at > now()
  );
$$;

-- 11. Retention helper for scans + expired OTPs/sessions (admin-only)
CREATE OR REPLACE FUNCTION purge_expired_auth_and_scans(scan_days integer) RETURNS integer
LANGUAGE sql SECURITY DEFINER SET search_path = public AS
$$
  WITH d1 AS (DELETE FROM otp_challenges WHERE expires_at < now() - interval '1 day' RETURNING 1),
       d2 AS (DELETE FROM sessions WHERE expires_at < now() - interval '7 days' RETURNING 1),
       d3 AS (DELETE FROM scans WHERE created_at < now() - make_interval(days => scan_days) RETURNING 1)
  SELECT (SELECT count(*) FROM d1)::int + (SELECT count(*) FROM d2)::int + (SELECT count(*) FROM d3)::int;
$$;
REVOKE ALL ON FUNCTION purge_expired_auth_and_scans(integer) FROM PUBLIC;

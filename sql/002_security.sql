-- MedSecure - database-enforced security. Idempotent. Run after 001_schema.sql.
SET search_path = public, extensions;

-- 1. RBAC: one NOLOGIN role per application role. The app connects as ms_app, which owns
--    nothing, and switches with SET LOCAL ROLE for each request, so grants and RLS apply for real.
--    NOINHERIT: ms_app has none of the three roles' rights until it switches.
--    scripts/migrate.py sets its password; without one it cannot log in.
DO $$
DECLARE r TEXT;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ms_app') THEN
    CREATE ROLE ms_app LOGIN NOINHERIT;
  END IF;
  GRANT USAGE ON SCHEMA public TO ms_app;
  REVOKE ALL ON ALL TABLES IN SCHEMA public FROM ms_app;
  FOREACH r IN ARRAY ARRAY['ms_medecin', 'ms_secretaire', 'ms_admin'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I NOLOGIN', r);
    END IF;
    EXECUTE format('GRANT %I TO ms_app', r);
    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', r);
    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %I', r);
  END LOOP;
END $$;
-- Supabase exposes "public" through its REST API: keep these tables private to the app.
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon, authenticated, service_role;
  END IF;
END $$;

-- The app before anyone is identified: check a login, count attempts, add log lines.
GRANT SELECT ON app_users TO ms_app;
GRANT SELECT, INSERT, DELETE ON login_attempts TO ms_app;
GRANT INSERT ON access_log TO ms_app;
GRANT USAGE ON SEQUENCE login_attempts_id_seq, access_log_id_seq TO ms_app;

-- Everyone may resolve user names (never password hashes).
GRANT SELECT (id, username, role, display_name) ON app_users TO ms_medecin, ms_secretaire, ms_admin;

-- Doctor: full clinical read, can add consultations.
GRANT SELECT ON patients, consultations, lab_results, appointments TO ms_medecin;
GRANT INSERT ON consultations TO ms_medecin;
GRANT USAGE ON SEQUENCE consultations_id_seq TO ms_medecin;
-- Secretary: column-level grant, administrative fields + masked NIR only.
GRANT SELECT (id, first_name, last_name, birth_date, phone, num_secu_masked) ON patients TO ms_secretaire;
GRANT SELECT ON appointments TO ms_secretaire;
-- Scheduling needs visit dates, never diagnoses or notes.
GRANT SELECT (patient_id, visit_date, visitor) ON consultations TO ms_secretaire;
-- Admin: clinical read and audit log, NIR only masked, no writes to clinical data.
GRANT SELECT (id, first_name, last_name, birth_date, phone, email, num_secu_masked) ON patients TO ms_admin;
GRANT SELECT ON consultations, lab_results, appointments, access_log TO ms_admin;

-- 2. Row-level security.
ALTER TABLE consultations ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS consult_read ON consultations;
-- Demo rows are visible to all; a note typed by a visitor only to that visitor's session.
CREATE POLICY consult_read ON consultations FOR SELECT TO ms_medecin, ms_admin, ms_secretaire
  USING (visitor IS NULL OR visitor = nullif(current_setting('app.visitor', true), ''));
DROP POLICY IF EXISTS consult_insert_own ON consultations;
-- A doctor can only sign notes with their own id, and the note is tied to this session.
CREATE POLICY consult_insert_own ON consultations FOR INSERT TO ms_medecin
  WITH CHECK (doctor_id = nullif(current_setting('app.user_id', true), '')::int
    AND visitor = nullif(current_setting('app.visitor', true), ''));

ALTER TABLE access_log ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_admin_read ON access_log;
CREATE POLICY audit_admin_read ON access_log FOR SELECT TO ms_admin USING (true);
DROP POLICY IF EXISTS audit_app_insert ON access_log;
CREATE POLICY audit_app_insert ON access_log FOR INSERT TO ms_app WITH CHECK (true);

-- 3. Append-only audit log. The app and its roles have no UPDATE, DELETE or TRUNCATE right, and
--    these triggers also stop the owner from doing it by accident. They do NOT stop a determined
--    owner or superuser, who can disable or drop them: real proof needs a copy kept elsewhere.
CREATE OR REPLACE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $f$
BEGIN
  RAISE EXCEPTION 'access_log is append-only';
END $f$;
DROP TRIGGER IF EXISTS trg_access_log_immutable ON access_log;
CREATE TRIGGER trg_access_log_immutable BEFORE UPDATE OR DELETE ON access_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
DROP TRIGGER IF EXISTS trg_access_log_no_truncate ON access_log;
CREATE TRIGGER trg_access_log_no_truncate BEFORE TRUNCATE ON access_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

-- 4. Database-level audit trigger (from the original hardening script): every write to
--    clinical tables is logged even if it bypasses the application.
CREATE OR REPLACE FUNCTION log_clinical_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $f$
BEGIN
  INSERT INTO access_log (username, action, target, ip)
  VALUES (coalesce(nullif(current_setting('app.username', true), ''), session_user),
          'DB_' || TG_OP || '_' || upper(TG_TABLE_NAME),
          CASE WHEN TG_OP = 'DELETE' THEN OLD.id::text ELSE NEW.id::text END, 'db-trigger');
  RETURN COALESCE(NEW, OLD);
END $f$;
DROP TRIGGER IF EXISTS trg_consultations_audit ON consultations;
CREATE TRIGGER trg_consultations_audit AFTER INSERT OR UPDATE OR DELETE ON consultations
  FOR EACH ROW EXECUTE FUNCTION log_clinical_write();
DROP TRIGGER IF EXISTS trg_patient_data_audit ON patient_data;
CREATE TRIGGER trg_patient_data_audit AFTER INSERT OR UPDATE OR DELETE ON patient_data
  FOR EACH ROW EXECUTE FUNCTION log_clinical_write();

-- 5. Daily reset of the public demo. The app may run this one function, not the commands inside it:
--    SECURITY DEFINER makes it run with its owner's rights.
CREATE OR REPLACE FUNCTION reset_demo() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public AS $f$
  DELETE FROM consultations WHERE demo_days_ago IS NULL AND visit_date < (now() AT TIME ZONE 'utc') - interval '6 hours';
  UPDATE consultations SET visit_date = current_date - demo_days_ago + visit_date::time
    WHERE visit_date::date <> current_date - demo_days_ago;
$f$;
REVOKE ALL ON FUNCTION reset_demo() FROM PUBLIC;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    REVOKE ALL ON FUNCTION reset_demo() FROM anon, authenticated, service_role;
  END IF;
END $$;
GRANT EXECUTE ON FUNCTION reset_demo() TO ms_app;

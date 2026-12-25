-- MedSecure - PostgreSQL hardening: roles, column-level grants, bcrypt, pgcrypto encryption, audit trigger
-- Run after postgres_schema.sql:  psql -U postgres -d medsecure -v enc_key="'your-key'" -f postgres_hardening.sql

-- 1. Group roles (NOLOGIN) - RBAC
DROP ROLE IF EXISTS medecin; DROP ROLE IF EXISTS secretaire; DROP ROLE IF EXISTS admin_dba;
CREATE ROLE medecin NOLOGIN;
CREATE ROLE secretaire NOLOGIN;
CREATE ROLE admin_dba NOLOGIN;

GRANT SELECT ON patients, consultations, lab_results TO medecin;
GRANT INSERT, UPDATE ON consultations TO medecin;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO medecin;

-- Secretary: column-level privileges (no num_secu, no email)
GRANT SELECT (id, first_name, last_name, birth_date, phone) ON patients TO secretaire;
GRANT SELECT ON consultations TO secretaire;

GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO admin_dba;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO admin_dba;

-- 2. Password hashing with bcrypt (pgcrypto)
UPDATE app_users SET password = crypt(password, gen_salt('bf', 12)) WHERE password NOT LIKE '$2%';

-- 3. Encryption at rest of sensitive columns (pgcrypto, symmetric key passed by psql variable)
ALTER TABLE patients ADD COLUMN IF NOT EXISTS email_enc BYTEA;
ALTER TABLE patients ADD COLUMN IF NOT EXISTS num_secu_enc BYTEA;
UPDATE patients
SET email_enc = pgp_sym_encrypt(email, :enc_key),
    num_secu_enc = pgp_sym_encrypt(num_secu, :enc_key)
WHERE email IS NOT NULL OR num_secu IS NOT NULL;

-- 4. Audit trail
CREATE TABLE IF NOT EXISTS access_log (
    id SERIAL PRIMARY KEY,
    table_name TEXT, operation TEXT, user_name TEXT, row_id INTEGER,
    accessed_at TIMESTAMP DEFAULT NOW()
);
CREATE OR REPLACE FUNCTION log_patient_access() RETURNS trigger AS $func$
BEGIN
    INSERT INTO access_log (table_name, operation, user_name, row_id)
    VALUES (TG_TABLE_NAME, TG_OP, current_user, NEW.id);
    RETURN NEW;
END;
$func$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_patient_access ON patients;
CREATE TRIGGER trg_patient_access AFTER INSERT OR UPDATE ON patients
    FOR EACH ROW EXECUTE FUNCTION log_patient_access();

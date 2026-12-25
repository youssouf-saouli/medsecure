-- MedSecure - production schema for PostgreSQL / Supabase. Idempotent: safe to re-run.
-- Apply with:  python scripts/migrate.py   (see the variables listed in that file)
-- Built from the original hardening work in sql/original/.
CREATE EXTENSION IF NOT EXISTS pgcrypto;  -- on Supabase it lives in schema "extensions"
SET search_path = public, extensions;

CREATE TABLE IF NOT EXISTS app_users (
    id SERIAL PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,              -- werkzeug scrypt/pbkdf2 hash, never plaintext
    role TEXT NOT NULL CHECK (role IN ('medecin', 'secretaire', 'admin')),
    display_name TEXT
);

-- Sensitive columns are encrypted at rest with pgcrypto. The key is never stored in the DB:
-- the app passes MEDSECURE_ENC_KEY per transaction as set_config('app.enc_key', ..., true).
CREATE TABLE IF NOT EXISTS patient_data (
    id SERIAL PRIMARY KEY,
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    birth_date DATE NOT NULL,
    email_enc BYTEA,
    num_secu_enc BYTEA,
    phone TEXT,
    created_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS consultations (
    id SERIAL PRIMARY KEY,
    patient_id INTEGER NOT NULL REFERENCES patient_data(id),
    doctor_id INTEGER NOT NULL REFERENCES app_users(id),
    visit_date TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
    diagnosis TEXT,
    notes TEXT
);
-- Public demo: seeded rows know how many days old they must look; notes typed by a visitor
-- carry that visitor's random session id and have no demo_days_ago.
ALTER TABLE consultations ADD COLUMN IF NOT EXISTS demo_days_ago INTEGER;
ALTER TABLE consultations ADD COLUMN IF NOT EXISTS visitor TEXT;
ALTER TABLE consultations DROP CONSTRAINT IF EXISTS consultations_notes_length;
ALTER TABLE consultations ADD CONSTRAINT consultations_notes_length CHECK (char_length(notes) <= 500);

CREATE TABLE IF NOT EXISTS lab_results (
    id SERIAL PRIMARY KEY,
    patient_id INTEGER NOT NULL REFERENCES patient_data(id),
    test_name TEXT NOT NULL, result_value TEXT, unit TEXT, test_date DATE NOT NULL
);

-- Demo appointments are stored as time slots; the view dates them "today".
CREATE TABLE IF NOT EXISTS appointment_slots (
    id SERIAL PRIMARY KEY,
    patient_id INTEGER NOT NULL REFERENCES patient_data(id),
    doctor_id INTEGER NOT NULL REFERENCES app_users(id),
    slot TIME NOT NULL, reason TEXT
);

CREATE TABLE IF NOT EXISTS access_log (
    id BIGSERIAL PRIMARY KEY,
    username TEXT, action TEXT NOT NULL, target TEXT, ip TEXT,
    accessed_at TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc')
);

-- Login rate limiting shared by all serverless instances (epoch seconds).
-- "ip" holds a keyed hash of the visitor's address, never the address itself.
CREATE TABLE IF NOT EXISTS login_attempts (
    id BIGSERIAL PRIMARY KEY, ip TEXT NOT NULL, at DOUBLE PRECISION NOT NULL
);
CREATE INDEX IF NOT EXISTS login_attempts_ip_at ON login_attempts (ip, at);

-- Decrypting view. Runs with the owner's rights; column grants (002) decide who sees what.
CREATE OR REPLACE VIEW patients AS
SELECT id, first_name, last_name, birth_date, phone, created_at,
       pgp_sym_decrypt(email_enc, current_setting('app.enc_key')) AS email,
       pgp_sym_decrypt(num_secu_enc, current_setting('app.enc_key')) AS num_secu,
       left(pgp_sym_decrypt(num_secu_enc, current_setting('app.enc_key')), 6) || '****'
         || right(pgp_sym_decrypt(num_secu_enc, current_setting('app.enc_key')), 3) AS num_secu_masked
FROM patient_data;

CREATE OR REPLACE VIEW appointments AS
SELECT id, patient_id, doctor_id, (current_date + slot) AS starts_at, reason FROM appointment_slots;

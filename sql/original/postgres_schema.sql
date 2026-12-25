-- MedSecure - original PostgreSQL schema (optional, the live demo uses SQLite)
-- Run: psql -U postgres -f postgres_schema.sql
CREATE DATABASE medsecure WITH ENCODING 'UTF8' TEMPLATE template0;
\c medsecure
SET client_encoding TO 'UTF8';
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Application user (least privilege). Change the password before any real use.
CREATE USER medsecure_app WITH PASSWORD 'change_me';
GRANT CONNECT ON DATABASE medsecure TO medsecure_app;

CREATE TABLE app_users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    password VARCHAR(255) NOT NULL,          -- bcrypt hash (see postgres_hardening.sql)
    role VARCHAR(20) NOT NULL CHECK (role IN ('medecin', 'secretaire', 'admin'))
);
CREATE TABLE patients (
    id SERIAL PRIMARY KEY,
    first_name VARCHAR(100) NOT NULL,
    last_name VARCHAR(100) NOT NULL,
    birth_date DATE NOT NULL,
    email VARCHAR(255),
    num_secu VARCHAR(15),                    -- fictitious social security number (sensitive)
    phone VARCHAR(20),
    created_at TIMESTAMP DEFAULT NOW()
);
CREATE TABLE consultations (
    id SERIAL PRIMARY KEY,
    patient_id INTEGER NOT NULL REFERENCES patients(id),
    doctor_id INTEGER NOT NULL REFERENCES app_users(id),
    visit_date TIMESTAMP NOT NULL DEFAULT NOW(),
    diagnosis TEXT,
    notes TEXT
);
CREATE TABLE lab_results (
    id SERIAL PRIMARY KEY,
    patient_id INTEGER NOT NULL REFERENCES patients(id),
    test_name VARCHAR(100) NOT NULL,
    result_value VARCHAR(50),
    unit VARCHAR(20),
    test_date DATE NOT NULL
);
GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA public TO medsecure_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO medsecure_app;

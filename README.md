<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.png"><img src="docs/brand/logo-light.png" alt="MedSecure logo" height="64"></picture></p>

# MedSecure — Healthcare data security: SQL hardening, encryption, privacy-preserving ML
*English · [Français](README.fr.md)*

**[Open the site](https://medsecure-demo.vercel.app)** &nbsp;|&nbsp; Author: **Youssouf SAOULI** &nbsp;|&nbsp; License: [MIT](LICENSE)

![screenshot](docs/screenshots/desktop-en-patients.png)

MedSecure is a small medical-practice web application (patients, consultations, lab results) built with **Python / Flask** to demonstrate how to **secure a database-backed application and an AI model**: OWASP Top 10 fixes, role-based access control, password hashing, audit logging, sensitive-data masking and a privacy-preserving machine-learning pipeline. All data is **fictitious**. The interface is available in **English and French** (EN/FR switch in the header).

## Try it in 10 seconds
Open the live demo and log in with one of the demo accounts (also shown on the login page):

| Username | Password | Role | What you can see |
|---|---|---|---|
| `dr.martin` | `lilac-martin-58` | Doctor | Full records, add notes, AI risk model |
| `sec.dupont` | `amber-dupont-31` | Secretary | Administrative data only (NIR masked, no medical history) |
| `admin.sys` | `cedar-system-74` | Administrator | CSV export (masked), audit log, AI model |

Things to try: type `' OR '1'='1` as username (SQL injection blocked), add the note `<script>alert(1)</script>` as the doctor (shown as text, not executed), fail the login 6 times (rate limit), then read the audit log as admin.

## Security features
| # | Threat (OWASP / GDPR) | Control implemented |
|---|---|---|
| 1 | SQL injection (A03) | Parameterised queries everywhere, no string-built SQL |
| 2 | Cross-site scripting (A03) | Jinja2 autoescaping + strict Content-Security-Policy |
| 3 | Weak password storage (A02) | Salted password hashes (Werkzeug scrypt); passwords never stored in session |
| 4 | Hard-coded secrets (A05) | Secrets only from environment variables, `.env.example` provided, app refuses to start in production without `SECRET_KEY` |
| 5 | Broken access control (A01) | RBAC: export and audit log for admin, notes for doctors, secretary sees no NIR or medical history |
| 6 | Brute force (A07) | Login rate limit: 5 attempts per minute per address, counted in the database; forged forwarding headers are ignored |
| 7 | Data minimisation (GDPR) | Social security number (NIR) masked in exports and for non-medical roles |
| 8 | CSRF | Per-session token checked on every POST |
| 9 | Missing logging (A09) | Audit trail: logins, failed logins, record views, notes, exports, denied access |
| 10 | Session / browser hardening | Session reset at login (anti fixation), HttpOnly + SameSite (+ Secure in prod) cookies, X-Frame-Options, nosniff, no-store |
| 11 | AI / ML privacy | Direct identifiers (name, birth date, zip code, id) removed before training; prediction inputs range-validated |

### Database hardening (PostgreSQL version)
In production the app runs on **PostgreSQL (Supabase)** and the database enforces security itself (`sql/001_schema.sql`, `sql/002_security.sql`, built from the original scripts in `sql/original/`):
- **Encryption at rest**: NIR and email stored with `pgp_sym_encrypt`; the key is made by each build and passed by the app, never stored in the DB.
- **RBAC in the database**: each request runs `SET LOCAL ROLE ms_medecin / ms_secretaire / ms_admin`; **column-level grants** let the secretary read only administrative fields and the masked NIR.
- **Row-level security**: a doctor can only sign notes with their own id; only admins read the audit log.
- **Audit**: application events plus a DB **trigger** on clinical tables; the log is **append-only** for the app (UPDATE, DELETE and TRUNCATE refused). A database owner could still remove these protections: real proof needs a copy kept elsewhere.
- **The site never connects as owner**: it uses `ms_app`, a role that owns nothing, and refuses to start otherwise.
- **Rate limiting** (5 logins/min per address, stored as a keyed hash) is counted in the database, so it holds across serverless instances.
Locally and in tests the same tables/views run on SQLite, with no setup.

## AI model
A logistic regression predicts **30-day hospital readmission risk** from age, number of visits and comorbidity score, trained on a pseudonymised fictitious dataset (`medsecure/data/patients_ml.csv`). It is implemented in pure Python to stay lightweight on serverless hosting. **Teaching demo, not medical advice.**

Sex is deliberately not an input. In the 20 invented rows, 9 of 10 men and 0 of 10 women are readmitted, and a first version learned that accident: for the same age, visits and score it gave 32% to a woman and 90% to a man. Without sex both get 95%. The model loses one correct answer (17/20 instead of 18/20 on rows it had not seen). The page shows the comparison; none of these numbers applies to real patients.

## Notebooks and documentation
| File | Content |
|---|---|
| [docs/risk-analysis.md](docs/risk-analysis.md) | STRIDE threat model, risk scoring and GDPR analysis |
| [notebooks/01_database_hardening.ipynb](notebooks/01_database_hardening.ipynb) | RBAC, password hashing, column encryption, audit trigger |
| [notebooks/02_privacy_preserving_ml.ipynb](notebooks/02_privacy_preserving_ml.ipynb) | Pseudonymisation, model training, k-anonymity check, PII guard before an LLM |
| [notebooks/03_owasp_web_fixes.ipynb](notebooks/03_owasp_web_fixes.ipynb) | Each OWASP attack shown, then proven fixed on the real app |

The notebooks run without any database server (`pip install -r notebooks/requirements.txt`, then `jupyter notebook`). They are saved with their outputs, so you can read them directly on GitHub.

## Tech stack
Python 3, Flask, Jinja2, SQLite (local) / PostgreSQL + pgcrypto on Supabase (production, psycopg 3), Werkzeug security, pytest. Deployed on Vercel (Python serverless).

## Run locally
See **[INSTALL.md](docs/INSTALL.md)** (beginner friendly, [French version](docs/INSTALL.fr.md)). Short version: Windows `scripts/run.bat`, macOS/Linux `./scripts/run.sh`, then open http://127.0.0.1:5000 .

## Tests
`pip install -r tests/requirements.txt && python -m pytest -q` - 18 tests on SQLite cover login, SQL injection, XSS, CSRF, RBAC, rate limit (including forged addresses), security headers, NIR masking, private visitor notes, the ML model, the EN/FR switch and the daily reset. `tests/test_postgres.py` adds 14 tests (encryption, column grants, RLS, log protection, every page as secretary, doctor and admin, daily reset). They run when `TEST_DATABASE_URL` is the owner's address of a **throwaway** PostgreSQL database.

## Put it online for free
Supabase is connected from Vercel, and the build creates every key itself: no password to copy. Steps: [INSTALL.md](docs/INSTALL.md#put-it-online-vercel--supabase-free).

## Project structure
```
medsecure/app.py        Flask app and security controls
medsecure/db.py         SQLite schema + fictitious seed data
medsecure/ml.py         Privacy-preserving readmission model
medsecure/templates/    HTML pages
sql/                    PostgreSQL migrations (001 schema, 002 security) + original/ scripts
scripts/                migrate.py (Postgres), vercel_build.py (keys and database at each build), shots.py
tests/                  pytest suite
notebooks/              Security notebooks (executed)
docs/                   Risk analysis (EN/FR)
api/index.py            Vercel entry point
```

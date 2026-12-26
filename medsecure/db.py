"""Database layer.

* Production (Vercel): PostgreSQL on Supabase via ``DATABASE_URL`` (psycopg 3), connecting as
  ``ms_app``, a role that owns nothing. Schema and
  security live in ``sql/`` (pgcrypto column encryption, roles + column grants, row-level
  security, append-only audit log with triggers). Every request runs in one transaction with
  ``SET LOCAL ROLE`` to the database role matching the signed-in user, so the database itself
  enforces RBAC, not only the Flask code.
* Local dev and tests: SQLite file (``DATABASE_PATH``), same table/view names, created and
  seeded automatically. No encryption or DB roles there.

All demo data is fictitious. Dates are relative to today (see ``seed``).
"""
import os
import sqlite3
import tempfile
from datetime import date, datetime, time, timedelta

from werkzeug.security import check_password_hash, generate_password_hash

DEFAULT_DB = os.path.join(tempfile.gettempdir(), "medsecure_demo.sqlite3")
SQL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sql")
PG_ROLE = {"medecin": "ms_medecin", "secretaire": "ms_secretaire", "admin": "ms_admin"}

DEMO_USERS = [
    ("dr.martin", "lilac-martin-58", "medecin"),
    ("sec.dupont", "amber-dupont-31", "secretaire"),
    ("admin.sys", "cedar-system-74", "admin"),
]

SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS app_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('medecin', 'secretaire', 'admin')), display_name TEXT);
CREATE TABLE IF NOT EXISTS patient_data (
    id INTEGER PRIMARY KEY AUTOINCREMENT, first_name TEXT NOT NULL, last_name TEXT NOT NULL,
    birth_date TEXT NOT NULL, email TEXT, num_secu TEXT, phone TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE VIEW IF NOT EXISTS patients AS SELECT id, first_name, last_name, birth_date, phone, created_at, email, num_secu,
    substr(num_secu, 1, 6) || '****' || substr(num_secu, -3) AS num_secu_masked FROM patient_data;
CREATE TABLE IF NOT EXISTS consultations (
    id INTEGER PRIMARY KEY AUTOINCREMENT, patient_id INTEGER NOT NULL REFERENCES patient_data(id),
    doctor_id INTEGER NOT NULL REFERENCES app_users(id), visit_date TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    diagnosis TEXT, notes TEXT CHECK (length(notes) <= 500), demo_days_ago INTEGER, visitor TEXT);
CREATE TABLE IF NOT EXISTS lab_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT, patient_id INTEGER NOT NULL REFERENCES patient_data(id),
    test_name TEXT NOT NULL, result_value TEXT, unit TEXT, test_date TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS appointment_slots (
    id INTEGER PRIMARY KEY AUTOINCREMENT, patient_id INTEGER NOT NULL REFERENCES patient_data(id),
    doctor_id INTEGER NOT NULL REFERENCES app_users(id), slot TEXT NOT NULL, reason TEXT);
CREATE VIEW IF NOT EXISTS appointments AS SELECT id, patient_id, doctor_id,
    date('now', 'localtime') || ' ' || slot AS starts_at, reason FROM appointment_slots;
CREATE TABLE IF NOT EXISTS access_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, action TEXT, target TEXT, ip TEXT,
    accessed_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS login_attempts (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, at REAL NOT NULL);
"""

# Display names shown in the UI (fictitious people).
DISPLAY_NAMES = {"dr.martin": "Dr Claire Martin", "sec.dupont": "Julie Dupont", "admin.sys": "Marc Petit"}

PATIENTS = [
    ("Alice", "Bernard", "1985-03-12", "alice.bernard@example.com", "2850315123456", "0612345678"),
    ("Bruno", "Charpentier", "1972-07-22", "bruno.c@example.com", "1720722123456", "0623456789"),
    ("Claire", "Dupuis", "1990-11-05", "claire.dupuis@example.com", "2901105123456", "0634567890"),
    ("David", "Lefevre", "1968-01-18", "david.lefevre@example.com", "1680118123456", "0645678901"),
    ("Emma", "Moreau", "1995-09-30", "emma.moreau@example.com", "2950930123456", "0656789012"),
]

def _ago(days, hm):
    return f"{(date.today() - timedelta(days=days)).isoformat()} {hm}"


# Visit dates are relative to today so the "follow-up due" flag (>180 days) stays meaningful.
# (patient, doctor, days ago, time, diagnosis, notes)
CONSULTATIONS = [
    (1, 1, 240, "10:00", "Mild hypertension", "Cooperative patient. Follow-up in 3 months."),
    (2, 1, 45, "14:30", "Type 2 diabetes", "Diet prescribed."),
    (3, 1, 12, "09:00", "Chronic migraine", "Preventive treatment started."),
    (4, 1, 210, "11:00", "Knee osteoarthritis", "Physiotherapy recommended."),
    (5, 1, 90, "16:00", "Anxiety", "Referred to a psychologist."),
]


# Stored as time-of-day slots; the `appointments` view dates them "today", so they never go stale.
APPOINTMENT_SLOTS = [(3, 1, "09:00", "Migraine follow-up"), (1, 1, "10:30", "Blood pressure check"),
                     (4, 1, "14:00", "Knee pain review"), (2, 1, "16:15", "HbA1c results")]

LABS = [
    (1, "Fasting glucose", "5.8", "mmol/L", "2024-01-10"),
    (1, "Total cholesterol", "6.2", "mmol/L", "2024-01-10"),
    (2, "HbA1c", "7.1", "%", "2024-02-15"),
    (2, "Fasting glucose", "8.3", "mmol/L", "2024-02-15"),
    (3, "Complete blood count", "Normal", "-", "2024-03-05"),
    (4, "CRP", "12", "mg/L", "2024-01-20"),
    (5, "TSH", "2.1", "mUI/L", "2024-04-01"),
]



def database_url():
    return os.getenv("DATABASE_URL", "").strip()


def is_postgres():
    return database_url().startswith(("postgres://", "postgresql://"))


def db_path():
    return os.getenv("DATABASE_PATH", DEFAULT_DB)


def _plain(v):
    if isinstance(v, datetime):
        return v.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(v, (date, time)):
        return v.isoformat()
    if isinstance(v, memoryview):
        return bytes(v)
    return v


class Conn:
    """Tiny wrapper so app code is the same for SQLite and PostgreSQL ("?" placeholders,
    rows readable as row["col"], dates returned as ISO strings)."""

    def __init__(self, raw, pg):
        self.raw, self.pg = raw, pg

    def execute(self, sql, params=()):
        if self.pg:
            cur = self.raw.cursor()
            cur.execute(sql.replace("?", "%s"), params)
            return _Cursor(cur)
        return self.raw.execute(sql, params)

    def commit(self):
        # PostgreSQL: role/key settings are transaction-local, so the single transaction is
        # committed on close() (works with Supabase's transaction pooler too).
        if not self.pg:
            self.raw.commit()

    def close(self):
        if self.pg:
            self.raw.commit()
        self.raw.close()


class _Cursor:
    def __init__(self, cur):
        self.cur = cur

    def _row(self, r):
        return None if r is None else {k: _plain(v) for k, v in r.items()}

    def fetchone(self):
        return self._row(self.cur.fetchone()) if self.cur.description else None

    def fetchall(self):
        return [self._row(r) for r in self.cur.fetchall()] if self.cur.description else []


def connect(role=None, user_id=None, username=None, visitor=None):
    """Open a connection. In PostgreSQL mode, `role` (medecin/secretaire/admin) switches the
    transaction to the matching least-privilege DB role; without it the connection keeps the
    few rights of ms_app (login, audit writes, rate limiting only). `visitor` is the random id
    of this browser session: it decides which visitor notes can be seen."""
    if is_postgres():
        import psycopg
        from psycopg.rows import dict_row
        raw = psycopg.connect(database_url(), row_factory=dict_row, prepare_threshold=None,
                              connect_timeout=10)
        cur = raw.cursor()
        cur.execute("SET LOCAL search_path = public, extensions")
        cur.execute("SELECT set_config('app.enc_key', %s, true), set_config('app.user_id', %s, true),"
                    " set_config('app.username', %s, true), set_config('app.visitor', %s, true)",
                    (os.getenv("MEDSECURE_ENC_KEY", ""), str(user_id or ""), username or "", visitor or ""))
        if role in PG_ROLE:
            cur.execute(f"SET LOCAL ROLE {PG_ROLE[role]}")  # value comes from a fixed whitelist
        return Conn(raw, True)
    raw = sqlite3.connect(db_path())
    raw.row_factory = sqlite3.Row
    raw.execute("PRAGMA foreign_keys = ON")
    return Conn(raw, False)


def seed(conn):
    """Idempotent seed: users and patients are upserted by fixed id; clinical rows are
    rebuilt with dates relative to today. Works on SQLite and on PostgreSQL."""
    pg = conn.pg
    for i, (u, p, r) in enumerate(DEMO_USERS, 1):
        row = conn.execute("SELECT password_hash FROM app_users WHERE username = ?", (u,)).fetchone()
        if not row:
            conn.execute("INSERT INTO app_users (id, username, password_hash, role, display_name) VALUES (?, ?, ?, ?, ?)",
                         (i, u, generate_password_hash(p), r, DISPLAY_NAMES[u]))
        else:
            conn.execute("UPDATE app_users SET display_name = ? WHERE username = ?", (DISPLAY_NAMES[u], u))
            if not check_password_hash(row["password_hash"], p):
                conn.execute("UPDATE app_users SET password_hash = ? WHERE username = ?", (generate_password_hash(p), u))
    for i, (fn, ln, bd, email, nir, phone) in enumerate(PATIENTS, 1):
        if conn.execute("SELECT id FROM patient_data WHERE id = ?", (i,)).fetchone():
            continue
        if pg:
            conn.execute("INSERT INTO patient_data (id, first_name, last_name, birth_date, email_enc, num_secu_enc, phone) "
                         "VALUES (?, ?, ?, ?, pgp_sym_encrypt(?, current_setting('app.enc_key')), "
                         "pgp_sym_encrypt(?, current_setting('app.enc_key')), ?)", (i, fn, ln, bd, email, nir, phone))
        else:
            conn.execute("INSERT INTO patient_data (id, first_name, last_name, birth_date, email, num_secu, phone) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?)", (i, fn, ln, bd, email, nir, phone))
    conn.execute("DELETE FROM consultations")
    for pid, doc, days, hm, diagnosis, notes in CONSULTATIONS:
        conn.execute("INSERT INTO consultations (patient_id, doctor_id, visit_date, diagnosis, notes, demo_days_ago) "
                     "VALUES (?, ?, ?, ?, ?, ?)", (pid, doc, _ago(days, hm), diagnosis, notes, days))
    conn.execute("DELETE FROM lab_results")
    for row in LABS:
        conn.execute("INSERT INTO lab_results (patient_id, test_name, result_value, unit, test_date) VALUES (?, ?, ?, ?, ?)", row)
    conn.execute("DELETE FROM appointment_slots")
    for row in APPOINTMENT_SLOTS:
        conn.execute("INSERT INTO appointment_slots (patient_id, doctor_id, slot, reason) VALUES (?, ?, ?, ?)", row)
    if pg:
        for t in ("app_users", "patient_data"):
            conn.execute(f"SELECT setval(pg_get_serial_sequence('{t}', 'id'), (SELECT MAX(id) FROM {t}))")
    conn.commit()


def reset_demo(conn):
    """Daily reset: remove visitors' notes and re-base the demo visit dates on today."""
    if conn.pg:
        conn.execute("SELECT reset_demo()")
    else:
        conn.execute("DELETE FROM consultations WHERE demo_days_ago IS NULL AND visit_date < datetime('now', '-6 hours')")
        for pid, _, days, hm, *_rest in CONSULTATIONS:
            conn.execute("UPDATE consultations SET visit_date = ? WHERE patient_id = ? AND demo_days_ago = ?",
                         (_ago(days, hm), pid, days))
    conn.commit()


def init_db(reset=False):
    """SQLite: create and seed on start. PostgreSQL is migrated with scripts/migrate.py; here we
    only refuse to start as the owner of the tables, because an owner bypasses the protections."""
    if is_postgres():
        conn = connect()
        owner = conn.execute("SELECT pg_has_role(current_user, relowner, 'MEMBER') AS yes FROM pg_class "
                             "WHERE oid = 'access_log'::regclass").fetchone()["yes"]
        conn.close()
        if owner:
            raise RuntimeError("DATABASE_URL must use the ms_app role, not the owner of the tables.")
        return
    path = db_path()
    if os.path.exists(path) and not reset:  # a demo file from an older version: rebuild it
        old = sqlite3.connect(path)
        cols = [r[1] for r in old.execute("PRAGMA table_info(consultations)")]
        reset = bool(cols) and "visitor" not in cols
        old.close()
    if reset and os.path.exists(path):
        os.remove(path)
    conn = connect()
    conn.raw.executescript(SQLITE_SCHEMA)
    seed(conn)
    conn.close()

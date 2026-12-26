"""PostgreSQL security tests, run against a THROWAWAY database (its demo rows are rebuilt):
    TEST_DATABASE_URL=postgresql://owner:...@host/db pytest tests/test_postgres.py
The tests migrate it themselves, then connect like the website does, as ms_app.
Skipped when TEST_DATABASE_URL is not set."""
import os
import re
import secrets
import subprocess
import sys
from datetime import date, timedelta
from urllib.parse import urlsplit

import pytest

OWNER_URL = os.getenv("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not OWNER_URL, reason="TEST_DATABASE_URL not set")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "medsecure"))
NIR, MASKED = "2850315123456", "285031****456"


@pytest.fixture(scope="module")
def migrated():
    password = secrets.token_hex(16)
    env = {**os.environ, "DATABASE_URL": OWNER_URL, "MEDSECURE_ENC_KEY": "testkey", "MEDSECURE_APP_PASSWORD": password}
    for _ in range(2):  # twice: migrations must be re-runnable
        subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "migrate.py"), "--fresh"], env=env, check=True)
    u = urlsplit(OWNER_URL)
    host = u.netloc.rsplit("@", 1)[-1]
    return u._replace(netloc=f"ms_app:{password}@{host}").geturl()


@pytest.fixture
def pg(migrated, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", migrated)
    monkeypatch.setenv("MEDSECURE_ENC_KEY", "testkey")
    monkeypatch.setenv("CRON_SECRET", "s3cret")
    import db
    return db


@pytest.fixture
def owner(migrated):
    import psycopg
    with psycopg.connect(OWNER_URL, autocommit=True) as c:
        yield c


@pytest.fixture
def browser(pg):
    """Open the app on PostgreSQL, logged in as someone."""
    from app import app, limiter
    app.config["TESTING"] = True
    limiter.reset()

    def open_as(username, password):
        c = app.test_client()
        r = c.post("/login", data={"username": username, "password": password, "_csrf": token(c)})
        assert r.status_code == 302
        return c
    return open_as


def token(c, path="/login"):
    return re.search(r'name="_csrf" value="([^"]+)"', c.get(path).get_data(as_text=True)).group(1)


def page(c, path):
    r = c.get(path)
    assert r.status_code == 200, path
    return r.get_data(as_text=True)


def refused(pg, statement, **who):
    import psycopg
    c = pg.connect(**who)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        c.execute(statement)
    c.raw.rollback()
    c.close()


def test_nir_encrypted_at_rest(pg, owner):
    assert NIR.encode() not in owner.execute("SELECT num_secu_enc FROM patient_data WHERE id = 1").fetchone()[0]
    c = pg.connect(role="medecin")
    assert c.execute("SELECT num_secu FROM patients WHERE id = 1").fetchone()["num_secu"] == NIR
    c.close()


def test_secretary_column_grants(pg):
    c = pg.connect(role="secretaire")
    assert c.execute("SELECT num_secu_masked FROM patients WHERE id = 1").fetchone()["num_secu_masked"] == MASKED
    c.close()
    refused(pg, "SELECT num_secu FROM patients", role="secretaire")
    refused(pg, "SELECT diagnosis FROM consultations", role="secretaire")


def test_admin_cannot_read_full_nir(pg):
    refused(pg, "SELECT num_secu FROM patients", role="admin")


def test_rls_doctor_signs_own_notes_only(pg):
    refused(pg, "INSERT INTO consultations (patient_id, doctor_id, notes, visitor) VALUES (1, 3, 'forged', 'v1')",
            role="medecin", user_id=1, visitor="v1")
    refused(pg, "INSERT INTO consultations (patient_id, doctor_id, notes, visitor) VALUES (1, 1, 'planted', 'v2')",
            role="medecin", user_id=1, visitor="v1")


def test_app_role_owns_nothing(pg):
    for table in ("patients", "patient_data", "consultations", "access_log"):
        refused(pg, f"SELECT * FROM {table}")
    for statement in ("UPDATE access_log SET username = 'x'", "DELETE FROM access_log", "TRUNCATE access_log",
                      "ALTER TABLE access_log DISABLE TRIGGER ALL", "DELETE FROM consultations"):
        for role in (None, "medecin", "secretaire", "admin"):
            refused(pg, statement, role=role)


def test_app_refuses_to_start_as_owner(pg, monkeypatch):
    pg.init_db()  # fine as ms_app
    monkeypatch.setenv("DATABASE_URL", OWNER_URL)
    with pytest.raises(RuntimeError, match="ms_app"):
        pg.init_db()


def test_log_triggers_also_stop_the_owner(owner):
    import psycopg
    for statement in ("UPDATE access_log SET username = 'x'", "DELETE FROM access_log", "TRUNCATE access_log"):
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            owner.execute(statement)


def test_every_page_as_secretary(browser):
    c = browser("sec.dupont", "amber-dupont-31")
    assert "BERNARD" in page(c, "/patients") and "BERNARD" in page(c, "/patients?search=Bern")
    html = page(c, "/patient/1")
    assert MASKED in html and NIR not in html and "Mild hypertension" not in html
    assert [c.get(p).status_code for p in ("/risk", "/audit", "/export")] == [302] * 3


def test_every_page_as_doctor(browser):
    c = browser("dr.martin", "lilac-martin-58")
    assert "Dr Claire Martin" in page(c, "/patients")
    for i in range(1, 6):
        page(c, f"/patient/{i}")
    html = page(c, "/patient/1")
    assert NIR in html and "Mild hypertension" in html and "Fasting glucose" in html and "dr.martin" in html
    r = c.post("/risk", data={"age": 60, "nb_visits_12m": 5, "comorbidity_score": 3, "_csrf": token(c, "/risk")})
    assert r.status_code == 200 and ">95<" in r.get_data(as_text=True)
    assert [c.get(p).status_code for p in ("/audit", "/export")] == [302] * 2


def test_every_page_as_admin(browser):
    c = browser("admin.sys", "cedar-system-74")
    page(c, "/patients"), page(c, "/risk")
    html = page(c, "/patient/1")
    assert MASKED in html and NIR not in html and "Mild hypertension" in html and "alice.bernard@example.com" in html
    csv = page(c, "/export")
    assert MASKED in csv and NIR not in csv
    log = page(c, "/audit")
    assert "EXPORT_CSV" in log and "VIEW_PATIENT" in log
    assert c.post("/patient/1/note", data={"note": "no", "_csrf": token(c, "/risk")}).headers["Location"] == "/patients"


def test_visitor_note_is_private_audited_and_reset(browser, owner):
    a, b = browser("dr.martin", "lilac-martin-58"), browser("dr.martin", "lilac-martin-58")
    a.post("/patient/1/note", data={"note": "only-for-me", "_csrf": token(a, "/patient/1")})
    assert "only-for-me" in page(a, "/patient/1") and "only-for-me" not in page(b, "/patient/1")
    last = owner.execute("SELECT username FROM access_log WHERE action = 'DB_INSERT_CONSULTATIONS' ORDER BY id DESC").fetchone()
    assert last[0] == "dr.martin"
    # Pretend three days have passed, then run the daily job as the website does.
    owner.execute("UPDATE consultations SET visit_date = visit_date - interval '3 days'")
    assert a.get("/cron/refresh").status_code == 401
    assert a.get("/cron/refresh", headers={"Authorization": "Bearer s3cret"}).status_code == 200
    assert "only-for-me" not in page(a, "/patient/1")
    rows = dict(owner.execute("SELECT patient_id, visit_date::text FROM consultations").fetchall())
    assert len(rows) == 5 and rows[3] == f"{date.today() - timedelta(days=12)} 09:00:00"


def test_login_limit(browser, pg):
    from app import app
    browser("dr.martin", "lilac-martin-58")
    c = app.test_client()
    codes = [c.post("/login", data={"username": "x", "password": "y", "_csrf": token(c)}).status_code for _ in range(5)]
    assert codes == [200] * 4 + [429]


def test_vercel_build_prepares_everything(tmp_path):
    """The build gets Supabase's addresses, and the site starts with what it wrote, as ms_app."""
    import json
    config = os.path.join(ROOT, "medsecure", "build_config.json")
    env = {k: v for k, v in os.environ.items() if k not in ("DATABASE_URL", "MEDSECURE_ENC_KEY", "SECRET_KEY", "CRON_SECRET")}
    env |= {"POSTGRES_URL": OWNER_URL + "?sslmode=prefer&supa=base-pooler.x", "POSTGRES_URL_NON_POOLING": OWNER_URL, "VERCEL": "1"}
    code = """import os, sys; sys.path.insert(0, 'medsecure')
from app import app
assert 'POSTGRES_URL_NON_POOLING' not in os.environ
c = app.test_client(); base = 'https://localhost'
import re
t = re.search(r'name="_csrf" value="([^"]+)"', c.get('/login', base_url=base).text).group(1)
c.post('/login', base_url=base, data={'username': 'dr.martin', 'password': 'lilac-martin-58', '_csrf': t}, headers={'Referer': base})
assert '%s' in c.get('/patient/1', base_url=base).text and c.get('/cron/refresh', base_url=base).status_code == 200
print('site ok')""" % NIR
    try:
        for _ in range(2):  # twice: a new deployment changes every key
            subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "vercel_build.py")], env=env, check=True)
            written = json.load(open(config))
            assert "ms_app:" in written["DATABASE_URL"] and "supa" not in written["DATABASE_URL"]
            out = subprocess.run([sys.executable, "-c", code], env=env, cwd=ROOT, capture_output=True, text=True)
            assert "site ok" in out.stdout, out.stderr[-800:]
    finally:
        if os.path.exists(config):
            os.remove(config)


def test_pooler_address_keeps_the_project():
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    from vercel_build import app_url
    url = app_url("postgres://postgres.abc:old@pool.example.com:6543/postgres?sslmode=require&supa=x", "new")
    assert url == "postgresql://ms_app.abc:new@pool.example.com:6543/postgres?sslmode=require"

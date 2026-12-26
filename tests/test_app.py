import os
import re
import sys
import tempfile

os.environ["DATABASE_PATH"] = os.path.join(tempfile.mkdtemp(), "test.sqlite3")
os.environ["SECRET_KEY"] = "test"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "medsecure"))

import pytest  # noqa: E402
from app import app, mask_nir, limiter  # noqa: E402
import db  # noqa: E402
import ml  # noqa: E402


@pytest.fixture
def client():
    app.config["TESTING"] = True
    limiter.reset()
    with app.test_client() as c:
        yield c


def token(c, path="/login"):
    return re.search(r'name="_csrf" value="([^"]+)"', c.get(path).get_data(as_text=True)).group(1)


def login(c, u, p):
    return c.post("/login", data={"username": u, "password": p, "_csrf": token(c)}, follow_redirects=True)


def test_login_page_shows_demo_accounts(client):
    html = client.get("/login").get_data(as_text=True)
    assert "dr.martin" in html and "admin.sys" in html


def test_valid_and_invalid_login(client):
    assert "Welcome" in login(client, "dr.martin", "lilac-martin-58").get_data(as_text=True)
    client.get("/logout")
    assert "Invalid credentials" in login(client, "dr.martin", "nope").get_data(as_text=True)


def test_sql_injection_fails(client):
    assert "Invalid credentials" in login(client, "' OR '1'='1", "' OR '1'='1").get_data(as_text=True)


def test_csrf_required(client):
    assert client.post("/login", data={"username": "a", "password": "b"}).status_code == 400


def test_xss_is_escaped(client):
    login(client, "dr.martin", "lilac-martin-58")
    t = token(client, "/patient/1")
    client.post("/patient/1/note", data={"note": "<script>alert(1)</script>", "_csrf": t})
    html = client.get("/patient/1").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html


def test_rbac(client):
    login(client, "sec.dupont", "amber-dupont-31")
    html = client.get("/patient/1").get_data(as_text=True)
    assert "2850315123456" not in html and "285031****456" in html
    assert client.get("/export").status_code == 302
    assert client.get("/audit").status_code == 302
    client.get("/logout")
    login(client, "admin.sys", "cedar-system-74")
    r = client.get("/export")
    assert r.status_code == 200 and b"2850315123456" not in r.data
    assert b"LOGIN_SUCCESS" in client.get("/audit").data


def test_rate_limit(client):
    for _ in range(5):
        login(client, "x", "y")
    t = token(client)
    assert client.post("/login", data={"username": "x", "password": "y", "_csrf": t}).status_code == 429


def test_security_headers(client):
    r = client.get("/login")
    assert r.headers["X-Frame-Options"] == "DENY" and "Content-Security-Policy" in r.headers


def test_mask_nir():
    assert mask_nir("2850315123456") == "285031****456"


def test_ml_model():
    m = ml.get_model()
    assert m.accuracy >= 0.7
    assert m.predict(65, 9, 5) > m.predict(25, 1, 1)
    with pytest.raises(ValueError):
        m.predict(500, 1, 1)


def test_sex_is_not_an_input_and_comparison_is_true():
    """Recompute every number shown on the page."""
    assert "is_male" not in ml.FEATURES
    rows = ml.load_pseudonymised()
    for key, features in (("without_sex", ml.FEATURES), ("with_sex", ml.FEATURES + ["is_male"])):
        shown = ml.SEX_COMPARISON[key]
        fit = lambda data: ml.ReadmissionModel(features).fit(data)
        unseen = [(fit(rows[:i] + rows[i + 1:]).predict_proba_row(r), r["label"]) for i, r in enumerate(rows)]
        assert sum((p >= 0.5) == bool(y) for p, y in unseen) == shown["unseen_correct"]
        assert round(sum((p - y) ** 2 for p, y in unseen) / len(rows), 3) == shown["brier"]
        same = {"age": 60, "nb_visits_12m": 5, "comorbidity_score": 3}
        assert round(fit(rows).predict_proba_row({**same, "is_male": 0}), 2) == shown["woman"]
        assert round(fit(rows).predict_proba_row({**same, "is_male": 1}), 2) == shown["man"]


def test_risk_page_says_teaching_demo(client):
    login(client, "dr.martin", "lilac-martin-58")
    r = client.post("/risk", data={"age": 60, "nb_visits_12m": 5, "comorbidity_score": 3, "_csrf": token(client, "/risk")})
    html = r.get_data(as_text=True)
    assert "Teaching demo, not medical advice" in html and "Without sex" in html and 'name="gender"' not in html


def bad_login(c, headers):
    return c.post("/login", data={"username": "x", "password": "y", "_csrf": token(c)}, headers=headers).status_code


def test_rate_limit_ignores_forged_headers_off_vercel(client, monkeypatch):
    monkeypatch.delenv("VERCEL", raising=False)
    codes = [bad_login(client, {"X-Forwarded-For": f"203.0.113.{i}", "X-Vercel-Forwarded-For": f"203.0.113.{i}",
                                "X-Real-IP": f"203.0.113.{i}"}) for i in range(6)]
    assert codes == [200] * 5 + [429]


def test_rate_limit_on_vercel(client, monkeypatch):
    monkeypatch.setenv("VERCEL", "1")
    # Same visitor (address written by Vercel), different forged addresses: still one counter.
    codes = [bad_login(client, {"X-Vercel-Forwarded-For": "198.51.100.7", "X-Forwarded-For": f"203.0.113.{i}",
                                "Forwarded": f"for=203.0.113.{i}"}) for i in range(6)]
    assert codes == [200] * 5 + [429]
    assert bad_login(client, {"X-Vercel-Forwarded-For": "198.51.100.8"}) == 200  # another visitor is not blocked
    # Changing address inside one IPv6 /64 does not help.
    assert [bad_login(client, {"X-Vercel-Forwarded-For": f"2001:db8:1:2::{i}"}) for i in range(1, 7)][-1] == 429
    # No usable address: one shared counter, never unlimited.
    assert [bad_login(client, {"X-Vercel-Forwarded-For": "nonsense"}) for _ in range(6)][-1] == 429


def test_addresses_are_not_exposed(client, monkeypatch):
    monkeypatch.setenv("VERCEL", "1")
    client.environ_base["HTTP_X_VERCEL_FORWARDED_FOR"] = "198.51.100.77"
    bad = client.post("/login", data={"username": "me@example.com", "password": "y", "_csrf": token(client)})
    login(client, "admin.sys", "cedar-system-74")
    html = client.get("/audit").get_data(as_text=True)
    assert bad.status_code == 200 and "198.51.100.77" not in html and "198.51.100.0/24" in html
    assert "me@example.com" not in html and "unknown user" in html
    conn = db.connect()
    assert all("198.51" not in r["ip"] for r in conn.execute("SELECT ip FROM login_attempts").fetchall())
    conn.close()


def test_visitor_notes_are_private_capped_and_reset(client, monkeypatch):
    monkeypatch.setenv("CRON_SECRET", "s3cret")
    login(client, "dr.martin", "lilac-martin-58")
    client.post("/patient/1/note", data={"note": "Z" * 600, "_csrf": token(client, "/patient/1")})
    page = client.get("/patient/1").get_data(as_text=True)
    assert "Z" * 500 in page and "Z" * 501 not in page and "never type real patient data" in page
    with app.test_client() as other:
        login(other, "dr.martin", "lilac-martin-58")
        assert "ZZZ" not in other.get("/patient/1").get_data(as_text=True)
    refresh = lambda: client.get("/cron/refresh", headers={"Authorization": "Bearer s3cret"})
    refresh()
    assert "ZZZ" in client.get("/patient/1").get_data(as_text=True)  # a recent note stays
    conn = db.connect()
    conn.execute("UPDATE consultations SET visit_date = datetime('now', '-7 hours') WHERE demo_days_ago IS NULL")
    conn.commit()
    conn.close()
    refresh()
    page = client.get("/patient/1").get_data(as_text=True)
    assert "ZZZ" not in page and "Mild hypertension" in page


def test_language_toggle(client):
    client.get("/lang/fr")
    html = client.get("/login").get_data(as_text=True)
    assert "Comptes de démonstration" in html and 'lang="fr"' in html
    assert "Identifiants incorrects" in login(client, "x", "y").get_data(as_text=True)
    client.get("/lang/en")
    assert "Demo accounts" in client.get("/login").get_data(as_text=True)


def test_cron_refresh_requires_secret(client, monkeypatch):
    monkeypatch.setenv("CRON_SECRET", "s3cret")
    assert client.get("/cron/refresh").status_code == 401
    assert client.get("/cron/refresh", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.get("/cron/refresh", headers={"Authorization": "Bearer s3cret"}).status_code == 200

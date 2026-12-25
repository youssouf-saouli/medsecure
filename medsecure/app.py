"""MedSecure - a deliberately hardened medical-records web app.

Author: Youssouf SAOULI. Database & AI security project (OWASP Top 10, RBAC,
audit trail, privacy-preserving ML). All data is fictitious.

Security controls (see README for details):
  1. SQL injection        -> parameterised queries everywhere
  2. XSS                  -> Jinja2 autoescaping (no `| safe`) + Content-Security-Policy
  3. Password storage     -> salted hashes (werkzeug scrypt/pbkdf2), never plain text, never in session
  4. Secrets              -> environment variables only (.env.example, no hard-coded key)
  5. Access control       -> RBAC: export & audit log = admin; notes = doctor; NIR hidden from secretary
  6. Brute force          -> rate limiting on login (5/min per address)
  7. Data minimisation    -> NIR masked in exports and for non-medical roles
  8. CSRF                 -> per-session token on every POST form
  9. Audit trail          -> logins, failed logins, record views, exports logged
 10. Hardened cookies & headers (HttpOnly, SameSite, Secure in prod, X-Frame-Options...)
"""
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import sys
import time
from functools import wraps

from dotenv import load_dotenv
from flask import (Flask, Response, abort, flash, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash

sys.path.insert(0, os.path.dirname(__file__))
import db  # noqa: E402
import ml  # noqa: E402
from i18n import ROLE, translate  # noqa: E402

load_dotenv()


def load_build_config():
    """On Vercel, scripts/vercel_build.py wrote the secrets of this deployment. The owner's database
    address and Supabase's admin keys are needed by the build only: this process forgets them."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "build_config.json")
    if not (os.getenv("VERCEL") and os.path.exists(path)):
        return
    with open(path, encoding="utf-8") as f:
        os.environ.update(json.load(f))
    for name in [n for n in os.environ if n.startswith(("POSTGRES_", "SUPABASE_"))]:
        del os.environ[name]


load_build_config()

app = Flask(__name__)

SECRET_KEY = os.getenv("SECRET_KEY")
if not SECRET_KEY:
    if os.getenv("APP_ENV") == "production":
        raise RuntimeError("SECRET_KEY is required in production (set it as an environment variable).")
    SECRET_KEY = secrets.token_hex(32)  # ephemeral dev key, never hard-coded
    print("[MedSecure] SECRET_KEY not set: using a random ephemeral key (dev only).")
app.secret_key = SECRET_KEY
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("APP_ENV") == "production",
)

MAX_NOTE = 500  # characters; also enforced by the database


def client_ip():
    """Visitor's address as a network: one IPv4 address, or an IPv6 /64 (one home or server owns
    a whole /64, so counting single IPv6 addresses would be trivial to get around).

    Only on Vercel do we read a header: Vercel overwrites x-vercel-forwarded-for itself, so a
    visitor cannot forge it. Everywhere else, forwarding headers are ignored."""
    raw = request.headers.get("X-Vercel-Forwarded-For", "") if os.getenv("VERCEL") else request.remote_addr
    try:
        ip = ipaddress.ip_address((raw or "").strip())
    except ValueError:
        return None  # unknown visitors share one counter: stricter, never unlimited
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ipaddress.ip_network((ip, 32 if ip.version == 4 else 64), strict=False)


def ip_key():
    """Keyed hash of the address: enough to count attempts without storing the address."""
    return hmac.new(app.secret_key.encode(), str(client_ip()).encode(), hashlib.sha256).hexdigest()


def ip_for_log():
    """Shortened address for the audit log, which any visitor can read as the demo admin."""
    net = client_ip()
    if net is None:
        return "unknown"
    return str(net.supernet(new_prefix=24 if net.version == 4 else 48))


class LoginLimiter:
    """5 login POSTs per minute per address, counted in the database so the limit holds across
    serverless instances (an in-memory counter would reset on every cold start)."""
    limit, window = 5, 60

    def hit(self, ip):
        now = time.time()
        conn = db.connect()
        conn.execute("DELETE FROM login_attempts WHERE at < ?", (now - 3600,))
        n = conn.execute("SELECT COUNT(*) AS n FROM login_attempts WHERE ip = ? AND at > ?",
                         (ip, now - self.window)).fetchone()["n"]
        blocked = n >= self.limit
        if not blocked:
            conn.execute("INSERT INTO login_attempts (ip, at) VALUES (?, ?)", (ip, now))
        conn.commit()
        conn.close()
        return blocked

    def reset(self):
        conn = db.connect()
        conn.execute("DELETE FROM login_attempts")
        conn.commit()
        conn.close()


limiter = LoginLimiter()

db.init_db()

def lang():
    if session.get("lang") in ("en", "fr"):
        return session["lang"]
    best = request.accept_languages.best_match(["en", "fr"]) if request else None
    return best or "en"


def t(key, **kw):
    return translate(key, lang(), **kw)


def role_label(role):
    return ROLE.get(role, (role, role))[1 if lang() == "fr" else 0]


# ---------- helpers ----------
def mask_nir(value):
    """Keep first 6 and last 3 digits: 2850315123456 -> 285031****456."""
    if not value:
        return value
    s = str(value)
    if len(s) <= 9:
        return "*" * len(s)
    return s[:6] + "*" * (len(s) - 9) + s[-3:]


def audit(action, target=""):
    conn = db.connect()
    conn.execute(
        "INSERT INTO access_log (username, action, target, ip) VALUES (?, ?, ?, ?)",
        (session.get("username", "anonymous"), action, str(target), ip_for_log()),
    )
    conn.commit()
    conn.close()


def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapper


def roles_required(*roles):
    def deco(view):
        @wraps(view)
        def wrapper(*a, **kw):
            if session.get("role") not in roles:
                audit("ACCESS_DENIED", request.path)
                flash(t("denied"), "error")
                return redirect(url_for("patients"))
            return view(*a, **kw)
        return login_required(wrapper)
    return deco


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token
app.jinja_env.globals.update(t=t, lang=lang, role_label=role_label)


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        expected = session.get("_csrf", "")
        if not expected or not hmac.compare_digest(sent, expected):
            abort(400, "Invalid CSRF token")


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "font-src 'self'; img-src 'self' data:; "
        "frame-ancestors 'none'; form-action 'self'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.context_processor
def greeting_ctx():
    from datetime import datetime
    h = datetime.now().hour
    return {"daypart": "morning" if h < 12 else ("afternoon" if h < 18 else "evening")}


@app.template_filter("days_since")
def days_since(value):
    from datetime import date
    try:
        y, mth, d = (int(x) for x in str(value)[:10].split("-"))
        return (date.today() - date(y, mth, d)).days
    except (ValueError, TypeError):
        return None


@app.template_filter("age")
def age_filter(dob):
    from datetime import date
    try:
        y, mth, d = (int(x) for x in str(dob)[:10].split("-"))
    except ValueError:
        return ""
    today = date.today()
    return today.year - y - ((today.month, today.day) < (mth, d))


# ---------- routes ----------
@app.route("/")
def index():
    return redirect(url_for("patients" if "user_id" in session else "login"))


@app.route("/cron/refresh")
def cron_refresh():
    """Daily Vercel cron: keeps the Supabase project awake, deletes visitors' notes and
    re-bases demo dates on today.
    It is safe to call at any time: notes younger than 6 hours stay, and the rest gives the same result.
    With CRON_SECRET set, Vercel sends "Authorization: Bearer $CRON_SECRET" and anything else gets 401."""
    secret = os.getenv("CRON_SECRET", "")
    sent = request.headers.get("Authorization", "")
    if secret and not hmac.compare_digest(sent, f"Bearer {secret}"):
        abort(401)
    conn = db.connect(username="cron")
    db.reset_demo(conn)
    conn.close()
    return {"status": "refreshed"}


@app.route("/healthz")
def healthz():
    return {"status": "ok"}


def user_conn():
    """Connection running as the DB role of the signed-in user (PostgreSQL RBAC + RLS)."""
    return db.connect(role=session.get("role"), user_id=session.get("user_id"),
                      username=session.get("username"), visitor=session.get("visitor"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST" and limiter.hit(ip_key()):
        abort(429)
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        conn = db.connect()
        user = conn.execute("SELECT * FROM app_users WHERE username = ?", (username,)).fetchone()
        conn.close()
        if user and check_password_hash(user["password_hash"], password):
            keep = session.get("lang")
            session.clear()  # prevent session fixation
            if keep:
                session["lang"] = keep
            session["user_id"] = user["id"]
            session["visitor"] = secrets.token_hex(16)  # keeps this visitor's notes to themselves
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["display_name"] = user["display_name"] or user["username"]
            audit("LOGIN_SUCCESS")
            flash(t("welcome", u=user["username"]), "success")
            return redirect(url_for("patients"))
        # Only known names: whatever else a visitor typed could be personal, and the log is public here.
        audit("LOGIN_FAILED", username if user else "unknown user")
        flash(t("invalid"), "error")
    return render_template("login.html", demo_users=db.DEMO_USERS)


@app.errorhandler(429)
def too_many(e):
    flash(t("too_many"), "error")
    return render_template("login.html", demo_users=db.DEMO_USERS), 429


@app.route("/lang/<code>")
def set_lang(code):
    if code in ("en", "fr"):
        session["lang"] = code
    ref = request.referrer or ""
    return redirect(ref if ref.startswith(request.host_url) else url_for("index"))


@app.route("/logout")
def logout():
    if "user_id" in session:
        audit("LOGOUT")
    keep = session.get("lang")
    session.clear()
    if keep:
        session["lang"] = keep
    return redirect(url_for("login"))


@app.route("/patients")
@login_required
def patients():
    search = request.args.get("search", "")[:100]
    conn = user_conn()
    mine = session.get("visitor", "")
    if search:
        rows = conn.execute(
            "SELECT p.id, p.first_name, p.last_name, p.birth_date, p.phone, (SELECT MAX(visit_date) FROM consultations c WHERE c.patient_id = p.id AND (c.visitor IS NULL OR c.visitor = ?)) AS last_visit "
            "FROM patients p WHERE last_name LIKE ? ORDER BY last_name", (mine, f"%{search}%")
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT p.id, p.first_name, p.last_name, p.birth_date, p.phone, (SELECT MAX(visit_date) FROM consultations c WHERE c.patient_id = p.id AND (c.visitor IS NULL OR c.visitor = ?)) AS last_visit "
            "FROM patients p ORDER BY last_name", (mine,)).fetchall()
    appts = conn.execute(
        "SELECT a.starts_at, a.reason, p.first_name, p.last_name, p.id AS pid FROM appointments a "
        "JOIN patients p ON p.id = a.patient_id ORDER BY a.starts_at").fetchall()
    conn.close()
    return render_template("patients.html", patients=rows, search=search, appts=appts)


@app.route("/patient/<int:patient_id>")
@login_required
def patient_detail(patient_id):
    role = session.get("role")
    medical = role in ("medecin", "admin")
    cols = "id, first_name, last_name, birth_date, phone, num_secu_masked"
    cols += ", email, num_secu" if role == "medecin" else (", email" if role == "admin" else "")
    conn = user_conn()
    patient = conn.execute(f"SELECT {cols} FROM patients WHERE id = ?", (patient_id,)).fetchone()
    if not patient:
        conn.close()
        flash(t("not_found"), "error")
        return redirect(url_for("patients"))
    consultations = [] if not medical else conn.execute(
        "SELECT c.*, u.username AS doctor_name FROM consultations c "
        "JOIN app_users u ON c.doctor_id = u.id WHERE c.patient_id = ? "
        "AND (c.visitor IS NULL OR c.visitor = ?) ORDER BY visit_date DESC",
        (patient_id, session.get("visitor", ""))).fetchall()
    labs = [] if not medical else conn.execute(
        "SELECT * FROM lab_results WHERE patient_id = ? ORDER BY test_date DESC", (patient_id,)
    ).fetchall()
    conn.close()
    audit("VIEW_PATIENT", patient_id)
    return render_template(
        "patient_detail.html", patient=patient, consultations=consultations if medical else [],
        lab_results=labs if medical else [], medical=medical, max_note=MAX_NOTE,
        nir=patient["num_secu"] if role == "medecin" else patient["num_secu_masked"],
    )


@app.route("/patient/<int:patient_id>/note", methods=["POST"])
@roles_required("medecin")
def add_note(patient_id):
    note = request.form.get("note", "").strip()[:MAX_NOTE]
    if note:
        conn = user_conn()
        conn.execute(
            "INSERT INTO consultations (patient_id, doctor_id, diagnosis, notes, visitor) VALUES (?, ?, ?, ?, ?)",
            (patient_id, session["user_id"], "Note added", note, session["visitor"]))
        conn.commit()
        conn.close()
        audit("ADD_NOTE", patient_id)
        flash(t("note_added"), "success")
    return redirect(url_for("patient_detail", patient_id=patient_id))


@app.route("/export")
@roles_required("admin")
def export_csv():
    conn = user_conn()
    rows = conn.execute("SELECT id, first_name, last_name, birth_date, email, num_secu_masked, phone "
                        "FROM patients ORDER BY id").fetchall()
    conn.close()
    audit("EXPORT_CSV", f"{len(rows)} rows")
    lines = ["id,first_name,last_name,birth_date,email,num_secu_masked,phone"]
    for r in rows:
        lines.append(f"{r['id']},{r['first_name']},{r['last_name']},{r['birth_date']},"
                     f"{r['email']},{r['num_secu_masked']},{r['phone']}")
    return Response("\n".join(lines).encode("utf-8-sig"), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=patients_export.csv"})


@app.route("/audit")
@roles_required("admin")
def audit_log():
    conn = user_conn()
    rows = conn.execute("SELECT * FROM access_log ORDER BY id DESC LIMIT 200").fetchall()
    conn.close()
    return render_template("audit.html", rows=rows)


@app.route("/risk", methods=["GET", "POST"])
@roles_required("medecin", "admin")
def risk():
    model = ml.get_model()
    result, error = None, None
    if request.method == "POST":
        try:
            result = model.predict(
                int(request.form.get("age", "")),
                int(request.form.get("nb_visits_12m", "")),
                int(request.form.get("comorbidity_score", "")),
            )
            audit("ML_PREDICTION")
        except ValueError as e:
            error = f"{t('invalid_input')}: {e}"
    return render_template("risk.html", model=model, result=result, error=error,
                           features=ml.FEATURES, dropped=ml.DIRECT_IDENTIFIERS,
                           comparison=ml.SEX_COMPARISON)


if __name__ == "__main__":
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("PORT", "5000")),
            debug=os.getenv("FLASK_DEBUG", "0") == "1")

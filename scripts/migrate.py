"""Apply sql/*.sql to PostgreSQL (Supabase) and run the idempotent demo seed.

Usage:  DATABASE_URL=... MEDSECURE_ENC_KEY=... MEDSECURE_APP_PASSWORD=... python scripts/migrate.py [--no-seed] [--fresh]

--fresh deletes the invented patients first: needed when MEDSECURE_ENC_KEY changes

DATABASE_URL here is the OWNER's connection string (Supabase "direct" or "session pooler"). Never give
that one to the website: the site connects as ms_app, whose password is MEDSECURE_APP_PASSWORD.
"""
import glob
import os
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "medsecure"))
import db  # noqa: E402


def main():
    if not db.is_postgres():
        sys.exit("DATABASE_URL must point to PostgreSQL.")
    if not os.getenv("MEDSECURE_ENC_KEY"):
        sys.exit("MEDSECURE_ENC_KEY is required (encrypts NIR and email at rest).")
    if len(os.getenv("MEDSECURE_APP_PASSWORD", "")) < 16:
        sys.exit("MEDSECURE_APP_PASSWORD is required (16+ characters): password of the ms_app role.")
    import psycopg
    from psycopg import sql
    with psycopg.connect(db.database_url(), autocommit=True) as raw:
        for path in sorted(glob.glob(os.path.join(ROOT, "sql", "[0-9]*.sql"))):
            print("applying", os.path.basename(path))
            raw.execute(open(path, encoding="utf-8").read())
        # Send a hash, so the password itself never reaches the server's query log.
        hashed = raw.pgconn.encrypt_password(os.environ["MEDSECURE_APP_PASSWORD"].encode(), b"ms_app", b"scram-sha-256")
        raw.execute(sql.SQL("ALTER ROLE ms_app PASSWORD {}").format(sql.Literal(hashed.decode())))
    if "--no-seed" not in sys.argv:
        conn = db.connect(username="seed")
        if "--fresh" in sys.argv:
            for table in ("consultations", "lab_results", "appointment_slots", "patient_data"):
                conn.execute(f"DELETE FROM {table}")
        db.seed(conn)
        conn.close()
        print("seeded demo data")


if __name__ == "__main__":
    main()

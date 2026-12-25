"""Vercel build step: prepares the database and writes the secrets of this deployment.

Supabase, connected from Vercel, provides the owner's address (POSTGRES_URL_NON_POOLING). It is used
here only. Each build creates new random keys, encrypts the invented patients with them and writes what
the site needs in medsecure/build_config.json, a file that is never in git and never served.
Nobody has to copy a password. Author: Youssouf SAOULI
"""
import json
import os
import secrets
import subprocess
import sys
from urllib.parse import parse_qsl, urlencode, urlsplit

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def without_extras(url):
    """Vercel's addresses carry options such as supa=... that PostgreSQL drivers refuse."""
    u = urlsplit(url)
    keep = [(k, v) for k, v in parse_qsl(u.query) if k == "sslmode"]
    return u._replace(scheme="postgresql", query=urlencode(keep)).geturl()


def app_url(pooled, password):
    """The same server, as ms_app. Supabase's pooler wants the project after the name: ms_app.PROJECT."""
    u = urlsplit(without_extras(pooled))
    project = (u.username or "").partition(".")[2]
    user = "ms_app" + (f".{project}" if project else "")
    return u._replace(netloc=f"{user}:{password}@{u.netloc.rsplit('@', 1)[-1]}").geturl()


def main():
    owner, pooled = os.getenv("POSTGRES_URL_NON_POOLING"), os.getenv("POSTGRES_URL")
    if not owner or not pooled:
        sys.exit("Connect a Supabase database to this Vercel project first (Storage tab), then deploy again.")
    password, key = secrets.token_hex(24), secrets.token_hex(32)
    env = {**os.environ, "DATABASE_URL": without_extras(owner), "MEDSECURE_ENC_KEY": key, "MEDSECURE_APP_PASSWORD": password}
    subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "migrate.py"), "--fresh"], env=env, check=True)
    config = {"DATABASE_URL": app_url(pooled, password), "MEDSECURE_ENC_KEY": key, "SECRET_KEY": secrets.token_hex(32),
              "APP_ENV": "production"}
    with open(os.path.join(ROOT, "medsecure", "build_config.json"), "w", encoding="utf-8") as f:
        json.dump(config, f)
    print("database ready, secrets of this deployment written")


if __name__ == "__main__":
    main()

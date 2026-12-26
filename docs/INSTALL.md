# Install and run MedSecure on your computer
*English · [Français](INSTALL.fr.md)*

> Easiest way: no install at all, just open the **live demo** link in the README.

## 1. What you need
- **Python 3.10 or newer**. Check by typing `python --version` (Windows) or `python3 --version` (macOS/Linux) in a terminal.
  If it is missing, download it from https://www.python.org/downloads/ . On Windows, tick **"Add Python to PATH"** during the install.

## 2. Get the code
- Click the green **Code** button on GitHub, then **Download ZIP**, and unzip it.
- Or, with Git: `git clone https://github.com/youssouf-saouli/medsecure.git`

## 3. Start the app (one command)
- **Windows:** double-click `scripts/run.bat`.
- **macOS / Linux:** open a terminal in the folder and type `./scripts/run.sh`

The script creates an isolated Python environment (`.venv`), installs the dependencies, creates a `.env` file from `.env.example`, and starts the server.
The first run takes about one minute.

## 4. Use it
Open **http://127.0.0.1:5000** in your browser and log in with a demo account shown on the login page:

| Username | Password | Role |
|---|---|---|
| dr.martin | lilac-martin-58 | Doctor |
| sec.dupont | amber-dupont-31 | Secretary |
| admin.sys | cedar-system-74 | Administrator |

The **EN / FR** links in the header switch the language. Stop the server with **Ctrl + C** in the terminal.

## 5. Run the tests and notebooks (optional)
```bash
pip install -r tests/requirements.txt
python -m pytest -q
pip install -r notebooks/requirements.txt
jupyter notebook notebooks/
```

## Troubleshooting
| Problem | Fix |
|---|---|
| `python` is not recognized | Reinstall Python and tick "Add Python to PATH", then open a new terminal. |
| `./scripts/run.sh: Permission denied` | Run `chmod +x scripts/run.sh` once. |
| Port 5000 already used (macOS AirPlay) | Edit `.env` and set `PORT=5001`, then open http://127.0.0.1:5001 |
| "Too many login attempts" | That is the brute-force protection: wait one minute. |
| I want fresh demo data | Delete `medsecure_demo.sqlite3` in your system temp folder (or the `DATABASE_PATH` you set) and restart. |

## Put it online (Vercel + Supabase, free)
No password to copy: the build creates them.

1. On vercel.com, create a project from this repository. The first build stops and asks for a database: that is expected.
2. In the project, open **Storage**, choose **Supabase** and the **free** plan, and connect the database to the project.
3. **Deploy again.** `scripts/vercel_build.py` then creates the tables and security rules, makes new random keys, encrypts the invented patients and prepares the site.

Each new deployment changes every key and rebuilds the demo data, so everybody logs in again. The site connects as `ms_app`, which owns nothing. Limit: Vercel still gives the owner's address to the project; the site removes it from its memory at start, but the project's settings keep it.

A daily visit from Vercel (`vercel.json`) keeps the free database awake, and a weekly GitHub Action is the backup.

**Another host:** run `scripts/migrate.py` yourself with the owner's address (see the top of that file), then set `SECRET_KEY`, `APP_ENV=production`, `DATABASE_URL` (as `ms_app`, through the pooler) and `MEDSECURE_ENC_KEY`.

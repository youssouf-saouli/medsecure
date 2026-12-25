@echo off
REM MedSecure - one-click launcher for Windows
cd /d "%~dp0.."
where python >nul 2>nul || (echo Python 3.10+ is required: https://www.python.org/downloads/ & pause & exit /b 1)
if not exist .venv ( echo Creating virtual environment... & python -m venv .venv )
call .venv\Scripts\activate.bat
python -m pip install --quiet --upgrade pip
python -m pip install --quiet -r requirements.txt
if not exist .env copy .env.example .env >nul
echo.
echo MedSecure is starting: open http://127.0.0.1:5000 in your browser (Ctrl+C to stop)
start "" http://127.0.0.1:5000
python medsecure\app.py
pause

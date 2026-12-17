@echo off
setlocal
cd /d "%~dp0"
set "PY=%~dp0.venv\Scripts\python.exe"
if not exist "%PY%" set "PY=python"
if not exist "investigator\web_app.py" (
  echo Could not find investigator\web_app.py next to this START.bat
  pause
  exit /b 1
)
if not exist ".env" (
  echo .env not found. Running onboard.py first...
  "%PY%" onboard.py
  exit /b %errorlevel%
)
echo.
echo === Starting Splunk Evidence Investigator at http://127.0.0.1:8765 ===
echo Keep this window open. Press Ctrl+C to stop.
echo.
start "" "http://127.0.0.1:8765/"
"%PY%" investigator\web_app.py --host 127.0.0.1 --port 8765
pause

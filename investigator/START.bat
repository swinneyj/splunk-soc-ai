@echo off
setlocal
cd /d "%~dp0"
if not exist "run_gemini_demo.py" (
  echo run_gemini_demo.py was not found in %CD%
  pause
  exit /b 1
)
echo.
echo === 1/2 Offline Gemini demo (no Splunk, no API key) ===
python run_gemini_demo.py
if errorlevel 1 (
  echo Demo failed. Is Python on PATH? Try:  py -3 run_gemini_demo.py
  pause
  exit /b 1
)
echo.
echo === 2/2 Starting web UI at http://127.0.0.1:8765 ===
echo Keep this window open. Press Ctrl+C to stop.
echo Then open that URL and click Simulate Live Stream.
echo.
start "" "http://127.0.0.1:8765/"
python web_app.py --host 127.0.0.1 --port 8765 --environment local
pause

@echo off
setlocal
cd /d "%~dp0"
echo Reading text from Windows clipboard and redacting...
echo.
python investigator\redact_text.py --clipboard
echo.
pause

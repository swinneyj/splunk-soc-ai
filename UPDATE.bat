@echo off
setlocal
cd /d "%~dp0"
echo === 1/2 Stopping running web_app.py (if any) ===
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name like 'python%.exe'\" | Where-Object { $_.CommandLine -like '*web_app.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; Write-Host ('Stopped PID ' + $_.ProcessId) }"
echo.
echo === 2/2 Pulling latest from origin/main ===
git pull origin main
if errorlevel 1 (
  echo.
  echo git pull failed. Resolve any local changes and try again.
  pause
  exit /b 1
)
echo.
echo Update complete! Starting Splunk Evidence Investigator...
call "%~dp0START.bat"

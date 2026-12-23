@echo off
setlocal
cd /d "%~dp0"
set "REPO_URL=https://github.com/swinneyj/splunk-soc-ai.git"
set "GIT_EXE=git"
where git >nul 2>nul
if errorlevel 1 (
  if exist "%ProgramFiles%\Git\cmd\git.exe" (
    set "GIT_EXE=%ProgramFiles%\Git\cmd\git.exe"
  ) else if exist "%LocalAppData%\Programs\Git\cmd\git.exe" (
    set "GIT_EXE=%LocalAppData%\Programs\Git\cmd\git.exe"
  ) else (
    echo git was not found on PATH or in standard install folders.
    echo Install Git for Windows from https://git-scm.com/download/win and try again.
    pause
    exit /b 1
  )
)

echo === 1/2 Stopping running web_app.py (if any) ===
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name like 'python%.exe'\" | Where-Object { $_.CommandLine -like '*web_app.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; Write-Host ('Stopped PID ' + $_.ProcessId) }"
echo.
echo === 2/2 Pulling latest for current branch ===
if not exist ".git" (
  echo Initializing git repository...
  "%GIT_EXE%" init
)
"%GIT_EXE%" remote get-url origin >nul 2>nul
if errorlevel 1 (
  echo Configuring origin remote: %REPO_URL%
  "%GIT_EXE%" remote add origin "%REPO_URL%"
)
"%GIT_EXE%" rev-parse --verify HEAD >nul 2>nul
if errorlevel 1 (
  echo No local commits found yet; syncing main from origin...
  "%GIT_EXE%" fetch origin main
  if errorlevel 1 (
    echo.
    echo git fetch failed. Check network/access rights and try again.
    pause
    exit /b 1
  )
  "%GIT_EXE%" checkout -f -B main origin/main
  if errorlevel 1 (
    echo.
    echo git checkout failed. Resolve any local changes and try again.
    pause
    exit /b 1
  )
) else (
  for /f "usebackq delims=" %%b in (`"%GIT_EXE%" rev-parse --abbrev-ref HEAD`) do set "CUR_BRANCH=%%b"
  if "%CUR_BRANCH%"=="" set "CUR_BRANCH=main"
  if "%CUR_BRANCH%"=="HEAD" set "CUR_BRANCH=main"
  echo Branch: %CUR_BRANCH%
  "%GIT_EXE%" pull --ff-only origin %CUR_BRANCH%
  if errorlevel 1 (
    echo.
    echo git pull failed. Resolve any local changes and try again.
    pause
    exit /b 1
  )
)
echo.
echo Update complete! Starting Splunk Evidence Investigator...
call "%~dp0START.bat"

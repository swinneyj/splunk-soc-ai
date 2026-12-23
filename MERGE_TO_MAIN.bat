@echo off
setlocal
cd /d "%~dp0"
echo === 1/4 Stopping running web_app.py (if any) ===
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name like 'python%.exe'\" | Where-Object { $_.CommandLine -like '*web_app.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; Write-Host ('Stopped PID ' + $_.ProcessId) }"
echo.
echo === 2/4 Fetching latest branches from origin ===
git fetch origin --prune
if errorlevel 1 (
  echo git fetch failed.
  pause
  exit /b 1
)
echo.
echo === 3/4 Select a branch to merge into main ===
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$current = (git rev-parse --abbrev-ref HEAD).Trim(); " ^
  "$branches = @(git branch -r --format='%%(refname:short)' | Where-Object { $_ -like 'origin/*' -and $_ -ne 'origin/HEAD' -and $_ -ne 'origin/main' } | ForEach-Object { $_ -replace '^origin/', '' } | Sort-Object -Unique); " ^
  "if (-not $branches) { Write-Host 'No feature branches found on origin.' -ForegroundColor Red; exit 1 }; " ^
  "Write-Host ('Current branch: ' + $current) -ForegroundColor Yellow; " ^
  "for ($i = 0; $i -lt $branches.Count; $i++) { " ^
  "  $n = $i + 1; $b = $branches[$i]; " ^
  "  $mark = if ($b -eq $current) { '* ' } else { '  ' }; " ^
  "  Write-Host ('  [{0}] {1}{2}' -f $n, $mark, $b) " ^
  "}; " ^
  "$choice = Read-Host 'Select branch number to merge into main (Enter = cancel)'; " ^
  "if ([string]::IsNullOrWhiteSpace($choice)) { Write-Host 'Cancelled.' -ForegroundColor Yellow; exit 2 }; " ^
  "if ($choice -match '^\d+$' -and [int]$choice -ge 1 -and [int]$choice -le $branches.Count) { $target = $branches[[int]$choice - 1] } " ^
  "else { Write-Host 'Invalid selection.' -ForegroundColor Red; exit 1 }; " ^
  "$dirty = git status --porcelain --untracked-files=no; " ^
  "if ($dirty) { " ^
  "  $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'; " ^
  "  $msg = ('auto-stash before merging ' + $target + ' into main (' + $stamp + ')'); " ^
  "  Write-Host ('Local changes detected - auto-stashing: ' + $msg) -ForegroundColor Yellow; " ^
  "  git stash push -m $msg; " ^
  "  if ($LASTEXITCODE -ne 0) { Write-Host 'Auto-stash failed.' -ForegroundColor Red; exit $LASTEXITCODE }; " ^
  "  Write-Host 'Saved! Use \"git stash list\" / \"git stash pop\" later if you need them back.' -ForegroundColor DarkYellow; " ^
  "}; " ^
  "Write-Host ('Checking out main and pulling latest...') -ForegroundColor Cyan; " ^
  "git checkout main; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; " ^
  "git pull --ff-only origin main; if ($LASTEXITCODE -ne 0) { Write-Host 'Failed to fast-forward main.' -ForegroundColor Red; exit $LASTEXITCODE }; " ^
  "Write-Host ('Merging origin/' + $target + ' into main...') -ForegroundColor Cyan; " ^
  "git merge --no-ff ('origin/' + $target) -m ('Merge ' + $target + ' into main'); " ^
  "if ($LASTEXITCODE -ne 0) { " ^
  "  Write-Host 'Merge conflict detected! Resolve conflicts manually or run: git merge --abort' -ForegroundColor Red; " ^
  "  exit $LASTEXITCODE " ^
  "}; " ^
  "$push = Read-Host ('Merge succeeded! Push updated main to origin? (Y/N)'); " ^
  "if ($push -match '^[Yy]') { " ^
  "  git push origin main; " ^
  "  if ($LASTEXITCODE -ne 0) { Write-Host 'git push failed.' -ForegroundColor Red; exit $LASTEXITCODE }; " ^
  "  Write-Host 'Pushed main to origin successfully!' -ForegroundColor Green " ^
  "} else { " ^
  "  Write-Host 'Skipped push. Local main has the merge commit.' -ForegroundColor Yellow " ^
  "}"
if "%ERRORLEVEL%"=="2" (
  exit /b 0
)
if not "%ERRORLEVEL%"=="0" (
  echo.
  echo Merge helper stopped with an error.
  pause
  exit /b 1
)
echo.
echo === 4/4 Starting Splunk Evidence Investigator ===
call "%~dp0START.bat"

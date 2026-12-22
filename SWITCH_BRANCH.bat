@echo off
setlocal
cd /d "%~dp0"
echo === 1/3 Stopping running web_app.py (if any) ===
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name like 'python%.exe'\" | Where-Object { $_.CommandLine -like '*web_app.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; Write-Host ('Stopped PID ' + $_.ProcessId) }"
echo.
echo === 2/3 Fetching latest branches from origin ===
git fetch origin --prune
if errorlevel 1 (
  echo git fetch failed.
  pause
  exit /b 1
)
echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$current = (git rev-parse --abbrev-ref HEAD).Trim(); " ^
  "$branches = @(git branch -r --format='%%(refname:short)' | Where-Object { $_ -like 'origin/*' -and $_ -ne 'origin/HEAD' } | ForEach-Object { $_ -replace '^origin/', '' } | Sort-Object -Unique); " ^
  "if (-not $branches) { Write-Host 'No remote branches found.' -ForegroundColor Red; exit 1 }; " ^
  "Write-Host ('Current branch: ' + $current) -ForegroundColor Yellow; " ^
  "for ($i = 0; $i -lt $branches.Count; $i++) { " ^
  "  $n = $i + 1; $b = $branches[$i]; " ^
  "  $mark = if ($b -eq $current) { '* ' } else { '  ' }; " ^
  "  Write-Host ('  [{0}] {1}{2}' -f $n, $mark, $b) " ^
  "}; " ^
  "$choice = Read-Host 'Select branch number (Enter = stay on current & pull)'; " ^
  "if ([string]::IsNullOrWhiteSpace($choice)) { $target = $current } " ^
  "elseif ($choice -match '^\d+$' -and [int]$choice -ge 1 -and [int]$choice -le $branches.Count) { $target = $branches[[int]$choice - 1] } " ^
  "else { Write-Host 'Invalid selection.' -ForegroundColor Red; exit 1 }; " ^
  "Write-Host ('Switching to ' + $target + '...') -ForegroundColor Cyan; " ^
  "$dirty = git status --porcelain --untracked-files=no; " ^
  "if ($dirty) { " ^
  "  $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'; " ^
  "  $msg = ('auto-stash before switching from ' + $current + ' to ' + $target + ' (' + $stamp + ')'); " ^
  "  Write-Host ('Local changes detected - auto-stashing: ' + $msg) -ForegroundColor Yellow; " ^
  "  git stash push -m $msg; " ^
  "  if ($LASTEXITCODE -ne 0) { Write-Host 'Auto-stash failed.' -ForegroundColor Red; exit $LASTEXITCODE }; " ^
  "  Write-Host 'Saved! Use \"git stash list\" / \"git stash pop\" later if you need them back.' -ForegroundColor DarkYellow; " ^
  "}; " ^
  "git checkout -B $target ('origin/' + $target); " ^
  "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }"
if errorlevel 1 (
  echo.
  echo Branch switch failed.
  pause
  exit /b 1
)
echo.
echo === 3/3 Starting Splunk Evidence Investigator ===
call "%~dp0START.bat"

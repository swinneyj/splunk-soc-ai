@echo off
setlocal
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$files = Get-ChildItem -Path 'reports' -Recurse -Filter '*.gemini_redacted_audit.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending; " ^
  "if (-not $files) { Write-Host 'No .gemini_redacted_audit.json files found under reports\.' -ForegroundColor Yellow; exit 0 }; " ^
  "$top = @($files | Select-Object -First 10); " ^
  "Write-Host '=== Gemini Redaction Audit ===' -ForegroundColor Cyan; " ^
  "for ($i = 0; $i -lt $top.Count; $i++) { " ^
  "  $n = $i + 1; " ^
  "  $ts = $top[$i].LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'); " ^
  "  Write-Host ('  [{0}] {1}  {2}' -f $n, $ts, $top[$i].Name) " ^
  "}; " ^
  "Write-Host '  [A] Audit ALL files'; " ^
  "$choice = Read-Host 'Select [1] (Enter = latest, number, or A)'; " ^
  "if ([string]::IsNullOrWhiteSpace($choice)) { $choice = '1' }; " ^
  "if ($choice -match '^(?i)a$') { " ^
  "  python 'investigator\check_redaction_audit.py' " ^
  "} elseif ($choice -match '^\d+$' -and [int]$choice -ge 1 -and [int]$choice -le $top.Count) { " ^
  "  $target = $top[[int]$choice - 1].FullName; " ^
  "  python 'investigator\check_redaction_audit.py' $target " ^
  "} else { " ^
  "  Write-Host 'Invalid selection.' -ForegroundColor Red; exit 1 " ^
  "}"
echo.
pause

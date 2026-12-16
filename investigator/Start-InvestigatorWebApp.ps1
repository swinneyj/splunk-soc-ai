[CmdletBinding()]
param(
    [ValidateRange(1, 65535)]
    [int]$Port = 8765,

    [ValidateSet('local', 'lab', 'cloud-es')]
    [string]$Environment = 'local',

    [switch]$OpenBrowser
)

$ErrorActionPreference = 'Stop'
$investigatorRoot = $PSScriptRoot
$app = Join-Path $investigatorRoot 'web_app.py'

$candidates = @(
    (Join-Path (Split-Path -Parent $investigatorRoot) '.venv\Scripts\python.exe'),
    (Join-Path (Split-Path -Parent (Split-Path -Parent $investigatorRoot)) '.venv\Scripts\python.exe'),
    (Join-Path (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $investigatorRoot))) '.venv\Scripts\python.exe')
)
$python = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $python) {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) { $python = $cmd.Source }
}

if (-not $python) {
    throw "Python environment was not found. Run Setup-AnalystInvestigator.ps1 first or ensure python is on PATH."
}
if (-not (Test-Path -LiteralPath $app)) {
    throw "Web application was not found at $app."
}

$url = "http://127.0.0.1:$Port/"
Write-Host "Starting Splunk Evidence Investigator [$Environment] (Live SSE Console) at $url"
Write-Host "Python: $python"
Write-Host 'Keep this terminal open while using the app. Press Ctrl+C to stop it.'
if ($OpenBrowser) {
    Start-Process $url
}
& $python -u $app --port $Port --environment $Environment

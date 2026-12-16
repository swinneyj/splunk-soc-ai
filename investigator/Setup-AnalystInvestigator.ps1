[CmdletBinding()]
param(
    [string]$SplunkUsername = '',
    [switch]$SkipRestInit,
    [switch]$ForceReauth
)

$ErrorActionPreference = 'Stop'
$investigatorRoot = $PSScriptRoot
$projectRoot = Split-Path -Parent $investigatorRoot
$python = Join-Path $projectRoot '.venv\Scripts\python.exe'
$restClient = Join-Path $projectRoot 'splunk_helpers\Invoke-CloudEsSplunkRest.ps1'

if (-not (Get-Command py.exe -ErrorAction SilentlyContinue)) {
    throw 'Python launcher py.exe was not found. Install the approved Python runtime first, then rerun setup.'
}
if (-not (Test-Path $python)) {
    & py.exe -3 -m venv (Join-Path $projectRoot '.venv')
}
foreach ($path in @((Join-Path $investigatorRoot 'autonomous_investigator.py'), (Join-Path $investigatorRoot 'web_app.py'), (Join-Path $investigatorRoot 'policy.json'))) {
    if (-not (Test-Path $path)) { throw "Package is incomplete. Missing: $path" }
}

# SQLite is the portable default for both Cloud ES and Lab.
[Environment]::SetEnvironmentVariable('SPLUNK_INVESTIGATOR_STORAGE', 'sqlite', 'User')
$env:SPLUNK_INVESTIGATOR_STORAGE = 'sqlite'

if ([string]::IsNullOrWhiteSpace($SplunkUsername)) {
    $existingUser = [Environment]::GetEnvironmentVariable('SPLUNK_CLOUD_USERNAME', 'User')
    $prompt = if ($existingUser) { "Enter your Cloud ES local Splunk username [$existingUser]" } else { 'Enter your Cloud ES local Splunk username (leave blank to configure later)' }
    $entered = Read-Host $prompt
    $SplunkUsername = if (-not [string]::IsNullOrWhiteSpace($entered)) { $entered.Trim() } else { "$existingUser".Trim() }
}
if (-not [string]::IsNullOrWhiteSpace($SplunkUsername)) {
    [Environment]::SetEnvironmentVariable('SPLUNK_CLOUD_USERNAME', $SplunkUsername, 'User')
    $env:SPLUNK_CLOUD_USERNAME = $SplunkUsername
}

$gatewayKey = Read-Host 'Enter your Gateway API key (leave blank to configure later)' -AsSecureString
$gatewayKeyPlain = [System.Net.NetworkCredential]::new('', $gatewayKey).Password
try {
    if (-not [string]::IsNullOrWhiteSpace($gatewayKeyPlain)) {
        [Environment]::SetEnvironmentVariable('LLM_TEST_API_KEY', $gatewayKeyPlain, 'User')
        $env:LLM_TEST_API_KEY = $gatewayKeyPlain
    }
}
finally { $gatewayKeyPlain = $null; $gatewayKey = $null }

if (-not $SkipRestInit -and -not [string]::IsNullOrWhiteSpace($SplunkUsername) -and (Test-Path -LiteralPath $restClient)) {
    $initChoice = Read-Host "Initialize CAC certificate & DPAPI local Splunk credential for '$SplunkUsername' now? [Y/n]"
    if ([string]::IsNullOrWhiteSpace($initChoice) -or $initChoice.Trim() -match '^(y|yes)$') {
        $restParams = @{
            Username       = $SplunkUsername
            SaveCredential = $true
            NoFile         = $true
            MaxRows        = 5
        }
        if ($ForceReauth) { $restParams['ForceReauth'] = $true }
        & $restClient @restParams | Out-Null
    }
}

& $python -m unittest discover -s (Join-Path $investigatorRoot 'tests') -v
if ($LASTEXITCODE -ne 0) { throw 'Package tests failed; setup stopped.' }

Write-Host "`nSQLite setup complete. Start Cloud ES with:" -ForegroundColor Green
Write-Host "& '$investigatorRoot\Start-InvestigatorWebApp.ps1' -Environment cloud-es -OpenBrowser" -ForegroundColor Cyan
Write-Host 'For Lab, use -Environment lab. SQLite files remain local and separate by environment.' -ForegroundColor Yellow

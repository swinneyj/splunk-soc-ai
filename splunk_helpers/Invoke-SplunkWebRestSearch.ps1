# ══════════════════════════════════════════════════════════════════════════════
# Invoke-SplunkWebRestSearch.ps1
# Zero-Firewall-Change Splunk REST API Client Over Port 8000 (/en-US/splunkd/__raw)
# Bypasses SAML via ?loginType=splunk + Local User (splunk_analyst) + CSRF Token Header
# Verified against splunk-lab.test:8000 (Splunk 10.6.1.1)
# ══════════════════════════════════════════════════════════════════════════════

param(
    [string]$SplunkHost = "splunk-lab.test",
    [int]$Port = 8000,
    [string]$Username = "splunk_analyst",
    [Parameter(Mandatory=$true)]
    [string]$Password,
    [string]$Search = "| rest splunk_server=local /services/server/info | table splunk_server serverName host_fqdn version os_name",
    [string]$Earliest = "-24h",
    [string]$Latest = "now",
    [string]$OutputFile = "$env:TEMP\splunk_search_results.json"
)

$BaseUrl = "https://${SplunkHost}:${Port}"
$CookieFile = "$env:TEMP\splunk8000_cookies.txt"
Remove-Item $CookieFile -ErrorAction SilentlyContinue

Write-Host "[1/4] Fetching cval cookie via ?loginType=splunk on $BaseUrl ..." -ForegroundColor Cyan
curl.exe -k -s -c $CookieFile "$BaseUrl/en-US/account/login?loginType=splunk" > $null
$cvalMatch = Select-String -Path $CookieFile -Pattern "cval\s+(\S+)"
if (-not $cvalMatch) {
    throw "Failed to obtain cval cookie from $BaseUrl/en-US/account/login?loginType=splunk"
}
$cval = $cvalMatch.Matches.Groups[1].Value

Write-Host "[2/4] Authenticating local user '$Username' (bypassing SAML)..." -ForegroundColor Cyan
$loginResp = curl.exe -k -s -b $CookieFile -c $CookieFile `
    -H "X-Requested-With: XMLHttpRequest" `
    --data-urlencode "username=$Username" `
    --data-urlencode "password=$Password" `
    --data-urlencode "cval=$cval" `
    --data-urlencode "loginType=splunk" `
    "$BaseUrl/en-US/account/login"

$loginJson = $loginResp | ConvertFrom-Json
if ($loginJson.status -ne 0) {
    throw "Login failed: $loginResp"
}

$csrfMatch = Select-String -Path $CookieFile -Pattern "splunkweb_csrf_token_${Port}\s+(\S+)"
if (-not $csrfMatch) {
    throw "Failed to extract splunkweb_csrf_token_${Port} from cookie jar."
}
$csrfToken = $csrfMatch.Matches.Groups[1].Value
Write-Host "      Authenticated! CSRF Token = $csrfToken" -ForegroundColor Green

# Ensure query starts with 'search ' or '|'
$Query = $Search.Trim()
if (-not $Query.StartsWith("search ") -and -not $Query.StartsWith("|")) {
    $Query = "search $Query"
}

Write-Host "[3/4] Dispatching async search job via /en-US/splunkd/__raw/services/search/v2/jobs ..." -ForegroundColor Cyan
$jobResp = curl.exe -k -s -b $CookieFile `
    -H "X-Requested-With: XMLHttpRequest" `
    -H "X-Splunk-Form-Key: $csrfToken" `
    --data-urlencode "search=$Query" `
    --data-urlencode "earliest_time=$Earliest" `
    --data-urlencode "latest_time=$Latest" `
    --data-urlencode "exec_mode=normal" `
    --data-urlencode "output_mode=json" `
    "$BaseUrl/en-US/splunkd/__raw/services/search/v2/jobs"

$jobJson = $jobResp | ConvertFrom-Json
$sid = $jobJson.sid
if (-not $sid) {
    throw "Failed to create search job. Response: $jobResp"
}
Write-Host "      Created Search Job SID = $sid" -ForegroundColor Green

# Poll until dispatchState == DONE
while ($true) {
    $statusResp = curl.exe -k -s -b $CookieFile `
        "$BaseUrl/en-US/splunkd/__raw/services/search/v2/jobs/${sid}?output_mode=json"
    $statusJson = $statusResp | ConvertFrom-Json
    $content = $statusJson.entry[0].content
    $state = $content.dispatchState
    $pct = [math]::Round([double]$content.doneProgress * 100, 1)
    Write-Host "      [SID $sid] state=$state progress=${pct}% scanned=$($content.scanCount) events=$($content.eventCount)"
    if ($state -eq "DONE") { break }
    if ($state -eq "FAILED") { throw "Search job $sid FAILED." }
    Start-Sleep -Seconds 2
}

Write-Host "[4/4] Fetching JSON results for SID $sid ..." -ForegroundColor Cyan
$resultsRaw = curl.exe -k -s -b $CookieFile `
    "$BaseUrl/en-US/splunkd/__raw/services/search/v2/jobs/${sid}/results?output_mode=json&count=10000"

$resultsRaw | Out-File -FilePath $OutputFile -Encoding utf8
$resultsObj = $resultsRaw | ConvertFrom-Json
Write-Host "      Success! Retrieved $($resultsObj.results.Count) rows -> saved to $OutputFile" -ForegroundColor Green
$resultsObj.results | Format-Table -AutoSize

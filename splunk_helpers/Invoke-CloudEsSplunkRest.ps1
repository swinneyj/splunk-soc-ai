# ==============================================================================
# Invoke-CloudEsSplunkRest.ps1
# Enterprise Cloud Splunk Cloud ES (splunk-cloud.test) REST API Client
#
# Zero-Friction Features:
#   - In-Memory Session Cache ($global:CloudEsSplunkCtx): Authenticate ONCE per
#     PowerShell window; every follow-up search runs immediately with ZERO CAC
#     picker popups and ZERO password prompts.
#   - Auto CAC Selection: Remembers your chosen CAC thumbprint in
#     %LOCALAPPDATA%\CloudEsSplunk\config.json so new PowerShell windows skip
#     the certificate picker automatically.
#   - Optional Windows DPAPI Password Cache (-SaveCredential): Uses Windows
#     native per-user DPAPI encryption (Export-Clixml, never plaintext) so even
#     new PowerShell windows authenticate with zero typing.
#   - Auto Re-Auth: Detects expired F5/Splunk sessions and refreshes cleanly.
#   - Streaming ES-app /servicesNS/<user>/SplunkEnterpriseSecuritySuite/search/jobs/export.
# ==============================================================================

param(
    [string]$BaseUrl   = "https://splunk-cloud.test",
    [string]$Username  = "",
    [string]$Search    = "| tstats count where index IN (windows, nix, f5_bigip, aws_cloudtrail, msad, iis, citrix) by index sourcetype | sort - count",
    [string]$Earliest  = "-24h",
    [string]$Latest    = "now",
    [string]$OutPrefix = "$env:USERPROFILE\Downloads\cloudes_splunk_results",
    [int]$MaxRows = 10000,
    [string]$RestPostPath = "",
    [string]$RestPostBodyJson = "",
    [switch]$SaveCredential,
    [switch]$ForceReauth,
    [switch]$ClearSaved,
    [switch]$NoFile
)

if ($MaxRows -lt 1) {
    throw 'MaxRows must be at least 1.'
}

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
[Net.ServicePointManager]::Expect100Continue = $false
Add-Type -AssemblyName System.Security

$ua        = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/120.0.0.0"
$StateDir  = Join-Path $env:LOCALAPPDATA "CloudEsSplunk"
$CfgPath   = Join-Path $StateDir "config.json"

function Resolve-SplunkUsername {
    param([string]$ExplicitUsername, [switch]$ForcePrompt)

    if (-not [string]::IsNullOrWhiteSpace($ExplicitUsername)) {
        return $ExplicitUsername.Trim()
    }
    if (-not $ForcePrompt) {
        if (-not [string]::IsNullOrWhiteSpace($env:SPLUNK_CLOUD_USERNAME)) {
            return $env:SPLUNK_CLOUD_USERNAME.Trim()
        }
        if (-not [string]::IsNullOrWhiteSpace($env:SPLUNK_USER)) {
            return $env:SPLUNK_USER.Trim()
        }
        if (Test-Path $CfgPath) {
            try {
                $cfg = Get-Content $CfgPath -Raw | ConvertFrom-Json
                if (-not [string]::IsNullOrWhiteSpace($cfg.Username)) {
                    return $cfg.Username.Trim()
                }
            } catch {}
        }
    }

    $entered = Read-Host "Enter your local Splunk username for cloudes"
    if ([string]::IsNullOrWhiteSpace($entered)) {
        throw "Local Splunk username is required."
    }
    return $entered.Trim()
}

if ($ClearSaved) {
    $global:CloudEsSplunkCtx = $null
    if (-not [string]::IsNullOrWhiteSpace($Username)) {
        Remove-Item (Join-Path $StateDir "$($Username.Trim()).cred.xml") -ErrorAction SilentlyContinue
    } else {
        Remove-Item (Join-Path $StateDir "*.cred.xml") -ErrorAction SilentlyContinue
    }
    Remove-Item $CfgPath -ErrorAction SilentlyContinue
    Write-Host "[+] Cleared cached session, saved CAC thumbprint, and DPAPI credential." -ForegroundColor Yellow
    return
}

$Username = Resolve-SplunkUsername -ExplicitUsername $Username -ForcePrompt:$ForceReauth
$CredPath = Join-Path $StateDir "${Username}.cred.xml"

if (-not (Test-Path $StateDir)) {
    New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
}

function Get-CacCertificate {
    param([switch]$ForcePick)

    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store("My", "CurrentUser")
    $store.Open("ReadOnly")
    try {
        $valid = $store.Certificates.Find("FindByTimeValid", (Get-Date), $false)

        # Try saved thumbprint first so user never sees the cert picker again
        if (-not $ForcePick -and (Test-Path $CfgPath)) {
            try {
                $cfg = Get-Content $CfgPath -Raw | ConvertFrom-Json
                if ($cfg.CertThumbprint) {
                    $match = $valid | Where-Object { $_.Thumbprint -eq $cfg.CertThumbprint } | Select-Object -First 1
                    if ($match) {
                        Write-Host "[auth] Auto-selected saved CAC cert ($($match.Thumbprint.Substring(0,8))...)" -ForegroundColor DarkCyan
                        return $match
                    }
                }
            } catch {}
        }

        Write-Host "[auth] Select your CAC certificate (will be remembered for future runs)..." -ForegroundColor Cyan
        $picked = [System.Security.Cryptography.X509Certificates.X509Certificate2UI]::SelectFromCollection(
            $valid, "Select CAC Certificate", "Pick the same CAC cert you use for cloudes", "SingleSelection"
        )
        if (-not $picked -or $picked.Count -eq 0) {
            throw "No CAC certificate selected."
        }
        $selected = $picked[0]

        # Save non-secret thumbprint and last local username for future runs
        @{
            CertThumbprint = $selected.Thumbprint
            Username       = $Username
        } | ConvertTo-Json | Out-File -FilePath $CfgPath -Encoding utf8
        return $selected
    } finally {
        $store.Close()
    }
}

function Get-SplunkPassword {
    param([switch]$Save, [switch]$ForcePrompt)

    if (-not $ForcePrompt -and (Test-Path $CredPath)) {
        try {
            $cred = Import-Clixml -Path $CredPath
            Write-Host "[auth] Loaded DPAPI-encrypted credential for '$Username' from $CredPath" -ForegroundColor DarkCyan
            return $cred.GetNetworkCredential().Password.Trim()
        } catch {
            Write-Host "[warn] Could not read saved credential; prompting..." -ForegroundColor Yellow
        }
    }

    $secPwd = Read-Host "Enter local '$Username' password for cloudes" -AsSecureString
    if ($Save) {
        $credObj = New-Object System.Management.Automation.PSCredential($Username, $secPwd)
        $credObj | Export-Clixml -Path $CredPath
        Write-Host "[auth] Saved Windows DPAPI-encrypted credential to $CredPath (tied to your Windows login)" -ForegroundColor Green
    }

    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPwd)
    try {
        return [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr).Trim()
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function Connect-CloudEsSession {
    param([switch]$ForcePickCert, [switch]$SaveCred, [switch]$ForcePromptPwd)

    $cert = Get-CacCertificate -ForcePick:$ForcePickCert

    Write-Host "[auth] Passing F5 BIG-IP APM + Gateway Terms Of Use..." -ForegroundColor Cyan
    $r1 = Invoke-WebRequest -Uri "$BaseUrl/en-US/account/login?loginType=splunk" `
        -Certificate $cert -Headers @{ "User-Agent" = $ua } `
        -SessionVariable f5Sess -UseBasicParsing -MaximumRedirection 10

    if ($r1.BaseResponse.ResponseUri.AbsoluteUri -match "my\.policy") {
        $jsMatch = [regex]::Match($r1.Content, 'my_result\.value\s*=\s*[''"]?([^''";\s]+)')
        $agreeVal = if ($jsMatch.Success) { $jsMatch.Groups[1].Value } else { "1" }

        $r2 = Invoke-WebRequest -Uri "$BaseUrl/my.policy" -Method Post `
            -Body @{ choice = $agreeVal } `
            -Certificate $cert `
            -Headers @{ "User-Agent" = $ua; "Referer" = $r1.BaseResponse.ResponseUri.AbsoluteUri } `
            -WebSession $f5Sess -UseBasicParsing -MaximumRedirection 10
    } else {
        $r2 = $r1
    }

    $cvalCookie = $f5Sess.Cookies.GetCookies("$BaseUrl/en-US/account/login") | Where-Object { $_.Name -eq "cval" } | Select-Object -First 1
    if (-not $cvalCookie) {
        throw "Did not reach Splunk login page (no cval cookie). FinalUrl=$($r2.BaseResponse.ResponseUri.AbsoluteUri) Server=$($r2.Headers['Server'])"
    }

    $pwdPlain = Get-SplunkPassword -Save:$SaveCred -ForcePrompt:$ForcePromptPwd
    Write-Host "[auth] Authenticating local Splunk user '$Username' (?loginType=splunk)..." -ForegroundColor Cyan
    $formBody = "username=$([Uri]::EscapeDataString($Username))&password=$([Uri]::EscapeDataString($pwdPlain))&cval=$([Uri]::EscapeDataString($cvalCookie.Value))&loginType=splunk"
    $pwdPlain = $null

    $loginResp = Invoke-WebRequest -Uri "$BaseUrl/en-US/account/login" -Method Post `
        -Body $formBody -ContentType "application/x-www-form-urlencoded" `
        -Headers @{ "User-Agent" = $ua; "X-Requested-With" = "XMLHttpRequest" } `
        -Certificate $cert -WebSession $f5Sess -UseBasicParsing

    if ($loginResp.Content -notmatch '"status"\s*:\s*0') {
        throw "Splunk local login failed: $($loginResp.Content)"
    }

    $csrfCookie = $f5Sess.Cookies.GetCookies($BaseUrl) | Where-Object { $_.Name -like "splunkweb_csrf_token*" } | Select-Object -First 1
    if (-not $csrfCookie) {
        throw "Splunk login succeeded, but splunkweb_csrf_token cookie was not found."
    }

    $ctx = [PSCustomObject]@{
        BaseUrl    = $BaseUrl
        Username   = $Username
        Cert       = $cert
        Session    = $f5Sess
        Csrf       = $csrfCookie.Value
        CreatedAt  = Get-Date
    }
    $global:CloudEsSplunkCtx = $ctx
    Write-Host "[auth] Connected & cached in memory! (Future searches in this window skip login)" -ForegroundColor Green
    return $ctx
}

function Invoke-SplunkExport {
    param($Ctx, [string]$QueryStr)

    $apiHeaders = @{
        "User-Agent"        = $ua
        "X-Requested-With"  = "XMLHttpRequest"
        "X-Splunk-Form-Key" = $Ctx.Csrf
    }
    $exportUrl = "$($Ctx.BaseUrl)/en-US/splunkd/__raw/servicesNS/$([Uri]::EscapeDataString($Ctx.Username))/SplunkEnterpriseSecuritySuite/search/jobs/export"
    $csvBody   = "search=$([Uri]::EscapeDataString($QueryStr))&earliest_time=$([Uri]::EscapeDataString($Earliest))&latest_time=$([Uri]::EscapeDataString($Latest))&count=$MaxRows&output_mode=csv"

    $resp = Invoke-WebRequest -Uri $exportUrl -Method Post `
        -Body $csvBody -ContentType "application/x-www-form-urlencoded" `
        -Headers $apiHeaders -Certificate $Ctx.Cert -WebSession $Ctx.Session `
        -UseBasicParsing -TimeoutSec 300 -MaximumRedirection 5

    # Detect expired F5 APM or Splunk session redirect
    if ($resp.BaseResponse.ResponseUri.AbsoluteUri -match "my\.policy|/account/login" -or $resp.Headers["Server"] -eq "BigIP") {
        throw "SESSION_EXPIRED"
    }
    return $resp.Content
}

function Invoke-SplunkRestPost {
    param($Ctx, [string]$Path, [string]$BodyJson)

    $cleanPath = "/" + $Path.TrimStart("/")
    $apiHeaders = @{
        "User-Agent"        = $ua
        "X-Requested-With"  = "XMLHttpRequest"
        "X-Splunk-Form-Key" = $Ctx.Csrf
        "Accept"            = "application/json"
    }
    $postUrl = "$($Ctx.BaseUrl)/en-US/splunkd/__raw$cleanPath"
    $pairs = @("output_mode=json")
    if (-not [string]::IsNullOrWhiteSpace($BodyJson)) {
        $obj = $BodyJson | ConvertFrom-Json
        foreach ($prop in $obj.PSObject.Properties) {
            if ($null -ne $prop.Value) {
                $pairs += ("{0}={1}" -f [Uri]::EscapeDataString($prop.Name), [Uri]::EscapeDataString([string]$prop.Value))
            }
        }
    }
    $formBody = $pairs -join "&"
    $req = [System.Net.HttpWebRequest]::Create($postUrl)
    $req.Method = "POST"
    $req.UserAgent = $ua
    $req.ContentType = "application/x-www-form-urlencoded"
    $req.Accept = "application/json"
    $req.Headers.Add("X-Requested-With", "XMLHttpRequest")
    $req.Headers.Add("X-Splunk-Form-Key", $Ctx.Csrf)
    $req.CookieContainer = $Ctx.Session.Cookies
    $req.ClientCertificates.Add($Ctx.Cert) | Out-Null
    $req.KeepAlive = $false
    $req.Timeout = 120000
    $req.ReadWriteTimeout = 120000
    $req.AllowAutoRedirect = $true
    $req.MaximumAutomaticRedirections = 5
    $req.ServicePoint.Expect100Continue = $false
    $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($formBody)
    $req.ContentLength = $bodyBytes.Length
    $reqStream = $req.GetRequestStream()
    try {
        $reqStream.Write($bodyBytes, 0, $bodyBytes.Length)
    } finally {
        $reqStream.Close()
    }
    try {
        $webResp = $req.GetResponse()
        $finalUri = $webResp.ResponseUri.AbsoluteUri
        $serverHdr = $webResp.Headers["Server"]
        $sr = New-Object System.IO.StreamReader($webResp.GetResponseStream(), [System.Text.Encoding]::UTF8)
        try {
            $content = $sr.ReadToEnd()
        } finally {
            $sr.Close()
            $webResp.Close()
        }
    } catch [System.Net.WebException] {
        $errResp = $_.Exception.Response
        if ($errResp) {
            $statusCode = [int]$errResp.StatusCode
            $sr = New-Object System.IO.StreamReader($errResp.GetResponseStream(), [System.Text.Encoding]::UTF8)
            try {
                $errBody = $sr.ReadToEnd()
            } finally {
                $sr.Close()
                $errResp.Close()
            }
            if ($statusCode -eq 401 -or $statusCode -eq 403) {
                throw "HTTP $statusCode from Splunk POST ${cleanPath}: $errBody"
            }
            throw "HTTP $statusCode from Splunk POST ${cleanPath}: $errBody"
        }
        throw "Network error on Splunk POST ${cleanPath}: $($_.Exception.Message)"
    }
    if ($finalUri -match "my\.policy|/account/login" -or $serverHdr -eq "BigIP") {
        throw "SESSION_EXPIRED"
    }
    return $content
}

# 1. Reuse cached session if valid for same host & user
$ctx = $global:CloudEsSplunkCtx
if ($ForceReauth -or -not $ctx -or $ctx.BaseUrl -ne $BaseUrl -or $ctx.Username -ne $Username) {
    $ctx = Connect-CloudEsSession -ForcePickCert:$ForceReauth -SaveCred:$SaveCredential -ForcePromptPwd:$ForceReauth
} else {
    Write-Host "[auth] Reusing active cached session for '$Username' on $BaseUrl (0 prompts!)" -ForegroundColor Green
}

# 1b. Direct REST POST mode (used for notable_update and saved/searches updates)
if (-not [string]::IsNullOrWhiteSpace($RestPostPath)) {
    Write-Host "[rest-post] POST $RestPostPath" -ForegroundColor Cyan
    try {
        $postContent = Invoke-SplunkRestPost -Ctx $ctx -Path $RestPostPath -BodyJson $RestPostBodyJson
    } catch {
        $msg = $_.Exception.Message
        if ($msg -match "SESSION_EXPIRED|401|403|Unauthorized") {
            Write-Host "[auth] Cached session expired - refreshing automatically..." -ForegroundColor Yellow
            $ctx = Connect-CloudEsSession -SaveCred:$SaveCredential
            $postContent = Invoke-SplunkRestPost -Ctx $ctx -Path $RestPostPath -BodyJson $RestPostBodyJson
        } else {
            throw
        }
    }
    return $postContent
}

# 2. Prepare SPL query
$Query = $Search.Trim()
if (-not $Query.StartsWith("search ") -and -not $Query.StartsWith("|")) {
    $Query = "search $Query"
}

if ($Query -match '(?i)\bindex\s*=\s*\*') {
    throw 'Unbounded index=* searches are prohibited. Use an explicit index or approved scoped macro with selective predicates.'
}

# 3. Execute streaming search (auto-reauth once if F5/Splunk session timed out)
$sw = [System.Diagnostics.Stopwatch]::StartNew()
Write-Host "[search] Running ($Earliest to $Latest): $Query" -ForegroundColor Cyan

try {
    $csvContent = Invoke-SplunkExport -Ctx $ctx -QueryStr $Query
} catch {
    $msg = $_.Exception.Message
    if ($msg -match "SESSION_EXPIRED|401|403|Unauthorized") {
        Write-Host "[auth] Cached session expired - refreshing automatically..." -ForegroundColor Yellow
        $ctx = Connect-CloudEsSession -SaveCred:$SaveCredential
        $csvContent = Invoke-SplunkExport -Ctx $ctx -QueryStr $Query
    } else {
        throw
    }
}
$sw.Stop()

# Splunk may emit repeated field names when a generated search uses table * or
# merges fields with different case. ConvertFrom-Csv rejects duplicate headers,
# so retain every column under deterministic suffixed names instead.
$csvLines = $csvContent -split "`r?`n"
if ($csvLines.Count -gt 0 -and $csvLines[0]) {
    $seenHeaders = @{}
    $headers = $csvLines[0] -split ','
    for ($index = 0; $index -lt $headers.Count; $index++) {
        $header = $headers[$index]
        if ($seenHeaders.ContainsKey($header)) {
            $seenHeaders[$header]++
            $headers[$index] = "{0}__{1}" -f $header, $seenHeaders[$header]
        } else {
            $seenHeaders[$header] = 1
        }
    }
    $csvLines[0] = $headers -join ','
    $csvContent = $csvLines -join "`n"
}
$allRows = @($csvContent | ConvertFrom-Csv)
$rows = @($allRows | Select-Object -First $MaxRows)
$truncated = $allRows.Count -gt $rows.Count
Write-Host ("[done] Retrieved {0} rows in {1:N1}s{2}." -f $rows.Count, $sw.Elapsed.TotalSeconds, $(if ($truncated) { " (limited from $($allRows.Count) by MaxRows=$MaxRows)" } else { '' })) -ForegroundColor Green

if (-not $NoFile) {
    $stamp  = Get-Date -Format "yyyyMMdd_HHmmss"
    $CsvOut = "${OutPrefix}_${stamp}.csv"
    $rows | Export-Csv -Path $CsvOut -NoTypeInformation -Encoding utf8
    Write-Host "       CSV saved: $CsvOut" -ForegroundColor Yellow
}

$rows

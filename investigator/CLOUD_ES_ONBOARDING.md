# Teammate Onboarding — Cloud ES (`cloud-es`) with SQLite, Local Credentials, and CAC

This guide walks a new SOC analyst through setting up the **Splunk Evidence Investigator** on their own Windows workstation on the **Enterprise Cloud Splunk Cloud ES (`splunk-cloud.test`)** network using:

- **Local SQLite** for investigation history and Web UI Recent Runs (no PostgreSQL or `psql` required)
- **Their own CAC** (stored per Windows profile in `%LOCALAPPDATA%\CloudEsSplunk\config.json`)
- **Their own local Splunk account** (`type=Splunk`, bypassing SAML; password encrypted per Windows user via DPAPI)

---

## 1. Prerequisites

Confirm the analyst has:

1. An approved **Windows workstation** on the Cloud network with **Windows PowerShell 5.1**.
2. **Python 3** installed with the `py.exe` launcher on `PATH` (standard library only — no `pip` installs required).
3. Their **CAC** inserted and visible in the Windows `CurrentUser\My` certificate store.
4. Their own **local Splunk Cloud ES account** (`type=Splunk`, with appropriate ES roles such as `ess_analyst` / `ess_user`) on `https://splunk-cloud.test`.
5. *(Optional)* Their own **Gateway API key** if they want AI-assisted planning and conclusions.

---

## 2. Copy the Folder (Preserve Relative Layout)

Copy the `splunk_helpers` folder to a local directory owned by the analyst (for example, `C:\Users\<ANALYST_USERNAME>\Documents\Splunk\splunk_helpers\`).

Keep this relative structure intact so `investigator\config\cloud-es.json` finds `Invoke-CloudEsSplunkRest.ps1` automatically:

```text
<your-folder>\splunk_helpers\
├── Invoke-CloudEsSplunkRest.ps1
└── investigator\
    ├── Setup-AnalystInvestigator.ps1
    ├── Start-InvestigatorWebApp.ps1
    ├── config\cloud-es.json
    ├── splunk_investigator.py
    ├── autonomous_investigator.py
    ├── web_app.py
    └── tests\
```

Do **not** copy another analyst's `%LOCALAPPDATA%\CloudEsSplunk\` files or `.sqlite3` files.

---

## 3. Run One-Step Setup (Python `.venv`, SQLite, Username, CAC & DPAPI)

Open a **Windows PowerShell** terminal and run:

```powershell
& '<path-to-splunk_helpers>\investigator\Setup-AnalystInvestigator.ps1' -SplunkUsername '<their_local_splunk_username>'
```

What this script does interactively:

1. **Creates `.venv`** at `<path-to-splunk_helpers>\.venv` using `py.exe -3 -m venv`.
2. **Configures SQLite** by setting user environment variable `SPLUNK_INVESTIGATOR_STORAGE=sqlite`.
3. **Saves their Cloud ES username** to user environment variable `SPLUNK_CLOUD_USERNAME` (passed automatically as `-Username` to `Invoke-CloudEsSplunkRest.ps1` on every REST query).
4. **Prompts for `LLM_TEST_API_KEY`** (optional; leave blank to configure later). Stored as a plain User environment variable (never via `ConvertFrom-SecureString`).
5. **Initializes their CAC & DPAPI credential** by invoking `Invoke-CloudEsSplunkRest.ps1 -Username <user> -SaveCredential -NoFile -MaxRows 5`:
   - Windows opens the `CurrentUser\My` certificate picker — select **your** CAC authentication certificate. Its thumbprint is saved to `%LOCALAPPDATA%\CloudEsSplunk\config.json`.
   - Enter **your** local Splunk password at the secure prompt. It is encrypted with Windows DPAPI (tied to your Windows login) and saved to `%LOCALAPPDATA%\CloudEsSplunk\<username>.cred.xml`.
   - Completes the F5 BIG-IP APM Gateway ToU (`/my.policy`), logs into `?loginType=splunk`, and verifies REST access against `/en-US/splunkd/__raw/servicesNS/<username>/SplunkEnterpriseSecuritySuite/search/jobs/export`.
6. **Runs the unit test suite** to verify the installation.

> **Why initializing `-SaveCredential` is required:** The Python investigator invokes `Invoke-CloudEsSplunkRest.ps1` via `powershell.exe -NonInteractive`. Pre-caching the CAC thumbprint and DPAPI `.cred.xml` during setup lets every automated query authenticate without interactive prompts or storing plaintext secrets.

---

## 4. SQLite Database Behavior

SQLite works automatically with zero manual setup:

- **Default database path (`cloud-es`):** `<path-to-splunk_helpers>\investigator\splunk_investigations.sqlite3`
- **Created automatically** on first run (including all investigation, turn, and `web_recent_runs` tables).
- **Never stores** Splunk passwords, CAC material, or Gateway API keys.
- **Optional custom path** (recommended if multiple users ever share one code directory):
  ```powershell
  [Environment]::SetEnvironmentVariable('SPLUNK_INVESTIGATOR_SQLITE', "$env:LOCALAPPDATA\SplunkInvestigator\splunk_investigations.sqlite3", 'User')
  ```

---

## 5. Launch the Investigator on Cloud ES

Open a **new** PowerShell window (so the new User environment variables are loaded), then start the local web console:

```powershell
& '<path-to-splunk_helpers>\investigator\Start-InvestigatorWebApp.ps1' -Environment cloud-es -OpenBrowser
```

- Opens locally at `http://127.0.0.1:8765/` (bound to loopback only).
- Leave the PowerShell window open while using the UI; press `Ctrl+C` to stop.
- Completed JSON investigation reports are saved under `Downloads\SplunkInvestigations-CloudES\`.

### Optional: CLI Mode

```powershell
& '<path-to-splunk_helpers>\.venv\Scripts\python.exe' '<path-to-splunk_helpers>\investigator\autonomous_investigator.py' --environment cloud-es --model model-test-3 --live
```

---

## 6. Direct REST API Testing & Credential Maintenance

### Test a standalone REST query in PowerShell

```powershell
& '<path-to-splunk_helpers>\Invoke-CloudEsSplunkRest.ps1' `
    -Username $env:SPLUNK_CLOUD_USERNAME `
    -Search 'index=notable | head 5 | table _time, rule_name, dest, user, status_label' `
    -Earliest '-24h' `
    -Latest 'now' `
    -MaxRows 5 `
    -NoFile
```

### Reset after getting a new CAC or changing your local Splunk password

```powershell
& '<path-to-splunk_helpers>\Invoke-CloudEsSplunkRest.ps1' -Username $env:SPLUNK_CLOUD_USERNAME -ClearSaved
& '<path-to-splunk_helpers>\Invoke-CloudEsSplunkRest.ps1' -Username $env:SPLUNK_CLOUD_USERNAME -SaveCredential -ForceReauth -NoFile -MaxRows 5
```

### Troubleshooting quick checks

| Symptom | Cause / Fix |
|---|---|
| Auth prompt fails when running from Web UI / CLI | Run Step 6's `-SaveCredential -ForceReauth` command in an interactive PowerShell window first so `%LOCALAPPDATA%\CloudEsSplunk\config.json` and `<username>.cred.xml` exist. |
| Queries try to use `splunk_analyst` instead of the analyst's account | Confirm `$env:SPLUNK_CLOUD_USERNAME` is set in the current PowerShell session (reopen PowerShell after setup, or set it via `[Environment]::SetEnvironmentVariable('SPLUNK_CLOUD_USERNAME', '<user>', 'User')`). |
| `LLM_TEST_API_KEY` rejected as DPAPI blob | Do **not** use `ConvertFrom-SecureString`. Re-run `Setup-AnalystInvestigator.ps1` or set it with `$k = Read-Host 'Gateway API key'; [Environment]::SetEnvironmentVariable('LLM_TEST_API_KEY', $k, 'User'); $k = $null`. |
| SSL/TLS channel error on a query | Ensure the CAC is seated and PIN unlocked; `splunk_investigator.py` automatically retries transient TLS errors up to 3 times. |

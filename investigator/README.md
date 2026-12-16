# Splunk Evidence Investigator — Cloud ES (Enterprise) and Lab

A standalone, **read-only** investigator for bounded Splunk investigations. It never updates Splunk Cloud ES, correlation searches, lookups, notable status, or disposition.

The autonomous planner on this path is **Gemini behind a redaction gateway**. Gateway is not used for autonomous decisions. To test without Splunk or an API key:

```powershell
python run_gemini_demo.py
python -m unittest discover -s tests -v
python web_app.py --host 127.0.0.1 --port 8765 --environment lab
```

Details: `../HOW_TO_TEST.md`, `../SECURITY_BOUNDARY.md`.

## Environment profiles

| Profile | Target | Transport and authentication | Local Recent Runs database | Contract policy |
|---|---|---|---|---|
| `cloud-es` (Enterprise) | `https://splunk-cloud.test/` | Approved CAC-aware Windows PowerShell client (`Invoke-CloudEsSplunkRest.ps1`) | `splunk_investigations.sqlite3` | Uses a matching `playbook.json` when present; otherwise creates a conservative local contract from Turn-0 saved-search metadata. |
| `lab` | `https://splunk-lab.test:8000` | Local Splunk login plus Python async search jobs; credentials are read from environment variables | `splunk_investigations_lab.sqlite3` | Uses the same local generated-contract behavior for a newly selected rule. |

The Cloud ES profile intentionally does **not** use Lab local-login credentials. For a rule with no existing executable contract, the investigator writes a local, read-only `playbook.json` under the configured `.Playbooks` catalog (preferentially into that rule's existing advisory folder). It derives named indexes and safe triggering-SPL context from Turn-0 saved-search metadata; unsafe or wildcard-index saved searches are not added as executable initial queries. This never alters Splunk Cloud ES, correlation searches, notables, or lookup tables.

### Cloud ES / Cloud ES quick start

From an approved Windows analyst workstation with CAC access and the approved PowerShell REST client available, start the local UI:

```powershell
& 'C:\path\to\investigator\Start-InvestigatorWebApp.ps1' -OpenBrowser
```

Or start the CLI explicitly for Cloud ES:

```powershell
& 'C:\path\to\.venv\Scripts\python.exe' 'C:\path\to\investigator\autonomous_investigator.py' --environment cloud-es --model model-test-3 --live
```

The web application binds only to `http://127.0.0.1:8765`. Its **Recent Runs** panel is durable across web-app restarts, persists only local run metadata and redacted submitted evidence, and allows deletion of completed/review/failed/cancelled records. A running investigation must be cancelled before it can be deleted.

## Setup

The project-local virtual environment is at [`C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.venv`](C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.venv). The initial program uses only the Python standard library.

In a Windows PowerShell terminal, from **any directory**:

```powershell
& 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.venv\Scripts\python.exe' 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.Playbooks\splunk_helpers\investigator\splunk_investigator.py' lotl-outbound --interactive
```

The REST client prompts for CAC/local Splunk authentication as needed. Its DPAPI-protected local credential and selected CAC thumbprint are reused; the program never receives or saves either secret.

## One-step teammate onboarding

The investigator is standard-library-only and uses local SQLite by default; PostgreSQL is **not required** for either profile. Unpack the package and set the analyst’s own Gateway key if Gateway planning is needed. No database password, `psql`, or PostgreSQL setup is required.

```powershell
$key = Read-Host 'Gateway API key'; [Environment]::SetEnvironmentVariable('LLM_TEST_API_KEY', $key, 'User'); $key = $null
```

## Local SQLite history

Both profiles use SQLite by default for investigation history and durable Recent Runs:

- Cloud ES / Cloud ES: `splunk_investigations.sqlite3`
- Lab: `splunk_investigations_lab.sqlite3`

The active file is created in the `investigator` folder unless `SPLUNK_INVESTIGATOR_SQLITE` specifies a different local path. It stores local reports, query history, result rows, and web Recent Runs; it never stores Splunk credentials, CAC material, or Gateway keys. PostgreSQL is optional and is selected only by explicitly setting `SPLUNK_INVESTIGATOR_STORAGE=postgresql` on an installation that has an approved `psql` configuration.

## Optional Gateway analysis

To add a draft, read-only AI assessment, set `LLM_TEST_API_KEY` to the **actual API key value** in the same PowerShell session. Do not use `ConvertFrom-SecureString`: it creates a DPAPI-encrypted blob that an external API cannot authenticate with. Enter the key using the prompt command below, then run with `--gateway` to select a model:

```powershell
$env:LLM_TEST_API_KEY = Read-Host 'Gateway API key'
```

```powershell
& 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.venv\Scripts\python.exe' 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.Playbooks\splunk_helpers\investigator\splunk_investigator.py' lotl-outbound --interactive --gateway
```

The program never writes the key to the report and makes no Splunk changes.

To configure the key for **newly opened** PowerShell terminals, set the user environment variable once through Windows Settings, or run this command and enter the actual key only at the prompt:

```powershell
$key = Read-Host 'Gateway API key'; [Environment]::SetEnvironmentVariable('LLM_TEST_API_KEY', $key, 'User'); $key = $null
```

Close and reopen PowerShell after setting it. The supplied key is never written to the investigation report or database.

## UI-ready investigation service

[`investigation_service.py`](./investigation_service.py) is the integration layer for the future SOC Platform UI. It provides a locally persisted analyst-approval gate (SQLite by default; PostgreSQL only when explicitly selected):

1. A planner proposes **one** bounded, read-only search.
2. The UI displays the SPL, rationale, bounds, and row cap.
3. An analyst explicitly approves or rejects it.
4. Only an approved turn may execute.
5. Every proposal, decision, result row, error, and later conclusion remains queryable as an ordered timeline.

The service creates `investigation_turns` and `investigation_turn_results` in the selected environment’s local investigation database. It is not yet wired to the SOC Platform HTTP/UI routes, so it cannot execute a search without an explicit service caller and approval step.

### Testing the approval gate now

Use [`investigation_turn_cli.py`](./investigation_turn_cli.py) to exercise the exact lifecycle the UI will use:

```powershell
$investigationId = '7d2cae2f-fbad-44e0-aa1d-cd7ccb3f4811'
$python = 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.venv\Scripts\python.exe'
$turnCli = 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.Playbooks\splunk_helpers\investigator\investigation_turn_cli.py'
```

Ask Gateway to propose one bounded search (it does not execute):

```powershell
& $python $turnCli plan --investigation-id $investigationId --playbook 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.Playbooks\Endpoint\Endpoint - Suspicious LoTL Process Outbound' --model model-test-1
```

Review the returned proposal. Approve it only if the rationale, SPL, time bounds, and row cap are appropriate:

```powershell
& $python $turnCli decide --turn-id '<turn-uuid>' --decision approved --analyst 'analyst demo'
```

Execute only the approved turn:

```powershell
& $python $turnCli execute --turn-id '<turn-uuid>'
```

Review the full UI-ready timeline:

```powershell
& $python $turnCli timeline --investigation-id $investigationId
```

### Autonomous investigation engine

The recommended workflow is now the autonomous read-only engine. It runs the selected playbook's initial evidence pack, lets Gateway choose policy-valid follow-up searches automatically, and stops with a structured conclusion when evidence is sufficient or after five follow-up searches. It never updates Splunk Cloud ES.

```powershell
& 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.venv\Scripts\python.exe' 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.Playbooks\splunk_helpers\investigator\autonomous_investigator.py' --model model-test-3 --live
```

This is the normal command: select a live notable and the engine creates its own investigation record before executing the full workflow. `--investigation-id '<uuid>'` is optional and is only for resuming a prior investigation.

### Local analyst web application

Start the local-only analyst form at `http://127.0.0.1:8765`:

```powershell
& 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.venv\Scripts\python.exe' 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.Playbooks\splunk_helpers\investigator\web_app.py'
```

The form has two analyst-reviewed, explicit-start flows:

1. **Ad hoc evidence** — paste/upload a log, set scope, then review and start.
2. **Incident Review notable** — load recent New/In Progress notables, inspect the selected raw record, then review and start its registered playbook workflow.

The notable flow uses the same registered-playbook routing and Turn-0 evidence as the CLI; there is no fallback to an unrelated playbook. The server binds only to `127.0.0.1`, runs no background work before the explicit **Start read-only investigation** click, and does not update Splunk Cloud ES. Stop it with `Ctrl+C` when finished.

### Ad hoc CLI evidence

Use the same read-only, policy-gated investigation pipeline without an ES notable by supplying one UTF-8 `.json`, `.jsonl`, `.csv`, `.txt`, or `.log` file, or copied evidence with `--paste`. This runs the generic evidence workflow; it does **not** assume a correlation-search playbook and never changes Splunk Cloud ES.

```powershell
& 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.venv\Scripts\python.exe' 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.Playbooks\splunk_helpers\investigator\autonomous_investigator.py' `
  --input-file 'C:\approved-evidence\suspicious-events.jsonl' `
  --earliest '2026-12-08T09:00:00-05:00' `
  --latest '2026-12-08T11:00:00-05:00' `
  --model model-test-3 --live
```

An explicit `--earliest`/`--latest` pair is required when the submission has no ISO-8601 timestamps. Inputs are limited to 1 MB; common `password`, token, API-key, authorization, and cookie assignments are redacted before the report, local database, or Gateway planner receives them. The report records a SHA-256 digest and marks all submitted rows as `analyst-submitted-unverified`; only returned Splunk REST evidence is independently corroborated.

For a short copied payload:

```powershell
& 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.venv\Scripts\python.exe' 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.Playbooks\splunk_helpers\investigator\autonomous_investigator.py' `
  --paste 'host=WORKSTATION-TEST suspicious activity' `
  --earliest '-1h' --latest 'now'
```

Each playbook has a declarative `playbook.json` defining its approved indexes/lookups, initial queries, five-query automatic budget, 200-row cap, and evidence questions. Before every Gateway-proposed search, the engine rejects wildcard/omitted indexes, unapproved data sources, absent bounds, lookback beyond 30 days, caps above the playbook limit, and `collect`, `outputlookup`, `outputcsv`, `delete`, `sendemail`, `script`, `run`, or `map` commands.

When the engine concludes, it writes the completed assessment and every executed initial/automatic search into the existing JSON report and saves the same assessment in the active local database. Conclusions use strict fields: `verdict` (`True Positive`, `Benign Positive`, `False Positive`, or `Inconclusive`), non-empty `verdict_summary`, `recommended_status` (`Resolved`, `In Progress`, or `Pending`), and a Splunk Cloud ES `recommended_disposition`. These are recommendations only; the engine makes no ES changes.

For interactive PowerShell alerts, the LoTL playbook collects Sysmon EventCode `11` alongside `1`, `3`, and `22`, then uses a bounded PowerShell Operational EventCode `4103`/`4104` collection to recover script-block evidence for bare shell launches. Tuning guidance must not recommend suppressing generic shell binaries or generic Windows parents; an exclusion requires recurring, verified-authorized behavior with a fixed path and narrow scope.

### Legacy visible approval loop

For live, turn-by-turn Gateway proposals with explicit approval and visible results, run:

```powershell
& 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.venv\Scripts\python.exe' 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.Playbooks\splunk_helpers\investigator\live_investigation_loop.py' --investigation-id '<investigation-uuid>' --playbook 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.Playbooks\Endpoint\Endpoint - Suspicious LoTL Process Outbound' --model model-test-3
```

Every loop turn prints the Gateway rationale, exact SPL, bounds, and row cap. Enter `y` to execute it, `n` to record a rejection and request another proposal, or `stop` to end the live session. Each approved result prints its first ten rows; all rows and every turn remain in the active local database.

To print the initial fixed playbook pack as it runs, add `--live` to the normal runner command.

## Batch mode

```powershell
& 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.venv\Scripts\python.exe' 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.Playbooks\splunk_helpers\investigator\splunk_investigator.py' lotl-outbound --host 'WKS-TEST-0081' --destination-ip '203.0.113.241' --timestamp '2026-12-03T15:08:54-05:00' --user 'admin.test'
```

The report is written to the selected profile directory by default: `Downloads\SplunkInvestigations-CloudES` for Cloud ES or `Downloads\SplunkInvestigations-Lab` for Lab, unless `--output` is supplied.

## Selecting a Splunk notable

To avoid manually entering host, destination, timestamp, and user, start from all current **New/In Progress** Incident Review notables in the previous seven days. The selector uses the live ES `` `notable` `` macro and excludes suppressed events; it does not query the `es_notable_events` dashboard cache:

```powershell
& 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.venv\Scripts\python.exe' 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.Playbooks\splunk_helpers\investigator\splunk_investigator.py' lotl-outbound --select-notable --gateway
```

The runner shows a numbered menu, then extracts available host, destination IP, timestamp, and user fields from the selected notable. It displays those values before beginning the workflow. If an alert omits a required value or is not compatible with the current `lotl-outbound` workflow, rerun with `--interactive` to supply only the missing facts.

## Current workflow

`lotl-outbound` performs bounded, named-index searches only:

1. 30-day `index=notable` rule-health summary.
2. A five-minute-before/after Sysmon EventCodes `1`, `3`, and `22` event correlation on the specified host and destination.
3. 30-day destination prevalence in `index=Windows`.
4. A scoped `dns_resolution_map_v2.csv` attribution lookup.

The report is **evidence collection and a draft assessment**, not an automated closure action. Review it before updating any ES status, disposition, comment, detection rule, or lookup.

## Safety rules

- `index=*` is rejected before PowerShell is launched.
- All searches have explicit earliest/latest bounds and a row cap (`--max-rows`, default 100; maximum 10,000).
- No Splunk write endpoint, ES update, correlation-search edit, credential, cookie, or token handling is implemented.

## Tests

```powershell
& 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.venv\Scripts\python.exe' -m unittest discover -s 'C:\Users\<ANALYST_USERNAME>\Documents\SplunkInvestigator\.Playbooks\splunk_helpers\investigator\tests' -v
```

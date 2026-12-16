# AI Handoff — SOC Investigator (Gemini-first)

## Purpose and current architecture

This is a read-only Splunk Enterprise Security investigator with a local web UI, bounded autonomous investigation loop, encrypted raw-evidence staging, per-investigation tokenization, and a Gemini adapter. Raw events and identifying values must remain local; Gemini receives only redacted JSON and returns tokenized decisions. Splunk searches pass a deterministic read-only SPL policy gate. Identifiers may be restored only locally for an approved SPL request and for the analyst-only closure note.

The current snapshot contains the Gemini/redaction package, offline mock provider, local-only profile, synthetic fixtures, and web target switching, but the roadmap records important unfinished hardening and legacy-removal work below.

### Module map

- `investigator/web_app.py` — local HTTP UI/API, staging/review gate, SSE stream, jobs, Recent Runs, target switching, notable discovery.
- `investigator/autonomous_investigator.py` — bounded autonomous runner, Turn-0 bootstrap, follow-up loop, reports, local persistence integration.
- `investigator/investigation_service.py` — playbook contracts, proposal/decision validation, approval-oriented service layer, Gemini session integration; still contains legacy planner code to remove.
- `investigator/splunk_investigator.py` — environment profiles, read-only Splunk clients, SPL/time/row limits, notable discovery, SQLite/PostgreSQL persistence, and remaining legacy planner surface.
- `investigator/llm/` — `gateway.py` (session boundary), `gemini.py` (HTTP adapter), `mock.py` (offline provider), `redaction.py` (structured/text redaction), `token_vault.py` (server-side mappings), `staging.py` (Fernet staging), and `query_policy.py` (SPL gate).
- `investigator/config/` — `local.json` (no Splunk), `lab.json` (lab profile), and `cloud-es.json` (enterprise profile).
- `splunk_helpers/` — approved read-only Splunk REST helper scripts referenced by the profiles.
- `Endpoint/` — endpoint investigation playbook contracts and SOP material.
- `investigator/tests/` — unit and HTTP/regression coverage for the runner, service, Splunk clients, web app, and Gemini boundary.

## Sanitized placeholder map

All names below are placeholders or reserved `.invalid` examples. Replace them only in local, uncommitted configuration; never put real credentials in source, reports, tests, or this handoff.

| Placeholder | Used for / replacement point |
|---|---|
| `https://llm-gateway.example.internal/v1/chat/completions` | `.env.example` Gemini-compatible OpenAI-style endpoint; replace with the approved endpoint URL. |
| `https://genai-gateway.example.invalid/v1/chat/completions` | Existing source/docs/test fixture endpoint; replace or override through `GEMINI_ENDPOINT_URL`. |
| `https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent` | Gemini adapter default Google-style URL; use only if that approved API style is intended. |
| `https://splunk-lab.test:8000` | `config/lab.json`: lab/Lab Splunk base URL. |
| `https://splunk-cloud.test` | `config/cloud-es.json`: enterprise Cloud ES base URL. |
| `localhost` / `127.0.0.1:8765` | Local web server and optional local database/REST defaults; normally leave local. |
| `local` | No-Splunk, Gemini/offline-only environment (`config/local.json`). |
| `lab` | Lab Splunk environment (`config/lab.json`). |
| `cloud-es` / `cloudes` | Enterprise Cloud ES environment (`config/cloud-es.json`). |
| `splunk_analyst` | Configuration-only default Splunk username placeholder; replace with the analyst's approved account or supply the environment variable. |
| `<project-root>` | New-machine checkout/extraction directory. Paths such as `investigator/`, `splunk_helpers/`, and `reports/` are relative to it. |
| `C:\Users\<ANALYST_USERNAME>\...`, `$HOME`, `%LOCALAPPDATA%` | Documentation-only user-path placeholders. Use the current analyst's profile; do not copy another user's credential, CAC, or database files. |
| `Path.home()/.splunk-investigator-staging` | Default local encrypted staging root; override only with a protected local path. |
| `C:\Program Files\PostgreSQL\18\bin\psql.exe` | Optional PostgreSQL executable placeholder; SQLite is the required/default storage path. |
| `../../splunk_helpers/Invoke-SplunkWebRestSearch.ps1` | Relative read-only Lab helper path from `investigator/config/lab.json`. |
| `../../splunk_helpers/Invoke-CloudEsSplunkRest.ps1` | Relative read-only Cloud ES helper path from `investigator/config/cloud-es.json`. |
| `reports/staging-tmp/` | Temporary demo staging path; it must be absent after close. |

### Environment-variable map

Use `.env.example` as the clean starting point. Values are intentionally blank or synthetic placeholders.

| Variable | Meaning |
|---|---|
| `LLM_API_KEY`, `GEMINI_API_KEY` | Approved LLM/Gemini credential; never commit or log it. The adapter also recognizes legacy-compatible key names, but use Gemini names for new setups. |
| `GEMINI_ENDPOINT_URL`, `GEMINI_MODEL`, `GEMINI_API_STYLE`, `GEMINI_AUTH_MODE` | Endpoint, model, request schema (`openai` or Google), and auth mode. |
| `INVESTIGATOR_LLM_PROVIDER` | `gemini` for live adapter or `mock` for offline testing. |
| `GEMINI_TIMEOUT_SECONDS`, `GEMINI_MAX_TOKENS`, `GEMINI_JSON_RESPONSE_FORMAT` | Optional adapter limits/format controls. |
| `SPLUNK_INVESTIGATOR_ENVIRONMENT` | `local`, `lab`, or `cloud-es`; startup default is selected by the app. |
| `SPLUNK_Lab_USERNAME`, `SPLUNK_Lab_PASSWORD` | Lab Splunk credentials supplied only at runtime. `SPLUNK_USER`/`SPLUNK_PASSWORD` are compatibility fallbacks. |
| `SPLUNK_CLOUD_USERNAME` | Cloud ES account name supplied at runtime; CAC/credential handling remains in the approved PowerShell helper. |
| `SPLUNK_INVESTIGATOR_STORAGE` | `sqlite` by default; PostgreSQL is optional and must be explicitly approved/configured. |
| `SPLUNK_INVESTIGATOR_SQLITE`, `SPLUNK_INVESTIGATOR_DATABASE` | Optional local database path/name overrides. Never commit database files. |
| `SPLUNK_INVESTIGATOR_STAGING_ROOT`, `INVESTIGATOR_STAGING_ROOT`, `INVESTIGATOR_STAGING_KEY` | Protected staging location and key adapter override. Document/replace with an approved key-management mechanism before production. |
| `SPLUNK_INVESTIGATOR_SEARCH_TIMEOUT`, `SPLUNK_INVESTIGATOR_PSQL_TIMEOUT`, `SPLUNK_INVESTIGATOR_PGHOST`, `SPLUNK_INVESTIGATOR_PGPORT`, `SPLUNK_INVESTIGATOR_PGUSER`, `SPLUNK_INVESTIGATOR_PGCONNECT_TIMEOUT` | Optional search/storage runtime controls. |
| `SPLUNK_INVESTIGATOR_PLAYBOOK_ROOT`, `SPLUNK_INVESTIGATOR_PSQL` | Optional playbook catalog and PostgreSQL executable overrides. |

## Local run instructions

From the directory containing `investigator/`:

```text
cd investigator
python --version                 # Python 3.10 or newer
python -m pip install cryptography
python run_gemini_demo.py        # offline; no Splunk or API key
python -m unittest discover -s tests -v
python web_app.py --host 127.0.0.1 --port 8765 --environment local
```

Open `http://127.0.0.1:8765`. In local mode use synthetic pasted evidence or the mock provider; Splunk notables/searches are intentionally unavailable. The demo may create HTML/JSON reports under `reports/`; those outputs are ignored by Git and must not contain raw evidence after the demo closes. Confirm `reports/staging-tmp/` is gone. `START.bat` is a convenience wrapper on Windows.

For a live approved service, configure the real values in the process environment only, select `INVESTIGATOR_LLM_PROVIDER=gemini`, and use synthetic smoke-test data first. Do not put credentials in `.env.example` or source control.

## Exact remaining work — prioritized checklist

1. **Encrypted staging crash/restart recovery** — in `investigator/llm/staging.py` and `investigator/llm/gateway.py`, add encrypted-session crash/restart markers, a startup orphan sweep, deletion verification, and loud `wipe()` error handling.
2. **Fail-closed closure-only restoration** — in `investigator/llm/token_vault.py` and `investigator/llm/redaction.py`, reject invented, malformed, ambiguous, duplicated, and cross-investigation tokens; add adversarial CSV, multiline, collision, and cross-investigation tests.
3. **Gemini adapter hardening** — in `investigator/llm/gemini.py`, add bounded retry/backoff for transient 429/5xx/timeouts, a response-size cap, strict conclusion-schema validation, and a repeatable `--smoke-test` using synthetic data only.
4. **Remove the legacy planner completely from the autonomous path** — remove `LegacyModel`/legacy model options, `_legacymodel_json`, legacy planner calls, UI strings, and simulated SSE text from `splunk_investigator.py`, `investigation_service.py`, `autonomous_investigator.py`, and `web_app.py`. Prove no legacy route remains reachable.
5. **Remove plaintext retention** — delete the `Retain unredacted local copy` UI checkbox and its backend retention path in `web_app.py`; update tests and persistence schema accordingly.
6. **Fix Open Notables UX** in `web_app.py`: auto-load when the Incident Review notable tab is clicked and Splunk is connected; show inline API error/status text rather than only `alert()`; explain clearly that Target must be switched from `local` to a connected target before loading notables.
7. **End-to-end red-team leakage test and documentation reconciliation** — scan cloud-es, encrypted staging, reports, logs, and SSE output for raw identifiers/token maps; then reconcile `README.md`, `ARCHITECTURE_AND_POLICY.md`, `SECURITY_BOUNDARY.md`, and `splunk_helpers/plan.md`.

## Security non-negotiables

- Never send raw events, raw identifiers, secrets, token maps, or restored closure notes to Gemini; never log them in model-facing traces, SSE, reports, or persistence.
- Keep the Splunk boundary read-only: no notable status changes, lookup writes, containment, remediation, or mutating SPL.
- Never commit API keys, passwords, credential files, CAC material, cookies, SQLite/PostgreSQL databases, raw evidence, staging directories, or private keys.
- Keep token mappings process-local and isolated per investigation; close and wipe staging on success, failure, cancellation, and restart recovery.
- Treat all endpoint/model/auth values as deployment configuration, not source-code constants.

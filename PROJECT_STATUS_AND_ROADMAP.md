# Lab Splunk Investigator — Status, Gap Analysis, and Execution Roadmap

**Date:** 2026-12-15  
**Project folder:** `<project-root>/investigator/`  
**Sources compared:**
- `plan.md` (Steps 1–8, Ultrasplunk_helpers working plan — all currently `pending`)
- Current project files in `<project-root>/investigator/`
- Attached snapshot `<prior-snapshot-archive>` (`SNAPSHOT.md`, `llm/`, `web_app.py`, tests, configs)

---

## 1. What the project currently does (live folder on disk)

The current `<project-root>/investigator/` directory is still the **pre-Gemini, Gateway-based baseline**. Specifically, it provides:

- **Local Web UI & HTTP API (`web_app.py`)**
  - Three-tab staging UI: **Ad hoc evidence**, **Incident Review notable**, and **Recent runs**.
  - Live SSE terminal streaming, job start/cancel/delete, persisted Recent Runs, and an offline `Simulate Live Stream` button.
  - Incident Review notable listing (`/api/notables`), caching (30s), notable staging (`/api/notable-submissions`), and matching Advisory SOP / playbook preview.
- **Read-only Splunk REST integration (`splunk_investigator.py`, `config/lab.json`, `config/cloud-es.json`)**
  - Fixed startup `--environment` (`lab` or `cloud-es`) with async read-only Splunk search execution.
  - Hardened read-only SPL validation: named allowlisted indexes (no wildcards), bounded time ranges, row caps, lookback limits, and blocked mutating/dangerous commands.
  - Turn-0 notable bootstrap (full notable details, adaptive-response actions, saved-search definition, drilldown, health checks).
- **Autonomous investigation & persistence (`autonomous_investigator.py`, `investigation_service.py`, `investigation_turn_cli.py`)**
  - Bounded multi-turn investigation loop with local SQLite persistence by default.
  - Basic secret assignment redaction (`redact_ad_hoc_text`) for pasted ad hoc inputs.
  - Planner/conclusion calls currently routed to **Gateway** (`model-test-1`, etc.).
  - Opt-in plaintext local staging (`Retain unredacted local copy in temp staging only`).
- **Regression test suite (`tests/`)**
  - 106 discovered tests covering Splunk SPL policy, notable discovery/normalization, Turn-0 bootstrap, autonomous runner recovery, and web/HTTP lifecycle.
  - Current full-run status: **104 passed, 2 errors** (1 unrelated `StopIteration` in `tests/test_splunk_rule_runbook.py`, 1 intermittent timeout in `test_health_and_sse_live_stream_end_to_end`; targeted web/notables rerun passed 6/6).

---

## 2. What you want to add (target state from `plan.md` + Gateway/Gemini snapshot)

1. **Gemini / Gateway as the sole autonomous LLM provider** (Gateway removed from the Lab autonomous path and UI):
   - Working Gateway Enterprise GenAI Gateway contract from snapshot:
     - Endpoint: `https://genai-gateway.example.invalid/v1/chat/completions`
     - Style: `openai` (`Authorization: Bearer <LLM_TEST_API_KEY / GEMINI_API_KEY>`)
     - Model: `gemini-3.8-flash-withtools`
   - Provider-neutral gateway with timeout, retry/backoff, response-size/schema validation, and secret-safe error/diagnostic handling.
2. **Strict raw-data security boundary (`SECURITY_BOUNDARY.md` + gateway enforcement):**
   - Zero raw Splunk events, pasted evidence, raw identifiers (usernames, hostnames, IPs, EDIPIs, Windows 8.3 profiles, emails, MACs, FQDNs), secrets, token mappings, or restored closure text may ever enter a Gemini request or model-facing log/artifact.
3. **Per-investigation redaction & server-side token vault:**
   - Deterministic per-investigation tokens (`[USER_1]`, `[HOST_1]`, `[IP_1]`, `[EDIPI_1]`, etc.) across JSON, CSV, JSONL, SPL, multiline text, and nested fields.
   - Mapping stays strictly server-side, isolated per investigation, and inaccessible to the model.
4. **Encrypted local raw staging & guaranteed cleanup:**
   - Raw pasted input and raw Splunk results exist only in encrypted local staging during an active investigation.
   - Explicit deletion on normal completion, error, cancellation, **and process-restart crash recovery**, with deletion verification.
   - Removal/gating of the conflicting plaintext `"Retain unredacted local copy"` checkbox/path.
5. **Closure-only fail-closed identifier restoration:**
   - Automatic restoration only into the analyst's local closure note (plus local-only SPL execution restoration before hitting Splunk).
   - Strict token syntax/provenance validation so invented, malformed, ambiguous, or cross-investigation tokens **fail closed** instead of silently passing through.
6. **Clean Web UI & environment switching + Open Notables usability:**
   - Runtime Target switcher (`Local only` | `Lab Lab` | `Enterprise Cloud ES`) via `/api/environment` without restarting.
   - Clear Incident Review notable dropdown experience (see Section 3 below) with auto-load / inline error reporting and accurate Gemini-only labels.
7. **End-to-end validation & security/ATO handoff:**
   - Full passing test suite, synthetic red-team boundary tests, repeatable authenticated smoke test against Gateway/Gemini, raw-leakage scan of filesystem/DB/logs, and updated docs (`README.md`, `ARCHITECTURE_AND_POLICY.md`, `SECURITY_BOUNDARY.md`, runbook/ATO notes).

---

## 3. What's NOT in the current project yet (and what's still missing even in the snapshot)

### A. Missing entirely from the live project folder (present in the attached ZIP snapshot, not yet merged)

| Component | Snapshot path | Status in live folder |
|---|---|---|
| Security boundary contract | `SECURITY_BOUNDARY.md` | Missing |
| LLM gateway & Gemini package | `llm/{__init__,gateway,gemini,mock,query_policy,redaction,staging,token_vault}.py` | Missing |
| Gateway & Gemini unit tests | `tests/test_gemini_gateway.py` | Missing |
| Local (no-Splunk) environment profile | `config/local.json` | Missing |
| Runtime Target switcher (`envSelect`, `/api/environment`, `splunk_connected`) | `web_app.py`, `splunk_investigator.py`, `Start-InvestigatorWebApp.ps1` | Missing |
| Autonomous runner & service gateway wiring | `autonomous_investigator.py`, `investigation_service.py`, `policy.json` | Missing |
| Offline Gemini demo & synthetic evidence fixtures | `run_gemini_demo.py`, `sample-evidence/`, `HOW_TO_TEST.md`, `playbooks-lab/` | Missing |

### B. Still missing or incomplete even AFTER merging the snapshot

| Plan Step | Remaining gap |
|---|---|
| **Step 1 — Security contract** | Docs (`README.md`, `ARCHITECTURE_AND_POLICY.md`, `CLOUD_ES_ONBOARDING.md`) still describe Gateway and plaintext retention; `SECURITY_BOUNDARY.md` claims restart-recovery cleanup not yet implemented. |
| **Step 2 — Redaction & token vault** | Missing comprehensive tests for CSV, multiline logs, token collisions/adversarial inputs, and cross-investigation isolation. `TokenVault.restore()` is overly permissive (public arbitrary text restore, leaves unknown tokens in place). |
| **Step 3 — Encrypted staging & cleanup** | **No crash/process-restart recovery marker or startup sweep.** `wipe()` swallows filesystem errors instead of failing/reporting loudly. Local key storage contract needs documentation. UI still exposes plaintext `retainLocal` checkbox. |
| **Step 4 — Gemini adapter** | **No retry/backoff logic** on transient HTTP errors, limited response-size and conclusion-schema validation, and no repeatable CLI/test smoke-test mode (only `diagnose()`). |
| **Step 5 — Remove Gateway from autonomous path** | Gateway still exists in `PLANNER_MODELS`, `splunk_investigator.py`, `investigation_service.py` (`_gateway_json`), `web_app.py` (tooltips, simulated SSE strings, error messages), and docs. Plan requires Gateway removed/unreachable from the Lab autonomous path. |
| **Step 6 — Closure-only fail-closed restoration** | Invented, malformed, duplicated, ambiguous, and cross-investigation tokens are not rejected/flagged fail-closed; closure restoration needs dedicated provenance/audit metadata. |
| **Step 7 — Web UI & Open Notables UX** | Snapshot still has Gateway branding and `retainLocal` checkbox; lacks web/API tests proving cleanup & no raw leaks across normal/error/cancel/restart paths. **Open Notables UX:** `#notables` dropdown is hidden behind the `Incident Review notable` tab (`hidden`), doesn't auto-load on tab click, disables `Load notables` when Target is `local` (snapshot's default startup!), and only surfaces errors via `alert()`. |
| **Step 8 — E2E validation & handoff** | Need clean full test suite (fixing adjacent `test_splunk_rule_runbook.py` error + intermittent SSE timeout), automated raw-leakage filesystem/DB/log scan, repeatable synthetic Gateway smoke test, and updated deployment/ATO handoff docs. |

### Why the Open Notables dropdown looked "gone"

- In **both** the live folder and the snapshot, `<select id="notables">` is still in `web_app.py`, inside `<div id="notablePanel" hidden>`.
- It only appears after clicking the **Incident Review notable** tab, and stays empty until **Load notables** is clicked.
- In the snapshot, starting with `--environment local` sets `splunk_connected = false` and **disables** the `Load notables` / `Force refresh` buttons until you switch the top-right **Target** dropdown (`envSelect`) to `Lab Lab` or `Enterprise Cloud ES`.
- In the live folder, `envSelect` isn't merged yet, so the target is locked at startup and a bad/missing Splunk connection fails with a 502 alert while leaving the dropdown empty.

---

## 4. Concrete steps to finish the project (parallel subagent plan)

To keep token usage low and avoid spinning, execute in **4 tight waves**, fanning out independent subagents in parallel and updating `plan.md` after each wave:

### Wave 1 — Merge the snapshot baseline + fix Open Notables UX (2 parallel subagents)
- **Subagent 1A (Overlay Merge):** Integrate the snapshot's `llm/` package, `SECURITY_BOUNDARY.md`, `config/local.json`, `playbooks-lab/`, `sample-evidence/`, `run_gemini_demo.py`, `tests/test_gemini_gateway.py`, and updated `splunk_investigator.py` / `investigation_service.py` / `autonomous_investigator.py` / `policy.json` / `web_app.py` cleanly into `<project-root>/investigator/` without clobbering `plan.md`, `notes.md`, `eval_log.md`, or existing tests.
- **Subagent 1B (Baseline Test & Runbook Fix):** Verify merged imports and fix the two known test issues (`test_splunk_rule_runbook.py` extra prompt answer; intermittent SSE stream timeout in `test_web_http.py`). *(Runs right after 1A if touching shared test state, or in parallel on `test_splunk_rule_runbook.py`.)*

### Wave 2 — Core security hardening (3 parallel subagents on disjoint files)
- **Subagent 2A (`llm/redaction.py`, `llm/token_vault.py`, Step 2 & Step 6):**
  - Harden redaction for CSV, JSONL, SPL, multiline logs, nested structures, and token collisions.
  - Implement strict, fail-closed closure restoration API (reject/flag invented, malformed, ambiguous, or cross-investigation tokens; record restoration audit metadata).
  - Expand unit tests for all adversarial/edge cases.
- **Subagent 2B (`llm/staging.py`, `llm/gateway.py`, Step 3):**
  - Add crash/restart recovery markers and startup sweep to delete orphaned encrypted staging directories/keys.
  - Make `wipe()` surface deletion failures loudly and verify zero residual files.
  - Document the local encryption/key-management adapter contract.
  - Add tests covering normal completion, exception, cancellation, and restart recovery.
- **Subagent 2C (`llm/gemini.py`, Step 4):**
  - Add bounded retry/backoff for transient errors (429/5xx/timeouts), response-size caps, and strict conclusion/action schema validation.
  - Add a repeatable `--smoke-test` / synthetic endpoint check mode that never logs secrets or raw data.
  - Expand mock HTTP contract tests.

### Wave 3 — Remove Gateway & harden Web UI / Open Notables (2 parallel subagents)
- **Subagent 3A (Autonomous & Service Gateway Removal — Step 5):**
  - Remove Gateway from `PLANNER_MODELS`, `autonomous_investigator.py`, `investigation_service.py`, `splunk_investigator.py` autonomous path, and CLI defaults so no Gateway call is reachable from the Lab autonomous path.
  - Add unit tests proving Gateway is unreachable and read-only SPL policy gates remain intact.
- **Subagent 3B (Web UI, Lifecycle & Open Notables Fix — Step 7):**
  - Remove the plaintext `Retain unredacted local copy` UI checkbox and backend opt-in retention path.
  - Replace remaining Gateway UI labels, tooltips, and simulated SSE strings with Gemini gateway branding.
  - **Fix Open Notables UX:** auto-load notables when clicking the `Incident Review notable` tab (when connected), show an inline error/status banner instead of only `alert()`, and make the Target environment requirement obvious when in `local` mode.
  - Add web/HTTP tests covering normal, error, cancel, restart cleanup, and notable dropdown behavior.

### Wave 4 — End-to-end verification, leakage scan & docs handoff (2 parallel subagents)
- **Subagent 4A (Full Verification & Red-Team Boundary Scan — Step 8):**
  - Run the entire `unittest` suite plus `run_gemini_demo.py`.
  - Add and run a red-team boundary test scanning SQLite cloud-es, staging folders, reports, SSE output, and logs to prove zero raw identifiers or token maps leak into model-facing artifacts.
- **Subagent 4B (Documentation & Plan Closeout — Step 1 & Step 8):**
  - Reconcile `SECURITY_BOUNDARY.md`, `README.md`, `ARCHITECTURE_AND_POLICY.md`, `CLOUD_ES_ONBOARDING.md`, and `HOW_TO_TEST.md` (remove stale Gateway references, document Gateway config, encryption contract, and remaining ATO/security gates).
  - Update `plan.md` step statuses and outcome logs.

---

## 5. Open decisions to confirm before execution (if any)

Everything in Waves 1–4 can be executed locally and verified with mocks/synthetic fixtures right now, except:
1. **Live Gateway endpoint smoke test:** requires running on your analyst box with `LLM_TEST_API_KEY` set (since this container does not have your key/network path to `genai-gateway.example.invalid`).
2. **Encryption key mechanism:** unless you have a specific Windows DPAPI / KMS requirement now, we will keep the Fernet encrypted staging with per-investigation ephemeral keys wiped on close + restart recovery and document the DPAPI/KMS swap point in `SECURITY_BOUNDARY.md`.
3. **Open Notables default view:** keep the tabbed layout and auto-load notables when clicking **Incident Review notable** (with clear Target/error messaging), or make **Incident Review notable** the default opening tab?

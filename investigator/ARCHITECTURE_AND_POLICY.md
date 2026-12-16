# Autonomous Splunk Cloud ES Investigator — Architecture & Policy

## 1. Core Design: Zero-Config Self-Bootstrapping Engine
Instead of maintaining per-rule `playbook.json` files for every Splunk Cloud ES correlation search, `autonomous_investigator.py` operates as a **rule-agnostic, self-bootstrapping engine**. When an analyst selects any live notable, the engine automatically introspects Splunk to teach the AI agent (`model-test-3` / Gateway) the rule's exact telemetry, schedule, and drilldown before Turn 1.

---

## 2. End-to-End Investigation Workflow

### Stage 0: Live Notable Discovery (Incident Review Parity)
* **REST Endpoint:** `POST https://<splunk-host>:8089/servicesNS/splunk_analyst/SplunkEnterpriseSecuritySuite/search/jobs`
* **SPL:**
  ```spl
  `notable`
  | search NOT `suppression`
  | where status_label IN ("New", "In Progress")
  | table _time event_id rule_name rule_title title search_name description rule_description status status_label owner urgency host orig_host src src_host dest dest_host dvc user process_name alert_destination destinationips
  | sort 0 - _time
  | head 100
  ```
* **Time Bounds:** Pass `earliest_time=-7d` and `latest_time=now` as REST form parameters (never inline ISO-8601 inside SPL).

### Stage 1: Turn-0 Auto-Bootstrap (Same for Every Rule)
Once a notable is selected, Python executes four rule-agnostic bootstrap steps before invoking the LLM:
1. **Full Notable Payload:** Query `index=notable event_id="<selected_event_id>"` (no hardcoded `table`), strip empty/internal fields, and normalize `{host_short}` (strip domain suffix) and `{user_short}` (strip SID/domain prefix).
2. **Correlation Search Introspection:**
   ```spl
   | rest /servicesNS/-/-/saved/searches splunk_server=local
   | search title="<search_name>"
   | table title, search, cron_schedule, dispatch.earliest_time, dispatch.latest_time, description, action.notable.param.drilldown_search, action.notable.param.drilldown_earliest_offset, action.notable.param.drilldown_latest_offset
   ```
   *Automatically tells the agent the rule's exact index, sourcetype, EventCodes, lookups, and whether it is a daily batch rule (e.g., 02:00 AM over `-24h`) vs. an hourly/real-time rule.*
3. **Safe Drilldown Execution (Optional / Graceful Fallback):**
   * Substitute `$token$` fields from the notable payload (escaping `\` in Windows usernames).
   * Map `$info_min_time$` / `$info_max_time$` to the notable's time bounds or `dispatch.earliest_time`.
   * **Abort** if any `$token$` remains unresolved.
   * Route the rendered SPL through the global SPL safety gate. If it fails validation or uses unsupported syntax, pass the raw `drilldown_search` text to the agent as a schema hint instead of crashing.
4. **30-Day Rule-Health Summary:**
   ```spl
   index=notable search_name="<search_name>"
   | stats count dc(src_host) as host_count values(alert_destination) as dests values(process_name) as procs earliest(_time) as first_seen latest(_time) as last_seen
   ```
5. **Advisory SOP Context:** If a matching `.md` SOP exists in `.Playbooks`, pass it directly into the prompt as advisory guidance (no manual JSON translation required).

### Stage 2: Autonomous Follow-Up Loop (Max 5 Turns)
* **Model Settings:** `temperature = 0` for deterministic stopping and verdict behavior.
* **Dual-Mode Decision Schema:** Each turn, the agent returns either:
  * `"action": "query"` (with `spl`, `earliest`, `latest`, and `question_answered`), OR
  * `"action": "conclude"` (with the final structured verdict payload).
* **Early Stopping:** If all 4 universal evidence pillars are already answered by Turn-0 bootstrap (or a high-volume fast-path `playbook.json`), the agent must return `"action": "conclude"` immediately on Turn 1 (0 follow-up turns).

---

## 3. Universal 4-Pillar Investigation Framework
Every alert—regardless of rule—must be evaluated against four pillars:
1. **Triggering Evidence:** Recover the raw underlying event(s) within the rule's `dispatch.earliest_time` window.
2. **Actor & Lineage Context:** Identify who/what initiated the activity (parent/child process, command line, user account, and adjacent activity).
   * *Bare-Shell Pivot Rule:* If Sysmon `EventCode=1` shows a bare interactive shell (`powershell.exe` / `pwsh.exe` with no arguments), automatically pivot to `source="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational"` (`EventCode IN (4103, 4104)`, `ScriptBlockText`) in the same window.
3. **Enterprise Prevalence & Attribution:** Determine 30-day spread across hosts and attribute destinations/binaries via approved lookups (`dns_resolution_map_v2.csv`) and `environment_context.md`.
4. **Rule Health:** Assess whether the correlation search is firing repeatedly on benign admin/system workflows.

---

## 4. Global SPL Safety Policy (Pre-Flight Gate)
Every autonomous query must pass deterministic validation before hitting Splunk REST:
* **Hard-blocked:** `index=*`, omitted index, and mutating/side-effect commands (`collect`, `outputlookup`, `outputcsv`, `delete`, `sendemail`, `script`, `run`, `map`).
* **Time Bounds:** Explicit `earliest_time` and `latest_time` passed as REST parameters (strip inline ISO-8601 `earliest=`/`latest=`). Max lookback: `30d`. Always pad `latest_time` by `+5m` (Splunk `latest_time` is exclusive).
* **Row Cap:** Enforce `count=200` / `| head 200` and descending sort (`| sort 0 -_time`) when widening windows.
* **Budget:** Maximum **5** automatic follow-up queries per notable.

---

## 5. Verdict & Output Contract (Strict ES Enums)
* **Benign-Verdict Gate:** Never return `Benign Positive` if the triggering raw event / critical lineage has not been recovered; return `Inconclusive` instead.
* **Safe-Tuning Guardrail:** Never recommend suppressing bare interactive shells (`powershell.exe`, `cmd.exe`), `<no-script-path-extracted>`, or generic OS parents (`runtimebroker.exe`, `explorer.exe`). Only recommend exclusions for recurring, authorized, fixed-path scripts or services.
* **Required Final JSON Fields:**
  * `verdict`: `"True Positive"` | `"Benign Positive"` | `"False Positive"` | `"Inconclusive"`
  * `verdict_summary`: 1–2 sentence executive summary
  * `confidence`: `0.00–1.00`
  * `evidence_summary`: Array of grounded findings with timestamps, host, user, process/GUID, and destination
  * `evidence_gaps`: Array of unanswered questions or missing telemetry
  * `recommended_status`: `"Resolved"` | `"In Progress"` | `"Pending"`
  * `recommended_disposition`: `"True Positive - Suspicious Activity"` | `"Benign Positive - Suspicious But Expected"` | `"False Positive - Incorrect Analytic Logic"` | `"Undetermined"`
  * `closure_note`: Paste-ready Splunk Cloud ES Incident Review closure comment
  * `tuning_recommendation`: Specific safe exclusion or `"None required"`

---

## 6. Automation Boundary (Human-in-the-Loop)
* **Fully Automated:** Read-only notable selection, Turn-0 introspection/drilldown, up to 5 policy-validated follow-up queries, PostgreSQL (`splunk_investigations`) & JSON (`Downloads\SplunkInvestigations`) persistence, and final verdict/closure/tuning drafts.
* **Analyst Approval Required (Hard Stop):** Updating notable status/disposition in Splunk Cloud ES, editing correlation searches, or modifying lookup tables.

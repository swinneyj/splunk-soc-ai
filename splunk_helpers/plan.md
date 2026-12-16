---
project: splunk-investigator
name: Lab Splunk Investigator
created: 2026-12-15
status: planning
workflow_skill: workflow
---

# Lab Splunk Investigator

> **If you (the agent) are reading this plan, activate the `workflow` skill first** (`activate_skill workflow`). This file is a working plan owned by that skill — do not edit the structured fields by hand. Use the skill's update protocol (`fs_edit`, not `fs_write`).

## Context

Extend the existing local Splunk Evidence Investigator for the Lab Cloud environment so it can use the approved Gemini service without sending raw Splunk events or identifiers to Gemini. The investigator will redact usernames, hostnames, IPs, EDIPs, and other sensitive identifiers before model interaction, execute only read-only policy-approved SPL, and restore tokens only into the analyst's local closure note.

The existing implementation already provides a local web app, Splunk REST clients, autonomous bounded investigations, Gateway planning, redaction of some pasted evidence, local persistence, and closure-note generation. This project replaces Gateway in this path with Gemini behind a redaction/policy gateway and hardens the raw-data lifecycle.

## Definition of done

A working Lab Cloud integration exists in the current investigator app: an analyst can start a read-only investigation, the app keeps raw event data and identifiers out of Gemini, Gemini can drive bounded approved SPL queries using redacted evidence, and the app writes a local closure note with identifiers restored. Automated tests demonstrate the redaction, token-vault isolation, query-policy enforcement, provider integration, restoration, cleanup, and failure behavior.

## Constraints / unknowns

- Work in `<project-root>/investigator/`.
- Target Lab Cloud and preserve the existing read-only Splunk boundary; do not change Splunk permissions or write to Splunk.
- Raw pasted data and raw Splunk results may exist only in encrypted local staging for the duration of an investigation, then must be explicitly deleted.
- Gemini is the first provider for this path; Gateway is removed from this autonomous path rather than selected alongside Gemini.
- The model must never receive the token mapping; the mapping is server-side and per investigation.
- Identifiers in scope include usernames, hostnames, IPs, and EDIPs; the redactor must also cover secrets and other configured sensitive fields.
- Restoration is automatic only into the local analyst-only closure note; never into Gemini requests or shared model-visible artifacts.
- Splunk execution remains read-only, bounded, and policy validated.
- **ASSUMED:** The approved Gemini endpoint is reachable from the investigator and its authentication contract can be supplied without embedding secrets (reason: user directed the project to assume the approved endpoint is available).
- **ASSUMED:** The endpoint is approved to receive the redacted investigator payload and returned redacted conclusions (reason: user specified Gemini as the approved GenAI path after redaction).
- **ASSUMED:** A platform-approved encryption/key-management mechanism is available for local staging (reason: raw data may be retained encrypted during an investigation, but no mechanism was specified).
- **ASSUMED:** Explicit deletion can be verified sufficiently for the first implementation using application cleanup plus filesystem/database checks (reason: deletion requirements were requested but retention/forensics policy was not provided).
- TBD: Gemini API URL, model identifier, request/response schema, timeout, retry, and authentication details.
- TBD: Lab Cloud deployment/runtime shape and whether the app remains analyst-local Windows-only.
- TBD: required audit, retention, and security/ATO review controls.
- TBD: whether analysts may inspect/export token mappings (default plan assumption: no).

## Steps

### Step 1 — Baseline current investigator and define the security contract

- **status:** pending
- **depends_on:** []
- **checkpoint:** true
- **success_criteria:** `SECURITY_BOUNDARY.md` exists in the investigator root and contains a reviewed flow map, field-level data classification, threat cases, and executable invariants stating that no raw event, identifier, token mapping, credential, or restored closure content may enter a Gemini request or model-facing log.
- **risk:** Existing opt-in unredacted staging or persistence paths may violate the stricter policy.
- **est_effort:** medium
- **substeps:**
  - [ ] 1.1 Trace current web, autonomous, service, persistence, redaction, Gateway, and closure-note paths.
  - [ ] 1.2 Inventory all raw-data and identifier storage/logging paths, including opt-in local staging.
  - [ ] 1.3 Write the Gemini boundary contract and threat/failure cases.
- **outcome_log:**

### Step 2 — Design and implement the per-investigation redaction/token vault

- **status:** pending
- **depends_on:** [1]
- **checkpoint:** true
- **success_criteria:** Unit tests prove all outbound model payloads contain no configured raw identifiers, token mappings are isolated per investigation and inaccessible to the model, and only the closure restoration API can resolve tokens.
- **risk:** Regex-only detection may miss identifiers in arbitrary Splunk fields or free text.
- **est_effort:** large
- **substeps:**
  - [ ] 2.1 Define canonical sensitive-field and identifier detection rules.
  - [ ] 2.2 Implement deterministic per-investigation tokens and server-side mapping storage.
  - [ ] 2.3 Implement recursive structured/text redaction with collision and repeated-value handling.
  - [ ] 2.4 Add tests for JSON, CSV, SPL, multiline text, nested fields, and adversarial token leakage.

### Step 3 — Enforce encrypted raw staging and guaranteed cleanup

- **status:** pending
- **depends_on:** [1, 2]
- **checkpoint:** true
- **success_criteria:** Raw pasted input and raw Splunk results are encrypted while staged, never written to model-facing persistence, and cleanup runs on success, failure, cancellation, and process restart recovery with tests proving the behavior.
- **risk:** “Encrypted local staging” is undefined until the approved key-management and deletion semantics are known.
- **est_effort:** large
- **substeps:**
  - [ ] 3.1 Select an implementation-compatible approved encryption/key-storage adapter and document its contract.
  - [ ] 3.2 Separate raw staging, redacted evidence, token vault, and closure artifacts.
  - [ ] 3.3 Add lifecycle cleanup, crash recovery markers, and deletion verification.
  - [ ] 3.4 Remove or gate conflicting unredacted retention/export behavior.

### Step 4 — Add a Gemini provider adapter behind the gateway

- **status:** pending
- **depends_on:** [2, 3]
- **checkpoint:** true
- **success_criteria:** A provider adapter sends only gateway-produced redacted requests to the configured approved Gemini endpoint, validates structured responses, never logs credentials or raw data, and has mocked contract tests.
- **risk:** The actual endpoint/authentication/schema may differ from the assumed contract.
- **est_effort:** large
- **substeps:**
  - [ ] 4.1 Define provider-neutral request/response contracts and configuration via environment/secure settings.
  - [ ] 4.2 Implement Gemini authentication, timeout, retry, response-size, and error handling.
  - [ ] 4.3 Validate conclusions and query proposals before they enter the investigator.
  - [ ] 4.4 Add mock-server tests and an endpoint smoke-test mode without exposing secrets.

### Step 5 — Replace Gateway in the autonomous Lab investigation path

- **status:** pending
- **depends_on:** [4]
- **checkpoint:** false
- **success_criteria:** The Lab autonomous path uses Gemini through the gateway, no Gateway call is reachable from that path, and existing read-only SPL budgets, index restrictions, time bounds, and dangerous-command rejection remain enforced.
- **risk:** Provider replacement could accidentally bypass existing SPL policy gates or change investigation semantics.
- **est_effort:** large
- **substeps:**
  - [ ] 5.1 Refactor autonomous planning/conclusion calls to the Gemini gateway.
  - [ ] 5.2 Ensure every model-visible evidence pack and query result is redacted before dispatch.
  - [ ] 5.3 Preserve and test read-only SPL validation, budgets, bounds, and row caps.
  - [ ] 5.4 Remove Gateway configuration/UI/options from this autonomous path.

### Step 6 — Restore identifiers only in the local closure note

- **status:** pending
- **depends_on:** [2, 5]
- **checkpoint:** true
- **success_criteria:** A Gemini conclusion containing valid tokens produces a local closure note with the correct identifiers restored, while invalid/ambiguous/untrusted tokens fail closed and no restored content is sent back to Gemini or persisted in model-facing evidence.
- **risk:** Automatic restoration can create a misleading or unsafe closure note if the model invents tokens or changes token context.
- **est_effort:** medium
- **substeps:**
  - [ ] 6.1 Define strict token syntax, provenance, and restoration rules.
  - [ ] 6.2 Implement closure-only restoration with escaping and audit metadata.
  - [ ] 6.3 Add tests for valid, invented, malformed, duplicated, and cross-investigation tokens.

### Step 7 — Integrate the web UI and analyst-visible lifecycle

- **status:** pending
- **depends_on:** [3, 5, 6]
- **checkpoint:** false
- **success_criteria:** The existing web app can start, monitor, cancel, and complete a Gemini-backed Lab investigation while displaying only permitted redacted evidence during execution and offering the restored local closure note at completion.
- **risk:** Existing Recent Runs and SSE logging may expose raw data or provider details indirectly.
- **est_effort:** medium
- **substeps:**
  - [ ] 7.1 Update submission, job, SSE, and Recent Runs models for the new lifecycle.
  - [ ] 7.2 Remove UI controls that retain/export unredacted data contrary to policy.
  - [ ] 7.3 Add safe status/error messages and closure-note download/view behavior.
  - [ ] 7.4 Add web/API tests for normal, failure, cancellation, and cleanup paths.

### Step 8 — Validate end-to-end and produce deployment/security handoff

- **status:** pending
- **depends_on:** [7]
- **checkpoint:** true
- **success_criteria:** The full test suite and red-team data-boundary tests pass; a repeatable Lab integration smoke test succeeds against approved non-sensitive fixtures; documentation identifies remaining ATO/security gates and operational runbooks.
- **risk:** A local passing test suite may not establish that the real Gemini endpoint, encryption, or Lab network path is approved and reachable.
- **est_effort:** large
- **substeps:**
  - [ ] 8.1 Run existing and new unit/integration/security tests.
  - [ ] 8.2 Execute an endpoint-authenticated smoke test using synthetic identifiers only.
  - [ ] 8.3 Verify filesystem/database/log scans contain no raw outbound payloads or token mappings in model-facing artifacts.
  - [ ] 8.4 Update README, architecture/policy, configuration, and security/ATO handoff documentation.
- **outcome_log:**

## Decision log

| Date | Decision | Rationale |
|---|---|---|
| 2026-12-15 | Gemini-first provider for the Lab autonomous path; Gateway removed from that path. | Gemini reasoning is preferred, while Gateway is not acceptable for the raw-data boundary. |
| 2026-12-15 | Raw data may be encrypted in local staging during an investigation and must be explicitly deleted afterward. | Supports investigation execution without permitting raw data to reach Gemini. |
| 2026-12-15 | Per-investigation server-side token vault; model never receives mapping. | Enables local closure restoration without exposing identifiers to the model. |
| 2026-12-15 | Automatic restoration is limited to the local closure note. | Keeps restored identifiers out of Gemini and model-facing artifacts. |

## Open questions

- What are the approved Gemini endpoint URL, model name, authentication method, and exact API contract?
- What approved encryption/key-management mechanism is available in the Lab runtime?
- What are the required audit, retention, deletion-verification, and ATO/security-review controls?
- Is the runtime analyst-local Windows, a managed server, or another deployment target?
- May analysts inspect or export token mappings? (Default: no.)

## Closeout

> Populated at Phase F. Final summary of what was built, what was deferred, what to revisit next.

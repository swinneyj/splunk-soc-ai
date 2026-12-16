# Lab Splunk Investigator

**Slug:** `splunk-investigator`
**Created:** 2026-12-15
**Owner:**

## What this project is

Extend the existing Lab Splunk Investigator so it can use Gemini for autonomous, read-only investigation without sending raw Splunk events, pasted evidence, or identifying values to the model. The investigator will redact sensitive values at the boundary, execute only policy-approved Splunk searches, keep raw material in encrypted local staging only for the investigation lifetime, and automatically restore identifiers only into the local closure note.

## Why we're doing it

The existing investigator has a useful local Splunk workflow and Gateway integration, but the desired reasoning experience is Gemini. The project creates a safer Gemini-first path that preserves the analyst workflow while reducing data-leakage risk.

## Audience / stakeholders

- Analysts using the Lab Splunk Investigator
- The project owner and security/ATO reviewers

## What "done" looks like

A tested working integration against the existing Lab Splunk environment and the approved Gemini endpoint. An analyst can start a read-only investigation, have the system redact pasted and retrieved data before Gemini receives it, allow Gemini to drive bounded read-only SPL queries, and receive a locally generated closure note with identifiers restored. Tests demonstrate that raw identifiers and raw event content are not included in Gemini requests, Splunk remains unchanged, and temporary raw staging is explicitly deleted at investigation completion.

## What's NOT in this project

- Changing Splunk permissions, correlation searches, lookups, notable status, or disposition
- Automatic containment, remediation, or other response actions
- Sending raw event data or raw identifiers to Gemini
- Replacing analyst judgment for operational response or security/ATO approval
- Preserving or exposing the token vault to Gemini or to ordinary analyst-facing output

## Related artifacts

- `plan.md` — the working plan owned by the `workflow` skill
- `README.md` — current investigator usage and policy documentation
- `ARCHITECTURE_AND_POLICY.md` — current autonomous investigation boundary
- `autonomous_investigator.py`, `investigation_service.py`, `web_app.py` — current implementation
- `tests/` — current regression suite

---

> This file is hand-editable. Update it when the project's framing shifts.
> The plan.md is the working state; this file is the story.

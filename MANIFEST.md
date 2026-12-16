# Lab Splunk Investigator — Gemini handoff

This archive contains the source and documentation needed to implement the Gemini-first redaction gateway described in `splunk_helpers/plan.md`.

## Included

- `investigator/` — current Python investigator, local web app, policy, profiles, prompt, tests, and setup documentation.
- `splunk_helpers/` — project framing and implementation plan.
- `splunk_helpers/Invoke-CloudEsSplunkRest.ps1` — Cloud ES REST bridge referenced by `investigator/config/cloud-es.json`.
- `splunk_helpers/Invoke-SplunkWebRestSearch.ps1` — Lab REST bridge referenced by `investigator/config/lab.json`.

## Deliberately excluded

- Credentials, API keys, CAC material, cookies, tokens, DPAPI credential files, and environment-specific authentication state.
- SQLite databases, generated reports, local playbooks, temporary staging, caches, logs, Python bytecode, and `<project-root>` artifacts.

## Important implementation boundary

Keep Splunk read-only. Raw pasted data and raw Splunk results must not be sent to Gemini. Use per-investigation server-side token mappings; never expose the mapping to the model. Restore identifiers only into the local closure note, then explicitly delete encrypted raw staging at investigation completion or failure.

# Gemini security boundary

Status: executable contract for the Lab Splunk Investigator Gemini path.

## Flow

```
Splunk notable / analyst paste
        │  raw events (local only)
        ▼
Encrypted staging (Fernet) + per-investigation token vault
        │  redacted JSON only
        ▼
Gemini (or offline mock provider)
        │  tokenized SPL / tokenized conclusion
        ▼
Query policy gate (read-only SPL, allowlisted indexes)
        │
        ├─ local restore into SPL ──► Splunk REST (read-only)
        └─ local restore into closure note ──► analyst workstation only
        │
        ▼
Investigation close: wipe staging directory, Fernet key, and vault
```

## Field classification

| Class | Examples | Gemini | Local Splunk SPL | Analyst closure note |
|---|---|---|---|---|
| Identifiers | username, hostname, IP, EDIPI, email, MAC | token only | restored | restored |
| Secrets | passwords, API keys, bearer tokens, PEM | token only | never | never |
| Token map | `[USER_1] → user.test` | never | never | never |
| Raw events | notable `_raw`, result rows | never | local staging only | never |
| Redacted planner JSON | playbook + tokenized evidence | yes | n/a | n/a |

## Invariants

1. No raw event, identifier, credential, token mapping, or restored closure content may enter a Gemini request or model-facing log.
2. The token vault is process-local and per investigation. It is never serialized to disk except as opaque tokens in redacted payloads.
3. Restoration is automatic only into (a) the local Splunk query that will actually run and (b) the analyst-only closure note.
4. Gemini-proposed SPL is executed only after the local policy gate. `index=*`, write commands, and non-allowlisted indexes are rejected.
5. Raw staging is encrypted at rest and deleted when the investigation closes. Close failure is a hard error.
6. Gateway is not used on this autonomous path.

## Threat cases

| Case | Handling |
|---|---|
| Model asks for the real username | Redacted evidence contains only tokens; gateway refuses any payload that still contains vault values |
| Model returns `index=* ` or `\| delete` | `PolicyViolation`; search is not executed |
| Staging left behind after a crash | Next session uses a new investigation id; `EncryptedStaging.assert_wiped()` is used in tests |
| API key leakage into reports | Gemini key is sent only as an HTTP auth header (`Authorization: Bearer` for genai-gateway.example.invalid, `x-goog-api-key` for Google generateContent); never written to reports, SQLite, traces, or the JSON body |
| Analyst exports token map | Not implemented; `mapping_for_audit()` returns token→kind only |

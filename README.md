# Lab Splunk Investigator — Gemini path

Read-only Splunk evidence investigator for Lab Cloud. Gateway is removed from the autonomous path. Gemini (or an offline mock) only ever sees redacted tokens.

**Test this package without Splunk and without an API key:**

```text
cd investigator
python run_gemini_demo.py
python -m unittest discover -s tests -v
python web_app.py --host 127.0.0.1 --port 8765 --environment lab
```

See `HOW_TO_TEST.md` and `SECURITY_BOUNDARY.md`.

## Layout

| Path | Purpose |
|---|---|
| `investigator/` | Runnable app (web UI, autonomous engine, Gemini gateway) |
| `investigator/llm/` | Redaction, token vault, query policy, encrypted staging, Gemini/mock providers |
| `investigator/playbooks-lab/` | Lab starter contracts |
| `investigator/run_gemini_demo.py` | Offline end-to-end demo |
| `splunk_helpers/` | Approved Splunk REST helpers |
| `reports/` | Demo HTML/JSON output after you run the demo |

## Security contract (short)

- Raw notables and result rows are Fernet-encrypted in a per-investigation staging directory.
- Usernames, hosts, IPs, EDIPs, emails, MACs, and secrets are replaced with `[USER_1]`-style tokens before Gemini.
- The token map never goes to the model.
- Identifiers are restored only into the local Splunk query and the analyst closure note.
- Staging and the vault are wiped when the investigation closes.

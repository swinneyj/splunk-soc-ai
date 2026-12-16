# How to test the Gemini investigator

You do **not** need Splunk, CAC, or a Gemini API key for the offline path.

## 1. Unpack (Windows PowerShell)

`Expand-Archive` creates a folder named after the zip file. Use `-DestinationPath` so the layout is predictable:

```powershell
cd $HOME\Downloads
Expand-Archive .\splunk-investigator.zip -DestinationPath .\splunk-investigator -Force
cd .\splunk-investigator\investigator
```

If you already expanded `splunk-investigator-gemini.zip` without `-DestinationPath`, the files are one folder deeper:

```powershell
cd $HOME\Downloads\splunk-investigator-gemini\splunk-investigator\investigator
```

Find the demo no matter where it landed:

```powershell
Get-ChildItem $HOME\Downloads -Recurse -Filter run_gemini_demo.py | Select-Object FullName
```

Python 3.11+ and `cryptography` are required (`pip install cryptography` if needed). Everything else is the standard library.

Easiest: double-click `START.bat` in the extracted folder.

## 2. Offline demo (recommended first run)

```powershell
python run_gemini_demo.py
```

This runs a canned Access-Inactive-Account notable through the real gateway:

- encrypts raw events locally
- redacts usernames, hosts, IPs, EDIPs, emails, secrets
- calls the **mock** Gemini provider (no network)
- policy-checks SPL
- restores identifiers only into the local closure note
- wipes staging

Reports are written to `..\reports\gemini-demo-report.html` and `..\reports\gemini-demo-report.json`.

All printed invariants should be `PASS`.

## 3. Unit tests

```powershell
python -m unittest discover -s tests -v
```

Gemini-specific tests live in `tests/test_gemini_gateway.py`.

## 4. Local web UI (still offline)

```powershell
python web_app.py --host 127.0.0.1 --port 8765 --environment lab
```

Open http://127.0.0.1:8765 and click **Simulate Live Stream**. The model dropdown includes `mock` and Gemini models.

## 5. Live Gemini via genai-gateway.example.invalid (approved Enterprise chat completions)

The investigator auto-detects OpenAI-style `/v1/chat/completions` (Enterprise GenAI Gateway) vs Google `generateContent`. For the approved endpoint, stop the web app (`Ctrl+C`) and set these **in the same PowerShell window**:

```powershell
$env:GEMINI_API_KEY          = Read-Host 'Gemini API key'
$env:GEMINI_ENDPOINT_URL     = 'https://genai-gateway.example.invalid/v1/chat/completions'
$env:GEMINI_MODEL            = 'gemini-2.5-flash'
$env:GEMINI_API_STYLE        = 'openai'
$env:GEMINI_AUTH_MODE        = 'bearer'
$env:GEMINI_TIMEOUT_SECONDS  = '60'
$env:INVESTIGATOR_LLM_PROVIDER = 'gemini'

python web_app.py --host 127.0.0.1 --port 8765 --environment lab
```

In the UI: refresh, pick **`gemini-2.5-flash`** (not `mock`), paste evidence or load a notable, **Stage & Run Live**.

If the gateway returns HTTP 401, retry with:

```powershell
$env:GEMINI_AUTH_MODE = 'x-api-key'
```

CLI equivalent:

```powershell
python autonomous_investigator.py --model gemini-2.5-flash --environment lab --live --paste "paste one event" --earliest -1h --latest now
```

`run_gemini_demo.py` always uses the mock provider so the demo stays deterministic.

## 6. What “good” looks like

- Gemini request JSON contains `[USER_1]` / `[HOST_1]` / `[IP_1]`, never the raw values
- Analyst closure note contains the real username/host
- `reports/staging-tmp/` does not exist after the demo exits
- `outputlookup`, `delete`, and `index=*` never execute

#!/usr/bin/env python3
"""Offline Gemini-gateway investigation you can run without Splunk or an API key."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import investigation_service as service
from llm.gateway import InvestigationSession
from llm.mock import MockGeminiProvider
from llm.query_policy import PolicyViolation, validate_spl

PLAYBOOK = HERE / "playbooks-lab" / "Generated - access-inactive-account-usage-rule" / "playbook.json"
FIXTURES = HERE / "demo" / "fixtures.json"


class FakeSplunk:
    def __init__(self, rows: list[dict]) -> None:
        self.rows = rows
        self.searches: list[str] = []

    def search(self, name: str, spl: str, earliest: str, latest: str, max_rows: int = 200):
        from splunk_investigator import SearchResult
        self.searches.append(spl)
        return SearchResult(name, spl, earliest, latest, list(self.rows)[:max_rows])


def run_demo(staging_root: Path | None = None) -> dict:
    fixtures = json.loads(FIXTURES.read_text(encoding="utf-8"))
    notable = fixtures["notable"]
    playbook = service.load_playbook(PLAYBOOK)
    provider = MockGeminiProvider()
    session = InvestigationSession(provider=provider, staging_root=staging_root)
    steps: list[dict] = []

    redacted_notable = session.ingest("notable", notable)
    session.ingest("secret_sample", {"note": fixtures["secret_sample"]})
    steps.append({
        "title": "1. Ingest raw notable into encrypted staging",
        "detail": "Raw identifiers stay in Fernet-encrypted local staging. Gemini never sees this object.",
        "raw_excerpt": {
            "user": notable["user"], "src_host": notable["src_host"],
            "dest": notable["dest"], "edipi": notable["edipi"], "email": notable["email"],
        },
        "redacted_excerpt": {
            "user": redacted_notable["user"], "src_host": redacted_notable["src_host"],
            "dest": redacted_notable["dest"], "edipi": redacted_notable["edipi"],
            "email": redacted_notable["email"],
        },
        "token_kinds": session.vault.mapping_for_audit(),
    })

    investigation = {
        "workflow": playbook.playbook_id,
        "host": notable["src_host"],
        "alert_user": notable["user"],
        "destination_ip": notable["dest"],
        "alert_timestamp": notable["_time"],
        "notable": notable,
        "ad_hoc_secret": fixtures["secret_sample"],
    }
    timeline: list[dict] = [{
        "turn_number": 0, "state": "executed",
        "proposal": {
            "rationale": "Turn-0 notable bootstrap",
            "spl": 'index=notable search_name="Access - Inactive Account Usage - Rule"',
            "earliest": "-30d", "latest": "now",
        },
        "results": [notable],
    }]

    leak_caught = False
    try:
        session._assert_model_safe(json.dumps(investigation))
    except PolicyViolation:
        leak_caught = True
    steps.append({
        "title": "2. Gateway refuses raw identifiers",
        "detail": "Unredacted investigation JSON is rejected before any model call.",
        "raw_payload_blocked": leak_caught,
    })

    query = session.request_decision(investigation, timeline, playbook, budget_exhausted=False)
    gemini_user = query.redacted_request["user"] if query.redacted_request else ""
    steps.append({
        "title": "3. Gemini (mock) proposes one bounded query",
        "detail": "The model only received redacted tokens. SPL tokens are restored locally before Splunk.",
        "provider": query.provider, "action": query.action,
        "spl_sent_to_splunk": query.spl,
        "redacted_response": query.redacted_response,
        "model_saw_raw_user": notable["user"] in gemini_user,
        "model_saw_raw_ip": notable["dest"] in gemini_user,
        "model_saw_edipi": notable["edipi"] in gemini_user,
        "model_saw_secret": "SuperSecret" in gemini_user,
    })

    fake = FakeSplunk(fixtures["windows_rows"])
    result = fake.search("auto-turn-1", query.spl, query.earliest, query.latest, query.max_rows)
    timeline.append({
        "turn_number": 1, "state": "executed",
        "proposal": {
            "rationale": query.rationale, "spl": query.spl,
            "earliest": query.earliest, "latest": query.latest,
        },
        "results": result.rows,
    })
    steps.append({
        "title": "4. Local Splunk execution (mocked)",
        "detail": "Read-only policy already validated the SPL. Identifiers restored only for the local REST call.",
        "result_count": len(result.rows),
        "sample_row": result.rows[0] if result.rows else {},
    })

    write_blocked = False
    try:
        validate_spl(
            "index=Windows | outputlookup attackers.csv",
            allowed_indexes=playbook.allowed_indexes,
            allowed_lookups=playbook.allowed_lookups,
        )
    except PolicyViolation as exc:
        write_blocked = str(exc)
    steps.append({
        "title": "5. Policy gate blocks write commands",
        "detail": "Even if Gemini hallucinated outputlookup/delete/index=*, the local gate refuses execution.",
        "blocked": write_blocked,
    })

    conclusion_decision = session.request_decision(investigation, timeline, playbook, budget_exhausted=True)
    conclusion = conclusion_decision.conclusion or {}
    redacted_closure = (conclusion_decision.redacted_response or {}).get("conclusion", {}).get("closure_note", "")
    restored_closure = conclusion.get("closure_note", "")
    steps.append({
        "title": "6. Restore identifiers into the local closure note only",
        "detail": "Gemini's closure text still contains tokens. The analyst-only note is restored locally.",
        "gemini_closure_note": redacted_closure,
        "analyst_closure_note": restored_closure,
        "verdict": conclusion.get("verdict"),
        "confidence": conclusion.get("confidence"),
        "recommended_disposition": conclusion.get("recommended_disposition"),
    })

    staging_before = session.staging.exists()
    session.close()
    steps.append({
        "title": "7. Wipe encrypted staging and the token vault",
        "detail": "Raw events, the Fernet key, and the identifier map are deleted when the investigation closes.",
        "staging_existed_during_investigation": staging_before,
        "staging_exists_after_close": session.staging.exists(),
        "vault_closed": session.vault._closed,
    })

    invariants = {
        "model_never_saw_username": not steps[2]["model_saw_raw_user"],
        "model_never_saw_ip": not steps[2]["model_saw_raw_ip"],
        "model_never_saw_edipi": not steps[2]["model_saw_edipi"],
        "model_never_saw_secret": not steps[2]["model_saw_secret"],
        "raw_payload_blocked": leak_caught,
        "write_command_blocked": bool(write_blocked),
        "closure_restored_username": notable["user"] in restored_closure,
        "gemini_closure_still_tokenized": notable["user"] not in redacted_closure,
        "staging_wiped": not session.staging.exists(),
        "spl_restored_for_local_search": notable["user"] in query.spl or notable["src_host"] in query.spl,
    }
    return {
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "mode": "offline_mock_gemini",
        "playbook_id": playbook.playbook_id,
        "investigation_id": session.investigation_id,
        "provider_calls": len(provider.calls),
        "invariants": invariants,
        "all_invariants_passed": all(invariants.values()),
        "steps": steps,
        "conclusion": conclusion,
    }


def render_html(report: dict) -> str:
    inv = report["invariants"]
    chips = "".join(
        f'<span class="chip {"ok" if ok else "bad"}">{"PASS" if ok else "FAIL"} · {name.replace("_", " ")}</span>'
        for name, ok in inv.items()
    )
    step_html = []
    for step in report["steps"]:
        body = {k: v for k, v in step.items() if k not in {"title", "detail"}}
        step_html.append(
            f'<article class="step"><h3>{step["title"]}</h3><p>{step["detail"]}</p>'
            f'<pre>{json.dumps(body, indent=2, default=str)}</pre></article>'
        )
    status = "ALL INVARIANTS PASSED" if report["all_invariants_passed"] else "INVARIANT FAILURE"
    status_class = "banner ok" if report["all_invariants_passed"] else "banner bad"
    conclusion = report.get("conclusion") or {}
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lab Gemini Investigator — Offline Demo</title>
<style>
:root {{ --bg:#0b1220; --panel:#121b2c; --ink:#e8eef9; --muted:#93a0b8; --line:#243044; --ok:#3ee0a0; --bad:#ff6b7a; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:"Segoe UI",system-ui,sans-serif; background:radial-gradient(1200px 600px at 10% -10%, #1a2744 0%, var(--bg) 55%); color:var(--ink); }}
header, main, footer {{ max-width:1100px; margin:0 auto; padding:24px 28px; }}
h1 {{ margin:8px 0; }}
.sub, p {{ color:var(--muted); line-height:1.5; }}
.banner {{ display:inline-block; padding:8px 14px; border-radius:999px; font-weight:700; font-size:13px; letter-spacing:.04em; }}
.banner.ok {{ background:#123d30; color:var(--ok); border:1px solid #1f6b52; }}
.banner.bad {{ background:#3d1218; color:var(--bad); border:1px solid #7a2430; }}
.grid {{ display:grid; grid-template-columns:1.1fr .9fr; gap:16px; }}
.card, .step {{ background:rgba(18,27,44,.92); border:1px solid var(--line); border-radius:16px; padding:16px 18px; margin:14px 0; }}
.chips {{ display:flex; flex-wrap:wrap; gap:8px; margin-top:12px; }}
.chip {{ font-size:12px; padding:6px 10px; border-radius:999px; border:1px solid var(--line); background:#0e1624; }}
.chip.ok {{ color:var(--ok); border-color:#1f6b52; }}
.chip.bad {{ color:var(--bad); border-color:#7a2430; }}
.kv {{ display:grid; grid-template-columns:160px 1fr; gap:6px 12px; font-size:14px; }}
.k {{ color:var(--muted); }}
pre {{ background:#0a101a; color:#d6e2ff; padding:12px; border-radius:10px; overflow:auto; font-size:12px; line-height:1.45; }}
footer {{ color:var(--muted); font-size:12px; }}
@media (max-width:900px) {{ .grid {{ grid-template-columns:1fr; }} }}
</style></head>
<body>
<header>
  <p class="{status_class}">{status}</p>
  <h1>Lab Splunk Investigator — Gemini gateway demo</h1>
  <p class="sub">Offline mock of the approved Gemini path. Raw Splunk identifiers never enter the model payload.
  After download run <code>python run_gemini_demo.py</code>. Set <code>GEMINI_API_KEY</code> only when the approved endpoint is in use.</p>
</header>
<main>
  <div class="grid">
    <section class="card">
      <h2>Investigation</h2>
      <div class="kv">
        <div class="k">Generated</div><div>{report["generated_at"]}</div>
        <div class="k">Playbook</div><div>{report["playbook_id"]}</div>
        <div class="k">Provider calls</div><div>{report["provider_calls"]} mock Gemini round-trips</div>
        <div class="k">Verdict</div><div>{conclusion.get("verdict", "-")}</div>
        <div class="k">Disposition</div><div>{conclusion.get("recommended_disposition", "-")}</div>
      </div>
      <div class="chips">{chips}</div>
    </section>
    <section class="card">
      <h2>Analyst closure note</h2>
      <p>Identifiers restored locally after Gemini returned tokenized text.</p>
      <pre>{conclusion.get("closure_note", "")}</pre>
    </section>
  </div>
  {''.join(step_html)}
</main>
<footer>Unclassified demonstration. No live Splunk connection and no Gemini API key were required.</footer>
</body></html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the offline Gemini investigator demo.")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()
    out = args.out or (HERE.parent / "reports")
    out.mkdir(parents=True, exist_ok=True)
    report = run_demo(staging_root=out / "staging-tmp")
    json_path = out / "gemini-demo-report.json"
    html_path = out / "gemini-demo-report.html"
    json_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    html_path.write_text(render_html(report), encoding="utf-8")
    print("Lab Gemini investigator — offline demo")
    print(f"Invariants passed: {report['all_invariants_passed']}")
    for name, ok in report["invariants"].items():
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    print(f"JSON: {json_path}")
    print(f"HTML: {html_path}")
    if report.get("conclusion"):
        print("\nClosure note:\n" + report["conclusion"].get("closure_note", ""))
    return 0 if report["all_invariants_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

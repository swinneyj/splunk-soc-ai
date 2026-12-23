from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import splunk_investigator as runner
from llm.gateway import InvestigationSession
import web_app


class _FakePlaybook:
    name = "Test Rule"
    allowed_indexes = ("linux",)
    allowed_lookups = ()
    max_rows_per_query = 100


class _FakeSplunkClient:
    def __init__(self, row: dict) -> None:
        self.row = dict(row)
        self.assign_calls: list[dict] = []
        self.update_calls: list[dict] = []

    def search(self, name: str, spl: str, earliest: str, latest: str):
        return runner.SearchResult(name, spl, earliest, latest, [self.row])

    def list_assignable_users(self):
        return runner._fetch_assignable_users_via_spl(self)

    def get_saved_search(self, search_name: str, app: str = "", owner: str = ""):
        return runner._fetch_saved_search_via_spl(self, search_name, app=app, owner=owner)

    def assign_notable(self, event_id: str, owner: str, status: str | None = None, comment: str = ""):
        return self.update_notable(event_id, owner=owner, status=status, comment=comment)

    def update_notable(
        self,
        event_id: str,
        *,
        owner: str | None = None,
        status: str | None = None,
        urgency: str | None = None,
        disposition: str | None = None,
        comment: str | None = None,
    ):
        form = runner._build_notable_update_form(
            event_id,
            owner=owner,
            status=status,
            urgency=urgency,
            disposition=disposition,
            comment=comment,
        )
        self.assign_calls.append(form)
        return {"success": True, "message": "1 event updated"}

    def update_saved_search(self, search_name: str, owner: str, app: str, updates: dict[str, str]):
        cleaned = runner._validate_saved_search_updates(updates)
        self.update_calls.append({"search_name": search_name, "owner": owner, "app": app, "updates": cleaned})
        return {"entry": [{"name": search_name}]}


class TestTuningAndRuleEditor(unittest.TestCase):
    def test_tuning_recommendation_restored_locally_not_in_wire_payload(self):
        class _StaticProvider:
            name = "static-test"
            config = type("Cfg", (), {"model": "test-model"})()

            def complete_json(self, system_prompt: str, user_prompt: str, **kwargs):
                # Find the redacted tokens that the gateway actually sent to the model.
                import re
                host_tok = re.search(r"\[HOST_\d+\]", user_prompt).group(0)
                user_tok = re.search(r"\[USER_\d+\]", user_prompt).group(0)
                return {
                    "action": "conclude",
                    "conclusion": {
                        "verdict": "Benign Positive",
                        "verdict_summary": "Authorized admin.",
                        "confidence": 0.9,
                        "evidence_summary": [],
                        "evidence_gaps": [],
                        "recommended_status": "Resolved",
                        "recommended_disposition": "Benign Positive - Suspicious But Expected",
                        "closure_note": f"Authorized {user_tok} on {host_tok}.",
                        "tuning_recommendation": f'Exclude host="{host_tok}" AND user="{user_tok}" if routine.',
                    },
                }

        session = InvestigationSession(provider=_StaticProvider())
        try:
            decision = session.request_decision(
                {"host": "sat-app-01.corp.example", "user": "alice.admin"},
                [],
                _FakePlaybook(),
                budget_exhausted=True,
            )
            self.assertIn("sat-app-01.corp.example", decision.conclusion["closure_note"])
            self.assertIn("alice.admin", decision.conclusion["closure_note"])
            self.assertIn("sat-app-01.corp.example", decision.conclusion["tuning_recommendation"])
            self.assertIn("alice.admin", decision.conclusion["tuning_recommendation"])
            # Wire response must remain redacted.
            wire_tuning = decision.redacted_response["conclusion"]["tuning_recommendation"]
            self.assertNotIn("sat-app-01.corp.example", wire_tuning)
            self.assertNotIn("alice.admin", wire_tuning)
            self.assertIn("[HOST_", wire_tuning)
            self.assertIn("[USER_", wire_tuning)
        finally:
            session.close()

    def test_saved_search_helpers_and_validation(self):
        with self.assertRaises(ValueError):
            runner._build_notable_update_form("", "analyst1")
        with self.assertRaises(ValueError):
            runner._build_notable_update_form("evt-1", "")
        form = runner._build_notable_update_form("evt-1", "analyst1", status="2", comment="Taking ownership")
        self.assertEqual(form["ruleUIDs"], "evt-1")
        self.assertEqual(form["newOwner"], "analyst1")
        self.assertEqual(form["status"], "2")

        close_form = runner._build_notable_update_form(
            "evt-2",
            owner="analyst1",
            status="Resolved",
            urgency="High",
            disposition="Benign Positive - Suspicious But Expected",
            comment="Confirmed maintenance.",
        )
        self.assertEqual(close_form["status"], "4")
        self.assertEqual(close_form["urgency"], "high")
        self.assertEqual(close_form["disposition"], "disposition:2")
        self.assertEqual(close_form["comment"], "Confirmed maintenance.")

        with self.assertRaises(ValueError):
            runner._build_notable_update_form("evt-2")
        with self.assertRaises(ValueError):
            runner._build_notable_update_form("evt-2", urgency="bogus")
        with self.assertRaises(ValueError):
            runner._build_notable_update_form("evt-2", disposition="Not A Disposition")

        with self.assertRaises(ValueError):
            runner._validate_saved_search_updates({"disabled": "1"})
        with self.assertRaises(ValueError):
            runner._validate_saved_search_updates({"search": "   "})
        cleaned = runner._validate_saved_search_updates({"search": "index=linux sudo"})
        self.assertEqual(cleaned, {"search": "index=linux sudo"})

        local = runner.LocalSplunkClient()
        with self.assertRaises(runner.SearchError):
            local.assign_notable("evt-1", "alice")
        with self.assertRaises(runner.SearchError):
            local.update_saved_search("Rule", "nobody", "SplunkEnterpriseSecuritySuite", {"search": "index=linux"})

    def test_web_app_assign_notable_and_guarded_rule_update_with_audit(self):
        fake_client = _FakeSplunkClient({
            "title": "Linux Sudo Access",
            "eai:acl.app": "SplunkEnterpriseSecuritySuite",
            "eai:acl.owner": "nobody",
            "search": 'index=linux "su" | stats count by host user',
            "action.notable.param.drilldown_search": "",
            "action.notable.param.drilldown_searches": json.dumps([
                {"name": "Raw events", "search": 'index=linux host="$host$"'}
            ]),
            "updated": "2026-12-20T00:00:00Z",
        })
        with tempfile.TemporaryDirectory() as tmp:
            app = web_app.InvestigationWebApp(Path(tmp), environment="lab")
            try:
                with mock.patch.object(web_app.investigator.runner, "splunk_connected", return_value=True), \
                     mock.patch.object(web_app.investigator.runner, "create_splunk_client", return_value=fake_client):
                    # 1. Assign notable
                    res = app.assign_notable("evt-99", "jdoe", status="2", comment="Investigating")
                    self.assertTrue(res["ok"])
                    self.assertEqual(fake_client.assign_calls[0]["newOwner"], "jdoe")

                    # 1b. Close out notable with full ES fields
                    closed = app.update_notable(
                        "evt-99",
                        owner="jdoe",
                        status="5",
                        urgency="medium",
                        disposition="disposition:2",
                        comment="Edited closure note.",
                    )
                    self.assertTrue(closed["ok"])
                    self.assertEqual(fake_client.assign_calls[1]["status"], "5")
                    self.assertEqual(fake_client.assign_calls[1]["disposition"], "disposition:2")
                    self.assertEqual(fake_client.assign_calls[1]["comment"], "Edited closure note.")

                    # 2. Preview diff (plural drilldown preserved!)
                    proposed_search = 'index=linux "su" NOT (host="sat-01" AND _raw="*alice*") | stats count by host user'
                    proposed_dd = 'index=linux host="$host$" sourcetype=linux_secure'
                    diff = app.preview_rule_diff(
                        "Linux Sudo Access",
                        proposed_search=proposed_search,
                        proposed_drilldown=proposed_dd,
                    )
                    self.assertTrue(diff["has_changes"])
                    self.assertEqual(diff["drilldown_mode"], "plural")
                    self.assertIn("action.notable.param.drilldown_searches", diff["updates"])
                    updated_plural = json.loads(diff["updates"]["action.notable.param.drilldown_searches"])
                    self.assertEqual(updated_plural[0]["search"], proposed_dd)

                    # 3. Guardrail: unapproved update MUST fail
                    with self.assertRaises(ValueError):
                        app.apply_rule_update(
                            "Linux Sudo Access",
                            proposed_search=proposed_search,
                            proposed_drilldown=proposed_dd,
                            approved=False,
                        )
                    self.assertEqual(len(fake_client.update_calls), 0)

                    # 4. Approved update succeeds and records audit rows
                    upd = app.apply_rule_update(
                        "Linux Sudo Access",
                        proposed_search=proposed_search,
                        proposed_drilldown=proposed_dd,
                        approved=True,
                    )
                    self.assertTrue(upd["ok"])
                    self.assertEqual(len(fake_client.update_calls), 1)

                with sqlite3.connect(app._history_db) as conn:
                    rows = conn.execute("SELECT action, target, status FROM splunk_write_audit ORDER BY created_at").fetchall()
                self.assertEqual(len(rows), 3)
                actions = {r[0] for r in rows}
                self.assertEqual(actions, {"assign_notable", "update_notable", "update_saved_search"})
            finally:
                app.cleanup()

    def test_saved_search_owner_filter_fallback(self):
        calls: list[str] = []

        class _StrictOwnerClient:
            def search(self, name: str, spl: str, earliest: str, latest: str):
                calls.append(spl)
                if 'eai:acl.owner="dalton lewis"' in spl:
                    return runner.SearchResult(name, spl, earliest, latest, [])
                return runner.SearchResult(name, spl, earliest, latest, [{
                    "title": "Threat - Interactive Logon",
                    "eai:acl.app": "SplunkEnterpriseSecuritySuite",
                    "eai:acl.owner": "dalton lewis",
                    "search": "index=nix sudo",
                }])

        found = runner._fetch_saved_search_via_spl(
            _StrictOwnerClient(),
            "Threat - Interactive Logon",
            app="SplunkEnterpriseSecuritySuite",
            owner="dalton lewis",
        )
        self.assertEqual(found["title"], "Threat - Interactive Logon")
        self.assertGreaterEqual(len(calls), 2)

    def test_suggest_rule_tune_heuristic_and_redacted_llm(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = web_app.InvestigationWebApp(Path(tmp), environment="lab")
            try:
                no_tune = app.suggest_rule_tune(
                    search_name="Test Rule",
                    current_search="index=nix sudo",
                    current_drilldown="index=nix host=$host$",
                    tuning_recommendation="None required given low rule volume.",
                )
                self.assertEqual(no_tune["target"], "none")
                self.assertEqual(no_tune["proposed_search"], "")
                self.assertEqual(no_tune["proposed_drilldown"], "")

                captured_prompts: list[str] = []

                class _FakeTuneProvider:
                    def complete_json(self, system_prompt: str, user_prompt: str):
                        captured_prompts.append(user_prompt)
                        import re
                        host_tok = re.search(r"\[HOST_\d+\]", user_prompt).group(0)
                        user_tok = re.search(r"\[USER_\d+\]", user_prompt).group(0)
                        return {
                            "target": "correlation",
                            "rationale": f"Exclude routine admin {user_tok} on {host_tok}.",
                            "proposed_search": f'index=nix sudo NOT (host="{host_tok}" AND user="{user_tok}")',
                            "proposed_drilldown": "",
                        }

                tuned = app.suggest_rule_tune(
                    search_name="Test Rule",
                    current_search='index=nix sudo host="sat-01.corp.internal" user="alice.admin"',
                    current_drilldown="index=nix host=$host$",
                    tuning_recommendation="Add scoped exclusion for alice.admin on sat-01.corp.internal.",
                    provider=_FakeTuneProvider(),
                )
                self.assertEqual(tuned["target"], "correlation")
                self.assertIn("sat-01.corp.internal", tuned["proposed_search"])
                self.assertIn("alice.admin", tuned["proposed_search"])
                self.assertEqual(tuned["proposed_drilldown"], "")
                # Verify raw identifiers never hit the LLM prompt
                self.assertNotIn("sat-01.corp.internal", captured_prompts[0])
                self.assertNotIn("alice.admin", captured_prompts[0])

                # Deterministic drill-down extraction fallback when LLM misses secondary improvement
                class _MissDrilldownProvider:
                    def complete_json(self, system_prompt: str, user_prompt: str):
                        return {"target": "none", "rationale": "No tuning suggested.", "proposed_search": "", "proposed_drilldown": ""}

                dd_tuned = app.suggest_rule_tune(
                    search_name="Endpoint - Linux CI/CD Runner Memory Dumping - Rule",
                    current_search='index=nix sourcetype="linux_audit" type="EXECVE"',
                    current_drilldown='index=nix sourcetype="linux_audit" "$audit_id$"',
                    tuning_recommendation=(
                        'The primary SPL fix is already present. As a secondary improvement, '
                        'scope the drill-down search to `index=nix sourcetype="linux_audit" (host="$dest$" OR node="$dest$") "$audit_id$"` '
                        'so numeric audit IDs do not collide.'
                    ),
                    provider=_MissDrilldownProvider(),
                )
                self.assertEqual(dd_tuned["target"], "drilldown")
                self.assertEqual(dd_tuned["proposed_search"], "")
                self.assertEqual(
                    dd_tuned["proposed_drilldown"],
                    'index=nix sourcetype="linux_audit" (host="$dest$" OR node="$dest$") "$audit_id$"',
                )

                # Exact key shape seen in production logs: updated_correlation_search / updated_drilldown_search / tuning_summary
                class _UpdatedKeysProvider:
                    def complete_json(self, system_prompt: str, user_prompt: str):
                        return {
                            "search_name": "Endpoint - Splunkd Unexpected Child Process - Rule",
                            "tuning_summary": "Match node, pid=ppid, and splunkd UID.",
                            "changes_made": ["Added UID continuity check"],
                            "updated_correlation_search": 'index=nix sourcetype="linux_audit" uid=5051',
                            "updated_drilldown_search": 'index=nix sourcetype="linux_audit" node="$dest$" uid=5051',
                            "validation_notes": "Low risk.",
                        }

                uk_tuned = app.suggest_rule_tune(
                    search_name="Endpoint - Splunkd Unexpected Child Process - Rule",
                    current_search='index=nix sourcetype="linux_audit"',
                    current_drilldown='index=nix sourcetype="linux_audit" "$audit_id$"',
                    tuning_recommendation="Prevent PID-reuse false positives by matching UID.",
                    provider=_UpdatedKeysProvider(),
                )
                self.assertEqual(uk_tuned["target"], "both")
                self.assertEqual(uk_tuned["rationale"], "Match node, pid=ppid, and splunkd UID.")
                self.assertEqual(uk_tuned["proposed_search"], 'index=nix sourcetype="linux_audit" uid=5051')
                self.assertEqual(uk_tuned["proposed_drilldown"], 'index=nix sourcetype="linux_audit" node="$dest$" uid=5051')

                # Prose-wrapped nested JSON with alias key is parsed cleanly
                class _WrappedProseProvider:
                    def complete_json(self, system_prompt: str, user_prompt: str):
                        return (
                            'Here is the updated rule:\n'
                            '```json\n'
                            '{"result":{"target":"correlation","reason":"Enforce UID continuity","new_search":"index=nix UID=splunk"}}\n'
                            '```'
                        )

                wrapped = app.suggest_rule_tune(
                    search_name="Endpoint - Splunkd Unexpected Child Process - Rule",
                    current_search="index=nix",
                    current_drilldown="",
                    tuning_recommendation='Enforce UID="splunk" on the Linux branch.',
                    provider=_WrappedProseProvider(),
                )
                self.assertEqual(wrapped["target"], "correlation")
                self.assertEqual(wrapped["proposed_search"], "index=nix UID=splunk")
                self.assertEqual(wrapped["rationale"], "Enforce UID continuity")

                # Empty/invalid JSON does not silently fake "No tuning suggested."
                class _EmptyProvider:
                    def complete_json(self, system_prompt: str, user_prompt: str):
                        return {}

                empty = app.suggest_rule_tune(
                    search_name="Endpoint - Splunkd Unexpected Child Process - Rule",
                    current_search="index=nix",
                    current_drilldown="",
                    tuning_recommendation='Enforce UID="splunk" on the Linux branch.',
                    provider=_EmptyProvider(),
                )
                self.assertEqual(empty["target"], "none")
                self.assertEqual(empty["source"], "error")
                self.assertIn("did not include a usable SPL edit", empty["rationale"])

                # Exact alternate schema observed from live Gemini response
                class _TunedKeysProvider:
                    def complete_json(self, system_prompt: str, user_prompt: str):
                        return {
                            "search_name": "Endpoint - Splunkd Unexpected Child Process - Rule",
                            "verdict": "False Positive",
                            "root_cause": "24h PID reuse on Linux audit logs.",
                            "changes_summary": "Enforce UID=splunk continuity in Linux branch.",
                            "tuned_correlation_search": 'index=nix sourcetype=linux_audit UID="splunk"',
                            "tuned_drilldown_search": 'index=nix sourcetype=linux_audit node="$device_host$" UID="splunk"',
                            "validation_notes": "Verify against historical false positives.",
                        }

                alt = app.suggest_rule_tune(
                    search_name="Endpoint - Splunkd Unexpected Child Process - Rule",
                    current_search="index=nix sourcetype=linux_audit",
                    current_drilldown='index=nix sourcetype=linux_audit node="$device_host$"',
                    tuning_recommendation='Enforce UID="splunk" on the Linux branch.',
                    provider=_TunedKeysProvider(),
                )
                self.assertEqual(alt["target"], "both")
                self.assertEqual(alt["proposed_search"], 'index=nix sourcetype=linux_audit UID="splunk"')
                self.assertEqual(alt["proposed_drilldown"], 'index=nix sourcetype=linux_audit node="$device_host$" UID="splunk"')
                self.assertEqual(alt["rationale"], "Enforce UID=splunk continuity in Linux branch.")
            finally:
                app.cleanup()


if __name__ == "__main__":
    unittest.main()

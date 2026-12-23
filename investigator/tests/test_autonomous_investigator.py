import importlib.util
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest

ROOT = Path(__file__).parents[1]
runner_spec = importlib.util.spec_from_file_location("splunk_investigator", ROOT / "splunk_investigator.py")
runner = importlib.util.module_from_spec(runner_spec)
sys.modules["splunk_investigator"] = runner
runner_spec.loader.exec_module(runner)
helper_spec = importlib.util.spec_from_file_location("investigator_helpers", ROOT / "investigator_helpers.py")
helpers = importlib.util.module_from_spec(helper_spec)
sys.modules["investigator_helpers"] = helpers
helper_spec.loader.exec_module(helpers)
service_spec = importlib.util.spec_from_file_location("investigation_service", ROOT / "investigation_service.py")
service = importlib.util.module_from_spec(service_spec)
sys.modules["investigation_service"] = service
service_spec.loader.exec_module(service)
turn_cli_spec = importlib.util.spec_from_file_location("investigation_turn_cli", ROOT / "investigation_turn_cli.py")
turn_cli = importlib.util.module_from_spec(turn_cli_spec)
sys.modules["investigation_turn_cli"] = turn_cli
turn_cli_spec.loader.exec_module(turn_cli)
auto_spec = importlib.util.spec_from_file_location("autonomous_investigator", ROOT / "autonomous_investigator.py")
auto = importlib.util.module_from_spec(auto_spec)
sys.modules["autonomous_investigator"] = auto
auto_spec.loader.exec_module(auto)


class InitialEvidenceTests(unittest.TestCase):
    def test_renders_day_lookback_with_alerted_process(self):
        playbook = service.Playbook(
            "lotl", ("LotL",), {}, "daily rule schedule", ("Windows",), (), 5, 200,
            ({"purpose": "lineage", "spl": "index=Windows Image=\"*{process_name}*\" User=\"*{username}*\"", "earliest": "{telemetry_earliest}", "latest": "{telemetry_latest}"},), (), "test",
        )
        query = auto.render_initial_queries(playbook, {"process_name": "powershell.exe", "username": "admin.test", "telemetry_earliest": "2026-12-04T02:00:48-05:00", "telemetry_latest": "2026-12-05T02:05:48-05:00"})[0]
        self.assertIn('Image="*powershell.exe*"', query.spl)
        self.assertEqual(query.earliest, "2026-12-04T02:00:48-05:00")

    def test_includes_rows_and_schema_for_planner(self):
        results = [runner.SearchResult("dns", "| inputlookup dns_resolution_map_v2.csv", "-24h", "now", [{"dest_ip": "1.2.3.4", "remoteURL": "mail.example"}])]
        context = auto.initial_evidence_context(results)
        self.assertEqual(context[0]["result_count"], 1)
        self.assertEqual(context[0]["fields"], ["dest_ip", "remoteURL"])
        self.assertEqual(context[0]["rows"][0]["remoteURL"], "mail.example")

    def test_persists_final_conclusion_and_searches(self):
        initial = [runner.SearchResult("lineage", "index=Windows EventCode=3", "-1h", "now", [{"EventCode": "3"}])]
        conclusion = {"verdict": "Benign Positive", "verdict_summary": "Expected activity.", "confidence": 0.9}
        with TemporaryDirectory() as directory:
            report_path = Path(directory) / "report.json"
            report_path.write_text(json.dumps({"assessment": {}, "searches": []}), encoding="utf-8")
            with patch.object(auto.runner, "psql_execute", side_effect=[str(report_path), ""]), patch.object(auto.service, "investigation_timeline", return_value=[]):
                persisted = auto.persist_final_conclusion("test-id", initial, conclusion, "model", "evidence-sufficient")
            report = json.loads(persisted.read_text(encoding="utf-8"))
        self.assertEqual(report["assessment"]["verdict"], "Benign Positive")
        self.assertEqual(report["assessment"]["completion_reason"], "evidence-sufficient")
        self.assertEqual(report["searches"][0]["name"], "lineage")

    def test_displays_complete_human_readable_conclusion(self):
        conclusion = {
            "verdict": "Benign Positive",
            "confidence": 0.97,
            "recommended_status": "Resolved",
            "recommended_disposition": "Benign Positive - Suspicious But Expected",
            "verdict_summary": "Expected deployment.",
            "evidence_summary": ["Raw trigger recovered."],
            "evidence_gaps": [],
            "closure_note": "Close as expected deployment.",
            "tuning_recommendation": "None required.",
        }
        with patch("builtins.print") as printer:
            auto.display_conclusion(conclusion, Path("C:/report.json"))
        printed = "\n".join(str(call.args[0]) for call in printer.call_args_list)
        self.assertIn("Closure note", printed)
        self.assertIn("Close as expected deployment.", printed)
        self.assertIn("Tuning recommendation", printed)

    def test_routes_only_registered_rule_contract(self):
        candidates = [
            ROOT.parents[1] / "Endpoint" / "Endpoint - Windows Service Created in Suspicious Path" / "playbook.json",
            ROOT.parents[1] / "Identity" / "Endpoint" / "Endpoint - Windows Service Created in Suspicious Path" / "playbook.json",
        ]
        service_contract = next((path for path in candidates if path.is_file()), candidates[0])
        with patch.object(auto.runner, "discover_playbooks", return_value=[service_contract.parent]):
            resolved = auto.resolve_playbook_contract({"search_name": "Endpoint - Windows Service Created in Suspicious Path - Rule"})
        self.assertEqual(resolved, service_contract)

    def test_generates_contract_for_unregistered_rule_instead_of_suggesting_lotl(self):
        with TemporaryDirectory() as directory:
            generated = Path(directory) / "Generated Rule" / "playbook.json"
            with patch.object(auto.runner, "discover_playbooks", return_value=[]), \
                 patch.object(auto.runner, "ensure_generated_playbook", return_value=generated) as ensure:
                resolved = auto.resolve_playbook_contract({"search_name": "Threat - F5 APM Individual Certificate or Policy Rejection Burst - Rule"})
        self.assertEqual(resolved, generated)
        ensure.assert_called_once_with(
            "Threat - F5 APM Individual Certificate or Policy Rejection Burst - Rule", "", ""
        )

    def test_loads_and_redacts_pasted_ad_hoc_evidence(self):
        evidence, source = auto.load_ad_hoc_evidence(None, "host=WORKSTATION-TEST password=secret")
        self.assertEqual(source, "pasted-text")
        self.assertIn("password=<REDACTED>", evidence)
        self.assertNotIn("secret", evidence)

    def test_requires_time_window_when_ad_hoc_text_has_no_timestamp(self):
        records = [{"raw_text": "host=WORKSTATION-TEST suspicious activity"}]
        with self.assertRaisesRegex(ValueError, "--earliest and --latest"):
            auto.ad_hoc_context(records, "host=WORKSTATION-TEST suspicious activity", "pasted-text", None, None)

    def test_accepts_bounded_relative_ad_hoc_window(self):
        self.assertRegex(auto.normalize_ad_hoc_bound("-1h"), r"^\d{4}-\d{2}-\d{2}T")

    def test_builds_ad_hoc_context_from_submitted_timestamp(self):
        text = "host=WORKSTATION-TEST time=2026-12-08T10:00:00-05:00"
        context, earliest, latest = auto.ad_hoc_context([{ "raw_text": text}], text, "pasted-text", None, None)
        self.assertEqual(context["workflow"], "ad_hoc_log_submission")
        self.assertEqual(context["host"], "WORKSTATION-TEST")
        self.assertEqual(earliest, "2026-12-08T10:00:00-05:00")
        self.assertEqual(latest, "2026-12-08T10:00:00-05:00")
        self.assertEqual(context["ad_hoc_submission"]["provenance"], "analyst-submitted-unverified")

    def test_builds_bounded_adaptive_response_query_from_sid_pairs(self):
        spl = auto.adaptive_response_drilldown_spl({
            "sid": "scheduler_rule_123", "rid": "0",
            "orig_sid": "scheduler_original_456", "orig_rid": "0",
        })
        self.assertIn("tag=modaction", spl)
        self.assertIn('sid="scheduler_rule_123" rid="0"', spl)
        self.assertIn('orig_sid="scheduler_original_456" orig_rid="0"', spl)
        self.assertTrue(spl.endswith("| head 200"))
        self.assertEqual(auto.adaptive_response_drilldown_spl({"orig_sid": "only-one"}), "")

    def test_turn_zero_collects_safe_bootstrap_evidence(self):
        notable = {"event_id": "event-1", "search_name": "Rule", "src_host": "host.example.invalid.example", "user": "TEST\\user.am"}
        results = [
            runner.SearchResult("full", "index=notable", "-30d", "now", [{"event_id": "event-1"}]),
            runner.SearchResult("turn-zero-adaptive-actions", "index=notable", "-30d", "now", []),
            runner.SearchResult("definition", "| rest /servicesNS/-/-/saved/searches", "-24h", "now", [{"action.notable.param.drilldown_search": "index=Windows host=\"$src_host$\""}]),
            runner.SearchResult("drilldown", "index=Windows host=\"host.example.invalid.example\"", "-24h", "now", []),
            runner.SearchResult("health", "index=notable", "-30d", "now", []),
        ]
        client = type("Client", (), {"search": lambda self, *args: results.pop(0)})()
        context, evidence = auto.turn_zero_bootstrap(client, notable, auto.GLOBAL_POLICY)
        self.assertEqual(len(evidence), 5)
        self.assertEqual(evidence[1].name, "turn-zero-adaptive-actions")
        self.assertEqual(context["rule_metadata"]["entity_normalization"]["host_short"], "host")
        self.assertTrue(context["rule_metadata"]["adaptive_actions_collected"])
        self.assertEqual(context["rule_metadata"]["adaptive_actions_result_count"], 0)

    def test_turn_zero_continues_when_drilldown_times_out(self):
        notable = {"event_id": "event-1", "search_name": "Rule", "src_host": "host.example.invalid", "user": "TEST\\user.am"}
        outcomes = [
            runner.SearchResult("full", "index=notable", "-30d", "now", [{"event_id": "event-1"}]),
            runner.SearchResult("turn-zero-adaptive-actions", "index=notable", "-30d", "now", []),
            runner.SearchResult(
                "definition",
                "| rest /servicesNS/-/-/saved/searches",
                "-24h",
                "now",
                [{"action.notable.param.drilldown_search": 'index=Windows host="$src_host$"'}],
            ),
            runner.SearchError("Splunk search 'turn-zero-drilldown' timed out after 180s."),
            runner.SearchResult("health", "index=notable", "-30d", "now", [{"count": "1"}]),
        ]

        def fake_search(_self, *_args):
            item = outcomes.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

        client = type("Client", (), {"search": fake_search})()
        context, evidence = auto.turn_zero_bootstrap(client, notable, auto.GLOBAL_POLICY)
        self.assertEqual(len(evidence), 5)
        self.assertEqual(evidence[3].name, "turn-zero-drilldown")
        self.assertEqual(evidence[3].rows, [])
        self.assertEqual(evidence[4].name, "health")
        self.assertFalse(context["rule_metadata"]["drilldown_executed"])
        self.assertIn("timed out after 180s", context["rule_metadata"]["drilldown_error"])
        self.assertIn("turn-zero-drilldown", context["rule_metadata"]["bootstrap_errors"])

    def test_recovers_from_search_timeout_and_lets_planner_narrow_query(self):
        playbook = service.Playbook(
            "lotl", ("LotL",), {}, "daily rule schedule", ("Windows",), (), 3, 200, (), (), "test",
        )
        timelines = [
            [],
            [{"turn_number": 1, "state": "failed", "execution_error": "Splunk search 'turn-1' timed out after 180s."}],
            [
                {"turn_number": 1, "state": "failed", "execution_error": "Splunk search 'turn-1' timed out after 180s."},
                {"turn_number": 2, "state": "executed", "results": [{"EventCode": "1"}]},
            ],
        ]
        decisions = [
            service.AutonomousDecision(
                action="query",
                question_answered="Find process",
                rationale="Initial broad check",
                spl='index=Windows EventCode=1 | sort 0 -_time',
                earliest="-30m",
                latest="now",
                max_rows=200,
            ),
            service.AutonomousDecision(
                action="query",
                question_answered="Find process narrowly",
                rationale="Narrowed after timeout",
                spl='index=Windows host="HOST1" EventCode=1 | head 200',
                earliest="-10m",
                latest="now",
                max_rows=200,
            ),
            service.AutonomousDecision(
                action="conclude",
                conclusion={
                    "verdict": "Benign Positive",
                    "verdict_summary": "Recovered after narrowing search.",
                    "confidence": 0.9,
                    "evidence_summary": ["Recovered narrow EventCode=1 row."],
                    "evidence_gaps": [],
                    "recommended_status": "Resolved",
                    "recommended_disposition": "Benign Positive - Suspicious But Expected",
                    "closure_note": "Expected.",
                    "tuning_recommendation": "None required.",
                },
            ),
        ]
        seen_timelines = []

        def fake_request(_context, timeline, _playbook, _model, budget_exhausted=False, foundation_prompt=""):
            seen_timelines.append(timeline)
            return decisions.pop(0)

        with patch.object(auto.service, "investigation_timeline", side_effect=timelines), \
             patch.object(auto.service, "request_autonomous_decision", side_effect=fake_request), \
             patch.object(auto.service, "propose_turn", side_effect=["turn-1", "turn-2"]), \
             patch.object(auto.service, "decide_turn"), \
             patch.object(
                 auto.service,
                 "execute_approved_turn",
                 side_effect=[
                     runner.SearchError("Splunk search 'turn-1' timed out after 180s."),
                     {"turn_id": "turn-2", "state": "executed", "result_count": 1, "result": {}},
                 ],
             ), \
             patch.object(auto, "persist_final_conclusion", return_value=Path("C:/report.json")) as persist, \
             patch.object(auto, "display_conclusion"):
            report_path = auto.run_autonomous_turns(
                "inv-1",
                {"host": "HOST1"},
                playbook,
                "model-test-2",
                "system prompt",
                [],
                environment="cloud-es",
                client=object(),
                live=False,
            )

        self.assertEqual(report_path, Path("C:/report.json"))
        self.assertEqual(len(seen_timelines), 3)
        self.assertEqual(seen_timelines[1][0]["state"], "failed")
        self.assertIn("timed out", seen_timelines[1][0]["execution_error"])
        persist.assert_called_once()
        self.assertEqual(persist.call_args.args[4], "evidence-sufficient")

    def test_build_and_collect_cmdb_enrichment_handles_ips_hosts_and_errors(self):
        spl = auto.build_cmdb_enrichment_spl(
            {"host": "srv01-app.corp.example.com", "destination_ip": "10.20.30.40"},
            [runner.SearchResult("initial", "index=auth", "-24h", "now", [{"src_ip": "10.20.30.41"}])],
        )
        self.assertIsNotNone(spl)
        self.assertIn('index="aws_description"', spl)
        self.assertIn("PrivateIpAddress IN", spl)
        self.assertIn("10.20.30.40", spl)
        self.assertIn("10.20.30.41", spl)
        self.assertIn("Hostname IN", spl)
        self.assertIn("srv01-app", spl)
        self.assertIn("lookup AWSmos.csv", spl)

        class FailingClient:
            def search(self, *_args, **_kwargs):
                raise runner.SearchError("CMDB unavailable")

        self.assertIsNone(auto.collect_cmdb_enrichment(FailingClient(), {"host": "srv01-app"}))


if __name__ == "__main__":
    unittest.main()

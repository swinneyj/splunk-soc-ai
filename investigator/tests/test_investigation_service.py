import importlib.util
import sys
from pathlib import Path
from unittest.mock import patch
import unittest

ROOT = Path(__file__).parents[1]
spec = importlib.util.spec_from_file_location("splunk_investigator", ROOT / "splunk_investigator.py")
runner = importlib.util.module_from_spec(spec)
sys.modules["splunk_investigator"] = runner
spec.loader.exec_module(runner)

service_spec = importlib.util.spec_from_file_location("investigation_service", ROOT / "investigation_service.py")
service = importlib.util.module_from_spec(service_spec)
service_spec.loader.exec_module(service)


class ProposalTests(unittest.TestCase):
    def test_accepts_bounded_named_index(self):
        proposal = service.SearchProposal("Find process lineage", "index=Windows host=server1 | head 10", "-15m", "now", 100)
        service.validate_proposal(proposal)

    def test_rejects_index_wildcard(self):
        proposal = service.SearchProposal("Unsafe", "index=* EventCode=3", "-15m", "now", 100)
        with self.assertRaisesRegex(ValueError, "index=\\*"):
            service.validate_proposal(proposal)

    def test_rejects_unbounded_time(self):
        proposal = service.SearchProposal("Missing latest", "index=Windows EventCode=3", "-15m", "", 100)
        with self.assertRaisesRegex(ValueError, "explicit"):
            service.validate_proposal(proposal)

    def test_rejects_omitted_index_or_lookup(self):
        proposal = service.SearchProposal("Unsafe", "sourcetype=XmlWinEventLog", "-15m", "now", 100)
        with self.assertRaisesRegex(ValueError, "approved index"):
            service.validate_proposal(proposal)

    def test_rejects_mutating_command(self):
        proposal = service.SearchProposal("Unsafe", "index=Windows EventCode=3 | outputlookup bad.csv", "-15m", "now", 100)
        with self.assertRaisesRegex(ValueError, "Blocked SPL command"):
            service.validate_proposal(proposal)

    def test_rejects_overlong_lookback(self):
        proposal = service.SearchProposal("Unsafe", "index=Windows EventCode=3", "-31d", "now", 100)
        with self.assertRaisesRegex(ValueError, "30 days"):
            service.validate_proposal(proposal)

    def test_rejects_inline_spl_time_modifiers(self):
        proposal = service.SearchProposal("Unsafe", 'index=Windows earliest="2026-12-05T01:00:00-05:00" EventCode=3', "-1h", "now", 100)
        with self.assertRaisesRegex(ValueError, "inline earliest/latest"):
            service.validate_proposal(proposal)


class ConclusionTests(unittest.TestCase):
    def test_rejects_non_enum_verdict(self):
        payload = {"action": "conclude", "conclusion": {"verdict": "Likely benign", "verdict_summary": "Expected service traffic.", "confidence": 0.9, "evidence_summary": [], "evidence_gaps": [], "recommended_status": "Resolved", "recommended_disposition": "Benign Positive - Suspicious But Expected", "closure_note": "note", "tuning_recommendation": "None required"}}
        with self.assertRaisesRegex(ValueError, "verdict must be one of"):
            service._decision_from_payload(payload, None)

    def test_accepts_enum_verdict_and_es_action(self):
        payload = {"action": "conclude", "conclusion": {"verdict": "Benign Positive", "verdict_summary": "Expected service traffic.", "confidence": 0.9, "evidence_summary": [], "evidence_gaps": [], "recommended_status": "Resolved", "recommended_disposition": "Benign Positive - Suspicious But Expected", "closure_note": "note", "tuning_recommendation": "None required"}}
        decision = service._decision_from_payload(payload, None)
        self.assertEqual(decision.conclusion["recommended_status"], "Resolved")

    def test_rejects_invalid_es_action(self):
        payload = {"action": "conclude", "conclusion": {"verdict": "Benign Positive", "verdict_summary": "Expected service traffic.", "confidence": 0.9, "evidence_summary": [], "evidence_gaps": [], "recommended_status": "Closed", "recommended_disposition": "Benign Positive", "closure_note": "note", "tuning_recommendation": "None required"}}
        with self.assertRaisesRegex(ValueError, "recommended_status"):
            service._decision_from_payload(payload, None)


class PlannerPromptTests(unittest.TestCase):
    def test_prompt_includes_schema_and_initial_evidence(self):
        playbook = service.Playbook(
            "lotl", ("LotL",), {"affected_host_fields": ("src_host",)}, "daily rule schedule", ("Windows",),
            ("dns_resolution_map_v2.csv",), 5, 200, (), (), "test",
        )
        prompt = service.build_autonomous_prompt(
            {"initial_evidence": [{"name": "dns_attribution", "fields": ["dest_ip", "remoteURL"]}]}, [], playbook, False
        )
        self.assertIn("dns_resolution_map_v2.csv uses lc_host, dest_ip, and remoteURL", prompt)
        self.assertIn("initial_evidence", prompt)
        self.assertIn("Do not put earliest=", prompt)
        self.assertIn("alert_destination or destinationips", prompt)
        self.assertIn("sort newest-first", prompt)
        self.assertIn("daily rule schedule", prompt)
        self.assertIn("return action=conclude on turn 1", prompt)
        self.assertIn("verdict_summary", prompt)
        self.assertIn("Benign Positive", prompt)
        self.assertIn("PowerShell Operational telemetry", prompt)
        self.assertIn("Never recommend suppressing generic interactive shells", prompt)


class SchemaTests(unittest.TestCase):
    @patch.object(service.runner, "psql_execute", return_value="")
    def test_schema_allows_missing_destination_ip(self, execute):
        service.ensure_schema()
        self.assertIn("ALTER TABLE investigations ALTER COLUMN destination_ip DROP NOT NULL", execute.call_args.args[0])


class ApprovalTests(unittest.TestCase):
    @patch.object(service.runner, "psql_execute", return_value="turn-id")
    def test_approves_only_proposed_turn(self, execute):
        service.decide_turn("turn-id", "approved", "analyst")
        self.assertIn("state = 'proposed'", execute.call_args.args[0])

    def test_rejects_invalid_decision(self):
        with self.assertRaises(ValueError):
            service.decide_turn("turn-id", "executed", "analyst")

    @patch.object(service.runner, "psql_execute", return_value="")
    def test_unapproved_turn_never_executes(self, execute):
        with self.assertRaisesRegex(ValueError, "not approved"):
            service.execute_approved_turn("turn-id")
        self.assertEqual(execute.call_count, 1)


if __name__ == "__main__":
    unittest.main()

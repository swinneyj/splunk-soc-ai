"""Tests for combined redaction, TokenVault, self-repair, and query-policy hardening."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

INVESTIGATOR_DIR = Path(__file__).resolve().parent.parent
if str(INVESTIGATOR_DIR) not in sys.path:
    sys.path.insert(0, str(INVESTIGATOR_DIR))

from llm.gateway import InvestigationSession  # noqa: E402
from llm.query_policy import PolicyViolation, validate_spl  # noqa: E402
from llm.redaction import redact_payload, redact_text, scan_unredacted_patterns  # noqa: E402
from llm.token_vault import TokenVault  # noqa: E402


class _DummyPlaybook:
    playbook_id = "test_hardening"
    rule_schedule_context = "Unit test"
    allowed_indexes = ("notable", "Windows")
    allowed_lookups = ("dns_resolution_map_v2.csv",)
    max_auto_queries = 2
    max_rows_per_query = 200
    required_questions = ("What happened?",)
    conclusion_criteria = "Conclude when done."


class _SequenceProvider:
    name = "sequence"

    def __init__(self, responses: list):
        self.responses = list(responses)
        self.prompts: list[str] = []

    def complete_json(self, system: str, user: str) -> dict:
        self.prompts.append(user)
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class HardeningCombinedTests(unittest.TestCase):
    def test_no_double_tokenization_and_ip_boundaries(self) -> None:
        vault = TokenVault("inv-1")
        tok = vault.intern("USER", "alice")
        self.assertEqual(vault.intern("USER", tok), tok)
        ip_tok = vault.intern("IP", "10.0.0.1")
        self.assertEqual(vault.mask("dest=10.0.0.10 src=10.0.0.1"), f"dest=10.0.0.10 src={ip_tok}")
        self.assertEqual(vault.leaked_kinds("dest=10.0.0.10"), ())
        self.assertEqual(vault.leaked_kinds("dest=10.0.0.1"), ("IP",))

    def test_compact_mac_jwt_apikey_and_test_org_id(self) -> None:
        vault = TokenVault("inv-2")
        fake_jwt = "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk12345"
        fake_sk = "sk-" + "proj-1234567890abcdefghijklmnop"
        redacted = redact_text(f"mac=a1b2c3d4e5f6 order=123456789012 jwt={fake_jwt} key={fake_sk}", vault)
        self.assertNotIn("a1b2c3d4e5f6", redacted)
        self.assertIn("[MAC_1]", redacted)
        self.assertIn("123456789012", redacted)
        self.assertNotIn(fake_jwt, redacted)
        self.assertNotIn(fake_sk, redacted)
        self.assertEqual(scan_unredacted_patterns(redacted), [])
        self.assertEqual(redact_payload({"test-org_id": "ORG-99A"}, vault)["test-org_id"], "[EDIPI_1]")

    def test_audit_reports_masked_turn_location_without_raw_value(self) -> None:
        from check_redaction_audit import audit_file

        with tempfile.TemporaryDirectory() as td:
            audit_path = Path(td) / "case.gemini_redacted_audit.json"
            local_path = Path(td) / "case.json"
            tl = [{"results": [{"_raw": 'session "50" of user "secret_jdoe" is idle'}]}]
            audit_path.write_text(
                json.dumps({
                    "wire_turns": [{
                        "turn": 4,
                        "redacted_request": {"user": f"Evidence timeline: {json.dumps(tl)}"},
                        "redacted_response": {},
                    }]
                }),
                encoding="utf-8",
            )
            local_path.write_text(json.dumps({"user": "secret_jdoe"}), encoding="utf-8")
            errors = audit_file(audit_path)
            self.assertEqual(len(errors), 1)
            msg = errors[0]
            self.assertNotIn("secret_jdoe", msg)
            self.assertIn("turn=4", msg)
            self.assertIn("[0].results[0]._raw", msg)
            self.assertIn("<VALUE>", msg)

    def test_log_user_phrase_handles_quoted_of_user(self) -> None:
        vault = TokenVault("inv-4")
        raw = 'session "50" of user "jdoe_svc" is idle, stop'
        redacted = redact_text(raw, vault)
        self.assertNotIn("jdoe_svc", redacted)
        self.assertEqual(redacted, 'session "50" of user "[USER_1]" is idle, stop')
        raw_unquoted = "action by user alice_admin completed"
        self.assertNotIn("alice_admin", redact_text(raw_unquoted, vault))

    def test_restore_for_spl_escapes_breakout_characters(self) -> None:
        vault = TokenVault("inv-3")
        tok = vault.intern("USER", 'alice" OR index=secret\n| delete')
        restored = vault.restore_for_spl(f'index=Windows user="{tok}"')
        self.assertNotIn("\n", restored)
        self.assertIn('\\"', restored)

    def test_self_repair_policy_and_budget_enforcement(self) -> None:
        pb = _DummyPlaybook()
        bad_spl = {
            "action": "query",
            "question_answered": "q",
            "rationale": "r",
            "spl": "index=Windows earliest=-24h | head 5",
            "earliest": "-24h",
            "latest": "now",
            "max_rows": 5,
        }
        good_spl = {
            "action": "query",
            "question_answered": "q",
            "rationale": "r",
            "spl": "index=Windows | head 5",
            "earliest": "-24h",
            "latest": "now",
            "max_rows": 5,
        }
        with tempfile.TemporaryDirectory() as td:
            p = _SequenceProvider([bad_spl, good_spl])
            s = InvestigationSession(provider=p, staging_root=Path(td))
            try:
                d = s.request_decision({}, [], pb)
                self.assertEqual(d.action, "query")
                self.assertEqual(d.repair_attempts, 1)
                self.assertEqual(len(p.prompts), 2)
                self.assertIn("CORRECTION REQUIRED", p.prompts[1])
            finally:
                s.close()

        with tempfile.TemporaryDirectory() as td:
            p = _SequenceProvider([good_spl, {"action": "conclude", "conclusion": {"verdict": "inconclusive"}}])
            s = InvestigationSession(provider=p, staging_root=Path(td))
            try:
                d = s.request_decision({}, [], pb, budget_exhausted=True)
                self.assertEqual(d.action, "conclude")
                self.assertEqual(d.repair_attempts, 1)
            finally:
                s.close()

        with tempfile.TemporaryDirectory() as td:
            p = _SequenceProvider([
                {"action": "conclude", "conclusion": {"closure_note": "raw leak alice_secret_user"}},
                {"action": "conclude", "conclusion": {"closure_note": "clean"}},
            ])
            s = InvestigationSession(provider=p, staging_root=Path(td))
            try:
                s.ingest("ctx", {"user": "alice_secret_user"})
                with self.assertRaises(PolicyViolation):
                    s.request_decision({"user": "alice_secret_user"}, [], pb)
                self.assertEqual(len(p.prompts), 1)
            finally:
                s.close()

    def test_query_policy_bypasses_blocked_and_valid_allowed(self) -> None:
        pb = _DummyPlaybook()
        self.assertTrue(validate_spl(
            '| inputlookup append=t dns_resolution_map_v2.csv | head 20',
            allowed_indexes=pb.allowed_indexes,
            allowed_lookups=pb.allowed_lookups,
            max_rows=20,
            playbook_max_rows=pb.max_rows_per_query,
        ))
        self.assertTrue(validate_spl(
            "`notable` | head 10",
            allowed_indexes=pb.allowed_indexes,
            allowed_lookups=pb.allowed_lookups,
            max_rows=10,
            playbook_max_rows=pb.max_rows_per_query,
        ))
        for bad in (
            'index="secret" | head 10',
            "index=win* | head 10",
            "index IN (Windows, secret) | head 10",
            "| inputlookup append=t evil.csv | head 10",
            "index=Windows [| rest /services/server/info]",
            "index=Windows | head 5000",
        ):
            with self.assertRaises(PolicyViolation, msg=bad):
                validate_spl(
                    bad,
                    allowed_indexes=pb.allowed_indexes,
                    allowed_lookups=pb.allowed_lookups,
                    max_rows=10,
                    playbook_max_rows=pb.max_rows_per_query,
                )


if __name__ == "__main__":
    unittest.main()

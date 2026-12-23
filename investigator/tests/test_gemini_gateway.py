import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from llm.gateway import InvestigationSession
from llm.gemini import GeminiError, GeminiProvider
from llm.mock import MockGeminiProvider
from llm.query_policy import PolicyViolation, validate_spl
from llm.redaction import redact_payload
from llm.staging import EncryptedStaging
from llm.token_vault import TokenVault
import investigation_service as service


PLAYBOOK = ROOT / "playbooks-lab" / "Generated - access-inactive-account-usage-rule" / "playbook.json"


def _playbook():
    return service.load_playbook(PLAYBOOK)


class TokenVaultTests(unittest.TestCase):
    def test_interns_stable_tokens_and_restores(self):
        vault = TokenVault("inv-1")
        first = vault.intern("USER", "user.test")
        second = vault.intern("USER", "USER.TEST")
        # Identifier matching is case-insensitive; repeated values retain one token.
        self.assertEqual(first, second)
        self.assertEqual(first, "[USER_1]")
        self.assertEqual(vault.restore(f"account {first} on [HOST_1]"), "account user.test on [HOST_1]")
        self.assertTrue(vault.contains_raw_identifier("talk to user.test"))
        vault.close()
        with self.assertRaises(RuntimeError):
            vault.intern("USER", "other")


class RedactionTests(unittest.TestCase):
    def test_redacts_identifiers_and_secrets(self):
        vault = TokenVault("inv-2")
        payload = {
            "user": "user.test",
            "src_host": "WKS-LAB-0142",
            "dest": "192.0.2.91",
            "edipi": "1234567890",
            "email": "user.test@example.invalid",
            "note": "password=SuperSecret!99 TEST\\user.test",
        }
        redacted = redact_payload(payload, vault)
        blob = json.dumps(redacted)
        for raw in ("user.test", "WKS-LAB-0142", "192.0.2.91", "1234567890", "SuperSecret!99"):
            self.assertNotIn(raw, blob)
        self.assertTrue(str(redacted["user"]).startswith("[USER_"))
        self.assertTrue(str(redacted["src_host"]).startswith("[HOST_"))
        self.assertTrue(str(redacted["dest"]).startswith("[IP_"))
        self.assertTrue(str(redacted["edipi"]).startswith("[EDIPI_"))

    def test_redacts_fqdns_unix_homes_and_bare_usernames_in_raw_logs(self):
        vault = TokenVault("inv-tight")
        payload = {
            "_raw": (
                "Host abc12.test.box.com sshd: Accepted for user jbob; "
                "kinit smubine; ipa user-add gsullivan; "
                "cp /home/ldap/gsullivan/.ssh/authorized_keys /tmp/out"
            ),
            "user": "smubine",
            "host": "abc12.test.box.com",
        }
        redacted = redact_payload(payload, vault)
        blob = json.dumps(redacted)
        for sensitive in ("abc12.test.box.com", "jbob", "smubine", "gsullivan"):
            self.assertNotIn(sensitive, blob)
        self.assertIn("[HOST_", redacted["_raw"])
        self.assertIn("[USER_", redacted["_raw"])

    def test_redacts_short_hostname_from_fqdn_and_syslog_header(self):
        vault = TokenVault("inv-short-host")
        payload = {
            "_raw": "Dec 16 16:19:07 xyz99-01 sudo[123]: session on xyz12-34",
            "host": "xyz12-34.test.box.com",
        }
        redacted = redact_payload(payload, vault)
        blob = json.dumps(redacted)
        for sensitive in ("xyz12-34.test.box.com", "xyz12-34", "xyz99-01"):
            self.assertNotIn(sensitive, blob)

    def test_offline_redaction_audit_cross_checks_local_report(self):
        from tempfile import TemporaryDirectory
        from check_redaction_audit import audit_file

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            local_report = root / "case1.json"
            audit_report = root / "case1.gemini_redacted_audit.json"
            local_report.write_text(json.dumps({
                "notable": {"host": "xyz12-34.test.box.com", "user": "gsullivan"}
            }), encoding="utf-8")
            audit_report.write_text(json.dumps({
                "wire_turns": [{"redacted_request": {"user": "Check [HOST_1] for [USER_1]"}, "redacted_response": {"action": "conclude"}}]
            }), encoding="utf-8")
            self.assertEqual(audit_file(audit_report), [])

            audit_report.write_text(json.dumps({
                "wire_turns": [{"redacted_request": {"user": "Check xyz12-34 for gsullivan"}, "redacted_response": {"action": "conclude"}}]
            }), encoding="utf-8")
            errs = audit_file(audit_report)
            self.assertTrue(any("xyz12-34" in e for e in errs))
            self.assertTrue(any("gsullivan" in e for e in errs))

    def test_syslog_host_discovered_in_timeline_is_masked_in_investigation(self):
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as tmp:
            session = InvestigationSession("inv-syslog-cross", provider=MockGeminiProvider(), staging_root=Path(tmp))
            investigation = {"note": "Alert mentioning xyz88-12 in summary"}
            timeline = [{"rows": [{"_raw": "Dec 16 16:19:07 xyz88-12 sudo[123]: session opened"}]}]
            decision = session.request_decision(investigation, timeline, _playbook())
            self.assertIn("[HOST_", decision.redacted_request["user"])
            self.assertNotIn("xyz88-12", decision.redacted_request["user"])
            session.close()

    def test_ignores_empty_or_null_secret_assignments_in_audit_logs(self):
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as tmp:
            session = InvestigationSession("inv-empty-secret", provider=MockGeminiProvider(), staging_root=Path(tmp))
            timeline = [{"rows": [{"_raw": 'type=SYSCALL key=(null) token="" password=0 empty=""'}]}]
            decision = session.request_decision({"note": "ok"}, timeline, _playbook())
            self.assertIn(decision.action, {"query", "conclude"})
            session.close()

    def test_does_not_intern_token_type_words_like_host_as_user(self):
        vault = TokenVault("inv-no-host-as-user")
        payload = {"host": "abc12.test.box.com", "user": "host", "_raw": "for user host on abc12.test.box.com"}
        redacted = redact_payload(payload, vault)
        blob = json.dumps(redacted)
        self.assertIn("[HOST_1]", blob)
        self.assertNotIn("USER_", blob)


class QueryPolicyTests(unittest.TestCase):
    def test_blocks_writes_and_unbounded_index(self):
        playbook = _playbook()
        with self.assertRaises(PolicyViolation):
            validate_spl("index=Windows | delete", allowed_indexes=playbook.allowed_indexes)
        with self.assertRaises(PolicyViolation):
            validate_spl("index=* | head 10", allowed_indexes=playbook.allowed_indexes)
        with self.assertRaises(PolicyViolation):
            validate_spl("index=linux | head 10", allowed_indexes=playbook.allowed_indexes)
        ok = validate_spl(
            'index=Windows User="x" | head 10',
            allowed_indexes=playbook.allowed_indexes,
            allowed_lookups=playbook.allowed_lookups,
        )
        self.assertIn("index=Windows", ok)


class StagingTests(unittest.TestCase):
    def test_encrypts_then_wipes(self):
        with tempfile.TemporaryDirectory() as tmp:
            staging = EncryptedStaging("inv-3", root=Path(tmp))
            staging.put_json("notable", {"user": "user.test"})
            self.assertEqual(staging.get_json("notable")["user"], "user.test")
            raw = next(Path(tmp).joinpath("inv-3").glob("*.bin")).read_bytes()
            self.assertNotIn(b"user.test", raw)
            staging.wipe()
            self.assertFalse(staging.exists())
            staging.assert_wiped()


class GatewayTests(unittest.TestCase):
    def test_mock_session_redacts_restores_and_wipes(self):
        playbook = _playbook()
        notable = {
            "user": "user.test", "src_host": "WKS-LAB-0142",
            "dest": "192.0.2.91", "edipi": "1234567890",
            "email": "user.test@example.invalid",
        }
        with tempfile.TemporaryDirectory() as tmp:
            session = InvestigationSession(provider=MockGeminiProvider(), staging_root=Path(tmp))
            session.ingest("notable", notable)
            investigation = {"notable": notable, "alert_user": "user.test", "host": "WKS-LAB-0142"}
            query = session.request_decision(investigation, [], playbook)
            self.assertEqual(query.action, "query")
            self.assertIn("user.test", query.spl)
            user_prompt = query.redacted_request["user"]
            self.assertNotIn("user.test", user_prompt)
            self.assertNotIn("192.0.2.91", user_prompt)
            conclude = session.request_decision(investigation, [], playbook, budget_exhausted=True)
            self.assertEqual(conclude.action, "conclude")
            self.assertIn("user.test", conclude.conclusion["closure_note"])
            gemini_note = conclude.redacted_response["conclusion"]["closure_note"]
            self.assertNotIn("user.test", gemini_note)
            session.close()
            self.assertFalse(session.staging.exists())
            session.staging.assert_wiped()

    def test_service_uses_attached_gateway(self):
        playbook = _playbook()
        from llm.gateway import attach_session, reset_session
        session = InvestigationSession(provider=MockGeminiProvider())
        attach_session(session)
        try:
            investigation = {"alert_user": "user.test", "host": "WKS-LAB-0142", "notable": {"user": "user.test"}}
            decision = service.request_autonomous_decision(investigation, [], playbook, "mock")
            self.assertIn(decision.action, {"query", "conclude"})
            self.assertTrue(decision.spl.startswith("index=Windows"))
        finally:
            reset_session()

    def test_masks_windows_profile_path_in_foundation_prompt(self):
        playbook = _playbook()
        foundation = (
            "Rule metadata:\n"
            r'{"source": "C:\Users\<ANALYST_USERNAME>\\AppData\\Local\\Temp\\splunk-investigator-web\\paste.log"}'
        )
        investigation = {
            "alert_user": "user.test",
            "host": "WKS-LAB-0142",
            "ad_hoc_submission": {
                "source": r"C:\Users\<ANALYST_USERNAME>\AppData\Local\Temp\splunk-investigator-web\paste.log",
                "provenance": "analyst-submitted-unverified",
            },
            "notable": {"user": "user.test", "src_host": "WKS-LAB-0142", "dest": "192.0.2.91"},
        }
        session = InvestigationSession(provider=MockGeminiProvider())
        session.ingest("investigation", investigation)
        decision = session.request_decision(investigation, [], playbook, foundation_prompt=foundation)
        user_prompt = decision.redacted_request["user"]
        self.assertEqual(decision.action, "query")
        self.assertNotIn("ANALYS~1.TST", user_prompt)
        self.assertNotIn("user.test", user_prompt)
        self.assertNotIn("192.0.2.91", user_prompt)

    def test_keeps_authorized_infrastructure_examples_in_foundation_prompt(self):
        playbook = _playbook()
        foundation = "Authorized SMTP: mail.example.invalid (198.51.100.24)"
        investigation = {
            "alert_user": "user.test",
            "host": "WKS-LAB-0142",
            "notable": {"user": "user.test", "src_host": "WKS-LAB-0142"},
        }
        session = InvestigationSession(provider=MockGeminiProvider())
        session.ingest("investigation", investigation)
        decision = session.request_decision(investigation, [], playbook, foundation_prompt=foundation)
        user_prompt = decision.redacted_request["user"]
        self.assertIn("198.51.100.24", user_prompt)
        self.assertIn("mail.example.invalid", user_prompt)
        self.assertNotIn("user.test", user_prompt)


class _FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return json.dumps(self._payload).encode("utf-8")


class ApiGatewayProviderTests(unittest.TestCase):
    def test_openai_responses_request_and_parse(self):
        from llm.api_gateway import ApiGatewayConfig, ApiGatewayProvider

        config = ApiGatewayConfig(
            api_key="gateway-key",
            model="gpt-5.4",
            endpoint_url="https://api.gateway.example.invalid/server/openai/v1/responses",
        )
        provider = ApiGatewayProvider(config)
        captured = {}

        def fake_urlopen(request, timeout=60):
            captured["url"] = request.full_url
            captured["headers"] = dict(request.header_items())
            captured["body"] = json.loads(request.data.decode("utf-8"))
            return _FakeResponse({
                "output": [{
                    "type": "message",
                    "content": [{
                        "type": "output_text",
                        "text": json.dumps({"action": "query", "spl": "index=Windows | head 10"}),
                    }],
                }]
            })

        with patch("llm.api_gateway._urlopen", side_effect=fake_urlopen):
            payload = provider.complete_json("system prompt", "redacted user prompt")
        self.assertEqual(payload["action"], "query")
        self.assertEqual(captured["url"], config.endpoint_url)
        self.assertEqual(captured["headers"]["Authorization"], "Bearer gateway-key")
        self.assertEqual(captured["body"]["instructions"], "system prompt")
        self.assertEqual(captured["body"]["input"], "redacted user prompt")

    def test_anthropic_messages_request_and_parse(self):
        from llm.api_gateway import ApiGatewayConfig, ApiGatewayProvider

        config = ApiGatewayConfig(
            api_key="gateway-key",
            model="claude-sonnet-5",
            endpoint_url="https://api.gateway.example.invalid/server/anthropic/v1/messages",
        )
        provider = ApiGatewayProvider(config)
        captured = {}

        def fake_urlopen(request, timeout=60):
            captured["headers"] = dict(request.header_items())
            captured["body"] = json.loads(request.data.decode("utf-8"))
            return _FakeResponse({
                "content": [{
                    "type": "text",
                    "text": json.dumps({"action": "conclude", "conclusion": {"verdict": "Inconclusive"}}),
                }]
            })

        with patch("llm.api_gateway._urlopen", side_effect=fake_urlopen):
            payload = provider.complete_json("system prompt", "redacted user prompt")
        self.assertEqual(payload["action"], "conclude")
        headers = {key.lower(): value for key, value in captured["headers"].items()}
        self.assertEqual(headers["x-api-key"], "gateway-key")
        self.assertEqual(headers["anthropic-version"], "2023-06-01")
        self.assertEqual(captured["body"]["system"], "system prompt")
        self.assertEqual(captured["body"]["messages"][0]["role"], "user")


class PlannerTests(unittest.TestCase):
    def test_deterministic_planner_suggests_multiple_policy_valid_queries(self):
        from llm.planner import suggest_queries

        playbook = _playbook()
        investigation = {
            "alert_user": "[USER_1]",
            "host": "[HOST_1]",
            "destination_ip": "[IP_1]",
            "process_name": "powershell.exe",
            "search_name": "Access - Inactive Account Usage - Rule",
            "time_window": {"earliest": "-24h", "latest": "now"},
        }
        suggestions = suggest_queries(investigation, playbook, [], limit=5)
        self.assertGreaterEqual(len(suggestions), 3)
        titles = [item["title"] for item in suggestions]
        self.assertIn("Identity telemetry", titles)
        self.assertIn("PowerShell script-block pivot", titles)
        for item in suggestions:
            validate_spl(
                item["spl"],
                allowed_indexes=playbook.allowed_indexes,
                allowed_lookups=playbook.allowed_lookups,
                max_rows=item["max_rows"],
                playbook_max_rows=playbook.max_rows_per_query,
            )

    def test_planner_dedupes_queries_already_in_timeline(self):
        from llm.planner import suggest_queries

        playbook = _playbook()
        investigation = {"alert_user": "[USER_1]", "host": "[HOST_1]"}
        first = suggest_queries(investigation, playbook, [], limit=1)[0]
        timeline = [{"state": "executed", "proposal": {"spl": first["spl"]}}]
        second = suggest_queries(investigation, playbook, timeline, limit=1)[0]
        self.assertNotEqual(first["spl"], second["spl"])


class GeminiProviderTests(unittest.TestCase):
    def test_parses_generate_content_json(self):
        provider = GeminiProvider.__new__(GeminiProvider)
        from llm.gemini import GeminiConfig
        provider.config = GeminiConfig(
            api_key="test-key",
            model="gemini-2.5-flash",
            endpoint_url="https://example.invalid/models/gemini-2.5-flash:generateContent",
        )
        payload_body = {
            "candidates": [{
                "content": {"parts": [{"text": json.dumps({"action": "conclude", "conclusion": {"verdict": "Inconclusive"}})}]}
            }]
        }
        with patch("llm.gemini._urlopen", return_value=_FakeResponse(payload_body)):
            payload = provider.complete_json("sys", "user")
        self.assertEqual(payload["action"], "conclude")

    def test_genai_mil_uses_openai_chat_completions(self):
        from llm.gemini import GeminiConfig, _request_body, _request_headers

        config = GeminiConfig(
            api_key="test-key",
            model="gemini-2.5-flash",
            endpoint_url="https://genai-gateway.example.invalid/v1/chat/completions",
        )
        self.assertEqual(config.resolved_style(), "openai")
        self.assertEqual(config.resolved_auth(), "bearer")
        headers = _request_headers(config)
        self.assertEqual(headers["Authorization"], "Bearer test-key")
        self.assertNotIn("x-goog-api-key", headers)
        body = _request_body(config.resolved_style(), config.model, "sys", "user")
        self.assertEqual(body["messages"][0]["role"], "system")
        self.assertNotIn("response_format", body)

        provider = GeminiProvider.__new__(GeminiProvider)
        provider.config = config
        captured = {}

        def fake_urlopen(request, timeout=60):
            captured["url"] = request.full_url
            captured["headers"] = dict(request.header_items())
            captured["body"] = json.loads(request.data.decode("utf-8"))
            return _FakeResponse({
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": json.dumps({"action": "query", "spl": "index=Windows | head 10"}),
                    }
                }]
            })

        with patch("llm.gemini._urlopen", side_effect=fake_urlopen):
            payload = provider.complete_json("sys", "user")
        self.assertEqual(payload["action"], "query")
        self.assertEqual(captured["url"], "https://genai-gateway.example.invalid/v1/chat/completions")
        self.assertEqual(captured["body"]["model"], "gemini-2.5-flash")
        self.assertTrue(
            any(k.lower() == "authorization" and v == "Bearer test-key" for k, v in captured["headers"].items())
        )

    def test_strips_markdown_fence_from_chat_content(self):
        from llm.gemini import GeminiConfig

        provider = GeminiProvider.__new__(GeminiProvider)
        provider.config = GeminiConfig(
            api_key="test-key",
            endpoint_url="https://genai-gateway.example.invalid/v1/chat/completions",
        )
        fenced = "```json\n" + json.dumps({"action": "conclude", "conclusion": {"verdict": "Benign"}}) + "\n```"
        with patch(
            "llm.gemini._urlopen",
            return_value=_FakeResponse({"choices": [{"message": {"content": fenced}}]}),
        ):
            payload = provider.complete_json("sys", "user")
        self.assertEqual(payload["conclusion"]["verdict"], "Benign")

    def test_models_url_from_chat_completions(self):
        from llm.gemini import GeminiConfig

        config = GeminiConfig(
            api_key="test-key",
            model="gemini-2.5-flash",
            endpoint_url="https://genai-gateway.example.invalid/v1/chat/completions",
        )
        self.assertEqual(config.models_url(), "https://genai-gateway.example.invalid/v1/models")
        self.assertEqual(config.model_metadata_url(), "https://genai-gateway.example.invalid/v1/models/gemini-2.5-flash")

    def test_gateway_key_defaults_to_genai_mil(self):
        from llm.gemini import GeminiConfig, _request_headers

        env = {
            "LLM_TEST_API_KEY": "gateway-test-key",
            "GEMINI_ENDPOINT_URL": "",
            "GEMINI_MODEL": "",
            "GEMINI_API_KEY": "",
            "GOOGLE_API_KEY": "",
            "GENAI_API_KEY": "",
            "OPENAI_API_KEY": "",
        }
        with patch.dict("os.environ", env, clear=False):
            config = GeminiConfig.from_env()
        self.assertEqual(config.api_key, "gateway-test-key")
        self.assertEqual(config.request_url(), "https://genai-gateway.example.invalid/v1/chat/completions")
        self.assertEqual(config.model, "gemini-3.8-flash-withtools")
        self.assertEqual(config.resolved_style(), "openai")
        self.assertEqual(config.resolved_auth(), "bearer")
        headers = _request_headers(config)
        self.assertEqual(headers["Authorization"], "Bearer gateway-test-key")
        self.assertNotIn("x-goog-api-key", headers)

    def test_strips_bearer_prefix_and_quotes(self):
        from llm.gemini import GeminiConfig

        env = {
            "GEMINI_API_KEY": 'Bearer "abc123"',
            "GEMINI_ENDPOINT_URL": "https://genai-gateway.example.invalid/v1/chat/completions",
            "GEMINI_MODEL": "gemini-2.5-flash",
        }
        with patch.dict("os.environ", env, clear=False):
            config = GeminiConfig.from_env()
        self.assertEqual(config.api_key, "abc123")
        self.assertEqual(config.resolved_auth(), "bearer")

    def test_401_message_has_no_secret(self):
        from llm.gemini import GeminiConfig, _http_error_message
        import urllib.error
        from io import BytesIO

        config = GeminiConfig(
            api_key="super-secret-portal-key",
            endpoint_url="https://genai-gateway.example.invalid/v1/chat/completions",
        )
        exc = urllib.error.HTTPError(
            "https://genai-gateway.example.invalid/v1/chat/completions",
            401,
            "Unauthorized",
            hdrs=None,
            fp=BytesIO(b'{"error":"invalid_api_key super-secret-portal-key"}'),
        )
        msg = _http_error_message(config, exc)
        self.assertIn("HTTP 401", msg)
        self.assertIn("auth=bearer", msg)
        self.assertNotIn("super-secret-portal-key", msg)

    def test_missing_key_errors(self):
        with patch.dict("os.environ", {"GEMINI_API_KEY": ""}, clear=False):
            env = {
                k: v
                for k, v in __import__("os").environ.items()
                if k not in {
                    "LLM_TEST_API_KEY",
                    "GEMINI_API_KEY",
                    "GOOGLE_API_KEY",
                    "GENAI_API_KEY",
                    "OPENAI_API_KEY",
                }
            }
            with patch.dict("os.environ", env, clear=True):
                with self.assertRaises(GeminiError):
                    GeminiProvider()

    def test_extracts_tool_call_and_surfaces_error_or_schema_diag(self):
        from llm.gemini import _raw_text

        tool_payload = {
            "choices": [
                {
                    "finish_reason": "tool_calls",
                    "message": {
                        "content": None,
                        "tool_calls": [
                            {"function": {"name": "decide", "arguments": '{"action":"conclude"}'}}
                        ],
                    },
                }
            ]
        }
        self.assertEqual(_raw_text(tool_payload), '{"action":"conclude"}')

        with self.assertRaises(GeminiError) as err_ctx:
            _raw_text({"error": {"message": "model overloaded"}})
        self.assertIn("model overloaded", str(err_ctx.exception))

        with self.assertRaises(GeminiError) as diag_ctx:
            _raw_text({"choices": [{"finish_reason": "length", "message": {"content": None}}]})
        self.assertIn("finish_reason=length", str(diag_ctx.exception))

    def test_extracts_actual_usage_and_context_window(self):
        from llm.gemini import _extract_context_window, _extract_usage

        openai_usage = _extract_usage({
            "usage": {"prompt_tokens": 1200, "completion_tokens": 85, "total_tokens": 1285}
        })
        self.assertEqual(openai_usage["prompt_tokens"], 1200)
        self.assertEqual(openai_usage["completion_tokens"], 85)
        self.assertEqual(openai_usage["total_tokens"], 1285)
        self.assertEqual(openai_usage["source"], "api")

        google_usage = _extract_usage({
            "usageMetadata": {"promptTokenCount": 900, "candidatesTokenCount": 50, "totalTokenCount": 950}
        })
        self.assertEqual(google_usage["prompt_tokens"], 900)
        self.assertEqual(google_usage["completion_tokens"], 50)
        self.assertEqual(google_usage["total_tokens"], 950)

        self.assertEqual(
            _extract_context_window({"data": [{"id": "gemini-4-neon-withtools", "context_length": 1048576}]}, "gemini-4-neon-withtools"),
            1048576,
        )
        self.assertEqual(_extract_context_window({"inputTokenLimit": 2000000}), 2000000)

    def test_retries_on_malformed_function_call(self):
        from llm.gemini import GeminiConfig

        responses = [
            _FakeResponse({"choices": [{"finish_reason": "malformed_function_call", "message": {"content": None}}], "usage": {"prompt_tokens": 100, "completion_tokens": 0, "total_tokens": 100}}),
            _FakeResponse({"choices": [{"finish_reason": "stop", "message": {"content": '{"action":"conclude"}'}}], "usage": {"prompt_tokens": 120, "completion_tokens": 10, "total_tokens": 130}}),
        ]
        provider = GeminiProvider(GeminiConfig(api_key="test-key", endpoint_url="https://genai.example.invalid/v1/chat/completions", model="gemini-4-neon-withtools"))
        with patch("llm.gemini._urlopen", side_effect=responses):
            out = provider.complete_json("sys", "usr")
        self.assertEqual(out, {"action": "conclude"})
        self.assertEqual(provider.last_usage["total_tokens"], 130)

    def test_thinking_effort_sent_and_falls_back_on_http_400(self):
        from io import BytesIO
        from urllib.error import HTTPError
        from llm.gemini import GeminiConfig

        sent_bodies = []

        def fake_urlopen(request, timeout=120):
            sent_bodies.append(json.loads(request.data.decode("utf-8")))
            if len(sent_bodies) == 1:
                raise HTTPError(request.full_url, 400, "Bad Request", hdrs=None, fp=BytesIO(b'{"error":"reasoning_effort unsupported"}'))
            return _FakeResponse({"choices": [{"finish_reason": "stop", "message": {"content": '{"action":"conclude"}'}}]})

        provider = GeminiProvider(GeminiConfig(
            api_key="test-key",
            endpoint_url="https://genai.example.invalid/v1/chat/completions",
            model="gemini-4-neon",
            thinking_effort="high",
        ))
        with patch("llm.gemini._urlopen", side_effect=fake_urlopen):
            out = provider.complete_json("sys", "usr")
        self.assertEqual(out, {"action": "conclude"})
        self.assertEqual(sent_bodies[0].get("reasoning_effort"), "high")
        self.assertNotIn("reasoning_effort", sent_bodies[1])

    def test_compact_for_prompt_dedupes_identical_rows_and_compacts_results_timeline(self):
        from llm.gateway import _compact_for_prompt

        inv = {
            "initial_evidence": [
                {"name": "empty_q", "spl": "index=auth user=nobody", "earliest": "-24h", "latest": "now", "result_count": 0, "rows": [], "fields": []},
                {"name": "dup_q", "result_count": 4, "rows": [
                    {"_time": "2026-01-01T00:00:00Z", "_cd": "1:1", "host": "h1", "user": "u1", "process": "sudo", "_raw": "same"},
                    {"_time": "2026-01-01T00:00:05Z", "_cd": "1:2", "host": "h1", "user": "u1", "process": "sudo", "_raw": "same"},
                    {"_time": "2026-01-01T00:00:10Z", "host": "h1", "user": "u1", "process": "sudo", "src_ip": "10.0.0.5", "_raw": "different"},
                    {"_time": "2026-01-01T00:00:15Z", "host": "h2", "user": "u2", "process": "bash", "_raw": "line3"},
                ]},
            ]
        }
        tl = [
            {"turn_number": 1, "results": [{"host": "h1", "user": f"u{i}"} for i in range(20)]},
            {"turn_number": 2, "results": [{"host": "h1", "user": f"u{i}"} for i in range(20)]},
            {"turn_number": 3, "results": [{"host": "h1", "user": f"u{i}"} for i in range(20)]},
        ]
        c_inv, c_tl = _compact_for_prompt(inv, tl)
        self.assertEqual(
            c_inv["initial_evidence"][0],
            {"name": "empty_q", "result_count": 0, "spl": "index=auth user=nobody", "earliest": "-24h", "latest": "now"},
        )
        self.assertEqual(len(c_inv["initial_evidence"][1]["rows"]), 3)
        self.assertEqual(c_inv["initial_evidence"][1]["rows"][0]["_repeat_count"], 2)
        self.assertTrue(c_tl[0]["older_turn_compacted"])
        self.assertEqual(len(c_tl[0]["results"]), 6)
        self.assertEqual(c_tl[0]["rows_omitted"], 14)
        self.assertNotIn("older_turn_compacted", c_tl[1])
        self.assertEqual(len(c_tl[1]["results"]), 15)
        self.assertEqual(c_tl[1]["rows_omitted"], 5)

    def test_compact_rows_drops_duplicate_raw_on_structured_events(self):
        from llm.gateway import _compact_rows

        structured = {
            "_time": "2026-12-22T13:51:27Z",
            "type": "CRED_ACQ",
            "pid": "250269",
            "uid": "2057",
            "exe": "/usr/bin/su",
            "msg": "x" * 700,
            "_raw": "node=host type=CRED_ACQ " + ("a" * 800),
        }
        unstructured = {
            "_time": "2026-12-22T13:51:27Z",
            "host": "host1",
            "_raw": "raw line " + ("b" * 500),
        }
        compacted = _compact_rows([structured, unstructured])
        self.assertNotIn("_raw", compacted[0])
        self.assertTrue(compacted[0]["msg"].endswith("...(truncated)"))
        self.assertLessEqual(len(compacted[0]["msg"]), 614)
        self.assertIn("_raw", compacted[1])
        self.assertTrue(compacted[1]["_raw"].endswith("...(truncated)"))
        self.assertLessEqual(len(compacted[1]["_raw"]), 414)

    def test_redacts_cmdb_ip_domain_and_poc_fields(self):
        from llm.redaction import redact_payload
        from llm.token_vault import TokenVault

        vault = TokenVault("cmdb-test")
        row = {
            "Hostname": "app-srv-01",
            "PrivateIpAddress": "10.44.55.66",
            "DomainName": "app-srv-01.prod.example.com",
            "FuncPOC": "jane.doe",
            "TechPOC": "john.smith",
            "GovPOC": "alex.jones",
            "Purpose": "Web API",
        }
        redacted = redact_payload(row, vault)
        serialized = str(redacted)
        for secret in ("app-srv-01", "10.44.55.66", "prod.example.com", "jane.doe", "john.smith", "alex.jones"):
            self.assertNotIn(secret, serialized)
        self.assertEqual(redacted["Purpose"], "Web API")

    def test_redacts_double_backslash_domain_and_alnum_short_hostnames(self):
        from llm.redaction import redact_payload
        from llm.token_vault import TokenVault

        vault = TokenVault("escaped-test")
        text = "Txxxx\\\\nCitrix, abc1-xxxa\\\\nnotable, host=abc1-xxxa, read-only, utf-8"
        redacted = redact_payload(text, vault)
        for secret in ("Txxxx", "Citrix", "abc1-xxxa"):
            self.assertNotIn(secret, redacted)
        self.assertIn("read-only", redacted)
        self.assertIn("utf-8", redacted)

    def test_repairs_invalid_json_escapes_and_prose_wrapper(self):
        from llm.gemini import GeminiConfig, _repair_invalid_json_escapes

        # Already-valid escaped backslashes before 'u' must not be corrupted.
        self.assertEqual(
            _repair_invalid_json_escapes(r'{"p": "C:\\users\\alice", "u": "\u0041"}'),
            r'{"p": "C:\\users\\alice", "u": "\u0041"}',
        )
        # Lone invalid escapes (Windows paths, \users, SPL regexes) are repaired.
        bad_json = (
            'Here is the decision:\n'
            '{"action": "query", "spl": "index=Windows path=C:\\Users\\alice\\System32 '
            '| rex \\"id=(?<id>\\d+)\\" | head 10", "note": "line1\nline2"}\n'
            'Done.'
        )
        provider = GeminiProvider(GeminiConfig(
            api_key="test-key",
            endpoint_url="https://genai-gateway.example.invalid/v1/chat/completions",
        ))
        with patch(
            "llm.gemini._urlopen",
            return_value=_FakeResponse({"choices": [{"message": {"content": bad_json}}]}),
        ):
            payload = provider.complete_json("sys", "user")
        self.assertEqual(payload["action"], "query")
        self.assertIn(r"C:\Users\alice\System32", payload["spl"])
        self.assertIn(r"\d+", payload["spl"])
        self.assertEqual(payload["note"], "line1\nline2")


if __name__ == "__main__":
    unittest.main()

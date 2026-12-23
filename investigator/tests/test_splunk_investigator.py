import contextlib
import importlib.util
import io
import os
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest

MODULE = Path(__file__).parents[1] / "splunk_investigator.py"
spec = importlib.util.spec_from_file_location("splunk_investigator", MODULE)
investigator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(investigator)


class SplunkClientTests(unittest.TestCase):
    def test_rejects_unbounded_index_wildcard(self):
        client = investigator.SplunkClient(script=MODULE, max_rows=1)
        with self.assertRaises(ValueError):
            client.search("unsafe", "index=* EventCode=3", "-1h", "now")

    def test_accepts_named_index(self):
        client = investigator.SplunkClient(script=MODULE, max_rows=1)
        self.assertEqual(client.max_rows, 1)

    def test_passes_quoted_search_as_environment_data(self):
        class Completed:
            returncode = 0
            stdout = "__SPLUNK_INVESTIGATOR_B64__W10=\n"

        with patch.object(investigator.subprocess, "run", return_value=Completed()) as run:
            client = investigator.SplunkClient(script=MODULE, max_rows=37)
            client.search("health", 'index=notable search_name="Endpoint - Test"', "-30d", "now")
        arguments, kwargs = run.call_args
        self.assertEqual(kwargs["env"]["SPLUNK_INVESTIGATOR_SEARCH"], 'index=notable search_name="Endpoint - Test"')
        self.assertEqual(kwargs["env"]["SPLUNK_INVESTIGATOR_MAX_ROWS"], "37")
        self.assertIn("__SPLUNK_INVESTIGATOR_B64__", arguments[0][-1])

    def test_forwards_cloud_username_from_env_to_powershell_client(self):
        class Completed:
            returncode = 0
            stdout = "__SPLUNK_INVESTIGATOR_B64__W10=\n"

        profile = investigator.load_environment_profile("cloud-es")
        with patch.dict(investigator.os.environ, {"SPLUNK_CLOUD_USERNAME": "socanalyst2"}, clear=False):
            with patch.object(investigator.subprocess, "run", return_value=Completed()) as run:
                client = investigator.SplunkClient(script=MODULE, max_rows=10, profile=profile)
                client.search("health", "index=notable", "-1h", "now")
        arguments, kwargs = run.call_args
        self.assertEqual(kwargs["env"]["SPLUNK_INVESTIGATOR_USERNAME"], "socanalyst2")
        self.assertIn("$params['Username']", arguments[0][-1])

    def test_live_display_prints_search_and_first_ten_rows(self):
        rows = [{"row": number} for number in range(11)]
        payload = investigator.base64.b64encode(investigator.json.dumps(rows).encode("utf-8")).decode("ascii")

        class Completed:
            returncode = 0
            stdout = "__SPLUNK_INVESTIGATOR_B64__" + payload + "\n"

        output = io.StringIO()
        with patch.object(investigator.subprocess, "run", return_value=Completed()), contextlib.redirect_stdout(output):
            investigator.SplunkClient(script=MODULE, max_rows=100, display_results=True).search(
                "sample", "index=Windows EventCode=3", "-5m", "now"
            )
        display = output.getvalue()
        self.assertIn("=== SEARCH: sample ===", display)
        self.assertIn("row cap: 100", display)
        self.assertIn("Result 10", display)
        self.assertNotIn("Result 11", display)
        self.assertIn("1 additional rows", display)

    def test_local_profile_does_not_call_splunk(self):
        profile = investigator.load_environment_profile("local")
        self.assertEqual(profile.environment_id, "local")
        self.assertEqual(profile.transport, "none")
        self.assertFalse(investigator.splunk_connected("local"))
        self.assertTrue(investigator.splunk_connected("lab"))
        self.assertTrue(investigator.splunk_connected("cloud-es"))
        client = investigator.create_splunk_client("local")
        with self.assertRaisesRegex(investigator.SearchError, "Splunk is not selected"):
            client.search("noop", "index=Windows EventCode=4624", "-1h", "now")
        labels = [item["id"] for item in investigator.list_environment_profiles()]
        self.assertEqual(labels, ["local", "lab", "cloud-es"])
        with patch.dict(os.environ, {"SPLUNK_CLOUD_ES_URL": ""}, clear=False):
            cloud = investigator.load_environment_profile("cloud-es")
        self.assertEqual(cloud.display_name, "Splunk D")
        self.assertTrue(cloud.base_url.startswith("https://splunk-cloud.test"))
        lab = investigator.load_environment_profile("lab")
        self.assertIn("splunk-lab.test", lab.base_url)


class CrossPlatformCloudEsTests(unittest.TestCase):
    def test_cloud_es_python_transport_selected_when_token_is_set(self):
        with patch.dict(os.environ, {"SPLUNK_CLOUD_TOKEN": "test-token", "SPLUNK_INVESTIGATOR_CLOUD_TRANSPORT": "python"}, clear=False):
            client = investigator.create_splunk_client("cloud-es", max_rows=10)
        self.assertIsInstance(client, investigator.CloudEsPythonClient)

    def test_local_profile_loads_on_any_platform(self):
        profile = investigator.load_environment_profile("local")
        self.assertEqual(profile.environment_id, "local")
        self.assertEqual(profile.transport, "none")


class GatewayTests(unittest.TestCase):
    def test_rejects_powershell_secure_string_blob(self):
        with patch.dict(investigator.os.environ, {"LLM_TEST_API_KEY": "01000000d08c9ddfexample"}):
            with self.assertRaisesRegex(RuntimeError, "ConvertFrom-SecureString"):
                investigator.analyze_with_gateway({}, "model-test-1")

    @patch.object(investigator.urllib.request, "urlopen")
    @patch.object(investigator.subprocess, "run")
    def test_loads_user_scoped_gateway_key_on_windows(self, run, urlopen):
        class Completed:
            returncode = 0
            stdout = "test-key\n"

        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self): return b'{"choices":[{"message":{"content":"{}"}}]}'

        run.return_value = Completed()
        urlopen.return_value = Response()
        with patch.dict(investigator.os.environ, {}, clear=True), patch.object(investigator.os, "name", "nt"):
            investigator.analyze_with_gateway({}, "model-test-1")
        self.assertIn("LLM_TEST_API_KEY", run.call_args.args[0][-1])

    def test_accepts_supported_model(self):
        self.assertEqual(investigator.select_gateway_model("model-test-1"), "model-test-1")

    def test_rejects_unknown_model(self):
        with self.assertRaises(ValueError):
            investigator.select_gateway_model("unapproved-model")


class NotableSelectionTests(unittest.TestCase):
    def test_identifies_lotl_outbound_playbook(self):
        self.assertTrue(investigator.is_lotl_outbound_playbook(Path("Endpoint - Suspicious LoTL Process Outbound")))
        self.assertFalse(investigator.is_lotl_outbound_playbook(Path("Endpoint - Application Errors")))

    def test_parses_splunk_timezone_timestamp(self):
        self.assertEqual(investigator.parse_timestamp("2026-12-07 02:00:47.000 EST"), datetime(2026, 12, 7, 2, 0, 47))

    def test_extracts_destination_ip_from_title(self):
        self.assertEqual(
            investigator.extract_ip("LoTL Outbound Connection — powershell.exe → 203.0.113.241 on WKS-TEST-0081"),
            "203.0.113.241",
        )

    def test_selects_first_populated_notable_field(self):
        self.assertEqual(investigator.first_value({"src_host": "WKS-TEST-0081", "host": "splunk-sh-01"}, "src_host", "host"), "WKS-TEST-0081")

    def test_prefers_origin_host_and_renders_notable_title_tokens(self):
        notable = {
            "host": "splunk-sh-01", "src_host": "WKS-TEST-0120", "process_name": "powershell.exe",
            "alert_destination": "198.51.100.24", "rule_title": "LoTL — $process_name$ → $alert_destination$ on $src_host$",
        }
        self.assertEqual(investigator.notable_host(notable), "WKS-TEST-0120")
        self.assertEqual(investigator.notable_display_title(notable), "LoTL — powershell.exe → 198.51.100.24 on WKS-TEST-0120")

    def test_uses_destination_when_service_notable_has_no_origin_host(self):
        notable = {"host": "splunk-sh-01", "dest": "wkstn-0120.example.invalid"}
        self.assertEqual(investigator.notable_host(notable), "wkstn-0120.example.invalid")
        self.assertEqual(investigator.normalized_notable_entities(notable)["affected_host_source"], "structured")

    def test_description_host_is_display_only_fallback(self):
        notable = {"description": "A Windows service was installed on host wkstn-0120.example.invalid by account."}
        entity = investigator.normalized_notable_entities(notable)
        self.assertEqual(entity["affected_host"], "wkstn-0120.example.invalid")
        self.assertEqual(entity["affected_host_source"], "description")

    def test_live_selector_uses_notable_macro(self):
        client = investigator.SplunkClient(script=MODULE, max_rows=1)
        with patch.object(client, "search", return_value=investigator.SearchResult("live-open-notables", "", "", "", [])) as search:
            with self.assertRaisesRegex(RuntimeError, "No live"):
                investigator.notable_menu(client)
        spl = search.call_args.args[1]
        self.assertIn("`notable`", spl)
        self.assertIn("NOT `suppression`", spl)
        self.assertNotIn("es_notable_events", spl)
        self.assertEqual(search.call_args.args[2], "-7d")


class TimeWindowTests(unittest.TestCase):
    def test_creates_five_minute_window_from_iso_timestamp(self):
        earliest, latest = investigator.five_minute_window("2026-12-03T15:08:54-05:00")
        self.assertEqual(earliest, "2026-12-03T15:03:54-05:00")
        self.assertEqual(latest, "2026-12-03T15:13:54-05:00")

    def test_accepts_common_analyst_timestamp(self):
        earliest, latest = investigator.five_minute_window("12/03/2026 15:08:54")
        self.assertEqual(earliest, "2026-12-03T15:03:54")
        self.assertEqual(latest, "2026-12-03T15:13:54")


class RdteClientTests(unittest.TestCase):
    def setUp(self):
        self.profile = investigator.load_environment_profile("lab")

    def test_loads_lab_profile_and_factory_selects_async_client(self):
        profile = investigator.load_environment_profile("lab")
        self.assertEqual(profile.environment_id, "lab")
        self.assertEqual(profile.transport, "lab_async_jobs")
        client = investigator.create_splunk_client("lab", max_rows=17)
        self.assertIsInstance(client, investigator.RdteSplunkClient)
        self.assertEqual(client.max_rows, 17)

    def test_requires_password_before_network_login(self):
        client = investigator.RdteSplunkClient(self.profile, password="")
        with self.assertRaisesRegex(investigator.SearchError, "SPLUNK_Lab_PASSWORD"):
            client._ensure_session()

    def test_search_dispatches_polls_and_limits_results(self):
        client = investigator.RdteSplunkClient(self.profile, max_rows=2, password="secret", poll_interval=0)
        opener = object()
        responses = [
            b'{"sid":"sid-123"}',
            b'{"entry":[{"content":{"dispatchState":"RUNNING"}}]}',
            b'{"entry":[{"content":{"dispatchState":"DONE"}}]}',
            b'{"results":[{"n":1},{"n":2},{"n":3}]}',
        ]
        with patch.object(client, "_ensure_session", return_value=(opener, "csrf")), \
             patch.object(client, "_open", side_effect=responses) as opened:
            result = client.search("lab-search", 'index=Windows EventCode=3 | head 3', "-5m", "now")
        self.assertEqual(result.rows, [{"n": 1}, {"n": 2}])
        self.assertEqual(opened.call_count, 4)
        job_request = opened.call_args_list[0]
        self.assertIn("/services/search/v2/jobs", job_request.args[1])
        self.assertEqual(job_request.kwargs["data"]["search"], 'search index=Windows EventCode=3 | head 3')
        self.assertEqual(job_request.kwargs["data"]["earliest_time"], "-5m")

    def test_rejects_unbounded_wildcard_before_login(self):
        client = investigator.RdteSplunkClient(self.profile, password="secret")
        with patch.object(client, "_ensure_session") as login:
            with self.assertRaises(ValueError):
                client.search("unsafe", "index=* | stats count", "-1h", "now")
        login.assert_not_called()

    def test_reports_failed_async_job(self):
        client = investigator.RdteSplunkClient(self.profile, password="secret", poll_interval=0)
        with patch.object(client, "_ensure_session", return_value=(object(), "csrf")), \
             patch.object(client, "_open", side_effect=[
                 b'{"sid":"sid-failed"}',
                 b'{"entry":[{"content":{"dispatchState":"FAILED"}}]}',
             ]):
            with self.assertRaisesRegex(investigator.SearchError, "sid-failed failed"):
                client.search("failed", "index=Windows EventCode=3", "-5m", "now")


class RdteStarterPlaybookTests(unittest.TestCase):
    def test_generates_conservative_starter_contract_only_for_lab(self):
        with TemporaryDirectory() as directory:
            starter_root = Path(directory) / "playbooks-lab"
            with patch.object(investigator, "LAB_STARTER_ROOT", starter_root), \
                 patch.object(investigator, "_ACTIVE_ENVIRONMENT", "lab"):
                contract_path = investigator.ensure_lab_starter_playbook("Endpoint - New Lab Analytic")
                self.assertTrue(contract_path.is_file())
                data = investigator.json.loads(contract_path.read_text(encoding="utf-8"))
                self.assertEqual(data["match_rules"], ["Endpoint - New Lab Analytic"])
                self.assertEqual(data["allowed_indexes"], ["notable", "Windows"])
                self.assertEqual(data["allowed_lookups"], [])
                self.assertIn("Starter", (contract_path.parent / "README.md").read_text(encoding="utf-8"))

    def test_starter_generation_is_rejected_for_cloud_es(self):
        with patch.object(investigator, "_ACTIVE_ENVIRONMENT", "cloud-es"):
            with self.assertRaisesRegex(RuntimeError, "only for the lab"):
                investigator.ensure_lab_starter_playbook("Cloud rule")

    def test_generates_cloud_contract_from_saved_search_in_existing_rule_folder(self):
        rule_name = "Endpoint - Linux CI/CD Runner Memory Dumping - Rule"
        saved_search = 'index=nix sourcetype="linux_audit" type="EXECVE" | stats count by host'
        with TemporaryDirectory() as directory:
            catalog = Path(directory) / "Playbooks"
            rule_folder = catalog / "Endpoint - Linux CI_CD Runner Memory Dumping - Rule"
            rule_folder.mkdir(parents=True)
            with patch.object(investigator, "playbook_root", return_value=catalog), \
                 patch.object(investigator, "discover_playbooks", return_value=[rule_folder]):
                contract_path = investigator.ensure_generated_playbook(rule_name, saved_search, "cron: daily")
            data = investigator.json.loads(contract_path.read_text(encoding="utf-8"))
        self.assertEqual(contract_path.parent, rule_folder)
        self.assertTrue(data["generated"])
        self.assertEqual(data["match_rules"], [rule_name])
        self.assertEqual(data["allowed_indexes"], ["notable", "nix"])
        self.assertEqual(data["initial_queries"][1]["spl"], saved_search)


class StorageSelectionTests(unittest.TestCase):
    def test_sqlite_is_default_for_both_environment_profiles(self):
        with patch.dict(investigator.os.environ, {}, clear=True):
            cloud = investigator.storage_backend_info("cloud-es")
            lab = investigator.storage_backend_info("lab")
        self.assertEqual(cloud["backend"], "sqlite")
        self.assertEqual(lab["backend"], "sqlite")
        self.assertTrue(cloud["target"].endswith("splunk_investigations.sqlite3"))
        self.assertTrue(lab["target"].endswith("splunk_investigations_lab.sqlite3"))

    def test_postgresql_remains_explicit_opt_in(self):
        with patch.dict(investigator.os.environ, {"SPLUNK_INVESTIGATOR_STORAGE": "postgresql"}), \
             patch.object(investigator, "resolve_psql_binary", return_value=Path("C:/PostgreSQL/bin/psql.exe")):
            storage = investigator.storage_backend_info("cloud-es")
        self.assertEqual(storage["backend"], "postgresql")
        self.assertIn("splunk_investigations", storage["target"])


class RunbookConventionTests(unittest.TestCase):
    def test_slugify_and_find_slug_txt_runbook(self):
        rule_name = "Endpoint - Windows Service Created in Suspicious Path - Rule"
        slug = investigator.slugify_rule_title(rule_name)
        self.assertEqual(slug, "endpoint-windows-service-created-in-suspicious-path")
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            runbook_dir = root / slug
            runbook_dir.mkdir(parents=True)
            runbook_file = runbook_dir / f"{slug}.txt"
            runbook_file.write_text("1. HEADER & METADATA\nTest runbook", encoding="utf-8")
            with patch.dict(investigator.os.environ, {"SPLUNK_INVESTIGATOR_PLAYBOOK_ROOT": str(root)}):
                found_path, content = investigator.find_advisory_sop(rule_name)
                contract_dir = investigator._generated_contract_folder(rule_name)
        self.assertEqual(found_path, runbook_file.resolve())
        self.assertIn("HEADER & METADATA", content)
        self.assertEqual(contract_dir, runbook_dir.resolve())

    def test_ensure_generated_playbook_creates_6_section_runbook_txt(self):
        rule_name = "Network - Beaconing Activity - Rule"
        slug = investigator.slugify_rule_title(rule_name)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.dict(investigator.os.environ, {"SPLUNK_INVESTIGATOR_PLAYBOOK_ROOT": str(root)}):
                contract = investigator.ensure_generated_playbook(
                    rule_name,
                    saved_search="index=firewall action=allowed | stats count by src_ip",
                    schedule_context="*/15 * * * *",
                    drilldown_search="index=firewall src_ip=$src_ip$",
                )
                found_path, content = investigator.find_advisory_sop(rule_name)
            expected_txt = contract.parent / f"{slug}.txt"
            self.assertTrue(contract.is_file())
            self.assertTrue(expected_txt.is_file())
            self.assertEqual(contract.parent.name, slug)
            self.assertEqual(found_path, expected_txt.resolve())
            for section in (
                "1. HEADER & METADATA",
                "2. RULE INTENT",
                "3. CORRELATION SEARCH SPL (CURRENT)",
                "4. DRILL-DOWN SEARCH LOGIC",
                "5. STANDARDIZED INVESTIGATION SPLS",
                "6. VERDICT MATRIX & KNOWN BENIGN PRECEDENTS",
            ):
                self.assertIn(section, content)


if __name__ == "__main__":
    unittest.main()
